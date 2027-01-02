package agent

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// connClient connects to the agent as ssh does: one connection, with its
// own view of the agent.
func connClient(t *testing.T, a *Agent) sshagent.ExtendedAgent {
	t.Helper()
	c1, c2 := net.Pipe()
	t.Cleanup(func() { c1.Close(); c2.Close() })
	go func() { _ = sshagent.ServeAgent(a.Conn(), c2) }()
	return sshagent.NewClient(c1)
}

// bind sends session-bind as OpenSSH does, signed by hostKey, or by
// signer if it's given (a forgery).
func bind(t *testing.T, c sshagent.ExtendedAgent, hostKey ssh.Signer, forwarding bool, signer ssh.Signer) error {
	t.Helper()
	sessionID := make([]byte, 32)
	rand.Read(sessionID)
	if signer == nil {
		signer = hostKey
	}
	sig, err := signer.Sign(rand.Reader, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Extension(sessionBindExt, ssh.Marshal(struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}{hostKey.PublicKey().Marshal(), sessionID, ssh.Marshal(sig), forwarding}))
	return err
}

func hostKey(t *testing.T) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromSigner(newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// loginData is what ssh asks an agent to sign for a publickey login.
func loginData(user string, cert *ssh.Certificate) []byte {
	return ssh.Marshal(struct {
		SessionID []byte
		Type      byte
		User      string
		Service   string
		Method    string
		HasSig    bool
		Algo      string
		PubKey    []byte
	}{[]byte("session"), 50, user, "ssh-connection", "publickey", true, cert.Type(), cert.Marshal()})
}

func TestConfirm(t *testing.T) {
	key := newKey(t)
	a, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := newCert(t, key, time.Hour)
	if err := a.SetCertificate(cert); err != nil {
		t.Fatal(err)
	}
	server1, server2 := hostKey(t), hostKey(t)

	var asked []SignRequest
	answer := true
	a.SetConfirm(ConfirmNone, func(r SignRequest) Answer { asked = append(asked, r); return answerOf(answer) })

	sign := func(c sshagent.ExtendedAgent, user string) error {
		_, err := c.Sign(cert, loginData(user, cert))
		return err
	}
	local := func() sshagent.ExtendedAgent {
		c := connClient(t, a)
		if err := bind(t, c, server1, false, nil); err != nil {
			t.Fatal(err)
		}
		return c
	}
	// A forwarded request: ssh on this computer binds the connection to
	// server1 as forwarding, then ssh on server1 binds it to server2.
	forwarded := func() sshagent.ExtendedAgent {
		c := connClient(t, a)
		if err := bind(t, c, server1, true, nil); err != nil {
			t.Fatal(err)
		}
		if err := bind(t, c, server2, false, nil); err != nil {
			t.Fatal(err)
		}
		return c
	}
	unbound := func() sshagent.ExtendedAgent { return connClient(t, a) }

	for _, tc := range []struct {
		mode  ConfirmMode
		conn  func() sshagent.ExtendedAgent
		asked bool
	}{
		{ConfirmNone, local, false},
		{ConfirmNone, forwarded, false},
		{ConfirmNone, unbound, false},
		{ConfirmForwarded, local, false},
		{ConfirmForwarded, forwarded, true},
		{ConfirmForwarded, unbound, false}, // doesn't say: not asked
		{ConfirmForwardedOrUnspecified, local, false},
		{ConfirmForwardedOrUnspecified, forwarded, true},
		{ConfirmForwardedOrUnspecified, unbound, true}, // can't tell: ask
		{ConfirmAll, local, true},
		{ConfirmAll, forwarded, true},
		{ConfirmAll, unbound, true},
	} {
		asked = nil
		a.SetConfirm(tc.mode, a.ask)
		if err := sign(tc.conn(), "root"); err != nil {
			t.Errorf("%s: %v", tc.mode, err)
		}
		if (len(asked) == 1) != tc.asked {
			t.Errorf("%s: asked %d times, want asked=%v", tc.mode, len(asked), tc.asked)
		}
	}

	// What the user is told.
	a.SetConfirm(ConfirmAll, a.ask)
	asked = nil
	sign(forwarded(), "deploy")
	r := asked[0]
	if r.User != "deploy" || !r.Login || !r.Forwarded || !r.Bound ||
		!keysEqual(r.Via, server1.PublicKey()) || !keysEqual(r.Host, server2.PublicKey()) {
		t.Errorf("forwarded request: %+v", r)
	}
	asked = nil
	sign(local(), "root")
	if r := asked[0]; r.Forwarded || r.Via != nil || !keysEqual(r.Host, server1.PublicKey()) {
		t.Errorf("local request: %+v", r)
	}
	asked = nil
	if _, err := unbound().Sign(cert, []byte("not a login")); err != nil || asked[0].Login {
		t.Errorf("other data: %+v, %v", asked, err)
	}

	// Rejected: no signature.
	answer = false
	if err := sign(local(), "root"); err == nil {
		t.Error("signed although the user refused")
	}
	// No way to ask: rejected, not signed.
	a.SetConfirm(ConfirmAll, nil)
	if err := sign(local(), "root"); err == nil {
		t.Error("signed with no way to ask")
	}

	// A forged session-bind is rejected, and changes nothing.
	answer = true
	a.SetConfirm(ConfirmForwardedOrUnspecified, func(r SignRequest) Answer { asked = append(asked, r); return answerOf(answer) })
	c := connClient(t, a)
	if err := bind(t, c, server1, false, server2); err == nil {
		t.Error("accepted a session-bind signed by another key")
	}
	asked = nil
	sign(c, "root")
	if len(asked) != 1 {
		t.Error("a forged bind made the connection look local")
	}
}

func keysEqual(a, b ssh.PublicKey) bool {
	return a != nil && b != nil && string(a.Marshal()) == string(b.Marshal())
}

func TestParseConfirmMode(t *testing.T) {
	for in, want := range map[string]ConfirmMode{"": ConfirmNone, "none": ConfirmNone, " All ": ConfirmAll, "forwarded": ConfirmForwarded, "forwarded-or-unspecified": ConfirmForwardedOrUnspecified} {
		if got, err := ParseConfirmMode(in); err != nil || got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	if _, err := ParseConfirmMode("sometimes"); err == nil {
		t.Error("accepted sometimes")
	}
}

func TestLoginUser(t *testing.T) {
	base := func(method string, extra ...[]byte) []byte {
		b := ssh.Marshal(struct {
			SessionID []byte
			Type      byte
			User      string
			Service   string
			Method    string
			HasSig    bool
			Algo      string
			PubKey    []byte
		}{[]byte("s"), 50, "root", "ssh-connection", method, true, "ecdsa-sha2-nistp256", []byte("key")})
		for _, e := range extra {
			b = append(b, ssh.Marshal(struct{ B []byte }{e})...)
		}
		return b
	}
	for name, data := range map[string][]byte{
		"publickey":          base("publickey"),
		"OpenSSH host-bound": base("publickey-hostbound-v00@openssh.com", []byte("hostkey")),
	} {
		if u, _, ok := loginUser(data); !ok || u != "root" {
			t.Errorf("%s: %q, %v", name, u, ok)
		}
	}
	for name, data := range map[string][]byte{
		"password":    base("password"),
		"not a login": []byte("hello"),
	} {
		if _, _, ok := loginUser(data); ok {
			t.Errorf("%s read as a login", name)
		}
	}
}

// The sign log hears about every request: signed or not, asked or not.
func TestSignLog(t *testing.T) {
	key := newKey(t)
	a, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := newCert(t, key, time.Hour)
	if err := a.SetCertificate(cert); err != nil {
		t.Fatal(err)
	}
	server := hostKey(t)
	var events []SignEvent
	a.SetSignLog(func(ev SignEvent) { events = append(events, ev) })
	answer := true
	a.SetConfirm(ConfirmNone, func(SignRequest) Answer { return answerOf(answer) })

	c := connClient(t, a)
	if err := bind(t, c, server, false, nil); err != nil {
		t.Fatal(err)
	}
	last := func() SignEvent {
		t.Helper()
		if len(events) == 0 {
			t.Fatal("nothing logged")
		}
		return events[len(events)-1]
	}

	// Signed without asking.
	if _, err := c.Sign(cert, loginData("root", cert)); err != nil {
		t.Fatal(err)
	}
	ev := last()
	if ev.Err != nil || ev.Asked || ev.Request.User != "root" || !ev.Request.Login ||
		ev.Request.Host == nil || !bytes.Equal(ev.Request.Host.Marshal(), server.PublicKey().Marshal()) {
		t.Errorf("signed without asking: %+v", ev)
	}

	// Asked, and approved.
	a.SetConfirm(ConfirmAll, func(SignRequest) Answer { return answerOf(answer) })
	if _, err := c.Sign(cert, loginData("alice", cert)); err != nil {
		t.Fatal(err)
	}
	if ev := last(); ev.Err != nil || !ev.Asked || ev.Answer != Approved || ev.Request.User != "alice" {
		t.Errorf("approved: %+v", ev)
	}

	// Asked, and refused.
	answer = false
	if _, err := c.Sign(cert, loginData("bob", cert)); err == nil {
		t.Fatal("signed a rejected request")
	}
	if ev := last(); !errors.Is(ev.Err, ErrDenied) || !ev.Asked || ev.Answer != Denied || ev.Request.User != "bob" {
		t.Errorf("rejected: %+v", ev)
	}

	// Rejected by policy, without asking.
	a.SetConfirm(ConfirmAll, nil)
	if _, err := c.Sign(cert, loginData("carol", cert)); err == nil {
		t.Fatal("signed with no way to ask")
	}
	if ev := last(); ev.Asked || ev.Refused == "" || ev.Err == nil {
		t.Errorf("no way to ask: %+v", ev)
	}
	if len(events) != 4 {
		t.Errorf("%d events for 4 requests", len(events))
	}
}

// answerOf answers yes or no, as a test's user would.
func answerOf(yes bool) Answer {
	if yes {
		return Approved
	}
	return Denied
}
