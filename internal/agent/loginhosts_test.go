package agent

import (
	"crypto/rand"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// bindSession sends session-bind for sessionID, as ssh does when it
// connects to hostKey.
func bindSession(t *testing.T, c sshagent.ExtendedAgent, hostKey ssh.Signer, sessionID []byte, forwarding bool) {
	t.Helper()
	sig, err := hostKey.Sign(rand.Reader, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Extension(sessionBindExt, ssh.Marshal(struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}{hostKey.PublicKey().Marshal(), sessionID, ssh.Marshal(sig), forwarding})); err != nil {
		t.Fatal(err)
	}
}

func newSessionID() []byte {
	id := make([]byte, 32)
	rand.Read(id)
	return id
}

// hostboundLogin is what OpenSSH 8.9 and later ask an agent to sign: a
// publickey-hostbound-v00 login request, naming the server's host key.
func hostboundLogin(sessionID []byte, user string, cert *ssh.Certificate, host ssh.PublicKey) []byte {
	return ssh.Marshal(struct {
		SessionID []byte
		Type      byte
		User      string
		Service   string
		Method    string
		HasSig    bool
		Algo      string
		PubKey    []byte
		HostKey   []byte
	}{sessionID, 50, user, "ssh-connection", "publickey-hostbound-v00@openssh.com", true, cert.Type(), cert.Marshal(), host.Marshal()})
}

// SSH logins can be allowed on their server for a while, but only when
// session binding proves the server, and only along the same path.
func TestLoginHostAllowance(t *testing.T) {
	key := newKey(t)
	a, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := newCert(t, key, 10*time.Hour)
	if err := a.SetCertificate(cert); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a.now = func() time.Time { return now }
	var asked []SignRequest
	answer := Approved
	a.SetConfirm(ConfirmAll, func(r SignRequest) Answer { asked = append(asked, r); return answer })
	var binds []BindEvent
	a.SetBindLog(func(ev BindEvent) { binds = append(binds, ev) })

	web1, web2, jump := hostKey(t), hostKey(t), hostKey(t)
	// direct logs in to server as ssh does, straight from this computer.
	direct := func(server ssh.Signer) error {
		c := connClient(t, a)
		sid := newSessionID()
		bindSession(t, c, server, sid, false)
		_, err := c.Sign(cert, hostboundLogin(sid, "alice", cert, server.PublicKey()))
		return err
	}
	// viaJump logs in to server from jump, with the agent forwarded there.
	viaJump := func(server ssh.Signer) error {
		c := connClient(t, a)
		bindSession(t, c, jump, newSessionID(), true)
		sid := newSessionID()
		bindSession(t, c, server, sid, false)
		_, err := c.Sign(cert, hostboundLogin(sid, "alice", cert, server.PublicKey()))
		return err
	}

	// Asked, with the timed choices; allowed for 8 hours.
	answer = ApprovedForHostLong
	if err := direct(web1); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || !asked[0].LoginHostVerified || !asked[0].CanAllowForHost || asked[0].CanAlwaysForHost {
		t.Fatalf("asked %+v", asked)
	}
	grants := a.HostGrants()
	if len(grants) != 1 || grants[0].PAM || !grants[0].Until.Equal(now.Add(HostAllowanceLong)) ||
		grants[0].ID != "ssh "+ssh.FingerprintSHA256(web1.PublicKey()) {
		t.Fatalf("grants %+v", grants)
	}
	if len(binds) != 1 || binds[0].Forwarding || binds[0].Hop != 1 || binds[0].Err != nil {
		t.Errorf("bind log %+v", binds)
	}

	// Another session to web1: signed without asking.
	asked, answer = nil, Denied
	if err := direct(web1); err != nil || len(asked) != 0 {
		t.Fatalf("web1 again: %v, asked %d", err, len(asked))
	}
	// Not web2, nor web1 through jump: that's another path.
	if err := direct(web2); err == nil || len(asked) != 1 {
		t.Errorf("web2: %v, asked %d", err, len(asked))
	}
	asked = nil
	if err := viaJump(web1); err == nil || len(asked) != 1 || !asked[0].CanAllowForHost {
		t.Errorf("web1 via jump: %v, asked %+v", err, asked)
	}

	// Allowed through jump for an hour: only through jump.
	asked, answer = nil, ApprovedForHost
	if err := viaJump(web2); err != nil {
		t.Fatal(err)
	}
	asked, answer = nil, Denied
	if err := viaJump(web2); err != nil || len(asked) != 0 {
		t.Errorf("web2 via jump again: %v, asked %d", err, len(asked))
	}
	if err := direct(web2); err == nil {
		t.Error("allowed through jump, yet allowed straight")
	}

	// A login whose session isn't the bound one proves nothing, so the
	// allowance doesn't apply and isn't offered.
	asked = nil
	c := connClient(t, a)
	bindSession(t, c, web1, newSessionID(), false)
	if _, err := c.Sign(cert, hostboundLogin(newSessionID(), "alice", cert, web1.PublicKey())); err == nil {
		t.Error("another session signed without asking")
	}
	if len(asked) != 1 || asked[0].LoginHostVerified || asked[0].CanAllowForHost {
		t.Errorf("session mismatch: %+v", asked)
	}
	// Nor does one naming another host key than the bound one.
	asked = nil
	c = connClient(t, a)
	sid := newSessionID()
	bindSession(t, c, web1, sid, false)
	if _, err := c.Sign(cert, hostboundLogin(sid, "alice", cert, web2.PublicKey())); err == nil || len(asked) != 1 || asked[0].CanAllowForHost {
		t.Errorf("host key mismatch: %v, %+v", err, asked)
	}
	// Nor a client that doesn't bind, such as PuTTY.
	asked = nil
	if _, err := connClient(t, a).Sign(cert, loginData("alice", cert)); err == nil || len(asked) != 1 || asked[0].CanAllowForHost {
		t.Errorf("unbound: %v, %+v", err, asked)
	}

	// Forgotten: asked again.
	if !a.ForgetHost("ssh " + ssh.FingerprintSHA256(web1.PublicKey())) {
		t.Fatal("ForgetHost found nothing")
	}
	asked = nil
	if err := direct(web1); err == nil || len(asked) != 1 {
		t.Errorf("after forgetting: %v, asked %d", err, len(asked))
	}

	// The hour is up through jump; and the list drops it.
	now = now.Add(HostAllowance + time.Minute)
	asked = nil
	if err := viaJump(web2); err == nil || len(asked) != 1 {
		t.Errorf("after an hour: %v, asked %d", err, len(asked))
	}
	if g := a.HostGrants(); len(g) != 0 {
		t.Errorf("expired grants listed: %+v", g)
	}
}

// A session-bind whose signature doesn't verify is rejected, and logged.
func TestBindLogRefused(t *testing.T) {
	a, err := New(newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	var binds []BindEvent
	a.SetBindLog(func(ev BindEvent) { binds = append(binds, ev) })
	c := connClient(t, a)
	if err := bind(t, c, hostKey(t), false, hostKey(t)); err == nil {
		t.Fatal("forged bind accepted")
	}
	if len(binds) != 1 || binds[0].Err == nil || binds[0].HostKey == nil {
		t.Errorf("bind log %+v", binds)
	}
}
