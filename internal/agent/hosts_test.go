package agent

import (
	"errors"
	"testing"
	"time"

	"github.com/shoossh/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
)

type memHosts map[string]string

func (m memHosts) Has(fp string) bool { _, ok := m[fp]; return ok }
func (m memHosts) Add(fp, name string) error {
	m[fp] = name
	return nil
}

func pamData(t *testing.T, host ssh.Signer, service string, privileged bool) []byte {
	t.Helper()
	c := sshcert.PAMChallenge{Host: "web1", Service: service, User: "alice", Privileged: privileged, Nonce: make([]byte, 32)}
	if host == nil {
		return c.Marshal()
	}
	data, err := c.SignedBy(host)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestHostAllowance(t *testing.T) {
	key := newKey(t)
	a, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetCertificate(newCert(t, key, 2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	cert := newPAMCert(t, key, false)
	if err := a.SetPAMCertificates(cert, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a.now = func() time.Time { return now }
	always := memHosts{}
	a.SetAlwaysHosts(always)
	var asked []SignRequest
	answer := Approved
	a.SetConfirm(ConfirmAll, func(r SignRequest) Answer { asked = append(asked, r); return answer })
	a.SetPrivileged(PrivilegedAskWhenOff, func() bool { return false })

	web1, web2 := hostKey(t), hostKey(t)
	// forwarded connects as ssh -A does, from server.
	forwarded := func(server ssh.Signer) func([]byte) error {
		c := connClient(t, a)
		if err := bind(t, c, server, true, nil); err != nil {
			t.Fatal(err)
		}
		return func(data []byte) error { _, err := c.Sign(cert, data); return err }
	}

	// Straight from the host it names: verified, with both choices.
	sign := forwarded(web1)
	if err := sign(pamData(t, web1, "vlock", false)); err != nil || len(asked) != 1 {
		t.Fatalf("first: %v, asked %d", err, len(asked))
	}
	r := asked[0]
	if !r.PAMHostVerified || r.PAMHostMismatch || !r.CanAllowForHost || !r.CanAlwaysForHost ||
		ssh.FingerprintSHA256(r.PAMHostKey) != ssh.FingerprintSHA256(web1.PublicKey()) {
		t.Fatalf("verified host: %+v", r)
	}

	// Allowed for a while: not asked again, until it runs out.
	answer, asked = ApprovedForHost, nil
	if err := sign(pamData(t, web1, "vlock", false)); err != nil || len(asked) != 1 {
		t.Fatalf("allow for a while: %v", err)
	}
	if err := sign(pamData(t, web1, "vlock", false)); err != nil || len(asked) != 1 {
		t.Errorf("allowed host asked again: %v, asked %d", err, len(asked))
	}
	// A non-privileged grant doesn't cover a privileged request.
	if err := sign(pamData(t, web1, "sudo", true)); err != nil || len(asked) != 2 {
		t.Errorf("privileged request under an ordinary grant: %v, asked %d", err, len(asked))
	}
	if r := asked[1]; !r.CanAllowForHost || r.CanAlwaysForHost {
		t.Errorf("privileged: always offered: %+v", r)
	}
	// ApprovedForHost answered that one: privileged requests now pass too.
	if err := sign(pamData(t, web1, "sudo", true)); err != nil || len(asked) != 2 {
		t.Errorf("privileged grant: %v, asked %d", err, len(asked))
	}
	now = now.Add(HostAllowance + time.Minute)
	if err := sign(pamData(t, web1, "sudo", true)); err != nil || len(asked) != 3 {
		t.Errorf("after it ran out: %v, asked %d", err, len(asked))
	}

	// Always: kept by fingerprint; only for requests that raise nothing.
	a.ForgetHosts()
	answer, asked = ApprovedAlwaysForHost, nil
	if err := sign(pamData(t, web1, "vlock", false)); err != nil || !always.Has(ssh.FingerprintSHA256(web1.PublicKey())) {
		t.Fatalf("always: %v, %v", err, always)
	}
	answer = Denied
	if err := sign(pamData(t, web1, "vlock", false)); err != nil || len(asked) != 1 {
		t.Errorf("always allowed host asked again: %v, asked %d", err, len(asked))
	}
	if err := sign(pamData(t, web1, "sudo", true)); err == nil || len(asked) != 2 {
		t.Errorf("always covered a privileged request: %v, asked %d", err, len(asked))
	}
	// An always answer to a privileged request isn't kept.
	delete(always, ssh.FingerprintSHA256(web1.PublicKey()))
	answer = ApprovedAlwaysForHost
	if err := sign(pamData(t, web1, "sudo", true)); err != nil || len(always) != 0 {
		t.Errorf("always kept for a privileged request: %v, %v", err, always)
	}

	// Through another server than the one it names: a relay, or a second
	// hop. Asked, and never remembered.
	a.ForgetHosts()
	answer, asked = ApprovedForHost, nil
	relay := forwarded(web2)
	for range 2 {
		if err := relay(pamData(t, web1, "vlock", false)); err != nil {
			t.Fatal(err)
		}
	}
	if len(asked) != 2 || !asked[0].PAMHostMismatch || asked[0].PAMHostVerified || asked[0].CanAllowForHost {
		t.Errorf("relayed: asked %d, %+v", len(asked), asked)
	}

	// Not signed by the host, or not bound at all and not this computer:
	// asked, never remembered.
	asked = nil
	if err := sign(pamData(t, nil, "vlock", false)); err != nil || asked[0].PAMHostVerified || asked[0].CanAllowForHost {
		t.Errorf("unsigned: %v, %+v", err, asked)
	}
	a.localHostKeys = func() []ssh.PublicKey { return []ssh.PublicKey{web2.PublicKey()} }
	unbound := connClient(t, a)
	asked = nil
	if _, err := unbound.Sign(cert, pamData(t, web1, "vlock", false)); err != nil || asked[0].PAMHostVerified {
		t.Errorf("unbound, another host: %v, %+v", err, asked)
	}
	// Unbound, from this computer: verified.
	asked = nil
	for range 2 {
		if _, err := unbound.Sign(cert, pamData(t, web2, "vlock", false)); err != nil {
			t.Fatal(err)
		}
	}
	if len(asked) != 1 || !asked[0].PAMHostVerified {
		t.Errorf("this computer: asked %d, %+v", len(asked), asked)
	}

	// A setting to ask about every privileged request offers no allowing.
	a.SetPrivileged(PrivilegedAsk, func() bool { return false })
	asked = nil
	answer = Denied
	if err := sign(pamData(t, web1, "sudo", true)); !errors.Is(err, ErrDenied) && err == nil {
		t.Error("signed though denied")
	}
	if len(asked) != 1 || asked[0].CanAllowForHost {
		t.Errorf("ask every time: %+v", asked)
	}
}
