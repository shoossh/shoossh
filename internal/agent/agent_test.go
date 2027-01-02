package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/shoossh/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newCert(t *testing.T, key *ecdsa.PrivateKey, validFor time.Duration) *ssh.Certificate {
	t.Helper()
	c, err := sshcert.New(key, sshcert.Options{
		AccessToken: "tok", KeyID: "user@example.com",
		ValidBefore: time.Now().Add(validFor),
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// newPAMCert is a certificate carrying a token for the PAM scope.
func newPAMCert(t *testing.T, key *ecdsa.PrivateKey, privileged bool) *ssh.Certificate {
	t.Helper()
	c, err := sshcert.New(key, sshcert.Options{
		AccessToken: "pam-tok", KeyID: "user@example.com",
		ValidBefore: time.Now().Add(2 * time.Hour), Privileged: privileged,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// client connects an ssh-agent protocol client to a, as ssh does.
func client(t *testing.T, a *Agent) sshagent.ExtendedAgent {
	t.Helper()
	c1, c2 := net.Pipe()
	t.Cleanup(func() { c1.Close(); c2.Close() })
	go func() { _ = sshagent.ServeAgent(a, c2) }()
	return sshagent.NewClient(c1)
}

// controlClient connects to a's control socket view.
func controlClient(t *testing.T, a *Agent) sshagent.ExtendedAgent {
	t.Helper()
	c1, c2 := net.Pipe()
	t.Cleanup(func() { c1.Close(); c2.Close() })
	go func() { _ = sshagent.ServeAgent(a.Control(), c2) }()
	return sshagent.NewClient(c1)
}

func TestOffersAndSignsWithCertificate(t *testing.T) {
	key := newKey(t)
	a, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	c := client(t, a)

	if keys, _ := c.List(); len(keys) != 0 {
		t.Fatalf("before a certificate is set, List = %d keys, want 0", len(keys))
	}

	cert := newCert(t, key, time.Hour)
	if err := a.SetCertificate(cert); err != nil {
		t.Fatal(err)
	}
	keys, err := c.List()
	if err != nil || len(keys) != 1 || keys[0].Format != cert.Type() {
		t.Fatalf("List = %v, %v", keys, err)
	}

	data := []byte("session id and userauth request")
	sig, err := c.Sign(cert, data)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := cert.Key.Verify(data, sig); err != nil {
		t.Errorf("signature doesn't verify with the certificate key: %v", err)
	}
}

func TestExpiredCertificateIsWithdrawn(t *testing.T) {
	key := newKey(t)
	a, _ := New(key)
	cert := newCert(t, key, time.Hour)
	_ = a.SetCertificate(cert)

	a.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	c := client(t, a)
	if keys, _ := c.List(); len(keys) != 0 {
		t.Errorf("expired certificate still offered")
	}
	if _, err := c.Sign(cert, []byte("x")); err == nil {
		t.Error("signed for an expired certificate")
	}
}

func TestKeepsShooshKey(t *testing.T) {
	key := newKey(t)
	a, _ := New(key)
	_ = a.SetCertificate(newCert(t, key, time.Hour))
	c := client(t, a)

	other := newKey(t)
	otherPub, _ := ssh.NewPublicKey(&other.PublicKey)
	if _, err := c.Sign(otherPub, []byte("x")); err == nil {
		t.Error("signed for a key the agent doesn't hold")
	}
	if err := c.Remove(a.Certificate()); err == nil {
		t.Error("removing the shoossh certificate should be rejected")
	}
	if err := c.RemoveAll(); err != nil {
		t.Errorf("RemoveAll: %v", err)
	}
	if keys, _ := c.List(); len(keys) != 1 {
		t.Error("the certificate should survive ssh-add -d and -D")
	}

	if err := a.SetCertificate(newCert(t, other, time.Hour)); err == nil {
		t.Error("accepted a certificate for a different key")
	}
}

// Extensions registered by shoossh are answered on the control socket
// only: never on the socket ssh uses and forwards to servers. Others are
// reported as unsupported.
func TestExtensions(t *testing.T) {
	a, err := New(newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	a.HandleExtension("echo@shoossh.org", func(c []byte) ([]byte, error) { return append([]byte("got:"), c...), nil })
	a.HandleExtension("fail@shoossh.org", func([]byte) ([]byte, error) { return nil, errors.New("no") })
	for name, other := range map[string]sshagent.ExtendedAgent{"agent": client(t, a), "connection": connClient(t, a)} {
		if _, err := other.Extension("echo@shoossh.org", []byte("hi")); !errors.Is(err, sshagent.ErrExtensionUnsupported) {
			t.Errorf("%s: a control extension answered off the control socket: %v", name, err)
		}
	}
	c := controlClient(t, a)
	reply, err := c.Extension("echo@shoossh.org", []byte("hi"))
	if err != nil || string(reply) != "\x06got:hi" {
		t.Errorf("echo: %q, %v", reply, err)
	}
	if _, err := c.Extension("fail@shoossh.org", nil); err == nil {
		t.Error("a failing extension reported success")
	}
	if _, err := c.Extension("other@example.com", nil); !errors.Is(err, sshagent.ErrExtensionUnsupported) {
		t.Errorf("unknown extension: %v", err)
	}
}
