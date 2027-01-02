package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func init() { unlockDelay = 0 }

// loginFor is what ssh asks an agent to sign for a publickey login with
// key.
func loginFor(user string, key ssh.PublicKey) []byte {
	return ssh.Marshal(struct {
		SessionID []byte
		Type      byte
		User      string
		Service   string
		Method    string
		HasSig    bool
		Algo      string
		PubKey    []byte
	}{[]byte("session"), 50, user, "ssh-connection", "publickey", true, key.Type(), key.Marshal()})
}

func newEd25519(t *testing.T) (ed25519.PrivateKey, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, _ := ssh.NewPublicKey(pub)
	return priv, sp
}

// shooshAgent returns an agent with a current shoossh certificate.
func shooshAgent(t *testing.T) *Agent {
	t.Helper()
	key := newKey(t)
	a, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetCertificate(newCert(t, key, time.Hour)); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAddedKeys(t *testing.T) {
	a := shooshAgent(t)
	var log []string
	a.WatchKeys(func(s string) { log = append(log, s) })
	c := connClient(t, a)

	edPriv, edPub := newEd25519(t)
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub, _ := ssh.NewPublicKey(&rsaPriv.PublicKey)
	ec := newKey(t)
	ecPub, _ := ssh.NewPublicKey(&ec.PublicKey)

	// ssh-add sends ed25519 keys as a pointer.
	if err := c.Add(sshagent.AddedKey{PrivateKey: &edPriv, Comment: "alice@laptop"}); err != nil {
		t.Fatalf("Add ed25519: %v", err)
	}
	if err := c.Add(sshagent.AddedKey{PrivateKey: rsaPriv, Comment: "rsa"}); err != nil {
		t.Fatalf("Add RSA: %v", err)
	}
	if err := c.Add(sshagent.AddedKey{PrivateKey: ec, Comment: "ecdsa"}); err != nil {
		t.Fatalf("Add ECDSA: %v", err)
	}

	keys, err := c.List()
	if err != nil || len(keys) != 4 {
		t.Fatalf("List = %d keys, %v; want the certificate and 3 added", len(keys), err)
	}
	if !strings.HasPrefix(keys[0].Comment, "shoossh ") {
		t.Errorf("first key is %q; the shoossh certificate must come first", keys[0].Comment)
	}
	if keys[1].Comment != "alice@laptop" || keys[2].Comment != "rsa" || keys[3].Comment != "ecdsa" {
		t.Errorf("added keys not listed in the order added: %v", keys[1:])
	}

	for _, k := range []ssh.PublicKey{edPub, ecPub, rsaPub} {
		data := loginFor("alice", k)
		sig, err := c.Sign(k, data)
		if err != nil {
			t.Fatalf("Sign %s: %v", k.Type(), err)
		}
		if err := k.Verify(data, sig); err != nil {
			t.Errorf("%s signature doesn't verify: %v", k.Type(), err)
		}
	}
	data := loginFor("alice", rsaPub)
	sig, err := c.SignWithFlags(rsaPub, data, sshagent.SignatureFlagRsaSha256)
	if err != nil || sig.Format != ssh.KeyAlgoRSASHA256 {
		t.Fatalf("SignWithFlags rsa-sha2-256 = %v, %v", sig, err)
	}
	if err := rsaPub.Verify(data, sig); err != nil {
		t.Errorf("rsa-sha2-256 signature doesn't verify: %v", err)
	}
	if _, err := c.SignWithFlags(edPub, data, sshagent.SignatureFlagRsaSha256); err == nil {
		t.Error("RSA flags accepted for an ed25519 key")
	}

	// Adding the same key again replaces it, in its place.
	if err := c.Add(sshagent.AddedKey{PrivateKey: edPriv, Comment: "renamed"}); err != nil {
		t.Fatal(err)
	}
	if keys, _ := c.List(); len(keys) != 4 || keys[1].Comment != "renamed" {
		t.Errorf("adding a key again should replace it: %v", keys)
	}

	if err := c.Remove(rsaPub); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := c.Remove(rsaPub); err == nil {
		t.Error("removing a key twice should fail")
	}
	if _, err := c.Sign(rsaPub, data); err == nil {
		t.Error("signed with a removed key")
	}
	if err := c.RemoveAll(); err != nil {
		t.Fatal(err)
	}
	keys, _ = c.List()
	if len(keys) != 1 || !strings.HasPrefix(keys[0].Comment, "shoossh ") {
		t.Errorf("after RemoveAll, List = %v; want only the certificate", keys)
	}
	if len(log) == 0 || !strings.Contains(log[0], "added key alice@laptop (ssh-ed25519 SHA256:") {
		t.Errorf("log = %q", log)
	}
	if last := log[len(log)-1]; last != "removed all 2 added keys" {
		t.Errorf("last log line = %q", last)
	}
}

func TestAddedCertificate(t *testing.T) {
	a := shooshAgent(t)
	c := connClient(t, a)
	caPriv, _ := newEd25519(t)
	ca, _ := ssh.NewSignerFromKey(caPriv)
	priv, pub := newEd25519(t)
	cert := &ssh.Certificate{Key: pub, CertType: ssh.UserCert, KeyId: "alice", ValidPrincipals: []string{"alice"},
		ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	if err := c.Add(sshagent.AddedKey{PrivateKey: priv, Certificate: cert, Comment: "ca-signed"}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	keys, _ := c.List()
	if len(keys) != 2 || keys[1].Format != cert.Type() {
		t.Fatalf("List = %v; want the added certificate", keys)
	}
	data := loginFor("alice", cert)
	sig, err := c.Sign(cert, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Errorf("signature doesn't verify: %v", err)
	}

	_, other := newEd25519(t)
	bad := &ssh.Certificate{Key: other, CertType: ssh.UserCert, ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
	if err := bad.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	if err := c.Add(sshagent.AddedKey{PrivateKey: priv, Certificate: bad}); err == nil {
		t.Error("accepted a certificate for a different key")
	}
}

func TestAddedKeyLifetime(t *testing.T) {
	a := shooshAgent(t)
	c := connClient(t, a)
	priv, pub := newEd25519(t)
	if err := c.Add(sshagent.AddedKey{PrivateKey: priv, LifetimeSecs: 60}); err != nil {
		t.Fatal(err)
	}
	if keys, _ := c.List(); len(keys) != 2 {
		t.Fatalf("List = %d keys, want 2", len(keys))
	}
	a.now = func() time.Time { return time.Now().Add(61 * time.Second) }
	if keys, _ := c.List(); len(keys) != 1 {
		t.Errorf("an expired key is still listed")
	}
	if _, err := c.Sign(pub, []byte("x")); err == nil {
		t.Error("signed with an expired key")
	}
}

func TestAddedKeyRefusals(t *testing.T) {
	a := shooshAgent(t)
	c := connClient(t, a)
	priv, _ := newEd25519(t)
	err := c.Add(sshagent.AddedKey{PrivateKey: priv, ConstraintExtensions: []sshagent.ConstraintExtension{
		{ExtensionName: "restrict-destination-v00@openssh.com"}}})
	if err == nil {
		t.Error("a destination restriction was accepted, though shoossh can't enforce it")
	}
	if keys, _ := c.List(); len(keys) != 1 {
		t.Error("a rejected key was added")
	}
}

func TestAddedKeyConfirm(t *testing.T) {
	a := shooshAgent(t)
	var mu sync.Mutex
	var asked []SignRequest
	answer := false
	a.SetConfirm(ConfirmNone, func(r SignRequest) Answer {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, r)
		return answerOf(answer)
	})
	c := connClient(t, a)
	priv, pub := newEd25519(t)
	if err := c.Add(sshagent.AddedKey{PrivateKey: priv, Comment: "careful", ConfirmBeforeUse: true}); err != nil {
		t.Fatalf("Add with -c: %v", err)
	}
	data := loginFor("bob", pub)
	if _, err := c.Sign(pub, data); err == nil {
		t.Error("signed though the user said no")
	}
	answer = true
	if _, err := c.Sign(pub, data); err != nil {
		t.Errorf("Sign after yes: %v", err)
	}
	if len(asked) != 2 || asked[0].Key == nil || asked[0].Key.Comment != "careful" || !asked[0].Key.Confirm || asked[0].User != "bob" {
		t.Errorf("asked = %+v", asked)
	}
	// Without a connection's pop-up, never sign with it.
	if _, err := a.Sign(pub, data); err == nil {
		t.Error("signed for a -c key without asking")
	}

	// confirm_logins covers added keys too: here, forwarded requests.
	a.SetConfirm(ConfirmForwarded, func(r SignRequest) Answer { return Denied })
	priv2, pub2 := newEd25519(t)
	_ = c.Add(sshagent.AddedKey{PrivateKey: priv2})
	if _, err := c.Sign(pub2, loginFor("bob", pub2)); err != nil {
		t.Errorf("a local request was rejected: %v", err)
	}
	fwd := connClient(t, a)
	if err := bind(t, fwd, hostKey(t), true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := fwd.Sign(pub2, loginFor("bob", pub2)); err == nil {
		t.Error("a forwarded request was signed without asking")
	}
}

func TestLock(t *testing.T) {
	a := shooshAgent(t)
	a.HandleExtension("token@shoossh.org", func([]byte) ([]byte, error) { return nil, nil })
	a.HandleExtension("out@shoossh.org", func([]byte) ([]byte, error) { return nil, nil })
	a.AllowWhenLocked("out@shoossh.org")
	c := connClient(t, a)
	priv, pub := newEd25519(t)
	_ = c.Add(sshagent.AddedKey{PrivateKey: priv})
	cert := a.Certificate()

	if err := c.Lock([]byte("pass")); err != nil {
		t.Fatal(err)
	}
	if keys, _ := c.List(); len(keys) != 0 {
		t.Errorf("a locked agent lists %d keys", len(keys))
	}
	for _, k := range []ssh.PublicKey{pub, cert} {
		if _, err := c.Sign(k, loginFor("alice", k)); err == nil {
			t.Errorf("a locked agent signed for %s", k.Type())
		}
	}
	if err := c.Add(sshagent.AddedKey{PrivateKey: newKey(t)}); err == nil {
		t.Error("a locked agent added a key")
	}
	if err := c.RemoveAll(); err == nil {
		t.Error("a locked agent removed keys")
	}
	ctl := controlClient(t, a)
	if _, err := ctl.Extension("token@shoossh.org", nil); err == nil {
		t.Error("a locked agent answered its own extension")
	}
	if _, err := ctl.Extension("out@shoossh.org", nil); err != nil {
		t.Errorf("signing out should work while locked: %v", err)
	}
	if err := c.Unlock([]byte("wrong")); err == nil {
		t.Error("unlocked with the wrong passphrase")
	}
	if err := c.Unlock([]byte("pass")); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if keys, _ := c.List(); len(keys) != 2 {
		t.Errorf("after unlocking, List = %d keys, want 2", len(keys))
	}
}
