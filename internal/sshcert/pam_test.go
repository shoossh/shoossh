package sshcert

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestPAMChallenge(t *testing.T) {
	c := PAMChallenge{Host: "web1", Service: "sudo-i", User: "alice", Privileged: true, Nonce: make([]byte, 32)}
	got, ok := ParsePAMChallenge(c.Marshal())
	if !ok || got.Host != "web1" || got.Service != "sudo-i" || got.User != "alice" || !got.Privileged || len(got.Nonce) != 32 {
		t.Errorf("round trip: %+v, %v", got, ok)
	}
	for name, bad := range map[string]PAMChallenge{
		"short nonce":      {Host: "web1", Service: "sudo", User: "alice", Nonce: make([]byte, 8)},
		"control in host":  {Host: "web1\nAllow", Service: "sudo", User: "alice", Nonce: make([]byte, 32)},
		"space in user":    {Host: "web1", Service: "sudo", User: "alice bob", Nonce: make([]byte, 32)},
		"space in service": {Host: "web1", Service: "sudo now", User: "alice", Nonce: make([]byte, 32)},
		"empty host":       {Service: "sudo", User: "alice", Nonce: make([]byte, 32)},
		"empty service":    {Host: "web1", User: "alice", Nonce: make([]byte, 32)},
	} {
		if _, ok := ParsePAMChallenge(bad.Marshal()); ok {
			t.Errorf("%s accepted", name)
		}
	}
	if _, ok := ParsePAMChallenge([]byte("not a challenge")); ok {
		t.Error("other data accepted")
	}
}

func hostSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPAMChallengeHostSigned(t *testing.T) {
	host, other := hostSigner(t), hostSigner(t)
	c := PAMChallenge{Host: "web1", Service: "sudo", User: "alice", Privileged: true, Nonce: make([]byte, 32)}
	data, err := c.SignedBy(host, other.PublicKey(), host.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	got, ok := ParsePAMChallenge(data)
	if !ok || len(got.HostKeys) != 2 || !bytes.Equal(got.HostKeys[0].Marshal(), host.PublicKey().Marshal()) ||
		!bytes.Equal(got.HostKeys[1].Marshal(), other.PublicKey().Marshal()) || !got.Privileged {
		t.Fatalf("signed: %+v, %v", got, ok)
	}
	// Any change breaks the host's signature.
	for i := range data {
		bad := bytes.Clone(data)
		bad[i] ^= 1
		if g, ok := ParsePAMChallenge(bad); ok && len(g.HostKeys) > 0 {
			t.Fatalf("byte %d changed, still accepted as signed", i)
		}
	}
	// Keys with no signature, or a signature by another key, are rejected.
	unsigned := append(c.body([]ssh.PublicKey{host.PublicKey()}), ssh.Marshal(struct{ S []byte }{nil})...)
	if _, ok := ParsePAMChallenge(unsigned); ok {
		t.Error("host keys without a signature accepted")
	}
	forged, _ := c.SignedBy(other)
	var w pamChallengeWire
	_ = ssh.Unmarshal(forged, &w)
	w.HostKeys = ssh.Marshal(struct{ B []byte }{host.PublicKey().Marshal()})
	if _, ok := ParsePAMChallenge(ssh.Marshal(w)); ok {
		t.Error("signature by a key not listed first accepted")
	}
	// Unsigned challenges name no host key.
	if got, ok := ParsePAMChallenge(c.Marshal()); !ok || got.HostKeys != nil {
		t.Errorf("unsigned: %+v, %v", got, ok)
	}
}
