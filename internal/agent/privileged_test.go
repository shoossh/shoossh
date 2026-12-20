package agent

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/shoossh/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
)

func TestPrivilegedRequests(t *testing.T) {
	key := newKey(t)
	a, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := newCert(t, key, time.Hour)
	priv, err := sshcert.New(key, sshcert.Options{AccessToken: "tok", KeyID: "user@example.com",
		ValidBefore: time.Now().Add(time.Hour), Privileged: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetCertificate(cert); err != nil {
		t.Fatal(err)
	}
	if err := a.SetPrivilegedCertificate(priv); err != nil {
		t.Fatal(err)
	}
	var asked []SignRequest
	answer := true
	on := false
	a.SetConfirm(ConfirmNone, func(r SignRequest) Answer { asked = append(asked, r); return answerOf(answer) })
	a.SetPrivileged(PrivilegedAskWhenOff, func() bool { return on })

	// The ordinary certificate is offered first.
	c := connClient(t, a)
	keys, err := c.List()
	if err != nil || len(keys) != 2 || !bytes.Equal(keys[0].Blob, cert.Marshal()) || !bytes.Equal(keys[1].Blob, priv.Marshal()) {
		t.Fatalf("list: %d keys, %v", len(keys), err)
	}

	sign := func(with *ssh.Certificate, data []byte) error {
		_, err := connClient(t, a).Sign(with, data)
		return err
	}
	// Ordinary logins follow confirm_logins: none here.
	if err := sign(cert, loginData("alice", cert)); err != nil || len(asked) != 0 {
		t.Fatalf("ordinary login: %v, asked %d", err, len(asked))
	}
	// A login the host accepted only with the privileged certificate:
	// asked while switched off.
	if err := sign(priv, loginData("root", priv)); err != nil || len(asked) != 1 || !asked[0].Privileged || asked[0].On || asked[0].User != "root" {
		t.Fatalf("switched off: %v, asked %+v", err, asked)
	}
	answer = false
	if err := sign(priv, loginData("root", priv)); !errors.Is(err, ErrDenied) && err == nil {
		t.Errorf("refused at the pop-up but signed")
	}
	// Signing with the bare key still counts, by the certificate in the
	// data.
	asked = nil
	if err := sign(cert, loginData("root", priv)); err == nil || len(asked) != 1 {
		t.Errorf("bare key for a privileged login: %v, asked %d", err, len(asked))
	}
	// A privileged PAM challenge is privileged whichever key it's for.
	asked = nil
	sudo := sshcert.PAMChallenge{Host: "web1", Service: "sudo", User: "alice", Privileged: true, Nonce: make([]byte, 32)}.Marshal()
	if err := sign(cert, sudo); err == nil || len(asked) != 1 || !asked[0].PAM || asked[0].PAMService != "sudo" || !asked[0].Privileged {
		t.Errorf("sudo: %v, asked %+v", err, asked)
	}
	// One that isn't follows confirm_logins: none here.
	asked = nil
	lock := sshcert.PAMChallenge{Host: "web1", Service: "vlock", User: "alice", Nonce: make([]byte, 32)}.Marshal()
	if err := sign(cert, lock); err != nil || len(asked) != 0 {
		t.Errorf("ordinary PAM: %v, asked %d", err, len(asked))
	}

	// Switched on: no pop-up.
	on, asked, answer = true, nil, false
	if err := sign(priv, loginData("root", priv)); err != nil || len(asked) != 0 {
		t.Errorf("switched on: %v, asked %d", err, len(asked))
	}
	// Always ask: a pop-up even when switched on.
	a.SetPrivileged(PrivilegedAsk, func() bool { return on })
	answer = true
	if err := sign(priv, loginData("root", priv)); err != nil || len(asked) != 1 || !asked[0].On {
		t.Errorf("always ask: %v, asked %+v", err, asked)
	}
	// Deny: not offered, and refused without asking.
	a.SetPrivileged(PrivilegedDeny, func() bool { return on })
	asked = nil
	if keys, _ := connClient(t, a).List(); len(keys) != 1 {
		t.Errorf("deny: %d keys offered", len(keys))
	}
	if err := sign(cert, sudo); err == nil || len(asked) != 0 {
		t.Errorf("deny: %v, asked %d", err, len(asked))
	}
	if err := sign(cert, loginData("alice", cert)); err != nil {
		t.Errorf("deny stopped an ordinary login: %v", err)
	}

	// Signing out removes both.
	a.ClearCertificate()
	if keys, _ := connClient(t, a).List(); len(keys) != 0 {
		t.Errorf("after sign-out: %d keys", len(keys))
	}
}

func TestParsePrivilegedMode(t *testing.T) {
	for in, want := range map[string]PrivilegedMode{"": PrivilegedAskWhenOff, "ASK": PrivilegedAsk, "deny": PrivilegedDeny, "ask-when-off": PrivilegedAskWhenOff} {
		if got, err := ParsePrivilegedMode(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	if _, err := ParsePrivilegedMode("sometimes"); err == nil {
		t.Error("accepted sometimes")
	}
}
