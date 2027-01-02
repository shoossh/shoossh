//go:build linux

package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shoossh/shoossh/internal/sshcert"
	"github.com/shoossh/shoossh/internal/verify"
	"golang.org/x/crypto/ssh"
)

func TestEnvValue(t *testing.T) {
	env := []byte("HOME=/home/a\x00SSH_AUTH_SOCK=/tmp/ssh-x/agent.1\x00X=a=b\x00")
	if got := envValue(env, "SSH_AUTH_SOCK"); got != "/tmp/ssh-x/agent.1" {
		t.Errorf("got %q", got)
	}
	if got := envValue(env, "SSH_AUTH"); got != "" {
		t.Errorf("prefix matched: %q", got)
	}
	if got := envValue(env, "X"); got != "a=b" {
		t.Errorf("got %q", got)
	}
}

func TestRealUID(t *testing.T) {
	if uid, ok := realUID([]byte("Name:\tsudo\nUid:\t1001\t0\t0\t0\nGid:\t1001\n")); !ok || uid != 1001 {
		t.Errorf("got %d %v", uid, ok)
	}
}

// Only a program the PAM user started is asked.
func TestCallerAgentSocketChecksTheUser(t *testing.T) {
	if _, err := callerAgentSocket(os.Getpid(), os.Getuid()+1); err == nil {
		t.Error("accepted a program another user started")
	}
	t.Setenv("SSH_AUTH_SOCK", "")
	if _, err := callerAgentSocket(os.Getpid(), os.Getuid()); err != nil {
		t.Errorf("rejected a program the user started: %v", err)
	}
}

func TestPAMReason(t *testing.T) {
	for err, want := range map[error]string{
		fmt.Errorf("%w: …", verify.ErrPrivilegedCertificate):         "shoossh didn't offer a privileged certificate: you need the access.privileged role, and privileged requests not rejected in its Settings",
		errors.New("sudo needs the access.privileged role, which …"): "sudo without a password needs the access.privileged role",
		errors.New("no grant lets x log in as y"):                    "",
	} {
		if got := pamReason("sudo", err); got != want {
			t.Errorf("%q: %q", err, got)
		}
	}
}

func TestPAMAuthRefusesOutsidePAM(t *testing.T) {
	t.Setenv("PAM_TYPE", "")
	if _, err := pamAuth(t.Context(), "/nonexistent"); err == nil {
		t.Error("ran outside PAM")
	}
	t.Setenv("PAM_TYPE", "auth")
	t.Setenv("PAM_SERVICE", "")
	t.Setenv("PAM_USER", os.Getenv("USER"))
	if _, err := pamAuth(t.Context(), "/nonexistent"); err == nil || !strings.Contains(err.Error(), "PAM_SERVICE") {
		t.Errorf("ran without a service: %v", err)
	}
	t.Setenv("PAM_SERVICE", "sudo")
	if os.Geteuid() != 0 {
		if _, err := pamAuth(t.Context(), "/nonexistent"); err == nil {
			t.Error("ran without root")
		}
	}
}

func writeHostKey(t *testing.T, path string, key crypto.PrivateKey) ssh.PublicKey {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	s, _ := ssh.NewSignerFromKey(key)
	return s.PublicKey()
}

func TestHostChallenges(t *testing.T) {
	dir := t.TempDir()
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ed := writeHostKey(t, filepath.Join(dir, "ssh_host_ed25519_key"), edKey)
	ec := writeHostKey(t, filepath.Join(dir, "ssh_host_ecdsa_key"), ecKey)

	next, err := hostChallenges(dir, "web1", "sudo", "alice")
	if err != nil {
		t.Fatal(err)
	}
	var nonces [][]byte
	for _, privileged := range []bool{true, true, false} {
		data, err := next(privileged)
		if err != nil {
			t.Fatal(err)
		}
		c, ok := sshcert.ParsePAMChallenge(data)
		if !ok || c.Privileged != privileged || c.Service != "sudo" || c.User != "alice" || len(c.HostKeys) != 2 ||
			!bytes.Equal(c.HostKeys[0].Marshal(), ed.Marshal()) || !bytes.Equal(c.HostKeys[1].Marshal(), ec.Marshal()) {
			t.Fatalf("challenge: %+v, %v", c, ok)
		}
		for _, n := range nonces {
			if bytes.Equal(n, c.Nonce) {
				t.Fatal("a nonce was used twice")
			}
		}
		nonces = append(nonces, c.Nonce)
	}
	if _, err := next(true); err == nil {
		t.Error("more challenges than made")
	}

	// No host key: challenges name none.
	next, _ = hostChallenges(t.TempDir(), "web1", "sudo", "alice")
	data, _ := next(false)
	if c, ok := sshcert.ParsePAMChallenge(data); !ok || c.HostKeys != nil {
		t.Errorf("without a host key: %+v, %v", c, ok)
	}
}
