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
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shoossh/shoossh/internal/sshcert"
	"github.com/shoossh/shoossh/internal/verify"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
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
func TestCallerEnvironChecksTheUser(t *testing.T) {
	if _, err := callerEnviron(os.Getpid(), os.Getuid()+1); err == nil {
		t.Error("accepted a program another user started")
	}
	if _, err := callerEnviron(os.Getpid(), os.Getuid()); err != nil {
		t.Errorf("rejected a program the user started: %v", err)
	}
}

func TestAgentSockets(t *testing.T) {
	const own = "/home/a/.config/shoossh/agent.sock"
	for _, c := range []struct{ env, want string }{
		{"", own},
		{"SSH_AUTH_SOCK=", own},
		{"SSH_AUTH_SOCK=/run/user/1/keyring/ssh", "/run/user/1/keyring/ssh " + own},
		{"SSH_AUTH_SOCK=" + own, own},
		{"SSH_AUTH_SOCK=relative", own},
		{"XDG_CONFIG_HOME=/x", "/x/shoossh/agent.sock"},
		{"XDG_CONFIG_HOME=x", own},
		{"XDG_CONFIG_HOME=/x\x00SHOOSSH_DIR=/d", "/d/agent.sock"},
	} {
		if got := strings.Join(agentSockets([]byte(c.env), "/home/a"), " "); got != c.want {
			t.Errorf("%q: %q, want %q", c.env, got, c.want)
		}
	}
}

// fakeAgent answers the PAM certificates extension with reply or err, and
// counts the questions.
type fakeAgent struct {
	sshagent.ExtendedAgent
	reply []byte
	err   error
	asked int
}

func (f *fakeAgent) Extension(string, []byte) ([]byte, error) {
	f.asked++
	return f.reply, f.err
}

// An agent that isn't shoossh is passed over; the first shoossh agent's
// answer is final. Over real sockets, as the helper talks to them.
func TestCheckAgents(t *testing.T) {
	serve := func(a sshagent.Agent) string {
		sock := filepath.Join(t.TempDir(), "s")
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); _ = sshagent.ServeAgent(a, c) }()
			}
		}()
		return sock
	}
	check := func(socks ...string) error {
		conns, _ := dialAgents(socks)
		var agents []verify.PAMAgent
		for _, c := range conns {
			defer c.Close()
			agents = append(agents, newPAMAgent(t.Context(), c))
		}
		v := &verify.Verifier{Config: &verify.Config{PAMScope: "pam.login"}}
		_, err := checkAgents(t.Context(), v, verify.PAMRequest{Service: "sudo", User: "a"}, agents)
		return err
	}
	keyring := serve(sshagent.NewKeyring())
	shoossh := &fakeAgent{reply: []byte{6}} // shoossh, with no PAM certificates
	own := serve(shoossh)
	gone := filepath.Join(t.TempDir(), "gone")
	raw := func(handle func(net.Conn)) string {
		sock := filepath.Join(t.TempDir(), "s")
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			if c, err := l.Accept(); err == nil {
				handle(c)
			}
		}()
		return sock
	}
	done := make(chan struct{})
	defer close(done)
	hangsUp := raw(func(c net.Conn) { c.Close() })
	silent := raw(func(c net.Conn) { <-done; c.Close() })
	nonsense := serve(&fakeAgent{reply: []byte{99, 1, 2}})

	for name, socks := range map[string][]string{"after a keyring": {keyring, own}, "alone": {own}, "after one that's gone": {gone, own},
		"after one that hangs up": {hangsUp, own}, "after one that never answers": {silent, own}, "after one that answers nonsense": {nonsense, own}} {
		shoossh.asked = 0
		if err := check(socks...); err == nil || errors.Is(err, verify.ErrAgentNotShoossh) || shoossh.asked != 1 {
			t.Errorf("%s: asked %d times, %v", name, shoossh.asked, err)
		}
	}
	if err := check(keyring); !errors.Is(err, verify.ErrAgentNotShoossh) {
		t.Errorf("only a keyring: %v", err)
	}
	shoossh.asked = 0
	locked := &fakeAgent{err: errors.New("shoossh is locked")}
	if err := check(serve(locked), own); err == nil || locked.asked != 1 || shoossh.asked != 0 {
		t.Errorf("a locked shoossh agent was passed over: asked %d and %d, %v", locked.asked, shoossh.asked, err)
	}
	if conns, err := dialAgents([]string{gone}); len(conns) != 0 || err == nil {
		t.Errorf("no agent: %v, %v", conns, err)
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
