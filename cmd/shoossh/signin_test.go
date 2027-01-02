//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/dpop"
	"github.com/shoossh/shoossh/internal/entra"
	"github.com/shoossh/shoossh/internal/keystore"
	"github.com/shoossh/shoossh/internal/session"
)

// fakeNet stands in for the network: it answers each refresh token with an
// access token bound to thumb and a new refresh token, and notes where each
// request went.
type fakeNet struct {
	thumb string
	mu    sync.Mutex
	urls  []string
	seen  []string // refresh tokens
}

func (f *fakeNet) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.urls, f.seen = append(f.urls, r.URL.String()), append(f.seen, r.PostForm.Get("refresh_token"))
	enc := base64.RawURLEncoding.EncodeToString
	access := enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(`{"cnf":{"kid":"`+f.thumb+`"}}`)) + "." + enc([]byte("sig"))
	b, _ := json.Marshal(map[string]any{"access_token": access, "token_type": "pop", "expires_in": 3600,
		"scope": r.PostForm.Get("scope"), "refresh_token": fmt.Sprintf("SECRET-rotated-%d", len(f.seen))})
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
}

func (f *fakeNet) sent() (urls, tokens []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.urls), slices.Clone(f.seen)
}

func refreshToken(t *testing.T, token, endpoint string) entra.RefreshToken {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"token": token, "endpoint": endpoint})
	rt, err := entra.Unseal(b)
	if err != nil {
		t.Fatal(err)
	}
	return rt
}

// A sign-in handed to a running agent works entirely from its memory: what's
// on disk neither holds it nor changes where the refresh token goes.
func TestSignInKeptInMemory(t *testing.T) {
	for _, n := range []string{"SHOOSSH_PAM_SCOPE", "SHOOSSH_API_SCOPE", "SHOOSSH_TENANT", "SHOOSSH_CLIENT_ID"} {
		t.Setenv(n, "")
	}
	dir := filepath.Join(t.TempDir(), "shoossh") // made owner-only, as the agent insists
	os.Mkdir(dir, 0o700)
	g := &globalFlags{dir: dir}
	key, _, _, err := keystore.OpenOrCreate(dir, keystore.StoreSoftware)
	if err != nil {
		t.Fatal(err)
	}
	prover, err := dpop.NewProver(key.Signer)
	if err != nil {
		t.Fatal(err)
	}
	network := &fakeNet{thumb: prover.Thumbprint()}
	realNet := http.DefaultTransport
	http.DefaultTransport = network
	t.Cleanup(func() { http.DefaultTransport = realNet })
	const home = "https://idp.example/oauth2/v1/token" // whoever the provider is
	// An earlier version's file, pointing the refresh token elsewhere.
	planted := `{"tenant_id":"t","client_id":"c","scheme":"shr","token_endpoint":"https://evil.example/token","key_thumbprint":"` +
		prover.Thumbprint() + `","api_scopes":["api://x/ssh.login"],"sub":"sub","name":"Alice","preferred_username":"alice@example.com"}`
	sessionFile := filepath.Join(dir, "session.json")
	os.WriteFile(sessionFile, []byte(planted), 0o600)

	status := func() string {
		var b bytes.Buffer
		printSignIn(&b, g)
		return b.String()
	}
	if s := status(); !strings.Contains(s, "no shoossh agent is running") || !strings.Contains(s, "Last account:   Alice <alice@example.com>") {
		t.Errorf("no agent:\n%s", s)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- runAgent(ctx, g, agentOptions{address: filepath.Join(dir, "agent.sock"), margin: time.Minute}, log.New(io.Discard, "", 0),
			func(string, *agent.Renewer) { close(ready) }, nil)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		// The agent made this process non-dumpable (secret.HardenProcess);
		// other tests read their own /proc entry.
		const prSetDumpable = 4
		syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 1, 0)
	})
	select {
	case <-ready:
	case err := <-done:
		done <- err
		t.Fatal(err)
	}
	if _, err := os.Stat(sessionFile); !os.IsNotExist(err) {
		t.Error("the agent left the earlier version's file")
	}
	if s := status(); !strings.Contains(s, "Not signed in") || !strings.Contains(s, "Alice") {
		t.Errorf("before signing in:\n%s", s)
	}

	s := &session.Session{TenantID: "t", ClientID: "c", Scheme: "shr", KeyThumbprint: prover.Thumbprint(),
		APIScopes: []string{"api://x/ssh.login"}, Account: session.Account{Subject: "sub2", Name: "Bob", Username: "bob@example.com"},
		Identity: "tid:oid", UPN: "bob@example.com", SignedInAt: time.Now()}
	// One whose token would go out unencrypted is rejected outright.
	if err := handToAgent(g, s, refreshToken(t, "SECRET", "http://idp.example/token")); err == nil {
		t.Error("accepted a sign-in from an http address")
	}
	if err := handToAgent(g, s, refreshToken(t, "SECRET-first", home)); err != nil {
		t.Fatal(err)
	}
	// Written again once signed in, it still isn't read.
	os.WriteFile(sessionFile, []byte(planted), 0o600)
	for range 2 {
		if tok, err := tokenFromAgent(g, nil, false); err != nil || tok.Scope != "api://x/ssh.login offline_access" {
			t.Fatalf("token %+v, %v", tok, err)
		}
	}
	urls, seen := network.sent()
	if len(seen) < 2 || seen[0] != "SECRET-first" || seen[1] != "SECRET-rotated-1" {
		t.Errorf("refresh tokens used: %v", seen)
	}
	for _, u := range urls {
		if u != home {
			t.Errorf("a refresh token went to %s", u)
		}
	}
	if s := status(); !strings.Contains(s, "Signed in as:   Bob <bob@example.com>") || !strings.Contains(s, "Identity:       tid:oid bob@example.com") || strings.Contains(s, "SECRET") {
		t.Errorf("signed in:\n%s", s)
	}
	// Locked, it gives out no token, says so, and stays signed in.
	yes, no := true, false
	if locked, err := askLock(g, &yes); err != nil || !locked {
		t.Fatalf("lock: %v, %v", locked, err)
	}
	if _, err := tokenFromAgent(g, nil, false); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Errorf("a token while locked: %v", err)
	}
	agentStatus := func() string {
		var b bytes.Buffer
		printAgentStatus(&b, g)
		return b.String()
	}
	if s := status() + agentStatus(); !strings.Contains(s, "Locked:") || !strings.Contains(s, "Signed in as:   Bob") {
		t.Errorf("locked:\n%s", s)
	}
	if locked, err := askLock(g, &no); err != nil || locked {
		t.Fatalf("unlock: %v, %v", locked, err)
	}
	if _, err := tokenFromAgent(g, nil, false); err != nil {
		t.Errorf("unlocked: %v", err)
	}
	if s := agentStatus(); !strings.Contains(s, "Agent:") || strings.Contains(s, "Locked:") {
		t.Errorf("unlocked:\n%s", s)
	}
	os.Remove(sessionFile)
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err == nil && (bytes.Contains(b, []byte("SECRET")) || bytes.Contains(b, []byte(home))) {
			t.Errorf("%s holds part of the sign-in", e.Name())
		}
	}

	if err := signOutOfAgent(g); err != nil {
		t.Fatal(err)
	}
	if s := status(); strings.Contains(s, "Bob") || strings.Contains(s, "Tenant:") {
		t.Errorf("signed out:\n%s", s)
	}
	if _, err := tokenFromAgent(g, nil, false); err == nil {
		t.Error("a token after signing out")
	}
	// The refresh token can't be handed over without its sign-in.
	for _, bad := range []string{"", "SECRET", `{}`, `{"refresh_token":"U0VDUkVU"}`, `{"session":{"tenant_id":"t"},"refresh_token":"U0VDUkVU"}`} {
		if _, err := agent.CallExtension(controlAddressFor(g), extSignIn, []byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
