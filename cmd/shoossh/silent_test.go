//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/dpop"
	"github.com/shoossh/shoossh/internal/entra"
	"github.com/shoossh/shoossh/internal/keystore"
	"github.com/shoossh/shoossh/internal/session"
	"github.com/shoossh/shoossh/internal/settings"
)

const (
	silentTenant = "11111111-2222-3333-4444-555555555555"
	silentClient = "66666666-7777-8888-9999-000000000000"
	silentScope  = "api://x/ssh.login"
	silentPAM    = "api://x/pam.login"
)

// windowsNet stands in for the network and Windows: Entra signs in whoever
// Windows vouches for.
type windowsNet struct {
	t     *testing.T
	key   *rsa.PrivateKey
	thumb string

	mu       sync.Mutex
	user     string        // who Windows is signed in as; "" for nobody
	refuse   bool          // Entra wants MFA
	down     bool          // no network
	life     time.Duration // tokens'
	asked    int           // authorization requests
	offline  bool          // a request asked for, or used, a refresh token
	nonce    string
	lastHint string
}

func (n *windowsNet) set(f func()) { n.mu.Lock(); defer n.mu.Unlock(); f() }
func (n *windowsNet) count() int   { n.mu.Lock(); defer n.mu.Unlock(); return n.asked }

func (n *windowsNet) proofs(string) ([]entra.Proof, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.user == "" {
		return nil, nil
	}
	return []entra.Proof{{Name: "x-ms-RefreshTokenCredential", Value: "PROOF"}}, nil
}

func (n *windowsNet) sign(claims map[string]any) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: n.key, KeyID: "k"}}, nil)
	if err != nil {
		n.t.Error(err)
		return ""
	}
	b, _ := json.Marshal(claims)
	jws, _ := signer.Sign(b)
	s, _ := jws.CompactSerialize()
	return s
}

func (n *windowsNet) access() map[string]any {
	return map[string]any{"cnf": map[string]string{"kid": n.thumb}, "exp": time.Now().Add(n.life).Unix()}
}

func (n *windowsNet) RoundTrip(r *http.Request) (*http.Response, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.down {
		return nil, errors.New("network is down")
	}
	h, status := http.Header{}, http.StatusOK
	var body any = map[string]any{}
	issuer := "https://login.microsoftonline.com/" + silentTenant + "/v2.0"
	switch p := r.URL.Path; {
	case strings.HasSuffix(p, "/openid-configuration"):
		base := "https://login.microsoftonline.com/" + silentTenant
		body = map[string]any{"issuer": issuer, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "jwks_uri": base + "/keys"}
	case strings.HasSuffix(p, "/keys"):
		body = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &n.key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}}
	case strings.HasSuffix(p, "/authorize"):
		q := r.URL.Query()
		n.asked++
		n.offline = n.offline || strings.Contains(q.Get("scope"), "offline_access")
		n.nonce, n.lastHint = q.Get("nonce"), q.Get("login_hint")
		v := url.Values{"state": {q.Get("state")}}
		if n.refuse || r.Header.Get("x-ms-RefreshTokenCredential") != "PROOF" {
			v.Set("error", "interaction_required")
		} else {
			v.Set("code", "code")
		}
		h.Set("Location", q.Get("redirect_uri")+"?"+v.Encode())
		status = http.StatusFound
	case strings.HasSuffix(p, "/token"):
		_ = r.ParseForm()
		switch r.PostForm.Get("grant_type") {
		case "srv_challenge":
			body = map[string]string{"Nonce": "n"}
		case "refresh_token":
			n.offline = true
			body = map[string]any{"access_token": n.sign(n.access()), "token_type": "pop", "expires_in": int(n.life.Seconds()), "refresh_token": "SECRET-next"}
		default:
			now := time.Now()
			body = map[string]any{"access_token": n.sign(n.access()), "token_type": "pop", "expires_in": int(n.life.Seconds()), "scope": r.PostForm.Get("scope"),
				"id_token": n.sign(map[string]any{"iss": issuer, "aud": silentClient, "sub": "sub-" + n.user, "tid": silentTenant,
					"oid": "99999999-0000-0000-0000-000000000000", "name": n.user, "preferred_username": n.user + "@example.com",
					"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": n.nonce})}
		}
	default:
		n.t.Errorf("request to %s", r.URL)
	}
	b, _ := json.Marshal(body)
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
}

// newWindowsPC is a shoossh directory on a computer where Windows is signed
// in as alice, set up, and with a key.
func newWindowsPC(t *testing.T) (*globalFlags, *windowsNet) {
	t.Helper()
	for _, v := range []string{"SHOOSSH_PAM_SCOPE", "SHOOSSH_API_SCOPE", "SHOOSSH_TENANT", "SHOOSSH_CLIENT_ID", "SHOOSSH_SCHEME", "SHOOSSH_SILENT_SIGN_IN"} {
		t.Setenv(v, "")
	}
	dir := filepath.Join(t.TempDir(), "shoossh")
	os.Mkdir(dir, 0o700)
	if err := settings.SaveUser(dir, settings.Settings{Tenant: silentTenant, ClientID: silentClient, APIScope: silentScope}); err != nil {
		t.Fatal(err)
	}
	key, _, _, err := keystore.OpenOrCreate(dir, keystore.StoreSoftware)
	if err != nil {
		t.Fatal(err)
	}
	prover, err := dpop.NewProver(key.Signer)
	if err != nil {
		t.Fatal(err)
	}
	signing, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	n := &windowsNet{t: t, key: signing, thumb: prover.Thumbprint(), user: "alice", life: time.Hour}
	realNet := http.DefaultTransport
	http.DefaultTransport, osProofs = n, n.proofs
	t.Cleanup(func() { http.DefaultTransport, osProofs = realNet, nil })
	return &globalFlags{dir: dir}, n
}

// expire makes the tokens h holds due for renewal.
func (h *tokenHolder) expire() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, t := range h.held {
		t.tok.ExpiresAt = time.Now().Add(h.renewMargin() - time.Second)
	}
}

func mainToken(h *tokenHolder) (*entra.APIToken, *session.Session, error) {
	tok, s, _, err := h.accessToken(context.Background(), nil, false)
	return tok, s, err
}

func TestSilentHolder(t *testing.T) {
	g, n := newWindowsPC(t)
	h := &tokenHolder{g: g}
	tok, s, err := mainToken(h)
	if err != nil {
		t.Fatal(err)
	}
	if !tok.Binding.BoundTo(n.thumb) || !s.Silent || s.Subject != "sub-alice" || s.Identity != silentTenant+":99999999-0000-0000-0000-000000000000" {
		t.Errorf("signed in: %+v", s)
	}
	if last := session.LastAccount(g.dir); last == nil || last.Username != "alice@example.com" {
		t.Errorf("last account %+v", last)
	}
	if _, err := h.pamToken(context.Background(), silentPAM); err != nil {
		t.Error(err)
	}
	if h.has() || n.offline {
		t.Error("a refresh token was asked for or kept")
	}

	// Each renewal asks again, for the same account.
	before := n.count()
	if _, _, err := mainToken(h); err != nil || n.count() != before+1 || n.lastHint != "alice@example.com" {
		t.Errorf("renewal: %v, %d requests, hint %q", err, n.count()-before, n.lastHint)
	}

	// A network failure doesn't mean signing in: the held pass is used
	// while it's good, then it's an error to retry.
	n.set(func() { n.down = true })
	if _, _, err := mainToken(h); err != nil {
		t.Errorf("offline, with a good pass: %v", err)
	}
	h.expire()
	if _, _, err := mainToken(h); err == nil || errors.Is(err, agent.ErrSignInRequired) {
		t.Errorf("offline: %v", err)
	}
	n.set(func() { n.down, n.refuse = false, true })

	// Entra wants MFA: say so, and don't ask it every minute.
	if _, _, err := mainToken(h); !errors.Is(err, agent.ErrSignInRequired) {
		t.Errorf("rejected: %v", err)
	}
	before = n.count()
	if _, _, err := mainToken(h); !errors.Is(err, agent.ErrSignInRequired) || n.count() != before {
		t.Errorf("asked again at once: %v", err)
	}
	// The browser should then bring no refresh token, but one for PAM too.
	r := h.signInSilently(context.Background(), false)
	if r.SignedIn || n.count() != before || strings.Join(r.browserScopes(silentScope), " ") != silentScope+" "+silentPAM {
		t.Errorf("reply %+v", r)
	}
	// It hands over its tokens, used as they are until due for renewal.
	bound := func(scope string) *entra.APIToken {
		return &entra.APIToken{AccessToken: "from the browser for " + scope, TokenType: "pop", ExpiresAt: time.Now().Add(time.Hour),
			Binding: entra.Binding{TokenType: "pop", CnfKID: n.thumb}}
	}
	sess := session.Session{TenantID: silentTenant, ClientID: silentClient, Scheme: "shr", KeyThumbprint: n.thumb,
		APIScopes: []string{silentScope}, Account: session.Account{Subject: "sub-alice", Username: "alice@example.com"}}
	tokens := map[string]*entra.APIToken{silentScope: bound(silentScope), silentPAM: bound(silentPAM)}
	if err := h.setTokens(sess, map[string]*entra.APIToken{silentPAM: bound(silentPAM)}); err == nil {
		t.Error("accepted a sign-in without the SSH token")
	}
	if err := h.setTokens(sess, map[string]*entra.APIToken{silentScope: {AccessToken: "x", ExpiresAt: time.Now().Add(time.Hour)}}); err == nil {
		t.Error("accepted an unbound token")
	}
	if err := h.setTokens(sess, tokens); err != nil {
		t.Fatal(err)
	}
	if tok, _, err := mainToken(h); err != nil || tok.AccessToken != "from the browser for "+silentScope || n.count() != before {
		t.Errorf("browser token: %+v, %v, %d more requests", tok, err, n.count()-before)
	}
	if tok, err := h.pamToken(context.Background(), silentPAM); err != nil || tok.AccessToken != "from the browser for "+silentPAM {
		t.Errorf("browser PAM token: %+v, %v", tok, err)
	}
	// Once due, silently again, and now Entra is content.
	h.expire()
	n.set(func() { n.refuse = false })
	if tok, s, err := mainToken(h); err != nil || strings.HasPrefix(tok.AccessToken, "from") || !s.Silent {
		t.Errorf("after the browser: %v", err)
	}
	if n.offline {
		t.Error("a refresh token was asked for")
	}
}

// Windows changing hands never changes who shoossh signs in as.
func TestSilentOtherAccount(t *testing.T) {
	g, n := newWindowsPC(t)
	h := &tokenHolder{g: g}
	if _, _, err := mainToken(h); err != nil {
		t.Fatal(err)
	}
	n.set(func() { n.user = "mallory" })
	h.expire()
	if _, _, err := mainToken(h); !errors.Is(err, agent.ErrSignInRequired) || !strings.Contains(err.Error(), "Windows is signed in as mallory@example.com, not alice") {
		t.Errorf("same agent: %v", err)
	}
	h = &tokenHolder{g: g} // and after a restart
	if _, _, err := mainToken(h); !errors.Is(err, agent.ErrSignInRequired) {
		t.Errorf("new agent: %v", err)
	}
	if r := h.signInSilently(context.Background(), true); r.SignedIn || !r.KeepRefresh || r.browserScopes(silentScope) != nil {
		t.Errorf("reply %+v", r)
	}
	// The browser brings a refresh token for alice, which is used, without
	// asking Windows each time.
	sess := session.Session{TenantID: silentTenant, ClientID: silentClient, Scheme: "shr", KeyThumbprint: n.thumb,
		APIScopes: []string{silentScope}, Account: session.Account{Subject: "sub-alice", Username: "alice@example.com"}}
	rt := refreshToken(t, "SECRET", "https://login.microsoftonline.com/"+silentTenant+"/token")
	if err := h.set(sess, rt); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, s, err := mainToken(h); err != nil || s.Silent || s.Subject != "sub-alice" {
			t.Errorf("refresh token: %+v, %v", s, err)
		}
	}
	before := n.count()
	if _, _, err := mainToken(h); err != nil || n.count() != before || !h.has() {
		t.Errorf("asked Windows again: %v", err)
	}
	// A refresh token isn't kept for an account Windows can sign in.
	n.set(func() { n.user = "alice" })
	if err := h.set(sess, refreshToken(t, "SECRET", "https://login.microsoftonline.com/"+silentTenant+"/token")); err != nil {
		t.Fatal(err)
	}
	if _, s, err := mainToken(h); err != nil || !s.Silent || h.has() {
		t.Errorf("kept the refresh token: %v", err)
	}
}

func TestSilentUnavailable(t *testing.T) {
	g, n := newWindowsPC(t)
	n.user = "" // not joined
	h := &tokenHolder{g: g}
	if _, _, err := mainToken(h); !errors.Is(err, agent.ErrSignInRequired) {
		t.Errorf("no work account: %v", err)
	}
	if r := h.signInSilently(context.Background(), true); r.SignedIn || !r.KeepRefresh {
		t.Errorf("no work account: %+v", r)
	}
	n.user = "alice"
	h = &tokenHolder{g: g}
	if _, _, err := mainToken(h); err != nil {
		t.Fatal(err)
	}
	// Switched off: no more silent sign-ins, whatever it was doing.
	t.Setenv("SHOOSSH_SILENT_SIGN_IN", "off")
	before := n.count()
	h.expire()
	if _, _, err := mainToken(h); !errors.Is(err, agent.ErrSignInRequired) {
		t.Errorf("switched off: %v", err)
	}
	if r := h.signInSilently(context.Background(), true); r.SignedIn || !r.KeepRefresh || n.count() != before {
		t.Errorf("switched off: %+v, %d requests", r, n.count()-before)
	}
}

// The whole agent: it signs in by itself, and a sign-out lasts through a
// restart, until the user asks.
func TestSilentAgent(t *testing.T) {
	g, n := newWindowsPC(t)
	t.Cleanup(func() { // see TestSignInKeptInMemory
		const prSetDumpable = 4
		syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 1, 0)
	})
	start := func() (stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		ready, done := make(chan struct{}), make(chan error, 1)
		go func() {
			done <- runAgent(ctx, g, agentOptions{address: filepath.Join(g.dir, "agent.sock"), margin: 15 * time.Minute}, log.New(io.Discard, "", 0),
				func(string, *agent.Renewer) { close(ready) }, nil)
		}()
		select {
		case <-ready:
		case err := <-done:
			t.Fatal(err)
		}
		return func() { cancel(); <-done }
	}
	wait := func(want agent.State) *agent.Status {
		t.Helper()
		var st *agent.Status
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if st, _ = agent.ReadStatus(g.agentStatusPath()); st != nil && st.State == want && (want != agent.StateOK || st.Identity != "") {
				return st
			}
		}
		t.Fatalf("status %+v, want %s", st, want)
		return nil
	}
	stop := start()
	if st := wait(agent.StateOK); !st.Silent || !st.PAM {
		t.Errorf("status %+v", st)
	}
	var out bytes.Buffer
	printSignIn(&out, g)
	if !strings.Contains(out.String(), "alice <alice@example.com>") || !strings.Contains(out.String(), "no refresh token is kept") {
		t.Errorf("shoossh status:\n%s", out.String())
	}
	if err := signOutOfAgent(g); err != nil {
		t.Fatal(err)
	}
	wait(agent.StateSignedOut)
	stop()

	before := n.count()
	stop = start()
	defer func() { stop() }()
	time.Sleep(300 * time.Millisecond)
	wait(agent.StateSignedOut)
	if n.count() != before {
		t.Error("a restart undid signing out")
	}
	if r, err := silentFromAgent(context.Background(), g, true); err != nil || !r.SignedIn {
		t.Errorf("asked to sign in: %+v, %v", r, err)
	}
	wait(agent.StateOK)
	// The certificate came from the sign-in itself: one request, and one
	// for PAM.
	if got := n.count() - before; got != 2 {
		t.Errorf("%d sign-ins, want 2", got)
	}
	// Asked again at once, it's done already, unless the settings changed.
	before = n.count()
	if r, err := silentFromAgent(context.Background(), g, true); err != nil || !r.SignedIn || n.count() != before {
		t.Errorf("asked twice: %+v, %v", r, err)
	}
	if err := settings.SaveUser(g.dir, settings.Settings{Tenant: silentTenant, ClientID: silentClient, APIScope: "api://y/ssh.login"}); err != nil {
		t.Fatal(err)
	}
	if r, err := silentFromAgent(context.Background(), g, true); err != nil || !r.SignedIn || n.count() == before {
		t.Errorf("new settings: %+v, %v", r, err)
	}
	if s, err := sessionFromAgent(g); err != nil || scopeKey(s.APIScopes) != "api://y/ssh.login" {
		t.Errorf("new settings: %+v, %v", s, err)
	}
}
