package entra

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/shoossh/shoossh/internal/dpop"
)

const apiScope = "api://shoossh-ssh/ssh.login"

func newProver(t *testing.T) *dpop.Prover {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := dpop.NewProver(key)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var nextPort = 38300

// testConfig returns a Config whose OpenURL plays the browser: it follows the
// redirects from /login through the fake authorize endpoint to the callback.
func testConfig(t *testing.T, f *fakeEntra, scheme Scheme) Config {
	t.Helper()
	nextPort += 3
	var uris []string
	for i := 0; i < 3; i++ {
		uris = append(uris, fmt.Sprintf("http://127.0.0.1:%d/login-callback", nextPort+i))
	}
	return Config{
		TenantID:     f.tenant,
		ClientID:     f.clientID,
		Scheme:       scheme,
		Issuer:       f.issuer(),
		RedirectURIs: uris,
		OpenURL: func(loginURL string) error {
			jar, _ := cookiejar.New(nil)
			browser := &http.Client{Jar: jar, Timeout: 10 * time.Second}
			resp, err := browser.Get(loginURL)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("browser ended on HTTP %d: %s", resp.StatusCode, body)
			}
			return nil
		},
	}
}

func login(t *testing.T, f *fakeEntra, cfg Config, p *dpop.Prover) *LoginResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res, err := Login(ctx, cfg, p)
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	return res
}

func TestDPoPLoginThenAPIToken(t *testing.T) {
	f := newFakeEntra(t, SchemeDPoP)
	f.requireNonce = true
	p := newProver(t)
	cfg := testConfig(t, f, SchemeDPoP)

	res := login(t, f, cfg, p)
	if res.Claims.PreferredUsername != "test@example.com" || res.Claims.Subject != "user-sub" {
		t.Errorf("unexpected ID token claims: %+v", res.Claims)
	}
	if !res.PoPHonoured || res.LoginTokenType != "DPoP" {
		t.Errorf("login token_type = %q, honoured = %v; want DPoP", res.LoginTokenType, res.PoPHonoured)
	}
	if res.RefreshToken.endpoint != f.tokenEndpoint() {
		t.Errorf("token endpoint = %q", res.RefreshToken.endpoint)
	}
	if f.authorizeDPoPJKT != p.Thumbprint() {
		t.Errorf("authorize dpop_jkt = %q, want key thumbprint", f.authorizeDPoPJKT)
	}
	if f.nonceRetries != 1 {
		t.Errorf("nonce challenges = %d, want 1 (later requests reuse the nonce)", f.nonceRetries)
	}

	tok, err := RequestAPIToken(context.Background(), cfg, p, res.RefreshToken, []string{apiScope})
	if err != nil {
		t.Fatalf("RequestAPIToken: %v", err)
	}
	if tok.TokenType != "DPoP" || tok.Binding.CnfJKT != p.Thumbprint() {
		t.Errorf("token type %q, cnf.jkt %q; want DPoP bound to %q", tok.TokenType, tok.Binding.CnfJKT, p.Thumbprint())
	}
	if tok.RefreshToken.IsZero() || tok.RefreshToken == res.RefreshToken {
		t.Errorf("expected a rotated refresh token")
	}
	if time.Until(tok.ExpiresAt) < 50*time.Minute {
		t.Errorf("expiry %v", tok.ExpiresAt)
	}

	// The rotated refresh token works for the next renewal.
	if _, err := RequestAPIToken(context.Background(), cfg, p, tok.RefreshToken, []string{apiScope}); err != nil {
		t.Fatalf("second refresh: %v", err)
	}
}

func TestRefreshTokenUselessWithAnotherKey(t *testing.T) {
	f := newFakeEntra(t, SchemeDPoP)
	p := newProver(t)
	cfg := testConfig(t, f, SchemeDPoP)
	res := login(t, f, cfg, p)

	thief := newProver(t)
	_, err := RequestAPIToken(context.Background(), cfg, thief, res.RefreshToken, []string{apiScope})
	var te *TokenError
	if !errors.As(err, &te) || te.Code != "invalid_grant" {
		t.Fatalf("refresh with another key: err = %v, want invalid_grant", err)
	}
}

func TestSHRLoginThenAPIToken(t *testing.T) {
	f := newFakeEntra(t, SchemeSHR)
	p := newProver(t)
	cfg := testConfig(t, f, SchemeSHR)
	res := login(t, f, cfg, p)
	if res.LoginTokenType != "pop" {
		t.Errorf("login token_type = %q", res.LoginTokenType)
	}
	tok, err := RequestAPIToken(context.Background(), cfg, p, res.RefreshToken, []string{apiScope})
	if err != nil {
		t.Fatalf("RequestAPIToken: %v", err)
	}
	if tok.TokenType != "pop" || tok.Binding.CnfKID != p.Thumbprint() {
		t.Errorf("token type %q, cnf.kid %q", tok.TokenType, tok.Binding.CnfKID)
	}
}

// Entra may ignore the PoP request and issue bearer tokens. shoossh must say so
// rather than pass off a bearer token as bound.
func TestBearerDowngradeIsReported(t *testing.T) {
	f := newFakeEntra(t, "") // server ignores DPoP
	p := newProver(t)
	cfg := testConfig(t, f, SchemeDPoP)
	res := login(t, f, cfg, p)
	if res.PoPHonoured {
		t.Error("login reported PoP honoured from a Bearer response")
	}
	tok, err := RequestAPIToken(context.Background(), cfg, p, res.RefreshToken, []string{apiScope})
	var nb *ErrNotBound
	if !errors.As(err, &nb) {
		t.Fatalf("err = %v, want ErrNotBound", err)
	}
	if tok == nil || tok.RefreshToken.IsZero() {
		t.Error("the unbound token and rotated refresh token should still be returned")
	}
}

func TestLoginErrorFromProvider(t *testing.T) {
	f := newFakeEntra(t, SchemeDPoP)
	p := newProver(t)
	cfg := testConfig(t, f, SchemeDPoP)
	cfg.ClientID = "wrong-client" // the fake rejects the authorize request
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	open := cfg.OpenURL
	cfg.OpenURL = func(u string) error { _ = open(u); cancel(); return nil }
	if _, err := Login(ctx, cfg, p); err == nil {
		t.Fatal("expected an error")
	}
}

// Browsers send every localhost cookie to every port, so another local app's
// "state" or "pkce" cookie reaches the callback. Sign-in must not depend on them.
func TestLoginIgnoresOtherLocalhostCookies(t *testing.T) {
	f := newFakeEntra(t, SchemeDPoP)
	p := newProver(t)
	cfg := testConfig(t, f, SchemeDPoP)
	cfg.OpenURL = func(loginURL string) error {
		jar, _ := cookiejar.New(nil)
		u, _ := url.Parse(loginURL)
		// Stale cookies from some other app, with a more specific path so the
		// browser sends them first.
		jar.SetCookies(&url.URL{Scheme: "http", Host: u.Host, Path: "/login-callback"}, []*http.Cookie{
			{Name: "state", Value: "stale-from-another-app", Path: "/login-callback"},
			{Name: "pkce", Value: "stale-from-another-app", Path: "/login-callback"},
		})
		browser := &http.Client{Jar: jar, Timeout: 10 * time.Second}
		resp, err := browser.Get(loginURL)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			return fmt.Errorf("browser ended on HTTP %d: %s", resp.StatusCode, body)
		}
		return nil
	}
	login(t, f, cfg, p)
}

func TestDefaultSchemeIsSHR(t *testing.T) {
	var cfg Config
	if got := cfg.scheme(); got != SchemeSHR {
		t.Errorf("default scheme = %q, want %q", got, SchemeSHR)
	}
}

func TestTokenErrorDropsEntraTraceIDs(t *testing.T) {
	e := &TokenError{Code: "invalid_grant", Description: "AADSTS9002313: Invalid request. Request is malformed or invalid. Trace ID: 7702 Correlation ID: 85aa Timestamp: 2026-12-12 02:21:10Z"}
	if got, want := e.Error(), "token endpoint: invalid_grant: AADSTS9002313: Invalid request. Request is malformed or invalid."; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

// The default forces the account picker; PromptAuto sends no prompt, so the
// browser's existing session can sign the user in.
func TestPrompt(t *testing.T) {
	for _, c := range []struct {
		prompt, want string
		sent         bool
	}{{"", "select_account", true}, {PromptAuto, "", false}, {"login", "login", true}} {
		f := newFakeEntra(t, SchemeSHR)
		cfg := testConfig(t, f, SchemeSHR)
		cfg.Prompt = c.prompt
		login(t, f, cfg, newProver(t))
		if f.authorizeHasPrompt != c.sent || f.authorizePrompt != c.want {
			t.Errorf("Prompt %q: sent %v %q; want %v %q", c.prompt, f.authorizeHasPrompt, f.authorizePrompt, c.sent, c.want)
		}
	}
}

// Only the login URL shoossh prints works. Someone else who reaches the port
// can't start a sign-in that would leave their refresh token with this user.
func TestLoginURLNeedsSecret(t *testing.T) {
	f := newFakeEntra(t, SchemeSHR)
	cfg := testConfig(t, f, SchemeSHR)
	open := cfg.OpenURL
	cfg.OpenURL = func(loginURL string) error {
		u, err := url.Parse(loginURL)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(u.Path, "/login/") || len(u.Path) < len("/login/")+40 {
			t.Errorf("login URL %s carries no secret", loginURL)
		}
		noRedirect := &http.Client{Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		for _, guess := range []string{"/login", "/login/", "/login/wrong", u.Path + "x", "/"} {
			resp, err := noRedirect.Get("http://" + u.Host + guess)
			if err != nil {
				t.Fatalf("%s: %v", guess, err)
			}
			resp.Body.Close()
			if resp.StatusCode == http.StatusFound {
				t.Errorf("%s redirected to Entra: %s", guess, resp.Header.Get("Location"))
			}
		}
		return open(loginURL) // the real user carries on
	}
	if res := login(t, f, cfg, newProver(t)); res.RefreshToken.IsZero() {
		t.Error("the real sign-in failed")
	}
}
