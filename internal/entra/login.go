// Portions adapted from OpenPubkey providers/standard_provider.go
// Copyright 2024 OpenPubkey, Apache License 2.0.

package entra

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/shoossh/shoossh/internal/dpop"
)

// defaultCallbackHTML is the page the browser shows after sign-in. It is
// self-contained: no scripts and nothing loaded from the network.
//
//go:embed callback.html
var defaultCallbackHTML string

// LoginResult is the outcome of a browser sign-in.
type LoginResult struct {
	// IDToken is the verified ID token: who signed in.
	IDToken string
	Claims  *IDClaims
	// RefreshToken is used in step 2 to get access tokens for APIs.
	RefreshToken string
	// TokenEndpoint is the discovered token endpoint, for step 2.
	TokenEndpoint string
	// PoPHonoured reports whether Entra answered the sign-in with the token
	// type the scheme asks for, a sign that it honours the PoP request. It
	// says nothing about the refresh token, which Entra doesn't bind.
	PoPHonoured bool
	// LoginTokenType is the token_type of the sign-in response.
	LoginTokenType string
}

// Login signs the user in through the browser and returns their ID token and
// a refresh token. Every token request proves possession of prover's key.
func Login(ctx context.Context, cfg Config, prover *dpop.Prover) (*LoginResult, error) {
	scheme := cfg.scheme()
	redirectURI, listeners, err := listenLoopback(cfg.RedirectURIs, cfg.RedirectPort)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, ln := range listeners {
			ln.Close()
		}
	}()

	// Discovery and the issuer's keys: plain requests, no redirects.
	plain := &http.Client{
		Transport:     cfg.baseTransport(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return dpop.ErrEndpointRedirect },
	}
	transport := &dpop.Transport{Base: cfg.baseTransport(), Prover: prover}
	tokenClient := plain
	if scheme == SchemeDPoP {
		tokenClient = transport.Client()
	} // SHR binds through request parameters, not a DPoP header.

	// The sign-in's state, nonce and PKCE verifier stay in this process,
	// not in browser cookies: browsers share localhost cookies across every
	// port, so another local app's cookies could reach the callback.
	state, err := randomString()
	if err != nil {
		return nil, err
	}
	nonce, err := randomString()
	if err != nil {
		return nil, err
	}
	// The login page's path carries a secret. Anyone who can reach the port
	// (other users of this computer share loopback, and so does anything
	// that can use a forwarded port) could otherwise open /login, sign in
	// to Entra as themselves with this sign-in's state and PKCE, and leave
	// their refresh token with this user. Only the URL shoossh prints or
	// opens works; any other path gets a 404.
	loginSecret, err := randomString()
	if err != nil {
		return nil, err
	}
	loginPath := "/login/" + loginSecret
	// PKCE (RFC 7636): 32 random bytes, base64url, as the verifier.
	verifier, err := randomString()
	if err != nil {
		return nil, err
	}

	chTokens := make(chan *signInTokens, 1)
	chErr := make(chan error, 1)
	sendErr := func(err error) {
		select {
		case chErr <- err:
		default:
		}
	}

	p, err := discover(ctx, plain, cfg.IssuerURL())
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery for %s: %w", cfg.IssuerURL(), err)
	}
	tokenEndpoint := p.TokenEndpoint
	if err := transport.SetTokenEndpoint(tokenEndpoint); err != nil {
		return nil, err
	}

	authParams := url.Values{
		"client_id":             {cfg.ClientID},
		"response_type":         {"code"},
		"redirect_uri":          {redirectURI.String()},
		"scope":                 {strings.Join(LoginScopes, " ")},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {pkceChallenge(verifier)},
		"code_challenge_method": {"S256"},
	}
	if pr := prompts(cfg.Prompt); len(pr) > 0 {
		authParams.Set("prompt", strings.Join(pr, " "))
	}
	if cfg.LoginHint != "" {
		authParams.Set("login_hint", cfg.LoginHint)
	}
	// A public client: client_id in the body, never a secret.
	exchange := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {cfg.ClientID},
		"redirect_uri":  {redirectURI.String()},
		"code_verifier": {verifier},
	}
	switch scheme {
	case SchemeDPoP:
		// Bind the authorization code to the key (RFC 9449, section 10).
		authParams.Set("dpop_jkt", prover.Thumbprint())
	case SchemeSHR:
		exchange.Set("token_type", "pop")
		exchange.Set("req_cnf", reqCnf(prover.Thumbprint()))
	}
	authURL, err := p.authURL(authParams)
	if err != nil {
		return nil, err
	}

	callbackHTML := cfg.CallbackHTML
	if callbackHTML == "" {
		callbackHTML = withFavicon(withVersion(defaultCallbackHTML, cfg.Version), cfg.Favicon)
	}
	var exchanged sync.Mutex // one code exchange per sign-in
	done := false
	mux := http.NewServeMux()
	mux.HandleFunc("/login/", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.URL.Path), []byte(loginPath)) != 1 {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, authURL, http.StatusFound)
	})
	mux.HandleFunc(redirectURI.Path, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		// A request without our state didn't come from this sign-in: reject
		// it, and keep waiting for the real callback.
		if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			http.Error(w, "This sign-in link has expired or belongs to another sign-in. Start again from shoossh.", http.StatusBadRequest)
			return
		}
		exchanged.Lock()
		defer exchanged.Unlock()
		if done {
			http.Error(w, "This sign-in has already completed.", http.StatusConflict)
			return
		}
		done = true
		if e := q.Get("error"); e != "" {
			http.Error(w, "Sign-in failed: "+e, http.StatusBadRequest)
			sendErr(fmt.Errorf("sign-in failed: %s: %s", e, firstLine(q.Get("error_description"))))
			return
		}
		form := url.Values{"code": {q.Get("code")}}
		for k, v := range exchange {
			form[k] = v
		}
		tokens, err := exchangeCode(r.Context(), tokenClient, plain, p, cfg.ClientID, nonce, form)
		if err != nil {
			http.Error(w, "Sign-in failed. See shoossh for details.", http.StatusBadGateway)
			sendErr(fmt.Errorf("sign-in failed: code exchange: %w", err))
			return
		}
		select {
		case chTokens <- tokens:
		default:
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, callbackHTML)
	})

	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	for _, ln := range listeners {
		go func() {
			if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				sendErr(fmt.Errorf("callback server: %w", err))
			}
		}()
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	// Open /login on the listener's own host, so the browser reaches the same
	// address family the listener is bound to.
	loginURL := fmt.Sprintf("http://%s%s", redirectURI.Host, loginPath)
	_, _ = fmt.Fprintf(cfg.out(), "Sign in at: %s\n", loginURL)
	if cfg.OpenURL != nil {
		if err := cfg.OpenURL(loginURL); err != nil {
			_, _ = fmt.Fprintf(cfg.out(), "Couldn't open a browser (%v). Open the URL above yourself.\n", err)
		}
	}

	var tokens *signInTokens
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case err := <-chErr:
		return nil, err
	case tokens = <-chTokens:
	}

	if tokens.RefreshToken == "" {
		return nil, errors.New("Entra returned no refresh token; check that the app registration allows public client flows and that offline_access was granted")
	}
	result := &LoginResult{
		IDToken:        tokens.IDToken,
		Claims:         tokens.Claims,
		RefreshToken:   tokens.RefreshToken,
		TokenEndpoint:  tokenEndpoint,
		LoginTokenType: tokens.TokenType,
	}
	result.PoPHonoured = tokens.TokenType != "" && equalFold(tokens.TokenType, scheme.expectedTokenType())
	return result, nil
}

// withFavicon fills the page's icon link, or removes it. Only a data: URI
// is used, so the page never loads anything from elsewhere.
func withFavicon(page, uri string) string {
	line := ""
	if strings.HasPrefix(uri, "data:image/") {
		line = `<link rel="icon" href="` + html.EscapeString(uri) + `">`
	}
	return strings.Replace(page, "<!--favicon-->", line, 1)
}

// withVersion fills the page's version line, or removes it when there's
// no version to show.
func withVersion(page, version string) string {
	line := ""
	if version != "" {
		line = `<div class="version">version ` + html.EscapeString(version) + `</div>`
	}
	return strings.Replace(page, "<!--version-->", line, 1)
}

// signInTokens are the code exchange's tokens, the ID token checked.
type signInTokens struct {
	tokenResponse
	Claims *IDClaims
}

// exchangeCode redeems the authorization code and checks the ID token.
func exchangeCode(ctx context.Context, tokenClient, plain *http.Client, p *provider, clientID, nonce string, form url.Values) (*signInTokens, error) {
	tr, err := postToken(ctx, tokenClient, p.TokenEndpoint, form)
	if err != nil {
		return nil, err
	}
	if tr.IDToken == "" {
		return nil, errors.New("the token response has no ID token")
	}
	claims, err := verifyIDToken(ctx, plain, p, clientID, nonce, tr.IDToken, tr.AccessToken, time.Now())
	if err != nil {
		return nil, err
	}
	return &signInTokens{tokenResponse: *tr, Claims: claims}, nil
}

// PromptAuto sends no prompt parameter, so Entra can sign the user in
// silently with the browser's existing session (single sign-on).
const PromptAuto = "auto"

func prompts(p string) []string {
	switch p {
	case "":
		return []string{"select_account"}
	case PromptAuto:
		return nil
	}
	return []string{p}
}

// firstLine trims the trace and correlation IDs Entra appends to
// error_description on new lines.
func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

func randomString() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func jwkThumbprint(raw json.RawMessage) string {
	var jwk jose.JSONWebKey
	if err := json.Unmarshal(raw, &jwk); err != nil || !jwk.Valid() {
		return ""
	}
	t, err := dpop.Thumbprint(&jwk)
	if err != nil {
		return ""
	}
	return t
}

// pkceChallenge is PKCE's S256 code challenge for verifier.
func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
