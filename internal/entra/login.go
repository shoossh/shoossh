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
	RefreshToken RefreshToken
	// Tokens are the access tokens by scope, with Config.NoRefresh, and no
	// RefreshToken. Only the first scope's is sure to be there.
	Tokens map[string]*APIToken
	// PoPHonoured reports whether Entra answered the sign-in with the token
	// type the scheme asks for, a sign that it honours the PoP request. It
	// says nothing about the refresh token, which Entra doesn't bind.
	PoPHonoured bool
	// LoginTokenType is the token_type of the sign-in response.
	LoginTokenType string
}

// nextTokenLimit is how long Login waits for the browser to fetch each
// access token after the first. Entra answers at once, or shows a page that
// never comes back.
const nextTokenLimit = 20 * time.Second

// signInLeg is one trip of the browser to Entra and back: an authorization
// code of its own, for one API's scope or for a refresh token.
type signInLeg struct {
	scope                  string // the API scope; "" for a refresh token
	state, nonce, verifier string
	params                 url.Values
	authURL                string
}

// Login signs the user in through the browser and returns their ID token and
// a refresh token, or access tokens with cfg.NoRefresh. Every token request proves possession of prover's key.
func Login(ctx context.Context, cfg Config, prover *dpop.Prover) (*LoginResult, error) {
	scheme := cfg.scheme()
	if len(cfg.NoRefresh) > 0 && scheme != SchemeSHR {
		return nil, errors.New("signing in without a refresh token supports only the shr scheme")
	}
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
	scopes := cfg.NoRefresh
	if len(scopes) == 0 {
		scopes = []string{""}
	}
	legs := make([]*signInLeg, len(scopes))
	for i, scope := range scopes {
		leg := &signInLeg{scope: scope}
		// PKCE (RFC 7636): 32 random bytes, base64url, as the verifier.
		for _, v := range []*string{&leg.state, &leg.nonce, &leg.verifier} {
			if *v, err = randomString(); err != nil {
				return nil, err
			}
		}
		legs[i] = leg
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

	chTokens := make(chan *signInTokens, len(legs)) // nil: that leg failed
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

	for i, leg := range legs {
		wanted := strings.Join(LoginScopes, " ")
		if leg.scope != "" {
			wanted = "openid profile " + leg.scope // no offline_access
		}
		leg.params = url.Values{
			"client_id":             {cfg.ClientID},
			"response_type":         {"code"},
			"redirect_uri":          {redirectURI.String()},
			"scope":                 {wanted},
			"state":                 {leg.state},
			"nonce":                 {leg.nonce},
			"code_challenge":        {pkceChallenge(leg.verifier)},
			"code_challenge_method": {"S256"},
		}
		if i > 0 {
			leg.params.Set("prompt", "none") // the user has just signed in
			continue
		}
		if pr := prompts(cfg.Prompt); len(pr) > 0 {
			leg.params.Set("prompt", strings.Join(pr, " "))
		}
		if cfg.LoginHint != "" {
			leg.params.Set("login_hint", cfg.LoginHint)
		}
	}
	// A public client: client_id in the body, never a secret.
	exchange := url.Values{
		"grant_type":   {"authorization_code"},
		"client_id":    {cfg.ClientID},
		"redirect_uri": {redirectURI.String()},
	}
	switch scheme {
	case SchemeDPoP:
		// Bind the authorization code to the key (RFC 9449, section 10).
		legs[0].params.Set("dpop_jkt", prover.Thumbprint())
	case SchemeSHR:
		exchange.Set("token_type", "pop")
		exchange.Set("req_cnf", reqCnf(prover.Thumbprint()))
	}
	if legs[0].authURL, err = p.authURL(legs[0].params); err != nil {
		return nil, err
	}

	callbackHTML := cfg.CallbackHTML
	if callbackHTML == "" {
		callbackHTML = withFavicon(withVersion(defaultCallbackHTML, cfg.Version), cfg.Favicon)
	}
	var exchanged sync.Mutex // one code exchange at a time, and one per leg
	at := 0                  // the leg the browser is on
	mux := http.NewServeMux()
	mux.HandleFunc("/login/", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.URL.Path), []byte(loginPath)) != 1 {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, legs[0].authURL, http.StatusFound)
	})
	mux.HandleFunc(redirectURI.Path, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		// A request without our state didn't come from this sign-in: reject
		// it, and keep waiting for the real callback.
		n := -1
		for i, leg := range legs {
			if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(leg.state)) == 1 {
				n = i
			}
		}
		if n < 0 {
			http.Error(w, "This sign-in link has expired or belongs to another sign-in. Start again from shoossh.", http.StatusBadRequest)
			return
		}
		exchanged.Lock()
		defer exchanged.Unlock()
		if n != at {
			http.Error(w, "This sign-in has already completed.", http.StatusConflict)
			return
		}
		at++
		leg := legs[n]
		var tokens *signInTokens
		if e := q.Get("error"); e != "" {
			if n == 0 {
				http.Error(w, "Sign-in failed: "+e, http.StatusBadRequest)
				sendErr(fmt.Errorf("sign-in failed: %s: %s", e, firstLine(q.Get("error_description"))))
				return
			}
		} else {
			form := url.Values{"code": {q.Get("code")}, "code_verifier": {leg.verifier}}
			if leg.scope != "" {
				form.Set("scope", leg.params.Get("scope"))
			}
			for k, v := range exchange {
				form[k] = v
			}
			var err error
			tokens, err = exchangeCode(r.Context(), tokenClient, plain, p, cfg.ClientID, leg.nonce, form)
			if err != nil && n == 0 {
				http.Error(w, "Sign-in failed. See shoossh for details.", http.StatusBadGateway)
				sendErr(fmt.Errorf("sign-in failed: code exchange: %w", err))
				return
			}
		}
		chTokens <- tokens // room for every leg
		if n == 0 && len(legs) > 1 && tokens.Claims.PreferredUsername != "" {
			for _, later := range legs[1:] {
				later.params.Set("login_hint", tokens.Claims.PreferredUsername)
			}
		}
		if n+1 < len(legs) {
			if next, err := p.authURL(legs[n+1].params); err == nil {
				http.Redirect(w, r, next, http.StatusFound)
				return
			}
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

	if len(cfg.NoRefresh) > 0 {
		return withoutRefresh(ctx, legs, tokens, chTokens, prover.Thumbprint())
	}
	if tokens.RefreshToken == "" {
		return nil, errors.New("Entra returned no refresh token; check that the app registration allows public client flows and that offline_access was granted")
	}
	result := &LoginResult{
		IDToken:        tokens.IDToken,
		Claims:         tokens.Claims,
		RefreshToken:   RefreshToken{token: tokens.RefreshToken, endpoint: tokenEndpoint},
		LoginTokenType: tokens.TokenType,
	}
	result.PoPHonoured = tokens.TokenType != "" && equalFold(tokens.TokenType, scheme.expectedTokenType())
	return result, nil
}

// withoutRefresh is Login's result for cfg.NoRefresh: first is the first
// leg's tokens, and the rest come on more. A refresh token sent unasked is
// dropped.
func withoutRefresh(ctx context.Context, legs []*signInLeg, first *signInTokens, more <-chan *signInTokens, thumbprint string) (*LoginResult, error) {
	tok, err := first.apiToken(thumbprint)
	if err != nil {
		return nil, err
	}
	result := &LoginResult{IDToken: first.IDToken, Claims: first.Claims, LoginTokenType: first.TokenType, PoPHonoured: true,
		Tokens: map[string]*APIToken{legs[0].scope: tok}}
	for _, leg := range legs[1:] {
		select {
		case <-ctx.Done():
			return result, nil
		case <-time.After(nextTokenLimit):
			return result, nil
		case t := <-more:
			if t == nil || t.Claims.Subject != first.Claims.Subject {
				continue // rejected, or not the same person
			}
			if tok, err := t.apiToken(thumbprint); err == nil {
				result.Tokens[leg.scope] = tok
			}
		}
	}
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
