package entra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/shoossh/shoossh/internal/dpop"
)

// Silent sign-in: the authorization code flow without a browser. The
// operating system vouches for the user, as it does for Edge, and the
// access token comes straight from the code: no refresh token is asked for.

// Proof is a header by which the operating system vouches for the user.
// Its value is a credential, good for a few minutes: it's never printed.
type Proof struct{ Name, Value string }

func (p Proof) String() string   { return p.Name + ": [proof]" }
func (p Proof) GoString() string { return p.String() }

// ProofFunc asks the operating system for proofs for a sign-in address. A
// proof may be made for that address alone, so each request asks again.
type ProofFunc func(uri string) ([]Proof, error)

// ErrNoProof means the operating system can't vouch for anyone: it has no
// work account signed in, or doesn't offer this.
var ErrNoProof = errors.New("Windows has no work account signed in that it can vouch for")

// SilentResult is what a silent sign-in gave.
type SilentResult struct {
	Token   *APIToken // never with a refresh token: one sent unasked is dropped
	IDToken string
	Claims  *IDClaims
}

// SilentError is Entra declining to sign the user in without a page.
type SilentError struct {
	Code        string // OAuth error, such as interaction_required
	Description string
	Page        string // the page Entra showed instead, if it did
	Outline     string // that page's structure, for the log; no text or values
}

func (e *SilentError) Error() string {
	if e.Page != "" {
		return strings.TrimSpace(fmt.Sprintf("Entra showed a page instead of answering: %s %s", e.Page, e.Description))
	}
	return fmt.Sprintf("%s: %s", e.Code, firstLine(e.Description))
}

// silentAgent says honestly what this is, and on which system, which
// Conditional Access goes by.
const silentAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) shoossh"

const (
	silentRedirect = "http://localhost/login-callback" // never opened: the code is read from Entra's redirect
	maxSilentHops  = 6
)

// SilentToken signs in with prompt=none and the operating system's proof,
// and exchanges the code for an access token for scopes, bound to prover's
// key. A *SilentError means a browser is needed, and ErrNoProof that this
// computer can't sign in this way; any other error may pass.
func SilentToken(ctx context.Context, cfg Config, prover *dpop.Prover, proofs ProofFunc, scopes []string) (*SilentResult, error) {
	if len(scopes) == 0 {
		return nil, errors.New("no API scope given")
	}
	if cfg.scheme() != SchemeSHR {
		return nil, errors.New("silent sign-in supports only the shr scheme")
	}
	plain := &http.Client{
		Transport:     cfg.baseTransport(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return dpop.ErrEndpointRedirect },
		Timeout:       30 * time.Second,
	}
	p, err := discover(ctx, plain, cfg.IssuerURL())
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery: %w", err)
	}
	var secrets [3]string
	for i := range secrets {
		if secrets[i], err = randomString(); err != nil {
			return nil, err
		}
	}
	state, nonce, verifier := secrets[0], secrets[1], secrets[2]
	params := url.Values{
		"client_id":             {cfg.ClientID},
		"response_type":         {"code"},
		"response_mode":         {"query"},
		"redirect_uri":          {silentRedirect},
		"scope":                 {strings.Join(append([]string{"openid", "profile"}, scopes...), " ")}, // no offline_access
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {pkceChallenge(verifier)},
		"code_challenge_method": {"S256"},
		"prompt":                {"none"},
	}
	if cfg.LoginHint != "" {
		params.Set("login_hint", cfg.LoginHint)
	}

	code, err := silentCode(ctx, plain, p, params, state, proofs)
	var refused *SilentError
	if errors.As(err, &refused) {
		// Entra may want its own nonce inside the proof, to know it's fresh.
		ssoNonce, nonceErr := serverNonce(ctx, plain, p.TokenEndpoint)
		if nonceErr != nil {
			return nil, fmt.Errorf("%w (and no nonce to try again with: %v)", err, nonceErr)
		}
		params.Set("sso_nonce", ssoNonce)
		code, err = silentCode(ctx, plain, p, params, state, proofs)
	}
	if err != nil {
		return nil, err
	}
	tokens, err := exchangeCode(ctx, plain, plain, p, cfg.ClientID, nonce, url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {cfg.ClientID},
		"redirect_uri":  {silentRedirect},
		"code_verifier": {verifier},
		"code":          {code},
		"scope":         params["scope"],
		"token_type":    {"pop"},
		"req_cnf":       {reqCnf(prover.Thumbprint())},
	})
	var te *TokenError
	if errors.As(err, &te) && te.Status < 500 && te.Status != http.StatusTooManyRequests {
		return nil, &SilentError{Code: te.Code, Description: te.Description}
	}
	if err != nil {
		return nil, fmt.Errorf("code exchange: %w", err)
	}
	res := &SilentResult{IDToken: tokens.IDToken, Claims: tokens.Claims}
	res.Token, err = tokens.apiToken(prover.Thumbprint())
	return res, err
}

// apiToken is the exchange's access token, when its scopes were an API's.
// The error is *ErrNotBound if it isn't bound to thumbprint's key.
func (t *signInTokens) apiToken(thumbprint string) (*APIToken, error) {
	tok := &APIToken{AccessToken: t.AccessToken, TokenType: t.TokenType, Scope: t.Scope, ExpiresAt: expiry(t.ExpiresIn)}
	var err error
	tok.Binding, err = checkBinding(SchemeSHR, t.AccessToken, t.TokenType, thumbprint)
	return tok, err
}

// silentCode asks for the code, following Entra's redirects itself. The
// proof goes only to the authorization endpoint's own scheme and host, and
// the redirect back to shoossh is read, not followed.
func silentCode(ctx context.Context, plain *http.Client, p *provider, params url.Values, state string, proofs ProofFunc) (string, error) {
	start, err := p.authURL(params)
	if err != nil {
		return "", err
	}
	home, err := url.Parse(start)
	if err != nil {
		return "", err
	}
	jar, err := cookiejar.New(nil) // Entra's own, for this attempt only
	if err != nil {
		return "", err
	}
	client := &http.Client{
		Transport:     plain.Transport,
		Timeout:       plain.Timeout,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	at := home
	for range maxSilentHops {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, at.String(), nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("User-Agent", silentAgent)
		req.Header.Set("Accept", "text/html,application/xhtml+xml")
		ps, err := proofs(at.String())
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrNoProof, err)
		}
		if len(ps) == 0 {
			return "", ErrNoProof
		}
		for _, pr := range ps {
			req.Header.Add(pr.Name, pr.Value)
		}
		resp, err := client.Do(req)
		if err != nil {
			// Without the address: after a redirect it may hold session details.
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err
			}
			return "", fmt.Errorf("sign-in request: %w", err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
		resp.Body.Close()
		if err != nil {
			return "", err
		}
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return "", fmt.Errorf("sign-in request: HTTP %d", resp.StatusCode) // their trouble, not the user's
		}
		var next *url.URL
		if resp.StatusCode < 300 || resp.StatusCode > 399 {
			// A page may only pass the browser on, by script or a link.
			if next = pageTarget(body, home); next == nil {
				return "", &SilentError{Page: pageName(body, resp.StatusCode), Description: pageError(body), Outline: pageOutline(body)}
			}
		} else if next, err = resp.Location(); err != nil {
			return "", err
		}
		if next.Scheme+"://"+next.Host+next.Path == silentRedirect {
			q := next.Query()
			switch {
			case q.Get("state") != state:
				return "", errors.New("Entra's answer isn't for this sign-in (state mismatch)")
			case q.Get("error") == "server_error", q.Get("error") == "temporarily_unavailable":
				return "", fmt.Errorf("sign-in request: %s", q.Get("error"))
			case q.Get("error") != "":
				return "", &SilentError{Code: q.Get("error"), Description: q.Get("error_description")}
			case q.Get("code") == "":
				return "", errors.New("Entra's answer has no code")
			}
			return q.Get("code"), nil
		}
		if next.Scheme != home.Scheme || next.Host != home.Host {
			return "", &SilentError{Page: "a redirect to " + next.Host, Description: "(the proof isn't sent there)"}
		}
		at = next
	}
	return "", &SilentError{Page: "too many redirects"}
}

// serverNonce gets a nonce for the proof from the token endpoint
// (grant_type=srv_challenge, MS-OAPXBC).
func serverNonce(ctx context.Context, client *http.Client, endpoint string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader("grant_type=srv_challenge"))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var v struct{ Nonce string }
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(&v); err != nil || v.Nonce == "" {
		return "", fmt.Errorf("no nonce in the answer (HTTP %d)", resp.StatusCode)
	}
	return v.Nonce, nil
}

var (
	pageURLRE   = regexp.MustCompile(`(?:https?://|/)[^\s"'<>\\]+`)
	guidRE      = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}`)
	titleRE     = regexp.MustCompile(`(?i)<title[^>]*>\s*([A-Za-z0-9 .,'-]{1,80})`)
	pgidRE      = regexp.MustCompile(`"pgid":"([A-Za-z0-9_.-]{1,60})"`)
	actionRE    = regexp.MustCompile(`(?i)<form[^>]*\saction="([^"]+)"`)
	inputRE     = regexp.MustCompile(`(?i)<input[^>]*\sname="([A-Za-z0-9_.-]{1,40})"`)
	configURLRE = regexp.MustCompile(`"(url[A-Za-z]{1,40})":"([^"]+)"`)
	scriptURLRE = regexp.MustCompile(`location(?:\.href)?\s*(?:=|\.replace\(|\.assign\()\s*["']([^"']+)["']`)
)

// plainPage undoes the escaping of addresses in scripts and attributes.
func plainPage(body []byte) string {
	return html.UnescapeString(strings.NewReplacer(`\u0026`, "&", `\x26`, "&", `\/`, "/", `\u003a`, ":", `\u002f`, "/", `\u003d`, "=", `\u003f`, "?").Replace(string(body)))
}

// pageTarget finds where a page sends the browser, if that's Entra's answer
// to shoossh, or its own sign-in address with a nonce for the proof. Any
// other address in a page is left alone.
func pageTarget(body []byte, home *url.URL) *url.URL {
	for _, raw := range pageURLRE.FindAllString(plainPage(body), -1) {
		u, err := home.Parse(raw)
		if err != nil {
			continue
		}
		q := u.Query()
		if u.Scheme+"://"+u.Host+u.Path == silentRedirect && (q.Has("code") || q.Has("error")) ||
			u.Scheme == home.Scheme && u.Host == home.Host && u.Path == home.Path && q.Get("sso_nonce") != "" && q.Get("client_id") == home.Query().Get("client_id") {
			return u
		}
	}
	return nil
}

// outline is an address without its IDs, and with its parameters' names only.
func outline(u *url.URL) string {
	var names []string
	for k := range u.Query() {
		names = append(names, k)
	}
	slices.Sort(names)
	s := u.Host + guidRE.ReplaceAllString(u.Path, "<id>")
	if len(names) > 0 {
		s += "?" + strings.Join(names, "&")
	}
	return s
}

// pageOutline describes a page's structure: its name, its error number, and
// where its forms and scripts lead. Never its text or any value in it.
func pageOutline(body []byte) string {
	text := plainPage(body)
	out := []string{fmt.Sprintf("%d bytes", len(body))}
	for _, f := range []struct {
		name string
		re   *regexp.Regexp
	}{{"title", titleRE}, {"pgid", pgidRE}} {
		if m := f.re.FindStringSubmatch(text); m != nil {
			out = append(out, fmt.Sprintf("%s %q", f.name, strings.TrimSpace(m[1])))
		}
	}
	if e := pageError(body); e != "" {
		out = append(out, e)
	}
	target := func(what, raw string) {
		if u, err := url.Parse(raw); err == nil && len(out) < 20 {
			out = append(out, what+" "+outline(u))
		}
	}
	for _, m := range actionRE.FindAllStringSubmatch(text, -1) {
		target("form to", m[1])
	}
	var inputs []string
	for _, m := range inputRE.FindAllStringSubmatch(text, 20) {
		inputs = append(inputs, m[1])
	}
	if len(inputs) > 0 {
		out = append(out, "fields "+strings.Join(inputs, ","))
	}
	for _, m := range scriptURLRE.FindAllStringSubmatch(text, -1) {
		target("script to", m[1])
	}
	for _, m := range configURLRE.FindAllStringSubmatch(text, -1) {
		switch m[1] {
		case "urlLogin", "urlPost", "urlResume", "urlReset", "urlSkipRedirect":
			target(m[1], m[2])
		}
	}
	return strings.Join(out, "; ")
}

var (
	pageIDRE  = regexp.MustCompile(`<meta name="PageID" content="([A-Za-z0-9_.-]{1,60})"`)
	pageErrRE = regexp.MustCompile(`"(?:sErrorCode|iErrorCode)":"?([0-9]{4,10})`)
	pageStsRE = regexp.MustCompile(`AADSTS[0-9]{4,10}`)
)

// pageName and pageError pick out which page Entra showed and its error
// number. Nothing else of a page is reported: it may hold session details.
func pageName(body []byte, status int) string {
	if m := pageIDRE.FindSubmatch(body); m != nil {
		return string(m[1])
	}
	return fmt.Sprintf("an unnamed page (HTTP %d)", status)
}

func pageError(body []byte) string {
	if m := pageStsRE.Find(body); m != nil {
		return string(m)
	}
	if m := pageErrRE.FindSubmatch(body); m != nil {
		return "AADSTS" + string(m[1])
	}
	return ""
}
