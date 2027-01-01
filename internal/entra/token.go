package entra

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/shoossh/shoossh/internal/dpop"
)

// APIToken is an access token for an API, bound to the key.
type APIToken struct {
	AccessToken string    `json:"access_token"`
	TokenType   string    `json:"token_type"`
	Scope       string    `json:"scope,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
	// RefreshToken is the replacement refresh token, if Entra rotated it.
	RefreshToken RefreshToken `json:"-"`
	Binding      Binding      `json:"binding"`
}

// TokenError is an OAuth error response from the token endpoint.
type TokenError struct {
	Status      int
	Code        string `json:"error"`
	Description string `json:"error_description"`
	Codes       []int  `json:"error_codes"`
}

func (e *TokenError) Error() string {
	desc := e.Description
	// Entra appends trace and correlation IDs, sometimes on new lines.
	for _, sep := range []string{"\r\n", "\n", " Trace ID:"} {
		if i := strings.Index(desc, sep); i >= 0 {
			desc = desc[:i]
		}
	}
	if e.Code == "" {
		return fmt.Sprintf("token endpoint returned HTTP %d", e.Status)
	}
	return fmt.Sprintf("token endpoint: %s: %s", e.Code, desc)
}

// RequestAPIToken uses a refresh token to get a bound access token for an API
// (step 2). scopes are the API's scopes, such as
// "api://<api-app-id>/ssh.login", and must be granted to the app registration.
//
// Entra refresh tokens are valid for any resource the app may call, so
// requesting a different API's scope with the refresh token is how a public
// client exchanges its sign-in for an API token. (RFC 8693 token exchange and
// on-behalf-of need a confidential client.)
//
// The refresh token goes only to the address it came from, and redirects
// aren't followed. Its replacement is tied to the same address.
//
// The returned token's type and cnf claim are checked against the key. If
// Entra issued an unbound token, the token is still returned, together with an
// *ErrNotBound error, so callers can report it.
func RequestAPIToken(ctx context.Context, cfg Config, prover *dpop.Prover, rt RefreshToken, scopes []string) (*APIToken, error) {
	if len(scopes) == 0 {
		return nil, errors.New("no API scope given")
	}
	if rt.IsZero() {
		return nil, errors.New("no refresh token")
	}
	scheme := cfg.scheme()
	base := onlyTo{endpoint: rt.endpoint, base: cfg.baseTransport()}

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {cfg.ClientID},
		"refresh_token": {rt.token},
		"scope":         {strings.Join(append(slices.Clone(scopes), "offline_access"), " ")},
	}

	var client *http.Client
	switch scheme {
	case SchemeDPoP:
		t := &dpop.Transport{Base: base, Prover: prover}
		if err := t.SetTokenEndpoint(rt.endpoint); err != nil {
			return nil, err
		}
		client = t.Client()
	case SchemeSHR:
		form.Set("token_type", "pop")
		form.Set("req_cnf", reqCnf(prover.Thumbprint()))
		client = &http.Client{
			Transport: base,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return dpop.ErrEndpointRedirect
			},
		}
	default:
		return nil, fmt.Errorf("unknown scheme %q", scheme)
	}

	tr, err := postToken(ctx, client, rt.endpoint, form)
	if err != nil {
		return nil, err
	}
	if tr.AccessToken == "" {
		return nil, errors.New("token response has no access_token")
	}
	tok := &APIToken{
		AccessToken:  tr.AccessToken,
		TokenType:    tr.TokenType,
		Scope:        tr.Scope,
		ExpiresAt:    expiry(tr.ExpiresIn),
		RefreshToken: RefreshToken{token: tr.RefreshToken, endpoint: rt.endpoint},
	}
	tok.Binding, err = checkBinding(scheme, tr.AccessToken, tr.TokenType, prover.Thumbprint())
	return tok, err
}

func equalFold(a, b string) bool { return strings.EqualFold(a, b) }
