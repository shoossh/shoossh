// Package entra signs a user in to Microsoft Entra ID as an OpenID Connect
// public client and gets proof-of-possession access tokens for an API.
//
// Step 1, Login, runs the authorization code flow with PKCE in the user's
// browser, with a loopback redirect. Step 2, RequestAPIToken, uses the refresh
// token from step 1 to get an access token for an API the app registration has
// permission to call. Both token requests prove possession of the same key.
//
// shoossh supports two proof-of-possession schemes:
//
//   - SchemeSHR, the default: Entra's signed-HTTP-request PoP, as used by MSAL.
//     Token requests carry token_type=pop and req_cnf naming the key, and Entra
//     returns token_type "pop" with cnf.kid set to the key's thumbprint.
//   - SchemeDPoP: standard DPoP (RFC 9449). Each token request carries a DPoP
//     proof, and a server that supports it returns token_type "DPoP" with
//     cnf.jkt. In testing (December 2026) Entra ignored DPoP for a public
//     client and issued bearer tokens.
//
// Neither scheme binds Entra's refresh token to the key. With SHR the token
// request only names the key and Entra can't check possession of it, so a
// copied refresh token can get access tokens bound to any key. The refresh
// token must be kept secret on its own.
//
// The login flow is adapted from OpenPubkey's StandardOp (Apache-2.0), the
// provider opkssh uses. Its OpenID Connect parts (discovery, the code
// exchange, the ID token's checks) are shoossh's own, on go-jose.
package entra

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Scheme selects how tokens are bound to the key.
type Scheme string

const (
	SchemeDPoP Scheme = "dpop"
	SchemeSHR  Scheme = "shr"
)

// ParseScheme parses a scheme name.
func ParseScheme(s string) (Scheme, error) {
	switch Scheme(strings.ToLower(s)) {
	case SchemeDPoP:
		return SchemeDPoP, nil
	case SchemeSHR:
		return SchemeSHR, nil
	}
	return "", fmt.Errorf("unknown proof-of-possession scheme %q (want dpop or shr)", s)
}

// expectedTokenType is the token_type Entra returns for a bound token.
func (s Scheme) expectedTokenType() string {
	if s == SchemeSHR {
		return "pop"
	}
	return "DPoP"
}

// LoginScopes are the scopes requested at sign-in. offline_access is needed
// for the refresh token that step 2 uses.
var LoginScopes = []string{"openid", "profile", "email", "offline_access"}

// Config describes the Entra app registration and how to sign in.
type Config struct {
	// TenantID is the directory (tenant) ID, a GUID. Entra's discovery document
	// for a domain name or "organizations" names a different issuer, so the
	// tenant ID is required.
	TenantID string
	// ClientID is the application (client) ID of a public client registration.
	ClientID string
	// Scheme is the proof-of-possession scheme. Defaults to SchemeSHR.
	Scheme Scheme

	// NoRefresh, if set, signs in without asking for a refresh token. The
	// browser gets an access token for each of these API scopes instead,
	// one after the other: an access token is for one scope's use alone.
	// The first must work; the rest may not. Only for SchemeSHR.
	NoRefresh []string

	// Issuer overrides the issuer derived from TenantID. For tests.
	Issuer string
	// RedirectPort, if set, is the local port for the sign-in callback, for
	// example one forwarded over SSH from the computer with the browser.
	RedirectPort int

	// RedirectURIs, if set, are loopback redirect URIs with fixed ports,
	// tried in order. By default the sign-in uses any free port on
	// http://localhost, which Entra accepts for a registered
	// http://localhost/login-callback.
	RedirectURIs []string
	// Prompt is the OIDC prompt parameter. Defaults to "select_account";
	// PromptAuto sends none, for single sign-on.
	Prompt string
	// LoginHint, if set, is sent as login_hint: the account to sign in
	// with, so Entra needn't ask when the browser holds several.
	LoginHint string
	// OpenURL opens the sign-in page. If nil, the URL is only printed.
	OpenURL func(string) error
	// Out receives messages for the user, such as the sign-in URL.
	Out io.Writer
	// HTTPClient is the base client for requests to Entra. Defaults to
	// http.DefaultClient's transport.
	HTTPClient *http.Client
	// CallbackHTML is shown in the browser after sign-in.
	CallbackHTML string
	// Version, if set, is shown on the default page after sign-in, so the
	// user can see which shoossh signed them in.
	Version string
	// Favicon, if set, is the default page's icon: a data: URI, so the page
	// still loads nothing from the network.
	Favicon string
}

// IssuerURL returns the OIDC issuer for the configuration.
func (c *Config) IssuerURL() string {
	if c.Issuer != "" {
		return c.Issuer
	}
	return "https://login.microsoftonline.com/" + c.TenantID + "/v2.0"
}

func (c *Config) scheme() Scheme {
	if c.Scheme == "" {
		return SchemeSHR
	}
	return c.Scheme
}

func (c *Config) baseTransport() http.RoundTripper {
	if c.HTTPClient != nil && c.HTTPClient.Transport != nil {
		return c.HTTPClient.Transport
	}
	return http.DefaultTransport
}

func (c *Config) out() io.Writer {
	if c.Out == nil {
		return io.Discard
	}
	return c.Out
}

// reqCnf is the req_cnf parameter of Entra's SHR PoP scheme: the base64url
// JSON {"kid": <JWK thumbprint>}, as MSAL sends it for a software key.
func reqCnf(thumbprint string) string {
	b, _ := json.Marshal(struct {
		KID    string `json:"kid"`
		XMSKSL string `json:"xms_ksl"`
	}{thumbprint, "sw"})
	return base64.RawURLEncoding.EncodeToString(b)
}

// Binding describes how an access token is bound to a key.
type Binding struct {
	TokenType string // token_type from the token response
	// CnfJKT, CnfKID and CnfJWKThumbprint come from the access token's cnf
	// claim, when the access token is a readable JWT.
	CnfJKT           string
	CnfKID           string
	CnfJWKThumbprint string
	// Readable is false when the access token isn't a JWT shoossh can decode.
	Readable bool
}

// BoundTo reports whether the binding names thumbprint.
func (b Binding) BoundTo(thumbprint string) bool {
	return thumbprint != "" && (b.CnfJKT == thumbprint || b.CnfKID == thumbprint || b.CnfJWKThumbprint == thumbprint)
}

// ErrNotBound is returned when Entra issued a token that isn't bound to the key.
type ErrNotBound struct {
	Scheme  Scheme
	Binding Binding
	Want    string
}

func (e *ErrNotBound) Error() string {
	b := e.Binding
	var why string
	switch {
	case !strings.EqualFold(b.TokenType, e.Scheme.expectedTokenType()):
		why = fmt.Sprintf("Entra returned token_type %q instead of %q", b.TokenType, e.Scheme.expectedTokenType())
	case !b.Readable:
		why = "the access token is not a JWT, so its cnf claim can't be checked"
	case b.CnfJKT == "" && b.CnfKID == "" && b.CnfJWKThumbprint == "":
		why = "the access token has no cnf claim"
	default:
		why = fmt.Sprintf("the access token's cnf names a different key (jkt=%q kid=%q)", b.CnfJKT, b.CnfKID)
	}
	return fmt.Sprintf("access token is not bound to this key (%s scheme): %s", e.Scheme, why)
}

// inspect reports how accessToken is bound. It decodes the token without
// verifying its signature: the API's verifier does that. This check only
// catches Entra issuing a bearer token when a bound one was asked for.
// Roles returns the app roles in an access token's roles claim, without
// checking the token: the client uses them only to decide what to offer,
// such as privileged access. Hosts check the token themselves.
func Roles(accessToken string) []string {
	parts := strings.Split(accessToken, ".")
	if len(parts) != 3 {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims struct {
		Roles []string `json:"roles"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return nil
	}
	return claims.Roles
}

func inspect(accessToken, tokenType string) Binding {
	b := Binding{TokenType: tokenType}
	parts := strings.Split(accessToken, ".")
	if len(parts) != 3 {
		return b
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return b
	}
	var claims struct {
		Cnf *struct {
			JKT string          `json:"jkt"`
			KID string          `json:"kid"`
			JWK json.RawMessage `json:"jwk"`
		} `json:"cnf"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return b
	}
	b.Readable = true
	if claims.Cnf != nil {
		b.CnfJKT = claims.Cnf.JKT
		b.CnfKID = claims.Cnf.KID
		if len(claims.Cnf.JWK) > 0 {
			b.CnfJWKThumbprint = jwkThumbprint(claims.Cnf.JWK)
		}
	}
	return b
}

func checkBinding(scheme Scheme, accessToken, tokenType, thumbprint string) (Binding, error) {
	b := inspect(accessToken, tokenType)
	if !strings.EqualFold(tokenType, scheme.expectedTokenType()) || !b.BoundTo(thumbprint) {
		return b, &ErrNotBound{Scheme: scheme, Binding: b, Want: thumbprint}
	}
	return b, nil
}

// expiry converts expires_in to a time.
func expiry(expiresIn int64) time.Time {
	if expiresIn <= 0 {
		return time.Time{}
	}
	return time.Now().Add(time.Duration(expiresIn) * time.Second)
}
