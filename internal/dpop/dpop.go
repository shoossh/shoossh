// Package dpop implements OAuth 2.0 Demonstrating Proof of Possession
// (RFC 9449) proofs and an HTTP transport that attaches them to token
// endpoint requests.
package dpop

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"
)

const (
	// ProofType is the typ header of a DPoP proof JWT.
	ProofType = "dpop+jwt"
	// Header is the HTTP header that carries a DPoP proof.
	Header = "DPoP"
	// NonceHeader is the HTTP header a server uses to supply a DPoP nonce.
	NonceHeader = "DPoP-Nonce"
)

// Claims are the claims of a DPoP proof JWT (RFC 9449, section 4.2).
type Claims struct {
	JTI   string `json:"jti"`
	HTM   string `json:"htm"`
	HTU   string `json:"htu"`
	IAT   int64  `json:"iat"`
	Nonce string `json:"nonce,omitempty"`
	ATH   string `json:"ath,omitempty"`
}

// Prover signs DPoP proofs with one key.
type Prover struct {
	signer     jose.Signer
	alg        jose.SignatureAlgorithm
	publicJWK  jose.JSONWebKey
	thumbprint string
	now        func() time.Time
}

// NewProver returns a Prover for key. The key may be any crypto.Signer, such as
// a TPM-backed one, as long as its public key is ECDSA P-256/384/521, Ed25519
// or RSA.
func NewProver(key crypto.Signer) (*Prover, error) {
	alg, err := algorithmFor(key.Public())
	if err != nil {
		return nil, err
	}
	opaque := cryptosigner.Opaque(key)
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: alg, Key: opaque},
		(&jose.SignerOptions{EmbedJWK: true}).WithType(ProofType),
	)
	if err != nil {
		return nil, fmt.Errorf("dpop signer: %w", err)
	}
	jwk := jose.JSONWebKey{Key: key.Public(), Algorithm: string(alg)}
	thumbprint, err := Thumbprint(&jwk)
	if err != nil {
		return nil, err
	}
	return &Prover{signer: signer, alg: alg, publicJWK: jwk, thumbprint: thumbprint, now: time.Now}, nil
}

// Thumbprint returns the key's RFC 7638 SHA-256 JWK thumbprint, base64url
// encoded without padding. This is the value servers put in cnf.jkt.
func (p *Prover) Thumbprint() string { return p.thumbprint }

// PublicJWK returns the public key as a JWK.
func (p *Prover) PublicJWK() jose.JSONWebKey { return p.publicJWK }

// Algorithm returns the JWS algorithm the prover signs with.
func (p *Prover) Algorithm() jose.SignatureAlgorithm { return p.alg }

// Proof signs a DPoP proof for an HTTP request. nonce is the latest value the
// server sent in DPoP-Nonce, if any. accessToken is set only when the proof
// accompanies an access token sent to a resource server; it adds the ath claim.
func (p *Prover) Proof(method, rawURL, nonce, accessToken string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("dpop htu: %w", err)
	}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	claims := Claims{
		JTI:   base64.RawURLEncoding.EncodeToString(jti),
		HTM:   strings.ToUpper(method),
		HTU:   HTU(u),
		IAT:   p.now().Unix(),
		Nonce: nonce,
	}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		claims.ATH = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signed, err := p.signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("dpop sign: %w", err)
	}
	return signed.CompactSerialize()
}

// Thumbprint returns the RFC 7638 SHA-256 thumbprint of jwk, base64url encoded
// without padding.
func Thumbprint(jwk *jose.JSONWebKey) (string, error) {
	sum, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("jwk thumbprint: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(sum), nil
}

// HTU returns the htu value for u: the URI without query or fragment
// (RFC 9449, section 4.2).
func HTU(u *url.URL) string {
	n := *u
	n.User = nil
	n.RawQuery = ""
	n.ForceQuery = false
	n.Fragment = ""
	n.RawFragment = ""
	return n.String()
}

// sameEndpoint compares two URLs after the normalization of RFC 3986, sections
// 6.2.2 and 6.2.3: case-insensitive scheme and host, default port removed, and
// query and fragment ignored.
func sameEndpoint(a, b *url.URL) bool {
	return normalize(a) == normalize(b)
}

func normalize(u *url.URL) string {
	n := *u
	n.Scheme = strings.ToLower(n.Scheme)
	n.Host = strings.ToLower(n.Host)
	if (n.Scheme == "https" && n.Port() == "443") || (n.Scheme == "http" && n.Port() == "80") {
		n.Host = n.Host[:strings.LastIndex(n.Host, ":")]
	}
	if n.Path == "" {
		n.Path = "/"
	}
	return HTU(&n)
}

func algorithmFor(pub crypto.PublicKey) (jose.SignatureAlgorithm, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return jose.ES256, nil
		case elliptic.P384():
			return jose.ES384, nil
		case elliptic.P521():
			return jose.ES512, nil
		}
		return "", fmt.Errorf("dpop: unsupported EC curve %s", k.Curve.Params().Name)
	case ed25519.PublicKey:
		return jose.EdDSA, nil
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return "", fmt.Errorf("dpop: RSA key of %d bits is too small", k.N.BitLen())
		}
		return jose.PS256, nil
	}
	return "", fmt.Errorf("dpop: unsupported key type %T", pub)
}

// ErrEndpointRedirect is returned when a token endpoint request is redirected.
// Following the redirect would resend the authorization code or refresh token
// to another URL.
var ErrEndpointRedirect = errors.New("dpop: rejecting a redirect from the token endpoint")

// Transport is an http.RoundTripper that adds a DPoP proof to every POST to the
// token endpoint and handles the server's nonce challenge (RFC 9449, section
// 8): when the server answers use_dpop_nonce with a DPoP-Nonce header, the
// request is signed again with that nonce and retried once. Requests to any
// other URL pass through unchanged.
type Transport struct {
	Base   http.RoundTripper
	Prover *Prover

	mu            sync.Mutex
	tokenEndpoint *url.URL
	nonce         string
}

// SetTokenEndpoint sets the only URL that proofs are signed for. It may be set
// after the transport is in use, for example once OIDC discovery has run.
func (t *Transport) SetTokenEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return fmt.Errorf("dpop: invalid token endpoint %q", endpoint)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tokenEndpoint = u
	return nil
}

// Client returns an http.Client that uses the transport and rejects redirects
// from the token endpoint.
func (t *Transport) Client() *http.Client {
	return &http.Client{
		Transport: t,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 0 && t.isTokenEndpoint(via[0]) {
				return ErrEndpointRedirect
			}
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		},
	}
}

func (t *Transport) isTokenEndpoint(req *http.Request) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.tokenEndpoint != nil && req.Method == http.MethodPost && sameEndpoint(req.URL, t.tokenEndpoint)
}

func (t *Transport) base() http.RoundTripper {
	if t.Base != nil {
		return t.Base
	}
	return http.DefaultTransport
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.isTokenEndpoint(req) {
		return t.base().RoundTrip(req)
	}

	resp, err := t.send(req, t.currentNonce())
	if err != nil {
		return nil, err
	}
	nonce := resp.Header.Get(NonceHeader)
	if nonce == "" {
		return resp, nil
	}
	t.setNonce(nonce)

	retry, err := isNonceChallenge(resp)
	if err != nil || !retry {
		return resp, err
	}
	if req.Body != nil && req.GetBody == nil {
		return resp, nil // body can't be replayed; let the caller see the challenge
	}
	_ = resp.Body.Close()

	retryReq := req.Clone(req.Context())
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		retryReq.Body = body
	}
	resp, err = t.send(retryReq, nonce)
	if err == nil {
		if n := resp.Header.Get(NonceHeader); n != "" {
			t.setNonce(n)
		}
	}
	return resp, err
}

func (t *Transport) send(req *http.Request, nonce string) (*http.Response, error) {
	t.mu.Lock()
	htu := t.tokenEndpoint.String()
	t.mu.Unlock()
	proof, err := t.Prover.Proof(req.Method, htu, nonce, "")
	if err != nil {
		return nil, err
	}
	out := req.Clone(req.Context())
	out.Header.Set(Header, proof)
	return t.base().RoundTrip(out)
}

func (t *Transport) currentNonce() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.nonce
}

func (t *Transport) setNonce(n string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.nonce = n
}

// isNonceChallenge reports whether resp is a use_dpop_nonce error. It reads the
// body and puts it back so the caller can still read it.
func isNonceChallenge(resp *http.Response) (bool, error) {
	if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusUnauthorized {
		return false, nil
	}
	if strings.Contains(resp.Header.Get("WWW-Authenticate"), "use_dpop_nonce") {
		return true, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &e)
	return e.Error == "use_dpop_nonce", nil
}
