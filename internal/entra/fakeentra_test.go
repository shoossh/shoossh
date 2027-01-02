package entra

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/shoossh/shoossh/internal/dpop"
)

// fakeEntra is a strict stand-in for the Entra v2 endpoints. It checks PKCE,
// DPoP proofs (signature, typ, htm, htu, iat, jti, nonce) or SHR req_cnf, and
// binds codes and refresh tokens to the key that proved possession.
type fakeEntra struct {
	t        *testing.T
	srv      *httptest.Server
	key      *rsa.PrivateKey
	tenant   string
	clientID string

	// Behaviour.
	scheme       Scheme // binding the server honours; "" issues bearer tokens
	requireNonce bool
	// noRefresh: sign-ins must ask for an API's scope and no refresh token;
	// refuseNext rejects those with prompt=none.
	noRefresh, refuseNext bool

	mu                 sync.Mutex
	nonce              string
	codes              map[string]*authCode
	refreshTokens      map[string]string // refresh token -> bound key thumbprint
	seenJTI            map[string]bool
	nonceRetries       int
	authorizeDPoPJKT   string
	authorizePrompt    string
	authorizeHasPrompt bool
}

type authCode struct {
	clientID, redirectURI, challenge, nonce, dpopJKT string
}

func newFakeEntra(t *testing.T, scheme Scheme) *fakeEntra {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeEntra{
		t: t, key: key, tenant: "11111111-2222-3333-4444-555555555555", clientID: "client-123",
		scheme: scheme, nonce: "server-nonce-1",
		codes: map[string]*authCode{}, refreshTokens: map[string]string{}, seenJTI: map[string]bool{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/"+f.tenant+"/v2.0/.well-known/openid-configuration", f.discovery)
	mux.HandleFunc("/"+f.tenant+"/discovery/v2.0/keys", f.jwks)
	mux.HandleFunc("/"+f.tenant+"/oauth2/v2.0/authorize", f.authorize)
	mux.HandleFunc("/"+f.tenant+"/oauth2/v2.0/token", f.token)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeEntra) issuer() string        { return f.srv.URL + "/" + f.tenant + "/v2.0" }
func (f *fakeEntra) tokenEndpoint() string { return f.srv.URL + "/" + f.tenant + "/oauth2/v2.0/token" }

func (f *fakeEntra) discovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                f.issuer(),
		"authorization_endpoint":                f.srv.URL + "/" + f.tenant + "/oauth2/v2.0/authorize",
		"token_endpoint":                        f.tokenEndpoint(),
		"jwks_uri":                              f.srv.URL + "/" + f.tenant + "/discovery/v2.0/keys",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"pairwise"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
		"dpop_signing_alg_values_supported":     []string{"ES256"},
	})
}

func (f *fakeEntra) jwks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &f.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"},
	}})
}

func (f *fakeEntra) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != f.clientID || q.Get("response_type") != "code" ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" {
		http.Error(w, "bad authorize request: "+r.URL.RawQuery, http.StatusBadRequest)
		return
	}
	if strings.Contains(" "+q.Get("scope")+" ", " offline_access ") == f.noRefresh || f.noRefresh && strings.Count(q.Get("scope"), "api://") != 1 {
		http.Error(w, "wrong scope: "+q.Get("scope"), http.StatusBadRequest)
		return
	}
	if f.refuseNext && q.Get("prompt") == "none" {
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"error": {"interaction_required"}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
		return
	}
	code := randID()
	f.mu.Lock()
	f.codes[code] = &authCode{
		clientID: q.Get("client_id"), redirectURI: q.Get("redirect_uri"),
		challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), dpopJKT: q.Get("dpop_jkt"),
	}
	f.authorizeDPoPJKT = q.Get("dpop_jkt")
	f.authorizePrompt, f.authorizeHasPrompt = q.Get("prompt"), q.Has("prompt")
	f.mu.Unlock()
	redirect, _ := url.Parse(q.Get("redirect_uri"))
	rq := redirect.Query()
	rq.Set("code", code)
	rq.Set("state", q.Get("state"))
	redirect.RawQuery = rq.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

func (f *fakeEntra) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		oauthError(w, "invalid_request", err.Error())
		return
	}
	if r.PostForm.Get("client_id") != f.clientID {
		oauthError(w, "invalid_client", "wrong client_id")
		return
	}
	if r.PostForm.Has("client_secret") {
		oauthError(w, "invalid_request", "public client sent a client_secret")
		return
	}

	// Work out which key the request proves possession of.
	var jkt string
	switch f.scheme {
	case SchemeDPoP:
		var retry bool
		var err error
		jkt, retry, err = f.checkDPoP(r)
		if retry {
			f.mu.Lock()
			f.nonceRetries++
			n := f.nonce
			f.mu.Unlock()
			w.Header().Set(dpop.NonceHeader, n)
			oauthError(w, "use_dpop_nonce", "nonce required")
			return
		}
		if err != nil {
			oauthError(w, "invalid_dpop_proof", err.Error())
			return
		}
	case SchemeSHR:
		if r.PostForm.Get("token_type") != "pop" {
			oauthError(w, "invalid_request", "token_type=pop missing")
			return
		}
		raw, err := base64.RawURLEncoding.DecodeString(r.PostForm.Get("req_cnf"))
		var cnf struct {
			KID string `json:"kid"`
		}
		if err != nil || json.Unmarshal(raw, &cnf) != nil || cnf.KID == "" {
			oauthError(w, "invalid_request", "bad req_cnf")
			return
		}
		jkt = cnf.KID
	}

	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		f.mu.Lock()
		c := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		f.mu.Unlock()
		if c == nil || c.redirectURI != r.PostForm.Get("redirect_uri") {
			oauthError(w, "invalid_grant", "unknown code or redirect_uri mismatch")
			return
		}
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge {
			oauthError(w, "invalid_grant", "PKCE verification failed")
			return
		}
		if f.scheme == SchemeDPoP && c.dpopJKT != "" && c.dpopJKT != jkt {
			oauthError(w, "invalid_grant", "dpop_jkt does not match the proof key")
			return
		}
		rt := randID()
		f.mu.Lock()
		f.refreshTokens[rt] = jkt
		f.mu.Unlock()
		scope := "openid profile email"
		if f.noRefresh {
			scope = r.PostForm.Get("scope")
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"token_type":    f.tokenType(),
			"access_token":  f.sign(f.accessClaims("00000003-0000-0000-c000-000000000000", jkt)),
			"id_token":      f.sign(f.idClaims(c.nonce)),
			"refresh_token": rt,
			"expires_in":    3600,
			"scope":         scope,
		})

	case "refresh_token":
		rt := r.PostForm.Get("refresh_token")
		f.mu.Lock()
		bound, ok := f.refreshTokens[rt]
		if ok {
			delete(f.refreshTokens, rt) // rotate
		}
		f.mu.Unlock()
		if !ok {
			oauthError(w, "invalid_grant", "unknown refresh token")
			return
		}
		if f.scheme != "" && bound != jkt {
			oauthError(w, "invalid_grant", "refresh token is bound to a different key")
			return
		}
		scope := r.PostForm.Get("scope")
		var api string
		for _, s := range strings.Fields(scope) {
			if strings.HasPrefix(s, "api://") {
				api = s[:strings.LastIndex(s, "/")]
			}
		}
		if api == "" {
			oauthError(w, "invalid_scope", "no API scope")
			return
		}
		next := randID()
		f.mu.Lock()
		f.refreshTokens[next] = jkt
		f.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"token_type":    f.tokenType(),
			"access_token":  f.sign(f.accessClaims(api, jkt)),
			"refresh_token": next,
			"expires_in":    3600,
			"scope":         scope,
		})
	default:
		oauthError(w, "unsupported_grant_type", r.PostForm.Get("grant_type"))
	}
}

// checkDPoP validates the DPoP header. retry is true when the client must
// repeat the request with the server's nonce.
func (f *fakeEntra) checkDPoP(r *http.Request) (jkt string, retry bool, err error) {
	vals := r.Header.Values(dpop.Header)
	if len(vals) != 1 {
		return "", false, fmt.Errorf("want exactly one DPoP header, got %d", len(vals))
	}
	jws, err := jose.ParseSigned(vals[0], []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return "", false, err
	}
	h := jws.Signatures[0].Header
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ != dpop.ProofType {
		return "", false, fmt.Errorf("typ %q", typ)
	}
	if h.JSONWebKey == nil || !h.JSONWebKey.IsPublic() {
		return "", false, fmt.Errorf("no public jwk in header")
	}
	payload, err := jws.Verify(h.JSONWebKey)
	if err != nil {
		return "", false, fmt.Errorf("signature: %w", err)
	}
	var c dpop.Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return "", false, err
	}
	if c.HTM != "POST" || c.HTU != f.tokenEndpoint() {
		return "", false, fmt.Errorf("htm/htu = %s %s", c.HTM, c.HTU)
	}
	if d := time.Since(time.Unix(c.IAT, 0)); d > time.Minute || d < -time.Minute {
		return "", false, fmt.Errorf("iat out of range")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if c.JTI == "" || f.seenJTI[c.JTI] {
		return "", false, fmt.Errorf("jti missing or replayed")
	}
	f.seenJTI[c.JTI] = true
	if f.requireNonce && c.Nonce != f.nonce {
		return "", true, nil
	}
	jkt, err = dpop.Thumbprint(h.JSONWebKey)
	return jkt, false, err
}

func (f *fakeEntra) tokenType() string {
	switch f.scheme {
	case SchemeDPoP:
		return "DPoP"
	case SchemeSHR:
		return "pop"
	}
	return "Bearer"
}

func (f *fakeEntra) idClaims(nonce string) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": f.issuer(), "aud": f.clientID, "sub": "user-sub", "tid": f.tenant,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"nonce": nonce, "name": "Test User", "preferred_username": "test@example.com",
	}
}

func (f *fakeEntra) accessClaims(aud, jkt string) map[string]any {
	now := time.Now()
	c := map[string]any{
		"iss": f.issuer(), "aud": aud, "sub": "user-sub", "azp": f.clientID,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "scp": "ssh.login",
	}
	switch f.scheme {
	case SchemeDPoP:
		c["cnf"] = map[string]string{"jkt": jkt}
	case SchemeSHR:
		c["cnf"] = map[string]string{"kid": jkt}
	}
	return c
}

func (f *fakeEntra) sign(claims map[string]any) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: f.key, KeyID: "k1"}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		f.t.Fatal(err)
	}
	payload, _ := json.Marshal(claims)
	jws, err := signer.Sign(payload)
	if err != nil {
		f.t.Fatal(err)
	}
	s, _ := jws.CompactSerialize()
	return s
}

func oauthError(w http.ResponseWriter, code, desc string) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": code, "error_description": desc})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func randID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
