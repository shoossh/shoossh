// Package verify checks a shoossh SSH certificate for sshd's
// AuthorizedKeysCommand.
//
// sshd runs the verifier with the requested user (%u), the offered key (%k)
// and its type (%t). For a valid shoossh certificate whose token allows that
// user, the verifier prints one authorized_keys line:
//
//	cert-authority,principals="shoossh" <certificate's own key>
//
// sshd then checks the certificate's signature, validity and principals, and
// the client's login signature, which proves possession of the key for this
// connection. For anything else the verifier prints nothing, so sshd moves on
// to its other ways of authenticating.
package verify

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shoossh/shoossh/internal/authid"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/shoossh/shoossh/internal/dpop"
	"github.com/shoossh/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
)

// leeway allows for clock differences between the host and Entra.
const leeway = 2 * time.Minute

// ErrNotShoossh means the key isn't a shoossh certificate. It isn't a failed
// login: sshd should simply try its other key sources.
var ErrNotShoossh = errors.New("not a shoossh certificate")

// Verifier checks certificates against a configuration.
type Verifier struct {
	Config *Config
	Keys   *KeySource
	Now    func() time.Time
	// UserRules are the identities from the authorized_identities file of
	// the user being logged in as, read by the caller.
	UserRules []UserRule
	// Account is the account being logged in as, looked up by the caller.
	Account *Account
	// Lookup, if set, finds what this host knows about the account being
	// logged in as: the grants in its authorized_identities file and its
	// GECOS, those of the members of each group it's granted to, and the
	// account itself. Its results replace
	// UserRules and Account. Check calls it only for a token that has
	// passed every check that needs nothing from this host, so a
	// stranger's certificate never makes the host run sudo or look anyone
	// up.
	Lookup func(ctx context.Context, user string) (rules []UserRule, account *Account)
}

// New returns a Verifier for cfg.
func New(cfg *Config) *Verifier {
	return &Verifier{Config: cfg, Keys: &KeySource{URI: cfg.JWKSURI, CacheDir: cfg.CacheDir}}
}

// Result describes a successful check.
type Result struct {
	// Line is the authorized_keys line for sshd.
	Line     string
	User     string
	Identity Identity
	Name     string // the token's UPN: checked against the grant's, never a grant itself
	Expires  time.Time
	// Rule says which grant let the user in, for the log: a drop-in's
	// allow line, or file:line of the user's authorized_identities.
	Rule string
	// Note is set when the UPN didn't match but tid_oid_match_only let the
	// user in anyway, for the log.
	Note string
	// Privileged says why the account counts as privileged, or "".
	Privileged string
	// Elevated: the certificate lists the privileged principal: it's
	// the privileged certificate.
	Elevated bool
	// Roles are the token's app roles, and Scopes its delegated scopes.
	Roles  []string
	Scopes []string
}

// TokenDenied is a rejection of a token whose signature Entra's keys
// verified, so its claims can be logged: they are what Entra issued, not
// what anyone sent.
type TokenDenied struct {
	Err    error
	Claims *Claims
}

func (e *TokenDenied) Error() string { return e.Err.Error() }
func (e *TokenDenied) Unwrap() error { return e.Err }

// denied wraps err with the verified claims, for the log.
func denied(err error, c *Claims) error {
	if err == nil {
		return nil
	}
	return &TokenDenied{err, c}
}

// Describe sums up the claims for the log, each value quoted.
func (c *Claims) Describe() string {
	return fmt.Sprintf("tid=%q oid=%q upn=%q aud=%q client=%q scp=%q roles=%q",
		c.TenantID, c.ObjectID, firstNonEmpty(c.UPN, c.PreferredUsername, c.UniqueName),
		strings.Trim(string(c.Audience), `"`), firstNonEmpty(c.AuthorizedParty, c.AppID), c.Scope, strings.Join(c.Roles, " "))
}

// Claims are the access token claims the verifier uses. Entra v1 and v2
// tokens name some of them differently.
type Claims struct {
	Issuer            string          `json:"iss"`
	Audience          json.RawMessage `json:"aud"`
	Expiry            int64           `json:"exp"`
	NotBefore         int64           `json:"nbf"`
	TenantID          string          `json:"tid"`
	ObjectID          string          `json:"oid"`
	Scope             string          `json:"scp"`
	AuthorizedParty   string          `json:"azp"`   // v2: client app ID
	AppID             string          `json:"appid"` // v1: client app ID
	UPN               string          `json:"upn"`
	PreferredUsername string          `json:"preferred_username"`
	UniqueName        string          `json:"unique_name"`
	Roles             []string        `json:"roles"` // app roles assigned to the user for the API
	Cnf               *struct {
		KID string `json:"kid"` // Entra SHR
		JKT string `json:"jkt"` // DPoP
	} `json:"cnf"`
}

// Check verifies the certificate offered for user. keyType and keyB64 are
// sshd's %t and %k.
func (v *Verifier) Check(ctx context.Context, user, keyType, keyB64 string) (*Result, error) {
	return v.check(ctx, user, keyType, keyB64, v.Config.Scope)
}

// check is Check, for a token that must hold scope: the SSH scope for
// logins, the PAM scope for PAM.
func (v *Verifier) check(ctx context.Context, user, keyType, keyB64, scope string) (*Result, error) {
	if !strings.HasSuffix(keyType, "-cert-v01@openssh.com") {
		return nil, ErrNotShoossh
	}
	if !validPrincipal(user) {
		return nil, fmt.Errorf("invalid user name %q", user)
	}
	blob, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		return nil, fmt.Errorf("decode key: %w", err)
	}
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return nil, fmt.Errorf("parse key: %w", err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok || cert.Type() != keyType {
		return nil, ErrNotShoossh
	}
	token, err := sshcert.Token(cert)
	if err != nil {
		return nil, ErrNotShoossh
	}

	claims, err := v.verifyToken(ctx, token, scope)
	if err != nil {
		return nil, err
	}
	res, err := v.checkClaims(ctx, user, cert, claims)
	return res, denied(err, claims)
}

// checkClaims does the rest of Check, for a token Entra signed.
func (v *Verifier) checkClaims(ctx context.Context, user string, cert *ssh.Certificate, claims *Claims) (*Result, error) {

	// The token must be bound to the certificate's key.
	thumb, err := keyThumbprint(cert.Key)
	if err != nil {
		return nil, err
	}
	if claims.Cnf == nil || (claims.Cnf.KID != thumb && claims.Cnf.JKT != thumb) {
		return nil, errors.New("token is not bound to the certificate's key (cnf mismatch)")
	}

	id := identityOf(claims)
	if id.Object == "" {
		return nil, errors.New("token has no oid claim")
	}
	name := firstNonEmpty(claims.UPN, claims.PreferredUsername, claims.UniqueName)
	identity := id.String()
	if name != "" {
		identity += " (" + name + ")"
	}
	// The certificate lists only shoossh's fixed principal; the account is
	// decided here, below. An older client's certificate lists accounts
	// instead: sshd would reject it anyway, so say why.
	if !slices.Contains(cert.ValidPrincipals, sshcert.Principal) {
		return nil, fmt.Errorf("%s's certificate is from an older shoossh (it lists %s, not %q); upgrade shoossh on the client",
			identity, listOrNone(cert.ValidPrincipals), sshcert.Principal)
	}
	// Everything above needs only the token and the configuration. Only
	// now, for a token Entra issued to this host's API and bound to this
	// key, look at the account.
	if v.Lookup != nil {
		v.UserRules, v.Account = v.Lookup(ctx, user)
	}
	rule, where, note, opts, err := v.allowed(user, claims, name)
	if err != nil {
		return nil, err
	}
	privileged, elevated, err := v.checkAccount(user, identity, claims, cert.ValidPrincipals, opts.PrivilegeRequired)
	if err != nil {
		return nil, err
	}
	keyLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert.Key)))
	return &Result{
		Line:     fmt.Sprintf("cert-authority,principals=%q%s %s", sshcert.Principal, environment(id, name, where, note != ""), keyLine),
		User:     user,
		Identity: id,
		Name:     name,
		Expires:  time.Unix(claims.Expiry, 0),
		Rule:     rule,
		Note:     note,
		// Privileged says why the account counts as privileged, if it does.
		Privileged: privileged,
		Elevated:   elevated,
		Roles:      claims.Roles,
		Scopes:     strings.Fields(claims.Scope),
	}, nil
}

func (v *Verifier) verifyToken(ctx context.Context, token, scope string) (*Claims, error) {
	jws, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return nil, fmt.Errorf("parse token: %w", err)
	}
	if len(jws.Signatures) != 1 {
		return nil, errors.New("token must have exactly one signature")
	}
	kid := jws.Signatures[0].Header.KeyID
	if kid == "" {
		return nil, errors.New("token has no kid")
	}
	key, err := v.Keys.Key(ctx, kid)
	if err != nil {
		return nil, err
	}
	payload, err := jws.Verify(key)
	if err != nil {
		return nil, fmt.Errorf("token signature: %w", err)
	}
	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("token claims: %w", err)
	}
	if err := v.checkToken(&c, scope); err != nil {
		return nil, denied(err, &c)
	}
	return &c, nil
}

// checkToken checks a signed token's claims against the configuration.
func (v *Verifier) checkToken(c *Claims, scope string) error {
	cfg := v.Config
	now := v.now()
	switch {
	case !slices.Contains(cfg.Issuers, c.Issuer):
		return fmt.Errorf("token issuer %q is not trusted", c.Issuer)
	case !strings.EqualFold(c.TenantID, cfg.Tenant):
		return fmt.Errorf("token is from tenant %q", c.TenantID)
	case c.Expiry == 0 || now.After(time.Unix(c.Expiry, 0).Add(leeway)):
		return errors.New("token has expired")
	case c.NotBefore != 0 && now.Add(leeway).Before(time.Unix(c.NotBefore, 0)):
		return errors.New("token is not valid yet")
	}
	if !audienceMatches(c.Audience, cfg.Audiences) {
		return fmt.Errorf("token audience %s is not accepted", string(c.Audience))
	}
	if !slices.Contains(strings.Fields(c.Scope), scope) {
		return fmt.Errorf("token lacks the %s scope (has %q)", scope, c.Scope)
	}
	if len(cfg.Clients) > 0 {
		client := firstNonEmpty(c.AuthorizedParty, c.AppID)
		if !slices.ContainsFunc(cfg.Clients, func(id string) bool { return strings.EqualFold(id, client) }) {
			return fmt.Errorf("token was issued to client %q, which is not allowed", client)
		}
	}
	return nil
}

// grant is a drop-in's allow line or a line of the user's file, for
// matching.
type grant struct {
	opts   authid.Options
	id     Identity
	upn    string
	source string // for the log
	where  string // file:line, for SHOOSSH_GRANT
}

// allowed returns the grant that lets the token's identity log in as user:
// an allow line of a drop-in file, or a line of the user's own
// authorized_identities file. The tenant ID and object ID must match, and
// so must the UPN, unless tid_oid_match_only and the role let it off. note says
// when a role let a mismatched UPN through.
func (v *Verifier) allowed(user string, c *Claims, upn string) (rule, where, note string, opts authid.Options, err error) {
	id := identityOf(c)
	var grants []grant
	for _, r := range v.Config.Allow {
		if r.Principal == user && r.Group == "" { // Lookup turns groups into their members
			where := r.File
			if where == "" {
				where = "allow line"
			}
			text := "allow " + user + " "
			if o := r.Options.String(); o != "" {
				text += o + " "
			}
			grants = append(grants, grant{r.Options, r.Identity, r.UPN, text + r.Identity.String() + " " + r.UPN, fmt.Sprintf("%s:%d", where, r.Line)})
		}
	}
	for _, r := range v.UserRules {
		if r.Group != "" {
			continue
		}
		grants = append(grants, grant{r.Options, r.Identity, r.UPN, r.Source, r.Source})
	}
	// An option on any of this identity's grants applies, whichever grant
	// lets it in: another grant for the same person can't get round it.
	for _, g := range grants {
		if g.id == id && g.opts.PrivilegeRequired {
			opts.PrivilegeRequired = true
		}
	}
	var renamed *grant
	for i, g := range grants {
		if g.id != id {
			continue
		}
		if upn != "" && strings.EqualFold(g.upn, upn) {
			return g.source, g.where, "", opts, nil
		}
		if renamed == nil {
			renamed = &grants[i]
		}
	}
	shown := id.String()
	if upn != "" {
		shown += " (" + upn + ")"
	}
	if renamed == nil {
		return "", "", "", opts, fmt.Errorf("no grant lets %s log in as %s", shown, user)
	}
	got := upn
	if got == "" {
		got = "none"
	}
	role := sshcert.TIDOIDMatchOnlyRole
	if v.Config.TIDOIDMatchOnly && slices.Contains(c.Roles, role) {
		return renamed.source, renamed.where, fmt.Sprintf("UPN %s doesn't match the grant's %s; allowed by the %s role", got, renamed.upn, role), opts, nil
	}
	err = fmt.Errorf("%s matches %s, but the token's UPN is %s, not %s. Update the grant", shown, renamed.source, got, renamed.upn)
	if v.Config.TIDOIDMatchOnly {
		err = fmt.Errorf("%w, or assign the user the %s role in Entra meanwhile", err, role)
	}
	return "", "", "", opts, err
}

func describeRoles(roles []string) string {
	if len(roles) == 0 {
		return "none"
	}
	return strings.Join(roles, ", ")
}

// audienceMatches accepts aud as a string or an array of strings.
func audienceMatches(raw json.RawMessage, accepted []string) bool {
	var auds []string
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		auds = []string{one}
	} else if err := json.Unmarshal(raw, &auds); err != nil {
		return false
	}
	for _, a := range auds {
		if slices.Contains(accepted, a) {
			return true
		}
	}
	return false
}

// keyThumbprint returns the RFC 7638 JWK thumbprint of an SSH public key: the
// value cnf.kid or cnf.jkt names.
func keyThumbprint(k ssh.PublicKey) (string, error) {
	cpk, ok := k.(ssh.CryptoPublicKey)
	if !ok {
		return "", fmt.Errorf("unsupported key type %s", k.Type())
	}
	var pub crypto.PublicKey
	switch key := cpk.CryptoPublicKey().(type) {
	case *ecdsa.PublicKey, ed25519.PublicKey, *rsa.PublicKey:
		pub = key
	default:
		return "", fmt.Errorf("unsupported key type %s", k.Type())
	}
	return dpop.Thumbprint(&jose.JSONWebKey{Key: pub})
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// environment returns authorized_keys environment= options that tell the
// session who logged in: SHOOSSH_TID, SHOOSSH_OID, SHOOSSH_UPN, the grant
// that matched (SHOOSSH_GRANT, file:line) and SHOOSSH_UPN_CHANGED=1 if the
// UPN didn't match it. sshd sets them only with PermitUserEnvironment
// listing them. They are labels, not proof: the user can change them once
// logged in. A value that couldn't be quoted safely is left out.
func environment(id Identity, upn, where string, upnChanged bool) string {
	var b strings.Builder
	add := func(name, value string) {
		if value == "" || len(value) > 1024 || strings.ContainsFunc(value, func(r rune) bool {
			return r == '"' || r == '\\' || r < 0x20 || r == 0x7f
		}) {
			return
		}
		fmt.Fprintf(&b, `,environment="%s=%s"`, name, value)
	}
	add("SHOOSSH_TID", id.Tenant)
	add("SHOOSSH_OID", id.Object)
	if authid.ValidUPN(upn) {
		add("SHOOSSH_UPN", upn)
	}
	add("SHOOSSH_GRANT", where)
	if upnChanged {
		add("SHOOSSH_UPN_CHANGED", "1")
	}
	return b.String()
}

func listOrNone(names []string) string {
	if len(names) == 0 {
		return "no accounts"
	}
	return strings.Join(names, ", ")
}
