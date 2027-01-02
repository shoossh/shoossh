package verify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/shoossh/shoossh/internal/authid"
	"github.com/shoossh/shoossh/internal/dpop"
	"github.com/shoossh/shoossh/internal/sshcert"
	"golang.org/x/crypto/ssh"
)

const (
	tenant   = "aaaaaaaa-1111-4111-8111-111111111111"
	apiURI   = "api://bbbbbbbb-2222-4222-8222-222222222222"
	apiID    = "bbbbbbbb-2222-4222-8222-222222222222"
	clientID = "bbbbbbbb-2222-4222-8222-222222222222"
	userOID  = "cccccccc-3333-4333-8333-333333333333"
	userUPN  = "David.Cureton@example.com"
)

type fixture struct {
	t        *testing.T
	entraKey *rsa.PrivateKey
	jwks     *httptest.Server
	fetches  atomic.Int32
	userKey  *ecdsa.PrivateKey
	v        *Verifier
	// noAccount stops the fixture's lookup making up an account, for tests
	// of what happens without one.
	noAccount bool
	made      map[*Account]bool
}

func newFixture(t *testing.T, extraConfig string) *fixture {
	t.Helper()
	f := &fixture{t: t}
	var err error
	if f.entraKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if f.userKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	f.jwks = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.fetches.Add(1)
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &f.entraKey.PublicKey, KeyID: "entra-kid", Use: "sig", Algorithm: "RS256"},
		}})
	}))
	t.Cleanup(f.jwks.Close)

	cfg, err := parseTestConfig((`
tenant   ` + tenant + `
audience ` + apiURI + `   # v1 tokens
audience ` + apiID + `    # v2 tokens
allow    root   ` + strings.ToUpper(tenant+":"+userOID) + ` ` + userUPN + `   # case doesn't matter
allow    claude ` + tenant + ":" + userOID + ` ` + userUPN + `
jwks_uri ` + f.jwks.URL + `
cache    ` + privateDir(t) + `
` + extraConfig))
	if err != nil {
		t.Fatal(err)
	}
	f.v = New(cfg)
	// The host looks up every account, to tell whether it's privileged.
	// Unless a test sets one, each user is an ordinary account, so tests
	// of the token needn't care.
	f.made = map[*Account]bool{}
	f.v.Lookup = func(_ context.Context, user string) ([]UserRule, *Account) {
		a := f.v.Account
		if (a == nil || f.made[a]) && !f.noAccount {
			a = &Account{Name: user, UID: 1001, Groups: []string{"users"}}
			f.made[a] = true
		}
		return f.v.UserRules, a
	}
	return f
}

// v1Claims are shaped like the real token Entra issued in testing.
func (f *fixture) v1Claims() map[string]any {
	thumb, _ := dpop.Thumbprint(&jose.JSONWebKey{Key: &f.userKey.PublicKey})
	now := time.Now()
	return map[string]any{
		"aud": apiURI, "iss": "https://sts.windows.net/" + tenant + "/",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"scp": "ssh.login", "ver": "1.0", "tid": tenant, "oid": userOID,
		"upn": "david.cureton@example.com", "appid": clientID,
		"cnf": map[string]string{"kid": thumb, "xms_ksl": "sw"},
	}
}

func (f *fixture) sign(claims map[string]any, key *rsa.PrivateKey) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "entra-kid"}},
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

// offer returns sshd's %k and %t for a certificate carrying token.
func (f *fixture) offer(token string) (keyB64, keyType string) {
	cert, err := sshcert.New(f.userKey, sshcert.Options{
		AccessToken: token, KeyID: "test", ValidBefore: time.Now().Add(time.Hour),
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(cert.Marshal()), cert.Type()
}

func (f *fixture) check(user string, claims map[string]any) (*Result, error) {
	k, typ := f.offer(f.sign(claims, f.entraKey))
	return f.v.Check(context.Background(), user, typ, k)
}

func TestAllowsV1TokenAsRoot(t *testing.T) {
	f := newFixture(t, "")
	res, err := f.check("root", f.v1Claims())
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	// The line sshd gets: trust the certificate's own key, for this user only.
	// The options in between set the session's SHOOSSH_* variables.
	key := " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(mustSSHKey(t, f.userKey))))
	if !strings.HasPrefix(res.Line, `cert-authority,principals="shoossh",environment="`) || !strings.HasSuffix(res.Line, key) || strings.Count(res.Line, " ") != 2 {
		t.Errorf("line = %s", res.Line)
	}
	if res.Identity != (Identity{Tenant: tenant, Object: userOID}) || res.Name != "david.cureton@example.com" {
		t.Errorf("identity = %v, name %q", res.Identity, res.Name)
	}
	if res.Rule != "allow root "+tenant+":"+userOID+" "+userUPN || res.Note != "" {
		t.Errorf("rule = %q", res.Rule)
	}
}

func TestAllowsV2TokenByOID(t *testing.T) {
	f := newFixture(t, "")
	c := f.v1Claims()
	c["iss"] = "https://login.microsoftonline.com/" + tenant + "/v2.0"
	c["aud"] = apiID
	c["ver"] = "2.0"
	delete(c, "upn")
	delete(c, "appid")
	c["azp"] = clientID
	c["preferred_username"] = "DAVID.CURETON@example.com" // v2 tokens have no upn by default
	if _, err := f.check("claude", c); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestDenials(t *testing.T) {
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	strangerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	strangerThumb, _ := dpop.Thumbprint(&jose.JSONWebKey{Key: &strangerKey.PublicKey})

	cases := []struct {
		name   string
		user   string
		mutate func(map[string]any)
		signer *rsa.PrivateKey
		config string
		want   string
	}{
		{name: "user not in policy", user: "bob", want: "no grant"},
		{name: "same name, other object", user: "root", mutate: func(c map[string]any) { c["oid"] = "00000000-0000-0000-0000-000000000000" }, want: "no grant"},
		{name: "no oid", user: "root", mutate: func(c map[string]any) { delete(c, "oid") }, want: "no oid"},
		{name: "token bound to another key", user: "root", mutate: func(c map[string]any) { c["cnf"] = map[string]string{"kid": strangerThumb} }, want: "cnf mismatch"},
		{name: "unbound bearer token", user: "root", mutate: func(c map[string]any) { delete(c, "cnf") }, want: "cnf mismatch"},
		{name: "forged signature", user: "root", signer: otherKey, want: "signature"},
		{name: "wrong audience", user: "root", mutate: func(c map[string]any) { c["aud"] = "api://something-else" }, want: "audience"},
		{name: "wrong tenant", user: "root", mutate: func(c map[string]any) { c["tid"] = "11111111-1111-1111-1111-111111111111" }, want: "tenant"},
		{name: "untrusted issuer", user: "root", mutate: func(c map[string]any) { c["iss"] = "https://evil.example.com/" }, want: "issuer"},
		{name: "expired", user: "root", mutate: func(c map[string]any) { c["exp"] = time.Now().Add(-10 * time.Minute).Unix() }, want: "expired"},
		{name: "missing scope", user: "root", mutate: func(c map[string]any) { c["scp"] = "User.Read" }, want: "scope"},
		{name: "client not allowed", user: "root", config: "client 22222222-2222-2222-2222-222222222222", want: "client"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tc.config)
			c := f.v1Claims()
			if tc.mutate != nil {
				tc.mutate(c)
			}
			signer := f.entraKey
			if tc.signer != nil {
				signer = tc.signer
			}
			k, typ := f.offer(f.sign(c, signer))
			_, err := f.v.Check(context.Background(), tc.user, typ, k)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestIgnoresKeysThatAreNotShoossh(t *testing.T) {
	f := newFixture(t, "")

	// A plain public key: sshd should fall through to authorized_keys.
	plain := mustSSHKey(t, f.userKey)
	_, err := f.v.Check(context.Background(), "root", plain.Type(), base64.StdEncoding.EncodeToString(plain.Marshal()))
	if !errors.Is(err, ErrNotShoossh) {
		t.Errorf("plain key: err = %v", err)
	}

	// A certificate from a real CA, not self-signed.
	cert, _ := sshcert.New(f.userKey, sshcert.Options{AccessToken: "x", ValidBefore: time.Now().Add(time.Hour)})
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca, _ := ssh.NewSignerFromSigner(caKey)
	_ = cert.SignCert(rand.Reader, ca)
	_, err = f.v.Check(context.Background(), "root", cert.Type(), base64.StdEncoding.EncodeToString(cert.Marshal()))
	if !errors.Is(err, ErrNotShoossh) {
		t.Errorf("CA-signed cert: err = %v", err)
	}
}

func TestRejectsUnsafeUserName(t *testing.T) {
	f := newFixture(t, "")
	k, typ := f.offer(f.sign(f.v1Claims(), f.entraKey))
	if _, err := f.v.Check(context.Background(), `root" evil`, typ, k); err == nil {
		t.Error("expected an error for a user name that could break the output line")
	}
}

func TestSigningKeysAreCached(t *testing.T) {
	f := newFixture(t, "")
	for i := 0; i < 3; i++ {
		if _, err := f.check("root", f.v1Claims()); err != nil {
			t.Fatalf("check %d: %v", i, err)
		}
	}
	if n := f.fetches.Load(); n != 1 {
		t.Errorf("JWKS fetched %d times, want 1", n)
	}
	// Entra unreachable: the cached keys still work.
	f.jwks.Close()
	if _, err := f.check("root", f.v1Claims()); err != nil {
		t.Errorf("with JWKS endpoint down: %v", err)
	}
}

func TestConfigErrors(t *testing.T) {
	for _, bad := range []string{
		"audience api://x",                                   // no tenant
		"tenant not-a-guid\naudience api://x",                // bad tenant
		"tenant " + tenant,                                   // no audience
		"tenant " + tenant + "\naudience a\nallow root",      // allow needs two values
		"tenant " + tenant + "\naudience a\nallow r\"x a@b",  // unsafe principal
		"tenant " + tenant + "\naudience a\nbogus directive", // unknown directive
	} {
		if _, err := parseTestConfig((bad)); err == nil {
			t.Errorf("config %q: expected an error", bad)
		}
	}
}

func mustSSHKey(t *testing.T, k *ecdsa.PrivateKey) ssh.PublicKey {
	t.Helper()
	p, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Settings for role names are gone: roles have fixed names. A host that
// still has one fails to load, rather than run without it.
func TestGoneRoleSettings(t *testing.T) {
	base := "tenant " + tenant + "\naudience " + apiURI + "\n"
	for _, line := range []string{"require_role x", "privileged_role x", "upn_change_role x", "privileged_principal x"} {
		if _, err := parseTestConfig(base + line + "\n"); err == nil || !strings.Contains(err.Error(), "is gone") {
			t.Errorf("%s: %v", line, err)
		}
	}
	for _, line := range []string{"tid_oid_match_only maybe"} {
		if _, err := parseTestConfig(base + line + "\n"); err == nil {
			t.Errorf("%s accepted", line)
		}
	}
}

// Only <tenant-id>:<object-id> can grant a login: names and roles are
// rejected, and so is a tenant this verifier doesn't accept.
func TestGrantsMustBeExplicit(t *testing.T) {
	base := "tenant " + tenant + "\naudience " + apiURI + "\n"
	for _, bad := range []string{
		"allow root " + userUPN,
		"allow root role:access.admin " + userUPN,
		"allow root oid:" + userOID + " " + userUPN,
		"allow root " + userOID + " " + userUPN,
		"allow root " + tenant + ":not-a-guid " + userUPN,
		"allow root 11111111-1111-1111-1111-111111111111:" + userOID + " " + userUPN, // another tenant
		"allow root " + tenant + ":" + userOID,                                       // no UPN
		"allow root " + tenant + ":" + userOID + " not-a-upn",
		"authorized_identities .shoossh/x",
	} {
		if _, err := parseTestConfig((base + bad + "\n")); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	c, err := parseTestConfig((base))
	if err != nil || !c.AuthorizedIdentities {
		t.Errorf("defaults: %+v, %v", c, err)
	}
	// Gone in 0.5.0: a file that still has it must keep working.
	c, err = parseTestConfig((base + "identities_helper /usr/libexec/shoossh/read-identities\n"))
	if err != nil || len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "no longer used") {
		t.Errorf("identities_helper: %v, %v", c, err)
	}
	c, err = parseTestConfig((base + "authorized_identities no\n"))
	if err != nil || c.AuthorizedIdentities {
		t.Errorf("authorized_identities no: %+v, %v", c, err)
	}
	if _, err := parseTestConfig((base + "login_group\n")); err == nil {
		t.Error("login_group without a value was accepted")
	}
}

// A grant from the user's own authorized_identities file lets that identity
// in as that user.
func TestUserRules(t *testing.T) {
	f := newFixture(t, "")
	other := "0a1b2c3d-0000-4000-8000-000000000123"
	c := f.v1Claims()
	c["oid"] = other
	if _, err := f.check("alice", c); err == nil {
		t.Fatal("let in an identity with no grant")
	}
	f.v.UserRules = []UserRule{{Identity: Identity{Tenant: tenant, Object: other}, UPN: "david.cureton@example.com", Source: "/home/alice/.shoossh/authorized_identities:3"}}
	res, err := f.check("alice", c)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rule != "/home/alice/.shoossh/authorized_identities:3" {
		t.Errorf("rule = %q", res.Rule)
	}
	// A file's line naming another tenant never matches: tid is checked first.
	c["tid"] = "11111111-1111-1111-1111-111111111111"
	f.v.UserRules[0].Identity.Tenant = "11111111-1111-1111-1111-111111111111"
	if _, err := f.check("alice", c); err == nil {
		t.Error("let in a token from another tenant")
	}
}

// The UPN must match the grant's too, so a renamed account stops working
// until its grants are updated, unless tid_oid_match_only lets the role off.
func TestUPNMustMatch(t *testing.T) {
	f := newFixture(t, "tid_oid_match_only yes\n")
	c := f.v1Claims()
	c["upn"] = "david.renamed@example.com"
	_, err := f.check("root", c)
	if err == nil || !strings.Contains(err.Error(), "not "+userUPN) || !strings.Contains(err.Error(), "access.tid_oid_match_only role") {
		t.Fatalf("renamed: err = %v", err)
	}
	// The role lets the renamed user in, and the log says so.
	c["roles"] = []string{"access.tid_oid_match_only"}
	res, err := f.check("root", c)
	if err != nil {
		t.Fatalf("renamed, with the role: %v", err)
	}
	if !strings.Contains(res.Note, "allowed by the access.tid_oid_match_only role") {
		t.Errorf("note = %q", res.Note)
	}
	// The role never stands in for the object ID.
	c["oid"] = "00000000-0000-0000-0000-000000000009"
	if _, err := f.check("root", c); err == nil || !strings.Contains(err.Error(), "no grant") {
		t.Errorf("role with another object ID: %v", err)
	}
	// A token with no UPN claim at all is a mismatch too.
	c = f.v1Claims()
	delete(c, "upn")
	if _, err := f.check("root", c); err == nil || !strings.Contains(err.Error(), "UPN is none") {
		t.Errorf("no UPN: %v", err)
	}
}

// With tid_oid_match_only off, the default, there's no way round a
// mismatched UPN, even with the role, and the
// error doesn't mention one.
func TestUPNWithoutTIDOIDMatchOnly(t *testing.T) {
	f := newFixture(t, "")
	c := f.v1Claims()
	c["upn"] = "david.renamed@example.com"
	c["roles"] = []string{"access.tid_oid_match_only"}
	_, err := f.check("root", c)
	if err == nil || strings.Contains(err.Error(), "role") {
		t.Errorf("err = %v", err)
	}
}

// login_group: shoossh may only log in to accounts in the group.
func TestLoginGroup(t *testing.T) {
	f := newFixture(t, "login_group shoossh-users\n")
	c := f.v1Claims()
	c["roles"] = []string{"access.privileged"} // root is privileged
	f.v.Account = &Account{Name: "root", UID: 0, Groups: []string{"root"}}
	if _, err := f.check("root", c); err == nil || !strings.Contains(err.Error(), "isn't in the group shoossh-users") {
		t.Errorf("root not in the group: %v", err)
	}
	f.v.Account.Groups = append(f.v.Account.Groups, "shoossh-users")
	if _, err := f.checkElevated("root", c); err != nil {
		t.Errorf("root in the group: %v", err)
	}
	// Facts about another account never count.
	f.v.Account = &Account{Name: "claude", UID: 1001, Groups: []string{"shoossh-users"}}
	if _, err := f.check("root", c); err == nil || !strings.Contains(err.Error(), "couldn't look up") {
		t.Errorf("account mix-up: %v", err)
	}
	// Without the lookup, the restriction fails closed.
	f.v.Account, f.noAccount = nil, true
	if _, err := f.check("root", c); err == nil {
		t.Error("let in with no account information")
	}
}

// Privileged accounts need the access.privileged role; others don't.
func TestPrivilegedRole(t *testing.T) {
	f := newFixture(t, "allow alice "+tenant+":"+userOID+" "+userUPN+"\n")
	c := f.v1Claims()
	for _, a := range []*Account{
		{Name: "root", UID: 0},
		{Name: "root", UID: 999, Groups: []string{"daemon"}},           // system account
		{Name: "root", UID: 1001, Groups: []string{"alice", "docker"}}, // root-equivalent group
	} {
		f.v.Account = a
		_, err := f.checkElevated("root", c)
		if err == nil || !strings.Contains(err.Error(), "privileged account") || !strings.Contains(err.Error(), "access.privileged") {
			t.Errorf("%+v without the role: %v", a, err)
		}
	}
	c["roles"] = []string{"access.privileged"}
	f.v.Account = &Account{Name: "root", UID: 0}
	res, err := f.checkElevated("root", c)
	if err != nil || res.Privileged != "uid 0" {
		t.Errorf("root with the role: %+v, %v", res, err)
	}
	// An ordinary account needs no role; nor, by default, does a member of
	// sudo, wheel or admin, whom sudo still asks for a password.
	delete(c, "roles")
	for _, groups := range [][]string{{"alice", "users"}, {"alice", "sudo", "wheel", "admin", "adm"}} {
		f.v.Account = &Account{Name: "alice", UID: 1001, Groups: groups}
		if res, err := f.check("alice", c); err != nil || res.Privileged != "" {
			t.Errorf("ordinary account in %v: %+v, %v", groups, res, err)
		}
	}
}

// The privileged definition can be changed.
func TestPrivilegedSettings(t *testing.T) {
	f := newFixture(t, "privileged_group ops\nprivileged_user claude\nprivileged_uid_below 500\n")
	c := f.v1Claims()
	cases := []struct {
		a    Account
		want string
	}{
		{Account{Name: "claude", UID: 1001}, "listed as a privileged_user"},
		{Account{Name: "claude", UID: 600}, "listed as a privileged_user"},
		{Account{Name: "claude", UID: 499}, "system account, uid 499 below 500"},
	}
	for _, tc := range cases {
		f.v.Account = &tc.a
		if _, err := f.check("claude", c); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v", tc.a, err)
		}
	}
	// privileged_group replaces the default list: docker alone no longer
	// counts.
	f2 := newFixture(t, "privileged_group ops\n")
	c = f2.v1Claims()
	f2.v.Account = &Account{Name: "claude", UID: 1001, Groups: []string{"docker"}}
	if _, err := f2.check("claude", c); err != nil {
		t.Errorf("docker with a replaced list: %v", err)
	}
	f2.v.Account.Groups = []string{"ops"}
	if _, err := f2.check("claude", c); err == nil || !strings.Contains(err.Error(), "member of ops") {
		t.Errorf("ops: %v", err)
	}
	for _, bad := range []string{"privileged_uid_below x", "privileged_uid_below 0", "privileged_user r\"x"} {
		if _, err := parseTestConfig(("tenant " + tenant + "\naudience a\n" + bad + "\n")); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestResultRoles(t *testing.T) {
	f := newFixture(t, "")
	c := f.v1Claims()
	c["roles"] = []string{"yes", "access.privileged"}
	res, err := f.check("root", c)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Roles, []string{"yes", "access.privileged"}) {
		t.Errorf("roles %q", res.Roles)
	}
}

// The answer tells the session who logged in, through environment= options.
func TestSessionEnvironment(t *testing.T) {
	f := newFixture(t, "tid_oid_match_only yes\n")
	f.v.Config.Path = "/etc/shoossh/verifier.conf"
	c := f.v1Claims()
	res, err := f.check("root", c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`environment="SHOOSSH_TID=` + tenant + `"`,
		`environment="SHOOSSH_OID=` + userOID + `"`,
		`environment="SHOOSSH_UPN=` + c["upn"].(string) + `"`,
		`environment="SHOOSSH_GRANT=` + testDropIn + `:1"`,
	} {
		if !strings.Contains(res.Line, want) {
			t.Errorf("answer lacks %s: %s", want, res.Line)
		}
	}
	if strings.Contains(res.Line, "UPN_CHANGED") || !strings.HasPrefix(res.Line, `cert-authority,principals="shoossh",environment=`) {
		t.Errorf("answer: %s", res.Line)
	}
	// A changed UPN let in by the role is flagged.
	c["upn"], c["roles"] = "renamed@example.com", []string{"access.tid_oid_match_only"}
	if res, err = f.check("root", c); err != nil || !strings.Contains(res.Line, `environment="SHOOSSH_UPN=renamed@example.com"`) || !strings.Contains(res.Line, `environment="SHOOSSH_UPN_CHANGED=1"`) {
		t.Errorf("renamed: %v, %v", res, err)
	}
	// A per-user grant names its file and line.
	f2 := newFixture(t, "")
	f2.v.Config.Allow = nil
	f2.v.UserRules = []UserRule{{Identity: Identity{Tenant: tenant, Object: userOID}, UPN: userUPN, Source: "/root/.shoossh/authorized_identities:3"}}
	if res, err := f2.check("root", f2.v1Claims()); err != nil || !strings.Contains(res.Line, `environment="SHOOSSH_GRANT=/root/.shoossh/authorized_identities:3"`) {
		t.Errorf("per-user grant: %v, %v", res, err)
	}
	// Values that can't be quoted safely are left out.
	if got := environment(Identity{Tenant: tenant, Object: userOID}, `a"b@example.com`, "/home/x\\y:1", false); strings.Contains(got, "UPN") || strings.Contains(got, "GRANT") {
		t.Errorf("unsafe values passed: %s", got)
	}
}

// The certificate names only shoossh's principal, whatever the account:
// the verifier decides the account. A certificate from an older shoossh,
// listing accounts instead, is rejected with a reason.
func TestCertificatePrincipal(t *testing.T) {
	f := newFixture(t, "")
	tok := f.sign(f.v1Claims(), f.entraKey)
	k, typ := f.offer(tok)
	res, err := f.v.Check(context.Background(), "root", typ, k)
	if err != nil || !strings.HasPrefix(res.Line, `cert-authority,principals="shoossh",`) {
		t.Fatalf("Check: %v %v", res, err)
	}

	cert, err := sshcert.New(f.userKey, sshcert.Options{AccessToken: tok, ValidBefore: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	cert.ValidPrincipals = []string{"root", "claude"}
	signer, _ := ssh.NewSignerFromSigner(f.userKey)
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	_, err = f.v.Check(context.Background(), "root", cert.Type(), base64.StdEncoding.EncodeToString(cert.Marshal()))
	if err == nil || !strings.Contains(err.Error(), "older shoossh") || !strings.Contains(err.Error(), "root, claude") {
		t.Errorf("old certificate: %v", err)
	}
}

// TestLookupOnlyAfterTokenChecks: the host's lookups (sudo, the root helper,
// NSS) run only for a token that passed every check needing nothing from
// the host, so a stranger's certificate can't trigger them.
func TestLookupOnlyAfterTokenChecks(t *testing.T) {
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	strangerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	strangerThumb, _ := dpop.Thumbprint(&jose.JSONWebKey{Key: &strangerKey.PublicKey})
	cases := []struct {
		name   string
		mutate func(map[string]any)
		signer *rsa.PrivateKey
		config string
	}{
		{name: "forged signature", signer: otherKey},
		{name: "expired", mutate: func(c map[string]any) { c["exp"] = time.Now().Add(-10 * time.Minute).Unix() }},
		{name: "wrong tenant", mutate: func(c map[string]any) { c["tid"] = "11111111-1111-1111-1111-111111111111" }},
		{name: "wrong audience", mutate: func(c map[string]any) { c["aud"] = "api://something-else" }},
		{name: "missing scope", mutate: func(c map[string]any) { c["scp"] = "User.Read" }},
		{name: "bound to another key", mutate: func(c map[string]any) { c["cnf"] = map[string]string{"kid": strangerThumb} }},
		{name: "no oid", mutate: func(c map[string]any) { delete(c, "oid") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tc.config)
			calls := 0
			f.v.Lookup = func(context.Context, string) ([]UserRule, *Account) { calls++; return nil, nil }
			c := f.v1Claims()
			if tc.mutate != nil {
				tc.mutate(c)
			}
			signer := f.entraKey
			if tc.signer != nil {
				signer = tc.signer
			}
			k, typ := f.offer(f.sign(c, signer))
			if _, err := f.v.Check(context.Background(), "alice", typ, k); err == nil {
				t.Fatal("Check allowed it")
			}
			if calls != 0 {
				t.Errorf("Lookup ran %d times for a token that failed", calls)
			}
		})
	}

	t.Run("invalid user name", func(t *testing.T) {
		f := newFixture(t, "")
		f.v.Lookup = func(context.Context, string) ([]UserRule, *Account) {
			t.Error("Lookup ran for an invalid user name")
			return nil, nil
		}
		k, typ := f.offer(f.sign(f.v1Claims(), f.entraKey))
		if _, err := f.v.Check(context.Background(), "-oops", typ, k); err == nil {
			t.Fatal("Check allowed it")
		}
	})

	t.Run("valid token: looked up once, and its grants count", func(t *testing.T) {
		f := newFixture(t, "login_group shoossh-users")
		var users []string
		f.v.Lookup = func(_ context.Context, user string) ([]UserRule, *Account) {
			users = append(users, user)
			return []UserRule{{Identity: Identity{Tenant: tenant, Object: userOID}, UPN: userUPN, Source: "/home/alice/.shoossh/authorized_identities:1"}},
				&Account{Name: "alice", UID: 1001, Groups: []string{"alice", "shoossh-users"}}
		}
		res, err := f.check("alice", f.v1Claims())
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if len(users) != 1 || users[0] != "alice" {
			t.Errorf("Lookup calls = %q, want one for alice", users)
		}
		if res.Rule != "/home/alice/.shoossh/authorized_identities:1" {
			t.Errorf("rule = %q, want the looked-up grant", res.Rule)
		}
	})
}

// checkElevated is check, with a certificate that lists the privileged
// principal, as the agent issues while privileged access is switched on.
func (f *fixture) checkElevated(user string, claims map[string]any) (*Result, error) {
	cert, err := sshcert.New(f.userKey, sshcert.Options{
		AccessToken: f.sign(claims, f.entraKey), KeyID: "test", ValidBefore: time.Now().Add(time.Hour), Privileged: true,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return f.v.Check(context.Background(), user, cert.Type(), base64.StdEncoding.EncodeToString(cert.Marshal()))
}

// Privileged accounts always need the privileged certificate: its
// principal is fixed, shared by the client and the verifier.
func TestPrivilegedPrincipal(t *testing.T) {
	f := newFixture(t, "allow alice "+tenant+":"+userOID+" "+userUPN+"\n")
	c := f.v1Claims()
	c["roles"] = []string{"access.privileged"}

	f.v.Account = &Account{Name: "root", UID: 0}
	if _, err := f.check("root", c); !errors.Is(err, ErrPrivilegedCertificate) {
		t.Errorf("root without privileged access: %v", err)
	}
	res, err := f.checkElevated("root", c)
	if err != nil || !res.Elevated || res.Privileged != "uid 0" {
		t.Errorf("root with privileged access: %+v, %v", res, err)
	}

	// An ordinary account needs neither, and works either way.
	f.v.Account = &Account{Name: "alice", UID: 1001, Groups: []string{"alice"}}
	if _, err := f.check("alice", c); err != nil {
		t.Errorf("ordinary account: %v", err)
	}
	if _, err := f.checkElevated("alice", c); err != nil {
		t.Errorf("ordinary account, elevated: %v", err)
	}

	// A privileged account needs both the certificate and the role.
	f2 := newFixture(t, "")
	f2.v.Account = &Account{Name: "root", UID: 0}
	c2 := f2.v1Claims()
	if _, err := f2.checkElevated("root", c2); err == nil || !strings.Contains(err.Error(), "access.privileged") {
		t.Errorf("elevated without the role: %v", err)
	}
	c2["roles"] = []string{"access.privileged"}
	if _, err := f2.check("root", c2); !errors.Is(err, ErrPrivilegedCertificate) {
		t.Errorf("the role without elevating: %v", err)
	}
	if _, err := f2.checkElevated("root", c2); err != nil {
		t.Errorf("the role and elevated: %v", err)
	}

	// The setting is gone: the name isn't the host's to choose.
	if _, err := parseTestConfig(("tenant " + tenant + "\naudience x\nprivileged_principal shoossh-privileged\n")); err == nil {
		t.Error("accepted privileged_principal")
	}
}

// privilege="required" on a grant makes that login privileged, whatever
// the account, even on a host with no privileged settings.
func TestGrantRequiresPrivilege(t *testing.T) {
	f := newFixture(t, "allow alice privilege=\"required\" "+tenant+":"+userOID+" "+userUPN+"\n")
	if !f.v.Config.Allow[len(f.v.Config.Allow)-1].Options.PrivilegeRequired {
		t.Fatal("the option wasn't read")
	}
	c := f.v1Claims()
	c["roles"] = []string{"access.privileged"}
	if _, err := f.check("alice", c); err == nil || !strings.Contains(err.Error(), "grant requires privileged access") ||
		!strings.Contains(err.Error(), "shoossh-privileged") {
		t.Errorf("not switched on: %v", err)
	}
	res, err := f.checkElevated("alice", c)
	if err != nil || !res.Elevated || res.Privileged != "the grant requires privileged access" ||
		!strings.Contains(res.Rule, `allow alice privilege="required" `) {
		t.Errorf("switched on: %+v, %v", res, err)
	}

	// From a user's file too; and another grant for the same person can't
	// get round it.
	f2 := newFixture(t, "allow alice "+tenant+":"+userOID+" "+userUPN+"\n")
	f2.v.UserRules = []UserRule{{Options: authid.Options{PrivilegeRequired: true}, Identity: Identity{Tenant: tenant, Object: userOID}, UPN: userUPN, Source: "file:1"}}
	c2 := f2.v1Claims()
	c2["roles"] = []string{"access.privileged"}
	if _, err := f2.check("alice", c2); err == nil || !strings.Contains(err.Error(), "grant requires privileged access") {
		t.Errorf("an unmarked grant got round the option: %v", err)
	}
	if _, err := f2.checkElevated("alice", c2); err != nil {
		t.Errorf("switched on: %v", err)
	}

	// The role is needed for it as well.
	f3 := newFixture(t, "allow alice privilege=\"required\" "+tenant+":"+userOID+" "+userUPN+"\n")
	f3.v.Account = &Account{Name: "alice", UID: 1001, Groups: []string{"alice"}}
	c3 := f3.v1Claims()
	if _, err := f3.checkElevated("alice", c3); err == nil || !strings.Contains(err.Error(), "access.privileged") {
		t.Errorf("without the role: %v", err)
	}
	c3["roles"] = []string{"access.privileged"}
	if _, err := f3.checkElevated("alice", c3); err != nil {
		t.Errorf("with the role: %v", err)
	}

	// Others' grants, and other accounts, are unaffected.
	f4 := newFixture(t, "allow alice privilege=\"required\" "+tenant+":aaaaaaaa-0000-4000-8000-000000000001 other@example.com\nallow alice "+tenant+":"+userOID+" "+userUPN+"\n")
	if _, err := f4.check("alice", f4.v1Claims()); err != nil {
		t.Errorf("someone else's option applied: %v", err)
	}

	for _, bad := range []string{
		"allow alice privilege=\"sometimes\" " + tenant + ":" + userOID + " " + userUPN,
		"allow alice privileged=\"required\" " + tenant + ":" + userOID + " " + userUPN,
		"allow alice " + tenant + ":" + userOID + " privilege=\"required\" " + userUPN,
	} {
		if _, err := parseTestConfig(("tenant " + tenant + "\naudience a\n" + bad + "\n")); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// testDropIn is where parseTestConfig's grants claim to come from.
const testDropIn = "/etc/shoossh/authorized_identities.d/test.conf"

// parseTestConfig parses text as a server keeps it: allow lines in a
// drop-in file, everything else in verifier.conf.
func parseTestConfig(text string) (*Config, error) {
	var conf, grants strings.Builder
	for _, line := range strings.Split(text, "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == "allow" {
			grants.WriteString(line + "\n")
		} else {
			conf.WriteString(line + "\n")
		}
	}
	c, err := ParseConfig(strings.NewReader(conf.String()))
	if err != nil {
		return nil, err
	}
	rules, err := c.parseDropIn(strings.NewReader(grants.String()), testDropIn)
	if err != nil {
		return nil, err
	}
	c.Allow = append(c.Allow, rules...)
	return c, nil
}

// A rejection of a token Entra signed carries its claims, for the log; one
// whose signature doesn't verify carries none.
func TestTokenDeniedCarriesClaims(t *testing.T) {
	f := newFixture(t, "")
	c := f.v1Claims()
	c["scp"] = "SSH.login"
	c["roles"] = []string{"access.privileged"}
	_, err := f.check("claude", c)
	var d *TokenDenied
	if !errors.As(err, &d) || d.Claims == nil {
		t.Fatalf("scope rejected: %v", err)
	}
	desc := d.Claims.Describe()
	for _, want := range []string{`scp="SSH.login"`, `roles="access.privileged"`, `oid="` + userOID + `"`} {
		if !strings.Contains(desc, want) {
			t.Errorf("describe lacks %s: %s", want, desc)
		}
	}
	// A rejection later on, for the account, carries them too.
	if _, err := f.check("bob", f.v1Claims()); !errors.As(err, &d) {
		t.Errorf("no grant: %v", err)
	}
	// Signed by another key: nothing to vouch for the claims.
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	k, typ := f.offer(f.sign(f.v1Claims(), other))
	if _, err := f.v.Check(context.Background(), "claude", typ, k); err == nil || errors.As(err, &d) {
		t.Errorf("forged token: %v", err)
	}
	// Allowed: the scopes are in the result.
	res, err := f.check("claude", f.v1Claims())
	if err != nil || len(res.Scopes) == 0 {
		t.Errorf("allowed: %+v, %v", res, err)
	}
}

// privateDir is a temporary folder only this user can write to, whatever
// the umask: a cache that others can write to is ignored.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}
