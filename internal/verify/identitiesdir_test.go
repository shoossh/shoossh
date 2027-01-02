//go:build unix

package verify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const otherOID = "dddddddd-4444-4444-8444-444444444444"

// dropInConfig returns a configuration whose identities_dir is a new
// directory holding files, owned by the test's user.
func dropInConfig(t *testing.T, files map[string]string) (*Config, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "authorized_identities.d")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c, err := parseTestConfig("tenant " + tenant + "\naudience " + apiURI +
		"\nallow root " + tenant + ":" + userOID + " " + userUPN + "\nidentities_dir " + dir + "\n")
	if err != nil {
		t.Fatal(err)
	}
	return c, dir
}

func TestIdentitiesDir(t *testing.T) {
	good := "# from a package\n\nallow alice " + tenant + ":" + otherOID + " alice@example.com\n" +
		`allow bob privilege="required" ` + tenant + ":" + otherOID + " alice@example.com # admin\n"
	c, dir := dropInConfig(t, map[string]string{
		"10-good.conf":           good,
		"20-other-tenant.conf":   "allow carol 11111111-1111-4111-8111-111111111111:" + otherOID + " carol@example.com\n",
		"30-not-allow.conf":      "allow dave " + tenant + ":" + otherOID + " dave@example.com\ngecos_identities yes\n",
		"40-bad-line.conf":       "allow erin " + tenant + ":" + otherOID + "\n",
		"50-group-writable.conf": "allow frank " + tenant + ":" + otherOID + " frank@example.com\n",
		"good.conf.dpkg-old":     "allow mallory " + tenant + ":" + otherOID + " m@example.com\n",
		".hidden.conf":           "allow mallory " + tenant + ":" + otherOID + " m@example.com\n",
		"README":                 "not a grant\n",
	})
	os.Chmod(filepath.Join(dir, "50-group-writable.conf"), 0o664)
	os.Symlink(filepath.Join(dir, "10-good.conf"), filepath.Join(dir, "60-link.conf"))
	c.loadIdentitiesDir(os.Getuid())

	var got []string
	for _, r := range c.Allow {
		got = append(got, r.Principal)
	}
	if strings.Join(got, " ") != "root alice bob" {
		t.Fatalf("grants for %v; want root alice bob", got)
	}
	if r := c.Allow[1]; r.File != filepath.Join(dir, "10-good.conf") || r.Line != 3 || r.UPN != "alice@example.com" {
		t.Errorf("alice: %+v", r)
	}
	if !c.Allow[2].Options.PrivilegeRequired || c.Allow[2].Line != 4 {
		t.Errorf("bob: %+v", c.Allow[2])
	}
	if c.Allow[0].File != testDropIn {
		t.Errorf("root's grant is from %q", c.Allow[0].File)
	}
	warnings := strings.Join(c.Warnings, "\n")
	for _, want := range []string{
		"20-other-tenant.conf:1: allow carol",
		`30-not-allow.conf:2: only allow lines may go here, not "gecos_identities"`,
		"40-bad-line.conf:1: allow takes",
		"50-group-writable.conf is writable by group or others",
		"60-link.conf is not a regular file",
	} {
		if !strings.Contains(warnings, want) {
			t.Errorf("no warning %q in:\n%s", want, warnings)
		}
	}
	if len(c.Warnings) != 5 {
		t.Errorf("%d warnings:\n%s", len(c.Warnings), warnings)
	}
}

func TestIdentitiesDirUnsafe(t *testing.T) {
	file := map[string]string{"a.conf": "allow alice " + tenant + ":" + otherOID + " alice@example.com\n"}

	// Another owner, a writable directory, a symlink: nothing is read.
	c, _ := dropInConfig(t, file)
	c.loadIdentitiesDir(os.Getuid() + 1)
	if len(c.Allow) != 1 || len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "is owned by") {
		t.Errorf("other owner: %v %v", c.Allow, c.Warnings)
	}
	c, dir := dropInConfig(t, file)
	os.Chmod(dir, 0o777)
	c.loadIdentitiesDir(os.Getuid())
	if len(c.Allow) != 1 || len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "writable by group or others") {
		t.Errorf("writable directory: %v %v", c.Allow, c.Warnings)
	}
	c, dir = dropInConfig(t, file)
	link := dir + "-link"
	os.Symlink(dir, link)
	c.IdentitiesDir = link
	c.loadIdentitiesDir(os.Getuid())
	if len(c.Allow) != 1 || len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "is a symlink") {
		t.Errorf("symlinked directory: %v %v", c.Allow, c.Warnings)
	}

	// Missing, or turned off: no grants and no warnings.
	c, dir = dropInConfig(t, file)
	c.IdentitiesDir = dir + "-missing"
	c.loadIdentitiesDir(os.Getuid())
	if len(c.Allow) != 1 || len(c.Warnings) != 0 {
		t.Errorf("missing: %v %v", c.Allow, c.Warnings)
	}
	c, _ = dropInConfig(t, file)
	c.IdentitiesDir = "none"
	c.loadIdentitiesDir(os.Getuid())
	if len(c.Allow) != 1 || len(c.Warnings) != 0 {
		t.Errorf("none: %v %v", c.Allow, c.Warnings)
	}
}

func TestIdentitiesDirDirective(t *testing.T) {
	base := "tenant " + tenant + "\naudience " + apiURI + "\n"
	c, err := ParseConfig(strings.NewReader(base))
	if err != nil || c.IdentitiesDir != DefaultIdentitiesDir {
		t.Errorf("default: %q, %v", c.IdentitiesDir, err)
	}
	for _, v := range []string{"none", "/srv/grants.d"} {
		if c, err := ParseConfig(strings.NewReader(base + "identities_dir " + v + "\n")); err != nil || c.IdentitiesDir != v {
			t.Errorf("identities_dir %s: %v, %v", v, c, err)
		}
	}
	if _, err := ParseConfig(strings.NewReader(base + "identities_dir grants.d\n")); err == nil {
		t.Error("a relative identities_dir was accepted")
	}
}

// A drop-in grant lets its identity in, and the session names its file
// and line.
func TestDropInGrant(t *testing.T) {
	f := newFixture(t, "")
	f.v.Config.Path = "/etc/shoossh/verifier.conf"
	f.v.Config.Allow = []Rule{{Principal: "root", Identity: Identity{Tenant: tenant, Object: userOID}, UPN: userUPN, Line: 2, File: "/etc/shoossh/authorized_identities.d/pkg.conf"}}
	res, err := f.check("root", f.v1Claims())
	if err != nil || !strings.Contains(res.Line, `environment="SHOOSSH_GRANT=/etc/shoossh/authorized_identities.d/pkg.conf:2"`) {
		t.Errorf("drop-in grant: %v, %v", res, err)
	}
}

// The example drop-in the package installs must hold no grants as
// shipped, and its example lines must parse once uncommented.
func TestShippedExample(t *testing.T) {
	data, err := os.ReadFile("../../packaging/linux/identities.conf")
	if err != nil {
		t.Fatal(err)
	}
	c := &Config{Tenant: "aaaaaaaa-1111-4111-8111-111111111111"}
	rules, err := c.parseDropIn(strings.NewReader(string(data)), "identities.conf")
	if err != nil || len(rules) != 0 {
		t.Fatalf("as shipped: %v, %v", rules, err)
	}
	var examples []string
	for _, l := range strings.Split(string(data), "\n") {
		if s := strings.TrimSpace(strings.TrimPrefix(l, "#")); strings.HasPrefix(s, "allow ") && strings.Contains(s, "@") {
			examples = append(examples, s)
		}
	}
	rules, err = c.parseDropIn(strings.NewReader(strings.Join(examples, "\n")), "identities.conf")
	if err != nil || len(rules) != 2 || !rules[1].Options.PrivilegeRequired {
		t.Fatalf("examples %q: %v, %v", examples, rules, err)
	}
}
