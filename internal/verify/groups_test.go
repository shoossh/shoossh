package verify

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/shoossh/shoossh/internal/authid"
)

func TestParseAllowGroup(t *testing.T) {
	for line, want := range map[string]Rule{
		"allow deploy %developers":                       {Principal: "deploy", Group: "developers", Line: 1},
		`allow root privilege="required" %server-admins`: {Principal: "root", Group: "server-admins", Options: authid.Options{PrivilegeRequired: true}, Line: 1},
	} {
		if r, err := parseAllow(strings.Fields(line), 1); err != nil || r != want {
			t.Errorf("%s: %+v, %v", line, r, err)
		}
	}
	id := tenant + ":" + userOID
	for _, line := range []string{
		"allow deploy %",
		"allow deploy %-s",
		"allow deploy %a,b",
		"allow deploy %developers alice@example.com",
		"allow deploy developers",
		"allow %developers " + id + " a@example.com",
		"allow deploy " + id + " %developers",
		`allow deploy privilege="sometimes" %developers`,
		"allow %developers",
	} {
		if r, err := parseAllow(strings.Fields(line), 1); err == nil {
			t.Errorf("%s was accepted: %+v", line, r)
		}
	}
}

// A group that hasn't been turned into people lets nobody in, and people
// who come from one are checked like any other grant: UPN, and the
// strictest of their options.
func TestGroupGrants(t *testing.T) {
	f := newFixture(t, "")
	c := f.v1Claims()
	const other = "0a1b2c3d-0000-4000-8000-000000000123"
	c["oid"] = other
	f.v.Config.Allow = append(f.v.Config.Allow, Rule{Principal: "alice", Group: "developers", Line: 9})
	f.v.UserRules = []UserRule{{Group: "developers", Source: "x:1"}}
	if _, err := f.check("alice", c); err == nil || !strings.Contains(err.Error(), "no grant") {
		t.Fatalf("an unexpanded group: %v", err)
	}
	m := UserRule{Identity: Identity{Tenant: tenant, Object: other}, UPN: "someone.else@example.com", Source: "x:1 %developers (carol)"}
	f.v.UserRules = []UserRule{m}
	if _, err := f.check("alice", c); err == nil || !strings.Contains(err.Error(), "UPN") {
		t.Fatalf("a mismatched UPN: %v", err)
	}
	m.UPN = "david.cureton@example.com"
	f.v.UserRules = []UserRule{m}
	res, err := f.check("alice", c)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rule != m.Source || !strings.Contains(res.Line, `environment="SHOOSSH_GRANT=x:1 %developers (carol)"`) {
		t.Errorf("rule %q, line %s", res.Rule, res.Line)
	}
	strict := m
	strict.Options.PrivilegeRequired = true
	f.v.UserRules = []UserRule{m, strict}
	if _, err := f.check("alice", c); err == nil || !strings.Contains(err.Error(), "privileged") {
		t.Errorf("a plain grant got round the group's privilege=required: %v", err)
	}
}

// The example the package installs turns nothing on as it is, and is valid
// with every setting uncommented, so what its comments say exists.
func TestExampleConfig(t *testing.T) {
	b, err := os.ReadFile("../../packaging/linux/verifier.conf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseConfig(strings.NewReader(string(b))); err == nil || !strings.Contains(err.Error(), "isn't set up") {
		t.Errorf("as shipped: %v", err)
	}
	on := regexp.MustCompile(`(?m)^#([a-z])`).ReplaceAllString(string(b), "$1")
	c, err := ParseConfig(strings.NewReader(on))
	if err != nil {
		t.Fatalf("uncommented: %v", err)
	}
	if len(c.Audiences) != 2 || len(c.Clients) != 1 || c.GECOSUIDs == nil || len(c.PrivilegedServices) != 2 || len(c.Warnings) != 0 {
		t.Errorf("uncommented: %+v", c)
	}
}
