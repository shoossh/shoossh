package verify

import (
	"strings"
	"testing"
)

func TestGECOSRule(t *testing.T) {
	const tid, oid = "aaaaaaaa-1111-4111-8111-111111111111", "bbbbbbbb-2222-4222-8222-222222222222"
	mapping := "tid=" + tid + " oid=" + strings.ToUpper(oid) + " upn=alice@example.com"
	for _, gecos := range []string{
		"Alice Example,Room 1,555-1,555-2," + mapping,
		",,,," + mapping,
		",,,,note upn=alice@example.com oid=" + oid + " other=x tid=" + tid,
		",,,," + mapping + ",with a comma after", // the other field runs to the end
	} {
		r, ok, err := GECOSRule("alice", gecos)
		if err != nil || !ok {
			t.Fatalf("%q: ok=%v err=%v", gecos, ok, err)
		}
		if r.Identity.Tenant != tid || r.Identity.Object != oid || r.UPN != "alice@example.com" || r.Source != "GECOS of alice" {
			t.Errorf("%q: got %+v", gecos, r)
		}
	}
	// No mapping: nothing to grant, and nothing wrong.
	for _, gecos := range []string{"", "Alice", "Alice,,,", "Alice,,,,staff", "tid=" + tid + " oid=" + oid + " upn=a@b.c,,,,"} {
		if _, ok, err := GECOSRule("alice", gecos); ok || err != nil {
			t.Errorf("%q: ok=%v err=%v, want no mapping", gecos, ok, err)
		}
	}
	// An incomplete or malformed mapping grants nothing and says why.
	for gecos, want := range map[string]string{
		",,,,tid=" + tid + " oid=" + oid:                 "no upn=",
		",,,,oid=" + oid + " upn=a@example.com":          "no tid=",
		",,,,tid=" + tid + " oid=nope upn=a@example.com": "GUIDs",
		",,,,tid=" + tid + " oid=" + oid + " upn=alice":  "not a UPN",
		",,,," + mapping + " oid=" + oid:                 "twice",
		",,,,tid=" + tid + " oid=" + oid + " upn=":       "no upn=",
	} {
		_, ok, err := GECOSRule("alice", gecos)
		if !ok || err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: ok=%v err=%v, want an error with %q", gecos, ok, err, want)
		}
	}
}

func TestGECOSIdentitiesConfig(t *testing.T) {
	base := "tenant " + tenant + "\naudience api://shoossh\n"
	c, err := ParseConfig(strings.NewReader(base))
	if err != nil || c.GECOSIdentities {
		t.Fatalf("default: on=%v err=%v; want off", c != nil && c.GECOSIdentities, err)
	}
	if c, err = ParseConfig(strings.NewReader(base + "gecos_identities yes\n")); err != nil || !c.GECOSIdentities {
		t.Fatalf("yes: err=%v", err)
	}
	if _, err := ParseConfig(strings.NewReader(base + "gecos_identities maybe\n")); err == nil {
		t.Error("gecos_identities maybe was accepted")
	}
}

// A GECOS grant is matched like any other, UPN included.
func TestGECOSGrant(t *testing.T) {
	f := newFixture(t, "")
	other := "0a1b2c3d-0000-4000-8000-000000000123"
	c := f.v1Claims()
	c["oid"] = other
	rule, _, err := GECOSRule("alice", "Alice,,,,tid="+tenant+" oid="+other+" upn=someone.else@example.com")
	if err != nil {
		t.Fatal(err)
	}
	f.v.UserRules = []UserRule{rule}
	if _, err := f.check("alice", c); err == nil || !strings.Contains(err.Error(), "UPN") {
		t.Fatalf("a mismatched UPN: err=%v", err)
	}
	f.v.UserRules[0].UPN = "david.cureton@example.com"
	res, err := f.check("alice", c)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rule != "GECOS of alice" {
		t.Errorf("rule = %q", res.Rule)
	}
}

func TestGECOSUIDRangeDirective(t *testing.T) {
	base := "tenant " + tenant + "\naudience " + apiURI + "\n"
	c, err := ParseConfig(strings.NewReader(base))
	if err != nil || c.GECOSUIDs != nil || c.GECOSRange() != (UIDRange{1000, 59999}) {
		t.Errorf("default: %v, %v", c.GECOSUIDs, err)
	}
	// login.defs, each end on its own; an upside-down one is ignored.
	for defs, want := range map[UIDRange]UIDRange{
		{5000, 70000}: {5000, 70000},
		{5000, 0}:     {5000, 59999},
		{0, 30000}:    {1000, 30000},
		{40000, 300}:  {1000, 59999},
	} {
		c.LoginDefsUIDs = defs
		if got := c.GECOSRange(); got != want {
			t.Errorf("login.defs %v: %v, want %v", defs, got, want)
		}
	}
	c.GECOSUIDs = &UIDRange{Min: 7}
	if c.GECOSRange() != (UIDRange{Min: 7}) {
		t.Errorf("gecos_uid_range doesn't win over login.defs: %v", c.GECOSRange())
	}
	for v, want := range map[string]UIDRange{"10000-59999": {10000, 59999}, "10000-": {Min: 10000}, "0-": {}, "5-5": {5, 5}} {
		c, err := ParseConfig(strings.NewReader(base + "gecos_uid_range " + v + "\n"))
		if err != nil || c.GECOSUIDs == nil || *c.GECOSUIDs != want || c.GECOSRange().String() != v {
			t.Errorf("gecos_uid_range %s: %v, %v", v, c, err)
		}
	}
	for _, v := range []string{"1000", "-1000", "x-", "2000-1000", "1000-x", "0-0", "-"} {
		if _, err := ParseConfig(strings.NewReader(base + "gecos_uid_range " + v + "\n")); err == nil {
			t.Errorf("gecos_uid_range %s was accepted", v)
		}
	}
}
