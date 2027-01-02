package main

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/shoossh/shoossh/internal/authid"
	"github.com/shoossh/shoossh/internal/verify"
)

const (
	groupTenant = "aaaaaaaa-1111-4111-8111-111111111111"
	aliceOID    = "bbbbbbbb-2222-4222-8222-222222222222"
	bobOID      = "cccccccc-3333-4333-8333-333333333333"
)

// fakeDirectory replaces the group and passwd lookups.
func fakeDirectory(t *testing.T, groups map[string][]string, accounts map[string]authid.Entry) {
	t.Helper()
	g, p := lookupGroup, lookupPasswds
	t.Cleanup(func() { lookupGroup, lookupPasswds = g, p })
	lookupGroup = func(name string) ([]string, error) {
		if m, ok := groups[name]; ok {
			return m, nil
		}
		return nil, authid.ErrNoGroup
	}
	lookupPasswds = func([]string) (map[string]authid.Entry, error) { return accounts, nil }
}

func mapping(tenant, oid, upn string) string {
	return "X,,,,tid=" + tenant + " oid=" + oid + " upn=" + upn
}

func groupFixture(t *testing.T) *verify.Config {
	fakeDirectory(t, map[string][]string{
		"developers": {"alice", "bob", "nomap", "rootish", "foreign", "gone"},
		"empty":      nil,
	}, map[string]authid.Entry{
		"alice":   {UID: 1001, GECOS: mapping(groupTenant, aliceOID, "alice@example.com")},
		"bob":     {UID: 1002, GECOS: mapping(groupTenant, bobOID, "bob@example.com")},
		"nomap":   {UID: 1003, GECOS: "No Mapping"},
		"rootish": {UID: 0, GECOS: mapping(groupTenant, "dddddddd-4444-4444-8444-444444444444", "r@example.com")},
		"foreign": {UID: 1004, GECOS: mapping("eeeeeeee-5555-4555-8555-555555555555", aliceOID, "f@example.com")},
	})
	return &verify.Config{Tenant: groupTenant, GECOSIdentities: true, GECOSUIDs: &verify.UIDRange{Min: 1000, Max: 60000},
		Allow: []verify.Rule{
			{Principal: "deploy", Group: "developers", File: "/etc/x.conf", Line: 3},
			{Principal: "other", Group: "empty", File: "/etc/x.conf", Line: 4},
		}}
}

// A group's grant is for the people its members' accounts belong to, and
// only the accounts whose own GECOS grant would count.
func TestExpandGroups(t *testing.T) {
	cfg := groupFixture(t)
	direct := verify.UserRule{Identity: authid.Identity{Tenant: groupTenant, Object: bobOID}, UPN: "bob@example.com", Source: "direct"}
	rules, notes := expandGroups(cfg, "deploy", []verify.UserRule{direct})
	if len(notes) != 0 || len(rules) != 3 || rules[0] != direct {
		t.Fatalf("rules %+v, notes %q", rules, notes)
	}
	a := rules[1]
	if a.Identity.Object != aliceOID || a.UPN != "alice@example.com" || a.Group != "" || a.Source != "/etc/x.conf:3 %developers (alice)" {
		t.Errorf("alice: %+v", a)
	}
	if rules[2].Identity.Object != bobOID {
		t.Errorf("bob: %+v", rules[2])
	}
	// Another account's group grants aren't this one's.
	for _, user := range []string{"root", "other"} {
		if rules, _ := expandGroups(cfg, user, nil); len(rules) != 0 {
			t.Errorf("%s: %+v", user, rules)
		}
	}
}

// The same grant in a user's authorized_identities, with an option.
func TestExpandUserGroups(t *testing.T) {
	cfg := groupFixture(t)
	g := verify.UserRule{Group: "developers", Options: authid.Options{PrivilegeRequired: true}, Source: "/home/carol/.shoossh/authorized_identities:2"}
	rules, _ := expandGroups(cfg, "carol", []verify.UserRule{g})
	if len(rules) != 2 || !rules[0].Options.PrivilegeRequired || !rules[1].Options.PrivilegeRequired ||
		rules[0].Source != g.Source+" %developers (alice)" {
		t.Errorf("rules %+v", rules)
	}
}

func TestExpandGroupsGivesNothing(t *testing.T) {
	cfg := groupFixture(t)
	check := func(name, group, want string) {
		t.Helper()
		rules, notes := expandGroups(cfg, "carol", []verify.UserRule{{Group: group, Source: "f:1"}})
		if len(rules) != 0 || len(notes) != 1 || !strings.Contains(notes[0], want) {
			t.Errorf("%s: rules %+v, notes %q", name, rules, notes)
		}
	}
	check("missing group", "nosuch", "no such group")
	lookupPasswds = func([]string) (map[string]authid.Entry, error) { return nil, errors.New("timeout") }
	check("lookup fails", "developers", "timeout")
	cfg.GECOSIdentities = false
	check("gecos off", "developers", "gecos_identities yes")
}

func TestPrintGroups(t *testing.T) {
	cfg := groupFixture(t)
	var b bytes.Buffer
	printGroups(&b, cfg)
	for _, want := range []string{
		"developers is alice (alice@example.com), bob (bob@example.com)\n",
		"empty is nobody\n",
		"nomap: no tid=", "rootish: ", "outside gecos_uid_range", "foreign: ", "gone: no such account",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in:\n%s", want, b.String())
		}
	}
}

// The real lookups: a number is a name, never a gid or a uid.
func TestGroupLookups(t *testing.T) {
	if _, err := authid.GroupMembers("no-such-group-shoossh"); !errors.Is(err, authid.ErrNoGroup) {
		t.Errorf("missing group: %v", err)
	}
	if m, err := authid.GroupMembers("0"); !errors.Is(err, authid.ErrNoGroup) {
		t.Errorf("gid 0 as a name: %v, %v", m, err)
	}
	if _, err := authid.GroupMembers("-s"); err == nil || errors.Is(err, authid.ErrNoGroup) {
		t.Errorf("an option as a group: %v", err)
	}
	if _, err := authid.GroupMembers("root"); err != nil {
		t.Errorf("root: %v", err)
	}
	many := slices.Repeat([]string{"root", "no-such-user-shoossh", "0", "--help"}, 800)
	e, err := authid.Passwds(many)
	if err != nil || len(e) != 1 || e["root"].Home != "/root" {
		t.Errorf("Passwds: %+v, %v", e, err)
	}
}
