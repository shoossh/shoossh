package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shoossh/shoossh/internal/authid"
	"github.com/shoossh/shoossh/internal/verify"
)

func TestGECOSRuleLookup(t *testing.T) {
	const tid, oid = "aaaaaaaa-1111-4111-8111-111111111111", "bbbbbbbb-2222-4222-8222-222222222222"
	cfg := &verify.Config{Tenant: tid, GECOSIdentities: true, UIDMin: 1000}
	gecos, uid := "", 1001
	var lookupErr error
	saved := lookupPasswd
	t.Cleanup(func() { lookupPasswd = saved })
	lookupPasswd = func(name string) (authid.Entry, error) {
		return authid.Entry{Home: "/home/" + name, UID: uid, GECOS: gecos}, lookupErr
	}

	gecos = "Alice,,,,tid=" + tid + " oid=" + oid + " upn=alice@example.com"
	rule, note := gecosRule(cfg, "alice")
	if rule == nil || note != "" || rule.Identity.Object != oid || rule.UPN != "alice@example.com" {
		t.Fatalf("got %+v, note %q", rule, note)
	}

	for name, c := range map[string]struct {
		gecos string
		err   error
		note  string
	}{
		"no mapping":   {"Alice,,,", nil, ""},
		"incomplete":   {",,,,tid=" + tid + " oid=" + oid, nil, "no upn="},
		"other tenant": {",,,,tid=cccccccc-3333-4333-8333-333333333333 oid=" + oid + " upn=a@example.com", nil, "only accepts"},
		"no account":   {"", authid.ErrNoUser, "no such user"},
		"getent fails": {"", errors.New("getent passwd alice: timeout"), "timeout"},
	} {
		gecos, lookupErr = c.gecos, c.err
		rule, note := gecosRule(cfg, "alice")
		if rule != nil {
			t.Errorf("%s: granted %+v", name, rule)
		}
		if c.note == "" && note != "" || c.note != "" && !strings.Contains(note, c.note) {
			t.Errorf("%s: note %q, want %q", name, note, c.note)
		}
	}
}

// GECOS grants only count for uids in gecos_uid_range, by default
// 1000-59999: the directory can't grant root or a system account.
func TestGECOSUIDRange(t *testing.T) {
	const tid, oid = "aaaaaaaa-1111-4111-8111-111111111111", "bbbbbbbb-2222-4222-8222-222222222222"
	mapping := "Alice,,,,tid=" + tid + " oid=" + oid + " upn=alice@example.com"
	gecos, uid := mapping, 0
	saved := lookupPasswd
	t.Cleanup(func() { lookupPasswd = saved })
	lookupPasswd = func(name string) (authid.Entry, error) {
		return authid.Entry{Home: "/home/" + name, UID: uid, GECOS: gecos}, nil
	}
	cfg := &verify.Config{Tenant: tid, GECOSIdentities: true, UIDMin: 1000}
	savedDefs := loginDefs
	t.Cleanup(func() { loginDefs = savedDefs })
	loginDefs = filepath.Join(t.TempDir(), "missing") // so 1000-59999
	for _, c := range []struct {
		uids    *verify.UIDRange
		uid     int
		granted bool
	}{
		{nil, 0, false},
		{nil, 999, false},
		{nil, 1000, true},
		{nil, 59999, true},
		{nil, 60000, false},
		{nil, 65534, false}, // nobody
		{&verify.UIDRange{Min: 2000, Max: 3000}, 1999, false},
		{&verify.UIDRange{Min: 2000, Max: 3000}, 2000, true},
		{&verify.UIDRange{Min: 2000, Max: 3000}, 3000, true},
		{&verify.UIDRange{Min: 2000, Max: 3000}, 3001, false},
		{&verify.UIDRange{Min: 0}, 0, true}, // the administrator's explicit choice
	} {
		cfg.GECOSUIDs, uid = c.uids, c.uid
		rule, note := gecosRule(cfg, "alice")
		if (rule != nil) != c.granted {
			t.Errorf("range %v, uid %d: granted %v, want %v (%s)", c.uids, c.uid, rule != nil, c.granted, note)
		}
		if !c.granted && !strings.Contains(note, "outside gecos_uid_range") {
			t.Errorf("range %v, uid %d: note %q", c.uids, c.uid, note)
		}
	}
	// login.defs moves the default.
	loginDefs = filepath.Join(t.TempDir(), "login.defs")
	os.WriteFile(loginDefs, []byte("UID_MIN\t5000\nUID_MAX\t70000\n"), 0o644)
	cfg.GECOSUIDs = nil
	for u, granted := range map[int]bool{4999: false, 5000: true, 70000: true, 70001: false} {
		uid = u
		if rule, note := gecosRule(cfg, "alice"); (rule != nil) != granted {
			t.Errorf("login.defs 5000-70000, uid %d: granted %v (%s)", u, rule != nil, note)
		}
	}
	// No mapping at all: nothing to say.
	cfg.GECOSUIDs, uid, gecos = nil, 0, "root"
	if rule, note := gecosRule(cfg, "root"); rule != nil || note != "" {
		t.Errorf("root without a mapping: %v, %q", rule, note)
	}
}
