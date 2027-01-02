//go:build unix

package authid

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const (
	rel     = DefaultPath
	tenant  = "aaaaaaaa-1111-4111-8111-111111111111"
	userOID = "cccccccc-3333-4333-8333-333333333333"
)

// home makes a home directory with a .shoossh folder and, if content isn't
// empty, an authorized_identities file, all owned by the test's user.
func home(t *testing.T, content string) string {
	t.Helper()
	h := t.TempDir()
	if err := os.Chmod(h, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(h, ".shoossh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if content != "" {
		if err := os.WriteFile(filepath.Join(h, rel), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func TestReadAuthorizedIdentities(t *testing.T) {
	h := home(t, `# who may log in as me
`+tenant+`:`+userOID+` David.Cureton@example.com David's laptop
  `+strings.ToUpper(tenant)+`:0A1B2C3D-0000-4000-8000-000000000123	alice@example.com	work

alice@example.com
oid:`+userOID+`
`+tenant+`:`+userOID+`
`+tenant+`:`+userOID+` not-a-upn
privilege="required" `+tenant+`:`+userOID+` bob@example.com
privilege="sometimes" `+tenant+`:`+userOID+` secret-typo@example.com
privilege="required"
`)
	rules, warnings, err := ReadAuthorizedIdentities(h, os.Getuid(), rel)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(h, rel)
	want := []Rule{
		{Identity: Identity{tenant, userOID}, UPN: "David.Cureton@example.com", Source: file + ":2"},
		{Identity: Identity{tenant, "0a1b2c3d-0000-4000-8000-000000000123"}, UPN: "alice@example.com", Source: file + ":3"},
		{Options: Options{PrivilegeRequired: true}, Identity: Identity{tenant, userOID}, UPN: "bob@example.com", Source: file + ":9"},
	}
	if len(rules) != 3 || rules[0] != want[0] || rules[1] != want[1] || rules[2] != want[2] {
		t.Errorf("rules = %+v", rules)
	}
	if len(warnings) != 6 || !strings.Contains(warnings[4], ":10 has an option shoossh doesn't know") ||
		!strings.HasSuffix(warnings[5], ":11 has options but no identity; skipped") || !strings.HasSuffix(warnings[0], ":5 is not <tenant-id>:<object-id> <upn>; skipped") ||
		!strings.HasSuffix(warnings[2], ":7 needs the user's UPN after the identity; skipped") {
		t.Errorf("warnings = %q", warnings)
	}
	for _, w := range warnings {
		if strings.Contains(w, "alice") || strings.Contains(w, "oid:") || strings.Contains(w, "not-a-upn") || strings.Contains(w, "sometimes") {
			t.Errorf("a warning shows the file's contents: %q", w)
		}
	}
}

func TestMissingAuthorizedIdentities(t *testing.T) {
	for name, h := range map[string]string{
		"no file":   home(t, ""),
		"no folder": t.TempDir(),
		"no home":   filepath.Join(t.TempDir(), "gone"),
	} {
		if name == "no folder" {
			os.Chmod(h, 0o755)
		}
		rules, warnings, err := ReadAuthorizedIdentities(h, os.Getuid(), rel)
		if rules != nil || warnings != nil || err != nil {
			t.Errorf("%s: %v %v %v", name, rules, warnings, err)
		}
	}
}

// Anything another user could have written, or swapped for a link, makes
// the file count for nothing.
func TestUnsafeAuthorizedIdentities(t *testing.T) {
	line := tenant + ":" + userOID + " david@example.com\n"
	cases := map[string]func(h string){
		"group-writable file": func(h string) { os.Chmod(filepath.Join(h, rel), 0o620) },
		"world-writable file": func(h string) { os.Chmod(filepath.Join(h, rel), 0o602) },
		"writable folder":     func(h string) { os.Chmod(filepath.Join(h, ".shoossh"), 0o770) },
		"writable home":       func(h string) { os.Chmod(h, 0o777) },
		"symlinked file": func(h string) {
			target := filepath.Join(h, "elsewhere")
			os.WriteFile(target, []byte(line), 0o600)
			os.Remove(filepath.Join(h, rel))
			os.Symlink(target, filepath.Join(h, rel))
		},
		"symlinked folder": func(h string) {
			real := filepath.Join(h, "real")
			os.Mkdir(real, 0o700)
			os.WriteFile(filepath.Join(real, "authorized_identities"), []byte(line), 0o600)
			os.RemoveAll(filepath.Join(h, ".shoossh"))
			os.Symlink(real, filepath.Join(h, ".shoossh"))
		},
		"folder is a file": func(h string) {
			os.RemoveAll(filepath.Join(h, ".shoossh"))
			os.WriteFile(filepath.Join(h, ".shoossh"), []byte(line), 0o600)
		},
		"fifo": func(h string) { // must fail fast, not hang
			os.Remove(filepath.Join(h, rel))
			syscall.Mkfifo(filepath.Join(h, rel), 0o600)
		},
	}
	for name, spoil := range cases {
		h := home(t, line)
		spoil(h)
		rules, _, err := ReadAuthorizedIdentities(h, os.Getuid(), rel)
		if err == nil || rules != nil {
			t.Errorf("%s: rules %v, err %v", name, rules, err)
		}
	}
	// Owned by someone who is neither the user nor root.
	if os.Getuid() != 0 {
		h := home(t, line)
		if _, _, err := ReadAuthorizedIdentities(h, os.Getuid()+1, rel); err == nil || !strings.Contains(err.Error(), "owned by") {
			t.Errorf("file of another user: %v", err)
		}
	}
}

func TestGroupsAndUIDMin(t *testing.T) {
	u := os.Getenv("USER")
	if u == "" {
		t.Skip("no USER")
	}
	groups, err := Groups(u)
	if err != nil || len(groups) == 0 {
		t.Fatalf("Groups(%s) = %v, %v", u, groups, err)
	}
	if _, err := Groups("no-such-user-shoossh"); err == nil {
		t.Error("Groups of a missing user succeeded")
	}
	defs := filepath.Join(t.TempDir(), "login.defs")
	os.WriteFile(defs, []byte("# comment\nUID_MAX\t\t60000\nUID_MIN\t\t\t 500\n"), 0o644)
	if uid, ok := UIDMin(defs); !ok || uid != 500 {
		t.Errorf("UIDMin = %d, %v", uid, ok)
	}
	if uid, ok := UIDMax(defs); !ok || uid != 60000 {
		t.Errorf("UIDMax = %d, %v", uid, ok)
	}
	if _, ok := UIDMin(filepath.Join(t.TempDir(), "missing")); ok {
		t.Error("UIDMin of a missing file")
	}
}

func TestParseOptions(t *testing.T) {
	for in, want := range map[string]bool{
		`privilege="required"`:                      true,
		`privilege="required",privilege="required"`: true,
	} {
		o, err := ParseOptions(in)
		if err != nil || o.PrivilegeRequired != want || o.String() != `privilege="required"` {
			t.Errorf("%s: %+v, %v", in, o, err)
		}
	}
	for _, bad := range []string{`privilege=required`, `privilege="optional"`, `privileged="required"`,
		`privilege="required",`, `privilege="req"uired"`, `=`, `privilege=""`} {
		if _, err := ParseOptions(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if (Options{}).String() != "" {
		t.Error("no options should write nothing")
	}
}

func TestReadGroups(t *testing.T) {
	h := home(t, "%developers the team\nprivilege=\"required\" %server-admins\n%\n%secret,typo\n")
	rules, warnings, err := ReadAuthorizedIdentities(h, os.Getuid(), rel)
	file := filepath.Join(h, rel)
	if err != nil || len(rules) != 2 || rules[0] != (Rule{Group: "developers", Source: file + ":1"}) ||
		rules[1] != (Rule{Group: "server-admins", Options: Options{PrivilegeRequired: true}, Source: file + ":2"}) {
		t.Errorf("rules %+v, %v", rules, err)
	}
	if len(warnings) != 2 || strings.Contains(strings.Join(warnings, " "), "secret") {
		t.Errorf("warnings %q", warnings)
	}
}
