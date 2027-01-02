//go:build unix

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shoossh/shoossh/internal/verify"
)

const (
	tid = "aaaaaaaa-1111-4111-8111-111111111111"
	oid = "cccccccc-3333-4333-8333-333333333333"
)

// fakeSudo installs a sudo that runs its command directly, and a helper
// script with the given body.
func fakeSudo(t *testing.T, helperBody string) *verify.Config {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old := sudo
	sudo = write("sudo", `[ "$1" = -n ] && [ "$2" = -- ] || exit 1; shift 2; exec "$@"`+"\n")
	t.Cleanup(func() { sudo = old })
	oldSelf := self
	self = write("helper", "[ \"$1\" = read-identities ] || exit 2; shift\n"+helperBody)
	t.Cleanup(func() { self = oldSelf })
	return &verify.Config{AuthorizedIdentities: true}
}

func TestUserRulesFromHelper(t *testing.T) {
	cfg := fakeSudo(t, `[ "$1" = alice ] || exit 3
echo "`+tid+`:`+oid+` alice@example.com /home/alice/.shoossh/authorized_identities:2"
echo "root:x:0:0:root:/root:/bin/bash"
echo "`+strings.ToUpper(tid)+`:not-a-guid a@b /x:1"
echo "`+tid+`:`+oid+` /x:1"
echo "/home/alice/.shoossh/authorized_identities:4 is not <tenant-id>:<object-id>; skipped" >&2
`)
	rules, notes := userRules(context.Background(), cfg, "alice")
	if len(rules) != 1 || rules[0].Identity.String() != tid+":"+oid || rules[0].UPN != "alice@example.com" || rules[0].Source != "/home/alice/.shoossh/authorized_identities:2" {
		t.Errorf("rules = %+v", rules)
	}
	// Anything that isn't an identity is dropped, and never logged.
	for _, n := range notes {
		if strings.Contains(n, "root:x") {
			t.Errorf("note shows helper output: %q", n)
		}
	}
	if len(notes) != 4 {
		t.Errorf("notes = %q", notes)
	}
}

// When the helper, running as root, says the file is unsafe, the verifier
// doesn't second-guess it by reading the file itself.
func TestHelperRefusalIsFinal(t *testing.T) {
	cfg := fakeSudo(t, `echo "/home/claude/.shoossh is writable by group or others" >&2; exit 3`+"\n")
	rules, notes := userRules(context.Background(), cfg, os.Getenv("USER"))
	if rules != nil || len(notes) != 1 || strings.Contains(notes[0], "directly") {
		t.Errorf("rules %v, notes %q", rules, notes)
	}
}

// If sudo itself fails, the verifier falls back to reading the file, and
// says so.
func TestSudoFailureFallsBack(t *testing.T) {
	cfg := fakeSudo(t, "exit 0\n")
	sudo = filepath.Join(filepath.Dir(sudo), "helper-that-fails")
	os.WriteFile(sudo, []byte("#!/bin/sh\necho 'sudo: a password is required' >&2\nexit 1\n"), 0o755)
	_, notes := userRules(context.Background(), cfg, "no-such-user-shoossh")
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "Reading the file directly") || !strings.Contains(joined, "no such user") {
		t.Errorf("notes = %q", notes)
	}
}

func TestUserRulesOff(t *testing.T) {
	cfg := fakeSudo(t, "echo "+tid+":"+oid+" a@b x:1\n")
	cfg.AuthorizedIdentities = false
	if rules, notes := userRules(context.Background(), cfg, "alice"); rules != nil || notes != nil {
		t.Errorf("off: %v %v", rules, notes)
	}
}

// The helper passes a grant's options before its identity; bad options drop
// the line, never the option alone.
func TestUserRulesOptionsFromHelper(t *testing.T) {
	cfg := fakeSudo(t, `echo 'privilege="required" `+tid+`:`+oid+` alice@example.com /x:1'
echo 'privilege="sometimes" `+tid+`:`+oid+` bob@example.com /x:2'
echo 'privilege="required"'
`)
	rules, notes := userRules(context.Background(), cfg, "alice")
	if len(rules) != 1 || !rules[0].Options.PrivilegeRequired || rules[0].UPN != "alice@example.com" || rules[0].Source != "/x:1" {
		t.Errorf("rules = %+v", rules)
	}
	if len(notes) != 2 {
		t.Errorf("notes = %q", notes)
	}
}

// Groups come through the helper too; anything malformed is dropped.
func TestUserGroupsFromHelper(t *testing.T) {
	cfg := fakeSudo(t, `echo "%developers /home/alice/.shoossh/authorized_identities:2"
echo 'privilege="required" %admins /home/alice/.shoossh/authorized_identities:3'
echo "%developers"
echo "%bad,name /x:1"
`)
	rules, notes := userRules(context.Background(), cfg, "alice")
	if len(rules) != 2 || rules[0].Group != "developers" || rules[0].Source != "/home/alice/.shoossh/authorized_identities:2" ||
		rules[1].Group != "admins" || !rules[1].Options.PrivilegeRequired {
		t.Errorf("rules = %+v", rules)
	}
	if len(notes) != 2 {
		t.Errorf("notes = %q", notes)
	}
}

// What sudo runs as root takes one user name and nothing else.
func TestReadIdentities(t *testing.T) {
	for _, args := range [][]string{nil, {"alice", "bob"}, {"--config", "/x"}} {
		var out, errs bytes.Buffer
		if code := readIdentities(args, &out, &errs); code != 2 || out.Len() != 0 {
			t.Errorf("%q: exit %d, %q", args, code, out.String())
		}
	}
	for _, name := range []string{"no-such-user-shoossh", "--help", "../etc", ""} {
		var out, errs bytes.Buffer
		if code := readIdentities([]string{name}, &out, &errs); code != helperRefused || out.Len() != 0 || errs.Len() == 0 {
			t.Errorf("%q: exit %d, %q, %q", name, code, out.String(), errs.String())
		}
	}
}
