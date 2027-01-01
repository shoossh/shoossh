//go:build !windows

package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	tA = "aaaaaaaa-1111-4111-8111-111111111111"
	tB = "bbbbbbbb-2222-4222-8222-222222222222"
	cA = "cccccccc-3333-4333-8333-333333333333"
)

func setup(t *testing.T, policy string) string {
	t.Helper()
	for _, n := range []string{"SHOOSSH_TENANT", "SHOOSSH_CLIENT_ID", "SHOOSSH_API_SCOPE", "SHOOSSH_CONFIRM_LOGINS", "SHOOSSH_LOCKED_REQUESTS"} {
		t.Setenv(n, "")
	}
	dir := t.TempDir()
	old, oldOwner := PolicyFile, PolicyOwner
	PolicyFile, PolicyOwner = filepath.Join(dir, "policy.json"), os.Getuid()
	t.Cleanup(func() { PolicyFile, PolicyOwner = old, oldOwner })
	os.Chmod(dir, 0o700) // whatever the umask
	if policy != "" {
		os.WriteFile(PolicyFile, []byte(policy), 0o644)
	}
	return dir
}

func TestPrecedence(t *testing.T) {
	dir := setup(t, `{"tenant_id":"`+tA+`"}`)
	t.Setenv("SHOOSSH_TENANT", tB)
	t.Setenv("SHOOSSH_CLIENT_ID", cA)
	t.Setenv("SHOOSSH_API_SCOPE", "api://env/ssh.login")
	if err := SaveUser(dir, Settings{Tenant: tB, APIScope: "api://user/ssh.login"}); err != nil {
		t.Fatal(err)
	}
	r, warnings := Load(dir)
	if len(warnings) > 0 {
		t.Fatal(warnings)
	}
	// Policy beats the user's file; the file beats the environment.
	if r.Tenant != tA || r.From[Tenant] != FromPolicy || !r.Locked(Tenant) {
		t.Errorf("tenant %s from %q", r.Tenant, r.From[Tenant])
	}
	if r.APIScope != "api://user/ssh.login" || r.From[APIScope] != FromUser || r.Locked(APIScope) {
		t.Errorf("scope %s from %q", r.APIScope, r.From[APIScope])
	}
	if r.ClientID != cA || r.From[ClientID] != FromEnvironment {
		t.Errorf("client %s from %q", r.ClientID, r.From[ClientID])
	}
	if !r.Complete() {
		t.Error("not complete")
	}
}

// A bad value is skipped with a warning; the next source fills the gap.
func TestInvalidValuesSkipped(t *testing.T) {
	// An older file's "principals" is ignored.
	dir := setup(t, `{"tenant_id":"contoso.com","principals":["ok","bad name\""]}`)
	t.Setenv("SHOOSSH_TENANT", " "+strings.ToUpper(tB)+"\x01")
	r, warnings := Load(dir)
	if r.Tenant != tB || r.From[Tenant] != FromEnvironment {
		t.Errorf("tenant %s from %q", r.Tenant, r.From[Tenant])
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0].Error(), "policy") {
		t.Errorf("warnings %v", warnings)
	}
}

func TestSaveUser(t *testing.T) {
	dir := setup(t, "")
	if err := SaveUser(dir, Settings{Tenant: "not a guid"}); err == nil {
		t.Error("saved an invalid tenant")
	}
	if err := SaveUser(dir, Settings{Tenant: tA}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("settings file: %v, %v", fi, err)
	}
	s, err := ReadUser(dir)
	if err != nil || s.Tenant != tA {
		t.Errorf("read back %+v, %v", s, err)
	}
	if r, _ := Load(dir); r.Complete() {
		t.Error("complete without a client ID or scope")
	}
}

func TestChecks(t *testing.T) {
	for _, ok := range []string{tA, " " + tA + "\r\n", strings.ToUpper(tA), tA + "\x01", tA[:8] + "​" + tA[8:], "\xef\xbb\xbf" + tA} {
		if got, err := CheckGUID("x", ok); err != nil || got != tA {
			t.Errorf("%q: %q, %v", ok, got, err)
		}
	}
	for _, bad := range []string{"contoso.onmicrosoft.com", tA[:35], "{" + tA + "}", tA + "0"} {
		if _, err := CheckGUID("x", bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, in := range []string{" api://x/ssh.login\n", "api://x/ssh.login\x01", "​api://x/ssh.login"} {
		if got, err := CheckScope(in); err != nil || got != "api://x/ssh.login" {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "\x01", "api://x/a b"} {
		if _, err := CheckScope(bad); err == nil {
			t.Errorf("accepted scope %q", bad)
		}
	}
}

// An organisation can lock confirm_logins; a bad value is skipped.
func TestConfirmLogins(t *testing.T) {
	dir := setup(t, `{"confirm_logins":"All"}`)
	if err := SaveUser(dir, Settings{ConfirmLogins: "none"}); err != nil {
		t.Fatal(err)
	}
	r, warnings := Load(dir)
	if len(warnings) > 0 || r.ConfirmLogins != ConfirmAll || !r.Locked(ConfirmLogins) {
		t.Errorf("policy: %q from %q, %v", r.ConfirmLogins, r.From[ConfirmLogins], warnings)
	}

	dir = setup(t, `{"confirm_logins":"sometimes"}`)
	t.Setenv("SHOOSSH_CONFIRM_LOGINS", "forwarded")
	r, warnings = Load(dir)
	if len(warnings) != 1 || r.ConfirmLogins != ConfirmForwarded || r.From[ConfirmLogins] != FromEnvironment {
		t.Errorf("bad policy value: %q from %q, %v", r.ConfirmLogins, r.From[ConfirmLogins], warnings)
	}
}

// An organisation can lock locked_requests; a bad value is skipped.
func TestLockedRequests(t *testing.T) {
	dir := setup(t, `{"locked_requests":"Deny"}`)
	if err := SaveUser(dir, Settings{LockedRequests: "allow"}); err != nil {
		t.Fatal(err)
	}
	if r, warnings := Load(dir); len(warnings) > 0 || r.LockedRequests != LockedDeny || !r.Locked(LockedRequests) {
		t.Errorf("policy: %q from %q, %v", r.LockedRequests, r.From[LockedRequests], warnings)
	}
	dir = setup(t, `{"locked_requests":"off"}`)
	if r, warnings := Load(dir); len(warnings) != 1 || r.LockedRequests != "" {
		t.Errorf("bad value: %q, %v", r.LockedRequests, warnings)
	}
}

// Silent sign-in can be switched off, and locked so, by policy.
func TestSilentSignIn(t *testing.T) {
	dir := setup(t, `{"silent_sign_in":"Off"}`)
	if err := SaveUser(dir, Settings{SilentSignIn: "on"}); err != nil {
		t.Fatal(err)
	}
	if r, warnings := Load(dir); len(warnings) > 0 || r.SilentSignIn != SilentOff || !r.Locked(SilentSignIn) {
		t.Errorf("policy: %q from %q, %v", r.SilentSignIn, r.From[SilentSignIn], warnings)
	}
	dir = setup(t, `{"silent_sign_in":"maybe"}`)
	if r, warnings := Load(dir); len(warnings) != 1 || r.SilentSignIn != "" {
		t.Errorf("bad value: %q, %v", r.SilentSignIn, warnings)
	}
}
