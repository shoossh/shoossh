package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/shoossh/shoossh/internal/settings"
)

// usePolicy makes dir/policy.json the organisation's policy for the test.
func usePolicy(t *testing.T, dir string) {
	t.Helper()
	old, oldOwner := settings.PolicyFile, settings.PolicyOwner
	settings.PolicyFile, settings.PolicyOwner = filepath.Join(dir, "policy.json"), os.Getuid()
	t.Cleanup(func() { settings.PolicyFile, settings.PolicyOwner = old, oldOwner })
	if err := os.Chmod(dir, 0o700); err != nil { // whatever the umask
		t.Fatal(err)
	}
}

// A plain 'shoossh login' uses the API scope in the settings, so the agent
// can get tokens.
func TestSignInScopes(t *testing.T) {
	t.Setenv("SHOOSSH_API_SCOPE", "")
	usePolicy(t, t.TempDir())
	dir := t.TempDir()
	g := &globalFlags{dir: dir}
	if got := signInScopes(g, signInOptions{}); got != nil {
		t.Errorf("nothing set: %v", got)
	}
	if err := settings.SaveUser(dir, settings.Settings{APIScope: "api://set/ssh.login"}); err != nil {
		t.Fatal(err)
	}
	if got := signInScopes(g, signInOptions{}); !slices.Equal(got, []string{"api://set/ssh.login"}) {
		t.Errorf("from the settings: %v", got)
	}
	if got := signInScopes(g, signInOptions{apiScopes: []string{"api://new/x"}}); !slices.Equal(got, []string{"api://new/x"}) {
		t.Errorf("given: %v", got)
	}
}
