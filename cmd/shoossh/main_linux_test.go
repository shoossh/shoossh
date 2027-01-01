package main

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/shoossh/shoossh/internal/settings"
)

// A plain 'shoossh login' uses the API scope in the settings, so the agent
// can get tokens.
func TestSignInScopes(t *testing.T) {
	t.Setenv("SHOOSSH_API_SCOPE", "")
	old := settings.PolicyFile
	settings.PolicyFile = filepath.Join(t.TempDir(), "none.json")
	t.Cleanup(func() { settings.PolicyFile = old })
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
