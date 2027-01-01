//go:build !windows

package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// If someone else could change a settings file, nothing in any of them is
// used, and the error says which and why.
func TestUnsafeFiles(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(policyDir, policy, user string)
		want   string // "" means the settings are used
	}{
		"safe":                 {func(d, p, u string) {}, ""},
		"no files":             {func(d, p, u string) { os.Remove(p); os.Remove(u) }, ""},
		"no policy folder":     {func(d, p, u string) { os.RemoveAll(d) }, ""},
		"linked user file":     {func(d, p, u string) { os.Rename(u, u+".real"); os.Symlink(u+".real", u) }, ""},
		"policy writable":      {func(d, p, u string) { os.Chmod(p, 0o664) }, "policy.json is writable by group or others"},
		"policy folder":        {func(d, p, u string) { os.Chmod(d, 0o777) }, "etc is writable by group or others"},
		"folder, no policy":    {func(d, p, u string) { os.Remove(p); os.Chmod(d, 0o777) }, "etc is writable by group or others"},
		"linked policy":        {func(d, p, u string) { os.Rename(p, p+".real"); os.Symlink(p+".real", p) }, "policy.json is a symlink"},
		"policy not root's":    {func(d, p, u string) { PolicyOwner = os.Getuid() + 1 }, "is owned by uid"},
		"user file writable":   {func(d, p, u string) { os.Chmod(u, 0o620) }, "settings.json is writable by group or others"},
		"linked, and writable": {func(d, p, u string) { os.Rename(u, u+".real"); os.Symlink(u+".real", u); os.Chmod(u, 0o666) }, "settings.json is writable by group or others"},
	} {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			etc, dir := filepath.Join(base, "etc"), filepath.Join(base, "user")
			policy, user := filepath.Join(etc, "policy.json"), filepath.Join(dir, FileName)
			old, oldOwner := PolicyFile, PolicyOwner
			PolicyFile, PolicyOwner = policy, os.Getuid()
			t.Cleanup(func() { PolicyFile, PolicyOwner = old, oldOwner })
			t.Setenv("SHOOSSH_LOCKED_REQUESTS", "allow")
			for _, d := range []string{etc, dir} {
				os.Mkdir(d, 0o700)
			}
			os.WriteFile(policy, []byte(`{"confirm_logins":"all"}`), 0o600)
			os.WriteFile(user, []byte(`{"locked_requests":"deny"}`), 0o600)
			tt.change(etc, policy, user)

			r, warnings := Load(dir)
			_, uerr := ReadUser(dir)
			if tt.want == "" {
				if r.Unsafe != nil || uerr != nil || len(warnings) != 0 || r.LockedRequests == "" {
					t.Errorf("got %+v, %v, %v", r, warnings, uerr)
				}
				return
			}
			if r.Unsafe == nil || !strings.Contains(r.Unsafe.Error(), tt.want) || uerr == nil || len(warnings) != 1 {
				t.Errorf("unsafe %v, warnings %v, user %v; want %q", r.Unsafe, warnings, uerr, tt.want)
			}
			if r.Settings != (Settings{}) {
				t.Errorf("values used all the same: %+v", r.Settings)
			}
		})
	}
}
