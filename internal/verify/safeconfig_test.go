//go:build unix

package verify

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Only root, or for a trial file the user running this, may be able to
// change the configuration; otherwise it isn't used at all.
func TestLoadConfigUnsafe(t *testing.T) {
	body := "tenant " + tenant + "\naudience " + apiURI + "\nidentities_dir none\n"
	for name, tt := range map[string]struct {
		change func(dir, path string)
		want   string // in the error; "" means it loads
	}{
		"safe":                  {func(dir, path string) {}, ""},
		"private":               {func(dir, path string) { os.Chmod(path, 0o600) }, ""},
		"group-writable file":   {func(dir, path string) { os.Chmod(path, 0o664) }, "verifier.conf is writable by group or others"},
		"world-writable file":   {func(dir, path string) { os.Chmod(path, 0o646) }, "verifier.conf is writable by group or others"},
		"group-writable folder": {func(dir, path string) { os.Chmod(dir, 0o775) }, "shoossh is writable by group or others"},
		"world-writable sticky": {func(dir, path string) { os.Chmod(dir, 0o777|os.ModeSticky) }, "shoossh is writable by group or others"},
		"symlink": {func(dir, path string) {
			os.Rename(path, path+".real")
			os.Symlink(path+".real", path)
		}, "verifier.conf is a symlink"},
		"displaced": {func(dir, path string) {
			os.Rename(path, path+".site")
			os.Symlink("verifier.conf.site", path)
		}, ""},
		"displaced, writable": {func(dir, path string) {
			os.Rename(path, path+".site")
			os.Symlink("verifier.conf.site", path)
			os.Chmod(path+".site", 0o664)
		}, "verifier.conf.site is writable by group or others"},
		"displaced, by a link": {func(dir, path string) {
			os.Rename(path, path+".real")
			os.Symlink("verifier.conf.real", path+".site")
			os.Symlink("verifier.conf.site", path)
		}, "verifier.conf.site is a symlink"},
		"link to another folder": {func(dir, path string) {
			os.Rename(path, dir+".conf")
			os.Symlink("../shoossh.conf", path)
		}, "verifier.conf is a symlink"},
		"link to the folder above": {func(dir, path string) {
			os.Remove(path)
			os.Symlink("..", path)
		}, "verifier.conf is a symlink"},
		"dangling": {func(dir, path string) {
			os.Remove(path)
			os.Symlink("verifier.conf.site", path)
		}, "no such file"},
		"symlinked folder": {func(dir, path string) {
			os.Rename(dir, dir+".real")
			os.Symlink(dir+".real", dir)
		}, "shoossh is a symlink"},
		"FIFO": {func(dir, path string) {
			os.Remove(path)
			syscall.Mkfifo(path, 0o600)
		}, "not a regular file"},
		"missing": {func(dir, path string) { os.Remove(path) }, "no such file"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "shoossh")
			path := filepath.Join(dir, "verifier.conf")
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			os.Chmod(dir, 0o755)
			os.Chmod(path, 0o644)
			tt.change(dir, path)
			c, err := LoadConfig(path)
			if tt.want == "" {
				if err != nil || c.Tenant != tenant {
					t.Errorf("got %v, %v", c, err)
				}
			} else if err == nil || c != nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v, %v; want an error with %q", c, err, tt.want)
			}

			// Someone else's file, neither root's nor the user's own.
			if name == "safe" && os.Getuid() != 0 {
				if err := safeConfig(path, os.Getuid()+1); err == nil || !strings.Contains(err.Error(), "is owned by uid") {
					t.Errorf("other owner: %v", err)
				}
			}
		})
	}
}
