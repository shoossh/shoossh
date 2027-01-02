package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestSingleInstance(t *testing.T) {
	run, a, b := t.TempDir(), t.TempDir(), t.TempDir()
	path := trayLockPath(run, a)
	if filepath.Dir(path) != run {
		t.Errorf("lock in %s", path)
	}
	release, first := lockTray(path)
	if !first {
		t.Fatal("the first tray was rejected")
	}
	if _, again := lockTray(path); again {
		t.Error("a second tray started")
	}
	// Another shoossh directory is another tray.
	other, ok := lockTray(trayLockPath(run, b))
	if !ok {
		t.Error("another directory's tray was rejected")
	}
	other()
	release()
	release, first = lockTray(path)
	if !first {
		t.Error("rejected after the first stopped")
	}
	release()
	// Without a runtime directory, the lock is in the shoossh directory.
	if p := trayLockPath(filepath.Join(run, "none"), a); p != filepath.Join(a, "tray.lock") {
		t.Errorf("fallback %s", p)
	}
	// A lock that can't be made doesn't stop the tray.
	if _, ok := lockTray(filepath.Join(run, "none", "x")); !ok {
		t.Error("rejected without a lock file")
	}
}

func TestNoTrayAdvice(t *testing.T) {
	for _, c := range []struct{ desktop, ext, want string }{
		{"GNOME", "", "Install it"},
		{"ubuntu:GNOME", appIndicators[0], "gnome-extensions enable " + appIndicators[0]},
		{"GNOME", appIndicators[1], "gnome-extensions enable " + appIndicators[1]},
		{"sway", "", "StatusNotifierItem"},
		{"", "", "StatusNotifierItem"},
	} {
		if got := noTrayAdvice(c.desktop, c.ext); !strings.Contains(got, c.want) {
			t.Errorf("%q %q: %s", c.desktop, c.ext, got)
		}
	}
}
