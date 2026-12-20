//go:build windows || linux

package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"fyne.io/systray"

	"github.com/shoossh/shoossh/internal/agent"
)

func TestAutoStart(t *testing.T) {
	other := errors.New("the key store has changed")
	cases := []struct {
		name  string
		err   error
		quiet bool
		want  autoAction
	}{
		{"set up", nil, false, autoSignIn},
		{"set up, quiet", nil, true, autoSignIn},
		{"nothing set up", errNoSettings, false, autoOpenSettings},
		{"nothing set up, quiet", errNoSettings, true, autoWait},
		{"nothing set up, wrapped, quiet", fmt.Errorf("sign in: %w", errNoSettings), true, autoWait},
		{"unusable settings", other, false, autoNothing},
		{"unusable settings, quiet", other, true, autoNothing},
	}
	for _, c := range cases {
		if got := autoStart(c.err, c.quiet); got != c.want {
			t.Errorf("%s: autoStart = %d, want %d", c.name, got, c.want)
		}
	}
}

func TestPrivilegedMenu(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.Local)
	withRole := &agent.Status{State: agent.StateOK, Roles: []string{"access.login", "access.privileged"}}
	on := &agent.Status{State: agent.StateOK, Roles: []string{"access.privileged"}, PrivilegedUntil: now.Add(time.Hour)}
	ended := &agent.Status{State: agent.StateOK, Roles: []string{"access.privileged"}, PrivilegedUntil: now}
	for _, tc := range []struct {
		name    string
		st      *agent.Status
		running bool
		want    privMenu
	}{
		{"no status", nil, true, privMenu{}},
		{"no role", &agent.Status{State: agent.StateOK, Roles: []string{"access.login"}}, true, privMenu{}},
		{"role, but the agent isn't running", withRole, false, privMenu{}},
		{"role, but signed out", &agent.Status{State: agent.StateSignedOut, Roles: []string{"access.privileged"}}, true, privMenu{}},
		{"role", withRole, true, privMenu{show: true}},
		{"on", on, true, privMenu{show: true, on: true}},
		{"time up", ended, true, privMenu{show: true}},
	} {
		if got := privilegedMenu(tc.st, tc.running, "access.privileged", now); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestMenuItemID(t *testing.T) {
	for s, want := range map[string]uint32{
		`MenuItem[7, "Sign in…"]`:              7,
		`MenuItem[12, parent 3, "For 1 hour"]`: 12,
		`something else`:                       0,
	} {
		if got := parseMenuItemID(s); got != want {
			t.Errorf("parseMenuItemID(%q) = %d, want %d", s, got, want)
		}
	}
	// The library's own format: a zero item has ID 0, but must parse.
	if s := (&systray.MenuItem{}).String(); !strings.HasPrefix(s, "MenuItem[0, ") {
		t.Errorf("the tray library writes items as %q", s)
	}
}
