//go:build linux

package main

import (
	"log"
	"os/exec"

	"fyne.io/systray"

	"github.com/shoossh/shoossh/internal/tray"
)

// Linux trays (StatusNotifierItem over D-Bus) take PNG.
func trayIcon(k tray.Kind) []byte { return tray.PNG(k, 64) }

func openFile(path string) error { return exec.Command("xdg-open", path).Start() }

func dotIcon(d tray.Dot) []byte { return tray.DotPNG(d, 16) }

// setMenuBold does nothing: menus shown through StatusNotifierItem have no
// bold.
func setMenuBold(*systray.MenuItem, bool) {}

// pointSSHAtAgent: on Linux the agent's socket is per user already, and
// SSH_AUTH_SOCK is set in the shell; nothing to do.
func pointSSHAtAgent(*log.Logger, string) {}

// newSettingsUI: Linux uses the Settings page in the browser.
func newSettingsUI(t *trayApp) settingsUI { return &settingsPage{t: t} }
