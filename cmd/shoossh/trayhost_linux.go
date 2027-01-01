package main

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
)

// singleInstance makes sure only one tray runs per user and shoossh
// directory, as the applications list and a terminal can start a second
// beside the one started at login. It holds a lock on a file, which Linux
// lets go of however the tray ends. The file is in the user's runtime
// directory, which is this computer's own, where a home directory may be
// shared with others; failing that, in the shoossh directory.
func singleInstance(dir string) (release func(), first bool) {
	return lockTray(trayLockPath(fmt.Sprintf("/run/user/%d", os.Getuid()), dir))
}

func trayLockPath(runtimeDir, dir string) string {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if info, err := os.Stat(runtimeDir); err != nil || !info.IsDir() {
		return filepath.Join(dir, "tray.lock")
	}
	h := fnv.New64a()
	h.Write([]byte(dir))
	return filepath.Join(runtimeDir, fmt.Sprintf("shoossh-tray-%016x.lock", h.Sum64()))
}

func lockTray(path string) (release func(), first bool) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return func() {}, true // can't tell: carry on
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return func() {}, !errors.Is(err, syscall.EWOULDBLOCK)
	}
	// The file stays: removing it could let two trays lock different ones.
	return func() { f.Close() }, true
}

// tellAlreadyRunning shows a notification, as someone who chose shoossh in
// the applications list sees no terminal.
func tellAlreadyRunning() {
	bus, err := dbus.ConnectSessionBus()
	if err != nil {
		return
	}
	defer bus.Close()
	text := "Click its icon in the tray for the menu."
	if shown, err := trayShown(bus); err == nil && !shown {
		text = noTrayAdvice(os.Getenv("XDG_CURRENT_DESKTOP"), appIndicatorInstalled())
	}
	notify(bus, "shoossh is already running", text)
}

const (
	// trayShownWait is how long checkTrayShown gives the desktop, and
	// trayShownLogin at login, when its tray may start after shoossh.
	trayShownWait  = 3 * time.Second
	trayShownLogin = 30 * time.Second
)

// checkTrayShown says so when the desktop has nowhere to show the icon, as
// GNOME doesn't without an extension: otherwise the tray would run unseen,
// with no sign why. Started by hand it shows a notification too; at login
// (quiet) it only logs, so as not to nag every day. The icon appears by
// itself if the desktop's tray starts later.
func checkTrayShown(ctx context.Context, logger *log.Logger, quiet bool) {
	wait := trayShownWait
	if quiet {
		wait = trayShownLogin
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(wait):
	}
	bus, err := dbus.ConnectSessionBus()
	if err != nil {
		logger.Printf("can't show an icon: no desktop session (%v)", err)
		return
	}
	defer bus.Close()
	if shown, err := trayShown(bus); err != nil || shown {
		return // it's fine, or can't tell
	}
	advice := noTrayAdvice(os.Getenv("XDG_CURRENT_DESKTOP"), appIndicatorInstalled())
	logger.Printf("shoossh is running, but this desktop isn't showing its icon. %s", advice)
	if !quiet {
		notify(bus, "shoossh is running, but its icon can't be shown", advice)
	}
}

// trayShown asks whether anything on the desktop shows tray icons.
func trayShown(bus *dbus.Conn) (bool, error) {
	var owned bool
	err := bus.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, "org.kde.StatusNotifierWatcher").Store(&owned)
	return owned, err
}

// notifyUser is for silent sign-in, which Linux hasn't got.
func notifyUser(title, text string) {
	if bus, err := dbus.SessionBus(); err == nil {
		notify(bus, title, text)
	}
}

func notify(bus *dbus.Conn, title, text string) {
	// App name, ID to replace, icon, title, text, buttons, hints, and how
	// long to show it (the desktop's default). Failing is harmless.
	bus.Object("org.freedesktop.Notifications", "/org/freedesktop/Notifications").Call(
		"org.freedesktop.Notifications.Notify", 0, "shoossh", uint32(0), "shoossh", title, text,
		[]string{}, map[string]dbus.Variant{}, int32(-1))
}

// appIndicators are the GNOME extensions that show tray icons: Debian's and
// Ubuntu's package, and the same one from extensions.gnome.org.
var appIndicators = []string{"ubuntu-appindicators@ubuntu.com", "appindicatorsupport@rgcjonas.gmail.com"}

// appIndicatorInstalled returns the installed extension, or "".
func appIndicatorInstalled() string {
	dirs := []string{"/usr/share/gnome-shell/extensions"}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, ".local/share/gnome-shell/extensions"))
	}
	for _, d := range dirs {
		for _, e := range appIndicators {
			if _, err := os.Stat(filepath.Join(d, e, "metadata.json")); err == nil {
				return e
			}
		}
	}
	return ""
}

// noTrayAdvice says how to get tray icons on desktop (XDG_CURRENT_DESKTOP),
// given the extension installed, if any.
func noTrayAdvice(desktop, extension string) string {
	gnome := false
	for _, d := range strings.Split(desktop, ":") {
		gnome = gnome || strings.EqualFold(d, "GNOME")
	}
	switch {
	case !gnome:
		return "It needs a desktop or panel that supports tray icons (StatusNotifierItem)."
	case extension != "":
		return "GNOME's AppIndicator extension is installed but not switched on. Run: gnome-extensions enable " + extension +
			". If that says it doesn't exist, log out and back in first."
	default:
		return "GNOME needs the AppIndicator extension to show it. Install it (on Debian and Ubuntu, the package gnome-shell-extension-appindicator), log out and back in, then run: gnome-extensions enable " + appIndicators[0]
	}
}
