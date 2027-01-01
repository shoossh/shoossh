package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	logindName = "org.freedesktop.login1"
	// logindTimeout limits how long a request waits for logind.
	logindTimeout = 2 * time.Second
)

// logindSession is what logind says about one session.
type logindSession struct {
	Type, State string
	LockedHint  bool
}

// screenLocked asks systemd-logind whether the user's desktop is locked.
// The desktop sets logind's LockedHint; GNOME and KDE do, but bare lockers
// such as i3lock don't. The agent may run outside the desktop's session,
// under the user's systemd, so it looks at all the user's sessions.
func screenLocked() (bool, error) {
	bus, err := dbus.SystemBus() // shared, and reconnects if it was closed
	if err != nil {
		return false, fmt.Errorf("system D-Bus: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), logindTimeout)
	defer cancel()
	get := func(path dbus.ObjectPath, iface string) (map[string]dbus.Variant, error) {
		var props map[string]dbus.Variant
		err := bus.Object(logindName, path).CallWithContext(ctx, "org.freedesktop.DBus.Properties.GetAll", 0, logindName+"."+iface).Store(&props)
		return props, err
	}
	var userPath dbus.ObjectPath
	err = bus.Object(logindName, "/org/freedesktop/login1").CallWithContext(ctx, logindName+".Manager.GetUser", 0, uint32(os.Getuid())).Store(&userPath)
	if err != nil {
		return false, fmt.Errorf("logind: %w", err)
	}
	user, err := get(userPath, "User")
	if err != nil {
		return false, fmt.Errorf("logind: %w", err)
	}
	var refs []struct {
		ID   string
		Path dbus.ObjectPath
	}
	if err := user["Sessions"].Store(&refs); err != nil {
		return false, fmt.Errorf("logind's sessions: %w", err)
	}
	var sessions []logindSession
	for _, ref := range refs {
		p, err := get(ref.Path, "Session")
		var gone dbus.Error
		if errors.As(err, &gone) {
			continue // it ended meanwhile
		} else if err != nil {
			return false, fmt.Errorf("logind: %w", err)
		}
		var s logindSession
		s.Type, _ = p["Type"].Value().(string)
		s.State, _ = p["State"].Value().(string)
		s.LockedHint, _ = p["LockedHint"].Value().(bool)
		sessions = append(sessions, s)
	}
	return desktopLocked(sessions), nil
}

// desktopLocked reports whether the user has a desktop and every one is
// locked. Sessions without one, such as SSH logins, don't count: they have
// no screen to lock, and don't show that anyone is at this one.
func desktopLocked(sessions []logindSession) bool {
	locked := false
	for _, s := range sessions {
		if s.State == "closing" || (s.Type != "x11" && s.Type != "wayland" && s.Type != "mir") {
			continue
		}
		if !s.LockedHint {
			return false
		}
		locked = true
	}
	return locked
}
