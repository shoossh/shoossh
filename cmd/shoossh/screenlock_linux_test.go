package main

import "testing"

func TestDesktopLocked(t *testing.T) {
	ssh := logindSession{Type: "tty", State: "active"}
	open := logindSession{Type: "wayland", State: "active"}
	locked := logindSession{Type: "x11", State: "online", LockedHint: true}
	closing := logindSession{Type: "x11", State: "closing"}
	for _, c := range []struct {
		name string
		in   []logindSession
		want bool
	}{
		{"none", nil, false},
		{"ssh only", []logindSession{ssh}, false},
		{"desktop in use", []logindSession{ssh, open}, false},
		{"desktop locked", []logindSession{locked}, true},
		{"desktop locked, ssh in", []logindSession{ssh, locked}, true},
		{"one of two locked", []logindSession{locked, open}, false},
		{"old desktop closing", []logindSession{closing, locked}, true},
	} {
		if got := desktopLocked(c.in); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
