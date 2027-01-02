package main

import (
	"bytes"
	"errors"
	"log"
	"strings"
	"testing"
)

func TestScreenLockLog(t *testing.T) {
	var out bytes.Buffer
	var locked bool
	var err error
	f := screenLock(func() (bool, error) { return locked, err }, log.New(&out, "", 0))
	step := func(l bool, e error, want bool, lines int) {
		t.Helper()
		locked, err = l, e
		out.Reset()
		for range 2 { // the second time has nothing new to say
			if f() != want {
				t.Errorf("locked %v, %v: want %v", l, e, want)
			}
		}
		if n := strings.Count(out.String(), "\n"); n != lines {
			t.Errorf("locked %v, %v: logged %q", l, e, out.String())
		}
	}
	step(false, nil, false, 0)
	step(true, nil, true, 1)
	step(false, nil, false, 1)
	step(true, errors.New("no bus"), false, 1)
	step(false, nil, false, 0)
}

// Unset, the setting rejects.
func TestLockedDefault(t *testing.T) {
	if lockedList.def != "deny" {
		t.Errorf("default %q", lockedList.def)
	}
}
