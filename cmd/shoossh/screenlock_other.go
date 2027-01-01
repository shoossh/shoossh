//go:build !windows && !linux

package main

// screenLocked: not known on this system, so the setting has no effect.
func screenLocked() (bool, error) { return false, nil }
