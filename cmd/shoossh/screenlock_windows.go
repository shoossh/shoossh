package main

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procWTSQuerySessionInformationW = windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSQuerySessionInformationW")

const (
	wtsCurrentSession   = 0xFFFFFFFF
	wtsSessionInfoEx    = 25 // WTSSessionInfoEx
	wtsDisconnected     = 4  // WTSDisconnected
	wtsSessionStateLock = 0  // WTS_SESSIONSTATE_LOCK
	wtsInfoExLevel1     = 1
)

// wtsInfoEx is the start of WTSINFOEXW with level 1 data; the rest isn't
// needed.
type wtsInfoEx struct {
	Level        uint32
	_            uint32 // the data is 8-byte aligned
	SessionID    uint32
	SessionState uint32
	SessionFlags int32
}

// screenLocked asks Windows whether this session is locked. A disconnected
// one (a closed Remote Desktop window, or another user switched to) counts
// as locked: getting back to it needs a sign-in too. Session 0, where
// services and SSH logins to this computer run, has no screen.
func screenLocked() (bool, error) {
	var buf *wtsInfoEx
	var n uint32
	r, _, err := procWTSQuerySessionInformationW.Call(0, wtsCurrentSession, wtsSessionInfoEx,
		uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return false, fmt.Errorf("WTSQuerySessionInformation: %w", err)
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	if uintptr(n) < unsafe.Sizeof(*buf) || buf.Level != wtsInfoExLevel1 {
		return false, errors.New("WTSQuerySessionInformation: unexpected reply")
	}
	if buf.SessionID == 0 {
		return false, nil
	}
	return buf.SessionState == wtsDisconnected || buf.SessionFlags == wtsSessionStateLock, nil
}
