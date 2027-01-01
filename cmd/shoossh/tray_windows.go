//go:build windows

package main

import (
	"context"
	"errors"
	"log"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"os/exec"

	"github.com/shoossh/shoossh/internal/tray"
)

// Windows' notification area wants .ico data.
func trayIcon(k tray.Kind) []byte { return tray.ICO(k) }

func openFile(path string) error { return exec.Command("notepad.exe", path).Start() }

func dotIcon(d tray.Dot) []byte { return tray.DotICO(d) }

// pointSSHAtAgent makes sure ssh finds the agent: it sets the user's
// SSH_AUTH_SOCK to the agent's pipe if it's unset or still names the old
// machine-wide pipe, and tells Windows the environment changed, so programs
// started from now on see it. A value pointing anywhere else was chosen by
// the user, so it's left alone, with a note in the log.
func pointSSHAtAgent(logger *log.Logger, address string) {
	k, err := registry.OpenKey(registry.CURRENT_USER, "Environment", registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		logger.Printf("SSH_AUTH_SOCK: %v", err)
		return
	}
	defer k.Close()
	current, _, err := k.GetStringValue("SSH_AUTH_SOCK")
	switch {
	case err == nil && strings.EqualFold(current, address):
		return
	case err == nil && current != "":
		logger.Printf("SSH_AUTH_SOCK is %s, so ssh won't use shoossh; set it to %s to use it", current, address)
		return
	}
	if err := k.SetStringValue("SSH_AUTH_SOCK", address); err != nil {
		logger.Printf("SSH_AUTH_SOCK: %v", err)
		return
	}
	logger.Printf("set SSH_AUTH_SOCK to %s; windows opened from now on will use it", address)
	broadcastEnvironmentChange()
}

// broadcastEnvironmentChange tells Explorer and other windows to reload
// the environment, as setx does.
func broadcastEnvironmentChange() {
	const (
		hwndBroadcast   = 0xffff
		wmSettingChange = 0x001a
		smtoAbortIfHung = 0x0002
	)
	env, _ := windows.UTF16PtrFromString("Environment")
	var result uintptr
	windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageTimeoutW").Call(
		hwndBroadcast, wmSettingChange, 0, uintptr(unsafe.Pointer(env)), smtoAbortIfHung, 2000, uintptr(unsafe.Pointer(&result)))
}

// tellAlreadyRunning: on Windows the log says it; the icon is there to see.
func tellAlreadyRunning() {}

// checkTrayShown: Windows always has a notification area.
func checkTrayShown(context.Context, *log.Logger, bool) {}

// singleInstance makes sure only one tray runs per user session, as the
// Start menu entry can start a second beside the one started at logon.
func singleInstance(string) (release func(), first bool) {
	name, _ := windows.UTF16PtrFromString(`Local\shoossh-tray`)
	h, err := windows.CreateMutex(nil, false, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		windows.CloseHandle(h)
		return func() {}, false
	}
	if err != nil {
		return func() {}, true // can't tell: carry on
	}
	return func() { windows.CloseHandle(h) }, true
}
