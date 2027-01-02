//go:build windows

package main

import (
	"time"
	"unsafe"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"

	"github.com/shoossh/shoossh/internal/agent"
)

var (
	// MessageBoxTimeoutW is in user32 on every Windows since XP, though
	// not documented; it's MessageBoxW with a time limit.
	procMessageBoxTimeout  = user32.NewProc("MessageBoxTimeoutW")
	procFindWindow         = user32.NewProc("FindWindowW")
	procGetForegroundWnd   = user32.NewProc("GetForegroundWindow")
	procGetWindowThreadPID = user32.NewProc("GetWindowThreadProcessId")
	procAttachThreadInput  = user32.NewProc("AttachThreadInput")
	procBringWindowToTop   = user32.NewProc("BringWindowToTop")
	procFlashWindowEx      = user32.NewProc("FlashWindowEx")
)

// idYes is MessageBox's answer for the Yes button.
const idYes = 6

// askUser asks in shoossh's own window, or if that can't open, a message
// box.
func askUser(r agent.SignRequest, names func(ssh.PublicKey) string, timeout time.Duration) (agent.Answer, error) {
	if answer, err := askDialog(confirmTitle, viewRequest(r, names), timeout); err == nil {
		return answer, nil
	}
	r.CanAllowForHost, r.CanAlwaysForHost = false, false // it has only Yes and No
	return askMessageBox(confirmTitle, confirmText(r, names).plain(), timeout)
}

// askMessageBox shows a Yes/No message box, No by default so a stray
// Enter refuses, on top of other windows. It returns an error only when it
// couldn't ask.
func askMessageBox(title, text string, timeout time.Duration) (agent.Answer, error) {
	t, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return agent.NotShown, err
	}
	c, err := windows.UTF16PtrFromString(title)
	if err != nil {
		return agent.NotShown, err
	}
	const style = windows.MB_YESNO | windows.MB_ICONWARNING | windows.MB_DEFBUTTON2 |
		windows.MB_TOPMOST | windows.MB_SETFOREGROUND
	done := make(chan struct{})
	defer close(done)
	go bringToFront(c, done)
	if procMessageBoxTimeout.Find() != nil {
		ret, err := windows.MessageBox(0, t, c, style)
		if ret == 0 {
			return agent.NotShown, err
		}
		return boxAnswer(ret), nil
	}
	ret, _, err := procMessageBoxTimeout.Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)),
		uintptr(style), 0, uintptr(timeout.Milliseconds()))
	if ret == 0 {
		return agent.NotShown, err
	}
	return boxAnswer(int32(ret)), nil
}

// boxAnswer is the answer a message box's result gives.
func boxAnswer(ret int32) agent.Answer {
	switch ret {
	case idYes:
		return agent.Approved
	case 32000: // MessageBoxTimeoutW's time limit
		return agent.NoAnswer
	}
	return agent.Denied
}

// bringToFront brings the message box titled title to the front once it's
// open: MB_SETFOREGROUND alone often leaves it behind the window in use.
func bringToFront(title *uint16, done <-chan struct{}) {
	dialogClass, _ := windows.UTF16PtrFromString("#32770")
	var box uintptr
	for i := 0; i < 40 && box == 0; i++ { // up to 2s for it to open
		select {
		case <-done:
			return
		case <-time.After(50 * time.Millisecond):
		}
		box, _, _ = procFindWindow.Call(uintptr(unsafe.Pointer(dialogClass)), uintptr(unsafe.Pointer(title)))
	}
	if box == 0 {
		return
	}
	forceForeground(box)
}

// forceForeground brings hwnd to the front, which Windows doesn't let a
// program in the background, such as the tray, do directly: the window
// would open behind the one in use. Attaching briefly to that window's
// input lifts the restriction. If Windows still prevents it, the window's
// taskbar button flashes instead.
func forceForeground(box uintptr) {
	fg, _, _ := procGetForegroundWnd.Call()
	if fg == box {
		return
	}
	boxThread, _, _ := procGetWindowThreadPID.Call(box, 0)
	var fgThread uintptr
	if fg != 0 {
		fgThread, _, _ = procGetWindowThreadPID.Call(fg, 0)
	}
	attached := false
	if fgThread != 0 && fgThread != boxThread {
		r, _, _ := procAttachThreadInput.Call(fgThread, boxThread, 1)
		attached = r != 0
	}
	procBringWindowToTop.Call(box)
	ok, _, _ := procSetForegroundWindow.Call(box)
	if attached {
		procAttachThreadInput.Call(fgThread, boxThread, 0)
	}
	if ok == 0 {
		flash(box)
	}
}

// flash makes the box's taskbar button flash until it comes to the front.
func flash(hwnd uintptr) {
	const flashAll, flashTimerNoFG = 0x3, 0xc
	type flashInfo struct {
		Size    uint32
		Hwnd    uintptr
		Flags   uint32
		Count   uint32
		Timeout uint32
	}
	fi := flashInfo{Hwnd: hwnd, Flags: flashAll | flashTimerNoFG}
	fi.Size = uint32(unsafe.Sizeof(fi))
	procFlashWindowEx.Call(uintptr(unsafe.Pointer(&fi)))
}
