//go:build windows

package main

import (
	"errors"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/shoossh/shoossh/internal/agent"
)

// The pop-up asking whether to sign: a small window of shoossh's own, as a
// message box can't show the account and host in bold. Like the message
// box it replaces, it has Yes and No, No by default so a stray Enter
// refuses; Escape and closing it also refuse, and so does no answer within
// the time limit.

var (
	procBeginPaint           = user32.NewProc("BeginPaint")
	procEndPaint             = user32.NewProc("EndPaint")
	procLoadIconW            = user32.NewProc("LoadIconW")
	procDrawIconEx           = user32.NewProc("DrawIconEx")
	procSetTimer             = user32.NewProc("SetTimer")
	procTextOutW             = gdi32.NewProc("TextOutW")
	procSetBkMode            = gdi32.NewProc("SetBkMode")
	procGetTextExtentPoint32 = gdi32.NewProc("GetTextExtentPoint32W")
	procGetTextMetricsW      = gdi32.NewProc("GetTextMetricsW")
)

const (
	wmPaint           = 0x000F
	wmTimer           = 0x0113
	wsExTopmost       = 0x00000008
	wsExDlgModalFrame = 0x00000001
	idNo              = 7
	idForHost         = 100
	idAlways          = 101
	idForHostLong     = 102
	idiWarning        = 32515
	diNormal          = 0x0003
	bkTransparent     = 1

	// Layout, in pixels at 100% scaling.
	askMargin              = 20
	askIcon                = 32
	askText                = 400 // the text's width
	askButtonW, askButtonH = 96, 28
	askChoiceW             = 150 // a button allowing on the host
)

type paintStruct struct {
	Hdc         uintptr
	Erase       int32
	Paint       windows.Rect
	Restore     int32
	IncUpdate   int32
	RgbReserved [32]byte
}

type textMetricW struct {
	Height, Ascent, Descent, InternalLeading, ExternalLeading int32
	AveCharWidth, MaxCharWidth, Weight, Overhang              int32
	DigitizedAspectX, DigitizedAspectY                        int32
	FirstChar, LastChar, DefaultChar, BreakChar               uint16
	Italic, Underlined, StruckOut, PitchAndFamily, CharSet    byte
}

// askWindow is one open pop-up.
type askWindow struct {
	font, bold uintptr
	icon       uintptr
	dpi        int32
	words      []placedText
	textX      int32 // where the text starts
	answer     agent.Answer
	choices    askChoices
}

var (
	askWindows   sync.Map // hwnd → *askWindow
	askClassOnce sync.Once
	askClassErr  error
	askClassName = windows.StringToUTF16Ptr("shooshConfirm")
	askProcC     = windows.NewCallback(askProc)
)

// askDialog asks in shoossh's own window. It returns an error only if the
// window couldn't open, so the caller can fall back to a message box.
func askDialog(title string, m message, timeout time.Duration, choices askChoices) (agent.Answer, error) {
	result := make(chan agent.Answer, 1)
	opened := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		answer, err := runAskDialog(title, m, timeout, choices, opened)
		if err == nil {
			result <- answer
		}
	}()
	if err := <-opened; err != nil {
		return agent.NotShown, err
	}
	return <-result, nil
}

func runAskDialog(title string, m message, timeout time.Duration, choices askChoices, opened chan<- error) (agent.Answer, error) {
	if procSetThreadDpiAwarenessContext.Find() == nil {
		procSetThreadDpiAwarenessContext.Call(dpiAwarenessSystemAware)
	}
	activateModernControls()
	askClassOnce.Do(func() { askClassErr = registerAskClass() })
	if askClassErr != nil {
		opened <- askClassErr
		return agent.NotShown, askClassErr
	}
	w := &askWindow{dpi: 96, answer: agent.Denied, choices: choices}
	if procGetDpiForSystem.Find() == nil {
		if v, _, _ := procGetDpiForSystem.Call(); v != 0 {
			w.dpi = int32(v)
		}
	}
	w.font, w.bold = messageFonts(w.dpi, 700)
	defer procDeleteObject.Call(w.font)
	defer procDeleteObject.Call(w.bold)
	w.icon, _, _ = procLoadIconW.Call(0, idiWarning)

	t, _ := windows.UTF16PtrFromString(title)
	const style = wsOverlapped | wsCaption | wsSysMenu
	const exStyle = wsExTopmost | wsExDlgModalFrame | wsExControlParent
	h, _, err := procCreateWindowExW.Call(exStyle, uintptr(unsafe.Pointer(askClassName)), uintptr(unsafe.Pointer(t)),
		style, 0, 0, 100, 100, 0, 0, moduleHandle(), 0)
	if h == 0 {
		if err == nil {
			err = errors.New("couldn't make the window")
		}
		opened <- err
		return agent.NotShown, err
	}
	hwnd := windows.HWND(h)
	askWindows.Store(hwnd, w)
	defer askWindows.Delete(hwnd)

	// Lay the text out beside the icon, then fit the window to it.
	sc := func(v int32) int32 { return v * w.dpi / 96 }
	margin, icon := sc(askMargin), sc(askIcon)
	w.textX = margin + icon + sc(12)
	words, textH := w.layout(hwnd, m, sc(askText))
	w.words = words
	y := margin + max(textH, icon) + sc(18)
	bw, bh, gap := sc(askButtonW), sc(askButtonH), sc(8)
	right := w.textX + sc(askText)
	// The choices allowing on the host: a row of their own, above Yes and
	// No, as their labels are long. The window widens if they need it.
	if choices.forHost || choices.always {
		type choice struct {
			label string
			id    uintptr
		}
		var row []choice
		if choices.forHost {
			row = append(row, choice{forHostLabel(), idForHost}, choice{forHostLongLabel(), idForHostLong})
		}
		if choices.always {
			row = append(row, choice{alwaysLabel, idAlways})
		}
		cw := sc(askChoiceW)
		if need := margin + int32(len(row))*(cw+gap) - gap; need > right {
			right = need
		}
		x := right - int32(len(row))*(cw+gap) + gap
		for _, c := range row {
			// Alt+1, Alt+8, Alt+A: Alt+Y is Yes.
			label := strings.Replace(c.label, "for ", "for &", 1)
			if c.id == idAlways {
				label = "&" + label
			}
			newButton(hwnd, label, x, y, cw, bh, c.id, w.font)
			x += cw + gap
		}
		y += bh + gap
	}
	newButton(hwnd, "&Yes", right-2*bw-gap, y, bw, bh, idYes, w.font)
	no := newButton(hwnd, "&No", right-bw, y, bw, bh, idNo, w.font)
	r := windows.Rect{Right: right + margin, Bottom: y + bh + margin}
	procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&r)), style, 0, exStyle)
	procSetWindowPos.Call(h, 0, 0, 0, uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), swpNoZOrder|0x0002 /*SWP_NOMOVE*/)
	centerWindow(hwnd)

	procShowWindow.Call(h, swShow)
	procSetFocus.Call(uintptr(no))
	forceForeground(h)
	procSetTimer.Call(h, 1, uintptr(timeout.Milliseconds()), 0)
	opened <- nil

	var msg msgW
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			return w.answer, nil
		}
		// Tab, Enter and Escape work as in any dialog.
		if r, _, _ := procIsDialogMessageW.Call(h, uintptr(unsafe.Pointer(&msg))); r != 0 {
			continue
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

// layout places m's words in the window's fonts, width wide.
func (w *askWindow) layout(hwnd windows.HWND, m message, width int32) ([]placedText, int32) {
	dc, _, _ := procGetDC.Call(uintptr(hwnd))
	defer procReleaseDC.Call(uintptr(hwnd), dc)
	old, _, _ := procSelectObject.Call(dc, w.font)
	defer procSelectObject.Call(dc, old)
	var tm textMetricW
	procGetTextMetricsW.Call(dc, uintptr(unsafe.Pointer(&tm)))
	lineH := tm.Height + tm.ExternalLeading
	measure := func(s string, bold bool) int32 {
		font := w.font
		if bold {
			font = w.bold
		}
		procSelectObject.Call(dc, font)
		u, _ := windows.UTF16FromString(s)
		var size struct{ CX, CY int32 }
		procGetTextExtentPoint32.Call(dc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&size)))
		return size.CX
	}
	return layoutMessage(m, width, lineH, measure)
}

func (w *askWindow) paint(hwnd windows.HWND) {
	var ps paintStruct
	dc, _, _ := procBeginPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
	defer procEndPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
	margin := askMargin * w.dpi / 96
	size := askIcon * w.dpi / 96
	procDrawIconEx.Call(dc, uintptr(margin), uintptr(margin), w.icon, uintptr(size), uintptr(size), 0, 0, diNormal)
	procSetBkMode.Call(dc, bkTransparent)
	colour, _, _ := procGetSysColor.Call(colorWindowText)
	procSetTextColor.Call(dc, colour)
	old, _, _ := procSelectObject.Call(dc, w.font)
	defer procSelectObject.Call(dc, old)
	for _, p := range w.words {
		font := w.font
		if p.bold {
			font = w.bold
		}
		procSelectObject.Call(dc, font)
		u, _ := windows.UTF16FromString(p.text)
		procTextOutW.Call(dc, uintptr(w.textX+p.x), uintptr(margin+p.y), uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1))
	}
}

func newButton(parent windows.HWND, text string, x, y, w, h int32, id uintptr, font uintptr) windows.HWND {
	cls, _ := windows.UTF16PtrFromString("BUTTON")
	txt, _ := windows.UTF16PtrFromString(text)
	style := uintptr(wsChild | wsVisible | wsTabStop)
	if id == idNo {
		style |= bsDefPushButton
	}
	c, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(txt)),
		style, uintptr(x), uintptr(y), uintptr(w), uintptr(h), uintptr(parent), id, moduleHandle(), 0)
	procSendMessageW.Call(c, wmSetFont, font, 1)
	return windows.HWND(c)
}

func registerAskClass() error {
	cursor, _, _ := procLoadCursorW.Call(0, idcArrow)
	brush, _, _ := procGetSysColorBrush.Call(colorWindow)
	wc := wndClassExW{
		WndProc:    askProcC,
		Instance:   windows.Handle(moduleHandle()),
		Cursor:     windows.Handle(cursor),
		Background: windows.Handle(brush),
		ClassName:  askClassName,
	}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return err
	}
	return nil
}

func askProc(hwnd windows.HWND, msg uint32, wparam, lparam uintptr) uintptr {
	v, ok := askWindows.Load(hwnd)
	if !ok {
		r, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(msg), wparam, lparam)
		return r
	}
	w := v.(*askWindow)
	switch msg {
	case wmPaint:
		w.paint(hwnd)
		return 0
	case wmCommand:
		switch wparam & 0xffff {
		case idYes:
			w.answer = agent.Approved
			procDestroyWindow.Call(uintptr(hwnd))
			return 0
		case idForHost:
			if w.choices.forHost {
				w.answer = agent.ApprovedForHost
			}
			procDestroyWindow.Call(uintptr(hwnd))
			return 0
		case idForHostLong:
			if w.choices.forHost {
				w.answer = agent.ApprovedForHostLong
			}
			procDestroyWindow.Call(uintptr(hwnd))
			return 0
		case idAlways:
			if w.choices.always {
				w.answer = agent.ApprovedAlwaysForHost
			}
			procDestroyWindow.Call(uintptr(hwnd))
			return 0
		case idNo, idCancel: // No, Escape, or the close box
			procDestroyWindow.Call(uintptr(hwnd))
			return 0
		}
	case dmGetDefID: // Enter presses No
		return dcHasDefID<<16 | idNo
	case wmTimer: // no answer in time
		w.answer = agent.NoAnswer
		procDestroyWindow.Call(uintptr(hwnd))
		return 0
	case wmClose:
		procDestroyWindow.Call(uintptr(hwnd))
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(msg), wparam, lparam)
	return r
}
