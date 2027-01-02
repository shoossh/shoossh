//go:build windows

package main

import (
	"errors"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/shoossh/shoossh/internal/agent"
	"github.com/shoossh/shoossh/internal/tray"
)

// The pop-up asking whether to sign: a small window of shoossh's own,
// showing an askView. It has Yes and No, No by default so a stray Enter
// refuses; Escape and closing it also refuse. No answer within the time
// limit, which it counts down, rejects the request. Yes takes a click, Tab and Space,
// or Alt+Y: the window comes up over whatever the person is typing in, so
// a letter alone does nothing.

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
	procFillRect             = user32.NewProc("FillRect")
	procSetWindowTextW       = user32.NewProc("SetWindowTextW")
	procGetClientRect        = user32.NewProc("GetClientRect")
	procDestroyIcon          = user32.NewProc("DestroyIcon")
	procCreateIconFromRes    = user32.NewProc("CreateIconFromResourceEx")
)

const (
	wmPaint           = 0x000F
	wmTimer           = 0x0113
	wsExTopmost       = 0x00000008
	wsExDlgModalFrame = 0x00000001
	idNo              = 7
	idRemember        = 100
	idHowLong         = 101
	idiWarning        = 32515
	diNormal          = 0x0003
	bkTransparent     = 1
	wmChar            = 0x0102
	wmCtlColorBtn     = 0x0135
	bsAutoCheckBox    = 0x0003
	bmGetCheck        = 0x00F0
	colorBtnFace      = 15
	colorBtnText      = 18
	iconVersion       = 0x00030000

	// Layout, in pixels at 100% scaling.
	askMargin              = 20
	askIcon, askWarnIcon   = 32, 16
	askIconGap             = 12
	askText                = 440 // the text's width, right of the icon
	askLabel               = 66  // the labels' column in it
	askGap, askSpace       = 5, 14
	askButtonW, askButtonH = 88, 26
	askHowLongW            = 120
	askFooter              = 12 // above and below the buttons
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
	view       askView
	fonts      [3]uintptr // by askFont
	icon, warn uintptr
	dpi        int32
	texts      []askPlaced
	warnings   []int32 // where the warning signs go
	footerY    int32   // where the strip with the buttons starts
	deadline   time.Time
	counted    string // the time left, as shown
	answer     agent.Answer

	remember, howLong, countdown windows.HWND // remember and howLong may be 0
}

func (w *askWindow) scale(v int32) int32 { return v * w.dpi / 96 }

var (
	askWindows   sync.Map // hwnd → *askWindow
	askClassOnce sync.Once
	askClassErr  error
	askClassName = windows.StringToUTF16Ptr("shooshConfirm")
	askProcC     = windows.NewCallback(askProc)
)

// askDialog asks in shoossh's own window. It returns an error only if the
// window couldn't open, so the caller can fall back to a message box.
func askDialog(title string, v askView, timeout time.Duration) (agent.Answer, error) {
	result := make(chan agent.Answer, 1)
	opened := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		answer, err := runAskDialog(title, v, timeout, opened)
		if err == nil {
			result <- answer
		}
	}()
	if err := <-opened; err != nil {
		return agent.NotShown, err
	}
	return <-result, nil
}

func runAskDialog(title string, v askView, timeout time.Duration, opened chan<- error) (agent.Answer, error) {
	if procSetThreadDpiAwarenessContext.Find() == nil {
		procSetThreadDpiAwarenessContext.Call(dpiAwarenessSystemAware)
	}
	activateModernControls()
	askClassOnce.Do(func() { askClassErr = registerAskClass() })
	if askClassErr != nil {
		opened <- askClassErr
		return agent.NotShown, askClassErr
	}
	w := &askWindow{dpi: 96, answer: agent.Denied, view: v, deadline: time.Now().Add(timeout)}
	if procGetDpiForSystem.Find() == nil {
		if v, _, _ := procGetDpiForSystem.Call(); v != 0 {
			w.dpi = int32(v)
		}
	}
	w.fonts[askRegular], w.fonts[askBold] = messageFonts(w.dpi, 700)
	w.fonts[askHeading] = headingFont(w.dpi)
	for _, f := range w.fonts {
		defer procDeleteObject.Call(f)
	}
	img := tray.IconImage(tray.KindOK, int(w.scale(askIcon)))
	w.icon, _, _ = procCreateIconFromRes.Call(uintptr(unsafe.Pointer(&img[0])), uintptr(len(img)), 1, iconVersion,
		uintptr(w.scale(askIcon)), uintptr(w.scale(askIcon)), 0)
	if w.icon != 0 {
		defer procDestroyIcon.Call(w.icon)
	}
	w.warn, _, _ = procLoadIconW.Call(0, idiWarning) // the system's: not ours to free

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

	no := w.build(hwnd)
	r := w.clientSize()
	procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&r)), style, 0, exStyle)
	procSetWindowPos.Call(h, 0, 0, 0, uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), swpNoZOrder|0x0002 /*SWP_NOMOVE*/)
	centerWindow(hwnd)

	procShowWindow.Call(h, swShow)
	procSetFocus.Call(uintptr(no))
	forceForeground(h)
	procSetTimer.Call(h, 1, 250, 0)
	opened <- nil

	var msg msgW
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			return w.answer, nil
		}
		if msg.Message == wmChar && msg.WParam > ' ' {
			continue // a letter alone would press the button it's underlined on
		}
		// Tab, Enter and Escape work as in any dialog.
		if r, _, _ := procIsDialogMessageW.Call(h, uintptr(unsafe.Pointer(&msg))); r != 0 {
			continue
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

// build lays the text out and makes the controls below it. It returns the
// No button.
func (w *askWindow) build(hwnd windows.HWND) windows.HWND {
	dc, _, _ := procGetDC.Call(uintptr(hwnd))
	defer procReleaseDC.Call(uintptr(hwnd), dc)
	old, _, _ := procSelectObject.Call(dc, w.fonts[askRegular])
	defer procSelectObject.Call(dc, old)
	lineHeight := func(f askFont) int32 {
		procSelectObject.Call(dc, w.fonts[f])
		var tm textMetricW
		procGetTextMetricsW.Call(dc, uintptr(unsafe.Pointer(&tm)))
		return tm.Height + tm.ExternalLeading
	}
	measure := func(s string, f askFont) int32 {
		procSelectObject.Call(dc, w.fonts[f])
		u, _ := windows.UTF16FromString(s)
		var size struct{ CX, CY int32 }
		procGetTextExtentPoint32.Call(dc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&size)))
		return size.CX
	}
	sc := w.scale
	m := askMetrics{
		width: sc(askIcon) + sc(askIconGap) + sc(askText),
		icon:  sc(askIcon), warnIcon: sc(askWarnIcon), iconGap: sc(askIconGap),
		label: sc(askLabel), gap: sc(askGap), space: sc(askSpace),
		line: lineHeight(askRegular), headLine: lineHeight(askHeading),
		measure: measure,
	}
	texts, warnings, height := layoutView(w.view, m)
	w.texts, w.warnings = texts, warnings

	margin, left, font := sc(askMargin), m.icon+m.iconGap, w.fonts[askRegular]
	y := height
	if len(w.view.choices) > 0 {
		y += sc(askSpace)
		h := sc(askButtonH)
		label := w.view.choiceLabel
		cw := measure(label, askRegular) + sc(28) // the box, and room after it
		w.remember = newControl(hwnd, "BUTTON", "&"+label, wsTabStop|bsAutoCheckBox, margin+left, margin+y, cw, h, idRemember, font)
		// Its height includes the list it drops down.
		w.howLong = newControl(hwnd, "COMBOBOX", "", wsTabStop|wsVScroll|cbsDropDownList, margin+left+cw, margin+y+sc(1), sc(askHowLongW), sc(200), idHowLong, font)
		for _, c := range w.view.choices {
			s, _ := windows.UTF16PtrFromString(c.label)
			procSendMessageW.Call(uintptr(w.howLong), cbAddString, 0, uintptr(unsafe.Pointer(s)))
		}
		procSendMessageW.Call(uintptr(w.howLong), cbSetCurSel, 0, 0)
		procEnableWindow.Call(uintptr(w.howLong), 0) // until the box is ticked
		y += h
		if w.view.choiceNote != "" {
			y += sc(askGap)
			regular := func(s string, _ bool) int32 { return measure(s, askRegular) }
			words, h := layoutMessage(message{{w.view.choiceNote, false}}, m.width-left, m.line, regular)
			for _, p := range joinWords(words, regular) {
				w.texts = append(w.texts, askPlaced{text: p.text, grey: true, x: left + p.x, y: y + p.y})
			}
			y += h
		}
	}

	// The strip along the bottom: the time left, Yes and No.
	w.footerY = margin + y + sc(askSpace)
	y = w.footerY + sc(askFooter)
	bw, bh, gap, right := sc(askButtonW), sc(askButtonH), sc(8), margin+m.width
	w.countdown = newControl(hwnd, "STATIC", countdownText(time.Until(w.deadline)), ssNoPrefix, margin, y+(bh-m.line)/2, sc(200), m.line, 0, font)
	newControl(hwnd, "BUTTON", "&Yes", wsTabStop, right-2*bw-gap, y, bw, bh, idYes, font)
	return newControl(hwnd, "BUTTON", "&No", wsTabStop|bsDefPushButton, right-bw, y, bw, bh, idNo, font)
}

// clientSize is the size the contents need.
func (w *askWindow) clientSize() windows.Rect {
	sc := w.scale
	return windows.Rect{
		Right:  2*sc(askMargin) + sc(askIcon) + sc(askIconGap) + sc(askText),
		Bottom: w.footerY + 2*sc(askFooter) + sc(askButtonH),
	}
}

func (w *askWindow) paint(hwnd windows.HWND) {
	var ps paintStruct
	dc, _, _ := procBeginPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
	defer procEndPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
	var footer windows.Rect
	procGetClientRect.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&footer)))
	footer.Top = w.footerY
	face, _, _ := procGetSysColorBrush.Call(colorBtnFace)
	procFillRect.Call(dc, uintptr(unsafe.Pointer(&footer)), face)

	margin, icon, warn := w.scale(askMargin), w.scale(askIcon), w.scale(askWarnIcon)
	procDrawIconEx.Call(dc, uintptr(margin), uintptr(margin), w.icon, uintptr(icon), uintptr(icon), 0, 0, diNormal)
	for _, y := range w.warnings {
		procDrawIconEx.Call(dc, uintptr(margin+icon-warn), uintptr(margin+y), w.warn, uintptr(warn), uintptr(warn), 0, 0, diNormal)
	}
	procSetBkMode.Call(dc, bkTransparent)
	text, _, _ := procGetSysColor.Call(colorWindowText)
	grey, _, _ := procGetSysColor.Call(colorGrayText)
	old, _, _ := procSelectObject.Call(dc, w.fonts[askRegular])
	defer procSelectObject.Call(dc, old)
	for _, p := range w.texts {
		colour := text
		if p.grey {
			colour = grey
		}
		procSetTextColor.Call(dc, colour)
		procSelectObject.Call(dc, w.fonts[p.font])
		u, _ := windows.UTF16FromString(p.text)
		procTextOutW.Call(dc, uintptr(margin+p.x), uintptr(margin+p.y), uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1))
	}
}

// ticked reports whether the box to stop asking is ticked.
func (w *askWindow) ticked() bool {
	if w.remember == 0 {
		return false
	}
	r, _, _ := procSendMessageW.Call(uintptr(w.remember), bmGetCheck, 0, 0)
	return r == 1
}

// yes is the answer Yes gives.
func (w *askWindow) yes() agent.Answer {
	if !w.ticked() {
		return agent.Approved
	}
	sel, _, _ := procSendMessageW.Call(uintptr(w.howLong), cbGetCurSel, 0, 0)
	return w.view.answerYes(true, int(int32(sel)))
}

// headingFont is the message font, larger, at dpi. The caller deletes it.
func headingFont(dpi int32) uintptr {
	lf := messageFont(dpi)
	lf.Height = lf.Height * 4 / 3
	lf.Weight = 600
	f, _, _ := procCreateFontIndirectW.Call(uintptr(unsafe.Pointer(&lf)))
	return f
}

func newControl(parent windows.HWND, class, text string, style uintptr, x, y, w, h int32, id uintptr, font uintptr) windows.HWND {
	cls, _ := windows.UTF16PtrFromString(class)
	txt, _ := windows.UTF16PtrFromString(text)
	c, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(txt)),
		wsChild|wsVisible|style, uintptr(x), uintptr(y), uintptr(w), uintptr(h), uintptr(parent), id, moduleHandle(), 0)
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
			w.answer = w.yes()
			procDestroyWindow.Call(uintptr(hwnd))
			return 0
		case idRemember:
			on := uintptr(0)
			if w.ticked() {
				on = 1
			}
			procEnableWindow.Call(uintptr(w.howLong), on)
			return 0
		case idNo, idCancel: // No, Escape, or the close box
			procDestroyWindow.Call(uintptr(hwnd))
			return 0
		}
	case dmGetDefID: // Enter presses No
		return dcHasDefID<<16 | idNo
	case wmTimer:
		left := time.Until(w.deadline)
		if left <= 0 { // no answer in time
			w.answer = agent.NoAnswer
			procDestroyWindow.Call(uintptr(hwnd))
			return 0
		}
		if s := countdownText(left); s != w.counted {
			w.counted = s
			txt, _ := windows.UTF16PtrFromString(s)
			procSetWindowTextW.Call(uintptr(w.countdown), uintptr(unsafe.Pointer(txt)))
		}
		return 0
	case wmCtlColorBtn: // behind the buttons' corners
		r, _, _ := procGetSysColorBrush.Call(colorBtnFace)
		return r
	case wmCtlColorStatic:
		bg, fg := uintptr(colorWindow), uintptr(colorWindowText)
		if windows.HWND(lparam) == w.countdown {
			bg, fg = colorBtnFace, colorBtnText
		}
		c, _, _ := procGetSysColor.Call(fg)
		procSetTextColor.Call(wparam, c)
		c, _, _ = procGetSysColor.Call(bg)
		procSetBkColor.Call(wparam, c)
		r, _, _ := procGetSysColorBrush.Call(bg)
		return r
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
