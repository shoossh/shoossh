//go:build windows

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"github.com/shoossh/shoossh/internal/settings"
	"golang.org/x/sys/windows"
)

// newSettingsUI: Windows uses a native dialog, so setting up doesn't need
// a browser.
func newSettingsUI(t *trayApp) settingsUI { return &settingsDialog{t: t} }

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procRegisterClassExW             = user32.NewProc("RegisterClassExW")
	procCreateWindowExW              = user32.NewProc("CreateWindowExW")
	procDefWindowProcW               = user32.NewProc("DefWindowProcW")
	procGetMessageW                  = user32.NewProc("GetMessageW")
	procIsDialogMessageW             = user32.NewProc("IsDialogMessageW")
	procTranslateMessage             = user32.NewProc("TranslateMessage")
	procDispatchMessageW             = user32.NewProc("DispatchMessageW")
	procPostMessageW                 = user32.NewProc("PostMessageW")
	procSendMessageW                 = user32.NewProc("SendMessageW")
	procDestroyWindow                = user32.NewProc("DestroyWindow")
	procPostQuitMessage              = user32.NewProc("PostQuitMessage")
	procShowWindow                   = user32.NewProc("ShowWindow")
	procSetForegroundWindow          = user32.NewProc("SetForegroundWindow")
	procGetWindowTextW               = user32.NewProc("GetWindowTextW")
	procGetWindowTextLengthW         = user32.NewProc("GetWindowTextLengthW")
	procEnableWindow                 = user32.NewProc("EnableWindow")
	procLoadCursorW                  = user32.NewProc("LoadCursorW")
	procGetSystemMetrics             = user32.NewProc("GetSystemMetrics")
	procAdjustWindowRectEx           = user32.NewProc("AdjustWindowRectEx")
	procSetWindowPos                 = user32.NewProc("SetWindowPos")
	procGetDC                        = user32.NewProc("GetDC")
	procReleaseDC                    = user32.NewProc("ReleaseDC")
	procDrawTextW                    = user32.NewProc("DrawTextW")
	procGetSysColor                  = user32.NewProc("GetSysColor")
	procGetSysColorBrush             = user32.NewProc("GetSysColorBrush")
	procSystemParametersInfoW        = user32.NewProc("SystemParametersInfoW")
	procSetThreadDpiAwarenessContext = user32.NewProc("SetThreadDpiAwarenessContext")
	procGetDpiForSystem              = user32.NewProc("GetDpiForSystem")
	procGetWindowRect                = user32.NewProc("GetWindowRect")
	procSetFocus                     = user32.NewProc("SetFocus")

	procCreateFontIndirectW = gdi32.NewProc("CreateFontIndirectW")
	procDeleteObject        = gdi32.NewProc("DeleteObject")
	procSelectObject        = gdi32.NewProc("SelectObject")
	procSetTextColor        = gdi32.NewProc("SetTextColor")
	procSetBkColor          = gdi32.NewProc("SetBkColor")

	procCreateActCtxW        = kernel32.NewProc("CreateActCtxW")
	procInitCommonControlsEx = windows.NewLazySystemDLL("comctl32.dll").NewProc("InitCommonControlsEx")

	procActivateActCtx   = kernel32.NewProc("ActivateActCtx")
	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
)

const (
	wsOverlapped      = 0x00000000
	wsCaption         = 0x00C00000
	wsSysMenu         = 0x00080000
	wsMinimizeBox     = 0x00020000
	wsChild           = 0x40000000
	wsVisible         = 0x10000000
	wsTabStop         = 0x00010000
	wsVScroll         = 0x00200000
	wsExControlParent = 0x00010000
	wsExClientEdge    = 0x00000200
	esAutoHScroll     = 0x0080
	esReadOnly        = 0x0800
	ssNoPrefix        = 0x0080
	bsDefPushButton   = 0x0001
	cbsDropDownList   = 0x0003

	wmDestroy              = 0x0002
	wmClose                = 0x0010
	wmSetFont              = 0x0030
	wmCommand              = 0x0111
	wmCtlColorStatic       = 0x0138
	wmApp                  = 0x8000
	dmGetDefID             = 0x0400
	dcHasDefID             = 0x534B
	emSetCueBanner         = 0x1501
	cbAddString            = 0x0143
	cbGetCurSel            = 0x0147
	cbSetCurSel            = 0x014E
	wmNotify               = 0x004E
	tcmGetCurSel           = 0x130B
	tcmSetCurSel           = 0x130C
	tcmInsertItemW         = 0x133E
	tcifText               = 0x0001
	iccTabClasses          = 0x0008
	swHide                 = 0
	swShow                 = 5
	swpNoZOrder            = 0x0004
	dtCalcRect             = 0x0400
	dtWordBreak            = 0x0010
	dtNoPrefix             = 0x0800
	colorWindow            = 5
	colorWindowText        = 8
	colorGrayText          = 17
	spiGetNonClientMetrics = 0x0029
	idcArrow               = 32512
	smCXScreen             = 0
	smCYScreen             = 1

	idOK     = 1
	idCancel = 2
	idSave   = 100
	idTabs   = 103
	idField  = 1000 // + the field's index

	// dpiAwarenessSystemAware is DPI_AWARENESS_CONTEXT_SYSTEM_AWARE: the
	// dialog is laid out for the system's scaling, so it's sharp.
	dpiAwarenessSystemAware = ^uintptr(1) // (DPI_AWARENESS_CONTEXT)-2
)

type wndClassExW struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type msgW struct {
	Hwnd    windows.HWND
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      struct{ X, Y int32 }
	Private uint32
}

type logFontW struct {
	Height, Width, Escapement, Orientation, Weight       int32
	Italic, Underline, StrikeOut, CharSet                byte
	OutPrecision, ClipPrecision, Quality, PitchAndFamily byte
	FaceName                                             [32]uint16
}

type nonClientMetricsW struct {
	Size                                   uint32
	BorderWidth, ScrollWidth, ScrollHeight int32
	CaptionWidth, CaptionHeight            int32
	CaptionFont                            logFontW
	SmCaptionWidth, SmCaptionHeight        int32
	SmCaptionFont                          logFontW
	MenuWidth, MenuHeight                  int32
	MenuFont, StatusFont, MessageFont      logFontW
	PaddedBorderWidth                      int32
}

type actCtxW struct {
	Size                  uint32
	Flags                 uint32
	Source                *uint16
	ProcessorArchitecture uint16
	LangID                uint16
	AssemblyDirectory     *uint16
	ResourceName          *uint16
	ApplicationName       *uint16
	Module                windows.Handle
}

// tcItemW is TCITEMW, one tab.
type tcItemW struct {
	Mask, State, StateMask uint32
	Text                   *uint16
	TextMax, Image         int32
	Param                  uintptr
}

// dialogTabs are the window's tabs, in order.
var dialogTabs = []struct{ name, label string }{{tabGeneral, "General"}, {tabDirectory, "Directory"}}

// commonControlsManifest asks for version 6 of the common controls, which
// draw in the current Windows style. The program has no manifest of its
// own, so the dialog's thread activates this one before making controls.
const commonControlsManifest = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency><dependentAssembly>
    <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0"
      processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
  </dependentAssembly></dependency>
</assembly>`

// settingsDialog is the Settings window. It runs on a thread of its own,
// with its own message loop, while it's open.
type settingsDialog struct {
	t *trayApp

	mu   sync.Mutex
	hwnd windows.HWND // 0 while closed

	// Used only on the dialog's thread.
	fields   []settingsField
	controls []windows.HWND // one per field: an edit box or a drop-down
	children []windows.HWND
	errors   map[windows.HWND]bool
	grey     map[windows.HWND]bool // hints, and boxes the organisation sets
	font     uintptr
	bold     uintptr
	dpi      int32
	// tab is the tab shown, tabs the tab control, and onTab the controls on
	// each tab: all exist at once, so what's typed on one isn't lost.
	tab   string
	tabs  windows.HWND
	onTab map[string][]windows.HWND
	// statusProblem shows build's status line in red.
	statusProblem bool
	// building is set while build makes the controls: a box given its
	// text as it's made reports the change before it's in controls.
	building bool
}

var (
	// dialogs maps a window to its dialog, for the window procedure.
	dialogs     sync.Map
	classOnce   sync.Once
	classErr    error
	className   = windows.StringToUTF16Ptr("shooshSettings")
	dialogProcC = windows.NewCallback(dialogProc)
)

func (d *settingsDialog) open() {
	d.mu.Lock()
	if d.hwnd != 0 {
		h := d.hwnd
		d.mu.Unlock()
		procPostMessageW.Call(uintptr(h), wmApp, 0, 0) // to the front, on its own thread
		return
	}
	d.mu.Unlock()
	ready := make(chan error, 1)
	go d.run(ready)
	if err := <-ready; err != nil {
		d.t.logger.Printf("settings: couldn't open the window (%v); using the page in the browser", err)
		(&settingsPage{t: d.t}).open()
		return
	}
	d.t.logger.Printf("settings window opened")
}

func (d *settingsDialog) close() {
	d.mu.Lock()
	h := d.hwnd
	d.mu.Unlock()
	if h != 0 {
		procPostMessageW.Call(uintptr(h), wmClose, 0, 0)
	}
}

// run makes the window and serves it until it closes.
func (d *settingsDialog) run(ready chan<- error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if procSetThreadDpiAwarenessContext.Find() == nil { // Windows 10 1607 and later
		procSetThreadDpiAwarenessContext.Call(dpiAwarenessSystemAware)
	}
	activateModernControls()
	icc := [2]uint32{8, iccTabClasses} // INITCOMMONCONTROLSEX
	procInitCommonControlsEx.Call(uintptr(unsafe.Pointer(&icc)))

	classOnce.Do(func() { classErr = registerDialogClass() })
	if classErr != nil {
		ready <- classErr
		return
	}
	d.dpi = 96
	if procGetDpiForSystem.Find() == nil {
		if v, _, _ := procGetDpiForSystem.Call(); v != 0 {
			d.dpi = int32(v)
		}
	}
	d.makeFonts()
	defer procDeleteObject.Call(d.font)
	defer procDeleteObject.Call(d.bold)

	title, _ := windows.UTF16PtrFromString("shoossh settings")
	h, _, err := procCreateWindowExW.Call(wsExControlParent, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(title)),
		wsOverlapped|wsCaption|wsSysMenu|wsMinimizeBox, 0, 0, 100, 100, 0, 0, moduleHandle(), 0)
	if h == 0 {
		ready <- err
		return
	}
	hwnd := windows.HWND(h)
	dialogs.Store(hwnd, d)
	defer dialogs.Delete(hwnd)
	d.mu.Lock()
	d.hwnd = hwnd
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.hwnd = 0
		d.mu.Unlock()
	}()

	user, _ := settings.ReadUser(d.t.g.dir)
	d.tab = d.t.startTab()
	d.build(hwnd, user, nil, "")
	d.center(hwnd)
	procShowWindow.Call(uintptr(hwnd), swShow)
	forceForeground(uintptr(hwnd))
	ready <- nil

	var m msgW
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		// Tab, Enter and Escape work as in any dialog.
		if r, _, _ := procIsDialogMessageW.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&m))); r != 0 {
			continue
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

// activateModernControls activates commonControlsManifest on this thread.
// If it can't, the dialog still works, in the older style.
func activateModernControls() {
	dir, err := os.MkdirTemp("", "shoossh-")
	if err != nil {
		return
	}
	defer os.RemoveAll(dir) // read by CreateActCtx; not needed afterwards
	path := filepath.Join(dir, "controls.manifest")
	if os.WriteFile(path, []byte(commonControlsManifest), 0o600) != nil {
		return
	}
	src, _ := windows.UTF16PtrFromString(path)
	ctx := actCtxW{Source: src}
	ctx.Size = uint32(unsafe.Sizeof(ctx))
	h, _, _ := procCreateActCtxW.Call(uintptr(unsafe.Pointer(&ctx)))
	if h == 0 || h == ^uintptr(0) { // INVALID_HANDLE_VALUE
		return
	}
	var cookie uintptr
	procActivateActCtx.Call(h, uintptr(unsafe.Pointer(&cookie))) // for the thread's life
}

func moduleHandle() uintptr {
	h, _, _ := procGetModuleHandleW.Call(0)
	return h
}

func registerDialogClass() error {
	cursor, _, _ := procLoadCursorW.Call(0, idcArrow)
	brush, _, _ := procGetSysColorBrush.Call(colorWindow)
	wc := wndClassExW{
		WndProc:    dialogProcC,
		Instance:   windows.Handle(moduleHandle()),
		Cursor:     windows.Handle(cursor),
		Background: windows.Handle(brush),
		ClassName:  className,
	}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return err
	}
	return nil
}

// makeFonts makes the dialog's fonts.
func (d *settingsDialog) makeFonts() { d.font, d.bold = messageFonts(d.dpi, 600) }

// messageFonts makes a regular font and one of weight boldWeight (600
// semibold, 700 bold) from Windows' message font, the one dialogs use, at
// dpi. The caller deletes them.
func messageFonts(dpi, boldWeight int32) (font, bold uintptr) {
	var ncm nonClientMetricsW
	ncm.Size = uint32(unsafe.Sizeof(ncm))
	if r, _, _ := procSystemParametersInfoW.Call(spiGetNonClientMetrics, uintptr(ncm.Size), uintptr(unsafe.Pointer(&ncm)), 0); r == 0 {
		ncm.MessageFont = logFontW{Height: -12 * dpi / 96, Weight: 400}
		copy(ncm.MessageFont.FaceName[:], windows.StringToUTF16("Segoe UI"))
	}
	lf := ncm.MessageFont
	font, _, _ = procCreateFontIndirectW.Call(uintptr(unsafe.Pointer(&lf)))
	lf.Weight = boldWeight
	bold, _, _ = procCreateFontIndirectW.Call(uintptr(unsafe.Pointer(&lf)))
	return font, bold
}

func (d *settingsDialog) scale(v int32) int32 { return v * d.dpi / 96 }

// Layout, in pixels at 100% scaling.
const (
	dlgMargin  = 20
	dlgWidth   = 480 // of the content
	dlgGap     = 4
	dlgSpace   = 14
	dlgButtonW = 120 // Save and sign in
	dlgSmallW  = 80  // the other buttons
	dlgButtonH = 28
	dlgEditH   = 26
	dlgTabH    = 26
)

// build (re)makes the window's contents: user is what to show in the
// boxes, errs errors by field, status a line above the buttons.
func (d *settingsDialog) build(hwnd windows.HWND, user settings.Settings, errs map[string]string, status string) {
	for _, c := range d.children {
		procDestroyWindow.Call(uintptr(c))
	}
	d.building = true
	defer func() { d.building = false }()
	d.children, d.controls = nil, nil
	d.errors, d.grey = map[windows.HWND]bool{}, map[windows.HWND]bool{}

	resolved, warnings := settings.Load(d.t.g.dir)
	d.fields = settingsFields(user, resolved, errs)

	x, w := d.scale(dlgMargin), d.scale(dlgWidth)
	y := d.scale(dlgMargin)
	text := func(s string, font uintptr, kind string) {
		h := d.measure(hwnd, s, font, w)
		c := d.child(hwnd, "STATIC", s, ssNoPrefix, 0, x, y, w, h, 0, font)
		switch kind {
		case "error":
			d.errors[c] = true
		case "grey":
			d.grey[c] = true
		}
		y += h
	}
	for _, w := range warnings {
		text(w.Error(), d.font, "error")
		y += d.scale(dlgGap)
	}
	d.tab = showTab(d.tab, errs)
	d.tabs = d.child(hwnd, "SysTabControl32", "", wsTabStop, 0, x, y, w, d.scale(dlgTabH), idTabs, d.font)
	for i, t := range dialogTabs {
		label, _ := windows.UTF16PtrFromString(t.label)
		item := tcItemW{Mask: tcifText, Text: label}
		procSendMessageW.Call(uintptr(d.tabs), tcmInsertItemW, uintptr(i), uintptr(unsafe.Pointer(&item)))
		if t.name == d.tab {
			procSendMessageW.Call(uintptr(d.tabs), tcmSetCurSel, uintptr(i), 0)
		}
	}
	y += d.scale(dlgTabH) + d.scale(dlgSpace)
	// Each tab's controls start below the tabs; the buttons go below the
	// taller, so they don't move when the tab changes.
	d.onTab = map[string][]windows.HWND{}
	top, bottom := y, y
	onTab := func(tab string, make func()) {
		from := len(d.children)
		make()
		d.onTab[tab] = append(d.onTab[tab], d.children[from:]...)
		bottom = max(bottom, y)
	}
	d.controls = make([]windows.HWND, len(d.fields))
	addField := func(i int, f settingsField) {
		text(f.Label, d.bold, "")
		y += d.scale(dlgGap)
		id := uintptr(idField + i)
		var c windows.HWND
		if f.Choices != nil {
			c = d.child(hwnd, "COMBOBOX", "", wsTabStop|wsVScroll|cbsDropDownList, 0, x, y, w, d.scale(200), id, d.font)
			sel := 0
			for j, ch := range f.Choices {
				s, _ := windows.UTF16PtrFromString(ch.Label)
				procSendMessageW.Call(uintptr(c), cbAddString, 0, uintptr(unsafe.Pointer(s)))
				if ch.Selected {
					sel = j
				}
			}
			procSendMessageW.Call(uintptr(c), cbSetCurSel, uintptr(sel), 0)
			if f.Locked {
				procEnableWindow.Call(uintptr(c), 0)
			}
		} else {
			style := uintptr(wsTabStop | esAutoHScroll)
			if f.Locked {
				style |= esReadOnly
			}
			c = d.child(hwnd, "EDIT", f.Value, style, wsExClientEdge, x, y, w, d.scale(dlgEditH), id, d.font)
			if f.Locked {
				d.grey[c] = true // a read-only box asks its parent for colours too
			}
			if f.Placeholder != "" {
				s, _ := windows.UTF16PtrFromString(f.Placeholder)
				procSendMessageW.Call(uintptr(c), emSetCueBanner, 1, uintptr(unsafe.Pointer(s)))
			}
		}
		d.controls[i] = c
		y += d.scale(dlgEditH) + d.scale(dlgGap)
		if f.Error != "" {
			text(f.Error, d.font, "error")
		}
		text(f.Hint, d.font, "grey")
		y += d.scale(dlgSpace)
	}
	for _, t := range dialogTabs {
		y = top
		onTab(t.name, func() {
			if t.name == tabDirectory {
				text("Where to sign in. Once this is set up, you can leave it alone.", d.font, "")
				y += d.scale(dlgSpace)
			}
			for i, f := range d.fields {
				if f.Tab == t.name {
					addField(i, f)
				}
			}
		})
	}
	y = bottom
	if status != "" {
		kind := ""
		if d.statusProblem {
			kind = "error"
		}
		text(status, d.bold, kind)
		y += d.scale(dlgSpace)
	}
	// Buttons: Import… and Export… on the left, with the Directory tab; on the right Save and sign
	// in (the default), Save, Close.
	bw, sw, bh, gap := d.scale(dlgButtonW), d.scale(dlgSmallW), d.scale(dlgButtonH), d.scale(8)
	bx := x + w - bw - 2*sw - 2*gap
	onTab(tabDirectory, func() {
		d.child(hwnd, "BUTTON", "Import…", wsTabStop, 0, x, y, sw, bh, idImport, d.font)
		d.child(hwnd, "BUTTON", "Export…", wsTabStop, 0, x+sw+gap, y, sw, bh, idExport, d.font)
	})
	d.child(hwnd, "BUTTON", "Save and sign in", wsTabStop|bsDefPushButton, 0, bx, y, bw, bh, idOK, d.font)
	d.child(hwnd, "BUTTON", "Save", wsTabStop, 0, bx+bw+gap, y, sw, bh, idSave, d.font)
	d.child(hwnd, "BUTTON", "Close", wsTabStop, 0, bx+bw+sw+2*gap, y, sw, bh, idCancel, d.font)
	y += bh + d.scale(dlgSpace)
	text("shoossh "+currentBuild().short()+" · settings in "+filepath.Join(d.t.g.dir, settings.FileName), d.font, "grey")
	y += d.scale(dlgMargin)

	d.showTabControls()

	// Fit the window to the contents.
	r := windows.Rect{Right: x + w + d.scale(dlgMargin), Bottom: y}
	procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&r)), wsOverlapped|wsCaption|wsSysMenu|wsMinimizeBox, 0, wsExControlParent)
	procSetWindowPos.Call(uintptr(hwnd), 0, 0, 0, uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), swpNoZOrder|0x0002 /*SWP_NOMOVE*/)

	// Focus the first box with a mistake, or the first that can be changed.
	for i, f := range d.fields {
		if f.Tab == d.tab && (f.Error != "" || (len(errs) == 0 && !f.Locked)) {
			procSetFocus.Call(uintptr(d.controls[i]))
			break
		}
	}
}

// showTabControls shows the current tab's controls and hides the other's.
func (d *settingsDialog) showTabControls() {
	for tab, controls := range d.onTab {
		show := uintptr(swHide)
		if tab == d.tab {
			show = swShow
		}
		for _, c := range controls {
			procShowWindow.Call(uintptr(c), show)
		}
	}
}

// tabChanged follows the tab control, if another tab was chosen.
func (d *settingsDialog) tabChanged() {
	i, _, _ := procSendMessageW.Call(uintptr(d.tabs), tcmGetCurSel, 0, 0)
	if int(i) < 0 || int(i) >= len(dialogTabs) || dialogTabs[i].name == d.tab {
		return
	}
	d.tab = dialogTabs[i].name
	d.showTabControls()
}

func (d *settingsDialog) child(parent windows.HWND, class, text string, style uintptr, exStyle uintptr, x, y, w, h int32, id uintptr, font uintptr) windows.HWND {
	cls, _ := windows.UTF16PtrFromString(class)
	txt, _ := windows.UTF16PtrFromString(text)
	c, _, _ := procCreateWindowExW.Call(exStyle, uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(txt)),
		wsChild|wsVisible|style, uintptr(x), uintptr(y), uintptr(w), uintptr(h), uintptr(parent), id, moduleHandle(), 0)
	procSendMessageW.Call(c, wmSetFont, font, 1)
	d.children = append(d.children, windows.HWND(c))
	return windows.HWND(c)
}

// measure returns how tall s is, wrapped to width w in font.
func (d *settingsDialog) measure(hwnd windows.HWND, s string, font uintptr, w int32) int32 {
	dc, _, _ := procGetDC.Call(uintptr(hwnd))
	defer procReleaseDC.Call(uintptr(hwnd), dc)
	old, _, _ := procSelectObject.Call(dc, font)
	defer procSelectObject.Call(dc, old)
	txt, _ := windows.UTF16FromString(s)
	r := windows.Rect{Right: w}
	procDrawTextW.Call(dc, uintptr(unsafe.Pointer(&txt[0])), uintptr(len(txt)-1), uintptr(unsafe.Pointer(&r)), dtCalcRect|dtWordBreak|dtNoPrefix)
	return r.Bottom - r.Top
}

func (d *settingsDialog) center(hwnd windows.HWND) { centerWindow(hwnd) }

// centerWindow puts hwnd in the middle of the screen, a little above
// centre.
func centerWindow(hwnd windows.HWND) {
	var r windows.Rect
	procGetWindowRect.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&r)))
	sw, _, _ := procGetSystemMetrics.Call(smCXScreen)
	sh, _, _ := procGetSystemMetrics.Call(smCYScreen)
	w, h := r.Right-r.Left, r.Bottom-r.Top
	procSetWindowPos.Call(uintptr(hwnd), 0, uintptr((int32(sw)-w)/2), uintptr(max((int32(sh)-h)/3, 0)), 0, 0, swpNoZOrder|0x0001 /*SWP_NOSIZE*/)
}

// value reads field i as the form would send it.
func (d *settingsDialog) value(i int) string {
	f, c := d.fields[i], d.controls[i]
	if f.Choices != nil {
		sel, _, _ := procSendMessageW.Call(uintptr(c), cbGetCurSel, 0, 0)
		if int(sel) >= 0 && int(sel) < len(f.Choices) {
			return f.Choices[sel].Value
		}
		return ""
	}
	n, _, _ := procGetWindowTextLengthW.Call(uintptr(c))
	buf := make([]uint16, n+1)
	procGetWindowTextW.Call(uintptr(c), uintptr(unsafe.Pointer(&buf[0])), n+1)
	return windows.UTF16ToString(buf)
}

// save saves the form, and either signs in (closing the window), shows
// "Saved", or shows the mistakes.
func (d *settingsDialog) save(hwnd windows.HWND, signIn bool) {
	values := map[string]string{}
	for i, f := range d.fields {
		values[f.Name] = d.value(i)
	}
	if name, _, ok := pastedSetup(func(name string) string { return values[name] }); ok {
		// A setup file pasted into a box: fill the form in, don't save.
		for i, f := range d.fields {
			if f.Name == name {
				d.pasted(hwnd, i)
			}
		}
		return
	}
	typed, errs := d.t.saveSettings(func(name string) string { return values[name] })
	if len(errs) > 0 {
		d.build(hwnd, typed, errs, "")
		return
	}
	if signIn {
		procDestroyWindow.Call(uintptr(hwnd))
		go d.t.startSignIn()
		return
	}
	d.build(hwnd, typed, nil, "Saved.")
}

func dialogProc(hwnd windows.HWND, msg uint32, wparam, lparam uintptr) uintptr {
	v, ok := dialogs.Load(hwnd)
	if !ok {
		r, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(msg), wparam, lparam)
		return r
	}
	d := v.(*settingsDialog)
	switch msg {
	case wmCommand:
		switch wparam & 0xffff {
		case idOK:
			d.save(hwnd, true)
			return 0
		case idSave:
			d.save(hwnd, false)
			return 0
		case idCancel:
			procDestroyWindow.Call(uintptr(hwnd))
			return 0
		case idImport:
			d.importFile(hwnd)
			return 0
		case idExport:
			d.exportFile(hwnd)
			return 0
		}
		// A box changed: if a setup file was pasted into it, fill the form
		// in, once the box has finished with the paste.
		if id := int(wparam & 0xffff); wparam>>16&0xffff == enChange && !d.building &&
			id >= idField && id < idField+min(len(d.fields), len(d.controls)) {
			i := id - idField
			if d.fields[i].Choices == nil && settings.LooksLikeSetup(d.value(i)) {
				procPostMessageW.Call(uintptr(hwnd), wmPasteFill, uintptr(i), 0)
			}
		}
	case wmNotify:
		if wparam == idTabs && !d.building {
			d.tabChanged()
		}
	case wmPasteFill:
		d.pasted(hwnd, int(wparam))
		return 0
	case dmGetDefID: // Enter presses Save and sign in
		return dcHasDefID<<16 | idOK
	case wmCtlColorStatic:
		// Labels on the window's own background; hints grey, errors red.
		dc, child := wparam, windows.HWND(lparam)
		colour, _, _ := procGetSysColor.Call(colorWindowText)
		switch {
		case d.errors[child]:
			colour = 0x0000B0 // red, as COLORREF (0x00BBGGRR)
		case d.grey[child]:
			colour, _, _ = procGetSysColor.Call(colorGrayText)
		}
		procSetTextColor.Call(dc, colour)
		bg, _, _ := procGetSysColor.Call(colorWindow)
		procSetBkColor.Call(dc, bg)
		brush, _, _ := procGetSysColorBrush.Call(colorWindow)
		return brush
	case wmApp: // open() again: bring it to the front
		procShowWindow.Call(uintptr(hwnd), 9 /*SW_RESTORE*/)
		forceForeground(uintptr(hwnd))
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
