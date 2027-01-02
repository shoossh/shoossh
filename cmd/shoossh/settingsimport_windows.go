//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/shoossh/shoossh/internal/settings"
)

// Filling in Settings from a setup file an administrator handed out: with
// the Import… button, or by pasting the file's text into a box; and writing
// one with Export….

var (
	comdlg32             = windows.NewLazySystemDLL("comdlg32.dll")
	procGetOpenFileNameW = comdlg32.NewProc("GetOpenFileNameW")
	procGetSaveFileNameW = comdlg32.NewProc("GetSaveFileNameW")
	procOpenClipboard    = user32.NewProc("OpenClipboard")
	procCloseClipboard   = user32.NewProc("CloseClipboard")
	procGetClipboardData = user32.NewProc("GetClipboardData")
	procGlobalLock       = kernel32.NewProc("GlobalLock")
	procGlobalUnlock     = kernel32.NewProc("GlobalUnlock")
	procGlobalSize       = kernel32.NewProc("GlobalSize")
	procRtlMoveMemory    = kernel32.NewProc("RtlMoveMemory")
)

const (
	idImport    = 101
	idExport    = 102
	enChange    = 0x0300
	wmPasteFill = wmApp + 1 // wparam: the box's index

	cfUnicodeText = 13

	ofnOverwritePrompt = 0x00000002
	ofnHideReadOnly    = 0x00000004
	ofnNoChangeDir     = 0x00000008
	ofnPathMustExist   = 0x00000800
	ofnFileMustExist   = 0x00001000
	ofnDontAddToRecent = 0x02000000
)

// openFileNameW is OPENFILENAMEW.
type openFileNameW struct {
	structSize      uint32
	owner           uintptr
	instance        uintptr
	filter          *uint16
	customFilter    *uint16
	maxCustomFilter uint32
	filterIndex     uint32
	file            *uint16
	maxFile         uint32
	fileTitle       *uint16
	maxFileTitle    uint32
	initialDir      *uint16
	title           *uint16
	flags           uint32
	fileOffset      uint16
	fileExtension   uint16
	defExt          *uint16
	custData        uintptr
	hook            uintptr
	templateName    *uint16
	reserved        uintptr
	reserved2       uint32
	flagsEx         uint32
}

// chooseSetupFile asks for the file with Windows' Open dialog; ok is
// false if the person cancels.
func chooseSetupFile(owner windows.HWND) (path string, ok bool) {
	return fileDialog(procGetOpenFileNameW, owner, "Setup file from your administrator", "", ofnFileMustExist)
}

// chooseExportFile asks where to write a setup file with Windows' Save As
// dialog, which asks before replacing a file.
func chooseExportFile(owner windows.HWND) (path string, ok bool) {
	return fileDialog(procGetSaveFileNameW, owner, "Export settings", setupFileName, ofnOverwritePrompt)
}

// fileDialog shows proc, an Open or Save As dialog, with name filled in.
func fileDialog(proc *windows.LazyProc, owner windows.HWND, heading, name string, flags uint32) (path string, ok bool) {
	// Pairs of a description and a pattern, each ending in NUL, and a NUL
	// after the last.
	var filter []uint16
	for _, s := range []string{"shoossh setup file (*.json)", "*.json", "All files", "*.*"} {
		u, _ := windows.UTF16FromString(s)
		filter = append(filter, u...)
	}
	filter = append(filter, 0)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	start, _ := windows.UTF16FromString(name)
	copy(buf, start)
	title, _ := windows.UTF16PtrFromString(heading)
	ext, _ := windows.UTF16PtrFromString("json") // added to a name without one
	ofn := openFileNameW{
		owner:   uintptr(owner),
		filter:  &filter[0],
		file:    &buf[0],
		maxFile: uint32(len(buf)),
		title:   title,
		defExt:  ext,
		flags:   ofnHideReadOnly | ofnNoChangeDir | ofnPathMustExist | ofnDontAddToRecent | flags,
	}
	ofn.structSize = uint32(unsafe.Sizeof(ofn))
	r, _, _ := proc.Call(uintptr(unsafe.Pointer(&ofn)))
	if r == 0 {
		return "", false
	}
	return windows.UTF16ToString(buf), true
}

// readSetupFile reads the chosen file, rejecting anything far bigger than
// a setup file.
func readSetupFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > settings.SetupMax {
		return nil, fmt.Errorf("it's %d KB; a setup file is a few lines", info.Size()>>10)
	}
	return os.ReadFile(path)
}

// clipboardText is the text on the clipboard, or "".
func clipboardText(owner windows.HWND) string {
	if r, _, _ := procOpenClipboard.Call(uintptr(owner)); r == 0 {
		return ""
	}
	defer procCloseClipboard.Call()
	h, _, _ := procGetClipboardData.Call(cfUnicodeText)
	if h == 0 {
		return ""
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		return ""
	}
	defer procGlobalUnlock.Call(h)
	// Copy it out with RtlMoveMemory, at most what a setup file needs.
	size, _, _ := procGlobalSize.Call(h)
	n := min(int(size)/2, settings.SetupMax)
	if n == 0 {
		return ""
	}
	u := make([]uint16, n)
	procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&u[0])), p, uintptr(2*n))
	for i, c := range u {
		if c == 0 {
			u = u[:i]
			break
		}
	}
	return windows.UTF16ToString(u)
}

// importFile is the Import… button.
func (d *settingsDialog) importFile(hwnd windows.HWND) {
	path, ok := chooseSetupFile(hwnd)
	if !ok {
		return
	}
	data, err := readSetupFile(path)
	d.fill(hwnd, data, err, filepath.Base(path), "")
}

// exportFile is the Export… button. Mistakes in the form are shown before
// asking where to write the file.
func (d *settingsDialog) exportFile(hwnd windows.HWND) {
	values := map[string]string{}
	for i, f := range d.fields {
		values[f.Name] = d.value(i)
	}
	get := func(name string) string { return values[name] }
	typed := formSettings(get)
	data, problem, errs := d.t.exportSetup(get)
	switch {
	case len(errs) > 0:
		d.build(hwnd, typed, errs, "")
		return
	case problem != "":
		d.showStatus(hwnd, typed, problem, true)
		return
	}
	path, ok := chooseExportFile(hwnd)
	if !ok {
		return
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		d.showStatus(hwnd, typed, fmt.Sprintf("Couldn't export: %v", err), true)
		return
	}
	d.showStatus(hwnd, typed, "Exported to "+path+". On the other computer, choose Import… in Settings.", false)
}

// pasted handles a box that now starts with {: a setup file pasted in.
// A one-line box keeps only the first line of what's pasted, so the whole
// text comes from the clipboard when that holds a setup file too.
func (d *settingsDialog) pasted(hwnd windows.HWND, i int) {
	if d.building || i < 0 || i >= min(len(d.fields), len(d.controls)) || d.fields[i].Choices != nil {
		return
	}
	text := d.value(i)
	if !settings.LooksLikeSetup(text) {
		return
	}
	if clip := clipboardText(hwnd); settings.LooksLikeSetup(clip) {
		text = clip
	}
	d.fill(hwnd, []byte(text), nil, "the pasted text", d.fields[i].Name)
}

// fill fills the form from a setup file, or says why it can't.
func (d *settingsDialog) fill(hwnd windows.HWND, data []byte, readErr error, source, pastedInto string) {
	values := map[string]string{}
	for i, f := range d.fields {
		values[f.Name] = d.value(i)
	}
	typed := formSettings(func(name string) string { return values[name] })
	if readErr != nil {
		d.showStatus(hwnd, typed, fmt.Sprintf("Couldn't read %s: %v", source, readErr), true)
		return
	}
	resolved, _ := settings.Load(d.t.g.dir)
	out, msg, err := fillFromSetup(data, source, typed, pastedInto, resolved)
	if err != nil {
		d.t.logger.Printf("settings: %v", err)
		d.showStatus(hwnd, out, err.Error(), true)
		return
	}
	d.t.logger.Printf("settings: filled in from %s", source)
	d.showStatus(hwnd, out, msg, false)
}

// showStatus rebuilds the form with values, and a line above the buttons:
// red if it's a problem.
func (d *settingsDialog) showStatus(hwnd windows.HWND, values settings.Settings, status string, problem bool) {
	d.statusProblem = problem
	d.build(hwnd, values, nil, status)
	d.statusProblem = false
}
