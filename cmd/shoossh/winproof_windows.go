package main

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/shoossh/shoossh/internal/entra"
)

// Windows' IProofOfPossessionCookieInfoManager (proofofpossessioncookieinfo.h)
// gives the proof of the Windows sign-in that Edge sends to Entra.

var (
	clsidManager = windows.GUID{Data1: 0xa9927f85, Data2: 0xa304, Data3: 0x4390, Data4: [8]byte{0x8b, 0x23, 0xa7, 0x5f, 0x1c, 0x66, 0x86, 0x00}}
	iidManager   = windows.GUID{Data1: 0xcdaece56, Data2: 0x4edf, Data3: 0x43df, Data4: [8]byte{0xb1, 0x13, 0x88, 0xe4, 0x55, 0x6f, 0xa1, 0xbb}}

	procCoCreateInstance = windows.NewLazySystemDLL("ole32.dll").NewProc("CoCreateInstance")
)

const clsctxInprocServer = 1

type manager struct{ vtbl *managerVtbl }

type managerVtbl struct {
	queryInterface, addRef, release uintptr
	getCookieInfoForURI             uintptr
}

type cookieInfo struct {
	name, data *uint16
	flags      uint32
	p3pHeader  *uint16
}

// osProofs is how shoossh signs in silently (see silent.go).
var osProofs entra.ProofFunc = windowsProofs

// windowsProofs asks Windows for its proofs for uri.
func windowsProofs(uri string) ([]entra.Proof, error) {
	runtime.LockOSThread() // COM is set up per thread
	defer runtime.UnlockOSThread()
	switch err := windows.CoInitializeEx(0, windows.COINIT_MULTITHREADED); {
	case err == nil, errors.Is(err, windows.Errno(windows.S_FALSE)):
		defer windows.CoUninitialize()
	default:
		return nil, fmt.Errorf("CoInitializeEx: %w", err)
	}
	var m *manager
	if r, _, _ := procCoCreateInstance.Call(uintptr(unsafe.Pointer(&clsidManager)), 0, clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidManager)), uintptr(unsafe.Pointer(&m))); int32(r) < 0 || m == nil {
		return nil, fmt.Errorf("this Windows doesn't offer it: CoCreateInstance: 0x%08X", uint32(r))
	}
	defer syscall.SyscallN(m.vtbl.release, uintptr(unsafe.Pointer(m)))

	u, err := windows.UTF16PtrFromString(uri)
	if err != nil {
		return nil, err
	}
	var n uint32
	var list *cookieInfo
	r, _, _ := syscall.SyscallN(m.vtbl.getCookieInfoForURI, uintptr(unsafe.Pointer(m)),
		uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&list)))
	runtime.KeepAlive(u)
	if int32(r) < 0 {
		return nil, fmt.Errorf("GetCookieInfoForUri: 0x%08X", uint32(r))
	}
	if list == nil {
		return nil, nil
	}
	defer windows.CoTaskMemFree(unsafe.Pointer(list))
	var out []entra.Proof
	for _, c := range unsafe.Slice(list, n) {
		name, data := windows.UTF16PtrToString(c.name), windows.UTF16PtrToString(c.data)
		for _, s := range []*uint16{c.name, c.data, c.p3pHeader} {
			if s != nil {
				windows.CoTaskMemFree(unsafe.Pointer(s))
			}
		}
		// The value comes as a cookie, with attributes after it.
		value, _, _ := strings.Cut(data, ";")
		if strings.HasPrefix(strings.ToLower(name), "x-ms-") && value != "" {
			out = append(out, entra.Proof{Name: name, Value: strings.TrimSpace(value)})
		}
	}
	return out, nil
}
