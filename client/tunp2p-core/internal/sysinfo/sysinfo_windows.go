//go:build windows

package sysinfo

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi32         = windows.NewLazySystemDLL("advapi32.dll")
	procOpenToken    = advapi32.NewProc("OpenProcessToken")
	procGetTokenInfo = advapi32.NewProc("GetTokenInformation")
)

const (
	tokenQuery        = 0x0008
	tokenElevation    = 20
	tokenElevationTyp = 18
)

// TOKEN_ELEVATION / TOKEN_ELEVATION_TYPE layouts.
type elevation struct {
	tokenIsElevated uint32
}

// tokenElevationType values from Windows.
const (
	elevationTypeDefault      uint32 = 1
	elevationTypeLimited      uint32 = 2
	elevationTypeFullElevated uint32 = 3
)

// tokenFlags reads the process token's elevation state.
//
// TOKEN_ELEVATION_TYPE distinguishes the three cases that matter, which a bare
// elevation flag cannot:
//
//	Default       - not an administrator account, or UAC is switched off
//	Limited       - an administrator account running filtered (UAC prompt needed)
//	FullElevated  - an administrator account, already elevated
//
// Only Limited is recoverable by relaunching with the "runas" verb, so the
// caller needs to tell it apart from Default rather than treating both as
// "not admin".
func tokenFlags() (elevated, admin bool, err error) {
	proc, err := windows.GetCurrentProcess()
	if err != nil {
		return false, false, fmt.Errorf("GetCurrentProcess: %w", err)
	}
	var token windows.Token
	r1, _, callErr := procOpenToken.Call(
		uintptr(proc),
		tokenQuery,
		uintptr(unsafe.Pointer(&token)),
	)
	if r1 == 0 {
		return false, false, fmt.Errorf("OpenProcessToken: %w", callErr)
	}
	defer token.Close()

	var elev elevation
	var size uint32
	r1, _, callErr = procGetTokenInfo.Call(
		uintptr(token),
		tokenElevation,
		uintptr(unsafe.Pointer(&elev)),
		uintptr(unsafe.Sizeof(elev)),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 {
		return false, false, fmt.Errorf("GetTokenInformation(TOKEN_ELEVATION): %w", callErr)
	}
	elevated = elev.tokenIsElevated != 0

	var typ uint32
	r1, _, callErr = procGetTokenInfo.Call(
		uintptr(token),
		tokenElevationTyp,
		uintptr(unsafe.Pointer(&typ)),
		uintptr(unsafe.Sizeof(typ)),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 {
		// The elevation type is unavailable on SKUs without UAC; in that case
		// an elevated token is the best available signal that we are admin.
		return elevated, elevated, nil
	}
	admin = typ == elevationTypeLimited || typ == elevationTypeFullElevated || (elevated && typ == elevationTypeDefault)
	return elevated, admin, nil
}
