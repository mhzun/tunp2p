//go:build windows

package vault

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	crypt32            = windows.NewLazySystemDLL("crypt32.dll")
	kernel32           = windows.NewLazySystemDLL("kernel32.dll")
	procCryptProtect   = crypt32.NewProc("CryptProtectData")
	procCryptUnprotect = crypt32.NewProc("CryptUnprotectData")
	procLocalFree      = kernel32.NewProc("LocalFree")
)

const cryptProtectUIForbidden = 0x1

// dataBlob mirrors Win32's CRYPT_INTEGER_BLOB / DATA_BLOB.
type dataBlob struct {
	cbData uint32
	pbData *byte
}

// seal encrypts seed with DPAPI at current-user scope.
//
// Current-user rather than local-machine is deliberate: a machine-key blob can
// be unsealed by any process with SYSTEM or another admin account, which is a
// far larger exposure than this key needs.
func seal(seed []byte, descriptor string, ent []byte) (blob []byte, protected bool, err error) {
	if len(seed) == 0 {
		return nil, false, errors.New("vault: refusing to seal an empty key")
	}
	in := &dataBlob{cbData: uint32(len(seed)), pbData: &seed[0]}
	out := &dataBlob{}
	desc, err := syscall.UTF16PtrFromString(descriptor)
	if err != nil {
		return nil, false, fmt.Errorf("vault: descriptor: %w", err)
	}
	var entropy *dataBlob
	if len(ent) > 0 {
		entropy = &dataBlob{cbData: uint32(len(ent)), pbData: &ent[0]}
	}

	r1, _, winErr := procCryptProtect.Call(
		uintptr(unsafe.Pointer(in)),
		uintptr(unsafe.Pointer(desc)),
		uintptr(unsafe.Pointer(entropy)),
		0, // pvReserved
		0, // no prompt structure: this runs headless as a child process
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(out)),
	)
	if r1 == 0 {
		// A non-zero-length seed can only fail here if crypt32 is unavailable,
		// which would mean the OS is not one we support.
		return nil, false, fmt.Errorf("vault: CryptProtectData failed: %w", errorOf(winErr))
	}
	defer freeBlob(out)
	if out.pbData == nil || out.cbData == 0 {
		return nil, false, errors.New("vault: CryptProtectData returned an empty blob")
	}
	blob = make([]byte, out.cbData)
	copy(blob, unsafe.Slice(out.pbData, out.cbData))
	return blob, true, nil
}

// unprotect reverses seal. The returned slice must be zeroed by the caller as
// soon as the keypair is built.
func unprotect(blob, ent []byte) (seed []byte, protected bool, err error) {
	if len(blob) == 0 {
		return nil, false, errors.New("vault: empty sealed blob")
	}
	in := &dataBlob{cbData: uint32(len(blob)), pbData: &blob[0]}
	out := &dataBlob{}
	var entropy *dataBlob
	if len(ent) > 0 {
		entropy = &dataBlob{cbData: uint32(len(ent)), pbData: &ent[0]}
	}

	r1, _, winErr := procCryptUnprotect.Call(
		uintptr(unsafe.Pointer(in)),
		0, // the descriptor is returned, not supplied
		uintptr(unsafe.Pointer(entropy)),
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(out)),
	)
	if r1 == 0 {
		return nil, false, fmt.Errorf("vault: CryptUnprotectData failed: %w", errorOf(winErr))
	}
	defer freeBlob(out)
	if out.pbData == nil || out.cbData == 0 {
		return nil, false, errors.New("vault: CryptUnprotectData returned an empty blob")
	}
	seed = make([]byte, out.cbData)
	copy(seed, unsafe.Slice(out.pbData, out.cbData))
	return seed, true, nil
}

func freeBlob(b *dataBlob) {
	if b != nil && b.pbData != nil {
		procLocalFree.Call(uintptr(unsafe.Pointer(b.pbData)))
		b.pbData = nil
	}
}

// errorOf normalises the syscall.Errno returned as the third value, which is
// zero (not an error) on success.
func errorOf(e error) error {
	if errno, ok := e.(syscall.Errno); ok && errno == 0 {
		return errors.New("unspecified win32 error")
	}
	return e
}
