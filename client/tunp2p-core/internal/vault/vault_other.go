//go:build !windows

package vault

import "errors"

// Non-Windows builds exist only so the code compiles and its tests run on a
// developer machine or CI. The product ships for Windows, and there is no
// DPAPI here, so this path refuses to persist an identity rather than silently
// writing one to disk unprotected.
func seal(seed []byte, descriptor string, ent []byte) ([]byte, bool, error) {
	return nil, false, errors.New("vault: identity sealing requires Windows (DPAPI)")
}

func unprotect(blob, ent []byte) ([]byte, bool, error) {
	return nil, false, errors.New("vault: identity unsealing requires Windows (DPAPI)")
}
