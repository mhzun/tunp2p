//go:build !windows

package tun

import (
	"context"
	"fmt"
)

// Open has no implementation off Windows.
//
// wintun is a Windows driver, and there is no portable equivalent that keeps
// the same semantics: on Linux a TUN needs either its own device node or a
// user-mode tunnel plus a route, and neither is what this program's data plane
// was written against. Callers that only need the room to form should use
// OpenOrNull, which degrades to a Null device instead of failing.
func Open(_ context.Context, _ Options) (Device, error) {
	return nil, fmt.Errorf("%w: this build supports only the Windows virtual adapter", ErrNotSupported)
}
