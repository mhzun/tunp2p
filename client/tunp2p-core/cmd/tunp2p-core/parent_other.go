//go:build !windows

package main

import "context"

// watchParent is a no-op off Windows. Only the Windows shell supervises a core,
// and the POSIX build exists so the suite can compile the package.
func watchParent(context.Context, int, context.CancelFunc) {}
