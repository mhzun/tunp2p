//go:build !windows

package winexec

import "os/exec"

// hideWindow is a no-op off Windows: the helpers behind this package
// (PowerShell, netsh, ipconfig) only exist there.
func hideWindow(cmd *exec.Cmd) {}
