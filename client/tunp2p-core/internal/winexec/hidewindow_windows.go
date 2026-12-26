//go:build windows

package winexec

import (
	"os/exec"
	"syscall"
)

// hideWindow stops a helper command from stealing the desktop.
//
// The core runs as a windowless subprocess (CREATE_NO_WINDOW), so it has no console
// of its own to hand down. A console helper started without this flag therefore gets
// a brand-new console window, and on a user's desktop that is a PowerShell window
// blinking open and shut every time shares or routes are inspected.
func hideWindow(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
}
