//go:build windows

package main

import (
	"context"
	"time"

	"golang.org/x/sys/windows"

	"tunp2p/core/internal/logging"
)

// watchParent stops the core when the shell that started it goes away.
//
// Without this, a GUI that crashes leaves a core holding the wintun adapter,
// its virtual address and an open signalling session, and the next launch then
// finds the card already configured by a process nobody can see.
func watchParent(ctx context.Context, pid int, cancel context.CancelFunc) {
	log := logging.With("comp", "core")
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		// No handle means no parent to wait for, and an unsupervised core is the
		// one state this process must not reach, so this is an exit and not a
		// warning to ignore.
		log.Warn("parent process handle unavailable, exiting", "pid", pid, "err", err)
		cancel()
		return
	}
	defer func() { _ = windows.CloseHandle(h) }()

	// Polled rather than waited on with an infinite timeout: a blocked wait
	// would keep using the handle after this function returned on a signal, and
	// a reused handle value can point at somebody else's process.
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		event, err := windows.WaitForSingleObject(h, 0)
		if err != nil || event != uint32(windows.WAIT_TIMEOUT) {
			log.Info("parent shell is gone, shutting down", "pid", pid, "event", event, "err", err)
			cancel()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
