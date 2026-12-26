package tun

import (
	"context"
	"errors"
	"sync/atomic"
)

// ErrNotElevated says the interface could not be created because the process
// is not elevated. It is a distinct sentinel because the user can fix this one
// by relaunching, and the UI needs to be able to say so.
var ErrNotElevated = errors.New("tun: 创建虚拟网卡需要管理员权限")

// Null is a device that goes nowhere.
//
// It exists for the two situations that must not fail the whole program: a
// machine where the driver or elevation is unavailable, and the tests. With
// Null the room still forms, members still appear and RTT is still measured,
// because those run over the data plane directly — only IP traffic (SMB, game
// LAN emulation) is lost, and /api/info reports driver "none" so the UI can
// say which.
type Null struct {
	alias  string
	pktOut atomic.Uint64
	bytes  atomic.Uint64
}

// NewNull returns a Null device with the given alias.
func NewNull(alias string) *Null { return &Null{alias: alias} }

// OpenOrNull degrades to a Null device when the platform cannot give us a real
// interface. The returned string explains what happened, for /api/info.
func OpenOrNull(ctx context.Context, opt Options) (Device, string, error) {
	if opt.Name == "" {
		opt.Name = "TunP2P"
	}
	d, err := Open(ctx, opt)
	if err == nil {
		return d, "", nil
	}
	if !IsUnavailable(err) {
		return nil, "", err
	}
	return NewNull(opt.Name), err.Error(), nil
}

// IsUnavailable reports whether an interface failure is environmental — no
// driver, no elevation, unsupported platform — rather than a bad setting of
// ours. Environmental failures are survivable and belong on screen as a
// warning; a malformed address does not.
func IsUnavailable(err error) bool {
	return errors.Is(err, ErrDriverMissing) ||
		errors.Is(err, ErrNotSupported) ||
		errors.Is(err, ErrNotElevated)
}

// Read reports EOF immediately: a device that carries no traffic has nothing
// to wait for, and the data plane's read loop must not park on it.
func (n *Null) Read() ([]byte, error) { return nil, ErrClosed }

func (n *Null) Write(packet []byte) error {
	n.pktOut.Add(1)
	n.bytes.Add(uint64(len(packet)))
	return nil
}

func (n *Null) Close() error { return nil }

func (n *Null) Stats() (read, written, bytesIn, bytesOut uint64) {
	return 0, n.pktOut.Load(), 0, n.bytes.Load()
}

func (n *Null) Name() string       { return n.alias }
func (n *Null) LUIDString() string { return "" }
func (n *Null) Driver() string     { return "none" }

var _ Device = (*Null)(nil)
