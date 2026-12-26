// Package tun is the virtual network interface.
//
// Everything above this package speaks in IP packets: the data plane hands an
// IP packet to Write() and receives one from Read(). On Windows that is a
// wintun adapter, which is a pure layer-3 tunnel — no Ethernet header, no
// address prefix, just the packet. That is also why the MTU budget is the
// tunnel's: an IP packet that fits the MTU fits the frame.
package tun

import (
	"errors"
	"net/netip"
	"time"
)

// ErrNotSupported means this platform has no virtual interface implementation
// compiled in, which is different from the driver being missing.
var ErrNotSupported = errors.New("tun: not supported on this platform")

// ErrClosed is returned by every operation on a device that has been closed.
var ErrClosed = errors.New("tun: device closed")

// ErrDriverMissing means the platform implementation is present but the driver
// it needs could not be loaded. The message tells the user where the file was
// looked for, because "wintun.dll not found" is only actionable with the list.
var ErrDriverMissing = errors.New("tun: driver not available")

// Options configures an adapter.
type Options struct {
	// Name is the adapter's friendly name, also used as the PowerShell
	// interface alias. Keep it free of quotes and spaces: it ends up in a
	// command line.
	Name string
	// Description is shown in `ncpa.cpl`.
	Description string

	// Address is the virtual IP this machine owns inside the room, and Prefix
	// the subnet length it is allocated from.
	Address netip.Addr
	Prefix  int

	// MTU must be small enough that an IP packet plus our UDP framing stays
	// below the path MTU; the caller takes it from config.
	MTU int

	// DriverPath optionally pins the location of the platform driver file.
	DriverPath string
}

func (o Options) withDefaults() Options {
	if o.Name == "" {
		o.Name = "TunP2P"
	}
	if o.Description == "" {
		o.Description = "TunP2P virtual network adapter"
	}
	if o.MTU <= 0 {
		o.MTU = 1420
	}
	if o.Prefix <= 0 {
		o.Prefix = 24
	}
	return o
}

// Device is an open virtual interface.
//
// Read blocks until a packet arrives or the device closes; a closed device
// returns an error rather than spinning. Write may fail with a temporary
// buffer-full condition, which the caller treats as packet loss because that
// is exactly what the network stack sees.
type Device interface {
	Read() ([]byte, error)
	Write(packet []byte) error
	Close() error

	// Stats counts packets for the traffic page; a device that cannot measure
	// them returns zeroed counters rather than an error.
	Stats() (read, written uint64, bytesIn, bytesOut uint64)

	// Name is the interface alias as Windows knows it after opening.
	Name() string
	// LUIDString is the Windows interface LUID, for correlating with the
	// firewall and routing tables. Empty on platforms without one.
	LUIDString() string
	// Driver reports the backend in use, for /api/info.
	Driver() string
}

// ReadWaitTimeout bounds one blocking wait on the device so a close that races
// a read still returns. Long enough that an idle adapter costs nothing
// measurable; short enough that shutdown is not visibly delayed.
const ReadWaitTimeout = 500 * time.Millisecond
