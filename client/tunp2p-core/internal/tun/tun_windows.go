//go:build windows

package tun

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"tunp2p/core/internal/winexec"
)

// wintun's stable ABI (v0.4/v0.5). The DLL is loaded at runtime rather than
// linked so the build needs no C toolchain, and so a missing driver becomes a
// runtime error the UI can explain instead of a missing executable.
var (
	procOpenAdapter     *windows.LazyProc
	procCreateAdapter   *windows.LazyProc
	procDeleteAdapter   *windows.LazyProc
	procCloseAdapter    *windows.LazyProc
	procGetAdapterLUID  *windows.LazyProc
	procStartSession    *windows.LazyProc
	procCloseSession    *windows.LazyProc
	procReadWaitEvent   *windows.LazyProc
	procReceivePacket   *windows.LazyProc
	procReleasePacket   *windows.LazyProc
	procAllocSendPacket *windows.LazyProc
	procSendPacket      *windows.LazyProc
	procGetVersion      *windows.LazyProc

	loadOnce sync.Once
	loadErr  error
)

// ringCapacity is wintun's recommended buffer, 4 MiB per direction. A smaller
// ring starts dropping during a bulk SMB transfer, which the guest TCP stack
// then reports as an unexplained loss on a LAN-speed link.
const ringCapacity = 0x400000

// maxPacket is the largest IP packet the ring can carry; it matches the
// driver's own limit, so a hand-edited MTU cannot overflow the copy.
const maxPacket = 64 << 10

// loadWintun resolves the DLL once and binds every entry point we need.
//
// The search order is deliberate. A file next to tunp2p-core.exe is the
// supported deployment because the installer bundles the official DLL; the
// per-user bin directory is where a self-update can drop it; System32 is not
// searched because wintun never installs there.
func loadWintun(pinned string) error {
	loadOnce.Do(func() {
		var candidates []string
		if pinned != "" {
			candidates = append(candidates, pinned)
		}
		if exe, err := os.Executable(); err == nil {
			candidates = append(candidates, filepath.Join(filepath.Dir(exe), "wintun.dll"))
		}
		if base := os.Getenv("APPDATA"); base != "" {
			candidates = append(candidates, filepath.Join(base, "TunP2P", "bin", "wintun.dll"))
		}
		for _, p := range candidates {
			if _, err := os.Stat(p); err != nil {
				continue
			}
			dll := windows.NewLazyDLL(p)
			names := []string{
				"WintunOpenAdapter", "WintunCreateAdapter", "WintunDeleteAdapter",
				"WintunCloseAdapter", "WintunGetAdapterLUID", "WintunStartSession",
				"WintunCloseSession", "WintunGetReadWaitEvent", "WintunReceivePacket",
				"WintunReleaseReceivePacket", "WintunAllocateSendPacket", "WintunSendPacket",
				"WintunGetRunningDriverVersion",
			}
			procs := make([]*windows.LazyProc, 0, len(names))
			var firstErr error
			for _, n := range names {
				pr := dll.NewProc(n)
				// Find() forces LoadLibrary now, so a wrong-arch or corrupt
				// DLL fails here rather than inside the first adapter call.
				if err := pr.Find(); err != nil && firstErr == nil {
					firstErr = fmt.Errorf("%s lacks %s: %w", p, n, err)
				}
				procs = append(procs, pr)
			}
			if firstErr != nil {
				loadErr = fmt.Errorf("%w: %v", ErrDriverMissing, firstErr)
				return
			}
			procOpenAdapter, procCreateAdapter = procs[0], procs[1]
			procDeleteAdapter, procCloseAdapter = procs[2], procs[3]
			procGetAdapterLUID, procStartSession = procs[4], procs[5]
			procCloseSession, procReadWaitEvent = procs[6], procs[7]
			procReceivePacket, procReleasePacket = procs[8], procs[9]
			procAllocSendPacket, procSendPacket = procs[10], procs[11]
			procGetVersion = procs[12]
			return
		}
		loadErr = fmt.Errorf("%w: looked for wintun.dll in %s", ErrDriverMissing, strings.Join(searchDirs(candidates), ", "))
	})
	return loadErr
}

func searchDirs(files []string) []string {
	out := make([]string, 0, len(files))
	for _, f := range files {
		out = append(out, filepath.Dir(f))
	}
	return out
}

// driverVersion reports the running wintun driver version, 0 when unknown.
func driverVersion() uint32 {
	if procGetVersion == nil {
		return 0
	}
	v, _, _ := procGetVersion.Call()
	return uint32(v)
}

type wintunDevice struct {
	alias   string
	adapter uintptr
	session uintptr
	readEv  windows.Handle

	luid string

	readPkt, writePkt   atomic.Uint64
	readBytes, writeBys atomic.Uint64

	mu     sync.Mutex
	closed bool
}

// Open creates or reopens the adapter and brings it up with the given address.
//
// An existing adapter is reused so a core restart keeps the same virtual IP and
// the guests' SMB sessions survive; the address is still re-applied because a
// reboot clears the address while leaving the adapter object behind.
func Open(ctx context.Context, opt Options) (Device, error) {
	opt = opt.withDefaults()
	if err := validAlias(opt.Name); err != nil {
		return nil, err
	}
	if !opt.Address.IsValid() || opt.Address.Is6() {
		return nil, errors.New("tun: only an IPv4 virtual address is supported")
	}
	if err := loadWintun(opt.DriverPath); err != nil {
		return nil, err
	}

	d := &wintunDevice{alias: opt.Name}

	namePtr, err := windows.UTF16PtrFromString(opt.Name)
	if err != nil {
		return nil, fmt.Errorf("tun: bad adapter name: %w", err)
	}
	descPtr, err := windows.UTF16PtrFromString(opt.Description)
	if err != nil {
		return nil, fmt.Errorf("tun: bad adapter description: %w", err)
	}

	adapter, _, callErr := procOpenAdapter.Call(uintptr(unsafe.Pointer(namePtr)))
	if adapter == 0 {
		// RequestedGUID is nil so wintun generates one. Pinning a GUID would
		// make a stale adapter from an earlier install block creation with
		// ERROR_ALREADY_EXISTS forever.
		adapter, _, callErr = procCreateAdapter.Call(
			uintptr(unsafe.Pointer(namePtr)),
			uintptr(unsafe.Pointer(descPtr)),
			0,
		)
		if adapter == 0 {
			if errno(callErr) == windows.ERROR_ACCESS_DENIED {
				// The one failure the user can act on: wintun needs elevation.
				return nil, fmt.Errorf("%w (%v)", ErrNotElevated, errno(callErr))
			}
			return nil, fmt.Errorf("tun: WintunCreateAdapter: %w", callErr)
		}
		d.adapter = adapter
		if err := waitForAlias(ctx, d.alias); err != nil {
			d.releaseAdapter()
			return nil, err
		}
	} else {
		d.adapter = adapter
	}

	session, _, callErr := procStartSession.Call(d.adapter, uintptr(ringCapacity))
	if session == 0 {
		d.releaseAdapter()
		return nil, fmt.Errorf("tun: WintunStartSession: %w", callErr)
	}
	d.session = session

	ev, _, callErr := procReadWaitEvent.Call(session)
	if ev == 0 {
		d.releaseAdapter()
		return nil, fmt.Errorf("tun: WintunGetReadWaitEvent: %w", callErr)
	}
	d.readEv = windows.Handle(ev)

	var luid uint64
	if r1, _, _ := procGetAdapterLUID.Call(d.adapter, uintptr(unsafe.Pointer(&luid))); r1 != 0 {
		d.luid = fmt.Sprintf("%016x", luid)
	}

	if err := configure(ctx, d.alias, opt.Address, opt.Prefix, opt.MTU); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// waitForAlias polls until the interface is enumerable.
//
// Right after creation the adapter is still installing, and
// New-NetIPAddress against its alias fails with "No matching interface
// exists" — an error that reads like a PowerShell bug unless the wait makes
// the timing explicit.
func waitForAlias(ctx context.Context, alias string) error {
	for i := 0; i < 40; i++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if aliasExists(ctx, alias) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	return fmt.Errorf("tun: adapter %s never appeared in the interface list", alias)
}

func aliasExists(ctx context.Context, alias string) bool {
	const script = `if (Get-NetAdapter -Name $env:TUNP2P_ALIAS -ErrorAction SilentlyContinue) { exit 0 } exit 1`
	_, err := winexec.PowerShell(ctx, script, winexec.Env{"TUNP2P_ALIAS": alias})
	return err == nil
}

// configure assigns the virtual address and the interface MTU.
//
// Every value reaches the script through the environment, none through string
// interpolation: the alias comes from config.json, which is a file a user can
// edit, and a quote inside it would otherwise execute in the script body.
func configure(ctx context.Context, alias string, addr netip.Addr, prefix, mtu int) error {
	const script = `
$ErrorActionPreference = 'Stop'
$idx = (Get-NetAdapter -Name $env:TUNP2P_ALIAS).ifIndex
Set-NetIPInterface -InterfaceIndex $idx -NlMtuBytes ([int]$env:TUNP2P_MTU) -AddressFamily IPv4 -ErrorAction SilentlyContinue | Out-Null
$existing = @(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue)
foreach ($e in $existing) {
  if ($e.IPAddress -eq $env:TUNP2P_IP) { exit 0 }
  Remove-NetIPAddress -InputObject $e -Confirm:$false -ErrorAction SilentlyContinue
}
New-NetIPAddress -InterfaceIndex $idx -IPAddress $env:TUNP2P_IP -PrefixLength ([int]$env:TUNP2P_PREFIX) -AddressFamily IPv4 -SkipAsSource $true | Out-Null
exit 0
`
	env := winexec.Env{
		"TUNP2P_ALIAS":  alias,
		"TUNP2P_IP":     addr.String(),
		"TUNP2P_PREFIX": fmt.Sprint(prefix),
		"TUNP2P_MTU":    fmt.Sprint(mtu),
	}
	res, err := winexec.PowerShell(ctx, script, env)
	if err != nil {
		return fmt.Errorf("tun: could not configure %s: %w (%s)", alias, err, strings.TrimSpace(res.Stderr))
	}
	return nil
}

func (d *wintunDevice) Name() string       { return d.alias }
func (d *wintunDevice) LUIDString() string { return d.luid }

func (d *wintunDevice) Driver() string {
	if v := driverVersion(); v > 0 {
		return fmt.Sprintf("wintun %d", v)
	}
	return "wintun"
}

// Read returns the next IP packet the stack wants to send.
//
// The wait is bounded and retried rather than parked on the event forever,
// because closing an adapter does not reliably wake a reader — an unbounded
// wait would hang shutdown on this goroutine.
func (d *wintunDevice) Read() ([]byte, error) {
	for {
		if d.isClosed() {
			return nil, ErrClosed
		}
		event, _ := windows.WaitForSingleObject(d.readEv, uint32(ReadWaitTimeout.Milliseconds()))
		if event != windows.WAIT_OBJECT_0 && event != uint32(windows.WAIT_TIMEOUT) {
			if d.isClosed() {
				return nil, ErrClosed
			}
			return nil, fmt.Errorf("tun: wait returned %#x", event)
		}
		pkt, err := d.receive()
		switch {
		case errors.Is(err, errNoPacket):
			continue
		case err != nil:
			return nil, err
		}
		d.readPkt.Add(1)
		d.readBytes.Add(uint64(len(pkt)))
		return pkt, nil
	}
}

var errNoPacket = errors.New("tun: no packet pending")

func (d *wintunDevice) receive() ([]byte, error) {
	var size uint32
	p, _, callErr := procReceivePacket.Call(d.session, uintptr(unsafe.Pointer(&size)))
	if p == 0 {
		switch errno(callErr) {
		case windows.ERROR_NO_DATA, windows.ERROR_INVALID_PARAMETER:
			// ERROR_NO_DATA is the documented would-block answer.
			// ERROR_INVALID_PARAMETER arrives on a session that just lost its
			// adapter, which is the same thing from a reader's point of view.
			if d.isClosed() {
				return nil, ErrClosed
			}
			return nil, errNoPacket
		case windows.ERROR_INVALID_HANDLE:
			return nil, ErrClosed
		}
		return nil, fmt.Errorf("tun: WintunReceivePacket: %w", callErr)
	}
	if size == 0 || size > maxPacket {
		procReleasePacket.Call(d.session, p)
		return nil, errNoPacket
	}
	out := make([]byte, size)
	copy(out, unsafe.Slice((*byte)(callPtr(p)), size))
	procReleasePacket.Call(d.session, p)
	return out, nil
}

// callPtr reinterprets a word returned by a wintun call as a pointer.
//
// go vet refuses a bare uintptr-to-Pointer conversion because that would lose
// GC tracking of Go memory. Nothing here can move or be collected: the address
// is inside the wintun ring buffer, which the driver owns for as long as the
// session does, so the reinterpretation is safe in a way vet cannot prove.
func callPtr(v uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&v)) }

// Write injects an inbound IP packet toward the stack.
//
// A full send ring is reported as an error and the packet is dropped, which is
// what a real interface does under load; blocking here would let one busy
// member stall the whole data plane.
func (d *wintunDevice) Write(packet []byte) error {
	if d.isClosed() {
		return ErrClosed
	}
	if len(packet) == 0 || len(packet) > maxPacket {
		return fmt.Errorf("tun: bad packet length %d", len(packet))
	}
	p, _, callErr := procAllocSendPacket.Call(d.session, uintptr(len(packet)))
	if p == 0 {
		return fmt.Errorf("tun: WintunAllocateSendPacket: %w", callErr)
	}
	copy(unsafe.Slice((*byte)(callPtr(p)), len(packet)), packet)
	// SendPacket consumes the buffer whether or not it succeeds, so the only
	// thing to report is the dropped packet.
	procSendPacket.Call(d.session, p)
	d.writePkt.Add(1)
	d.writeBys.Add(uint64(len(packet)))
	return nil
}

func (d *wintunDevice) isClosed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closed
}

func (d *wintunDevice) Stats() (read, written, bytesIn, bytesOut uint64) {
	return d.readPkt.Load(), d.writePkt.Load(), d.readBytes.Load(), d.writeBys.Load()
}

// Close tears down the session and deletes the adapter.
//
// Deletion rather than close is deliberate: a disconnected machine should show
// no TunP2P interface at all, and a leftover adapter keeps the virtual subnet's
// route in the table, where it silently attracts traffic for any real network
// that later claims the same range.
func (d *wintunDevice) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	d.mu.Unlock()
	return d.releaseAdapter()
}

func (d *wintunDevice) releaseAdapter() error {
	if d.session != 0 {
		procCloseSession.Call(d.session)
		d.session = 0
	}
	if d.readEv != 0 {
		windows.CloseHandle(d.readEv)
		d.readEv = 0
	}
	if d.adapter != 0 {
		var deleted uint32
		// WaitSeconds 0 keeps shutdown instant. When the driver declines to
		// delete because a packet is mid-flight, the adapter is only closed,
		// and Windows removes it when this process exits.
		r1, _, _ := procDeleteAdapter.Call(d.adapter, 0, uintptr(unsafe.Pointer(&deleted)))
		if r1 == 0 || deleted == 0 {
			procCloseAdapter.Call(d.adapter)
		}
		d.adapter = 0
	}
	return nil
}

// errno normalises the third return value of LazyProc.Call, which is an error
// holding a syscall.Errno when the callee set LastError.
func errno(err error) syscall.Errno {
	var e syscall.Errno
	if errors.As(err, &e) {
		return e
	}
	return 0
}

func validAlias(name string) error {
	if name == "" {
		return errors.New("tun: adapter name is empty")
	}
	if len(name) > 48 {
		return errors.New("tun: adapter name too long")
	}
	// The alias reaches PowerShell as a variable value, so it cannot contain a
	// quote or backtick at all; rejecting them here is cheaper than escaping
	// and cannot be got wrong.
	if strings.ContainsAny(name, "\"'`$;&|<>") || strings.ContainsAny(name, "\r\n\x00") {
		return errors.New("tun: adapter name may not contain quotes or shell punctuation")
	}
	return nil
}
