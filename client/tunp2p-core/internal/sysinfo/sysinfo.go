// Package sysinfo reports the local machine facts the core needs: interfaces,
// candidate addresses, NAT-relevant reachability and elevation state.
package sysinfo

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sort"
	"strings"
)

// Interface describes one network adapter, as the status API reports it.
type Interface struct {
	Index     int      `json:"index"`
	Name      string   `json:"name"`
	MTU       int      `json:"mtu"`
	MAC       string   `json:"mac"`
	Addresses []string `json:"addresses"`
	Up        bool     `json:"up"`
	Running   bool     `json:"running"`
	Loopback  bool     `json:"loopback"`
	Kind      string   `json:"kind"`
	IsTunP2P  bool     `json:"tunp2p"`
}

// List returns every usable adapter, sorted with physical links first.
//
// Down interfaces are kept: a member that plugs in an Ethernet cable while
// connected needs the adapter to already be visible in /status to explain why
// nothing happened to its candidates.
func List(adapterName string) ([]Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("sysinfo: enumerate interfaces: %w", err)
	}
	out := make([]Interface, 0, len(ifs))
	for _, ifc := range ifs {
		info := Interface{
			Index:    ifc.Index,
			Name:     ifc.Name,
			MTU:      ifc.MTU,
			MAC:      ifc.HardwareAddr.String(),
			Up:       ifc.Flags&net.FlagUp != 0,
			Running:  ifc.Flags&net.FlagRunning != 0,
			Loopback: ifc.Flags&net.FlagLoopback != 0,
			Kind:     classify(ifc),
			IsTunP2P: adapterName != "" && strings.EqualFold(ifc.Name, adapterName),
		}
		addrs, err := ifc.Addrs()
		if err == nil {
			for _, a := range addrs {
				info.Addresses = append(info.Addresses, a.String())
			}
		}
		out = append(out, info)
	}
	sort.SliceStable(out, func(i, j int) bool {
		// Our own adapter first: it is the one the user is asking about.
		if out[i].IsTunP2P != out[j].IsTunP2P {
			return out[i].IsTunP2P
		}
		if out[i].Loopback != out[j].Loopback {
			return !out[i].Loopback
		}
		return out[i].Index < out[j].Index
	})
	return out, nil
}

// classify names the adapter type for the UI, using the same heuristics the
// Windows tunnel drivers advertise.
func classify(ifc net.Interface) string {
	switch {
	case ifc.Flags&net.FlagLoopback != 0:
		return "loopback"
	case strings.EqualFold(ifc.Name, "TunP2P"), strings.Contains(strings.ToLower(ifc.Name), "wintun"):
		return "virtual"
	case strings.EqualFold(ifc.Name, "Loop Pcap"):
		return "virtual"
	case ifc.Flags&net.FlagPointToPoint != 0:
		return "pointtopoint"
	case ifc.MTU >= 1400 && ifc.MTU <= 1450:
		return "tunnel"
	case ifc.HardwareAddr.String() == "":
		return "virtual"
	default:
		return "ethernet"
	}
}

// UnicastAddresses returns every global and link-local address on usable
// adapters.
func UnicastAddresses(adapterName string) ([]netip.Addr, error) {
	ifs, err := List(adapterName)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, ifc := range ifs {
		if ifc.Loopback || (adapterName != "" && ifc.IsTunP2P) {
			// Our own virtual adapter must never become a punch candidate: it
			// would advertise a routable-looking address that only reaches us.
			continue
		}
		if !ifc.Up {
			continue
		}
		for _, s := range ifc.Addresses {
			prefix, err := netip.ParsePrefix(s)
			if err != nil {
				continue
			}
			a := prefix.Addr()
			if a.Zone() != "" {
				a = a.WithZone("")
			}
			if a.IsInterfaceLocalMulticast() || a.IsLinkLocalMulticast() {
				continue
			}
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out, nil
}

// LocalAddressesForTarget picks the source address the OS would use to reach
// target, which is how LAN-direct reachability is decided without a probe.
func LocalAddressesForTarget(target netip.Addr) (netip.Addr, error) {
	var d net.Dialer
	conn, err := d.Dial("udp", net.JoinHostPort(target.String(), "443"))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("sysinfo: route to %s: %w", target, err)
	}
	defer conn.Close()
	local, err := netip.ParseAddr(strings.Split(conn.LocalAddr().String(), ":")[0])
	if err != nil {
		return netip.Addr{}, fmt.Errorf("sysinfo: parse local address: %w", err)
	}
	return local.WithZone(""), nil
}

// HasGlobalIPv6 reports whether any adapter has a routable IPv6 address, the
// single best predictor of a direct connection in a modern network.
func HasGlobalIPv6(adapterName string) (netip.Addr, bool) {
	addrs, err := UnicastAddresses(adapterName)
	if err != nil {
		return netip.Addr{}, false
	}
	for _, a := range addrs {
		if a.Is6() && !a.Is4In6() && isGlobalV6(a) {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// isGlobalV6 excludes the ranges that cannot be reached from another network:
// loopback, link-local fe80::/10, unique local fc00::/7, and the 6to4/Teredo
// pseudo-interfaces that Windows advertises but rarely routes.
func isGlobalV6(a netip.Addr) bool {
	switch {
	case a.IsLoopback(), a.IsLinkLocalUnicast(), a.IsInterfaceLocalMulticast():
		return false
	case a.IsPrivate(): // fc00::/7
		return false
	default:
		b := a.As16()
		// 2001::/32 Teredo and 2002::/16 6to4 are reachable in principle but
		// both are blocked by most consumer NATs, so counting them as a direct
		// path produces confident failures instead of honest fallbacks.
		if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00 {
			return false
		}
		if b[0] == 0x20 && b[1] == 0x02 {
			return false
		}
		return true
	}
}

// LANPrefixes returns the subnets directly attached to this machine, used to
// decide whether a peer's private address is on-link.
func LANPrefixes(adapterName string) ([]netip.Prefix, error) {
	ifs, err := List(adapterName)
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, ifc := range ifs {
		if ifc.Loopback || ifc.IsTunP2P || !ifc.Up {
			continue
		}
		for _, s := range ifc.Addresses {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				continue
			}
			out = append(out, p.Masked())
		}
	}
	return out, nil
}

// OnSameLAN reports whether addr falls inside a subnet directly attached to
// this machine, which is the test for "we can reach it without NAT at all".
//
// Membership in an on-link prefix is the whole check; filtering by address
// class first would wrongly reject the IPv6 link-local addresses that are in
// fact reachable on-link.
func OnSameLAN(addr netip.Addr) bool {
	prefixes, err := LANPrefixes(adapterName())
	if err != nil {
		return false
	}
	for _, p := range prefixes {
		if p.Bits() > 0 && p.Contains(addr) {
			return true
		}
	}
	return false
}

var (
	adapterNameValue = "TunP2P"
	// adapterName is a function so tests can point it at a scratch adapter.
	adapterName = func() string { return adapterNameValue }
)

// SetAdapterName tells sysinfo which adapter is ours, so it can be excluded
// from candidate addresses. A virtual adapter address advertised as a punch
// candidate would look routable but only ever reach this machine.
func SetAdapterName(name string) {
	if strings.TrimSpace(name) != "" {
		adapterNameValue = name
	}
}

// Elevation reports whether this process has an elevated token.
type Elevation struct {
	Elevated bool
	Admin    bool
	Reason   string
}

// Check reports whether the process can create a virtual adapter, write the
// hosts file and configure SMB shares. All three need elevation on Windows.
func Check() Elevation {
	if runtime.GOOS != "windows" {
		return Elevation{Reason: "not running on Windows; system integration disabled"}
	}
	elev, admin, err := tokenFlags()
	if err != nil {
		return Elevation{Reason: err.Error()}
	}
	switch {
	case !admin:
		return Elevation{Elevated: elev, Admin: admin, Reason: "the current user is not an administrator"}
	case !elev:
		return Elevation{Elevated: elev, Admin: admin, Reason: "administrator account but the process token is not elevated (UAC filter active)"}
	default:
		return Elevation{Elevated: true, Admin: true}
	}
}

var errNotImplemented = errors.New("sysinfo: elevation check unavailable on this platform")
