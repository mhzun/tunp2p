// Package stunx discovers this machine's reflexive addresses and classifies
// the NAT in front of it.
//
// The Client never opens its own socket. It borrows the data plane's
// *net.PacketConn and a single dispatcher: the read loop hands every packet
// that carries a STUN magic cookie to HandlePacket, which routes it to whoever
// is waiting on that transaction id.
//
// Both halves of that design are load-bearing:
//
//   - A NAT creates a mapping per source socket, so probing with a throwaway
//     socket would report a reflexive address the data plane cannot possibly
//     use, and hole punching would then fail against a value that looked
//     entirely valid.
//   - Several servers must be probed, but a socket can only have one reader.
//     Letting each query spawn its own reader would have them steal each
//     other's responses, so reads stay in one place and dispatch by id.
package stunx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pion/stun"
)

// DefaultTimeout bounds a single Binding request. Consumer NATs and distant
// STUN servers routinely take 1-2s for a first packet, so anything tighter
// reports "no STUN" on a healthy network.
const DefaultTimeout = 4 * time.Second

// Result is one server's answer.
type Result struct {
	Server    string `json:"server"`
	Reflexive string `json:"reflexive_addr,omitempty"`
	LocalAddr string `json:"local_addr,omitempty"`
	RTTMS     int64  `json:"rtt_ms"`
	Err       string `json:"error,omitempty"`
	// Transport is "udp4" or "udp6", recorded because a v6 answer is the
	// strongest available signal that a direct path exists.
	Transport string `json:"transport,omitempty"`
}

// OK reports whether the query produced a usable reflexive address.
func (r Result) OK() bool { return r.Err == "" && r.Reflexive != "" }

// AddrPort parses the reflexive address, returning the zero value if absent.
func (r Result) AddrPort() netip.AddrPort {
	a, _ := netip.ParseAddrPort(r.Reflexive)
	return a
}

// Report aggregates the probes into the verdict used by diagnostics and by the
// punch planner.
type Report struct {
	Results []Result `json:"results"`

	PublicIPv4 string `json:"public_ipv4,omitempty"`
	PublicIPv6 string `json:"public_ipv6,omitempty"`

	// Mapping is endpoint_independent or endpoint_dependent.
	Mapping string `json:"mapping"`
	// NATType is a human-facing label derived from Mapping. Filtering cannot
	// be measured from STUN at all, so this is a prediction: only a completed
	// peer connection proves whether inbound packets are accepted.
	NATType string `json:"nat_type"`

	// Consistent is false when servers disagreed, which means more than one
	// uplink or a load-balancing edge rather than one clean NAT.
	Consistent bool      `json:"consistent"`
	ProbedAt   time.Time `json:"probed_at"`
}

// Client issues queries over a shared connection.
type Client struct {
	conn net.PacketConn

	mu      sync.Mutex
	pending map[tid]chan Result
}

// tid is the 96-bit transaction id. pion/stun declares TransactionID as a
// package-level setter rather than a type, so the key is spelled out here.
type tid = [stun.TransactionIDSize]byte

// NewClient wraps the data plane's connection.
func NewClient(conn net.PacketConn) *Client {
	return &Client{conn: conn, pending: map[tid]chan Result{}}
}

// LocalAddr reports the socket the queries go out from.
func (c *Client) LocalAddr() net.Addr { return c.conn.LocalAddr() }

// HandlePacket routes a STUN response to its waiter.
//
// It reports whether the packet belonged to STUN, so the read loop knows
// whether to continue parsing it as a TunP2P frame. Detection is by magic
// cookie and message class only; anything that merely looks like STUN is
// passed back to the caller rather than swallowed.
func (c *Client) HandlePacket(from net.Addr, b []byte) bool {
	if !stun.IsMessage(b) {
		return false
	}
	// Decode keeps no reference past this call, but the read loop owns a
	// reusable buffer, so the copy costs one small allocation on a packet that
	// arrives only during probing.
	msg := new(stun.Message)
	msg.Raw = append([]byte(nil), b...)
	if err := msg.Decode(); err != nil {
		return false
	}
	if msg.Type.Class != stun.ClassSuccessResponse {
		// Requests and indications never arrive; a peer would have no reason
		// to send either. Anything else belongs to the TunP2P frame parser.
		return false
	}

	c.mu.Lock()
	ch, ok := c.pending[msg.TransactionID]
	c.mu.Unlock()
	if !ok {
		// Either the waiter timed out or this is a stale reply. Discarding it
		// is correct: it is certainly not a TunP2P frame.
		return true
	}

	res := Result{}
	ip, port, err := mappedAddr(msg)
	if err == nil {
		res.Reflexive = netip.AddrPortFrom(ip, port).String()
		res.Transport = transportOf(ip)
	} else {
		res.Err = err.Error()
	}
	select {
	case ch <- res:
	default:
	}
	return true
}

// Abandon releases every waiter, used on shutdown so queries fail fast instead
// of each running to its own deadline.
func (c *Client) Abandon() {
	c.mu.Lock()
	chs := make([]chan Result, 0, len(c.pending))
	for id, ch := range c.pending {
		chs = append(chs, ch)
		delete(c.pending, id)
	}
	c.mu.Unlock()
	for _, ch := range chs {
		close(ch)
	}
}

// Query asks one server what address it sees, waiting on the dispatcher.
func (c *Client) Query(ctx context.Context, server string, timeout time.Duration) Result {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	res := Result{Server: server}
	req, tid, target, family, err := c.prepare(server)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	res.Transport = family
	res.LocalAddr = c.conn.LocalAddr().String()

	ch := make(chan Result, 1)
	c.mu.Lock()
	if _, dup := c.pending[tid]; dup {
		c.mu.Unlock()
		res.Err = "stunx: transaction id collision"
		return res
	}
	c.pending[tid] = ch
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		delete(c.pending, tid)
		c.mu.Unlock()
	}()

	// The write deadline bounds a socket that has filled its send buffer, not
	// the response wait; the response is bounded by the timer below.
	if err := c.conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		res.Err = fmt.Sprintf("stunx: set write deadline: %v", err)
		return res
	}
	start := time.Now()
	if _, err := c.conn.WriteTo(req, target); err != nil {
		res.Err = fmt.Sprintf("stunx: write to %s: %v", server, err)
		return res
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		res.Err = "stunx: cancelled: " + ctx.Err().Error()
		return res
	case <-timer.C:
		res.Err = fmt.Sprintf("stunx: timeout waiting for %s", server)
		return res
	case r, ok := <-ch:
		if !ok {
			res.Err = "stunx: client shut down"
			return res
		}
		if r.Err != "" {
			return r
		}
		r.Server = server
		r.Transport = family
		r.LocalAddr = res.LocalAddr
		r.RTTMS = time.Since(start).Milliseconds()
		return r
	}
}

func (c *Client) prepare(server string) (req []byte, id tid, target *net.UDPAddr, family string, err error) {
	ap, family, err := resolve(server)
	if err != nil {
		return nil, id, nil, "", err
	}
	msg := new(stun.Message)
	id = stun.NewTransactionID()
	msg.TransactionID = id
	msg.Type = stun.BindingRequest
	msg.Encode()
	req = append([]byte(nil), msg.Raw...)
	target = &net.UDPAddr{IP: ap.Addr().AsSlice(), Port: int(ap.Port()), Zone: ap.Addr().Zone()}
	return req, id, target, family, nil
}

// Classify probes several servers and derives the mapping verdict.
//
// Two servers are the minimum for measuring endpoint dependence; three are
// probed because consumer routers sometimes answer different servers from
// different pools, which two would misreport as symmetric NAT. Queries run in
// sequence: they share one socket, and one dispatcher read loop cannot be
// multiplexed across concurrent callers without reordering surprises.
func (c *Client) Classify(ctx context.Context, servers []string, timeout time.Duration) *Report {
	rep := &Report{ProbedAt: time.Now(), Mapping: "unknown", NATType: "unknown", Consistent: true}
	if len(servers) == 0 {
		rep.Mapping = "unmeasured"
		rep.NATType = "no_stun_servers_configured"
		return rep
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	portCounts := map[string]int{}
	addrCounts := map[string]int{}
	good := 0
	var firstV4, firstV6 netip.AddrPort
	for _, s := range servers {
		if ctx.Err() != nil {
			break
		}
		r := c.Query(ctx, s, timeout)
		rep.Results = append(rep.Results, r)
		if !r.OK() {
			continue
		}
		good++
		ap := r.AddrPort()
		if r.Transport == "udp6" {
			// A v6 reflexive address means no address translation on that
			// family, which is the strongest direct-path signal available.
			if !firstV6.IsValid() {
				firstV6 = ap
			}
			continue
		}
		if !firstV4.IsValid() {
			firstV4 = ap
		}
		portCounts[r.Reflexive]++
		addrCounts[ap.Addr().String()]++
	}
	if firstV4.IsValid() {
		rep.PublicIPv4 = firstV4.Addr().String()
	}
	if firstV6.IsValid() {
		rep.PublicIPv6 = firstV6.Addr().String()
	}

	// Distinguishing mapping behaviour needs two servers to compare against:
	// a single answer is consistent with endpoint-independent and with
	// endpoint-dependent mapping alike, so it is reported as unmeasured rather
	// than guessed, because the punch planner is the consumer that would have
	// to act on a wrong label.
	switch {
	case good == 0:
		rep.Mapping = "unmeasured"
		rep.NATType = "stun_unreachable"
	case good == 1 && !firstV6.IsValid():
		rep.Mapping = "unmeasured"
		rep.NATType = "insufficient_probes"
	case len(portCounts) == 0:
		rep.Mapping = "not_applicable"
		rep.NATType = "ipv6_direct"
	case len(portCounts) == 1:
		rep.Mapping = "endpoint_independent"
		// Inbound filtering is not observable from STUN, so the label stops
		// at "cone" rather than guessing full_cone versus restricted.
		rep.NATType = "cone"
	case len(addrCounts) == 1:
		// Same address, different ports per peer: the definition of an
		// endpoint-dependent mapping.
		rep.Mapping = "endpoint_dependent"
		rep.NATType = "symmetric"
		rep.Consistent = false
	default:
		// Several distinct public addresses means multiple uplinks or a
		// load-balancing edge, which behaves like symmetric NAT for punching.
		rep.Mapping = "endpoint_dependent"
		rep.NATType = "symmetric_or_multi_uplink"
		rep.Consistent = false
	}
	return rep
}

func transportOf(a netip.Addr) string {
	if a.Is6() {
		return "udp6"
	}
	return "udp4"
}

// resolve turns "host:port" into a UDP endpoint, defaulting to port 3478.
//
// The family comes from the resolved address rather than a dial hint so a
// v6-only server is not quietly reached over a v4 route, which would make the
// "we have IPv6" conclusion in Classify a lie.
func resolve(server string) (netip.AddrPort, string, error) {
	server = strings.TrimSpace(server)
	if server == "" {
		return netip.AddrPort{}, "", errors.New("stunx: empty server")
	}
	host, port := server, "3478"
	if h, p, err := net.SplitHostPort(server); err == nil {
		host, port = h, p
	}
	// Strip brackets from a literal v6 host; SplitHostPort leaves them in.
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")

	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 {
		return netip.AddrPort{}, "", fmt.Errorf("stunx: bad port in %q", server)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		family := "udp4"
		if a.Is6() {
			family = "udp6"
		}
		return netip.AddrPortFrom(a.Unmap(), uint16(p)), family, nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip", host)
	if err != nil {
		return netip.AddrPort{}, "", fmt.Errorf("stunx: resolve %s: %w", host, err)
	}
	// Prefer v6 when offered: it is the address family that can skip NAT.
	for _, a := range addrs {
		if a.Is6() && !a.Is4In6() {
			return netip.AddrPortFrom(a, uint16(p)), "udp6", nil
		}
	}
	for _, a := range addrs {
		return netip.AddrPortFrom(a.Unmap(), uint16(p)), "udp4", nil
	}
	return netip.AddrPort{}, "", fmt.Errorf("stunx: no address for %s", host)
}

// mappedAddr extracts the reflexive address, preferring XOR-MAPPED-ADDRESS as
// RFC 8489 requires and falling back to the legacy plain attribute.
func mappedAddr(msg *stun.Message) (netip.Addr, uint16, error) {
	var xor stun.XORMappedAddress
	if err := xor.GetFrom(msg); err == nil {
		a, ok := netip.AddrFromSlice(xor.IP)
		if !ok {
			return netip.Addr{}, 0, errors.New("stunx: malformed XOR-MAPPED-ADDRESS")
		}
		return a.WithZone(""), uint16(xor.Port), nil
	}
	var plain stun.MappedAddress
	if err := plain.GetFrom(msg); err == nil {
		a, ok := netip.AddrFromSlice(plain.IP)
		if !ok {
			return netip.Addr{}, 0, errors.New("stunx: malformed MAPPED-ADDRESS")
		}
		return a.WithZone(""), uint16(plain.Port), nil
	}
	return netip.Addr{}, 0, errors.New("stunx: response carried no mapped address")
}
