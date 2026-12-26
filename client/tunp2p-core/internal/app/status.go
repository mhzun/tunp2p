package app

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"sort"
	"strings"
	"time"

	"tunp2p/core/internal/httpapi"
	"tunp2p/core/internal/netcore"
	"tunp2p/core/internal/quality"
	"tunp2p/core/internal/signaling"
	"tunp2p/core/internal/sysinfo"
	"tunp2p/core/internal/tun"
)

// Status answers GET /api/status, the object the tray colour, the connection page
// and the traffic graph are all built from.
func (e *Engine) Status() (httpapi.StatusView, error) {
	e.cfgMu.Lock()
	subnet := e.cfg.Subnet
	server := e.cfg.Server
	nickname := e.cfg.Nickname
	e.cfgMu.Unlock()

	e.mu.RLock()
	link := e.link
	state := e.state
	detail := e.stateErr
	selfID := e.selfID
	sigHost := e.sigHost
	e.mu.RUnlock()

	view := httpapi.StatusView{
		State:           state,
		Subnet:          subnet,
		SuggestedSubnet: suggestedSubnet(subnet),
		Nickname:        firstNonEmpty(nickname, e.nickname()),
		MemberID:        selfID,
		Server:          firstNonEmpty(sigHost, server),
		CoreVersion:     e.version,
		Link:            "direct",
	}
	if link != nil {
		view.RoomID = link.room.ID
		view.InviteCode = link.room.Code
		view.Subnet = link.subnet.String()
		view.TunIP = link.virtualIP.String()
		view.UptimeSec = int64(time.Since(link.joinedAt).Seconds())
		view.Role = e.roleOf(selfID)
		// A live tunnel reports its own state: the tray has to turn green as the
		// peers arrive, and the last call that set "punching" cannot know that.
		switch {
		case detail != "":
			view.State = httpapi.StateError
		default:
			view.State = e.roomState()
		}
	}
	if link != nil && link.ep != nil {
		st := link.ep.Stats()
		view.PeersTotal = st.Online
		view.DirectPeers = e.directPeers()
		if st.Online == 0 {
			view.Link = "direct"
		} else if view.DirectPeers == 0 {
			view.Link = "relay"
		}
	}
	down, up := e.rates.Rates()
	view.DownBps = down
	view.UpBps = up
	if view.State == httpapi.StateDisconnected {
		view.Role = ""
		view.DownBps, view.UpBps = 0, 0
	}
	// The peers total is the room's population, not just the reachable ones: the
	// interface shows "3/5" style counts built from it.
	if link != nil {
		e.mu.RLock()
		view.PeersTotal = maxInt(len(e.roster)-1, view.PeersTotal)
		e.mu.RUnlock()
	}
	return view, nil
}

// mustStatus is Status for a call site that cannot return an error, such as an
// event publication.
func (e *Engine) mustStatus() httpapi.StatusView {
	view, err := e.Status()
	if err != nil {
		return httpapi.StatusView{State: httpapi.StateError, CoreVersion: e.version}
	}
	return view
}

// Info answers GET /api/info: this machine's network picture.
func (e *Engine) Info() (httpapi.InfoView, error) {
	e.cfgMu.Lock()
	adapter := e.cfg.Adapter
	mtu := e.cfg.Net.MTU
	e.cfgMu.Unlock()

	view := httpapi.InfoView{
		Hostname: hostname(),
		OS:       osDescription(),
		MTU:      mtu,
		Adapter:  adapter,
		Driver:   "wintun",
	}
	if addrs, err := sysinfo.UnicastAddresses(adapter); err == nil {
		for _, a := range addrs {
			if a.Is4() && view.LocalIP == "" {
				view.LocalIP = a.String()
			}
			if a.Is6() && !a.Is4In6() && view.IPv6 == "" {
				view.IPv6 = a.String()
			}
		}
	}
	if v6, ok := sysinfo.HasGlobalIPv6(adapter); ok {
		view.IPv6 = v6.String()
	}

	e.mu.RLock()
	link := e.link
	e.mu.RUnlock()
	if link != nil {
		view.TunIP = link.virtualIP.String()
		if link.stun != nil {
			view.PublicIP = firstNonEmpty(link.stun.PublicIPv4, link.stun.PublicIPv6)
			view.NATType = natLabel(link.stun.NATType)
		}
		if link.dev != nil {
			view.Driver = link.dev.Driver()
			view.Supported = !tun.IsUnavailable(errDriver(link))
			view.Sessions = countOnline(link)
		}
		if link.tunNote != "" {
			view.Supported = false
		}
	}
	if view.NATType == "" {
		view.NATType = "unknown"
	}
	return view, nil
}

// errDriver reports the environment's objection to the adapter, if there was one.
func errDriver(link *roomLink) error {
	if link == nil || link.dev == nil {
		return errors.New("虚拟网卡不可用")
	}
	if _, ok := link.dev.(*tun.Null); ok {
		return errors.New(link.tunNote)
	}
	return nil
}

func countOnline(link *roomLink) int {
	if link == nil || link.ep == nil {
		return 0
	}
	var n int
	for _, p := range link.ep.Peers() {
		if p.Online {
			n++
		}
	}
	return n
}

// Members answers GET /api/members.
//
// The roster is authoritative for identity and the data plane for liveness: the
// server knows who holds a seat, only the handshake knows whether the tunnel to
// them is up.
func (e *Engine) Members() ([]httpapi.MemberView, error) {
	e.mu.RLock()
	members := make([]signaling.Member, 0, len(e.roster))
	for _, m := range e.roster {
		members = append(members, m)
	}
	link := e.link
	selfID := e.selfID
	e.mu.RUnlock()

	snapshots := map[string]netcore.Snapshot{}
	if link != nil && link.ep != nil {
		for _, s := range link.ep.Peers() {
			snapshots[s.SessionID] = s
		}
	}
	e.observeQuality()
	qualities := map[string]quality.Peer{}
	for _, s := range snapshots {
		if q, ok := e.qual.Peer(s.ID); ok {
			qualities[s.ID] = q
		}
	}

	out := make([]httpapi.MemberView, 0, len(members))
	for _, m := range members {
		view := httpapi.MemberView{
			ID:         m.MemberID,
			Nickname:   m.Nickname,
			Hostname:   m.Hostname,
			DeviceName: m.DeviceName,
			TunIP:      m.TunIP,
			Role:       m.Role,
			Online:     m.Online,
			LastSeen:   m.LastSeen,
			Link:       "direct",
		}
		if len(m.LocalAddrs) > 0 {
			view.LocalIP = m.LocalAddrs[0]
		}
		view.PublicIP = firstNonEmpty(m.PublicV4, m.PublicV6, m.Observed)

		if snap, ok := snapshots[m.MemberID]; ok {
			view.Online = snap.Online
			view.RTTMS = snap.RTTMS
			view.LossPct = snap.LossPct
			view.TxBytes = snap.TxBytes
			view.RxBytes = snap.RxBytes
			view.PSKBound = snap.PSKBound
			view.Path = string(snap.Path)
			view.Link = string(snap.Link)
			if !snap.LastSeen.IsZero() {
				view.LastSeen = snap.LastSeen.Unix()
			}
			if view.Nickname == "" {
				view.Nickname = snap.Nickname
			}
			if q, ok := qualities[snap.ID]; ok {
				view.RTTMS = q.RTTMS
				view.LossPct = q.LossPct
			}
		}
		if m.MemberID == selfID {
			view.Online = true
			view.Link = "direct"
			view.RTTMS = 0
			view.Path = ""
		}
		if view.Link == "" {
			view.Link = "direct"
		}
		out = append(out, view)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TunIP != out[j].TunIP {
			return lessAddr(out[i].TunIP, out[j].TunIP)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// emitMembers publishes the member list, which is what the frontend's member
// panel refreshes on.
func (e *Engine) emitMembers() {
	members, err := e.Members()
	if err != nil {
		return
	}
	e.emit("members", map[string]any{"members": members})
}

// roleOf is our own role in the room, which is what decides whether the owner's
// buttons are shown at all.
func (e *Engine) roleOf(memberID string) string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if m, ok := e.roster[memberID]; ok {
		return m.Role
	}
	return ""
}

// observeQuality samples the live peers into the history window.
//
// It is rate limited because both /api/status and /api/members want a summary, and
// feeding the same second twice would double-count every RTT sample.
func (e *Engine) observeQuality() {
	link, ok := e.currentLink()
	if !ok || link.ep == nil {
		return
	}
	now := time.Now()
	e.qualMu.Lock()
	if now.Sub(e.lastObserve) < 900*time.Millisecond {
		e.qualMu.Unlock()
		return
	}
	e.lastObserve = now
	e.qualMu.Unlock()

	e.qual.Observe(link.ep.Peers())
}

// summary is the room-wide quality verdict the connection page shows.
func (e *Engine) summary() quality.Summary {
	e.observeQuality()
	return e.qual.Summary()
}

// natLabel maps stunx's vocabulary onto the four values the contract lists.
//
// STUN cannot measure filtering, so a cone answer is reported as full_cone: the
// label is a prediction, and only a completed peer connection proves it.
func natLabel(kind string) string {
	switch kind {
	case "full_cone", "cone":
		return "full_cone"
	case "restricted":
		return "restricted"
	case "port_restricted":
		return "port_restricted"
	case "symmetric":
		return "symmetric"
	case "ipv6_direct":
		return "ipv6_direct"
	case "":
		return ""
	default:
		return kind
	}
}

// rttText renders a round trip so that a sub-millisecond LAN sample does not read
// as zero.
func rttText(ms float64) string {
	switch {
	case ms <= 0:
		return ""
	case ms < 1:
		return fmt.Sprintf("RTT %dµs", int(ms*1000))
	default:
		return fmt.Sprintf("RTT %.0fms", ms)
	}
}

// suggestedSubnet is the value the create-room form pre-fills: the configured
// network, which is what a second room on this machine should also use.
func suggestedSubnet(subnet string) string {
	if _, err := netip.ParsePrefix(subnet); err != nil {
		return "10.0.0.0/24"
	}
	return subnet
}

func lessAddr(a, b string) bool {
	aa, err1 := netip.ParseAddr(a)
	bb, err2 := netip.ParseAddr(b)
	if err1 != nil || err2 != nil {
		return a < b
	}
	return aa.Compare(bb) < 0
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// osDescription names the build the user is on, because the diagnostics page and
// a bug report both need it.
func osDescription() string {
	if v := windowsProductName(); v != "" {
		return v
	}
	return runtime.GOOS
}

// firstLink is the helper the shares and mount paths use to ask for the tunnel
// without repeating the nil dance.
func (e *Engine) firstLink() (*roomLink, error) {
	link, ok := e.currentLink()
	if !ok || link.ep == nil {
		return nil, ErrNotInRoom
	}
	return link, nil
}

// peerAddress finds a member's virtual address, which is what an SMB target needs.
func (e *Engine) peerAddress(memberID string) (netip.Addr, signaling.Member, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	m, ok := e.roster[memberID]
	if !ok {
		return netip.Addr{}, m, false
	}
	addr, err := netip.ParseAddr(m.TunIP)
	if err != nil {
		return netip.Addr{}, m, false
	}
	return addr, m, true
}

// onlineMembersByPath keeps the share list stable: two members with the same alias
// are ordered by nickname so the interface does not reshuffle on every refresh.
func sortSharesByName(rows []httpapi.ShareView) {
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].OwnerName != rows[j].OwnerName {
			return rows[i].OwnerName < rows[j].OwnerName
		}
		return strings.ToLower(rows[i].Alias) < strings.ToLower(rows[j].Alias)
	})
}
