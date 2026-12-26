// Package netcore is the data plane: the UDP socket, the encrypted frames on
// it, the peers they belong to, and the virtual interface they feed.
//
// It deliberately knows nothing about signalling or the local HTTP API. It is
// handed a roster of peers whose keys and addresses came from somewhere else,
// and it reports what happened to them through events. That boundary is what
// lets the same code run against the reference signalling server and whatever
// the production server turns out to be.
package netcore

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"tunp2p/core/internal/cryptox"
	"tunp2p/core/internal/logging"
)

// TunWriter is the part of the virtual interface the data plane uses. Taking
// an interface rather than *tun.Device keeps this package free of the driver
// and lets a test attach a pipe instead.
type TunWriter interface {
	Write(packet []byte) error
}

// STUNDispatcher is the hook the STUN client registers so that probing shares
// the one socket. It is tried before our own framing because a Binding
// response carries no TunP2P magic byte.
type STUNDispatcher interface {
	HandlePacket(from net.Addr, b []byte) bool
}

// Relay carries frames for a peer with no direct path. The implementation
// lives with the signalling client, which owns the connection that would
// carry it.
type Relay interface {
	// Send delivers a complete transport frame to a session id. It must not
	// block the caller: the data plane runs on the socket read loop.
	Send(toSessionID string, frame []byte) error
	Available() bool
}

// Config is everything the data plane needs that is not per-peer.
type Config struct {
	Static *cryptox.Keypair
	Local  SessionParams

	// Bind is the UDP socket address. Port 0 asks the OS; a fixed port is
	// what a peer behind a port-restricted NAT benefits from, so the config
	// file can pin one.
	Bind string

	Device TunWriter
	STUN   STUNDispatcher
	Relay  Relay

	Heartbeat  time.Duration
	DeadAfter  time.Duration
	BackoffMin time.Duration
	BackoffMax time.Duration
	MaxRetries int

	AllowIPv6Direct  bool
	AllowLAN         bool
	AllowServerRelay bool

	// ProbeWindow is how long one path is knocked on before the planner moves
	// to the next, in punch priority order.
	ProbeWindow time.Duration

	OnEvent func(Event)
}

func (c *Config) withDefaults() {
	if c.Heartbeat <= 0 {
		c.Heartbeat = 15 * time.Second
	}
	if c.DeadAfter <= 0 {
		c.DeadAfter = 90 * time.Second
	}
	// A dead-time shorter than two heartbeats would declare a peer gone before
	// its second heartbeat could be due on any link at all.
	if c.DeadAfter < 2*c.Heartbeat {
		c.DeadAfter = 2 * c.Heartbeat
	}
	if c.BackoffMin <= 0 {
		c.BackoffMin = time.Second
	}
	if c.BackoffMax <= 0 {
		c.BackoffMax = 30 * time.Second
	}
	if c.MaxRetries <= 0 {
		c.MaxRetries = 10
	}
	if c.ProbeWindow <= 0 {
		c.ProbeWindow = 5 * time.Second
	}
	if c.Bind == "" {
		c.Bind = "0.0.0.0:0"
	}
}

// EventKind names what happened.
type EventKind string

const (
	EventPeerOnline  EventKind = "peer_online"
	EventPeerOffline EventKind = "peer_offline"
	EventPathChange  EventKind = "path_changed"
	EventMessage     EventKind = "message"
	EventGiveUp      EventKind = "punch_gave_up"
)

// Event is one notification to the layer that owns the room.
//
// Delivery is best effort on a buffered channel: a stalled consumer must not
// stop the read loop, and a missed presence event is repaired by the status
// poll the shell performs anyway.
type Event struct {
	Kind EventKind
	Peer Snapshot
	Path Path
	Link Link

	// Message fields, for EventMessage.
	MsgKind byte
	From    string
	Text    string

	Err error
	At  time.Time
}

// ErrNotConnected says a peer has no session key yet — a normal transient
// while punching, not a failure to report to the user.
var ErrNotConnected = errors.New("netcore: peer is not connected")

// ErrUnknownPeer says no member holds that address or id.
var ErrUnknownPeer = errors.New("netcore: unknown peer")

// Endpoint is one UDP socket, its peers, and the timers that keep them alive.
type Endpoint struct {
	cfg  Config
	conn *net.UDPConn
	log  *logging.Logger

	mu      sync.RWMutex
	peers   map[cryptox.ShortID]*Peer
	byIP    map[netip.Addr]*Peer
	bySID   map[string]*Peer
	punches map[[cryptox.PunchTokenLen]byte]cryptox.ShortID
	seenBC  map[[broadcastIDLen]byte]time.Time
	seenOrd [][broadcastIDLen]byte

	// hsRate bounds how much handshake work one source can ask for.
	hsRate map[netip.Addr]int
	hsWin  time.Time

	events   chan Event
	probeNow chan struct{}

	bindIn, bindOut atomic.Uint64
	pktsIn, pktsOut atomic.Uint64
	drops           atomic.Uint64
	replays         atomic.Uint64
	eventDrops      atomic.Uint64
	deadNoticed     atomic.Uint64

	startOnce sync.Once
	wg        sync.WaitGroup

	closeOnce sync.Once
	closed    atomic.Bool
	closeCh   chan struct{}
}

// New binds the data-plane socket.
//
// One socket serves the whole room on purpose: a NAT creates a mapping per
// source socket, so every peer must see the same reflexive address, and a STUN
// probe has to come from that same socket to report it truthfully.
func New(cfg Config) (*Endpoint, error) {
	cfg.withDefaults()
	if cfg.Static == nil {
		return nil, errors.New("netcore: no local keypair")
	}
	if cfg.OnEvent == nil {
		cfg.OnEvent = func(Event) {}
	}
	addr, err := net.ResolveUDPAddr("udp", cfg.Bind)
	if err != nil {
		return nil, fmt.Errorf("netcore: resolve bind %s: %w", cfg.Bind, err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("netcore: bind %s: %w", cfg.Bind, err)
	}
	e := &Endpoint{
		cfg:      cfg,
		conn:     conn,
		log:      logging.With("comp", "netcore"),
		peers:    map[cryptox.ShortID]*Peer{},
		byIP:     map[netip.Addr]*Peer{},
		bySID:    map[string]*Peer{},
		punches:  map[[cryptox.PunchTokenLen]byte]cryptox.ShortID{},
		seenBC:   map[[broadcastIDLen]byte]time.Time{},
		hsRate:   map[netip.Addr]int{},
		hsWin:    time.Now(),
		events:   make(chan Event, 256),
		probeNow: make(chan struct{}, 1),
		closeCh:  make(chan struct{}),
	}
	return e, nil
}

// LocalAddr is the socket's bound address.
func (e *Endpoint) LocalAddr() net.Addr { return e.conn.LocalAddr() }

// PacketConn exposes the socket so STUN probing shares it.
func (e *Endpoint) PacketConn() *net.UDPConn { return e.conn }

// Events is the notification stream.
func (e *Endpoint) Events() <-chan Event { return e.events }

// Start launches the read loop and the timers. It returns immediately; the
// goroutines run until ctx is cancelled or Close is called.
func (e *Endpoint) Start(ctx context.Context) {
	e.startOnce.Do(func() {
		e.wg.Add(3)
		go func() { defer e.wg.Done(); e.readLoop(ctx) }()
		go func() { defer e.wg.Done(); e.heartbeatLoop(ctx) }()
		go func() { defer e.wg.Done(); e.connectLoop(ctx) }()
	})
}

// Close shuts the socket down after saying goodbye to every connected peer.
//
// Goodbye first: a peer that learns we vanished from a timeout rather than a
// goodbye frame shows the member as lost for up to the dead-after interval,
// which is the difference between a clean exit and a confusing one.
func (e *Endpoint) Close() error {
	var err error
	e.closeOnce.Do(func() {
		e.closed.Store(true)
		close(e.closeCh)
		for _, p := range e.peerList() {
			if p.isOnline() {
				_ = e.sendFrame(p, cryptox.KindGoodbye, 0, nil)
			}
		}
		err = e.conn.Close()
		e.wg.Wait()
	})
	return err
}

// ---------------------------------------------------------------------------
// roster

// SetRoster replaces the peer table with the members signalling reported.
//
// Replacing rather than merging is what makes membership converge: a member
// missed in an event stream is added here, and one that left while we were
// reconnecting is removed. Peers that survive the replacement keep their
// established session, so a signalling reconnect does not drop the tunnel.
func (e *Endpoint) SetRoster(infos []PeerInfo) error {
	e.mu.Lock()
	keep := map[cryptox.ShortID]bool{}
	var added []*Peer
	for _, info := range infos {
		if info.SessionID == e.cfg.Local.SessionID {
			// Our own entry in the member list. A peer record for ourselves
			// would let the data plane try to build a session with itself,
			// which cryptox refuses and which would look like a broken peer.
			continue
		}
		p, err := newPeer(info)
		if err != nil {
			e.mu.Unlock()
			return err
		}
		if old, ok := e.peers[p.ID]; ok {
			// Same identity: carry the live session over, refresh the roster
			// data, and re-derive candidates so a changed public endpoint is
			// tried without waiting for the dead-time.
			old.Info = info
			old.retarget(buildCandidates(info))
			keep[p.ID] = true
			continue
		}
		e.peers[p.ID] = p
		e.byIP[info.VirtualIP] = p
		e.bySID[info.SessionID] = p
		keep[p.ID] = true
		added = append(added, p)
	}
	var gone []*Peer
	for id, p := range e.peers {
		if !keep[id] {
			e.forgetLocked(p)
			gone = append(gone, p)
		}
	}
	e.mu.Unlock()

	for _, p := range added {
		e.log.Info("peer added", "peer", p.Info.SessionID, "ip", p.Info.VirtualIP.String())
	}
	for _, p := range gone {
		snap := p.snapshot()
		snap.Online = false
		e.log.Info("peer removed from roster", "peer", p.Info.SessionID)
		e.emit(Event{Kind: EventPeerOffline, Peer: snap, At: time.Now()})
	}
	if len(added) > 0 || len(gone) > 0 {
		e.kickPunch()
	}
	return nil
}

// AddPeer inserts or refreshes one member.
func (e *Endpoint) AddPeer(info PeerInfo) error {
	e.mu.RLock()
	existing := make([]PeerInfo, 0, len(e.peers)+1)
	for _, p := range e.peers {
		existing = append(existing, p.Info)
	}
	e.mu.RUnlock()
	return e.SetRoster(append(existing, info))
}

// RemovePeer drops one member and reports it offline.
func (e *Endpoint) RemovePeer(sessionID string) {
	e.mu.Lock()
	p := e.bySID[sessionID]
	if p != nil {
		e.forgetLocked(p)
	}
	e.mu.Unlock()
	if p == nil {
		return
	}
	snap := p.snapshot()
	snap.Online = false
	e.emit(Event{Kind: EventPeerOffline, Peer: snap, At: time.Now()})
}

// forgetLocked removes every index that could still route traffic to p.
// The caller holds e.mu.
func (e *Endpoint) forgetLocked(p *Peer) {
	delete(e.peers, p.ID)
	delete(e.byIP, p.Info.VirtualIP)
	delete(e.bySID, p.Info.SessionID)
	for tok, id := range e.punches {
		if id == p.ID {
			delete(e.punches, tok)
		}
	}
}

// Peers snapshots the roster for the API.
func (e *Endpoint) Peers() []Snapshot {
	l := e.peerList()
	out := make([]Snapshot, 0, len(l))
	for _, p := range l {
		out = append(out, p.snapshot())
	}
	return out
}

func (e *Endpoint) peerList() []*Peer {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]*Peer, 0, len(e.peers))
	for _, p := range e.peers {
		out = append(out, p)
	}
	return out
}

func (e *Endpoint) peerByID(id cryptox.ShortID) *Peer {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.peers[id]
}

func (e *Endpoint) peerByIP(a netip.Addr) *Peer {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.byIP[a]
}

func (e *Endpoint) peerBySessionID(sid string) *Peer {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.bySID[sid]
}

// ---------------------------------------------------------------------------
// receive path

// readLoop owns the only reader on the socket.
//
// Everything else — STUN replies, handshake traffic, IP packets, heartbeats —
// arrives here and is demultiplexed, because a second reader would silently
// steal packets from the first.
func (e *Endpoint) readLoop(ctx context.Context) {
	buf := make([]byte, 2048)
	consecutive := 0
	for {
		if e.stopped(ctx) {
			return
		}
		n, from, err := e.conn.ReadFromUDP(buf)
		if err != nil {
			if e.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			// A transient socket error must not end the loop. On Windows an
			// ICMP port-unreachable from an earlier send surfaces on the next
			// read, and tearing the tunnel down over that is far worse than
			// losing the packet it refers to.
			consecutive++
			if consecutive == 1 || consecutive%100 == 0 {
				e.log.Warn("udp read failed", "count", consecutive, "err", err)
			}
			time.Sleep(2 * time.Millisecond)
			continue
		}
		consecutive = 0
		e.bindIn.Add(uint64(n))
		e.pktsIn.Add(1)
		ap := addrPortOf(from)
		if !ap.IsValid() {
			continue
		}
		e.handlePacket(ap, buf[:n])
	}
}

func (e *Endpoint) stopped(ctx context.Context) bool {
	select {
	case <-e.closeCh:
		return true
	default:
	}
	return ctx.Err() != nil
}

func (e *Endpoint) handlePacket(from netip.AddrPort, b []byte) {
	if e.cfg.STUN != nil && e.cfg.STUN.HandlePacket(udpAddrOf(from), b) {
		return
	}
	h, err := cryptox.ParseHeader(b)
	if err != nil {
		// Not our traffic: another tunnel program, or a scanner that found the
		// port. Counting it keeps "what is eating my bandwidth" answerable.
		e.drops.Add(1)
		return
	}
	switch h.Kind {
	case cryptox.KindHandshake1:
		e.onHandshake1(from, b, h)
	case cryptox.KindHandshake2:
		e.onHandshake2(from, b, h)
	case cryptox.KindPunch:
		e.onPunch(from, b, h)
	default:
		e.onTransport(from, h, b)
	}
}

// onHandshake1 answers a peer that is starting a session with us.
//
// Only roster peers are answered. The id in the envelope is chosen by the
// sender, so a stranger has to guess a live member id before this code does
// any ECDH at all, and the rate limit below covers a member whose stack is
// retrying in a tight loop.
func (e *Endpoint) onHandshake1(from netip.AddrPort, pkt []byte, h cryptox.Header) {
	body, err := cryptox.HandshakeBody(pkt)
	if err != nil {
		e.drops.Add(1)
		return
	}
	p := e.peerByID(h.Sender)
	if p == nil {
		e.drops.Add(1)
		return
	}
	// A handshake that arrived through the relay has no source address to
	// judge: it came over the signalling connection, which is already
	// authenticated, and keying every relayed member by the same zero address
	// would throttle the room as a whole instead of one noisy source.
	if from.IsValid() && !e.allowHandshakeWork(from.Addr()) {
		e.log.Warn("handshake rate limit hit", "peer", p.Info.SessionID, "from", from.String())
		return
	}
	// A message 1 we have already served gets the same message 2 back, without
	// touching the live session; see Peer.handshakeReply.
	if reply := p.handshakeReply(body); reply != nil {
		e.log.Debug("handshake1 repeated, answering from cache", "peer", p.Info.SessionID)
		envelope := cryptox.EncodeHandshake(cryptox.KindHandshake2, e.cfg.Static.ID, reply)
		if err := e.sendHandshake2(p, envelope, from); err != nil {
			e.log.Debug("handshake2 retransmit failed", "peer", p.Info.SessionID, "err", err)
		}
		return
	}
	e.log.Debug("handshake1 fresh, deriving keys", "peer", p.Info.SessionID)
	resp, err := cryptox.NewResponder(p.sessionParams(e.cfg.Local))
	if err != nil {
		e.log.Warn("responder setup failed", "peer", p.Info.SessionID, "err", err)
		return
	}
	reply, sess, err := resp.Handle(body)
	if err != nil {
		// A rejection here is the case worth logging loudly: it means the
		// roster lied about this member's key or virtual address, or the room
		// password differs between the two machines.
		e.log.Warn("handshake1 rejected", "peer", p.Info.SessionID, "from", from.String(), "err", err)
		return
	}
	p.rememberHandshakeReply(body, reply)
	envelope := cryptox.EncodeHandshake(cryptox.KindHandshake2, e.cfg.Static.ID, reply)
	if err := e.sendHandshake2(p, envelope, from); err != nil {
		e.log.Warn("handshake2 send failed", "peer", p.Info.SessionID, "err", err)
		return
	}
	e.establish(p, sess, from)
}

// sendHandshake2 answers a message 1 over whichever transport carried it.
//
// An invalid source address means the envelope arrived through the relay, so
// the reply has to leave the same way: a peer with no reachable address would
// otherwise get its handshake answered into nowhere.
func (e *Endpoint) sendHandshake2(p *Peer, envelope []byte, from netip.AddrPort) error {
	if !from.IsValid() {
		return e.sendViaRelay(p, envelope)
	}
	return e.writeTo(envelope, from)
}

// onHandshake2 completes a session we started.
func (e *Endpoint) onHandshake2(from netip.AddrPort, pkt []byte, h cryptox.Header) {
	body, err := cryptox.HandshakeBody(pkt)
	if err != nil {
		e.drops.Add(1)
		return
	}
	p := e.peerByID(h.Sender)
	if p == nil {
		e.drops.Add(1)
		return
	}
	sess, err := p.finishHandshake(body)
	if err != nil {
		e.log.Warn("handshake2 rejected", "peer", p.Info.SessionID, "err", err)
		e.kickPunch()
		return
	}
	if sess == nil {
		// We were not waiting: a duplicate that arrived after we established,
		// or an answer to a message 1 we gave up on. Both are harmless.
		return
	}
	e.establish(p, sess, from)
}

// establish installs a session key and announces the peer as online.
func (e *Endpoint) establish(p *Peer, sess *cryptox.Session, from netip.AddrPort) {
	cipher, err := cryptox.NewCipher(sess, e.cfg.Static.ID)
	if err != nil {
		e.log.Error("cipher setup failed", "peer", p.Info.SessionID, "err", err)
		return
	}
	wasOnline := p.isOnline()
	path := p.adoptPath(from)
	p.setCipher(cipher, path)

	snap := p.snapshot()
	e.log.Info("peer session established", "peer", p.Info.SessionID, "path", string(path),
		"psk_bound", sess.BoundPSK, "endpoint", snap.Endpoint)
	if !wasOnline {
		e.emit(Event{Kind: EventPeerOnline, Peer: snap, Path: path, Link: snap.Link, At: time.Now()})
		return
	}
	e.emit(Event{Kind: EventPathChange, Peer: snap, Path: path, Link: snap.Link, At: time.Now()})
}

// onPunch records that a probe was answered, which is the only positive
// evidence a NAT opened while no key exists yet.
func (e *Endpoint) onPunch(from netip.AddrPort, pkt []byte, h cryptox.Header) {
	if len(pkt) < cryptox.HandshakeHeaderLen+cryptox.PunchTokenLen {
		e.drops.Add(1)
		return
	}
	var tok [cryptox.PunchTokenLen]byte
	copy(tok[:], pkt[cryptox.HandshakeHeaderLen:])

	e.mu.Lock()
	id, known := e.punches[tok]
	if known {
		delete(e.punches, tok)
	}
	e.mu.Unlock()

	p := e.peerByID(h.Sender)
	if p == nil {
		p = e.peerByID(id)
	}
	if p == nil {
		e.drops.Add(1)
		return
	}
	p.markAlive(from)
	if path := p.upgradeTransport(from); path != PathNone {
		link, _ := p.linkAndPath()
		e.log.Info("relayed peer found a direct path", "peer", p.Info.SessionID,
			"path", string(path), "endpoint", from.String())
		e.emit(Event{Kind: EventPathChange, Peer: p.snapshot(), Path: path, Link: link, At: time.Now()})
	}
	e.kickPunch()
}

// onTransport decrypts and dispatches an authenticated frame.
func (e *Endpoint) onTransport(from netip.AddrPort, h cryptox.Header, pkt []byte) {
	p := e.peerByID(h.Sender)
	if p == nil {
		e.drops.Add(1)
		return
	}
	cipher := p.currentCipher()
	if cipher == nil {
		// A frame from a peer we hold no key for cannot be verified at all, so
		// it is dropped before the replay filter ever sees it.
		e.drops.Add(1)
		return
	}
	frame, err := cipher.Open(pkt)
	if err != nil {
		if errors.Is(err, cryptox.ErrReplay) {
			e.replays.Add(1)
		} else {
			e.drops.Add(1)
			e.log.Debug("frame rejected", "peer", p.Info.SessionID, "err", err)
		}
		return
	}
	migrated := p.noteRx(from, len(pkt))
	if migrated {
		link, path := p.linkAndPath()
		snap := p.snapshot()
		e.log.Info("peer endpoint migrated", "peer", p.Info.SessionID, "new", from.String())
		e.emit(Event{Kind: EventPathChange, Peer: snap, Path: path, Link: link, At: time.Now()})
	}

	switch frame.Kind {
	case cryptox.KindData:
		e.deliverIP(frame.Body)
	case cryptox.KindHeartbeat:
		e.onHeartbeat(p, frame)
	case cryptox.KindBroadcast:
		e.onBroadcast(p, frame)
	case cryptox.KindRelay:
		e.onRelay(p, frame)
	case cryptox.KindGoodbye:
		e.log.Info("peer said goodbye", "peer", p.Info.SessionID)
		p.markGone()
		snap := p.snapshot()
		e.emit(Event{Kind: EventPeerOffline, Peer: snap, At: time.Now()})
	default:
		e.drops.Add(1)
	}
}

func (e *Endpoint) deliverIP(body []byte) {
	if e.cfg.Device == nil {
		e.drops.Add(1)
		return
	}
	// The frame's origin sits in the authenticated header, so the inner IP
	// source address cannot be forged without breaking the tag: the virtual
	// interface only ever sees the address the key belongs to.
	if err := e.cfg.Device.Write(body); err != nil {
		e.drops.Add(1)
	}
}

func (e *Endpoint) onHeartbeat(p *Peer, frame *cryptox.Frame) {
	hb, err := parseHeartbeat(frame.Body)
	if err != nil {
		e.log.Debug("bad heartbeat payload", "peer", p.Info.SessionID, "err", err)
		return
	}
	p.sampleLoss(hb.txCount)
	switch hb.kind {
	case hbRequest:
		tx, rx := p.heartbeatCounters()
		reply := heartbeat{kind: hbReply, txCount: tx, rxCount: rx, sentUS: hb.sentUS}
		if err := e.sendFrame(p, cryptox.KindHeartbeat, 0, reply.encode()); err != nil {
			e.log.Debug("heartbeat reply failed", "peer", p.Info.SessionID, "err", err)
		}
	case hbReply:
		rtt := time.Now().UnixMicro() - int64(hb.sentUS)
		p.sampleRTT(rtt)
	}
}

// onBroadcast delivers a flooded message and forwards it once, with the hop
// count decremented.
//
// Both halves are needed for a mesh: without forwarding, a member reachable
// only through another member never hears the room; with forwarding but no id
// dedupe, a three-member room turns one message into an endless loop.
func (e *Endpoint) onBroadcast(from *Peer, frame *cryptox.Frame) {
	b, err := parseBroadcast(frame.Body)
	if err != nil {
		e.drops.Add(1)
		return
	}
	if !e.rememberBroadcast(b.id) {
		return
	}
	e.deliverMessage(from, b)
	if b.ttl > 1 {
		e.flood(b, from.ID, frame.Flags&cryptox.FlagRelayed != 0)
	}
}

func (e *Endpoint) deliverMessage(from *Peer, b broadcast) {
	kind, text, err := decodeMessage(b.payload)
	if err != nil {
		e.drops.Add(1)
		return
	}
	// The sender is whoever authenticated the frame, taken from the roster
	// rather than from anything inside the payload, so a member cannot claim to
	// be somebody else in a chat line.
	e.emit(Event{
		Kind:    EventMessage,
		Peer:    from.snapshot(),
		MsgKind: kind,
		From:    from.Info.Nickname,
		Text:    text,
		At:      time.Now(),
	})
}

// onRelay unwraps a frame another member carried, or carries it one hop
// further.
//
// A relayed frame may not contain another relay, and only data frames are
// accepted inside: without those rules a single hostile member could loop a
// frame between two relays and multiply it on every pass. A frame that is not
// addressed to us is forwarded once and then marked, which bounds a member
// relay at one hop — enough to reach a member behind a broken route, not
// enough to build a path nobody audited.
func (e *Endpoint) onRelay(hop *Peer, frame *cryptox.Frame) {
	target, inner, err := decodeRelayTarget(frame.Body)
	if err != nil {
		e.drops.Add(1)
		return
	}
	if target != e.cfg.Static.ID {
		e.forwardRelay(hop, frame, target, inner)
		return
	}
	eh, err := cryptox.ParseHeader(inner)
	if err != nil || eh.Kind != cryptox.KindData {
		e.drops.Add(1)
		return
	}
	origin := e.peerByID(eh.Sender)
	if origin == nil || origin.ID == hop.ID {
		// A member carrying its own traffic through a relay hop would credit
		// the same frame twice on the loss counter, which reads as a stall.
		e.drops.Add(1)
		return
	}
	cipher := origin.currentCipher()
	if cipher == nil {
		e.drops.Add(1)
		return
	}
	opened, err := cipher.Open(inner)
	if err != nil {
		if errors.Is(err, cryptox.ErrReplay) {
			e.replays.Add(1)
		}
		e.drops.Add(1)
		return
	}
	origin.countInnerFrame(len(inner))
	e.deliverIP(opened.Body)
}

// forwardRelay passes a carrier toward its real recipient.
func (e *Endpoint) forwardRelay(hop *Peer, frame *cryptox.Frame, target cryptox.ShortID, inner []byte) {
	if frame.Flags&cryptox.FlagRelayed != 0 {
		e.drops.Add(1)
		return
	}
	dst := e.peerByID(target)
	if dst == nil || !dst.isOnline() {
		e.drops.Add(1)
		return
	}
	eh, err := cryptox.ParseHeader(inner)
	if err != nil || eh.Kind != cryptox.KindData {
		e.drops.Add(1)
		return
	}
	if err := e.sendFrame(dst, cryptox.KindRelay, cryptox.FlagRelayed, frame.Body); err != nil {
		e.log.Debug("member relay forward failed", "peer", dst.Info.SessionID, "via", hop.Info.SessionID, "err", err)
		return
	}
	e.log.Debug("relayed a member frame one hop", "target", dst.Info.SessionID, "via", hop.Info.SessionID)
}

// HandleRelayed feeds a frame that arrived through the signalling connection.
//
// The server carries it untouched, so it goes through the same demux as UDP
// traffic with one difference: there is no source address, which is what marks
// the session it builds as relayed. The member id the server attributes the
// frame to is checked against the sender id inside the frame, so a relay
// cannot put words in a member's mouth by relabelling what it carried.
func (e *Endpoint) HandleRelayed(fromSessionID string, pkt []byte) {
	if e.closed.Load() {
		return
	}
	h, err := cryptox.ParseHeader(pkt)
	if err != nil {
		e.drops.Add(1)
		return
	}
	p := e.peerByID(h.Sender)
	if p == nil || p.Info.SessionID != fromSessionID {
		e.drops.Add(1)
		return
	}
	var noAddr netip.AddrPort
	switch h.Kind {
	case cryptox.KindHandshake1:
		e.onHandshake1(noAddr, pkt, h)
	case cryptox.KindHandshake2:
		e.onHandshake2(noAddr, pkt, h)
	case cryptox.KindPunch:
		// Meaningless: the relay already has our address, and honouring a
		// punch here would let it mark an endpoint it never proved reachable.
		e.drops.Add(1)
	default:
		e.onTransport(noAddr, h, pkt)
	}
}

// ---------------------------------------------------------------------------
// send path

// SendIP hands an outbound IP packet from the virtual interface to its owner.
//
// A packet for a peer that is still punching is dropped rather than queued:
// the guest stack retransmits, and a queue would turn a stall into unbounded
// memory plus a burst of stale packets when the path finally opens.
func (e *Endpoint) SendIP(pkt []byte) error {
	dst, err := dstAddr(pkt)
	if err != nil {
		return err
	}
	p := e.peerByIP(dst)
	if p == nil {
		return ErrUnknownPeer
	}
	if !p.isOnline() {
		e.kickPunch()
		return ErrNotConnected
	}
	return e.sendFrame(p, cryptox.KindData, 0, pkt)
}

func (e *Endpoint) sendFrame(p *Peer, kind cryptox.Kind, flags byte, body []byte) error {
	cipher := p.currentCipher()
	if cipher == nil {
		return ErrNotConnected
	}
	pkt, err := cipher.Seal(kind, flags, body)
	if err != nil {
		return fmt.Errorf("netcore: seal: %w", err)
	}
	p.noteTx(len(pkt))
	return e.sendTo(p, pkt)
}

// sendTo delivers an already-built frame over whichever transport the peer
// settled on.
func (e *Endpoint) sendTo(p *Peer, frame []byte) error {
	if p.usesRelay() {
		return e.sendViaRelay(p, frame)
	}
	addr, _, ok := p.target()
	if !ok {
		return ErrNotConnected
	}
	return e.writeTo(frame, addr)
}

func (e *Endpoint) sendViaRelay(p *Peer, frame []byte) error {
	if e.cfg.Relay == nil || !e.cfg.Relay.Available() {
		return ErrNotConnected
	}
	// The relay carries the frame untouched. It is already sealed under a key
	// the server does not hold, so the operator sees ciphertext and a
	// destination id, and nothing else.
	if err := e.cfg.Relay.Send(p.Info.SessionID, frame); err != nil {
		return fmt.Errorf("netcore: relay send: %w", err)
	}
	e.bindOut.Add(uint64(len(frame)))
	e.pktsOut.Add(1)
	return nil
}

// writeTo is the only place that touches the socket for sending.
func (e *Endpoint) writeTo(frame []byte, to netip.AddrPort) error {
	if e.closed.Load() {
		return net.ErrClosed
	}
	n, err := e.conn.WriteTo(frame, udpAddrOf(to))
	if err != nil {
		return fmt.Errorf("netcore: write to %s: %w", to, err)
	}
	e.bindOut.Add(uint64(n))
	e.pktsOut.Add(1)
	return nil
}

// sendPunch probes one candidate address.
//
// The probe is unencrypted because no key exists yet, which is why it carries
// only our id and a token we issued: it cannot be a command, and a stranger
// that forges it gains nothing beyond learning that we are alive.
func (e *Endpoint) sendPunch(p *Peer, cand netip.AddrPort) error {
	var tok [cryptox.PunchTokenLen]byte
	if _, err := rand.Read(tok[:]); err != nil {
		return fmt.Errorf("netcore: punch token: %w", err)
	}
	e.mu.Lock()
	e.punches[tok] = p.ID
	e.mu.Unlock()
	p.noteProbe(cand)
	return e.writeTo(cryptox.EncodePunch(e.cfg.Static.ID, tok), cand)
}

// sendHandshake1 starts or restarts a session toward one peer.
//
// The message 1 bytes are built once and repeated to every target, because a
// retry has to look like the original to the peer and because probing a whole
// path rank is what opens a hole. Calling it with no target means the frame
// must travel through the relay, which is how a peer with no reachable UDP
// address at all still gets a key.
func (e *Endpoint) sendHandshake1(p *Peer, to ...netip.AddrPort) error {
	body, err := p.handshakeBody(e.cfg.Local)
	if err != nil {
		return err
	}
	envelope := cryptox.EncodeHandshake(cryptox.KindHandshake1, e.cfg.Static.ID, body)
	if len(to) == 0 {
		return e.sendViaRelay(p, envelope)
	}
	var lastErr error
	for _, ap := range to {
		if !ap.IsValid() {
			lastErr = e.sendViaRelay(p, envelope)
			continue
		}
		if err := e.writeTo(envelope, ap); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

// BroadcastMessage floods a chat line or a room notice to every member.
//
// Each recipient gets its own sealed copy: the keys are per-pair, so there is
// no single ciphertext to reuse, and that is also what stops one member from
// reading traffic addressed to another.
func (e *Endpoint) BroadcastMessage(kind byte, text string) error {
	payload, err := encodeMessage(kind, text)
	if err != nil {
		return err
	}
	b := newBroadcast(payload)
	e.rememberBroadcast(b.id)
	body := b.encode()

	var sent int
	var lastErr error
	for _, p := range e.peerList() {
		if !p.isOnline() {
			continue
		}
		if err := e.sendFrame(p, cryptox.KindBroadcast, 0, body); err != nil {
			lastErr = err
			continue
		}
		sent++
	}
	e.deliverLocal(kind, text)
	if sent == 0 && lastErr != nil {
		return lastErr
	}
	if sent == 0 {
		return ErrNotConnected
	}
	return nil
}

func (e *Endpoint) deliverLocal(kind byte, text string) {
	e.emit(Event{
		Kind:    EventMessage,
		MsgKind: kind,
		From:    e.cfg.Local.Nickname,
		Text:    text,
		At:      time.Now(),
	})
}

// flood forwards a broadcast we received to everyone except its origin.
func (e *Endpoint) flood(b broadcast, except cryptox.ShortID, alreadyRelayed bool) {
	hop := b
	hop.ttl--
	if hop.ttl == 0 {
		return
	}
	payload := hop.encode()
	var flags byte
	if alreadyRelayed {
		// Marking a frame that was already relayed once keeps the "no relay of
		// a relay" rule working across a flood, so a hostile member cannot keep
		// a loop alive by re-relaying it.
		flags |= cryptox.FlagRelayed
	}
	for _, p := range e.peerList() {
		if p.ID == except || !p.isOnline() {
			continue
		}
		if err := e.sendFrame(p, cryptox.KindBroadcast, flags, payload); err != nil {
			e.log.Debug("broadcast flood failed", "peer", p.Info.SessionID, "err", err)
		}
	}
}

// rememberBroadcast reports whether this id is new, keeping a bounded history
// so a flooded message is delivered once per machine.
func (e *Endpoint) rememberBroadcast(id [broadcastIDLen]byte) bool {
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, dup := e.seenBC[id]; dup {
		return false
	}
	for len(e.seenOrd) >= maxSeenBroadcasts {
		oldest := e.seenOrd[0]
		e.seenOrd = e.seenOrd[1:]
		delete(e.seenBC, oldest)
	}
	e.seenBC[id] = now
	e.seenOrd = append(e.seenOrd, id)
	return true
}

// maxSeenBroadcasts bounds the dedupe window. At a chat message per second per
// member the history covers over an hour, and the memory is fixed.
const maxSeenBroadcasts = 4096

// allowHandshakeWork rate-limits the ECDH work one source can ask for.
func (e *Endpoint) allowHandshakeWork(a netip.Addr) bool {
	const limit = 60
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if now.Sub(e.hsWin) > time.Minute {
		e.hsRate = map[netip.Addr]int{}
		e.hsWin = now
	}
	e.hsRate[a]++
	return e.hsRate[a] <= limit
}

func (e *Endpoint) emit(ev Event) {
	select {
	case e.events <- ev:
	case <-e.closeCh:
	default:
		// A stalled consumer drops presence events but must never stall the
		// plane; the shell polls status, so the visible state converges anyway.
		e.eventDrops.Add(1)
	}
}

// kickPunch wakes the connect loop without waiting for its next tick, which is
// what makes a join feel instant instead of up to a second later.
func (e *Endpoint) kickPunch() {
	select {
	case e.probeNow <- struct{}{}:
	default:
	}
}

// Stats summarises socket-level counters for the traffic page.
func (e *Endpoint) Stats() Stats {
	l := e.peerList()
	online := 0
	for _, p := range l {
		if p.isOnline() {
			online++
		}
	}
	return Stats{
		BytesIn:    e.bindIn.Load(),
		BytesOut:   e.bindOut.Load(),
		PacketsIn:  e.pktsIn.Load(),
		PacketsOut: e.pktsOut.Load(),
		Dropped:    e.drops.Load(),
		Replays:    e.replays.Load(),
		EventDrops: e.eventDrops.Load(),
		Online:     online,
		Total:      len(l),
	}
}

// Stats is the data plane's counter snapshot.
type Stats struct {
	BytesIn    uint64 `json:"bytes_in"`
	BytesOut   uint64 `json:"bytes_out"`
	PacketsIn  uint64 `json:"packets_in"`
	PacketsOut uint64 `json:"packets_out"`
	Dropped    uint64 `json:"dropped"`
	Replays    uint64 `json:"replays"`
	EventDrops uint64 `json:"event_drops"`
	Online     int    `json:"online"`
	Total      int    `json:"total"`
}

// ---------------------------------------------------------------------------
// address helpers

// addrPortOf converts a socket address, keeping an IPv6 zone so a link-local
// peer stays reachable — dropping the zone is the classic way to make an IPv6
// LAN path look alive for one packet and then never again.
func addrPortOf(a *net.UDPAddr) netip.AddrPort {
	if a == nil {
		return netip.AddrPort{}
	}
	addr, ok := netip.AddrFromSlice(a.IP)
	if !ok {
		return netip.AddrPort{}
	}
	if a.Zone != "" {
		addr = addr.WithZone(a.Zone)
	}
	return netip.AddrPortFrom(addr, uint16(a.Port))
}

func udpAddrOf(ap netip.AddrPort) *net.UDPAddr {
	if !ap.IsValid() {
		return nil
	}
	return &net.UDPAddr{
		IP:   ap.Addr().AsSlice(),
		Port: int(ap.Port()),
		Zone: ap.Addr().Zone(),
	}
}

// dstAddr reads the destination out of an IPv4 or IPv6 header.
//
// Only the header is parsed, and a packet that is too short for its own
// version nibble is rejected rather than guessed at, because the tun device
// hands us whatever the stack emitted and a truncated fragment must not be
// routed on a partial read.
func dstAddr(pkt []byte) (netip.Addr, error) {
	if len(pkt) < 20 {
		return netip.Addr{}, errors.New("netcore: short IP packet")
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return netip.Addr{}, errors.New("netcore: truncated IPv4 header")
		}
		a, ok := netip.AddrFromSlice(pkt[16:20])
		if !ok {
			return netip.Addr{}, errors.New("netcore: bad IPv4 destination")
		}
		return a, nil
	case 6:
		if len(pkt) < 40 {
			return netip.Addr{}, errors.New("netcore: truncated IPv6 header")
		}
		a, ok := netip.AddrFromSlice(pkt[24:40])
		if !ok {
			return netip.Addr{}, errors.New("netcore: bad IPv6 destination")
		}
		return a, nil
	}
	return netip.Addr{}, fmt.Errorf("netcore: unsupported IP version %d", pkt[0]>>4)
}
