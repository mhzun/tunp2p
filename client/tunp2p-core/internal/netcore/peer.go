package netcore

import (
	"bytes"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"tunp2p/core/internal/cryptox"
)

// Path labels how a peer is reached. The order is the punch priority the
// product requires: IPv6 direct, then LAN, then a punched public route, then
// relay.
type Path string

const (
	PathNone    Path = ""
	PathIPv6    Path = "ipv6_direct"
	PathLAN     Path = "lan"
	PathPunched Path = "punched"
	PathRelay   Path = "relay"
)

func (p Path) rank() int {
	switch p {
	case PathIPv6:
		return 0
	case PathLAN:
		return 1
	case PathPunched:
		return 2
	case PathRelay:
		return 3
	}
	return 4
}

// Link is the coarse answer /api/status reports: a peer-to-peer route is
// "direct", anything that costs a hop is "relay".
type Link string

const (
	LinkDirect Link = "direct"
	LinkRelay  Link = "relay"
	LinkNone   Link = ""
)

// Candidate is one address a peer might answer on.
type Candidate struct {
	Addr netip.AddrPort
	Path Path

	// Alive is set by any frame arriving from this exact address. A punch
	// answer counts, an authenticated transport frame counts, and a guess does
	// not — that distinction is why the planner never opens a session on an
	// address it merely hopes is reachable.
	Alive bool
	// Probes counts how many times we knocked, for the diagnostics page.
	Probes int
	// RTTMS keeps the first sample measured over this candidate, so a fallback
	// path that is alive but slower than the one we chose stays visible.
	RTTMS int64
}

// PeerInfo is what signalling tells us about a member. Everything in it is
// untrusted input: the public key and virtual IP are what the handshake
// verifies against, and a wrong value must fail the handshake rather than
// silently build a session with an impostor — which is why the room password
// is folded into the transcript.
type PeerInfo struct {
	SessionID  string
	Nickname   string
	Hostname   string
	DeviceName string
	Role       string

	StaticPub []byte
	VirtualIP netip.Addr

	// LocalAdders are the addresses this member reported for itself on its own
	// networks, which is how a same-subnet peer is found without punching.
	LocalAdders []netip.Addr

	// PublicV4 and PublicV6 are the reflexive endpoints signalling observed.
	PublicV4 netip.AddrPort
	PublicV6 netip.AddrPort
}

// Peer is one room member as the data plane sees it.
//
// The mutex guards everything below it: the read loop, the tun writer, the
// connect timer and the HTTP API all touch a peer, and a snapshot taken while
// a handshake is completing must not show half of it.
type Peer struct {
	ID   cryptox.ShortID
	Info PeerInfo

	mu sync.Mutex

	candidates []Candidate
	active     int
	// rank is the path rank currently being probed; the planner walks it up
	// in priority order and resets when the roster changes.
	rank int

	link   Link
	path   Path
	cipher *cryptox.Cipher

	// init is non-nil while we are waiting for handshake message 2, with the
	// exact message 1 bytes to retransmit.
	init    *cryptox.Initiator
	hs1     []byte
	sentHS1 time.Time
	hsTries int

	// answered is the message 1 we replied to, and reply the message 2 we
	// built for it. A retransmit has to get the same answer back; see
	// handshakeReply.
	answered []byte
	reply    []byte

	lastRx      time.Time
	connectedAt time.Time

	txCount uint64
	rxCount uint64
	txBytes uint64
	rxBytes uint64

	rttEMA   float64
	rttUS    int64
	jitterUS int64
	lossPct  float64

	// peerTx and ourRxMark are the counters as of the last loss sample; the
	// difference between their deltas is the loss estimate.
	peerTx    uint64
	ourRxMark uint64

	// attempts counts failed connect rounds, which drives the 1s->30s backoff
	// and the max-tries cutoff.
	attempts int
	nextTry  time.Time

	// gaveUpNoticed stops the "no path" event from being emitted once per
	// retry after the retry budget is exhausted.
	gaveUpNoticed bool

	// probeDeadline is when the current path rank stops being knocked on and
	// the planner moves to the next one.
	probeDeadline time.Time
}

func newPeer(info PeerInfo) (*Peer, error) {
	if len(info.StaticPub) != cryptox.KeySize {
		return nil, fmt.Errorf("netcore: peer %s has a %d byte static key", info.SessionID, len(info.StaticPub))
	}
	if !info.VirtualIP.IsValid() {
		return nil, fmt.Errorf("netcore: peer %s has no virtual address", info.SessionID)
	}
	id, err := cryptox.IDFromPublic(info.StaticPub)
	if err != nil {
		return nil, fmt.Errorf("netcore: peer %s: %w", info.SessionID, err)
	}
	return &Peer{
		ID:         id,
		Info:       info,
		active:     -1,
		nextTry:    time.Now(),
		candidates: buildCandidates(info),
	}, nil
}

// buildCandidates orders every address signalling knows about by path rank.
//
// Addresses are de-duplicated only when they are literally the same endpoint:
// the same address reached directly and through a relay are different routes
// with different quality, and keeping both is what lets a fallback be measured
// rather than assumed.
func buildCandidates(info PeerInfo) []Candidate {
	var out []Candidate
	port := info.PublicV4.Port()
	if port == 0 {
		port = info.PublicV6.Port()
	}
	add := func(ap netip.AddrPort, p Path) {
		if !ap.IsValid() || ap.Port() == 0 {
			return
		}
		for _, c := range out {
			if c.Addr == ap {
				return
			}
		}
		out = append(out, Candidate{Addr: ap, Path: p})
	}
	if info.PublicV6.IsValid() {
		add(info.PublicV6, PathIPv6)
	}
	for _, a := range info.LocalAdders {
		if port == 0 {
			break
		}
		if a.Is4() {
			add(netip.AddrPortFrom(a, port), PathLAN)
		} else {
			add(netip.AddrPortFrom(a, port), PathIPv6)
		}
	}
	if info.PublicV4.IsValid() {
		add(info.PublicV4, PathPunched)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path.rank() < out[j].Path.rank() })
	return out
}

// retarget swaps in a new candidate list.
//
// Liveness of an address we already proved carries over, because a signalling
// refresh that reorders the list must not throw away a working session path.
func (p *Peer) retarget(cands []Candidate) {
	p.mu.Lock()
	defer p.mu.Unlock()
	oldAlive := map[netip.AddrPort]Candidate{}
	for _, c := range p.candidates {
		if c.Alive {
			oldAlive[c.Addr] = c
		}
	}
	for i := range cands {
		if prev, ok := oldAlive[cands[i].Addr]; ok {
			cands[i].Alive = true
			cands[i].Probes = prev.Probes
			cands[i].RTTMS = prev.RTTMS
			if prev.Path.rank() < cands[i].Path.rank() {
				cands[i].Path = prev.Path
			}
		}
	}
	p.candidates = cands
	p.active = -1
	for i, c := range cands {
		if c.Alive {
			p.active = i
			p.path = c.Path
			break
		}
	}
	if p.active < 0 {
		p.adoptRosterRoute(cands)
	}
	p.rank = 0
}

// adoptRosterRoute decides what a refreshed member list means for a session
// that is already running.
//
// Signalling is authoritative about where a member lives, so a live session
// aims at the best route the new list offers instead of being left with no
// destination at all — the first frame that comes back proves the address.
// With nothing to aim at, an existing relay route is kept, because losing it
// would turn a roster refresh into a dropped tunnel.
func (p *Peer) adoptRosterRoute(cands []Candidate) {
	best := -1
	if p.cipher != nil {
		for i, c := range cands {
			if best < 0 || c.Path.rank() < cands[best].Path.rank() {
				best = i
			}
		}
	}
	switch {
	case p.cipher == nil:
		p.path = PathNone
	case best >= 0:
		p.active = best
		p.path = cands[best].Path
		p.link = LinkDirect
	case p.path == PathRelay:
		// The relay route carries no address, so it survives an empty list.
		p.link = LinkRelay
	default:
		p.path = PathNone
	}
}

// hasTarget reports whether a live session still has somewhere to send.
func (p *Peer) hasTarget() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.path == PathRelay {
		return true
	}
	return p.active >= 0 && p.active < len(p.candidates)
}

// SessionParams is the local half of what every handshake needs.
type SessionParams struct {
	Static    *cryptox.Keypair
	RoomID    string
	RoomCode  string
	VirtualIP netip.Addr
	SessionID string
	Nickname  string
	PSK       []byte
}

// sessionParams builds the handshake parameters for this peer. Room values come
// from the local side; the peer's key and virtual IP come from signalling and
// are what the peer's authenticated hello is checked against.
func (p *Peer) sessionParams(local SessionParams) cryptox.SessionParams {
	return cryptox.SessionParams{
		OurStatic:      local.Static,
		TheirStatic:    p.Info.StaticPub,
		RoomID:         local.RoomID,
		RoomCode:       local.RoomCode,
		OurVirtualIP:   local.VirtualIP,
		TheirVirtualIP: p.Info.VirtualIP,
		OurSessionID:   local.SessionID,
		TheirSessionID: p.Info.SessionID,
		OurName:        local.Nickname,
		PSK:            local.PSK,
	}
}

// initiates reports whether we own handshake message 1 against this peer.
//
// Both sides derive the same answer from the same two public keys, so a
// simultaneous open picks one initiator instead of two peers politely waiting
// for each other forever.
func (p *Peer) initiates(ourPub []byte) bool {
	return cryptox.WeSendFirst(ourPub, p.Info.StaticPub)
}

// handshakeBody returns the message 1 to send now, or nil when one is still
// fresh enough to leave alone.
//
// A retry retransmits the identical bytes rather than starting a fresh
// handshake: a peer that already built a message 2 for our earlier message 1
// would otherwise be answering a message we no longer hold the state for, and
// both sides would then sit on different keys.
//
// The hold matters as much as the retransmit. The planner is woken by punches,
// roster writes and relay deliveries, so without a floor on the repeat rate a
// single connect round can emit several message 1s before the first reply is
// even due; the peer then answers each of them, the replies arrive out of step
// with our own state, and the tunnel ends up sealed with keys neither side
// still holds. Restarting a handshake is dropStuckHandshake's job.
func (p *Peer) handshakeBody(local SessionParams) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// A session already in place is not re-keyed by our own planner. The connect
	// loop reads isOnline() before it walks the peers, so a handshake that
	// completes while this call is in flight would otherwise start a second one
	// on top of it — and the peer, seeing a brand new message 1, would dutifully
	// derive a second set of keys that we then ignore, leaving each side sealed
	// with the other's discarded transcript.
	if p.cipher != nil {
		return nil, nil
	}
	if p.init != nil {
		if len(p.hs1) == 0 || time.Since(p.sentHS1) < hsRetryHold {
			return nil, nil
		}
		p.hsTries++
		p.sentHS1 = time.Now()
		return p.hs1, nil
	}
	init, err := cryptox.NewInitiator(p.sessionParams(local))
	if err != nil {
		return nil, fmt.Errorf("netcore: initiator: %w", err)
	}
	body, err := init.Start()
	if err != nil {
		return nil, fmt.Errorf("netcore: handshake start: %w", err)
	}
	p.init = init
	p.hs1 = body
	p.hsTries = 1
	p.sentHS1 = time.Now()
	return body, nil
}

const (
	hsMaxRetries = 3

	// hsRetryHold is the shortest gap between two sends of the same message 1.
	hsRetryHold = handshakeRetry / time.Duration(hsMaxRetries)
)

// handshakeReply returns the message 2 already built for these exact message 1
// bytes, if there is one.
//
// The initiator retransmits identical bytes on a retry, and a responder that
// answered twice would derive a second set of keys from a fresh ephemeral while
// the initiator keeps whichever answer arrived first. The two peers would then
// hold different tunnel keys and every frame would fail authentication, which is
// far worse than the lost reply this retransmission was meant to repair. So a
// repeat of a message 1 we have already served is answered from the cache, and
// only a genuinely new message 1 -- a restarted handshake, which always carries
// a new ephemeral key -- re-keys us.
func (p *Peer) handshakeReply(msg1 []byte) []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !bytes.Equal(p.answered, msg1) || len(p.reply) == 0 {
		return nil
	}
	return append([]byte(nil), p.reply...)
}

// rememberHandshakeReply records the answer to msg1 as the reply to repeat.
func (p *Peer) rememberHandshakeReply(msg1, msg2 []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answered = append([]byte(nil), msg1...)
	p.reply = append([]byte(nil), msg2...)
}

// finishHandshake completes the session we started.
//
// A message 2 that does not verify leaves the initiator in place: it is either
// stale or forged, and destroying the state we are waiting on for the real
// reply would turn one bad packet into a whole new handshake. cryptox keeps the
// transcript untouched when it refuses a message, so the state stays usable.
func (p *Peer) finishHandshake(body []byte) (*cryptox.Session, error) {
	p.mu.Lock()
	init := p.init
	p.mu.Unlock()
	if init == nil {
		return nil, nil
	}
	sess, err := init.Finish(body)
	if err != nil {
		p.mu.Lock()
		p.hsTries++
		p.mu.Unlock()
		return nil, err
	}
	p.mu.Lock()
	if p.init == init {
		p.init = nil
		p.hs1 = nil
	}
	p.answered = nil
	p.reply = nil
	p.mu.Unlock()
	return sess, nil
}

// adoptPath decides which path a newly established session belongs to.
//
// An invalid source address means the frame arrived through the relay, which
// is the only case where no address was involved at all.
func (p *Peer) adoptPath(from netip.AddrPort) Path {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !from.IsValid() {
		return PathRelay
	}
	for i := range p.candidates {
		if p.candidates[i].Addr != from {
			continue
		}
		p.candidates[i].Alive = true
		p.active = i
		return p.candidates[i].Path
	}
	// Authenticated traffic from an address the roster never mentioned. It is
	// real, so record it, at the rank its own family implies.
	path := PathPunched
	if from.Addr().Is6() {
		path = PathIPv6
	}
	p.candidates = append(p.candidates, Candidate{Addr: from, Path: path, Alive: true})
	p.active = len(p.candidates) - 1
	return path
}

// noteRx records an authenticated frame, which is the only evidence the data
// plane accepts that a path works.
func (p *Peer) noteRx(addr netip.AddrPort, n int) (migrated bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rxCount++
	p.rxBytes += uint64(n)
	p.lastRx = time.Now()
	if !addr.IsValid() {
		// Relayed arrival: counted for liveness and loss, and it cannot migrate
		// anything because there is no address to migrate to.
		return false
	}
	for i := range p.candidates {
		if p.candidates[i].Addr != addr {
			continue
		}
		p.candidates[i].Alive = true
		if p.active != i {
			// Address migration: a NAT that reassigned the peer's port, or a
			// Wi-Fi to ethernet handoff. Following it is what keeps a long SMB
			// copy alive across the change.
			p.active = i
			migrated = true
		}
		return migrated
	}
	path := PathPunched
	if addr.Addr().Is6() {
		path = PathIPv6
	}
	p.candidates = append(p.candidates, Candidate{Addr: addr, Path: path, Alive: true})
	p.active = len(p.candidates) - 1
	return true
}

// countInnerFrame credits a frame delivered inside a relay, keeping the loss
// estimate symmetric: the sender counted it as one transmitted frame, so the
// receiver must count it too or relaying looks like packet loss.
func (p *Peer) countInnerFrame(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rxCount++
	p.rxBytes += uint64(n)
	p.lastRx = time.Now()
}

// markAlive records a punch answer: an address that replied, without any key
// existing yet.
func (p *Peer) markAlive(addr netip.AddrPort) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !addr.IsValid() {
		return
	}
	for i := range p.candidates {
		if p.candidates[i].Addr != addr {
			continue
		}
		p.candidates[i].Alive = true
		if p.active < 0 || p.candidates[i].Path.rank() < p.candidates[p.active].Path.rank() {
			p.active = i
		}
		return
	}
	// A punch answer from an address signalling did not report — the peer's
	// reflexive mapping differs from what the server saw. Trust the packet.
	path := PathPunched
	if addr.Addr().Is6() {
		path = PathIPv6
	}
	p.candidates = append(p.candidates, Candidate{Addr: addr, Path: path, Alive: true})
	if p.active < 0 || path.rank() < p.candidates[p.active].Path.rank() {
		p.active = len(p.candidates) - 1
	}
}

func (p *Peer) noteProbe(addr netip.AddrPort) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.candidates {
		if p.candidates[i].Addr == addr {
			p.candidates[i].Probes++
			return
		}
	}
}

// nextRank advances the probe window to the next path rank and reports whether
// any candidate is left to try.
func (p *Peer) nextRank() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rank >= len(p.candidates) {
		return false
	}
	r := p.candidates[p.rank].Path.rank()
	for p.rank < len(p.candidates) && p.candidates[p.rank].Path.rank() <= r {
		p.rank++
	}
	return p.rank < len(p.candidates)
}

func (p *Peer) currentRank() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rank
}

func (p *Peer) resetRank() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rank = 0
}

func (p *Peer) target() (netip.AddrPort, Path, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active < 0 || p.active >= len(p.candidates) {
		return netip.AddrPort{}, PathNone, false
	}
	c := p.candidates[p.active]
	return c.Addr, c.Path, true
}

func (p *Peer) setCipher(c *cryptox.Cipher, path Path) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cipher = c
	p.path = path
	p.link = LinkDirect
	if path == PathRelay {
		p.link = LinkRelay
	}
	p.init = nil
	p.hs1 = nil
	p.hsTries = 0
	p.attempts = 0
	// A session is proof the planner can stop reporting the failure from the
	// round before it, so the next exhaustion gets its event out again.
	p.gaveUpNoticed = false
	p.connectedAt = time.Now()
	p.lastRx = time.Now()
}

// upgradeTransport moves a live session onto a cheaper address.
//
// No re-key is involved: the frames already exchanged are authenticated by the
// pair key and addressed by the sender id in the header, so switching the
// destination mid-copy is invisible to both peers — the far side just sees
// traffic arriving from a new source and migrates through noteRx. That is what
// makes a direct path that turns up later free rather than a reconnect.
func (p *Peer) upgradeTransport(addr netip.AddrPort) Path {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cipher == nil {
		return PathNone
	}
	for i := range p.candidates {
		c := p.candidates[i]
		if c.Addr != addr || !c.Alive || c.Path.rank() >= p.path.rank() {
			continue
		}
		p.active = i
		p.path = c.Path
		p.link = LinkDirect
		return c.Path
	}
	return PathNone
}

func (p *Peer) currentCipher() *cryptox.Cipher {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cipher
}

func (p *Peer) linkAndPath() (Link, Path) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.link, p.path
}

func (p *Peer) usesRelay() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.path == PathRelay
}

// setRelayPath marks the peer as reachable only through the relay.
func (p *Peer) setRelayPath() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.path = PathRelay
	p.link = LinkRelay
	p.active = -1
}

// markGone clears a session that stopped answering.
//
// Candidates stay as they were: a peer that flapped usually still lives at the
// same reflexive endpoint, and forgetting that would force a full re-punch.
func (p *Peer) markGone() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cipher = nil
	p.init = nil
	p.hs1 = nil
	p.hsTries = 0
	p.link = LinkNone
	p.path = PathNone
	p.rank = 0
	p.nextTry = time.Now()
}

// sampleRTT folds one round-trip sample, in microseconds, into the average.
//
// A non-positive or absurd sample means the peer's clock jumped; it is ignored
// rather than averaged, because one bad skew would otherwise show up as a
// permanently negative RTT in the members list.
func (p *Peer) sampleRTT(us int64) {
	if us <= 0 || us > 30_000_000 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	prev := p.rttUS
	p.rttUS = us
	if p.rttEMA == 0 {
		p.rttEMA = float64(us)
	} else {
		p.rttEMA = p.rttEMA*0.75 + float64(us)*0.25
	}
	if prev > 0 {
		d := us - prev
		if d < 0 {
			d = -d
		}
		p.jitterUS = int64(float64(p.jitterUS)*0.75 + float64(d)*0.25)
	}
}

// sampleLoss updates the loss estimate from the peer's own transmit counter.
//
// Comparing how many frames they say they sent against how many we received
// needs no extra traffic and makes no assumption about the path. The first
// sample after a handshake is skipped because there is no earlier pair to
// diff, and a negative difference is clamped: counters can reset when a
// session is rekeyed, and negative loss is not a thing to show anyone.
func (p *Peer) sampleLoss(peerTx uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.peerTx != 0 && peerTx > p.peerTx {
		expected := peerTx - p.peerTx
		got := p.rxCount - p.ourRxMark
		var pct float64
		if expected > got {
			pct = float64(expected-got) / float64(expected) * 100
		}
		p.lossPct = p.lossPct*0.6 + pct*0.4
	}
	p.peerTx = peerTx
	p.ourRxMark = p.rxCount
}

func (p *Peer) heartbeatCounters() (tx, rx uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.txCount, p.rxCount
}

func (p *Peer) noteTx(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.txCount++
	p.txBytes += uint64(n)
}

// noteFailure records a failed connect round and returns how long to wait
// before the next one: the base delay doubled per attempt up to the cap, which
// is the 1s->30s schedule the reconnect requirement asks for.
func (p *Peer) noteFailure(baseDelay, maxDelay time.Duration) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.attempts++
	d := baseDelay
	for i := 1; i < p.attempts; i++ {
		d *= 2
		if d >= maxDelay {
			d = maxDelay
			break
		}
	}
	p.nextTry = time.Now().Add(d)
	return d
}

func (p *Peer) readyToTry(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !now.Before(p.nextTry)
}

func (p *Peer) attemptsCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.attempts
}

func (p *Peer) isOnline() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cipher != nil
}

func (p *Peer) idleFor(now time.Time) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cipher == nil || p.lastRx.IsZero() {
		return 0
	}
	return now.Sub(p.lastRx)
}

func (p *Peer) sinceHandshake() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cipher == nil || p.connectedAt.IsZero() {
		return 0
	}
	return time.Since(p.connectedAt)
}

// Snapshot is the API-visible view of a peer, copied under the lock so the
// HTTP layer never reads a peer while the read loop is mid-update.
type Snapshot struct {
	ID         string `json:"id"`
	SessionID  string `json:"member_id"`
	Nickname   string `json:"nickname"`
	Hostname   string `json:"hostname"`
	DeviceName string `json:"device_name"`
	Role       string `json:"role"`
	TunIP      string `json:"tun_ip"`
	LocalIP    string `json:"local_ip,omitempty"`
	PublicIP   string `json:"public_ip,omitempty"`
	Endpoint   string `json:"endpoint,omitempty"`
	Path       Path   `json:"path"`
	Link       Link   `json:"link"`
	Online     bool   `json:"online"`
	RTTMS      int64  `json:"rtt_ms"`
	// RTTUS carries the same smoothed sample with sub-millisecond resolution:
	// a LAN or loopback round trip is under a millisecond, and a members list
	// that reads "0 ms" for the best peers looks broken.
	RTTUS      int64          `json:"rtt_us"`
	JitterMS   int64          `json:"jitter_ms"`
	LossPct    float64        `json:"loss_pct"`
	TxBytes    uint64         `json:"tx_bytes"`
	RxBytes    uint64         `json:"rx_bytes"`
	TxFrames   uint64         `json:"tx_frames"`
	RxFrames   uint64         `json:"rx_frames"`
	LastSeen   time.Time      `json:"last_seen"`
	UptimeSec  int64          `json:"uptime_sec"`
	PSKBound   bool           `json:"psk_bound"`
	Candidates []CandidateOut `json:"candidates,omitempty"`
}

// CandidateOut is a candidate as the diagnostics page sees it.
type CandidateOut struct {
	Addr   string `json:"addr"`
	Path   Path   `json:"path"`
	Alive  bool   `json:"alive"`
	Probes int    `json:"probes"`
}

func (p *Peer) snapshot() Snapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := Snapshot{
		ID:         p.ID.String(),
		SessionID:  p.Info.SessionID,
		Nickname:   p.Info.Nickname,
		Hostname:   p.Info.Hostname,
		DeviceName: p.Info.DeviceName,
		Role:       p.Info.Role,
		TunIP:      p.Info.VirtualIP.String(),
		Path:       p.path,
		Link:       p.link,
		Online:     p.cipher != nil,
		RTTMS:      int64(p.rttEMA) / 1000,
		RTTUS:      int64(p.rttEMA),
		JitterMS:   p.jitterUS / 1000,
		LossPct:    p.lossPct,
		TxBytes:    p.txBytes,
		RxBytes:    p.rxBytes,
		TxFrames:   p.txCount,
		RxFrames:   p.rxCount,
		LastSeen:   p.lastRx,
	}
	if !p.connectedAt.IsZero() {
		s.UptimeSec = int64(time.Since(p.connectedAt).Seconds())
	}
	if p.cipher != nil {
		s.PSKBound = p.cipher.PSKBound()
	}
	if p.Info.PublicV4.IsValid() {
		s.PublicIP = p.Info.PublicV4.String()
	}
	if len(p.Info.LocalAdders) > 0 {
		s.LocalIP = p.Info.LocalAdders[0].String()
	}
	if p.active >= 0 && p.active < len(p.candidates) {
		s.Endpoint = p.candidates[p.active].Addr.String()
	}
	for _, c := range p.candidates {
		s.Candidates = append(s.Candidates, CandidateOut{
			Addr:   c.Addr.String(),
			Path:   c.Path,
			Alive:  c.Alive,
			Probes: c.Probes,
		})
	}
	return s
}
