package netcore

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"tunp2p/core/internal/cryptox"
)

// This file is the connection machine: the timers that keep peers alive and
// the planner that decides, in punch priority order, how to reach one.
//
// The planner is a per-peer state machine rather than a one-shot sequence
// because NAT behaviour is only discoverable by trying. Each round probes one
// path rank for ProbeWindow, moves on when nothing answers, and falls back to
// relay when every address failed. Both peers run the same machine at the same
// time, which is what opens a hole: punching is a conversation, not a request.

// planner settings that are not exposed in Config because changing them breaks
// the priority contract the product documents.
const (
	// connectTick is how often the planner wakes. One second keeps a join
	// feeling immediate without each machine flooding the other with probes.
	connectTick = time.Second

	// handshakeRetry is how long to wait before retransmitting message 1.
	handshakeRetry = 2 * time.Second

	// relayReprobe is the slower cadence at which a peer already reachable
	// through the relay is probed for a direct path, so a NAT that later
	// cooperates upgrades the link without a reconnect.
	relayReprobe = 30 * time.Second

	// giveUpHold is how long a peer that exhausted its retries is left alone
	// before the planner tries again — long enough that a member who is
	// genuinely offline does not cost CPU, short enough that a laptop waking
	// from sleep rejoins by itself.
	giveUpHold = 2 * time.Minute
)

// heartbeatLoop sends the keepalive and enforces the dead-time.
//
// Both halves belong in one timer: a heartbeat that is due at the same moment
// a peer would be declared dead would otherwise be sent to a peer we are about
// to drop.
func (e *Endpoint) heartbeatLoop(ctx context.Context) {
	tick := time.NewTicker(e.cfg.Heartbeat)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.closeCh:
			return
		case now := <-tick.C:
			e.heartbeatOnce(now)
		}
	}
}

func (e *Endpoint) heartbeatOnce(now time.Time) {
	for _, p := range e.peerList() {
		if !p.isOnline() {
			continue
		}
		if idle := p.idleFor(now); idle > e.cfg.DeadAfter {
			p.markGone()
			snap := p.snapshot()
			e.log.Info("peer timed out", "peer", p.Info.SessionID, "idle", idle.Round(time.Second).String())
			e.emit(Event{Kind: EventPeerOffline, Peer: snap, At: now})
			e.kickPunch()
			continue
		}
		tx, rx := p.heartbeatCounters()
		hb := heartbeat{kind: hbRequest, txCount: tx, rxCount: rx, sentUS: uint64(now.UnixMicro())}
		if err := e.sendFrame(p, cryptox.KindHeartbeat, 0, hb.encode()); err != nil {
			e.log.Debug("heartbeat failed", "peer", p.Info.SessionID, "err", err)
		}
	}
}

// connectLoop advances every peer that is not yet reachable.
//
// It also answers the "wake now" signal from a roster change or a received
// punch, so a member who joins is probed immediately instead of up to a second
// later.
func (e *Endpoint) connectLoop(ctx context.Context) {
	tick := time.NewTicker(connectTick)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.closeCh:
			return
		case now := <-tick.C:
			e.connectOnce(now)
		case <-e.probeNow:
			e.connectOnce(time.Now())
		}
	}
}

func (e *Endpoint) connectOnce(now time.Time) {
	ourPub := e.cfg.Static.Public
	for _, p := range e.peerList() {
		if p.isOnline() {
			if !p.hasTarget() {
				// A roster refresh took away the only route this session was
				// using. Dropping the key is what lets the planner pick a new
				// path — including the relay — instead of sitting on a tunnel
				// with nowhere to send.
				e.log.Info("peer route disappeared", "peer", p.Info.SessionID)
				p.markGone()
				e.kickPunch()
				continue
			}
			if !p.usesRelay() {
				continue
			}
			// A relayed peer is still worth probing: the direct path is
			// cheaper, and a symmetric NAT that later restarts into a
			// friendlier mapping should be picked up without user action.
			if p.readyToTry(now) {
				p.resetRank()
				p.setNextTry(now.Add(relayReprobe))
				e.probeCurrentRank(p)
			}
			continue
		}
		if !p.readyToTry(now) {
			continue
		}
		e.tryConnect(p, now, ourPub)
	}
}

// tryConnect performs one step for a peer with no session.
func (e *Endpoint) tryConnect(p *Peer, now time.Time, ourPub []byte) {
	if addr, _, ok := p.aliveTarget(); ok {
		// Something answered on this address. Drive the handshake if that is
		// our turn, otherwise keep punching so the initiator's message 1 can
		// get through — a responder that goes quiet is how a "connected but
		// no tunnel" bug looks from the other side.
		if p.initiates(ourPub) {
			if p.dropStuckHandshake(now) {
				d := p.noteFailure(e.cfg.BackoffMin, e.cfg.BackoffMax)
				e.log.Debug("handshake not completed", "peer", p.Info.SessionID, "retry_in", d.String())
				return
			}
			if err := e.sendHandshake1(p, addr); err != nil {
				e.log.Debug("handshake1 send failed", "peer", p.Info.SessionID, "err", err)
			}
			return
		}
		e.writeProbeTo(p, addr)
		return
	}

	cands := p.candidatesAtRank(p.currentRank())
	if len(cands) == 0 {
		e.advanceOrFallback(p, now)
		return
	}
	if p.probeExpired(now) && !p.nextRank() {
		e.advanceOrFallback(p, now)
		return
	}
	e.probeCurrentRank(p)
}

// probeCurrentRank knocks on every candidate at the rank the planner is on.
//
// Probing the whole rank at once rather than one address per tick matters for
// punching: the peer is doing the same, and a hole only opens if both sides
// send inside roughly the same window.
func (e *Endpoint) probeCurrentRank(p *Peer) {
	cands := p.candidatesAtRank(p.currentRank())
	if len(cands) == 0 {
		return
	}
	ourPub := e.cfg.Static.Public
	// An online peer is probed with plain punches only. Starting a second
	// handshake over the top of a working session would re-key the tunnel and
	// drop whatever the peer had in flight, and the answered punch below is
	// enough to move the existing keys onto the new address.
	initiate := !p.isOnline() && p.initiates(ourPub)
	var addrs []netip.AddrPort
	for _, c := range cands {
		if !e.pathAllowed(c.Path) {
			continue
		}
		addrs = append(addrs, c.Addr)
		// sendPunch counts its own probe; the handshake branch counts here
		// because one message 1 covers the whole rank.
		if initiate {
			p.noteProbe(c.Addr)
		}
	}
	if len(addrs) == 0 {
		return
	}
	if initiate {
		// The initiator sends message 1 as its probe: it is an unauthenticated
		// envelope, so it opens the hole exactly as a punch would, and a peer
		// that hears it can reply immediately instead of waiting for a second
		// packet. One fewer round trip on the path that already costs most of
		// the connect time.
		if err := e.sendHandshake1(p, addrs...); err != nil {
			e.log.Debug("handshake1 probe failed", "peer", p.Info.SessionID, "err", err)
		}
	} else {
		for _, ap := range addrs {
			if err := e.sendPunch(p, ap); err != nil {
				e.log.Debug("punch failed", "peer", p.Info.SessionID, "endpoint", ap.String(), "err", err)
			}
		}
	}
	p.setProbeDeadline(time.Now().Add(e.cfg.ProbeWindow))
}

func (e *Endpoint) writeProbeTo(p *Peer, addr netip.AddrPort) {
	if err := e.sendPunch(p, addr); err != nil {
		e.log.Debug("punch failed", "peer", p.Info.SessionID, "endpoint", addr.String(), "err", err)
	}
}

// advanceOrFallback runs out of addresses: try relay, then back off.
func (e *Endpoint) advanceOrFallback(p *Peer, now time.Time) {
	if e.cfg.AllowServerRelay && e.cfg.Relay != nil && e.cfg.Relay.Available() && !p.usesRelay() {
		p.setRelayPath()
		e.log.Info("falling back to relay", "peer", p.Info.SessionID)
		e.kickPunch()
		return
	}
	if p.usesRelay() {
		// Relay is already the plan; the handshake attempt itself is driven
		// from the relay branch below, and reaching here means it has not
		// completed yet.
		if p.initiates(e.cfg.Static.Public) {
			if p.dropStuckHandshake(now) {
				p.noteFailure(e.cfg.BackoffMin, e.cfg.BackoffMax)
				return
			}
			if err := e.sendHandshake1(p); err != nil {
				e.log.Debug("relay handshake failed", "peer", p.Info.SessionID, "err", err)
			}
			return
		}
		return
	}
	d := p.noteFailure(e.cfg.BackoffMin, e.cfg.BackoffMax)
	if p.attemptsCount() >= e.cfg.MaxRetries {
		if !p.onlineNoticed() {
			p.noteGiveUp()
			snap := p.snapshot()
			e.log.Warn("no path to peer", "peer", p.Info.SessionID, "candidates", len(snap.Candidates))
			e.emit(Event{
				Kind: EventGiveUp,
				Peer: snap,
				Err:  ErrNoPath,
				At:   now,
			})
		}
		// Stop for giveUpHold rather than the ordinary backoff: a member who
		// is simply switched off should cost nothing until the roster says
		// otherwise.
		p.setNextTry(now.Add(giveUpHold))
		return
	}
	e.log.Debug("no path yet", "peer", p.Info.SessionID, "retry_in", d.String())
	p.resetRank()
}

// ErrNoPath says every address for a peer failed and no relay carried it
// either. The text is user-facing: the shell shows the event error verbatim in
// a toast, which is the "failure hint" the punch order is supposed to end with.
var ErrNoPath = errors.New("打洞失败：对方没有可达地址，且未启用中继")

// pathAllowed applies the user's toggles to the planner.
func (e *Endpoint) pathAllowed(p Path) bool {
	switch p {
	case PathIPv6:
		return e.cfg.AllowIPv6Direct
	case PathLAN:
		return e.cfg.AllowLAN
	case PathPunched:
		return true
	case PathRelay:
		return e.cfg.AllowServerRelay
	}
	return true
}

// ---------------------------------------------------------------------------
// planner accessors on Peer, kept here because they only mean something to
// the machine above.

// aliveTarget returns the best candidate that has actually answered.
func (p *Peer) aliveTarget() (netip.AddrPort, Path, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, c := range p.candidates {
		if !c.Alive {
			continue
		}
		if p.active < 0 || p.candidates[p.active].Path.rank() > c.Path.rank() {
			p.active = i
		}
	}
	if p.active < 0 || p.active >= len(p.candidates) || !p.candidates[p.active].Alive {
		return netip.AddrPort{}, PathNone, false
	}
	c := p.candidates[p.active]
	return c.Addr, c.Path, true
}

// candidatesAtRank returns the not-yet-alive candidates sharing the path rank
// of the candidate at index idx.
//
// A rank is a route, not an address, so the whole group is returned: the
// planner has to knock on every address of the chosen kind inside one window
// or it and the peer's mirrored planner never overlap.
func (p *Peer) candidatesAtRank(idx int) []Candidate {
	p.mu.Lock()
	defer p.mu.Unlock()
	if idx < 0 || idx >= len(p.candidates) {
		return nil
	}
	want := p.candidates[idx].Path.rank()
	var out []Candidate
	for i := idx; i < len(p.candidates) && p.candidates[i].Path.rank() == want; i++ {
		if !p.candidates[i].Alive {
			out = append(out, p.candidates[i])
		}
	}
	return out
}

func (p *Peer) probeExpired(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.probeDeadline.IsZero() && now.After(p.probeDeadline)
}

func (p *Peer) setProbeDeadline(t time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.probeDeadline = t
}

// dropStuckHandshake reports that message 1 has been retransmitted as many
// times as we will and nothing answered, so the round counts as a failure.
//
// It also discards the half-finished handshake, which is what lets the next
// round start a fresh one instead of retrying a message 2 that is never coming.
func (p *Peer) dropStuckHandshake(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.init == nil || p.hsTries < hsMaxRetries {
		return false
	}
	if now.Sub(p.sentHS1) <= handshakeRetry {
		return false
	}
	p.init = nil
	p.hs1 = nil
	p.hsTries = 0
	return true
}

// onlineNoticed reports whether the give-up event for this round was already
// emitted, so the UI is not spammed once per retry.
func (p *Peer) onlineNoticed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.gaveUpNoticed
}

func (p *Peer) noteGiveUp() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gaveUpNoticed = true
}

func (p *Peer) setNextTry(t time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nextTry = t
}
