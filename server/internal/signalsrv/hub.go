package signalsrv

import (
	"encoding/json"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"tunp2p/server/internal/logging"
	"tunp2p/server/internal/signaling"
)

// maxConsecutiveErrors is §2's guard against a client that cannot parse the
// protocol: eight refusals in a row means the peer is stuck in a retry loop, and
// the cheapest fix is to end the session and let it reconnect from scratch.
const maxConsecutiveErrors = 8

// writeTimeout bounds one socket write. A client that stops reading must tie up a
// writer for a bounded time, after which the session is torn down.
const writeTimeout = 10 * time.Second

// queueDepth is the per-session outbound buffer. A relayed tunnel frame is a
// few hundred bytes, so 128 slots is several tens of kilobytes of headroom for a
// peer that briefly stops draining, and dropping the session after that is the
// same choice the client makes against its own server.
const queueDepth = 128

// closeMsg is the "flush what is queued, then close" request. Carrying the close
// through the write queue instead of calling WriteControl from the caller is what
// guarantees a kicked member receives the `kicked` frame before the socket ends.
type closeMsg struct {
	code   int
	reason string
}

type outFrame struct {
	payload []byte
	closing *closeMsg
}

// session is one live WebSocket and the goroutines that serve it.
//
// The identity fields (memberID, username, nickname, deviceID, authed) and the
// error and relay counters have no mutex, and that is a deliberate invariant
// rather than an oversight: they are only ever touched by this session's read
// goroutine, which is also the only goroutine that calls into the room registry.
// The registry holds a *session for routing, never a copy of these fields, and
// Server.Close routes by pushing frames through the channel, so adding a lock
// here would only create a second order in which two locks could be taken.
type session struct {
	srv    *Server
	log    *logging.Logger
	ws     *websocket.Conn
	remote string

	send chan outFrame
	die  chan struct{}

	dieOnce   sync.Once
	closeSent sync.Once

	authed   bool
	memberID string
	username string
	nickname string
	deviceID string

	// idMu guards the identity snapshot the console reads. These fields are written
	// by the read goroutine, so handing them out unlocked would be a data race that
	// only shows up while someone is watching the dashboard.
	idMu   sync.Mutex
	idView SessionInfo

	consecutiveErrors int

	// Relay accounting is a fixed one-second window, also read-goroutine only.
	relayWindow time.Time
	relayBytes  int
	relayFrames int
}

// SessionInfo is one row of the console's live connection table.
type SessionInfo struct {
	MemberID string `json:"member_id"`
	Username string `json:"username"`
	Nickname string `json:"nickname"`
	DeviceID string `json:"device_id"`
	Remote   string `json:"remote_addr"`
	Authed   bool   `json:"authed"`
	RoomCode string `json:"room_code,omitempty"`
}

// publishIdentity copies the session's identity into the snapshot the console reads.
// Call it wherever an identity is assigned; it is deliberately a snapshot rather than
// a live view, so a reconnect cannot be observed half-written.
func (s *session) publishIdentity() {
	s.idMu.Lock()
	defer s.idMu.Unlock()
	s.idView = SessionInfo{
		MemberID: s.memberID, Username: s.username, Nickname: s.nickname,
		DeviceID: s.deviceID, Remote: s.remote, Authed: s.authed,
	}
}

func (s *session) identity() SessionInfo {
	s.idMu.Lock()
	defer s.idMu.Unlock()
	return s.idView
}

// hub keeps the live sessions so /stats can count them and shutdown can reach
// every one of them.
type hub struct {
	mu       sync.Mutex
	sessions map[*session]struct{}
}

func newHub() *hub { return &hub{sessions: map[*session]struct{}{}} }

func (h *hub) add(s *session) {
	h.mu.Lock()
	h.sessions[s] = struct{}{}
	h.mu.Unlock()
}

func (h *hub) remove(s *session) {
	h.mu.Lock()
	delete(h.sessions, s)
	h.mu.Unlock()
}

func (h *hub) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.sessions)
}

// closeMember closes every live socket of one member and reports how many.
//
// Used when the console disables an account: without it, an already-connected client
// keeps its room and its PSK until the socket dies on its own, so "停用" would look
// like it did nothing at all.
func (h *hub) closeMember(memberID string) int {
	n := 0
	for _, cn := range h.snapshot() {
		if cn.identity().MemberID == memberID {
			cn.closeNow(websocket.ClosePolicyViolation, "account disabled")
			n++
		}
	}
	return n
}

// identities returns one snapshot per live socket, anonymous ones included: a
// connection that never got past the first frame is exactly what an operator wants
// to see when someone is probing the endpoint.
func (h *hub) identities() []SessionInfo {
	all := h.snapshot()
	out := make([]SessionInfo, 0, len(all))
	for _, cn := range all {
		out = append(out, cn.identity())
	}
	return out
}

// snapshot returns the live sessions. Frames are sent after the lock is dropped,
// because pushing under the hub lock would let one slow socket block stats.
func (h *hub) snapshot() []*session {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*session, 0, len(h.sessions))
	for s := range h.sessions {
		out = append(out, s)
	}
	return out
}

// The two graceful close codes, kept as constants so the reason strings in the
// log and the wire codes cannot drift apart.
const (
	websocketCloseNormal    = websocket.CloseNormalClosure
	websocketCloseGoingAway = websocket.CloseGoingAway
)

// serve is the read loop: one goroutine per connection, and every decision the
// server makes is taken here.
// newSession wraps an upgraded socket and registers it, without starting any
// goroutine: the identity has to be assigned by the caller first, because the
// read loop publishes welcome from those fields and a session whose identity is
// written after its goroutines start is a data race on an unguarded struct.
func (s *Server) newSession(ws *websocket.Conn, deviceID string) *session {
	cn := &session{
		srv:      s,
		log:      logging.With("comp", "signalsrv", "remote", ws.RemoteAddr().String()),
		ws:       ws,
		remote:   ws.RemoteAddr().String(),
		send:     make(chan outFrame, queueDepth),
		die:      make(chan struct{}),
		deviceID: deviceID,
	}
	s.hub.add(cn)
	return cn
}

// begin starts the two goroutines that own the socket from here on.
func (cn *session) begin() {
	cn.srv.wg.Add(2)
	go cn.writeLoop()
	go cn.serve()
}

// The defer order is the shutdown order: unblock the peer, give the seat back to
// the registry, drop the hub reference, and only then release the waitgroup that
// Server.Close waits on.
func (cn *session) serve() {
	defer cn.srv.wg.Done()
	defer cn.srv.hub.remove(cn)
	defer cn.srv.rooms.leave(cn)
	defer cn.kill()

	cn.ws.SetReadLimit(signaling.MaxFrameBytes)
	if err := cn.ws.SetReadDeadline(time.Now().Add(cn.srv.cfg.IdleTimeout)); err != nil {
		return
	}
	cn.start()

	for {
		kind, data, err := cn.ws.ReadMessage()
		if err != nil {
			cn.endRead(err)
			return
		}
		if err := cn.ws.SetReadDeadline(time.Now().Add(cn.srv.cfg.IdleTimeout)); err != nil {
			cn.kill()
			return
		}
		if kind != websocket.TextMessage {
			// §1: only text frames carry protocol. A binary frame is junk, and
			// replying is what turns junk into a loop, so it is counted as an
			// error and otherwise ignored.
			cn.noteFailure("", signaling.CodeBadFrame)
			continue
		}
		cn.handle(data)
	}
}

// start sends the frames an already-authenticated connection expects first: the
// welcome (§7) as the very first frame of the socket. An anonymous connection
// gets nothing here, because the client's dial path would block waiting for a
// welcome that a login has not earned yet.
func (cn *session) start() {
	if !cn.authed {
		go cn.heartbeat()
		return
	}
	cn.pushWelcome()
	go cn.heartbeat()
}

// endRead turns a read failure into the close code the protocol asks for.
func (cn *session) endRead(err error) {
	switch {
	case errors.Is(err, websocket.ErrReadLimit):
		// gorilla has already written the 1009 close frame when it hits the read
		// limit; asking for a second one would only race it.
		cn.log.Warn("frame over the read limit", "limit", signaling.MaxFrameBytes)
		cn.kill()
	case isTimeout(err):
		cn.log.Debug("idle timeout", "seconds", int(cn.srv.cfg.IdleTimeout.Seconds()))
		cn.closeNow(signaling.CloseIdleTimeout, "idle")
	case errors.Is(err, net.ErrClosed) || errors.Is(err, websocket.ErrCloseSent):
		cn.kill()
	default:
		var ce *websocket.CloseError
		if !errors.As(err, &ce) {
			cn.log.Debug("connection read failed", "err", err)
		}
		cn.kill()
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) {
		return ne.Timeout()
	}
	return false
}

// handle decodes and routes one frame.
func (cn *session) handle(data []byte) {
	var env signaling.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		// The body is not logged: a frame that fails to parse is attacker
		// controlled and could be anything the client was tricked into sending.
		cn.noteFailure("", signaling.CodeBadFrame)
		return
	}
	if env.Type == "" {
		cn.noteFailure(env.ID, signaling.CodeBadFrame)
		return
	}
	cn.srv.dispatch(cn, env)
}

// ack answers a request with a payload.
func (cn *session) ack(id, requestType string, data any) bool {
	return cn.pushFrame(signaling.Envelope{Type: signaling.AckType(requestType), ID: id, Data: jsonPayload(data)})
}

// push is a server-initiated event, which never carries an id (§2).
func (cn *session) push(requestType string, data any) bool {
	return cn.pushFrame(signaling.Envelope{Type: requestType, Data: jsonPayload(data)})
}

func (cn *session) pushWelcome() {
	enabled := true
	welcome := signaling.Welcome{
		ServerVersion: cn.srv.version(),
		ProtoVersion:  signaling.ProtoVersion,
		MemberID:      cn.memberID,
		Nickname:      cn.nickname,
		Room:          cn.srv.rooms.documentOf(cn.memberID),
		// The client keeps its own idle clock at heartbeat*3+5s, so this value has
		// to be the interval we actually ping at or both sides drift.
		HeartbeatSeconds: int(cn.srv.cfg.Heartbeat / time.Second),
		MaxFrameBytes:    signaling.MaxFrameBytes,
		Features: signaling.Features{
			Relay: &enabled,
			IPv6:  &enabled,
		},
	}
	cn.push(signaling.TypeWelcome, welcome)
}

// failRefusal sends an error frame for a request and starts the shutdown when the
// client has been refused too often.
func (cn *session) fail(id, code string) bool {
	ok := cn.pushFrame(signaling.Envelope{Type: signaling.TypeError, ID: id, Err: failure(code)})
	cn.countFailure()
	return ok
}

// noteFailure reports a frame-level error (unparseable or unroutable) using the
// id the client sent, when one is even known.
func (cn *session) noteFailure(id, code string) {
	cn.pushFrame(signaling.Envelope{Type: signaling.TypeError, ID: id, Err: failure(code)})
	cn.countFailure()
}

func (cn *session) countFailure() {
	cn.consecutiveErrors++
	if cn.consecutiveErrors < maxConsecutiveErrors {
		return
	}
	cn.log.Warn("too many consecutive errors, ending session", "errors", cn.consecutiveErrors)
	cn.closeLater(websocket.ClosePolicyViolation, "too many errors")
}

// resetErrors is called for every frame the server could act on, so a session
// that works and occasionally trips a rule never accumulates a shutdown.
func (cn *session) resetErrors() { cn.consecutiveErrors = 0 }

// submit queues one frame without ever blocking the caller: every send here
// happens on the read goroutine, and a stalled writer must not stall the protocol.
func (cn *session) submit(frame outFrame) bool {
	select {
	case <-cn.die:
		return false
	case cn.send <- frame:
		return true
	default:
		cn.log.Debug("send queue saturated, ending session", "queued", queueDepth)
		cn.kill()
		return false
	}
}

func (cn *session) pushFrame(env signaling.Envelope) bool {
	raw, err := json.Marshal(env)
	if err != nil {
		cn.log.Error("frame encode failed", "err", err, "type", env.Type)
		return false
	}
	if len(raw) > signaling.MaxFrameBytes {
		// The client caps its read limit at the same number, so sending this would
		// only get the session closed with 1009 from the other side.
		cn.log.Warn("frame over the wire limit, dropped", "type", env.Type, "bytes", len(raw))
		return false
	}
	return cn.submit(outFrame{payload: raw})
}

// closeLater flushes whatever is queued and then closes with code.
func (cn *session) closeLater(code int, reason string) {
	if !cn.submit(outFrame{closing: &closeMsg{code: code, reason: reason}}) {
		cn.closeNow(code, reason)
	}
}

// closeNow writes the close frame directly. It is for paths where the peer is
// already gone or the queue is meaningless, e.g. the idle timeout.
func (cn *session) closeNow(code int, reason string) {
	cn.writeClose(code, reason)
	cn.kill()
}

func (cn *session) writeClose(code int, reason string) {
	cn.closeSent.Do(func() {
		_ = cn.ws.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(code, reason),
			time.Now().Add(writeTimeout))
	})
}

// kill tears the socket down from any goroutine. Closing the Conn is what
// unblocks a read loop parked in ReadMessage, which is how a write failure ends
// the session instead of leaking a reader until the idle deadline.
func (cn *session) kill() {
	cn.dieOnce.Do(func() {
		close(cn.die)
		_ = cn.ws.Close()
	})
}

// writeLoop is the single writer, because gorilla forbids two concurrent frame
// writes and the protocol cannot tolerate a torn one.
func (cn *session) writeLoop() {
	defer cn.srv.wg.Done()
	for {
		select {
		case <-cn.die:
			return
		case frame := <-cn.send:
			if frame.closing != nil {
				cn.writeClose(frame.closing.code, frame.closing.reason)
				cn.kill()
				return
			}
			_ = cn.ws.SetWriteDeadline(time.Now().Add(writeTimeout))
			if err := cn.ws.WriteMessage(websocket.TextMessage, frame.payload); err != nil {
				cn.log.Debug("write failed", "err", err)
				cn.kill()
				return
			}
		}
	}
}

// heartbeat pings at the interval welcome advertised. §7 puts the whole
// liveness burden on this frame pair: a client that answers nothing for
// IdleTimeout is disconnected by the read deadline, not here.
func (cn *session) heartbeat() {
	defer cn.kill()
	ticker := time.NewTicker(cn.srv.cfg.Heartbeat)
	defer ticker.Stop()
	for {
		select {
		case <-cn.die:
			return
		case <-ticker.C:
			if !cn.push(signaling.TypePing, signaling.Ping{TS: time.Now().UnixMicro()}) {
				return
			}
		}
	}
}

// jsonPayload encodes a frame body. The protocol requires `data` on every frame
// the client decodes (wire.go's decodeInto refuses an empty one), so a payload-less
// ack still gets an object.
func jsonPayload(v any) json.RawMessage {
	if v == nil {
		return json.RawMessage(`{}`)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	if len(b) == 0 || b[0] != '{' {
		return json.RawMessage(`{}`)
	}
	return b
}
