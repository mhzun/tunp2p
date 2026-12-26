package signaling

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"tunp2p/core/internal/logging"
)

// ErrNotConnected says there is no usable signalling socket right now.
//
// It is a distinct value because the callers differ: the local HTTP layer turns
// it into a 503 with a Chinese phrase, while the supervisor treats a dropped
// connection as routine and simply reconnects.
var ErrNotConnected = errors.New("信令服务未连接")

// ErrAuthExpired means the server refused our token. Retrying cannot help, so
// the supervisor stops and the shell has to show the login screen again.
var ErrAuthExpired = errors.New("登录状态已过期，请重新登录")

// ErrClosed means the client was shut down while a request was in flight.
var ErrClosed = errors.New("信令客户端已关闭")

// EventKind names a server-pushed event for the layer that owns the room.
type EventKind string

const (
	// EventConnected fires once the socket is up and welcome has been read,
	// which is the moment the caller can start sending requests again.
	EventConnected EventKind = "connected"
	// EventDisconnected fires when the socket dies, before any reconnect.
	EventDisconnected EventKind = "disconnected"
	// EventRoster is the full member list.
	EventRoster EventKind = "roster"
	// EventMemberJoin, EventMemberUpdate and EventMemberLeave are single-member
	// changes. They are reported separately from EventRoster because the UI
	// animates an arrival differently from a refresh.
	EventMemberJoin   EventKind = "member_join"
	EventMemberUpdate EventKind = "member_updated"
	EventMemberLeave  EventKind = "member_leave"
	// EventRoomSync is the room document from welcome or a create/join reply,
	// pushed to the app layer so it can pick up its own virtual address.
	EventRoomSync EventKind = "room_sync"
	// EventRoomClosed says the room stopped existing for everyone.
	EventRoomClosed EventKind = "room_closed"
	// EventKicked says this member specifically was removed.
	EventKicked EventKind = "kicked"
	// EventPSKUpdated carries a new room password.
	EventPSKUpdated EventKind = "psk_updated"
	// EventError is a fault worth showing the user, such as a relay that the
	// server refused. Delivery problems never use it; those are logged.
	EventError EventKind = "error"
)

// Event is one notification from the signalling connection.
type Event struct {
	Kind    EventKind
	Member  *Member
	Members []Member
	Room    *Room
	Closed  *RoomClosed
	Kick    *Kicked
	PSK     *PSKUpdated
	Err     error
	At      time.Time
}

// Config is everything the client needs that is not per-request.
type Config struct {
	// Server is host or host:port exactly as it appears in the user's settings.
	// The default is the production host, which carries no port and is reached
	// over 443.
	Server string
	// Scheme is "wss" or "ws". Empty means wss; ws only exists so the reference
	// server can be exercised on loopback without a certificate.
	Scheme string

	DeviceID string

	// Token seeds a reconnect. An expired one is harmless: the server answers
	// with auth_expired and the client falls back to the login screen.
	Token string

	// DialTimeout bounds the WebSocket handshake, and RequestTimeout bounds one
	// request. The shell gives room/join 30 seconds, so neither may be longer
	// than that or the caller cannot tell a dead server from a slow one.
	DialTimeout    time.Duration
	RequestTimeout time.Duration

	// IdleTimeout is how long silence is tolerated before the socket is
	// considered dead. The server pings every Heartbeat seconds, so this is
	// normally three of them.
	Heartbeat   time.Duration
	IdleTimeout time.Duration

	// Reconnect policy mirrors the data plane's, because a tunnel that gives up
	// at one rate and a signalling socket that gives up at another produces a
	// member list that disagrees with the connection table.
	BackoffMin time.Duration
	BackoffMax time.Duration
	MaxRetries int

	// AutoReconnect keeps the socket up between requests. Login and the room
	// calls work without it, but a client that is meant to *stay* in a room
	// needs it.
	AutoReconnect bool

	// OnEvent receives every server push. It runs on the read goroutine, so a
	// handler that can block must hand the event to its own queue; the data
	// plane's relay callback is the only one allowed to run inline because it
	// just copies bytes into a peer.
	OnEvent func(Event)

	// OnRelay delivers a frame that arrived through the server. from is what
	// the server claims and is checked by the data plane, not here.
	OnRelay func(from string, frame []byte)

	// OnTokenChanged reports a freshly issued token so the caller can persist
	// it. It fires for a login and for any token the server rotates in welcome.
	OnTokenChanged func(token string, expiresAt int64)
}

func (c *Config) withDefaults() {
	if c.Scheme == "" {
		c.Scheme = "wss"
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = 10 * time.Second
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 10 * time.Second
	}
	if c.Heartbeat <= 0 {
		c.Heartbeat = DefaultHeartbeat
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = DefaultIdleTimeout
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
}

// Status is the connection snapshot the local API reports.
type Status struct {
	Connected    bool          `json:"connected"`
	Server       string        `json:"server"`
	Endpoint     string        `json:"endpoint"`
	Retries      int           `json:"retries"`
	LastError    string        `json:"last_error,omitempty"`
	LastSeen     time.Time     `json:"last_seen"`
	RTT          time.Duration `json:"rtt"`
	ServerVer    string        `json:"server_version,omitempty"`
	RelayAllowed bool          `json:"relay_allowed"`
}

// Client is the signalling socket and its request futures.
//
// A client owns exactly one connection. The caller does not manage it: a
// request that finds no live socket triggers a dial, and with AutoReconnect the
// supervisor keeps one alive permanently.
type Client struct {
	cfg Config
	log *logging.Logger

	upgrader websocket.Dialer

	mu      sync.Mutex
	conn    *connection
	token   string
	welcome *Welcome
	room    *Room
	status  Status
	// hb is the server's heartbeat interval, which welcome may override. It is
	// separate from cfg because cfg is read by the read loops without a lock.
	hb       time.Duration
	closed   bool
	dialWake chan struct{} // non-nil while a dial is in flight, so two callers do not race to connect

	pendingMu sync.Mutex
	pending   map[string]chan Envelope
	nextID    atomic.Uint64

	supervisorOnce sync.Once
	supervisorStop chan struct{}
}

// connection is one live WebSocket plus the goroutines that serve it.
type connection struct {
	ws   *websocket.Conn
	send chan []byte
	die  chan struct{}
	once sync.Once
	addr string
}

func (cn *connection) kill() { cn.once.Do(func() { close(cn.die) }) }

// New returns a client that has not dialed yet.
func New(cfg Config) *Client {
	cfg.withDefaults()
	c := &Client{
		cfg:      cfg,
		log:      logging.With("comp", "signaling"),
		upgrader: websocket.Dialer{HandshakeTimeout: cfg.DialTimeout},
		pending:  map[string]chan Envelope{},
	}
	c.token = strings.TrimSpace(cfg.Token)
	c.hb = cfg.Heartbeat
	c.status.Server = cfg.Server
	c.status.Endpoint = cfg.Scheme + "://" + cfg.Server + EndpointPath
	c.status.RelayAllowed = true
	return c
}

// Server reports the host this client was configured with.
func (c *Client) Server() string { return c.cfg.Server }

// Token is the current session token, empty until a login succeeds.
func (c *Client) Token() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token
}

// Status snapshots the connection for /api/status.
func (c *Client) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.status
	out.Connected = c.conn != nil
	if c.welcome != nil {
		out.ServerVer = c.welcome.ServerVersion
		out.RelayAllowed = c.welcome.Features.RelayAllowed()
	}
	return out
}

// Welcome is the last welcome document, or nil before the first connection.
func (c *Client) Welcome() *Welcome {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.welcome
}

// Room is the room the server believes this member occupies.
//
// This is deliberately the server's answer rather than the caller's request:
// after a reconnect it is the only record of which room to rejoin, and after a
// kick it is the fact that says the local layer must tear the tunnel down.
func (c *Client) Room() *Room {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.room
}

// MemberID is this client's identity in the current session.
func (c *Client) MemberID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.welcome == nil {
		return ""
	}
	return c.welcome.MemberID
}

// Close stops the supervisor and the socket. A Goodbye is not sent: the server
// treats a closed socket as a disconnect, which is the same thing, and holding
// the shutdown path open for a round trip we cannot trust is how a stuck
// shutdown happens.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	cn := c.conn
	close(c.supervisorStopOnce())
	c.mu.Unlock()

	if cn != nil {
		cn.kill()
		_ = cn.ws.Close()
	}
	c.failPending(ErrClosed)
	return nil
}

func (c *Client) supervisorStopOnce() chan struct{} {
	if c.supervisorStop == nil {
		c.supervisorStop = make(chan struct{})
	}
	return c.supervisorStop
}

// Start launches the reconnect supervisor. It is safe to call before or after
// Login; calling it twice does nothing.
func (c *Client) Start(ctx context.Context) {
	if !c.cfg.AutoReconnect {
		return
	}
	c.supervisorOnce.Do(func() {
		stop := c.stopChannel()
		go c.supervise(ctx, stop)
	})
}

func (c *Client) stopChannel() chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.supervisorStopOnce()
}

// supervise keeps one connection alive.
//
// The loop only dials when it has something to authenticate with. A client that
// has never logged in must not dial: the socket would be refused anyway, and a
// retry loop against a server that is right to refuse it looks like a bug in
// the server from the outside.
func (c *Client) supervise(ctx context.Context, stop chan struct{}) {
	for {
		if c.isClosed(ctx, stop) {
			return
		}
		if c.alive() {
			// Nothing to do until this connection dies.
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-c.deadlineSignal():
			}
			continue
		}
		if c.Token() == "" {
			c.waitQuiet(ctx, stop, time.Second)
			continue
		}
		if err := c.ensureConnected(ctx); err != nil {
			if errors.Is(err, ErrAuthExpired) {
				c.emit(Event{Kind: EventError, Err: ErrAuthExpired})
				return
			}
			tries := c.noteFailure(err)
			if tries > c.cfg.MaxRetries {
				c.log.Warn("signalling reconnect gave up for now", "tries", tries, "err", err)
			}
			delay := c.backoff(tries)
			c.log.Debug("signalling reconnect scheduled", "in", delay.String(), "tries", tries)
			c.waitQuiet(ctx, stop, delay)
			continue
		}
		c.noteSuccess()
	}
}

func (c *Client) isClosed(ctx context.Context, stop chan struct{}) bool {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return true
	case <-stop:
		return true
	default:
	}
	return closed
}

func (c *Client) waitQuiet(ctx context.Context, stop chan struct{}, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-stop:
	case <-timer.C:
	}
}

// backoff is the reconnect schedule: 1s doubling to a 30s ceiling. Growth is
// clamped before doubling so a long outage cannot overflow into a negative
// delay.
func (c *Client) backoff(tries int) time.Duration {
	if tries < 1 {
		return c.cfg.BackoffMin
	}
	d := c.cfg.BackoffMin
	for i := 0; i < tries && d < c.cfg.BackoffMax; i++ {
		d *= 2
	}
	if d > c.cfg.BackoffMax {
		return c.cfg.BackoffMax
	}
	return d
}

func (c *Client) noteFailure(err error) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status.Retries++
	c.status.LastError = err.Error()
	return c.status.Retries
}

func (c *Client) noteSuccess() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status.Retries = 0
	c.status.LastError = ""
}

func (c *Client) alive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn != nil
}

// deadlineSignal fires when the current connection dies, so the supervisor
// stops waiting on a socket nobody is using any more.
func (c *Client) deadlineSignal() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return c.conn.die
}

// ensureConnected returns a live connection, dialing if needed.
func (c *Client) ensureConnected(ctx context.Context) error { return c.connect(ctx, nil) }

// connect dials when nothing is live and returns once a connection exists.
//
// A dial already in progress is awaited rather than started a second time. Two
// logins pressed twice, or the supervisor and an API call racing each other,
// would otherwise leave two sockets where the server sees two sessions for one
// device, and the second one wins.
//
// prepare runs under the lock just before this attempt claims the slot, which
// is the hook Login uses to discard a token the server has already rejected.
func (c *Client) connect(ctx context.Context, prepare func()) error {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return ErrClosed
		}
		if c.conn != nil {
			cn := c.conn
			c.mu.Unlock()
			select {
			case <-cn.die:
				// Died between the check and here; loop and dial again.
				continue
			default:
				return nil
			}
		}
		if c.dialWake != nil {
			// Somebody else is dialing. Wait for them to finish, then re-check
			// instead of opening a second socket to the same room.
			wake := c.dialWake
			c.mu.Unlock()
			select {
			case <-wake:
			case <-ctx.Done():
				return ctx.Err()
			}
			continue
		}
		c.dialWake = make(chan struct{})
		if prepare != nil {
			prepare()
		}
		c.mu.Unlock()

		return c.dial(ctx)
	}
}

// dial opens the socket and reads welcome. The caller has already claimed the
// dial slot; dial releases it on the way out, on every path, because a waiter
// that never wakes up is indistinguishable from a hung server.
func (c *Client) dial(ctx context.Context) error {
	defer func() {
		c.mu.Lock()
		c.releaseDialLocked()
		c.mu.Unlock()
	}()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	if c.conn != nil {
		c.mu.Unlock()
		return nil
	}
	target := c.dialTargetLocked()
	anonymous := c.token == ""
	c.mu.Unlock()

	dialCtx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
	defer cancel()

	ws, resp, err := c.upgrader.DialContext(dialCtx, target, nil)
	if err != nil {
		if isNotFound(resp) {
			c.log.Error("server has no signalling endpoint", "path", EndpointPath)
			return fmt.Errorf("信令服务地址不存在，请检查服务器配置: %w", err)
		}
		c.log.Warn("signalling dial failed", "server", c.cfg.Server, "err", err)
		return err
	}

	ws.SetReadLimit(MaxFrameBytes)
	cn := &connection{ws: ws, send: make(chan []byte, 64), die: make(chan struct{}), addr: ws.RemoteAddr().String()}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = ws.Close()
		return ErrClosed
	}
	c.conn = cn
	c.status.Endpoint = cn.addr
	c.mu.Unlock()

	go c.writeLoop(cn)
	// A socket with no token is anonymous: the server sends nothing until login
	// succeeds, so the welcome frame is consumed by the read loop instead of
	// being waited for here. Waiting would stall the login that is the only
	// frame an anonymous connection is allowed to send.
	if !anonymous {
		if err := c.readWelcome(cn); err != nil {
			c.drop(cn, err)
			return err
		}
	}
	go c.readLoop(cn)
	go c.pingLoop(cn)
	c.log.Info("signalling connected", "addr", cn.addr, "server", c.welcomeVersion())
	c.emit(Event{Kind: EventConnected})
	return nil
}

// releaseDialLocked ends the current dial claim and wakes whoever awaited it.
// The caller must hold c.mu.
func (c *Client) releaseDialLocked() {
	if c.dialWake != nil {
		close(c.dialWake)
		c.dialWake = nil
	}
}

func (c *Client) welcomeVersion() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.welcome == nil {
		return ""
	}
	return c.welcome.ServerVersion
}

// dialTargetLocked builds the connection URL. The caller must hold c.mu.
//
// The token is in the query string because the WebSocket handshake cannot carry
// a custom header from every client we might want to support, and this socket
// is loopback-free by design. Nothing that logs a URL may log this one.
func (c *Client) dialTargetLocked() string {
	q := url.Values{}
	q.Set("device_id", c.cfg.DeviceID)
	if c.token != "" {
		q.Set("token", c.token)
	}
	host := cleanHost(c.cfg.Server)
	u := url.URL{Scheme: c.cfg.Scheme, Host: host, Path: path.Clean(EndpointPath), RawQuery: q.Encode()}
	return u.String()
}

// cleanHost drops a scheme the user may have pasted and a trailing slash, and
// supplies the port the scheme implies so a bare "p2p.mhzun.top" reaches 443.
func cleanHost(server string) string {
	s := strings.TrimSpace(server)
	s = strings.TrimPrefix(s, "wss://")
	s = strings.TrimPrefix(s, "ws://")
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimRight(s, "/")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	if strings.Contains(s, ":") && !strings.Contains(s, "]") {
		// A bare IPv6 literal needs brackets before a port can be implied.
		s = "[" + s + "]"
	}
	return s
}

func isNotFound(resp *http.Response) bool {
	return resp != nil && resp.StatusCode == http.StatusNotFound
}

// readWelcome consumes the first frame of an authenticated connection, which is
// the only point where the connection is not yet able to answer requests.
func (c *Client) readWelcome(cn *connection) error {
	_ = cn.ws.SetReadDeadline(time.Now().Add(c.cfg.DialTimeout))
	typ, data, err := cn.ws.ReadMessage()
	if err != nil {
		return fmt.Errorf("等待信令服务欢迎帧失败: %w", err)
	}
	if typ != websocket.TextMessage {
		return errors.New("信令服务返回了非文本帧")
	}
	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return fmt.Errorf("信令服务欢迎帧无法解析: %w", err)
	}
	switch env.Type {
	case TypeWelcome:
		return c.applyWelcome(env)
	case TypeError:
		failure := env.Err
		if failure == nil {
			failure = &Failure{Code: CodeInternal, Message: "信令服务拒绝了连接"}
		}
		if failure.IsAuth() {
			c.clearToken()
			return fmt.Errorf("%w: %w", ErrAuthExpired, failure)
		}
		return failure
	default:
		return fmt.Errorf("信令服务第一帧是 %s，预期 welcome", env.Type)
	}
}

// applyWelcome installs a welcome document. It runs both for the first frame of
// a reconnect and for a welcome that follows a login, so the version check
// cannot be skipped by whichever path the server happens to take.
func (c *Client) applyWelcome(env Envelope) error {
	var welcome Welcome
	if err := decodeInto(env, &welcome); err != nil {
		return err
	}
	if welcome.ProtoVersion != ProtoVersion {
		return fmt.Errorf("信令服务协议版本 %d 与客户端 %d 不匹配", welcome.ProtoVersion, ProtoVersion)
	}

	c.mu.Lock()
	c.welcome = &welcome
	c.room = welcome.Room
	if welcome.Token != "" {
		c.token = welcome.Token
	}
	if welcome.HeartbeatSeconds > 0 {
		c.hb = time.Duration(welcome.HeartbeatSeconds) * time.Second
	}
	c.status.LastSeen = time.Now()
	c.mu.Unlock()

	if welcome.Token != "" && c.cfg.OnTokenChanged != nil {
		c.cfg.OnTokenChanged(welcome.Token, welcome.TokenExpireAt)
	}
	if welcome.Room != nil {
		c.emit(Event{Kind: EventRoomSync, Room: welcome.Room})
	}
	return nil
}

// pingLoop samples the signalling round trip and keeps the idle clock moving.
//
// Either side may ask for a ping, and the client does: without it the RTT the
// status page shows would be the data plane's, which is the one number users
// compare against the tunnel and the one thing a stalled signalling socket
// changes first. The first probe goes out immediately so a freshly connected
// room does not report zero for a whole interval.
func (c *Client) pingLoop(cn *connection) {
	delay := 200 * time.Millisecond
	for {
		select {
		case <-cn.die:
			return
		case <-time.After(delay):
		}
		if err := c.enqueue(cn, TypePing, "", Ping{TS: time.Now().UnixMicro()}); err != nil {
			return
		}
		delay = c.heartbeatInterval()
	}
}

// heartbeatInterval is the server's cadence, with a floor so a misconfigured
// server cannot turn the ping loop into a busy send.
func (c *Client) heartbeatInterval() time.Duration {
	c.mu.Lock()
	hb := c.hb
	c.mu.Unlock()
	if hb < 50*time.Millisecond {
		return 50 * time.Millisecond
	}
	return hb
}

// readLoop is the single reader of the socket.
func (c *Client) readLoop(cn *connection) {
	defer c.drop(cn, nil)

	deadline := time.Now().Add(c.readTimeout())
	for {
		_ = cn.ws.SetReadDeadline(deadline)
		typ, data, err := cn.ws.ReadMessage()
		if err != nil {
			if !websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
				c.log.Debug("signalling read failed", "err", err)
			}
			c.drop(cn, err)
			return
		}
		if typ != websocket.TextMessage {
			c.log.Warn("ignoring non-text signalling frame", "type", typ)
			continue
		}
		// Any frame resets the idle clock, including a relay burst: an
		// informationally quiet connection that is still carrying tunnel traffic
		// is alive, and dropping it would tear down a working tunnel.
		deadline = time.Now().Add(c.readTimeout())
		c.mu.Lock()
		c.status.LastSeen = time.Now()
		c.mu.Unlock()

		var env Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			c.log.Warn("signalling frame rejected", "err", err, "bytes", len(data))
			continue
		}
		if c.dispatch(cn, env) {
			return
		}
	}
}

func (c *Client) readTimeout() time.Duration {
	c.mu.Lock()
	hb := c.hb
	c.mu.Unlock()
	// Three missed heartbeats is the same bar the server applies to us.
	return hb*3 + 5*time.Second
}

// dispatch routes one envelope. It reports whether the connection must stop.
func (c *Client) dispatch(cn *connection, env Envelope) bool {
	switch env.Type {
	case TypeError:
		if env.ID != "" {
			c.resolve(env)
			return false
		}
		// An unaddressed error is about the connection as a whole.
		c.log.Warn("signalling server reported an error", "code", env.Err.Code, "message", env.Err.Error())
		c.emit(Event{Kind: EventError, Err: env.Err})
		if env.Err.IsAuth() {
			c.clearToken()
			return true
		}
		return false

	case TypePing:
		var p Ping
		if err := decodeInto(env, &p); err != nil {
			c.log.Debug("ping frame ignored", "err", err)
			return false
		}
		// Answering is not optional and must not wait on the caller: a pong
		// blocked behind a slow API handler reads as a dead socket to the
		// server and drops a working connection.
		if err := c.enqueue(cn, TypePong, "", Ping{TS: p.TS}); err != nil {
			c.log.Debug("pong not sent", "err", err)
		}
		return false

	case TypePong:
		var p Ping
		if err := decodeInto(env, &p); err == nil && p.TS > 0 {
			rtt := time.Since(time.UnixMicro(p.TS))
			c.mu.Lock()
			if rtt >= 0 {
				c.status.RTT = rtt
			}
			c.mu.Unlock()
		}
		return false

	case TypeRelayRecv:
		c.handleRelay(env)
		return false

	case TypeRoster:
		var r Roster
		if err := decodeInto(env, &r); err != nil {
			c.log.Warn("roster ignored", "err", err)
			return false
		}
		c.emit(Event{Kind: EventRoster, Members: r.Members})
		return false

	case TypeMemberJoin, TypeMemberUpdate, TypeMemberLeave:
		var change MemberChange
		if err := decodeInto(env, &change); err != nil {
			c.log.Warn("member change ignored", "err", err)
			return false
		}
		member := change.Member
		kind := EventMemberUpdate
		switch env.Type {
		case TypeMemberJoin:
			kind = EventMemberJoin
		case TypeMemberLeave:
			kind = EventMemberLeave
		}
		c.emit(Event{Kind: kind, Member: &member})
		return false

	case TypeRoomClosed:
		var closed RoomClosed
		if err := decodeInto(env, &closed); err != nil {
			c.log.Warn("room_closed ignored", "err", err)
			return false
		}
		c.mu.Lock()
		c.room = nil
		c.mu.Unlock()
		c.emit(Event{Kind: EventRoomClosed, Closed: &closed})
		return false

	case TypeKicked:
		var kick Kicked
		if err := decodeInto(env, &kick); err != nil {
			c.log.Warn("kicked ignored", "err", err)
			return false
		}
		c.mu.Lock()
		c.room = nil
		c.mu.Unlock()
		c.emit(Event{Kind: EventKicked, Kick: &kick})
		return false

	case TypePSKUpdated:
		var update PSKUpdated
		if err := decodeInto(env, &update); err != nil {
			c.log.Warn("psk_updated ignored", "err", err)
			return false
		}
		c.mu.Lock()
		if c.room != nil {
			clone := *c.room
			clone.PSKGeneration = update.PSKGeneration
			c.room = &clone
		}
		c.mu.Unlock()
		c.emit(Event{Kind: EventPSKUpdated, PSK: &update})
		return false

	case TypeWelcome:
		// A welcome mid-session means the server re-identified us: after a
		// login on a socket that was already open, or after it rotated the
		// token. Take the room and feature set from it and let the caller
		// resync. A version we cannot speak is fatal for this socket, not
		// merely informative, because every later frame would be guesswork.
		if err := c.applyWelcome(env); err != nil {
			c.log.Error("signalling welcome rejected", "err", err)
			c.emit(Event{Kind: EventError, Err: err})
			return true
		}
		return false
	}

	if strings.HasSuffix(env.Type, TypeAckSuffix) {
		c.resolve(env)
		return false
	}
	c.log.Debug("unhandled signalling frame", "type", env.Type)
	return false
}

// handleRelay decodes and forwards a relayed data-plane frame.
func (c *Client) handleRelay(env Envelope) {
	var recv RelayRecvReq
	if err := decodeInto(env, &recv); err != nil {
		c.log.Warn("relay frame ignored", "err", err)
		return
	}
	raw, err := FrameBytes(recv.Frame)
	if err != nil {
		c.log.Debug("relay frame rejected", "err", err, "from", recv.From)
		return
	}
	if c.cfg.OnRelay == nil {
		c.log.Debug("relay frame dropped, no receiver attached", "from", recv.From)
		return
	}
	c.cfg.OnRelay(recv.From, raw)
}

// resolve hands a response to the goroutine waiting on its request id.
func (c *Client) resolve(env Envelope) {
	c.pendingMu.Lock()
	ch := c.pending[env.ID]
	delete(c.pending, env.ID)
	c.pendingMu.Unlock()
	if ch == nil {
		// A response for a request that already timed out. Keeping it would
		// mean leaking a channel per abandoned call.
		c.log.Debug("signalling response has no waiting request", "type", env.Type, "id", env.ID)
		return
	}
	select {
	case ch <- env:
	default:
	}
}

func (c *Client) failPending(err error) {
	c.pendingMu.Lock()
	pending := c.pending
	c.pending = map[string]chan Envelope{}
	c.pendingMu.Unlock()
	for _, ch := range pending {
		select {
		case ch <- Envelope{Type: TypeError, Err: &Failure{Code: CodeInternal, Message: err.Error()}}:
		default:
		}
	}
}

// drop ends a connection and wakes everyone waiting on it.
func (c *Client) drop(cn *connection, err error) {
	cn.kill()
	_ = cn.ws.Close()

	c.mu.Lock()
	current := c.conn == cn
	if current {
		c.conn = nil
	}
	c.mu.Unlock()
	if !current {
		// A stale reader for a connection we already replaced. Dropping the new
		// one because of it is how one flaky socket takes down the next three.
		return
	}
	if err != nil {
		c.mu.Lock()
		c.status.LastError = err.Error()
		c.mu.Unlock()
	}
	c.failPending(ErrNotConnected)
	c.log.Info("signalling disconnected", "err", err)
	c.emit(Event{Kind: EventDisconnected, Err: err})
}

func (c *Client) clearToken() {
	c.mu.Lock()
	c.token = ""
	c.mu.Unlock()
}

func (c *Client) emit(ev Event) {
	if c.cfg.OnEvent == nil {
		return
	}
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	c.cfg.OnEvent(ev)
}

// writeLoop is the single writer, because the WebSocket protocol forbids
// interleaving two frames.
func (c *Client) writeLoop(cn *connection) {
	for {
		select {
		case <-cn.die:
			return
		case frame := <-cn.send:
			_ = cn.ws.SetWriteDeadline(time.Now().Add(c.cfg.DialTimeout))
			// TextMessage keeps the frame minimal-length encoded, which Chromium
			// requires; gorilla picks the shortest header on its own.
			if err := cn.ws.WriteMessage(websocket.TextMessage, frame); err != nil {
				c.log.Debug("signalling write failed", "err", err)
				c.drop(cn, err)
				return
			}
		}
	}
}

// enqueue marshals and queues one frame.
func (c *Client) enqueue(cn *connection, typ, id string, data any) error {
	env := Envelope{Type: typ, ID: id}
	if data != nil {
		env.Data = mustJSON(data)
	}
	frame, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("信令帧编码失败: %w", err)
	}
	if len(frame) > MaxFrameBytes {
		return fmt.Errorf("信令帧 %d 字节，超过 %d 上限", len(frame), MaxFrameBytes)
	}
	select {
	case <-cn.die:
		return ErrNotConnected
	case cn.send <- frame:
		return nil
	default:
		// The writer is behind. Failing here rather than growing the queue is a
		// deliberate choice: a backlog of relay frames against a server that is
		// not reading is memory we cannot pay for, and the data plane treats a
		// failed send as a reason to re-probe the direct path.
		return errors.New("信令发送队列已满")
	}
}

// request sends one frame and waits for its response.
func (c *Client) request(ctx context.Context, typ string, body any, out any) error {
	if err := c.ensureConnected(ctx); err != nil {
		return err
	}
	c.mu.Lock()
	cn := c.conn
	c.mu.Unlock()
	if cn == nil {
		return ErrNotConnected
	}

	id := fmt.Sprintf("r-%d", c.nextID.Add(1))
	ch := make(chan Envelope, 1)
	c.pendingMu.Lock()
	c.pending[id] = ch
	c.pendingMu.Unlock()

	if err := c.enqueue(cn, typ, id, body); err != nil {
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return err
	}

	timeout := c.cfg.RequestTimeout
	if until, has := ctx.Deadline(); has {
		// The shell already budgets 25 or 30 seconds for a room call. Taking the
		// tighter of the two means a caller's deadline is never silently
		// extended by our default.
		if left := time.Until(until); left < timeout {
			timeout = left
		}
	}
	if timeout <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-cn.die:
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return ErrNotConnected
	case <-ctx.Done():
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return ctx.Err()
	case <-timer.C:
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return fmt.Errorf("信令服务 %s 请求超时", typ)
	case env := <-ch:
		if env.Type == TypeError || env.Err != nil {
			if env.Err != nil && env.Err.IsAuth() {
				c.clearToken()
			}
			if env.Err == nil {
				return fmt.Errorf("信令服务 %s 请求失败", typ)
			}
			return env.Err
		}
		if out == nil {
			return nil
		}
		if len(env.Data) == 0 {
			return nil
		}
		return json.Unmarshal(env.Data, out)
	}
}

// Login authenticates and keeps the resulting token.
//
// A connection already up is reused: the socket does not need to be
// re-established to change accounts, and the server replaces the session in
// place, which is what makes a re-login from the shell's "switch account"
// button instant.
func (c *Client) Login(ctx context.Context, username, password, nickname string) (*LoginAck, error) {
	if strings.TrimSpace(username) == "" || password == "" {
		return nil, errors.New("用户名或密码不能为空")
	}
	if err := c.dialForLogin(ctx); err != nil {
		return nil, err
	}
	var ack LoginAck
	if err := c.request(ctx, TypeLogin, LoginReq{
		Username: strings.TrimSpace(username),
		Password: password,
		Nickname: strings.TrimSpace(nickname),
	}, &ack); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.token = ack.Token
	if c.welcome == nil {
		c.welcome = &Welcome{MemberID: ack.MemberID, Nickname: ack.Nickname, ProtoVersion: ProtoVersion}
	} else {
		w := *c.welcome
		w.MemberID = ack.MemberID
		w.Nickname = ack.Nickname
		c.welcome = &w
	}
	c.mu.Unlock()
	if ack.Token != "" && c.cfg.OnTokenChanged != nil {
		c.cfg.OnTokenChanged(ack.Token, ack.ExpiresAt)
	}
	c.log.Info("signed in to signalling", "member", ack.MemberID, "server", c.cfg.Server)
	return &ack, nil
}

// dialForLogin opens an anonymous socket when nothing is live.
//
// The stored token is dropped first. A user who is logging in by hand is the
// one case where an old token is not evidence of a session: keeping it would
// make the server reject the connection before the credentials are ever seen,
// and a correct password would appear to fail.
func (c *Client) dialForLogin(ctx context.Context) error {
	return c.connect(ctx, func() { c.token = "" })
}

// CreateRoom opens a room and returns the server's copy of it.
func (c *Client) CreateRoom(ctx context.Context, req RoomCreateReq) (*Room, error) {
	if req.MaxMembers <= 0 {
		req.MaxMembers = 8
	}
	var ack struct {
		Room Room `json:"room"`
	}
	if err := c.request(ctx, TypeRoomCreate, req, &ack); err != nil {
		return nil, err
	}
	c.setRoom(&ack.Room)
	return &ack.Room, nil
}

// JoinRoom enters by invite code.
func (c *Client) JoinRoom(ctx context.Context, req RoomJoinReq) (*Room, error) {
	if !ValidInviteCode(strings.TrimSpace(req.Code)) {
		return nil, errors.New("邀请码格式不正确")
	}
	req.Code = strings.ToUpper(strings.TrimSpace(req.Code))
	var ack struct {
		Room Room `json:"room"`
	}
	if err := c.request(ctx, TypeRoomJoin, req, &ack); err != nil {
		return nil, err
	}
	c.setRoom(&ack.Room)
	return &ack.Room, nil
}

// LeaveRoom drops the seat. The room is cleared even if the server refused, so
// a failed round trip cannot leave the caller believing it is still in a room
// it has locally torn down.
func (c *Client) LeaveRoom(ctx context.Context) error {
	err := c.request(ctx, TypeRoomLeave, RoomLeaveReq{}, nil)
	c.setRoom(nil)
	return err
}

// RenameRoom changes the display name; owner or admin only.
func (c *Client) RenameRoom(ctx context.Context, name string) error {
	return c.request(ctx, TypeRoomRename, RoomRenameReq{Name: name}, nil)
}

// RotatePSK installs a new room password. An empty argument asks the server to
// generate one.
func (c *Client) RotatePSK(ctx context.Context, psk string) (*PSKRotateAck, error) {
	var ack PSKRotateAck
	if err := c.request(ctx, TypePSKRotate, PSKRotateReq{PSK: psk}, &ack); err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.room != nil {
		clone := *c.room
		clone.PSKGeneration = ack.PSKGeneration
		c.room = &clone
	}
	c.mu.Unlock()
	return &ack, nil
}

// Presence publishes what we learned about our own addresses.
func (c *Client) Presence(ctx context.Context, req PresenceReq) error {
	return c.request(ctx, TypePresence, req, nil)
}

// Roster asks for the current member list.
func (c *Client) Roster(ctx context.Context) ([]Member, error) {
	var roster Roster
	if err := c.request(ctx, TypeRosterGet, RosterGetReq{}, &roster); err != nil {
		return nil, err
	}
	return roster.Members, nil
}

// Kick removes a member for this session.
func (c *Client) Kick(ctx context.Context, memberID, reason string) error {
	return c.request(ctx, TypeMemberKick, MemberKickReq{MemberID: memberID, Reason: reason}, nil)
}

// Ban removes a member and blocks the next join.
func (c *Client) Ban(ctx context.Context, memberID string, permanent bool, reason string) error {
	return c.request(ctx, TypeMemberBan, MemberBanReq{MemberID: memberID, Permanent: permanent, Reason: reason}, nil)
}

// Unban lifts a ban.
func (c *Client) Unban(ctx context.Context, memberID string) error {
	return c.request(ctx, TypeMemberUnban, MemberUnbanReq{MemberID: memberID}, nil)
}

// SetRole promotes or demotes a member.
func (c *Client) SetRole(ctx context.Context, memberID, role string) error {
	if role != RoleAdmin && role != RoleMember {
		return errors.New("角色只能是 admin 或 member")
	}
	return c.request(ctx, TypeMemberRole, MemberRoleReq{MemberID: memberID, Role: role}, nil)
}

func (c *Client) setRoom(room *Room) {
	c.mu.Lock()
	c.room = room
	c.mu.Unlock()
	c.emit(Event{Kind: EventRoomSync, Room: room})
}

// SendRelay carries one data-plane frame to a member through the server. It
// satisfies the data plane's relay interface, which is why no netcore type
// appears in this package.
//
// The call does not wait for a response: a relayed frame is latency-critical
// tunnel traffic, and waiting for an acknowledgement the protocol does not
// require would add a round trip to every packet.
func (c *Client) SendRelay(toSessionID string, frame []byte) error {
	if len(frame) == 0 || len(frame) > MaxRelayBytes {
		return fmt.Errorf("中继帧长度 %d 不合法", len(frame))
	}
	c.mu.Lock()
	cn := c.conn
	c.mu.Unlock()
	if cn == nil {
		return ErrNotConnected
	}
	return c.enqueue(cn, TypeRelaySend, fmt.Sprintf("q-%d", c.nextID.Add(1)),
		RelaySendReq{To: toSessionID, Frame: EncodeFrame(frame)})
}

// Available reports whether a relayed frame could get through right now, which
// lets the planner skip the relay attempt when the socket is already down.
func (c *Client) Available() bool {
	if !c.alive() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.welcome == nil {
		return true
	}
	return c.welcome.Features.RelayAllowed()
}
