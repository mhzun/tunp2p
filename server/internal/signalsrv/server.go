package signalsrv

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"tunp2p/server/internal/accounts"
	"tunp2p/server/internal/logging"
	"tunp2p/server/internal/signaling"
)

// shutdownGrace is how long Close waits for socket teardown. The Python shell
// kills the core after a few seconds anyway, and a signalling server that hangs
// on exit teaches an operator nothing.
const shutdownGrace = 3 * time.Second

// Config is the server's tunables. Every duration here is a protocol promise:
// Heartbeat is advertised in welcome and both sides' idle clocks are derived from
// it, so a test that shortens it must not be surprised when the client follows.
type Config struct {
	// DataDir holds signal.json. Required.
	DataDir string
	// Version is reported in welcome and /healthz.
	Version string

	Heartbeat   time.Duration
	IdleTimeout time.Duration
	// SeatRetention and OwnerGrace are §4's disconnect timers.
	SeatRetention time.Duration
	OwnerGrace    time.Duration
	TokenTTL      time.Duration

	RelayBytesPerSecond  int
	RelayFramesPerSecond int
}

func (c *Config) withDefaults() {
	if c.Version == "" {
		c.Version = "0.1.0"
	}
	if c.Heartbeat <= 0 {
		c.Heartbeat = signaling.DefaultHeartbeat
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = signaling.DefaultIdleTimeout
	}
	if c.SeatRetention <= 0 {
		c.SeatRetention = seatRetention
	}
	if c.OwnerGrace <= 0 {
		c.OwnerGrace = ownerGrace
	}
	if c.TokenTTL <= 0 {
		c.TokenTTL = DefaultTokenTTL
	}
	if c.RelayBytesPerSecond <= 0 {
		c.RelayBytesPerSecond = 2 << 20
	}
	if c.RelayFramesPerSecond <= 0 {
		c.RelayFramesPerSecond = 2000
	}
}

// Stats is the /stats document. It counts, and deliberately does not name: no
// username, room or member id appears here, because this endpoint has no
// authentication.
type Stats struct {
	Connections   int    `json:"connections"`
	Rooms         int    `json:"rooms"`
	RelayFrames   int64  `json:"relay_frames"`
	UptimeSeconds int64  `json:"uptime_seconds"`
	Version       string `json:"version"`
	ProtoVersion  int    `json:"proto_version"`
}

// Server is one signalling service. It is safe for concurrent use: the only
// mutable state lives behind the hub and registry locks, or behind the atomic
// counters below.
type Server struct {
	cfg   Config
	log   *logging.Logger
	accounts accounts.Store
	rooms *registry
	hub   *hub

	upgrader websocket.Upgrader

	relayFrames atomic.Int64
	started     time.Time
	closing     atomic.Bool

	wg sync.WaitGroup
}

// New returns a server that has not accepted connections yet.
//
// The account store is injected rather than opened here: which backend holds the logins
// (MySQL on the operator's box, one JSON file on a private one) is the caller's call,
// and signalling must not care about it.
func New(cfg Config, store accounts.Store) (*Server, error) {
	cfg.withDefaults()
	s := &Server{
		cfg:     cfg,
		log:     logging.With("comp", "signalsrv"),
		accounts: store,
		hub:     newHub(),
		started: time.Now(),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
		},
	}
	s.rooms = newRegistry(s)
	s.rooms.start()
	s.log.Info("signalling server ready", "version", cfg.Version, "heartbeat", cfg.Heartbeat.String())
	return s, nil
}

func (s *Server) version() string { return s.cfg.Version }

// KickMember disconnects every live socket belonging to one member id.
func (s *Server) KickMember(memberID string) int {
	if memberID == "" {
		return 0
	}
	return s.hub.closeMember(memberID)
}

// Sessions is the console's view of who is connected right now, with the room code
// filled in from the registry (the session itself does not know about rooms).
func (s *Server) Sessions() []SessionInfo {
	out := s.hub.identities()
	for i := range out {
		if out[i].MemberID == "" {
			continue
		}
		if rm, ok := s.rooms.inRoom(out[i].MemberID); ok {
			out[i].RoomCode = rm.code
		}
	}
	return out
}

// signToken mints a session token bound to the connection's device id.
func (s *Server) signToken(memberID, deviceID string) (Token, error) {
	return SignToken(s.accounts.SigningSecret(), memberID, deviceID, s.cfg.TokenTTL)
}

// Handler is the HTTP surface: the WebSocket endpoint plus the two unauthenticated
// observation routes §9 asks for. Everything else is a 404, including a path with
// a different protocol version, which is how a client that speaks v2 is stopped
// before it can mis-parse a v1 frame.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/healthz":
			s.handleHealth(w, r)
		case r.URL.Path == "/stats":
			s.handleStats(w, r)
		case strings.HasPrefix(r.URL.Path, "/tunp2p/"):
			s.handleSignal(w, r)
		default:
			s.handleNotFound(w, r)
		}
	})
}

// HTTPServer wires the handler into a net/http server.
//
// ErrorLog goes to the structured logger rather than the default one: the default
// is a plain stderr writer that would interleave unformatted lines with the JSON
// the parent process parses, and no request line — which is where a token in the
// query string would appear — is ever written here.
func (s *Server) HTTPServer() *http.Server {
	return &http.Server{
		Handler:           s.Handler(),
		ErrorLog:          log.New(logWriter{log: s.log}, "", 0),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

// logWriter adapts an io.Writer sink to the structured logger.
type logWriter struct{ log *logging.Logger }

func (w logWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if msg != "" {
		w.log.Warn("http server", "msg", msg)
	}
	return len(p), nil
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": s.version()})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, s.Stats())
}

// Stats snapshots the counters.
func (s *Server) Stats() Stats {
	return Stats{
		Connections:   s.hub.count(),
		Rooms:         s.rooms.roomCount(),
		RelayFrames:   s.relayFrames.Load(),
		UptimeSeconds: int64(time.Since(s.started).Seconds()),
		Version:       s.version(),
		ProtoVersion:  signaling.ProtoVersion,
	}
}

func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusNotFound, map[string]string{
		"status":   "not_found",
		"message":  "信令服务地址不存在",
		"endpoint": signaling.EndpointPath,
	})
}

// handleSignal is the upgrade path, and the only place a token is ever read.
func (s *Server) handleSignal(w http.ResponseWriter, r *http.Request) {
	want := fmt.Sprintf("/tunp2p/v%d/signal", signaling.ProtoVersion)
	if r.URL.Path != want {
		s.handleNotFound(w, r)
		return
	}
	query := r.URL.Query()
	deviceID := strings.TrimSpace(query.Get("device_id"))
	if !validDeviceID(deviceID) {
		// device_id is what makes a stolen token useless elsewhere, so a
		// connection that cannot supply one is refused before a socket exists.
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"status":  "bad_request",
			"message": "缺少 device_id 参数",
		})
		return
	}
	if s.closing.Load() {
		// Refusing the upgrade rather than accepting and dropping it is what keeps
		// Close's wait bounded: a client that reconnects the instant it is
		// disconnected would otherwise keep adding sessions to the waitgroup that
		// Close is blocked on, forever.
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status":  "shutting_down",
			"message": "信令服务正在关闭",
		})
		return
	}
	if !websocket.IsWebSocketUpgrade(r) {
		s.handleNotFound(w, r)
		return
	}

	ws, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		// Upgrade has already written the response. The URL is never logged: it
		// carries the token.
		s.log.Warn("websocket upgrade failed", "err", err)
		return
	}
	s.adopt(ws, deviceID, query.Get("token"))
}

// adopt turns an upgraded socket into a session.
//
// The token is verified and the identity assigned before the session goroutines
// start, so the read loop's welcome is built from fields no other goroutine can
// be writing.
func (s *Server) adopt(ws *websocket.Conn, deviceID, rawToken string) {
	if rawToken == "" {
		s.newSession(ws, deviceID).begin()
		return
	}
	cn := s.newSession(ws, deviceID)
	claims, err := VerifyToken(s.accounts.SigningSecret(), rawToken, deviceID)
	if err == nil {
		if acct, ok := s.accounts.UsernameOf(claims.MemberID); ok {
			cn.authed = true
			cn.memberID = acct.MemberID
			cn.username = acct.Username
			cn.nickname = acct.Nickname
			cn.publishIdentity()
			// Re-attach before serve() writes welcome, so a reconnect after a blip
			// is answered with the room the member still holds.
			s.rooms.attach(acct.MemberID, cn)
			cn.begin()
			return
		}
		// A token for an account this store does not have: the file was replaced
		// under us, or the secret outlived the data it signed.
		cn.log.Warn("token names an unknown member", "member", claims.MemberID)
	} else {
		cn.log.Debug("token refused", "err", err)
	}
	cn.pushFrame(signaling.Envelope{Type: signaling.TypeError, Err: failure(signaling.CodeAuthExpired)})
	// §3: 4401 means "clear the stored token and show the login screen again",
	// which is the only thing that stops a reconnect loop against a dead session.
	cn.closeLater(signaling.CloseAuthExpired, "auth expired")
	cn.begin()
}

// Close stops the janitor, tells every room it is going away and waits briefly
// for the sockets to drain. The listener belongs to the caller; main closes it.
func (s *Server) Close() error {
	if !s.closing.CompareAndSwap(false, true) {
		return nil
	}
	s.log.Info("signalling server shutting down", "connections", s.hub.count())
	s.rooms.stopSweep()
	// Dissolving first, so the room members are the ones who receive
	// server_shutdown; leftovers (logged in, no room) are closed by the hub sweep.
	s.rooms.shutdown("server_shutdown")
	for _, cn := range s.hub.snapshot() {
		cn.closeLater(websocket.CloseGoingAway, "server shutdown")
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(shutdownGrace):
		s.log.Warn("sessions still open after shutdown window", "seconds", int(shutdownGrace.Seconds()))
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// validDeviceID bounds the identifier a client claims, in the query string and in
// the token payload alike.
func validDeviceID(s string) bool {
	if s == "" || len(s) > maxDeviceIDRunes || strings.ContainsAny(s, " \t") {
		return false
	}
	return !hasControl(s)
}
