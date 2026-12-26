package httpapi

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"tunp2p/core/internal/logging"
)

// ErrUnauthorized is the phrase the shell shows when the token does not match.
// It is deliberately generic: the token comes from the launcher, so a mismatch
// means the process pair has drifted apart, not that the user typed something
// wrong.
var ErrUnauthorized = errors.New("核心令牌校验失败，请重启客户端")

// UserMessager is an error that can provide a message suitable for showing
// directly to end users. winexec.Error satisfies it structurally.
type UserMessager interface {
	UserMessage() string
}

// StatusError is the shape an engine error may have to control how it is
// rendered. The signalling package's Failure satisfies it structurally, which
// is why this interface is declared here instead of importing that package.
//
// An error that does not implement it is reported as a 500 with its own text,
// on the convention that errors in this program are written to be shown to the
// user; anything that should not be surfaced has to say so by implementing
// this interface.
type StatusError interface {
	error
	HTTPStatus() int
}

// Config is the process-level contract: what to bind, what guards to apply,
// and who answers.
type Config struct {
	// Listen must resolve to a loopback address. A non-loopback bind is refused
	// in New, not at request time: an open port here is an open tunnel control
	// panel with no authentication beyond a token that any local process can
	// read from the command line.
	Listen string
	// Token is the per-session secret handed over by the launcher in
	// --core-token. Empty means the API is unauthenticated, which is only
	// allowed when TUNP2P_CORE_DEV=1 is set in the environment.
	Token string

	Director Director
	// DataDir is where logs and the config live; used for the log export.
	DataDir string

	// ReadHeaderTimeout, WriteTimeout and IdleTimeout bound the HTTP server.
	// The shell's own client times out at 10 or 15 seconds, so these are larger
	// rather than smaller: a request the shell has already given up on is worse
	// than one that finishes late.
	ReadHeaderTimeout time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration

	// MaxBodyBytes caps a request body. Sharing paths and room names are short;
	// anything larger is either a bug or an attempt to make us allocate.
	MaxBodyBytes int64

	// DiagnoseTimeout bounds the self-test, which the shell allows 90 seconds
	// for. It is here because the engine needs a deadline to stop checking.
	DiagnoseTimeout time.Duration

	// FixTimeout bounds one repair attempt (POST /api/diagnose/fix). A fix runs
	// at most a couple of helper commands, so it gets far less than the
	// self-test; the shell's own call timeout is still the outer bound.
	FixTimeout time.Duration

	Log *logging.Logger
}

// Server is the listener, its middleware, and the event hub.
type Server struct {
	cfg      Config
	log      *logging.Logger
	hub      *Hub
	httpSrv  *http.Server
	pid      int
	mu       sync.Mutex
	shutdown bool
	started  bool
}

// New validates the configuration and prepares the server without listening.
func New(cfg Config) (*Server, error) {
	if cfg.DiagnoseTimeout <= 0 {
		cfg.DiagnoseTimeout = 90 * time.Second
	}
	if cfg.FixTimeout <= 0 {
		cfg.FixTimeout = 45 * time.Second
	}
	if cfg.ReadHeaderTimeout <= 0 {
		cfg.ReadHeaderTimeout = 10 * time.Second
	}
	if cfg.WriteTimeout <= 0 {
		// Zero would mean "no deadline" for http.Server, which lets a stalled
		// client hold a connection forever.
		cfg.WriteTimeout = 120 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 120 * time.Second
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 1 << 20
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:17899"
	}
	if cfg.Log == nil {
		cfg.Log = logging.With("comp", "httpapi")
	}
	if cfg.Director == nil {
		return nil, errors.New("本地 API 需要一个 Director")
	}
	// A loopback host is a literal string test, not a lookup: resolving
	// "localhost" through the system would let a hostile hosts file turn the
	// bind into an exposed one.
	host, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("本地 API 地址 %s 不合法: %w", cfg.Listen, err)
	}
	if !isLoopbackHost(host) {
		return nil, fmt.Errorf("本地 API 只允许监听回环地址，%s 不符合", host)
	}
	if port == "0" || strings.TrimSpace(port) == "" {
		return nil, errors.New("本地 API 端口不能为 0")
	}
	if strings.TrimSpace(cfg.Token) == "" && os.Getenv("TUNP2P_CORE_DEV") == "" {
		return nil, errors.New("本地 API 缺少令牌，只有开发模式才允许匿名")
	}

	s := &Server{cfg: cfg, log: cfg.Log, pid: os.Getpid()}
	s.hub = newHub(cfg.Director, cfg.Log)
	mux := http.NewServeMux()
	s.routes(mux)
	s.httpSrv = &http.Server{
		Addr:              cfg.Listen,
		Handler:           s.middleware(mux),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		ErrorLog:          stdlog.New(&stderrSink{log: s.log}, "", 0),
	}
	return s, nil
}

// isLoopbackHost accepts the three spellings a local client can legitimately
// put in a Host header and nothing else.
func isLoopbackHost(host string) bool {
	switch strings.ToLower(strings.Trim(host, "[]")) {
	case "127.0.0.1", "localhost", "::1", "0.0.0.0":
		// 0.0.0.0 is listed only so an empty bind defaults to the refusal in
		// New; it is never accepted as a listen address.
		return host != "0.0.0.0"
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// Hub is the WebSocket fan-out, exposed so the engine can push a frame without
// going through the Events channel.
func (s *Server) Hub() *Hub { return s.hub }

// Serve binds and blocks until the context is cancelled or Shutdown is called.
func (s *Server) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("本地 API 监听 %s 失败: %w", s.cfg.Listen, err)
	}
	s.mu.Lock()
	s.started = true
	s.mu.Unlock()

	go s.hub.Run(ctx)
	s.log.Info("local api listening", "addr", ln.Addr().String())
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.Shutdown(shutdownCtx)
	}()
	if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Addr is the bound address, useful when the port was left to the system.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started {
		return s.cfg.Listen
	}
	return s.httpSrv.Addr
}

// Shutdown stops accepting connections and releases the hub.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	already := s.shutdown
	s.shutdown = true
	s.mu.Unlock()
	if already {
		return nil
	}
	s.hub.close()
	err := s.httpSrv.Shutdown(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		// A hung keep-alive must not stop the process from exiting; the shell
		// only waits six seconds before it kills us anyway.
		s.log.Warn("forcing http close after shutdown deadline")
		return s.httpSrv.Close()
	}
	return err
}

// middleware wraps every handler with the recovery, host and token guards.
func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("handler panicked", "path", r.URL.Path, "panic", fmt.Sprint(rec))
				writeError(w, http.StatusInternalServerError, "核心内部错误")
			}
		}()

		if r.URL.Path != "/healthz" {
			if !s.allowedHost(r) {
				s.log.Warn("rejected a request with a foreign host", "host", r.Host)
				writeError(w, http.StatusBadRequest, "请求来源不被允许")
				return
			}
			if !s.validToken(r) {
				writeError(w, http.StatusUnauthorized, ErrUnauthorized.Error())
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// allowedHost blocks DNS rebinding. The token alone is not enough: a page
// loaded through a hostname that resolves here can make same-origin requests
// to us, and the browser adds no header we could reject on that basis.
func (s *Server) allowedHost(r *http.Request) bool {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		return false
	}
	return isLoopbackHost(host)
}

// validToken compares the caller's token against ours without branching on the
// first differing byte.
//
// The digest step is not there for password strength: it lets two values of
// different length be compared in constant time, which ConstantTimeCompare on
// its own does not do.
func (s *Server) validToken(r *http.Request) bool {
	if s.cfg.Token == "" {
		return true
	}
	got := r.Header.Get("X-Core-Token")
	if got == "" && r.URL.Path == eventPath {
		// The WebSocket handshake cannot carry a custom header, so the shell
		// puts the token in the query string. It is not logged: the access log
		// below records the path only.
		got = r.URL.Query().Get("token")
	}
	return tokensMatch(s.cfg.Token, got)
}

func tokensMatch(want, got string) bool {
	if want == "" {
		return got == ""
	}
	sumWant := sha256.Sum256([]byte(want))
	sumGot := sha256.Sum256([]byte(got))
	return subtle.ConstantTimeCompare(sumWant[:], sumGot[:]) == 1
}

// decodeJSON reads one request body. A body that is absent is not an error for
// the endpoints that have no required fields, which is what lets the shell send
// `{}` or nothing at all for room/leave.
func (s *Server) decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if dst == nil {
		return true
	}
	if r.ContentLength == 0 {
		return true
	}
	body := http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes)
	if err := json.NewDecoder(body).Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return true
		}
		writeError(w, http.StatusBadRequest, "请求内容格式不正确")
		return false
	}
	return true
}

// pathSegment returns the n-th non-empty component of a path, so the handlers
// can read /api/members/{id}/kick without a routing library.
func pathSegment(p string, n int) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	if n < 0 || n >= len(parts) {
		return ""
	}
	return parts[n]
}

// queryInt reads an integer query parameter with a floor and a ceiling, both of
// which matter because these numbers size a response the shell renders in the
// UI.
func queryInt(r *http.Request, key string, def, min, max int) int {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if n < min {
		return min
	}
	if n > max {
		return max
	}
	return n
}

// writeJSON sends one object. The shell parses the body as JSON on every
// success path, so a 200 with a non-JSON body is a bug rather than a
// convenience.
func writeJSON(w http.ResponseWriter, status int, v any) {
	// Escape <, > and & so a room name or nickname that contains "</script>"
	// cannot break the frontend's inline JSON handling. The frontend escapes on
	// render anyway; this closes the second path.
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if v == nil {
		return
	}
	buf, err := marshalJSON(v)
	if err != nil {
		// The headers are already out, so the only way to signal failure is to
		// stop mid-body. The shell treats an unparsable response as an error.
		_, _ = w.Write([]byte(`{"error":"响应编码失败"}`))
		return
	}
	_, _ = w.Write(buf)
}

// writeError is the documented failure shape: {"error": "<中文短语>"}.
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

// marshalJSON encodes with HTML escaping left on, which is the default and the
// point: the payload can carry attacker-controlled text.
func marshalJSON(v any) ([]byte, error) { return json.Marshal(v) }

// respondErr maps an engine error onto the wire.
func (s *Server) respondErr(w http.ResponseWriter, r *http.Request, err error) {
	var statusErr StatusError
	if errors.As(err, &statusErr) {
		status := statusErr.HTTPStatus()
		if status < 400 {
			status = http.StatusInternalServerError
		}
		msg := statusErr.Error()
		if msg == "" {
			msg = "操作失败，请重试"
		}
		writeError(w, status, msg)
		return
	}
	// winexec errors carry a UserMessage() that explains antivirus blocking,
	// permission denial, etc. in plain Chinese.
	var um UserMessager
	if errors.As(err, &um) {
		s.log.Warn("api call failed", "path", r.URL.Path, "err", err)
		writeError(w, http.StatusInternalServerError, um.UserMessage())
		return
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusGatewayTimeout, "信令服务响应超时")
	case errors.Is(err, context.Canceled):
		writeError(w, http.StatusServiceUnavailable, "请求已取消")
	default:
		s.log.Warn("api call failed", "path", r.URL.Path, "err", err)
		msg := err.Error()
		if msg == "" {
			msg = "内部错误，请重试"
		}
		writeError(w, http.StatusInternalServerError, msg)
	}
}

// stderrSink forwards the standard library's server diagnostics into the
// structured logger. Left to itself the http package writes plain lines to
// stderr, and the shell's log file is one JSON object per line.
type stderrSink struct{ log *logging.Logger }

func (s *stderrSink) Write(p []byte) (int, error) {
	text := strings.TrimRight(string(p), "\n")
	if text != "" {
		s.log.Debug("http server", "detail", text)
	}
	return len(p), nil
}
