// Package app is the engine behind the local API.
//
// It owns the signalling client, the data plane, the virtual interface and every
// side effect on the machine, and it translates what those report into the shapes
// docs/core-api.md promises the shell. Nothing here knows about HTTP: the httpapi
// package calls these methods, and this package pushes events back through one
// channel.
//
// Three rules hold the layer together.
//
// The room's identity lives in netcore.SessionParams, which is fixed when the
// endpoint is built. Changing the password therefore means a new endpoint rather
// than a setter, and that is also what keeps a half-rotated session from
// existing: the tunnel either speaks the current password or it is gone.
//
// No value that came from another member reaches a command line. Share aliases
// and nicknames are untrusted text; everything that touches Windows goes through
// the share package, which passes values in the child's environment.
//
// The token and the room password stay in memory. Neither is written to
// config.json and neither is logged: the shell can log in again on its own, and a
// password on disk would be readable by any process running as this user.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tunp2p/core/internal/config"
	"tunp2p/core/internal/diag"
	"tunp2p/core/internal/dnsx"
	"tunp2p/core/internal/httpapi"
	"tunp2p/core/internal/logging"
	"tunp2p/core/internal/netcore"
	"tunp2p/core/internal/quality"
	"tunp2p/core/internal/share"
	"tunp2p/core/internal/signaling"
	"tunp2p/core/internal/stunx"
	"tunp2p/core/internal/sysinfo"
	"tunp2p/core/internal/traffic"
	"tunp2p/core/internal/tun"
	"tunp2p/core/internal/vault"
)

// The two application channels the data plane carries. netcore accepts exactly
// these kind bytes, so a room has one line the user reads and one line only the
// core reads.
const (
	kindChat   byte = 1
	kindNotice byte = 2
)

// machinePrefix marks a notice as core-to-core traffic. A notice carrying it never
// reaches the chat panel; it is how share lists travel between members, because
// the signalling server does not store them.
const machinePrefix = "tunp2p:share:v1 "

const (
	// statusInterval is the sampling rate the contract asks the status event to
	// keep, and the rate the tray icon and the traffic graph are drawn at.
	statusInterval = time.Second
	// transferInterval is how often open SMB files are polled. It is deliberately
	// slow: each poll costs a PowerShell run, and an idle machine shares nothing
	// anyway.
	transferInterval = 10 * time.Second
	// announceInterval is how often our share list is re-flooded, which is also
	// how long a member may be offline before its shares expire from our view.
	announceInterval = 60 * time.Second

	eventQueue   = 256
	sigEventBuff = 128

	// maxChatLines bounds the in-memory transcript. The frontend asks for a
	// hundred at a time; anything older than a few screens is history nobody can
	// scroll to anyway.
	maxChatLines = 500
)

// Config is what the process hands the engine.
type Config struct {
	Version string
	// DataDir is the core's private directory (--data-dir): the share registry
	// and the game library live there.
	DataDir string

	// The three seams that touch the machine, injectable so the suite can run
	// without SMB, hosts-file or driver privileges. A nil seam means the real
	// thing.
	Shares   share.Runner
	FlushDNS dnsx.Runner
	OpenTun  func(context.Context, tun.Options) (tun.Device, string, error)
	// HostsPath redirects the virtual-name file. Empty means the system hosts
	// file, which is what the installed product writes; a suite that joined real
	// rooms would otherwise edit the machine's own file.
	HostsPath string
}

// roomLink is one room's worth of tunnel.
//
// It is a struct rather than fields on the engine because the whole thing is
// created and destroyed together: a room join, a leave, and a password rotation
// each build a new one, and a half-swapped tunnel is the failure mode worth
// avoiding.
type roomLink struct {
	ep     *netcore.Endpoint
	dev    tun.Device
	hook   *stunHook
	cancel context.CancelFunc
	// done stops the event pump that belongs to this endpoint; the endpoint's own
	// channel is never closed, so a retired pump would otherwise leak.
	done chan struct{}

	room      *signaling.Room
	virtualIP netip.Addr
	subnet    netip.Prefix
	psk       string
	nickname  string
	joinedAt  time.Time

	// tunNote is the environment's explanation when the driver could not be
	// used, which the diagnostics page and the status error both show.
	tunNote string
	// stun holds the last reflexive-address report for /api/info.
	stun *stunx.Report
}

// Engine implements httpapi.Director.
type Engine struct {
	version string
	dataDir string
	log     *logging.Logger

	cfgMu sync.Mutex
	cfg   *config.Config

	identity *vault.Identity
	logs     *logRing

	mu      sync.RWMutex
	sig     *signaling.Client
	sigHost string
	token   string
	link    *roomLink
	roster  map[string]signaling.Member
	shares  map[string]advertised
	// pskDefault is the password the create-room form pre-fills. It stays in
	// memory: it is a secret the user typed, and config.json is world-readable to
	// every process running as this user.
	pskDefault string
	// shareClients and activeTransfers are the SMB readings the shares page
	// shows; both are refreshed by the transfer poll and read by the list calls.
	shareClients    map[string]int
	activeTransfers map[string]bool
	selfID          string
	state           string
	stateErr        string

	qual   *quality.Tracker
	rates  *traffic.Sampler
	diag   *diag.Runner
	dns    *dnsx.Manager
	shrMgr *share.Manager
	chat   *chatLog
	games  *gameStore
	sizes  *sizeCache

	// lastObserve is guarded by its own mutex because the quality tracker samples
	// far more often than the API is read, and the tracker has no internal lock.
	qualMu      sync.Mutex
	lastObserve time.Time

	sigIn chan signaling.Event
	netIn chan netcore.Event
	out   chan httpapi.Event

	ctx    context.Context
	cancel context.CancelFunc
	drops  atomic.Uint64
	closed atomic.Bool
	once   sync.Once

	// emitMu guards both the send and the close of e.out, because a pump goroutine
	// that is still finishing can otherwise panic on a send to a closed channel.
	emitMu     sync.Mutex
	outClosed  bool
	statusMu   sync.Mutex
	lastStatus string

	openTun func(context.Context, tun.Options) (tun.Device, string, error)
	// dnsRunner is the hosts-file seam kept for the manager rebuild that a
	// suffix change needs.
	dnsRunner dnsx.Runner
}

// The engine is the API's director; the assertion is what makes a renamed method
// on either side a build failure rather than a 501 at runtime.
var _ httpapi.Director = (*Engine)(nil)

// New loads the machine state and builds every component. It does not start any
// goroutine; Start does.
func New(cfg Config) (*Engine, error) {
	if cfg.Version == "" {
		cfg.Version = "0.1.0"
	}
	if cfg.Shares == nil {
		cfg.Shares = share.DefaultRunner()
	}
	if cfg.OpenTun == nil {
		cfg.OpenTun = tun.OpenOrNull
	}
	uc, err := config.Load()
	if err != nil {
		return nil, fmt.Errorf("核心启动: %w", err)
	}
	if cfg.DataDir == "" {
		dir, err := config.Dir()
		if err != nil {
			return nil, err
		}
		cfg.DataDir = filepath.Join(dir, "core")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("核心启动: %w", err)
	}

	logs := newLogRing(maxLogLines)
	// The core's diagnostics are single-line JSON on stderr, which the shell
	// captures. The ring beside it is what /api/logs reads, so the user can show
	// a developer what just happened without opening the shell's log file.
	logging.SetWriter(io.MultiWriter(os.Stderr, logs))
	logging.SetLevel(logging.ParseLevel(uc.LogLevel))

	id, err := vault.LoadOrCreate()
	if err != nil {
		return nil, fmt.Errorf("核心启动: %w", err)
	}

	// The virtual adapter must be invisible to the LAN candidate scan, or a
	// machine would report its own tunnel address as a same-subnet route.
	sysinfo.SetAdapterName(uc.Adapter)

	hostsPath := cfg.HostsPath
	if hostsPath == "" {
		hostsPath = dnsx.SystemHostsPath()
	}

	shortNames := true
	e := &Engine{
		version:  cfg.Version,
		dataDir:  cfg.DataDir,
		log:      logging.With("comp", "app"),
		cfg:      uc,
		identity: id,
		logs:     logs,
		qual:     quality.New(quality.Config{}),
		rates:    traffic.New(traffic.Config{Interval: statusInterval, Points: 60}),
		dns: dnsx.New(dnsx.Config{
			Path:   hostsPath,
			Suffix: uc.DNS.Suffix,
			// Short names are what makes `haohao-pc` resolve as well as
			// `haohao-pc.tunp2p.local`; the room's members type the short form.
			ShortNames: &shortNames,
		}, cfg.FlushDNS),
		shrMgr: share.New(share.Config{
			Registry: filepath.Join(cfg.DataDir, "shares.json"),
			Adapter:  uc.Adapter,
			// Guest access is the documented trade-off of requirement 8: the room
			// is a private virtual network, so a share presents no credentials
			// rather than asking every member for an account.
			AllowGuestAccess: true,
		}, cfg.Shares),
		roster:          map[string]signaling.Member{},
		shares:          map[string]advertised{},
		shareClients:    map[string]int{},
		activeTransfers: map[string]bool{},
		sizes:           newSizeCache(),
		state:           httpapi.StateDisconnected,
		sigIn:           make(chan signaling.Event, sigEventBuff),
		netIn:           make(chan netcore.Event, eventQueue),
		out:             make(chan httpapi.Event, eventQueue),
		openTun:         cfg.OpenTun,
	}
	e.dnsRunner = cfg.FlushDNS
	e.games = newGameStore(filepath.Join(cfg.DataDir, "games.json"))
	e.chat = newChatLog(maxChatLines)
	e.diag = diag.New(probes{e: e}, diag.Config{
		AdapterName: uc.Adapter,
		ServerName:  uc.Server,
	})
	return e, nil
}

// Start launches the goroutines that keep a room alive.
func (e *Engine) Start(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	e.ctx, e.cancel = ctx, cancel
	go e.rates.Watch(ctx, e.counters)
	go e.supervise(ctx)
	go e.consumeSignaling(ctx)
	go e.consumeNetwork(ctx)
	e.log.Info("engine started", "version", e.version, "data_dir", e.dataDir)
}

// Events is the stream the WebSocket hub forwards.
func (e *Engine) Events() <-chan httpapi.Event { return e.out }

// Version is the build string reported in status and /healthz.
func (e *Engine) Version() string { return e.version }

// Shutdown releases the tunnel, the drives, the hosts file and the socket.
//
// It is safe to call twice: the shell's signal handler and POST /api/shutdown can
// both get there first.
func (e *Engine) Shutdown(ctx context.Context) error {
	var err error
	e.once.Do(func() {
		e.closed.Store(true)
		e.log.Info("engine shutting down")
		// The sampling loops go first so that nothing tries to rebuild a tunnel
		// while the machine state is being cleaned.
		if e.cancel != nil {
			e.cancel()
		}
		e.closeLink(ctx)
		if err := e.shrMgr.DisableFirewall(ctx); err != nil {
			e.log.Warn("firewall rule removal failed", "err", err)
		}
		e.unmountAll(ctx)
		e.clearDNS(ctx)
		e.mu.Lock()
		sig := e.sig
		e.sig = nil
		e.mu.Unlock()
		if sig != nil {
			err = sig.Close()
		}
		e.emitMu.Lock()
		if !e.outClosed {
			e.outClosed = true
			close(e.out)
		}
		e.emitMu.Unlock()
	})
	return err
}

// stopped reports whether shutdown has begun, which is what the mutating calls
// refuse on.
func (e *Engine) stopped() bool { return e.closed.Load() }

// emit publishes one event. A stalled consumer must not become a stalled engine,
// so a full queue drops the frame rather than blocking; the frontend falls back to
// REST polling within twenty seconds anyway.
func (e *Engine) emit(kind string, data any) {
	e.emitMu.Lock()
	defer e.emitMu.Unlock()
	if e.outClosed {
		return
	}
	select {
	case e.out <- httpapi.Event{Kind: kind, Data: data}:
	default:
		if n := e.drops.Add(1); n == 1 || n%100 == 0 {
			e.log.Warn("event queue full, frames dropped", "kind", kind, "count", n)
		}
	}
}

// emitToast publishes a message the interface shows directly, which is how the
// core speaks to the user when no panel would notice a status change.
func (e *Engine) emitToast(text, level string) {
	e.emit("toast", map[string]string{"text": text, "level": level})
}

// baseContext is the engine's lifetime context, which is Background before Start
// has been called so a method that logs or reads settings cannot panic in a test
// that only built the engine.
func (e *Engine) baseContext() context.Context {
	if e.ctx == nil {
		return context.Background()
	}
	return e.ctx
}

// setState records the state machine and publishes it when it changed.
//
// The tray icon colour is driven entirely by this value, so a state that is set
// without an event leaves the interface showing the previous colour until the next
// poll.
func (e *Engine) setState(state, detail string) {
	e.mu.Lock()
	changed := e.state != state || e.stateErr != detail
	e.state = state
	e.stateErr = detail
	e.mu.Unlock()
	if changed {
		e.log.Info("state", "state", state, "detail", detail)
		e.publishStatus()
	}
}

func (e *Engine) publishStatus() {
	status, err := e.Status()
	if err != nil {
		return
	}
	// A room that is doing nothing produces the same object every second;
	// re-emitting it wakes every browser tab for no reason.
	blob := fmt.Sprintf("%s|%s|%d|%d|%d|%d|%d", status.State, status.Link, status.UptimeSec,
		status.PeersTotal, status.DirectPeers, status.DownBps, status.UpBps)
	e.statusMu.Lock()
	unchanged := blob == e.lastStatus
	e.lastStatus = blob
	e.statusMu.Unlock()
	if unchanged {
		return
	}
	e.emit("status", status)
	down, up := e.rates.Rates()
	e.emit("traffic", map[string]int64{"down_bps": down, "up_bps": up})
}

// supervise is the sampling loop: status every second, transfers every few,
// presence and share announcements every minute.
func (e *Engine) supervise(ctx context.Context) {
	ticker := time.NewTicker(statusInterval)
	defer ticker.Stop()
	var tick int
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick++
			e.publishStatus()
			if tick%(int(transferInterval/statusInterval)) == 0 {
				e.publishTransfers(ctx)
			}
			if tick%(int(announceInterval/statusInterval)) == 0 {
				e.announceShares(ctx)
				e.refreshPresence(ctx)
			}
		}
	}
}

// counters reads the data plane for the traffic sampler.
func (e *Engine) counters() traffic.Counters {
	c := traffic.Counters{At: time.Now()}
	e.mu.RLock()
	link := e.link
	e.mu.RUnlock()
	if link == nil || link.ep == nil {
		return c
	}
	st := link.ep.Stats()
	c.BytesIn = st.BytesIn
	c.BytesOut = st.BytesOut
	for _, p := range link.ep.Peers() {
		if p.Link == netcore.LinkRelay {
			c.RelayIn += p.RxBytes
			c.RelayOut += p.TxBytes
		} else {
			c.DirectPeers++
		}
		if p.Online {
			c.Sessions++
		}
	}
	return c
}

// roomState answers /api/status's state field from what the tunnel actually did.
func (e *Engine) roomState() string {
	e.mu.RLock()
	link := e.link
	e.mu.RUnlock()
	if link == nil {
		return httpapi.StateDisconnected
	}
	if link.ep == nil {
		return httpapi.StateError
	}
	st := link.ep.Stats()
	switch {
	case st.Total == 0:
		// A room with nobody else in it has no path left to knock on: the
		// adapter is up and the tunnel works, so the tray says connected rather
		// than staying yellow until someone joins.
		return httpapi.StateConnected
	case st.Online == 0:
		// Somebody is here and none of them is reachable yet, which is the
		// punching phase and the yellow icon that goes with it.
		return httpapi.StatePunching
	case st.Online == st.Total && e.directPeers() == 0:
		// Every live peer costs a hop, so the room works but the route is worth
		// showing in its own colour.
		return httpapi.StateRelay
	default:
		return httpapi.StateConnected
	}
}

// directPeers counts the members reachable without a hop.
func (e *Engine) directPeers() int {
	e.mu.RLock()
	link := e.link
	e.mu.RUnlock()
	if link == nil || link.ep == nil {
		return 0
	}
	var n int
	for _, p := range link.ep.Peers() {
		if p.Online && p.Link == netcore.LinkDirect {
			n++
		}
	}
	return n
}

// nickname returns the room nickname in force, falling back to the machine name
// the first time the user has not chosen one.
func (e *Engine) nickname() string {
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	if n := strings.TrimSpace(e.cfg.Nickname); n != "" {
		return n
	}
	return e.cfg.DeviceName
}

// selfMember returns our own roster row, which is where the server put the
// virtual address it allocated for us.
func (e *Engine) selfMember() (signaling.Member, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	m, ok := e.roster[e.selfID]
	return m, ok
}

// newPSK makes up a room password.
//
// The server refuses an empty one on create and has no field to hand a generated
// one back, so the client has to invent it if the user did not type one.
func newPSK() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成房间口令失败: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// pskBytes is the room password as the handshake wants it.
//
// The empty string stays empty on purpose: cryptox treats a zero-length PSK as
// "identity rests on the signalling server alone", and hashing an empty password
// would silently turn that into a bound session every peer would then reject.
func pskBytes(psk string) []byte {
	if psk == "" {
		return nil
	}
	return []byte(psk)
}

// advertised is one member's share list as it arrived over the data plane.
type advertised struct {
	OwnerID   string    `json:"owner_id"`
	OwnerName string    `json:"owner_name"`
	At        time.Time `json:"-"`
	Shares    []advRow  `json:"shares"`
}

// advRow is one published folder as the announcement carries it.
type advRow struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Alias      string `json:"alias"`
	Path       string `json:"path"`
	Readonly   bool   `json:"readonly"`
	BytesTotal int64  `json:"bytes_total"`
}

// bindAddr is the data-plane socket address. An unpinned port uses the wildcard
// with no family, which is what makes a dual-stack socket possible: a socket bound
// to 0.0.0.0 could never answer on IPv6, and IPv6-direct is the first path the
// punch planner tries.
func bindAddr(port int) string {
	if port <= 0 || port > 65535 {
		return ":0"
	}
	return ":" + strconv.Itoa(port)
}

// ErrNotInRoom is what the mutating calls return when the user has not joined a
// room yet; it is a 409 rather than a 500 because the interface can fix it.
var ErrNotInRoom = &APIError{Status: 409, Msg: "尚未加入房间"}

// APIError lets the engine choose the status code its own Chinese phrase is
// reported with.
type APIError struct {
	Status int
	Msg    string
}

func (e *APIError) Error() string   { return e.Msg }
func (e *APIError) HTTPStatus() int { return e.Status }

// failf builds an APIError with a formatted phrase.
func failf(status int, format string, args ...any) error {
	return &APIError{Status: status, Msg: fmt.Sprintf(format, args...)}
}

// errStopped is returned by every mutating call after shutdown began.
var errStopped = errors.New("核心正在退出，请重新启动")
