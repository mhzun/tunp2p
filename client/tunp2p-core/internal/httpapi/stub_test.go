package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"tunp2p/core/internal/logging"
)

// refusedFixKey is the stub's copy of the engine's refusal: a Chinese phrase
// carrying a 400, so respondErr's StatusError branch is what renders it.
type refusedFixKey string

func (k refusedFixKey) Error() string {
	return "检查项 " + string(k) + " 不支持一键修复"
}

func (refusedFixKey) HTTPStatus() int { return http.StatusBadRequest }

// stubDirector is the engine as the API layer needs it: canned answers, the
// calls it saw, and one seam for injecting a failure per endpoint.
//
// The contract this package implements belongs to launcher.py and the shipped
// frontend bundle, so the stub returns the documented shapes rather than the
// minimum that compiles. If a field stops matching docs/core-api.md, the tests
// here are what notice.
type stubDirector struct {
	mu sync.Mutex

	version string
	err     map[string]error

	status      StatusView
	info        InfoView
	members     []MemberView
	chatHistory []ChatMessage
	shares      []ShareView
	mounts      []MountView
	games       []GameView
	settings    SettingsView
	traffic     TrafficView
	diagnose    DiagnoseView
	logs        []string
	logDump     string
	psk         string

	events chan Event

	// calls records "METHOD /path" so a handler that should not have been
	// reached is visible in a failure message.
	calls []string

	// lastLogLimit is the tail size handleLogs settled on after clamping.
	lastLogLimit int

	// lastContextDeadline is the deadline the diagnose call carried, which is
	// how the timeout seam is checked without sleeping for 90 seconds.
	lastContextDeadline time.Time
	lastDiagnoseAt      time.Time

	// lastFixKey and lastFixDeadline record what the repair endpoint handed to
	// the engine, which is how the key validation and the fix timeout are
	// checked without running a real netsh.
	lastFixKey      string
	lastFixDeadline time.Time

	// shutdowns counts the teardown calls and shutdownDeadline records what the
	// caller handed in. A handler that passed its own request context would
	// cancel the cleanup the moment it replied, so the deadline has to be the
	// handler's, not the request's.
	shutdowns        int
	shutdownDeadline time.Time
}

func newStubDirector() *stubDirector {
	return &stubDirector{
		version: "0.1.0",
		err:     map[string]error{},
		events:  make(chan Event, 16),
		status: StatusView{
			State:       StateConnected,
			RoomID:      "R-1",
			InviteCode:  "7K42-QT9M",
			Role:        "owner",
			TunIP:       "10.20.30.1",
			Subnet:      "10.20.30.0/24",
			Nickname:    "tester",
			MemberID:    "M-1001",
			Server:      "p2p.mhzun.top",
			Link:        "direct",
			UptimeSec:   126,
			PeersTotal:  4,
			DirectPeers: 3,
			DownBps:     4718592,
			UpBps:       851968,
			CoreVersion: "0.1.0",
		},
		info:     InfoView{Hostname: "MH-DESKTOP", OS: "Windows 11 26300", LocalIP: "192.168.1.23", TunIP: "10.20.30.1", MTU: 1420},
		members:  []MemberView{{ID: "M-1002", Nickname: "阿豪", TunIP: "10.20.30.2", RTTMS: 27, Online: true}},
		settings: SettingsView{Server: "p2p.mhzun.top", Nickname: "tester", MTU: 1420, LogLevel: "info"},
		traffic:  TrafficView{TotalUp: 1000, TotalDown: 2000, Up: []int64{1, 2}, Down: []int64{3, 4}},
		logs:     []string{`{"msg":"started"}`},
		logDump:  "line one\nline two\n",
		psk:      "NEW-SECRET",
	}
}

func (d *stubDirector) record(r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, r.Method+" "+r.URL.Path)
}

// setErr installs the error one endpoint should return.
func (d *stubDirector) setErr(key string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.err[key] = err
}

func (d *stubDirector) failure(key string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.err[key]
}

func (d *stubDirector) Version() string { return d.version }

func (d *stubDirector) Status() (StatusView, error) {
	if err := d.failure("status"); err != nil {
		return StatusView{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.status, nil
}

func (d *stubDirector) Info() (InfoView, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.info, nil
}

func (d *stubDirector) Login(ctx context.Context, req LoginReq) (StatusView, error) {
	if err := d.failure("login"); err != nil {
		return StatusView{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	out := d.status
	out.Nickname = req.Username
	out.MemberID = "M-1001"
	return out, nil
}

func (d *stubDirector) Logout(ctx context.Context) error { return d.failure("logout") }

func (d *stubDirector) CreateRoom(ctx context.Context, req CreateRoomReq) (StatusView, error) {
	if err := d.failure("create"); err != nil {
		return StatusView{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	out := d.status
	out.State = StatePunching
	out.InviteCode = "7K42-QT9M"
	out.Subnet = req.Subnet
	return out, nil
}

func (d *stubDirector) JoinRoom(ctx context.Context, req JoinRoomReq) (StatusView, error) {
	if err := d.failure("join"); err != nil {
		return StatusView{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	out := d.status
	out.Role = "member"
	return out, nil
}

func (d *stubDirector) LeaveRoom(ctx context.Context) error {
	if err := d.failure("leave"); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.status.State = StateDisconnected
	d.status.RoomID = ""
	return nil
}

func (d *stubDirector) RotatePSK(ctx context.Context) (string, error) {
	if err := d.failure("rotate"); err != nil {
		return "", err
	}
	return d.psk, nil
}

func (d *stubDirector) Members() ([]MemberView, error) {
	if err := d.failure("members"); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.members, nil
}

func (d *stubDirector) Kick(ctx context.Context, id, reason string) error {
	return d.failure("kick")
}

func (d *stubDirector) Ban(ctx context.Context, id string, permanent bool) error {
	return d.failure("block")
}

func (d *stubDirector) SetRole(ctx context.Context, id, role string) error {
	return d.failure("role")
}

func (d *stubDirector) ChatHistory(limit int) ([]ChatMessage, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.chatHistory, nil
}

func (d *stubDirector) SendChat(text string) (ChatMessage, error) {
	if err := d.failure("chat"); err != nil {
		return ChatMessage{}, err
	}
	return ChatMessage{ID: "C-7", From: "M-1001", FromName: "tester", Text: text, TS: nowSeconds()}, nil
}

func (d *stubDirector) Shares() ([]ShareView, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.shares, nil
}

func (d *stubDirector) CreateShare(ctx context.Context, req CreateShareReq) (ShareView, error) {
	if err := d.failure("share-create"); err != nil {
		return ShareView{}, err
	}
	return ShareView{ID: "S1", OwnerID: "M-1001", Path: req.Path, Alias: req.Alias, Readonly: req.Readonly, Online: true}, nil
}

func (d *stubDirector) UpdateShare(ctx context.Context, id string, req UpdateShareReq) (ShareView, error) {
	return ShareView{ID: id, Alias: "红警地图"}, nil
}

func (d *stubDirector) DeleteShare(ctx context.Context, id string) error {
	return d.failure("share-delete")
}

func (d *stubDirector) Mounts() ([]MountView, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.mounts, nil
}

func (d *stubDirector) Mount(ctx context.Context, req MountReq) (MountView, error) {
	if err := d.failure("mount"); err != nil {
		return MountView{}, err
	}
	return MountView{ShareID: req.ShareID, Drive: req.Drive, Connected: true, OwnerName: "阿豪", Alias: "红警地图"}, nil
}

func (d *stubDirector) Unmount(ctx context.Context, shareID string) error {
	return d.failure("unmount")
}

func (d *stubDirector) Games() ([]GameView, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.games, nil
}

func (d *stubDirector) AddGame(ctx context.Context, game GameView) (GameView, error) {
	game.ID = "G-" + strconv.Itoa(len(d.games)+1)
	return game, nil
}

func (d *stubDirector) DeleteGame(ctx context.Context, id string) error {
	return d.failure("game-delete")
}

func (d *stubDirector) Settings() (SettingsView, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.settings, nil
}

func (d *stubDirector) SetSetting(ctx context.Context, key string, value json.RawMessage) (SettingsView, error) {
	if err := d.failure("setting"); err != nil {
		return SettingsView{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var raw string
	if err := json.Unmarshal(value, &raw); err == nil {
		d.settings.Nickname = raw
	}
	return d.settings, nil
}

func (d *stubDirector) ApplyGameProfile(ctx context.Context, profile string, patch bool) (SettingsView, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.settings.GameProfile = profile
	d.settings.PatchApplied = patch
	return d.settings, nil
}

func (d *stubDirector) Diagnose(ctx context.Context) (DiagnoseView, error) {
	d.mu.Lock()
	if deadline, ok := ctx.Deadline(); ok {
		d.lastContextDeadline = deadline
	}
	d.lastDiagnoseAt = time.Now()
	d.mu.Unlock()

	if err := d.failure("diagnose"); err != nil {
		return DiagnoseView{}, err
	}
	var out DiagnoseView
	out.Checks = []DiagnoseCheck{{Key: "udp_outbound", Title: "UDP 出站可达", Status: "pass", Detail: "STUN 服务器响应正常"}}
	out.Summary.Pass = 1
	out.Done = true
	return out, nil
}

func (d *stubDirector) Fix(ctx context.Context, key string) (DiagnoseFixView, error) {
	d.mu.Lock()
	d.lastFixKey = key
	if deadline, ok := ctx.Deadline(); ok {
		d.lastFixDeadline = deadline
	}
	d.mu.Unlock()

	if err := d.failure("fix"); err != nil {
		return DiagnoseFixView{}, err
	}
	if key != "hosts" && key != "firewall" {
		// The engine answers an unknown key with a Chinese refusal carrying a
		// 400; the stub mirrors that shape so the handler's error path is
		// exercised the way the real one produces it.
		return DiagnoseFixView{}, refusedFixKey(key)
	}
	return DiagnoseFixView{
		Key:    key,
		Title:  "主机名解析",
		Fixed:  true,
		Status: "pass",
		Detail: "已写入 2 个虚拟主机名",
		Metric: "2 条",
	}, nil
}

func (d *stubDirector) Traffic(window string) (TrafficView, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := d.traffic
	return out, nil
}

func (d *stubDirector) Logs(limit int) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastLogLimit = limit
	if limit <= 0 {
		return nil, nil
	}
	return d.logs, nil
}

func (d *stubDirector) logLimit() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lastLogLimit
}

func (d *stubDirector) LogDump() (string, error) { return d.logDump, nil }

func (d *stubDirector) Events() <-chan Event { return d.events }

func (d *stubDirector) Shutdown(ctx context.Context) error {
	d.mu.Lock()
	d.shutdowns++
	d.shutdownDeadline = time.Time{}
	if dl, ok := ctx.Deadline(); ok {
		d.shutdownDeadline = dl
	}
	d.mu.Unlock()
	return d.failure("shutdown")
}

// shutdownCall is what the shutdown endpoint left behind: how many times the
// engine was asked to stop and the deadline it was given.
func (d *stubDirector) shutdownCall() (int, time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.shutdowns, d.shutdownDeadline
}

// TestMain keeps the request-level logs out of a passing run. One failing
// assertion is otherwise buried under a line per request.
func TestMain(m *testing.M) {
	if os.Getenv("TUNP2P_TEST_LOG") == "" {
		logging.SetWriter(io.Discard)
	} else {
		logging.SetLevel(logging.LevelDebug)
	}
	os.Exit(m.Run())
}

// newTestServer assembles the handler chain behind an httptest listener.
//
// The real Serve path binds the fixed port the shell asked for and refuses
// anything else, so a test that needs an ephemeral port cannot use it; the
// middleware and routes are the parts under test here.
func newTestServer(t *testing.T, director Director, token string) (*Server, *httptest.Server) {
	t.Helper()
	if director == nil {
		director = newStubDirector()
	}
	s, err := New(Config{Listen: "127.0.0.1:17899", Token: token, Director: director})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	go s.hub.Run(t.Context())
	mux := http.NewServeMux()
	s.routes(mux)
	ts := httptest.NewServer(s.middleware(mux))
	t.Cleanup(ts.Close)
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	return s, ts
}
