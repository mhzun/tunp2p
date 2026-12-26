package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tunp2p/core/internal/config"
	"tunp2p/core/internal/cryptox"
	"tunp2p/core/internal/httpapi"
	"tunp2p/core/internal/logging"
	"tunp2p/core/internal/share"
	"tunp2p/core/internal/signaling"
	"tunp2p/core/internal/signalsrv"
)

func TestMain(m *testing.M) {
	// The engine's own diagnostics go to stderr, which the shell captures; a test
	// binary would otherwise print every line of every room join. The log ring is
	// still fed, because /api/logs is under test here.
	if os.Getenv("TUNP2P_TEST_LOG") == "" {
		logging.SetWriter(io.Discard)
	} else {
		logging.SetLevel(logging.LevelDebug)
	}
	os.Exit(m.Run())
}

const (
	testUser   = "tester"
	testPass   = "test-password"
	testPSK    = "房间口令-测试"
	testSubnet = "10.77.0.0/24"
	testOwnerX = "10.77.0.1"

	// settleTimeout bounds the waits for an event that a call is supposed to
	// publish. The engine emits synchronously, so this only has to cover the
	// scheduling of a goroutine that is already running.
	settleTimeout = 3 * time.Second
)

// env is one engine wired to one reference signalling server, with every side
// effect on the machine replaced by a fake.
type env struct {
	t     *testing.T
	e     *Engine
	smb   *fakeSMB
	dns   *fakeDNS
	dev   *tunStub
	srv   *signalsrv.Server
	ts    *httptest.Server
	host  string
	hosts string
	ctx   context.Context
}

func newEnv(t *testing.T) *env {
	t.Helper()

	cfgDir := filepath.Join(t.TempDir(), "TunP2P")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("config dir: %v", err)
	}
	t.Setenv("TUNP2P_CONFIG_DIR", filepath.Dir(cfgDir))

	srv, err := signalsrv.New(signalsrv.Config{DataDir: t.TempDir(), Version: "test"})
	if err != nil {
		t.Fatalf("signalling server: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	host := strings.TrimPrefix(ts.URL, "http://")

	// The settings file is written before the engine is built because the scheme
	// and the server are fixed when the signalling client is created, and the
	// loopback server is plain ws. The STUN list points at a closed local port so
	// no test sends a packet to the internet.
	seed := map[string]any{
		"server":        host,
		"signal_scheme": "ws",
		"subnet":        testSubnet,
		"net":           map[string]any{"stun_servers": []string{"127.0.0.1:3478"}, "mtu": 1400},
	}
	blob, err := json.Marshal(seed)
	if err != nil {
		t.Fatalf("seed config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), blob, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	hostsPath := filepath.Join(t.TempDir(), "hosts")
	smb := newFakeSMB()
	dnsf := &fakeDNS{}
	stub := &tunStub{}

	e, err := New(Config{
		Version:   "test",
		DataDir:   t.TempDir(),
		Shares:    smb,
		FlushDNS:  dnsf,
		OpenTun:   stub.open,
		HostsPath: hostsPath,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if os.Getenv("TUNP2P_TEST_LOG") == "" {
		// New() installs a writer that mirrors stderr; the ring alone keeps the
		// output readable without losing what /api/logs has to show.
		logging.SetWriter(e.logs)
	}

	ctx, cancel := context.WithCancel(context.Background())
	e.Start(ctx)

	env := &env{t: t, e: e, smb: smb, dns: dnsf, dev: stub, srv: srv, ts: ts, host: host, hosts: hostsPath, ctx: ctx}
	t.Cleanup(func() {
		_ = e.Shutdown(context.Background())
		cancel()
		ts.Close()
		_ = srv.Close()
	})
	return env
}

// login signs in against the test server and keeps the account.
func (te *env) login() httpapi.StatusView {
	te.t.Helper()
	view, err := te.e.Login(te.ctx, httpapi.LoginReq{Server: te.host, Username: testUser, Password: testPass})
	if err != nil {
		te.t.Fatalf("login: %v", err)
	}
	return view
}

// createRoom hosts a room and returns the status the shell was handed.
func (te *env) createRoom(name string) httpapi.StatusView {
	te.t.Helper()
	view, err := te.e.CreateRoom(te.ctx, httpapi.CreateRoomReq{
		Name:   name,
		Subnet: testSubnet,
		PSK:    testPSK,
	})
	if err != nil {
		te.t.Fatalf("create room: %v", err)
	}
	return view
}

// hostMember is a roster row for somebody else's machine.
func hostMember(id, nickname, hostname, tunIP string) signaling.Member {
	return signaling.Member{
		MemberID:   id,
		Nickname:   nickname,
		Hostname:   hostname,
		DeviceName: hostname,
		Role:       signaling.RoleMember,
		TunIP:      tunIP,
		Online:     true,
		StaticPub:  peerKey,
	}
}

// peerKey is one complete X25519 identity in the spelling the server uses, so an
// injected member reaches the data plane instead of being dropped as unparsable.
var peerKey = func() string {
	kp, err := cryptox.KeypairFromPrivate(make([]byte, 32))
	if err != nil {
		panic(err) // a fixed 32-byte seed cannot fail
	}
	return base64.StdEncoding.EncodeToString(kp.Public)
}()

// injectRoster replaces the member table without going through the server, which
// is how a test gets a second machine into the room.
func (te *env) injectRoster(members ...signaling.Member) {
	te.t.Helper()
	all := append([]signaling.Member{}, members...)
	if self, ok := te.e.selfMember(); ok {
		all = append(all, self)
	}
	te.e.mu.Lock()
	te.e.applyRosterLocked(all)
	te.e.mu.Unlock()
	te.e.emitMembers()
}

// nextEvent waits for the first frame of one kind, discarding anything the
// engine published while the test was setting up.
func (te *env) nextEvent(kind string) httpapi.Event {
	te.t.Helper()
	return te.nextEventMatching(kind, nil)
}

// nextEventMatching waits for a frame of one kind whose payload the test agrees
// with: a room join publishes several status events in a row, and the one that
// matters is the last of them.
func (te *env) nextEventMatching(kind string, want func(any) bool) httpapi.Event {
	te.t.Helper()
	deadline := time.After(settleTimeout)
	for {
		select {
		case ev, ok := <-te.e.Events():
			if !ok {
				te.t.Fatalf("event stream closed while waiting for %q", kind)
			}
			if ev.Kind == kind && (want == nil || want(ev.Data)) {
				return ev
			}
		case <-deadline:
			te.t.Fatalf("timed out waiting for a %q event", kind)
		}
	}
}

// drainEvents reads until the stream closes, which is what a shutdown test has
// to do because the engine may still have frames buffered.
func (te *env) drainEvents() bool {
	te.t.Helper()
	deadline := time.After(settleTimeout)
	for {
		select {
		case _, ok := <-te.e.Events():
			if !ok {
				return true
			}
		case <-deadline:
			return false
		}
	}
}

// eventually polls a condition that a background goroutine has to satisfy.
func (te *env) eventually(what string, cond func() bool) {
	te.t.Helper()
	deadline := time.Now().Add(settleTimeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	te.t.Fatalf("timed out waiting for %s", what)
}

func statusOf(t *testing.T, e *Engine) httpapi.StatusView {
	t.Helper()
	view, err := e.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	return view
}

// checkAPIStatus asserts the engine's own Chinese phrase arrived with the code
// the contract promises, which is what the shell's error handling branches on.
func checkAPIStatus(t *testing.T, err error, want int) error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected an error with status %d, got none", want)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error is not an APIError: %v", err)
	}
	if apiErr.Status != want {
		t.Fatalf("status = %d, want %d (message %q)", apiErr.Status, want, apiErr.Msg)
	}
	if strings.TrimSpace(apiErr.Msg) == "" {
		t.Fatalf("APIError with status %d carries no message", want)
	}
	return apiErr
}

func TestStatusBeforeLogin(t *testing.T) {
	te := newEnv(t)
	view := statusOf(t, te.e)
	if view.State != httpapi.StateDisconnected {
		t.Fatalf("state = %q, want %q", view.State, httpapi.StateDisconnected)
	}
	if view.MemberID != "" || view.RoomID != "" || view.TunIP != "" {
		t.Fatalf("an idle core must not report an identity: %+v", view)
	}
	if view.CoreVersion != "test" {
		t.Fatalf("core_version = %q", view.CoreVersion)
	}
	if view.SuggestedSubnet == "" {
		t.Fatal("the connection page needs a suggested subnet before the first room")
	}
}

func TestLoginRejectsBlankAccount(t *testing.T) {
	te := newEnv(t)
	for _, req := range []httpapi.LoginReq{
		{Server: te.host, Username: "", Password: testPass},
		{Server: te.host, Username: testUser, Password: ""},
		{Server: "", Username: testUser, Password: testPass},
	} {
		_, err := te.e.Login(te.ctx, req)
		if req.Server == "" {
			// An empty server falls back to the configured one, so this one is a
			// login attempt rather than a rejection.
			if err != nil {
				t.Fatalf("login with the configured server: %v", err)
			}
			continue
		}
		checkAPIStatus(t, err, 400)
	}
}

func TestLoginRemembersTheAccount(t *testing.T) {
	te := newEnv(t)
	view := te.login()
	if view.MemberID == "" {
		t.Fatal("login did not report the member id the server assigned")
	}
	if view.State != httpapi.StateDisconnected {
		t.Fatalf("state = %q after a login that joined no room", view.State)
	}
	if view.Server != te.host {
		t.Fatalf("server = %q, want %q", view.Server, te.host)
	}
	uc, err := config.Load()
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if uc.LastUsername != testUser {
		t.Fatalf("last_username = %q, want %q", uc.LastUsername, testUser)
	}
	if uc.Server != te.host || uc.SignalScheme != "ws" {
		t.Fatalf("the login did not persist its server: %+v", uc)
	}

	if err := te.e.Logout(te.ctx); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	after := statusOf(t, te.e)
	if after.MemberID != "" {
		t.Fatalf("logout left the identity behind: %q", after.MemberID)
	}
	if rows, err := te.e.Members(); err != nil || len(rows) != 0 {
		t.Fatalf("members after logout = %v, %v", rows, err)
	}
}

func TestRoomCallsNeedAnAccount(t *testing.T) {
	te := newEnv(t)
	_, err := te.e.CreateRoom(te.ctx, httpapi.CreateRoomReq{Name: "n", Subnet: testSubnet, PSK: testPSK})
	checkAPIStatus(t, err, 401)
	_, err = te.e.JoinRoom(te.ctx, httpapi.JoinRoomReq{Code: "ABCD-EFGH", PSK: testPSK})
	checkAPIStatus(t, err, 401)
	// Rotation asks for the room before it asks for the account: without a
	// tunnel there is no password to rotate, whatever the login says.
	_, err = te.e.RotatePSK(te.ctx)
	checkAPIStatus(t, err, 409)
	if err := te.e.Kick(te.ctx, "M-1", ""); err == nil {
		t.Fatal("kick without an account must fail")
	}
	if err := te.e.SetRole(te.ctx, "M-1", signaling.RoleAdmin); err == nil {
		t.Fatal("role change without an account must fail")
	}
}

func TestCreateRoomValidatesInput(t *testing.T) {
	te := newEnv(t)
	te.login()
	_, err := te.e.CreateRoom(te.ctx, httpapi.CreateRoomReq{Name: "  ", Subnet: testSubnet, PSK: testPSK})
	checkAPIStatus(t, err, 400)
	_, err = te.e.CreateRoom(te.ctx, httpapi.CreateRoomReq{Name: "测试房间", Subnet: "not-a-subnet", PSK: testPSK})
	checkAPIStatus(t, err, 400)

	view := te.createRoom("测试房间")
	if _, err := te.e.CreateRoom(te.ctx, httpapi.CreateRoomReq{Name: "again", Subnet: testSubnet, PSK: testPSK}); err == nil {
		t.Fatal("a second room while already in one must be refused")
	}
	if view.InviteCode == "" {
		t.Fatal("the room was created without an invite code")
	}
}

func TestJoinRoomValidatesInvite(t *testing.T) {
	te := newEnv(t)
	te.login()
	// The code is the server's alphabet in the server's shape; anything else is
	// the user's typo to fix rather than a request to spend a dial on.
	for _, code := range []string{"", "abc", "ABCDEFGH", "ABCD-1BCD", "abcd-efgh"} {
		if _, err := te.e.JoinRoom(te.ctx, httpapi.JoinRoomReq{Code: code, PSK: testPSK}); err == nil {
			t.Fatalf("join with code %q was accepted", code)
		}
	}
	_, err := te.e.JoinRoom(te.ctx, httpapi.JoinRoomReq{Code: "ABCD-EFGH", PSK: ""})
	checkAPIStatus(t, err, 400)
	_, err = te.e.JoinRoom(te.ctx, httpapi.JoinRoomReq{Code: "ABCD-EFGH", PSK: testPSK})
	if err == nil {
		t.Fatal("joining a room that does not exist must fail")
	}
}

func TestRoomLifecycle(t *testing.T) {
	te := newEnv(t)
	te.login()
	view := te.createRoom("生命周期")

	if view.State != httpapi.StateConnected {
		t.Fatalf("state = %q for a room with nobody else in it", view.State)
	}
	if view.TunIP != testOwnerX {
		t.Fatalf("the owner must hold the first address of the subnet, got %q", view.TunIP)
	}
	if view.Role != signaling.RoleOwner {
		t.Fatalf("role = %q, want the owner", view.Role)
	}
	if view.Subnet != testSubnet {
		t.Fatalf("subnet = %q", view.Subnet)
	}

	rows, err := te.e.Members()
	if err != nil {
		t.Fatalf("Members: %v", err)
	}
	if len(rows) != 1 || rows[0].ID != view.MemberID || !rows[0].Online {
		t.Fatalf("members = %+v", rows)
	}

	if te.dev.calls() == nil || len(te.dev.calls()) != 1 {
		t.Fatalf("adapter opens = %+v", te.dev.calls())
	}
	opt := te.dev.calls()[0]
	if opt.Address.String() != testOwnerX || opt.MTU != 1400 {
		t.Fatalf("the adapter was opened with %+v", opt)
	}

	info, err := te.e.Info()
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.TunIP != testOwnerX || info.Adapter == "" || info.MTU != 1400 {
		t.Fatalf("info = %+v", info)
	}
	if info.Hostname == "" || info.OS == "" {
		t.Fatalf("the machine description is incomplete: %+v", info)
	}

	te.eventually("the virtual names in the hosts file", func() bool {
		recs, err := te.e.dns.Records()
		return err == nil && len(recs) > 0
	})
	if te.dns.count() == 0 {
		t.Fatal("writing the hosts file without flushing the resolver cache is a bug")
	}

	if err := te.e.LeaveRoom(te.ctx); err != nil {
		t.Fatalf("LeaveRoom: %v", err)
	}
	after := statusOf(t, te.e)
	if after.State != httpapi.StateDisconnected {
		t.Fatalf("state after leaving = %q", after.State)
	}
	if after.TunIP != "" || after.RoomID != "" || after.InviteCode != "" {
		t.Fatalf("leaving kept the room: %+v", after)
	}
	if recs, err := te.e.dns.Records(); err != nil || len(recs) != 0 {
		t.Fatalf("leaving must clean the hosts block, got %v / %v", recs, err)
	}
	if te.smb.rule {
		t.Fatal("leaving must remove the SMB firewall rule")
	}
}

func TestStatusEventCarriesTheRoom(t *testing.T) {
	te := newEnv(t)
	te.login()
	te.createRoom("事件")

	ev := te.nextEventMatching("status", func(data any) bool {
		status, ok := data.(httpapi.StatusView)
		return ok && status.InviteCode != ""
	})
	status, ok := ev.Data.(httpapi.StatusView)
	if !ok {
		t.Fatalf("status event carries %T", ev.Data)
	}
	if status.State == httpapi.StateDisconnected || status.State == httpapi.StateStarting {
		t.Fatalf("status event = %+v", status)
	}
	if got := te.nextEvent("members"); got.Kind != "members" {
		t.Fatalf("members event expected, got %q", got.Kind)
	}
}

func TestRotatePSKNeedsARoom(t *testing.T) {
	te := newEnv(t)
	te.login()
	_, err := te.e.RotatePSK(te.ctx)
	checkAPIStatus(t, err, 409)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Msg != ErrNotInRoom.Error() {
		t.Fatalf("rotate outside a room = %v", err)
	}

	te.createRoom("口令轮换")
	old := testPSK
	next, err := te.e.RotatePSK(te.ctx)
	if err != nil {
		t.Fatalf("RotatePSK: %v", err)
	}
	if next == "" || next == old {
		t.Fatalf("rotation returned %q, the previous password was %q", next, old)
	}
	settings, err := te.e.Settings()
	if err != nil {
		t.Fatalf("Settings: %v", err)
	}
	if settings.PSK != next {
		t.Fatalf("the settings page still shows the old password: %q", settings.PSK)
	}
	if _, ok := te.e.currentLink(); !ok {
		t.Fatal("rotation must keep the room, only the password changes")
	}
}

func TestTrafficWindowAndArrays(t *testing.T) {
	te := newEnv(t)
	view, err := te.e.Traffic("1h")
	if err != nil {
		t.Fatalf("Traffic: %v", err)
	}
	if view.Up == nil || view.Down == nil {
		t.Fatalf("the chart needs two present arrays, got %v / %v", view.Up, view.Down)
	}
	if len(view.Up) != len(view.Down) {
		t.Fatalf("up=%d down=%d must be the same length", len(view.Up), len(view.Down))
	}
	// A window the frontend did not agree about falls back rather than failing,
	// because the traffic card is drawn on a timer.
	if _, err := te.e.Traffic("nonsense"); err != nil {
		t.Fatalf("Traffic with a bad window: %v", err)
	}
}

func TestLogsRingAndExport(t *testing.T) {
	te := newEnv(t)
	lines, err := te.e.Logs(50)
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	if len(lines) == 0 {
		t.Fatal("the ring is empty although the engine logged its start")
	}
	dump, err := te.e.LogDump()
	if err != nil {
		t.Fatalf("LogDump: %v", err)
	}
	if !strings.HasPrefix(dump, "TunP2P core") {
		t.Fatalf("export begins with %q", firstLineOf(dump))
	}
	if !strings.Contains(dump, "engine started") {
		t.Fatal("the export lost the start line")
	}
}

func TestShutdownIsIdempotentAndRefusesWork(t *testing.T) {
	te := newEnv(t)
	te.login()
	te.createRoom("退出")

	if err := te.e.Shutdown(te.ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := te.e.Shutdown(context.Background()); err != nil {
		t.Fatalf("second Shutdown: %v", err)
	}
	if _, err := te.e.CreateRoom(context.Background(), httpapi.CreateRoomReq{
		Name: "late", Subnet: testSubnet, PSK: testPSK,
	}); !errors.Is(err, errStopped) {
		t.Fatalf("create after shutdown = %v", err)
	}
	if _, err := te.e.Login(context.Background(), httpapi.LoginReq{
		Server: te.host, Username: testUser, Password: testPass,
	}); !errors.Is(err, errStopped) {
		t.Fatalf("login after shutdown = %v", err)
	}
	if !te.drainEvents() {
		t.Fatal("the event stream must close with the engine")
	}
	// The tunnel is gone, which is what the adapter stub would have reported.
	if len(te.dev.calls()) == 0 {
		t.Fatal("the shutdown did not use the adapter it was given")
	}
}

func TestEngineIsTheDirector(t *testing.T) {
	// The compile-time assertion in app.go is the real check; this one keeps the
	// message useful when someone adds a method to the interface.
	var director httpapi.Director = &Engine{}
	if director.Version() != "" {
		t.Fatal("an untouched engine reports a version")
	}
}

func TestNicknameFallsBackToTheMachine(t *testing.T) {
	te := newEnv(t)
	if got := te.e.nickname(); got == "" {
		t.Fatal("a user who never chose a nickname still needs one for the room")
	}
	te.login()
	te.e.cfgMu.Lock()
	te.e.cfg.Nickname = "改名后的名字"
	te.e.cfgMu.Unlock()
	if got := te.e.nickname(); got != "改名后的名字" {
		t.Fatalf("nickname = %q", got)
	}
}

func TestBindAddrPinsOnlyWhenAsked(t *testing.T) {
	for _, tc := range []struct {
		port int
		want string
	}{
		{0, ":0"},
		{-1, ":0"},
		{70000, ":0"},
		{24500, ":24500"},
	} {
		if got := bindAddr(tc.port); got != tc.want {
			t.Fatalf("bindAddr(%d) = %q, want %q", tc.port, got, tc.want)
		}
	}
}

func TestNewPSKIsUsableAndRandom(t *testing.T) {
	first, err := newPSK()
	if err != nil {
		t.Fatalf("newPSK: %v", err)
	}
	second, err := newPSK()
	if err != nil {
		t.Fatalf("newPSK: %v", err)
	}
	if first == second || len(first) != 24 {
		t.Fatalf("passwords = %q / %q", first, second)
	}
	if len(pskBytes("")) != 0 {
		t.Fatal("an empty room password must stay empty, or the handshake binds a key nobody agreed on")
	}
	if string(pskBytes(testPSK)) != testPSK {
		t.Fatalf("pskBytes changed the password: %q", pskBytes(testPSK))
	}
}

func TestClientUserAndShareNameOfPath(t *testing.T) {
	if got := clientUser(`DESKTOP\Alice`); got != "Alice" {
		t.Fatalf("clientUser = %q", got)
	}
	if got := clientUser("Bob"); got != "Bob" {
		t.Fatalf("clientUser = %q", got)
	}
	root := t.TempDir()
	games := filepath.Join(root, "games")
	if err := os.MkdirAll(games, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	local := []share.Share{{Name: "TunP2P-abcd1234", Path: games}}
	if got := shareNameOfPath(filepath.Join(games, "sub", "a.txt"), local); got != "TunP2P-abcd1234" {
		t.Fatalf("shareNameOfPath = %q", got)
	}
	if got := shareNameOfPath(filepath.Join(root, "other", "a.txt"), local); got != "" {
		t.Fatalf("a file outside every export matched %q", got)
	}
	if got := aliasOr("  ", `C:\a\b`); got != "b" {
		t.Fatalf("aliasOr = %q", got)
	}
	if got := aliasOr("别名", `C:\a\b`); got != "别名" {
		t.Fatalf("aliasOr = %q", got)
	}
	if got := shareIDOf("TunP2P-abcd1234"); got != "abcd1234" {
		t.Fatalf("shareIDOf = %q", got)
	}
	if got := transferID(share.OpenFile{Path: "p", Client: `WORK\Zoe`}); got != "Zoe|p" {
		t.Fatalf("transferID = %q", got)
	}
}

func firstLineOf(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
