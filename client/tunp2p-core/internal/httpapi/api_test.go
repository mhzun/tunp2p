package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testToken = "3f9Kz2-Qcore-token-for-tests"

// engineError is what an engine returns when it knows how the failure should
// be rendered; the signalling package's Failure has the same shape.
type engineError struct {
	status int
	msg    string
}

func (e engineError) Error() string   { return e.msg }
func (e engineError) HTTPStatus() int { return e.status }

// call is the shell's request: a token header, an optional JSON body, and a
// response parsed as an object.
type response struct {
	t    *testing.T
	meta *http.Response
	body []byte
}

func call(t *testing.T, ts *httptest.Server, method, path, token string, body any) response {
	t.Helper()
	var reader io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			reader = strings.NewReader(v)
		default:
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal request body: %v", err)
			}
			reader = bytes.NewReader(raw)
		}
	}
	req, err := http.NewRequest(method, ts.URL+path, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("X-Core-Token", token)
	}
	req.Header.Set("Accept", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return response{t: t, meta: res, body: raw}
}

func (r response) status() int { return r.meta.StatusCode }

func (r response) object() map[string]any {
	r.t.Helper()
	var out map[string]any
	if err := json.Unmarshal(r.body, &out); err != nil {
		r.t.Fatalf("body is not a JSON object (%s): %v", truncate(r.body), err)
	}
	return out
}

func (r response) errorText() string {
	r.t.Helper()
	object := r.object()
	message, ok := object["error"].(string)
	if !ok {
		r.t.Fatalf("response has no string error field: %s", truncate(r.body))
	}
	return message
}

func truncate(b []byte) string {
	s := string(b)
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}

func TestNewValidatesTheProcessContract(t *testing.T) {
	stub := newStubDirector()

	// A non-loopback bind would put the whole control surface on the network.
	if _, err := New(Config{Listen: "0.0.0.0:17899", Token: testToken, Director: stub}); err == nil {
		t.Error("a wildcard bind must be refused")
	}
	if _, err := New(Config{Listen: "192.168.1.20:17899", Token: testToken, Director: stub}); err == nil {
		t.Error("a LAN bind must be refused")
	}
	// Port 0 would give the core a port the shell cannot learn.
	if _, err := New(Config{Listen: "127.0.0.1:0", Token: testToken, Director: stub}); err == nil {
		t.Error("an ephemeral port must be refused")
	}
	// An unauthenticated API is only allowed when a developer asks for it, and
	// the environment variable is the only way to say so.
	t.Setenv("TUNP2P_CORE_DEV", "")
	if _, err := New(Config{Listen: "127.0.0.1:17899", Token: "", Director: stub}); err == nil {
		t.Error("an empty token must be refused outside development mode")
	}
	t.Setenv("TUNP2P_CORE_DEV", "1")
	if _, err := New(Config{Listen: "127.0.0.1:17899", Token: "", Director: stub}); err != nil {
		t.Errorf("development mode should allow an anonymous API: %v", err)
	}
	if _, err := New(Config{Listen: "not-an-address", Token: testToken, Director: stub}); err == nil {
		t.Error("a malformed listen address must be refused")
	}
	if _, err := New(Config{Listen: "localhost:17899", Token: testToken, Director: nil}); err == nil {
		t.Error("a server without a Director must not start")
	}
	// localhost and ::1 are the two other spellings the shell's HTTP client can
	// produce for a loopback bind.
	for _, addr := range []string{"localhost:17899", "127.0.0.1:17899", "[::1]:17899"} {
		if _, err := New(Config{Listen: addr, Token: testToken, Director: stub}); err != nil {
			t.Errorf("%s should be a valid loopback bind: %v", addr, err)
		}
	}
}

func TestHealthzNeedsNoToken(t *testing.T) {
	_, ts := newTestServer(t, nil, testToken)

	res := call(t, ts, http.MethodGet, "/healthz", "", nil)
	if res.status() != http.StatusOK {
		t.Fatalf("healthz status = %d, want 200", res.status())
	}
	object := res.object()
	if object["status"] != "ok" || object["version"] != "0.1.0" {
		t.Errorf("unexpected health payload: %v", object)
	}
	if _, ok := object["room_id"]; ok {
		t.Error("healthz must not report room state before login")
	}
}

func TestTokenGuard(t *testing.T) {
	_, ts := newTestServer(t, nil, testToken)

	cases := []struct {
		name   string
		token  string
		status int
	}{
		{"missing", "", http.StatusUnauthorized},
		{"wrong", "hunter2", http.StatusUnauthorized},
		{"prefix of the real one", testToken[:10], http.StatusUnauthorized},
		{"correct", testToken, http.StatusOK},
	}
	for _, tc := range cases {
		res := call(t, ts, http.MethodGet, "/api/status", tc.token, nil)
		if res.status() != tc.status {
			t.Errorf("%s: status = %d, want %d", tc.name, res.status(), tc.status)
		}
		if tc.status == http.StatusUnauthorized {
			if got := res.errorText(); !strings.Contains(got, "令牌") {
				t.Errorf("%s: error should mention the token, got %q", tc.name, got)
			}
		}
	}
}

// TestHostGuardIsNotJustAHeaderCheck covers the DNS rebinding defence: a page
// that resolves to 127.0.0.1 in the victim's hosts file sends us a foreign Host
// and same-origin rights to the token-less endpoints.
func TestHostGuard(t *testing.T) {
	stub := newStubDirector()
	s, err := New(Config{Listen: "127.0.0.1:17899", Token: testToken, Director: stub})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	mux := http.NewServeMux()
	s.routes(mux)
	handler := s.middleware(mux)

	cases := []struct {
		host   string
		accept bool
	}{
		{"127.0.0.1:17899", true},
		{"localhost:17899", true},
		{"[::1]:17899", true},
		{"evil.example.com", false},
		{"127.0.0.1.evil.example.com", false},
		// An empty Host is what a malformed client sends; refusing it costs
		// nothing because every real caller fills it in.
		{"", false},
	}
	for _, tc := range cases {
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:17899/api/status", nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("X-Core-Token", testToken)
		req.Host = tc.host
		rec := newRecorder()
		handler.ServeHTTP(rec, req)
		if got := rec.code != http.StatusOK; got == tc.accept {
			t.Errorf("host %q accepted=%v, want accepted=%v (status %d, body %s)",
				tc.host, !got, tc.accept, rec.code, rec.body.String())
		}
	}
}

func TestStatusObjectMatchesTheContract(t *testing.T) {
	_, ts := newTestServer(t, nil, testToken)

	object := call(t, ts, http.MethodGet, "/api/status", testToken, nil).object()
	// Every key the connection page and the tray colour are read from. The list
	// is from docs/core-api.md, so a rename here has to be a rename there too.
	for _, key := range []string{
		"state", "room_id", "invite_code", "role", "tun_ip", "subnet", "nickname",
		"member_id", "server", "link", "uptime_sec", "peers_total", "direct_peers",
		"down_bps", "up_bps", "core_version",
	} {
		if _, ok := object[key]; !ok {
			t.Errorf("status is missing %q", key)
		}
	}
	if object["state"] != StateConnected || object["link"] != "direct" {
		t.Errorf("unexpected status values: %v", object)
	}
	if object["invite_code"] != "7K42-QT9M" {
		t.Errorf("invite_code = %v, want the room's own code", object["invite_code"])
	}
}

func TestInfoObject(t *testing.T) {
	_, ts := newTestServer(t, nil, testToken)

	object := call(t, ts, http.MethodGet, "/api/info", testToken, nil).object()
	for _, key := range []string{"hostname", "os", "local_ip", "tun_ip", "mtu", "adapter", "nat_type"} {
		if _, ok := object[key]; !ok {
			t.Errorf("info is missing %q", key)
		}
	}
}

func TestLoginResponseShape(t *testing.T) {
	stub := newStubDirector()
	_, ts := newTestServer(t, stub, testToken)

	object := call(t, ts, http.MethodPost, "/api/auth/login", testToken, map[string]string{
		"server": "p2p.mhzun.top", "username": "tester", "password": "hunter2",
	}).object()
	if object["nickname"] != "tester" || object["member_id"] != "M-1001" {
		t.Errorf("login response: %v", object)
	}
	nested, ok := object["status"].(map[string]any)
	if !ok || nested["state"] != StateConnected {
		t.Errorf("login must carry the full status object, got %v", object["status"])
	}

	// The shell shows the server's phrase for a bad password, which the engine
	// produces as a mapped error.
	stub.setErr("login", engineError{status: http.StatusUnauthorized, msg: "用户名或密码不正确"})
	res := call(t, ts, http.MethodPost, "/api/auth/login", testToken, map[string]string{
		"username": "tester", "password": "wrong",
	})
	if res.status() != http.StatusUnauthorized || res.errorText() != "用户名或密码不正确" {
		t.Errorf("failed login = %d %q", res.status(), res.errorText())
	}

	for _, body := range []any{
		map[string]string{"username": "", "password": "x"},
		map[string]string{"username": "u", "password": ""},
	} {
		res := call(t, ts, http.MethodPost, "/api/auth/login", testToken, body)
		if res.status() != http.StatusBadRequest {
			t.Errorf("empty credential body %v = %d, want 400", body, res.status())
		}
	}
}

func TestRoomEndpoints(t *testing.T) {
	stub := newStubDirector()
	_, ts := newTestServer(t, stub, testToken)

	res := call(t, ts, http.MethodPost, "/api/room/create", testToken, map[string]any{
		"name": "周五联机", "subnet": "10.20.30.0/24", "psk": "secret", "max_members": 8, "allow_relay": true,
	})
	if res.status() != http.StatusOK {
		t.Fatalf("create = %d: %s", res.status(), truncate(res.body))
	}
	if res.object()["state"] != StatePunching {
		t.Errorf("a fresh room should report punching, got %v", res.object()["state"])
	}

	// A bad subnet never reaches the engine: the shell maps 400 to the exact
	// phrase the settings page shows.
	res = call(t, ts, http.MethodPost, "/api/room/create", testToken, map[string]any{"name": "x", "subnet": "10.20.300.0/24"})
	if res.status() != http.StatusBadRequest || res.errorText() != "网段格式不合法" {
		t.Errorf("bad subnet = %d %q", res.status(), res.errorText())
	}
	res = call(t, ts, http.MethodPost, "/api/room/create", testToken, map[string]any{"name": "", "subnet": "10.0.0.0/24"})
	if res.status() != http.StatusBadRequest {
		t.Errorf("empty room name = %d, want 400", res.status())
	}

	res = call(t, ts, http.MethodPost, "/api/room/join", testToken, map[string]any{"code": "  "})
	if res.status() != http.StatusBadRequest {
		t.Errorf("blank invite code = %d, want 400", res.status())
	}
	stub.setErr("join", engineError{status: http.StatusForbidden, msg: "PSK 校验失败"})
	res = call(t, ts, http.MethodPost, "/api/room/join", testToken, map[string]any{"code": "7K42-QT9M", "psk": "nope"})
	if res.status() != http.StatusForbidden || res.errorText() != "PSK 校验失败" {
		t.Errorf("wrong psk = %d %q", res.status(), res.errorText())
	}
	stub.setErr("join", nil)

	// A bare address is the other spelling the settings page can produce.
	res = call(t, ts, http.MethodPost, "/api/room/create", testToken, map[string]any{"name": "x", "subnet": "10.20.30.0"})
	if res.status() != http.StatusOK {
		t.Errorf("bare network address = %d, want 200: %s", res.status(), truncate(res.body))
	}

	res = call(t, ts, http.MethodPost, "/api/room/leave", testToken, map[string]any{})
	if res.status() != http.StatusOK || res.object()["ok"] != true {
		t.Errorf("leave = %d %s", res.status(), truncate(res.body))
	}
	// Leaving is followed by a status read, and it has to say disconnected.
	if status, err := stub.Status(); err != nil || status.State != StateDisconnected {
		t.Errorf("state after leave = %v", status.State)
	}

	res = call(t, ts, http.MethodPost, "/api/room/rotate-psk", testToken, map[string]any{})
	if res.status() != http.StatusOK || res.object()["psk"] != "NEW-SECRET" {
		t.Errorf("rotate-psk = %d %s", res.status(), truncate(res.body))
	}
}

// TestShutdownStopsTheEngine covers the only graceful exit the core has on
// Windows, where the shell's terminate is TerminateProcess: the reply has to
// land first, and the teardown has to outlive the request that asked for it.
func TestShutdownStopsTheEngine(t *testing.T) {
	stub := newStubDirector()
	_, ts := newTestServer(t, stub, testToken)

	res := call(t, ts, http.MethodPost, "/api/shutdown", testToken, nil)
	if res.status() != http.StatusOK || res.object()["ok"] != true {
		t.Fatalf("shutdown = %d %s", res.status(), truncate(res.body))
	}

	// The teardown happens on a goroutine, so wait for the evidence rather than
	// reading a 200 as a promise.
	var calls int
	var given time.Time
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if calls, given = stub.shutdownCall(); calls > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if calls == 0 {
		t.Fatal("the shutdown endpoint never reached the engine")
	}
	if given.IsZero() {
		t.Error("the engine was given a context with no deadline; a stuck helper would hang the process")
	} else if left := time.Until(given); left <= 0 || left > shutdownGrace {
		t.Errorf("shutdown deadline left = %v, want a positive fraction of %v", left, shutdownGrace)
	}

	// A second caller must not turn a teardown that already ran into an error
	// the shell shows the user.
	res = call(t, ts, http.MethodPost, "/api/shutdown", testToken, map[string]any{})
	if res.status() != http.StatusOK {
		t.Errorf("second shutdown = %d, want 200", res.status())
	}
}

func TestShutdownIsGuarded(t *testing.T) {
	stub := newStubDirector()
	_, ts := newTestServer(t, stub, testToken)

	if res := call(t, ts, http.MethodPost, "/api/shutdown", "hunter2", nil); res.status() != http.StatusUnauthorized {
		t.Errorf("wrong token = %d, want 401", res.status())
	}
	// A GET here would let a stray image tag on any loopback-served page stop
	// the core, which is why the route only answers POST.
	if res := call(t, ts, http.MethodGet, "/api/shutdown", testToken, nil); res.status() != http.StatusMethodNotAllowed {
		t.Errorf("GET = %d, want 405", res.status())
	}
	if calls, _ := stub.shutdownCall(); calls != 0 {
		t.Errorf("%d shutdowns reached the engine from rejected requests", calls)
	}
}

func TestMemberEndpoints(t *testing.T) {
	stub := newStubDirector()
	_, ts := newTestServer(t, stub, testToken)

	object := call(t, ts, http.MethodGet, "/api/members", testToken, nil).object()
	members, ok := object["members"].([]any)
	if !ok || len(members) != 1 {
		t.Fatalf("members response: %s", truncate(res0(object)))
	}
	row := members[0].(map[string]any)
	for _, key := range []string{"id", "nickname", "tun_ip", "rtt_ms", "role", "link", "online", "last_seen", "tx_bytes", "rx_bytes"} {
		if _, ok := row[key]; !ok {
			t.Errorf("member row is missing %q", key)
		}
	}

	for _, action := range []string{"kick", "block", "role"} {
		res := call(t, ts, http.MethodPost, "/api/members/M-1002/"+action, testToken, map[string]any{"reason": "测试", "role": "admin", "permanent": true})
		if res.status() != http.StatusOK {
			t.Errorf("%s = %d: %s", action, res.status(), truncate(res.body))
		}
	}
	// A role the engine would reject upstream is screened here, because the
	// alternative is letting a typo reach the room owner's member list.
	res := call(t, ts, http.MethodPost, "/api/members/M-1002/role", testToken, map[string]string{"role": "god"})
	if res.status() != http.StatusBadRequest {
		t.Errorf("bogus role = %d, want 400", res.status())
	}
	stub.setErr("kick", engineError{status: http.StatusForbidden, msg: "没有权限执行该操作"})
	res = call(t, ts, http.MethodPost, "/api/members/M-1002/kick", testToken, map[string]string{})
	if res.status() != http.StatusForbidden {
		t.Errorf("kick without rights = %d, want 403", res.status())
	}

	// ServeMux cleans the double slash away, so an empty member id never reaches
	// the engine as a subject; it is simply not a member action.
	res = call(t, ts, http.MethodPost, "/api/members//kick", testToken, map[string]string{})
	if res.status() != http.StatusNotFound {
		t.Errorf("empty member id = %d, want 404", res.status())
	}
	res = call(t, ts, http.MethodPost, "/api/members/M-1002/kick/extra", testToken, map[string]string{})
	if res.status() != http.StatusNotFound {
		t.Errorf("over-long member path = %d, want 404", res.status())
	}
	res = call(t, ts, http.MethodPost, "/api/members/M-1002/unknown", testToken, map[string]string{})
	if res.status() != http.StatusNotFound {
		t.Errorf("unknown action = %d, want 404", res.status())
	}
}

func TestChatEndpoints(t *testing.T) {
	stub := newStubDirector()
	_, ts := newTestServer(t, stub, testToken)

	object := call(t, ts, http.MethodGet, "/api/chat/history?limit=50", testToken, nil).object()
	if _, ok := object["messages"].([]any); !ok {
		t.Errorf("history must always carry a messages array, got %s", truncate(res0(object)))
	}

	res := call(t, ts, http.MethodPost, "/api/chat", testToken, map[string]string{"text": "开一局"})
	sent := res.object()
	if res.status() != http.StatusOK || sent["id"] != "C-7" {
		t.Fatalf("send chat = %d %s", res.status(), truncate(res.body))
	}
	if sent["text"] != "开一局" || sent["from_name"] != "tester" {
		t.Errorf("sent message echo: %v", sent)
	}
	// The frontend dedupes on the id, so an empty one would render the message
	// twice as soon as the broadcast comes back.
	if id, ok := sent["id"].(string); !ok || id == "" {
		t.Errorf("chat response must carry an id: %v", sent)
	}

	for _, text := range []string{"", "   \n"} {
		res := call(t, ts, http.MethodPost, "/api/chat", testToken, map[string]string{"text": text})
		if res.status() != http.StatusBadRequest {
			t.Errorf("blank message %q = %d, want 400", text, res.status())
		}
	}
	res = call(t, ts, http.MethodPost, "/api/chat", testToken, map[string]string{"text": strings.Repeat("长", maxChatRunes+1)})
	if res.status() != http.StatusBadRequest {
		t.Errorf("oversized message = %d, want 400", res.status())
	}
}

func TestSharesMountsAndGames(t *testing.T) {
	stub := newStubDirector()
	_, ts := newTestServer(t, stub, testToken)

	// Lists are wrapped objects even when empty, because the frontend parses
	// them before it checks for a key.
	for path, key := range map[string]string{"/api/shares": "shares", "/api/mounts": "mounts", "/api/games/custom": "games"} {
		object := call(t, ts, http.MethodGet, path, testToken, nil).object()
		if _, ok := object[key].([]any); !ok {
			t.Errorf("%s should answer with a %s array, got %s", path, key, truncate(res0(object)))
		}
	}

	res := call(t, ts, http.MethodPost, "/api/shares", testToken, map[string]any{
		"path": `D:\Games\RedAlert2\MAPS`, "alias": "红警地图", "readonly": false,
	})
	if res.status() != http.StatusOK || res.object()["id"] != "S1" {
		t.Errorf("create share = %d %s", res.status(), truncate(res.body))
	}
	res = call(t, ts, http.MethodPost, "/api/shares", testToken, map[string]any{"path": "  "})
	if res.status() != http.StatusBadRequest {
		t.Errorf("empty share path = %d, want 400", res.status())
	}
	res = call(t, ts, http.MethodPut, "/api/shares/S1", testToken, map[string]any{"readonly": true})
	if res.status() != http.StatusOK || res.object()["alias"] != "红警地图" {
		t.Errorf("update share = %d %s", res.status(), truncate(res.body))
	}
	res = call(t, ts, http.MethodDelete, "/api/shares/S1", testToken, nil)
	if res.status() != http.StatusOK || res.object()["ok"] != true {
		t.Errorf("delete share = %d %s", res.status(), truncate(res.body))
	}

	stub.setErr("mount", engineError{status: http.StatusBadRequest, msg: "盘符已被占用"})
	res = call(t, ts, http.MethodPost, "/api/mounts", testToken, map[string]any{"share_id": "S1", "drive": "E:"})
	if res.status() != http.StatusBadRequest || res.errorText() != "盘符已被占用" {
		t.Errorf("mount failure = %d %q", res.status(), res.errorText())
	}
	stub.setErr("mount", nil)
	for _, drive := range []string{"C:", "C", "1", "EF", "e"} {
		res := call(t, ts, http.MethodPost, "/api/mounts", testToken, map[string]any{"share_id": "S1", "drive": drive})
		if drive == "e" {
			if res.status() != http.StatusOK {
				t.Errorf("lowercase drive %q = %d, want 200: %s", drive, res.status(), truncate(res.body))
			}
			continue
		}
		if res.status() != http.StatusBadRequest {
			t.Errorf("drive %q should be refused, got %d", drive, res.status())
		}
	}
	res = call(t, ts, http.MethodDelete, "/api/mounts/S1", testToken, nil)
	if res.status() != http.StatusOK {
		t.Errorf("unmount = %d %s", res.status(), truncate(res.body))
	}

	res = call(t, ts, http.MethodPost, "/api/games/custom", testToken, map[string]any{
		"name": "红警2 联机", "process": "game.exe", "proto": "UDP", "ports": "6112,14404", "broadcast": true,
	})
	if res.status() != http.StatusOK || res.object()["id"] != "G-1" {
		t.Errorf("add game = %d %s", res.status(), truncate(res.body))
	}
	for _, ports := range []string{"70000", "6112,", "abc", "-2300", "2400-2300"} {
		res := call(t, ts, http.MethodPost, "/api/games/custom", testToken, map[string]any{
			"name": "x", "process": "game.exe", "proto": "UDP", "ports": ports,
		})
		if res.status() != http.StatusBadRequest {
			t.Errorf("port list %q should be refused, got %d", ports, res.status())
		}
	}
	res = call(t, ts, http.MethodPost, "/api/games/custom", testToken, map[string]any{
		"name": "x", "process": "game.exe", "proto": "SPX",
	})
	if res.status() != http.StatusBadRequest {
		t.Errorf("unknown protocol = %d, want 400", res.status())
	}
	res = call(t, ts, http.MethodDelete, "/api/games/custom/G-1", testToken, nil)
	if res.status() != http.StatusOK {
		t.Errorf("delete game = %d", res.status())
	}
}

func TestSettingsEndpoints(t *testing.T) {
	stub := newStubDirector()
	_, ts := newTestServer(t, stub, testToken)

	object := call(t, ts, http.MethodGet, "/api/settings", testToken, nil).object()
	for _, key := range []string{"server", "nickname", "psk", "mtu", "allow_relay", "prefer_ipv6", "auto_reconnect", "block_unencrypted", "game_profile", "patch_applied"} {
		if _, ok := object[key]; !ok {
			t.Errorf("settings is missing %q", key)
		}
	}

	res := call(t, ts, http.MethodPut, "/api/settings", testToken, map[string]any{"nickname": "阿豪"})
	if res.status() != http.StatusOK || res.object()["nickname"] != "阿豪" {
		t.Errorf("put setting = %d %s", res.status(), truncate(res.body))
	}
	// One key at a time is the documented protocol; a batch would need an
	// ordering rule the engine does not have.
	res = call(t, ts, http.MethodPut, "/api/settings", testToken, map[string]any{"nickname": "a", "mtu": 1420})
	if res.status() != http.StatusBadRequest {
		t.Errorf("batched settings = %d, want 400", res.status())
	}

	res = call(t, ts, http.MethodPost, "/api/settings", testToken, map[string]any{"game_profile": "redalert2", "patch_applied": true})
	if res.status() != http.StatusOK || res.object()["game_profile"] != "redalert2" {
		t.Errorf("game profile = %d %s", res.status(), truncate(res.body))
	}
}

func TestDiagnoseAndTraffic(t *testing.T) {
	stub := newStubDirector()
	s, ts := newTestServer(t, stub, testToken)

	res := call(t, ts, http.MethodPost, "/api/diagnose", testToken, map[string]any{})
	object := res.object()
	summary, ok := object["summary"].(map[string]any)
	if !ok {
		t.Fatalf("diagnose must carry a summary object: %s", truncate(res.body))
	}
	if _, ok := summary["pass"]; !ok {
		t.Errorf("summary is missing the counters: %v", summary)
	}
	checks, ok := object["checks"].([]any)
	if !ok || len(checks) != 1 {
		t.Fatalf("diagnose checks: %s", truncate(res.body))
	}
	row := checks[0].(map[string]any)
	for _, key := range []string{"key", "title", "status", "detail"} {
		if _, ok := row[key]; !ok {
			t.Errorf("check row is missing %q", key)
		}
	}

	// The engine must be handed a deadline, otherwise a stuck check hangs the
	// request past the shell's own timeout and the page never learns why.
	stub.mu.Lock()
	elapsed := time.Since(stub.lastContextDeadline)
	stub.mu.Unlock()
	if want := -s.cfg.DiagnoseTimeout; elapsed > want+time.Second || elapsed < want-time.Second {
		t.Errorf("diagnose deadline was %v from now, want %v", elapsed, want)
	}

	stub.mu.Lock()
	stub.traffic = TrafficView{TotalUp: 10}
	stub.mu.Unlock()
	object = call(t, ts, http.MethodGet, "/api/traffic?window=1h", testToken, nil).object()
	for _, key := range []string{"period_up", "period_down", "peak_up", "peak_down", "total_up", "total_down", "sessions", "relay_ratio", "up", "down"} {
		if _, ok := object[key]; !ok {
			t.Errorf("traffic is missing %q", key)
		}
	}
	// A nil array is what breaks the chart, not an empty one.
	for _, key := range []string{"up", "down"} {
		if _, ok := object[key].([]any); !ok {
			t.Errorf("traffic.%s must be an array even when there is no data, got %T", key, object[key])
		}
	}
}

func TestDiagnoseFixEndpoint(t *testing.T) {
	stub := newStubDirector()
	s, ts := newTestServer(t, stub, testToken)

	// A fixable key answers with the repainted row, never an error status:
	// "could not repair, because X" is a result the page shows in place.
	res := call(t, ts, http.MethodPost, "/api/diagnose/fix", testToken, map[string]any{"key": "hosts"})
	if res.status() != http.StatusOK {
		t.Fatalf("fix hosts = %d %s", res.status(), truncate(res.body))
	}
	object := res.object()
	for _, key := range []string{"key", "title", "fixed", "status", "detail"} {
		if _, ok := object[key]; !ok {
			t.Errorf("fix response is missing %q: %s", key, truncate(res.body))
		}
	}
	if object["key"] != "hosts" || object["fixed"] != true {
		t.Errorf("fix response = %s", truncate(res.body))
	}
	// The key must reach the engine trimmed, and the handler must bound it: a
	// netsh the antivirus holds hostage must not hang the page forever.
	stub.mu.Lock()
	gotKey := stub.lastFixKey
	elapsed := time.Since(stub.lastFixDeadline)
	stub.mu.Unlock()
	if gotKey != "hosts" {
		t.Errorf("engine saw key %q", gotKey)
	}
	if want := -s.cfg.FixTimeout; elapsed > want+time.Second || elapsed < want-time.Second {
		t.Errorf("fix deadline was %v from now, want %v", elapsed, want)
	}

	// A blank key never reaches the engine.
	res = call(t, ts, http.MethodPost, "/api/diagnose/fix", testToken, map[string]any{"key": "   "})
	if res.status() != http.StatusBadRequest {
		t.Errorf("blank key = %d, want 400", res.status())
	}
	if msg, _ := res.object()["error"].(string); msg == "" {
		t.Errorf("blank key must carry a Chinese error phrase: %s", truncate(res.body))
	}

	// A key the engine refuses is the caller's mistake, so it is a 400 with a
	// non-empty Chinese phrase: this is the empty-toast bug class the whole
	// respondErr rewrite exists to prevent.
	res = call(t, ts, http.MethodPost, "/api/diagnose/fix", testToken, map[string]any{"key": "elevation"})
	if res.status() != http.StatusBadRequest {
		t.Errorf("unfixable key = %d, want 400: %s", res.status(), truncate(res.body))
	}
	if msg, _ := res.object()["error"].(string); msg == "" {
		t.Errorf("unfixable key must carry a message: %s", truncate(res.body))
	}

	// Wrong method on a known path is a 405 with a phrase, not a silent miss.
	res = call(t, ts, http.MethodGet, "/api/diagnose/fix", testToken, nil)
	if res.status() != http.StatusMethodNotAllowed {
		t.Errorf("GET fix = %d, want 405", res.status())
	}
}

func TestLogsEndpoints(t *testing.T) {
	d := newStubDirector()
	_, ts := newTestServer(t, d, testToken)

	object := call(t, ts, http.MethodGet, "/api/logs?limit=300", testToken, nil).object()
	lines, ok := object["lines"].([]any)
	if !ok || len(lines) != 1 {
		t.Fatalf("logs = %v", object)
	}

	res := call(t, ts, http.MethodGet, "/api/logs/export", testToken, nil)
	if got := res.meta.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Errorf("export content type = %q", got)
	}
	if got := res.meta.Header.Get("Content-Disposition"); !strings.Contains(got, "tunp2p-core-") {
		t.Errorf("export disposition = %q", got)
	}
	if !strings.Contains(string(res.body), "line one") {
		t.Errorf("export body = %q", truncate(res.body))
	}

	// The tail size is clamped rather than trusted; a caller that asks for the
	// whole file would make the core read a multi-gigabyte log into memory.
	call(t, ts, http.MethodGet, "/api/logs?limit=999999", testToken, nil)
	if got := d.logLimit(); got != maxLogTail {
		t.Errorf("huge limit reached the director as %d, want %d", got, maxLogTail)
	}
	call(t, ts, http.MethodGet, "/api/logs?limit=nonsense", testToken, nil)
	if got := d.logLimit(); got != defaultLogTail {
		t.Errorf("unparsable limit reached the director as %d, want %d", got, defaultLogTail)
	}
	call(t, ts, http.MethodGet, "/api/logs?limit=-5", testToken, nil)
	if got := d.logLimit(); got != 1 {
		t.Errorf("negative limit reached the director as %d, want 1", got)
	}
}

func TestMethodAndPathErrors(t *testing.T) {
	_, ts := newTestServer(t, nil, testToken)

	res := call(t, ts, http.MethodGet, "/api/status", testToken, nil)
	if res.status() != http.StatusOK {
		t.Fatalf("baseline status read failed: %d", res.status())
	}
	res = call(t, ts, http.MethodPost, "/api/status", testToken, map[string]any{})
	if res.status() != http.StatusMethodNotAllowed {
		t.Errorf("wrong method = %d, want 405", res.status())
	}
	res = call(t, ts, http.MethodGet, "/api/nonsense", testToken, nil)
	if res.status() != http.StatusNotFound {
		t.Errorf("unknown path = %d, want 404", res.status())
	}
	// A body that is not JSON is the caller's mistake, not the engine's.
	res = call(t, ts, http.MethodPost, "/api/chat", testToken, "{not json")
	if res.status() != http.StatusBadRequest {
		t.Errorf("malformed body = %d, want 400", res.status())
	}
}

// TestEngineErrorMapping checks the two ways a failure can arrive: one that
// says how to render itself, and one that does not.
func TestEngineErrorMapping(t *testing.T) {
	stub := newStubDirector()
	_, ts := newTestServer(t, stub, testToken)

	stub.setErr("members", engineError{status: http.StatusForbidden, msg: "没有权限执行该操作"})
	res := call(t, ts, http.MethodGet, "/api/members", testToken, nil)
	if res.status() != http.StatusForbidden || res.errorText() != "没有权限执行该操作" {
		t.Errorf("mapped error = %d %q", res.status(), res.errorText())
	}

	stub.setErr("members", errors.New("wintun 驱动未安装"))
	res = call(t, ts, http.MethodGet, "/api/members", testToken, nil)
	if res.status() != http.StatusInternalServerError || res.errorText() != "wintun 驱动未安装" {
		t.Errorf("plain error = %d %q", res.status(), res.errorText())
	}

	// A timeout is a gateway problem, not the user's fault, and the shell
	// shows a different retry hint for it.
	stub.setErr("members", context.DeadlineExceeded)
	res = call(t, ts, http.MethodGet, "/api/members", testToken, nil)
	if res.status() != http.StatusGatewayTimeout {
		t.Errorf("deadline error = %d, want 504", res.status())
	}
}

// umStubError satisfies UserMessager the same way winexec.Error does:
// structurally, with a Chinese message meant for the end user.
type umStubError struct{ msg string }

func (e umStubError) Error() string       { return "winexec: powershell.exe exited 1: no output" }
func (e umStubError) UserMessage() string { return e.msg }

// TestRespondErrNeverEmpty pins the two bugs users actually reported: an error
// toast with nothing in it, and an antivirus block that surfaced as
// "exited 1: no output". Every failure the core emits must carry a non-empty,
// user-readable Chinese message.
func TestRespondErrNeverEmpty(t *testing.T) {
	stub := newStubDirector()
	_, ts := newTestServer(t, stub, testToken)

	// A StatusError whose Error() is empty (signaling.Failure with both Code
	// and Message blank does exactly this) must still produce text.
	stub.setErr("members", engineError{status: http.StatusBadRequest, msg: ""})
	res := call(t, ts, http.MethodGet, "/api/members", testToken, nil)
	if res.status() != http.StatusBadRequest || res.errorText() == "" {
		t.Errorf("empty StatusError = %d %q, want 400 with a non-empty message", res.status(), res.errorText())
	}

	// A plain error whose Error() is empty.
	stub.setErr("members", errors.New(""))
	res = call(t, ts, http.MethodGet, "/api/members", testToken, nil)
	if res.status() != http.StatusInternalServerError || res.errorText() == "" {
		t.Errorf("empty plain error = %d %q, want 500 with a non-empty message", res.status(), res.errorText())
	}

	// A winexec-style error: the technical Error() text stays in the log, the
	// wire carries the UserMessage.
	stub.setErr("members", umStubError{msg: "命令执行被阻止（无输出），请检查安全软件是否拦截了 TunP2P"})
	res = call(t, ts, http.MethodGet, "/api/members", testToken, nil)
	if res.status() != http.StatusInternalServerError ||
		res.errorText() != "命令执行被阻止（无输出），请检查安全软件是否拦截了 TunP2P" {
		t.Errorf("UserMessager error = %d %q", res.status(), res.errorText())
	}

	// Wrapped one level deeper, errors.As must still find it.
	stub.setErr("members", fmt.Errorf("mount share: %w", umStubError{msg: "权限不足，请以管理员身份运行 TunP2P"}))
	res = call(t, ts, http.MethodGet, "/api/members", testToken, nil)
	if res.errorText() != "权限不足，请以管理员身份运行 TunP2P" {
		t.Errorf("wrapped UserMessager = %q", res.errorText())
	}

	stub.setErr("members", context.Canceled)
	res = call(t, ts, http.MethodGet, "/api/members", testToken, nil)
	if res.status() != http.StatusServiceUnavailable || res.errorText() == "" {
		t.Errorf("canceled = %d %q", res.status(), res.errorText())
	}
}

// TestTokenNeverAppearsInResponses is the last line of the process contract:
// the token is a command-line argument any local process can read, so it must
// not also be echoed back.
func TestTokenNeverAppearsInResponses(t *testing.T) {
	_, ts := newTestServer(t, nil, testToken)

	paths := []string{"/healthz", "/api/status", "/api/info", "/api/members", "/api/settings", "/api/traffic", "/api/logs"}
	for _, p := range paths {
		res := call(t, ts, http.MethodGet, p, testToken, nil)
		if bytes.Contains(res.body, []byte(testToken)) {
			t.Errorf("%s echoed the core token back: %s", p, truncate(res.body))
		}
	}
}

// TestRequestBodyIsBounded stops a caller from making the core allocate on our
// behalf; the shell never sends more than a few hundred bytes.
func TestRequestBodyIsBounded(t *testing.T) {
	_, ts := newTestServer(t, nil, testToken)

	res := call(t, ts, http.MethodPost, "/api/chat", testToken, map[string]string{"text": strings.Repeat("a", 3<<20)})
	if res.status() == http.StatusOK {
		t.Error("a 3 MiB request body should not have been accepted")
	}
}

func res0(object map[string]any) []byte {
	b, _ := json.Marshal(object)
	return b
}

// recorder is a minimal ResponseWriter for the guard tests that do not need a
// socket.
type recorder struct {
	code  int
	body  bytes.Buffer
	head  http.Header
	wrote bool
}

func newRecorder() *recorder { return &recorder{code: http.StatusOK, head: http.Header{}} }

func (r *recorder) Header() http.Header { return r.head }

func (r *recorder) Write(p []byte) (int, error) {
	if !r.wrote {
		r.wrote = true
	}
	return r.body.Write(p)
}

func (r *recorder) WriteHeader(status int) {
	if !r.wrote {
		r.code = status
		r.wrote = true
	}
}
