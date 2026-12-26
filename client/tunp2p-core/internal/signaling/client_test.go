package signaling

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"tunp2p/core/internal/logging"
)

func TestMain(m *testing.M) {
	// The client logs a line per frame, which turns a failing assertion into a
	// search. TUNP2P_TEST_LOG=1 brings the lines back.
	if os.Getenv("TUNP2P_TEST_LOG") == "" {
		logging.SetWriter(io.Discard)
	} else {
		logging.SetLevel(logging.LevelDebug)
	}
	os.Exit(m.Run())
}

// fakeSignal is a signalling server small enough to script from a test.
//
// It is deliberately not the reference server: these tests need to answer with
// exactly one malformed frame, or to say nothing at all, which a faithful
// server would never do.
type fakeSignal struct {
	t    *testing.T
	srv  *httptest.Server
	path string

	mu      sync.Mutex
	conn    *websocket.Conn
	queries []string
	got     []Envelope
	closes  int

	// writeMu is separate from mu because a handler that answers a frame must
	// not hold the state lock while the socket blocks.
	writeMu sync.Mutex
}

func newFakeSignal(t *testing.T, onFrame func(fs *fakeSignal, env Envelope)) *fakeSignal {
	t.Helper()
	fs := &fakeSignal{t: t, path: EndpointPath}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc(EndpointPath, func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade failed: %v", err)
			return
		}
		fs.mu.Lock()
		fs.conn = ws
		fs.queries = append(fs.queries, r.URL.RawQuery)
		fs.mu.Unlock()

		ws.SetReadLimit(MaxFrameBytes)
		for {
			_, data, err := ws.ReadMessage()
			if err != nil {
				fs.mu.Lock()
				if fs.conn == ws {
					fs.closes++
					fs.conn = nil
				}
				fs.mu.Unlock()
				_ = ws.Close()
				return
			}
			var env Envelope
			if err := json.Unmarshal(data, &env); err != nil {
				fs.send(Envelope{Type: TypeError, ID: "", Err: &Failure{Code: CodeBadFrame, Message: "帧无法解析"}})
				continue
			}
			fs.mu.Lock()
			fs.got = append(fs.got, env)
			fs.mu.Unlock()
			if env.Type == TypePing {
				// A real server answers a ping; doing it here keeps every test
				// from having to re-implement the heartbeat to get an RTT.
				var p Ping
				if err := json.Unmarshal(env.Data, &p); err == nil {
					fs.send(Envelope{Type: TypePong, ID: env.ID, Data: mustJSON(p)})
				}
			}
			if onFrame != nil {
				onFrame(fs, env)
			}
		}
	})
	mux.HandleFunc("/missing", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	fs.srv = httptest.NewServer(mux)
	t.Cleanup(fs.srv.Close)
	return fs
}

func (fs *fakeSignal) host() string {
	return strings.TrimPrefix(fs.srv.URL, "http://")
}

// send writes one frame to the live connection, waiting briefly for one to
// exist so a test that reconnects does not have to know when the socket landed.
func (fs *fakeSignal) send(env Envelope) {
	fs.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		fs.mu.Lock()
		conn := fs.conn
		fs.mu.Unlock()
		if conn != nil {
			fs.writeMu.Lock()
			err := conn.WriteJSON(env)
			fs.writeMu.Unlock()
			if err != nil {
				fs.t.Errorf("fake server write: %v", err)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	fs.t.Fatalf("no live signalling connection to write %s", env.Type)
}

func (fs *fakeSignal) lastQuery() string {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if len(fs.queries) == 0 {
		return ""
	}
	return fs.queries[len(fs.queries)-1]
}

func (fs *fakeSignal) frames() []Envelope {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	out := make([]Envelope, len(fs.got))
	copy(out, fs.got)
	return out
}

// clientFor builds a client pointed at the fake server with the timeouts a test
// can tolerate.
func clientFor(fs *fakeSignal, token string, onEvent func(Event)) *Client {
	return New(Config{
		Server:         fs.host(),
		Scheme:         "ws",
		DeviceID:       "device-test",
		Token:          token,
		DialTimeout:    2 * time.Second,
		RequestTimeout: 2 * time.Second,
		Heartbeat:      200 * time.Millisecond,
		IdleTimeout:    600 * time.Millisecond,
		OnEvent:        onEvent,
		AutoReconnect:  false,
	})
}

// welcomeFor is the welcome document an authenticated fake connection receives.
func welcomeFor() Welcome {
	return Welcome{
		ServerVersion:    "test",
		ProtoVersion:     ProtoVersion,
		MemberID:         "M-1001",
		Nickname:         "tester",
		HeartbeatSeconds: 20,
		MaxFrameBytes:    MaxFrameBytes,
	}
}

func TestCleanHost(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"p2p.mhzun.top", "p2p.mhzun.top"},
		{" https://p2p.mhzun.top/ ", "p2p.mhzun.top"},
		{"wss://p2p.mhzun.top:8443", "p2p.mhzun.top:8443"},
		{"127.0.0.1:8443", "127.0.0.1:8443"},
		{"::1", "[::1]"},
		{"[::1]:8443", "[::1]:8443"},
		{"p2p.mhzun.top/signal", "p2p.mhzun.top"},
	}
	for _, tc := range cases {
		if got := cleanHost(tc.in); got != tc.want {
			t.Errorf("cleanHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestDialTargetKeepsTokenOutOfLogs is a guard on shape rather than content: the
// URL must carry the token, because the WebSocket handshake cannot take a header
// from every client we support, and any future change that moves it into a
// logged field has to break this test on purpose.
func TestDialTargetCarriesCredentials(t *testing.T) {
	c := New(Config{Server: "example.test", DeviceID: "dev-1"})
	c.mu.Lock()
	c.token = "secret-token"
	target := c.dialTargetLocked()
	c.mu.Unlock()

	for _, want := range []string{"wss://example.test" + EndpointPath, "token=secret-token", "device_id=dev-1"} {
		if !strings.Contains(target, want) {
			t.Errorf("dial target %q missing %q", target, want)
		}
	}
}

func TestValidInviteCodeShape(t *testing.T) {
	for _, good := range []string{"7K42-QT9M", "2345-6789", "ABCD-WXYZ"} {
		if !ValidInviteCode(good) {
			t.Errorf("%q should be a valid invite code", good)
		}
	}
	// 0, O, 1 and I are excluded because these codes are read out loud.
	for _, bad := range []string{"", "7K42QT9M", "7K4-QT9M", "0K42-QT9M", "OK42-QT9M", "7K42-QT9N ", "7k42-qt9m"} {
		if ValidInviteCode(bad) {
			t.Errorf("%q should not be a valid invite code", bad)
		}
	}
}

func TestFailureMapsToStatusCode(t *testing.T) {
	cases := map[string]int{
		CodeAuthFailed:      401,
		CodePSKMismatch:     403,
		CodeRoomNotFound:    404,
		CodeRoomFull:        409,
		CodeFrameTooLarge:   413,
		CodeRateLimited:     429,
		"from_the_next_boy": 500,
	}
	for code, want := range cases {
		f := &Failure{Code: code, Message: "x"}
		if got := f.HTTPStatus(); got != want {
			t.Errorf("status for %q = %d, want %d", code, got, want)
		}
	}
	if !(&Failure{Code: CodeAuthExpired}).IsAuth() {
		t.Error("auth_expired must be treated as an auth failure")
	}
	if (&Failure{Code: CodeRoomFull}).IsAuth() {
		t.Error("a full room is not an auth failure")
	}
}

func TestBackoffGrowsToTheCeiling(t *testing.T) {
	c := New(Config{BackoffMin: time.Second, BackoffMax: 30 * time.Second})
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second}
	for tries, expect := range want {
		if got := c.backoff(tries); got != expect {
			t.Errorf("backoff(%d) = %v, want %v", tries, got, expect)
		}
	}
	// A very long outage must not overflow into a negative or absurd delay.
	if got := c.backoff(200); got != 30*time.Second {
		t.Errorf("backoff(200) = %v, want the ceiling", got)
	}
}

func TestFrameBytesBoundsThePayload(t *testing.T) {
	if _, err := FrameBytes(EncodeFrame(make([]byte, MaxRelayBytes+1))); err == nil {
		t.Error("an oversized relay frame must be rejected")
	}
	if _, err := FrameBytes(""); err == nil {
		t.Error("an empty relay frame must be rejected")
	}
	raw := []byte{cryptoxMagic, 'x', 'y'}
	got, err := FrameBytes(EncodeFrame(raw))
	if err != nil {
		t.Fatalf("a normal frame should decode: %v", err)
	}
	if string(got) != string(raw) {
		t.Errorf("round trip changed the frame: %v != %v", got, raw)
	}
}

const cryptoxMagic = 'T'

func TestRequestRoundTrip(t *testing.T) {
	fs := newFakeSignal(t, func(fs *fakeSignal, env Envelope) {
		switch env.Type {
		case TypeRoomCreate:
			fs.send(Envelope{Type: AckType(env.Type), ID: env.ID, Data: mustJSON(struct {
				Room Room `json:"room"`
			}{Room: Room{ID: "R1", Code: "7K42-QT9M", OwnerID: "M-1001", Subnet: "10.20.30.0/24", Members: []Member{{MemberID: "M-1001", Role: RoleOwner, TunIP: "10.20.30.1"}}}})})
		}
	})

	events := captureEvents()
	c := clientFor(fs, "valid-token", events.handle)
	ctx := context.Background()

	// The fake sends welcome as soon as a connection carrying a token arrives.
	go fs.send(Envelope{Type: TypeWelcome, Data: mustJSON(welcomeFor())})

	room, err := c.CreateRoom(ctx, RoomCreateReq{Name: "周五联机", Subnet: "10.20.30.0/24", MaxMembers: 8})
	if err != nil {
		t.Fatalf("create room: %v", err)
	}
	if room.Code != "7K42-QT9M" || room.Members[0].TunIP != "10.20.30.1" {
		t.Errorf("unexpected room document: %+v", room)
	}
	if c.Room() == nil || c.MemberID() != "M-1001" {
		t.Errorf("client did not adopt the room: room=%+v member=%q", c.Room(), c.MemberID())
	}

	// The create request must have gone out with an id the ack could answer.
	var sawCreate bool
	for _, env := range fs.frames() {
		if env.Type == TypeRoomCreate {
			sawCreate = true
			if env.ID == "" {
				t.Error("a request was sent without an id")
			}
		}
	}
	if !sawCreate {
		t.Fatal("the fake server never saw room_create")
	}
	if !events.saw(EventRoomSync) {
		t.Errorf("expected a room sync event, got %v", events.kinds())
	}
}

// TestLoginDropsAStaleToken covers the case where the user is typing their
// password: an old token must not be presented, or the server refuses the
// connection before it ever sees the credentials and a correct password looks
// broken.
func TestLoginDropsAStaleToken(t *testing.T) {
	fs := newFakeSignal(t, func(fs *fakeSignal, env Envelope) {
		if env.Type == TypeLogin {
			var req LoginReq
			if err := json.Unmarshal(env.Data, &req); err != nil {
				t.Errorf("login body: %v", err)
			}
			fs.send(Envelope{Type: AckType(TypeLogin), ID: env.ID, Data: mustJSON(LoginAck{
				Token: "fresh-token", MemberID: "M-2002", Nickname: req.Username, ExpiresAt: time.Now().Add(72 * time.Hour).Unix(),
			})})
			// The real server sends welcome right after the ack on a socket that
			// started out anonymous, so the client must tolerate it late.
			fs.send(Envelope{Type: TypeWelcome, Data: mustJSON(welcomeFor())})
		}
	})

	tokens := captureTokens()
	c := clientFor(fs, "expired-token", nil)
	c.cfg.OnTokenChanged = tokens.handle

	ack, err := c.Login(context.Background(), "tester", "hunter2", "")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if ack.MemberID != "M-2002" {
		t.Errorf("unexpected ack: %+v", ack)
	}
	if q := fs.lastQuery(); strings.Contains(q, "token=") {
		t.Errorf("an anonymous login should not present the stale token, query was %q", q)
	}
	if c.Token() != "fresh-token" {
		t.Errorf("token after login = %q, want the new one", c.Token())
	}
	if got := tokens.wait(t); got != "fresh-token" {
		t.Errorf("OnTokenChanged saw %q", got)
	}
	if !c.Available() {
		t.Error("relay should be available with no feature restriction")
	}
}

// TestExpiredTokenClearsTheSession is the other half: presenting a bad token
// must not be retried, and the client has to give up the credential so the
// shell can show the login screen.
func TestExpiredTokenClearsTheSession(t *testing.T) {
	fs := newFakeSignal(t, nil)
	c := clientFor(fs, "expired-token", nil)
	// An authenticated socket is refused before it can send anything, which is
	// exactly what an expired token looks like from the client side.
	go fs.send(Envelope{Type: TypeError, Err: &Failure{Code: CodeAuthExpired, Message: "登录状态已过期，请重新登录"}})

	err := c.dial(context.Background())
	if !errors.Is(err, ErrAuthExpired) {
		t.Fatalf("dial with an expired token = %v, want ErrAuthExpired", err)
	}
	if c.Token() != "" {
		t.Errorf("an expired session must clear the token, still holding %q", c.Token())
	}
	if c.alive() {
		t.Error("the rejected connection must not be kept")
	}
}

func TestPingIsAnsweredWithoutTheCaller(t *testing.T) {
	answered := make(chan Ping, 4)
	fs := newFakeSignal(t, func(fs *fakeSignal, env Envelope) {
		if env.Type == TypePong {
			var p Ping
			if err := json.Unmarshal(env.Data, &p); err == nil {
				answered <- p
			}
		}
	})
	c := clientFor(fs, "valid-token", nil)
	go fs.send(Envelope{Type: TypeWelcome, Data: mustJSON(welcomeFor())})
	if err := c.dial(context.Background()); err != nil {
		t.Fatalf("dial: %v", err)
	}
	// The fake asks for the round trip in microseconds, which is what the
	// client echoes back for its own RTT sample.
	fs.send(Envelope{Type: TypePing, Data: mustJSON(Ping{TS: time.Now().Add(-15 * time.Millisecond).UnixMicro()})})

	select {
	case p := <-answered:
		if p.TS == 0 {
			t.Error("pong did not echo the ping timestamp")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the client never answered a ping")
	}
	// The client probes on its own schedule, so wait for the sample rather
	// than asserting the instant after the handshake.
	deadline := time.Now().Add(2 * time.Second)
	var rtt time.Duration
	for time.Now().Before(deadline) {
		if rtt = c.Status().RTT; rtt > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if rtt <= 0 {
		t.Fatalf("RTT sample = %v, want a positive value", rtt)
	}
	if rtt > time.Second {
		t.Errorf("RTT sample %v is implausible for a loopback socket", rtt)
	}
}

func TestRelayFrameReachesTheDataPlane(t *testing.T) {
	type received struct {
		from  string
		frame []byte
	}
	got := make(chan received, 4)
	fs := newFakeSignal(t, nil)
	c := New(Config{
		Server:         fs.host(),
		Scheme:         "ws",
		Token:          "valid-token",
		DialTimeout:    2 * time.Second,
		RequestTimeout: 2 * time.Second,
		OnRelay: func(from string, frame []byte) {
			got <- received{from: from, frame: frame}
		},
	})
	go fs.send(Envelope{Type: TypeWelcome, Data: mustJSON(welcomeFor())})
	if err := c.dial(context.Background()); err != nil {
		t.Fatalf("dial: %v", err)
	}

	payload := []byte{cryptoxMagic, 1, 4, 0, 1, 2, 3, 4, 5, 6, 7, 8}
	fs.send(Envelope{Type: TypeRelayRecv, Data: mustJSON(RelayRecvReq{From: "M-1002", Frame: EncodeFrame(payload)})})

	select {
	case r := <-got:
		if r.from != "M-1002" {
			t.Errorf("relay attributed to %q", r.from)
		}
		if string(r.frame) != string(payload) {
			t.Errorf("relay frame changed: %v", r.frame)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the relay callback never fired")
	}

	// A frame the protocol forbids must be dropped before it reaches anyone who
	// would try to parse it as a tunnel packet.
	fs.send(Envelope{Type: TypeRelayRecv, Data: mustJSON(RelayRecvReq{From: "M-1002", Frame: EncodeFrame(make([]byte, MaxRelayBytes+1))})})
	select {
	case r := <-got:
		t.Fatalf("an oversized frame was delivered: %d bytes", len(r.frame))
	case <-time.After(150 * time.Millisecond):
	}

	if err := c.SendRelay("M-1002", payload); err != nil {
		t.Fatalf("send relay: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		for _, env := range fs.frames() {
			if env.Type == TypeRelaySend {
				var req RelaySendReq
				if err := json.Unmarshal(env.Data, &req); err != nil {
					t.Fatalf("relay body: %v", err)
				}
				if req.To != "M-1002" || req.Frame != EncodeFrame(payload) {
					t.Errorf("unexpected relay request: %+v", req)
				}
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the fake server never saw relay_send")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestSendRelayWithoutAConnection proves the relay interface degrades the way
// the data plane needs: an error, not a block. A relay that queued frames while
// the socket was down would hold tunnel traffic that the planner has already
// decided to re-probe.
func TestSendRelayWithoutAConnection(t *testing.T) {
	c := New(Config{Server: "127.0.0.1:1", Scheme: "ws", DialTimeout: time.Second})
	if err := c.SendRelay("M-9", []byte{cryptoxMagic, 1}); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("SendRelay with no socket = %v, want ErrNotConnected", err)
	}
	if c.Available() {
		t.Error("a client with no connection must not advertise the relay")
	}
	if err := c.SendRelay("M-9", nil); err == nil {
		t.Error("an empty frame should be rejected before it reaches the socket")
	}
}

func TestRosterAndMemberEventsReachTheHandler(t *testing.T) {
	fs := newFakeSignal(t, nil)
	events := captureEvents()
	c := clientFor(fs, "valid-token", events.handle)
	go fs.send(Envelope{Type: TypeWelcome, Data: mustJSON(welcomeFor())})
	if err := c.dial(context.Background()); err != nil {
		t.Fatalf("dial: %v", err)
	}

	fs.send(Envelope{Type: TypeRoster, Data: mustJSON(Roster{Members: []Member{{MemberID: "M-1001"}, {MemberID: "M-1002"}}})})
	fs.send(Envelope{Type: TypeMemberJoin, Data: mustJSON(MemberChange{Member: Member{MemberID: "M-1003", Nickname: "阿豪"}})})
	fs.send(Envelope{Type: TypeMemberLeave, Data: mustJSON(MemberChange{Member: Member{MemberID: "M-1002"}})})
	fs.send(Envelope{Type: TypeKicked, Data: mustJSON(Kicked{Reason: "房间要解散了", Banned: true})})

	want := []EventKind{EventConnected, EventRoster, EventMemberJoin, EventMemberLeave, EventKicked}
	if err := events.waitFor(want); err != nil {
		t.Errorf("%v (got %v)", err, events.kinds())
	}
	// A kick clears the seat immediately: the caller must not be able to read a
	// room the server has already removed us from.
	if c.Room() != nil {
		t.Errorf("room survived a kick: %+v", c.Room())
	}
	member := events.lastMember()
	if member == nil || member.MemberID != "M-1002" {
		t.Errorf("unexpected member payload %+v", member)
	}
}

func TestUnknownFrameTypeIsIgnored(t *testing.T) {
	fs := newFakeSignal(t, nil)
	events := captureEvents()
	c := clientFor(fs, "valid-token", events.handle)
	go fs.send(Envelope{Type: TypeWelcome, Data: mustJSON(welcomeFor())})
	if err := c.dial(context.Background()); err != nil {
		t.Fatalf("dial: %v", err)
	}
	// A future server pushing a type this client predates must not disturb it.
	fs.send(Envelope{Type: "room_promoted", Data: mustJSON(map[string]string{"member_id": "M-1001"})})
	fs.send(Envelope{Type: TypeMemberUpdate, Data: mustJSON(MemberChange{Member: Member{MemberID: "M-1004"}})})

	if err := events.waitFor([]EventKind{EventConnected, EventMemberUpdate}); err != nil {
		t.Errorf("%v (got %v)", err, events.kinds())
	}
}

func TestProtocolVersionMismatchEndsTheConnection(t *testing.T) {
	fs := newFakeSignal(t, nil)
	events := captureEvents()
	c := clientFor(fs, "valid-token", events.handle)
	wrong := welcomeFor()
	wrong.ProtoVersion = ProtoVersion + 1
	go fs.send(Envelope{Type: TypeWelcome, Data: mustJSON(wrong)})

	err := c.dial(context.Background())
	if err == nil || !strings.Contains(err.Error(), "版本") {
		t.Fatalf("dial with a v%d server = %v, want a version error", wrong.ProtoVersion, err)
	}
	if c.alive() {
		t.Error("a connection with an unusable protocol must be closed")
	}
}

func TestRequestHonoursTheCallersDeadline(t *testing.T) {
	fs := newFakeSignal(t, func(fs *fakeSignal, env Envelope) {
		// Say nothing at all: the only way out is the caller's context.
		_ = env
	})
	c := clientFor(fs, "valid-token", nil)
	c.cfg.RequestTimeout = 10 * time.Second
	go fs.send(Envelope{Type: TypeWelcome, Data: mustJSON(welcomeFor())})

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.CreateRoom(ctx, RoomCreateReq{Name: "n"}); err == nil {
		t.Fatal("a silent server must not satisfy a request")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("the caller's 200ms deadline was ignored: waited %v", elapsed)
	}

	// The abandoned request must not leave a pending entry behind, or every
	// late ack would be delivered to nobody.
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	if len(c.pending) != 0 {
		t.Errorf("%d requests still pending after the timeout", len(c.pending))
	}
}

func TestCloseIsIdempotentAndStopsDials(t *testing.T) {
	fs := newFakeSignal(t, nil)
	c := clientFor(fs, "valid-token", nil)
	go fs.send(Envelope{Type: TypeWelcome, Data: mustJSON(welcomeFor())})
	if err := c.dial(context.Background()); err != nil {
		t.Fatalf("dial: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if err := c.dial(context.Background()); !errors.Is(err, ErrClosed) {
		t.Errorf("dial after close = %v, want ErrClosed", err)
	}
	if c.alive() {
		t.Error("the socket survived Close")
	}
}

// TestRelayDisabledByFeatureFlag is the server taking a capability away without
// a protocol change, which is the reason Features uses pointers.
func TestRelayDisabledByFeatureFlag(t *testing.T) {
	off := false
	features := Features{Relay: &off}
	if features.RelayAllowed() {
		t.Error("relay explicitly disabled must read as disabled")
	}
	if !(Features{}).RelayAllowed() {
		t.Error("a server that never mentions the feature must not disable relay")
	}

	missing := Features{}
	if !missing.RelayAllowed() {
		t.Error("absent feature flag should default to allowed")
	}
}

// TestFailureErrorIsReadable keeps the log rendering honest: an error value
// marshalled into a log record has to say something.
func TestFailureErrorIsReadable(t *testing.T) {
	f := &Failure{Code: CodeRoomFull, Message: "房间人数已满"}
	if f.Error() != "房间人数已满" {
		t.Errorf("Error() = %q", f.Error())
	}
	bare := &Failure{Code: CodeRoomFull}
	if bare.Error() != CodeRoomFull {
		t.Errorf("a message-less failure should print its code, got %q", bare.Error())
	}
	var nilFailure *Failure
	if nilFailure.Error() != "" {
		t.Error("a nil failure must not panic")
	}
}

// captureEvents collects the events a client emits so a test can wait for a
// sequence instead of sleeping.
type eventLog struct {
	mu     sync.Mutex
	events []Event
}

func captureEvents() *eventLog { return &eventLog{} }

func (e *eventLog) handle(ev Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, ev)
}

func (e *eventLog) snapshot() []Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Event(nil), e.events...)
}

func (e *eventLog) kinds() []EventKind {
	var out []EventKind
	for _, ev := range e.snapshot() {
		out = append(out, ev.Kind)
	}
	return out
}

// waitFor blocks until want has appeared, in order but not necessarily
// adjacent, because a real connection emits the frames nobody asked for too.
func (e *eventLog) waitFor(want []EventKind) error {
	deadline := time.Now().Add(2 * time.Second)
	for {
		seen := e.kinds()
		i := 0
		for _, kind := range seen {
			if i < len(want) && kind == want[i] {
				i++
			}
		}
		if i == len(want) {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for " + wantString(want))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func wantString(kinds []EventKind) string {
	parts := make([]string, len(kinds))
	for i, k := range kinds {
		parts[i] = string(k)
	}
	return strings.Join(parts, " -> ")
}

// saw reports whether a kind was ever emitted.
func (e *eventLog) saw(kind EventKind) bool {
	for _, ev := range e.snapshot() {
		if ev.Kind == kind {
			return true
		}
	}
	return false
}

// lastMember is the member carried by the most recent member event, which is
// what tells a test whether the payload or only the kind arrived.
func (e *eventLog) lastMember() *Member {
	events := e.snapshot()
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].Member != nil {
			return events[i].Member
		}
	}
	return nil
}

// captureTokens records token rotation callbacks.
type tokenLog struct{ ch chan string }

func captureTokens() *tokenLog { return &tokenLog{ch: make(chan string, 4)} }

func (t *tokenLog) handle(token string, _ int64) { t.ch <- token }

func (t *tokenLog) wait(tb testing.TB) string {
	tb.Helper()
	select {
	case token := <-t.ch:
		return token
	case <-time.After(2 * time.Second):
		tb.Fatal("no token change was reported")
		return ""
	}
}
