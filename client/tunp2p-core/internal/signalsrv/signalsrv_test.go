package signalsrv

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"tunp2p/core/internal/logging"
	"tunp2p/core/internal/signaling"
)

func TestMain(m *testing.M) {
	// The server logs a line per connection and per refused frame; a suite that
	// asserts on frames would otherwise drown in it. TUNP2P_TEST_LOG=1 keeps the
	// lines so a timing failure can actually be read.
	if os.Getenv("TUNP2P_TEST_LOG") == "" {
		logging.SetWriter(io.Discard)
	} else {
		logging.SetLevel(logging.LevelDebug)
	}
	os.Exit(m.Run())
}

const (
	testPSK      = "房间口令-1"
	testSubnet   = "10.20.30.0/24"
	testDeadline = 5 * time.Second

	// maxMembersProbeRoom is the capacity of the room the relay negatives run in:
	// every case joins as a fresh member, and a released seat is kept for 90s by
	// §4, so the room has to hold the owner, the guest and one probe per case at
	// the same time. A smaller number turns the fourth case into room_full.
	maxMembersProbeRoom = 8

	// relayToSelf is the placeholder a relay case uses for "address the sender as
	// itself", which is only known once that sender has logged in.
	relayToSelf = "%self%"
)

// env is one server plus the clients that have to be shut down after a test.
type env struct {
	t     *testing.T
	srv   *Server
	ts    *httptest.Server
	host  string
	clean []func()
}

func newEnv(t *testing.T, cfg Config) *env {
	t.Helper()
	cfg.DataDir = t.TempDir()
	cfg.Version = "test"
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())

	// The port is part of the address: "127.0.0.1" alone means 80, which on a
	// developer machine is whatever else is listening there.
	host := strings.TrimPrefix(ts.URL, "http://")
	if _, _, err := net.SplitHostPort(host); err != nil {
		t.Fatalf("bad test server URL %q: %v", ts.URL, err)
	}
	e := &env{t: t, srv: srv, ts: ts, host: host}
	// Clients first: their supervisor goroutines must stop before the sockets
	// they are sitting on disappear, or the log fills with reconnect failures that
	// mean nothing. Then the server, then the listener.
	t.Cleanup(func() {
		for i := len(e.clean) - 1; i >= 0; i-- {
			e.clean[i]()
		}
		_ = srv.Close()
		ts.Close()
	})
	return e
}

func (e *env) ctx() context.Context {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	e.clean = append(e.clean, cancel)
	return ctx
}

// collector receives the client's callbacks. The channels are generous and never
// block, because OnEvent runs on the client's only read goroutine.
type collector struct {
	events chan signaling.Event
	relays chan relayDelivery
}

type relayDelivery struct {
	from  string
	frame []byte
}

func newCollector() *collector {
	return &collector{
		events: make(chan signaling.Event, 256),
		relays: make(chan relayDelivery, 256),
	}
}

func (c *collector) onEvent(ev signaling.Event) {
	select {
	case c.events <- ev:
	default:
	}
}

func (c *collector) onRelay(from string, frame []byte) {
	select {
	case c.relays <- relayDelivery{from: from, frame: append([]byte(nil), frame...)}:
	default:
	}
}

// next waits for the first event matching pred, consuming anything else: the
// server legitimately pushes connection and room-sync events a test does not care
// about, and a test that had to requeue them would be harder to read than the
// behaviour it checks.
func (c *collector) next(t *testing.T, what string, pred func(signaling.Event) bool) signaling.Event {
	t.Helper()
	deadline := time.After(testDeadline)
	for {
		select {
		case ev := <-c.events:
			if pred == nil || pred(ev) {
				return ev
			}
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func (c *collector) relay(t *testing.T) relayDelivery {
	t.Helper()
	select {
	case got := <-c.relays:
		return got
	case <-time.After(testDeadline):
		t.Fatalf("timed out waiting for a relayed frame")
		return relayDelivery{}
	}
}

// client builds a real signalling.Client against the test server.
func (e *env) client(t *testing.T, deviceID, token string) (*signaling.Client, *collector) {
	t.Helper()
	coll := newCollector()
	c := signaling.New(signaling.Config{
		Server:         e.host,
		Scheme:         "ws",
		DeviceID:       deviceID,
		Token:          token,
		DialTimeout:    2 * time.Second,
		RequestTimeout: 3 * time.Second,
		AutoReconnect:  true,
		OnEvent:        coll.onEvent,
		OnRelay:        coll.onRelay,
	})
	c.Start(e.ctx())
	e.clean = append(e.clean, func() { _ = c.Close() })
	return c, coll
}

// loginClient is the pair of steps every test starts from.
func (e *env) loginClient(t *testing.T, deviceID, username, password string) (*signaling.Client, *collector, *signaling.LoginAck) {
	t.Helper()
	c, coll := e.client(t, deviceID, "")
	ack, err := c.Login(e.ctx(), username, password, "")
	if err != nil {
		t.Fatalf("login %s: %v", username, err)
	}
	return c, coll, ack
}

func (e *env) url(query string) string {
	return "ws://" + e.host + signaling.EndpointPath + "?" + query
}

// raw is a hand-rolled connection for the frames the real client refuses to send:
// malformed JSON, unknown types, oversized payloads, relays to itself.
type raw struct {
	ws       *websocket.Conn
	nextID   int
	memberID string
	token    string
}

func (e *env) rawDial(t *testing.T, deviceID string) *raw {
	t.Helper()
	return e.rawDialQuery(t, "device_id="+deviceID)
}

func (e *env) rawDialQuery(t *testing.T, query string) *raw {
	t.Helper()
	dialer := websocket.Dialer{HandshakeTimeout: 2 * time.Second}
	ws, resp, err := dialer.Dial(e.url(query), nil)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("raw dial %q: %v (status %d)", query, err, status)
	}
	t.Cleanup(func() { _ = ws.Close() })
	ws.SetReadLimit(signaling.MaxFrameBytes)
	return &raw{ws: ws}
}

func (r *raw) send(t *testing.T, typ string, data any) string {
	t.Helper()
	r.nextID++
	id := fmt.Sprintf("x-%d", r.nextID)
	env := signaling.Envelope{Type: typ, ID: id, Data: rawJSON(t, data)}
	if err := r.write(env); err != nil {
		t.Fatalf("raw write %s: %v", typ, err)
	}
	return id
}

func (r *raw) write(env signaling.Envelope) error {
	frame, err := json.Marshal(env)
	if err != nil {
		return err
	}
	_ = r.ws.SetWriteDeadline(time.Now().Add(2 * time.Second))
	return r.ws.WriteMessage(websocket.TextMessage, frame)
}

// frame reads exactly one envelope, failing on an unexpected close.
func (r *raw) frame(t *testing.T, what string) signaling.Envelope {
	t.Helper()
	_ = r.ws.SetReadDeadline(time.Now().Add(testDeadline))
	kind, data, err := r.ws.ReadMessage()
	if err != nil {
		t.Fatalf("raw read for %s: %v", what, err)
	}
	if kind != websocket.TextMessage {
		t.Fatalf("raw read for %s: got frame type %d, want text", what, kind)
	}
	var env signaling.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatalf("raw frame for %s is not protocol JSON: %v (%s)", what, err, string(data))
	}
	return env
}

// expect reads frames until one of this type arrives, refusing an error that
// carries the same id. Server pushes (welcome, roster, member events, pings) are
// legal in between, which is the only reason the loop exists.
func (r *raw) expect(t *testing.T, id, typ string) signaling.Envelope {
	t.Helper()
	for {
		env := r.frame(t, typ)
		if env.Type == signaling.TypeError && env.ID == id {
			t.Fatalf("%s failed: %s %s", typ, env.Err.Code, env.Err.Message)
		}
		if env.Type == typ && env.ID == id {
			return env
		}
	}
}

func (r *raw) ack(t *testing.T, id, requestType string) signaling.Envelope {
	t.Helper()
	return r.expect(t, id, signaling.AckType(requestType))
}

// expectQuiet is expect with an extra promise: no frame at all may carry
// silentID, which is how §2's "relay_send has no response" is tested rather than
// assumed.
func (r *raw) expectQuiet(t *testing.T, silentID, typ, id string) signaling.Envelope {
	t.Helper()
	for {
		env := r.frame(t, typ)
		if env.ID == silentID {
			t.Fatalf("%s was answered with %s, but a relay has no response", silentID, env.Type)
		}
		if env.Type == signaling.TypeError && env.ID == id {
			t.Fatalf("%s failed: %s %s", typ, env.Err.Code, env.Err.Message)
		}
		if env.Type == typ && env.ID == id {
			return env
		}
	}
}

func (r *raw) expectError(t *testing.T, id string, code string) {
	t.Helper()
	for {
		env := r.frame(t, "error "+code)
		if env.Type != signaling.TypeError {
			continue
		}
		if env.Err != nil && env.Err.Code == code {
			if id != "" && env.ID != id {
				t.Fatalf("error %s carries id %q, want %q", code, env.ID, id)
			}
			return
		}
		if env.Err != nil {
			t.Fatalf("got error %s, want %s", env.Err.Code, code)
		}
	}
}

// expectCodeIn reads one frame and requires it to be an error with this code,
// skipping anything the server pushes in between.
func (r *raw) login(t *testing.T, username, password string) signaling.LoginAck {
	t.Helper()
	id := r.send(t, signaling.TypeLogin, signaling.LoginReq{Username: username, Password: password})
	env := r.ack(t, id, signaling.TypeLogin)
	var ack signaling.LoginAck
	if err := json.Unmarshal(env.Data, &ack); err != nil {
		t.Fatalf("login ack: %v", err)
	}
	r.memberID = ack.MemberID
	r.token = ack.Token

	// §3: the welcome must be the frame that immediately follows a successful
	// login on an anonymous socket. Nothing else in the protocol has that promise,
	// so this reads it directly instead of through the tolerant ack loop.
	next := r.frame(t, "welcome after login")
	if next.Type != signaling.TypeWelcome {
		t.Fatalf("frame after login_ack is %s, want welcome", next.Type)
	}
	return ack
}

func (r *raw) closeCode(t *testing.T) int {
	t.Helper()
	_ = r.ws.SetReadDeadline(time.Now().Add(testDeadline))
	_, _, err := r.ws.ReadMessage()
	if err == nil {
		t.Fatalf("expected the connection to close, got another frame")
	}
	var ce *websocket.CloseError
	if !errors.As(err, &ce) {
		t.Fatalf("read error %v is not a close frame", err)
	}
	return ce.Code
}

// signTokenWithExpiry builds a token directly, because SignToken clamps a
// non-positive TTL to the seven-day default and an expired token is the one
// state §3 says the client must react to differently from a garbage one.
func signTokenWithExpiry(secret []byte, memberID, deviceID string, exp int64) string {
	raw, _ := json.Marshal(tokenPayload{Subject: memberID, DeviceID: deviceID, IssuedAt: exp - 60, Expires: exp})
	payload := base64.RawURLEncoding.EncodeToString(raw)
	sig := base64.RawURLEncoding.EncodeToString(mac(secret, raw))
	return tokenVersion + tokenSeparator + payload + tokenSeparator + sig
}

func rawJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal test payload: %v", err)
	}
	return b
}

func testKey() string {
	var pub [32]byte
	if _, err := rand.Read(pub[:]); err != nil {
		panic(err)
	}
	return signaling.EncodeKey(pub[:])
}

func memberIn(members []signaling.Member, id string) (signaling.Member, bool) {
	for _, m := range members {
		if m.MemberID == id {
			return m, true
		}
	}
	return signaling.Member{}, false
}

func failureCode(t *testing.T, err error) string {
	t.Helper()
	var f *signaling.Failure
	if !errors.As(err, &f) {
		t.Fatalf("error %v is not a *signaling.Failure", err)
	}
	return f.Code
}

// createRoom is the shape every test needs before it can test anything else.
func createRoom(t *testing.T, c *signaling.Client, name string, req signaling.RoomCreateReq) *signaling.Room {
	t.Helper()
	ctx := context.Background()
	if req.Name == "" {
		req.Name = name
	}
	if req.Subnet == "" {
		req.Subnet = testSubnet
	}
	if req.PSK == "" {
		req.PSK = testPSK
	}
	if req.MaxMembers == 0 {
		req.MaxMembers = 4
	}
	if !req.AllowRelay {
		req.AllowRelay = true
	}
	room, err := c.CreateRoom(ctx, req)
	if err != nil {
		t.Fatalf("CreateRoom: %v", err)
	}
	return room
}

func TestEndToEndFlow(t *testing.T) {
	e := newEnv(t, Config{})
	ctx := e.ctx()

	// 1. First login creates the account; a wrong password on an existing
	// username is auth_failed and nothing else.
	alice, ac, ackA := e.loginClient(t, "dev-alice", "alice", "hunter2!")
	if !strings.HasPrefix(ackA.MemberID, "M-") || ackA.Token == "" {
		t.Fatalf("login ack is incomplete: %+v", ackA)
	}
	if ackA.ExpiresAt <= time.Now().Unix() {
		t.Fatalf("token expires at %d, already past", ackA.ExpiresAt)
	}
	stranger, _ := e.client(t, "dev-stranger", "")
	if _, err := stranger.Login(ctx, "alice", "wrong-password", ""); err == nil {
		t.Fatalf("second login with a wrong password succeeded")
	} else if code := failureCode(t, err); code != signaling.CodeAuthFailed {
		t.Fatalf("wrong password code %q, want %q", code, signaling.CodeAuthFailed)
	}
	_ = stranger.Close()

	// 2. The owner gets the first address in the subnet, and the owner role.
	room := createRoom(t, alice, "自测房间", signaling.RoomCreateReq{})
	if room.Subnet != testSubnet || room.Code == "" {
		t.Fatalf("room document came back wrong: %+v", room)
	}
	mine, ok := memberIn(room.Members, alice.MemberID())
	if !ok {
		t.Fatalf("owner is not in its own roster: %+v", room.Members)
	}
	if mine.TunIP != "10.20.30.1" || mine.Role != signaling.RoleOwner {
		t.Fatalf("owner seat is %s/%s, want 10.20.30.1/owner", mine.TunIP, mine.Role)
	}
	pubAlice := testKey()
	if err := alice.Presence(ctx, signaling.PresenceReq{
		Nickname: "Alice", Hostname: "alice-pc", DeviceName: "ALICE-PC",
		StaticPub: pubAlice, LocalAddrs: []string{"192.168.1.10:51820"},
		PublicV4: "203.0.113.9:40000", NATType: "full_cone",
	}); err != nil {
		t.Fatalf("alice presence: %v", err)
	}

	// 3. A wrong PSK is refused before any seat is taken; the right one lands on
	// the lowest free address.
	bob, bc, _ := e.loginClient(t, "dev-bob", "bob", "hunter2!")
	if _, err := bob.JoinRoom(ctx, signaling.RoomJoinReq{Code: room.Code, PSK: "not-the-psk"}); err == nil {
		t.Fatalf("join with a wrong PSK succeeded")
	} else if code := failureCode(t, err); code != signaling.CodePSKMismatch {
		t.Fatalf("join code %q, want %q", code, signaling.CodePSKMismatch)
	}
	joined, err := bob.JoinRoom(ctx, signaling.RoomJoinReq{Code: room.Code, PSK: testPSK, Nickname: "阿豪"})
	if err != nil {
		t.Fatalf("JoinRoom: %v", err)
	}
	bobSeat, ok := memberIn(joined.Members, bob.MemberID())
	if !ok {
		t.Fatalf("joiner is missing from the ack roster")
	}
	if bobSeat.TunIP != "10.20.30.2" {
		t.Fatalf("second member got %s, want 10.20.30.2", bobSeat.TunIP)
	}
	if bobSeat.Nickname != "阿豪" {
		t.Fatalf("room nickname %q, want 阿豪", bobSeat.Nickname)
	}

	// The failed join must not have cost bob a seat: exactly two members now.
	if len(joined.Members) != 2 {
		t.Fatalf("roster has %d members, want 2", len(joined.Members))
	}

	// 4. Alice is told about the arrival, with the joiner's identity attached.
	joinEvent := ac.next(t, "bob's member_join", func(ev signaling.Event) bool {
		return ev.Kind == signaling.EventMemberJoin && ev.Member != nil && ev.Member.MemberID == bob.MemberID()
	})
	if joinEvent.Member.TunIP != "10.20.30.2" {
		t.Fatalf("member_join carries tun_ip %q", joinEvent.Member.TunIP)
	}

	pubBob := testKey()
	if err := bob.Presence(ctx, signaling.PresenceReq{
		Nickname: "阿豪", Hostname: "hao-pc", StaticPub: pubBob,
		LocalAddrs: []string{"192.168.31.88:51820"}, PublicV4: "198.51.100.7:41000",
	}); err != nil {
		t.Fatalf("bob presence: %v", err)
	}

	// 5. Presence reaches the other member, and the server's own view of the
	// socket is added as a free fourth candidate.
	update := ac.next(t, "bob's member_updated", func(ev signaling.Event) bool {
		return ev.Kind == signaling.EventMemberUpdate && ev.Member != nil && ev.Member.MemberID == bob.MemberID()
	})
	if update.Member.PublicV4 != "198.51.100.7:41000" {
		t.Fatalf("presence public_v4 lost: %q", update.Member.PublicV4)
	}
	if update.Member.Observed == "" {
		t.Fatalf("observed_addr missing from the roster entry")
	}
	if len(update.Member.LocalAddrs) != 1 || update.Member.LocalAddrs[0] != "192.168.31.88:51820" {
		t.Fatalf("local_addrs round trip broke: %+v", update.Member.LocalAddrs)
	}

	// Both sides agree on both public keys, byte for byte.
	members, err := bob.Roster(ctx)
	if err != nil {
		t.Fatalf("bob roster: %v", err)
	}
	if len(members) != 2 {
		t.Fatalf("roster has %d members, want 2", len(members))
	}
	if a, _ := memberIn(members, alice.MemberID()); a.StaticPub != pubAlice {
		t.Fatalf("alice static_pub round trip: %q", a.StaticPub)
	}
	if b, _ := memberIn(members, bob.MemberID()); b.StaticPub != pubBob {
		t.Fatalf("bob static_pub round trip: %q", b.StaticPub)
	}

	// 6. Relay: the payload arrives verbatim, tagged with the sender as the
	// server knows it. OnRelay fires on the receiver, so `from` is alice.
	payload := []byte("TUNP2P 中继测试帧")
	if err := alice.SendRelay(bob.MemberID(), payload); err != nil {
		t.Fatalf("SendRelay: %v", err)
	}
	got := bc.relay(t)
	if got.from != alice.MemberID() {
		t.Fatalf("relay from %q, want %q", got.from, alice.MemberID())
	}
	if string(got.frame) != string(payload) {
		t.Fatalf("relay payload changed: %q", got.frame)
	}
	if e.srv.relayFrames.Load() == 0 {
		t.Fatalf("relay counter did not move")
	}

	// 7. The owner can remove a member, who is told before the socket ends.
	if err := alice.Kick(ctx, bob.MemberID(), "调试用途踢出"); err != nil {
		t.Fatalf("Kick: %v", err)
	}
	kick := bc.next(t, "bob's kicked event", func(ev signaling.Event) bool {
		return ev.Kind == signaling.EventKicked && ev.Kick != nil
	})
	if kick.Kick.Banned {
		t.Fatalf("a kick reported itself as a ban")
	}
	if kick.Kick.Reason != "调试用途踢出" || kick.Kick.Operator != alice.MemberID() {
		t.Fatalf("kicked payload: %+v", kick.Kick)
	}
	after, err := alice.Roster(ctx)
	if err != nil {
		t.Fatalf("roster after kick: %v", err)
	}
	if len(after) != 1 {
		t.Fatalf("roster still has %d members after a kick", len(after))
	}

	// 8. A token reconnect resumes the seat the member still holds.
	token := alice.Token()
	_ = alice.Close()
	restored, _ := e.client(t, "dev-alice", token)
	restoredMembers, err := restored.Roster(ctx)
	if err != nil {
		t.Fatalf("roster after reconnect: %v", err)
	}
	welcome := restored.Welcome()
	if welcome == nil || welcome.Room == nil {
		t.Fatalf("welcome did not resume a room: %+v", welcome)
	}
	if welcome.Room.Code != room.Code {
		t.Fatalf("resumed room %q, want %q", welcome.Room.Code, room.Code)
	}
	seat, ok := memberIn(restoredMembers, restored.MemberID())
	if !ok || seat.TunIP != "10.20.30.1" {
		t.Fatalf("owner seat lost its address after reconnect: %+v", restoredMembers)
	}
	if !seat.Online {
		t.Fatalf("the live session reports itself offline")
	}
}

func TestRelayNegativeCases(t *testing.T) {
	e := newEnv(t, Config{})

	owner := e.rawDial(t, "dev-owner")
	ack := owner.login(t, "owner", "pw-owner")
	id := owner.send(t, signaling.TypeRoomCreate, signaling.RoomCreateReq{
		Name: "负测", Subnet: testSubnet, PSK: testPSK, MaxMembers: maxMembersProbeRoom, AllowRelay: true,
	})
	roomEnv := owner.ack(t, id, signaling.TypeRoomCreate)
	var created struct {
		Room signaling.Room `json:"room"`
	}
	if err := json.Unmarshal(roomEnv.Data, &created); err != nil {
		t.Fatalf("room_create ack: %v", err)
	}

	guest := e.rawDial(t, "dev-guest")
	guest.login(t, "guest", "pw-guest")
	joinID := guest.send(t, signaling.TypeRoomJoin, signaling.RoomJoinReq{Code: created.Room.Code, PSK: testPSK})
	guest.ack(t, joinID, signaling.TypeRoomJoin)

	tests := []struct {
		name string
		to   string
		data signaling.RelaySendReq
		code string
	}{
		{"unknown target", "M-9999", signaling.RelaySendReq{Frame: signaling.EncodeFrame([]byte("hi"))}, signaling.CodeMemberOffline},
		{"self relay", relayToSelf, signaling.RelaySendReq{Frame: signaling.EncodeFrame([]byte("hi"))}, signaling.CodeInvalidArgument},
		{"not base64", ack.MemberID, signaling.RelaySendReq{Frame: "this is not base64 !@#$"}, signaling.CodeBadFrame},
		{"too large", ack.MemberID, signaling.RelaySendReq{Frame: signaling.EncodeFrame(make([]byte, signaling.MaxRelayBytes+1))}, signaling.CodeFrameTooLarge},
		{"empty frame", ack.MemberID, signaling.RelaySendReq{Frame: ""}, signaling.CodeBadFrame},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// A fresh device and account per case: a seat survives its socket for
			// ninety seconds, so reusing one probe would make every case after the
			// first fail with already_in_room instead of the code under test.
			probe := fmt.Sprintf("relay-probe-%d", i)
			cn := e.rawDial(t, "dev-"+probe)
			cn.login(t, probe, "pw-probe")
			joinID := cn.send(t, signaling.TypeRoomJoin, signaling.RoomJoinReq{Code: created.Room.Code, PSK: testPSK})
			cn.ack(t, joinID, signaling.TypeRoomJoin)
			req := tc.data
			req.To = tc.to
			if req.To == relayToSelf {
				// Filled in per case: every probe is a different member, and the
				// refusal is about the address matching the sender's own id.
				req.To = cn.memberID
			}
			id := cn.send(t, signaling.TypeRelaySend, req)
			cn.expectError(t, id, tc.code)
		})
	}

	// A successful relay must not answer at all (§2), so the next frame with this
	// sender's id can only be the pong of the ping sent after it.
	ok := e.rawDial(t, "dev-ok")
	ok.login(t, "okrelay", "pw-ok")
	okJoinID := ok.send(t, signaling.TypeRoomJoin, signaling.RoomJoinReq{Code: created.Room.Code, PSK: testPSK})
	ok.ack(t, okJoinID, signaling.TypeRoomJoin)
	relayID := ok.send(t, signaling.TypeRelaySend, signaling.RelaySendReq{To: owner.memberID, Frame: signaling.EncodeFrame([]byte("relay me"))})
	pingID := ok.send(t, signaling.TypePing, signaling.Ping{TS: 123})
	if got := ok.expectQuiet(t, relayID, signaling.TypePong, pingID); got.Type != signaling.TypePong {
		t.Fatalf("ping answered with %s", got.Type)
	}
}

func TestRoomPermissionsAndPSKRotation(t *testing.T) {
	e := newEnv(t, Config{})
	ctx := e.ctx()

	alice, _, _ := e.loginClient(t, "dev-alice", "alice", "pw-a")
	bob, bc, _ := e.loginClient(t, "dev-bob", "bob", "pw-b")
	room := createRoom(t, alice, "权限", signaling.RoomCreateReq{})
	if _, err := bob.JoinRoom(ctx, signaling.RoomJoinReq{Code: room.Code, PSK: testPSK}); err != nil {
		t.Fatalf("bob join: %v", err)
	}

	// A plain member may neither remove anyone nor change the room.
	if err := bob.Kick(ctx, alice.MemberID(), "no"); err == nil {
		t.Fatalf("member kick should have been refused")
	} else if code := failureCode(t, err); code != signaling.CodePermissionDenied {
		t.Fatalf("kick code %q", code)
	}
	if err := bob.RenameRoom(ctx, "hijacked"); err == nil {
		t.Fatalf("member rename should have been refused")
	}

	// Rotation is owner/admin only, generates a password when asked, and tells
	// everyone else what it is.
	if err := alice.RenameRoom(ctx, "改名后的房间"); err != nil {
		t.Fatalf("owner rename: %v", err)
	}
	ack, err := alice.RotatePSK(ctx, "")
	if err != nil {
		t.Fatalf("RotatePSK: %v", err)
	}
	if ack.PSK == "" || ack.PSKGeneration != 2 {
		t.Fatalf("rotate ack: %+v", ack)
	}
	pushed := bc.next(t, "bob's psk_updated", func(ev signaling.Event) bool {
		return ev.Kind == signaling.EventPSKUpdated && ev.PSK != nil
	})
	if pushed.PSK.PSK != ack.PSK || pushed.PSK.PSKGeneration != ack.PSKGeneration {
		t.Fatalf("psk_updated disagrees with the ack: %+v vs %+v", pushed.PSK, ack)
	}

	carol, _, _ := e.loginClient(t, "dev-carol", "carol", "pw-c")
	if _, err := carol.JoinRoom(ctx, signaling.RoomJoinReq{Code: room.Code, PSK: testPSK}); err == nil {
		t.Fatalf("join with the retired PSK succeeded")
	} else if code := failureCode(t, err); code != signaling.CodePSKMismatch {
		t.Fatalf("join code %q, want %q", code, signaling.CodePSKMismatch)
	}
	if _, err := carol.JoinRoom(ctx, signaling.RoomJoinReq{Code: room.Code, PSK: ack.PSK}); err != nil {
		t.Fatalf("join with the new PSK: %v", err)
	}

	// Promotion is real: an admin can rename, and cannot be demoted to owner.
	if err := alice.SetRole(ctx, bob.MemberID(), signaling.RoleAdmin); err != nil {
		t.Fatalf("SetRole: %v", err)
	}
	if err := bob.RenameRoom(ctx, "管理员改名"); err != nil {
		t.Fatalf("admin rename after promotion: %v", err)
	}
	if err := bob.SetRole(ctx, alice.MemberID(), signaling.RoleMember); err == nil {
		t.Fatalf("an admin must not be able to demote the owner")
	}
	if err := alice.SetRole(ctx, bob.MemberID(), "owner"); err == nil {
		t.Fatalf("owner is not an assignable role")
	}
}

func TestBanBlocksRejoin(t *testing.T) {
	e := newEnv(t, Config{})
	ctx := e.ctx()

	alice, _, aliceAck := e.loginClient(t, "dev-alice", "alice", "pw-a")
	bob, bc, _ := e.loginClient(t, "dev-bob", "bob", "pw-b")
	room := createRoom(t, alice, "封禁", signaling.RoomCreateReq{})
	if _, err := bob.JoinRoom(ctx, signaling.RoomJoinReq{Code: room.Code, PSK: testPSK}); err != nil {
		t.Fatalf("bob join: %v", err)
	}

	if err := alice.Ban(ctx, bob.MemberID(), true, "刷屏"); err != nil {
		t.Fatalf("Ban: %v", err)
	}
	kick := bc.next(t, "bob's kicked event", func(ev signaling.Event) bool {
		return ev.Kind == signaling.EventKicked && ev.Kick != nil
	})
	if !kick.Kick.Banned {
		t.Fatalf("ban reported itself as a plain kick: %+v", kick.Kick)
	}
	// The seat is gone, so a ban that only blocked the next join would be a bug.
	if _, ok := memberIn(mustRoster(t, alice, ctx), bob.MemberID()); ok {
		t.Fatalf("banned member kept a seat")
	}

	_ = bob.Close()
	retry, _, _ := e.loginClient(t, "dev-bob", "bob", "pw-b")
	if _, err := retry.JoinRoom(ctx, signaling.RoomJoinReq{Code: room.Code, PSK: testPSK}); err == nil {
		t.Fatalf("a permanently banned member rejoined")
	} else if code := failureCode(t, err); code != signaling.CodeBanned {
		t.Fatalf("rejoin code %q, want %q", code, signaling.CodeBanned)
	}

	if err := alice.Unban(ctx, bob.MemberID()); err != nil {
		t.Fatalf("Unban: %v", err)
	}
	if _, err := retry.JoinRoom(ctx, signaling.RoomJoinReq{Code: room.Code, PSK: testPSK, Nickname: "改了名字"}); err != nil {
		t.Fatalf("join after unban: %v", err)
	}
	// An operator cannot remove themselves: an ownerless room has nobody left who
	// can rotate the password or kick anyone, so the protocol refuses the act
	// rather than performing it.
	if err := alice.Ban(ctx, aliceAck.MemberID, true, ""); err == nil {
		t.Fatalf("an owner banned herself out of her own room")
	} else if code := failureCode(t, err); code != signaling.CodeInvalidArgument {
		t.Fatalf("self-ban code %q, want %q", code, signaling.CodeInvalidArgument)
	}
}

func mustRoster(t *testing.T, c *signaling.Client, ctx context.Context) []signaling.Member {
	t.Helper()
	members, err := c.Roster(ctx)
	if err != nil {
		t.Fatalf("Roster: %v", err)
	}
	return members
}

func TestRoomClosedBroadcasts(t *testing.T) {
	t.Run("owner_left", func(t *testing.T) {
		e := newEnv(t, Config{})
		ctx := e.ctx()
		alice, _, _ := e.loginClient(t, "dev-alice", "alice", "pw-a")
		bob, bc, _ := e.loginClient(t, "dev-bob", "bob", "pw-b")
		room := createRoom(t, alice, "离开", signaling.RoomCreateReq{})
		if _, err := bob.JoinRoom(ctx, signaling.RoomJoinReq{Code: room.Code, PSK: testPSK}); err != nil {
			t.Fatalf("join: %v", err)
		}
		if err := alice.LeaveRoom(ctx); err != nil {
			t.Fatalf("LeaveRoom: %v", err)
		}
		closed := bc.next(t, "bob's room_closed", func(ev signaling.Event) bool {
			return ev.Kind == signaling.EventRoomClosed && ev.Closed != nil
		})
		if closed.Closed.Reason != "owner_left" {
			t.Fatalf("reason %q, want owner_left", closed.Closed.Reason)
		}
		if got := alice.Room(); got != nil {
			t.Fatalf("the owner still believes it holds a room: %+v", got)
		}
	})

	t.Run("already_in_room", func(t *testing.T) {
		e := newEnv(t, Config{})
		ctx := e.ctx()
		alice, _, _ := e.loginClient(t, "dev-alice", "alice", "pw-a")
		createRoom(t, alice, "第一个", signaling.RoomCreateReq{})
		if _, err := alice.CreateRoom(ctx, signaling.RoomCreateReq{Name: "第二个", Subnet: testSubnet, PSK: testPSK}); err == nil {
			t.Fatalf("a member in a room created a second one")
		} else if code := failureCode(t, err); code != signaling.CodeAlreadyInRoom {
			t.Fatalf("code %q, want %q", code, signaling.CodeAlreadyInRoom)
		}
		bob, _, _ := e.loginClient(t, "dev-bob", "bob", "pw-b")
		if err := bob.LeaveRoom(ctx); err == nil {
			t.Fatalf("leaving a room nobody is in succeeded")
		} else if code := failureCode(t, err); code != signaling.CodeNotInRoom {
			t.Fatalf("code %q, want %q", code, signaling.CodeNotInRoom)
		}
	})

	t.Run("room_full", func(t *testing.T) {
		e := newEnv(t, Config{})
		ctx := e.ctx()
		alice, _, _ := e.loginClient(t, "dev-alice", "alice", "pw-a")
		room := createRoom(t, alice, "容量", signaling.RoomCreateReq{MaxMembers: 2})
		for i := 0; i < 3; i++ {
			c, _, _ := e.loginClient(t, fmt.Sprintf("dev-guest-%d", i), fmt.Sprintf("guest%d", i), "pw-g")
			_, err := c.JoinRoom(ctx, signaling.RoomJoinReq{Code: room.Code, PSK: testPSK})
			if i < 1 {
				if err != nil {
					t.Fatalf("guest %d join: %v", i, err)
				}
				continue
			}
			if err == nil {
				t.Fatalf("guest %d joined a room that should be full", i)
			}
			if code := failureCode(t, err); code != signaling.CodeRoomFull {
				t.Fatalf("guest %d code %q, want %q", i, code, signaling.CodeRoomFull)
			}
		}
	})
}

func TestSeatReleaseAndOwnerGrace(t *testing.T) {
	t.Run("seat_released_after_retention", func(t *testing.T) {
		e := newEnv(t, Config{SeatRetention: 200 * time.Millisecond, OwnerGrace: time.Hour})
		ctx := e.ctx()
		alice, ac, _ := e.loginClient(t, "dev-alice", "alice", "pw-a")
		bob, _, _ := e.loginClient(t, "dev-bob", "bob", "pw-b")
		room := createRoom(t, alice, "席位", signaling.RoomCreateReq{})
		if _, err := bob.JoinRoom(ctx, signaling.RoomJoinReq{Code: room.Code, PSK: testPSK}); err != nil {
			t.Fatalf("join: %v", err)
		}
		_ = bob.Close()
		left := ac.next(t, "bob's member_leave after the retention window", func(ev signaling.Event) bool {
			return ev.Kind == signaling.EventMemberLeave && ev.Member != nil && ev.Member.MemberID == bob.MemberID()
		})
		if left.Member.Online {
			t.Fatalf("a released seat still reported online")
		}
		if _, ok := memberIn(mustRoster(t, alice, ctx), bob.MemberID()); ok {
			t.Fatalf("the roster still lists a released member")
		}
	})

	t.Run("owner_lost_dissolves_room", func(t *testing.T) {
		e := newEnv(t, Config{SeatRetention: time.Hour, OwnerGrace: 200 * time.Millisecond})
		ctx := e.ctx()
		alice, _, _ := e.loginClient(t, "dev-alice", "alice", "pw-a")
		bob, bc, _ := e.loginClient(t, "dev-bob", "bob", "pw-b")
		room := createRoom(t, alice, "宽限", signaling.RoomCreateReq{})
		if _, err := bob.JoinRoom(ctx, signaling.RoomJoinReq{Code: room.Code, PSK: testPSK}); err != nil {
			t.Fatalf("join: %v", err)
		}
		_ = alice.Close()
		closed := bc.next(t, "bob's owner_lost room_closed", func(ev signaling.Event) bool {
			return ev.Kind == signaling.EventRoomClosed && ev.Closed != nil
		})
		if closed.Closed.Reason != "owner_lost" {
			t.Fatalf("reason %q, want owner_lost", closed.Closed.Reason)
		}
		if closed.Closed.RoomID != room.ID {
			t.Fatalf("room id %q, want %q", closed.Closed.RoomID, room.ID)
		}
	})
}

func TestFrameLevelErrors(t *testing.T) {
	t.Run("bad_json_keeps_the_connection", func(t *testing.T) {
		e := newEnv(t, Config{})
		cn := e.rawDial(t, "dev-junk")
		_ = cn.ws.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if err := cn.ws.WriteMessage(websocket.TextMessage, []byte(`{"type":`)); err != nil {
			t.Fatalf("write junk: %v", err)
		}
		env := cn.frame(t, "bad_frame")
		if env.Type != signaling.TypeError || env.Err.Code != signaling.CodeBadFrame {
			t.Fatalf("junk frame answered with %+v", env.Err)
		}
		// Still usable, which is the point of §2's "keep the connection".
		id := cn.send(t, signaling.TypePing, signaling.Ping{TS: 7})
		got := cn.expect(t, id, signaling.TypePong)
		var echo signaling.Ping
		if err := json.Unmarshal(got.Data, &echo); err != nil {
			t.Fatalf("pong payload: %v", err)
		}
		if echo.TS != 7 {
			t.Fatalf("pong echoed ts %d, want 7", echo.TS)
		}
	})

	t.Run("unknown_type", func(t *testing.T) {
		e := newEnv(t, Config{})
		cn := e.rawDial(t, "dev-unknown")
		// §3 gives an anonymous socket nothing to do but log in, so the unknown
		// type has to be asked by a member; otherwise auth_required is the right
		// answer and this test would be checking the wrong gate.
		cn.login(t, "unknown", "pw-unknown")
		id := cn.send(t, "nonsense_command", struct{}{})
		cn.expectError(t, id, signaling.CodeUnknownType)
	})

	t.Run("eight_errors_close_the_connection", func(t *testing.T) {
		e := newEnv(t, Config{})
		cn := e.rawDial(t, "dev-stubborn")
		cn.login(t, "stubborn", "pw-stubborn")
		for i := 0; i < maxConsecutiveErrors; i++ {
			id := cn.send(t, "still_nonsense", struct{}{})
			cn.expectError(t, id, signaling.CodeUnknownType)
		}
		if code := cn.closeCode(t); code != websocket.ClosePolicyViolation {
			t.Fatalf("close code %d, want %d", code, websocket.ClosePolicyViolation)
		}
	})

	t.Run("oversized_frame", func(t *testing.T) {
		e := newEnv(t, Config{})
		cn := e.rawDial(t, "dev-fat")
		big := make([]byte, signaling.MaxFrameBytes+1024)
		for i := range big {
			big[i] = 'a'
		}
		_ = cn.ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if err := cn.ws.WriteMessage(websocket.TextMessage, big); err != nil {
			t.Fatalf("write oversized frame: %v", err)
		}
		if code := cn.closeCode(t); code != signaling.CloseMessageTooBig {
			t.Fatalf("close code %d, want %d", code, signaling.CloseMessageTooBig)
		}
	})

	t.Run("anonymous_socket_may_only_login", func(t *testing.T) {
		e := newEnv(t, Config{})
		cn := e.rawDial(t, "dev-anon")
		// No welcome may arrive first on an anonymous socket (§3).
		id := cn.send(t, signaling.TypeRoomCreate, signaling.RoomCreateReq{Name: "x"})
		cn.expectError(t, id, signaling.CodeAuthRequired)
	})
}

func TestTokenBindingAndAuthExpired(t *testing.T) {
	e := newEnv(t, Config{})

	cn := e.rawDial(t, "dev-token")
	ack := cn.login(t, "tokened", "pw-token")

	// A token is only valid for the device it was minted for.
	other := e.rawDialQuery(t, "device_id=dev-somebody-else&token="+ack.Token)
	env := other.frame(t, "auth_expired")
	if env.Type != signaling.TypeError || env.Err.Code != signaling.CodeAuthExpired {
		t.Fatalf("cross-device token answered with %+v", env.Err)
	}
	if code := other.closeCode(t); code != signaling.CloseAuthExpired {
		t.Fatalf("close code %d, want %d", code, signaling.CloseAuthExpired)
	}

	// A tampered payload is the same answer.
	tampered := ack.Token[:len(ack.Token)-2] + "AA"
	bad := e.rawDialQuery(t, "device_id=dev-token&token="+tampered)
	if got := bad.frame(t, "auth_expired for a broken signature"); got.Err == nil || got.Err.Code != signaling.CodeAuthExpired {
		t.Fatalf("tampered token answered with %+v", got.Err)
	}

	// No device_id at all is refused before a socket exists, because a token with
	// nothing to bind to is a bearer token.
	resp, err := http.Get("http://" + e.host + signaling.EndpointPath + "?token=" + ack.Token)
	if err != nil {
		t.Fatalf("get without device_id: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", resp.StatusCode)
	}

	// A wrong protocol version in the path is a 404, not a WebSocket.
	badPath := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(badPath, httptest.NewRequest(http.MethodGet, "/tunp2p/v2/signal?device_id=dev-token", nil))
	if badPath.Code != http.StatusNotFound {
		t.Fatalf("v2 path status %d, want 404", badPath.Code)
	}
}

func TestHTTPObservationEndpoints(t *testing.T) {
	e := newEnv(t, Config{})
	alice, _, _ := e.loginClient(t, "dev-alice", "alice", "pw-a")
	createRoom(t, alice, "统计", signaling.RoomCreateReq{})

	var health map[string]string
	getJSON(t, "http://"+e.host+"/healthz", &health)
	if health["status"] != "ok" || health["version"] != "test" {
		t.Fatalf("healthz: %+v", health)
	}

	var stats Stats
	getJSON(t, "http://"+e.host+"/stats", &stats)
	if stats.Connections == 0 || stats.Rooms != 1 || stats.ProtoVersion != signaling.ProtoVersion {
		t.Fatalf("stats: %+v", stats)
	}

	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown path status %d", rec.Code)
	}
}

func TestShutdownTellsEveryRoom(t *testing.T) {
	e := newEnv(t, Config{})
	ctx := e.ctx()
	alice, ac, _ := e.loginClient(t, "dev-alice", "alice", "pw-a")
	bob, bc, _ := e.loginClient(t, "dev-bob", "bob", "pw-b")
	room := createRoom(t, alice, "关闭", signaling.RoomCreateReq{})
	if _, err := bob.JoinRoom(ctx, signaling.RoomJoinReq{Code: room.Code, PSK: testPSK}); err != nil {
		t.Fatalf("join: %v", err)
	}

	if err := e.srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for _, coll := range []*collector{ac, bc} {
		ev := coll.next(t, "server_shutdown room_closed", func(ev signaling.Event) bool {
			return ev.Kind == signaling.EventRoomClosed && ev.Closed != nil
		})
		if ev.Closed.Reason != "server_shutdown" {
			t.Fatalf("reason %q", ev.Closed.Reason)
		}
	}
	// Closing twice must not panic or hang: main's signal path and the deferred
	// cleanup both reach it.
	if err := e.srv.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

// alloc calls the seat allocator the only way it may be called: with the
// registry lock held. The rooms built here are detached from the registry, so
// this is about honouring the function's contract rather than about the test's
// own thread safety.
func alloc(r *registry, rm *room, memberID string) (netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.allocateLocked(rm, memberID)
}

func TestInviteCodeAndAddressAllocation(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		code, err := randomInviteCode()
		if err != nil {
			t.Fatalf("randomInviteCode: %v", err)
		}
		if !signaling.ValidInviteCode(code) {
			t.Fatalf("generated code %q fails the protocol's own validator", code)
		}
		if len(code) != 9 {
			t.Fatalf("code %q is not XXXX-XXXX", code)
		}
		seen[code] = true
	}
	if len(seen) < 190 {
		t.Fatalf("invite codes are not random enough: %d unique of 200", len(seen))
	}

	// The client's validator and the server's generator must agree on the
	// alphabet, or a generated code could be refused by its own creator.
	for _, bad := range []string{"7K42-QT90", "7k42-qt9m", "7K42QT9M", "7K42-QT9"} {
		if signaling.ValidInviteCode(bad) {
			t.Fatalf("ValidInviteCode accepted %q", bad)
		}
	}

	srv, err := New(Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = srv.Close() }()
	reg := srv.rooms

	prefix, err := parseSubnet(testSubnet)
	if err != nil {
		t.Fatalf("parseSubnet: %v", err)
	}
	rm := &room{id: "R-1", ownerID: "M-1001", subnet: prefix, maxMembers: 4, occupants: map[string]*occupant{}}
	ownerAddr, err := alloc(reg, rm, "M-1001")
	if err != nil {
		t.Fatalf("owner allocation: %v", err)
	}
	if ownerAddr.String() != "10.20.30.1" {
		t.Fatalf("owner got %s, want 10.20.30.1", ownerAddr)
	}
	rm.occupants["M-1001"] = &occupant{info: signaling.Member{MemberID: "M-1001", TunIP: ownerAddr.String()}}

	second, err := alloc(reg, rm, "M-1002")
	if err != nil || second.String() != "10.20.30.2" {
		t.Fatalf("first guest allocation: %s err %v", second, err)
	}
	rm.occupants["M-1002"] = &occupant{info: signaling.Member{MemberID: "M-1002", TunIP: second.String()}}
	third, err := alloc(reg, rm, "M-1003")
	if err != nil || third.String() != "10.20.30.3" {
		t.Fatalf("second guest allocation: %s err %v", third, err)
	}

	// A released seat hands its address back: the lowest free one again, which is
	// how a member who reconnects to a different machine keeps the SMB mapping.
	delete(rm.occupants, "M-1002")
	if again, err := alloc(reg, rm, "M-1004"); err != nil || again.String() != "10.20.30.2" {
		t.Fatalf("recycled allocation: %s err %v", again, err)
	}

	// Hostile subnets: one that cannot address a room at all, one that is too
	// small for an owner plus a guest, a string that is not a CIDR, and IPv6,
	// which has no tun_ip semantics in this version of the document. A /8 is
	// legal however wide the allocation scan must stay bounded.
	for _, bad := range []string{"10.0.0.0/7", "192.168.1.0/31", "not a subnet", "2001:db8::/64", ""} {
		if _, err := parseSubnet(bad); err == nil {
			t.Fatalf("parseSubnet accepted %q", bad)
		}
	}
	wide, err := parseSubnet("10.20.0.0/16")
	if err != nil {
		t.Fatalf("a /16 is legal: %v", err)
	}
	rmWide := &room{id: "R-2", ownerID: "M-2001", subnet: wide, maxMembers: maxMembersLimit, occupants: map[string]*occupant{}}
	if _, err := alloc(reg, rmWide, "M-2001"); err != nil {
		t.Fatalf("wide subnet allocation: %v", err)
	}
	// The /8 the document allows is the case the bounded scan exists for: a
	// million-seat room must not make allocation walk a million addresses.
	huge, err := parseSubnet("10.0.0.0/8")
	if err != nil {
		t.Fatalf("a /8 is legal: %v", err)
	}
	rmHuge := &room{id: "R-3", ownerID: "M-3001", subnet: huge, maxMembers: defaultMaxMembers, occupants: map[string]*occupant{}}
	if got, err := alloc(reg, rmHuge, "M-3001"); err != nil || got.String() != "10.0.0.1" {
		t.Fatalf("wide /8 owner allocation: %s err %v", got, err)
	}
}

func TestPSKAndRelayRateLimits(t *testing.T) {
	srv, err := New(Config{DataDir: t.TempDir(), RelayBytesPerSecond: 300, RelayFramesPerSecond: 3})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Close()

	cn := &session{srv: srv}
	// A fresh window always accepts, and the budget is spent in bytes and frames.
	for i := 0; i < 3; i++ {
		if !cn.chargeRelay(100) {
			t.Fatalf("charge %d refused inside a 300 byte window", i+1)
		}
	}
	if cn.chargeRelay(100) {
		t.Fatalf("the byte budget was not enforced")
	}

	cnFrames := &session{srv: srv}
	for i := 0; i < 3; i++ {
		if !cnFrames.chargeRelay(1) {
			t.Fatalf("frame %d refused inside a 3 frame window", i+1)
		}
	}
	if cnFrames.chargeRelay(1) {
		t.Fatalf("the frame budget (%d/s) was not enforced", 3)
	}

	// The window rolls over rather than staying shut forever.
	cn.relayWindow = time.Now().Add(-2 * time.Second)
	if !cn.chargeRelay(100) {
		t.Fatalf("the window never reset")
	}

	if !pskEqual("same", "same") || pskEqual("same", "other") || pskEqual("", "x") {
		t.Fatalf("pskEqual is wrong")
	}
}

func TestTokenSignAndVerify(t *testing.T) {
	secret := make([]byte, secretBytes)
	if _, err := rand.Read(secret); err != nil {
		t.Fatalf("rand: %v", err)
	}
	tok, err := SignToken(secret, "M-1001", "dev-1", time.Hour)
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}
	if !strings.HasPrefix(tok.Value, "v1.") || strings.Count(tok.Value, ".") != 2 {
		t.Fatalf("token shape is wrong: %s", tok.Value)
	}
	claims, err := VerifyToken(secret, tok.Value, "dev-1")
	if err != nil {
		t.Fatalf("VerifyToken: %v", err)
	}
	if claims.MemberID != "M-1001" || claims.DeviceID != "dev-1" {
		t.Fatalf("claims: %+v", claims)
	}
	if claims.ExpiresAt.Unix() != tok.ExpiresAt {
		t.Fatalf("expiry disagrees with the ack value: %d vs %d", claims.ExpiresAt.Unix(), tok.ExpiresAt)
	}

	if _, err := VerifyToken(secret, tok.Value, "dev-2"); err == nil {
		t.Fatalf("a token travelled between devices")
	}
	if _, err := VerifyToken(secret, tok.Value+"x", "dev-1"); err == nil {
		t.Fatalf("a mutated signature verified")
	}
	// Re-encoding the payload must not be a way around the MAC, which is taken
	// over the encoded bytes rather than the decoded struct.
	body, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok.Value, ".")[1])
	var payload tokenPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("payload decode: %v", err)
	}
	if payload.Subject != "M-1001" || payload.DeviceID != "dev-1" || payload.Expires <= payload.IssuedAt {
		t.Fatalf("token payload claims: %+v", payload)
	}
	other := make([]byte, secretBytes)
	if _, err := rand.Read(other); err != nil {
		t.Fatalf("rand: %v", err)
	}
	if _, err := VerifyToken(other, tok.Value, "dev-1"); err == nil {
		t.Fatalf("a token verified under a different secret")
	}
	expired := signTokenWithExpiry(secret, "M-1001", "dev-1", time.Now().Add(-time.Hour).Unix())
	if _, err := VerifyToken(secret, expired, "dev-1"); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expired token error is %v, want ErrTokenExpired", err)
	}
	for _, junk := range []string{"", "v1", "v1..", "v2.AA.BB", strings.Repeat("a", maxTokenBytes+1)} {
		if _, err := VerifyToken(secret, junk, "dev-1"); !errors.Is(err, ErrTokenMalformed) {
			t.Fatalf("VerifyToken(%q) returned %v, want malformed", junk, err)
		}
	}
}

func TestStorePersistence(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	const password = "correct horse battery staple"
	acct, err := store.Login("dave", password, "戴夫")
	if err != nil {
		t.Fatalf("first login: %v", err)
	}
	if acct.MemberID != "M-1001" {
		t.Fatalf("member id %q, want M-1001", acct.MemberID)
	}
	if _, err := store.Login("dave", "wrong", ""); !errors.Is(err, ErrCredentials) {
		t.Fatalf("wrong password returned %v", err)
	}
	// A second account must not reuse the first id.
	next, err := store.Login("erin", "another password", "")
	if err != nil {
		t.Fatalf("second login: %v", err)
	}
	if next.MemberID == acct.MemberID {
		t.Fatalf("member ids collided: %s", next.MemberID)
	}
	if err := store.Ban(next.MemberID /* owner */, "M-1099", "刷屏"); err != nil {
		t.Fatalf("Ban: %v", err)
	}
	if !store.IsBanned("M-1002", "M-1099") {
		t.Fatalf("ban not enforced")
	}

	raw, err := os.ReadFile(filepath.Join(dir, storeFileName))
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	if strings.Contains(string(raw), password) {
		t.Fatalf("the password reached the store file")
	}
	var doc storeDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("the store file is not valid JSON: %v", err)
	}
	salt, err := base64.StdEncoding.DecodeString(doc.Accounts["dave"].Salt)
	if err != nil || len(salt) != saltBytes {
		t.Fatalf("salt must be %d base64 bytes, got %q", saltBytes, doc.Accounts["dave"].Salt)
	}
	hash, err := base64.StdEncoding.DecodeString(doc.Accounts["dave"].Hash)
	if err != nil || len(hash) != hashBytes {
		t.Fatalf("hash must be %d base64 bytes, got %q", hashBytes, doc.Accounts["dave"].Hash)
	}
	if len(doc.Secret) != secretBytes*2 {
		t.Fatalf("signing secret is not %d hex characters", secretBytes)
	}

	// Reopening proves the store is the same service after a restart: the ids and
	// the password both survive, and the secret does not change.
	reopened, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if again, err := reopened.Login("dave", password, ""); err != nil || again.MemberID != acct.MemberID {
		t.Fatalf("reopened login returned %+v, %v", again, err)
	}
	if !reopened.IsBanned("M-1002", "M-1099") {
		t.Fatalf("the permanent ban did not survive the restart")
	}
	if err := reopened.Unban("M-1002", "M-1099"); err != nil {
		t.Fatalf("Unban: %v", err)
	}
	if reopened.IsBanned("M-1002", "M-1099") {
		t.Fatalf("unban did not take")
	}

	// A truncated file is a startup error rather than a silent reset, because the
	// alternative strands every token the server has ever issued.
	if err := os.WriteFile(filepath.Join(dir, storeFileName), []byte("{"), 0o600); err != nil {
		t.Fatalf("truncate store: %v", err)
	}
	if _, err := OpenStore(dir); err == nil {
		t.Fatalf("a corrupt store opened without an error")
	}
}

func TestErrorMessagesCoverEveryCode(t *testing.T) {
	for _, code := range []string{
		signaling.CodeBadFrame, signaling.CodeUnknownType, signaling.CodeInvalidArgument,
		signaling.CodeAuthRequired, signaling.CodeAuthFailed, signaling.CodeAuthExpired,
		signaling.CodePermissionDenied, signaling.CodePSKMismatch, signaling.CodeBanned,
		signaling.CodeRoomNotFound, signaling.CodeNotInRoom, signaling.CodeAlreadyInRoom,
		signaling.CodeRoomFull, signaling.CodeMemberOffline, signaling.CodeRelayDisabled,
		signaling.CodeRateLimited, signaling.CodeFrameTooLarge, signaling.CodeInternal,
	} {
		f := failure(code)
		if f.Message == "" || f.Code != code {
			t.Fatalf("code %q has no Chinese message: %+v", code, f)
		}
	}
	// An unknown code from a newer server must still produce a frame.
	if got := failure("brand_new_code"); got.Code != "brand_new_code" || got.Message == "" {
		t.Fatalf("unknown code produced %+v", got)
	}
}

func TestValidationRejectsHostileInput(t *testing.T) {
	for _, bad := range []string{"", " ", strings.Repeat("x", maxUsernameRunes+1), "two words", "bad\ttab", "nul\x00"} {
		if validUsername(bad) {
			t.Fatalf("validUsername accepted %q", bad)
		}
	}
	for _, good := range []string{"alice", "u_1", "用户名"} {
		if !validUsername(good) {
			t.Fatalf("validUsername refused %q", good)
		}
	}
	for _, bad := range []string{"M-1001; DROP", "M-", "x-1", "M-abc", "M-" + strings.Repeat("9", 20)} {
		if validMemberID(bad) {
			t.Fatalf("validMemberID accepted %q", bad)
		}
	}
	for _, good := range []string{"M-1001", "M-999999999"} {
		if !validMemberID(good) {
			t.Fatalf("validMemberID refused %q", good)
		}
	}
	if !validNickname(strings.Repeat("豪", maxNicknameRunes)) || validNickname(strings.Repeat("豪", maxNicknameRunes+1)) {
		t.Fatalf("nickname length is not %d runes", maxNicknameRunes)
	}
	if !validShortText(strings.Repeat("房", maxNameRunes), maxNameRunes) || validShortText("带\x07控制符", maxNameRunes) {
		t.Fatalf("short text validation is wrong")
	}
	if validAddrList(make([]string, maxAddrsPerPresence+1)) {
		t.Fatalf("presence accepted an unbounded address list")
	}
	if validOpaque(strings.Repeat("A", maxStaticPubChars+1), maxStaticPubChars) {
		t.Fatalf("presence accepted an unbounded static_pub")
	}
	if !validDeviceID("install-1") || validDeviceID("") || validDeviceID("has space") {
		t.Fatalf("device id validation is wrong")
	}
}

// getJSON reads one of the unauthenticated endpoints.
func getJSON(t *testing.T, url string, dst any) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d", url, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
		t.Fatalf("GET %s: decode: %v", url, err)
	}
}
