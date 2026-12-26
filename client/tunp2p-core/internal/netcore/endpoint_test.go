package netcore

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"tunp2p/core/internal/cryptox"
	"tunp2p/core/internal/logging"
)

func TestMain(m *testing.M) {
	// The data plane logs a line for every path change; a test that loops on a
	// timer would bury the failures in it. TUNP2P_TEST_LOG=1 keeps the lines so
	// a mysterious rejection can actually be read.
	if os.Getenv("TUNP2P_TEST_LOG") == "" {
		logging.SetWriter(io.Discard)
	} else {
		logging.SetLevel(logging.LevelDebug)
	}
	os.Exit(m.Run())
}

const (
	testRoom   = "TUNP2P-TEST"
	testRoomID = "7K42-QT9M"
	testPSK    = "测试房间口令"
)

// fakeTun stands in for the virtual interface so a test can see exactly what
// the data plane handed to the network stack.
type fakeTun struct {
	mu      sync.Mutex
	packets [][]byte
}

func (f *fakeTun) Write(packet []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.packets = append(f.packets, append([]byte(nil), packet...))
	return nil
}

func (f *fakeTun) last() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.packets) == 0 {
		return nil
	}
	return f.packets[len(f.packets)-1]
}

func (f *fakeTun) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.packets)
}

// testRelay is the signalling side of netcore.Relay: it hands a whole frame to
// another endpoint out of band, the way a WebSocket relay does. Delivery is
// deferred because Send must never block the data plane.
type testRelay struct {
	self string

	mu   sync.Mutex
	dest map[string]*Endpoint
	sent int
}

func newTestRelay(sid string) *testRelay {
	return &testRelay{self: sid, dest: map[string]*Endpoint{}}
}

func (r *testRelay) Send(toSessionID string, frame []byte) error {
	r.mu.Lock()
	dst := r.dest[toSessionID]
	r.sent++
	r.mu.Unlock()
	if dst == nil {
		return fmt.Errorf("testRelay: no member %s", toSessionID)
	}
	b := append([]byte(nil), frame...)
	go dst.HandleRelayed(r.self, b)
	dst.kickPunch()
	return nil
}

func (r *testRelay) Available() bool { return true }

func (r *testRelay) sentCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sent
}

type node struct {
	name  string
	sid   string
	ip    netip.Addr
	kp    *cryptox.Keypair
	ep    *Endpoint
	tun   *fakeTun
	relay *testRelay
}

// newNode starts one data plane on loopback. A nil relay leaves server relay
// disabled, which is how a room runs without the fallback. patch adjusts the
// timers before the endpoint is built, so a test that needs a short retry
// budget does not have to rewrite a running config.
func newNode(t *testing.T, sid, nickname, ip string, psk []byte, relay *testRelay, patch ...func(*Config)) *node {
	t.Helper()
	kp, err := cryptox.NewKeypair()
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	n := &node{name: nickname, sid: sid, ip: netip.MustParseAddr(ip), kp: kp, tun: &fakeTun{}, relay: relay}
	cfg := Config{
		Static: kp,
		Local: SessionParams{
			Static:    kp,
			RoomID:    testRoom,
			RoomCode:  testRoomID,
			VirtualIP: n.ip,
			SessionID: sid,
			Nickname:  nickname,
			PSK:       psk,
		},
		Bind:             "127.0.0.1:0",
		Device:           n.tun,
		Heartbeat:        200 * time.Millisecond,
		DeadAfter:        2 * time.Second,
		ProbeWindow:      200 * time.Millisecond,
		BackoffMin:       100 * time.Millisecond,
		BackoffMax:       500 * time.Millisecond,
		MaxRetries:       20,
		AllowIPv6Direct:  true,
		AllowLAN:         true,
		AllowServerRelay: relay != nil,
	}
	if relay != nil {
		cfg.Relay = relay
	}
	for _, p := range patch {
		p(&cfg)
	}
	ep, err := New(cfg)
	if err != nil {
		t.Fatalf("new endpoint: %v", err)
	}
	n.ep = ep
	if relay != nil {
		relay.mu.Lock()
		relay.dest[sid] = ep
		relay.mu.Unlock()
	}
	ctx, cancel := context.WithCancel(context.Background())
	ep.Start(ctx)
	t.Cleanup(func() {
		cancel()
		ep.Close()
	})
	return n
}

func newPair(t *testing.T) (*node, *node) {
	t.Helper()
	psk := []byte(testPSK)
	a := newNode(t, "M-1001", "阿豪", "10.0.0.2", psk, nil)
	b := newNode(t, "M-1002", "小美", "10.0.0.3", psk, nil)
	publish(t, true, a, b)
	return a, b
}

func peerInfoOf(t *testing.T, n *node, withAddr bool) PeerInfo {
	t.Helper()
	info := PeerInfo{
		SessionID: n.sid,
		Nickname:  n.name,
		Hostname:  n.name + "-pc",
		Role:      "member",
		StaticPub: n.kp.Public,
		VirtualIP: n.ip,
	}
	if withAddr {
		info.PublicV4 = endpointOf(t, n)
	}
	return info
}

// publish gives every node the roster of the others, which is what a members
// event from signalling turns into on the data plane. withAddr false is a
// member that reported no reachable endpoint at all.
func publish(t *testing.T, withAddr bool, ns ...*node) {
	t.Helper()
	for _, n := range ns {
		var infos []PeerInfo
		for _, other := range ns {
			if other == n {
				continue
			}
			infos = append(infos, peerInfoOf(t, other, withAddr))
		}
		if err := n.ep.SetRoster(infos); err != nil {
			t.Fatalf("roster for %s: %v", n.name, err)
		}
	}
}

func (n *node) peer(t *testing.T, other *node) *Peer {
	t.Helper()
	p := n.ep.peerByID(other.kp.ID)
	if p == nil {
		t.Fatalf("%s has no record for %s", n.name, other.name)
	}
	return p
}

func (n *node) snapshotOf(t *testing.T, other *node) Snapshot {
	t.Helper()
	for _, s := range n.ep.Peers() {
		if s.SessionID == other.sid {
			return s
		}
	}
	t.Fatalf("%s does not list %s", n.name, other.name)
	return Snapshot{}
}

func waitOnline(t *testing.T, ns ...*node) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if allOnline(ns) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("peers never came online: %s", stateOf(ns))
}

func allOnline(ns []*node) bool {
	for _, a := range ns {
		for _, b := range ns {
			if a != b && !peerOnline(a, b) {
				return false
			}
		}
	}
	return true
}

func peerOnline(a, b *node) bool {
	for _, s := range a.ep.Peers() {
		if s.SessionID == b.sid {
			return s.Online
		}
	}
	return false
}

func stateOf(ns []*node) string {
	var sb strings.Builder
	for _, a := range ns {
		for _, s := range a.ep.Peers() {
			fmt.Fprintf(&sb, "[%s->%s: online=%v path=%s link=%s endpoint=%s] ",
				a.name, s.SessionID, s.Online, s.Path, s.Link, s.Endpoint)
		}
	}
	return sb.String()
}

func ipv4Packet(src, dst netip.Addr, body []byte) []byte {
	h := make([]byte, 20)
	h[0] = 0x45
	total := 20 + len(body)
	h[2], h[3] = byte(total>>8), byte(total)
	h[8] = 64
	h[9] = 17
	copy(h[12:16], src.AsSlice())
	copy(h[16:20], dst.AsSlice())
	return append(h, body...)
}

func endpointOf(t *testing.T, n *node) netip.AddrPort {
	t.Helper()
	udp, ok := n.ep.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("local address is %T", n.ep.LocalAddr())
	}
	return addrPortOf(udp)
}

func makeKey(t *testing.T) *cryptox.Keypair {
	t.Helper()
	kp, err := cryptox.NewKeypair()
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	return kp
}

// keyWeInitiateAgainst returns a peer static key whose ordering makes this node
// the author of handshake message 1.
//
// Tests that expect the planner to *send* something need that: who speaks first
// is decided by which public key sorts lower, so a randomly generated peer key
// would flip the expectation every other run.
func keyWeInitiateAgainst(t *testing.T, ours []byte) []byte {
	t.Helper()
	for range 200 {
		kp := makeKey(t)
		if cryptox.WeSendFirst(ours, kp.Public) {
			return kp.Public
		}
	}
	t.Fatal("no generated peer key sorts above ours in 200 tries")
	return nil
}

// TestPairHandshakesOverLoopback is the core promise of the data plane: two
// members that only know each other's key and reflexive endpoint end up on the
// same session, whichever of them the handshake made the initiator.
func TestPairHandshakesOverLoopback(t *testing.T) {
	a, b := newPair(t)
	waitOnline(t, a, b)

	sa, sb := a.snapshotOf(t, b), b.snapshotOf(t, a)
	if sa.Link != LinkDirect || sb.Link != LinkDirect {
		t.Fatalf("expected a direct link, got %s / %s", sa.Link, sb.Link)
	}
	if sa.Path != PathPunched || sb.Path != PathPunched {
		t.Fatalf("expected the punched path for a reflexive endpoint, got %s / %s", sa.Path, sb.Path)
	}
	if !sa.PSKBound || !sb.PSKBound {
		t.Fatal("the session is not bound to the room password")
	}
	if sa.ID != b.kp.ID.String() || sb.ID != a.kp.ID.String() {
		t.Fatalf("peer identity mismatch: %s vs %s", sa.ID, sb.ID)
	}
	if sa.Nickname != "小美" || sb.Nickname != "阿豪" {
		t.Fatalf("roster names not applied: %q / %q", sa.Nickname, sb.Nickname)
	}
}

// TestRetransmittedMessageOneDoesNotReKey is the regression the reply cache
// exists for. The initiator repeats message 1 while it waits for the answer,
// and a responder that derived fresh keys on every repeat would leave the two
// peers holding different transcripts: whichever reply arrived first is the one
// the initiator kept, so every frame afterwards fails authentication.
func TestRetransmittedMessageOneDoesNotReKey(t *testing.T) {
	psk := []byte(testPSK)
	a := newNode(t, "M-1001", "阿豪", "10.0.0.2", psk, nil)
	b := newNode(t, "M-1002", "小美", "10.0.0.3", psk, nil)
	// No endpoints published: only this test drives the handshake, so the two
	// planners cannot start one behind its back.
	publish(t, false, a, b)

	body, err := a.ep.peerByID(b.kp.ID).handshakeBody(a.ep.cfg.Local)
	if err != nil {
		t.Fatalf("message 1: %v", err)
	}
	if len(body) == 0 {
		t.Fatal("no message 1 to send")
	}
	envelope := cryptox.EncodeHandshake(cryptox.KindHandshake1, a.kp.ID, body)
	bp := b.ep.peerByID(a.kp.ID)

	b.ep.handlePacket(endpointOf(t, a), envelope)
	first := bp.currentCipher()
	if first == nil {
		t.Fatal("message 1 was never answered")
	}
	b.ep.handlePacket(endpointOf(t, a), envelope)
	if got := bp.currentCipher(); got != first {
		t.Fatal("a retransmitted message 1 replaced the session keys")
	}
}

func TestIPLandingIsDeliveredToTheDevice(t *testing.T) {
	a, b := newPair(t)
	waitOnline(t, a, b)

	want := ipv4Packet(a.ip, b.ip, []byte("6112 端口上的第一个包"))
	if err := a.ep.SendIP(want); err != nil {
		t.Fatalf("SendIP: %v", err)
	}
	if got := waitPacket(t, b.tun, 3*time.Second); got != nil {
		if !bytes.Equal(got, want) {
			t.Fatalf("device received %q, want %q", got, want)
		}
		return
	}
	t.Fatal("the virtual interface never saw the packet")
}

func TestSendIPRefusesUnknownAndUnconnected(t *testing.T) {
	a, b := newPair(t)

	if err := a.ep.SendIP(ipv4Packet(a.ip, netip.MustParseAddr("10.0.0.99"), []byte("x"))); err != ErrUnknownPeer {
		t.Errorf("unknown destination: got %v, want ErrUnknownPeer", err)
	}
	// No key exists yet for b, so the packet is refused rather than queued,
	// and the planner is woken to fix that.
	if err := a.ep.SendIP(ipv4Packet(a.ip, b.ip, []byte("x"))); err != ErrNotConnected {
		t.Errorf("unconnected peer: got %v, want ErrNotConnected", err)
	}

	v6Short := append([]byte{6 << 4}, make([]byte, 38)...)
	for name, bad := range map[string][]byte{
		"empty":            {},
		"one byte":         {0x45},
		"truncated v4":     make([]byte, 19),
		"truncated v6":     v6Short,
		"not an ip packet": {0x55, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	} {
		if _, err := dstAddr(bad); err == nil {
			t.Errorf("%s parsed as an IP header", name)
		}
	}
}

func TestWrongRoomPasswordKeepsPeersApart(t *testing.T) {
	a := newNode(t, "M-1001", "阿豪", "10.0.0.2", []byte("口令甲"), nil)
	b := newNode(t, "M-1002", "小美", "10.0.0.3", []byte("口令乙"), nil)
	publish(t, true, a, b)

	time.Sleep(2 * time.Second)
	if allOnline([]*node{a, b}) {
		t.Fatalf("two members with different room passwords built a session: %s", stateOf([]*node{a, b}))
	}
	for _, n := range []*node{a, b} {
		if s := n.ep.Stats(); s.Online != 0 {
			t.Fatalf("%s reports %d online peers with the wrong password", n.name, s.Online)
		}
	}
}

func TestKeyThatSignallingNeverPublishedIsIgnored(t *testing.T) {
	a, b := newPair(t)
	waitOnline(t, a, b)

	// A third machine that knows a's real key but is not in anyone's roster.
	ghost := newNode(t, "M-2001", "冒充者", "10.0.0.7", []byte(testPSK), nil)
	if err := ghost.ep.SetRoster([]PeerInfo{peerInfoOf(t, a, true)}); err != nil {
		t.Fatalf("roster: %v", err)
	}
	if err := ghost.ep.sendHandshake1(ghost.peer(t, a), endpointOf(t, a)); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	time.Sleep(500 * time.Millisecond)

	if ghost.snapshotOf(t, a).Online {
		t.Fatal("a key nobody published built a session")
	}
	if !a.snapshotOf(t, b).Online {
		t.Fatal("the stranger disturbed the real session")
	}
	if a.ep.Stats().Dropped == 0 {
		t.Fatal("the unsolicited handshake was not counted")
	}
}

func TestHeartbeatMeasuresRoundTrip(t *testing.T) {
	a, b := newPair(t)
	waitOnline(t, a, b)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		sa, sb := a.snapshotOf(t, b), b.snapshotOf(t, a)
		if sa.RTTUS > 0 && sb.RTTUS > 0 {
			// A loopback round trip is under a millisecond, which is why the
			// snapshot carries microseconds: rtt_ms alone would read 0 for the
			// best peers in the room.
			if sa.LossPct != 0 || sb.LossPct != 0 {
				t.Fatalf("a lossless loopback reported %.2f%% / %.2f%% loss", sa.LossPct, sb.LossPct)
			}
			if sa.UptimeSec < 0 || !sa.LastSeen.Before(time.Now().Add(time.Minute)) {
				t.Fatalf("nonsense liveness fields: %+v", sa)
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("no round trip measured: %s", stateOf([]*node{a, b}))
}

func TestRelayOnlyMemberConnectsThroughTheServer(t *testing.T) {
	psk := []byte(testPSK)
	a := newNode(t, "M-1001", "阿豪", "10.0.0.2", psk, newTestRelay("M-1001"))
	b := newNode(t, "M-1002", "小美", "10.0.0.3", psk, newTestRelay("M-1002"))
	a.relay.dest[b.sid] = b.ep
	b.relay.dest[a.sid] = a.ep

	// Neither member published a UDP endpoint: once every path rank comes up
	// empty the planner has to reach the peer through the server instead.
	publish(t, false, a, b)
	waitOnline(t, a, b)

	sa, sb := a.snapshotOf(t, b), b.snapshotOf(t, a)
	if sa.Link != LinkRelay || sb.Link != LinkRelay {
		t.Fatalf("expected a relayed link, got %s / %s", sa.Link, sb.Link)
	}
	if a.relay.sentCount() == 0 || b.relay.sentCount() == 0 {
		t.Fatalf("traffic did not pass through the server: %d / %d", a.relay.sentCount(), b.relay.sentCount())
	}

	want := ipv4Packet(a.ip, b.ip, []byte("中继上的第一个包"))
	if err := a.ep.SendIP(want); err != nil {
		t.Fatalf("SendIP over relay: %v", err)
	}
	if got := waitPacket(t, b.tun, 3*time.Second); !bytes.Equal(got, want) {
		t.Fatalf("relay delivered %q, want %q", got, want)
	}
}

func TestPlannerFallsBackToRelayWhenNothingAnswers(t *testing.T) {
	a := newNode(t, "M-1001", "阿豪", "10.0.0.2", []byte(testPSK), newTestRelay("M-1001"),
		func(c *Config) {
			c.MaxRetries = 2
			c.BackoffMin = 10 * time.Millisecond
			c.BackoffMax = 20 * time.Millisecond
		})
	// TEST-NET-1: routable-looking and guaranteed silent, which is what a
	// symmetric NAT with no working hole looks like.
	//
	// The phantom member's key is chosen so that this node owns handshake
	// message 1: a relay is only ever *used* by the initiator, so with the
	// other key order the planner would correctly sit and wait, and this test
	// would depend on which of the two public keys sorts first.
	info := PeerInfo{
		SessionID: "M-1002", Nickname: "小美", StaticPub: keyWeInitiateAgainst(t, a.kp.Public),
		VirtualIP: netip.MustParseAddr("10.0.0.3"),
		PublicV4:  netip.MustParseAddrPort("192.0.2.20:40001"),
	}
	if err := a.ep.SetRoster([]PeerInfo{info}); err != nil {
		t.Fatalf("roster: %v", err)
	}
	p := a.ep.peerBySessionID("M-1002")
	if p == nil {
		t.Fatal("no peer record")
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if p.usesRelay() {
			if a.relay.sentCount() == 0 {
				t.Fatal("the relay was chosen but never asked to carry anything")
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("the planner never fell back to the relay: %s", stateOf([]*node{a}))
}

func TestChatReachesEveryMemberOnce(t *testing.T) {
	a, b := newPair(t)
	waitOnline(t, a, b)

	text := "谁来打一把红警"
	if err := a.ep.BroadcastMessage(msgChat, text); err != nil {
		t.Fatalf("broadcast: %v", err)
	}

	// The sender sees its own line immediately, so the chat does not wait for
	// a round trip to echo it back.
	sent := waitEventOf(t, a.ep, EventMessage, 2*time.Second)
	if sent.Text != text || sent.From != "阿豪" {
		t.Fatalf("local echo wrong: %+v", sent)
	}
	got := waitEventOf(t, b.ep, EventMessage, 3*time.Second)
	if got.Text != text {
		t.Fatalf("delivered text %q, want %q", got.Text, text)
	}
	// The name comes from the authenticated roster record, never from a field
	// inside the payload, so a member cannot sign someone else's message.
	if got.From != "阿豪" || got.Peer.SessionID != a.sid {
		t.Fatalf("delivered from %q / %s, want 阿豪 / %s", got.From, got.Peer.SessionID, a.sid)
	}
	if n := countKind(drainEvents(b.ep), EventMessage); n != 0 {
		t.Fatalf("the same broadcast delivered %d more times", n)
	}
}

// TestBroadcastIsDeduplicated covers the mesh rule: one message, every hop,
// exactly one delivery per machine.
func TestBroadcastIsDeduplicated(t *testing.T) {
	a, b := newPair(t)
	waitOnline(t, a, b)

	payload, err := encodeMessage(msgChat, "同一条只算一次")
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	body := newBroadcast(payload).encode()

	for i := 0; i < 3; i++ {
		if err := b.ep.sendFrame(b.peer(t, a), cryptox.KindBroadcast, 0, body); err != nil {
			t.Fatalf("send duplicate: %v", err)
		}
	}
	if n := countKind(collectEvents(a.ep, 300*time.Millisecond), EventMessage); n != 1 {
		t.Fatalf("three copies of one broadcast delivered %d times, want 1", n)
	}
	// The hop back to the machine the flood started from is suppressed: a
	// two-member room would otherwise turn every message into an echo.
	if n := countKind(collectEvents(b.ep, 300*time.Millisecond), EventMessage); n != 0 {
		t.Fatalf("flood came back to its own sender %d times, want 0", n)
	}
}

func TestRememberBroadcastWindowIsBounded(t *testing.T) {
	a := newNode(t, "M-1001", "阿豪", "10.0.0.2", []byte(testPSK), nil)
	ids := make([][broadcastIDLen]byte, maxSeenBroadcasts+64)
	for i := range ids {
		ids[i][0] = byte(i)
		ids[i][1] = byte(i >> 8)
		if !a.ep.rememberBroadcast(ids[i]) {
			t.Fatalf("id %d reported as a duplicate the first time", i)
		}
	}
	a.ep.mu.RLock()
	size, oldest := len(a.ep.seenBC), a.ep.seenOrd[0]
	a.ep.mu.RUnlock()
	if size != maxSeenBroadcasts {
		t.Fatalf("dedupe window holds %d ids, want %d", size, maxSeenBroadcasts)
	}
	if oldest == ids[0] {
		t.Fatal("the oldest id was never evicted")
	}
	if a.ep.rememberBroadcast(oldest) {
		t.Fatal("an id still inside the window reported as new")
	}
}

func TestMemberRelayCarriesTrafficOneHop(t *testing.T) {
	psk := []byte(testPSK)
	a := newNode(t, "M-1001", "阿豪", "10.0.0.2", psk, nil)
	hop := newNode(t, "M-1003", "中继者", "10.0.0.4", psk, nil)
	b := newNode(t, "M-1002", "小美", "10.0.0.3", psk, nil)
	publish(t, true, a, hop, b)
	waitOnline(t, a, hop, b)

	pkt := ipv4Packet(a.ip, b.ip, []byte("经成员中继的一跳"))
	inner, err := sealFor(a.ep, a.peer(t, b), cryptox.KindData, 0, pkt)
	if err != nil {
		t.Fatalf("seal inner: %v", err)
	}
	carrier := encodeRelayTarget(b.kp.ID, inner)
	if err := a.ep.sendFrame(a.peer(t, hop), cryptox.KindRelay, 0, carrier); err != nil {
		t.Fatalf("send to hop: %v", err)
	}

	got := waitPacket(t, b.tun, 3*time.Second)
	if !bytes.Equal(got, pkt) {
		t.Fatalf("member relay delivered %q, want %q", got, pkt)
	}
	// The frame must be credited to its origin rather than to the hop, or the
	// loss estimate compares one peer's counters against another's.
	if sb := b.snapshotOf(t, a); sb.RxBytes == 0 {
		t.Fatal("a relayed inner frame was not credited to its origin")
	}
}

func TestMemberRelayStopsAfterOneHop(t *testing.T) {
	psk := []byte(testPSK)
	a := newNode(t, "M-1001", "阿豪", "10.0.0.2", psk, nil)
	h1 := newNode(t, "M-1003", "中继一", "10.0.0.4", psk, nil)
	h2 := newNode(t, "M-1004", "中继二", "10.0.0.5", psk, nil)
	b := newNode(t, "M-1002", "小美", "10.0.0.3", psk, nil)
	publish(t, true, a, h1, h2, b)
	waitOnline(t, a, h1, h2, b)

	inner, err := sealFor(a.ep, a.peer(t, b), cryptox.KindData, 0, ipv4Packet(a.ip, b.ip, []byte("只许一跳")))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	carrier := encodeRelayTarget(b.kp.ID, inner)

	// The legitimate route: one member carries the frame and delivers it.
	if err := a.ep.sendFrame(a.peer(t, h1), cryptox.KindRelay, 0, carrier); err != nil {
		t.Fatalf("send to the first hop: %v", err)
	}
	// The same carrier arriving already flagged as relayed is the second hop,
	// and forwarding it again is what a hostile member would use to turn one
	// packet into a flood.
	before := h2.ep.Stats().Dropped
	if err := a.ep.sendFrame(a.peer(t, h2), cryptox.KindRelay, cryptox.FlagRelayed, carrier); err != nil {
		t.Fatalf("send to the second hop: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && h2.ep.Stats().Dropped == before {
		time.Sleep(20 * time.Millisecond)
	}
	if got := h2.ep.Stats().Dropped; got != before+1 {
		t.Fatalf("the second hop dropped %d frames, want exactly the one it refused to forward", got-before)
	}
	// Exactly one copy reaches the destination: the forwarded one, never the
	// one the second hop turned away.
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) && b.tun.count() < 1 {
		time.Sleep(20 * time.Millisecond)
	}
	if n := b.tun.count(); n != 1 {
		t.Fatalf("expected exactly one delivery through the chain, got %d", n)
	}
}

func TestRelayRejectsANestedRelay(t *testing.T) {
	a, b := newPair(t)
	waitOnline(t, a, b)

	inner, err := sealFor(a.ep, a.peer(t, b), cryptox.KindData, 0, []byte("内层"))
	if err != nil {
		t.Fatalf("seal inner: %v", err)
	}
	nested, err := sealFor(a.ep, a.peer(t, b), cryptox.KindRelay, 0, encodeRelayTarget(b.kp.ID, inner))
	if err != nil {
		t.Fatalf("seal nested: %v", err)
	}
	// A carrier whose payload is itself a carrier is the multiplication this
	// rule exists for: only data frames may be relayed.
	if err := a.ep.sendFrame(a.peer(t, b), cryptox.KindRelay, 0, encodeRelayTarget(b.kp.ID, nested)); err != nil {
		t.Fatalf("send: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if n := b.tun.count(); n != 0 {
		t.Fatalf("a nested relay was delivered %d times", n)
	}
	if b.ep.Stats().Dropped == 0 {
		t.Fatal("the rejected carrier was not counted")
	}
}

func TestRelayRefusesAnUnroutableMember(t *testing.T) {
	a, b := newPair(t)
	waitOnline(t, a, b)

	// A relay that attributes a frame to a member id outside the roster, or to
	// a member id that does not match the sender inside the frame, injects
	// nothing: both cases are refused before any key is looked up.
	b.ep.HandleRelayed("M-9999", []byte("不是 TunP2P 的帧"))
	b.ep.HandleRelayed(b.sid, []byte("也不是"))
	if s := b.ep.Stats(); s.Dropped < 2 {
		t.Fatalf("relayed garbage produced %d drops, want at least 2", s.Dropped)
	}
	if n := b.tun.count(); n != 0 {
		t.Fatalf("a rejected relay frame reached the network stack %d times", n)
	}
	// Real traffic from the real peer still works afterwards.
	if err := a.ep.SendIP(ipv4Packet(a.ip, b.ip, []byte("仍然可达"))); err != nil {
		t.Fatalf("SendIP: %v", err)
	}
	if waitPacket(t, b.tun, 2*time.Second) == nil {
		t.Fatal("ordinary traffic stopped after a rejected relay frame")
	}
}

func TestReplayedFrameIsCountedAndDropped(t *testing.T) {
	a, b := newPair(t)
	waitOnline(t, a, b)

	pkt := ipv4Packet(a.ip, b.ip, []byte("同一个序号"))
	frame, err := sealFor(a.ep, a.peer(t, b), cryptox.KindData, 0, pkt)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	before := b.ep.Stats()
	for i := 0; i < 3; i++ {
		if err := a.ep.writeTo(frame, endpointOf(t, b)); err != nil {
			t.Fatalf("replay: %v", err)
		}
	}
	time.Sleep(200 * time.Millisecond)

	after := b.ep.Stats()
	if after.Replays <= before.Replays {
		t.Fatalf("a replay was not counted: %+v", after)
	}
	if n := b.tun.count(); n != 1 {
		t.Fatalf("the replayed frame reached the stack %d times, want once", n)
	}
}

func TestOfflineIsAnnouncedWhenHeartbeatsStop(t *testing.T) {
	a, b := newPair(t)
	waitOnline(t, a, b)

	// Closing b's socket stops its heartbeats without a goodbye frame, which
	// is the only case the dead-after timer has to cover.
	if err := b.ep.conn.Close(); err != nil {
		t.Fatalf("close b: %v", err)
	}
	if !waitEvent(a.ep, EventPeerOffline, 8*time.Second) {
		t.Fatalf("a never noticed b going silent: %s", stateOf([]*node{a}))
	}
	if a.snapshotOf(t, b).Online {
		t.Fatal("a timed-out peer still reads as online")
	}
}

func TestGoodbyeMarksPeerOfflineImmediately(t *testing.T) {
	a, b := newPair(t)
	waitOnline(t, a, b)

	// Close says goodbye before dropping the socket.
	if err := b.ep.Close(); err != nil {
		t.Fatalf("close b: %v", err)
	}
	if !waitEvent(a.ep, EventPeerOffline, 3*time.Second) {
		t.Fatalf("no offline event after goodbye: %s", stateOf([]*node{a}))
	}
	if a.snapshotOf(t, b).Online {
		t.Fatal("the member still reads as online after saying goodbye")
	}
}

func TestRosterRemovalDropsThePeer(t *testing.T) {
	a, b := newPair(t)
	waitOnline(t, a, b)

	if err := a.ep.SetRoster(nil); err != nil {
		t.Fatalf("empty roster: %v", err)
	}
	if n := len(a.ep.Peers()); n != 0 {
		t.Fatalf("roster refresh left %d peers", n)
	}
	if !waitEvent(a.ep, EventPeerOffline, time.Second) {
		t.Fatal("a removed member produced no offline event")
	}
	// A packet for a member nobody knows must be refused, not encrypted for
	// whoever else happens to be left.
	if err := a.ep.SendIP(ipv4Packet(a.ip, b.ip, []byte("迟到的包"))); err != ErrUnknownPeer {
		t.Fatalf("got %v, want ErrUnknownPeer", err)
	}
}

func TestRosterKeepsSessionsAcrossRefresh(t *testing.T) {
	a, b := newPair(t)
	waitOnline(t, a, b)
	before := a.snapshotOf(t, b)

	// The same member, reported again with a different nickname: a session has
	// to survive a signalling reconnect instead of being renegotiated.
	info := peerInfoOf(t, b, true)
	info.Nickname = "小美（改名）"
	if err := a.ep.SetRoster([]PeerInfo{info}); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	after := a.snapshotOf(t, b)
	if !after.Online {
		t.Fatal("a roster refresh dropped an established session")
	}
	if after.ID != before.ID || after.Endpoint != before.Endpoint {
		t.Fatalf("identity or path changed on refresh: %+v vs %+v", after, before)
	}
	if after.Nickname != "小美（改名）" {
		t.Fatalf("roster data not refreshed: %q", after.Nickname)
	}
}

func TestRosterChangeToAWrongEndpointRecovers(t *testing.T) {
	a, b := newPair(t)
	waitOnline(t, a, b)
	real := endpointOf(t, b).String()

	// Signalling reports a member at an address it does not actually answer
	// on — a stale reflexive mapping is the usual cause. The session must keep
	// running, and the peer's own traffic has to pull the route back.
	info := peerInfoOf(t, b, false)
	info.PublicV4 = netip.MustParseAddrPort("192.0.2.88:45000")
	if err := a.ep.SetRoster([]PeerInfo{info}); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if !a.snapshotOf(t, b).Online {
		t.Fatal("a roster refresh dropped an established session")
	}

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if a.snapshotOf(t, b).Endpoint == real {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := a.snapshotOf(t, b).Endpoint; got != real {
		t.Fatalf("the route never followed the peer back: %s (%s)", got, stateOf([]*node{a, b}))
	}

	want := ipv4Packet(a.ip, b.ip, []byte("纠正地址之后的包"))
	if err := a.ep.SendIP(want); err != nil {
		t.Fatalf("SendIP: %v", err)
	}
	if got := waitPacket(t, b.tun, 3*time.Second); !bytes.Equal(got, want) {
		t.Fatalf("delivered %q, want %q", got, want)
	}
}

func TestSelfEntryInTheRosterIsIgnored(t *testing.T) {
	a := newNode(t, "M-1001", "阿豪", "10.0.0.2", []byte(testPSK), nil)
	if err := a.ep.SetRoster([]PeerInfo{peerInfoOf(t, a, true)}); err != nil {
		t.Fatalf("roster: %v", err)
	}
	if n := len(a.ep.Peers()); n != 0 {
		t.Fatalf("a member built a session with itself: %d peers", n)
	}
	// Its own virtual address must not resolve to a peer, or the tunnel would
	// encrypt the machine's own traffic back at it.
	if err := a.ep.SendIP(ipv4Packet(a.ip, a.ip, []byte("自己"))); err != ErrUnknownPeer {
		t.Fatalf("got %v, want ErrUnknownPeer", err)
	}
}

func TestForeignTrafficIsIgnored(t *testing.T) {
	a, b := newPair(t)
	waitOnline(t, a, b)

	conn, err := net.Dial("udp", b.ep.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	// Another tunnel program on the same machine, a scanner that found the
	// port, and a forged transport header from a stranger.
	junk := [][]byte{
		[]byte("另一个隧道程序的数据包"),
		{cryptox.Magic},
		{cryptox.Magic, cryptox.Version, byte(cryptox.KindData), 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 9, 9, 9, 9, 9, 9, 9},
	}
	for _, pkt := range junk {
		if _, err := conn.Write(pkt); err != nil {
			t.Fatalf("write junk: %v", err)
		}
	}
	time.Sleep(200 * time.Millisecond)

	if !a.snapshotOf(t, b).Online || !b.snapshotOf(t, a).Online {
		t.Fatalf("unrelated packets took a session down: %s", stateOf([]*node{a, b}))
	}
	if s := b.ep.Stats(); s.Dropped < uint64(len(junk)) {
		t.Fatalf("junk packets counted as %d drops, want at least %d", s.Dropped, len(junk))
	}
}

func TestGiveUpEventFiresOnceForAnUnreachableMember(t *testing.T) {
	a := newNode(t, "M-1001", "阿豪", "10.0.0.2", []byte(testPSK), nil,
		func(c *Config) {
			c.MaxRetries = 2
			c.BackoffMin = 10 * time.Millisecond
			c.BackoffMax = 20 * time.Millisecond
		})
	info := PeerInfo{
		SessionID: "M-1002", Nickname: "小美", StaticPub: makeKey(t).Public,
		VirtualIP: netip.MustParseAddr("10.0.0.3"),
		PublicV4:  netip.MustParseAddrPort("192.0.2.21:40001"),
	}
	if err := a.ep.SetRoster([]PeerInfo{info}); err != nil {
		t.Fatalf("roster: %v", err)
	}

	evs := collectEvents(a.ep, 12*time.Second)
	if n := countKind(evs, EventGiveUp); n != 1 {
		t.Fatalf("got %d give-up events, want exactly one for a member that never answers", n)
	}
	for _, ev := range evs {
		if ev.Kind == EventGiveUp && ev.Err != ErrNoPath {
			t.Fatalf("give-up error is %v, want ErrNoPath", ev.Err)
		}
		if ev.Kind != EventGiveUp {
			t.Fatalf("an unreachable member produced a %s event", ev.Kind)
		}
	}
}

func TestPathPriorityOrder(t *testing.T) {
	// The punch order the product documents is a contract, not a preference:
	// IPv6, then LAN, then a punched route, then relay.
	for _, tc := range []struct{ a, b Path }{
		{PathIPv6, PathLAN},
		{PathLAN, PathPunched},
		{PathPunched, PathRelay},
		{PathRelay, PathNone},
	} {
		if tc.a.rank() >= tc.b.rank() {
			t.Fatalf("%s must rank before %s", tc.a, tc.b)
		}
	}
}

func TestCandidatesAreGroupedByPathRank(t *testing.T) {
	v6 := netip.MustParseAddr("2408:8000:1:2::3")
	// A second address on the same host: two interfaces is what makes one
	// route offer several candidates, and buildCandidates folds duplicates, so
	// repeating the reflexive address here would silently shrink the group.
	v6Second := netip.MustParseAddr("2408:8000:1:2::4")
	lan := netip.MustParseAddr("192.168.1.50")
	pub := netip.MustParseAddr("203.0.113.7")
	p, err := newPeer(PeerInfo{
		SessionID:   "M-2001",
		StaticPub:   makeKey(t).Public,
		VirtualIP:   netip.MustParseAddr("10.0.0.9"),
		LocalAdders: []netip.Addr{lan, v6, v6Second},
		PublicV4:    netip.AddrPortFrom(pub, 41000),
		PublicV6:    netip.AddrPortFrom(v6, 41000),
	})
	if err != nil {
		t.Fatalf("newPeer: %v", err)
	}
	cands := p.candidates
	if len(cands) != 4 {
		t.Fatalf("candidates %v, want two IPv6, one LAN and one punched address", cands)
	}
	for i := 1; i < len(cands); i++ {
		if cands[i-1].Path.rank() > cands[i].Path.rank() {
			t.Fatalf("candidates not sorted by path rank: %v", cands)
		}
	}
	// The first probe window is the whole IPv6 group, not one address of it:
	// a mirrored planner on the other side only meets ours if both knock on
	// every address of the chosen route inside the same window.
	if got := p.candidatesAtRank(0); len(got) != 2 {
		t.Fatalf("the first rank group holds %d candidates, want both IPv6 addresses", len(got))
	}
	if !p.nextRank() {
		t.Fatal("the planner ran out of ranks after the first group")
	}
	got := p.candidatesAtRank(p.currentRank())
	if len(got) != 1 || got[0].Path != PathLAN {
		t.Fatalf("second rank group is %v, want the LAN address", got)
	}
	if !p.nextRank() {
		t.Fatal("the planner ran out of ranks before the punched address")
	}
	if got := p.candidatesAtRank(p.currentRank()); len(got) != 1 || got[0].Path != PathPunched {
		t.Fatalf("third rank group is %v, want the reflexive endpoint", got)
	}
	if p.nextRank() {
		t.Fatal("nextRank walked past the last candidate")
	}
}

func TestCandidateWithoutAPortIsNotProbed(t *testing.T) {
	// Signalling reports LAN addresses without a port. Guessing one would
	// spray UDP at every machine on the subnet, so such an address is dropped.
	p, err := newPeer(PeerInfo{
		SessionID:   "M-2002",
		StaticPub:   makeKey(t).Public,
		VirtualIP:   netip.MustParseAddr("10.0.0.9"),
		LocalAdders: []netip.Addr{netip.MustParseAddr("192.168.1.50")},
	})
	if err != nil {
		t.Fatalf("newPeer: %v", err)
	}
	if len(p.candidates) != 0 {
		t.Fatalf("candidates without a port: %v", p.candidates)
	}
}

func TestRetargetKeepsAProvenAddress(t *testing.T) {
	pub := netip.MustParseAddrPort("203.0.113.9:41000")
	p, err := newPeer(PeerInfo{
		SessionID: "M-2003", StaticPub: makeKey(t).Public,
		VirtualIP: netip.MustParseAddr("10.0.0.9"), PublicV4: pub,
	})
	if err != nil {
		t.Fatalf("newPeer: %v", err)
	}
	p.markAlive(pub)
	// A signalling refresh that lists the member with an extra, better route
	// must not discard the proof that the old one answered.
	p.retarget([]Candidate{
		{Addr: netip.MustParseAddrPort("192.168.1.60:41000"), Path: PathLAN},
		{Addr: pub, Path: PathPunched},
	})
	if !p.candidates[1].Alive {
		t.Fatalf("liveness lost on refresh: %v", p.candidates)
	}
	if addr, path, ok := p.aliveTarget(); !ok || addr != pub || path != PathPunched {
		t.Fatalf("alive target after refresh: %s %v %v", addr, path, ok)
	}
}

func TestBackoffDoublesAndCaps(t *testing.T) {
	p, err := newPeer(PeerInfo{
		SessionID: "M-3001", StaticPub: makeKey(t).Public,
		VirtualIP: netip.MustParseAddr("10.0.0.8"),
	})
	if err != nil {
		t.Fatalf("newPeer: %v", err)
	}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
		16 * time.Second, 30 * time.Second, 30 * time.Second}
	for i, expect := range want {
		if got := p.noteFailure(time.Second, 30*time.Second); got != expect {
			t.Fatalf("attempt %d waited %s, want %s", i+1, got, expect)
		}
	}
	if p.attemptsCount() != len(want) {
		t.Fatalf("attempts %d, want %d", p.attemptsCount(), len(want))
	}
}

// sealFor builds a frame without sending it, which is how a test produces the
// payload another member is supposed to carry.
func sealFor(e *Endpoint, p *Peer, kind cryptox.Kind, flags byte, body []byte) ([]byte, error) {
	cipher := p.currentCipher()
	if cipher == nil {
		return nil, ErrNotConnected
	}
	return cipher.Seal(kind, flags, body)
}

func waitPacket(t *testing.T, f *fakeTun, timeout time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if got := f.last(); got != nil {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil
}

func waitEventOf(t *testing.T, ep *Endpoint, kind EventKind, timeout time.Duration) Event {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, ev := range drainEvents(ep) {
			if ev.Kind == kind {
				return ev
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no %s event within %s", kind, timeout)
	return Event{}
}

func waitEvent(ep *Endpoint, kind EventKind, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if countKind(drainEvents(ep), kind) > 0 {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// collectEvents reads the event stream until it goes quiet for the given
// window, which is how a test counts deliveries instead of spotting one.
func collectEvents(ep *Endpoint, quiet time.Duration) []Event {
	var out []Event
	deadline := time.Now().Add(quiet)
	for time.Now().Before(deadline) {
		batch := drainEvents(ep)
		if len(batch) == 0 {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		out = append(out, batch...)
		deadline = time.Now().Add(quiet)
	}
	return out
}

func countKind(evs []Event, kind EventKind) int {
	n := 0
	for _, ev := range evs {
		if ev.Kind == kind {
			n++
		}
	}
	return n
}

func drainEvents(ep *Endpoint) []Event {
	var out []Event
	for {
		select {
		case ev := <-ep.Events():
			out = append(out, ev)
		default:
			return out
		}
	}
}
