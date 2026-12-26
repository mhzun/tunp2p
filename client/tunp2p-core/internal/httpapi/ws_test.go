package httpapi

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// wsURL points a client at the event socket of an httptest listener.
func wsURL(ts *httptest.Server, token string) string {
	return "ws://" + strings.TrimPrefix(ts.URL, "http://") + eventPath + "?token=" + url.QueryEscape(token)
}

func dialEvents(t *testing.T, ts *httptest.Server, token string) *websocket.Conn {
	t.Helper()
	conn, res, err := websocket.DefaultDialer.Dial(wsURL(ts, token), nil)
	if err != nil {
		status := 0
		if res != nil {
			status = res.StatusCode
		}
		t.Fatalf("dial event socket: %v (status %d)", err, status)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// readFrame waits for one event frame and decodes it.
func readFrame(t *testing.T, conn *websocket.Conn) map[string]any {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var frame map[string]any
	if err := conn.ReadJSON(&frame); err != nil {
		t.Fatalf("read event frame: %v", err)
	}
	return frame
}

// waitFrame discards frames until one carries the wanted kind, so a keep-alive
// ping that lands in between does not fail the test.
func waitFrame(t *testing.T, conn *websocket.Conn, kind string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		var frame map[string]any
		if err := conn.ReadJSON(&frame); err != nil {
			t.Fatalf("read event frame: %v", err)
		}
		if frame["type"] == kind {
			return frame
		}
	}
	t.Fatalf("no %q frame arrived", kind)
	return nil
}

func TestEventSocketNeedsAToken(t *testing.T) {
	_, ts := newTestServer(t, nil, testToken)

	for _, token := range []string{"", "wrong-token"} {
		conn, res, err := websocket.DefaultDialer.Dial(wsURL(ts, token), nil)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("socket opened with token %q", token)
		}
		if res == nil || res.StatusCode != http.StatusUnauthorized {
			t.Errorf("token %q rejected with %+v, want 401", token, res)
		}
	}

	// The header path works too, for a client that can set one.
	req, err := http.NewRequest(http.MethodGet, ts.URL+eventPath, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("X-Core-Token", testToken)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")))
	req.Header.Set("Sec-WebSocket-Version", "13")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("handshake with header token: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusSwitchingProtocols {
		t.Errorf("header token handshake = %d, want 101", res.StatusCode)
	}
}

func TestFirstFrameIsTheStatusSnapshot(t *testing.T) {
	_, ts := newTestServer(t, newStubDirector(), testToken)

	frame := readFrame(t, dialEvents(t, ts, testToken))
	if frame["type"] != "status" {
		t.Fatalf("first frame = %v, want the status snapshot", frame["type"])
	}
	data, ok := frame["data"].(map[string]any)
	if !ok || data["room_id"] != "R-1" || data["tun_ip"] != "10.20.30.1" {
		t.Errorf("status snapshot = %v", frame["data"])
	}
	if state, _ := data["state"].(string); state != StateConnected {
		t.Errorf("snapshot state = %v, want %q", data["state"], StateConnected)
	}
}

func TestBroadcastReachesEverySocket(t *testing.T) {
	s, ts := newTestServer(t, nil, testToken)
	first := dialEvents(t, ts, testToken)
	second := dialEvents(t, ts, testToken)
	readFrame(t, first)
	readFrame(t, second)

	s.Hub().Broadcast("members", map[string]any{"members": []MemberView{{ID: "M-1002"}}})
	for _, conn := range []*websocket.Conn{first, second} {
		frame := waitFrame(t, conn, "members")
		data, _ := frame["data"].(map[string]any)
		list, _ := data["members"].([]any)
		if len(list) != 1 {
			t.Errorf("members event carried %v", data["members"])
		}
	}
}

func TestEngineEventsAreForwarded(t *testing.T) {
	stub := newStubDirector()
	_, ts := newTestServer(t, stub, testToken)
	conn := dialEvents(t, ts, testToken)
	readFrame(t, conn)

	stub.events <- Event{Kind: "traffic", Data: map[string]int64{"down_bps": 4718592}}
	frame := waitFrame(t, conn, "traffic")
	data, _ := frame["data"].(map[string]any)
	if data["down_bps"] != float64(4718592) {
		t.Errorf("forwarded frame = %v", frame)
	}
}

func TestUnnamedAndUnparsableEventsAreNotSent(t *testing.T) {
	s, ts := newTestServer(t, nil, testToken)
	conn := dialEvents(t, ts, testToken)
	readFrame(t, conn)

	// An empty kind is a caller bug and a channel cannot be marshalled; neither
	// may reach the socket, and the stream has to survive both.
	s.Hub().Broadcast("", nil)
	s.Hub().Broadcast("status", make(chan int))
	s.Hub().Broadcast("toast", map[string]string{"text": "还在", "level": "info"})

	frame := waitFrame(t, conn, "toast")
	data, _ := frame["data"].(map[string]any)
	if data["text"] != "还在" {
		t.Errorf("toast = %v", frame)
	}
}

func TestClientPingIsAnswered(t *testing.T) {
	_, ts := newTestServer(t, nil, testToken)
	conn := dialEvents(t, ts, testToken)
	readFrame(t, conn)

	if err := conn.WriteJSON(map[string]string{"type": "ping"}); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	frame := waitFrame(t, conn, "pong")
	data, _ := frame["data"].(map[string]any)
	if ts, _ := data["ts"].(float64); ts < 1 {
		t.Errorf("pong carries no timestamp: %v", frame)
	}
}

func TestFramesThatAreNotPingsAreIgnored(t *testing.T) {
	s, ts := newTestServer(t, nil, testToken)
	conn := dialEvents(t, ts, testToken)
	readFrame(t, conn)

	// Answering arbitrary inbound text would let a caller that floods the
	// socket make the core write as fast as it can read.
	for _, junk := range []string{`{"type":"chat","text":"hi"}`, "not json at all", "{}"} {
		if err := conn.WriteMessage(websocket.TextMessage, []byte(junk)); err != nil {
			t.Fatalf("write %q: %v", junk, err)
		}
	}

	s.Hub().Broadcast("toast", map[string]string{"text": "唯一的一帧"})
	frame := waitFrame(t, conn, "toast")
	// waitFrame fails the test if anything else arrived first, so reaching here
	// is the assertion that the junk produced no reply.
	if data, _ := frame["data"].(map[string]any); data["text"] != "唯一的一帧" {
		t.Errorf("toast = %v", frame)
	}
}

func TestOversizedClientFrameEndsTheSocket(t *testing.T) {
	_, ts := newTestServer(t, nil, testToken)
	conn := dialEvents(t, ts, testToken)
	readFrame(t, conn)

	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, []byte(strings.Repeat("A", 8192))); err != nil {
		t.Fatalf("write oversized frame: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := conn.ReadMessage(); err == nil {
		t.Errorf("oversized frame accepted; the read limit is supposed to end the socket")
	}
}

func TestSocketEndsWhenTheServerStops(t *testing.T) {
	s, ts := newTestServer(t, nil, testToken)
	conn := dialEvents(t, ts, testToken)
	readFrame(t, conn)

	// The hub registers a socket after it has written the 101 response, so the
	// count only settles a moment after the dial returns.
	if !waitFor(time.Second, func() bool { return s.Hub().Clients() == 1 }) {
		t.Fatalf("hub reports %d clients, want 1", s.Hub().Clients())
	}
	if err := s.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := conn.ReadMessage(); err == nil {
		t.Errorf("socket still open after Shutdown")
	}
	if got := s.Hub().Clients(); got != 0 {
		t.Errorf("hub reports %d clients after Shutdown, want 0", got)
	}

	if conn, res, err := websocket.DefaultDialer.Dial(wsURL(ts, testToken), nil); err == nil {
		_ = conn.Close()
		t.Errorf("socket accepted after Shutdown")
	} else if res != nil && res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("post-shutdown dial = %d, want 503", res.StatusCode)
	}
}

func TestExtraSocketsAreRefused(t *testing.T) {
	s, ts := newTestServer(t, nil, testToken)
	for range wsMaxClients {
		dialEvents(t, ts, testToken)
	}
	if !waitFor(time.Second, func() bool { return s.Hub().Clients() == wsMaxClients }) {
		t.Fatalf("hub holds %d clients, want %d", s.Hub().Clients(), wsMaxClients)
	}

	extra, _, err := websocket.DefaultDialer.Dial(wsURL(ts, testToken), nil)
	if err != nil {
		return // refusing during the handshake is an equally good answer
	}
	t.Cleanup(func() { _ = extra.Close() })
	_ = extra.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := extra.ReadMessage(); err == nil {
		t.Errorf("the %dth socket was kept open", wsMaxClients+1)
	}
	if got := s.Hub().Clients(); got != wsMaxClients {
		t.Errorf("hub holds %d clients after the refusal, want %d", got, wsMaxClients)
	}
}

// TestFrameHeadersUseTheShortestLength is the check that shipped frames stay
// readable by Chromium: a small payload framed with a 64-bit length field is
// rejected as "Invalid frame header" and the frontend loses the event stream.
func TestFrameHeadersUseTheShortestLength(t *testing.T) {
	s, ts := newTestServer(t, nil, testToken)

	sock := rawEventSocket(t, ts, testToken)

	// The status snapshot is the big frame; a toast is the small one.
	status := sock.frame(t)
	if !strings.Contains(string(status), `"type":"status"`) {
		t.Fatalf("first frame = %s", truncate(status))
	}

	s.Hub().Broadcast("toast", map[string]string{"text": "你好", "level": "info"})
	toast := sock.frame(t)
	if !strings.Contains(string(toast), `"type":"toast"`) {
		t.Errorf("second frame = %s", toast)
	}
	if len(toast) >= 126 {
		t.Fatalf("toast payload is %d bytes, so the test lost its small-frame case", len(toast))
	}
}

// rawEventSocket runs the handshake over a plain TCP connection so the test can
// inspect the bytes the hub wrote rather than what a client made of them.
func rawEventSocket(t *testing.T, ts *httptest.Server, token string) *rawSocket {
	t.Helper()
	host := strings.TrimPrefix(ts.URL, "http://")
	conn, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatalf("dial %s: %v", host, err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	request := "GET " + eventPath + "?token=" + url.QueryEscape(token) + " HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatalf("write handshake: %v", err)
	}

	reader := bufio.NewReader(conn)
	var status int
	var accept string
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read handshake response: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		switch {
		case strings.HasPrefix(line, "HTTP/1.1 "):
			status, _ = strconv.Atoi(line[len("HTTP/1.1 "):][:3])
		case strings.HasPrefix(strings.ToLower(line), "sec-websocket-accept:"):
			accept = strings.TrimSpace(line[strings.Index(line, ":")+1:])
		}
	}
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("handshake status = %d, want 101", status)
	}
	if accept == "" {
		t.Errorf("handshake response carried no Sec-WebSocket-Accept")
	}
	return &rawSocket{conn: conn, reader: reader}
}

// rawSocket is the handshake plus the bytes that followed it. The reader has to
// outlive the handshake because the response and the first frames share one TCP
// stream, and bufio may already have buffered part of a frame.
type rawSocket struct {
	conn   net.Conn
	reader *bufio.Reader
}

// frame reads one unmasked data frame and checks that its length field is the
// shortest form that can hold the payload.
func (rs *rawSocket) frame(t *testing.T) []byte {
	t.Helper()
	_ = rs.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	reader := rs.reader
	head := make([]byte, 2)
	if _, err := io.ReadFull(reader, head); err != nil {
		t.Fatalf("read frame header: %v", err)
	}
	if head[0] != 0x81 {
		t.Fatalf("frame starts with %#x, want FIN + text (0x81)", head[0])
	}
	if head[1]&0x80 != 0 {
		t.Fatalf("a server frame must not be masked, got %#x", head[1])
	}
	switch n := head[1] & 0x7f; {
	case n < 126:
		return readPayload(t, reader, int(n))
	case n == 126:
		ext := make([]byte, 2)
		if _, err := io.ReadFull(reader, ext); err != nil {
			t.Fatalf("read 16-bit length: %v", err)
		}
		length := int(binary.BigEndian.Uint16(ext))
		if length < 126 {
			t.Fatalf("%d-byte payload used a 16-bit length; the 7-bit form fits", length)
		}
		return readPayload(t, reader, length)
	default:
		t.Fatalf("payload framed with a 64-bit length field, which Chromium rejects as an invalid header")
		return nil
	}
}

func readPayload(t *testing.T, reader *bufio.Reader, length int) []byte {
	t.Helper()
	payload := make([]byte, length)
	if _, err := io.ReadFull(reader, payload); err != nil {
		t.Fatalf("read %d byte payload: %v", length, err)
	}
	return payload
}

// TestSlowClientGetsDropped keeps the event loop non-blocking: a renderer that
// stopped reading is unregistered instead of stalling presence for everybody.
func TestSlowClientGetsDropped(t *testing.T) {
	s, _ := newTestServer(t, nil, testToken)
	hub := s.Hub()

	// The send channel is one slot wide and nothing drains it, which is the
	// wedged renderer.
	slow := &wsClient{hub: hub, send: make(chan []byte, 1)}
	hub.mu.Lock()
	hub.clients[slow] = struct{}{}
	hub.mu.Unlock()

	if !slow.offer([]byte("first")) {
		t.Fatalf("an empty queue refused the first frame")
	}
	for range 10 {
		if slow.offer([]byte("x")) {
			t.Fatalf("a full queue accepted a frame")
		}
	}
	if got := hub.Clients(); got != 1 {
		t.Fatalf("hub dropped the client after 10 misses; the threshold is the queue size")
	}

	for range wsSendQueueSize + 2 {
		slow.offer([]byte("x"))
	}
	if !waitFor(time.Second*2, func() bool { return hub.Clients() == 0 }) {
		t.Errorf("a client that missed %d frames is still attached", wsSendQueueSize)
	}
}

func waitFor(timeout time.Duration, condition func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return condition()
}

func dialEventsTry(ts *httptest.Server, token string) (*websocket.Conn, *http.Response, error) {
	return websocket.DefaultDialer.Dial(wsURL(ts, token), nil)
}

func statusOf(res *http.Response) int {
	if res == nil {
		return 0
	}
	return res.StatusCode
}
