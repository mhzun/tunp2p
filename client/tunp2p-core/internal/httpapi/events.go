package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"tunp2p/core/internal/logging"
)

// WebSocket tuning. The frontend reconnects on a 20 second silence, so the
// server's own ping has to be comfortably inside that window; three intervals
// without a reply is a dead socket rather than a busy one.
const (
	wsPingInterval  = 15 * time.Second
	wsReadTimeout   = 45 * time.Second
	wsWriteTimeout  = 10 * time.Second
	wsSendQueueSize = 64
	wsMaxClients    = 8
)

// handleEvents upgrades the request and hands the socket to the hub.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "事件流只支持 GET 请求")
		return
	}
	s.hub.serve(w, r)
}

// Hub forwards engine events to the frontend over one WebSocket per browser
// context.
//
// A slow consumer is dropped rather than buffered: the stream carries a status
// sample every second, so the newest frame is the one worth sending and a queue
// that grows is a client that has already stopped reading.
type Hub struct {
	director Director
	log      *logging.Logger

	upgrader websocket.Upgrader

	mu       sync.Mutex
	clients  map[*wsClient]struct{}
	accepted atomic.Uint64
	dropped  atomic.Uint64

	closeOnce sync.Once
	closed    chan struct{}
}

func newHub(director Director, log *logging.Logger) *Hub {
	return &Hub{
		director: director,
		log:      log,
		clients:  map[*wsClient]struct{}{},
		closed:   make(chan struct{}),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
			// Any origin is accepted because the socket is loopback-only and the
			// token has already been checked by the middleware. Rejecting by
			// origin would break the shell's own window, which reports no
			// Origin header at all on a WebSocket handshake.
			CheckOrigin: func(*http.Request) bool { return true },
		},
	}
}

// Run forwards the engine's event stream until the context ends or the hub is
// closed.
func (h *Hub) Run(ctx context.Context) {
	events := h.director.Events()
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.closed:
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			h.Broadcast(ev.Kind, ev.Data)
		}
	}
}

// Broadcast sends one event to every attached client.
func (h *Hub) Broadcast(kind string, data any) {
	if kind == "" {
		return
	}
	frame, err := json.Marshal(map[string]any{"type": kind, "data": data})
	if err != nil {
		// An event that cannot be encoded is a bug in the payload, not a
		// transport problem, and the offending value is what has to be logged.
		h.log.Warn("event dropped because it could not be encoded", "kind", kind, "err", err)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for client := range h.clients {
		if !client.offer(frame) {
			h.dropped.Add(1)
		}
	}
}

// Clients is how many sockets are attached, which the diagnostics page uses to
// tell "the core stopped emitting" from "the frontend stopped listening".
func (h *Hub) Clients() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.clients)
}

func (h *Hub) serve(w http.ResponseWriter, r *http.Request) {
	if h.isClosed() {
		writeError(w, http.StatusServiceUnavailable, "核心正在退出")
		return
	}
	conn, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		// Upgrade has already written the failure by the time it returns.
		h.log.Debug("websocket upgrade failed", "err", err)
		return
	}

	client := &wsClient{hub: h, conn: conn, send: make(chan []byte, wsSendQueueSize)}
	h.mu.Lock()
	if len(h.clients) >= wsMaxClients {
		h.mu.Unlock()
		h.log.Warn("rejecting an extra websocket client", "limit", wsMaxClients)
		_ = conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseTryAgainLater, "too many listeners"),
			time.Now().Add(time.Second))
		_ = conn.Close()
		return
	}
	h.clients[client] = struct{}{}
	h.accepted.Add(1)
	h.mu.Unlock()

	go client.writePump()
	go client.readPump()

	// The first frame is always the current status: the frontend paints the
	// connection page from it, and making it wait for the next change would
	// leave the tray grey for a second after every reconnect.
	if status, err := h.director.Status(); err == nil {
		h.mu.Lock()
		client.offerStatus(status)
		h.mu.Unlock()
	}
}

func (h *Hub) unregister(client *wsClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.clients[client]; !ok {
		return
	}
	delete(h.clients, client)
	client.close()
}

func (h *Hub) close() {
	h.closeOnce.Do(func() {
		close(h.closed)
		h.mu.Lock()
		defer h.mu.Unlock()
		for client := range h.clients {
			delete(h.clients, client)
			client.close()
		}
	})
}

func (h *Hub) isClosed() bool {
	select {
	case <-h.closed:
		return true
	default:
		return false
	}
}

// wsClient is one browser socket.
type wsClient struct {
	hub  *Hub
	conn *websocket.Conn
	send chan []byte

	once    sync.Once
	dropped atomic.Uint64
}

func (c *wsClient) close() {
	c.once.Do(func() { close(c.send) })
}

// offer queues one frame. It reports whether the frame was accepted, and gives
// up on a client that has fallen behind enough to be worth dropping outright.
//
// Dropping beats blocking: the caller is the engine's single event goroutine,
// and one wedged renderer would otherwise stall presence for everybody.
func (c *wsClient) offer(frame []byte) bool {
	select {
	case c.send <- frame:
		return true
	default:
		if c.dropped.Add(1) > wsSendQueueSize {
			go c.hub.unregister(c)
		}
		return false
	}
}

// offerStatus is Broadcast for a value that is already a status object, kept
// separate so the connect path does not have to re-marshal through any().
func (c *wsClient) offerStatus(status StatusView) {
	frame, err := json.Marshal(map[string]any{"type": "status", "data": status})
	if err != nil {
		return
	}
	select {
	case c.send <- frame:
	default:
	}
}

// writePump is the only writer on the socket, which the WebSocket protocol
// requires: two goroutines emitting frames would interleave bytes inside one
// frame.
func (c *wsClient) writePump() {
	ticker := time.NewTicker(wsPingInterval)
	defer func() {
		ticker.Stop()
		_ = c.conn.Close()
	}()

	for {
		select {
		case frame, ok := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			if !ok {
				_ = c.conn.WriteMessage(websocket.CloseMessage,
					websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
				return
			}
			// TextMessage with a JSON body, encoded with the shortest frame
			// header that fits: Chromium rejects a small payload that was
			// framed with a 64-bit length as "Invalid frame header".
			if err := c.conn.WriteMessage(websocket.TextMessage, frame); err != nil {
				c.hub.log.Debug("websocket write failed", "err", err)
				c.hub.unregister(c)
				return
			}
		case <-ticker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				c.hub.unregister(c)
				return
			}
		case <-c.hub.closed:
			return
		}
	}
}

// readPump exists to notice the close and to keep the read deadline moving.
//
// The frontend sends nothing but keep-alive text, so a frame we do not
// recognise is ignored rather than answered: replying would let a caller that
// floods the socket make us write as fast as it can.
func (c *wsClient) readPump() {
	defer c.hub.unregister(c)

	c.conn.SetReadLimit(4096)
	_ = c.conn.SetReadDeadline(time.Now().Add(wsReadTimeout))
	c.conn.SetPongHandler(func(string) error {
		return c.conn.SetReadDeadline(time.Now().Add(wsReadTimeout))
	})

	for {
		_, data, err := c.conn.ReadMessage()
		if err != nil {
			if !errors.Is(err, websocket.ErrCloseSent) {
				var closeErr *websocket.CloseError
				if !errors.As(err, &closeErr) {
					c.hub.log.Debug("websocket read ended", "err", err)
				}
			}
			return
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(wsReadTimeout))
		if len(data) > 0 && data[0] == '{' {
			// A control frame from the frontend, acknowledged so it can tell a
			// live core from a socket that only looks open.
			var msg struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(data, &msg) == nil && msg.Type == "ping" {
				c.offer([]byte(`{"type":"pong","data":{"ts":` + strconv.FormatInt(time.Now().UnixMilli(), 10) + `}}`))
			}
		}
	}
}
