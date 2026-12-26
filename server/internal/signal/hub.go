package signal

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/time/rate"

	"tunp2p/server/internal/auth"
	"tunp2p/server/internal/db"
	"tunp2p/server/internal/room"
)

// ClientInfo is the admin-facing view of a live connection.
type ClientInfo struct {
	SessionID   string    `json:"session_id"`
	UserID      int64     `json:"user_id"`
	Username    string    `json:"username"`
	Role        string    `json:"role"`
	IP          string    `json:"ip"`
	RoomCode    string    `json:"room_code,omitempty"`
	ConnectedAt time.Time `json:"connected_at"`
}

// Hub owns every websocket connection and the shared server-token check.
type Hub struct {
	d           *db.DB
	auth        *auth.Manager
	bans        *auth.BanTracker
	rooms       *room.Manager
	serverToken []byte
	started     time.Time
	upgrader    websocket.Upgrader

	mu      sync.RWMutex
	clients map[string]*Client // keyed by session id

	limits    sync.Map // ip -> *rate.Limiter (join/create, 1/s token bucket)
	liveCount atomic.Int64
}

func NewHub(d *db.DB, am *auth.Manager, bans *auth.BanTracker, rooms *room.Manager, serverToken string) *Hub {
	return &Hub{
		d:           d,
		auth:        am,
		bans:        bans,
		rooms:       rooms,
		serverToken: []byte(serverToken),
		started:     time.Now().UTC(),
		clients:     make(map[string]*Client),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
			CheckOrigin:     func(*http.Request) bool { return true }, // TLS/origin handling lives in the reverse proxy
		},
	}
}

// Handler serves /ws plus a plain health endpoint. No TLS here: the fronting
// Nginx/Cloudflare terminates HTTPS.
func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "online": h.Online()})
	})
	mux.HandleFunc("/ws", h.handleWS)
	return mux
}

func (h *Hub) handleWS(w http.ResponseWriter, r *http.Request) {
	ip := ClientIP(r)
	if h.bans.IsBanned(ip) {
		http.Error(w, `{"error":"ip_banned"}`, http.StatusForbidden)
		return
	}
	conn, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return // upgrader already wrote the HTTP error
	}
	c := &Client{
		hub:         h,
		conn:        conn,
		ip:          ip,
		userAgent:   r.UserAgent(),
		send:        make(chan Message, 128),
		connectedAt: time.Now().UTC(),
	}
	go c.writePump()
	c.readPump()
}

// allowOp enforces the per-IP token bucket for join_room/create_room.
func (h *Hub) allowOp(ip string) bool {
	v, _ := h.limits.LoadOrStore(ip, rate.NewLimiter(rate.Every(time.Second), 1))
	return v.(*rate.Limiter).Allow()
}

func (h *Hub) register(c *Client) {
	sid := c.sessionIDSnap()
	if sid == "" {
		return
	}
	h.mu.Lock()
	h.clients[sid] = c
	h.mu.Unlock()
	h.liveCount.Add(1)
}

func (h *Hub) unregister(c *Client) {
	sid := c.sessionIDSnap()
	if sid == "" {
		return
	}
	h.mu.Lock()
	if existing, ok := h.clients[sid]; ok && existing == c {
		delete(h.clients, sid)
		h.liveCount.Add(-1)
	}
	h.mu.Unlock()
}

// KickSession terminates the connection owning sessionID (single-device rule).
func (h *Hub) KickSession(sessionID, reason string) {
	h.mu.RLock()
	c := h.clients[sessionID]
	h.mu.RUnlock()
	if c != nil {
		c.Disconnect(tKicked, map[string]any{"reason": reason})
	}
}

// KickUser terminates every connection belonging to userID.
func (h *Hub) KickUser(userID int64, msgType string, data any) {
	h.mu.RLock()
	var victims []*Client
	for _, c := range h.clients {
		if c.UserID() == userID {
			victims = append(victims, c)
		}
	}
	h.mu.RUnlock()
	for _, c := range victims {
		c.Disconnect(msgType, data)
	}
}

func (h *Hub) Online() int { return int(h.liveCount.Load()) }

func (h *Hub) SnapshotClients() []ClientInfo {
	h.mu.RLock()
	out := make([]ClientInfo, 0, len(h.clients))
	for _, c := range h.clients {
		out = append(out, c.Info())
	}
	h.mu.RUnlock()
	return out
}

// CloseAll gracefully terminates every connection (used on shutdown).
func (h *Hub) CloseAll() {
	h.mu.RLock()
	all := make([]*Client, 0, len(h.clients))
	for _, c := range h.clients {
		all = append(all, c)
	}
	h.mu.RUnlock()
	for _, c := range all {
		c.Disconnect(tError, errMsg("server_shutdown", "server is shutting down"))
	}
	// Give write pumps a moment to flush close frames.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && h.liveCount.Load() > 0 {
		time.Sleep(50 * time.Millisecond)
	}
}

// verifyServerToken is the mandatory first-frame check.
func (h *Hub) verifyServerToken(got string) bool {
	return subtle.ConstantTimeCompare([]byte(got), h.serverToken) == 1
}

// removeClient runs when a read pump exits: deregisters and ejects the client
// from its room, notifying remaining peers.
func (h *Hub) removeClient(c *Client) {
	h.unregister(c)
	uid := c.UserID()
	if uid == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, mem, err := h.rooms.Remove(ctx, uid)
	if err != nil {
		return // was not in a room
	}
	if r != nil && mem != nil {
		h.rooms.Broadcast(r, mem.UserID, tPeerLeft, map[string]any{
			"user_id":  mem.UserID,
			"username": mem.Username,
			"reason":   "disconnected",
		})
	}
}

// ClientIP resolves the real peer address behind Nginx/Cloudflare.
func ClientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if first := strings.TrimSpace(strings.Split(xff, ",")[0]); first != "" {
			return first
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
