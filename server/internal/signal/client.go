package signal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"tunp2p/server/internal/auth"
	"tunp2p/server/internal/netprobe"
	"tunp2p/server/internal/room"
)

const (
	writeWait      = 10 * time.Second
	pongWait       = 75 * time.Second // > client heartbeat interval
	pingPeriod     = 30 * time.Second
	handshakeWait  = 10 * time.Second
	maxMessageSize = 256 * 1024
)

// Client is one websocket connection. It implements room.Peer.
type Client struct {
	hub       *Hub
	conn      *websocket.Conn
	ip        string
	userAgent string
	send      chan Message

	connectedAt time.Time

	mu        sync.Mutex
	closed    bool
	authed    bool // server-token frame accepted
	userID    int64
	username  string
	role      string
	sessionID string
}

// compile-time assertion that Client satisfies the room peer contract.
var _ room.Peer = (*Client)(nil)

// ---- room.Peer ----

func (c *Client) UserID() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.userID
}

func (c *Client) Username() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.username
}

func (c *Client) Enqueue(msgType string, data any) {
	c.sendMsg(newMessage(msgType, 0, data))
}

func (c *Client) Disconnect(msgType string, data any) {
	c.finish(msgType, data)
}

func (c *Client) Info() ClientInfo {
	c.mu.Lock()
	uid, uname, role, sid := c.userID, c.username, c.role, c.sessionID
	c.mu.Unlock()
	code := ""
	if r := c.hub.rooms.RoomOf(uid); r != nil {
		code = r.Code
	}
	return ClientInfo{SessionID: sid, UserID: uid, Username: uname, Role: role, IP: c.ip, RoomCode: code, ConnectedAt: c.connectedAt}
}

// ---- channel plumbing ----

func (c *Client) sendMsg(m Message) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	select {
	case c.send <- m:
		c.mu.Unlock()
	default:
		// slow consumer: drop the connection instead of blocking the hub
		c.closed = true
		close(c.send)
		c.mu.Unlock()
		_ = c.conn.Close()
	}
}

func (c *Client) reply(msgType string, seq int64, data any) {
	c.sendMsg(newMessage(msgType, seq, data))
}

// finish optionally sends one final message, then closes the write pump.
func (c *Client) finish(msgType string, data any) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	if msgType != "" {
		select {
		case c.send <- newMessage(msgType, 0, data):
		default:
		}
	}
	close(c.send)
	c.mu.Unlock()
}

func (c *Client) replyError(seq int64, code, message string) {
	c.reply(tError, seq, errMsg(code, message))
}

// ---- pumps ----

func (c *Client) writePump() {
	ticker := time.NewTicker(pingPeriod)
	defer func() {
		ticker.Stop()
		_ = c.conn.Close()
	}()
	for {
		select {
		case m, ok := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if !ok {
				_ = c.conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
				return
			}
			b, err := json.Marshal(m)
			if err != nil {
				continue
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, b); err != nil {
				return
			}
		case <-ticker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

func (c *Client) readPump() {
	defer func() {
		c.hub.removeClient(c)
		c.finish("", nil)
		_ = c.conn.Close()
	}()

	c.conn.SetReadLimit(maxMessageSize)
	_ = c.conn.SetReadDeadline(time.Now().Add(handshakeWait))
	c.conn.SetPongHandler(func(string) error { return c.conn.SetReadDeadline(time.Now().Add(pongWait)) })

	authed := false
	for {
		_, raw, err := c.conn.ReadMessage()
		if err != nil {
			return
		}
		var m Message
		if err := json.Unmarshal(raw, &m); err != nil {
			c.replyError(0, "bad_message", "frame is not valid JSON")
			continue
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(pongWait))

		if !authed {
			// The very first frame must be "auth" carrying the server token.
			if m.Type != tAuth {
				c.reply(tAuthFailed, m.Seq, map[string]any{"reason": "first frame must be auth"})
				return
			}
			var req struct {
				ServerToken string `json:"server_token"`
			}
			_ = json.Unmarshal(m.Data, &req)
			if !c.hub.verifyServerToken(req.ServerToken) {
				c.reply(tAuthFailed, m.Seq, map[string]any{"reason": "invalid server token"})
				return
			}
			authed = true
			c.mu.Lock()
			c.authed = true
			c.mu.Unlock()
			c.reply(tAuthOK, m.Seq, map[string]any{"server_time": time.Now().UTC().Format(time.RFC3339)})
			continue
		}

		if fatal := c.route(m); fatal {
			return
		}
	}
}

// route dispatches one post-handshake message; returns true when the
// connection must terminate.
func (c *Client) route(m Message) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	switch m.Type {
	case tLogin:
		c.handleLogin(ctx, m)
		return false
	case tRefresh:
		c.handleRefresh(ctx, m)
		return false
	case tHeartbeat:
		var req struct {
			T int64 `json:"t"`
		}
		_ = json.Unmarshal(m.Data, &req)
		c.reply(tPong, m.Seq, map[string]any{"t": req.T, "server_time": time.Now().UTC().UnixMilli()})
		return false
	}

	// Every remaining message type must carry a valid JWT access token.
	claims, err := c.hub.auth.Tokens().ParseAccessToken(m.Token)
	if err != nil {
		reason := "invalid token"
		switch {
		case errors.Is(err, auth.ErrTokenExpired):
			reason = "token_expired"
		case errors.Is(err, auth.ErrTokenRevoked):
			reason = "token_revoked"
		}
		c.reply(tUnauthorized, m.Seq, map[string]any{"reason": reason})
		return false
	}
	if !c.hub.auth.SessionActive(ctx, claims.SessionID) {
		c.reply(tUnauthorized, m.Seq, map[string]any{"reason": "session_revoked"})
		return false
	}
	if err := c.bind(ctx, claims); err != nil {
		c.reply(tUnauthorized, m.Seq, map[string]any{"reason": err.Error()})
		return false
	}
	if claims.SessionID != c.sessionIDSnap() {
		c.reply(tUnauthorized, m.Seq, map[string]any{"reason": "session_mismatch"})
		return false
	}

	switch m.Type {
	case tLogout:
		c.handleLogout(ctx, m)
		return true
	case tCreateRoom:
		c.handleCreateRoom(ctx, m)
	case tJoinRoom:
		c.handleJoinRoom(ctx, m)
	case tLeaveRoom:
		c.handleLeaveRoom(ctx, m)
	case tKick:
		c.handleRoomAdmin(ctx, m, tKick)
	case tBan:
		c.handleRoomAdmin(ctx, m, tBan)
	case tUnban:
		c.handleUnban(ctx, m)
	case tSetAdmin, tUnsetAdmin:
		c.handleSetAdmin(ctx, m)
	case tTransferOwner:
		c.handleTransferOwner(ctx, m)
	case tChat:
		c.handleChat(ctx, m)
	case tBroadcast:
		c.handleBroadcast(ctx, m)
	case tDiagnose:
		c.handleDiagnose(ctx, m)
	default:
		c.replyError(m.Seq, "unknown_type", fmt.Sprintf("unsupported message type %q", m.Type))
	}
	return false
}

// bind attaches identity from a verified access token to the connection.
func (c *Client) bind(ctx context.Context, claims *auth.Claims) error {
	c.mu.Lock()
	bound := c.sessionID != ""
	c.mu.Unlock()
	if bound {
		return nil
	}
	u, err := c.hub.auth.GetUserByID(ctx, claims.UserID)
	if err != nil {
		return err
	}
	if u.Banned {
		return errors.New("account_banned")
	}
	c.mu.Lock()
	already := c.sessionID != ""
	if !already {
		c.userID = u.ID
		c.username = u.Username
		c.role = u.Role
		c.sessionID = claims.SessionID
	}
	c.mu.Unlock()
	if !already {
		c.hub.register(c)
	}
	return nil
}

func (c *Client) sessionIDSnap() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessionID
}

func (c *Client) roleSnap() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.role
}

// ---- auth handlers ----

func (c *Client) handleLogin(ctx context.Context, m Message) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(m.Data, &req); err != nil {
		c.reply(tLoginFailed, m.Seq, map[string]any{"reason": "bad_request"})
		return
	}
	if c.hub.bans.IsBanned(c.ip) {
		c.reply(tLoginFailed, m.Seq, map[string]any{"reason": "ip_banned", "retry_after_seconds": 300})
		return
	}
	u, err := c.hub.auth.GetUserByUsername(ctx, req.Username)
	if err != nil && !errors.Is(err, auth.ErrUserNotFound) {
		c.reply(tLoginFailed, m.Seq, map[string]any{"reason": "internal_error"})
		return
	}
	if u == nil || !auth.VerifyPassword(u.PasswordHash, req.Password) {
		banned := c.hub.bans.RecordFailure(c.ip)
		if banned {
			c.reply(tLoginFailed, m.Seq, map[string]any{"reason": "too_many_failures_ip_banned"})
			c.finish(tError, errMsg("ip_banned", "IP banned for 5 minutes"))
			return
		}
		c.reply(tLoginFailed, m.Seq, map[string]any{"reason": "invalid_credentials"})
		return
	}
	if u.Banned {
		c.reply(tLoginFailed, m.Seq, map[string]any{"reason": "account_banned"})
		return
	}
	c.hub.bans.RecordSuccess(c.ip)

	sessionID := auth.NewSessionID()
	access, refresh, refreshJTI, err := c.hub.auth.Tokens().IssueTokenPair(u, sessionID)
	if err != nil {
		c.reply(tLoginFailed, m.Seq, map[string]any{"reason": "internal_error"})
		return
	}
	replaced, err := c.hub.auth.NewSession(ctx, u.ID, sessionID, refreshJTI, c.ip, c.userAgent)
	if err != nil {
		c.reply(tLoginFailed, m.Seq, map[string]any{"reason": "internal_error"})
		return
	}

	c.mu.Lock()
	c.userID = u.ID
	c.username = u.Username
	c.role = u.Role
	c.sessionID = sessionID
	c.mu.Unlock()
	c.hub.register(c)

	// single-device rule: evict connections of superseded sessions
	for _, old := range replaced {
		c.hub.KickSession(old, "logged_in_another_device")
	}

	c.reply(tLoginOK, m.Seq, map[string]any{
		"access_token":  access,
		"refresh_token": refresh,
		"token_type":    "Bearer",
		"expires_in":    int(auth.AccessTokenTTL.Seconds()),
		"user":          map[string]any{"id": u.ID, "username": u.Username, "role": u.Role},
	})
}

func (c *Client) handleRefresh(ctx context.Context, m Message) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(m.Data, &req); err != nil || req.RefreshToken == "" {
		c.reply(tUnauthorized, m.Seq, map[string]any{"reason": "bad_request"})
		return
	}
	claims, err := c.hub.auth.Tokens().ParseRefreshToken(req.RefreshToken)
	if err != nil {
		c.reply(tUnauthorized, m.Seq, map[string]any{"reason": "invalid_refresh_token"})
		return
	}
	sess, err := c.hub.auth.GetSessionByRefreshJTI(ctx, claims.ID)
	if err != nil || sess == nil {
		c.reply(tUnauthorized, m.Seq, map[string]any{"reason": "session_revoked"})
		return
	}
	// rotation: old refresh token is blacklisted immediately
	if err := c.hub.auth.Tokens().Blacklist(ctx, claims.ID, claims.ExpiresAt.Time); err != nil {
		c.replyError(m.Seq, "internal_error", "blacklist write failed")
		return
	}
	u, err := c.hub.auth.GetUserByID(ctx, claims.UserID)
	if err != nil || u.Banned {
		c.reply(tUnauthorized, m.Seq, map[string]any{"reason": "account_unavailable"})
		return
	}
	access, refresh, newJTI, err := c.hub.auth.Tokens().IssueTokenPair(u, sess.SessionID)
	if err != nil {
		c.replyError(m.Seq, "internal_error", "token issuance failed")
		return
	}
	if err := c.hub.auth.UpdateSessionRefresh(ctx, sess.SessionID, newJTI); err != nil {
		c.replyError(m.Seq, "internal_error", "session update failed")
		return
	}
	c.reply(tRefreshOK, m.Seq, map[string]any{
		"access_token":  access,
		"refresh_token": refresh,
		"token_type":    "Bearer",
		"expires_in":    int(auth.AccessTokenTTL.Seconds()),
	})
}

func (c *Client) handleLogout(ctx context.Context, m Message) {
	uid := c.UserID()
	_, _ = c.hub.auth.RevokeUserSessions(ctx, uid)
	c.reply(tLogoutOK, m.Seq, map[string]any{})
}

// ---- room handlers ----

func (c *Client) currentRoom() *room.Room {
	return c.hub.rooms.RoomOf(c.UserID())
}

func (c *Client) handleCreateRoom(ctx context.Context, m Message) {
	if !c.hub.allowOp(c.ip) {
		c.replyError(m.Seq, "rate_limited", "join/create limited to 1 per second per IP")
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(m.Data, &req)
	r, mem, err := c.hub.rooms.Create(ctx, c, strings.TrimSpace(req.Name))
	if err != nil {
		code := "create_failed"
		switch {
		case errors.Is(err, room.ErrTooManyRooms):
			code = "room_limit_reached"
		case errors.Is(err, room.ErrAlreadyInRoom):
			code = "already_in_room"
		}
		c.replyError(m.Seq, code, err.Error())
		return
	}
	info := r.Info()
	c.reply(tRoomCreated, m.Seq, map[string]any{
		"code":       info.Code,
		"name":       info.Name,
		"owner_id":   info.OwnerID,
		"virtual_ip": mem.VirtualIP,
		"members":    info.Members,
	})
}

func (c *Client) handleJoinRoom(ctx context.Context, m Message) {
	if !c.hub.allowOp(c.ip) {
		c.replyError(m.Seq, "rate_limited", "join/create limited to 1 per second per IP")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(m.Data, &req); err != nil {
		c.reply(tJoinFailed, m.Seq, map[string]any{"reason": "bad_request"})
		return
	}
	r, mem, err := c.hub.rooms.Join(ctx, strings.ToUpper(strings.TrimSpace(req.Code)), c)
	if err != nil {
		reason := "join_failed"
		switch {
		case errors.Is(err, room.ErrNotFound):
			reason = "room_not_found"
		case errors.Is(err, room.ErrRoomFull):
			reason = "room_full"
		case errors.Is(err, room.ErrAlreadyInRoom):
			reason = "already_in_room"
		}
		c.reply(tJoinFailed, m.Seq, map[string]any{"reason": reason})
		return
	}
	info := r.Info()
	others := make([]room.MemberInfo, 0, len(info.Members))
	for _, mi := range info.Members {
		if mi.UserID != mem.UserID {
			others = append(others, mi)
		}
	}
	c.reply(tJoinSuccess, m.Seq, map[string]any{
		"code":       info.Code,
		"name":       info.Name,
		"owner_id":   info.OwnerID,
		"virtual_ip": mem.VirtualIP,
		"members":    others,
	})
	c.hub.rooms.Broadcast(r, mem.UserID, tPeerJoined, map[string]any{
		"user_id":    mem.UserID,
		"username":   mem.Username,
		"virtual_ip": mem.VirtualIP,
	})
}

func (c *Client) handleLeaveRoom(ctx context.Context, m Message) {
	r := c.currentRoom()
	if r == nil {
		c.reply(tLeft, m.Seq, map[string]any{"code": ""})
		return
	}
	r2, mem, err := c.hub.rooms.Remove(ctx, c.UserID())
	if err != nil {
		c.replyError(m.Seq, "not_in_room", err.Error())
		return
	}
	c.reply(tLeft, m.Seq, map[string]any{"code": r2.Code})
	if mem != nil {
		c.hub.rooms.Broadcast(r2, mem.UserID, tPeerLeft, map[string]any{
			"user_id":  mem.UserID,
			"username": mem.Username,
			"reason":   "left",
		})
	}
}

// requireRoomAdmin resolves the room, verifies the caller is its owner or a
// room admin, and locates the target member.
func (c *Client) requireRoomAdmin(ctx context.Context, m Message, targetUserID int64, action string) (*room.Room, *room.Member, bool) {
	r := c.currentRoom()
	if r == nil {
		c.replyError(m.Seq, "not_in_room", "you are not in a room")
		return nil, nil, false
	}
	self := r.Member(c.UserID())
	if self == nil || (!self.IsAdmin && r.OwnerID != c.UserID()) {
		c.replyError(m.Seq, "forbidden", fmt.Sprintf("%s requires room owner or admin", action))
		return nil, nil, false
	}
	target := r.Member(targetUserID)
	if target == nil {
		c.replyError(m.Seq, "not_member", "target user is not in your room")
		return nil, nil, false
	}
	if targetUserID == c.UserID() {
		c.replyError(m.Seq, "forbidden", fmt.Sprintf("cannot %s yourself", action))
		return nil, nil, false
	}
	return r, target, true
}

func (c *Client) handleRoomAdmin(ctx context.Context, m Message, action string) {
	var req struct {
		UserID int64 `json:"user_id"`
	}
	if err := json.Unmarshal(m.Data, &req); err != nil {
		c.replyError(m.Seq, "bad_request", "user_id required")
		return
	}
	r, target, ok := c.requireRoomAdmin(ctx, m, req.UserID, action)
	if !ok {
		return
	}
	if action == tBan && r.OwnerID == req.UserID {
		c.replyError(m.Seq, "forbidden", "cannot ban the room owner")
		return
	}

	// eject from room first so peers see a consistent member list
	if _, _, err := c.hub.rooms.Remove(ctx, req.UserID); err != nil {
		c.replyError(m.Seq, "remove_failed", err.Error())
		return
	}

	switch action {
	case tKick:
		target.Peer.Disconnect(tKicked, map[string]any{
			"by":     c.usernameSnap(),
			"room":   r.Code,
			"reason": "kicked_by_room_owner",
		})
		c.hub.rooms.Broadcast(r, target.UserID, tPeerLeft, map[string]any{
			"user_id": target.UserID, "username": target.Username, "reason": "kicked",
		})
	case tBan:
		if err := c.hub.auth.SetUserBanned(ctx, target.UserID, true); err != nil {
			c.replyError(m.Seq, "internal_error", err.Error())
			return
		}
		_, _ = c.hub.auth.RevokeUserSessions(ctx, target.UserID)
		target.Peer.Disconnect(tBanned, map[string]any{
			"by":     c.usernameSnap(),
			"room":   r.Code,
			"reason": "banned_by_room_owner",
		})
		c.hub.rooms.Broadcast(r, target.UserID, tPeerLeft, map[string]any{
			"user_id": target.UserID, "username": target.Username, "reason": "banned",
		})
	}
	c.reply(action, m.Seq, map[string]any{"user_id": req.UserID, "ok": true})
}

func (c *Client) handleUnban(ctx context.Context, m Message) {
	var req struct {
		UserID int64 `json:"user_id"`
	}
	if err := json.Unmarshal(m.Data, &req); err != nil {
		c.replyError(m.Seq, "bad_request", "user_id required")
		return
	}
	r := c.currentRoom()
	if r == nil {
		c.replyError(m.Seq, "not_in_room", "you are not in a room")
		return
	}
	self := r.Member(c.UserID())
	if self == nil || (!self.IsAdmin && r.OwnerID != c.UserID()) {
		c.replyError(m.Seq, "forbidden", "unban requires room owner or admin")
		return
	}
	if err := c.hub.auth.SetUserBanned(ctx, req.UserID, false); err != nil {
		c.replyError(m.Seq, "internal_error", err.Error())
		return
	}
	c.reply(tUnban, m.Seq, map[string]any{"user_id": req.UserID, "ok": true})
	c.hub.rooms.Broadcast(r, c.UserID(), tUnbanned, map[string]any{"user_id": req.UserID})
}

func (c *Client) handleSetAdmin(ctx context.Context, m Message) {
	var req struct {
		UserID int64 `json:"user_id"`
	}
	if err := json.Unmarshal(m.Data, &req); err != nil {
		c.replyError(m.Seq, "bad_request", "user_id required")
		return
	}
	r := c.currentRoom()
	if r == nil {
		c.replyError(m.Seq, "not_in_room", "you are not in a room")
		return
	}
	if r.OwnerID != c.UserID() {
		c.replyError(m.Seq, "forbidden", "only the room owner can change admins")
		return
	}
	admin := m.Type == tSetAdmin
	if err := c.hub.rooms.SetAdmin(ctx, r, req.UserID, admin); err != nil {
		c.replyError(m.Seq, "not_member", err.Error())
		return
	}
	c.reply(m.Type, m.Seq, map[string]any{"user_id": req.UserID, "is_admin": admin, "ok": true})
	c.hub.rooms.Broadcast(r, c.UserID(), m.Type, map[string]any{
		"user_id": req.UserID, "is_admin": admin,
	})
}

func (c *Client) handleTransferOwner(ctx context.Context, m Message) {
	var req struct {
		UserID int64 `json:"user_id"`
	}
	if err := json.Unmarshal(m.Data, &req); err != nil {
		c.replyError(m.Seq, "bad_request", "user_id required")
		return
	}
	r := c.currentRoom()
	if r == nil {
		c.replyError(m.Seq, "not_in_room", "you are not in a room")
		return
	}
	if r.OwnerID != c.UserID() {
		c.replyError(m.Seq, "forbidden", "only the room owner can transfer ownership")
		return
	}
	if err := c.hub.rooms.TransferOwner(ctx, r, req.UserID); err != nil {
		c.replyError(m.Seq, "not_member", err.Error())
		return
	}
	target := r.Member(req.UserID)
	payload := map[string]any{"user_id": req.UserID}
	if target != nil {
		payload["username"] = target.Username
	}
	c.hub.rooms.Broadcast(r, 0, tTransferOwner, payload)
}

// ---- relay handlers ----

func (c *Client) handleChat(ctx context.Context, m Message) {
	var req struct {
		To   int64  `json:"to"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(m.Data, &req); err != nil || req.To == 0 || req.Text == "" {
		c.replyError(m.Seq, "bad_request", "to and text required")
		return
	}
	r := c.currentRoom()
	if r == nil {
		c.replyError(m.Seq, "not_in_room", "chat requires an active room")
		return
	}
	target := r.Member(req.To)
	if target == nil {
		c.replyError(m.Seq, "peer_not_found", "target user is not in your room")
		return
	}
	self := r.Member(c.UserID())
	fromIP := ""
	if self != nil {
		fromIP = self.VirtualIP
	}
	target.Peer.Enqueue(tChat, map[string]any{
		"from":            c.UserID(),
		"from_username":   c.usernameSnap(),
		"from_virtual_ip": fromIP,
		"text":            req.Text,
	})
}

func (c *Client) handleBroadcast(ctx context.Context, m Message) {
	r := c.currentRoom()
	if r == nil {
		c.replyError(m.Seq, "not_in_room", "broadcast requires an active room")
		return
	}
	self := r.Member(c.UserID())
	if self == nil {
		c.replyError(m.Seq, "not_member", "membership lost")
		return
	}
	// relay the client's broadcast payload verbatim to the other members
	c.hub.rooms.Broadcast(r, self.UserID, tBroadcast, map[string]any{
		"from":       self.UserID,
		"username":   self.Username,
		"virtual_ip": self.VirtualIP,
		"data":       json.RawMessage(m.Data),
	})
}

func (c *Client) handleDiagnose(ctx context.Context, m Message) {
	var req struct {
		ClientTS int64 `json:"client_ts"`
	}
	_ = json.Unmarshal(m.Data, &req)

	stats := netprobe.Collect(c.hub.started, c.hub.Online())
	out := map[string]any{
		"client_ts": req.ClientTS,
		"server":    stats,
		"session": map[string]any{
			"user_id":      c.UserID(),
			"username":     c.usernameSnap(),
			"ip":           c.ip,
			"connected_at": c.connectedAt,
		},
	}
	if r := c.currentRoom(); r != nil {
		info := r.Info()
		roomOut := map[string]any{
			"code":     info.Code,
			"name":     info.Name,
			"owner_id": info.OwnerID,
			"members":  info.Members,
		}
		if me := r.Member(c.UserID()); me != nil {
			roomOut["your_virtual_ip"] = me.VirtualIP
		}
		out["room"] = roomOut
	}
	c.reply(tDiagnoseRes, m.Seq, out)
}

func (c *Client) usernameSnap() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.username
}
