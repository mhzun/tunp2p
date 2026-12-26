package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"tunp2p/server/internal/auth"
	"tunp2p/server/internal/db"
	"tunp2p/server/internal/room"
	"tunp2p/server/internal/signal"
)

// HubController is the slice of signal.Hub the admin API needs.
type HubController interface {
	Online() int
	SnapshotClients() []signal.ClientInfo
	KickUser(userID int64, msgType string, data any)
}

// Server exposes /api/v1/admin/* over plain HTTP (TLS is terminated by the
// fronting proxy).
type Server struct {
	d       *db.DB
	auth    *auth.Manager
	rooms   *room.Manager
	hub     HubController
	started time.Time
}

func NewServer(d *db.DB, am *auth.Manager, rooms *room.Manager, hub HubController) *Server {
	return &Server{d: d, auth: am, rooms: rooms, hub: hub, started: time.Now().UTC()}
}

// Handler builds the admin route table (Go 1.22 methodful patterns).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/admin/login", s.handleLogin)
	mux.Handle("POST /api/v1/admin/logout", s.requireAuth(s.handleLogout))

	mux.Handle("GET /api/v1/admin/users", s.requireAuth(s.handleListUsers))
	mux.Handle("POST /api/v1/admin/users", s.requireAuth(s.handleCreateUser))
	mux.Handle("PUT /api/v1/admin/users/{id}", s.requireAuth(s.handleUpdateUser))
	mux.Handle("DELETE /api/v1/admin/users/{id}", s.requireAuth(s.handleDeleteUser))
	mux.Handle("POST /api/v1/admin/users/{id}/ban", s.requireAuth(s.handleBanUser))
	mux.Handle("POST /api/v1/admin/users/{id}/unban", s.requireAuth(s.handleUnbanUser))
	mux.Handle("POST /api/v1/admin/users/{id}/reset-password", s.requireAuth(s.handleResetPassword))

	mux.Handle("GET /api/v1/admin/rooms", s.requireAuth(s.handleListRooms))
	mux.Handle("DELETE /api/v1/admin/rooms/{code}", s.requireAuth(s.handleDeleteRoom))
	mux.Handle("POST /api/v1/admin/rooms/{code}/kick", s.requireAuth(s.handleKickMember))

	mux.Handle("GET /api/v1/admin/stats", s.requireAuth(s.handleStats))
	mux.Handle("GET /api/v1/admin/stats/online", s.requireAuth(s.handleStatsOnline))
	mux.Handle("GET /api/v1/admin/config", s.requireAuth(s.handleGetConfig))
	mux.Handle("PUT /api/v1/admin/config", s.requireAuth(s.handlePutConfig))
	mux.Handle("GET /api/v1/admin/audit", s.requireAuth(s.handleAudit))
	return mux
}

// ---- plumbing ----

type authedHandler func(w http.ResponseWriter, r *http.Request, ac *auth.Claims)

func (s *Server) requireAuth(h authedHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if token == "" {
			writeErr(w, http.StatusUnauthorized, "missing_token", "Authorization: Bearer <token> required")
			return
		}
		claims, err := s.auth.Tokens().ParseAccessToken(token)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "invalid_token", err.Error())
			return
		}
		if claims.Role != "owner" && claims.Role != "admin" {
			writeErr(w, http.StatusForbidden, "not_admin", "owner or admin role required")
			return
		}
		h(w, r, claims)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeOK(w http.ResponseWriter, data any) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func writeErr(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": map[string]string{"code": code, "message": message}})
}

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	lr := io.LimitReader(r.Body, 1<<20)
	if err := json.NewDecoder(lr).Decode(dst); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return false
	}
	return true
}

func pathInt(r *http.Request, name string) (int64, error) {
	return strconv.ParseInt(r.PathValue(name), 10, 64)
}

func queryInt(r *http.Request, name string, def, max int) int {
	v, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil || v <= 0 {
		return def
	}
	if v > max {
		return max
	}
	return v
}

// audit records every admin write operation.
func (s *Server) audit(ctx context.Context, actor *auth.Claims, action, target, detail string, r *http.Request) {
	ip := signal.ClientIP(r)
	now := time.Now().UTC()
	_, err := s.d.ExecContext(ctx,
		`INSERT INTO audit_log (actor_id, actor_name, action, target, detail, ip, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		actor.UserID, actor.Username, action, target, detail, ip, now)
	if err != nil {
		slog.Error("audit write failed", "action", action, "error", err)
	}
}

// ---- auth ----

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	u, err := s.auth.GetUserByUsername(r.Context(), req.Username)
	if errors.Is(err, auth.ErrUserNotFound) || (err == nil && !auth.VerifyPassword(u.PasswordHash, req.Password)) {
		writeErr(w, http.StatusUnauthorized, "invalid_credentials", "wrong username or password")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if u.Banned {
		writeErr(w, http.StatusForbidden, "account_banned", "account is banned")
		return
	}
	if u.Role != "owner" && u.Role != "admin" {
		writeErr(w, http.StatusForbidden, "not_admin", "account lacks admin role")
		return
	}
	// Admin API tokens live outside user_sessions so console use never evicts
	// the user's websocket session (and vice versa).
	adminSession := "admin-" + auth.NewSessionID()
	access, refresh, _, err := s.auth.Tokens().IssueTokenPair(u, adminSession)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	s.audit(r.Context(), &auth.Claims{UserID: u.ID, Username: u.Username}, "admin.login", u.Username, "", r)
	writeOK(w, map[string]any{
		"access_token":  access,
		"refresh_token": refresh,
		"token_type":    "Bearer",
		"expires_in":    int(auth.AccessTokenTTL.Seconds()),
		"user":          map[string]any{"id": u.ID, "username": u.Username, "role": u.Role},
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, ac *auth.Claims) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req)
	}
	if req.RefreshToken != "" {
		if claims, err := s.auth.Tokens().ParseRefreshToken(req.RefreshToken); err == nil && claims.SessionID == ac.SessionID {
			_ = s.auth.Tokens().Blacklist(r.Context(), claims.ID, claims.ExpiresAt.Time)
		}
	}
	s.audit(r.Context(), ac, "admin.logout", ac.Username, "", r)
	writeOK(w, map[string]any{})
}

// ---- users ----

type userView struct {
	ID        int64     `json:"id"`
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	Banned    bool      `json:"banned"`
	CreatedAt time.Time `json:"created_at"`
}

func toUserView(u auth.User) userView {
	return userView{ID: u.ID, Username: u.Username, Role: u.Role, Banned: u.Banned, CreatedAt: u.CreatedAt}
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request, ac *auth.Claims) {
	limit := queryInt(r, "limit", 50, 500)
	offset := queryInt(r, "offset", 0, 1_000_000)
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	users, total, err := s.auth.ListUsers(r.Context(), q, limit, offset)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	views := make([]userView, 0, len(users))
	for _, u := range users {
		views = append(views, toUserView(u))
	}
	writeOK(w, map[string]any{"users": views, "total": total, "limit": limit, "offset": offset})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request, ac *auth.Claims) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || len(req.Password) < 8 {
		writeErr(w, http.StatusBadRequest, "bad_request", "username required and password must be >= 8 chars")
		return
	}
	if req.Role == "" {
		req.Role = "user"
	}
	if req.Role != "owner" && req.Role != "admin" && req.Role != "user" {
		writeErr(w, http.StatusBadRequest, "bad_role", "role must be owner|admin|user")
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	id, err := s.auth.CreateUser(r.Context(), req.Username, hash, req.Role)
	if errors.Is(err, auth.ErrUserExists) {
		writeErr(w, http.StatusConflict, "user_exists", "username already taken")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	s.audit(r.Context(), ac, "user.create", req.Username, fmt.Sprintf("role=%s id=%d", req.Role, id), r)
	writeOK(w, map[string]any{"id": id})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request, ac *auth.Claims) {
	id, err := pathInt(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "id must be numeric")
		return
	}
	var req struct {
		Role string `json:"role"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Role != "owner" && req.Role != "admin" && req.Role != "user" {
		writeErr(w, http.StatusBadRequest, "bad_role", "role must be owner|admin|user")
		return
	}
	u, err := s.auth.GetUserByID(r.Context(), id)
	if errors.Is(err, auth.ErrUserNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if u.ID == ac.UserID && req.Role != "owner" {
		writeErr(w, http.StatusBadRequest, "self_demote", "cannot demote your own account")
		return
	}
	if err := s.auth.SetUserRole(r.Context(), id, req.Role); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	s.audit(r.Context(), ac, "user.update", u.Username, fmt.Sprintf("role %s -> %s", u.Role, req.Role), r)
	writeOK(w, map[string]any{"id": id, "role": req.Role})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request, ac *auth.Claims) {
	id, err := pathInt(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "id must be numeric")
		return
	}
	u, err := s.auth.GetUserByID(r.Context(), id)
	if errors.Is(err, auth.ErrUserNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if u.ID == ac.UserID {
		writeErr(w, http.StatusBadRequest, "self_delete", "cannot delete your own account")
		return
	}
	s.kickAndRevoke(r.Context(), u, "account_deleted")
	if err := s.auth.DeleteUser(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	s.audit(r.Context(), ac, "user.delete", u.Username, fmt.Sprintf("id=%d", id), r)
	writeOK(w, map[string]any{"deleted": id})
}

func (s *Server) kickAndRevoke(ctx context.Context, u *auth.User, reason string) {
	_, _ = s.auth.RevokeUserSessions(ctx, u.ID)
	s.hub.KickUser(u.ID, "error", map[string]any{"code": reason, "message": "administrative action"})
}

func (s *Server) handleBanUser(w http.ResponseWriter, r *http.Request, ac *auth.Claims) {
	id, err := pathInt(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "id must be numeric")
		return
	}
	if id == ac.UserID {
		writeErr(w, http.StatusBadRequest, "self_ban", "cannot ban your own account")
		return
	}
	u, err := s.auth.GetUserByID(r.Context(), id)
	if errors.Is(err, auth.ErrUserNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if err := s.auth.SetUserBanned(r.Context(), id, true); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	s.kickAndRevoke(r.Context(), u, "account_banned")
	if r2 := s.rooms.RoomOf(id); r2 != nil {
		_, _, _ = s.rooms.Remove(r.Context(), id)
		s.rooms.Broadcast(r2, id, "peer_left", map[string]any{"user_id": id, "username": u.Username, "reason": "banned"})
	}
	s.audit(r.Context(), ac, "user.ban", u.Username, fmt.Sprintf("id=%d", id), r)
	writeOK(w, map[string]any{"id": id, "banned": true})
}

func (s *Server) handleUnbanUser(w http.ResponseWriter, r *http.Request, ac *auth.Claims) {
	id, err := pathInt(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "id must be numeric")
		return
	}
	u, err := s.auth.GetUserByID(r.Context(), id)
	if errors.Is(err, auth.ErrUserNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if err := s.auth.SetUserBanned(r.Context(), id, false); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	s.audit(r.Context(), ac, "user.unban", u.Username, fmt.Sprintf("id=%d", id), r)
	writeOK(w, map[string]any{"id": id, "banned": false})
}

func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request, ac *auth.Claims) {
	id, err := pathInt(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "id must be numeric")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if len(req.Password) < 8 {
		writeErr(w, http.StatusBadRequest, "bad_request", "password must be >= 8 chars")
		return
	}
	u, err := s.auth.GetUserByID(r.Context(), id)
	if errors.Is(err, auth.ErrUserNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	if err := s.auth.SetUserPassword(r.Context(), id, hash); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	s.kickAndRevoke(r.Context(), u, "password_reset")
	s.audit(r.Context(), ac, "user.reset_password", u.Username, fmt.Sprintf("id=%d", id), r)
	writeOK(w, map[string]any{"id": id, "revoked_sessions": true})
}

// ---- rooms ----

func (s *Server) handleListRooms(w http.ResponseWriter, r *http.Request, ac *auth.Claims) {
	writeOK(w, map[string]any{"rooms": s.rooms.List(), "count": s.rooms.Count(), "max_rooms": s.rooms.MaxRooms()})
}

func (s *Server) handleDeleteRoom(w http.ResponseWriter, r *http.Request, ac *auth.Claims) {
	code := strings.ToUpper(r.PathValue("code"))
	if err := s.rooms.Drop(code, "error", map[string]any{"code": "room_deleted", "message": "room deleted by admin"}); errors.Is(err, room.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "room not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	s.audit(r.Context(), ac, "room.delete", code, "", r)
	writeOK(w, map[string]any{"deleted": code})
}

func (s *Server) handleKickMember(w http.ResponseWriter, r *http.Request, ac *auth.Claims) {
	code := strings.ToUpper(r.PathValue("code"))
	var req struct {
		UserID int64 `json:"user_id"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	r2 := s.rooms.Get(code)
	if r2 == nil {
		writeErr(w, http.StatusNotFound, "not_found", "room not found")
		return
	}
	mem := r2.Member(req.UserID)
	if mem == nil {
		writeErr(w, http.StatusNotFound, "not_member", "user is not in this room")
		return
	}
	if _, _, err := s.rooms.Remove(r.Context(), req.UserID); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	mem.Peer.Disconnect("kicked", map[string]any{"reason": "kicked_by_admin", "room": code})
	s.rooms.Broadcast(r2, req.UserID, "peer_left", map[string]any{"user_id": req.UserID, "username": mem.Username, "reason": "kicked"})
	s.audit(r.Context(), ac, "room.kick", fmt.Sprintf("%s:%d", code, req.UserID), "", r)
	writeOK(w, map[string]any{"room": code, "kicked": req.UserID})
}

// ---- stats / config / audit ----

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request, ac *auth.Claims) {
	ctx := r.Context()
	users, err := s.auth.CountUsers(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	sessions, err := s.auth.CountSessions(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	var bannedUsers int64
	_ = s.d.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE banned = 1`).Scan(&bannedUsers)
	var activeBans int64
	_ = s.d.QueryRowContext(ctx, `SELECT COUNT(*) FROM ip_ban WHERE banned_until >= ?`, time.Now().UTC()).Scan(&activeBans)
	writeOK(w, map[string]any{
		"users":          users,
		"banned_users":   bannedUsers,
		"sessions":       sessions,
		"online":         s.hub.Online(),
		"rooms":          s.rooms.Count(),
		"max_rooms":      s.rooms.MaxRooms(),
		"active_ip_bans": activeBans,
		"uptime_seconds": int64(time.Now().UTC().Sub(s.started).Seconds()),
	})
}

func (s *Server) handleStatsOnline(w http.ResponseWriter, r *http.Request, ac *auth.Claims) {
	clients := s.hub.SnapshotClients()
	writeOK(w, map[string]any{"online": len(clients), "clients": clients})
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request, ac *auth.Claims) {
	cfg, err := s.currentConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	writeOK(w, cfg)
}

func (s *Server) currentConfig(ctx context.Context) (map[string]any, error) {
	return map[string]any{"max_rooms": s.rooms.MaxRooms()}, nil
}

func (s *Server) handlePutConfig(w http.ResponseWriter, r *http.Request, ac *auth.Claims) {
	var req struct {
		MaxRooms *int64 `json:"max_rooms"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if req.MaxRooms == nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "max_rooms required")
		return
	}
	if *req.MaxRooms < 1 || *req.MaxRooms > 100000 {
		writeErr(w, http.StatusBadRequest, "bad_range", "max_rooms must be within 1..100000")
		return
	}
	s.rooms.SetMaxRooms(*req.MaxRooms)
	if err := s.d.SetConfig(r.Context(), "max_rooms", strconv.FormatInt(*req.MaxRooms, 10)); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	s.audit(r.Context(), ac, "config.update", "max_rooms", fmt.Sprintf("%d", *req.MaxRooms), r)
	writeOK(w, map[string]any{"max_rooms": *req.MaxRooms})
}

type auditRow struct {
	ID        int64     `json:"id"`
	ActorID   int64     `json:"actor_id"`
	ActorName string    `json:"actor_name"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Detail    string    `json:"detail"`
	IP        string    `json:"ip"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, ac *auth.Claims) {
	limit := queryInt(r, "limit", 50, 500)
	offset := queryInt(r, "offset", 0, 1_000_000)
	action := strings.TrimSpace(r.URL.Query().Get("action"))

	var total int64
	var err error
	if action != "" {
		err = s.d.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM audit_log WHERE action = ?`, action).Scan(&total)
	} else {
		err = s.d.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM audit_log`).Scan(&total)
	}
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}

	query := `SELECT id, actor_id, actor_name, action, target, detail, ip, created_at FROM audit_log`
	args := []any{}
	if action != "" {
		query += ` WHERE action = ?`
		args = append(args, action)
	}
	query += ` ORDER BY id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)

	rows, err := s.d.QueryContext(r.Context(), query, args...)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	out := make([]auditRow, 0, limit)
	for rows.Next() {
		var a auditRow
		if err := rows.Scan(&a.ID, &a.ActorID, &a.ActorName, &a.Action, &a.Target, &a.Detail, &a.IP, &a.CreatedAt); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	writeOK(w, map[string]any{"entries": out, "total": total, "limit": limit, "offset": offset})
}
