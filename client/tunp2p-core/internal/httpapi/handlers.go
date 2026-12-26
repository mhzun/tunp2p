package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// eventPath is the WebSocket endpoint. It is also the one path where a token is
// read from the query string, because a browser cannot set a header on a
// WebSocket handshake.
const eventPath = "/ws/events"

// maxChatRunes is the longest single message the core will forward. The data
// plane fragments at a much lower bound, so this is a sanity check on the
// caller rather than a protocol limit.
const maxChatRunes = 2000

// The log tail bounds keep one misbehaving caller from asking the core to read
// a whole multi-gigabyte log file into memory.
const (
	defaultLogTail = 300
	maxLogTail     = 5000
)

// shutdownGrace is how long the engine gets to take the machine state apart
// after a POST /api/shutdown. The shell is willing to wait six seconds before
// it kills us, so the deadline is inside that rather than competing with it.
const shutdownGrace = 5 * time.Second

// routes registers every path in docs/core-api.md. The mux is plain
// http.ServeMux with explicit method checks because the surface is small and a
// 405 with a Chinese phrase is a better answer than a silent method mismatch.
func (s *Server) routes(mux *http.ServeMux) {
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/api/status", s.require(http.MethodGet, s.handleStatus))
	mux.HandleFunc("/api/info", s.require(http.MethodGet, s.handleInfo))

	mux.HandleFunc("/api/auth/login", s.require(http.MethodPost, s.handleLogin))
	mux.HandleFunc("/api/auth/logout", s.require(http.MethodPost, s.handleLogout))
	mux.HandleFunc("/api/auth/refresh", s.require(http.MethodPost, s.handleRefresh))

	mux.HandleFunc("/api/shutdown", s.require(http.MethodPost, s.handleShutdown))

	mux.HandleFunc("/api/room/create", s.require(http.MethodPost, s.handleRoomCreate))
	mux.HandleFunc("/api/room/join", s.require(http.MethodPost, s.handleRoomJoin))
	mux.HandleFunc("/api/room/leave", s.require(http.MethodPost, s.handleRoomLeave))
	mux.HandleFunc("/api/room/rotate-psk", s.require(http.MethodPost, s.handleRotatePSK))

	mux.HandleFunc("/api/members", s.require(http.MethodGet, s.handleMembers))
	mux.HandleFunc("/api/members/", s.handleMemberAction)

	mux.HandleFunc("/api/chat", s.require(http.MethodPost, s.handleSendChat))
	mux.HandleFunc("/api/chat/history", s.require(http.MethodGet, s.handleChatHistory))

	mux.HandleFunc("/api/shares", s.handleShares)
	mux.HandleFunc("/api/shares/", s.handleShareAction)
	mux.HandleFunc("/api/mounts", s.handleMounts)
	mux.HandleFunc("/api/mounts/", s.handleMountAction)

	mux.HandleFunc("/api/games/custom", s.handleGames)
	mux.HandleFunc("/api/games/custom/", s.handleGameAction)

	mux.HandleFunc("/api/settings", s.handleSettings)

	mux.HandleFunc("/api/diagnose", s.require(http.MethodPost, s.handleDiagnose))
	mux.HandleFunc("/api/diagnose/fix", s.require(http.MethodPost, s.handleDiagnoseFix))
	mux.HandleFunc("/api/traffic", s.require(http.MethodGet, s.handleTraffic))
	mux.HandleFunc("/api/logs", s.require(http.MethodGet, s.handleLogs))
	mux.HandleFunc("/api/logs/export", s.require(http.MethodGet, s.handleLogExport))

	mux.HandleFunc(eventPath, s.handleEvents)

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "接口不存在")
	})
}

// require wraps a handler with a method check. A wrong method on a known path
// is almost always the shell out of step with the core, so the message says
// which method it wanted.
func (s *Server) require(method string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			writeError(w, http.StatusMethodNotAllowed, "该接口只支持 "+method+" 请求")
			return
		}
		h(w, r)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "该接口只支持 GET 请求")
		return
	}
	// Unauthenticated by design, and deliberately carrying nothing about the
	// room: the shell polls it before the user has logged in.
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"version": s.cfg.Director.Version(),
		"pid":     strconv.Itoa(s.pid),
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	status, err := s.cfg.Director.Status()
	if err != nil {
		s.respondErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	info, err := s.cfg.Director.Info()
	if err != nil {
		s.respondErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req LoginReq
	if !s.decodeJSON(w, r, &req) {
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "用户名或密码不能为空")
		return
	}
	if len(req.Password) > 256 {
		// Not a password-length policy: the signalling frame carrying it has a
		// size cap, and a body past that would fail deeper down with a less
		// useful message.
		writeError(w, http.StatusBadRequest, "密码长度超出限制")
		return
	}
	status, err := s.cfg.Director.Login(r.Context(), req)
	if err != nil {
		s.respondErr(w, r, err)
		return
	}
	// The shell reads nickname and member_id off the top level of this
	// response, then keeps the status object for the connection page.
	writeJSON(w, http.StatusOK, map[string]any{
		"nickname":  status.Nickname,
		"member_id": status.MemberID,
		"status":    status,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if err := s.cfg.Director.Logout(r.Context()); err != nil {
		s.respondErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleShutdown is the only way the core stops on a normal quit.
//
// On Windows the shell's terminate is TerminateProcess, which would leave the
// wintun adapter configured, our block in the hosts file and the mapped drives
// pointing at machines that have gone away. So the shell asks here first and
// only reaches for terminate if we are still alive afterwards.
//
// The reply is flushed before the teardown and the work runs on its own
// context: the request context dies with this handler, and a caller that never
// hears back cannot tell a clean stop from a crash.
func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		if err := s.cfg.Director.Shutdown(ctx); err != nil {
			s.log.Warn("engine shutdown reported an error", "err", err)
		}
		_ = s.Shutdown(ctx)
	}()
}

// handleRefresh reissues whatever the engine considers a session, which for a
// room member means re-reading the roster. The shell calls it after the machine
// wakes from sleep, when a token is still valid but the room is probably not.
func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	status, err := s.cfg.Director.Status()
	if err != nil {
		s.respondErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": status})
}

func (s *Server) handleRoomCreate(w http.ResponseWriter, r *http.Request) {
	var req CreateRoomReq
	if !s.decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "房间名不能为空")
		return
	}
	if req.Subnet != "" {
		if _, err := parseSubnet(req.Subnet); err != nil {
			writeError(w, http.StatusBadRequest, "网段格式不合法")
			return
		}
	}
	if len([]rune(req.Name)) > 48 {
		writeError(w, http.StatusBadRequest, "房间名太长")
		return
	}
	status, err := s.cfg.Director.CreateRoom(r.Context(), req)
	if err != nil {
		s.respondErr(w, r, err)
		return
	}
	// The shell expects the status object with state already "punching"; the
	// engine decides when that becomes "connected" and broadcasts it.
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleRoomJoin(w http.ResponseWriter, r *http.Request) {
	var req JoinRoomReq
	if !s.decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Code) == "" {
		writeError(w, http.StatusBadRequest, "邀请码不能为空")
		return
	}
	status, err := s.cfg.Director.JoinRoom(r.Context(), req)
	if err != nil {
		s.respondErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleRoomLeave(w http.ResponseWriter, r *http.Request) {
	if err := s.cfg.Director.LeaveRoom(r.Context()); err != nil {
		s.respondErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleRotatePSK(w http.ResponseWriter, r *http.Request) {
	psk, err := s.cfg.Director.RotatePSK(r.Context())
	if err != nil {
		s.respondErr(w, r, err)
		return
	}
	// The new password is returned so the owner can copy it. It is also the one
	// value in this API that must never appear in a log line.
	writeJSON(w, http.StatusOK, map[string]string{"psk": psk})
}

func (s *Server) handleMembers(w http.ResponseWriter, r *http.Request) {
	members, err := s.cfg.Director.Members()
	if err != nil {
		s.respondErr(w, r, err)
		return
	}
	if members == nil {
		members = []MemberView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": members})
}

// handleMemberAction dispatches /api/members/{id}/{kick|block|role}.
//
// The id arrives URL-encoded from the frontend and r.URL.Path is already
// decoded; ServeMux also cleans the path, so an id of "" or an extra segment
// cannot be routed and lands in the 404 below instead of the engine.
func (s *Server) handleMemberAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "该接口只支持 POST 请求")
		return
	}
	parts := splitPath(r.URL.Path)
	if len(parts) != 4 || parts[0] != "api" || parts[1] != "members" {
		writeError(w, http.StatusNotFound, "接口不存在")
		return
	}
	id := parts[2]
	action := parts[3]
	var err error
	switch action {
	case "kick":
		var req ReasonReq
		if !s.decodeJSON(w, r, &req) {
			return
		}
		err = s.cfg.Director.Kick(r.Context(), id, req.Reason)
	case "block":
		var req BanReq
		if !s.decodeJSON(w, r, &req) {
			return
		}
		err = s.cfg.Director.Ban(r.Context(), id, req.Permanent)
	case "role":
		var req SetRoleReq
		if !s.decodeJSON(w, r, &req) {
			return
		}
		if req.Role != "admin" && req.Role != "member" {
			writeError(w, http.StatusBadRequest, "角色只能是 admin 或 member")
			return
		}
		err = s.cfg.Director.SetRole(r.Context(), id, req.Role)
	default:
		writeError(w, http.StatusNotFound, "接口不存在")
		return
	}
	if err != nil {
		s.respondErr(w, r, err)
		return
	}
	// Every member write broadcasts its own members and chat event, so the
	// response body carries nothing the shell has to wait for.
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleChatHistory(w http.ResponseWriter, r *http.Request) {
	limit := queryInt(r, "limit", 120, 1, 1000)
	messages, err := s.cfg.Director.ChatHistory(limit)
	if err != nil {
		s.respondErr(w, r, err)
		return
	}
	if messages == nil {
		messages = []ChatMessage{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": messages})
}

func (s *Server) handleSendChat(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if !s.decodeJSON(w, r, &req) {
		return
	}
	// Text is untrusted and forwarded verbatim: the frontend escapes on render,
	// and rewriting it here would make the sender's own bubble disagree with
	// what everybody else received.
	req.Text = strings.TrimRight(req.Text, "\n\r")
	if strings.TrimSpace(req.Text) == "" {
		writeError(w, http.StatusBadRequest, "消息不能为空")
		return
	}
	if len([]rune(req.Text)) > maxChatRunes {
		writeError(w, http.StatusBadRequest, "消息太长")
		return
	}
	message, err := s.cfg.Director.SendChat(req.Text)
	if err != nil {
		s.respondErr(w, r, err)
		return
	}
	// The caller dedupes on this id, so it has to be the same one the
	// broadcasted copy carries.
	writeJSON(w, http.StatusOK, message)
}

func (s *Server) handleShares(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		shares, err := s.cfg.Director.Shares()
		if err != nil {
			s.respondErr(w, r, err)
			return
		}
		if shares == nil {
			shares = []ShareView{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"shares": shares})
	case http.MethodPost:
		var req CreateShareReq
		if !s.decodeJSON(w, r, &req) {
			return
		}
		if strings.TrimSpace(req.Path) == "" {
			writeError(w, http.StatusBadRequest, "共享目录不能为空")
			return
		}
		share, err := s.cfg.Director.CreateShare(r.Context(), req)
		if err != nil {
			s.respondErr(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, share)
	default:
		writeError(w, http.StatusMethodNotAllowed, "该接口只支持 GET 或 POST 请求")
	}
}

func (s *Server) handleShareAction(w http.ResponseWriter, r *http.Request) {
	id := pathSegment(r.URL.Path, 2)
	if id == "" {
		writeError(w, http.StatusBadRequest, "缺少共享 ID")
		return
	}
	switch r.Method {
	case http.MethodPut:
		var req UpdateShareReq
		if !s.decodeJSON(w, r, &req) {
			return
		}
		share, err := s.cfg.Director.UpdateShare(r.Context(), id, req)
		if err != nil {
			s.respondErr(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, share)
	case http.MethodDelete:
		if err := s.cfg.Director.DeleteShare(r.Context(), id); err != nil {
			s.respondErr(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	default:
		writeError(w, http.StatusMethodNotAllowed, "该接口只支持 PUT 或 DELETE 请求")
	}
}

func (s *Server) handleMounts(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		mounts, err := s.cfg.Director.Mounts()
		if err != nil {
			s.respondErr(w, r, err)
			return
		}
		if mounts == nil {
			mounts = []MountView{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"mounts": mounts})
	case http.MethodPost:
		var req MountReq
		if !s.decodeJSON(w, r, &req) {
			return
		}
		if strings.TrimSpace(req.ShareID) == "" {
			writeError(w, http.StatusBadRequest, "缺少共享 ID")
			return
		}
		if req.Drive != "" && !validDrive(req.Drive) {
			writeError(w, http.StatusBadRequest, "盘符格式不正确")
			return
		}
		mount, err := s.cfg.Director.Mount(r.Context(), req)
		if err != nil {
			s.respondErr(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, mount)
	default:
		writeError(w, http.StatusMethodNotAllowed, "该接口只支持 GET 或 POST 请求")
	}
}

func (s *Server) handleMountAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "该接口只支持 DELETE 请求")
		return
	}
	shareID := pathSegment(r.URL.Path, 2)
	if shareID == "" {
		writeError(w, http.StatusBadRequest, "缺少共享 ID")
		return
	}
	if err := s.cfg.Director.Unmount(r.Context(), shareID); err != nil {
		s.respondErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleGames(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		games, err := s.cfg.Director.Games()
		if err != nil {
			s.respondErr(w, r, err)
			return
		}
		if games == nil {
			games = []GameView{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"games": games})
	case http.MethodPost:
		var game GameView
		if !s.decodeJSON(w, r, &game) {
			return
		}
		if strings.TrimSpace(game.Name) == "" || strings.TrimSpace(game.Process) == "" {
			writeError(w, http.StatusBadRequest, "游戏名称和进程名不能为空")
			return
		}
		// The port list is handed to netsh and the Windows firewall, so it is
		// screened here rather than deep in a PowerShell string.
		if game.Ports != "" && !validPortList(game.Ports) {
			writeError(w, http.StatusBadRequest, "端口格式不正确")
			return
		}
		switch strings.ToUpper(strings.TrimSpace(game.Proto)) {
		case "", "TCP", "UDP", "BOTH":
		default:
			writeError(w, http.StatusBadRequest, "协议只能是 TCP 或 UDP")
			return
		}
		created, err := s.cfg.Director.AddGame(r.Context(), game)
		if err != nil {
			s.respondErr(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, created)
	default:
		writeError(w, http.StatusMethodNotAllowed, "该接口只支持 GET 或 POST 请求")
	}
}

func (s *Server) handleGameAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "该接口只支持 DELETE 请求")
		return
	}
	id := pathSegment(r.URL.Path, 3)
	if id == "" {
		writeError(w, http.StatusBadRequest, "缺少游戏 ID")
		return
	}
	if err := s.cfg.Director.DeleteGame(r.Context(), id); err != nil {
		s.respondErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleSettings serves the three documented shapes: GET for the whole
// document, PUT for exactly one changed key, POST for a game profile patch.
func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		settings, err := s.cfg.Director.Settings()
		if err != nil {
			s.respondErr(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, settings)
	case http.MethodPut:
		var patch map[string]json.RawMessage
		if !s.decodeJSON(w, r, &patch) {
			return
		}
		if len(patch) != 1 {
			// The frontend submits one key at a time. Accepting several would
			// mean the engine had to define an order for them, and a partial
			// failure half-way through a batch is the kind of state this API
			// cannot recover from.
			writeError(w, http.StatusBadRequest, "每次只能修改一个设置项")
			return
		}
		var (
			key   string
			value json.RawMessage
		)
		for key, value = range patch {
			break
		}
		settings, err := s.cfg.Director.SetSetting(r.Context(), key, value)
		if err != nil {
			s.respondErr(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, settings)
	case http.MethodPost:
		var req struct {
			GameProfile  string `json:"game_profile"`
			PatchApplied *bool  `json:"patch_applied"`
		}
		if !s.decodeJSON(w, r, &req) {
			return
		}
		patch := req.PatchApplied != nil && *req.PatchApplied
		settings, err := s.cfg.Director.ApplyGameProfile(r.Context(), req.GameProfile, patch)
		if err != nil {
			s.respondErr(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, settings)
	default:
		writeError(w, http.StatusMethodNotAllowed, "该接口只支持 GET、PUT 或 POST 请求")
	}
}

func (s *Server) handleDiagnose(w http.ResponseWriter, r *http.Request) {
	// The shell gives this call 90 seconds and expects partial results rather
	// than a failure, so the deadline is ours to enforce.
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.DiagnoseTimeout)
	defer cancel()
	result, err := s.cfg.Director.Diagnose(ctx)
	if err != nil {
		s.respondErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// handleDiagnoseFix repairs one diagnostics row.
//
// The engine decides which keys it can safely repair; an unknown key is a 400
// because it means the frontend and the core disagree about the contract, not
// a machine state the user can act on. A repair that runs but fails is a 200
// with fixed=false and Chinese guidance in detail.
func (s *Server) handleDiagnoseFix(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key string `json:"key"`
	}
	if !s.decodeJSON(w, r, &req) {
		return
	}
	req.Key = strings.TrimSpace(req.Key)
	if req.Key == "" {
		writeError(w, http.StatusBadRequest, "缺少要修复的检查项")
		return
	}
	// netsh and the hosts rewrite are seconds-scale operations, but a helper
	// command the antivirus holds hostage must not hang the page: bound it here
	// rather than trusting the shell's own timeout.
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.FixTimeout)
	defer cancel()
	view, err := s.cfg.Director.Fix(ctx, req.Key)
	if err != nil {
		s.respondErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request) {
	window := r.URL.Query().Get("window")
	if window == "" {
		window = "1h"
	}
	traffic, err := s.cfg.Director.Traffic(window)
	if err != nil {
		s.respondErr(w, r, err)
		return
	}
	// The two arrays are drawn as-is; nil would render an empty chart in some
	// builds of the frontend and break it in others.
	if traffic.Up == nil {
		traffic.Up = []int64{}
	}
	if traffic.Down == nil {
		traffic.Down = []int64{}
	}
	writeJSON(w, http.StatusOK, traffic)
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	limit := queryInt(r, "limit", defaultLogTail, 1, maxLogTail)
	lines, err := s.cfg.Director.Logs(limit)
	if err != nil {
		s.respondErr(w, r, err)
		return
	}
	if lines == nil {
		lines = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": lines})
}

func (s *Server) handleLogExport(w http.ResponseWriter, r *http.Request) {
	dump, err := s.cfg.Director.LogDump()
	if err != nil {
		s.respondErr(w, r, err)
		return
	}
	name := fmt.Sprintf("tunp2p-core-%s.log", time.Now().Format("20060102-150405"))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, dump)
}

// splitPath trims the leading and trailing slashes and splits, so
// /api/members/M-1/kick becomes [api members M-1 kick].
func splitPath(p string) []string {
	return strings.Split(strings.Trim(p, "/"), "/")
}

// parseSubnet accepts the two spellings the settings page produces: a CIDR
// prefix, and a bare network address that the caller means as a /24.
func parseSubnet(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, errors.New("网段不能为空")
	}
	if strings.Contains(s, "/") {
		prefix, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if !prefix.Addr().Is4() {
			return netip.Prefix{}, errors.New("暂只支持 IPv4 网段")
		}
		return prefix.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if !addr.Is4() {
		return netip.Prefix{}, errors.New("暂只支持 IPv4 网段")
	}
	return netip.PrefixFrom(addr, 24), nil
}

// validDrive checks the drive spec the shell sends after enumerating free
// letters itself: "E:" or "E".
func validDrive(d string) bool {
	d = strings.TrimSpace(d)
	if len(d) != 1 && len(d) != 2 {
		return false
	}
	c := d[0]
	if !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') {
		return false
	}
	if c == 'C' || c == 'c' {
		// The system drive cannot be remapped onto a network share without
		// breaking the shell that is asking us to do it.
		return false
	}
	if len(d) == 2 && d[1] != ':' {
		return false
	}
	return true
}

// validPortList accepts "6112", "6112,14404" and "2300-2400" and nothing else.
// These strings reach netsh, so the whitelist is the point.
func validPortList(s string) bool {
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return false
		}
		lo, hi, found := strings.Cut(part, "-")
		if !found {
			hi = lo
		}
		start, err := strconv.Atoi(strings.TrimSpace(lo))
		if err != nil {
			return false
		}
		end, err := strconv.Atoi(strings.TrimSpace(hi))
		if err != nil {
			return false
		}
		if start < 1 || end > 65535 || start > end {
			return false
		}
	}
	return true
}
