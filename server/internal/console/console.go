// Package console is the operator's web page: sign in with a captcha, see every live
// connection and account, and manage the accounts that may log in.
//
// It is deliberately self-contained — its own bearer sessions, its own failure lockout,
// its own captcha — so the same binary serves the console over the file-backed account
// store (no database) as over MySQL. Coupling it to the JWT/user_sessions machinery
// would have made the console unusable on exactly the deployment the owner cares about:
// a private box with one account in it.
package console

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"tunp2p/server/internal/accounts"
	"tunp2p/server/internal/db"
	"tunp2p/server/internal/signalsrv"

	"tunp2p/server/internal/console/web"
)

const (
	sessionTTL     = 8 * time.Hour
	maxBodyBytes   = 64 << 10
	writeTimeout   = 15 * time.Second
)

// Deps is what the console needs to do its job.
type Deps struct {
	Accounts accounts.Store
	Signal   *signalsrv.Server
	Version  string

	// DB is optional: it only backs the "how many rooms/users are in the database"
	// readout, which does not exist on the file backend. Nothing else may depend on
	// it, or the console becomes MySQL-only again.
	DB *db.DB
}

// Server holds the console's HTTP surface.
type Server struct {
	accounts accounts.Store
	signal   *signalsrv.Server
	db       *db.DB
	version  string
	log      *log.Logger

	captcha  *Captcha
	limiter  *limiter
	mu       sync.Mutex
	sessions map[string]*sessionRecord // bearer token -> record
	started  time.Time
}

type sessionRecord struct {
	username string
	role     string
	expires  time.Time
}

// New wires the console. Sessions start empty, so a restart signs everyone out —
// correct for an operator tool and one less thing to keep in a database.
func New(deps Deps) *Server {
	mac := hmac.New(sha256.New, deps.Accounts.SigningSecret())
	_, _ = mac.Write([]byte("tunp2p-console-session"))
	return &Server{
		accounts: deps.Accounts,
		signal:   deps.Signal,
		db:       deps.DB,
		version:  deps.Version,
		log:      log.New(log.Writer(), "[console] ", log.LstdFlags),
		captcha:  NewCaptcha(deps.Accounts.SigningSecret()),
		limiter:  newLimiter(),
		sessions: map[string]*sessionRecord{},
		started:  time.Now(),
	}
}

// Handler returns the console mux, mountable at any prefix (nginx maps /admin/ → /).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("POST /api/v1/console/captcha", s.handleCaptcha)
	mux.HandleFunc("POST /api/v1/console/login", s.handleLogin)
	mux.HandleFunc("GET /", s.handleIndex)

	// 方法名只在这里拼一次；先前有人把 "POST " 也写进 pattern，注册成 "POST POST /…"，
	// 结果所有写操作一律 405 —— 页面点半天以为是权限问题。
	auth := func(pattern, method string, h func(http.ResponseWriter, *http.Request)) {
		mux.HandleFunc(method+" "+pattern, s.requireOperator(h))
	}
	auth("/api/v1/console/logout", http.MethodPost, s.handleLogout)
	auth("/api/v1/console/me", http.MethodGet, s.handleMe)
	auth("/api/v1/console/status", http.MethodGet, s.handleStatus)
	auth("/api/v1/console/accounts", http.MethodGet, s.handleAccounts)
	auth("/api/v1/console/accounts", http.MethodPost, s.handleAccountCreate)
	auth("/api/v1/console/accounts", http.MethodDelete, s.handleAccountDelete)
	auth("/api/v1/console/accounts/password", http.MethodPost, s.handleAccountPassword)
	auth("/api/v1/console/accounts/nickname", http.MethodPost, s.handleAccountNickname)
	auth("/api/v1/console/accounts/role", http.MethodPost, s.handleAccountRole)
	auth("/api/v1/console/accounts/disabled", http.MethodPost, s.handleAccountDisabled)
	auth("/api/v1/console/accounts/rename", http.MethodPost, s.handleAccountRename)
	auth("/api/v1/console/me/password", http.MethodPost, s.handleSelfPassword)
	auth("/api/v1/console/me/username", http.MethodPost, s.handleSelfRename)
	return mux
}

// --------------------------------------------------------------------- plumbing

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func ok(w http.ResponseWriter, data any) { writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data}) }

// fail answers in the shape the console's own JS reads. Codes stay machine-readable
// because the page has to distinguish "wrong captcha" from "locked out" without
// parsing Chinese text.
func fail(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": map[string]string{"code": code, "message": message}})
}

// clientIP resolves the requester, trusting X-Forwarded-For only because the console is
// documented to sit behind a reverse proxy that sets it. A direct exposure of this
// listener would let a client spoof its way past the lockout — hence the loopback-only
// default listen address in cmd/server.
func clientIP(r *http.Request) string {
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		if first := strings.TrimSpace(strings.Split(fwd, ",")[0]); first != "" {
			return first
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type contextKey int

const sessionKey contextKey = 1

// requireOperator accepts a bearer token issued here and demands owner/admin role.
//
// Client accounts (role user) are refused rather than merely stripped of write access:
// the console shows every account's device id and address, so a shared "gaming buddy"
// login must not be able to read them.
func (s *Server) requireOperator(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rec := s.lookupSession(bearerToken(r))
		if rec == nil {
			fail(w, http.StatusUnauthorized, "unauthorized", "登录已过期，请重新登录")
			return
		}
		if rec.role != accounts.RoleOwner && rec.role != accounts.RoleAdmin {
			fail(w, http.StatusForbidden, "not_operator", "这个账号不能用管理后台，它只能登录客户端")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), sessionKey, rec)))
	}
}

func bearerToken(r *http.Request) string {
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	return ""
}

func (s *Server) newSession(username, role string) string {
	token := randomToken(32)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for t, rec := range s.sessions { // 顺手清掉过期的，省一个后台 goroutine
		if now.After(rec.expires) {
			delete(s.sessions, t)
		}
	}
	s.sessions[token] = &sessionRecord{username: username, role: role, expires: now.Add(sessionTTL)}
	return token
}

func (s *Server) lookupSession(token string) *sessionRecord {
	if token == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, live := s.sessions[token]
	if !live {
		return nil
	}
	if time.Now().After(rec.expires) {
		delete(s.sessions, token)
		return nil
	}
	rec.expires = time.Now().Add(sessionTTL) // 滑动续期：看板挂着不会因为两小时不动就踢人
	return rec
}

// dropSessionsFor kicks every console session of one account out.
//
// Renaming or disabling an account must not leave a live bearer token holding the old
// identity — the token carries the username, and the audit trail would blame a user
// that no longer exists.
func (s *Server) dropSessionsFor(username string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for token, rec := range s.sessions {
		if rec.username == username {
			delete(s.sessions, token)
		}
	}
}

func randomToken(n int) string { return randomID(n / 2) }

// ----------------------------------------------------------------------- routes

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	st := s.signal.Stats()
	ok(w, map[string]any{
		"status": "ok", "version": s.version, "proto_version": st.ProtoVersion,
		"connections": st.Connections, "rooms": st.Rooms,
		"uptime_seconds": int64(time.Since(s.started).Seconds()),
	})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && !strings.HasSuffix(r.URL.Path, "/") && strings.HasPrefix(r.URL.Path, "/api/") {
		fail(w, http.StatusNotFound, "not_found", "接口不存在")
		return
	}
	page, err := fs.ReadFile(web.Files, "index.html")
	if err != nil { // 编译期 embed 的东西读不到就是构建坏了
		http.Error(w, "页面不可用", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(page)
}

func (s *Server) handleCaptcha(w http.ResponseWriter, _ *http.Request) {
	id, svg, _ := s.captcha.New()
	ok(w, map[string]any{"id": id, "image": DataURI(svg), "expires_in": int(captchaTTL.Seconds())})
}

type loginReq struct {
	Username      string `json:"username"`
	Password      string `json:"password"`
	CaptchaID     string `json:"captcha_id"`
	CaptchaAnswer string `json:"captcha_answer"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", "请求内容格式不正确")
		return
	}
	ip := clientIP(r)
	if blocked, wait := s.limiter.Blocked(ip); blocked {
		fail(w, http.StatusTooManyRequests, "locked", fmt.Sprintf("失败次数太多，已锁定 %.0f 分钟", wait.Minutes()))
		return
	}
	// 验证码先于口令校验：错口令要记账，而验证码错了不该白送一次口令尝试
	if !s.captcha.Verify(req.CaptchaID, req.CaptchaAnswer) {
		fail(w, http.StatusBadRequest, "captcha", "人机验证不对或已过期，看下新图")
		return
	}
	acct, err := s.accounts.Authenticate(strings.ToLower(strings.TrimSpace(req.Username)), req.Password, "")
	if err != nil {
		tripped := s.limiter.Failure(ip)
		if errors.Is(err, accounts.ErrDisabled) {
			fail(w, http.StatusForbidden, "disabled", "这个账号已被停用")
			return
		}
		if tripped {
			s.log.Printf("login lockout engaged for %s", ip)
			fail(w, http.StatusTooManyRequests, "locked", "失败次数太多，已锁定 15 分钟")
			return
		}
		fail(w, http.StatusUnauthorized, "bad_credentials", "用户名或密码不正确")
		return
	}
	if acct.Role != accounts.RoleOwner && acct.Role != accounts.RoleAdmin {
		s.limiter.Failure(ip)
		fail(w, http.StatusForbidden, "not_operator", "这个账号不能用管理后台，它只能登录客户端")
		return
	}
	s.limiter.Success(ip)
	token := s.newSession(acct.Username, acct.Role)
	// 初始口令（或任何短口令）一进来就提醒：这是唯一一个必须改的东西，
	// 因为它同时是服务器的门。
	ok(w, map[string]any{
		"token": token, "username": acct.Username, "role": acct.Role,
		"expires_in": int(sessionTTL.Seconds()),
		"password_too_short": len([]byte(req.Password)) < 8,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	delete(s.sessions, bearerToken(r))
	s.mu.Unlock()
	ok(w, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	rec := r.Context().Value(sessionKey).(*sessionRecord)
	acct, exists := s.accounts.AccountOf(rec.username)
	if !exists {
		fail(w, http.StatusUnauthorized, "unauthorized", "账号已不存在，请重新登录")
		return
	}
	ok(w, map[string]any{"username": acct.Username, "role": acct.Role, "nickname": acct.Nickname})
}

// statusPayload is the dashboard's single refresh: runtime, live sockets, and the
// per-account roll-up. One endpoint keeps the page from juggling three timers.
type statusPayload struct {
	Runtime     map[string]any      `json:"runtime"`
	Sessions    []signalsrv.SessionInfo `json:"sessions"`
	Accounts    []accountRow        `json:"accounts"`
	Persisted   map[string]any      `json:"persisted,omitempty"`
	ServerTime  string              `json:"server_time"`
}

type accountRow struct {
	accounts.Account
	Online bool     `json:"online"`
	Room   string   `json:"room_code,omitempty"`
	Devices []string `json:"device_ids,omitempty"`
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := s.signal.Stats()
	sessions := s.signal.Sessions()
	rows, err := s.accountRows(sessions)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", "读账号列表失败："+err.Error())
		return
	}
	payload := statusPayload{
		Runtime: map[string]any{
			"version": s.version, "proto_version": st.ProtoVersion,
			"connections": st.Connections, "rooms": st.Rooms, "relay_frames": st.RelayFrames,
			"uptime_seconds": st.UptimeSeconds, "signalling": "v1",
			"go_version": runtime.Version(),
		},
		Sessions:   sessions,
		Accounts:   rows,
		ServerTime: time.Now().UTC().Format(time.RFC3339),
	}
	if s.db != nil {
		payload.Persisted = s.persistedCounts()
	}
	ok(w, payload)
}

// accountRows joins the live sockets onto the account list, so "who is connected" and
// "who exists" are never two pages the operator has to reconcile by eye.
func (s *Server) accountRows(sessions []signalsrv.SessionInfo) ([]accountRow, error) {
	list, err := s.accounts.List()
	if err != nil {
		return nil, err
	}
	byMember := map[string][]signalsrv.SessionInfo{}
	for _, cn := range sessions {
		if cn.MemberID != "" {
			byMember[cn.MemberID] = append(byMember[cn.MemberID], cn)
		}
	}
	rows := make([]accountRow, 0, len(list))
	for _, a := range list {
		row := accountRow{Account: a}
		if live := byMember[a.MemberID]; len(live) > 0 {
			row.Online = true
			for _, cn := range live {
				row.Devices = append(row.Devices, cn.DeviceID)
				if cn.RoomCode != "" {
					row.Room = cn.RoomCode
				}
			}
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Username < rows[j].Username })
	return rows, nil
}

func (s *Server) persistedCounts() map[string]any {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out := map[string]any{}
	// 表在文件存储模式下不存在，读失败就少显示一格，不能让看板报错
	for key, query := range map[string]string{
		"users":    `SELECT COUNT(*) FROM users`,
		"rooms":    `SELECT COUNT(*) FROM rooms`,
		"bans":     `SELECT COUNT(*) FROM member_bans`,
		"sessions": `SELECT COUNT(*) FROM user_sessions`,
	} {
		var n int
		if err := s.db.QueryRowContext(ctx, query).Scan(&n); err == nil {
			out[key] = n
		}
	}
	return out
}

func (s *Server) handleAccounts(w http.ResponseWriter, r *http.Request) {
	list, err := s.accounts.List()
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal", "读账号列表失败："+err.Error())
		return
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Username < list[j].Username })
	ok(w, map[string]any{"accounts": list})
}

type createReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Nickname string `json:"nickname"`
	Role     string `json:"role"`
}

func (s *Server) handleAccountCreate(w http.ResponseWriter, r *http.Request) {
	var req createReq
	if !decode(w, r, &req) {
		return
	}
	name, err := accounts.NormalizeUsername(req.Username)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_username", err.Error())
		return
	}
	if err := accounts.CheckPassword(req.Password); err != nil {
		fail(w, http.StatusBadRequest, "bad_password", err.Error())
		return
	}
	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = accounts.RoleUser
	}
	if !accounts.ValidRole(role) {
		fail(w, http.StatusBadRequest, "bad_role", "角色只能是 owner、admin 或 user")
		return
	}
	if role != accounts.RoleUser && !s.isOwner(w, r) {
		return
	}
	created, err := s.accounts.Create(name, req.Password, strings.TrimSpace(req.Nickname))
	if err != nil {
		if errors.Is(err, accounts.ErrExists) {
			fail(w, http.StatusConflict, "exists", "这个用户名已经有人了")
			return
		}
		fail(w, http.StatusInternalServerError, "internal", "建号失败："+err.Error())
		return
	}
	if role != accounts.RoleUser {
		if err := s.accounts.SetRole(created.Username, role); err != nil {
			fail(w, http.StatusInternalServerError, "internal", "设角色失败："+err.Error())
			return
		}
		created.Role = role
	}
	s.log.Printf("account %s created as %s by %s", created.Username, created.Role, actor(r))
	ok(w, created)
}

func (s *Server) handleAccountDelete(w http.ResponseWriter, r *http.Request) {
	name := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("username")))
	if name == "" {
		fail(w, http.StatusBadRequest, "bad_request", "缺少 username")
		return
	}
	if name == actor(r) {
		fail(w, http.StatusBadRequest, "self", "不能删掉自己正在登录的账号")
		return
	}
	if !s.mayTouch(w, r, name) {
		return
	}
	if err := s.accounts.Delete(name); err != nil {
		fail(w, http.StatusInternalServerError, "internal", "删除失败："+err.Error())
		return
	}
	s.dropSessionsFor(name)
	s.log.Printf("account %s deleted by %s", name, actor(r))
	ok(w, map[string]any{"username": name})
}

type passwordReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) handleAccountPassword(w http.ResponseWriter, r *http.Request) {
	var req passwordReq
	if !decode(w, r, &req) {
		return
	}
	name := strings.ToLower(strings.TrimSpace(req.Username))
	if !s.mayTouch(w, r, name) {
		return
	}
	if err := accounts.CheckPassword(req.Password); err != nil {
		fail(w, http.StatusBadRequest, "bad_password", err.Error())
		return
	}
	if err := s.accounts.SetPassword(name, req.Password); err != nil {
		fail(w, http.StatusNotFound, "not_found", "没有这个账号")
		return
	}
	// 改了口令就得重新登录：旧会话继续有效等于改密没起作用
	s.dropSessionsFor(name)
	s.log.Printf("password reset for %s by %s", name, actor(r))
	ok(w, map[string]any{"username": name})
}

type nicknameReq struct {
	Username string `json:"username"`
	Nickname string `json:"nickname"`
}

func (s *Server) handleAccountNickname(w http.ResponseWriter, r *http.Request) {
	var req nicknameReq
	if !decode(w, r, &req) {
		return
	}
	name := strings.ToLower(strings.TrimSpace(req.Username))
	nick := strings.TrimSpace(req.Nickname)
	if nick == "" || len([]rune(nick)) > 32 {
		fail(w, http.StatusBadRequest, "bad_nickname", "昵称不能为空且不超过 32 个字符")
		return
	}
	if !s.mayTouch(w, r, name) {
		return
	}
	if err := s.accounts.SetNickname(name, nick); err != nil {
		fail(w, http.StatusNotFound, "not_found", "没有这个账号")
		return
	}
	ok(w, map[string]any{"username": name, "nickname": nick})
}

type roleReq struct {
	Username string `json:"username"`
	Role     string `json:"role"`
}

func (s *Server) handleAccountRole(w http.ResponseWriter, r *http.Request) {
	var req roleReq
	if !decode(w, r, &req) {
		return
	}
	name := strings.ToLower(strings.TrimSpace(req.Username))
	if !accounts.ValidRole(req.Role) {
		fail(w, http.StatusBadRequest, "bad_role", "角色只能是 owner、admin 或 user")
		return
	}
	if !s.isOwner(w, r) {
		return
	}
	if !s.mayTouch(w, r, name) {
		return
	}
	// 最后一个 owner 降级 = 把这台服务器锁死，因为没有账号还能改角色
	if req.Role != accounts.RoleOwner && name == actor(r) {
		if owners := s.countByRole(accounts.RoleOwner); owners <= 1 {
			fail(w, http.StatusBadRequest, "last_owner", "这是最后一个 owner，先建另一个 owner 再降级自己")
			return
		}
	}
	if err := s.accounts.SetRole(name, req.Role); err != nil {
		fail(w, http.StatusInternalServerError, "internal", "改角色失败："+err.Error())
		return
	}
	s.dropSessionsFor(name)
	s.log.Printf("account %s role set to %s by %s", name, req.Role, actor(r))
	ok(w, map[string]any{"username": name, "role": req.Role})
}

type disabledReq struct {
	Username string `json:"username"`
	Disabled bool   `json:"disabled"`
}

func (s *Server) handleAccountDisabled(w http.ResponseWriter, r *http.Request) {
	var req disabledReq
	if !decode(w, r, &req) {
		return
	}
	name := strings.ToLower(strings.TrimSpace(req.Username))
	if !s.mayTouch(w, r, name) {
		return
	}
	if req.Disabled && name == actor(r) {
		fail(w, http.StatusBadRequest, "self", "不能停用正在登录的自己")
		return
	}
	if req.Disabled && s.countByRole(accounts.RoleOwner) <= 1 {
		if acct, exists := s.accounts.AccountOf(name); exists && acct.Role == accounts.RoleOwner {
			fail(w, http.StatusBadRequest, "last_owner", "这是唯一的 owner，停用后就没人能进后台了")
			return
		}
	}
	if err := s.accounts.SetDisabled(name, req.Disabled); err != nil {
		fail(w, http.StatusNotFound, "not_found", "没有这个账号")
		return
	}
	if req.Disabled {
		s.dropSessionsFor(name) // 后台停用的同时把已登录的会话踢掉，否则“停用”要等对方掉线才生效
		if acct, exists := s.accounts.AccountOf(name); exists {
			if n := s.signal.KickMember(acct.MemberID); n > 0 {
				s.log.Printf("dropped %d live socket(s) for disabled account %s", n, name)
			}
		}
	}
	s.log.Printf("account %s disabled=%v by %s", name, req.Disabled, actor(r))
	ok(w, map[string]any{"username": name, "disabled": req.Disabled})
}

type renameReq struct {
	Username string `json:"username"`
	Next     string `json:"next"`
}

func (s *Server) handleAccountRename(w http.ResponseWriter, r *http.Request) {
	var req renameReq
	if !decode(w, r, &req) {
		return
	}
	next, err := accounts.NormalizeUsername(req.Next)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_username", err.Error())
		return
	}
	name := strings.ToLower(strings.TrimSpace(req.Username))
	if !s.mayTouch(w, r, name) {
		return
	}
	if err := s.accounts.Rename(name, next); err != nil {
		if errors.Is(err, accounts.ErrExists) {
			fail(w, http.StatusConflict, "exists", "这个用户名已经有人了")
			return
		}
		fail(w, http.StatusNotFound, "not_found", "没有这个账号")
		return
	}
	s.dropSessionsFor(name)
	s.log.Printf("account %s renamed to %s by %s", name, next, actor(r))
	ok(w, map[string]any{"username": next})
}

type selfPasswordReq struct {
	Old string `json:"old"`
	New string `json:"new"`
}

// handleSelfPassword is the "登录后先改密码" path. Requiring the old password here is
// what makes a stolen bearer token useless for locking the owner out of their own box.
func (s *Server) handleSelfPassword(w http.ResponseWriter, r *http.Request) {
	var req selfPasswordReq
	if !decode(w, r, &req) {
		return
	}
	rec := r.Context().Value(sessionKey).(*sessionRecord)
	if _, err := s.accounts.Authenticate(rec.username, req.Old, ""); err != nil {
		fail(w, http.StatusUnauthorized, "bad_credentials", "当前密码不对")
		return
	}
	if err := accounts.CheckPassword(req.New); err != nil {
		fail(w, http.StatusBadRequest, "bad_password", err.Error())
		return
	}
	if err := s.accounts.SetPassword(rec.username, req.New); err != nil {
		fail(w, http.StatusInternalServerError, "internal", "改密码失败："+err.Error())
		return
	}
	s.dropSessionsFor(rec.username)
	s.log.Printf("account %s changed their own password", rec.username)
	ok(w, map[string]any{"changed": true, "relogin": true})
}

type selfRenameReq struct {
	Next string `json:"next"`
}

func (s *Server) handleSelfRename(w http.ResponseWriter, r *http.Request) {
	var req selfRenameReq
	if !decode(w, r, &req) {
		return
	}
	rec := r.Context().Value(sessionKey).(*sessionRecord)
	next, err := accounts.NormalizeUsername(req.Next)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_username", err.Error())
		return
	}
	if err := s.accounts.Rename(rec.username, next); err != nil {
		if errors.Is(err, accounts.ErrExists) {
			fail(w, http.StatusConflict, "exists", "这个用户名已经有人了")
			return
		}
		fail(w, http.StatusInternalServerError, "internal", "改用户名失败："+err.Error())
		return
	}
	s.dropSessionsFor(rec.username)
	s.log.Printf("account %s renamed itself to %s", rec.username, next)
	ok(w, map[string]any{"username": next, "relogin": true})
}

// ------------------------------------------------------------------ small guards

func decode(w http.ResponseWriter, r *http.Request, into any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(into); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", "请求内容格式不正确")
		return false
	}
	return true
}

func actor(r *http.Request) string {
	if rec, live := r.Context().Value(sessionKey).(*sessionRecord); live && rec != nil {
		return rec.username
	}
	return "?"
}

// isOwner gates the few actions that must not be delegable: minting an operator.
func (s *Server) isOwner(w http.ResponseWriter, r *http.Request) bool {
	if rec := r.Context().Value(sessionKey).(*sessionRecord); rec != nil && rec.role == accounts.RoleOwner {
		return true
	}
	fail(w, http.StatusForbidden, "need_owner", "这一步只有 owner 能做")
	return false
}

// mayTouch keeps an admin from editing an owner (or itself into oblivion): an admin is
// allowed to manage player accounts, not to disarm the operator.
func (s *Server) mayTouch(w http.ResponseWriter, r *http.Request, target string) bool {
	if target == "" {
		fail(w, http.StatusBadRequest, "bad_request", "缺少 username")
		return false
	}
	rec := r.Context().Value(sessionKey).(*sessionRecord)
	if rec.role == accounts.RoleOwner {
		return true
	}
	if rec.username == target {
		fail(w, http.StatusBadRequest, "self", "不能改自己")
		return false
	}
	acct, exists := s.accounts.AccountOf(target)
	if !exists {
		fail(w, http.StatusNotFound, "not_found", "没有这个账号")
		return false
	}
	if acct.Role == accounts.RoleOwner {
		fail(w, http.StatusForbidden, "need_owner", "改 owner 账号需要 owner 登录")
		return false
	}
	return true
}

func (s *Server) countByRole(role string) int {
	list, err := s.accounts.List()
	if err != nil {
		return 0
	}
	n := 0
	for _, a := range list {
		if a.Role == role {
			n++
		}
	}
	return n
}
