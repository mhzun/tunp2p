package signalsrv

import (
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode"

	"tunp2p/server/internal/accounts"
	"tunp2p/server/internal/signaling"
)

// Limits on attacker-chosen strings. The roster is broadcast to a whole room, so
// an unbounded field here is an amplification primitive rather than a memory bug.
const (
	maxUsernameRunes = 32
	maxPasswordBytes = 256
	maxNicknameRunes = 32
	maxNameRunes     = 48
	maxReasonRunes   = 128
	maxPSKRunes      = 256
	maxDeviceIDRunes = 64
	// maxStaticPubChars is a length cap, not a format check: §5 says the server
	// forwards the identity verbatim and lets the data-plane handshake judge it.
	maxStaticPubChars = 128
	maxRequestIDLen   = 64
)

// roomSpec is a validated room_create request.
type roomSpec struct {
	Name          string
	Subnet        netip.Prefix
	PSK           string
	MaxMembers    int
	AllowRelay    bool
	Transport     string
	ReadonlyShare bool
}

// dispatch is the single routing table. Everything the server knows about a
// connection is read or written here, on the session's own goroutine.
func (s *Server) dispatch(cn *session, env signaling.Envelope) {
	if len(env.ID) > maxRequestIDLen {
		// The id is echoed straight back, so an unbounded one is a reflection
		// amplifier. Refusing it as a bad frame costs the client nothing: real ids
		// are "r-12".
		cn.noteFailure("", signaling.CodeBadFrame)
		return
	}

	switch env.Type {
	case signaling.TypeLogin:
		s.handleLogin(cn, env)
		return
	case signaling.TypePing:
		s.handlePing(cn, env)
		return
	case signaling.TypePong:
		// A pong is the heartbeat answer the protocol asks for; it carries no id,
		// so there is nothing to ack and the idle deadline is already refreshed.
		cn.resetErrors()
		return
	}

	// §3: an anonymous socket may only log in. Everything else is refused with the
	// code the client maps to "back to the login screen".
	if !cn.authed {
		cn.fail(env.ID, signaling.CodeAuthRequired)
		return
	}

	switch env.Type {
	case signaling.TypeRoomCreate:
		s.handleRoomCreate(cn, env)
	case signaling.TypeRoomJoin:
		s.handleRoomJoin(cn, env)
	case signaling.TypeRoomLeave:
		s.handleRoomLeave(cn, env)
	case signaling.TypeRoomRename:
		s.handleRoomRename(cn, env)
	case signaling.TypePSKRotate:
		s.handlePSKRotate(cn, env)
	case signaling.TypePresence:
		s.handlePresence(cn, env)
	case signaling.TypeRosterGet:
		s.handleRosterGet(cn, env)
	case signaling.TypeMemberKick:
		s.handleMemberKick(cn, env, false)
	case signaling.TypeMemberBan:
		s.handleMemberKick(cn, env, true)
	case signaling.TypeMemberUnban:
		s.handleMemberUnban(cn, env)
	case signaling.TypeMemberRole:
		s.handleMemberRole(cn, env)
	case signaling.TypeRelaySend:
		s.handleRelaySend(cn, env)
	default:
		cn.noteFailure(env.ID, signaling.CodeUnknownType)
	}
}

// handleLogin is also the registration path: the protocol has no register frame,
// so a first-time username simply becomes an account (§3).
func (s *Server) handleLogin(cn *session, env signaling.Envelope) {
	var req signaling.LoginReq
	if !s.body(cn, env, &req) {
		return
	}
	username := strings.TrimSpace(req.Username)
	if !validUsername(username) || len(req.Password) == 0 || len(req.Password) > maxPasswordBytes {
		cn.fail(env.ID, signaling.CodeInvalidArgument)
		return
	}
	nickname := strings.TrimSpace(req.Nickname)
	if !validNickname(nickname) {
		cn.fail(env.ID, signaling.CodeInvalidArgument)
		return
	}

	acct, err := s.accounts.Authenticate(username, req.Password, nickname)
	switch {
	case errors.Is(err, accounts.ErrDisabled):
		// 后台把号停了：给 Banned，客户端界面会停下重试，而不是继续拿错密码撞
		cn.log.Info("login refused: account disabled", "username", username)
		cn.fail(env.ID, signaling.CodeBanned)
		return
	case errors.Is(err, accounts.ErrCredentials):
		// The one answer for "no such user" and "wrong password".
		cn.log.Debug("login refused", "username", username)
		cn.fail(env.ID, signaling.CodeAuthFailed)
		return
	case err != nil:
		cn.log.Error("login failed", "err", err)
		cn.fail(env.ID, signaling.CodeInternal)
		return
	}

	if cn.authed && cn.memberID != acct.MemberID {
		// The client reuses one socket across an account switch, so the previous
		// identity's seat has to be let go before the new one claims the session.
		s.rooms.leave(cn)
	}
	cn.authed = true
	cn.memberID = acct.MemberID
	cn.username = acct.Username
	cn.nickname = acct.Nickname
	cn.publishIdentity()
	cn.resetErrors()

	token, err := s.signToken(acct.MemberID, cn.deviceID)
	if err != nil {
		cn.log.Error("token signing failed", "err", err)
		cn.fail(env.ID, signaling.CodeInternal)
		return
	}
	// A login on a socket that replaced a dropped one picks the seat back up,
	// which is why this happens before the welcome is built.
	s.rooms.attach(acct.MemberID, cn)

	cn.ack(env.ID, signaling.TypeLogin, signaling.LoginAck{
		Token:      token.Value,
		ExpiresAt:  token.ExpiresAt,
		MemberID:   acct.MemberID,
		Nickname:   acct.Nickname,
		ServerTime: time.Now().Unix(),
	})
	cn.pushWelcome()
}

func (s *Server) handleRoomCreate(cn *session, env signaling.Envelope) {
	var req signaling.RoomCreateReq
	if !s.body(cn, env, &req) {
		return
	}
	spec, code := s.parseRoomSpec(req)
	if code != "" {
		cn.fail(env.ID, code)
		return
	}
	doc, failCode := s.rooms.create(cn, spec)
	if failCode != "" {
		cn.fail(env.ID, failCode)
		return
	}
	cn.resetErrors()
	cn.ack(env.ID, signaling.TypeRoomCreate, struct {
		Room *signaling.Room `json:"room"`
	}{Room: doc})
}

func (s *Server) handleRoomJoin(cn *session, env signaling.Envelope) {
	var req signaling.RoomJoinReq
	if !s.body(cn, env, &req) {
		return
	}
	// The client uppercases before sending; doing it again here means a hand-typed
	// lowercase code is a difference in case, not a room_not_found.
	code := strings.ToUpper(strings.TrimSpace(req.Code))
	if !signaling.ValidInviteCode(code) {
		cn.fail(env.ID, signaling.CodeInvalidArgument)
		return
	}
	if !validNickname(strings.TrimSpace(req.Nickname)) {
		cn.fail(env.ID, signaling.CodeInvalidArgument)
		return
	}
	if len(req.PSK) == 0 || len([]rune(req.PSK)) > maxPSKRunes {
		cn.fail(env.ID, signaling.CodeInvalidArgument)
		return
	}
	doc, failCode := s.rooms.join(cn, code, req.PSK, strings.TrimSpace(req.Nickname))
	if failCode != "" {
		cn.fail(env.ID, failCode)
		return
	}
	cn.resetErrors()
	cn.ack(env.ID, signaling.TypeRoomJoin, struct {
		Room *signaling.Room `json:"room"`
	}{Room: doc})
}

func (s *Server) handleRoomLeave(cn *session, env signaling.Envelope) {
	if !s.requireEmptyBody(cn, env) {
		return
	}
	if _, ok := s.rooms.leaveRoom(cn.memberID); !ok {
		cn.fail(env.ID, signaling.CodeNotInRoom)
		return
	}
	cn.resetErrors()
	cn.ack(env.ID, signaling.TypeRoomLeave, struct{}{})
}

func (s *Server) handleRoomRename(cn *session, env signaling.Envelope) {
	var req signaling.RoomRenameReq
	if !s.body(cn, env, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if !validShortText(name, maxNameRunes) || name == "" {
		cn.fail(env.ID, signaling.CodeInvalidArgument)
		return
	}
	if code := s.rooms.rename(cn.memberID, name); code != "" {
		cn.fail(env.ID, code)
		return
	}
	cn.resetErrors()
	cn.ack(env.ID, signaling.TypeRoomRename, struct{}{})
}

func (s *Server) handlePSKRotate(cn *session, env signaling.Envelope) {
	var req signaling.PSKRotateReq
	if !s.body(cn, env, &req) {
		return
	}
	if req.PSK != "" && (len([]rune(req.PSK)) > maxPSKRunes || strings.TrimSpace(req.PSK) == "") {
		cn.fail(env.ID, signaling.CodeInvalidArgument)
		return
	}
	ack, code := s.rooms.rotatePSK(cn.memberID, req.PSK)
	if code != "" {
		cn.fail(env.ID, code)
		return
	}
	cn.resetErrors()
	cn.ack(env.ID, signaling.TypePSKRotate, ack)
}

func (s *Server) handlePresence(cn *session, env signaling.Envelope) {
	var req signaling.PresenceReq
	if !s.body(cn, env, &req) {
		return
	}
	if !validNickname(req.Nickname) ||
		!validShortText(req.DeviceName, maxNameRunes) ||
		!validShortText(req.Hostname, maxNameRunes) ||
		!validShortText(req.NATType, maxStringLenNAT) ||
		!validOpaque(req.StaticPub, maxStaticPubChars) ||
		!validOpaque(req.PublicV4, maxAddrLen) ||
		!validOpaque(req.PublicV6, maxAddrLen) ||
		!validAddrList(req.LocalAddrs) {
		cn.fail(env.ID, signaling.CodeInvalidArgument)
		return
	}
	if code := s.rooms.presence(cn.memberID, cn.remote, req); code != "" {
		cn.fail(env.ID, code)
		return
	}
	cn.resetErrors()
	cn.ack(env.ID, signaling.TypePresence, struct{}{})
}

func (s *Server) handleRosterGet(cn *session, env signaling.Envelope) {
	if !s.requireEmptyBody(cn, env) {
		return
	}
	members, code := s.rooms.rosterOf(cn.memberID)
	if code != "" {
		cn.fail(env.ID, code)
		return
	}
	cn.resetErrors()
	cn.ack(env.ID, signaling.TypeRosterGet, signaling.Roster{Members: members})
}

func (s *Server) handleMemberKick(cn *session, env signaling.Envelope, ban bool) {
	var req signaling.MemberBanReq
	if ban {
		if !s.body(cn, env, &req) {
			return
		}
	} else {
		var kick signaling.MemberKickReq
		if !s.body(cn, env, &kick) {
			return
		}
		req = signaling.MemberBanReq{MemberID: kick.MemberID, Reason: kick.Reason}
	}
	if !validMemberID(req.MemberID) || !validShortText(req.Reason, maxReasonRunes) {
		cn.fail(env.ID, signaling.CodeInvalidArgument)
		return
	}
	if code := s.rooms.evict(cn.memberID, req.MemberID, req.Reason, ban, ban && req.Permanent); code != "" {
		cn.fail(env.ID, code)
		return
	}
	cn.resetErrors()
	requestType := signaling.TypeMemberKick
	if ban {
		requestType = signaling.TypeMemberBan
	}
	cn.ack(env.ID, requestType, struct{}{})
}

func (s *Server) handleMemberUnban(cn *session, env signaling.Envelope) {
	var req signaling.MemberUnbanReq
	if !s.body(cn, env, &req) {
		return
	}
	if !validMemberID(req.MemberID) {
		cn.fail(env.ID, signaling.CodeInvalidArgument)
		return
	}
	if code := s.rooms.unban(cn.memberID, req.MemberID); code != "" {
		cn.fail(env.ID, code)
		return
	}
	cn.resetErrors()
	cn.ack(env.ID, signaling.TypeMemberUnban, struct{}{})
}

func (s *Server) handleMemberRole(cn *session, env signaling.Envelope) {
	var req signaling.MemberRoleReq
	if !s.body(cn, env, &req) {
		return
	}
	if !validMemberID(req.MemberID) {
		cn.fail(env.ID, signaling.CodeInvalidArgument)
		return
	}
	// "owner" is never accepted: ownership only ever moves with room_create.
	if req.Role != signaling.RoleAdmin && req.Role != signaling.RoleMember {
		cn.fail(env.ID, signaling.CodeInvalidArgument)
		return
	}
	if code := s.rooms.setRole(cn.memberID, req.MemberID, req.Role); code != "" {
		cn.fail(env.ID, code)
		return
	}
	cn.resetErrors()
	cn.ack(env.ID, signaling.TypeMemberRole, struct{}{})
}

// handlePing answers a client's own RTT probe. The timestamp is microseconds
// since the epoch because that is what the client subtracts from its clock to get
// the number it publishes as rtt.
func (s *Server) handlePing(cn *session, env signaling.Envelope) {
	var p signaling.Ping
	if !s.body(cn, env, &p) {
		return
	}
	if p.TS <= 0 {
		p.TS = time.Now().UnixMicro()
	}
	cn.resetErrors()
	cn.pushFrame(signaling.Envelope{
		Type: signaling.TypePong,
		ID:   env.ID,
		Data: jsonPayload(p),
	})
}

// body decodes a request payload, refusing anything that is not an object.
func (s *Server) body(cn *session, env signaling.Envelope, dst any) bool {
	if len(env.Data) == 0 {
		cn.fail(env.ID, signaling.CodeBadFrame)
		return false
	}
	if err := json.Unmarshal(env.Data, dst); err != nil {
		cn.fail(env.ID, signaling.CodeBadFrame)
		return false
	}
	return true
}

// requireEmptyBody accepts the frames that carry no fields but must still carry
// an object, which is what keeps `{"type":"room_leave","data":{}}` and
// `{"type":"room_leave"}` from being two different protocols.
func (s *Server) requireEmptyBody(cn *session, env signaling.Envelope) bool {
	if len(env.Data) == 0 {
		return true
	}
	var probe map[string]any
	if err := json.Unmarshal(env.Data, &probe); err != nil {
		cn.fail(env.ID, signaling.CodeBadFrame)
		return false
	}
	return true
}

func (s *Server) parseRoomSpec(req signaling.RoomCreateReq) (roomSpec, string) {
	var spec roomSpec
	name := strings.TrimSpace(req.Name)
	if !validShortText(name, maxNameRunes) || name == "" {
		return spec, signaling.CodeInvalidArgument
	}
	subnet, err := parseSubnet(req.Subnet)
	if err != nil {
		return spec, signaling.CodeInvalidArgument
	}
	if req.PSK == "" || len([]rune(req.PSK)) > maxPSKRunes {
		// Unlike psk_rotate there is no ack field to hand a generated password
		// back in, so an empty PSK here could never be shared with anyone.
		return spec, signaling.CodeInvalidArgument
	}
	if len(req.Transport) > maxStringLenNAT || strings.TrimSpace(req.Transport) != req.Transport {
		return spec, signaling.CodeInvalidArgument
	}
	spec.MaxMembers = req.MaxMembers
	if spec.MaxMembers <= 0 {
		spec.MaxMembers = defaultMaxMembers
	}
	if spec.MaxMembers > maxMembersLimit {
		return spec, signaling.CodeInvalidArgument
	}
	spec.Name = name
	spec.Subnet = subnet
	spec.PSK = req.PSK
	spec.AllowRelay = req.AllowRelay
	spec.Transport = req.Transport
	spec.ReadonlyShare = req.ReadonlyAddr
	return spec, ""
}

// parseSubnet accepts an IPv4 CIDR with room for more members than the protocol
// will ever carry. A /30 or smaller cannot hold an owner plus a guest, and an
// IPv6 subnet has no tun_ip semantics in this version of the document.
func parseSubnet(raw string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("signalsrv: parse subnet: %w", err)
	}
	if !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 30 {
		return netip.Prefix{}, fmt.Errorf("signalsrv: subnet %s is not a usable IPv4 range", raw)
	}
	return p.Masked(), nil
}

func validUsername(s string) bool {
	if s == "" || len([]rune(s)) > maxUsernameRunes {
		return false
	}
	// A space inside a username would make "alice" and "alice " two accounts in a
	// way nobody can see in the UI, and control characters are never intended.
	if strings.ContainsAny(s, " \t") {
		return false
	}
	return !hasControl(s)
}

func validNickname(s string) bool {
	return s == "" || (len([]rune(s)) <= maxNicknameRunes && !hasControl(s))
}

func validShortText(s string, maxRunes int) bool {
	return s == "" || (len([]rune(s)) <= maxRunes && !hasControl(s))
}

// validMemberID pins the id shape §3 promises (M-<n>) so it is safe as a map key
// and cannot smuggle whitespace or punctuation into logs and rosters.
func validMemberID(s string) bool {
	if !strings.HasPrefix(s, "M-") || len(s) > 16 {
		return false
	}
	for _, r := range s[2:] {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return len(s) > 2
}

func validOpaque(s string, maxChars int) bool {
	if s == "" {
		return true
	}
	return len(s) <= maxChars && !hasControl(s)
}

func validAddrList(addrs []string) bool {
	if len(addrs) > maxAddrsPerPresence {
		return false
	}
	for _, a := range addrs {
		if !validOpaque(a, maxAddrLen) {
			return false
		}
	}
	return true
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
		if r == unicode.ReplacementChar && s != "\uFFFD" {
			// Decoding garbage in from a hostile client must not become a roster
			// entry that looks like a valid name.
			return true
		}
	}
	return false
}

// pskEqual compares room passwords without leaking their length or contents
// through a timing side channel. The password is not secret from the server
// (§4.1), but it is secret from whoever can watch the process.
func pskEqual(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }
