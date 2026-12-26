// Package wire defines nothing but the shape of the signalling protocol.
//
// Everything that would make a decision belongs to client.go instead, so that
// swapping the protocol for whatever the production server turns out to
// implement means editing one file. The human-readable contract, including
// every error code and its Chinese phrase, lives in docs/signaling-protocol.md.
package signaling

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Protocol identity. The version is part of the URL path, so a server that has
// moved on rejects this client with a 404 rather than mis-parsing frames.
const (
	// ProtoVersion is the major version carried in the endpoint path.
	ProtoVersion = 1
	// EndpointPath is the WebSocket path for every connection.
	EndpointPath = "/tunp2p/v1/signal"

	// MaxFrameBytes caps one JSON frame. A relayed data-plane frame is under
	// 2 KiB, so hitting this means a peer is sending junk, not tunnel traffic.
	MaxFrameBytes = 65536
	// MaxRelayBytes caps a decoded relayed frame. The data plane fragments
	// below this, so anything larger is not ours.
	MaxRelayBytes = 4096

	// DefaultHeartbeat is how often the server pings.
	DefaultHeartbeat = 20 * time.Second
	// DefaultIdleTimeout is how long either side waits for any frame before
	// declaring the link dead. It is three heartbeats, so a single lost ping
	// does not cause a reconnect storm.
	DefaultIdleTimeout = 60 * time.Second

	// CloseAuthExpired is the close code for a token the server will not accept.
	CloseAuthExpired = 4401
	// CloseIdleTimeout is the close code for a silent peer.
	CloseIdleTimeout = 4408
	// CloseMessageTooBig is RFC 6455's own code for an oversized frame.
	CloseMessageTooBig = 1009
)

// Frame types. Names are the literal strings on the wire; a response is always
// the request type with the "_ack" suffix, which is computed by AckType rather
// than spelled out for each of them.
const (
	TypeLogin        = "login"
	TypeWelcome      = "welcome"
	TypeRoomCreate   = "room_create"
	TypeRoomJoin     = "room_join"
	TypeRoomLeave    = "room_leave"
	TypeRoomRename   = "room_rename"
	TypePSKRotate    = "psk_rotate"
	TypePresence     = "presence"
	TypeRosterGet    = "roster_get"
	TypeMemberKick   = "member_kick"
	TypeMemberBan    = "member_ban"
	TypeMemberUnban  = "member_unban"
	TypeMemberRole   = "member_role"
	TypeRelaySend    = "relay_send"
	TypePing         = "ping"
	TypePong         = "pong"
	TypeError        = "error"
	TypeAckSuffix    = "_ack"
	TypeRoster       = "roster"
	TypeMemberJoin   = "member_join"
	TypeMemberUpdate = "member_updated"
	TypeMemberLeave  = "member_leave"
	TypeRoomClosed   = "room_closed"
	TypePSKUpdated   = "psk_updated"
	TypeRelayRecv    = "relay_recv"
	TypeKicked       = "kicked"
)

// AckType is the frame type the server uses to answer a request.
func AckType(requestType string) string { return requestType + TypeAckSuffix }

// Roles, as the server reports them. Owner is only ever the creator.
const (
	RoleOwner  = "owner"
	RoleAdmin  = "admin"
	RoleMember = "member"
)

// Envelope is every frame on the wire.
//
// Data stays raw because a client that has to understand a new event type
// before it can read the envelope would refuse to connect to a server that
// adds one; deferring the decode means unknown types are logged and skipped.
type Envelope struct {
	Type string          `json:"type"`
	ID   string          `json:"id,omitempty"`
	Data json.RawMessage `json:"data,omitempty"`
	Err  *Failure        `json:"error,omitempty"`
}

// Failure is the error body. Code is stable and is what the local HTTP layer
// maps to a status; Message is the Chinese phrase shown to the user.
type Failure struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (f *Failure) Error() string {
	if f == nil {
		return ""
	}
	if f.Message != "" {
		return f.Message
	}
	return f.Code
}

// HTTPStatus maps a signalling error code onto the local API status the shell
// expects. Defaulting to 500 rather than 400 means an unrecognised code from a
// newer server surfaces as a server problem instead of silently blaming the
// user's input.
func (f *Failure) HTTPStatus() int {
	switch f.Code {
	case CodeBadFrame, CodeUnknownType, CodeInvalidArgument:
		return 400
	case CodeAuthRequired, CodeAuthFailed, CodeAuthExpired:
		return 401
	case CodePermissionDenied, CodePSKMismatch, CodeBanned:
		return 403
	case CodeRoomNotFound:
		return 404
	case CodeFrameTooLarge:
		return 413
	case CodeRateLimited:
		return 429
	case CodeNotInRoom, CodeAlreadyInRoom, CodeRoomFull, CodeMemberOffline, CodeRelayDisabled:
		return 409
	default:
		return 500
	}
}

// IsAuth reports an error that means the session is no longer usable, which is
// the one class the client must not retry through: it has to drop the token and
// ask the user to log in again.
func (f *Failure) IsAuth() bool {
	switch f.Code {
	case CodeAuthRequired, CodeAuthFailed, CodeAuthExpired:
		return true
	default:
		return false
	}
}

// Error codes from docs/signaling-protocol.md §8.
const (
	CodeBadFrame         = "bad_frame"
	CodeUnknownType      = "unknown_type"
	CodeInvalidArgument  = "invalid_argument"
	CodeAuthRequired     = "auth_required"
	CodeAuthFailed       = "auth_failed"
	CodeAuthExpired      = "auth_expired"
	CodePermissionDenied = "permission_denied"
	CodePSKMismatch      = "psk_mismatch"
	CodeBanned           = "banned"
	CodeRoomNotFound     = "room_not_found"
	CodeNotInRoom        = "not_in_room"
	CodeAlreadyInRoom    = "already_in_room"
	CodeRoomFull         = "room_full"
	CodeMemberOffline    = "member_offline"
	CodeRelayDisabled    = "relay_disabled"
	CodeRateLimited      = "relay_rate_limited"
	CodeFrameTooLarge    = "frame_too_large"
	CodeInternal         = "internal"
)

// LoginReq is the only frame usable before a session exists.
type LoginReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Nickname string `json:"nickname,omitempty"`
}

// LoginAck carries the token every later reconnect is authenticated with.
type LoginAck struct {
	Token        string `json:"token"`
	ExpiresAt    int64  `json:"token_expires_at"`
	MemberID     string `json:"member_id"`
	Nickname     string `json:"nickname"`
	ServerTime   int64  `json:"server_time"`
	RebindDevice string `json:"device_id,omitempty"`
}

// Member is one room member as the server sees them.
//
// The addresses are candidate material for hole punching, nothing more: the
// server has proved only that a WebSocket arrived from observed_addr. Whether
// the identity behind static_pub is real is decided by the data-plane
// handshake, which binds the room password into the keys.
type Member struct {
	MemberID   string   `json:"member_id"`
	Nickname   string   `json:"nickname"`
	Hostname   string   `json:"hostname"`
	DeviceName string   `json:"device_name"`
	Role       string   `json:"role"`
	StaticPub  string   `json:"static_pub"`
	TunIP      string   `json:"tun_ip"`
	LocalAddrs []string `json:"local_addrs,omitempty"`
	PublicV4   string   `json:"public_v4,omitempty"`
	PublicV6   string   `json:"public_v6,omitempty"`
	Observed   string   `json:"observed_addr,omitempty"`
	NATType    string   `json:"nat_type,omitempty"`
	Online     bool     `json:"online"`
	LastSeen   int64    `json:"last_seen"`
}

// StaticKey decodes the base64 identity. A server that mangles it is caught by
// the handshake, not here, so a decode failure is reported as a plain error the
// caller can log rather than a reason to refuse the whole roster.
func (m Member) StaticKey() ([]byte, error) {
	if m.StaticPub == "" {
		return nil, fmt.Errorf("成员 %s 没有公钥", m.MemberID)
	}
	key, err := base64.StdEncoding.DecodeString(m.StaticPub)
	if err != nil {
		return nil, fmt.Errorf("成员 %s 的公钥无法解析: %w", m.MemberID, err)
	}
	return key, nil
}

// Room is the room document the server keeps and hands out.
type Room struct {
	ID            string   `json:"room_id"`
	Code          string   `json:"invite_code"`
	Name          string   `json:"name"`
	OwnerID       string   `json:"owner_id"`
	Subnet        string   `json:"subnet"`
	MaxMembers    int      `json:"max_members"`
	AllowRelay    bool     `json:"allow_relay"`
	Transport     string   `json:"transport,omitempty"`
	ReadonlyAddr  bool     `json:"readonly_share"`
	PSKGeneration int      `json:"psk_generation"`
	Members       []Member `json:"members"`
}

// RoomCreateReq asks the server to host a room. The password travels in clear
// text over TLS because the server must be able to reject a wrong one; see the
// note on rotation in the protocol document for what that does and does not
// protect against.
type RoomCreateReq struct {
	Name         string `json:"name"`
	Subnet       string `json:"subnet"`
	PSK          string `json:"psk,omitempty"`
	MaxMembers   int    `json:"max_members"`
	AllowRelay   bool   `json:"allow_relay"`
	Transport    string `json:"transport,omitempty"`
	ReadonlyAddr bool   `json:"readonly_share"`
}

// RoomJoinReq joins by invite code. Nickname is what other members see and is
// chosen per room, not per account.
type RoomJoinReq struct {
	Code     string `json:"code"`
	PSK      string `json:"psk,omitempty"`
	Nickname string `json:"nickname,omitempty"`
}

// RoomRenameReq is owner/admin only.
type RoomRenameReq struct {
	Name string `json:"name"`
}

// RoomLeaveReq has no fields; the empty body keeps the frame shape uniform.
type RoomLeaveReq struct{}

// PSKRotateReq installs a new room password. An empty PSK field means "generate
// one for me", which is what the rotate button in the shell does.
type PSKRotateReq struct {
	PSK string `json:"psk,omitempty"`
}

// PSKRotateAck returns the value now in force so the owner can share it.
type PSKRotateAck struct {
	PSK           string `json:"psk"`
	PSKGeneration int    `json:"psk_generation"`
}

// PSKUpdated is pushed to every other member when the password changes.
type PSKUpdated struct {
	PSK           string `json:"psk"`
	PSKGeneration int    `json:"psk_generation"`
}

// PresenceReq is how the client reports what it learned about its own network.
// It is sent after STUN finishes and again whenever an address changes; the
// server stores it verbatim and rebroadcasts it as member_updated.
type PresenceReq struct {
	Nickname   string   `json:"nickname,omitempty"`
	DeviceName string   `json:"device_name,omitempty"`
	Hostname   string   `json:"hostname,omitempty"`
	OS         string   `json:"os,omitempty"`
	StaticPub  string   `json:"static_pub"`
	LocalAddrs []string `json:"local_addrs,omitempty"`
	PublicV4   string   `json:"public_v4,omitempty"`
	PublicV6   string   `json:"public_v6,omitempty"`
	NATType    string   `json:"nat_type,omitempty"`
}

// RosterGetReq asks for the whole member list, used after a reconnect when the
// client cannot tell which events it missed.
type RosterGetReq struct{}

// Roster is the full member list. Everything on the client side treats the
// roster as authoritative and replaces its peer table with it, because an
// incremental update that was missed during a reconnect would otherwise stick.
type Roster struct {
	Members []Member `json:"members"`
}

// MemberChange wraps the single-member events.
type MemberChange struct {
	Member Member `json:"member"`
}

// MemberKickReq removes a member for this session.
type MemberKickReq struct {
	MemberID string `json:"member_id"`
	Reason   string `json:"reason,omitempty"`
}

// MemberBanReq removes a member and refuses the next join. Permanent bans
// survive a restart in the reference server; the field exists so a temporary
// ban can be added without changing the frame.
type MemberBanReq struct {
	MemberID  string `json:"member_id"`
	Permanent bool   `json:"permanent"`
	Reason    string `json:"reason,omitempty"`
}

// MemberUnbanReq lifts a ban.
type MemberUnbanReq struct {
	MemberID string `json:"member_id"`
}

// MemberRoleReq promotes or demotes. The server never accepts "owner" here:
// ownership moves only with room_create.
type MemberRoleReq struct {
	MemberID string `json:"member_id"`
	Role     string `json:"role"`
}

// RelaySendReq carries one data-plane frame the direct path could not deliver.
// Frame is base64 of the complete UDP packet, headers included, so the server
// has nothing to interpret and nothing to decrypt.
type RelaySendReq struct {
	To    string `json:"to"`
	Frame string `json:"frame"`
}

// RelayRecvReq is the receiving half. From is what the server claims about the
// source; the data plane compares it against the sender id inside the frame and
// drops the packet on a mismatch, which is what stops a relay from putting
// words in a member's mouth.
type RelayRecvReq struct {
	From  string `json:"from"`
	Frame string `json:"frame"`
}

// FrameBytes decodes a relayed frame, enforcing the size cap from the protocol
// before any copy of attacker-controlled length happens.
func FrameBytes(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("中继帧无法解析: %w", err)
	}
	if len(raw) == 0 || len(raw) > MaxRelayBytes {
		return nil, fmt.Errorf("中继帧长度 %d 不合法", len(raw))
	}
	return raw, nil
}

// EncodeFrame is the mirror of FrameBytes.
func EncodeFrame(raw []byte) string { return base64.StdEncoding.EncodeToString(raw) }

// EncodeKey is how an X25519 public key is written to the wire.
func EncodeKey(pub []byte) string { return base64.StdEncoding.EncodeToString(pub) }

// Welcome is the first frame after authentication.
type Welcome struct {
	ServerVersion string `json:"server_version"`
	ProtoVersion  int    `json:"proto_version"`
	MemberID      string `json:"member_id"`
	Nickname      string `json:"nickname"`
	Token         string `json:"token,omitempty"`
	TokenExpireAt int64  `json:"token_expires_at,omitempty"`

	// Room is the room this member still holds a seat in, which is how a
	// reconnect after a network blip resumes a session without the user
	// having to join again.
	Room *Room `json:"room,omitempty"`

	HeartbeatSeconds int      `json:"heartbeat_seconds"`
	MaxFrameBytes    int      `json:"max_frame_bytes"`
	Features         Features `json:"features"`
}

// Features lets the server take a capability away without a protocol change.
type Features struct {
	Relay   *bool `json:"relay,omitempty"`
	IPv6    *bool `json:"ipv6,omitempty"`
	ChatLog *bool `json:"chat_log,omitempty"`
}

// RelayAllowed reports whether the server will carry relayed frames at all. A
// missing field means yes: an older server that never mentions it is otherwise
// indistinguishable from one that has turned the feature off.
func (f Features) RelayAllowed() bool { return f.Relay == nil || *f.Relay }

// Ping carries the sender's clock so the peer can answer with the same value
// and the requester can measure round trip without trusting any bookkeeping.
type Ping struct {
	TS int64 `json:"ts"`
}

// RoomClosed is broadcast when a room stops existing.
type RoomClosed struct {
	Reason string `json:"reason"`
	RoomID string `json:"room_id,omitempty"`
}

// Kicked is sent to the member being removed, before their socket closes.
type Kicked struct {
	Reason   string `json:"reason,omitempty"`
	Banned   bool   `json:"banned"`
	RoomID   string `json:"room_id,omitempty"`
	Operator string `json:"operator,omitempty"`
}

// ValidInviteCode guards the code before it is used as a lookup key. The
// alphabet deliberately drops 0/O and 1/I because these codes are read out loud
// over a voice channel.
func ValidInviteCode(s string) bool {
	const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	parts := strings.Split(s, "-")
	if len(parts) != 2 || len(parts[0]) != 4 || len(parts[1]) != 4 {
		return false
	}
	for _, part := range parts {
		for _, r := range part {
			if !strings.ContainsRune(alphabet, r) {
				return false
			}
		}
	}
	return true
}

// decodeInto unmarshals an envelope payload into dst.
func decodeInto(env Envelope, dst any) error {
	if len(env.Data) == 0 {
		return fmt.Errorf("信令帧 %s 缺少 data", env.Type)
	}
	if err := json.Unmarshal(env.Data, dst); err != nil {
		return fmt.Errorf("信令帧 %s 解析失败: %w", env.Type, err)
	}
	return nil
}

// mustJSON never fails for the types in this file, but a panic-free encode is
// still worth having at a boundary where a bad field would otherwise be
// silently dropped on the floor.
func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}
