package signal

import "encoding/json"

// Message is the JSON envelope for every websocket frame.
//
//	client -> server: { "type": "...", "seq": 12, "token": "<jwt access>", "data": {...} }
//	server -> client: { "type": "...", "seq": 12, "data": {...} }
type Message struct {
	Type  string          `json:"type"`
	Seq   int64           `json:"seq,omitempty"`
	Token string          `json:"token,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

func newMessage(typ string, seq int64, data any) Message {
	var raw json.RawMessage
	if data != nil {
		if b, err := json.Marshal(data); err == nil {
			raw = b
		}
	}
	return Message{Type: typ, Seq: seq, Data: raw}
}

// Message types (client -> server): auth, login, refresh, logout,
// create_room, join_room, leave_room, kick, ban, unban, set_admin,
// unset_admin, transfer_owner, heartbeat, chat, broadcast, diagnose.
//
// Message types (server -> client): auth_ok, auth_failed, login_ok,
// login_failed, refresh_ok, logout_ok, room_created, join_success,
// join_failed, left, kicked, banned, unbanned, peer_joined, peer_left,
// pong, chat, broadcast, diagnose_result, error, unauthorized, transfer_owner,
// set_admin, unset_admin, unban.
const (
	tAuth          = "auth"
	tAuthOK        = "auth_ok"
	tAuthFailed    = "auth_failed"
	tLogin         = "login"
	tLoginOK       = "login_ok"
	tLoginFailed   = "login_failed"
	tRefresh       = "refresh"
	tRefreshOK     = "refresh_ok"
	tLogout        = "logout"
	tLogoutOK      = "logout_ok"
	tCreateRoom    = "create_room"
	tRoomCreated   = "room_created"
	tJoinRoom      = "join_room"
	tJoinSuccess   = "join_success"
	tJoinFailed    = "join_failed"
	tLeaveRoom     = "leave_room"
	tLeft          = "left"
	tKick          = "kick"
	tKicked        = "kicked"
	tBan           = "ban"
	tBanned        = "banned"
	tUnban         = "unban"
	tUnbanned      = "unbanned"
	tSetAdmin      = "set_admin"
	tUnsetAdmin    = "unset_admin"
	tTransferOwner = "transfer_owner"
	tPeerJoined    = "peer_joined"
	tPeerLeft      = "peer_left"
	tHeartbeat     = "heartbeat"
	tPong          = "pong"
	tChat          = "chat"
	tBroadcast     = "broadcast"
	tDiagnose      = "diagnose"
	tDiagnoseRes   = "diagnose_result"
	tError         = "error"
	tUnauthorized  = "unauthorized"
)

// Error payload codes returned through the "error" envelope type.
type errPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func errMsg(code, message string) errPayload { return errPayload{Code: code, Message: message} }
