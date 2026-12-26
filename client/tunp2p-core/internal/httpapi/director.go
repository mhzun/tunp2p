// Package httpapi is the loopback-only HTTP and WebSocket surface the Python
// shell talks to.
//
// The contract it implements is docs/core-api.md, and it is not ours to change
// unilaterally: launcher.py and the already-shipped frontend bundle both depend
// on the field names, the status codes, and the Chinese error phrases below.
// Nothing in this package knows what a peer, a tunnel, or a room is; the
// engine behind the Director interface does, and this layer only translates.
package httpapi

import (
	"context"
	"encoding/json"
	"time"
)

// State values the tray icon is coloured by. The set is closed because the
// shell maps each one to a specific icon file.
const (
	StateDisconnected = "disconnected"
	StateStarting     = "starting"
	StatePunching     = "punching"
	StateConnected    = "connected"
	StateRelay        = "relay"
	StateError        = "error"
	StateMissing      = "missing"
)

// LoginReq is the body of POST /api/auth/login.
type LoginReq struct {
	Server   string `json:"server"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// CreateRoomReq is the body of POST /api/room/create.
type CreateRoomReq struct {
	Name          string `json:"name"`
	Subnet        string `json:"subnet"`
	PSK           string `json:"psk"`
	MaxMembers    int    `json:"max_members"`
	AllowRelay    *bool  `json:"allow_relay"`
	Transport     string `json:"transport"`
	ReadonlyShare bool   `json:"readonly_share"`
}

// JoinRoomReq is the body of POST /api/room/join. Endpoint is the server the
// shell wants to reach instead of the configured one; it is accepted so the
// login screen's server picker also applies to the room it joins.
type JoinRoomReq struct {
	Code     string `json:"code"`
	PSK      string `json:"psk"`
	Nickname string `json:"nickname"`
	Endpoint string `json:"endpoint"`
}

// StatusView is the object behind GET /api/status, which the frontend polls
// every second and also receives over the WebSocket.
//
// The field set is what the connection page, the tray colour and the traffic
// graph are built from, so a missing field is a visible bug rather than an
// omission.
type StatusView struct {
	State           string `json:"state"`
	RoomID          string `json:"room_id"`
	InviteCode      string `json:"invite_code"`
	Role            string `json:"role"`
	TunIP           string `json:"tun_ip"`
	Subnet          string `json:"subnet"`
	SuggestedSubnet string `json:"suggested_subnet"`
	Nickname        string `json:"nickname"`
	MemberID        string `json:"member_id"`
	Server          string `json:"server"`
	Link            string `json:"link"`
	UptimeSec       int64  `json:"uptime_sec"`
	PeersTotal      int    `json:"peers_total"`
	DirectPeers     int    `json:"direct_peers"`
	DownBps         int64  `json:"down_bps"`
	UpBps           int64  `json:"up_bps"`
	CoreVersion     string `json:"core_version"`
}

// InfoView is GET /api/info: this machine's network picture.
type InfoView struct {
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	LocalIP   string `json:"local_ip"`
	TunIP     string `json:"tun_ip"`
	PublicIP  string `json:"public_ip"`
	NATType   string `json:"nat_type"`
	MTU       int    `json:"mtu"`
	IPv6      string `json:"ipv6"`
	Adapter   string `json:"adapter"`
	Driver    string `json:"driver"`
	Sessions  int    `json:"sessions"`
	Supported bool   `json:"tun_supported"`
}

// MemberView is one row of GET /api/members.
type MemberView struct {
	ID         string  `json:"id"`
	Nickname   string  `json:"nickname"`
	Hostname   string  `json:"hostname"`
	DeviceName string  `json:"device_name"`
	TunIP      string  `json:"tun_ip"`
	LocalIP    string  `json:"local_ip,omitempty"`
	PublicIP   string  `json:"public_ip,omitempty"`
	RTTMS      int64   `json:"rtt_ms"`
	LossPct    float64 `json:"loss_pct"`
	Role       string  `json:"role"`
	Link       string  `json:"link"`
	Path       string  `json:"path,omitempty"`
	Online     bool    `json:"online"`
	LastSeen   int64   `json:"last_seen"`
	TxBytes    uint64  `json:"tx_bytes"`
	RxBytes    uint64  `json:"rx_bytes"`
	PSKBound   bool    `json:"psk_bound"`
}

// SetRoleReq is the body of POST /api/members/{id}/role.
type SetRoleReq struct {
	Role string `json:"role"`
}

// ReasonReq is the body of the kick endpoint.
type ReasonReq struct {
	Reason string `json:"reason"`
}

// BanReq is the body of POST /api/members/{id}/block.
type BanReq struct {
	Permanent bool `json:"permanent"`
}

// ChatMessage is one line of room chat. System lines carry System and no
// sender; the frontend renders them inline without an avatar.
type ChatMessage struct {
	ID       string `json:"id"`
	From     string `json:"from,omitempty"`
	FromName string `json:"from_name,omitempty"`
	Text     string `json:"text"`
	TS       int64  `json:"ts"`
	System   bool   `json:"system,omitempty"`
}

// ShareView is one exported folder, ours or somebody else's.
type ShareView struct {
	ID         string `json:"id"`
	OwnerID    string `json:"owner_id"`
	OwnerName  string `json:"owner_name"`
	Path       string `json:"path"`
	Alias      string `json:"alias"`
	Readonly   bool   `json:"readonly"`
	Online     bool   `json:"online"`
	MountCount int    `json:"mount_count"`
	BytesTotal int64  `json:"bytes_total"`
}

// CreateShareReq is the body of POST /api/shares.
type CreateShareReq struct {
	Path     string `json:"path"`
	Alias    string `json:"alias"`
	Readonly bool   `json:"readonly"`
}

// UpdateShareReq is the body of PUT /api/shares/{id}.
type UpdateShareReq struct {
	Readonly *bool `json:"readonly"`
}

// MountView is one drive letter mapped to a peer's share.
type MountView struct {
	ShareID   string `json:"share_id"`
	Drive     string `json:"drive"`
	Connected bool   `json:"connected"`
	OwnerName string `json:"owner_name"`
	Alias     string `json:"alias"`
	Path      string `json:"path,omitempty"`
	Offline   bool   `json:"offline,omitempty"`
}

// MountReq is the body of POST /api/mounts.
type MountReq struct {
	ShareID string `json:"share_id"`
	Drive   string `json:"drive"`
}

// GameView is one custom game preset. The four built-in presets live in the
// frontend bundle, so the core only carries user-added ones.
type GameView struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Process   string `json:"process"`
	Proto     string `json:"proto"`
	Ports     string `json:"ports"`
	Broadcast bool   `json:"broadcast"`
}

// SettingsView is GET /api/settings. The keys mirror config.json's own tags so
// the frontend can round-trip a single key with PUT.
type SettingsView struct {
	Server        string `json:"server"`
	Nickname      string `json:"nickname"`
	PSK           string `json:"psk"`
	MTU           int    `json:"mtu"`
	PunchTimeout  int    `json:"punch_timeout"`
	UDPPort       int    `json:"udp_port"`
	AllowRelay    bool   `json:"allow_relay"`
	PreferIPv6    bool   `json:"prefer_ipv6"`
	AutoReconnect bool   `json:"auto_reconnect"`
	BlockPlain    bool   `json:"block_unencrypted"`
	GameProfile   string `json:"game_profile"`
	PatchApplied  bool   `json:"patch_applied"`
	AutoFirewall  bool   `json:"auto_firewall"`
	FirewallTUN   bool   `json:"firewall_restrict_to_tun"`
	DNSEnabled    bool   `json:"dns_enabled"`
	DNSSuffix     string `json:"dns_suffix"`
	LogLevel      string `json:"log_level"`
}

// DiagnoseCheck is one row of the diagnostics page. A single check failing
// must not fail the request: the page exists to show which parts work.
type DiagnoseCheck struct {
	Key        string `json:"key"`
	Title      string `json:"title"`
	Status     string `json:"status"`
	Detail     string `json:"detail"`
	Metric     string `json:"metric,omitempty"`
	Suggestion string `json:"suggestion,omitempty"`
	// Fixable marks the rows POST /api/diagnose/fix can repair. The frontend
	// draws the one-click fix button from it; everything else only ever gets
	// guidance text, because a fix that changes more than our own firewall rule
	// and hosts block is the user's decision, not ours.
	Fixable bool `json:"fixable,omitempty"`
}

// DiagnoseView is the body of POST /api/diagnose.
type DiagnoseView struct {
	Summary struct {
		Pass int `json:"pass"`
		Warn int `json:"warn"`
		Fail int `json:"fail"`
	} `json:"summary"`
	Checks []DiagnoseCheck `json:"checks"`
	Done   bool            `json:"done"`
}

// DiagnoseFixView is the body of POST /api/diagnose/fix: what one repair
// attempt did, and the fresh verdict for that row so the page can repaint it
// without re-running the whole self-test.
//
// A failed repair is still HTTP 200 with Fixed=false and a Chinese Detail:
// "could not fix it, because X" is an answer the user can act on, while an
// error status would only surface as a toast.
type DiagnoseFixView struct {
	Key     string `json:"key"`
	Title   string `json:"title"`
	Fixed   bool   `json:"fixed"`
	Status  string `json:"status"`
	Detail  string `json:"detail"`
	Metric  string `json:"metric,omitempty"`
	Message string `json:"message,omitempty"`
}

// TrafficView is the body of GET /api/traffic, whose two arrays are what the
// frontend draws as a line chart.
type TrafficView struct {
	PeriodUp   int64   `json:"period_up"`
	PeriodDown int64   `json:"period_down"`
	PeakUp     int64   `json:"peak_up"`
	PeakDown   int64   `json:"peak_down"`
	TotalUp    int64   `json:"total_up"`
	TotalDown  int64   `json:"total_down"`
	Sessions   int     `json:"sessions"`
	RelayRatio float64 `json:"relay_ratio"`
	Up         []int64 `json:"up"`
	Down       []int64 `json:"down"`
}

// Event is one notification for the WebSocket stream. Kind is the frame's
// "type" field verbatim, so the values are fixed by the contract: status,
// members, chat, shares, mounts, transfer, traffic, room, toast.
type Event struct {
	Kind string `json:"type"`
	Data any    `json:"data"`
}

// Director is everything the local API needs from the engine.
//
// It is one interface rather than a struct of callbacks because the engine
// implements all of it anyway, and a missing method should be a compile error
// in the engine rather than a 501 at runtime after someone renames a field.
type Director interface {
	// Version is the core build string reported in status and /healthz.
	Version() string

	Status() (StatusView, error)
	Info() (InfoView, error)

	Login(ctx context.Context, req LoginReq) (StatusView, error)
	Logout(ctx context.Context) error

	CreateRoom(ctx context.Context, req CreateRoomReq) (StatusView, error)
	JoinRoom(ctx context.Context, req JoinRoomReq) (StatusView, error)
	LeaveRoom(ctx context.Context) error
	RotatePSK(ctx context.Context) (string, error)

	Members() ([]MemberView, error)
	Kick(ctx context.Context, id string, reason string) error
	Ban(ctx context.Context, id string, permanent bool) error
	SetRole(ctx context.Context, id string, role string) error

	ChatHistory(limit int) ([]ChatMessage, error)
	SendChat(text string) (ChatMessage, error)

	Shares() ([]ShareView, error)
	CreateShare(ctx context.Context, req CreateShareReq) (ShareView, error)
	UpdateShare(ctx context.Context, id string, req UpdateShareReq) (ShareView, error)
	DeleteShare(ctx context.Context, id string) error

	Mounts() ([]MountView, error)
	Mount(ctx context.Context, req MountReq) (MountView, error)
	Unmount(ctx context.Context, shareID string) error

	Games() ([]GameView, error)
	AddGame(ctx context.Context, game GameView) (GameView, error)
	DeleteGame(ctx context.Context, id string) error

	Settings() (SettingsView, error)
	// SetSetting applies one key, which is how the frontend saves: it submits a
	// single changed field rather than the whole form.
	SetSetting(ctx context.Context, key string, value json.RawMessage) (SettingsView, error)
	ApplyGameProfile(ctx context.Context, profile string, patch bool) (SettingsView, error)

	Diagnose(ctx context.Context) (DiagnoseView, error)
	// Fix repairs one diagnostics row, identified by its key. It is idempotent
	// and refuses keys it cannot safely repair, answering with guidance text
	// instead of touching the machine.
	Fix(ctx context.Context, key string) (DiagnoseFixView, error)
	Traffic(window string) (TrafficView, error)

	Logs(limit int) ([]string, error)
	LogDump() (string, error)

	// Events is the notification stream the WebSocket hub forwards to the
	// frontend. It is closed when the engine shuts down.
	Events() <-chan Event

	// Shutdown asks the engine to stop, which the core's own signal handler
	// also does. The API must not wait for it: the shell terminates the process
	// six seconds after this returns.
	Shutdown(ctx context.Context) error
}

// nowSeconds is the timestamp unit the frontend expects for last_seen and ts.
// It normalises to seconds because the shell divides by 1000 when it sees a
// value that looks like milliseconds, and seconds are cheaper in a log line.
func nowSeconds() int64 { return time.Now().Unix() }
