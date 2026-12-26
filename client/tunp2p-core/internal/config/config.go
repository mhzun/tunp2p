// Package config persists the core's settings under %APPDATA%\TunP2P.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultServer is the production signaling host. Port is implicit: 443.
	DefaultServer = "p2p.mhzun.top"
	// DefaultSubnet is the virtual network all members are addressed from.
	DefaultSubnet = "10.0.0.0/24"
	// DefaultAdapterName is the wintun adapter friendly name.
	DefaultAdapterName = "TunP2P"
	// DefaultAPI is the loopback address the local HTTP API binds to.
	DefaultAPI = "127.0.0.1:17899"
	// DefaultMTU leaves room for the tunnel encapsulation overhead.
	DefaultMTU = 1420
	// DefaultPunchTimeoutSeconds is how long one candidate path stays under
	// test before the planner moves to the next one.
	DefaultPunchTimeoutSeconds = 5

	dirName    = "TunP2P"
	fileName   = "config.json"
	schemaVer  = 1
	maxFileLen = 1 << 20
)

// Net holds data-plane and traversal tuning.
type Net struct {
	HeartbeatSeconds    int      `json:"heartbeat_seconds"`
	DeadAfterSeconds    int      `json:"dead_after_seconds"`
	ReconnectMaxSeconds int      `json:"reconnect_max_seconds"`
	ReconnectMaxTries   int      `json:"reconnect_max_tries"`
	STUNServers         []string `json:"stun_servers"`
	MTU                 int      `json:"mtu"`

	// PunchTimeoutSeconds bounds how long one path is knocked on before the
	// planner moves to the next. It is the settings page's "打洞超时".
	PunchTimeoutSeconds int `json:"punch_timeout_seconds"`
	// UDPPort pins the data-plane socket. Zero lets the OS choose; a fixed port
	// is what a peer behind a port-restricted NAT benefits from.
	UDPPort int `json:"udp_port"`

	AllowIPv6Direct  *bool `json:"allow_ipv6_direct,omitempty"`
	AllowLAN         *bool `json:"allow_lan,omitempty"`
	AllowServerRelay *bool `json:"allow_server_relay,omitempty"`
	// AutoReconnect keeps the signalling socket alive between requests, which
	// is what makes staying in a room possible at all.
	AutoReconnect *bool `json:"auto_reconnect,omitempty"`
}

// Sharing holds SMB file-sharing defaults.
type Sharing struct {
	AutoFirewall     *bool  `json:"auto_firewall,omitempty"`
	FirewallOnlyTun  *bool  `json:"firewall_restrict_to_tun,omitempty"`
	DefaultDriveHint string `json:"default_drive_hint,omitempty"`
	BrowseRoot       string `json:"browse_root,omitempty"`
}

// DNS controls the hosts-file virtual name resolution.
type DNS struct {
	Enabled *bool  `json:"enabled,omitempty"`
	Suffix  string `json:"suffix"`
}

// Game records which LAN-game preset the user enabled. The core does not patch
// any game binary: the two fields exist so the settings page can show what is
// active and so the tunnel can be tuned around it.
type Game struct {
	Profile      string `json:"profile,omitempty"`
	PatchApplied bool   `json:"patch_applied"`
}

// Config is the on-disk document.
type Config struct {
	Version      int    `json:"version"`
	Server       string `json:"server"`
	SignalScheme string `json:"signal_scheme"`
	DeviceID     string `json:"device_id"`
	DeviceName   string `json:"device_name"`
	APAddress    string `json:"api_addr"`
	LogLevel     string `json:"log_level"`
	Subnet       string `json:"subnet"`
	Adapter      string `json:"adapter_name"`
	LastUsername string `json:"last_username,omitempty"`
	// Nickname is what other members see. It is chosen per room by the user and
	// remembered here so the next room starts with the same name.
	Nickname  string  `json:"nickname,omitempty"`
	Net       Net     `json:"net"`
	Sharing   Sharing `json:"sharing"`
	DNS       DNS     `json:"dns"`
	Game      Game    `json:"game"`
	UpdatedAt string  `json:"updated_at"`

	path string

	mu   sync.Mutex
	load time.Time
}

// Defaults returns a fully populated config without touching the disk.
func Defaults() *Config {
	yes := true
	host, err := os.Hostname()
	if err != nil {
		host = "tunp2p-node"
	}
	return &Config{
		Version:      schemaVer,
		Server:       DefaultServer,
		SignalScheme: "wss",
		DeviceID:     newDeviceID(),
		DeviceName:   sanitizeName(host),
		APAddress:    DefaultAPI,
		LogLevel:     "info",
		Subnet:       DefaultSubnet,
		Adapter:      DefaultAdapterName,
		Net: Net{
			HeartbeatSeconds:    15,
			DeadAfterSeconds:    90,
			ReconnectMaxSeconds: 30,
			ReconnectMaxTries:   10,
			MTU:                 DefaultMTU,
			PunchTimeoutSeconds: DefaultPunchTimeoutSeconds,
			STUNServers: []string{
				"stun.stunprotocol.org:3478",
				"stun.l.google.com:19302",
				"stun.mhzun.top:3478",
			},
			AllowIPv6Direct:  &yes,
			AllowLAN:         &yes,
			AllowServerRelay: &yes,
			AutoReconnect:    &yes,
		},
		Sharing: Sharing{
			AutoFirewall:    &yes,
			FirewallOnlyTun: &yes,
			BrowseRoot:      "",
		},
		DNS: DNS{Enabled: &yes, Suffix: "tunp2p.local"},
	}
}

// Dir returns %APPDATA%\TunP2P, creating it if needed.
func Dir() (string, error) {
	base, err := appdata()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, dirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create config dir: %w", err)
	}
	return dir, nil
}

func appdata() (string, error) {
	if v := os.Getenv("TUNP2P_CONFIG_DIR"); v != "" {
		return filepath.Abs(v)
	}
	if v := os.Getenv("APPDATA"); v != "" {
		return v, nil
	}
	if v := os.Getenv("USERPROFILE"); v != "" {
		return filepath.Join(v, "AppData", "Roaming"), nil
	}
	return "", errors.New("cannot locate %APPDATA%")
}

// Load reads the config, filling any absent field from Defaults().
// A missing file is not an error: defaults are returned and written back.
func Load() (*Config, error) {
	dir, err := Dir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, fileName)
	dflt := Defaults()

	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		c := dflt
		c.path = path
		c.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		if err := c.Save(); err != nil {
			return nil, err
		}
		return c, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if len(b) > maxFileLen {
		return nil, fmt.Errorf("config file too large (%d bytes)", len(b))
	}

	// The stored document is unmarshalled on top of a fresh Defaults(), so any
	// field the file predates keeps its default instead of becoming zero.
	c := dflt
	if err := json.Unmarshal(b, c); err != nil {
		// Corrupt config must not brick the app; keep a copy and reset.
		quarantine := path + ".corrupt-" + time.Now().Format("20060102T150405")
		_ = os.Rename(path, quarantine)
		nc := Defaults()
		nc.path = path
		if err := nc.Save(); err != nil {
			return nil, err
		}
		return nc, nil
	}
	c.path = path
	c.normalize()
	return c, nil
}

// normalize repairs values that may have come from an older or hand-edited file.
func (c *Config) normalize() {
	if c.Version == 0 {
		c.Version = schemaVer
	}
	if strings.TrimSpace(c.Server) == "" {
		c.Server = DefaultServer
	}
	c.Server = sanitizeHost(c.Server)
	switch c.SignalScheme {
	case "ws", "wss":
	default:
		c.SignalScheme = "wss"
	}
	if c.DeviceID == "" || !deviceIDRe.MatchString(c.DeviceID) {
		c.DeviceID = newDeviceID()
	}
	if c.DeviceName == "" {
		c.DeviceName = "tunp2p-node"
	}
	if c.APAddress == "" {
		c.APAddress = DefaultAPI
	}
	// The tunnel builds every address from this prefix, so a value that does
	// not parse has to be caught here rather than in the data plane, where the
	// failure would surface as a room that will not join.
	if _, err := netip.ParsePrefix(c.Subnet); err != nil {
		c.Subnet = DefaultSubnet
	}
	if c.Adapter == "" {
		c.Adapter = DefaultAdapterName
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	n := &c.Net
	if n.HeartbeatSeconds <= 0 || n.HeartbeatSeconds > 300 {
		n.HeartbeatSeconds = 15
	}
	// Dead window must stay comfortably above the heartbeat interval.
	if n.DeadAfterSeconds < n.HeartbeatSeconds*2 || n.DeadAfterSeconds > 3600 {
		n.DeadAfterSeconds = 90
	}
	if n.ReconnectMaxSeconds <= 0 || n.ReconnectMaxSeconds > 600 {
		n.ReconnectMaxSeconds = 30
	}
	if n.ReconnectMaxTries <= 0 || n.ReconnectMaxTries > 100 {
		n.ReconnectMaxTries = 10
	}
	if n.MTU < 576 || n.MTU > 1500 {
		n.MTU = DefaultMTU
	}
	if len(n.STUNServers) == 0 {
		n.STUNServers = Defaults().Net.STUNServers
	}
	if n.PunchTimeoutSeconds <= 0 || n.PunchTimeoutSeconds > 120 {
		n.PunchTimeoutSeconds = DefaultPunchTimeoutSeconds
	}
	// A pinned port outside the unprivileged range would make every room join
	// fail with a bind error the user cannot explain.
	if n.UDPPort < 0 || n.UDPPort > 65535 {
		n.UDPPort = 0
	}
	if c.Nickname != "" {
		c.Nickname = sanitizeName(c.Nickname)
	}
	if c.DNS.Suffix == "" {
		c.DNS.Suffix = "tunp2p.local"
	}
}

// Save writes atomically: temp file in the same directory, then rename.
func (c *Config) Save() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.path == "" {
		return errors.New("config: path not resolved")
	}
	c.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	if err := os.Rename(tmp, c.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace config: %w", err)
	}
	return nil
}

// Path reports the file the config is backed by.
func (c *Config) Path() string { return c.path }

var (
	deviceIDRe  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	badNameChar = regexp.MustCompile(`[^\w.\- ]+`)
	badHostChar = regexp.MustCompile(`[^A-Za-z0-9.\-:]`)
	roomCodeRe  = regexp.MustCompile(`^[A-Za-z0-9_\-]{1,32}$`)
)

func newDeviceID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// A device id collision here is survivable, and failing to start the
		// whole core over a transient CSPRNG error is worse.
		return "dev-" + hex.EncodeToString([]byte(fmt.Sprint(time.Now().UnixNano())))
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func sanitizeName(s string) string {
	s = badNameChar.ReplaceAllString(s, "")
	s = strings.TrimSpace(s)
	if s == "" {
		return "tunp2p-node"
	}
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// sanitizeHost strips scheme, path and port, leaving a bare hostname.
func sanitizeHost(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	s = badHostChar.ReplaceAllString(s, "")
	return s
}

// ValidRoomCode guards against injection into signaling payloads and SMB names.
func ValidRoomCode(s string) bool { return roomCodeRe.MatchString(s) }

// Bool dereferences an optional flag with a default.
func Bool(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// SetBool assigns an optional flag.
func (c *Config) SetBool(field string, v bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := &v
	switch field {
	case "dns.enabled":
		c.DNS.Enabled = p
	case "sharing.auto_firewall":
		c.Sharing.AutoFirewall = p
	case "sharing.firewall_only_tun":
		c.Sharing.FirewallOnlyTun = p
	case "net.allow_ipv6_direct":
		c.Net.AllowIPv6Direct = p
	case "net.allow_lan":
		c.Net.AllowLAN = p
	case "net.allow_server_relay":
		c.Net.AllowServerRelay = p
	case "net.auto_reconnect":
		c.Net.AutoReconnect = p
	default:
		return fmt.Errorf("config: unknown bool field %q", field)
	}
	return nil
}
