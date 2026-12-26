package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"tunp2p/core/internal/config"
	"tunp2p/core/internal/dnsx"
	"tunp2p/core/internal/httpapi"
	"tunp2p/core/internal/logging"
)

// The MTU range the settings form accepts.
const (
	minMTU = 576
	maxMTU = 9000
)

// gameStore is the user's own LAN-game presets.
//
// The four built-in presets ship inside the frontend bundle, so this file only
// ever holds what the user added; a preset is a label and a port list, and
// nothing here is executed.
type gameStore struct {
	path string
	mu   sync.Mutex
	rows []httpapi.GameView
}

func newGameStore(path string) *gameStore {
	g := &gameStore{path: path}
	g.load()
	return g
}

func (g *gameStore) load() {
	body, err := os.ReadFile(g.path)
	if err != nil {
		return
	}
	var rows []httpapi.GameView
	if err := json.Unmarshal(body, &rows); err != nil {
		return
	}
	g.rows = rows
}

func (g *gameStore) save() error {
	if len(g.rows) == 0 {
		if err := os.Remove(g.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	body, err := json.MarshalIndent(g.rows, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(g.path), 0o700); err != nil {
		return err
	}
	tmp := g.path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, g.path)
}

// Games answers GET /api/games/custom.
func (e *Engine) Games() ([]httpapi.GameView, error) {
	e.games.mu.Lock()
	defer e.games.mu.Unlock()
	out := make([]httpapi.GameView, len(e.games.rows))
	copy(out, e.games.rows)
	return out, nil
}

// AddGame stores one preset. The process name and port list are recorded and
// displayed only: the core never launches a game and never opens a firewall port
// for one, because the tunnel already carries the traffic.
func (e *Engine) AddGame(ctx context.Context, game httpapi.GameView) (httpapi.GameView, error) {
	game.Name = strings.TrimSpace(game.Name)
	game.Process = strings.TrimSpace(game.Process)
	game.Ports = strings.TrimSpace(game.Ports)
	if game.Name == "" || len([]rune(game.Name)) > 40 {
		return httpapi.GameView{}, failf(400, "游戏名称需要是 1 到 40 个字符")
	}
	if game.Process == "" || len(game.Process) > 128 || strings.ContainsAny(game.Process, "\\/|;") {
		return httpapi.GameView{}, failf(400, "进程名不合法")
	}
	if !validPorts(game.Ports) {
		return httpapi.GameView{}, failf(400, "端口列表不合法，例如 6112,14404")
	}
	switch strings.ToUpper(game.Proto) {
	case "TCP", "UDP", "BOTH", "":
		game.Proto = strings.ToUpper(game.Proto)
	default:
		return httpapi.GameView{}, failf(400, "协议只能是 TCP、UDP 或 BOTH")
	}

	e.games.mu.Lock()
	defer e.games.mu.Unlock()
	if len(e.games.rows) >= 64 {
		return httpapi.GameView{}, failf(409, "自定义游戏数量已达上限")
	}
	if game.ID == "" {
		id, err := newGameID()
		if err != nil {
			return httpapi.GameView{}, err
		}
		game.ID = id
	}
	previous := e.games.rows
	e.games.rows = append(append([]httpapi.GameView{}, previous...), game)
	if err := e.games.save(); err != nil {
		e.games.rows = previous
		return httpapi.GameView{}, fmt.Errorf("保存游戏预设失败: %w", err)
	}
	return game, nil
}

// DeleteGame removes one preset by id; the built-in four live in the frontend and
// are not ours to delete.
func (e *Engine) DeleteGame(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return failf(400, "缺少游戏 ID")
	}
	e.games.mu.Lock()
	defer e.games.mu.Unlock()
	kept := make([]httpapi.GameView, 0, len(e.games.rows))
	found := false
	for _, g := range e.games.rows {
		if g.ID == id {
			found = true
			continue
		}
		kept = append(kept, g)
	}
	if !found {
		return failf(404, "游戏预设不存在")
	}
	previous := e.games.rows
	e.games.rows = kept
	if err := e.games.save(); err != nil {
		e.games.rows = previous
		return fmt.Errorf("保存游戏预设失败: %w", err)
	}
	return nil
}

func newGameID() (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("生成游戏 ID 失败: %w", err)
	}
	return "G-" + hex.EncodeToString(b[:]), nil
}

// validPorts accepts a comma separated list of ports and ranges, which is what
// the form collects; it is a display value, so anything odder is refused.
func validPorts(raw string) bool {
	if raw == "" {
		return true
	}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return false
		}
		bounds := strings.Split(part, "-")
		nums := make([]int, 0, len(bounds))
		for _, field := range bounds {
			n, err := strconv.Atoi(strings.TrimSpace(field))
			if err != nil || n < 1 || n > 65535 {
				return false
			}
			nums = append(nums, n)
		}
		if len(nums) == 2 && nums[0] > nums[1] {
			return false
		}
	}
	return true
}

// Settings answers GET /api/settings.
//
// The password is the live one when we are in a room, because that is the value
// the user needs to hand out. Otherwise it is whatever was typed into the form
// this session, which is kept in memory and never written to disk.
func (e *Engine) Settings() (httpapi.SettingsView, error) {
	e.cfgMu.Lock()
	c := e.cfg
	view := httpapi.SettingsView{
		Server:        c.Server,
		Nickname:      c.Nickname,
		MTU:           c.Net.MTU,
		PunchTimeout:  c.Net.PunchTimeoutSeconds,
		UDPPort:       c.Net.UDPPort,
		AllowRelay:    config.Bool(c.Net.AllowServerRelay, true),
		PreferIPv6:    config.Bool(c.Net.AllowIPv6Direct, true),
		AutoReconnect: config.Bool(c.Net.AutoReconnect, true),
		// Both switches are reported as permanently on because the core cannot
		// offer the other state: the data plane is always encrypted, and the SMB
		// rule is always scoped to the virtual adapter.
		BlockPlain:   true,
		FirewallTUN:  true,
		GameProfile:  c.Game.Profile,
		PatchApplied: c.Game.PatchApplied,
		AutoFirewall: config.Bool(c.Sharing.AutoFirewall, true),
		DNSEnabled:   config.Bool(c.DNS.Enabled, true),
		DNSSuffix:    c.DNS.Suffix,
		LogLevel:     c.LogLevel,
	}
	e.cfgMu.Unlock()

	e.mu.RLock()
	view.PSK = e.pskDefault
	link := e.link
	e.mu.RUnlock()
	if link != nil {
		view.PSK = link.psk
	}
	return view, nil
}

// SetSetting applies one key, which is how the frontend saves: it submits the
// single field that changed rather than the whole form.
func (e *Engine) SetSetting(ctx context.Context, key string, value json.RawMessage) (httpapi.SettingsView, error) {
	if e.stopped() {
		return httpapi.SettingsView{}, errStopped
	}
	note, err := e.applySetting(ctx, key, value)
	if err != nil {
		return httpapi.SettingsView{}, err
	}
	if err := e.saveConfig(); err != nil {
		return httpapi.SettingsView{}, err
	}
	if note != "" {
		e.emitToast(note, "info")
	}
	return e.Settings()
}

// applySetting writes one key and returns either an empty string or a toast
// explaining when the change takes effect.
//
// Nothing here holds e.cfgMu across a side effect: the hosts file, the firewall
// and the tunnel all read the settings themselves, and a re-entrant lock would
// turn a save into a deadlock.
func (e *Engine) applySetting(ctx context.Context, key string, raw json.RawMessage) (string, error) {
	switch key {
	case "server":
		server, err := jsonText(raw)
		if err != nil {
			return "", err
		}
		server = strings.TrimSpace(server)
		if server == "" {
			return "", failf(400, "信令服务器地址不能为空")
		}
		e.mu.RLock()
		inRoom := e.link != nil
		e.mu.RUnlock()
		if inRoom {
			return "", failf(409, "切换服务器前请先离开当前房间")
		}
		e.setConfig(func(c *config.Config) { c.Server = server })
		return "服务器地址已更新，下次登录生效", nil

	case "nickname":
		name, err := jsonText(raw)
		if err != nil {
			return "", err
		}
		name = strings.TrimSpace(name)
		if len([]rune(name)) > 24 {
			return "", failf(400, "昵称最长 24 个字符")
		}
		e.setConfig(func(c *config.Config) { c.Nickname = name })
		e.mu.Lock()
		e.nicknameChangeLocked(name)
		e.mu.Unlock()
		return "", nil

	case "psk":
		psk, err := jsonText(raw)
		if err != nil {
			return "", err
		}
		psk = strings.TrimSpace(psk)
		if len(psk) > 128 {
			return "", failf(400, "房间口令过长")
		}
		// The password a room is running on can only be replaced by a rotation,
		// which re-keys every peer; this field is the prefill for the next room.
		e.mu.Lock()
		e.pskDefault = psk
		e.mu.Unlock()
		return "", nil

	case "mtu":
		n, err := jsonInt(raw)
		if err != nil {
			return "", err
		}
		if n < minMTU || n > maxMTU {
			return "", failf(400, "MTU 需要在 %d 到 %d 之间", minMTU, maxMTU)
		}
		e.setConfig(func(c *config.Config) { c.Net.MTU = n })
		return settingWaitsForJoin("MTU"), nil

	case "punch_timeout":
		n, err := jsonInt(raw)
		if err != nil {
			return "", err
		}
		if n < 1 || n > 120 {
			return "", failf(400, "打洞超时需要在 1 到 120 秒之间")
		}
		e.setConfig(func(c *config.Config) { c.Net.PunchTimeoutSeconds = n })
		return settingWaitsForJoin("打洞超时"), nil

	case "udp_port":
		n, err := jsonOptInt(raw)
		if err != nil {
			return "", err
		}
		if n < 0 || n > 65535 {
			return "", failf(400, "端口需要在 1 到 65535 之间")
		}
		e.setConfig(func(c *config.Config) { c.Net.UDPPort = n })
		return settingWaitsForJoin("UDP 端口"), nil

	case "allow_relay":
		v, err := jsonBool(raw)
		if err != nil {
			return "", err
		}
		e.setConfig(func(c *config.Config) { c.Net.AllowServerRelay = &v })
		return settingWaitsForJoin("中继转发"), nil

	case "prefer_ipv6":
		v, err := jsonBool(raw)
		if err != nil {
			return "", err
		}
		e.setConfig(func(c *config.Config) { c.Net.AllowIPv6Direct = &v })
		return settingWaitsForJoin("IPv6 直连"), nil

	case "auto_reconnect":
		v, err := jsonBool(raw)
		if err != nil {
			return "", err
		}
		e.setConfig(func(c *config.Config) { c.Net.AutoReconnect = &v })
		return "断线重连设置将在下次登录后生效", nil

	case "block_unencrypted":
		v, err := jsonBool(raw)
		if err != nil {
			return "", err
		}
		if !v {
			return "", failf(400, "数据面始终使用 ChaCha20-Poly1305 加密，无法关闭")
		}
		return "", nil

	case "auto_firewall":
		v, err := jsonBool(raw)
		if err != nil {
			return "", err
		}
		e.setConfig(func(c *config.Config) { c.Sharing.AutoFirewall = &v })
		if !v {
			// Switching it off means the user is taking over the rule, so the one
			// we added goes away rather than staying behind silently.
			if err := e.shrMgr.DisableFirewall(ctx); err != nil {
				e.log.Warn("firewall rule removal failed", "err", err)
			}
		} else if err := e.armFirewall(ctx); err != nil {
			e.log.Warn("firewall rule update failed", "err", err)
		}
		return "", nil

	case "firewall_restrict_to_tun":
		v, err := jsonBool(raw)
		if err != nil {
			return "", err
		}
		if !v {
			return "", failf(400, "共享规则只能限定在虚拟网卡上，放开等于把 SMB 暴露给局域网")
		}
		return "", nil

	case "dns_enabled":
		v, err := jsonBool(raw)
		if err != nil {
			return "", err
		}
		e.setConfig(func(c *config.Config) { c.DNS.Enabled = &v })
		if v {
			e.syncDNS(ctx)
		} else {
			e.clearDNS(ctx)
		}
		return "", nil

	case "dns_suffix":
		suffix, err := jsonText(raw)
		if err != nil {
			return "", err
		}
		suffix = strings.Trim(strings.TrimSpace(suffix), ".")
		if suffix != "" && !validDNSSuffix(suffix) {
			return "", failf(400, "域名后缀不合法，例如 tunp2p.local")
		}
		e.setConfig(func(c *config.Config) { c.DNS.Suffix = suffix })
		// The suffix is fixed when the manager is built, so a change means a new
		// one over the same file and the same seam.
		shortNames := true
		e.mu.Lock()
		e.dns = dnsx.New(dnsx.Config{
			Path:       e.dns.Path(),
			Suffix:     suffix,
			ShortNames: &shortNames,
		}, e.dnsRunner)
		e.mu.Unlock()
		e.syncDNS(ctx)
		return "", nil

	case "log_level":
		level, err := jsonText(raw)
		if err != nil {
			return "", err
		}
		level = strings.ToLower(strings.TrimSpace(level))
		switch level {
		case "debug", "info", "warn", "error":
		default:
			return "", failf(400, "日志级别只能是 debug、info、warn 或 error")
		}
		e.setConfig(func(c *config.Config) { c.LogLevel = level })
		logging.SetLevel(logging.ParseLevel(level))
		return "", nil

	case "game_profile":
		profile, err := jsonText(raw)
		if err != nil {
			return "", err
		}
		e.setConfig(func(c *config.Config) { c.Game.Profile = strings.TrimSpace(profile) })
		return "", nil

	case "patch_applied":
		v, err := jsonBool(raw)
		if err != nil {
			return "", err
		}
		e.setConfig(func(c *config.Config) { c.Game.PatchApplied = v })
		return "", nil

	default:
		return "", failf(400, "未知的设置项：%s", key)
	}
}

// ApplyGameProfile answers POST /api/settings, which the games page uses to turn
// a preset on or off.
//
// There is no binary to patch: a LAN game's broadcast packets travel the tunnel
// like any other UDP, so the profile records what the user enabled and reports
// the two conditions that genuinely affect it.
func (e *Engine) ApplyGameProfile(ctx context.Context, profile string, patch bool) (httpapi.SettingsView, error) {
	if e.stopped() {
		return httpapi.SettingsView{}, errStopped
	}
	profile = strings.TrimSpace(profile)
	e.cfgMu.Lock()
	e.cfg.Game.Profile = profile
	e.cfg.Game.PatchApplied = profile != "" && patch
	err := e.cfg.Save()
	e.cfgMu.Unlock()
	if err != nil {
		return httpapi.SettingsView{}, fmt.Errorf("保存设置失败: %w", err)
	}
	if profile == "" {
		e.emitToast("已取消游戏模式", "info")
		return e.Settings()
	}

	note := "已启用游戏模式：" + profile
	_, ok := e.currentLink()
	switch {
	case !ok:
		note += "；加入房间后才会在房间内生效"
	case e.directPeers() == 0:
		note += "；当前全部成员走中继，延迟会明显偏高"
	default:
		e.cfgMu.Lock()
		mtu := e.cfg.Net.MTU
		e.cfgMu.Unlock()
		if mtu > 1400 {
			note += "；MTU 较大，广播包丢失时可降到 1350"
		}
	}
	e.emitToast(note, "info")
	e.log.Info("game profile applied", "profile", profile, "patch", patch)
	return e.Settings()
}

// setConfig applies one mutation to the document under the settings lock.
func (e *Engine) setConfig(fn func(*config.Config)) {
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	fn(e.cfg)
}

// saveConfig persists the document with one shared Chinese phrase.
func (e *Engine) saveConfig() error {
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	if err := e.cfg.Save(); err != nil {
		return fmt.Errorf("保存设置失败: %w", err)
	}
	return nil
}

// nicknameChangeLocked pushes a renamed profile into the live room so the next
// presence report carries it. The caller holds e.mu.
func (e *Engine) nicknameChangeLocked(name string) {
	if e.link != nil {
		e.link.nickname = name
	}
}

func settingWaitsForJoin(what string) string {
	return what + "已更新，将在下次加入房间时生效"
}

// validDNSSuffix keeps a stray path or quote out of the hosts file.
func validDNSSuffix(raw string) bool {
	if raw == "" || len(raw) > 128 || strings.ContainsAny(raw, " \t\r\n\"'/\\<>|&;$`") {
		return false
	}
	for _, label := range strings.Split(raw, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i, r := range label {
			alnum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
			if !alnum && r != '-' {
				return false
			}
			if r == '-' && (i == 0 || i == len(label)-1) {
				return false
			}
		}
	}
	return true
}

// The three decoders below exist because the frontend submits a single changed
// field as it appears in its own form: a number input arrives as a JSON number,
// a text input as a string, and an empty port box as either an empty string or a
// missing key.

func jsonText(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil
	}
	var out string
	if err := json.Unmarshal(raw, &out); err == nil {
		return out, nil
	}
	var n json.Number
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&n); err == nil {
		return n.String(), nil
	}
	return "", failf(400, "设置值格式不正确")
}

func jsonBool(raw json.RawMessage) (bool, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return false, nil
	}
	var out bool
	if err := json.Unmarshal(raw, &out); err == nil {
		return out, nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		switch strings.ToLower(strings.TrimSpace(text)) {
		case "1", "true", "on", "yes":
			return true, nil
		case "0", "false", "off", "no", "":
			return false, nil
		}
	}
	return false, failf(400, "设置值需要是布尔类型")
}

func jsonInt(raw json.RawMessage) (int, error) {
	n, err := jsonOptInt(raw)
	if err != nil {
		return 0, err
	}
	if n == 0 && isBlankJSON(raw) {
		return 0, failf(400, "设置值需要是数字")
	}
	return n, nil
}

// jsonOptInt accepts the empty string as zero, which is how the port field says
// "let the system choose".
func jsonOptInt(raw json.RawMessage) (int, error) {
	if isBlankJSON(raw) {
		return 0, nil
	}
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		return n, nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		text = strings.TrimSpace(text)
		if text == "" {
			return 0, nil
		}
		parsed, err := strconv.Atoi(text)
		if err != nil {
			return 0, failf(400, "设置值需要是数字")
		}
		return parsed, nil
	}
	return 0, failf(400, "设置值需要是数字")
}

func isBlankJSON(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	return trimmed == "" || trimmed == "null" || trimmed == `""`
}
