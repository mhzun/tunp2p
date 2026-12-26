// Package share publishes local folders over SMB to the room and maps the
// shares other members publish.
//
// Two rules shape everything here.
//
// The first is that a value never reaches the command line. A share alias, a
// folder name or a peer nickname is attacker-controlled: it arrives from another
// machine on the virtual network. winexec therefore passes every value through
// the child process's environment, and the scripts below read $env:NAME. A test
// asserts that no user-supplied string appears in a script body.
//
// The second is that SMB is only exposed on the virtual interface. Requirement 8
// asks for a firewall rule scoped to the TUN adapter, and that scope is the
// reason a share can be opened to Everyone at all: the only machine that can
// reach TCP/445 is one the room's PSK already admitted.
package share

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"tunp2p/core/internal/logging"
	"tunp2p/core/internal/winexec"
)

// NamePrefix marks a share as ours. Everything the manager lists, updates or
// removes is inside that namespace, so a user's own share is never touched.
const NamePrefix = "TunP2P-"

// FirewallRule is the single rule this package owns. Deleting by name is
// idempotent, which matters because the core can be restarted by the shell while
// the rule is still in place.
const FirewallRule = "TunP2P-SMB"

// maxAliasRunes bounds what the members list can render.
const maxAliasRunes = 32

var (
	ErrShareNotFound = errors.New("共享不存在")
	ErrMountNotFound = errors.New("该共享尚未映射")
	ErrDriveBusy     = errors.New("盘符已被占用")
	ErrPathNotFound  = errors.New("共享路径不存在")
	ErrNotDirectory  = errors.New("共享路径必须是文件夹")
	ErrBadAlias      = errors.New("共享名称不合法")
	ErrBadDrive      = errors.New("盘符不合法")
	ErrTooManyShares = errors.New("共享数量已达上限")

	// ErrPathOutsideVolume would let one member read a system volume, so it is
	// refused before any command runs.
	ErrPathOutsideVolume = errors.New("不能共享系统根目录或受保护路径")
)

// maxShares bounds what one client exports. A room member who publishes a hundred
// folders is either confused or probing.
const maxShares = 32

// shareNameRe is the shape this package generates: a prefix plus a short random
// hex id. SMB names allow far more than this, and the tight shape is what makes
// the value safe to splice into a UNC path.
var shareNameRe = regexp.MustCompile(`^TunP2P-[0-9a-f]{8}$`)

// forbiddenAlias catches the characters SMB paths use as structure. An alias
// never becomes part of a path, but it is stored, displayed and broadcast, so it
// is filtered anyway.
var forbiddenAlias = regexp.MustCompile(`[\\/:*?"<>|]`)

// protectedPaths are the volumes a share must never point at.
var protectedPaths = []string{
	`C:\Windows`,
	`C:\Program Files`,
	`C:\Program Files (x86)`,
}

// Share is one folder this machine exports.
type Share struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Path     string `json:"path"`
	Alias    string `json:"alias"`
	Readonly bool   `json:"readonly"`

	CreatedAt time.Time `json:"created_at"`

	// MountCount and BytesTotal are what the shares page shows. Windows reports
	// neither cheaply, so they are filled in by the caller that has the data.
	MountCount int   `json:"mount_count"`
	BytesTotal int64 `json:"bytes_total"`
}

// Mount is one remote share this machine mapped to a drive letter.
type Mount struct {
	ShareID  string `json:"share_id"`
	Drive    string `json:"drive"`
	Hostname string `json:"hostname"`
	Alias    string `json:"alias"`
	OwnerID  string `json:"owner_id"`

	Connected bool `json:"connected"`
}

// MountReq is what the interface asks for when it maps a peer's share.
type MountReq struct {
	ShareID  string
	Host     netip.Addr
	Share    string // the generated SMB name, e.g. TunP2P-1f3c0a9b
	Drive    string
	Alias    string
	OwnerID  string
	Hostname string
}

// Runner executes the helper commands. Production uses winexec; a test records.
type Runner interface {
	PowerShell(ctx context.Context, script string, env winexec.Env) (winexec.Result, error)
	Netsh(ctx context.Context, args ...string) (winexec.Result, error)
}

// winexecRunner is the production implementation.
type winexecRunner struct{}

func (winexecRunner) PowerShell(ctx context.Context, script string, env winexec.Env) (winexec.Result, error) {
	return winexec.PowerShell(ctx, script, env)
}

func (winexecRunner) Netsh(ctx context.Context, args ...string) (winexec.Result, error) {
	return winexec.Netsh(ctx, args...)
}

// DefaultRunner is the runner the core uses.
func DefaultRunner() Runner { return winexecRunner{} }

// Config locates the registry file and names the virtual interface.
type Config struct {
	// Registry is a JSON file under the core's data directory that records the
	// shares this machine publishes. Windows has no place to put the alias, so the
	// file is the source of truth for what the interface shows.
	Registry string
	// Adapter is the TUN interface's alias; the firewall rule is scoped to it.
	Adapter string
	// AllowGuestAccess makes the client accept a share that presents no
	// credentials, which is what a private virtual network amounts to. Setting it
	// writes one HKLM value and is the documented trade-off of requirement 8.
	AllowGuestAccess bool
}

// Manager owns the local shares, the mapped drives and the firewall rule.
type Manager struct {
	cfg  Config
	cmd  Runner
	log  *logging.Logger
	now  func() time.Time
	mu   sync.Mutex
	regs map[string]Share
}

// New returns a manager that persists its registry under cfg.Registry.
func New(cfg Config, cmd Runner) *Manager {
	if cmd == nil {
		cmd = DefaultRunner()
	}
	m := &Manager{
		cfg:  cfg,
		cmd:  cmd,
		log:  logging.With("comp", "share"),
		now:  time.Now,
		regs: map[string]Share{},
	}
	m.load()
	return m
}

// load reads the registry file. A file that cannot be parsed is reported and
// then ignored rather than blocking the whole sharing page: the shares still
// exist in Windows, and the user can re-add the labels.
func (m *Manager) load() {
	if m.cfg.Registry == "" {
		return
	}
	raw, err := os.ReadFile(m.cfg.Registry)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			m.log.Warn("share registry unreadable", "err", err)
		}
		return
	}
	var stored map[string]Share
	if err := json.Unmarshal(raw, &stored); err != nil {
		m.log.Warn("share registry corrupt, starting from the live list", "err", err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range stored {
		m.regs[id] = s
	}
}

func (m *Manager) saveLocked() error {
	if m.cfg.Registry == "" {
		return nil
	}
	raw, err := json.MarshalIndent(m.regs, "", "  ")
	if err != nil {
		return fmt.Errorf("共享记录写入失败: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(m.cfg.Registry), 0o700); err != nil {
		return fmt.Errorf("共享记录目录创建失败: %w", err)
	}
	// Write-and-rename: a crash mid-write must not leave a half-written registry
	// that the next start refuses to read.
	tmp := m.cfg.Registry + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("共享记录写入失败: %w", err)
	}
	if err := os.Rename(tmp, m.cfg.Registry); err != nil {
		return fmt.Errorf("共享记录保存失败: %w", err)
	}
	return nil
}

// Create publishes one folder.
func (m *Manager) Create(ctx context.Context, path, alias string, readonly bool) (Share, error) {
	clean, err := ValidDirectory(path)
	if err != nil {
		return Share{}, err
	}
	alias, err = ValidAlias(alias, filepath.Base(clean))
	if err != nil {
		return Share{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.regs) >= maxShares {
		return Share{}, ErrTooManyShares
	}

	name := NamePrefix + shortID()
	share := Share{
		ID:        strings.TrimPrefix(name, NamePrefix),
		Name:      name,
		Path:      clean,
		Alias:     alias,
		Readonly:  readonly,
		CreatedAt: m.now(),
	}
	if _, err := m.run(ctx, createShareScript, winexec.Env{
		"SHARE_NAME":   share.Name,
		"SHARE_PATH":   share.Path,
		"SHARE_ALIAS":  share.Alias,
		"SHARE_ACCESS": accessValue(readonly),
	}); err != nil {
		return Share{}, err
	}
	if err := m.ensureFirewallLocked(ctx); err != nil {
		// The share exists; leaving it unreachable is worse than telling the
		// user the rule could not be added.
		m.log.Warn("share created but the firewall rule failed", "err", err)
	}
	m.regs[share.ID] = share
	if err := m.saveLocked(); err != nil {
		return Share{}, err
	}
	m.log.Info("share published", "name", share.Name, "readonly", share.Readonly)
	return share, nil
}

// SetReadonly changes who may write into a share. Windows has no in-place
// permission switch on a share, so the ACL is rewritten.
func (m *Manager) SetReadonly(ctx context.Context, id string, readonly bool) (Share, error) {
	m.mu.Lock()
	share, ok := m.regs[id]
	m.mu.Unlock()
	if !ok {
		return Share{}, ErrShareNotFound
	}
	// createShareScript withdraws a share that already holds this generated name,
	// so a permission change is one recreate rather than two round trips that can
	// disagree about what exists.
	if _, err := m.run(ctx, createShareScript, winexec.Env{
		"SHARE_NAME":   share.Name,
		"SHARE_PATH":   share.Path,
		"SHARE_ALIAS":  share.Alias,
		"SHARE_ACCESS": accessValue(readonly),
	}); err != nil {
		return Share{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	share.Readonly = readonly
	m.regs[id] = share
	if err := m.saveLocked(); err != nil {
		return Share{}, err
	}
	return share, nil
}

// Delete stops publishing one folder. Mapped drives on other members' machines
// simply lose their target; the room's chat notice is the engine's job.
func (m *Manager) Delete(ctx context.Context, id string) error {
	m.mu.Lock()
	share, ok := m.regs[id]
	m.mu.Unlock()
	if !ok {
		return ErrShareNotFound
	}
	if _, err := m.run(ctx, removeShareScript, winexec.Env{"SHARE_NAME": share.Name}); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.regs, id)
	if err := m.saveLocked(); err != nil {
		return err
	}
	m.log.Info("share withdrawn", "name", share.Name)
	return nil
}

// Local lists this machine's published shares, keeping a share that Windows
// reports even when the registry lost its label — and dropping one the registry
// still mentions after the user deleted it by hand.
func (m *Manager) Local(ctx context.Context) ([]Share, error) {
	live, err := m.live(ctx)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]Share, 0, len(live))
	for _, entry := range live {
		id := strings.TrimPrefix(entry.Name, NamePrefix)
		share, ok := m.regs[id]
		if !ok {
			share = Share{ID: id, Name: entry.Name, Path: entry.Path, Alias: filepath.Base(entry.Path), CreatedAt: m.now()}
			m.regs[id] = share
		} else {
			share.Path = entry.Path
			m.regs[id] = share
		}
		out = append(out, share)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

// liveShare is one row of Get-SmbShare.
type liveShare struct {
	Name string `json:"Name"`
	Path string `json:"Path"`
}

func (m *Manager) live(ctx context.Context) ([]liveShare, error) {
	res, err := m.run(ctx, listSharesScript, nil)
	if err != nil {
		return nil, err
	}
	body := strings.TrimSpace(res.Stdout)
	if body == "" {
		return nil, nil
	}
	// ConvertTo-Json emits an object for a single row and an array for several,
	// so both shapes are accepted rather than forcing a wrapper into the script.
	var many []liveShare
	if err := json.Unmarshal([]byte(body), &many); err != nil {
		var one liveShare
		if err2 := json.Unmarshal([]byte(body), &one); err2 != nil {
			return nil, fmt.Errorf("共享列表解析失败: %w", err)
		}
		many = []liveShare{one}
	}
	out := many[:0]
	for _, s := range many {
		if shareNameRe.MatchString(s.Name) && s.Path != "" {
			out = append(out, s)
		}
	}
	return out, nil
}

// OpenFiles reports which remote members currently have a file open on our
// shares. Windows counts bytes per session, not per file, so the transfer rows
// the interface shows carry names and peers rather than a progress bar.
type OpenFile struct {
	Path    string `json:"path"`
	Client  string `json:"client"`
	Session int    `json:"session_id"`
}

func (m *Manager) OpenFiles(ctx context.Context) ([]OpenFile, error) {
	res, err := m.run(ctx, listOpenFilesScript, nil)
	if err != nil {
		return nil, err
	}
	body := strings.TrimSpace(res.Stdout)
	if body == "" {
		return []OpenFile{}, nil
	}
	var rows []struct {
		Path      string `json:"Path"`
		Client    string `json:"ClientUserName"`
		Session   int    `json:"SessionId"`
		ShareName string `json:"ShareName"`
	}
	if err := json.Unmarshal([]byte(body), &rows); err != nil {
		var one struct {
			Path      string `json:"Path"`
			Client    string `json:"ClientUserName"`
			Session   int    `json:"SessionId"`
			ShareName string `json:"ShareName"`
		}
		if err2 := json.Unmarshal([]byte(body), &one); err2 != nil {
			return nil, fmt.Errorf("打开文件列表解析失败: %w", err)
		}
		rows = append(rows, one)
	}
	out := make([]OpenFile, 0, len(rows))
	for _, row := range rows {
		if !shareNameRe.MatchString(row.ShareName) {
			continue
		}
		out = append(out, OpenFile{Path: row.Path, Client: row.Client, Session: row.Session})
	}
	return out, nil
}

// Mount maps a peer's share onto a drive letter.
func (m *Manager) Mount(ctx context.Context, req MountReq) (Mount, error) {
	drive, err := ValidDrive(req.Drive)
	if err != nil {
		return Mount{}, err
	}
	if !shareNameRe.MatchString(req.Share) {
		return Mount{}, ErrShareNotFound
	}
	if !req.Host.IsValid() {
		return Mount{}, ErrShareNotFound
	}
	if mapped, err := m.mounted(ctx, req.ShareID); err == nil && mapped != "" {
		return Mount{}, fmt.Errorf("%w：%s 已经映射到该共享", ErrDriveBusy, mapped)
	}
	if busy, err := m.driveBusy(ctx, drive); err != nil {
		return Mount{}, err
	} else if busy {
		return Mount{}, fmt.Errorf("%w：%s", ErrDriveBusy, drive)
	}

	if m.cfg.AllowGuestAccess {
		if err := m.allowGuest(ctx); err != nil {
			return Mount{}, err
		}
	}

	// The UNC is assembled inside the script from two validated pieces, so a
	// hostile share name can never smuggle a path separator into the mapping.
	env := winexec.Env{
		"LOCAL_PATH":   drive + ":",
		"REMOTE_HOST":  req.Host.String(),
		"REMOTE_SHARE": req.Share,
	}
	if _, err := m.run(ctx, mountScript, env); err != nil {
		return Mount{}, err
	}
	m.log.Info("share mounted", "drive", drive, "host", req.Host.String())
	return Mount{
		ShareID:   req.ShareID,
		Drive:     drive,
		Hostname:  req.Hostname,
		Alias:     req.Alias,
		OwnerID:   req.OwnerID,
		Connected: true,
	}, nil
}

// Unmount drops the mapping that belongs to one remote share.
func (m *Manager) Unmount(ctx context.Context, shareID string) error {
	drive, err := m.mounted(ctx, shareID)
	if err != nil {
		return err
	}
	if drive == "" {
		return ErrMountNotFound
	}
	if _, err := m.run(ctx, unmountScript, winexec.Env{"LOCAL_PATH": drive + ":"}); err != nil {
		return err
	}
	m.log.Info("share unmounted", "drive", drive)
	return nil
}

// mounted finds the drive letter already mapped to this remote share. The id the
// engine holds is the generated SMB name without its prefix, which is what
// shareFromUNC returns, so the two sides match without a lookup table.
func (m *Manager) mounted(ctx context.Context, shareID string) (string, error) {
	rows, err := m.mappings(ctx)
	if err != nil {
		// A list that cannot be read is not a mapping that exists; the mount
		// itself will fail loudly if the letter is really taken.
		m.log.Warn("mapping list unreadable", "err", err)
		return "", nil
	}
	for _, row := range rows {
		if row.share == shareID {
			return row.drive, nil
		}
	}
	return "", nil
}

type mapping struct {
	share     string
	drive     string
	host      string
	connected bool
}

func (m *Manager) mappings(ctx context.Context) ([]mapping, error) {
	res, err := m.run(ctx, listMappingsScript, nil)
	if err != nil {
		return nil, err
	}
	body := strings.TrimSpace(res.Stdout)
	if body == "" {
		return nil, nil
	}
	var rows []struct {
		LocalPath  string `json:"LocalPath"`
		RemotePath string `json:"RemotePath"`
		Status     string `json:"Status"`
	}
	if err := json.Unmarshal([]byte(body), &rows); err != nil {
		var one struct {
			LocalPath  string `json:"LocalPath"`
			RemotePath string `json:"RemotePath"`
			Status     string `json:"Status"`
		}
		if err2 := json.Unmarshal([]byte(body), &one); err2 != nil {
			return nil, fmt.Errorf("映射列表解析失败: %w", err)
		}
		rows = append(rows, one)
	}
	out := make([]mapping, 0, len(rows))
	for _, row := range rows {
		share := shareFromUNC(row.RemotePath)
		if share == "" {
			continue
		}
		out = append(out, mapping{
			share:     share,
			drive:     strings.TrimSuffix(row.LocalPath, ":"),
			host:      hostFromUNC(row.RemotePath),
			connected: strings.EqualFold(row.Status, "OK"),
		})
	}
	return out, nil
}

// driveBusy reports whether a letter is already taken, by a mapping or by a real
// volume. Overwriting either would lose data the user can see in Explorer.
func (m *Manager) driveBusy(ctx context.Context, drive string) (bool, error) {
	res, err := m.run(ctx, listDrivesScript, winexec.Env{"DRIVE": drive})
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(res.Stdout) == "busy", nil
}

// Mounts lists what this machine has mapped, so /api/mounts can show it.
func (m *Manager) Mounts(ctx context.Context) ([]Mount, error) {
	rows, err := m.mappings(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Mount, 0, len(rows))
	for _, row := range rows {
		out = append(out, Mount{ShareID: row.share, Drive: row.drive, Hostname: row.host, Connected: row.connected})
	}
	return out, nil
}

// EnableFirewall adds the inbound rule scoped to the virtual interface. It is
// called on create and on room join, and it is idempotent because the rule may
// already exist from a previous run.
func (m *Manager) EnableFirewall(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ensureFirewallLocked(ctx)
}

func (m *Manager) ensureFirewallLocked(ctx context.Context) error {
	if m.cfg.Adapter == "" {
		return errors.New("缺少虚拟网卡名称，无法限定防火墙作用域")
	}
	if !validInterfaceName(m.cfg.Adapter) {
		return fmt.Errorf("虚拟网卡名称不合法: %q", m.cfg.Adapter)
	}
	// Removing first is what makes this safe to call again after a crash: netsh
	// would otherwise add a second rule with the same name.
	if _, err := m.cmd.Netsh(ctx, "advfirewall", "firewall", "delete", "rule", "name="+FirewallRule); err != nil {
		return fmt.Errorf("防火墙规则清理失败: %w", err)
	}
	if _, err := m.cmd.Netsh(ctx,
		"advfirewall", "firewall", "add", "rule",
		"name="+FirewallRule,
		"dir=in",
		"action=allow",
		"enable=yes",
		"protocol=TCP",
		"localport=445",
		"interface="+m.cfg.Adapter,
	); err != nil {
		return fmt.Errorf("防火墙规则添加失败: %w", err)
	}
	m.log.Info("firewall rule scoped to the virtual adapter", "adapter", m.cfg.Adapter)
	return nil
}

// DisableFirewall removes the rule, which is what leaving a room calls.
//
// A delete that finds no rule exits non-zero like any other failure, and netsh
// says which in the machine's language, so the two are told apart by reading
// the rule back through the cmdlets rather than by matching that text. This is
// the common case: the core comes up on a machine that never joined a room,
// and shutting down must not report a warning nobody caused.
func (m *Manager) DisableFirewall(ctx context.Context) error {
	if _, err := m.cmd.Netsh(ctx, "advfirewall", "firewall", "delete", "rule", "name="+FirewallRule); err != nil {
		state, readErr := m.Firewall(ctx)
		if readErr != nil || state.Present {
			return fmt.Errorf("防火墙规则删除失败: %w", err)
		}
		m.log.Debug("no firewall rule to remove", "rule", FirewallRule)
	}
	return nil
}

// ServiceState says whether this machine can host shares at all.
type ServiceState struct {
	// Running is the server service being up right now.
	Running bool
	// Started marks the start type as automatic, which is what keeps a share
	// publishable across a reboot.
	Started bool
}

// Service reads the state of the SMB server service.
//
// The diagnostics page needs it because a stopped service makes every share look
// offline while the tunnel itself is healthy, and those two need different
// advice.
func (m *Manager) Service(ctx context.Context) (ServiceState, error) {
	res, err := m.run(ctx, serviceScript, nil)
	if err != nil {
		return ServiceState{}, err
	}
	var row struct {
		Status    string `json:"status"`
		StartType string `json:"startType"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &row); err != nil {
		return ServiceState{}, fmt.Errorf("服务状态解析失败: %w", err)
	}
	return ServiceState{
		Running: strings.EqualFold(row.Status, "Running"),
		Started: strings.EqualFold(row.StartType, "Automatic"),
	}, nil
}

// FirewallState is the rule as Windows currently holds it.
type FirewallState struct {
	Present bool
	Enabled bool
	Profile string
	// Adapter is the interface alias the rule is scoped to; empty when it is
	// scoped to none.
	Adapter string
	// Scoped is false when the rule applies on every interface, which is the one
	// shape of this rule that must never exist.
	Scoped bool
}

// Firewall reads the rule back instead of assuming the last EnableFirewall
// worked: a group policy or a user can delete or widen it while the core runs.
func (m *Manager) Firewall(ctx context.Context) (FirewallState, error) {
	res, err := m.run(ctx, firewallScript, winexec.Env{"RULE_NAME": FirewallRule})
	if err != nil {
		return FirewallState{}, err
	}
	var row struct {
		Present    bool     `json:"present"`
		Enabled    *bool    `json:"enabled"`
		Profile    string   `json:"profile"`
		Interfaces []string `json:"interfaces"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &row); err != nil {
		return FirewallState{}, fmt.Errorf("防火墙规则解析失败: %w", err)
	}
	out := FirewallState{Present: row.Present, Profile: row.Profile, Scoped: len(row.Interfaces) > 0}
	if row.Enabled != nil {
		out.Enabled = *row.Enabled
	}
	if out.Scoped {
		out.Adapter = row.Interfaces[0]
	}
	return out, nil
}

// allowGuest turns on the two client settings a credential-free share needs.
//
// Windows refuses an insecure guest logon by default, and it demands a signature
// that a plain TunP2P share does not offer. Both switches are host-wide, so this
// is a real trade-off and not something to do silently: it runs only when the
// caller asked for guest access, and only against the virtual network.
func (m *Manager) allowGuest(ctx context.Context) error {
	if _, err := m.run(ctx, guestAccessScript, nil); err != nil {
		return err
	}
	return nil
}

// run executes one script and turns a failed error record into a Chinese phrase
// the shell can display.
func (m *Manager) run(ctx context.Context, script string, env winexec.Env) (winexec.Result, error) {
	res, err := m.cmd.PowerShell(ctx, script, env)
	if err != nil {
		return res, fmt.Errorf("共享命令无法执行: %w", err)
	}
	if !res.OK() {
		detail := firstLine(res.Stderr)
		if detail == "" {
			detail = firstLine(res.Stdout)
		}
		return res, fmt.Errorf("共享操作失败: %s", detail)
	}
	return res, nil
}

// shortID is the eight hex characters that make a share name unique on this
// machine. A name is generated, never derived from user text.
func shortID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		// A clock fallback is fine: the value only needs to not collide.
		n := time.Now().UnixNano()
		b[0] = byte(n)
		b[1] = byte(n >> 8)
		b[2] = byte(n >> 16)
		b[3] = byte(n >> 24)
	}
	return fmt.Sprintf("%x", b)
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if index := strings.IndexByte(s, '\n'); index >= 0 {
		return strings.TrimSpace(s[:index])
	}
	return s
}

// shareFromUNC pulls the generated share name out of a UNC path. Anything that is
// not ours returns the empty string so the caller can skip the row.
func shareFromUNC(unc string) string {
	parts := strings.Split(strings.Trim(unc, `\`), `\`)
	if len(parts) == 0 {
		return ""
	}
	name := parts[len(parts)-1]
	if shareNameRe.MatchString(name) {
		return strings.TrimPrefix(name, NamePrefix)
	}
	return ""
}

// hostFromUNC is the server component of a mapped path, which is the peer's
// virtual address.
func hostFromUNC(unc string) string {
	parts := strings.Split(strings.Trim(unc, `\`), `\`)
	if len(parts) < 2 {
		return ""
	}
	return parts[0]
}

// accessValue picks the SMB cmdlet's permission switch for an Everyone grant.
func accessValue(readonly bool) string {
	if readonly {
		return "Read"
	}
	return "Change"
}

// ValidDirectory checks a path is a readable local folder before anything is
// shared. It is exported because the engine validates the same way on the way in.
func ValidDirectory(raw string) (string, error) {
	path := strings.TrimSpace(raw)
	if path == "" {
		return "", ErrPathNotFound
	}
	if strings.ContainsAny(path, "\x00") {
		return "", ErrPathNotFound
	}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrPathNotFound
		}
		return "", fmt.Errorf("共享路径检查失败: %w", err)
	}
	if !info.IsDir() {
		return "", ErrNotDirectory
	}
	clean, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("共享路径解析失败: %w", err)
	}
	lower := strings.ToLower(clean)
	for _, protected := range protectedPaths {
		if lower == strings.ToLower(protected) || strings.HasPrefix(lower, strings.ToLower(protected)+`\`) {
			return "", ErrPathOutsideVolume
		}
	}
	// A drive root would export the whole volume; that is never what the page
	// means by "共享这个文件夹".
	if filepath.Base(clean) == clean || strings.HasSuffix(clean, `:\`) {
		return "", ErrPathOutsideVolume
	}
	return filepath.Clean(clean), nil
}

// ValidAlias trims and bounds the label the room sees.
func ValidAlias(raw, fallback string) (string, error) {
	alias := strings.TrimSpace(raw)
	if alias == "" {
		alias = strings.TrimSpace(fallback)
	}
	if alias == "" {
		return "", ErrBadAlias
	}
	if forbiddenAlias.MatchString(alias) {
		return "", ErrBadAlias
	}
	runes := []rune(alias)
	if len(runes) > maxAliasRunes {
		return "", ErrBadAlias
	}
	return string(runes), nil
}

// ValidDrive accepts one free letter. C is refused outright: mapping over the
// system drive would fail in a way the user cannot undo from the interface.
func ValidDrive(raw string) (string, error) {
	drive := strings.ToUpper(strings.TrimSpace(raw))
	drive = strings.TrimSuffix(drive, ":")
	if len(drive) != 1 {
		return "", ErrBadDrive
	}
	if drive[0] < 'A' || drive[0] > 'Z' {
		return "", ErrBadDrive
	}
	if drive == "C" {
		return "", ErrBadDrive
	}
	return drive, nil
}

// validInterfaceName keeps a netsh argument to what a Windows interface alias can
// actually be. The value comes from our own configuration rather than from a
// peer, but netsh has no quoting rules worth trusting, so spaces stay out.
func validInterfaceName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return true
}
