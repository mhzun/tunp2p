// Package diag runs the self-checks behind POST /api/diagnose.
//
// The page exists for one question: which part of this machine is refusing to
// cooperate? A single check that fails must never abort the run, because the
// user needs the list of what still works more than a fast error. Every check
// therefore returns a row rather than an error, and a probe that hangs is cut
// off by its own deadline so the whole run stays inside the shell's timeout.
package diag

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"tunp2p/core/internal/httpapi"
	"tunp2p/core/internal/logging"
)

// Status is the verdict of one check, spelled the way the frontend colours it.
type Status string

const (
	Pass Status = "pass"
	Warn Status = "warn"
	Fail Status = "fail"
	// Pending marks a row the page has been told about but whose probe has not
	// answered yet. It is only ever sent on the WebSocket progress frames, never
	// in the REST response, and Summarise must not count it as a failure.
	Pending Status = "pending"
)

// Key names one check. The keys are part of the contract: the page uses them
// for icons and for the "copy diagnostics" text, so they must not drift.
const (
	KeyElevation  = "elevation"
	KeyDriver     = "wintun"
	KeyAdapter    = "adapter"
	KeyOutbound   = "outbound_udp"
	KeySignalling = "signalling"
	KeyPeers      = "peers"
	KeySMB        = "smb"
	KeyHosts      = "hosts"
	KeyFirewall   = "firewall"
)

// Check is one row. Detail and Suggestion are what the user reads, so they are
// written in the language of the interface; Metric is the short right-hand
// column and stays numeric where it can.
type Check struct {
	Key        string
	Title      string
	Status     Status
	Detail     string
	Metric     string
	Suggestion string
	// Fixable marks a row the one-click repair endpoint can act on. Only the
	// hosts block and our own firewall rule qualify: everything else either
	// cannot be repaired programmatically or must stay the user's decision.
	Fixable bool
}

// View is the API shape, kept here so the app layer does not re-assemble it.
func (c Check) View() httpapi.DiagnoseCheck {
	return httpapi.DiagnoseCheck{
		Key:        c.Key,
		Title:      c.Title,
		Status:     string(c.Status),
		Detail:     c.Detail,
		Metric:     c.Metric,
		Suggestion: c.Suggestion,
		Fixable:    c.Fixable,
	}
}

// Elevation is what the process knows about its own token.
type Elevation struct {
	Elevated bool
	Admin    bool
	// Impersonated is set when the core was started by a shell that is itself
	// elevated: the token is real but not everything a service can do.
	Impersonated bool
	Error        string
}

// Adapter describes the virtual network interface.
type Adapter struct {
	Present  bool
	Name     string
	Address  string
	Prefix   int
	MTU      int
	Driver   string
	Upstream bool
	Error    string
}

// Outbound is the result of asking a STUN server what it can see.
type Outbound struct {
	Server    string
	PublicIP  string
	RTTMS     float64
	NAT       string
	Symmetric bool
	Error     string
}

// Link is the signalling connection.
type Link struct {
	Server    string
	Connected bool
	RTTMS     float64
	Reconnect int
	Room      string
	Error     string
}

// SMBState is the file-sharing service.
type SMBState struct {
	ServiceRunning bool
	Started        bool
	Shares         int
	Mappings       int
	Error          string
}

// HostsState is the virtual name resolution.
type HostsState struct {
	Path     string
	Writable bool
	Entries  int
	Error    string
}

// FirewallState is the inbound rule for SMB.
type FirewallState struct {
	RulePresent bool
	Enabled     bool
	Adapter     string
	ScopeLocal  bool
	Error       string
}

// Peer is one member's data-plane health, which the peers check summarises.
type Peer struct {
	Nickname string
	Path     string
	RTTMS    float64
	LossPct  float64
	Online   bool
}

// Probes is everything a run needs. Each method must be safe to call from a
// background goroutine and is expected to return within its own deadline; the
// runner enforces that with a context.
type Probes interface {
	Elevation(ctx context.Context) (Elevation, error)
	Adapter(ctx context.Context) (Adapter, error)
	Outbound(ctx context.Context) (Outbound, error)
	Signalling(ctx context.Context) (Link, error)
	Peers(ctx context.Context) ([]Peer, error)
	SMB(ctx context.Context) (SMBState, error)
	Hosts(ctx context.Context) (HostsState, error)
	Firewall(ctx context.Context) (FirewallState, error)
}

// Config tunes the run. The zero value is usable.
type Config struct {
	// PerCheck bounds one probe.
	//
	// It used to be 8s because the probes ran one after another and nine of them
	// had to fit inside the shell's 90 seconds. Now they run in waves, so the run
	// costs the slowest probe rather than the sum, and the budget per probe can
	// actually cover what a probe needs: three concurrent PowerShell cold starts on
	// a real machine take 8-10 seconds on their own, and at 8s the share check was
	// killed mid-flight and reported a failure the machine did not have.
	// The whole run is still capped by DiagnoseTimeout (75s) inside the shell's 90.
	PerCheck time.Duration
	// AdapterName and SignallingServer only label the rows.
	AdapterName string
	ServerName  string
}

func (c Config) normalize() Config {
	out := c
	if out.PerCheck <= 0 {
		out.PerCheck = 20 * time.Second
	}
	return out
}

// Runner gathers the probes once and turns the readings into rows.
//
// One gather rather than one probe per check because several rows read the
// same machine state: enumerating adapters twice would double the cost of the
// slowest call and could report two different truths in one run.
type Runner struct {
	probes Probes
	cfg    Config
	log    *logging.Logger
}

func New(probes Probes, cfg Config) *Runner {
	return &Runner{probes: probes, cfg: cfg.normalize(), log: logging.With("comp", "diag")}
}

// The probe names are separate from the row keys: the adapter reading feeds two
// rows, and the run has to know which call was reached when it is cut short.
const (
	probeElevation  = "elevation"
	probeAdapter    = "adapter"
	probeOutbound   = "outbound"
	probeSignalling = "signalling"
	probePeers      = "peers"
	probeSMB        = "smb"
	probeHosts      = "hosts"
	probeFirewall   = "firewall"
)

// reading is one probe's answer, including the two ways it can fail to answer.
type reading[T any] struct {
	value T
	err   error
	// reached is false when the run was cancelled before the probe started.
	reached bool
	// crash carries a panic value; a diagnostics page must never be the thing
	// that takes the core down.
	crash any
}

type facts struct {
	elevation  Elevation
	elevationP error
	adapter    Adapter
	adapterP   error
	outbound   Outbound
	outboundP  error
	link       Link
	linkP      error
	peers      []Peer
	peersP     error
	smb        SMBState
	smbP       error
	hosts      HostsState
	hostsP     error
	firewall   FirewallState
	firewallP  error

	missing map[string]bool
	crashed map[string]string
}

// Run gathers the readings and renders every row whose probe answered. The
// context bounds the whole run; a cancelled run still returns the rows it
// managed, because a half list is more useful than an error page.
func (r *Runner) Run(ctx context.Context) []Check {
	return r.RunWith(ctx, nil)
}

// RunWith is Run with a progress callback: onProgress receives the rows of each
// wave as soon as that wave has answered, so the page can paint results as they
// arrive instead of spinning until the last probe finishes. The returned slice is
// still the canonical order the API has always produced.
// checkStep names one row: its key (part of the contract), the probe that fills it,
// the title shown to the user, and the builder that turns readings into wording.
type checkStep struct {
	key       string
	probeName string
	title     string
	build     func(facts, string) Check
}

func (r *Runner) steps() []checkStep {
	return []checkStep{
		{KeyElevation, probeElevation, "管理员权限", elevationRow},
		{KeyDriver, probeAdapter, "wintun 驱动", driverRow},
		{KeyAdapter, probeAdapter, "虚拟网卡与地址", adapterRow},
		{KeyOutbound, probeOutbound, "UDP 出站", outboundRow},
		{KeySignalling, probeSignalling, "信令服务器", r.signallingRow},
		{KeyPeers, probePeers, "成员连通性", peersRow},
		{KeySMB, probeSMB, "文件共享服务", smbRow},
		{KeyHosts, probeHosts, "主机名解析", hostsRow},
		{KeyFirewall, probeFirewall, "共享防火墙规则", firewallRow},
	}
}

// Skeleton is the "正在检测" list: every row with its title and no reading yet.
// It exists so the page shows the full list immediately instead of guessing which
// checks are still missing (which would mean duplicating the row list in JavaScript).
func (r *Runner) Skeleton() []Check {
	steps := r.steps()
	out := make([]Check, 0, len(steps))
	for _, step := range steps {
		out = append(out, Check{Key: step.key, Title: step.title, Status: Pending, Suggestion: "检测中…"})
	}
	return out
}

func (r *Runner) RunWith(ctx context.Context, onProgress func([]Check)) []Check {
	if onProgress != nil {
		// 先给骨架：用户立刻看得到要查哪九项，而不是一个转圈图标
		onProgress(r.Skeleton())
	}
	f := r.gather(ctx, onProgress)

	steps := r.steps()
	out := make([]Check, 0, len(steps))
	for _, step := range steps {
		// A probe that was never reached means the run was cut short, and a row
		// without a reading would be a guess. Skip it but keep going: the rows
		// that did answer are still worth reporting even when an earlier probe
		// was cancelled before it started.
		if f.missing[step.probeName] {
			continue
		}
		if crash, ok := f.crashed[step.probeName]; ok {
			out = append(out, crashedRow(step.key, step.title, crash))
			continue
		}
		out = append(out, step.build(f, step.key))
	}
	return out
}

// gather reads everything in two concurrent waves.
//
// Wave one is what answers in milliseconds - the process token and the adapter
// listing - so the first three rows can be published at once. Wave two is the slow
// half: three of these probes shell out to PowerShell, and a cold PowerShell start
// costs seconds on a real machine. Running them sequentially made the whole
// self-test cost the *sum* of the probes; in parallel it costs the slowest one.
//
// The row builders do read across groups (UDP 出站 needs the signalling link,
// 文件共享 needs the hosts reading, 主机名解析 needs the firewall rule), so a wave
// publishes only after every probe in that wave has answered. Values are written by
// exactly one goroutine each and the maps are touched after the wait, so nothing
// here needs a lock.
func (r *Runner) gather(ctx context.Context, onProgress func([]Check)) facts {
	var f facts
	f.missing = map[string]bool{}
	f.crashed = map[string]string{}

	var (
		elev  reading[Elevation]
		ad    reading[Adapter]
		out   reading[Outbound]
		link  reading[Link]
		peers reading[[]Peer]
		smb   reading[SMBState]
		hosts reading[HostsState]
		fire  reading[FirewallState]
	)

	// 第一波：只问内核与注册表，毫秒级返回，够了就先把前三行发出去
	var fast sync.WaitGroup
	fast.Add(2)
	go func() {
		defer fast.Done()
		elev = r.read(ctx, func(ctx context.Context) (Elevation, error) { return r.probes.Elevation(ctx) })
	}()
	go func() {
		defer fast.Done()
		ad = r.read(ctx, func(ctx context.Context) (Adapter, error) { return r.probes.Adapter(ctx) })
	}()

	// 第二波：慢的都并发跑，其中三条要起 PowerShell，冷启动一次就要好几秒
	var slow sync.WaitGroup
	slow.Add(6)
	go func() {
		defer slow.Done()
		out = r.read(ctx, func(ctx context.Context) (Outbound, error) { return r.probes.Outbound(ctx) })
	}()
	go func() {
		defer slow.Done()
		link = r.read(ctx, func(ctx context.Context) (Link, error) { return r.probes.Signalling(ctx) })
	}()
	go func() {
		defer slow.Done()
		peers = r.read(ctx, func(ctx context.Context) ([]Peer, error) { return r.probes.Peers(ctx) })
	}()
	go func() {
		defer slow.Done()
		smb = r.read(ctx, func(ctx context.Context) (SMBState, error) { return r.probes.SMB(ctx) })
	}()
	go func() {
		defer slow.Done()
		hosts = r.read(ctx, func(ctx context.Context) (HostsState, error) { return r.probes.Hosts(ctx) })
	}()
	go func() {
		defer slow.Done()
		fire = r.read(ctx, func(ctx context.Context) (FirewallState, error) { return r.probes.Firewall(ctx) })
	}()

	// 每读到的值只由它自己的 goroutine 写，主 goroutine 在 Wait 之后才读；
	// facts 与两张 map 全程只由本函数写，所以这里不需要锁。
	fast.Wait()
	f.elevation, f.elevationP = elev.value, elev.err
	f.adapter, f.adapterP = ad.value, ad.err
	f.note(probeElevation, elev)
	f.note(probeAdapter, ad)
	if onProgress != nil {
		onProgress([]Check{elevationRow(f, KeyElevation), driverRow(f, KeyDriver), adapterRow(f, KeyAdapter)})
	}

	slow.Wait()
	f.outbound, f.outboundP = out.value, out.err
	f.link, f.linkP = link.value, link.err
	f.peers, f.peersP = peers.value, peers.err
	f.smb, f.smbP = smb.value, smb.err
	f.hosts, f.hostsP = hosts.value, hosts.err
	f.firewall, f.firewallP = fire.value, fire.err
	f.note(probeOutbound, out)
	f.note(probeSignalling, link)
	f.note(probePeers, peers)
	f.note(probeSMB, smb)
	f.note(probeHosts, hosts)
	f.note(probeFirewall, fire)

	if onProgress != nil {
		onProgress([]Check{
			outboundRow(f, KeyOutbound), r.signallingRow(f, KeySignalling), peersRow(f, KeyPeers),
			smbRow(f, KeySMB), hostsRow(f, KeyHosts), firewallRow(f, KeyFirewall),
		})
	}
	return f
}

// note records whether a probe answered, so the two failures that are not
// errors at all - a cancellation and a panic - can be told apart by the rows.
func (f *facts) note[T any](name string, r reading[T]) {
	if !r.reached {
		f.missing[name] = true
		return
	}
	if r.crash != nil {
		f.crashed[name] = fmt.Sprint(r.crash)
	}
}

// read gives one probe its own deadline and its own recovery.
func (r *Runner) read[T any](ctx context.Context, fn func(context.Context) (T, error)) (out reading[T]) {
	if ctx.Err() != nil {
		return out
	}
	out.reached = true
	defer func() {
		if recovered := recover(); recovered != nil {
			out.crash = recovered
			out.value = *new(T)
		}
	}()

	probeCtx, cancel := context.WithTimeout(ctx, r.cfg.PerCheck)
	defer cancel()
	start := time.Now()
	value, err := fn(probeCtx)
	out.value, out.err = value, err
	r.log.Debug("probe finished", "took_ms", fmt.Sprintf("%.0f", float64(time.Since(start).Microseconds())/1000),
		"err", errKind(err))
	return out
}

func errKind(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	return err.Error()
}

func crashedRow(key, title string, crash string) Check {
	return Check{
		Key:    key,
		Title:  title,
		Status: Fail,
		// The row keeps the check's own identity: a crash is a result for that
		// item, and dropping it would hide which probe is broken.
		Detail:     "检查崩溃: " + crash,
		Suggestion: "把日志导出后反馈给开发者，其余项目仍会正常显示",
	}
}

func elevationRow(f facts, key string) Check {
	row := Check{Key: key, Title: "管理员权限", Status: Pass}
	if f.elevationP != nil {
		row.Status = Warn
		row.Detail = "无法确认权限: " + f.elevationP.Error()
		row.Suggestion = "重新运行自检；持续失败说明系统接口不可用"
		return row
	}
	got := f.elevation
	switch {
	case got.Elevated && got.Admin:
		row.Detail = "进程以管理员身份运行，可以创建虚拟网卡并修改防火墙"
		row.Metric = "已提升"
	case got.Admin:
		row.Status = Warn
		row.Detail = "账户属于管理员组，但进程没有提升令牌"
		row.Suggestion = "退出后右键以管理员身份运行；只有提升令牌才能创建虚拟网卡"
	default:
		row.Status = Fail
		row.Detail = "进程既未提升也不属于管理员组"
		row.Suggestion = "以管理员身份运行 TunP2P，或在快捷方式的兼容性页勾选“以管理员身份运行”"
	}
	if got.Error != "" && row.Status == Pass {
		row.Status = Warn
		row.Detail = got.Error
		row.Suggestion = "按提示处理后再重新自检"
	}
	return row
}

func driverRow(f facts, key string) Check {
	row := Check{Key: key, Title: "wintun 驱动", Status: Pass}
	if f.adapterP != nil {
		row.Status = Fail
		row.Detail = "读取虚拟网卡失败: " + f.adapterP.Error()
		row.Suggestion = "确认 wintun.dll 与 tunp2p-core.exe 在同一目录"
		return row
	}
	got := f.adapter
	switch {
	case got.Error != "":
		row.Status = Fail
		row.Detail = got.Error
		row.Suggestion = "重新安装驱动，或在设备管理器里卸载 TunP2P 虚拟网卡后重试"
	case got.Present:
		driver := firstNonEmpty(got.Driver, "wintun")
		row.Metric = driver
		row.Detail = fmt.Sprintf("驱动 %s 已加载，虚拟网卡 %s 存在", driver, got.Name)
	default:
		row.Status = Warn
		row.Detail = "驱动可用，但当前没有虚拟网卡"
		row.Suggestion = "加入或创建一个房间即可创建虚拟网卡"
	}
	return row
}

func adapterRow(f facts, key string) Check {
	row := Check{Key: key, Title: "虚拟网卡与地址", Status: Pass}
	if f.adapterP != nil {
		row.Status = Fail
		row.Detail = "读取虚拟网卡失败: " + f.adapterP.Error()
		row.Suggestion = "重新运行自检；若持续失败请检查驱动项"
		return row
	}
	got := f.adapter
	switch {
	case got.Error != "":
		// A driver that refuses to load is a different fault from an adapter
		// that has not been created yet, and only the first is worth failing.
		row.Status = Fail
		row.Detail = got.Error
		row.Suggestion = "重新安装驱动，或在设备管理器里卸载 TunP2P 虚拟网卡后重试"
		return row
	case !got.Present:
		row.Status = Warn
		row.Detail = "尚未创建虚拟网卡"
		row.Suggestion = "加入房间后会自动创建；若已加入仍未出现，请检查驱动项"
		return row
	}
	if got.Address == "" {
		row.Status = Fail
		row.Detail = fmt.Sprintf("虚拟网卡 %s 没有隧道地址", got.Name)
		row.Suggestion = "离开房间再重新加入，让核心重新配置地址"
		return row
	}
	if !got.Upstream {
		row.Status = Warn
		row.Detail = fmt.Sprintf("%s 已配置但收发停滞", got.Name)
		row.Suggestion = "检查是否被安全软件拦截，或重启虚拟网卡"
	}
	parts := []string{got.Name}
	if got.MTU > 0 {
		parts = append(parts, fmt.Sprintf("MTU %d", got.MTU))
	}
	row.Metric = strings.Join(parts, " / ")
	row.Detail = fmt.Sprintf("隧道地址 %s%s，虚拟网卡 %s", got.Address, maskSuffix(got.Prefix), got.Name)
	return row
}

func outboundRow(f facts, key string) Check {
	row := Check{Key: key, Title: "UDP 出站", Status: Pass}
	if f.outboundP != nil {
		row.Status = Fail
		row.Detail = "探测失败: " + f.outboundP.Error()
		row.Suggestion = "检查防火墙是否放行 UDP 出站"
		return row
	}
	got := f.outbound
	switch {
	case got.Error != "":
		row.Status = Fail
		row.Detail = "无法从 " + firstNonEmpty(got.Server, "STUN 服务器") + " 取得反射地址: " + got.Error
		row.Suggestion = "本机可能屏蔽了 UDP 出站。改用中继，或换一个 STUN 服务器后再试"
	case got.PublicIP == "":
		row.Status = Fail
		row.Detail = "STUN 有回应但没有公网地址"
		row.Suggestion = "网络可能只做地址转换而不反射；打洞会失败，房间将依赖中继"
	default:
		row.Metric = fmt.Sprintf("%s / %s", got.PublicIP, rttText(got.RTTMS))
		row.Detail = "公网方向可达，打洞具备条件"
		if got.NAT != "" {
			row.Detail = fmt.Sprintf("公网地址 %s，NAT 类型 %s", got.PublicIP, got.NAT)
		}
		if got.Symmetric {
			row.Status = Warn
			row.Detail = "NAT 为对称型，端口不固定，打洞成功率低"
			row.Suggestion = "尽量使用 IPv6 直连或中继；路由器改成全锥形 NAT 可显著改善"
		}
	}
	return row
}

func (r *Runner) signallingRow(f facts, key string) Check {
	row := Check{Key: key, Title: "信令服务器", Status: Pass}
	got := f.link
	// The server is named even when the probe itself failed: the reader needs
	// to know which address could not be checked.
	server := firstNonEmpty(got.Server, r.cfg.ServerName, "信令服务器")
	if f.linkP != nil {
		row.Status = Fail
		row.Detail = server + " 检查失败: " + f.linkP.Error()
		row.Suggestion = "重新运行自检；若信令服务未配置可在设置里填写地址"
		return row
	}
	switch {
	case got.Error != "":
		row.Status = Fail
		row.Detail = server + " 不可达: " + got.Error
		row.Suggestion = "确认网络与证书可用；服务器地址可在设置里修改"
	case !got.Connected:
		row.Status = Warn
		row.Detail = server + " 可连接，但当前没有会话"
		row.Suggestion = "登录后会自动连接；若反复断开请查看日志里的握手记录"
	default:
		row.Metric = rttText(got.RTTMS)
		row.Detail = server + " 已连接"
		if got.Room != "" {
			row.Detail += "，房间 " + got.Room
		}
		if got.Reconnect > 0 {
			row.Status = Warn
			row.Detail = fmt.Sprintf("%s 已连接，但本次运行已重连 %d 次", server, got.Reconnect)
			row.Suggestion = "频繁重连通常来自网络切换或服务器重启"
		}
	}
	return row
}

func peersRow(f facts, key string) Check {
	row := Check{Key: key, Title: "成员连通性", Status: Pass}
	if f.peersP != nil {
		row.Status = Fail
		row.Detail = "读取成员状态失败: " + f.peersP.Error()
		row.Suggestion = "重新运行自检；若持续失败请查看核心日志"
		return row
	}
	peers := f.peers
	if len(peers) == 0 {
		row.Status = Warn
		row.Detail = "房间里没有其他成员"
		row.Suggestion = "邀请朋友加入房间后即可测试连通性"
		return row
	}

	var online, relayed, lossy int
	worst := 0.0
	worstName := ""
	for _, p := range peers {
		if p.Online {
			online++
		}
		if strings.EqualFold(p.Path, "relay") {
			relayed++
		}
		if p.LossPct >= lossyPeerPct {
			lossy++
		}
		if p.Online && p.RTTMS > worst {
			worst, worstName = p.RTTMS, p.Nickname
		}
	}
	row.Metric = fmt.Sprintf("%d/%d 在线", online, len(peers))
	switch {
	case online == 0:
		row.Status = Fail
		row.Detail = "所有成员都不通"
		row.Suggestion = "先看 UDP 出站与虚拟网卡两项，再重新加入房间"
	case lossy > 0:
		row.Status = Warn
		row.Detail = fmt.Sprintf("%d 个成员丢包超过 %d%%", lossy, lossyPeerPct)
		row.Suggestion = "丢包通常来自中继带宽不足或 Wi-Fi 干扰"
	default:
		row.Detail = fmt.Sprintf("%d 个成员链路正常，最慢 %s", online, rttNamed(worst, worstName))
	}
	if relayed > 0 && row.Status == Pass {
		row.Status = Warn
		row.Detail = fmt.Sprintf("%d 个成员走中继，延迟会高于直连", relayed)
		row.Suggestion = "中继占服务器带宽；如需直连可检查双方 NAT 类型"
	}
	return row
}

const lossyPeerPct = 2

func smbRow(f facts, key string) Check {
	row := Check{Key: key, Title: "文件共享服务", Status: Pass}
	if f.smbP != nil {
		row.Status = Fail
		row.Detail = "检查失败: " + f.smbP.Error()
		row.Suggestion = "确认 PowerShell 可用且进程已提升"
		return row
	}
	got := f.smb
	switch {
	case got.Error != "":
		row.Status = Fail
		row.Detail = "无法读取共享服务状态: " + got.Error
		row.Suggestion = "确认 PowerShell 可用且进程已提升"
	case !got.ServiceRunning:
		row.Status = Fail
		row.Detail = "Server(LanmanServer) 服务未运行"
		row.Suggestion = "在服务里启动 Server 服务，或恢复被安全软件禁用的依赖项"
	default:
		row.Metric = fmt.Sprintf("%d 个共享 / %d 个映射", got.Shares, got.Mappings)
		row.Detail = "共享服务正常"
		if got.Shares == 0 && got.Mappings == 0 {
			row.Status = Warn
			row.Detail = "服务正常，但当前没有共享也没有映射"
			row.Suggestion = "在共享页发布一个文件夹，或挂载朋友的共享"
		}
	}
	return row
}

func hostsRow(f facts, key string) Check {
	row := Check{Key: key, Title: "主机名解析", Status: Pass, Fixable: true}
	if f.hostsP != nil {
		row.Status = Fail
		row.Detail = "检查失败: " + f.hostsP.Error()
		row.Suggestion = "重新运行自检；若持续失败请检查系统文件权限"
		return row
	}
	got := f.hosts
	switch {
	case !got.Writable:
		row.Status = Fail
		row.Detail = firstNonEmpty(got.Path, "hosts 文件") + " 不可写"
		if got.Error != "" {
			row.Detail += ": " + got.Error
		}
		row.Suggestion = "安全软件常锁定 hosts；请允许 TunP2P 写入，或临时关闭保护"
	default:
		row.Metric = fmt.Sprintf("%d 条", got.Entries)
		row.Detail = fmt.Sprintf("%s 可写，当前发布 %d 个虚拟主机名", got.Path, got.Entries)
		if got.Entries == 0 {
			row.Status = Warn
			row.Detail = "hosts 可写，但没有发布任何虚拟主机名"
			row.Suggestion = "加入房间后会自动写入成员名称"
		}
	}
	return row
}

func firewallRow(f facts, key string) Check {
	row := Check{Key: key, Title: "共享防火墙规则", Status: Pass, Fixable: true}
	if f.firewallP != nil {
		row.Status = Fail
		row.Detail = "检查失败: " + f.firewallP.Error()
		row.Suggestion = "以管理员身份运行后重试"
		return row
	}
	got := f.firewall
	switch {
	case got.Error != "":
		row.Status = Fail
		row.Detail = "无法读取防火墙规则: " + got.Error
		row.Suggestion = "net.exe 与 wf.msc 都需要提升令牌，请以管理员身份运行后重试"
	case !got.RulePresent:
		row.Status = Warn
		row.Detail = "还没有放行 TCP 445 的规则"
		row.Suggestion = "发布共享或加入房间时会自动添加；也可以手动新建限定虚拟网卡的入站规则"
	case !got.Enabled:
		row.Status = Warn
		row.Detail = "规则存在但被禁用"
		row.Suggestion = "在高级安全防火墙里启用该规则"
	case !got.ScopeLocal:
		row.Status = Warn
		row.Detail = "规则没有限定在虚拟网卡上，SMB 会对局域网开放"
		row.Suggestion = "重新加入房间让核心重写规则，或手动把作用范围限定为 TunP2P 网卡"
	default:
		adapter := firstNonEmpty(got.Adapter, "虚拟网卡")
		row.Metric = adapter
		row.Detail = fmt.Sprintf("入站 445 仅在 %s 上放行", adapter)
	}
	return row
}

// Views converts a run for the API.
func Views(checks []Check) []httpapi.DiagnoseCheck {
	out := make([]httpapi.DiagnoseCheck, 0, len(checks))
	for _, c := range checks {
		out = append(out, c.View())
	}
	return out
}

// Summarise counts the verdicts, which the header of the page shows.
func Summarise(checks []Check) (pass, warn, fail int) {
	for _, c := range checks {
		switch c.Status {
		case Pass:
			pass++
		case Warn:
			warn++
		case Pending:
			// 进度帧里的占位行，不算失败也不计入任何一档
		default:
			fail++
		}
	}
	return pass, warn, fail
}

// Ordered returns the rows sorted by key, which is what the "copy diagnostics"
// text uses so two runs are comparable line by line.
func Ordered(checks []Check) []Check {
	out := append([]Check(nil), checks...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func rttText(ms float64) string {
	if ms <= 0 {
		return "无往返"
	}
	if ms < 1 {
		return "<1ms"
	}
	return fmt.Sprintf("%.0fms", ms)
}

func rttNamed(ms float64, name string) string {
	if name == "" {
		return "无"
	}
	return fmt.Sprintf("%s %s", name, rttText(ms))
}

func maskSuffix(prefix int) string {
	if prefix <= 0 {
		return ""
	}
	return fmt.Sprintf("/%d", prefix)
}
