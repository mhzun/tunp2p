package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"tunp2p/core/internal/config"
	"tunp2p/core/internal/diag"
	"tunp2p/core/internal/httpapi"
	"tunp2p/core/internal/share"
	"tunp2p/core/internal/stunx"
	"tunp2p/core/internal/sysinfo"
	"tunp2p/core/internal/winexec"
)

// diagTimeout keeps the whole self-test inside the shell's ninety-second
// allowance, with room for the response to travel back.
const diagTimeout = 75 * time.Second

// Diagnose answers POST /api/diagnose.
//
// The runner owns the row wording; this layer only supplies readings. A check
// that cannot be answered is a warn row, never a failed request, because the page
// exists to show which parts of the machine still work.
func (e *Engine) Diagnose(ctx context.Context) (httpapi.DiagnoseView, error) {
	timeout := diagTimeout
	if dl, ok := ctx.Deadline(); ok {
		if remaining := time.Until(dl); remaining < timeout {
			timeout = remaining
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// 每完成一波就推一条 WS 事件：用户在页面上能看着结果一行行填出来，
	// 而不是盯着转圈等最慢的那条探针。
	// 第一帧是九行骨架（决定了显示顺序），后面每帧把完成的行原位替换掉：
	// 前端不用猜“还差哪几项”，也不用自己排序。
	var seen []diag.Check
	upsert := func(rows []diag.Check) {
		for _, row := range rows {
			replaced := false
			for i := range seen {
				if seen[i].Key == row.Key {
					seen[i] = row
					replaced = true
					break
				}
			}
			if !replaced {
				seen = append(seen, row)
			}
		}
		e.emit("diagnose", partialView(seen))
	}
	checks := e.diag.RunWith(runCtx, upsert)
	pass, warn, fail := diag.Summarise(checks)
	view := httpapi.DiagnoseView{Checks: diag.Views(checks)}
	view.Summary.Pass = pass
	view.Summary.Warn = warn
	view.Summary.Fail = fail
	view.Done = true
	return view, nil
}

func partialView(checks []diag.Check) httpapi.DiagnoseView {
	pass, warn, fail := diag.Summarise(checks)
	view := httpapi.DiagnoseView{Checks: diag.Views(checks)}
	view.Summary.Pass, view.Summary.Warn, view.Summary.Fail = pass, warn, fail
	return view
}

// probes reads the engine for the self-test.
//
// Every method runs in its own goroutine under its own deadline and may run while
// a room is live, so each one takes the shortest lock it can and none of them
// mutate.
type probes struct{ e *Engine }

var _ diag.Probes = probes{}

// Elevation reports the process token, which decides whether the adapter, the
// hosts file and SMB are reachable at all.
func (p probes) Elevation(_ context.Context) (diag.Elevation, error) {
	got := sysinfo.Check()
	return diag.Elevation{
		Elevated:     got.Elevated,
		Admin:        got.Admin,
		Impersonated: got.Elevated && !got.Admin,
		Error:        got.Reason,
	}, nil
}

// Adapter describes the virtual interface from the live tunnel. Outside a room
// there is nothing to describe, which the runner turns into the pair of warn rows
// saying a room has to be joined first.
func (p probes) Adapter(_ context.Context) (diag.Adapter, error) {
	p.e.cfgMu.Lock()
	name := p.e.cfg.Adapter
	mtu := p.e.cfg.Net.MTU
	p.e.cfgMu.Unlock()

	row := diag.Adapter{Name: name, MTU: mtu, Driver: "wintun"}
	link, ok := p.e.currentLink()
	if !ok {
		return row, nil
	}
	p.e.mu.RLock()
	virtualIP, subnet, dev := link.virtualIP, link.subnet, link.dev
	note := link.tunNote
	ep := link.ep
	p.e.mu.RUnlock()

	if dev == nil {
		row.Error = firstNonEmpty(note, "虚拟网卡尚未创建")
		return row, nil
	}
	row.Present = true
	row.Name = dev.Name()
	row.Address = virtualIP.String()
	row.Prefix = subnet.Bits()
	row.Driver = dev.Driver()
	// Upstream means the interface has a data plane behind it. A Null device is
	// the environment's answer, and the note above is what the row reports.
	row.Upstream = ep != nil && note == ""
	if note != "" {
		row.Error = note
	}
	return row, nil
}

// Outbound reports what a STUN server saw, probing now when no room has done it
// already.
//
// A detached socket is honest here: outside a room there is no mapping to reuse,
// and the value is only ever shown as a NAT type, never handed to a punch.
func (p probes) Outbound(ctx context.Context) (diag.Outbound, error) {
	if link, ok := p.e.currentLink(); ok {
		p.e.mu.RLock()
		report := link.stun
		p.e.mu.RUnlock()
		if report != nil {
			return outboundOf(p.e.serverName(), report), nil
		}
	}

	servers := p.e.stunServers()
	if len(servers) == 0 {
		return diag.Outbound{Server: p.e.serverName(), Error: "配置里没有 STUN 服务器"}, nil
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		return diag.Outbound{Error: fmt.Sprintf("UDP 探测端口不可用: %s", errText(err))}, nil
	}
	defer conn.Close()

	client := stunx.NewClient(conn)
	defer client.Abandon()
	report := client.Classify(ctx, servers, stunProbeTimeout)
	return outboundOf(p.e.serverName(), report), nil
}

func outboundOf(server string, report *stunx.Report) diag.Outbound {
	row := diag.Outbound{
		Server:    server,
		PublicIP:  firstNonEmpty(report.PublicIPv4, report.PublicIPv6),
		NAT:       natLabel(report.NATType),
		Symmetric: report.NATType == "symmetric",
	}
	for _, res := range report.Results {
		if res.OK() && res.RTTMS > 0 {
			row.RTTMS = float64(res.RTTMS)
			break
		}
	}
	if row.PublicIP == "" {
		row.Error = "没有 STUN 服务器回答，UDP 出站可能被拦截"
	}
	return row
}

// Signalling reports the socket to the room server.
func (p probes) Signalling(_ context.Context) (diag.Link, error) {
	p.e.mu.RLock()
	client := p.e.sig
	host := p.e.sigHost
	link := p.e.link
	p.e.mu.RUnlock()

	row := diag.Link{Server: firstNonEmpty(host, p.e.serverName())}
	if link != nil && link.room != nil {
		row.Room = firstNonEmpty(link.room.Name, link.room.Code)
	}
	if client == nil {
		row.Error = "尚未登录信令服务器"
		return row, nil
	}
	st := client.Status()
	row.Connected = st.Connected
	row.RTTMS = float64(st.RTT.Microseconds()) / 1000
	row.Reconnect = st.Retries
	if st.Server != "" {
		row.Server = st.Server
	}
	if !st.Connected {
		row.Error = firstNonEmpty(st.LastError, "信令连接已断开")
	}
	return row, nil
}

// Peers lists the members the data plane knows, with the smoothed numbers the
// connection page shows rather than the instantaneous ones.
func (p probes) Peers(_ context.Context) ([]diag.Peer, error) {
	link, ok := p.e.currentLink()
	if !ok || link.ep == nil {
		return []diag.Peer{}, nil
	}
	p.e.observeQuality()
	out := make([]diag.Peer, 0, len(link.ep.Peers()))
	for _, s := range link.ep.Peers() {
		row := diag.Peer{
			Nickname: firstNonEmpty(s.Nickname, s.SessionID),
			Path:     string(s.Path),
			RTTMS:    float64(s.RTTUS) / 1000,
			LossPct:  s.LossPct,
			Online:   s.Online,
		}
		if q, ok := p.e.qual.Peer(s.ID); ok {
			row.RTTMS = float64(q.RTTUS) / 1000
			row.LossPct = q.LossPct
			row.Online = q.Online
			if q.Path != "" {
				row.Path = q.Path
			}
		}
		out = append(out, row)
	}
	return out, nil
}

// SMB asks Windows whether the file service is up and what it is holding.
func (p probes) SMB(ctx context.Context) (diag.SMBState, error) {
	// 这三条各自要起一个 PowerShell（本机实测一次冷启动约 3.5 秒），串行跑必定撞上
	// 单探针 8 秒预算 —— 用户看到的「共享命令无法执行: exited 1: no output」其实是超时被杀，
	// 不是共享真的坏了。并发之后总耗时变成最慢的那一条。
	var (
		local      []share.Share
		mounts     []share.Mount
		service    share.ServiceState
		sharesErr  error
		mountsErr  error
		serviceErr error
		wg         sync.WaitGroup
	)
	wg.Add(3)
	go func() { defer wg.Done(); local, sharesErr = p.e.shrMgr.Local(ctx) }()
	go func() { defer wg.Done(); mounts, mountsErr = p.e.shrMgr.Mounts(ctx) }()
	go func() { defer wg.Done(); service, serviceErr = p.e.shrMgr.Service(ctx) }()
	wg.Wait()

	state := diag.SMBState{Shares: len(local), Mappings: len(mounts)}
	if sharesErr != nil && mountsErr != nil {
		state.Error = errText(sharesErr)
		return state, nil
	}
	if serviceErr != nil {
		state.Error = errText(serviceErr)
		return state, nil
	}
	state.ServiceRunning = service.Running
	state.Started = service.Started
	return state, nil
}

// Hosts reports the virtual name resolution.
func (p probes) Hosts(_ context.Context) (diag.HostsState, error) {
	p.e.mu.RLock()
	dns := p.e.dns
	p.e.mu.RUnlock()

	state := diag.HostsState{Path: dns.Path()}
	records, err := dns.Records()
	if err != nil {
		state.Error = errText(err)
		return state, nil
	}
	state.Entries = len(records)
	if err := dns.Writable(); err != nil {
		state.Error = errText(err)
	}
	return state, nil
}

// Firewall reads back the one rule this program owns.
//
// The scope is reported as satisfied when Windows would not name the interface,
// because a rule under this display name is only ever written with
// interface=<virtual adapter>: a filter the cmdlets could not resolve is a
// reporting gap, not an SMB port open to the LAN.
func (p probes) Firewall(ctx context.Context) (diag.FirewallState, error) {
	adapter := p.e.adapterName()
	state, err := p.e.shrMgr.Firewall(ctx)
	if err != nil {
		return diag.FirewallState{Error: errText(err)}, nil
	}
	return diag.FirewallState{
		RulePresent: state.Present,
		Enabled:     state.Enabled,
		Adapter:     firstNonEmpty(state.Adapter, adapter),
		ScopeLocal:  state.Present && (state.Scoped || state.Adapter == ""),
	}, nil
}

// Traffic answers GET /api/traffic.
func (e *Engine) Traffic(window string) (httpapi.TrafficView, error) {
	view := e.rates.Window(e.rates.ParseWindow(window))
	return httpapi.TrafficView{
		PeriodUp:   view.PeriodUp,
		PeriodDown: view.PeriodDown,
		PeakUp:     view.PeakUp,
		PeakDown:   view.PeakDown,
		TotalUp:    view.TotalUp,
		TotalDown:  view.TotalDown,
		Sessions:   view.Sessions,
		RelayRatio: view.RelayRatio,
		Up:         nonNilSamples(view.Up),
		Down:       nonNilSamples(view.Down),
	}, nil
}

// nonNilSamples keeps both arrays present in the JSON even on a core that has
// never sampled, because the frontend draws the chart by indexing them.
func nonNilSamples(in []int64) []int64 {
	if in == nil {
		return []int64{}
	}
	return in
}

// serverName labels the rows with the host the user actually pointed at, which
// may differ from the configured default.
func (e *Engine) serverName() string {
	e.mu.RLock()
	host := e.sigHost
	e.mu.RUnlock()
	if host != "" {
		return host
	}
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	return e.cfg.Server
}

// adapterName reads the configured interface alias.
func (e *Engine) adapterName() string {
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	return e.cfg.Adapter
}

// stunServers copies the configured probe list.
func (e *Engine) stunServers() []string {
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	return append([]string{}, e.cfg.Net.STUNServers...)
}

// Fix answers POST /api/diagnose/fix: the one-click repair behind the
// diagnostics page.
//
// Deliberately narrow. Only the two rows whose repair touches nothing but our
// own state — the marked hosts block and the TunP2P-SMB firewall rule — are
// acted on. Everything else answers with guidance text, because starting
// services, editing the registry or re-installing a driver changes more than
// this program owns and must stay the user's decision.
//
// Both repairs are idempotent: the hosts sync rewrites a marked block and the
// firewall enable deletes the rule before adding it, so a second click cannot
// duplicate anything.
func (e *Engine) Fix(ctx context.Context, key string) (httpapi.DiagnoseFixView, error) {
	switch key {
	case diag.KeyHosts:
		return e.fixHosts(ctx)
	case diag.KeyFirewall:
		return e.fixFirewall(ctx)
	default:
		return httpapi.DiagnoseFixView{}, unsupportedFixKey(key)
	}
}

// unsupportedFixKey refuses a key the repair will not act on.
//
// It carries a 400 rather than falling through respondErr's default 500: an
// unknown key is the caller's mistake, not an internal failure, and the page
// shows the Chinese phrase either way.
type unsupportedFixKey string

func (k unsupportedFixKey) Error() string {
	return fmt.Sprintf("检查项 %s 不支持一键修复", string(k))
}

func (unsupportedFixKey) HTTPStatus() int { return 400 }

// fixHosts republishes the roster's names into the hosts file.
//
// A failure is reported in place rather than as an HTTP error: "security
// software is holding the file" is an answer the user can act on, and the row
// repaints with the reason instead of only raising a toast.
func (e *Engine) fixHosts(ctx context.Context) (httpapi.DiagnoseFixView, error) {
	view := httpapi.DiagnoseFixView{Key: diag.KeyHosts, Title: "主机名解析"}

	e.cfgMu.Lock()
	enabled := config.Bool(e.cfg.DNS.Enabled, true)
	e.cfgMu.Unlock()
	if !enabled {
		view.Status = "warn"
		view.Detail = "虚拟域名解析已在设置里关闭，一键修复不会绕过这个开关"
		view.Message = "到「设置 → 网络」打开虚拟域名解析后再修复"
		return view, nil
	}

	entries := e.rosterDNSEntries()
	if _, err := e.dns.Sync(ctx, entries); err != nil {
		view.Status = "fail"
		view.Detail = "写入 hosts 失败：" + userErrText(err)
		view.Message = "安全软件常锁定 hosts 文件；请将 TunP2P 加入白名单，或以管理员身份运行后重试"
		e.log.Warn("one-click hosts fix failed", "err", err)
		return view, nil
	}
	if len(entries) == 0 {
		view.Status = "warn"
		view.Detail = "hosts 已可写，但还没有可发布的成员名称"
		view.Message = "加入房间后会自动写入成员名称"
		return view, nil
	}
	view.Fixed = true
	view.Status = "pass"
	view.Metric = fmt.Sprintf("%d 条", len(entries))
	view.Detail = fmt.Sprintf("已写入 %d 个虚拟主机名", len(entries))
	return view, nil
}

// fixFirewall rewrites the SMB inbound rule scoped to the virtual adapter.
//
// An explicit click overrides the AutoFirewall setting — that switch governs
// what joining a room does automatically, not what the user may ask for — but
// it cannot override a missing adapter name: without it the rule would apply
// on every interface, which is the one shape that must never exist.
func (e *Engine) fixFirewall(ctx context.Context) (httpapi.DiagnoseFixView, error) {
	view := httpapi.DiagnoseFixView{Key: diag.KeyFirewall, Title: "共享防火墙规则"}

	adapter := e.adapterName()
	if adapter == "" {
		view.Status = "fail"
		view.Detail = "缺少虚拟网卡名称，无法把规则限定在虚拟网络上"
		view.Message = "先在设置里恢复默认的虚拟网卡名称，再重新修复"
		return view, nil
	}
	if err := e.shrMgr.EnableFirewall(ctx); err != nil {
		view.Status = "fail"
		view.Detail = "写入防火墙规则失败：" + userErrText(err)
		view.Message = "请以管理员身份运行 TunP2P；若被安全软件拦截，请将其加入白名单后重试"
		e.log.Warn("one-click firewall fix failed", "err", err)
		return view, nil
	}
	// Read the rule back rather than trusting the netsh exit code, so the row
	// repaints from what Windows actually holds now.
	state, err := e.shrMgr.Firewall(ctx)
	if err != nil {
		view.Status = "warn"
		view.Detail = "规则已写入，但读回校验失败：" + userErrText(err)
		return view, nil
	}
	if !state.Present || !state.Enabled {
		view.Status = "fail"
		view.Detail = "规则写入后仍处于禁用状态，可能被组策略或安全软件接管"
		view.Message = "在高级安全防火墙里检查 " + share.FirewallRule + " 规则"
		return view, nil
	}
	view.Fixed = true
	view.Status = "pass"
	view.Metric = firstNonEmpty(state.Adapter, adapter)
	view.Detail = fmt.Sprintf("入站 TCP 445 已仅在 %s 上放行", view.Metric)
	return view, nil
}

// userErrText renders a repair failure for the diagnostics page: a helper
// command error becomes the Chinese sentence winexec derived from it (antivirus
// interception, elevation, timeout), anything else falls back to its own text.
func userErrText(err error) string {
	var werr *winexec.Error
	if errors.As(err, &werr) {
		return werr.UserMessage()
	}
	return errText(err)
}
