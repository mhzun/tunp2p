package diag

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"tunp2p/core/internal/logging"
)

func TestMain(m *testing.M) {
	if os.Getenv("TUNP2P_TEST_LOG") == "" {
		logging.SetWriter(io.Discard)
	} else {
		logging.SetLevel(logging.LevelDebug)
	}
	os.Exit(m.Run())
}

// fake is a Probes whose answers are all set by the test; every method also
// records that it was reached, which is how the ordering test knows a check
// was skipped rather than merely quiet.
type fake struct {
	// probes answer from concurrent goroutines, so recording them needs a lock
	// or calls go missing and the ordering tests flake.
	mu    sync.Mutex
	calls []string

	elevation  Elevation
	adapter    Adapter
	outbound   Outbound
	signalling Link
	peers      []Peer
	smb        SMBState
	hosts      HostsState
	firewall   FirewallState

	elevationErr  error
	adapterErr    error
	outboundErr   error
	signalErr     error
	peersErr      error
	smbErr        error
	hostsErr      error
	firewallErr   error
	panicOn       string
	blockOn       string
	blockDuration time.Duration

	// cancelAfter cuts the run short once this many probes have answered,
	// which is what a shutdown does to a diagnose in flight.
	cancelAfter int
	cancel      context.CancelFunc
}

func (f *fake) note(key string) {
	f.mu.Lock()
	f.calls = append(f.calls, key)
	n := len(f.calls)
	f.mu.Unlock()
	if f.cancel != nil && n == f.cancelAfter {
		f.cancel()
	}
}

func (f *fake) Elevation(ctx context.Context) (Elevation, error) {
	f.note(KeyElevation)
	if err := f.wait(ctx, KeyElevation); err != nil {
		return Elevation{}, err
	}
	if f.panicOn == KeyElevation {
		panic("elevation exploded")
	}
	return f.elevation, f.elevationErr
}

func (f *fake) Adapter(ctx context.Context) (Adapter, error) {
	f.note(KeyAdapter)
	if err := f.wait(ctx, KeyAdapter); err != nil {
		return Adapter{}, err
	}
	if f.panicOn == KeyAdapter || f.panicOn == KeyDriver {
		panic("adapter exploded")
	}
	return f.adapter, f.adapterErr
}

func (f *fake) Outbound(ctx context.Context) (Outbound, error) {
	f.note(KeyOutbound)
	if err := f.wait(ctx, KeyOutbound); err != nil {
		return Outbound{}, err
	}
	return f.outbound, f.outboundErr
}

func (f *fake) Signalling(ctx context.Context) (Link, error) {
	f.note(KeySignalling)
	if err := f.wait(ctx, KeySignalling); err != nil {
		return Link{}, err
	}
	return f.signalling, f.signalErr
}

func (f *fake) Peers(ctx context.Context) ([]Peer, error) {
	f.note(KeyPeers)
	if err := f.wait(ctx, KeyPeers); err != nil {
		return nil, err
	}
	if f.panicOn == KeyPeers {
		panic(nil)
	}
	return f.peers, f.peersErr
}

func (f *fake) SMB(ctx context.Context) (SMBState, error) {
	f.note(KeySMB)
	if err := f.wait(ctx, KeySMB); err != nil {
		return SMBState{}, err
	}
	return f.smb, f.smbErr
}

func (f *fake) Hosts(ctx context.Context) (HostsState, error) {
	f.note(KeyHosts)
	if err := f.wait(ctx, KeyHosts); err != nil {
		return HostsState{}, err
	}
	return f.hosts, f.hostsErr
}

func (f *fake) Firewall(ctx context.Context) (FirewallState, error) {
	f.note(KeyFirewall)
	if err := f.wait(ctx, KeyFirewall); err != nil {
		return FirewallState{}, err
	}
	return f.firewall, f.firewallErr
}

// wait imitates a probe that respects its deadline; a probe that ignores it is
// covered separately by TestACheckThatIgnoresItsDeadlineStillEndsTheRun.
func (f *fake) wait(ctx context.Context, key string) error {
	if f.blockOn != key {
		return nil
	}
	select {
	case <-time.After(f.blockDuration):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func healthy() *fake {
	return &fake{
		elevation: Elevation{Elevated: true, Admin: true},
		adapter:   Adapter{Present: true, Name: "TunP2P", Address: "10.0.0.3", Prefix: 24, MTU: 1400, Driver: "wintun 0.14", Upstream: true},
		outbound:  Outbound{Server: "stun:stun.l.google.com:19302", PublicIP: "203.0.113.7", RTTMS: 18, NAT: "FullCone"},
		signalling: Link{
			Server: "p2p.mhzun.top", Connected: true, RTTMS: 32, Room: "REDALERT",
		},
		peers: []Peer{{Nickname: "hao", Path: "punched", RTTMS: 40, Online: true}},
		smb:   SMBState{ServiceRunning: true, Shares: 2, Mappings: 1},
		hosts: HostsState{Path: `C:\Windows\System32\drivers\etc\hosts`, Writable: true, Entries: 3},
		firewall: FirewallState{
			RulePresent: true, Enabled: true, Adapter: "TunP2P", ScopeLocal: true,
		},
	}
}

func row(t *testing.T, checks []Check, key string) Check {
	t.Helper()
	for _, c := range checks {
		if c.Key == key {
			return c
		}
	}
	t.Fatalf("no check with key %q in %v", key, checks)
	return Check{}
}

func TestRunCoversEveryCheckInOrder(t *testing.T) {
	probes := healthy()
	checks := New(probes, Config{}).Run(context.Background())

	want := []string{KeyElevation, KeyDriver, KeyAdapter, KeyOutbound, KeySignalling, KeyPeers, KeySMB, KeyHosts, KeyFirewall}
	if len(checks) != len(want) {
		t.Fatalf("checks = %d, want %d", len(checks), len(want))
	}
	for i, key := range want {
		if checks[i].Key != key {
			t.Errorf("check %d = %q, want %q", i, checks[i].Key, key)
		}
		if checks[i].Title == "" {
			t.Errorf("check %q has no title", key)
		}
		// Every row has to say something: an empty detail renders as a blank
		// line and reads as a broken page.
		if strings.TrimSpace(checks[i].Detail) == "" {
			t.Errorf("check %q has no detail", key)
		}
	}
	// Each probe answers once per run even though the driver and the adapter
	// rows both read it: enumerating interfaces twice could as easily report
	// two different truths inside one run.
	if got := countCall(probes.calls, KeyAdapter); got != 1 {
		t.Errorf("Adapter probed %d times, want 1", got)
	}

	pass, warn, fail := Summarise(checks)
	if pass != len(want) || warn != 0 || fail != 0 {
		t.Errorf("summary = %d/%d/%d, want all pass", pass, warn, fail)
	}
}

func countCall(calls []string, key string) int {
	n := 0
	for _, c := range calls {
		if c == key {
			n++
		}
	}
	return n
}

func TestElevationStates(t *testing.T) {
	cases := []struct {
		name    string
		probe   Elevation
		err     error
		want    Status
		says    string
		suggest bool
	}{
		{name: "elevated", probe: Elevation{Elevated: true, Admin: true}, want: Pass},
		{
			name:    "admin but not raised",
			probe:   Elevation{Admin: true},
			want:    Warn,
			suggest: true,
		},
		{
			name:  "plain user",
			probe: Elevation{},
			want:  Fail,
			says:  "管理员",
		},
		{
			name: "unreadable",
			err:  errors.New("OpenProcessToken 失败"),
			want: Warn,
			says: "OpenProcessToken",
		},
		{
			name:  "elevated with a note",
			probe: Elevation{Elevated: true, Admin: true, Error: "组策略限制了部分能力"},
			want:  Warn,
			says:  "组策略",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probes := healthy()
			probes.elevation = tc.probe
			probes.elevationErr = tc.err
			checks := New(probes, Config{}).Run(context.Background())
			got := row(t, checks, KeyElevation)
			if got.Status != tc.want {
				t.Errorf("status = %q, want %q (%s)", got.Status, tc.want, got.Detail)
			}
			if tc.says != "" && !strings.Contains(got.Detail, tc.says) {
				t.Errorf("detail = %q, want it to mention %q", got.Detail, tc.says)
			}
			if tc.suggest && got.Suggestion == "" {
				t.Errorf("a non-pass row must tell the user what to do")
			}
			if got.Status == Pass && got.Suggestion != "" {
				t.Errorf("a passing row should not suggest anything")
			}
		})
	}
}

func TestDriverAndAdapterStates(t *testing.T) {
	cases := []struct {
		name   string
		probe  Adapter
		err    error
		driver Status
		iface  Status
	}{
		{name: "healthy", probe: healthy().adapter, driver: Pass, iface: Pass},
		{
			name:   "no device yet",
			probe:  Adapter{Error: ""},
			driver: Warn,
			iface:  Warn,
		},
		{
			name:   "driver missing",
			probe:  Adapter{Error: "wintun.dll 未找到"},
			driver: Fail,
			iface:  Fail,
		},
		{
			name:   "no address",
			probe:  Adapter{Present: true, Name: "TunP2P", Driver: "wintun"},
			driver: Pass,
			iface:  Fail,
		},
		{
			name:   "quiet adapter",
			probe:  Adapter{Present: true, Name: "TunP2P", Address: "10.0.0.3", Prefix: 24},
			driver: Pass,
			iface:  Warn,
		},
		{
			name:   "probe failed",
			err:    errors.New("EnumerateAdapters 失败"),
			driver: Fail,
			iface:  Fail,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probes := healthy()
			probes.adapter = tc.probe
			probes.adapterErr = tc.err
			checks := New(probes, Config{}).Run(context.Background())

			driver := row(t, checks, KeyDriver)
			if driver.Status != tc.driver {
				t.Errorf("driver = %q, want %q (%s)", driver.Status, tc.driver, driver.Detail)
			}
			iface := row(t, checks, KeyAdapter)
			if iface.Status != tc.iface {
				t.Errorf("adapter = %q, want %q (%s)", iface.Status, tc.iface, iface.Detail)
			}
			if iface.Status != Pass && iface.Suggestion == "" {
				t.Errorf("adapter row must carry a suggestion: %+v", iface)
			}
		})
	}
}

func TestOutboundStates(t *testing.T) {
	cases := []struct {
		name  string
		probe Outbound
		err   error
		want  Status
		says  string
	}{
		{name: "public", probe: Outbound{PublicIP: "203.0.113.7", RTTMS: 18, NAT: "FullCone"}, want: Pass, says: "FullCone"},
		{
			name:  "symmetric nat",
			probe: Outbound{PublicIP: "203.0.113.7", Symmetric: true},
			want:  Warn,
			says:  "对称",
		},
		{
			name:  "answered with no address",
			probe: Outbound{},
			want:  Fail,
		},
		{
			name:  "unreachable",
			probe: Outbound{Error: "所有 STUN 服务器都超时"},
			want:  Fail,
			says:  "STUN",
		},
		{name: "probe error", err: errors.New("stunx: no servers"), want: Fail, says: "no servers"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probes := healthy()
			probes.outbound = tc.probe
			probes.outboundErr = tc.err
			got := row(t, New(probes, Config{}).Run(context.Background()), KeyOutbound)
			if got.Status != tc.want {
				t.Errorf("status = %q, want %q (%s)", got.Status, tc.want, got.Detail)
			}
			if tc.says != "" && !strings.Contains(got.Detail, tc.says) {
				t.Errorf("detail = %q, want %q", got.Detail, tc.says)
			}
			if tc.want == Pass && got.Metric == "" {
				t.Errorf("a passing UDP check should report the address and delay")
			}
		})
	}
}

func TestSignallingStates(t *testing.T) {
	cases := []struct {
		name  string
		probe Link
		err   error
		want  Status
		says  string
	}{
		{name: "in a room", probe: Link{Server: "p2p.mhzun.top", Connected: true, RTTMS: 32, Room: "AB12CD"}, want: Pass, says: "AB12CD"},
		{name: "idle", probe: Link{Server: "p2p.mhzun.top"}, want: Warn},
		{
			name:  "flappy",
			probe: Link{Server: "p2p.mhzun.top", Connected: true, Reconnect: 4},
			want:  Warn,
			says:  "4 次",
		},
		{name: "down", probe: Link{Error: "连接被重置"}, want: Fail, says: "重置"},
		{name: "error", err: errors.New("no server configured"), want: Fail, says: "no server"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probes := healthy()
			probes.signalling = tc.probe
			probes.signalErr = tc.err
			got := row(t, New(probes, Config{}).Run(context.Background()), KeySignalling)
			if got.Status != tc.want {
				t.Errorf("status = %q, want %q (%s)", got.Status, tc.want, got.Detail)
			}
			if tc.says != "" && !strings.Contains(got.Detail, tc.says) {
				t.Errorf("detail = %q, want %q", got.Detail, tc.says)
			}
		})
	}
}

func TestSignallingFallsBackToTheConfiguredServer(t *testing.T) {
	probes := healthy()
	probes.signalling = Link{}
	probes.signalErr = errors.New("dial failed")
	checks := New(probes, Config{ServerName: "p2p.mhzun.top"}).Run(context.Background())
	got := row(t, checks, KeySignalling)
	if !strings.Contains(got.Detail, "p2p.mhzun.top") {
		t.Errorf("detail = %q, want the configured server named", got.Detail)
	}
}

func TestPeersStates(t *testing.T) {
	cases := []struct {
		name  string
		peers []Peer
		err   error
		want  Status
		says  string
		metr  string
	}{
		{name: "empty", want: Warn, says: "没有其他成员"},
		{
			name:  "all offline",
			peers: []Peer{{Nickname: "hao", Path: "punched"}, {Nickname: "amy"}},
			want:  Fail,
		},
		{
			name:  "healthy",
			peers: []Peer{{Nickname: "hao", Path: "lan", RTTMS: 4, Online: true}, {Nickname: "amy", Path: "ipv6_direct", RTTMS: 22, Online: true}},
			want:  Pass,
			metr:  "2/2 在线",
			says:  "amy 22ms",
		},
		{
			name:  "one relayed",
			peers: []Peer{{Nickname: "hao", Path: "relay", RTTMS: 120, Online: true}},
			want:  Warn,
			says:  "中继",
		},
		{
			name:  "lossy",
			peers: []Peer{{Nickname: "hao", Path: "punched", RTTMS: 60, LossPct: 8, Online: true}},
			want:  Warn,
			says:  "丢包",
		},
		{name: "error", err: errors.New("engine stopped"), want: Fail, says: "engine stopped"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probes := healthy()
			probes.peers = tc.peers
			probes.peersErr = tc.err
			got := row(t, New(probes, Config{}).Run(context.Background()), KeyPeers)
			if got.Status != tc.want {
				t.Errorf("status = %q, want %q (%s)", got.Status, tc.want, got.Detail)
			}
			if tc.says != "" && !strings.Contains(got.Detail, tc.says) {
				t.Errorf("detail = %q, want %q", got.Detail, tc.says)
			}
			if tc.metr != "" && got.Metric != tc.metr {
				t.Errorf("metric = %q, want %q", got.Metric, tc.metr)
			}
		})
	}
}

func TestSharingHostsAndFirewallStates(t *testing.T) {
	cases := []struct {
		name     string
		smb      SMBState
		smbErr   error
		hosts    HostsState
		hostsErr error
		fire     FirewallState
		fireErr  error
		wantSMB  Status
		wantHost Status
		wantFire Status
	}{
		{
			name:     "all good",
			smb:      SMBState{ServiceRunning: true, Shares: 1},
			hosts:    HostsState{Writable: true, Entries: 2, Path: "hosts"},
			fire:     FirewallState{RulePresent: true, Enabled: true, ScopeLocal: true, Adapter: "TunP2P"},
			wantSMB:  Pass,
			wantHost: Pass,
			wantFire: Pass,
		},
		{
			name:     "nothing published",
			smb:      SMBState{ServiceRunning: true},
			hosts:    HostsState{Writable: true, Path: "hosts"},
			fire:     FirewallState{},
			wantSMB:  Warn,
			wantHost: Warn,
			wantFire: Warn,
		},
		{
			name:     "server stopped",
			smb:      SMBState{},
			hosts:    HostsState{Writable: true, Entries: 1, Path: "hosts"},
			fire:     FirewallState{RulePresent: true, Enabled: true, ScopeLocal: true},
			wantSMB:  Fail,
			wantHost: Pass,
			wantFire: Pass,
		},
		{
			name:     "hosts locked",
			smb:      SMBState{ServiceRunning: true, Shares: 1},
			hosts:    HostsState{Writable: false, Path: "hosts", Error: "另一个程序正在使用此文件"},
			fire:     FirewallState{RulePresent: true, Enabled: true, ScopeLocal: true},
			wantSMB:  Pass,
			wantHost: Fail,
			wantFire: Pass,
		},
		{
			name:     "rule too wide",
			smb:      SMBState{ServiceRunning: true, Shares: 1},
			hosts:    HostsState{Writable: true, Entries: 1, Path: "hosts"},
			fire:     FirewallState{RulePresent: true, Enabled: true},
			wantSMB:  Pass,
			wantHost: Pass,
			wantFire: Warn,
		},
		{
			name:     "rule disabled",
			smb:      SMBState{ServiceRunning: true, Shares: 1},
			hosts:    HostsState{Writable: true, Entries: 1, Path: "hosts"},
			fire:     FirewallState{RulePresent: true, ScopeLocal: true},
			wantSMB:  Pass,
			wantHost: Pass,
			wantFire: Warn,
		},
		{
			name:     "probe errors",
			smbErr:   errors.New("powershell missing"),
			hostsErr: errors.New("stat failed"),
			fireErr:  errors.New("netsh failed"),
			wantSMB:  Fail,
			wantHost: Fail,
			wantFire: Fail,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probes := healthy()
			probes.smb, probes.smbErr = tc.smb, tc.smbErr
			probes.hosts, probes.hostsErr = tc.hosts, tc.hostsErr
			probes.firewall, probes.firewallErr = tc.fire, tc.fireErr

			checks := New(probes, Config{}).Run(context.Background())
			if got := row(t, checks, KeySMB); got.Status != tc.wantSMB {
				t.Errorf("smb = %q, want %q (%s)", got.Status, tc.wantSMB, got.Detail)
			}
			if got := row(t, checks, KeyHosts); got.Status != tc.wantHost {
				t.Errorf("hosts = %q, want %q (%s)", got.Status, tc.wantHost, got.Detail)
			}
			if got := row(t, checks, KeyFirewall); got.Status != tc.wantFire {
				t.Errorf("firewall = %q, want %q (%s)", got.Status, tc.wantFire, got.Detail)
			}
			// Anything short of a pass has to tell the user what to do about it.
			for _, c := range checks {
				if c.Status != Pass && c.Suggestion == "" {
					t.Errorf("%q failed without a suggestion", c.Key)
				}
			}
		})
	}
}

func TestAFailingRowAlwaysHasASuggestion(t *testing.T) {
	// The all-healthy room is the one place a mistake would hide: every check
	// has to fail loudly enough to be covered by the state tables above.
	probes := &fake{}
	checks := New(probes, Config{}).Run(context.Background())
	for _, c := range checks {
		if c.Status == Pass {
			continue
		}
		if c.Suggestion == "" {
			t.Errorf("%q = %q with no suggestion: %s", c.Key, c.Status, c.Detail)
		}
	}
	if len(checks) != 9 {
		t.Fatalf("checks = %d, want 9", len(checks))
	}
}

func TestASlowProbeIsCutOff(t *testing.T) {
	probes := healthy()
	probes.blockOn = KeyOutbound
	probes.blockDuration = 10 * time.Second
	probes.elevation = Elevation{Admin: true, Elevated: true}

	start := time.Now()
	checks := New(probes, Config{PerCheck: 30 * time.Millisecond}).Run(context.Background())
	if len(checks) != 9 {
		t.Fatalf("checks = %d, want the run to continue past the slow probe", len(checks))
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("run took %s, want the per-check deadline to hold", elapsed)
	}
	if got := row(t, checks, KeyOutbound); got.Status != Fail {
		t.Errorf("outbound = %q, want a deadline miss to be a failure", got.Status)
	}
	// The checks after it still ran, which is the whole point of the deadline.
	if got := row(t, checks, KeyFirewall); got.Status != Pass {
		t.Errorf("firewall = %q, want later checks to be unaffected", got.Status)
	}
	if got := row(t, checks, KeyOutbound); !strings.Contains(got.Suggestion, "UDP") {
		t.Errorf("a deadline row must still say what to do: %q", got.Suggestion)
	}
}

func TestAPanickingProbeBecomesARow(t *testing.T) {
	probes := healthy()
	probes.panicOn = probePeers
	checks := New(probes, Config{}).Run(context.Background())

	got := row(t, checks, KeyPeers)
	if got.Status != Fail {
		t.Errorf("status = %q, want fail", got.Status)
	}
	if !strings.Contains(got.Detail, "检查崩溃") {
		t.Errorf("detail = %q", got.Detail)
	}
	if len(checks) != 9 {
		t.Errorf("checks = %d, want the run to finish", len(checks))
	}
	if row(t, checks, KeyHosts).Status != Pass {
		t.Errorf("later checks were skipped after a panic")
	}
}

func TestACancelledRunStopsImmediately(t *testing.T) {
	probes := healthy()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if checks := New(probes, Config{}).Run(ctx); len(checks) != 0 {
		t.Errorf("checks = %v, want nothing", checks)
	}
	if len(probes.calls) != 0 {
		t.Errorf("probes were called after cancellation: %v", probes.calls)
	}
}

func TestARunCutShortStillReportsWhatItKnows(t *testing.T) {
	probes := healthy()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	probes.cancelAfter = 3
	probes.cancel = cancel

	checks := New(probes, Config{}).Run(ctx)
	// Three probes answered before the cancellation, and every answered probe
	// owes at least one row: the report may not claim the whole run, but it
	// must not throw away what it knows either.
	if len(checks) < 3 || len(checks) == 9 {
		t.Fatalf("checks = %d, want the answered probes reported but the run cut short", len(checks))
	}
	probes.mu.Lock()
	answered := map[string]bool{}
	for _, c := range probes.calls {
		answered[c] = true
	}
	probes.mu.Unlock()
	probeOf := map[string]string{
		KeyElevation: KeyElevation, KeyDriver: KeyAdapter, KeyAdapter: KeyAdapter,
		KeyOutbound: KeyOutbound, KeySignalling: KeySignalling, KeyPeers: KeyPeers,
		KeySMB: KeySMB, KeyHosts: KeyHosts, KeyFirewall: KeyFirewall,
	}
	for _, c := range checks {
		if c.Detail == "" {
			t.Errorf("partial row %q is empty", c.Key)
		}
		// A row is only emitted for a probe that answered, so the report cannot
		// claim a check ran when nothing was read.
		if !answered[probeOf[c.Key]] {
			t.Errorf("row %q was reported without its probe", c.Key)
		}
	}
}

func TestEveryRowIsIdentifiable(t *testing.T) {
	checks := New(healthy(), Config{}).Run(context.Background())
	titles := map[string]bool{}
	for _, c := range checks {
		if c.Title == "" || c.Key == "" {
			t.Errorf("row %+v cannot be labelled", c)
		}
		if titles[c.Title] {
			t.Errorf("two rows share the title %q", c.Title)
		}
		titles[c.Title] = true
		if c.Status != Pass && c.Status != Warn && c.Status != Fail {
			t.Errorf("row %q has status %q", c.Key, c.Status)
		}
	}
	if len(titles) != len(checks) {
		t.Errorf("titles = %d, rows = %d", len(titles), len(checks))
	}
}

func TestViewsAndSummarise(t *testing.T) {
	probes := healthy()
	probes.elevation = Elevation{Admin: true}
	probes.peers = nil
	checks := New(probes, Config{}).Run(context.Background())

	views := Views(checks)
	if len(views) != len(checks) {
		t.Fatalf("views = %d, want %d", len(views), len(checks))
	}
	for i, v := range views {
		if v.Key != checks[i].Key || v.Status != string(checks[i].Status) || v.Detail != checks[i].Detail {
			t.Errorf("view %d = %+v, want %+v", i, v, checks[i])
		}
		if v.Suggestion != checks[i].Suggestion {
			t.Errorf("view %d lost the suggestion", i)
		}
	}

	pass, warn, fail := Summarise(checks)
	if pass+warn+fail != len(checks) {
		t.Errorf("summary %d/%d/%d does not cover %d rows", pass, warn, fail, len(checks))
	}
	if pass == 0 || warn < 2 {
		t.Errorf("summary = %d/%d/%d, want the two degraded rows counted", pass, warn, fail)
	}

	// A copy of the report is compared line by line, so the keys have to sort
	// deterministically without disturbing the display order.
	ordered := Ordered(checks)
	if len(ordered) != len(checks) {
		t.Errorf("Ordered returned %d rows for %d", len(ordered), len(checks))
	}
	for i := 1; i < len(ordered); i++ {
		if ordered[i-1].Key > ordered[i].Key {
			t.Fatalf("Ordered is not sorted at %d", i)
		}
	}
	if checks[0].Key != KeyElevation {
		t.Errorf("Ordered mutated the run: first key %q", checks[0].Key)
	}
}

func TestRTTText(t *testing.T) {
	cases := []struct {
		ms   float64
		want string
	}{
		{0, "无往返"},
		{-1, "无往返"},
		{0.4, "<1ms"},
		{18.4, "18ms"},
		{1234.6, "1235ms"},
	}
	for _, tc := range cases {
		if got := rttText(tc.ms); got != tc.want {
			t.Errorf("rttText(%v) = %q, want %q", tc.ms, got, tc.want)
		}
	}
	if got := rttNamed(22, "amy"); got != "amy 22ms" {
		t.Errorf("rttNamed = %q", got)
	}
	if got := rttNamed(0, ""); got != "无" {
		t.Errorf("rttNamed without a name = %q", got)
	}
	if got := maskSuffix(24); got != "/24" {
		t.Errorf("maskSuffix = %q", got)
	}
	if got := maskSuffix(0); got != "" {
		t.Errorf("maskSuffix(0) = %q", got)
	}
	if got := firstNonEmpty("", "  ", "third"); got != "third" {
		t.Errorf("firstNonEmpty = %q", got)
	}
}
