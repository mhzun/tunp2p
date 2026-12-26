package share

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"tunp2p/core/internal/logging"
	"tunp2p/core/internal/winexec"
)

func TestMain(m *testing.M) {
	if os.Getenv("TUNP2P_TEST_LOG") == "" {
		logging.SetWriter(io.Discard)
	} else {
		logging.SetLevel(logging.LevelDebug)
	}
	os.Exit(m.Run())
}

// recorded is one helper command the manager wanted to run.
type recorded struct {
	script string
	env    winexec.Env
}

// fakeRunner is the seam in tests: it records what would have run and answers
// with canned output, so nothing here touches a real SMB stack.
type fakeRunner struct {
	mu       sync.Mutex
	powers   []recorded
	nets     [][]string
	out      map[string]string
	stderr   map[string]string
	spawn    map[string]error
	netshErr error
}

func newRunner() *fakeRunner {
	return &fakeRunner{
		out:    map[string]string{},
		stderr: map[string]string{},
		spawn:  map[string]error{},
	}
}

func (f *fakeRunner) PowerShell(_ context.Context, script string, env winexec.Env) (winexec.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.powers = append(f.powers, recorded{script: script, env: env})
	if err := f.spawn[script]; err != nil {
		return winexec.Result{}, err
	}
	res := winexec.Result{Stdout: f.out[script]}
	if record := f.stderr[script]; record != "" {
		res.Stderr = record
		res.Code = 1
	}
	return res, nil
}

func (f *fakeRunner) Netsh(_ context.Context, args ...string) (winexec.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nets = append(f.nets, args)
	return winexec.Result{}, f.netshErr
}

// failNetshWith makes every netsh call fail the way a non-zero exit does, which
// is how a machine without the rule answers a delete.
func (f *fakeRunner) failNetshWith(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.netshErr = err
}

// calls returns the recorded PowerShell invocations.
func (f *fakeRunner) calls() []recorded {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recorded(nil), f.powers...)
}

// scriptsOf returns the invocations whose script contains the marker.
func (f *fakeRunner) scriptsOf(marker string) []recorded {
	var out []recorded
	for _, call := range f.calls() {
		if strings.Contains(call.script, marker) {
			out = append(out, call)
		}
	}
	return out
}

// netshLines returns the recorded netsh argument vectors.
func (f *fakeRunner) netshLines() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]string(nil), f.nets...)
}

// failWith installs the shape a terminated PowerShell error record has, which is
// what winexec.Result.OK looks for.
func (f *fakeRunner) failWith(script, message string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stderr[script] = message + " [CategoryInfo : NotSpecified] [FullyQualifiedErrorId : 1,Microsoft.Management.Infrastructure.CimCmdlets]"
}

func tempRegistry(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "shares.json")
}

func newManager(t *testing.T, runner *fakeRunner, cfg Config) *Manager {
	t.Helper()
	if cfg.Registry == "" {
		cfg.Registry = tempRegistry(t)
	}
	if cfg.Adapter == "" {
		cfg.Adapter = "TunP2P"
	}
	m := New(cfg, runner)
	// The clock only needs to be stable for the registry timestamps.
	m.now = func() time.Time { return time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC) }
	return m
}

// existingDirectory is a real folder because ValidDirectory stats the path, and
// a share can only point at something the user actually has.
func existingDirectory(t *testing.T, name string) string {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	return path
}

func TestValidDirectory(t *testing.T) {
	dir := existingDirectory(t, "MAPS")

	if got, err := ValidDirectory(dir); err != nil || got != dir {
		t.Errorf("ValidDirectory(%q) = %q, %v", dir, got, err)
	}
	if _, err := ValidDirectory(filepath.Join(dir, "missing")); !errors.Is(err, ErrPathNotFound) {
		t.Errorf("missing path = %v, want ErrPathNotFound", err)
	}

	file := filepath.Join(dir, "readme.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := ValidDirectory(file); !errors.Is(err, ErrNotDirectory) {
		t.Errorf("a file = %v, want ErrNotDirectory", err)
	}
	if _, err := ValidDirectory(""); !errors.Is(err, ErrPathNotFound) {
		t.Errorf("empty path = %v", err)
	}
	if _, err := ValidDirectory("C:\\Windows\\System32"); !errors.Is(err, ErrPathOutsideVolume) {
		t.Errorf("a system folder = %v, want it refused", err)
	}
	if _, err := ValidDirectory("C:\\"); !errors.Is(err, ErrPathOutsideVolume) {
		t.Errorf("a drive root = %v, want it refused", err)
	}
}

func TestValidAlias(t *testing.T) {
	cases := []struct {
		raw      string
		fallback string
		want     string
		wantErr  bool
	}{
		{raw: "红警地图", fallback: "MAPS", want: "红警地图"},
		{raw: "  红警地图  ", fallback: "MAPS", want: "红警地图"},
		{raw: "", fallback: "MAPS", want: "MAPS"},
		{raw: "", fallback: "", wantErr: true},
		{raw: `a\b`, fallback: "", wantErr: true},
		{raw: "bad|name", fallback: "", wantErr: true},
		{raw: `quote"name`, fallback: "", wantErr: true},
		{raw: strings.Repeat("长", maxAliasRunes+1), fallback: "", wantErr: true},
	}
	for _, tc := range cases {
		got, err := ValidAlias(tc.raw, tc.fallback)
		switch {
		case tc.wantErr && err == nil:
			t.Errorf("ValidAlias(%q) = %q, want an error", tc.raw, got)
		case !tc.wantErr && err != nil:
			t.Errorf("ValidAlias(%q): %v", tc.raw, err)
		case !tc.wantErr && got != tc.want:
			t.Errorf("ValidAlias(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestValidDrive(t *testing.T) {
	for _, raw := range []string{"e", "E", "E:", " e "} {
		if got, err := ValidDrive(raw); err != nil || got != "E" {
			t.Errorf("ValidDrive(%q) = %q, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"", "C", "c:", "AA", "1", ":", "E::", "E:\\"} {
		if got, err := ValidDrive(raw); err == nil {
			t.Errorf("ValidDrive(%q) = %q, want it refused", raw, got)
		}
	}
	// C is the one letter that must never be repurposed.
	if _, err := ValidDrive("C"); err == nil {
		t.Errorf("the system drive was accepted")
	}
}

func TestValidInterfaceName(t *testing.T) {
	for _, name := range []string{"TunP2P", "tun-p2p_1", "Eth0"} {
		if !validInterfaceName(name) {
			t.Errorf("%q rejected", name)
		}
	}
	// A space would let one value become two netsh arguments.
	for _, name := range []string{"", "Tun P2P", "adapter=x", `a"b`, strings.Repeat("n", 65), "网卡"} {
		if validInterfaceName(name) {
			t.Errorf("%q accepted", name)
		}
	}
}

func TestCreatePublishesAndRecords(t *testing.T) {
	runner := newRunner()
	dir := existingDirectory(t, "MAPS")
	m := newManager(t, runner, Config{})

	share, err := m.Create(context.Background(), dir, "红警地图", true)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !strings.HasPrefix(share.Name, NamePrefix) || len(share.Name) != len(NamePrefix)+8 {
		t.Errorf("share name = %q, want %s plus eight hex characters", share.Name, NamePrefix)
	}
	if share.ID != strings.TrimPrefix(share.Name, NamePrefix) {
		t.Errorf("id = %q, name = %q", share.ID, share.Name)
	}
	if share.Path != dir || share.Alias != "红警地图" || !share.Readonly {
		t.Errorf("share = %+v", share)
	}

	created := runner.scriptsOf("New-SmbShare")
	if len(created) != 1 {
		t.Fatalf("New-SmbShare ran %d times, want once", len(created))
	}
	env := created[0].env
	if env["SHARE_NAME"] != share.Name || env["SHARE_PATH"] != dir || env["SHARE_ALIAS"] != "红警地图" {
		t.Errorf("env = %v", env)
	}
	if env["SHARE_ACCESS"] != "Read" {
		t.Errorf("a readonly share mapped to access %q", env["SHARE_ACCESS"])
	}

	// A writable share is the only difference the cmdlet sees.
	runner2 := newRunner()
	m2 := newManager(t, runner2, Config{})
	if _, err := m2.Create(context.Background(), dir, "工具", false); err != nil {
		t.Fatalf("Create writable: %v", err)
	}
	if got := runner2.scriptsOf("New-SmbShare")[0].env["SHARE_ACCESS"]; got != "Change" {
		t.Errorf("writable share mapped to access %q", got)
	}

	stored := readRegistry(t, m)
	if len(stored) != 1 || stored[share.ID].Alias != "红警地图" {
		t.Errorf("registry = %+v", stored)
	}
}

func TestCreateAddsTheScopedFirewallRule(t *testing.T) {
	runner := newRunner()
	m := newManager(t, runner, Config{Adapter: "TunP2P"})
	if _, err := m.Create(context.Background(), existingDirectory(t, "GAMES"), "游戏", true); err != nil {
		t.Fatalf("Create: %v", err)
	}

	lines := runner.netshLines()
	if len(lines) != 2 {
		t.Fatalf("netsh ran %d times, want a delete then an add", len(lines))
	}
	joined := strings.Join(lines[0], " ")
	if !strings.Contains(joined, "delete") || !strings.Contains(joined, "name="+FirewallRule) {
		t.Errorf("first netsh call = %v, want the stale rule removed", lines[0])
	}
	added := strings.Join(lines[1], " ")
	for _, want := range []string{"add", "name=" + FirewallRule, "dir=in", "action=allow", "protocol=TCP", "localport=445", "interface=TunP2P"} {
		if !strings.Contains(added, want) {
			t.Errorf("rule is missing %q: %v", want, lines[1])
		}
	}
	// Requirement 8: the rule may not be global. Scoping it to the virtual
	// interface is the reason Everyone is a safe grant.
	if strings.Contains(added, "interface=any") || !strings.Contains(added, "interface=TunP2P") {
		t.Errorf("rule is not scoped to the adapter: %v", lines[1])
	}
}

func TestCreateRefusesAnUnsafeAdapterName(t *testing.T) {
	runner := newRunner()
	m := newManager(t, runner, Config{Adapter: "Tun P2P /r"})
	if _, err := m.Create(context.Background(), existingDirectory(t, "OK"), "标签", true); err != nil {
		t.Fatalf("Create: %v", err)
	}
	// The share is still created — the rule would have been a second step — but
	// no netsh call may carry the hostile name.
	if len(runner.netshLines()) != 0 {
		t.Errorf("an adapter name that failed validation still reached netsh: %v", runner.netshLines())
	}
}

func TestCreateReportsAFailedCommand(t *testing.T) {
	runner := newRunner()
	runner.failWith(createShareScript, "Access is denied")
	m := newManager(t, runner, Config{})

	_, err := m.Create(context.Background(), existingDirectory(t, "DENIED"), "标签", true)
	if err == nil {
		t.Fatalf("a failed cmdlet reported success")
	}
	if !strings.Contains(err.Error(), "Access is denied") {
		t.Errorf("error = %v, want the cmdlet's own first line", err)
	}
	// Nothing may be recorded for a share that does not exist.
	if stored := readRegistry(t, m); len(stored) != 0 {
		t.Errorf("registry kept a share that failed to publish: %+v", stored)
	}
}

func TestCreateSurvivesAFirewallFailure(t *testing.T) {
	runner := newRunner()
	// Built without newManager's adapter default: this is the case where the
	// core does not know the virtual interface yet.
	m := New(Config{Registry: tempRegistry(t)}, runner)
	// An adapter name the core does not know yet must not lose the user's share;
	// the engine retries the rule when the interface comes up.
	share, err := m.Create(context.Background(), existingDirectory(t, "FIREWALL"), "标签", true)
	if err != nil {
		t.Fatalf("Create with an unusable rule = %v, want the share to still exist", err)
	}
	if share.Name == "" {
		t.Errorf("empty share name")
	}
	if len(runner.netshLines()) != 0 {
		t.Errorf("netsh ran without an adapter name")
	}
}

func TestCreateHonoursTheShareCap(t *testing.T) {
	runner := newRunner()
	m := newManager(t, runner, Config{})
	dir := existingDirectory(t, "CAP")
	for i := 0; i < maxShares; i++ {
		if _, err := m.Create(context.Background(), dir, "", false); err != nil {
			t.Fatalf("share %d: %v", i, err)
		}
	}
	if _, err := m.Create(context.Background(), dir, "再一个", false); !errors.Is(err, ErrTooManyShares) {
		t.Errorf("share beyond the cap = %v, want ErrTooManyShares", err)
	}
}

func TestSetReadonlyAndDelete(t *testing.T) {
	runner := newRunner()
	dir := existingDirectory(t, "PERM")
	m := newManager(t, runner, Config{})
	share, err := m.Create(context.Background(), dir, "标签", true)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	updated, err := m.SetReadonly(context.Background(), share.ID, false)
	if err != nil {
		t.Fatalf("SetReadonly: %v", err)
	}
	if updated.Readonly {
		t.Errorf("still readonly")
	}
	second := runner.scriptsOf("New-SmbShare")[1]
	if second.env["SHARE_NAME"] != share.Name || second.env["SHARE_PATH"] != dir {
		t.Errorf("the recreate lost its target: %v", second.env)
	}
	if second.env["SHARE_ACCESS"] != "Change" {
		t.Errorf("access = %q", second.env["SHARE_ACCESS"])
	}

	if err := m.Delete(context.Background(), share.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if removed := runner.scriptsOf("Remove-SmbShare"); len(removed) == 0 || removed[0].env["SHARE_NAME"] != share.Name {
		t.Errorf("the share was not withdrawn: %v", removed)
	}
	if stored := readRegistry(t, m); len(stored) != 0 {
		t.Errorf("registry still holds the deleted share: %+v", stored)
	}

	if _, err := m.SetReadonly(context.Background(), "nope", true); !errors.Is(err, ErrShareNotFound) {
		t.Errorf("unknown id = %v", err)
	}
	if err := m.Delete(context.Background(), "nope"); !errors.Is(err, ErrShareNotFound) {
		t.Errorf("deleting an unknown id = %v", err)
	}
}

func TestLocalListsWhatWindowsReports(t *testing.T) {
	runner := newRunner()
	dir := existingDirectory(t, "LIST")
	m := newManager(t, runner, Config{Registry: tempRegistry(t)})
	share, err := m.Create(context.Background(), dir, "已标注", true)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	runner.out[listSharesScript] = mustJSON(t, []map[string]string{
		{"Name": share.Name, "Path": dir},
		{"Name": "TunP2P-deadbeef", "Path": `D:\untagged`},
		{"Name": "C$", "Path": `C:\Windows`},
		{"Name": "TunP2P-short", "Path": `D:\bad-name`},
	})

	got, err := m.Local(context.Background())
	if err != nil {
		t.Fatalf("Local: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("listed %d shares, want the two ours: %+v", len(got), got)
	}
	byName := map[string]Share{}
	for _, entry := range got {
		byName[entry.Name] = entry
	}
	if byName[share.Name].Alias != "已标注" {
		t.Errorf("the registry label was lost: %+v", byName[share.Name])
	}
	untagged := byName["TunP2P-deadbeef"]
	if untagged.Alias != "" && untagged.Alias != filepath.Base(`D:\untagged`) {
		t.Errorf("an unlabelled share got %q", untagged.Alias)
	}
	if untagged.ID != "deadbeef" {
		t.Errorf("id = %q, want the generated suffix", untagged.ID)
	}
}

func TestLocalAcceptsASingleRow(t *testing.T) {
	// ConvertTo-Json sends one object rather than an array when there is one
	// share, which is the shape a user with a single publication gets.
	runner := newRunner()
	m := newManager(t, runner, Config{})
	runner.out[listSharesScript] = `{"Name":"TunP2P-12ab34cd","Path":"D:\\Games"}`

	got, err := m.Local(context.Background())
	if err != nil {
		t.Fatalf("Local: %v", err)
	}
	if len(got) != 1 || got[0].Name != "TunP2P-12ab34cd" {
		t.Errorf("rows = %+v", got)
	}
}

func TestLocalReportsABrokenListing(t *testing.T) {
	runner := newRunner()
	m := newManager(t, runner, Config{})
	runner.out[listSharesScript] = `[{"Name":`

	if _, err := m.Local(context.Background()); err == nil {
		t.Errorf("a truncated listing was accepted")
	}
}

func TestMountAndUnmount(t *testing.T) {
	runner := newRunner()
	m := newManager(t, runner, Config{AllowGuestAccess: true})
	runner.out[listDrivesScript] = "free"
	runner.out[listMappingsScript] = "[]"

	host := netip.MustParseAddr("10.20.30.2")
	mount, err := m.Mount(context.Background(), MountReq{
		ShareID:  "1f3c0a9b",
		Host:     host,
		Share:    "TunP2P-1f3c0a9b",
		Drive:    "e",
		Alias:    "红警地图",
		OwnerID:  "M-1002",
		Hostname: "HAO-PC",
	})
	if err != nil {
		t.Fatalf("Mount: %v", err)
	}
	if mount.Drive != "E" || mount.ShareID != "1f3c0a9b" || !mount.Connected {
		t.Errorf("mount = %+v", mount)
	}

	mapped := runner.scriptsOf("New-SmbMapping")
	if len(mapped) != 1 {
		t.Fatalf("New-SmbMapping ran %d times", len(mapped))
	}
	if got := mapped[0].env; got["LOCAL_PATH"] != `E:` || got["REMOTE_HOST"] != host.String() || got["REMOTE_SHARE"] != "TunP2P-1f3c0a9b" {
		t.Errorf("mapping env = %v", got)
	}
	// The UNC is assembled inside the script, not passed in.
	if strings.Contains(mapped[0].script, host.String()) {
		t.Errorf("a peer address was interpolated into the script")
	}
	// Guest mapping is opt-in and must be the first thing that runs.
	if len(runner.scriptsOf("AllowInsecureGuestAuth")) != 1 {
		t.Errorf("guest access was not configured")
	}

	// The listing is the source of truth for a drop: after a successful mount
	// Windows reports the mapping, and that is what Unmount looks for.
	runner.out[listMappingsScript] = mustJSON(t, []map[string]any{{
		"LocalPath":  `E:`,
		"RemotePath": `\\10.20.30.2\TunP2P-1f3c0a9b`,
		"Status":     "OK",
	}})

	if err := m.Unmount(context.Background(), "1f3c0a9b"); err != nil {
		t.Fatalf("Unmount: %v", err)
	}
	removed := runner.scriptsOf("Remove-SmbMapping")
	if len(removed) != 1 || removed[0].env["LOCAL_PATH"] != `E:` {
		t.Errorf("unmount calls = %v", removed)
	}
}

func TestMountRefusesBadInput(t *testing.T) {
	cases := []struct {
		name    string
		req     MountReq
		drives  string
		wantErr error
	}{
		{"system drive", MountReq{ShareID: "1f3c0a9b", Host: netip.MustParseAddr("10.0.0.2"), Share: "TunP2P-1f3c0a9b", Drive: "C"}, "free", ErrBadDrive},
		{"not a share name", MountReq{ShareID: "x", Host: netip.MustParseAddr("10.0.0.2"), Share: `evil\..\C$`, Drive: "E"}, "free", ErrShareNotFound},
		{"invalid host", MountReq{ShareID: "1f3c0a9b", Host: netip.Addr{}, Share: "TunP2P-1f3c0a9b", Drive: "E"}, "free", ErrShareNotFound},
		{"occupied letter", MountReq{ShareID: "1f3c0a9b", Host: netip.MustParseAddr("10.0.0.2"), Share: "TunP2P-1f3c0a9b", Drive: "E"}, "busy", ErrDriveBusy},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := newRunner()
			m := newManager(t, runner, Config{})
			runner.out[listDrivesScript] = tc.drives
			runner.out[listMappingsScript] = "[]"

			_, err := m.Mount(context.Background(), tc.req)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			if len(runner.scriptsOf("New-SmbMapping")) != 0 {
				t.Errorf("a mapping was attempted anyway")
			}
		})
	}
}

func TestMountRefusesADuplicateShare(t *testing.T) {
	runner := newRunner()
	m := newManager(t, runner, Config{})
	runner.out[listDrivesScript] = "free"
	// The peer's share is already on F:.
	runner.out[listMappingsScript] = mustJSON(t, []map[string]string{
		{"LocalPath": "F:", "RemotePath": `\\10.20.30.2\TunP2P-1f3c0a9b`, "Status": "OK"},
	})

	_, err := m.Mount(context.Background(), MountReq{
		ShareID: "1f3c0a9b",
		Host:    netip.MustParseAddr("10.20.30.2"),
		Share:   "TunP2P-1f3c0a9b",
		Drive:   "E",
	})
	if !errors.Is(err, ErrDriveBusy) {
		t.Fatalf("error = %v, want ErrDriveBusy naming the existing letter", err)
	}
	if !strings.Contains(err.Error(), "F") {
		t.Errorf("%v, want the letter the user already has", err)
	}
	if len(runner.scriptsOf("New-SmbMapping")) != 0 {
		t.Errorf("a second mapping was attempted")
	}
}

func TestMountsReportsStatus(t *testing.T) {
	runner := newRunner()
	m := newManager(t, runner, Config{})
	runner.out[listMappingsScript] = mustJSON(t, []map[string]string{
		{"LocalPath": "E:", "RemotePath": `\\10.20.30.2\TunP2P-1f3c0a9b`, "Status": "OK"},
		{"LocalPath": "F:", "RemotePath": `\\10.20.30.9\TunP2P-00112233`, "Status": "Disconnected"},
		{"LocalPath": "G:", "RemotePath": `\\files.example.com\Public`, "Status": "OK"},
	})

	got, err := m.Mounts(context.Background())
	if err != nil {
		t.Fatalf("Mounts: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("mounts = %+v, want only the room's own shares", got)
	}
	for _, mount := range got {
		if mount.ShareID == "1f3c0a9b" {
			if !mount.Connected || mount.Hostname != "10.20.30.2" {
				t.Errorf("live mount = %+v", mount)
			}
		}
		if mount.ShareID == "00112233" && mount.Connected {
			t.Errorf("a disconnected mapping reported itself live: %+v", mount)
		}
	}
}

func TestUnmountNeedsAnExistingMapping(t *testing.T) {
	runner := newRunner()
	m := newManager(t, runner, Config{})
	runner.out[listMappingsScript] = "[]"

	if err := m.Unmount(context.Background(), "1f3c0a9b"); !errors.Is(err, ErrMountNotFound) {
		t.Errorf("error = %v, want ErrMountNotFound", err)
	}
	if len(runner.scriptsOf("Remove-SmbMapping")) != 0 {
		t.Errorf("a mapping that does not exist was removed")
	}
}

func TestOpenFilesOnlyReportsOurShares(t *testing.T) {
	runner := newRunner()
	m := newManager(t, runner, Config{})
	runner.out[listOpenFilesScript] = mustJSON(t, []map[string]any{
		{"ShareName": "TunP2P-1f3c0a9b", "Path": `D:\Games\RedAlert2\MAPS\west19.odg`, "ClientUserName": `HAO\hao`, "SessionId": 42},
		{"ShareName": "Users", "Path": `C:\Users\public\x`, "ClientUserName": `x\y`, "SessionId": 7},
	})

	got, err := m.OpenFiles(context.Background())
	if err != nil {
		t.Fatalf("OpenFiles: %v", err)
	}
	if len(got) != 1 || got[0].Client != `HAO\hao` || got[0].Session != 42 {
		t.Errorf("rows = %+v", got)
	}
}

func TestFirewallCanBeToggledSeparately(t *testing.T) {
	runner := newRunner()
	m := newManager(t, runner, Config{Adapter: "TunP2P"})
	if err := m.EnableFirewall(context.Background()); err != nil {
		t.Fatalf("EnableFirewall: %v", err)
	}
	if err := m.DisableFirewall(context.Background()); err != nil {
		t.Fatalf("DisableFirewall: %v", err)
	}
	lines := runner.netshLines()
	if len(lines) != 3 {
		t.Fatalf("netsh ran %d times, want delete+add then delete", len(lines))
	}
	if !strings.Contains(strings.Join(lines[2], " "), "delete") {
		t.Errorf("last call = %v, want the rule removed on teardown", lines[2])
	}
}

// TestMissingRuleIsNotAFailure is the shutdown path on a machine that never
// joined a room: netsh exits 1 because there is nothing to delete, and the core
// has to tell that apart from a refusal without reading the localised sentence
// it prints.
func TestMissingRuleIsNotAFailure(t *testing.T) {
	runner := newRunner()
	m := newManager(t, runner, Config{Adapter: "TunP2P"})
	runner.failNetshWith(errors.New("winexec: netsh.exe exited 1: 没有与指定标准相匹配的规则。"))
	runner.out[firewallScript] = `{"present":false}`

	if err := m.DisableFirewall(context.Background()); err != nil {
		t.Errorf("DisableFirewall = %v, want a missing rule to be success", err)
	}
	if got := len(runner.scriptsOf("Get-NetFirewallRule")); got != 1 {
		t.Errorf("rule read = %d calls, want exactly one after the failed delete", got)
	}
}

func TestRefusedRuleRemovalStillFails(t *testing.T) {
	runner := newRunner()
	m := newManager(t, runner, Config{Adapter: "TunP2P"})
	runner.failNetshWith(errors.New("winexec: netsh.exe exited 1: 拒绝访问"))
	runner.out[firewallScript] = `{"present":true,"enabled":true,"profile":"Any","interfaces":["TunP2P"]}`

	err := m.DisableFirewall(context.Background())
	if err == nil {
		t.Fatal("a rule that is still present after a failed delete must be reported")
	}
	if !strings.Contains(err.Error(), "防火墙规则删除失败") {
		t.Errorf("error = %q, want the phrase the settings page shows", err)
	}
}

// TestValuesNeverReachTheScriptBody is the invariant the whole package is built
// on: a value that came from a peer or from a folder name is handed to the helper
// through the environment only.
func TestValuesNeverReachTheScriptBody(t *testing.T) {
	// Every one of these is a legal SMB alias and hostile PowerShell text; the
	// point is that validation lets them through and the script body still never
	// sees them.
	hostile := []string{
		`'; Remove-SmbShare -All #`,
		`$(Remove-SmbShare -All)`,
		"& calc.exe",
		"红警`n`r地图",
	}
	for _, alias := range hostile {
		t.Run(alias, func(t *testing.T) {
			runner := newRunner()
			dir := existingDirectory(t, "HOSTILE")
			m := newManager(t, runner, Config{AllowGuestAccess: true})
			runner.out[listDrivesScript] = "free"
			runner.out[listMappingsScript] = "[]"

			share, err := m.Create(context.Background(), dir, alias, true)
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			if _, err := m.Mount(context.Background(), MountReq{
				ShareID: share.ID, Host: netip.MustParseAddr("10.20.30.2"), Share: share.Name, Drive: "Z",
			}); err != nil {
				t.Fatalf("Mount: %v", err)
			}
			if err := m.Delete(context.Background(), share.ID); err != nil {
				t.Fatalf("Delete: %v", err)
			}

			for _, call := range runner.calls() {
				if strings.Contains(call.script, alias) {
					t.Errorf("the alias reached the script body: %s", call.script)
				}
				if !strings.Contains(call.script, "$env:") && len(call.env) > 0 {
					t.Errorf("a script used no environment values: %s", call.script)
				}
				for _, value := range call.env {
					if strings.Contains(value, "TunP2P-") && !shareNameRe.MatchString(value) && value != share.Name {
						t.Errorf("unexpected share-shaped value in env: %q", value)
					}
				}
			}
			for _, args := range runner.netshLines() {
				for _, arg := range args {
					if strings.Contains(arg, alias) || strings.ContainsAny(arg, "\"`$;") {
						t.Errorf("a netsh argument carried user text: %q", arg)
					}
				}
			}
		})
	}
}

func TestRegistrySurvivesARestart(t *testing.T) {
	runner := newRunner()
	registry := tempRegistry(t)
	dir := existingDirectory(t, "PERSIST")

	first := newManager(t, runner, Config{Registry: registry})
	share, err := first.Create(context.Background(), dir, "红警地图", true)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	second := newManager(t, runner, Config{Registry: registry})
	if got := second.regs[share.ID]; got.Alias != "红警地图" || got.Path != dir {
		t.Errorf("registry after reload = %+v", got)
	}
}

func TestACorruptRegistryDoesNotBreakThePage(t *testing.T) {
	registry := tempRegistry(t)
	if err := os.WriteFile(registry, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	runner := newRunner()
	m := newManager(t, runner, Config{Registry: registry})
	// The shares exist in Windows regardless of what the file says, so the list
	// has to keep working and the labels get rebuilt from the paths.
	runner.out[listSharesScript] = mustJSON(t, []map[string]string{{"Name": "TunP2P-aabbccdd", "Path": `D:\Games`}})
	got, err := m.Local(context.Background())
	if err != nil {
		t.Fatalf("Local after a corrupt registry: %v", err)
	}
	if len(got) != 1 {
		t.Errorf("rows = %+v", got)
	}
}

func TestASpawnFailureIsReported(t *testing.T) {
	runner := newRunner()
	runner.spawn[createShareScript] = errors.New("powershell.exe 无法启动")
	m := newManager(t, runner, Config{})

	_, err := m.Create(context.Background(), existingDirectory(t, "SPAWN"), "标签", true)
	if err == nil || !strings.Contains(err.Error(), "无法启动") {
		t.Fatalf("error = %v, want the spawn failure surfaced", err)
	}
}

func readRegistry(t *testing.T, m *Manager) map[string]Share {
	t.Helper()
	raw, err := os.ReadFile(m.cfg.Registry)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]Share{}
		}
		t.Fatalf("read registry: %v", err)
	}
	var stored map[string]Share
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatalf("unmarshal registry: %v", err)
	}
	return stored
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(raw)
}
