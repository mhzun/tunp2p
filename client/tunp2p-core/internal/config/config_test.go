package config

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// inSandbox points the config directory at a fresh temp dir.
func inSandbox(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TUNP2P_CONFIG_DIR", dir)
	t.Setenv("APPDATA", dir)
	return dir
}

func path(t *testing.T) string {
	t.Helper()
	dir, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	return filepath.Join(dir, fileName)
}

func TestDefaultsAreSelfConsistent(t *testing.T) {
	c := Defaults()
	c.normalize()

	if c.Server != DefaultServer {
		t.Errorf("server = %q", c.Server)
	}
	if !deviceIDRe.MatchString(c.DeviceID) {
		t.Errorf("device id %q is not a uuid-shaped value", c.DeviceID)
	}
	if c.Net.HeartbeatSeconds != 15 || c.Net.DeadAfterSeconds != 90 {
		t.Errorf("timings = %d/%d, want the 15s/90s the protocol assumes",
			c.Net.HeartbeatSeconds, c.Net.DeadAfterSeconds)
	}
	if c.Net.ReconnectMaxSeconds != 30 || c.Net.ReconnectMaxTries != 10 {
		t.Errorf("backoff = %ds x %d, want the 1s..30s, ten tries contract",
			c.Net.ReconnectMaxSeconds, c.Net.ReconnectMaxTries)
	}
	if c.Net.MTU != DefaultMTU {
		t.Errorf("mtu = %d", c.Net.MTU)
	}
	if c.Adapter != DefaultAdapterName || c.APAddress != DefaultAPI {
		t.Errorf("adapter/api = %q %q", c.Adapter, c.APAddress)
	}
	if _, err := netip.ParsePrefix(c.Subnet); err != nil {
		t.Errorf("subnet %q does not parse: %v", c.Subnet, err)
	}
	for _, flag := range []*bool{c.Net.AllowIPv6Direct, c.Net.AllowLAN, c.Net.AllowServerRelay,
		c.Sharing.AutoFirewall, c.Sharing.FirewallOnlyTun, c.DNS.Enabled} {
		if !Bool(flag, false) {
			t.Errorf("a defaulted feature flag came out off")
		}
	}
	// normalize has to be a fixed point on defaults: if it repaired anything
	// here, the first save would already disagree with the file on disk. The
	// fields are read out rather than the struct copied, because the struct
	// holds a mutex.
	before := snapshot(c)
	c.normalize()
	after := snapshot(c)
	for i := range before {
		if before[i] != after[i] {
			t.Errorf("normalize changed default field %d: %v -> %v", i, before[i], after[i])
		}
	}
}

func snapshot(c *Config) []any {
	return []any{c.Version, c.Server, c.SignalScheme, c.Subnet, c.Adapter,
		c.Net.HeartbeatSeconds, c.Net.DeadAfterSeconds, c.Net.ReconnectMaxSeconds,
		c.Net.ReconnectMaxTries, c.Net.MTU, len(c.Net.STUNServers), c.DNS.Suffix}
}

func TestDirHonoursTheEnvironment(t *testing.T) {
	dir := inSandbox(t)
	got, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if got != filepath.Join(dir, dirName) {
		t.Errorf("Dir = %q, want %q", got, filepath.Join(dir, dirName))
	}
	if info, err := os.Stat(got); err != nil || !info.IsDir() {
		t.Errorf("Dir did not create the directory: %v", err)
	}

	// A path from a relative environment value still has to be absolute, or
	// two launches from different working directories would disagree.
	t.Setenv("TUNP2P_CONFIG_DIR", "relative-config")
	rel, err := Dir()
	if err != nil {
		t.Fatalf("Dir relative: %v", err)
	}
	if !filepath.IsAbs(rel) {
		t.Errorf("Dir = %q, want an absolute path", rel)
	}
	_ = os.RemoveAll(rel)
}

func TestDirFailsWithoutAnyWritableBase(t *testing.T) {
	t.Setenv("TUNP2P_CONFIG_DIR", "")
	t.Setenv("APPDATA", "")
	t.Setenv("USERPROFILE", "")
	if _, err := Dir(); err == nil {
		t.Fatalf("Dir succeeded with no place to put the file")
	}
}

func TestALoadWithoutAFileWritesTheDefaults(t *testing.T) {
	inSandbox(t)
	first, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := os.Stat(path(t)); err != nil {
		t.Fatalf("the config file was not created: %v", err)
	}

	// The device id must survive: it is how the server recognises this machine
	// and a regenerated one would look like a new member every start.
	second, err := Load()
	if err != nil {
		t.Fatalf("Load again: %v", err)
	}
	if second.DeviceID != first.DeviceID {
		t.Errorf("device id changed on the second load: %q -> %q", first.DeviceID, second.DeviceID)
	}
	if second.Path() != first.Path() {
		t.Errorf("path = %q, want %q", second.Path(), first.Path())
	}
}

func TestAPartialFileKeepsTheDefaults(t *testing.T) {
	inSandbox(t)
	body := `{"server":"signal.example.com","device_id":"dev-0123","net":{"heartbeat_seconds":20}}`
	if err := os.WriteFile(path(t), []byte(body), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}

	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Server != "signal.example.com" || c.Net.HeartbeatSeconds != 20 {
		t.Errorf("stored values were not honoured: %+v", c)
	}
	// Fields the file predates must not read as zero: an empty STUN list would
	// silently disable traversal.
	if c.Net.MTU != DefaultMTU || len(c.Net.STUNServers) == 0 {
		t.Errorf("absent fields = mtu %d, stun %v", c.Net.MTU, c.Net.STUNServers)
	}
	if c.DNS.Suffix != "tunp2p.local" || c.Adapter != DefaultAdapterName {
		t.Errorf("absent dns/adapter = %q %q", c.DNS.Suffix, c.Adapter)
	}
	if c.Version != schemaVer {
		t.Errorf("version = %d, want the schema version filled in", c.Version)
	}
	if c.Net.DeadAfterSeconds < c.Net.HeartbeatSeconds*2 {
		t.Errorf("dead window %d is below twice the heartbeat %d", c.Net.DeadAfterSeconds, c.Net.HeartbeatSeconds)
	}
}

func TestAFalseFlagIsNotMistakenForAnAbsentOne(t *testing.T) {
	inSandbox(t)
	body := `{"dns":{"enabled":false},"net":{"allow_lan":false}}`
	if err := os.WriteFile(path(t), []byte(body), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if Bool(c.DNS.Enabled, true) {
		t.Errorf("dns.enabled=false was read as on")
	}
	if Bool(c.Net.AllowLAN, true) {
		t.Errorf("net.allow_lan=false was read as on")
	}
}

func TestHandEditedValuesAreRepaired(t *testing.T) {
	cases := []struct {
		name  string
		body  string
		check func(*testing.T, *Config)
	}{
		{
			name: "heartbeat out of range",
			body: `{"net":{"heartbeat_seconds":9000,"dead_after_seconds":3}}`,
			check: func(t *testing.T, c *Config) {
				if c.Net.HeartbeatSeconds != 15 || c.Net.DeadAfterSeconds != 90 {
					t.Errorf("timings = %d/%d", c.Net.HeartbeatSeconds, c.Net.DeadAfterSeconds)
				}
			},
		},
		{
			name: "an mtu that will not fit the link",
			body: `{"net":{"mtu":9000}}`,
			check: func(t *testing.T, c *Config) {
				if c.Net.MTU != DefaultMTU {
					t.Errorf("mtu = %d", c.Net.MTU)
				}
			},
		},
		{
			name: "a server written as a URL",
			body: `{"server":"https://Signal.Example.COM:443/path?q=1"}`,
			check: func(t *testing.T, c *Config) {
				if c.Server != "Signal.Example.COM:443" {
					t.Errorf("server = %q, want the scheme and path stripped", c.Server)
				}
			},
		},
		{
			name: "an empty server",
			body: `{"server":"   "}`,
			check: func(t *testing.T, c *Config) {
				if c.Server != DefaultServer {
					t.Errorf("server = %q", c.Server)
				}
			},
		},
		{
			name: "an unusable scheme",
			body: `{"signal_scheme":"http"}`,
			check: func(t *testing.T, c *Config) {
				if c.SignalScheme != "wss" {
					t.Errorf("scheme = %q", c.SignalScheme)
				}
			},
		},
		{
			name: "a truncated device id",
			body: `{"device_id":"nope"}`,
			check: func(t *testing.T, c *Config) {
				if !deviceIDRe.MatchString(c.DeviceID) {
					t.Errorf("device id = %q, want a regenerated uuid", c.DeviceID)
				}
			},
		},
		{
			name: "a subnet that is not a prefix",
			body: `{"subnet":"not-a-network"}`,
			check: func(t *testing.T, c *Config) {
				if c.Subnet != DefaultSubnet {
					t.Errorf("subnet = %q, want the default back", c.Subnet)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inSandbox(t)
			if err := os.WriteFile(path(t), []byte(tc.body), 0o600); err != nil {
				t.Fatalf("seed: %v", err)
			}
			c, err := Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			tc.check(t, c)
		})
	}
}

func TestASubnetIsNotSilentlyInvalid(t *testing.T) {
	// The tunnel builds its addresses from this string, so a value that does
	// not parse must be caught where it is read rather than in the data plane.
	inSandbox(t)
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	prefix, err := netip.ParsePrefix(c.Subnet)
	if err != nil {
		t.Fatalf("default subnet %q: %v", c.Subnet, err)
	}
	if prefix.Addr().String() != "10.0.0.0" {
		t.Errorf("subnet base = %q", prefix.Addr())
	}
}

func TestACorruptFileIsQuarantinedNotFatal(t *testing.T) {
	inSandbox(t)
	body := `{"server": "example", "net": {`
	if err := os.WriteFile(path(t), []byte(body), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}

	c, err := Load()
	if err != nil {
		t.Fatalf("a broken config must not stop the core: %v", err)
	}
	if c.Server != DefaultServer {
		t.Errorf("server = %q, want defaults back", c.Server)
	}

	dir, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	quarantined := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), fileName+".corrupt-") {
			quarantined++
			data, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil || string(data) != body {
				t.Errorf("the broken document was not preserved: %q %v", data, err)
			}
		}
	}
	if quarantined != 1 {
		t.Fatalf("corrupt files = %d, want the original kept for support", quarantined)
	}

	// The reset has to be on disk too, or the next start repeats the dance.
	if _, err := Load(); err != nil {
		t.Fatalf("Load after quarantine: %v", err)
	}
}

func TestAnOversizedFileIsRefused(t *testing.T) {
	inSandbox(t)
	body := `{"server":"` + strings.Repeat("a", maxFileLen) + `"}`
	if err := os.WriteFile(path(t), []byte(body), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := Load(); err == nil {
		t.Fatalf("a config file of %d bytes was accepted", len(body))
	}
	// Refusing must not delete the user's file: it may be a hand-made config.
	if _, err := os.Stat(path(t)); err != nil {
		t.Errorf("the oversized file was removed: %v", err)
	}
}

func TestSaveIsAtomicAndRoundTrips(t *testing.T) {
	inSandbox(t)
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	c.DeviceName = "红警主机"
	c.Server = "signal.example.com"
	c.Net.HeartbeatSeconds = 12
	if err := c.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	data, err := os.ReadFile(c.Path())
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("the file is not JSON: %v\n%s", err, data)
	}
	if doc["device_name"] != "红警主机" || doc["server"] != "signal.example.com" {
		t.Errorf("document = %v", doc)
	}
	if _, ok := doc["path"]; ok {
		t.Errorf("the unexported path was serialised")
	}
	if ts, ok := doc["updated_at"].(string); !ok || ts == "" {
		t.Errorf("updated_at = %v, want a timestamp", doc["updated_at"])
	} else if _, err := time.Parse(time.RFC3339, ts); err != nil {
		t.Errorf("updated_at %q is not RFC3339: %v", ts, err)
	}
	// An indent is what makes the file readable when a user opens it to check
	// the device id, and the keys are what makes it greppable.
	if !strings.Contains(string(data), "\n  \"server\"") {
		t.Errorf("the document was not indented:\n%s", data)
	}

	// The temp file must not be left behind after a successful rename.
	if _, err := os.Stat(c.Path() + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("a temp file survived the save: %v", err)
	}

	reloaded, err := Load()
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.DeviceName != "红警主机" || reloaded.Net.HeartbeatSeconds != 12 {
		t.Errorf("reload = %+v", reloaded)
	}
}

func TestSaveNeedsAPath(t *testing.T) {
	// Defaults() is what the API returns before the file is resolved; saving it
	// would silently write into the wrong place.
	if err := Defaults().Save(); err == nil {
		t.Fatalf("a config with no path was saved")
	}
}

func TestConcurrentSavesLeaveAValidFile(t *testing.T) {
	inSandbox(t)
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// SetBool and Save both take the config's mutex, which is what a
			// settings page hammered by the frontend actually does.
			if err := c.SetBool("net.allow_lan", i%2 == 0); err != nil {
				t.Errorf("SetBool %d: %v", i, err)
			}
			if err := c.Save(); err != nil {
				t.Errorf("Save %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()

	data, err := os.ReadFile(c.Path())
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var doc Config
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("a concurrent save produced a partial document: %v", err)
	}
	if doc.DeviceID != c.DeviceID {
		t.Errorf("device id lost during concurrent saves")
	}
	dir, _ := Dir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("a temp file was left behind: %s", e.Name())
		}
	}
}

func TestSetBoolAndBool(t *testing.T) {
	c := Defaults()
	fields := []string{"dns.enabled", "sharing.auto_firewall", "sharing.firewall_only_tun",
		"net.allow_ipv6_direct", "net.allow_lan", "net.allow_server_relay"}
	for _, field := range fields {
		for _, want := range []bool{false, true} {
			if err := c.SetBool(field, want); err != nil {
				t.Fatalf("SetBool(%q, %v): %v", field, want, err)
			}
			if got := boolOf(c, field); got != want {
				t.Errorf("%s = %v after SetBool(%v)", field, got, want)
			}
		}
	}

	for _, field := range []string{"", "dns", "net.mtu", "server"} {
		if err := c.SetBool(field, true); err == nil {
			t.Errorf("SetBool(%q) was accepted", field)
		}
	}

	if Bool(nil, true) != true || Bool(nil, false) != false {
		t.Errorf("Bool ignored its default")
	}
	off := false
	if Bool(&off, true) != false {
		t.Errorf("Bool overrode an explicit false")
	}
}

func boolOf(c *Config, field string) bool {
	switch field {
	case "dns.enabled":
		return Bool(c.DNS.Enabled, true)
	case "sharing.auto_firewall":
		return Bool(c.Sharing.AutoFirewall, true)
	case "sharing.firewall_only_tun":
		return Bool(c.Sharing.FirewallOnlyTun, true)
	case "net.allow_ipv6_direct":
		return Bool(c.Net.AllowIPv6Direct, true)
	case "net.allow_lan":
		return Bool(c.Net.AllowLAN, true)
	case "net.allow_server_relay":
		return Bool(c.Net.AllowServerRelay, true)
	}
	return false
}

func TestValidRoomCode(t *testing.T) {
	for _, ok := range []string{"REDALERT", "abc_123", "a-b", "1", strings.Repeat("x", 32)} {
		if !ValidRoomCode(ok) {
			t.Errorf("ValidRoomCode(%q) = false", ok)
		}
	}
	// Anything that could break out of a JSON payload or a UNC path is refused.
	for _, bad := range []string{"", "has space", `back\slash`, "quote\"d", "a/b", strings.Repeat("x", 33), "中文", "nl\n"} {
		if ValidRoomCode(bad) {
			t.Errorf("ValidRoomCode(%q) = true", bad)
		}
	}
}

func TestSanitizeName(t *testing.T) {
	cases := []struct{ in, want string }{
		{in: "DESKTOP-J0HN", want: "DESKTOP-J0HN"},
		{in: "  hao  ", want: "hao"},
		{in: "红警主机", want: "tunp2p-node"},
		{in: "a<b>c", want: "abc"},
		{in: "", want: "tunp2p-node"},
		{in: strings.Repeat("x", 100), want: strings.Repeat("x", 64)},
		{in: "under_score.1", want: "under_score.1"},
	}
	for _, tc := range cases {
		if got := sanitizeName(tc.in); got != tc.want {
			t.Errorf("sanitizeName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSanitizeHost(t *testing.T) {
	// The scheme and the path are noise around a server name; a port is a real
	// answer to "which server", so it is the one thing kept.
	cases := []struct{ in, want string }{
		{in: "example.com", want: "example.com"},
		{in: " https://example.com/path ", want: "example.com"},
		{in: "wss://signal.example.com:443/sig", want: "signal.example.com:443"},
		{in: "example.com:8443", want: "example.com:8443"},
		{in: "exa mple.com", want: "example.com"},
		{in: "example.com?x=1", want: "example.com"},
		{in: "", want: ""},
	}
	for _, tc := range cases {
		if got := sanitizeHost(tc.in); got != tc.want {
			t.Errorf("sanitizeHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDeviceIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		id := newDeviceID()
		if !deviceIDRe.MatchString(id) {
			t.Fatalf("newDeviceID = %q", id)
		}
		if seen[id] {
			t.Fatalf("device id %q repeated", id)
		}
		seen[id] = true
	}
}

func TestTheFileIsNotWorldReadable(t *testing.T) {
	// The document holds no secret today, but it will: the token cache path and
	// the device id sit next to it, and a shared machine must not leak either.
	inSandbox(t)
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	info, err := os.Stat(c.Path())
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if isUnix() && info.Mode()&0o077 != 0 {
		t.Errorf("config mode = %v", info.Mode())
	}
	// The directory holds the vault too, so it is 0700 wherever that is settable.
	dir := filepath.Dir(c.Path())
	dinfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat dir: %v", err)
	}
	if isUnix() && dinfo.Mode()&0o077 != 0 {
		t.Errorf("config dir mode = %v", dinfo.Mode())
	}
}

func TestAnUnreadableDirectoryIsReported(t *testing.T) {
	// APPDATA pointing at a file rather than a directory is what a misconfigured
	// roaming profile looks like; the error has to say so instead of panicking.
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}
	t.Setenv("TUNP2P_CONFIG_DIR", blocker)
	if _, err := Dir(); err == nil {
		t.Fatalf("Dir accepted a file as its base")
	}
	if _, err := Load(); err == nil {
		t.Fatalf("Load accepted a file as its base")
	}
}

func TestTheDocumentCarriesNothingButSettings(t *testing.T) {
	inSandbox(t)
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	data, err := os.ReadFile(c.Path())
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if strings.Contains(string(data), "WARN") || strings.Contains(string(data), "panic") {
		t.Errorf("the document carries log text:\n%s", data)
	}
}

// isUnix guards the permission assertions: Windows reports 0666 for every
// file whatever the ACL says, so checking the mode there would fail a build
// that is correct.
func isUnix() bool { return runtime.GOOS != "windows" }
