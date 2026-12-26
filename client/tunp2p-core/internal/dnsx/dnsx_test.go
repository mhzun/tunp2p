package dnsx

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

// fakeFlusher is the seam: a real ipconfig run would say nothing about whether
// the package decided to flush at all.
type fakeFlusher struct {
	mu    sync.Mutex
	calls int32
	fail  error
}

func (f *fakeFlusher) FlushDNS(context.Context) error {
	atomic.AddInt32(&f.calls, 1)
	return f.fail
}

func (f *fakeFlusher) count() int { return int(atomic.LoadInt32(&f.calls)) }

func newManager(t *testing.T, cfg Config, flusher Runner) *Manager {
	t.Helper()
	if cfg.Path == "" {
		cfg.Path = filepath.Join(t.TempDir(), "hosts")
	}
	return New(cfg, flusher)
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}
}

func entries(pairs ...string) []Entry {
	out := make([]Entry, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, Entry{IP: netip.MustParseAddr(pairs[i]), Name: pairs[i+1]})
	}
	return out
}

// nameLines returns only the entries inside our block; the user's own lines
// must not be mistaken for ours when a test checks what was published.
func nameLines(text string) []string {
	var out []string
	for _, line := range blockLines(text) {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func TestSyncWritesOneMarkedBlock(t *testing.T) {
	flusher := &fakeFlusher{}
	m := newManager(t, Config{}, flusher)
	writeFile(t, m.Path(), "127.0.0.1 localhost\r\n")

	count, err := m.Sync(context.Background(), entries("10.0.0.3", "hao-pc", "10.0.0.2", "OWNER PC"))
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if count != 2 {
		t.Errorf("Sync count = %d, want 2", count)
	}

	body := readFile(t, m.Path())
	if strings.Count(body, beginMarker) != 1 || strings.Count(body, endMarker) != 1 {
		t.Errorf("exactly one block expected:\n%s", body)
	}
	if !strings.Contains(body, "127.0.0.1 localhost") {
		t.Errorf("the user's own entry was lost:\n%s", body)
	}
	lines := nameLines(body)
	if len(lines) != 2 {
		t.Fatalf("name lines = %v", lines)
	}
	// Addresses are sorted so that two machines with the same roster write the
	// same bytes, which is what makes the unchanged check meaningful.
	if !strings.HasPrefix(lines[0], "10.0.0.2") || !strings.HasPrefix(lines[1], "10.0.0.3") {
		t.Errorf("lines are not in address order: %v", lines)
	}
	if !strings.Contains(lines[0], "owner-pc.tunp2p.local") || !strings.Contains(lines[0], "owner-pc") {
		t.Errorf("a name from a display hostname is missing: %q", lines[0])
	}
	if !strings.HasSuffix(body, "\r\n") {
		t.Errorf("hosts must end with CRLF: %q", body[len(body)-2:])
	}
	if flusher.count() != 1 {
		t.Errorf("flush calls = %d, want 1", flusher.count())
	}
}

func TestAddressesAreOrderedNumerically(t *testing.T) {
	m := newManager(t, Config{ShortNames: boolp(false)}, &fakeFlusher{})
	if _, err := m.Sync(context.Background(), entries(
		"10.0.0.10", "j10", "10.0.0.2", "amy", "10.0.0.1", "owner")); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	lines := nameLines(readFile(t, m.Path()))
	want := []string{"10.0.0.1", "10.0.0.2", "10.0.0.10"}
	for i, ip := range want {
		if !strings.HasPrefix(lines[i], ip+"\t") {
			t.Errorf("line %d = %q, want it to start with %s", i, lines[i], ip)
		}
	}
}

func boolp(b bool) *bool { return &b }

func TestAnUnchangedRosterDoesNotRewriteTheFile(t *testing.T) {
	flusher := &fakeFlusher{}
	m := newManager(t, Config{}, flusher)

	roster := entries("10.0.0.3", "hao", "10.0.0.2", "amy")
	if _, err := m.Sync(context.Background(), roster); err != nil {
		t.Fatalf("first Sync: %v", err)
	}
	first := readFile(t, m.Path())
	info, err := os.Stat(m.Path())
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}

	// A different order and a different spelling of the same names must not
	// count as a change: this runs once per status tick.
	if _, err := m.Sync(context.Background(), entries("10.0.0.2", "AMY", "10.0.0.3", "hao")); err != nil {
		t.Fatalf("second Sync: %v", err)
	}
	if got := readFile(t, m.Path()); got != first {
		t.Errorf("file rewritten for an identical roster:\n%s\n---\n%s", first, got)
	}
	after, err := os.Stat(m.Path())
	if err != nil {
		t.Fatalf("Stat after: %v", err)
	}
	if !after.ModTime().Equal(info.ModTime()) {
		t.Errorf("the file was touched even though nothing changed")
	}
	if flusher.count() != 1 {
		t.Errorf("flush calls = %d, want the cache flushed once", flusher.count())
	}
}

func TestAChangedRosterReplacesTheBlock(t *testing.T) {
	m := newManager(t, Config{}, &fakeFlusher{})
	if _, err := m.Sync(context.Background(), entries("10.0.0.3", "hao", "10.0.0.2", "amy")); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if _, err := m.Sync(context.Background(), entries("10.0.0.3", "hao")); err != nil {
		t.Fatalf("Sync after leave: %v", err)
	}
	body := readFile(t, m.Path())
	if strings.Contains(body, "amy") {
		t.Errorf("a departed peer still resolves:\n%s", body)
	}
	if strings.Count(body, beginMarker) != 1 {
		t.Errorf("the old block was left behind:\n%s", body)
	}
}

func TestAnEmptyRosterLeavesNoBlock(t *testing.T) {
	m := newManager(t, Config{}, &fakeFlusher{})
	writeFile(t, m.Path(), "127.0.0.1 localhost\r\n")
	if _, err := m.Sync(context.Background(), entries("10.0.0.3", "hao")); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	count, err := m.Sync(context.Background(), nil)
	if err != nil {
		t.Fatalf("Sync empty: %v", err)
	}
	if count != 0 {
		t.Errorf("count = %d, want 0", count)
	}
	body := readFile(t, m.Path())
	if strings.Contains(body, beginMarker) || strings.Contains(body, endMarker) {
		t.Errorf("markers survived an empty roster:\n%s", body)
	}
	if !strings.Contains(body, "localhost") {
		t.Errorf("the user's entries were lost:\n%s", body)
	}
}

func TestClearRemovesOnlyOurBlock(t *testing.T) {
	flusher := &fakeFlusher{}
	m := newManager(t, Config{}, flusher)
	writeFile(t, m.Path(), "# company blocklist\r\n0.0.0.0 ads.example.com\r\n")
	if _, err := m.Sync(context.Background(), entries("10.0.0.3", "hao")); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	removed, err := m.Clear(context.Background())
	if err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if !removed {
		t.Errorf("Clear said nothing was there")
	}
	body := readFile(t, m.Path())
	if strings.Contains(body, "TunP2P") {
		t.Errorf("the block survived Clear:\n%s", body)
	}
	if !strings.Contains(body, "ads.example.com") {
		t.Errorf("a line that was not ours was dropped:\n%s", body)
	}

	// Leaving a room twice, or exiting after a clear, must not rewrite the file
	// a second time.
	removed, err = m.Clear(context.Background())
	if err != nil {
		t.Fatalf("second Clear: %v", err)
	}
	if removed {
		t.Errorf("the second Clear reported a change")
	}
	// A file that no longer has a block must not be rewritten a second time.
	if flusher.count() != 2 {
		t.Errorf("flush calls = %d, want one per real change", flusher.count())
	}
}

func TestACrashLeftoverBlockIsCleanedToo(t *testing.T) {
	m := newManager(t, Config{}, &fakeFlusher{})
	// Two blocks are what a kill during a write can leave behind, and two
	// definitions of one name is what a resolver then has to choose between.
	writeFile(t, m.Path(), strings.Join([]string{
		"127.0.0.1 localhost",
		beginMarker, "10.0.0.9 ghost.tunp2p.local", endMarker,
		beginMarker, "10.0.0.8 stale.tunp2p.local", endMarker,
	}, "\r\n")+"\r\n")

	if _, err := m.Sync(context.Background(), entries("10.0.0.3", "hao")); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	body := readFile(t, m.Path())
	for _, victim := range []string{"ghost", "stale"} {
		if strings.Contains(body, victim) {
			t.Errorf("%s survived: %s", victim, body)
		}
	}
	if strings.Count(body, beginMarker) != 1 {
		t.Errorf("markers were not collapsed:\n%s", body)
	}
}

func TestShortNamesAreOptional(t *testing.T) {
	no := false
	m := newManager(t, Config{ShortNames: &no}, &fakeFlusher{})
	if _, err := m.Sync(context.Background(), entries("10.0.0.3", "hao")); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	lines := nameLines(readFile(t, m.Path()))
	if len(lines) != 1 {
		t.Fatalf("lines = %v", lines)
	}
	if lines[0] != "10.0.0.3\thao.tunp2p.local" {
		t.Errorf("a bare name was published although it was turned off: %q", lines[0])
	}
}

func TestADottedPeerNameIsNotPublished(t *testing.T) {
	m := newManager(t, Config{}, &fakeFlusher{})
	// A peer that reports its real DNS name must not make us shadow that name
	// for the whole machine; only its first label is ours to publish.
	if _, err := m.Sync(context.Background(), entries("10.0.0.3", "hao.corp.example.com")); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	body := readFile(t, m.Path())
	if strings.Contains(body, "hao.corp.example.com") {
		t.Errorf("the peer's real DNS name was published:\n%s", body)
	}
	if !strings.Contains(body, "hao.tunp2p.local") {
		t.Errorf("the virtual name is missing:\n%s", body)
	}
}

func TestHostnameNormalising(t *testing.T) {
	m := newManager(t, Config{Suffix: "TunP2P.Local"}, &fakeFlusher{})
	cases := []struct {
		raw  string
		want string
	}{
		{"DESKTOP-J0HN", "desktop-j0hn.tunp2p.local"},
		{"  hao 的电脑 ", "hao.tunp2p.local"},
		{"Owner PC", "owner-pc.tunp2p.local"},
		{"under_score", "under-score.tunp2p.local"},
		{"-leading-", "leading.tunp2p.local"},
		{strings.Repeat("a", 80), strings.Repeat("a", maxNameLength) + ".tunp2p.local"},
	}
	for _, tc := range cases {
		got, err := m.Hostname(tc.raw)
		if err != nil {
			t.Errorf("Hostname(%q): %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("Hostname(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	for _, raw := range []string{"", "   ", "...", "10.0.0.3", "·−"} {
		if got, err := m.Hostname(raw); err == nil {
			t.Errorf("Hostname(%q) = %q, want it refused", raw, got)
		}
	}
}

func TestUnpublishableNamesAreSkippedNotFatal(t *testing.T) {
	m := newManager(t, Config{}, &fakeFlusher{})
	count, err := m.Sync(context.Background(), []Entry{
		{IP: netip.MustParseAddr("10.0.0.3"), Name: "hao"},
		{IP: netip.MustParseAddr("10.0.0.4"), Name: "  "},
		{IP: netip.Addr{}, Name: "no-address"},
		{IP: netip.MustParseAddr("10.0.0.5"), Name: "amy"},
	})
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if count != 2 {
		t.Errorf("count = %d, want the two usable names", count)
	}
}

func TestRecordsReadsTheBlockBack(t *testing.T) {
	m := newManager(t, Config{}, &fakeFlusher{})
	if _, err := m.Sync(context.Background(), entries("10.0.0.3", "hao", "10.0.0.2", "amy")); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	// A hand edit of the file has to show up: the page reads this, not memory.
	writeFile(t, m.Path(), readFile(t, m.Path())+"\r\n10.0.0.7 manual.tunp2p.local manual\r\n")

	got, err := m.Records()
	if err != nil {
		t.Fatalf("Records: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("records = %+v, want the two inside the block", got)
	}
	if got[0].IP.String() != "10.0.0.2" || got[0].Hostname != "amy.tunp2p.local" || len(got[0].Aliases) != 1 {
		t.Errorf("first record = %+v", got[0])
	}

	empty := newManager(t, Config{Path: filepath.Join(t.TempDir(), "absent")}, &fakeFlusher{})
	if rows, err := empty.Records(); err != nil || rows != nil {
		t.Errorf("Records of a missing file = %v, %v", rows, err)
	}
}

func TestABackupIsTakenOnceAndRestores(t *testing.T) {
	m := newManager(t, Config{}, &fakeFlusher{})
	pristine := "127.0.0.1 localhost\r\n"
	writeFile(t, m.Path(), pristine)

	if _, err := m.Sync(context.Background(), entries("10.0.0.3", "hao")); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	backup := readFile(t, m.Path()+backupSuffix)
	if backup != pristine {
		t.Errorf("backup = %q, want the pristine file", backup)
	}

	if _, err := m.Sync(context.Background(), entries("10.0.0.4", "amy")); err != nil {
		t.Fatalf("second Sync: %v", err)
	}
	if again := readFile(t, m.Path()+backupSuffix); again != pristine {
		t.Errorf("the backup was overwritten by our own output: %q", again)
	}

	restored, err := m.Restore(context.Background())
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if !restored {
		t.Errorf("Restore said there was nothing to restore")
	}
	if got := readFile(t, m.Path()); got != pristine {
		t.Errorf("file after restore = %q", got)
	}
	// Without a backup there is nothing to promise, and no error either.
	fresh := newManager(t, Config{}, &fakeFlusher{})
	if restored, err := fresh.Restore(context.Background()); err != nil || restored {
		t.Errorf("Restore with no backup = %v, %v", restored, err)
	}
}

func TestAnUnwritableFileIsReported(t *testing.T) {
	m := newManager(t, Config{Path: filepath.Join(t.TempDir(), "no-such-dir", "hosts")}, &fakeFlusher{})
	if _, err := m.Sync(context.Background(), entries("10.0.0.3", "hao")); err == nil {
		t.Fatalf("a write into a missing directory succeeded")
	} else if !errors.Is(err, ErrNotWritable) {
		t.Errorf("error = %v, want it to wrap ErrNotWritable", err)
	}

	if err := m.Writable(); err == nil {
		t.Errorf("Writable() said a missing directory is fine")
	}
}

func TestAFailedFlushStillKeepsTheFile(t *testing.T) {
	flusher := &fakeFlusher{fail: errors.New("ipconfig.exe: not found")}
	m := newManager(t, Config{}, flusher)
	_, err := m.Sync(context.Background(), entries("10.0.0.3", "hao"))
	if err == nil {
		t.Fatalf("a flush that failed was reported as success")
	}
	if !strings.Contains(err.Error(), "hosts 已更新") {
		t.Errorf("error = %v, want it to say the file did change", err)
	}
	if !strings.Contains(readFile(t, m.Path()), "hao.tunp2p.local") {
		t.Errorf("the write was rolled back for a cache problem")
	}
	// The names are on disk, so the next tick must not rewrite the file over a
	// cache problem; the diagnostic that reports a warm cache is the caller's.
	if _, err := m.Sync(context.Background(), entries("10.0.0.3", "hao")); err != nil {
		t.Fatalf("second Sync: %v", err)
	}
	if flusher.count() != 1 {
		t.Errorf("flush calls = %d, want one per real change", flusher.count())
	}
}

func TestAMissingFileIsCreated(t *testing.T) {
	m := newManager(t, Config{Path: filepath.Join(t.TempDir(), "hosts")}, &fakeFlusher{})
	if _, err := m.Sync(context.Background(), entries("10.0.0.3", "hao")); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if !strings.Contains(readFile(t, m.Path()), "hao.tunp2p.local") {
		t.Errorf("the file was not created")
	}
}

func TestARestartDoesNotRewriteAnUnchangedFile(t *testing.T) {
	flusher := &fakeFlusher{}
	m := newManager(t, Config{Suffix: "p2p.lan"}, flusher)
	if _, err := m.Sync(context.Background(), entries("10.0.0.3", "hao")); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	before := readFile(t, m.Path())

	// A fresh manager has no cached block, so this is the path a restart takes
	// within seconds of the previous process having written the same names.
	restarted := New(Config{Path: m.Path(), Suffix: "p2p.lan"}, flusher)
	if _, err := restarted.Sync(context.Background(), entries("10.0.0.3", "hao")); err != nil {
		t.Fatalf("Sync after restart: %v", err)
	}
	if got := readFile(t, m.Path()); got != before {
		t.Errorf("a restart rewrote an unchanged file:\n%s\n---\n%s", before, got)
	}
	if flusher.count() != 1 {
		t.Errorf("flush calls = %d, want one", flusher.count())
	}

	// The same roster under a different suffix really is a different block.
	renamed := New(Config{Path: m.Path(), Suffix: "tunp2p.local"}, flusher)
	if _, err := renamed.Sync(context.Background(), entries("10.0.0.3", "hao")); err != nil {
		t.Fatalf("Sync with a new suffix: %v", err)
	}
	if !strings.Contains(readFile(t, m.Path()), "hao.tunp2p.local") {
		t.Errorf("the configured suffix was ignored")
	}
	if flusher.count() != 2 {
		t.Errorf("flush calls = %d, want one per change", flusher.count())
	}
}

func TestSystemHostsPathLooksRight(t *testing.T) {
	path := SystemHostsPath()
	if !strings.EqualFold(filepath.Base(path), "hosts") {
		t.Errorf("SystemHostsPath = %q", path)
	}
	if !strings.Contains(strings.ToLower(filepath.Dir(path)), filepath.Join("drivers", "etc")) {
		t.Errorf("SystemHostsPath = %q, want ...\\drivers\\etc", path)
	}
}

func TestConcurrentSyncsDoNotInterleave(t *testing.T) {
	m := newManager(t, Config{}, &fakeFlusher{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := m.Sync(ctx, entries("10.0.0.3", "hao", "10.0.0.2", "amy")); err != nil {
				t.Errorf("Sync %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()

	body := readFile(t, m.Path())
	if strings.Count(body, beginMarker) != 1 {
		t.Errorf("concurrent writers left more than one block:\n%s", body)
	}
}
