// Package dnsx publishes the room's virtual names in the Windows hosts file so
// that a peer's computer name resolves to its tunnel address without a DNS
// server.
//
// The hosts file is a shared system resource: it holds the user's own entries,
// sometimes a security team's blocklist, and games that refuse to start when it
// is malformed. Everything here is therefore written as one clearly marked
// block, kept byte-identical when nothing changed, restored from a backup on
// exit, and never edited through a shell that could reinterpret a hostname.
package dnsx

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"tunp2p/core/internal/logging"
	"tunp2p/core/internal/winexec"
)

const (
	// beginMarker and endMarker delimit the region this package owns. The
	// comment shape is what hosts(5) ignores, so a reader who does not know the
	// convention still sees a comment.
	beginMarker = "# >>> TunP2P begin >>>"
	endMarker   = "# <<< TunP2P end <<<"

	// noticeLine is inside the block rather than outside it so that clearing
	// the entries cannot leave an orphan comment behind.
	noticeLine = "# TunP2P 生成的虚拟主机名，请勿手动编辑本段以外的内容。"

	// maxNameLength is the DNS label limit; longer computer names are cut
	// rather than rejected because the tunnel still has to resolve something.
	maxNameLength = 63

	backupSuffix = ".tunp2p.bak"
	tempSuffix   = ".tunp2p.tmp"
)

// ErrBadName is returned for a computer name that cannot become a host entry.
var ErrBadName = errors.New("dnsx: 主机名无法用于解析")

// ErrNotWritable reports that the hosts file exists but cannot be rewritten.
var ErrNotWritable = errors.New("dnsx: hosts 文件不可写")

// Runner is the seam for the one command this package needs: flushing the
// resolver cache after a write.
type Runner interface {
	FlushDNS(ctx context.Context) error
}

type defaultRunner struct{}

func (defaultRunner) FlushDNS(ctx context.Context) error {
	res, err := winexec.CommandLine(ctx, "ipconfig.exe", []string{"/flushdns"}, nil)
	if err != nil {
		return err
	}
	if !res.OK() {
		return fmt.Errorf("ipconfig /flushdns: %s", firstLine(res.Stderr))
	}
	return nil
}

// Config is what a Manager needs to know. The zero value is usable: it points
// at the system hosts file and the default suffix.
type Config struct {
	Path   string
	Suffix string
	// ShortNames also publishes the bare computer name next to the suffixed
	// one. It is what a LAN game's host list expects, at the cost of shadowing
	// a real DNS name if the network happens to use the same computer name.
	ShortNames *bool
}

func (c Config) normalize() Config {
	out := c
	if out.Path == "" {
		out.Path = SystemHostsPath()
	}
	if out.Suffix == "" {
		out.Suffix = "tunp2p.local"
	}
	if out.ShortNames == nil {
		yes := true
		out.ShortNames = &yes
	}
	return out
}

// SystemHostsPath finds the hosts file for this installation. The fallback is
// the path every Windows version has used since 2000; a machine without it
// fails later, on the write, with a message that names the path.
func SystemHostsPath() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = os.Getenv("WINDIR")
	}
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "drivers", "etc", "hosts")
}

// Entry is one name that should resolve to one tunnel address.
type Entry struct {
	IP   netip.Addr
	Name string
}

// Record is an entry as it exists in the file: a resolved address with the
// aliases written on the same line.
type Record struct {
	IP       netip.Addr `json:"ip"`
	Hostname string     `json:"hostname"`
	Aliases  []string   `json:"aliases,omitempty"`
}

// Manager owns the marked block inside one hosts file.
type Manager struct {
	cfg Config
	cmd Runner
	log *logging.Logger

	// mu covers the file as well as the cached block: two goroutines writing
	// the same temp path would corrupt it, and the roster can be refreshed by
	// a status tick while a room join is still in flight.
	mu        sync.Mutex
	lastBlock string
	written   bool
}

func New(cfg Config, cmd Runner) *Manager {
	if cmd == nil {
		cmd = defaultRunner{}
	}
	return &Manager{cfg: cfg.normalize(), cmd: cmd, log: logging.With("comp", "dnsx")}
}

// Path is the file this manager writes, which the diagnostics page shows.
func (m *Manager) Path() string { return m.cfg.Path }

// Suffix is the configured virtual domain.
func (m *Manager) Suffix() string { return m.cfg.Suffix }

// Sync makes the block contain exactly these entries. It reports how many
// names ended up published, because a caller that passed twenty names and got
// three written wants to know the other seventeen were unusable.
func (m *Manager) Sync(ctx context.Context, entries []Entry) (int, error) {
	want := m.render(entries)
	count := countNames(want)

	m.mu.Lock()
	if m.written && want == m.lastBlock {
		m.mu.Unlock()
		return count, nil
	}
	changed, err := m.applyLocked(want)
	if err == nil {
		m.lastBlock = want
		m.written = true
	}
	m.mu.Unlock()
	if err != nil {
		return 0, err
	}
	if !changed {
		// The file already said this, which is the normal case right after a
		// restart. A resync must not churn a file every resolver on the
		// machine reads, and it must not pay for a flush either.
		return count, nil
	}

	// A cache that still holds the old answer is indistinguishable from a
	// write that failed, so the flush is part of the operation rather than a
	// nicety. Its failure is reported but does not undo the file.
	if err := m.cmd.FlushDNS(ctx); err != nil {
		m.log.Warn("hosts written but the resolver cache is still warm", "err", err)
		return count, fmt.Errorf("hosts 已更新，但缓存刷新失败: %w", err)
	}
	m.log.Info("hosts block updated", "entries", count, "path", m.cfg.Path)
	return count, nil
}

// applyLocked writes the block only when the file does not already hold it and
// reports whether the bytes changed. The caller must hold mu.
func (m *Manager) applyLocked(block string) (bool, error) {
	rest, _, err := m.read()
	if err != nil {
		return false, err
	}
	body := encode(assemble(rest, block))
	current, err := m.raw()
	if err != nil {
		return false, err
	}
	if body == current {
		return false, nil
	}
	if err := m.writeBody(body); err != nil {
		return false, err
	}
	return true, nil
}

// Clear removes the block, which is what the shutdown path calls. A file that
// never had our block is left untouched: the absence of an entry is not a
// change worth rewriting a system file for.
func (m *Manager) Clear(ctx context.Context) (bool, error) {
	m.mu.Lock()
	rest, found, err := m.read()
	changed := false
	if err == nil && found {
		body := encode(withoutBlock(rest))
		var current string
		current, err = m.raw()
		if err == nil {
			changed = body != current
			if changed {
				err = m.writeBody(body)
			}
		}
	}
	if err == nil {
		m.lastBlock = ""
		m.written = false
	}
	m.mu.Unlock()
	if err != nil {
		return false, err
	}
	if !changed {
		return false, nil
	}

	if err := m.cmd.FlushDNS(ctx); err != nil {
		m.log.Warn("hosts cleared but the cache flush failed", "err", err)
	}
	m.log.Info("hosts block removed", "path", m.cfg.Path)
	return true, nil
}

// Records reads the block back. It is the only view of what is published, so a
// manual edit of the file is reflected here rather than hidden by a cache.
func (m *Manager) Records() ([]Record, error) {
	text, err := os.ReadFile(m.cfg.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("读取 hosts 失败: %w", err)
	}
	var out []Record
	for _, line := range blockLines(string(text)) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		addr, parseErr := netip.ParseAddr(fields[0])
		if parseErr != nil {
			continue
		}
		rec := Record{IP: addr, Hostname: fields[1], Aliases: append([]string(nil), fields[2:]...)}
		out = append(out, rec)
	}
	return out, nil
}

// Writable probes the file the way a write would need it: the path must exist
// (or its directory be creatable) and accept an append. Nothing is modified.
func (m *Manager) Writable() error {
	f, err := os.OpenFile(m.cfg.Path, os.O_WRONLY|os.O_APPEND, 0)
	if err == nil {
		_ = f.Close()
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("%w: %v", ErrNotWritable, err)
	}
	// A machine with no hosts file is rare but real. Probing for the write
	// must not create anything, so the check is a create-and-remove of our own
	// temporary name in the same directory.
	probe := filepath.Join(filepath.Dir(m.cfg.Path), "tunp2p-write-probe"+tempSuffix)
	out, createErr := os.OpenFile(probe, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if createErr != nil {
		return fmt.Errorf("%w: %v", ErrNotWritable, createErr)
	}
	_ = out.Close()
	_ = os.Remove(probe)
	return nil
}

// Hostname turns a computer name into the virtual name it should resolve to.
// Names arrive from peers, so they are normalised here rather than trusted.
func (m *Manager) Hostname(raw string) (string, error) {
	label, ok := sanitizeLabel(raw)
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrBadName, raw)
	}
	return label + "." + strings.ToLower(m.cfg.Suffix), nil
}

func (m *Manager) shortNames() bool {
	return m.cfg.ShortNames == nil || *m.cfg.ShortNames
}

// render builds the block text without the trailing newline, so the caller can
// compare two rosters cheaply.
func (m *Manager) render(entries []Entry) string {
	type row struct {
		ip    string
		names []string
	}
	seen := map[string]*row{}
	order := make([]netip.Addr, 0, len(entries))

	for _, e := range entries {
		if !e.IP.IsValid() {
			continue
		}
		label, ok := sanitizeLabel(e.Name)
		if !ok {
			m.log.Debug("hostname not publishable", "name", e.Name)
			continue
		}
		key := e.IP.String()
		r, ok := seen[key]
		if !ok {
			r = &row{ip: key}
			seen[key] = r
			order = append(order, e.IP)
		}
		full := label + "." + strings.ToLower(m.cfg.Suffix)
		if !contains(r.names, full) {
			r.names = append(r.names, full)
		}
		if m.shortNames() && !contains(r.names, label) {
			r.names = append(r.names, label)
		}
	}

	// An empty roster means no block at all rather than a pair of markers:
	// leaving a room should hand the file back, not leave furniture in it.
	if len(order) == 0 {
		return ""
	}

	// Addresses are ordered numerically so that two machines holding the same
	// roster write the same bytes, and so that "10.0.0.2" does not sort after
	// "10.0.0.10". The names keep their insertion order, which puts the
	// canonical virtual name in the first column.
	sort.Slice(order, func(i, j int) bool { return order[i].Compare(order[j]) < 0 })

	lines := make([]string, 0, len(order)+2)
	lines = append(lines, beginMarker, noticeLine)
	for _, addr := range order {
		r := seen[addr.String()]
		lines = append(lines, r.ip+"\t"+strings.Join(r.names, "\t"))
	}
	lines = append(lines, endMarker)
	return strings.Join(lines, "\n")
}

// read returns the file without our block and says whether one was there at
// all. The two questions belong together: a caller that writes back must not
// publish a block that was never requested, and must not rewrite the file
// because a marker comment happened to be present.
func (m *Manager) read() ([]string, bool, error) {
	data, err := os.ReadFile(m.cfg.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("读取 hosts 失败: %w", err)
	}
	text := string(data)
	found := strings.Contains(text, beginMarker) || strings.Contains(text, endMarker)
	if text == "" {
		return nil, found, nil
	}
	return dropBlock(splitLines(text)), found, nil
}

// encode turns assembled lines into the bytes a hosts file wants: CRLF
// throughout and one terminator, because a file whose last line has none can
// make the next appended entry merge into it.
func encode(content string) string {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return ""
	}
	return strings.Join(splitLines(trimmed), "\r\n") + "\r\n"
}

// raw is the file exactly as it stands, which is what an unchanged check has
// to compare against.
func (m *Manager) raw() (string, error) {
	data, err := os.ReadFile(m.cfg.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("读取 hosts 失败: %w", err)
	}
	return string(data), nil
}

// writeBody replaces the file atomically. The backup is taken from the first
// pristine copy we ever see, so repeated syncs cannot overwrite a good backup
// with one that already carries our block.
func (m *Manager) writeBody(body string) error {
	dir := filepath.Dir(m.cfg.Path)
	if _, err := os.Stat(dir); err != nil {
		return fmt.Errorf("%w: 目录不存在 (%s)", ErrNotWritable, dir)
	}

	mode := os.FileMode(0o644)
	if fi, err := os.Stat(m.cfg.Path); err == nil {
		mode = fi.Mode().Perm()
		m.backupIfPristine(fi)
	}

	tmp := m.cfg.Path + tempSuffix
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotWritable, err)
	}
	if _, err := f.WriteString(body); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: %v", ErrNotWritable, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: %v", ErrNotWritable, err)
	}
	if err := os.Rename(tmp, m.cfg.Path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: %v", ErrNotWritable, err)
	}
	return nil
}

func (m *Manager) backupIfPristine(fi os.FileInfo) {
	path := m.cfg.Path + backupSuffix
	if _, err := os.Stat(path); err == nil {
		return
	}
	data, err := os.ReadFile(m.cfg.Path)
	if err != nil || strings.Contains(string(data), beginMarker) {
		return
	}
	if err := os.WriteFile(path, data, fi.Mode().Perm()); err != nil {
		m.log.Warn("could not keep a hosts backup", "err", err)
	}
}

// Restore puts the file back from the backup taken before the first write. It
// is a manual recovery path: a normal exit uses Clear.
func (m *Manager) Restore(ctx context.Context) (bool, error) {
	path := m.cfg.Path + backupSuffix
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("读取 hosts 备份失败: %w", err)
	}
	if err := os.WriteFile(m.cfg.Path, data, 0o644); err != nil {
		return false, fmt.Errorf("%w: %v", ErrNotWritable, err)
	}
	m.mu.Lock()
	m.lastBlock = ""
	m.written = false
	m.mu.Unlock()
	if err := m.cmd.FlushDNS(ctx); err != nil {
		m.log.Warn("hosts restored but the cache flush failed", "err", err)
	}
	return true, nil
}

// assemble puts the block under the user's lines, separated by one blank line
// so that a reader sees two distinct regions.
func assemble(rest []string, block string) string {
	body := strings.Join(trimTrailingBlanks(rest), "\n")
	switch {
	case block == "":
		if body == "" {
			return ""
		}
		return body + "\n"
	case body == "":
		return block
	default:
		return body + "\n\n" + block
	}
}

// withoutBlock rewrites the file with only the user's lines.
func withoutBlock(rest []string) string {
	body := strings.Join(trimTrailingBlanks(rest), "\n")
	if body == "" {
		return ""
	}
	return body + "\n"
}

func splitLines(text string) []string {
	normalised := strings.ReplaceAll(text, "\r\n", "\n")
	normalised = strings.ReplaceAll(normalised, "\r", "\n")
	return strings.Split(normalised, "\n")
}

// dropBlock removes every marked region. It removes them all rather than only
// the first because a crash mid-write can leave a second block behind, and two
// blocks would mean a name resolving twice.
func dropBlock(lines []string) []string {
	out := make([]string, 0, len(lines))
	inBlock := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == beginMarker || strings.HasPrefix(trimmed, beginMarker):
			inBlock = true
			continue
		case trimmed == endMarker || strings.HasPrefix(trimmed, endMarker):
			inBlock = false
			continue
		case inBlock:
			continue
		}
		out = append(out, strings.TrimSuffix(line, "\r"))
	}
	return out
}

// blockLines returns only the lines inside a block, for Records.
func blockLines(text string) []string {
	var out []string
	inBlock := false
	for _, line := range splitLines(text) {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, beginMarker):
			inBlock = true
		case strings.HasPrefix(trimmed, endMarker):
			inBlock = false
		case inBlock:
			if strings.HasPrefix(trimmed, "#") || trimmed == "" {
				continue
			}
			out = append(out, line)
		}
	}
	return out
}

func trimTrailingBlanks(lines []string) []string {
	end := len(lines)
	for end > 0 && strings.TrimSpace(lines[end-1]) == "" {
		end--
	}
	return lines[:end]
}

func countNames(block string) int {
	n := 0
	for _, line := range splitLines(block) {
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		n++
	}
	return n
}

func contains(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}

var (
	labelSeparator = regexp.MustCompile(`[^\p{L}\p{N}]+`)
	// hosts cannot carry non-ASCII names in practice: the resolver reads the
	// file as UTF-8 only on recent builds, and games read it as the ANSI code
	// page. ASCII is the safe subset.
	nonASCII = regexp.MustCompile(`[^\x00-\x7F]+`)
)

// sanitizeLabel maps a computer name to a DNS label. It is deliberately
// forgiving: a peer named "DESKTOP-JOHN SMITH" should still resolve.
func sanitizeLabel(raw string) (string, bool) {
	name := strings.TrimSpace(raw)
	// A peer that reports an address as its hostname has nothing to publish;
	// writing "10.0.0.3 10.tunp2p.local" would invent a name it never uses.
	if _, err := netip.ParseAddr(name); err == nil {
		return "", false
	}
	// Keep only the first label of a dotted name; a peer that reports
	// "host.domain.example" is telling us its real DNS name, which the tunnel
	// must not shadow.
	if i := strings.IndexByte(name, '.'); i >= 0 {
		name = name[:i]
	}
	name = nonASCII.ReplaceAllString(name, "-")
	name = labelSeparator.ReplaceAllString(name, "-")
	name = strings.ToLower(strings.Trim(name, "-"))
	name = strings.TrimPrefix(name, "-")
	if name == "" {
		return "", false
	}
	if len(name) > maxNameLength {
		name = strings.TrimRight(name[:maxNameLength], "-")
	}
	if name == "" {
		return "", false
	}
	// A label that is only digits is a literal address in most resolvers'
	// grammars, and a name that matches our own markers would corrupt the file.
	if _, err := netip.ParseAddr(name); err == nil {
		return "", false
	}
	return name, true
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}
