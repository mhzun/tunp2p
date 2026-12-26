package app

import (
	"bytes"
	"strings"
	"sync"
)

// maxLogLines is the ring's capacity, which is also the most the settings page
// can ask for and the most an export can carry.
const maxLogLines = 800

// maxLogLineLength bounds one buffered line. A peer that sends a megabyte of
// text as a "log line" must not be able to hold the ring hostage.
const maxLogLineLength = 4096

// logRing is the in-memory copy of the core's own log.
//
// It is an io.Writer so the logger can fan out to stderr and to it at once: the
// shell captures stderr for the on-disk file, and this is what GET /api/logs
// reads, which is how the settings page shows the last screenful without the user
// opening a file. The token is never logged, so nothing here has to redact.
type logRing struct {
	mu      sync.Mutex
	limit   int
	lines   []string
	partial strings.Builder
}

func newLogRing(limit int) *logRing {
	if limit <= 0 {
		limit = maxLogLines
	}
	return &logRing{limit: limit}
}

// Write implements io.Writer. It always reports success: a log buffer that
// refused a line would make the logger complain about the complaint.
func (r *logRing) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rest := p
	for {
		idx := bytes.IndexByte(rest, '\n')
		if idx < 0 {
			r.appendPartial(rest)
			break
		}
		r.appendLine(string(rest[:idx]))
		rest = rest[idx+1:]
	}
	return len(p), nil
}

func (r *logRing) appendPartial(p []byte) {
	if len(p) == 0 {
		return
	}
	if r.partial.Len()+len(p) > maxLogLineLength {
		// A line with no newline in it is not a log line; drop the tail rather
		// than growing the buffer forever.
		r.partial.Reset()
		return
	}
	r.partial.Write(p)
}

func (r *logRing) appendLine(raw string) {
	if pending := r.partial.String(); pending != "" {
		raw = pending + raw
		r.partial.Reset()
	}
	if len(raw) > maxLogLineLength {
		raw = raw[:maxLogLineLength]
	}
	if strings.TrimSpace(raw) == "" {
		return
	}
	r.lines = append(r.lines, raw)
	if over := len(r.lines) - r.limit; over > 0 {
		r.lines = append([]string{}, r.lines[over:]...)
	}
}

// tail returns the newest limit lines in order.
func (r *logRing) tail(limit int) []string {
	if limit <= 0 {
		limit = 300
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	start := len(r.lines) - limit
	if start < 0 {
		start = 0
	}
	out := make([]string, len(r.lines)-start)
	copy(out, r.lines[start:])
	return out
}

// dump is the whole retained log, which is what the export downloads.
func (r *logRing) dump() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var b strings.Builder
	for _, line := range r.lines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// Logs answers GET /api/logs.
func (e *Engine) Logs(limit int) ([]string, error) {
	return e.logs.tail(limit), nil
}

// LogDump answers GET /api/logs/export.
func (e *Engine) LogDump() (string, error) {
	header := "TunP2P core " + e.version + " log\n"
	return header + e.logs.dump(), nil
}
