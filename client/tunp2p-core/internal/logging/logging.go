// Package logging provides the structured stderr logger used by tunp2p-core.
//
// The core runs as a background child process of the Python GUI, so all
// diagnostics go to stderr as single-line JSON objects. stdout is deliberately
// kept clean: it is reserved for the parent to pipe a shutdown signal if it
// ever wants to, and mixing logs into it would corrupt that channel.
package logging

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "debug"
	case LevelInfo:
		return "info"
	case LevelWarn:
		return "warn"
	case LevelError:
		return "error"
	}
	return "info"
}

// ParseLevel maps a config string to a Level, defaulting to info.
func ParseLevel(s string) Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug", "trace":
		return LevelDebug
	case "warn", "warning":
		return LevelWarn
	case "error", "fatal":
		return LevelError
	default:
		return LevelInfo
	}
}

// sink is the destination shared by the default logger and every logger
// derived from it with With.
//
// It is a pointer rather than a copy because components build their loggers at
// construction, long before main applies the configured level and long before
// a test swaps the writer: with a copied destination those later changes would
// be invisible to exactly the loggers whose output we need to control.
type sink struct {
	mu    sync.Mutex
	w     io.Writer
	level Level
}

type Logger struct {
	sink *sink
	// fields are attached to every record (component, device_id, ...).
	fields map[string]any
}

var defaultSink = &sink{w: os.Stderr, level: LevelInfo}

var std = &Logger{sink: defaultSink, fields: map[string]any{}}

// Default returns the process-wide logger.
func Default() *Logger { return std }

// SetLevel changes the minimum level emitted by the default logger.
func SetLevel(l Level) {
	defaultSink.mu.Lock()
	defer defaultSink.mu.Unlock()
	defaultSink.level = l
}

// SetWriter redirects the default logger; used by tests.
func SetWriter(w io.Writer) {
	defaultSink.mu.Lock()
	defer defaultSink.mu.Unlock()
	defaultSink.w = w
}

// With returns a logger that adds persistent key/value context.
func With(kv ...any) *Logger {
	l := &Logger{sink: defaultSink, fields: map[string]any{}}
	for i := 0; i+1 < len(kv); i += 2 {
		l.fields[fmt.Sprint(kv[i])] = kv[i+1]
	}
	return l
}

// fieldValue makes a record value safe for encoding/json.
//
// An error is the common case and the one that matters: a wrapped error has no
// exported fields, so marshalling it directly produces the useless `{}` exactly
// where the reason for a failure was supposed to be readable.
func fieldValue(v any) any {
	err, ok := v.(error)
	if !ok {
		return v
	}
	if err == nil {
		return nil
	}
	return err.Error()
}

func (l *Logger) log(level Level, msg string, kv []any) {
	l.sink.mu.Lock()
	defer l.sink.mu.Unlock()
	if level < l.sink.level && level != LevelError {
		return
	}
	rec := make(map[string]any, len(l.fields)+len(kv)/2+4)
	for k, v := range l.fields {
		rec[k] = fieldValue(v)
	}
	for i := 0; i+1 < len(kv); i += 2 {
		rec[fmt.Sprint(kv[i])] = fieldValue(kv[i+1])
	}
	rec["ts"] = time.Now().Format(time.RFC3339Nano)
	rec["lvl"] = level.String()
	rec["msg"] = msg
	if _, ok := rec["caller"]; !ok {
		rec["caller"] = caller()
	}
	b, err := json.Marshal(rec)
	if err != nil {
		b = []byte(fmt.Sprintf(`{"lvl":%q,"msg":%q,"err":%q}`, level.String(), msg, err.Error()))
	}
	_, _ = l.sink.w.Write(append(b, '\n'))
}

func caller() string {
	_, file, line, ok := runtime.Caller(3)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%s:%d", trimPath(file), line)
}

func trimPath(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func (l *Logger) Debug(msg string, kv ...any) { l.log(LevelDebug, msg, kv) }
func (l *Logger) Info(msg string, kv ...any)  { l.log(LevelInfo, msg, kv) }
func (l *Logger) Warn(msg string, kv ...any)  { l.log(LevelWarn, msg, kv) }
func (l *Logger) Error(msg string, kv ...any) { l.log(LevelError, msg, kv) }

// Package-level helpers bound to the default logger.
func Debug(msg string, kv ...any) { std.log(LevelDebug, msg, kv) }
func Info(msg string, kv ...any)  { std.log(LevelInfo, msg, kv) }
func Warn(msg string, kv ...any)  { std.log(LevelWarn, msg, kv) }
func Error(msg string, kv ...any) { std.log(LevelError, msg, kv) }
