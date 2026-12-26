// Package winexec runs the administrative helper commands this program needs
// (PowerShell for SMB and routing, netsh for firewall work) without ever
// splicing user-supplied values into a command line.
//
// The rule this package enforces is that a value — a share path, a drive letter,
// an IP address, a member nickname — is passed through the child process's
// environment and read back as $env:NAME inside the script. Interpolating it
// into the script text would hand the Windows command parser whatever quoting
// characters the value contains, and a share alias or folder name is attacker
// input from another machine on the virtual network.
package winexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// DefaultTimeout bounds a helper command. Windows admin cmdlets are slow to
// JIT their first call in a process — measuring the real cost rather than
// assuming 2s avoids spurious failures on a cold machine.
const DefaultTimeout = 45 * time.Second

// Env is a value handed to the child process for the script to read.
type Env map[string]string

// Result is a completed command.
type Result struct {
	Stdout string
	Stderr string
	// Code is the process exit code. PowerShell uses 0 for success and 1 for a
	// terminated error record; netsh uses 0 and non-zero alike, so callers check
	// both Code and Stderr.
	Code int
}

// OK reports whether the command finished without an error record.
func (r Result) OK() bool { return r.Code == 0 && !hasErrorRecord(r.Stderr) }

func hasErrorRecord(s string) bool {
	return strings.Contains(s, "FullyQualifiedErrorId") ||
		strings.Contains(s, "CategoryInfo : ")
}

// Error describes a failed helper command, keeping both streams because the
// useful text is usually in stderr while the reason is in stdout.
type Error struct {
	Bin    string
	Result Result
	Err    error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("winexec: %s failed to run: %v", e.Bin, e.Err)
	}
	msg := firstLine(e.Result.Stderr)
	if msg == "" {
		msg = firstLine(e.Result.Stdout)
	}
	if msg == "" {
		msg = "no output"
	}
	return fmt.Sprintf("winexec: %s exited %d: %s", e.Bin, e.Result.Code, msg)
}

// Unwrap exposes the spawn error when there was one.
func (e *Error) Unwrap() error { return e.Err }

// UserMessage returns a Chinese description suitable for showing to end users.
// It recognises the patterns that antivirus / EDR interception leaves behind
// (exit 1 with no output, access-denied, operation cancelled) and says so
// explicitly, because "exited 1: no output" means nothing to a gamer.
func (e *Error) UserMessage() string {
	if e.Err != nil {
		if errors.Is(e.Err, context.DeadlineExceeded) {
			return "命令执行超时，请稍后重试"
		}
		if errors.Is(e.Err, context.Canceled) {
			return "命令已取消"
		}
		return "命令无法启动，可能被安全软件拦截，请将 TunP2P 加入白名单"
	}
	combined := strings.ToLower(e.Result.Stderr + " " + e.Result.Stdout)
	switch {
	case strings.Contains(combined, "access is denied") || strings.Contains(combined, "拒绝访问"):
		return "权限不足，请以管理员身份运行 TunP2P"
	case strings.Contains(combined, "canceled by the user") || strings.Contains(combined, "0x800704c7"):
		return "操作被取消，可能被安全软件拦截，请将 TunP2P 加入白名单"
	case strings.Contains(combined, "not recognized") || strings.Contains(combined, "无法将"):
		return "系统命令不可用，请确认 Windows PowerShell 未被禁用"
	}
	stderr := strings.TrimSpace(e.Result.Stderr)
	stdout := strings.TrimSpace(e.Result.Stdout)
	if stderr == "" && stdout == "" {
		return "命令执行被阻止（无输出），请检查安全软件是否拦截了 TunP2P"
	}
	msg := firstLine(stderr)
	if msg == "" {
		msg = firstLine(stdout)
	}
	return msg
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return s
}

// PowerShell executes a script with values available as environment variables.
//
// -ExecutionPolicy Bypass is required because the default policy on a client
// SKU blocks unsigned scripts, and these are generated at runtime rather than
// signed. -NonInteractive prevents a blocked console from hanging the core:
// the core runs as a background subprocess with no console attached.
func PowerShell(ctx context.Context, script string, env Env) (Result, error) {
	bin, err := powerShellPath()
	if err != nil {
		return Result{}, err
	}
	return run(ctx, bin, []string{
		"-NoProfile", "-NonInteractive", "-NoLogo",
		"-ExecutionPolicy", "Bypass",
		"-Command", script,
	}, env)
}

// Netsh runs a netsh.exe command line, one argument per element. Values that
// contain spaces or quotes must be rejected by the caller: netsh has no
// environment-variable mechanism, so the arguments here are built from
// validated machine data (interface index, IP literal, rule name), never from
// a share alias or a nickname.
func Netsh(ctx context.Context, args ...string) (Result, error) {
	bin := systemTool("netsh.exe")
	return run(ctx, bin, args, nil)
}

// CommandLine runs an arbitrary already-split command line. The caller must
// have validated every argument; nothing here escapes anything.
func CommandLine(ctx context.Context, bin string, args []string, env Env) (Result, error) {
	return run(ctx, bin, args, env)
}

func run(ctx context.Context, bin string, args []string, env Env) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	hideWindow(cmd)
	var stdOut, stdErr bytes.Buffer
	cmd.Stdout = &stdOut
	cmd.Stderr = &stdErr
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), envSlice(env)...)
	}
	err := cmd.Run()
	res := Result{Stdout: stdOut.String(), Stderr: stdErr.String()}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		res.Code = exit.ExitCode()
		err = nil
	}
	// A process this context killed exits 1 on Windows, which looks exactly like
	// a command that failed on its own. Left alone it reaches UserMessage's
	// "no output" branch and the user is told their antivirus blocked TunP2P when
	// the real cause is our own deadline — the cold first PowerShell call is slow
	// enough to hit it. The context is the only witness that we ended the child,
	// so it wins unless the child left output worth quoting.
	if ctx.Err() != nil && (res.Code == 0 || (res.Stdout == "" && res.Stderr == "")) {
		err = ctx.Err()
	}
	if err != nil {
		return res, &Error{Bin: filepath.Base(bin), Result: res, Err: err}
	}
	if !res.OK() {
		return res, &Error{Bin: filepath.Base(bin), Result: res}
	}
	return res, nil
}

func envSlice(env Env) []string {
	out := make([]string, 0, len(env))
	for k, v := range env {
		// A variable name is ours, never user input; still, an empty or
		// space-containing name would be silently dropped by cmd.exe.
		if k == "" || strings.ContainsAny(k, " =") {
			continue
		}
		out = append(out, k+"="+v)
	}
	return out
}

func systemRoot() string {
	if v := os.Getenv("SystemRoot"); v != "" {
		return v
	}
	return `C:\Windows`
}

func systemTool(name string) string {
	return filepath.Join(systemRoot(), "System32", name)
}

func powerShellPath() (string, error) {
	if v := os.Getenv("SYSTEMROOT"); v != "" {
		if p := filepath.Join(v, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"); fileExists(p) {
			return p, nil
		}
	}
	if p := filepath.Join(systemRoot(), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"); fileExists(p) {
		return p, nil
	}
	// Fall back to PATH so a non-standard Windows install still works; the
	// absolute path is preferred because it cannot be shadowed by a
	// powershell.exe placed earlier in PATH by another program.
	if p, err := exec.LookPath("WindowsPowerShell\\v1.0\\powershell.exe"); err == nil {
		return p, nil
	}
	if p, err := exec.LookPath("powershell.exe"); err == nil {
		return p, nil
	}
	return "", errors.New("winexec: powershell.exe not found")
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}
