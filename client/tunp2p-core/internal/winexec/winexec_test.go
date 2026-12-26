package winexec

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestErrorUserMessage covers the mapping users actually see when an
// antivirus/EDR product or a missing elevation blocks a helper command. The
// Error() text stays technical for the log; UserMessage() is what the API
// layer puts on the wire.
func TestErrorUserMessage(t *testing.T) {
	cases := []struct {
		name string
		err  *Error
		want string
	}{
		{
			name: "spawn failure reads as an antivirus block",
			err:  &Error{Bin: "powershell.exe", Err: errors.New("The system cannot find the file specified")},
			want: "命令无法启动，可能被安全软件拦截，请将 TunP2P 加入白名单",
		},
		{
			name: "timeout says timeout",
			err:  &Error{Bin: "powershell.exe", Err: context.DeadlineExceeded},
			want: "命令执行超时，请稍后重试",
		},
		{
			name: "cancel says cancel",
			err:  &Error{Bin: "powershell.exe", Err: context.Canceled},
			want: "命令已取消",
		},
		{
			name: "access denied reads as an elevation problem",
			err:  &Error{Bin: "powershell.exe", Result: Result{Code: 1, Stderr: "New-SmbShare : Access is denied."}},
			want: "权限不足，请以管理员身份运行 TunP2P",
		},
		{
			name: "operation cancelled by user reads as interception",
			err:  &Error{Bin: "netsh.exe", Result: Result{Code: 1, Stderr: "The operation was canceled by the user. (0x800704C7)"}},
			want: "操作被取消，可能被安全软件拦截，请将 TunP2P 加入白名单",
		},
		{
			name: "missing powershell reads as a disabled system component",
			err:  &Error{Bin: "powershell.exe", Result: Result{Code: 1, Stderr: "'powershell' is not recognized as an internal or external command"}},
			want: "系统命令不可用，请确认 Windows PowerShell 未被禁用",
		},
		{
			name: "exit 1 with no output reads as a silent block",
			err:  &Error{Bin: "powershell.exe", Result: Result{Code: 1}},
			want: "命令执行被阻止（无输出），请检查安全软件是否拦截了 TunP2P",
		},
		{
			name: "anything else keeps the first line of stderr",
			err:  &Error{Bin: "powershell.exe", Result: Result{Code: 1, Stderr: "盘符 Z 已被占用\nmore noise"}},
			want: "盘符 Z 已被占用",
		},
		{
			name: "stdout-only failure still yields its first line",
			err:  &Error{Bin: "netsh.exe", Result: Result{Code: 1, Stdout: "The requested operation requires elevation"}},
			want: "The requested operation requires elevation",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.err.UserMessage(); got != tc.want {
				t.Errorf("UserMessage() = %q, want %q", got, tc.want)
			}
			// The wire message must never be empty, whatever happened.
			if strings.TrimSpace(tc.err.UserMessage()) == "" {
				t.Error("UserMessage() is empty")
			}
		})
	}
}

// TestErrorUnwrapKeepsSpawnError makes sure errors.Is still sees the original
// spawn failure through the wrapper.
func TestErrorUnwrapKeepsSpawnError(t *testing.T) {
	e := &Error{Bin: "powershell.exe", Err: context.DeadlineExceeded}
	if !errors.Is(e, context.DeadlineExceeded) {
		t.Error("errors.Is could not find the wrapped deadline error")
	}
}

// TestRunKilledByDeadlineSaysTimeout is the regression behind a wrong diagnosis
// in the field: the first PowerShell of a session is slow enough to hit a
// request deadline, and killing it on Windows leaves exit code 1 with no output
// at all. That shape used to reach UserMessage's "silent block" branch, so a
// user whose files page was merely slow was told their antivirus had
// interfered with TunP2P.
func TestRunKilledByDeadlineSaysTimeout(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("powershell.exe is Windows-only")
	}
	bin, err := powerShellPath()
	if err != nil {
		t.Fatalf("powerShellPath: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	// Start-Sleep prints nothing, so whatever comes back is the kill itself.
	_, err = run(ctx, bin, []string{
		"-NoProfile", "-NonInteractive", "-NoLogo",
		"-Command", "Start-Sleep -Seconds 30",
	}, nil)
	if err == nil {
		t.Fatal("a command we killed reported success")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want the deadline to survive the kill", err)
	}
	var we *Error
	if !errors.As(err, &we) {
		t.Fatalf("err = %v, want a *winexec.Error", err)
	}
	if got, want := we.UserMessage(), "命令执行超时，请稍后重试"; got != want {
		t.Errorf("UserMessage() = %q, want %q", got, want)
	}
}
