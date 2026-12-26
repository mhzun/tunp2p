//go:build windows

package winexec

import (
	"context"
	"os/exec"
	"strings"
	"testing"
)

// 核心是被 CREATE_NO_WINDOW 起来的，自己没有一个控制台可以传给子进程。
// 少了 HideWindow，每条 PowerShell/netsh 都会新开一个可见控制台——用户看到的就是
// 桌面上时不时闪一下的蓝色窗口。
func TestHideWindowFlag(t *testing.T) {
	cmd := exec.Command("cmd.exe", "/c", "exit 0")
	hideWindow(cmd)
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.HideWindow {
		t.Fatal("HideWindow 未置位，助手命令会闪出控制台窗口")
	}
	// 重复调用不能把已有的属性覆盖掉
	cmd.SysProcAttr.CreationFlags = 1
	hideWindow(cmd)
	if cmd.SysProcAttr.CreationFlags != 1 {
		t.Fatal("hideWindow 覆盖了调用方已有的 SysProcAttr")
	}
}

func TestRunStillWorksWithHiddenConsole(t *testing.T) {
	res, err := run(context.Background(), "cmd.exe", []string{"/c", "echo hi"}, nil)
	if err != nil {
		t.Fatalf("命令应当成功: %v %+v", err, res)
	}
	if strings.TrimSpace(res.Stdout) != "hi" {
		t.Fatalf("输出不对: %q", res.Stdout)
	}
}
