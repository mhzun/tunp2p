package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// tokenFileName 是 login 落盘的 token 文件名，放在用户主目录下。
const tokenFileName = ".tunp2p-admin-token"

// notLoggedInMsg 是未登录时的统一提示，同时把退出码定为 2。
const notLoggedInMsg = "请先运行 tunp2p-admin login <username> <password>"

// tokenFilePath 返回 ~/.tunp2p-admin-token 的绝对路径。
func tokenFilePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", fmt.Errorf("找不到用户主目录，无法读写 %s: %w", tokenFileName, err)
	}
	return filepath.Join(home, tokenFileName), nil
}

// saveToken 把 token 写进主目录下的文件，权限固定 0600。
// 文件已存在时 WriteFile 不会改权限，所以额外 Chmod 一次。
func saveToken(token string) (string, error) {
	p, err := tokenFilePath()
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(p, []byte(token), 0o600); err != nil {
		return "", fmt.Errorf("写入 %s 失败: %w", p, err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		return "", fmt.Errorf("设置 %s 权限失败: %w", p, err)
	}
	return p, nil
}

// loadToken 读出 Bearer token；文件缺失或为空时按“未登录”处理，由调用方决定退出码。
func loadToken() (string, error) {
	p, err := tokenFilePath()
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return "", &usageError{notLoggedInMsg}
		}
		return "", fmt.Errorf("读取 %s 失败: %w", p, err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return "", &usageError{notLoggedInMsg}
	}
	return token, nil
}
