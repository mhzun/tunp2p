// Command tunp2p-admin 是 tunp2p-server 管理 API 的命令行客户端。
// 它只负责拼 HTTP 请求、带上本地保存的 Bearer token，并把 JSON 响应格式化成纯文本。
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

const version = "1.0.0"

// 默认指向本机监听的 admin API。
const (
	defaultAddr    = "http://127.0.0.1:9001"
	defaultTimeout = 10 * time.Second
)

// errUsage 表示参数问题，退出码用 2 与运行期错误区分开。
var errUsage = errors.New("用法错误")

// usageError 携带给人看的说明，同时让 errors.Is(err, errUsage) 成立。
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

func (e *usageError) Is(target error) bool { return target == errUsage }

// options 是每个子命令共享的 flag。
type options struct {
	addr    string
	timeout time.Duration
	token   string
}

// commands 列出全部子命令，login 之外的都要求本地已有 token。
var commands = []string{"login", "user create", "user list", "token issue", "token revoke", "status"}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if err != errUsage { // errUsage 本身只表示“用法已打印”，不再重复输出
			fmt.Fprintln(os.Stderr, "错误:", err)
		}
		if errors.Is(err, errUsage) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stderr)
		return errUsage
	}

	switch args[0] {
	case "-h", "--help", "help":
		printUsage(stdout)
		return nil
	case "-v", "--version", "version":
		fmt.Fprintf(stdout, "tunp2p-admin %s\n", version)
		return nil
	}

	group, action, rest := splitCommand(args)
	cmd := group
	if action != "" {
		cmd = group + " " + action
	}

	opts := &options{}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.addr, "addr", envOr("TUNP2P_ADMIN_ADDR", defaultAddr), "admin API 地址")
	fs.DurationVar(&opts.timeout, "timeout", defaultTimeout, "单次请求超时，例如 30s")
	fs.Usage = func() { fmt.Fprint(stderr, commandHelp(cmd)) }
	if err := fs.Parse(rest); err != nil {
		return errUsage
	}
	argv := fs.Args()

	if !isKnownCommand(cmd) {
		fmt.Fprintf(stderr, "未知命令: %s\n\n", cmd)
		printUsage(stderr)
		return errUsage
	}

	// login 用账号口令换 token，其余命令都从本地 token 文件取 Bearer。
	if cmd != "login" {
		tok, err := loadToken()
		if err != nil {
			return err
		}
		opts.token = tok
	}

	cli := newClient(opts)

	switch cmd {
	case "login":
		username, err := requireArg(argv, 0, "username", cmd)
		if err != nil {
			return err
		}
		password, err := requireArg(argv, 1, "password", cmd)
		if err != nil {
			return err
		}
		return login(cli, username, password, stdout)
	case "user create":
		username, err := requireArg(argv, 0, "username", cmd)
		if err != nil {
			return err
		}
		password, err := requireArg(argv, 1, "password", cmd)
		if err != nil {
			return err
		}
		return userCreate(cli, username, password, stdout)
	case "user list":
		if len(argv) > 0 {
			return tooManyArgs(cmd, argv)
		}
		return userList(cli, stdout)
	case "token issue":
		username, err := requireArg(argv, 0, "username", cmd)
		if err != nil {
			return err
		}
		return tokenIssue(cli, username, stdout)
	case "token revoke":
		jti, err := requireArg(argv, 0, "jti", cmd)
		if err != nil {
			return err
		}
		return tokenRevoke(cli, jti, stdout)
	case "status":
		if len(argv) > 0 {
			return tooManyArgs(cmd, argv)
		}
		return status(cli, stdout)
	}
	return errUsage
}

// isKnownCommand 判断命令是否存在，避免把拼错的命令误报成“未登录”。
func isKnownCommand(cmd string) bool {
	for _, c := range commands {
		if c == cmd {
			return true
		}
	}
	return false
}

// splitCommand 把 user/token 两级命令拆开，其余（status）只有一级。
func splitCommand(args []string) (group, action string, rest []string) {
	group = args[0]
	switch group {
	case "user", "token":
		if len(args) > 1 {
			action = args[1]
			rest = args[2:]
			return
		}
	default:
		rest = args[1:]
	}
	return
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// requireArg 按下标取必填参数，缺了或空串都算用法错误。
func requireArg(argv []string, idx int, name, cmd string) (string, error) {
	if len(argv) <= idx || argv[idx] == "" {
		return "", &usageError{fmt.Sprintf("命令 %q 缺少参数 <%s>，用 `tunp2p-admin help` 看用法", cmd, name)}
	}
	return argv[idx], nil
}

func tooManyArgs(cmd string, argv []string) error {
	return &usageError{fmt.Sprintf("命令 %q 不接受参数，多余: %v", cmd, argv)}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, usageText())
}

func usageText() string {
	return `tunp2p-admin —— tunp2p-server 管理 API 命令行客户端

用法:
  tunp2p-admin <命令> [参数] [-addr 地址] [-timeout 时长]

命令:
  login <username> <password>  登录管理端，把返回的 JWT 存到本地 token 文件
  user create <username> <password>  创建用户，并打印该用户的初始 token
  user list                列出所有用户
  token issue <username>   为指定用户签发新 token
  token revoke <jti>       吊销指定 token
  status                   显示服务器状态（在线连接数、房间数等）
  help                     显示本帮助
  version                  显示版本

认证:
  除 login 外，其余命令都从 ` + "~/.tunp2p-admin-token" + `（权限 0600）读取 token，
  作为 Authorization: Bearer 发送。文件不存在或为空时会提示先登录并退出（退出码 2）。

环境变量:
  TUNP2P_ADMIN_ADDR        默认 API 地址（` + defaultAddr + `）

示例:
  tunp2p-admin login admin '管理员口令'
  tunp2p-admin status
  tunp2p-admin user create alice '初始口令'
  tunp2p-admin token issue alice
  tunp2p-admin token revoke 3f2a...c91b
  tunp2p-admin status -addr http://127.0.0.1:9001

`
}

func commandHelp(cmd string) string {
	switch cmd {
	case "login":
		return "用法: tunp2p-admin login <username> <password> [-addr 地址] [-timeout 时长]\n"
	case "user create":
		return "用法: tunp2p-admin user create <username> <password> [-addr 地址] [-timeout 时长]\n"
	case "user list":
		return "用法: tunp2p-admin user list [-addr 地址] [-timeout 时长]\n"
	case "token issue":
		return "用法: tunp2p-admin token issue <username> [-addr 地址] [-timeout 时长]\n"
	case "token revoke":
		return "用法: tunp2p-admin token revoke <jti> [-addr 地址] [-timeout 时长]\n"
	case "status":
		return "用法: tunp2p-admin status [-addr 地址] [-timeout 时长]\n"
	default:
		return usageText()
	}
}
