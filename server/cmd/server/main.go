// Command tunp2p-server is the signalling service the TunP2P client speaks to, plus the
// operator's web console.
//
// Two listeners, both loopback by default because nginx/Cloudflare is what faces the
// internet:
//
//	-listen        protocol v1 signalling: /tunp2p/v1/signal, /healthz, /stats
//	-admin-listen  the console: /, /api/v1/console/*
//
// Accounts come from MySQL when -db-dsn is given, otherwise from one JSON file under
// -data. One interface either way, so the signalling server and the console cannot
// disagree about what an account is — and the deploy guide can be exercised end to end
// on a machine with no database.
//
// Deliberately not mounted any more: the previous build spoke an incompatible protocol
// on /ws and served /api/v1/admin/* on its own, including a login with no captcha. The
// client cannot speak /ws, and a captcha-free door next to the console would undo the
// lockout the console implements. Those packages stay in the tree for reference until
// the switch is proven on the real server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"tunp2p/server/internal/accounts"
	"tunp2p/server/internal/console"
	"tunp2p/server/internal/db"
	"tunp2p/server/internal/signalsrv"
)

// version shows up in /healthz, in the console and in the client's welcome frame, so a
// client-versus-server mismatch is readable without SSHing in.
const version = "0.1.0"

type config struct {
	listen      string
	adminListen string
	dbDSN       string
	dataDir     string
	ownerUser   string
	ownerPass   string
	heartbeat   int
	checkOnly   bool
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("启动失败", "error", err)
		os.Exit(1)
	}
}

func run(argv []string) error {
	var cfg config
	fs := flag.NewFlagSet("tunp2p-server", flag.ContinueOnError)
	fs.StringVar(&cfg.listen, "listen", "127.0.0.1:8443", "信令监听地址（协议 v1；TLS 交给反代）")
	fs.StringVar(&cfg.adminListen, "admin-listen", "127.0.0.1:9001", "管理后台监听地址")
	fs.StringVar(&cfg.dbDSN, "db-dsn", "", `MySQL DSN；留空则用 -data 下的 accounts.json`)
	fs.StringVar(&cfg.dataDir, "data", defaultDataDir(), "数据目录（文件存储时账号库落在这里）")
	fs.StringVar(&cfg.ownerUser, "owner-user", "", "首次启动时创建的 owner 用户名")
	fs.StringVar(&cfg.ownerPass, "owner-password", "", "该 owner 的初始口令（进后台后请立刻改掉）")
	fs.IntVar(&cfg.heartbeat, "heartbeat", 20, "信令心跳秒数：写进 welcome，两侧的超时都由它推出来")
	fs.BoolVar(&cfg.checkOnly, "check", false, "只自检配置与账号存储后退出（部署自查用）")
	if err := fs.Parse(argv); err != nil {
		return err
	}

	store, sqlDB, err := openAccounts(cfg)
	if err != nil {
		return err
	}
	if sqlDB != nil {
		defer sqlDB.Close()
	}
	if err := ensureOwner(store, cfg.ownerUser, cfg.ownerPass); err != nil {
		return err
	}

	sig, err := signalsrv.New(signalsrv.Config{
		Version:   version,
		Heartbeat: time.Duration(cfg.heartbeat) * time.Second,
	}, store)
	if err != nil {
		return fmt.Errorf("信令服务初始化失败: %w", err)
	}

	if cfg.checkOnly {
		st := sig.Stats()
		fmt.Printf("ok: accounts=%d proto=v%d version=%s signal=%s admin=%s backend=%s\n",
			countAccounts(store), st.ProtoVersion, st.Version, cfg.listen, cfg.adminListen, backendName(cfg))
		return nil
	}

	signalSrv := &http.Server{
		Addr:              cfg.listen,
		Handler:           sig.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	adminSrv := &http.Server{
		Addr: cfg.adminListen,
		Handler: console.New(console.Deps{
			Accounts: store,
			Signal:   sig,
			Version:  version,
			DB:       sqlDB,
		}).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      30 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 2)
	go serve(errCh, "信令", signalSrv)
	go serve(errCh, "后台", adminSrv)
	slog.Info("tunp2p-server 已就绪", "version", version, "signal", cfg.listen,
		"admin", cfg.adminListen, "accounts", backendName(cfg))

	select {
	case <-ctx.Done():
		slog.Info("收到退出信号，开始收尾")
	case err := <-errCh:
		slog.Error("监听失败，开始收尾", "error", err)
	}

	// 先停接单，再让信令收尾：反代在两次健康检查之间看到 502，比看到一堆半死不活的
	// 长连接好解释，也不会让某个客户端以为自己还在房间里。
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	_ = signalSrv.Shutdown(shutdownCtx)
	if err := sig.Close(); err != nil {
		slog.Warn("信令收尾报错", "error", err)
	}
	_ = adminSrv.Shutdown(shutdownCtx)
	slog.Info("已全部关闭")
	return nil
}

// openAccounts chooses the backend from configuration instead of a build tag, so a
// private machine can run on one JSON file while the operator's server keeps MySQL.
func openAccounts(cfg config) (accounts.Store, *db.DB, error) {
	if cfg.dbDSN == "" {
		st, err := accounts.OpenFileStore(cfg.dataDir)
		if err != nil {
			return nil, nil, err
		}
		slog.Info("账号存储：文件模式", "dir", cfg.dataDir)
		return st, nil, nil
	}
	d, err := db.Open(cfg.dbDSN)
	if err != nil {
		return nil, nil, err
	}
	st, err := accounts.NewMySQLStore(d)
	if err != nil {
		_ = d.Close()
		return nil, nil, err
	}
	slog.Info("账号存储：MySQL（建表与补列已自检）")
	return st, d, nil
}

// ensureOwner creates the operator's account when it is missing, and repairs the role
// when the name exists but is not an owner.
//
// A short initial password is accepted on purpose: the documented first login is
// mhzun/mhzun, and refusing it would make step one of the deploy guide fail in a way
// that reads as "the server is broken". The console nags until it is changed.
func ensureOwner(store accounts.Store, username, password string) error {
	if username == "" {
		return nil
	}
	name, err := accounts.NormalizeUsername(username)
	if err != nil {
		return err
	}
	if password == "" {
		return errors.New("给了 -owner-user 但没给 -owner-password")
	}
	if existing, ok := store.AccountOf(name); ok {
		if existing.Role != accounts.RoleOwner {
			if err := store.SetRole(name, accounts.RoleOwner); err != nil {
				return fmt.Errorf("把 %s 提升为 owner 失败: %w", name, err)
			}
			slog.Info("已有账号被提升为 owner", "username", name)
		}
		return nil
	}
	created, err := store.Create(name, password, name)
	if err != nil {
		return fmt.Errorf("创建 owner %s 失败: %w", name, err)
	}
	if err := store.SetRole(created.Username, accounts.RoleOwner); err != nil {
		return err
	}
	slog.Info("已创建 owner 账号", "username", created.Username, "member_id", created.MemberID)
	if len([]byte(password)) < 8 {
		slog.Warn("owner 口令短于 8 位：进后台后请立刻在「设置」里改掉")
	}
	return nil
}

func serve(errCh chan error, label string, srv *http.Server) {
	slog.Info(label+" 正在监听", "addr", srv.Addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		errCh <- fmt.Errorf("%s 服务: %w", label, err)
	}
}

func countAccounts(store accounts.Store) int {
	list, err := store.List()
	if err != nil {
		return -1
	}
	return len(list)
}

func backendName(cfg config) string {
	if cfg.dbDSN == "" {
		return "file"
	}
	return "mysql"
}

func defaultDataDir() string {
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return dir + string(os.PathSeparator) + "tunp2p-server"
	}
	return "." + string(os.PathSeparator) + "tunp2p-server-data"
}
