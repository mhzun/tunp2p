// Command tunp2p-core is the process the Python shell supervises: it owns the
// tunnel, the SMB shares and the local control API described in
// docs/core-api.md §1.
//
// The contract with the shell is small and strict. It hands over four flags,
// polls GET /healthz for up to twenty seconds, and six seconds after sending a
// terminate signal it calls TerminateProcess. Everything this command does on
// the way out therefore has to finish inside that window, because an orphaned
// core keeps the wintun adapter and its IP address hostage.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"tunp2p/core/internal/app"
	"tunp2p/core/internal/httpapi"
	"tunp2p/core/internal/logging"
)

// version is the build string the shell shows on the about page and /healthz
// reports. app.New defaults to the same value, so a release build that changes
// one has to change the other.
const version = "0.1.0"

// cleanupBudget is what the shutdown sequence gets before the shell's
// TerminateProcess would land anyway: the shell waits six seconds, and the
// remainder is for the OS to flush the log pipe.
const cleanupBudget = 5 * time.Second

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "tunp2p-core:", err)
		os.Exit(1)
	}
}

func run(argv []string) error {
	fs := flag.NewFlagSet("tunp2p-core", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		listen      = fs.String("listen", "127.0.0.1:17899", "本地 API 监听地址，必须是回环")
		token       = fs.String("core-token", "", "本次会话的 API 令牌，由外壳生成")
		dataDir     = fs.String("data-dir", "", "核心私有目录，缺省为 %APPDATA%\\TunP2P\\core")
		parentPID   = fs.Int("parent-pid", 0, "外壳进程 PID，它消失时核心自行退出")
		showVersion = fs.Bool("version", false, "打印版本号后退出")
	)
	if err := fs.Parse(argv); err != nil {
		return err
	}
	if *showVersion {
		fmt.Printf("tunp2p-core %s\n", version)
		return nil
	}

	// The level lands before the first log line, and app.New overrides it from
	// config.json afterwards; this only covers the messages that precede that.
	logging.SetLevel(logging.ParseLevel(envOr("TUNP2P_LOG_LEVEL", "info")))
	log := logging.With("comp", "core")

	root, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The child context is what the parent watcher cancels: a signal from the
	// shell and the shell disappearing both end the run the same way, but only
	// one of them arrives as a signal.
	ctx, cancel := context.WithCancel(root)
	defer cancel()

	engine, err := app.New(app.Config{Version: version, DataDir: *dataDir})
	if err != nil {
		return err
	}
	srv, err := httpapi.New(httpapi.Config{
		Listen:   *listen,
		Token:    *token,
		Director: engine,
		DataDir:  *dataDir,
		Log:      logging.With("comp", "httpapi"),
	})
	if err != nil {
		return err
	}

	if *parentPID > 0 {
		go watchParent(ctx, *parentPID, cancel)
	}

	engine.Start(ctx)
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx) }()

	// The failure that matters here is a bind error: the port is already taken,
	// so the shell's readiness poll will time out and restart us three times.
	// Returning non-zero is what tells it the difference between a slow start
	// and a refused one.
	var serveDone error
	select {
	case serveDone = <-serveErr:
	case <-ctx.Done():
	}

	shutdown(engine, log)
	if serveDone != nil && !errors.Is(serveDone, http.ErrServerClosed) {
		return serveDone
	}
	return nil
}

// shutdown runs the cleanup the shell is waiting for, and says so out loud
// whichever way it ends.
func shutdown(engine *app.Engine, log *logging.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), cleanupBudget)
	defer cancel()
	if err := engine.Shutdown(ctx); err != nil {
		log.Warn("engine shutdown reported an error", "err", err)
		return
	}
	log.Info("core stopped")
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
