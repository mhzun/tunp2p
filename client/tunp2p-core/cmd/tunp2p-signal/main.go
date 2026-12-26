// Command tunp2p-signal is the reference signalling server described in
// docs/signaling-protocol.md §9.
//
// It exists so the Go core can be exercised end to end before the production
// service is written: the client in internal/signaling talks to this process with
// no test doubles anywhere in between. It is not a hardened public service, and
// the -insecure flag is the deliberate speed bump that keeps that fact from being
// discovered by accident.
package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"tunp2p/core/internal/logging"
	"tunp2p/core/internal/signaling"
	"tunp2p/core/internal/signalsrv"
)

// version is reported in welcome and by -version. The protocol document's example
// uses 0.1.0, so anything else here means a release build changed it on purpose.
const version = "0.1.0"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "tunp2p-signal:", err)
		os.Exit(1)
	}
}

func run(argv []string) error {
	fs := flag.NewFlagSet("tunp2p-signal", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		listenAddr = fs.String("listen", "127.0.0.1:8443", "监听地址（本机自测请用 127.0.0.1）")
		dataDir    = fs.String("data", defaultDataDir(), "账号与签名密钥所在目录")
		certFile   = fs.String("cert", "", "TLS 证书文件，与 -key 一起给出时走 wss://")
		keyFile    = fs.String("key", "", "TLS 私钥文件")
		insecure   = fs.Bool("insecure", false, "允许以明文 ws:// 启动（仅供本机自测）")
		heartbeat  = fs.Int("heartbeat", int(signaling.DefaultHeartbeat/time.Second), "心跳间隔秒数")
		showVer    = fs.Bool("version", false, "打印版本号后退出")
	)
	if err := fs.Parse(argv); err != nil {
		return err
	}
	if *showVer {
		fmt.Printf("tunp2p-signal %s (protocol v%d)\n", version, signaling.ProtoVersion)
		return nil
	}

	tlsRequested := *certFile != "" || *keyFile != ""
	if tlsRequested && (*certFile == "" || *keyFile == "") {
		return errors.New("-cert 与 -key 必须同时给出 / both -cert and -key are required for wss://")
	}
	if !tlsRequested && !*insecure {
		// The refusal is the whole point of the flag: a relay that carries other
		// people's tunnel metadata must not come up in clear text on a public
		// interface because somebody copied a command line out of a README.
		return errors.New(
			"拒绝启动：未配置 TLS。请使用 -cert/-key 提供证书，或明确加上 -insecure 以本机自测方式运行\n" +
				"refusing to start without TLS: pass -cert and -key, or -insecure for loopback self-test only")
	}
	if *heartbeat <= 0 {
		return errors.New("-heartbeat 必须大于 0 秒 / -heartbeat must be a positive number of seconds")
	}

	logging.SetLevel(logging.ParseLevel(envOr("TUNP2P_LOG_LEVEL", "info")))
	log := logging.With("comp", "signalsrv")

	srv, err := signalsrv.New(signalsrv.Config{
		DataDir:   *dataDir,
		Version:   version,
		Heartbeat: time.Duration(*heartbeat) * time.Second,
	})
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", *listenAddr, err)
	}
	httpSrv := srv.HTTPServer()

	serveErr := make(chan error, 1)
	go func() {
		var err error
		if tlsRequested {
			err = httpSrv.ServeTLS(ln, *certFile, *keyFile)
		} else {
			err = httpSrv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
			return
		}
		serveErr <- nil
	}()

	scheme := "ws"
	if tlsRequested {
		scheme = "wss"
	}
	log.Info("signalling server listening",
		"endpoint", scheme+"://"+ln.Addr().String()+signaling.EndpointPath,
		"data_dir", *dataDir,
		"insecure", !tlsRequested)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)

	select {
	case sig := <-stop:
		log.Info("shutdown signal received", "signal", sig.String())
	case err := <-serveErr:
		if err != nil {
			log.Error("serve failed", "err", err)
			_ = srv.Close()
			_ = httpSrv.Close()
			return err
		}
	}

	// The order matters: the server tells every room it is going away over still
	// live sockets, and only then does the listener get pulled.
	_ = srv.Close()
	_ = httpSrv.Close()
	log.Info("signalling server stopped")
	return nil
}

// defaultDataDir keeps the account file out of the working directory, which on
// Windows is wherever the GUI happened to launch the core from.
func defaultDataDir() string {
	if runtime.GOOS == "windows" {
		if base := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); base != "" {
			return filepath.Join(base, "TunP2P", "signal")
		}
	}
	return filepath.Join(".", "tunp2p-signal-data")
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
