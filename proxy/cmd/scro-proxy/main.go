// Command scro-proxy runs the proxy process.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/server"
)

// version and build are set at build time with -ldflags "-X main.version=… -X main.build=…".
var (
	version = "dev"
	build   = "dev"
)

const usage = `usage: scro-proxy <command>

commands:
  serve          run the proxy, admin and fetch listeners
  upgrade-notice serve only a temporary update refusal on the agent listener
  health         probe GET /v1/status on the local vault listener
  lock           lock the vault of the running serve (sends it SIGUSR1)
  audit verify   re-check the audit log chain and every assertion
  check-fence    verify external witness fence against local vault stores
  recover-setup  recover an interrupted setup by appending vault.setup.aborted
  fence-reset    Step A operator zero-device reset ceremony into reset_pending
  version        print the version

lock and audit verify read only SCRO_PROXY_DATA_DIR (default /data).
health reads SCRO_PROXY_VAULT_ADDR (default :8081) and SCRO_PROXY_VAULT_TLS_CERT.
`

func main() {
	args := os.Args[1:]
	switch {
	case len(args) == 1 && args[0] == "version":
		fmt.Println(version)
	case len(args) == 1 && args[0] == "serve":
		os.Exit(serve())
	case len(args) > 0 && args[0] == "upgrade-notice":
		if err := upgradeNotice(args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy upgrade-notice:", err)
			os.Exit(1)
		}
	case len(args) == 1 && args[0] == "health":
		addr := os.Getenv("SCRO_PROXY_VAULT_ADDR")
		if addr == "" {
			addr = ":8081"
		}
		if err := server.CheckHealth(addr, os.Getenv("SCRO_PROXY_VAULT_TLS_CERT") != ""); err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy health:", err)
			os.Exit(1)
		}
	case len(args) == 1 && args[0] == "lock":
		dir, err := dataDir()
		if err == nil {
			err = server.SignalLock(dir)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy lock:", err)
			os.Exit(1)
		}
		fmt.Println("lock sent to serve")
	case len(args) == 2 && args[0] == "audit" && args[1] == "verify":
		dir, err := dataDir()
		n := 0
		if err == nil {
			n, err = server.VerifyAudit(dir)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy audit verify:", err)
			os.Exit(1)
		}
		fmt.Printf("audit log verified: %d records\n", n)
	case len(args) >= 1 && args[0] == "check-fence":
		os.Exit(runCheckFence(args[1:]))
	case len(args) >= 1 && args[0] == "recover-setup":
		os.Exit(runRecoverSetup(args[1:]))
	case len(args) >= 1 && args[0] == "fence-reset":
		os.Exit(runFenceReset(args[1:]))
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

func serve() int {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	// Only the test build (tag proxytest) takes anything out of the
	// environment or returns hooks (D96).
	env, opts, err := server.TestUpstreams(os.Environ(), logger)
	if err != nil {
		logger.Error("invalid test upstreams", "err", err)
		return 1
	}
	// Only the scrodemo build reads a SCRO_PROXY_DEMO_ variable; every other
	// build refuses each one.
	env, opts.ReviewDemo, err = server.ReviewDemoSwitches(env)
	if err != nil {
		logger.Error("invalid configuration", "err", err)
		return 1
	}
	cfg, err := config.Parse(env)
	if err != nil {
		// Config errors name the variable, never its value (D32).
		logger.Error("invalid configuration", "err", err)
		return 1
	}
	logger.Info("starting scro-proxy", "version", version, "build", build, "config", cfg.String())
	opts.Version = version
	opts.Build = build
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := server.Run(ctx, cfg, opts); err != nil {
		logger.Error("serve stopped", "err", err)
		return 1
	}
	return 0
}

// dataDir reads SCRO_PROXY_DATA_DIR as config.Parse does, without the rest of the
// serve configuration (D87).
func dataDir() (string, error) {
	d, ok := os.LookupEnv("SCRO_PROXY_DATA_DIR")
	if !ok {
		return "/data", nil
	}
	if !filepath.IsAbs(d) {
		return "", errors.New("SCRO_PROXY_DATA_DIR: must be an absolute path")
	}
	return filepath.Clean(d), nil
}
