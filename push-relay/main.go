// Command push-relay is scro's push relay: it checks the app's proof of the
// subscription, seals the APNs device token into a relay token, and sends
// each sealed notice to APNs with the publisher's key. It keeps no table.
// The wire formats are docs/design/push-relay.md.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
)

func main() {
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "push-relay: refusing to start:\n%v\n", err)
		os.Exit(2)
	}
	r, err := newRelay(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "push-relay: refusing to start: %v\n", err)
		os.Exit(2)
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(cfg.port))
	if err != nil {
		log.Error("listen failed", "error", err.Error())
		os.Exit(1)
	}
	log.Info("listening", "port", cfg.port)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := r.serve(ctx, ln, log); err != nil {
		log.Error("serve failed", "error", err.Error())
		os.Exit(1)
	}
}
