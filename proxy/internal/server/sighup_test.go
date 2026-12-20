package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSIGHUPReloadsGatesFile(t *testing.T) {
	dir := t.TempDir()
	gatesPath := filepath.Join(dir, "proxy-gate.env")
	if err := os.WriteFile(gatesPath, []byte("SCRO_PROXY_GATE_GITHUB_FETCH_PATHS=/repos/*/*\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(t)
	cfg.GatesFile = gatesPath
	logs := &syncBuffer{}
	ready := make(chan Addrs, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, Options{Log: logs, Ready: func(a Addrs) { ready <- a }}) }()

	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("Run returned before ready: %v", err)
	}

	waitLog := func(substr string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(logs.String(), substr) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("did not see %q in logs:\n%s", substr, logs.String())
	}

	if err := os.WriteFile(gatesPath, []byte("SCRO_PROXY_GATE_GITHUB_FETCH_PATHS=/repos/*/*,/repos/*/*/pulls/*\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitLog("fetch lists reloaded")

	if err := os.WriteFile(gatesPath, []byte("SCRO_PROXY_SEAM_SECRET=not-allowed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitLog("fetch lists reload failed; keeping previous lists")

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run after cancel: %v", err)
	}
}
