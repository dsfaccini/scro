package server

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/config"
)

func TestRunRefusesInvalidTrustedRouters(t *testing.T) {
	cases := []struct {
		name    string
		routers []netip.Prefix
	}{
		{"empty", nil},
		{"wildcard ipv4", []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
		{"wildcard ipv6", []netip.Prefix{netip.MustParsePrefix("::/0")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			parsed, err := config.Parse([]string{
				"SCRO_PROXY_DATA_DIR=" + cfg.DataDir,
				"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
				"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on",
				"SCRO_PROXY_TRUSTED_ROUTERS=10.0.0.10",
			})
			if err != nil {
				t.Fatal(err)
			}
			parsed.ProxyAddr, parsed.AdminAddr, parsed.FetchAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
			parsed.TrustedRouters = tc.routers
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			err = Run(ctx, parsed, Options{Ready: func(Addrs) {
				cancel()
				t.Error("server started with invalid trusted routers")
			}})
			if err == nil || !strings.Contains(err.Error(), "SCRO_PROXY_TRUSTED_ROUTERS") {
				t.Fatalf("got err=%v, want error naming SCRO_PROXY_TRUSTED_ROUTERS", err)
			}
		})
	}
}

func TestRunEnforcesProxyProtocolV2OnProxyListener(t *testing.T) {
	cfg := testConfig(t)
	parsed, err := config.Parse([]string{
		"SCRO_PROXY_DATA_DIR=" + cfg.DataDir,
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
		"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2=on",
		"SCRO_PROXY_TRUSTED_ROUTERS=127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed.ProxyAddr, parsed.AdminAddr, parsed.FetchAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
	logs := &syncBuffer{}
	ready := make(chan Addrs, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, parsed, Options{Log: logs, Ready: func(a Addrs) { ready <- a }})
	}()
	var addrs Addrs
	select {
	case addrs = <-ready:
	case err := <-done:
		t.Fatalf("server exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server ready")
	}

	// Direct connection without PROXY v2 must be closed cleanly.
	conn, err := net.DialTimeout("tcp", addrs.Proxy.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("CONNECT public.test:443 HTTP/1.1\r\n\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	n, readErr := conn.Read(buf)
	_ = conn.Close()
	if n != 0 || readErr == nil {
		t.Fatalf("expected direct connection rejection, got n=%d err=%v", n, readErr)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server shutdown")
	}
	if !strings.Contains(logs.String(), `"require_proxy_protocol_v2":true`) {
		t.Fatalf("startup log missing require_proxy_protocol_v2: %s", logs.String())
	}
}
