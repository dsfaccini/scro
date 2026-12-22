// Command http3-probe verifies HTTP/1.1, HTTP/2, HTTP/3, spoofed
// X-Forwarded-For handling, and 2-connection QUIC session resumption with
// MethodGet0RTT early data against scro's gate and vault origins.
//
// It lives in its own isolated Go module so proxy/go.mod stays zero-dependency
// stdlib.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type resolveMap map[string]string

func (m resolveMap) String() string {
	var parts []string
	for k, v := range m {
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, ",")
}

func (m resolveMap) Set(raw string) error {
	host, addr, ok := strings.Cut(raw, "=")
	if !ok || strings.TrimSpace(host) == "" || strings.TrimSpace(addr) == "" {
		return fmt.Errorf("resolve must be host=ip:port, got %q", raw)
	}
	if _, _, err := net.SplitHostPort(strings.TrimSpace(addr)); err != nil {
		return fmt.Errorf("resolve address %q: %w", addr, err)
	}
	m[strings.ToLower(strings.TrimSpace(host))] = strings.TrimSpace(addr)
	return nil
}

type probeConfig struct {
	expectStatus          int
	expectEarlyDataStatus int
	insecure              bool
	resolve               resolveMap
	xffEchoHeader         string
	expectXFF             string
	timeout               time.Duration
}

type observingSessionCache struct {
	inner tls.ClientSessionCache
	mu    sync.Mutex
	seen  bool
	ch    chan struct{}
}

func newObservingSessionCache(capacity int) *observingSessionCache {
	return &observingSessionCache{
		inner: tls.NewLRUClientSessionCache(capacity),
		ch:    make(chan struct{}),
	}
}

func (c *observingSessionCache) Get(sessionKey string) (*tls.ClientSessionState, bool) {
	return c.inner.Get(sessionKey)
}

func (c *observingSessionCache) Put(sessionKey string, cs *tls.ClientSessionState) {
	c.inner.Put(sessionKey, cs)
	if cs == nil {
		return
	}
	c.mu.Lock()
	if !c.seen {
		c.seen = true
		close(c.ch)
	}
	c.mu.Unlock()
}

func (c *observingSessionCache) wait(ctx context.Context) error {
	select {
	case <-c.ch:
		return nil
	case <-ctx.Done():
		return errors.New("timed out waiting for TLS 1.3 session ticket on initial QUIC connection")
	}
}

func targetAddr(u *url.URL, resolve resolveMap) string {
	host := strings.ToLower(u.Hostname())
	if override, ok := resolve[host]; ok {
		return override
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

func validateEchoedXFF(hdr http.Header, cfg probeConfig, label string) error {
	if cfg.xffEchoHeader == "" {
		return nil
	}
	values := hdr.Values(cfg.xffEchoHeader)
	if len(values) != 1 {
		return fmt.Errorf("%s: expected 1 %s header value, got %d (%v)", label, cfg.xffEchoHeader, len(values), values)
	}
	got := strings.TrimSpace(values[0])
	parsed, err := netip.ParseAddr(got)
	if err != nil {
		return fmt.Errorf("%s: %s header %q is not a valid IP: %w", label, cfg.xffEchoHeader, got, err)
	}
	if got == "1.2.3.4" || got == "5.6.7.8" {
		return fmt.Errorf("%s: spoofed X-Forwarded-For leaked upstream (%q)", label, got)
	}
	if cfg.expectXFF != "" && parsed.Unmap().String() != cfg.expectXFF {
		return fmt.Errorf("%s: %s=%q, want %q", label, cfg.xffEchoHeader, got, cfg.expectXFF)
	}
	return nil
}

func addSpoofedXFF(req *http.Request, duplicate bool) {
	req.Header.Add("X-Forwarded-For", "1.2.3.4")
	if duplicate {
		req.Header.Add("X-Forwarded-For", "5.6.7.8")
	}
}

func checkResponse(resp *http.Response, wantProtoMajor, wantStatus int, cfg probeConfig, label string) error {
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusBadRequest {
		return fmt.Errorf("%s: got HTTP 400 (unexpected Caddy client address failure): %s", label, strings.TrimSpace(string(body)))
	}
	if resp.StatusCode != wantStatus {
		return fmt.Errorf("%s: got HTTP %d, want %d (proto=%s body=%q)", label, resp.StatusCode, wantStatus, resp.Proto, strings.TrimSpace(string(body)))
	}
	if wantProtoMajor != 0 && resp.ProtoMajor != wantProtoMajor {
		return fmt.Errorf("%s: negotiated %s (major %d), want HTTP/%d", label, resp.Proto, resp.ProtoMajor, wantProtoMajor)
	}
	if wantStatus == http.StatusOK {
		if err := validateEchoedXFF(resp.Header, cfg, label); err != nil {
			return err
		}
	}
	return nil
}

func runTCPProbe(ctx context.Context, u *url.URL, protoMajor int, duplicateXFF bool, cfg probeConfig) error {
	label := fmt.Sprintf("H%d xff_dup=%t %s", protoMajor, duplicateXFF, u.String())
	addr := targetAddr(u, cfg.resolve)
	dialer := &net.Dialer{Timeout: cfg.timeout}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			ServerName:         u.Hostname(),
			InsecureSkipVerify: cfg.insecure, //nolint:gosec // explicit opt-in for local self-signed CI tests only
		},
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, addr)
		},
	}
	if protoMajor == 1 {
		tr.ForceAttemptHTTP2 = false
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
	} else {
		tr.ForceAttemptHTTP2 = true
		tr.TLSClientConfig.NextProtos = []string{"h2"}
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr, Timeout: cfg.timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	addSpoofedXFF(req, duplicateXFF)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	return checkResponse(resp, protoMajor, cfg.expectStatus, cfg, label)
}

func newH3Transport(u *url.URL, cfg probeConfig, cache tls.ClientSessionCache, allow0RTT bool, onConn func(*quic.Conn)) *http3.Transport {
	addr := targetAddr(u, cfg.resolve)
	return &http3.Transport{
		TLSClientConfig: &tls.Config{
			ServerName:         u.Hostname(),
			InsecureSkipVerify: cfg.insecure, //nolint:gosec // explicit opt-in for local self-signed CI tests only
			ClientSessionCache: cache,
			NextProtos:         []string{http3.NextProtoH3},
		},
		QUICConfig: &quic.Config{
			Allow0RTT: allow0RTT,
		},
		Dial: func(dctx context.Context, _ string, tlsCfg *tls.Config, qCfg *quic.Config) (*quic.Conn, error) {
			udpAddr, err := net.ResolveUDPAddr("udp", addr)
			if err != nil {
				return nil, err
			}
			conn, err := quic.DialAddrEarly(dctx, udpAddr.String(), tlsCfg, qCfg)
			if err != nil {
				return nil, err
			}
			if onConn != nil {
				onConn(conn)
			}
			return conn, nil
		},
	}
}

func runH3And0RTTProbe(ctx context.Context, u *url.URL, cfg probeConfig) error {
	cache := newObservingSessionCache(8)

	// Connection 1: normal H3 requests (single + duplicate spoofed XFF) and capture TLS session ticket.
	tr1 := newH3Transport(u, cfg, cache, false, nil)
	client1 := &http.Client{Transport: tr1, Timeout: cfg.timeout}
	for _, dup := range []bool{false, true} {
		label := fmt.Sprintf("H3 xff_dup=%t %s", dup, u.String())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			_ = tr1.Close()
			return err
		}
		addSpoofedXFF(req, dup)
		resp, err := client1.Do(req)
		if err != nil {
			_ = tr1.Close()
			return fmt.Errorf("%s: %w", label, err)
		}
		if err := checkResponse(resp, 3, cfg.expectStatus, cfg, label); err != nil {
			_ = tr1.Close()
			return err
		}
	}
	waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
	ticketErr := cache.wait(waitCtx)
	waitCancel()
	_ = tr1.Close()
	if ticketErr != nil {
		return fmt.Errorf("H3 session ticket %s: %w", u.String(), ticketErr)
	}

	// Connection 2: fresh QUIC connection resuming the cached TLS session ticket,
	// issuing MethodGet0RTT with spoofed X-Forwarded-For.
	var conn2 atomic.Pointer[quic.Conn]
	tr2 := newH3Transport(u, cfg, cache, true, func(c *quic.Conn) {
		conn2.Store(c)
	})
	defer tr2.Close()

	client2 := &http.Client{Transport: tr2, Timeout: cfg.timeout}
	label := fmt.Sprintf("H3-0RTT %s", u.String())
	req, err := http.NewRequestWithContext(ctx, http3.MethodGet0RTT, u.String(), nil)
	if err != nil {
		return err
	}
	addSpoofedXFF(req, false)
	resp, err := client2.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	if err := checkResponse(resp, 3, cfg.expectEarlyDataStatus, cfg, label); err != nil {
		return err
	}
	c := conn2.Load()
	if c == nil {
		return fmt.Errorf("%s: no QUIC connection recorded", label)
	}
	select {
	case <-c.HandshakeComplete():
	case <-ctx.Done():
		return fmt.Errorf("%s: handshake did not complete: %w", label, ctx.Err())
	}
	state := c.ConnectionState()
	if !state.TLS.DidResume {
		return fmt.Errorf("%s: second QUIC connection did not resume TLS session (DidResume=false)", label)
	}
	if cfg.expectEarlyDataStatus == http.StatusTooEarly && !state.Used0RTT {
		return fmt.Errorf("%s: expected server to accept 0-RTT transport and reject at HTTP layer with 425, but Used0RTT=false", label)
	}
	fmt.Printf("ok  %s status=%d resumed=%t used_0rtt=%t\n", label, resp.StatusCode, state.TLS.DidResume, state.Used0RTT)
	return nil
}

func probeTarget(ctx context.Context, rawURL string, cfg probeConfig) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("invalid https URL %q", rawURL)
	}
	for _, proto := range []int{1, 2} {
		for _, dup := range []bool{false, true} {
			if err := runTCPProbe(ctx, u, proto, dup, cfg); err != nil {
				return err
			}
			fmt.Printf("ok  H%d xff_dup=%t %s status=%d\n", proto, dup, u.String(), cfg.expectStatus)
		}
	}
	return runH3And0RTTProbe(ctx, u, cfg)
}

func main() {
	gateURL := flag.String("gate-url", "", "HTTPS URL on the gate origin (e.g. https://gate.example/api/health)")
	vaultURL := flag.String("vault-url", "", "HTTPS URL on the vault origin (e.g. https://vault.example/v1/status)")
	insecure := flag.Bool("insecure", false, "skip TLS certificate verification (local self-signed CI only)")
	expectStatus := flag.Int("expect-status", http.StatusOK, "expected HTTP status for H1/H2/H3 requests")
	expectEarly := flag.Int("expect-early-data-status", http.StatusOK, "expected HTTP status for MethodGet0RTT (200 with '0rtt off', 425 with standalone no_early_data)")
	xffEchoHeader := flag.String("xff-echo-header", "", "optional response header echoing upstream X-Forwarded-For")
	expectXFF := flag.String("expect-xff", "", "optional exact IP expected in --xff-echo-header")
	timeout := flag.Duration("timeout", 15*time.Second, "per-request timeout")
	resolve := make(resolveMap)
	flag.Var(resolve, "resolve", "optional host=ip:port dial override (repeatable; preserves URL Host and TLS SNI)")
	flag.Parse()

	if *gateURL == "" || *vaultURL == "" {
		fmt.Fprintln(os.Stderr, "usage: http3-probe --gate-url <https://...> --vault-url <https://...> [--expect-early-data-status 200|425] [--insecure] [--resolve host=ip:port]")
		os.Exit(2)
	}
	if *expectEarly != http.StatusOK && *expectEarly != http.StatusTooEarly {
		fmt.Fprintf(os.Stderr, "http3-probe: --expect-early-data-status must be 200 or 425, got %d\n", *expectEarly)
		os.Exit(2)
	}
	cfg := probeConfig{
		expectStatus:          *expectStatus,
		expectEarlyDataStatus: *expectEarly,
		insecure:              *insecure,
		resolve:               resolve,
		xffEchoHeader:         *xffEchoHeader,
		expectXFF:             *expectXFF,
		timeout:               *timeout,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for _, target := range []string{*gateURL, *vaultURL} {
		if err := probeTarget(ctx, target, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL %v\n", err)
			os.Exit(1)
		}
	}
}
