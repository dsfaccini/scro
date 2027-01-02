package server

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/proxy"
)

func writeTestCACert(t *testing.T, dir string) (string, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "corp-root-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "corp-root.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, cert, key
}

func TestLoadUpstreamRoots(t *testing.T) {
	dir := t.TempDir()
	caPath, caCert, caKey := writeTestCACert(t, dir)

	// Appends corporate CA to system pool while verifying leaf signed by it.
	pool, err := loadUpstreamRoots(caPath, nil)
	if err != nil {
		t.Fatalf("loadUpstreamRoots: %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "internal.corp.example"},
		DNSNames:     []string{"internal.corp.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "internal.corp.example", Roots: pool}); err != nil {
		t.Fatalf("leaf signed by custom CA did not verify: %v", err)
	}

	// Empty file, invalid PEM, non-cert PEM, trailing data, symlink, missing, dir fail closed.
	empty := filepath.Join(dir, "empty.pem")
	_ = os.WriteFile(empty, nil, 0o600)
	invalid := filepath.Join(dir, "invalid.pem")
	_ = os.WriteFile(invalid, []byte("not a pem"), 0o600)
	nonCert := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(nonCert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}), 0o600)
	trailing := filepath.Join(dir, "trailing.pem")
	origPEM, _ := os.ReadFile(caPath)
	_ = os.WriteFile(trailing, append(origPEM, []byte("junk")...), 0o600)
	link := filepath.Join(dir, "link.pem")
	_ = os.Symlink(caPath, link)

	for _, bad := range []string{empty, invalid, nonCert, trailing, link, dir, filepath.Join(dir, "missing.pem")} {
		if _, err := loadUpstreamRoots(bad, nil); err == nil {
			t.Fatalf("expected loadUpstreamRoots(%s) to fail closed", bad)
		}
	}
}

func TestUpstreamProxyDialerAndRedaction(t *testing.T) {
	// Spin up a local TLS target and a fake HTTP CONNECT proxy.
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("proxied-ok"))
	}))
	defer target.Close()
	roots := x509.NewCertPool()
	roots.AddCert(target.Certificate())

	var sawAuth atomic.Value
	var connectStatus atomic.Int32
	connectStatus.Store(http.StatusOK)
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				sawAuth.Store(req.Header.Get("Proxy-Authorization"))
				code := int(connectStatus.Load())
				if code != http.StatusOK {
					_, _ = conn.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"))
					return
				}
				up, err := net.Dial("tcp", target.Listener.Addr().String())
				if err != nil {
					_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				done := make(chan struct{}, 2)
				go func() { _, _ = br.WriteTo(up); done <- struct{}{} }()
				go func() { _, _ = bufio.NewReader(up).WriteTo(conn); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()

	proxyURL, err := url.Parse("http://corpuser:super-secret-pass@" + proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// Bypass only nothing for this test so we can test CONNECT to a synthetic public address mapped to target.
	dial := newUpstreamProxyDialer(proxyURL, roots, func(string, netip.Addr) bool { return false }, nil)
	conn, err := dial(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("CONNECT dial failed: %v", err)
	}
	tlsConn := tls.Client(conn, &tls.Config{RootCAs: roots, ServerName: "example.com", MinVersion: tls.VersionTLS12})
	if err := tlsConn.Handshake(); err != nil {
		conn.Close()
		t.Fatalf("inner TLS handshake failed: %v", err)
	}
	tlsConn.Close()

	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("corpuser:super-secret-pass"))
	if got, _ := sawAuth.Load().(string); got != wantAuth {
		t.Fatalf("Proxy-Authorization = %q, want %q", got, wantAuth)
	}

	// Refused CONNECT must strip userinfo from the error message.
	connectStatus.Store(http.StatusProxyAuthRequired)
	_, err = dial(context.Background(), "tcp", "example.com:443")
	if err == nil {
		t.Fatal("expected 407 CONNECT error")
	}
	if strings.Contains(err.Error(), "super-secret-pass") || strings.Contains(err.Error(), "corpuser") {
		t.Fatalf("CONNECT error leaked credentials: %v", err)
	}

	// Bypass invariants tested directly against newUpstreamProxyDialer + upstreamBypassFn.
	gateURL, _ := url.Parse("http://gate.internal:3000")
	cfg := config.Config{
		UpstreamProxyURL: proxyURL,
		SelfAddrs:        []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")},
		JWKSAllowCIDRs:   []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")},
		GateProcess:      &config.GateProcess{URL: gateURL},
	}
	bypass := upstreamBypassFn(cfg, cfg.JWKSAllowCIDRs)
	var directCalls []string
	var proxyCalls []string
	probeDial := newUpstreamProxyDialer(proxyURL, roots, bypass, func(_ context.Context, network, addr string) (net.Conn, error) {
		if addr == proxyLn.Addr().String() {
			proxyCalls = append(proxyCalls, network+":"+addr)
			return nil, http.ErrAbortHandler
		}
		directCalls = append(directCalls, network+":"+addr)
		return nil, http.ErrAbortHandler
	})
	for _, tc := range []struct {
		network string
		addr    string
	}{
		{"tcp", "127.0.0.1:8080"},
		{"tcp", "localhost:3000"},
		{"tcp", "[::1]:8080"},
		{"tcp", "gate.internal:3000"},
		{"tcp", "198.51.100.10:443"},
		{"tcp", "10.20.5.6:443"},
		{"unix", "/tmp/claim.sock"},
	} {
		_, _ = probeDial(context.Background(), tc.network, tc.addr)
	}
	if len(proxyCalls) != 0 {
		t.Fatalf("expected bypassed destinations to never hit proxy, got proxy calls: %v", proxyCalls)
	}
	if len(directCalls) != 7 {
		t.Fatalf("expected 7 direct calls, got %d (%v)", len(directCalls), directCalls)
	}
	_, _ = probeDial(context.Background(), "tcp", "api.github.com:443")
	if len(proxyCalls) != 1 {
		t.Fatalf("expected external destination to dial corporate proxy, got proxyCalls=%v", proxyCalls)
	}

	// Context cancellation aborts a stalled CONNECT handshake promptly without leaking userinfo.
	stallLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stallLn.Close()
	go func() {
		c, err := stallLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 1024)
		_, _ = c.Read(buf)
		time.Sleep(5 * time.Second)
	}()
	stallURL, _ := url.Parse("http://corpuser:super-secret-pass@" + stallLn.Addr().String())
	stallDial := newUpstreamProxyDialer(stallURL, roots, func(string, netip.Addr) bool { return false }, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = stallDial(ctx, "tcp", "example.com:443")
	if err == nil {
		t.Fatal("expected canceled CONNECT dial error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("CONNECT dial did not abort promptly on ctx cancel: %s", time.Since(start))
	}
	if strings.Contains(err.Error(), "super-secret-pass") || strings.Contains(err.Error(), "corpuser") {
		t.Fatalf("canceled CONNECT error leaked credentials: %v", err)
	}
}

type staticServerResolver map[string][]netip.Addr

func (r staticServerResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	addrs, ok := r[host]
	if !ok {
		return nil, errors.New("unknown host")
	}
	return addrs, nil
}

func TestBlockedUpstreamProxyDialer(t *testing.T) {
	connectTargets := make(chan string, 8)
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				connectTargets <- req.Host
				_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			}(c)
		}
	}()
	proxyURL, err := url.Parse("http://" + proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	gateURL, _ := url.Parse("http://gate.internal:3000")
	cfg := config.Config{
		UpstreamProxyURL: proxyURL,
		SelfAddrs:        []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")},
		GateProcess:      &config.GateProcess{URL: gateURL},
	}
	blocked := proxy.NewEndpointBlocker([]netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.1:3000"),
		netip.MustParseAddrPort("203.0.113.9:443"),
	}, nil)
	resolver := staticServerResolver{
		"blocked.local":         {netip.MustParseAddr("127.0.0.1")},
		"blocked-mixed.example": {netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("198.51.100.50")},
		"mixed-bypass.example":  {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("198.51.100.50")},
		"api.example":           {netip.MustParseAddr("198.51.100.50")},
		"ok.local":              {netip.MustParseAddr("127.0.0.1")},
		"gate.internal":         {netip.MustParseAddr("127.0.0.1")},
		"localhost":             {netip.MustParseAddr("127.0.0.1")},
		"empty.example":         {},
	}
	var directCalls []string
	var proxyBaseCalls int
	dial := newBlockedUpstreamProxyDialer(proxyURL, nil, upstreamBypassFn(cfg, nil), blocked, resolver, nil, func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == proxyLn.Addr().String() {
			proxyBaseCalls++
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		directCalls = append(directCalls, network+":"+addr)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})

	// Blocked IP literals, mapped IPv6 literal, blocked hostnames, and empty/unresolvable
	// hostnames are refused before dialing either directly or through the proxy.
	for _, target := range []string{
		"127.0.0.1:3000",
		"[::ffff:127.0.0.1]:3000",
		"203.0.113.9:443",
		"blocked.local:3000",
		"gate.internal:3000",
		"gate.internal.:3000",
		"localhost:3000",
		"empty.example:443",
		"unresolvable.example:443",
	} {
		if _, err := dial(context.Background(), "tcp", target); err == nil {
			t.Errorf("expected %s to be refused", target)
		}
	}
	if len(directCalls) != 0 || proxyBaseCalls != 0 {
		t.Fatalf("blocked/unresolvable targets triggered dial: direct=%v proxyBase=%d", directCalls, proxyBaseCalls)
	}

	// Non-bypassed hostname pins the validated IP literal in CONNECT <ip>:<port>.
	c, err := dial(context.Background(), "tcp", "api.example:443")
	if err != nil {
		t.Fatalf("api.example:443 failed: %v", err)
	}
	_ = c.Close()
	if got := <-connectTargets; got != "198.51.100.50:443" {
		t.Fatalf("CONNECT target = %q, want 198.51.100.50:443", got)
	}

	// Mixed blocked + unblocked skips blocked IP and pins the unblocked IP in CONNECT.
	c, err = dial(context.Background(), "tcp", "blocked-mixed.example:443")
	if err != nil {
		t.Fatalf("blocked-mixed.example:443 failed: %v", err)
	}
	_ = c.Close()
	if got := <-connectTargets; got != "198.51.100.50:443" {
		t.Fatalf("CONNECT target = %q, want 198.51.100.50:443", got)
	}

	// Mixed bypassed + public dials the bypassed IP directly without touching the proxy.
	proxyBefore := proxyBaseCalls
	c, err = dial(context.Background(), "tcp", "mixed-bypass.example:9443")
	if err != nil {
		t.Fatalf("mixed-bypass.example:9443 failed: %v", err)
	}
	_ = c.Close()
	if proxyBaseCalls != proxyBefore {
		t.Fatalf("mixed bypassed+public hit proxy %d times", proxyBaseCalls-proxyBefore)
	}
	if len(directCalls) != 1 || directCalls[0] != "tcp:127.0.0.1:9443" {
		t.Fatalf("unexpected direct calls: %v", directCalls)
	}

	// Unblocked bypassed hostname dials validated IP directly.
	c, err = dial(context.Background(), "tcp", "ok.local:9443")
	if err != nil {
		t.Fatalf("ok.local:9443 failed: %v", err)
	}
	_ = c.Close()
	if len(directCalls) != 2 || directCalls[1] != "tcp:127.0.0.1:9443" {
		t.Fatalf("unexpected direct calls: %v", directCalls)
	}

	// Unix sockets pass straight through to base both with and without proxyURL.
	c, err = dial(context.Background(), "unix", "/tmp/test.sock")
	if err != nil {
		t.Fatalf("unix socket dial failed: %v", err)
	}
	_ = c.Close()
	if len(directCalls) != 3 || directCalls[2] != "unix:/tmp/test.sock" {
		t.Fatalf("unexpected direct calls after unix: %v", directCalls)
	}
	directOnly := newBlockedUpstreamProxyDialer(nil, nil, nil, blocked, resolver, nil, func(_ context.Context, network, addr string) (net.Conn, error) {
		directCalls = append(directCalls, network+":"+addr)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})
	c, err = directOnly(context.Background(), "unix", "/tmp/direct.sock")
	if err != nil {
		t.Fatalf("nil-proxy unix socket dial failed: %v", err)
	}
	_ = c.Close()
	if len(directCalls) != 4 || directCalls[3] != "unix:/tmp/direct.sock" {
		t.Fatalf("unexpected direct calls after nil-proxy unix: %v", directCalls)
	}

	// Canceled context returns context.Canceled immediately on lookup failure.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dial(canceledCtx, "tcp", "unresolvable.example:443"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled lookup err = %v, want context.Canceled", err)
	}

	// Bypassed hostname failing local DNS fails closed (never falls back to proxy).
	failResolver := staticServerResolver{}
	failDial := newBlockedUpstreamProxyDialer(proxyURL, nil, upstreamBypassFn(cfg, nil), blocked, failResolver, nil, nil)
	if _, err := failDial(context.Background(), "tcp", "gate.internal:3000"); err == nil {
		t.Fatal("expected unresolvable bypassed hostname to fail closed")
	}

	// Proxy endpoint itself in blocked set is refused.
	proxyAddrPort := netip.MustParseAddrPort(proxyLn.Addr().String())
	selfBlocked := proxy.NewEndpointBlocker([]netip.AddrPort{proxyAddrPort}, nil)
	selfDial := newBlockedUpstreamProxyDialer(proxyURL, nil, upstreamBypassFn(cfg, nil), selfBlocked, resolver, nil, nil)
	if _, err := selfDial(context.Background(), "tcp", "api.example:443"); err == nil {
		t.Fatal("expected dial through blocked proxy endpoint to be refused")
	}

	// jwksClientWith enforces BlockedEndpoints even when address matches JWKSAllowCIDRs.
	jwksCfg := config.Config{
		JWKSAllowCIDRs:   []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")},
		BlockedEndpoints: []netip.AddrPort{netip.MustParseAddrPort("10.20.1.5:443")},
	}
	jwksBlocked := proxy.NewEndpointBlocker(jwksCfg.BlockedEndpoints, nil)
	jc := jwksClientWith(Options{}, jwksCfg, jwksBlocked, nil, nil)
	jtr := jc.Transport.(*http.Transport)
	if _, err := jtr.DialContext(context.Background(), "tcp", "10.20.1.5:443"); err == nil {
		t.Fatal("expected jwksClientWith to refuse blocked endpoint inside JWKSAllowCIDRs")
	}
}

func TestUpstreamProxyOversizedConnectResponse(t *testing.T) {
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		c, err := proxyLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\nX-Pad: "))
		_, _ = c.Write([]byte(strings.Repeat("a", maxProxyConnectResponseBytes+4096)))
		_, _ = c.Write([]byte("\r\n\r\n"))
	}()
	proxyURL, err := url.Parse("http://" + proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	dial := newUpstreamProxyDialer(proxyURL, nil, func(string, netip.Addr) bool { return false }, nil)
	_, err = dial(context.Background(), "tcp", "example.com:443")
	if err == nil || !strings.Contains(err.Error(), "exceeded maximum size") {
		t.Fatalf("expected oversized CONNECT response error, got %v", err)
	}
}

func TestHTTPSUpstreamProxyCancelRace(t *testing.T) {
	// Exercise concurrent ctx cancellation during an https:// proxy TLS
	// handshake and CONNECT phase against a local TLS listener under -race.
	certSrv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer certSrv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(certSrv.Certificate())

	tlsCfg := certSrv.TLS.Clone()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()
	tlsLn := tls.NewListener(rawLn, tlsCfg)
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
			}(c)
		}
	}()

	proxyURL, err := url.Parse("https://127.0.0.1:" + strings.Split(rawLn.Addr().String(), ":")[1])
	if err != nil {
		t.Fatal(err)
	}
	dial := newUpstreamProxyDialer(proxyURL, roots, func(string, netip.Addr) bool { return false }, nil)
	for i := range 20 {
		ctx, cancel := context.WithCancel(context.Background())
		go func(delay time.Duration) {
			time.Sleep(delay)
			cancel()
		}(time.Duration(i%5) * 100 * time.Microsecond)
		conn, err := dial(ctx, "tcp", "example.com:443")
		if err == nil {
			_ = conn.Close()
		}
		cancel()
	}
}
