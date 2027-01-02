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
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/pgbroker"
	"github.com/dsfaccini/scro/proxy/internal/proxy"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// nxResolver answers from its map and NXDOMAIN for every other name.
type nxResolver map[string][]netip.Addr

func (r nxResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := r[host]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func remoteDNSConfig(t *testing.T, proxyURL string) config.Config {
	t.Helper()
	cfg, err := config.Parse([]string{
		"SCRO_PROXY_DATA_DIR=" + t.TempDir(),
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
		"SCRO_PROXY_UI_ORIGIN=https://scro.example.com",
		"SCRO_PROXY_PROXY_HOSTS=proxy.example.com",
		"SCRO_PROXY_SELF_ADDRS=198.51.100.0/24",
		"SCRO_PROXY_GATE_URL=http://gate.railway.internal:3000",
		"SCRO_PROXY_SEAM_SECRET=0123456789abcdef0123456789abcdef",
		"SCRO_PROXY_AGENT_HOST=scro.agent",
		"SCRO_PROXY_UPSTREAM_PROXY_URL=" + proxyURL,
		"SCRO_PROXY_UPSTREAM_PROXY_REMOTE_DNS=1",
	})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestCheckUpstreamProxyEndpoint(t *testing.T) {
	addr := netip.MustParseAddr
	res := nxResolver{
		"swg.corp.example":      {addr("10.1.2.3")},
		"swg6.corp.example":     {addr("fd12::3")},
		"mixed.corp.example":    {addr("10.1.2.3"), addr("127.0.0.1")},
		"self.corp.example":     {addr("198.51.100.9")},
		"samegate.corp.example": {addr("10.9.9.9")},
		"empty.corp.example":    {},
		"gate.railway.internal": {addr("10.9.9.9")},
	}
	for _, host := range []string{"swg.corp.example", "swg6.corp.example", "10.1.2.3", "172.16.0.9", "192.168.1.9", "[fd12::3]", "8.8.8.8"} {
		if err := checkUpstreamProxyEndpoint(t.Context(), remoteDNSConfig(t, "http://"+host+":3128"), res); err != nil {
			t.Errorf("%s refused: %v", host, err)
		}
	}
	for _, host := range []string{
		"localhost", "LOCALHOST.", "swg.localhost", "127.0.0.1", "127.9.9.9", "[::1]", "[::ffff:127.0.0.1]",
		"169.254.169.254", "[fe80::1]", "[::ffff:169.254.1.1]", "[fd00:ec2::254]", "168.63.129.16", "100.100.100.200",
		"0.0.0.0", "0.1.2.3", "[::]", "224.0.0.1", "240.0.0.1", "255.255.255.255", "[ff02::1]", "[::ffff:0:127.0.0.1]",
		"198.51.100.9", "self.corp.example", "mixed.corp.example",
		"gate.railway.internal", "samegate.corp.example", "10.9.9.9",
		"unknown.corp.example", "empty.corp.example", "127.1",
	} {
		err := checkUpstreamProxyEndpoint(t.Context(), remoteDNSConfig(t, "http://corpuser:hunter2pw@"+host+":3128"), res)
		if err == nil {
			t.Errorf("%s accepted", host)
		} else if strings.Contains(err.Error(), "hunter2pw") || strings.Contains(err.Error(), "corpuser") {
			t.Errorf("%s: error carries userinfo: %v", host, err)
		}
	}
}

func TestRunRefusesUnsafeRemoteDNS(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*config.Config)
		want   string
	}{
		{"blocked endpoints", func(c *config.Config) {
			c.BlockedEndpoints = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:3000")}
		}, "SCRO_PROXY_BLOCKED_ENDPOINTS"},
		{"no upstream proxy", func(c *config.Config) { c.UpstreamProxyURL = nil }, "requires SCRO_PROXY_UPSTREAM_PROXY_URL"},
		{"loopback upstream proxy", func(c *config.Config) { c.UpstreamProxyURL = &url.URL{Scheme: "http", Host: "127.0.0.1:3128"} }, "SCRO_PROXY_UPSTREAM_PROXY_URL: remote DNS needs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := remoteDNSConfig(t, "http://10.1.2.3:3128")
			cfg.AdminAddr = "127.0.0.1:0"
			tc.change(&cfg)
			err := Run(t.Context(), cfg, Options{Log: io.Discard, Ready: func(Addrs) { t.Error("serve started") }})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Run = %v, want error with %q", err, tc.want)
			}
		})
	}
}

// connectRecorder is a base dialer that answers every CONNECT with 200, and
// records the address dialed and the target asked for.
type connectRecorder struct{ dials, targets []string }

func (r *connectRecorder) dial(_ context.Context, _, address string) (net.Conn, error) {
	r.dials = append(r.dials, address)
	client, srv := net.Pipe()
	target := make(chan string, 1)
	go func() {
		defer srv.Close()
		req, err := http.ReadRequest(bufio.NewReader(srv))
		if err != nil {
			close(target)
			return
		}
		target <- req.Host
		_, _ = io.WriteString(srv, "HTTP/1.1 200 OK\r\n\r\n")
	}()
	return &recordedConn{Conn: client, target: target, r: r}, nil
}

// recordedConn notes the CONNECT target once the client reads the answer, so
// the record is written by the dialing goroutine.
type recordedConn struct {
	net.Conn
	target <-chan string
	r      *connectRecorder
}

func (c *recordedConn) Read(p []byte) (int, error) {
	if c.target != nil {
		if t, ok := <-c.target; ok {
			c.r.targets = append(c.r.targets, t)
		}
		c.target = nil
	}
	return c.Conn.Read(p)
}

func TestUpstreamDialsRemoteDNS(t *testing.T) {
	public := netip.MustParseAddr("8.8.8.8")
	resolver := nxResolver{
		"swg.corp.example":  {netip.MustParseAddr("10.1.2.3")},
		"api.example.com":   {public},
		"mixed.example.com": {public, netip.MustParseAddr("10.0.0.1")},
		"scro.example.com":  {public},
		"rebound.internal":  {public},
	}
	setup := func(t *testing.T, on bool) (rec *connectRecorder, upstream, jwks proxy.DialFunc, remote *proxy.RemoteDNS) {
		t.Helper()
		rec = &connectRecorder{}
		cfg := remoteDNSConfig(t, "http://swg.corp.example:3128")
		cfg.UpstreamProxyRemoteDNS = on
		upstream, jwks, remote, err := upstreamDials(t.Context(), cfg, Options{Resolver: resolver}, nil, proxy.NewEndpointBlocker(nil, nil), rec.dial)
		if err != nil {
			t.Fatal(err)
		}
		return rec, upstream, jwks, remote
	}

	rec, upstream, jwks, remote := setup(t, true)
	if remote == nil {
		t.Fatal("no remote DNS policy")
	}
	for _, tc := range []struct{ target, want string }{
		{"remote.example.net:443", "remote.example.net:443"},
		{"api.example.com:443", "8.8.8.8:443"},
		{"8.8.8.8:443", "8.8.8.8:443"},
	} {
		rec.dials, rec.targets = nil, nil
		c, err := upstream(t.Context(), "tcp", tc.target)
		if err != nil {
			t.Fatalf("%s: %v", tc.target, err)
		}
		_ = c.Close()
		if len(rec.targets) != 1 || rec.targets[0] != tc.want || rec.dials[0] != "10.1.2.3:3128" {
			t.Errorf("%s: dialed %v, CONNECT %v; want CONNECT %s", tc.target, rec.dials, rec.targets, tc.want)
		}
	}
	rec.dials = nil
	for _, target := range []string{
		"mixed.example.com:443", "127.1:443", "2130706433:443", "localhost:443", "localhost.localdomain:443", "metadata.goog:443",
		"rebound.internal:443", "unknown.internal:443", "router.home.arpa:443",
		"gate.railway.internal:3000", "scro.example.com:443", "vault.example.com:443", "proxy.example.com:443", "scro.agent:443", "pg.scro.agent:443",
		"sub.release-assets.githubusercontent.com:443",
	} {
		if c, err := upstream(t.Context(), "tcp", target); err == nil {
			_ = c.Close()
			t.Errorf("%s accepted", target)
		}
	}
	// OIDC discovery and JWKS fetches stay on local DNS.
	if c, err := jwks(t.Context(), "tcp", "remote.example.net:443"); err == nil {
		_ = c.Close()
		t.Error("JWKS dialer tunneled by name")
	}
	if len(rec.dials) != 0 {
		t.Errorf("refused targets dialed %v", rec.dials)
	}

	rec, upstream, _, remote = setup(t, false)
	if c, err := upstream(t.Context(), "tcp", "remote.example.net:443"); err == nil {
		_ = c.Close()
		t.Error("name tunneled with remote DNS off")
	}
	if remote != nil || len(rec.dials) != 0 {
		t.Errorf("remote DNS off: policy %v, dialed %v", remote, rec.dials)
	}
}

// The upstream proxy's name may move after startup; both remote-DNS and
// locally-resolved/IP-literal dials must re-check it.
func TestRemoteDNSRechecksUpstreamProxyAddress(t *testing.T) {
	resolver := nxResolver{
		"swg.corp.example": {netip.MustParseAddr("10.1.2.3")},
		"api.example.com":  {netip.MustParseAddr("8.8.8.8")},
	}
	rec := &connectRecorder{}
	upstream, _, _, err := upstreamDials(t.Context(), remoteDNSConfig(t, "http://swg.corp.example:3128"), Options{Resolver: resolver}, nil, proxy.NewEndpointBlocker(nil, nil), rec.dial)
	if err != nil {
		t.Fatal(err)
	}
	resolver["swg.corp.example"] = []netip.Addr{netip.MustParseAddr("169.254.169.254")}
	for _, target := range []string{"remote.example.net:443", "api.example.com:443", "8.8.8.8:443"} {
		if _, err := upstream(t.Context(), "tcp", target); err == nil || len(rec.dials) != 0 {
			t.Fatalf("%s: err %v, dialed %v; want a refusal", target, err, rec.dials)
		}
	}
}

// A custom bypass callback on newBlockedUpstreamProxyDialer must never fall
// back to a hostname CONNECT through the upstream proxy.
func TestBlockedUpstreamProxyDialerBypassNeverUsesRemoteDNS(t *testing.T) {
	resolver := nxResolver{"swg.corp.example": {netip.MustParseAddr("10.1.2.3")}}
	rec := &connectRecorder{}
	cfg := remoteDNSConfig(t, "http://swg.corp.example:3128")
	blocked := proxy.NewEndpointBlocker(nil, nil)
	remote := newRemoteDNS(cfg, nil, nil, blocked, resolver, rec.dial)
	dial := newBlockedUpstreamProxyDialer(cfg.UpstreamProxyURL, nil, func(host string, _ netip.Addr) bool {
		return strings.EqualFold(host, "bypassed.example.net")
	}, blocked, resolver, remote, rec.dial)
	if c, err := dial(t.Context(), "tcp", "bypassed.example.net:443"); err == nil {
		_ = c.Close()
		t.Fatal("bypassed hostname fell back to remote DNS")
	}
	if len(rec.dials) != 0 || len(rec.targets) != 0 {
		t.Fatalf("bypassed hostname dialed %v / CONNECT %v", rec.dials, rec.targets)
	}
}

// TLS over a remote-DNS hostname CONNECT still sends the original target
// hostname in SNI and verifies the server certificate against that hostname.
func TestRemoteDNSTLSVerifiesOriginalHostname(t *testing.T) {
	_, caCert, caKey := writeTestCACert(t, t.TempDir())
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	signLeaf := func(dnsName string) tls.Certificate {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: dnsName},
			DNSNames:     []string{dnsName},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}

	makeTLSProxy := func(leaf tls.Certificate) (base func(context.Context, string, string) (net.Conn, error), gotTarget, gotSNI chan string) {
		gotTarget = make(chan string, 1)
		gotSNI = make(chan string, 1)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				srv, err := ln.Accept()
				if err != nil {
					return
				}
				go func(srv net.Conn) {
					defer srv.Close()
					req, err := http.ReadRequest(bufio.NewReader(srv))
					if err != nil {
						return
					}
					select {
					case gotTarget <- req.Host:
					default:
					}
					_, _ = io.WriteString(srv, "HTTP/1.1 200 OK\r\n\r\n")
					tlsSrv := tls.Server(srv, &tls.Config{
						Certificates: []tls.Certificate{leaf},
						GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
							select {
							case gotSNI <- hello.ServerName:
							default:
							}
							return nil, nil
						},
					})
					if err := tlsSrv.Handshake(); err != nil {
						return
					}
					defer tlsSrv.Close()
					if _, err := http.ReadRequest(bufio.NewReader(tlsSrv)); err != nil {
						return
					}
					_, _ = io.WriteString(tlsSrv, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
				}(srv)
			}
		}()
		base = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		}
		return base, gotTarget, gotSNI
	}

	resolver := nxResolver{"swg.corp.example": {netip.MustParseAddr("10.1.2.3")}}
	cfg := remoteDNSConfig(t, "http://swg.corp.example:3128")

	// Matching leaf cert succeeds and carries SNI == remote.example.net.
	goodBase, gotTarget, gotSNI := makeTLSProxy(signLeaf("remote.example.net"))
	upstream, _, _, err := upstreamDials(t.Context(), cfg, Options{Resolver: resolver}, roots, proxy.NewEndpointBlocker(nil, nil), goodBase)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{
		DialContext:     upstream,
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}}
	resp, err := client.Get("https://remote.example.net/ping")
	if err != nil {
		t.Fatalf("matching cert failed: %v", err)
	}
	_ = resp.Body.Close()
	if got := <-gotTarget; got != "remote.example.net:443" {
		t.Fatalf("CONNECT target = %q, want remote.example.net:443", got)
	}
	if sni := <-gotSNI; sni != "remote.example.net" {
		t.Fatalf("TLS SNI = %q, want remote.example.net", sni)
	}

	// Mismatched leaf cert fails TLS hostname verification.
	badBase, _, _ := makeTLSProxy(signLeaf("other.example.net"))
	badUpstream, _, _, err := upstreamDials(t.Context(), cfg, Options{Resolver: resolver}, roots, proxy.NewEndpointBlocker(nil, nil), badBase)
	if err != nil {
		t.Fatal(err)
	}
	badClient := &http.Client{Transport: &http.Transport{
		DialContext:     badUpstream,
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}}
	if resp, err := badClient.Get("https://remote.example.net/ping"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("mismatched server cert succeeded")
	}
}

func TestPostgresDialsThroughUpstreamProxy(t *testing.T) {
	_, cert, _ := writeTestCACert(t, t.TempDir())
	resolver := nxResolver{"db.example.com": {netip.MustParseAddr("8.8.8.8")}, "swg.corp.example": {netip.MustParseAddr("10.1.2.3")}}
	rec := &connectRecorder{}
	blocked := proxy.NewEndpointBlocker(nil, nil)
	upstream, _, _, err := upstreamDials(t.Context(), remoteDNSConfig(t, "http://swg.corp.example:3128"), Options{Resolver: resolver}, nil, blocked, rec.dial)
	if err != nil {
		t.Fatal(err)
	}
	pg, err := pgbroker.BuildPGConnConfig(store.PGTarget{
		Endpoint: store.PGEndpoint{Host: "db.example.com", Port: 5432, Database: "app"},
		TLS:      store.PGTLSConfig{Mode: "verify-full", ServerName: "db.example.com", CAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))},
	}, "reader", []byte("pw"), pgbroker.DialOptions{Resolver: resolver, IsBlocked: blocked.IsBlocked, Dial: upstream})
	if err != nil {
		t.Fatal(err)
	}
	c, err := pg.DialFunc(t.Context(), "tcp", "db.example.com:5432")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if len(rec.targets) != 1 || rec.targets[0] != "8.8.8.8:5432" {
		t.Fatalf("CONNECT %v, want 8.8.8.8:5432", rec.targets)
	}
	// PostgreSQL stays on local DNS, and a listener bound later is refused.
	rec.dials = nil
	if _, err := pg.DialFunc(t.Context(), "tcp", "remote.example.net:5432"); !errors.Is(err, pgbroker.ErrEndpointBlocked) {
		t.Errorf("name without a local answer: %v", err)
	}
	blocked.AddAddrPort(netip.MustParseAddrPort("8.8.8.8:5432"))
	if _, err := pg.DialFunc(t.Context(), "tcp", "db.example.com:5432"); !errors.Is(err, pgbroker.ErrEndpointBlocked) {
		t.Errorf("blocked endpoint: %v", err)
	}
	if len(rec.dials) != 0 {
		t.Errorf("refused PostgreSQL targets dialed %v", rec.dials)
	}
}
