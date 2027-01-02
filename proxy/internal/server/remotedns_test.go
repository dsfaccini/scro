package server

import (
	"bufio"
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"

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
		"0.0.0.0", "0.1.2.3", "[::]", "224.0.0.1", "[ff02::1]",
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
		"mixed.example.com:443", "127.1:443", "2130706433:443", "localhost:443", "rebound.internal:443", "unknown.internal:443",
		"gate.railway.internal:3000", "scro.example.com:443", "vault.example.com:443", "proxy.example.com:443", "scro.agent:443",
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

// The upstream proxy's name may move after startup.
func TestRemoteDNSRechecksUpstreamProxyAddress(t *testing.T) {
	resolver := nxResolver{"swg.corp.example": {netip.MustParseAddr("10.1.2.3")}}
	rec := &connectRecorder{}
	upstream, _, _, err := upstreamDials(t.Context(), remoteDNSConfig(t, "http://swg.corp.example:3128"), Options{Resolver: resolver}, nil, proxy.NewEndpointBlocker(nil, nil), rec.dial)
	if err != nil {
		t.Fatal(err)
	}
	resolver["swg.corp.example"] = []netip.Addr{netip.MustParseAddr("169.254.169.254")}
	if _, err := upstream(t.Context(), "tcp", "remote.example.net:443"); err == nil || len(rec.dials) != 0 {
		t.Fatalf("err %v, dialed %v; want a refusal", err, rec.dials)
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
