//go:build proxytest

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func writeTestCA(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	raw := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTestUpstreamsOn(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "fake "+r.Host)
	}))
	defer srv.Close()
	caPath := writeTestCA(t, srv)
	target := srv.Listener.Addr().String()
	env := []string{
		"SCRO_PROXY_DATA_DIR=/tmp/x",
		"SCRO_PROXY_TEST_UPSTREAM=example.com=" + target + ",api.example.com=" + target,
		"SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath,
		"OTHER=1",
	}
	var log bytes.Buffer
	rest, o, err := TestUpstreams(env, slog.New(slog.NewJSONHandler(&log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rest, []string{"SCRO_PROXY_DATA_DIR=/tmp/x", "OTHER=1"}) {
		t.Errorf("rest = %v, want the test variables stripped", rest)
	}
	if !strings.Contains(log.String(), "TEST BUILD: test upstreams are active") || !strings.Contains(log.String(), `"level":"WARN"`) {
		t.Errorf("log = %s, want the test build warning", log.String())
	}
	if o.UpstreamRoots == nil || o.Resolver == nil || o.Dial == nil {
		t.Fatalf("hooks missing: %+v", o)
	}

	addrs, err := o.Resolver.LookupNetIP(context.Background(), "ip", "API.example.com")
	if err != nil || len(addrs) != 1 || !testUpstreamNet.Contains(addrs[0]) {
		t.Fatalf("LookupNetIP = %v, %v", addrs, err)
	}
	if lit, err := o.Resolver.LookupNetIP(context.Background(), "ip", "localhost"); err != nil || slices.Contains(lit, addrs[0]) {
		t.Errorf("unmapped host resolved to %v, %v", lit, err)
	}

	get := func(dialAddr string) string {
		t.Helper()
		c := &http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: o.UpstreamRoots, ServerName: "example.com"},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return o.Dial(ctx, network, dialAddr)
			},
		}}
		resp, err := c.Get("https://example.com/")
		if err != nil {
			t.Fatalf("via %s: %v", dialAddr, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	// The proxy dials the resolved address; the fetch listener dials the name.
	if got := get(net.JoinHostPort(addrs[0].String(), "443")); got != "fake example.com" {
		t.Errorf("dial by address reached %q", got)
	}
	if got := get("example.com:443"); got != "fake example.com" {
		t.Errorf("dial by name reached %q", got)
	}
	short, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := o.Dial(short, "tcp", "192.0.2.200:443"); err == nil {
		t.Error("an unmapped TEST-NET address was redirected")
	}

	// Upstream TLS trusts only the test CA.
	sys, _ := x509.SystemCertPool()
	if sys != nil && o.UpstreamRoots.Equal(sys) {
		t.Error("upstream roots are the system roots")
	}
}

func TestTestUpstreamsStrict(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "strict "+r.Host)
	}))
	defer srv.Close()
	caPath := writeTestCA(t, srv)
	target := srv.Listener.Addr().String()
	env := []string{
		"SCRO_PROXY_DATA_DIR=/tmp/x",
		"SCRO_PROXY_TEST_UPSTREAM=example.com=" + target,
		"SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath,
		"SCRO_PROXY_TEST_UPSTREAM_STRICT=1",
	}
	var log bytes.Buffer
	rest, o, err := TestUpstreams(env, slog.New(slog.NewJSONHandler(&log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rest, []string{"SCRO_PROXY_DATA_DIR=/tmp/x"}) {
		t.Errorf("rest = %v, want test variables stripped", rest)
	}
	if !strings.Contains(log.String(), `"strict":true`) {
		t.Errorf("log = %s, want strict:true", log.String())
	}

	// Mapped host resolves and dials normally.
	addrs, err := o.Resolver.LookupNetIP(context.Background(), "ip", "example.com")
	if err != nil || len(addrs) != 1 || !testUpstreamNet.Contains(addrs[0]) {
		t.Fatalf("mapped LookupNetIP = %v, %v", addrs, err)
	}
	conn, err := o.Dial(context.Background(), "tcp", net.JoinHostPort(addrs[0].String(), "443"))
	if err != nil {
		t.Fatalf("mapped dial by address failed: %v", err)
	}
	conn.Close()
	conn, err = o.Dial(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("mapped dial by name failed: %v", err)
	}
	conn.Close()

	// Unmapped DNS lookups fail closed instead of calling net.DefaultResolver.
	for _, host := range []string{"localhost", "unmapped.example.com"} {
		if got, err := o.Resolver.LookupNetIP(context.Background(), "ip", host); err == nil {
			t.Errorf("strict LookupNetIP(%q) = %v, want error", host, got)
		}
	}

	// Direct dials to unmapped hosts or IPs (even live local listeners) fail closed.
	for _, addr := range []string{target, "192.0.2.200:443", "unmapped.example.com:443", "localhost:443"} {
		if c, err := o.Dial(context.Background(), "tcp", addr); err == nil {
			c.Close()
			t.Errorf("strict Dial(%q) succeeded, want error", addr)
		}
	}
}

func TestTestUpstreamsAbsentWarns(t *testing.T) {
	var log bytes.Buffer
	env := []string{"SCRO_PROXY_DATA_DIR=/tmp/x"}
	rest, o, err := TestUpstreams(env, slog.New(slog.NewJSONHandler(&log, nil)))
	if err != nil || !slices.Equal(rest, env) || o.Resolver != nil || o.Dial != nil || o.UpstreamRoots != nil {
		t.Fatalf("TestUpstreams = %v, %+v, %v", rest, o, err)
	}
	if !strings.Contains(log.String(), "TEST BUILD") {
		t.Errorf("log = %s, want the test build warning", log.String())
	}
}

func TestTestUpstreamsRejects(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	caPath := writeTestCA(t, srv)
	notPEM := filepath.Join(t.TempDir(), "not.pem")
	os.WriteFile(notPEM, []byte("hello"), 0o600)
	var many []string
	for i := range maxTestUpstreams + 1 {
		many = append(many, fmt.Sprintf("h%d.test=127.0.0.1:1", i))
	}
	for name, env := range map[string][]string{
		"spec without CA":   {"SCRO_PROXY_TEST_UPSTREAM=a.test=127.0.0.1:1"},
		"CA without spec":   {"SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath},
		"duplicate var":     {"SCRO_PROXY_TEST_UPSTREAM=a.test=127.0.0.1:1", "SCRO_PROXY_TEST_UPSTREAM=b.test=127.0.0.1:1", "SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath},
		"empty spec":        {"SCRO_PROXY_TEST_UPSTREAM=", "SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath},
		"no equals":         {"SCRO_PROXY_TEST_UPSTREAM=a.test", "SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath},
		"uppercase host":    {"SCRO_PROXY_TEST_UPSTREAM=A.test=127.0.0.1:1", "SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath},
		"IP host":           {"SCRO_PROXY_TEST_UPSTREAM=10.0.0.1=127.0.0.1:1", "SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath},
		"host with port":    {"SCRO_PROXY_TEST_UPSTREAM=a.test:443=127.0.0.1:1", "SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath},
		"duplicate host":    {"SCRO_PROXY_TEST_UPSTREAM=a.test=127.0.0.1:1,a.test=127.0.0.1:2", "SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath},
		"name target":       {"SCRO_PROXY_TEST_UPSTREAM=a.test=localhost:1", "SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath},
		"port zero":         {"SCRO_PROXY_TEST_UPSTREAM=a.test=127.0.0.1:0", "SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath},
		"missing CA file":   {"SCRO_PROXY_TEST_UPSTREAM=a.test=127.0.0.1:1", "SCRO_PROXY_TEST_UPSTREAM_CA=/nonexistent.pem"},
		"CA file not PEM":   {"SCRO_PROXY_TEST_UPSTREAM=a.test=127.0.0.1:1", "SCRO_PROXY_TEST_UPSTREAM_CA=" + notPEM},
		"too many hosts":    {"SCRO_PROXY_TEST_UPSTREAM=" + strings.Join(many, ","), "SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath},
		"trailing comma":    {"SCRO_PROXY_TEST_UPSTREAM=a.test=127.0.0.1:1,", "SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath},
		"leading dot host":  {"SCRO_PROXY_TEST_UPSTREAM=.a.test=127.0.0.1:1", "SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath},
		"strict without up": {"SCRO_PROXY_TEST_UPSTREAM_STRICT=1"},
		"strict bad value":  {"SCRO_PROXY_TEST_UPSTREAM=a.test=127.0.0.1:1", "SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath, "SCRO_PROXY_TEST_UPSTREAM_STRICT=true"},
		"strict zero":       {"SCRO_PROXY_TEST_UPSTREAM=a.test=127.0.0.1:1", "SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath, "SCRO_PROXY_TEST_UPSTREAM_STRICT=0"},
		"duplicate strict":  {"SCRO_PROXY_TEST_UPSTREAM=a.test=127.0.0.1:1", "SCRO_PROXY_TEST_UPSTREAM_CA=" + caPath, "SCRO_PROXY_TEST_UPSTREAM_STRICT=1", "SCRO_PROXY_TEST_UPSTREAM_STRICT=1"},
	} {
		if _, _, err := TestUpstreams(env, slog.New(slog.NewJSONHandler(io.Discard, nil))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
