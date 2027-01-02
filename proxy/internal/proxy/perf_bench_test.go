package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func newBenchProxy(b *testing.B, cred store.Credential, secret []byte, body []byte) (*Proxy, *session, string, func()) {
	b.Helper()
	host := cred.Inject[0].Host
	upCA, err := ca.LoadOrCreate(b.TempDir(), nil)
	if err != nil {
		b.Fatal(err)
	}
	upLeaf, err := upCA.Leaf(host)
	if err != nil {
		b.Fatal(err)
	}
	upRoots := x509.NewCertPool()
	upRoots.AppendCertsFromPEM(upCA.PEM())
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	up.TLS = &tls.Config{Certificates: []tls.Certificate{*upLeaf}, MinVersion: tls.VersionTLS12}
	up.StartTLS()
	upURL, err := url.Parse(up.URL)
	if err != nil {
		b.Fatal(err)
	}
	upAddr := upURL.Host

	testCA, err := ca.LoadOrCreate(b.TempDir(), nil)
	if err != nil {
		b.Fatal(err)
	}
	tokSecret := []byte("bench-token-secret-0123456789abcdef")
	tokHash := sha256.Sum256(tokSecret)
	tok := store.Token{
		ID:          "tok-bench",
		AgentID:     "bench-agent",
		SecretHash:  tokHash[:],
		Credentials: []string{cred.ID},
		SourceCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		ExpiresAt:   time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	st := &fakeState{
		tokens:   map[string]store.Token{tok.ID: tok},
		creds:    []store.Credential{cred},
		secrets:  map[string][]byte{cred.ID: secret},
		unlocked: true,
	}
	px, err := New(Config{
		CA:            testCA,
		Tokens:        st,
		Credentials:   st,
		Vault:         st,
		GateTimeout:   5 * time.Second,
		UpstreamRoots: upRoots,
		Resolver:      fakeResolver{host: netip.MustParseAddr("127.0.0.1")},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, upAddr)
		},
		IsPublic: func(netip.Addr) bool { return true },
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		b.Fatal(err)
	}
	clientConn, serverConn := net.Pipe()
	s := &session{
		caller: caller{
			tokenID: tok.ID,
			secret:  tokSecret,
			addr:    netip.MustParseAddr("127.0.0.1"),
			agentID: tok.AgentID,
		},
		host:    host + ":443",
		name:    host,
		urlHost: host,
		route:   routeCredentialed,
		window:  px.window.Load(),
		watch:   &clientWatch{conn: serverConn, br: bufio.NewReader(serverConn)},
	}
	return px, s, host, func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
		_ = px.Close()
		up.Close()
	}
}

func BenchmarkServeCredentialedBearer(b *testing.B) {
	secret := []byte("sk-bench-0123456789abcdefghijklmnopqrstuvwxyz")
	cred := store.Credential{
		ID:         "openai-bench",
		Ciphertext: []byte("ct-bearer-bench-01"),
		Allow:      []allowlist.Rule{{Host: "api.example.test", Methods: []string{"GET"}, Path: "/**"}},
		Deny:       []allowlist.Rule{},
		Inject:     []store.Injection{{Host: "api.example.test", Scheme: store.SchemeBearer}},
		MAC:        make([]byte, 32),
	}
	payload := bytes.Repeat([]byte(`{"ok":true,"data":"ordinary upstream response body line"}`+"\n"), 256)
	px, s, host, cleanup := newBenchProxy(b, cred, secret, payload)
	defer cleanup()

	var outBuf bytes.Buffer
	bw := bufio.NewWriterSize(&outBuf, 64<<10)
	ctx := context.Background()

	// Warm connection pool.
	req, _ := http.NewRequest(http.MethodGet, "https://"+host+"/v1/models", nil)
	req.RequestURI = "/v1/models"
	req.Host = host
	if !px.serveRequest(ctx, bw, req, s) {
		b.Fatalf("warmup request failed: %s", outBuf.String())
	}
	s.watch.stop()
	if err := bw.Flush(); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for b.Loop() {
		outBuf.Reset()
		bw.Reset(&outBuf)
		req, _ := http.NewRequest(http.MethodGet, "https://"+host+"/v1/models", nil)
		req.RequestURI = "/v1/models"
		req.Host = host
		if !px.serveRequest(ctx, bw, req, s) {
			b.Fatalf("request failed: %s", outBuf.String())
		}
		s.watch.stop()
		if err := bw.Flush(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkServeCredentialedMultiField(b *testing.B) {
	secret := []byte(`{"key":"ak-0123456789abcdef0123456789","secret":"sk-fedcba9876543210fedcba9876543210"}`)
	cred := store.Credential{
		ID:         "custom-bench",
		Ciphertext: []byte("ct-fields-bench-01"),
		Allow:      []allowlist.Rule{{Host: "api.example.test", Methods: []string{"GET"}, Path: "/**"}},
		Deny:       []allowlist.Rule{},
		Fields: []store.Field{
			{Name: "key", Kind: store.FieldSecret},
			{Name: "secret", Kind: store.FieldSecret},
		},
		Inject: []store.Injection{{
			Host:   "api.example.test",
			Scheme: store.SchemeFields,
			Place: []store.Placement{
				{In: store.PlaceHeader, Name: "X-Key", Value: "{key}"},
				{In: store.PlaceBasic, Value: "{key}:{secret}"},
			},
		}},
		MAC: make([]byte, 32),
	}
	payload := bytes.Repeat([]byte(`{"ok":true,"data":"ordinary upstream response body line"}`+"\n"), 256)
	px, s, host, cleanup := newBenchProxy(b, cred, secret, payload)
	defer cleanup()

	var outBuf bytes.Buffer
	bw := bufio.NewWriterSize(&outBuf, 64<<10)
	ctx := context.Background()

	req, _ := http.NewRequest(http.MethodGet, "https://"+host+"/v1/items", nil)
	req.RequestURI = "/v1/items"
	req.Host = host
	if !px.serveRequest(ctx, bw, req, s) {
		b.Fatalf("warmup request failed: %s", outBuf.String())
	}
	s.watch.stop()
	if err := bw.Flush(); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for b.Loop() {
		outBuf.Reset()
		bw.Reset(&outBuf)
		req, _ := http.NewRequest(http.MethodGet, "https://"+host+"/v1/items", nil)
		req.RequestURI = "/v1/items"
		req.Host = host
		if !px.serveRequest(ctx, bw, req, s) {
			b.Fatalf("request failed: %s", outBuf.String())
		}
		s.watch.stop()
		if err := bw.Flush(); err != nil {
			b.Fatal(err)
		}
	}
}
