package proxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/blocks"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func generateP256Key(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return priv, spki
}

func dialProxyTLS(t *testing.T, h *harness, maxVersion uint16, nextProtos []string) *tls.Conn {
	t.Helper()
	conn, err := tls.Dial("tcp", h.proxyAddr, &tls.Config{
		RootCAs:    h.brokerRoots,
		ServerName: "127.0.0.1",
		MinVersion: tls.VersionTLS12,
		MaxVersion: maxVersion,
		NextProtos: nextProtos,
	})
	if err != nil {
		t.Fatalf("tls.Dial proxy: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func ekmOf(t *testing.T, c *tls.Conn) []byte {
	t.Helper()
	cs := c.ConnectionState()
	ekm, err := cs.ExportKeyingMaterial(KeyProofExporterLabel, nil, KeyProofExporterLen)
	if err != nil {
		t.Fatalf("ExportKeyingMaterial: %v", err)
	}
	return ekm
}

func connectWithProof(t *testing.T, conn *tls.Conn, target, user, token, proof string) (int, string, *bufio.Reader) {
	t.Helper()
	auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + token))
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n", target, target, auth)
	if proof != "" {
		fmt.Fprintf(&b, "%s: %s\r\n", KeyProofHeader, proof)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	var body []byte
	if resp.StatusCode != http.StatusOK {
		body, _ = io.ReadAll(resp.Body)
	}
	resp.Body.Close()
	return resp.StatusCode, string(body), br
}

func hostNameOf(hp string) string {
	host, _, err := net.SplitHostPort(hp)
	if err != nil {
		return hp
	}
	return host
}

func TestKeyProofEnforcedAndReplayBlocked(t *testing.T) {
	t.Parallel()
	priv, spki := generateP256Key(t)
	otherPriv, _ := generateP256Key(t)
	h := newHarness(t, func(cfg *Config) {
		cfg.TLS = true
	})
	h.setToken(func(tok *store.Token) {
		tok.PublicKey = spki
		tok.KeyTier = store.KeyTierSecureEnclave
		tok.SourceCIDRs = nil
		tok.BindFirstUse = false
	})

	// 1. Missing Scro-Key-Proof fails closed (407) even for blind tunnels while locked.
	h.state.setUnlocked(false)
	c1 := dialProxyTLS(t, h, tls.VersionTLS13, []string{"http/1.1"})
	status, body, _ := connectWithProof(t, c1, "example.com:443", agentID, h.token, "")
	if status != http.StatusProxyAuthRequired || !strings.Contains(body, "enrolled machine key") {
		t.Fatalf("missing proof while locked = %d %q, want 407 key proof refusal", status, body)
	}
	h.state.setUnlocked(true)

	// 2. Wrong signing key fails closed (407).
	c2 := dialProxyTLS(t, h, tls.VersionTLS13, []string{"http/1.1"})
	ekm2 := ekmOf(t, c2)
	wrongProof, err := SignKeyProof(otherPriv, ekm2, h.tokenID, agentID, h.ghHost, nil)
	if err != nil {
		t.Fatal(err)
	}
	status, body, _ = connectWithProof(t, c2, h.ghHost, agentID, h.token, wrongProof)
	if status != http.StatusProxyAuthRequired || !strings.Contains(body, "enrolled machine key") {
		t.Fatalf("wrong key proof = %d %q, want 407", status, body)
	}

	// 3. Cross-TLS-connection replay (valid proof from c2's EKM sent on c3) fails closed (407).
	validForC2, err := SignKeyProof(priv, ekm2, h.tokenID, agentID, h.ghHost, nil)
	if err != nil {
		t.Fatal(err)
	}
	c3 := dialProxyTLS(t, h, tls.VersionTLS13, []string{"http/1.1"})
	status, body, _ = connectWithProof(t, c3, h.ghHost, agentID, h.token, validForC2)
	if status != http.StatusProxyAuthRequired {
		t.Fatalf("cross-connection EKM replay = %d %q, want 407", status, body)
	}

	// 4. TLS 1.2 fails closed (407).
	c12 := dialProxyTLS(t, h, tls.VersionTLS12, []string{"http/1.1"})
	status, _, _ = connectWithProof(t, c12, h.ghHost, agentID, h.token, validForC2)
	if status != http.StatusProxyAuthRequired {
		t.Fatalf("TLS 1.2 key proof = %d, want 407", status)
	}

	// 5. D128 keep-open 407 retry on the SAME TLS 1.3 connection preserves EKM!
	cRetry := dialProxyTLS(t, h, tls.VersionTLS13, []string{"http/1.1"})
	status, _, _ = connectWithProof(t, cRetry, h.ghHost, agentID, h.token, "")
	if status != http.StatusProxyAuthRequired {
		t.Fatalf("first unauthenticated CONNECT = %d, want 407", status)
	}
	ekmRetry := ekmOf(t, cRetry)
	retryProof, err := SignKeyProof(priv, ekmRetry, h.tokenID, agentID, h.ghHost, nil)
	if err != nil {
		t.Fatal(err)
	}
	status, _, brRetry := connectWithProof(t, cRetry, h.ghHost, agentID, h.token, retryProof)
	if status != http.StatusOK {
		t.Fatalf("D128 retry with valid proof on kept-open TLS 1.3 conn = %d, want 200", status)
	}
	inner := tls.Client(&bufferedConn{Conn: cRetry, r: brRetry}, &tls.Config{RootCAs: h.brokerRoots, ServerName: hostNameOf(h.ghHost)})
	if err := inner.Handshake(); err != nil {
		t.Fatalf("inner TLS handshake: %v", err)
	}
	fmt.Fprintf(inner, "GET /user HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer scro-gh\r\nConnection: close\r\n\r\n", h.ghHost)
	res := readResult(t, bufio.NewReader(inner), http.MethodGet)
	if res.status != http.StatusOK {
		t.Fatalf("inner GET /user = %d %q", res.status, res.body)
	}
}

func TestKeyProofSessionClaimsAttenuationAndGroupBlocks(t *testing.T) {
	t.Parallel()
	priv, spki := generateP256Key(t)
	blockDir := t.TempDir()
	bl, err := blocks.Open(blockDir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(cfg *Config) {
		cfg.TLS = true
		cfg.Blocks = bl
	})
	h.state.mu.Lock()
	h.state.creds = append(h.state.creds, store.Credential{
		ID:          "second-cred",
		Allow:       []allowlist.Rule{{Host: h.ghHost, Methods: []string{"GET"}, Path: "/second"}},
		Inject:      []store.Injection{{Host: h.ghHost, Scheme: store.SchemeBearer}},
		Placeholder: "scro-second",
	})
	h.state.secrets["second-cred"] = []byte("real-second-secret")
	h.state.mu.Unlock()
	h.setToken(func(tok *store.Token) {
		tok.PublicKey = spki
		tok.KeyTier = store.KeyTierForwarder
		tok.SourceCIDRs = nil
		tok.BindFirstUse = false
		tok.Credentials = []string{"github-main", "github-gated", "second-cred"}
	})

	var gotAuth map[string]any
	h.setAuthorize(func(w http.ResponseWriter, r *http.Request, req map[string]any) {
		gotAuth = req
		allowAuthorize(w, r, req)
	})

	doInner := func(claims *KeyProofClaims, path string) result {
		c := dialProxyTLS(t, h, tls.VersionTLS13, []string{"http/1.1"})
		ekm := ekmOf(t, c)
		proof, err := SignKeyProof(priv, ekm, h.tokenID, agentID, h.ghHost, claims)
		if err != nil {
			t.Fatal(err)
		}
		st, body, br := connectWithProof(t, c, h.ghHost, agentID, h.token, proof)
		if st != http.StatusOK {
			t.Fatalf("CONNECT = %d %q", st, body)
		}
		inner := tls.Client(&bufferedConn{Conn: c, r: br}, &tls.Config{RootCAs: h.brokerRoots, ServerName: hostNameOf(h.ghHost)})
		if err := inner.Handshake(); err != nil {
			t.Fatalf("inner handshake: %v", err)
		}
		fmt.Fprintf(inner, "GET %s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer scro-gh\r\nConnection: close\r\n\r\n", path, h.ghHost)
		return readResult(t, bufio.NewReader(inner), http.MethodGet)
	}

	allowedGated := []string{"github-gated"}
	claims := &KeyProofClaims{
		InstanceSuffix:       "g_swarm1/m_w1",
		AllowedCredentialIDs: &allowedGated,
		ExpiresAt:            h.clock().Add(10 * time.Minute).Unix(),
		DisplayHint:          "worker-1",
	}
	res := doInner(claims, "/gated/check")
	if res.status != http.StatusOK {
		t.Fatalf("allowed gated call = %d %q", res.status, res.body)
	}
	wantInstance := "fw:" + h.tokenID + ":g_swarm1/m_w1"
	if gotAuth["instance_id"] != wantInstance || gotAuth["display_hint"] != "worker-1" {
		t.Fatalf("authorize got instance_id=%v display_hint=%v, want %s / worker-1", gotAuth["instance_id"], gotAuth["display_hint"], wantInstance)
	}

	// Attenuated session cannot use github-main (excluded by AllowedCredentialIDs).
	res = doInner(claims, "/user")
	if res.status != http.StatusForbidden {
		t.Fatalf("excluded credential call = %d %q, want 403", res.status, res.body)
	}

	// Explicit empty AllowedCredentialIDs (&[]string{}) denies EVERY credential (never widens to unrestricted).
	emptyCreds := []string{}
	zeroClaims := &KeyProofClaims{
		InstanceSuffix:       "g_zero/m_1",
		AllowedCredentialIDs: &emptyCreds,
		ExpiresAt:            h.clock().Add(10 * time.Minute).Unix(),
	}
	res = doInner(zeroClaims, "/gated/check")
	if res.status != http.StatusForbidden {
		t.Fatalf("empty allowed_credential_ids call = %d %q, want 403", res.status, res.body)
	}

	// Expired session claims fail closed at CONNECT (407).
	expiredClaims := &KeyProofClaims{
		InstanceSuffix: "g_exp1/m_1",
		ExpiresAt:      h.clock().Add(-time.Minute).Unix(),
	}
	cExp := dialProxyTLS(t, h, tls.VersionTLS13, []string{"http/1.1"})
	expProof, err := SignKeyProof(priv, ekmOf(t, cExp), h.tokenID, agentID, h.ghHost, expiredClaims)
	if err != nil {
		t.Fatal(err)
	}
	if st, _, _ := connectWithProof(t, cExp, h.ghHost, agentID, h.token, expProof); st != http.StatusProxyAuthRequired {
		t.Fatalf("expired session CONNECT = %d, want 407", st)
	}

	// ActiveSessions recorded the session for Vault Machine card Block modal.
	active := h.proxy.ActiveSessions(agentID)
	if len(active) < 1 || active[0].GroupID != "fw:"+h.tokenID+":g_zero" && active[0].GroupID != "fw:"+h.tokenID+":g_swarm1" {
		t.Fatalf("ActiveSessions = %+v", active)
	}

	// Explicit group block selector fw:<tok>:g_swarm1/* blocks g_swarm1/m_w1, but NOT g_other.
	if _, err := bl.Start(agentID, "fw:"+h.tokenID+":g_swarm1/*"); err != nil {
		t.Fatal(err)
	}
	res = doInner(claims, "/gated/check")
	if res.status != http.StatusForbidden || !strings.Contains(res.body, "blocked") {
		t.Fatalf("group-blocked member = %d %q, want 403 blocked", res.status, res.body)
	}
	otherClaims := &KeyProofClaims{InstanceSuffix: "g_other/m_w1"}
	res = doInner(otherClaims, "/gated/check")
	if res.status != http.StatusOK {
		t.Fatalf("other group should not be blocked = %d %q", res.status, res.body)
	}
}

func TestHTTP2ConnectMultiplexingWithSingleKeyProof(t *testing.T) {
	t.Parallel()
	priv, spki := generateP256Key(t)
	h := newHarness(t, func(cfg *Config) {
		cfg.TLS = true
	})
	h.setToken(func(tok *store.Token) {
		tok.PublicKey = spki
		tok.KeyTier = store.KeyTierSecureEnclave
		tok.SourceCIDRs = nil
		tok.BindFirstUse = false
	})

	rawTLS := dialProxyTLS(t, h, tls.VersionTLS13, []string{"h2"})
	if rawTLS.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatalf("negotiated protocol = %q, want h2", rawTLS.ConnectionState().NegotiatedProtocol)
	}
	ekm := ekmOf(t, rawTLS)
	muxProof, err := SignKeyProof(priv, ekm, h.tokenID, agentID, KeyProofH2MuxTarget, &KeyProofClaims{
		InstanceSuffix: "g_h2mux/m_1",
	})
	if err != nil {
		t.Fatal(err)
	}
	var dialMu sync.Mutex
	dialed := false
	h2Tr := &http.Transport{
		ForceAttemptHTTP2: true,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialMu.Lock()
			defer dialMu.Unlock()
			if dialed {
				return nil, fmt.Errorf("expected single reused H2 connection")
			}
			dialed = true
			return rawTLS, nil
		},
	}
	defer h2Tr.CloseIdleConnections()

	// Warm up connection with first stream, then run 3 concurrent streams on the same H2 connection.
	runOne := func() error {
		pr, pw := io.Pipe()
		defer pw.Close()
		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Scheme: "https", Host: h.ghHost},
			Host:   h.ghHost,
			Header: http.Header{
				"Proxy-Authorization": []string{"Basic " + base64.StdEncoding.EncodeToString([]byte(agentID+":"+h.token))},
				KeyProofHeader:        []string{muxProof},
			},
			Body: pr,
		}
		resp, err := h2Tr.RoundTrip(req)
		if err != nil {
			return fmt.Errorf("CONNECT RoundTrip: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("CONNECT status = %d, want 200", resp.StatusCode)
		}
		streamConn := &pipeConn{r: resp.Body, w: pw}
		inner := tls.Client(streamConn, &tls.Config{RootCAs: h.brokerRoots, ServerName: hostNameOf(h.ghHost)})
		if err := inner.Handshake(); err != nil {
			return fmt.Errorf("inner TLS: %w", err)
		}
		defer inner.Close()
		fmt.Fprintf(inner, "GET /user HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer scro-gh\r\nConnection: close\r\n\r\n", h.ghHost)
		res := readResult(t, bufio.NewReader(inner), http.MethodGet)
		if res.status != http.StatusOK {
			return fmt.Errorf("GET /user = %d %q", res.status, res.body)
		}
		return nil
	}
	if err := runOne(); err != nil {
		t.Fatalf("warmup H2 stream: %v", err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := runOne(); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

type pipeConn struct {
	r io.ReadCloser
	w io.WriteCloser
}

func (p *pipeConn) Read(b []byte) (int, error)       { return p.r.Read(b) }
func (p *pipeConn) Write(b []byte) (int, error)      { return p.w.Write(b) }
func (p *pipeConn) Close() error                     { _ = p.w.Close(); return p.r.Close() }
func (p *pipeConn) LocalAddr() net.Addr              { return h2Addr("local") }
func (p *pipeConn) RemoteAddr() net.Addr             { return h2Addr("remote") }
func (p *pipeConn) SetDeadline(time.Time) error      { return nil }
func (p *pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (p *pipeConn) SetWriteDeadline(time.Time) error { return nil }

type fakeEnrollHandler struct {
	gotPeer netip.Addr
}

func (f *fakeEnrollHandler) ServeEnrollHTTP(w http.ResponseWriter, r *http.Request, peer netip.Addr) {
	f.gotPeer = peer
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true,"path":"` + r.URL.Path + `"}`))
}

func TestKeyProofAncestorBlockAndProxyEnroll(t *testing.T) {
	t.Parallel()
	priv, spki := generateP256Key(t)
	enroll := &fakeEnrollHandler{}
	blk, err := blocks.Open(t.TempDir(), func() time.Time { return time.Now() })
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(cfg *Config) {
		cfg.TLS = true
		cfg.Blocks = blk
		cfg.EnrollHandler = enroll
	})
	h.setToken(func(tok *store.Token) {
		tok.PublicKey = spki
		tok.KeyTier = store.KeyTierForwarder
		tok.SourceCIDRs = nil
		tok.BindFirstUse = false
	})

	// Block ancestor group fw:<tok>:g_parent/* — isolated child g_child carrying
	// ancestor_suffixes: ["g_parent/m_w1"] must be refused with 403.
	if _, err := blk.Start(agentID, "fw:"+h.tokenID+":g_parent/*"); err != nil {
		t.Fatal(err)
	}
	conn := dialProxyTLS(t, h, tls.VersionTLS13, []string{"http/1.1"})
	defer conn.Close()
	proof, err := SignKeyProof(priv, ekmOf(t, conn), h.tokenID, agentID, h.ghHost, &KeyProofClaims{
		InstanceSuffix:   "g_child",
		AncestorSuffixes: []string{"g_parent/m_w1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, body, br := connectWithProof(t, conn, h.ghHost, agentID, h.token, proof)
	if status != http.StatusOK {
		t.Fatalf("CONNECT = %d %q", status, body)
	}
	inner := tls.Client(&bufferedConn{Conn: conn, r: br}, &tls.Config{RootCAs: h.brokerRoots, ServerName: hostNameOf(h.ghHost)})
	if err := inner.Handshake(); err != nil {
		t.Fatal(err)
	}
	defer inner.Close()
	fmt.Fprintf(inner, "GET /user HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer scro-gh\r\nConnection: close\r\n\r\n", h.ghHost)
	if res := readResult(t, bufio.NewReader(inner), http.MethodGet); res.status != http.StatusForbidden || !strings.Contains(res.body, "blocked") {
		t.Fatalf("child under blocked ancestor = %d %q, want 403 blocked", res.status, res.body)
	}

	// :8080 routeEnroll over scro.agent allows GET /v1/machine-offers/challenge
	// and refuses non-enrollment paths such as /v1/tokens.
	eConn := dialProxyTLS(t, h, tls.VersionTLS13, []string{"http/1.1"})
	defer eConn.Close()
	status, body, eBr := connectWithProof(t, eConn, "scro.agent:443", "enroll", "offer", "")
	if status != http.StatusOK {
		t.Fatalf("enroll CONNECT = %d %q", status, body)
	}
	eInner := tls.Client(&bufferedConn{Conn: eConn, r: eBr}, &tls.Config{RootCAs: h.brokerRoots, ServerName: "scro.agent"})
	if err := eInner.Handshake(); err != nil {
		t.Fatal(err)
	}
	defer eInner.Close()
	fmt.Fprintf(eInner, "GET /v1/machine-offers/challenge HTTP/1.1\r\nHost: scro.agent\r\nConnection: close\r\n\r\n")
	if res := readResult(t, bufio.NewReader(eInner), http.MethodGet); res.status != http.StatusOK || !strings.Contains(res.body, "/v1/machine-offers/challenge") {
		t.Fatalf("enroll challenge over :8080 = %d %q", res.status, res.body)
	}
	if !enroll.gotPeer.IsValid() {
		t.Fatal("expected verified peer IP on ServeEnrollHTTP")
	}

	// Non-enrollment route on enroll:offer tunnel is refused 404.
	eConn2 := dialProxyTLS(t, h, tls.VersionTLS13, []string{"http/1.1"})
	defer eConn2.Close()
	status, body, eBr2 := connectWithProof(t, eConn2, "scro.agent:443", "enroll", "offer", "")
	if status != http.StatusOK {
		t.Fatalf("enroll CONNECT 2 = %d %q", status, body)
	}
	eInner2 := tls.Client(&bufferedConn{Conn: eConn2, r: eBr2}, &tls.Config{RootCAs: h.brokerRoots, ServerName: "scro.agent"})
	if err := eInner2.Handshake(); err != nil {
		t.Fatal(err)
	}
	defer eInner2.Close()
	fmt.Fprintf(eInner2, "GET /v1/tokens HTTP/1.1\r\nHost: scro.agent\r\nConnection: close\r\n\r\n")
	if res := readResult(t, bufio.NewReader(eInner2), http.MethodGet); res.status != http.StatusNotFound {
		t.Fatalf("non-enroll path over :8080 = %d %q, want 404", res.status, res.body)
	}
}
