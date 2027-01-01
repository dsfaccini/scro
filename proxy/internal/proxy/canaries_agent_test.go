package proxy

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/canaries"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func signTestForwarderRPC(t *testing.T, priv *ecdsa.PrivateKey, method, path, ts, nonceHex string, body []byte) string {
	t.Helper()
	msg := ForwarderCanaryRPCMessage(method, path, ts, nonceHex, body)
	sum := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return base64.RawURLEncoding.EncodeToString(sig)
}

func TestForwarderCanaryRoutesRequireRootMachineKeyAndInnerSignature(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	mgr, err := canaries.Open(canaries.Options{DataDir: t.TempDir(), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{
		cfg: Config{
			Now:               func() time.Time { return now },
			CanaryDecoys:      mgr,
			CanaryReplayCache: newCanaryRPCReplayCache(),
		},
		log: slog.New(slog.DiscardHandler),
	}

	body := `{"surface":"local_forwarder","hmac_tag":"` + strings.Repeat("a", 64) + `","generation":1}`
	callRaw := func(tok store.Token, s *session, path, payload string, signPriv *ecdsa.PrivateKey, tsOverride, nonceOverride string) string {
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(payload))
		if signPriv != nil {
			ts := tsOverride
			if ts == "" {
				ts = strconv.FormatInt(now.Unix(), 10)
			}
			nonce := nonceOverride
			if nonce == "" {
				nonce = strings.Repeat("1", 32)
			}
			req.Header.Set(forwarderTimestampHeader, ts)
			req.Header.Set(forwarderNonceHeader, nonce)
			req.Header.Set(forwarderSignatureHeader, signTestForwarderRPC(t, signPriv, http.MethodPost, path, ts, nonce, []byte(payload)))
		}
		p.serveForwarderCanary(bw, req, s, tok, requestLog{method: http.MethodPost, path: path})
		_ = bw.Flush()
		return buf.String()
	}

	rootTok := store.Token{ID: "tokAAAAAAAA", AgentID: "m1", PublicKey: spki}
	rootSess := &session{caller: caller{keyProofVerified: true}}

	// Unbound token rejected 403.
	if resp := callRaw(store.Token{ID: "tokAAAAAAAA", AgentID: "m1"}, &session{}, forwarderCanaryPreparePath, body, priv, "", strings.Repeat("0", 32)); !strings.Contains(resp, "403 Forbidden") {
		t.Fatalf("unbound token must get 403, got: %s", resp)
	}
	// Subsession token rejected 403.
	empty := []string{}
	if resp := callRaw(rootTok, &session{caller: caller{keyProofVerified: true, isSubsession: true, allowedCredIDs: &empty}}, forwarderCanaryPreparePath, body, priv, "", strings.Repeat("2", 32)); !strings.Contains(resp, "403 Forbidden") {
		t.Fatalf("subsession token must get 403, got: %s", resp)
	}
	// Missing inner signature (forwarder CONNECT tunnel impersonation) rejected 403.
	if resp := callRaw(rootTok, rootSess, forwarderCanaryPreparePath, body, nil, "", ""); !strings.Contains(resp, "403 Forbidden") {
		t.Fatalf("missing inner signature must get 403, got: %s", resp)
	}
	// Wrong inner signing key rejected 403.
	if resp := callRaw(rootTok, rootSess, forwarderCanaryPreparePath, body, otherPriv, "", strings.Repeat("3", 32)); !strings.Contains(resp, "403 Forbidden") {
		t.Fatalf("wrong inner signing key must get 403, got: %s", resp)
	}
	// Stale timestamp (> 300s) rejected 403.
	if resp := callRaw(rootTok, rootSess, forwarderCanaryPreparePath, body, priv, strconv.FormatInt(now.Unix()-301, 10), strings.Repeat("4", 32)); !strings.Contains(resp, "403 Forbidden") {
		t.Fatalf("stale timestamp must get 403, got: %s", resp)
	}
	// Valid root key-bound token + valid inner signature accepted 200.
	validNonce := strings.Repeat("5", 32)
	if resp := callRaw(rootTok, rootSess, forwarderCanaryPreparePath, body, priv, "", validNonce); !strings.Contains(resp, "200 OK") {
		t.Fatalf("root key-bound token with valid signature must get 200, got: %s", resp)
	}
	// Replayed nonce rejected 403.
	if resp := callRaw(rootTok, rootSess, forwarderCanaryPreparePath, body, priv, "", validNonce); !strings.Contains(resp, "403 Forbidden") {
		t.Fatalf("replayed nonce must get 403, got: %s", resp)
	}
	// UpdateHealth error propagates as 404 (never silent 200).
	unknownStatusBody := `{"items":[{"canary_id":"can_missing","health":"healthy"}]}`
	if resp := callRaw(rootTok, rootSess, forwarderCanaryStatusPath, unknownStatusBody, priv, "", strings.Repeat("6", 32)); !strings.Contains(resp, "404 Not Found") {
		t.Fatalf("unknown canary status update must get 404, got: %s", resp)
	}
	// Server-side sampling for proxy_connect and proxy_http_header returns decoy_value once.
	sampleTokResp := callRaw(rootTok, rootSess, forwarderCanaryPreparePath, `{"surface":"proxy_connect"}`, priv, "", strings.Repeat("7", 32))
	if !strings.Contains(sampleTokResp, "200 OK") || !strings.Contains(sampleTokResp, `"decoy_value":"scro_`) {
		t.Fatalf("expected server-sampled proxy_connect decoy_value, got: %s", sampleTokResp)
	}
	samplePhResp := callRaw(rootTok, rootSess, forwarderCanaryPreparePath, `{"surface":"proxy_http_header","preset":"gemini"}`, priv, "", strings.Repeat("8", 32))
	if !strings.Contains(samplePhResp, "200 OK") || !strings.Contains(samplePhResp, `"decoy_value":"scro-gemini-`) {
		t.Fatalf("expected server-sampled proxy_http_header decoy_value, got: %s", samplePhResp)
	}
	// bump_generation on canary-retire advances generation and retires prior entries.
	bumpResp := callRaw(rootTok, rootSess, forwarderCanaryRetirePath, `{"canary_id":"","bump_generation":true}`, priv, "", strings.Repeat("9", 32))
	if !strings.Contains(bumpResp, "200 OK") || !strings.Contains(bumpResp, `"token_generation":2`) {
		t.Fatalf("expected token_generation 2 from bump_generation retire, got: %s", bumpResp)
	}
}

func TestExtractAuthCandidatesCoversPresetAndCustomHeaders(t *testing.T) {
	cases := []struct {
		name  string
		hdr   http.Header
		extra []string
		want  string
	}{
		{"gemini x-goog-api-key", http.Header{"X-Goog-Api-Key": {"scro-gemini-abcdefgh"}}, nil, "scro-gemini-abcdefgh"},
		{"elevenlabs xi-api-key", http.Header{"Xi-Api-Key": {"scro-eleven-abcdefgh"}}, nil, "scro-eleven-abcdefgh"},
		{"railway project-access-token", http.Header{"Project-Access-Token": {"scro-rw-abcdefgh"}}, nil, "scro-rw-abcdefgh"},
		{"cf-access-client-secret", http.Header{"Cf-Access-Client-Secret": {"scro-cf-abcdefgh"}}, nil, "scro-cf-abcdefgh"},
		{"configured scheme header", http.Header{"X-Custom-Auth": {"scro-custom-abcdefgh"}}, []string{"X-Custom-Auth"}, "scro-custom-abcdefgh"},
		{"marker token in arbitrary header", http.Header{"X-Arbitrary-Token": {"scro-arb-abcdefgh"}}, nil, "scro-arb-abcdefgh"},
		{"bearer prefix on non-auth header", http.Header{"X-Custom-Token": {"Bearer scro-br-abcdefgh"}}, []string{"X-Custom-Token"}, "scro-br-abcdefgh"},
		{"token prefix on non-auth header", http.Header{"X-Custom-Token": {"Token scro-tk-abcdefgh"}}, []string{"X-Custom-Token"}, "scro-tk-abcdefgh"},
		{"key prefix on non-auth header", http.Header{"X-Custom-Token": {"Key scro-key-abcdefgh"}}, []string{"X-Custom-Token"}, "scro-key-abcdefgh"},
		{"flyv1 prefix on non-auth header", http.Header{"X-Custom-Token": {"FlyV1 scro-fly-abcdefgh"}}, []string{"X-Custom-Token"}, "scro-fly-abcdefgh"},
		{"basic username", http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("scro-basic-abcdefgh:ignored"))}}, nil, "scro-basic-abcdefgh"},
	}
	for _, tc := range cases {
		got := extractAuthCandidates(tc.hdr, tc.extra...)
		if !slices.Contains(got, tc.want) {
			t.Fatalf("%s: expected candidates to include %q, got %v", tc.name, tc.want, got)
		}
	}
}

func TestPlaceholderAndTokenDecoyStealthResponsesAndLatency(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	mgr, err := canaries.Open(canaries.Options{DataDir: t.TempDir(), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	// Enroll a placeholder decoy and test stealth 401 before upstream/gate.
	ph, err := mgr.SamplePlaceholderDecoy("openai", nil)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := mgr.RegisterPrepared("tokAAAAAAAA", "m1", canaries.SurfaceProxyHTTPHeader, canaries.PlaceholderDecoyTag(mgr.Key(), ph), 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Activate("tokAAAAAAAA", entry.CanaryID, strings.Repeat("c", 64)); err != nil {
		t.Fatal(err)
	}
	p := &Proxy{cfg: Config{Now: func() time.Time { return now }, CanaryDecoys: mgr}, log: slog.New(slog.DiscardHandler)}

	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+ph)
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	matched := p.checkPlaceholderDecoy(bw, req, &session{}, &requestLog{method: http.MethodGet, path: "/v1/models"})
	_ = bw.Flush()
	if !matched {
		t.Fatal("expected placeholder decoy to match")
	}
	resp := buf.String()
	if !strings.Contains(resp, "401 Unauthorized") || !strings.Contains(strings.ToLower(resp), "www-authenticate: bearer") || strings.Contains(strings.ToLower(resp), "canary") {
		t.Fatalf("unexpected placeholder decoy wire response: %s", resp)
	}

	// Benchmark 500 local proxy-token decoy classifications to confirm p99 << 10 ms.
	rawTok, err := mgr.SampleProxyTokenDecoy(nil)
	if err != nil {
		t.Fatal(err)
	}
	tEntry, err := mgr.RegisterPrepared("tokAAAAAAAA", "m1", canaries.SurfaceProxyConnect, canaries.TokenDecoyTag(mgr.Key(), rawTok), 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Activate("tokAAAAAAAA", tEntry.CanaryID, strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	durations := make([]time.Duration, 0, 500)
	for i := 0; i < 500; i++ {
		start := time.Now()
		_, hit, alert := mgr.MatchTokenDecoy(rawTok)
		durations = append(durations, time.Since(start))
		if !hit || !alert {
			t.Fatalf("expected active token decoy match at iter %d", i)
		}
	}
	slices.Sort(durations)
	p99 := durations[495]
	t.Logf("local token decoy classification p99=%v", p99)
	if p99 >= 10*time.Millisecond {
		t.Fatalf("local classification p99 %v exceeded 10 ms budget", p99)
	}
}

func TestForwarderCanaryRoutesDisabledWhenFlagOff(t *testing.T) {
	p := &Proxy{cfg: Config{}, log: slog.New(slog.DiscardHandler)}
	tok := store.Token{ID: "tokAAAAAAAA", AgentID: "m1"}
	for _, path := range []string{
		forwarderCanaryPreparePath,
		forwarderCanaryActivatePath,
		forwarderCanaryRetirePath,
		forwarderCanaryReportPath,
		forwarderCanaryStatusPath,
	} {
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		p.serveForwarderCanary(bw, req, &session{}, tok, requestLog{method: http.MethodPost, path: path})
		_ = bw.Flush()
		resp := buf.String()
		if !strings.Contains(resp, "404 Not Found") || !strings.Contains(resp, `"breach_canaries_disabled"`) {
			t.Fatalf("%s: expected 404 breach_canaries_disabled when flag off, got: %s", path, resp)
		}
	}
}

func TestForwarderCanaryPreparePlaceholderFormatValidation(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	mgr, err := canaries.Open(canaries.Options{DataDir: t.TempDir(), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	tok := store.Token{ID: "tokAAAAAAAA", AgentID: "m1", PublicKey: spki}
	s := &session{keyProofVerified: true}
	p := &Proxy{
		cfg: Config{
			Now:               func() time.Time { return now },
			CanaryDecoys:      mgr,
			CanaryReplayCache: newCanaryRPCReplayCache(),
		},
		log: slog.New(slog.DiscardHandler),
	}

	call := func(nonce, payload string) string {
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		req := httptest.NewRequest(http.MethodPost, forwarderCanaryPreparePath, strings.NewReader(payload))
		ts := strconv.FormatInt(now.Unix(), 10)
		req.Header.Set(forwarderTimestampHeader, ts)
		req.Header.Set(forwarderNonceHeader, nonce)
		req.Header.Set(forwarderSignatureHeader, signTestForwarderRPC(t, priv, http.MethodPost, forwarderCanaryPreparePath, ts, nonce, []byte(payload)))
		p.serveForwarderCanary(bw, req, s, tok, requestLog{method: http.MethodPost, path: forwarderCanaryPreparePath})
		_ = bw.Flush()
		return buf.String()
	}

	for i, tc := range []struct {
		name    string
		payload string
		want    string
	}{
		{"jwt on proxy_connect rejected", `{"surface":"proxy_connect","placeholder_format":"jwt"}`, "400 Bad Request"},
		{"jwt on local_forwarder rejected", `{"surface":"local_forwarder","hmac_tag":"` + strings.Repeat("a", 64) + `","placeholder_format":"jwt"}`, "400 Bad Request"},
		{"jwt on aws rejected", `{"surface":"proxy_http_header","preset":"aws","placeholder_format":"jwt"}`, "400 Bad Request"},
		{"jwt on dotted preset rejected", `{"surface":"proxy_http_header","preset":"openai.prod","placeholder_format":"jwt"}`, "400 Bad Request"},
		{"jwt on openai accepted", `{"surface":"proxy_http_header","preset":"openai","placeholder_format":"jwt"}`, "200 OK"},
	} {
		nonce := strings.Repeat(strconv.FormatInt(int64(i+2), 16), 32)
		resp := call(nonce, tc.payload)
		if !strings.Contains(resp, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, resp, tc.want)
		}
	}
}
