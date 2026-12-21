package proxy

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/canaries"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func TestForwarderCanaryRoutesRequireRootMachineKey(t *testing.T) {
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
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{cfg: Config{Now: func() time.Time { return now }, CanaryDecoys: mgr}, log: slog.New(slog.DiscardHandler)}

	body := `{"surface":"local_forwarder","hmac_tag":"` + strings.Repeat("a", 64) + `","generation":1}`
	call := func(tok store.Token, s *session) string {
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		req := httptest.NewRequest(http.MethodPost, forwarderCanaryPreparePath, strings.NewReader(body))
		p.serveForwarderCanary(bw, req, s, tok, requestLog{method: http.MethodPost, path: forwarderCanaryPreparePath})
		_ = bw.Flush()
		return buf.String()
	}

	// Unbound token rejected 403.
	if resp := call(store.Token{ID: "tokAAAAAAAA", AgentID: "m1"}, &session{}); !strings.Contains(resp, "403 Forbidden") {
		t.Fatalf("unbound token must get 403, got: %s", resp)
	}
	// Subsession token rejected 403.
	empty := []string{}
	if resp := call(store.Token{ID: "tokAAAAAAAA", AgentID: "m1", PublicKey: spki}, &session{caller: caller{keyProofVerified: true, isSubsession: true, allowedCredIDs: &empty}}); !strings.Contains(resp, "403 Forbidden") {
		t.Fatalf("subsession token must get 403, got: %s", resp)
	}
	// Root key-bound token with verified Scro-Key-Proof accepted 200.
	if resp := call(store.Token{ID: "tokAAAAAAAA", AgentID: "m1", PublicKey: spki}, &session{caller: caller{keyProofVerified: true}}); !strings.Contains(resp, "200 OK") {
		t.Fatalf("root key-bound token must get 200, got: %s", resp)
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
