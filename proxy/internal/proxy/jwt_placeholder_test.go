package proxy

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/canaries"
	"github.com/dsfaccini/scro/proxy/internal/cloudflare"
	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

type staticCredSource struct{ creds []store.Credential }

func (s staticCredSource) Credentials() []store.Credential { return s.creds }

func mustJWTPlaceholder(t *testing.T, base string) string {
	t.Helper()
	p, err := store.FormatJWTPlaceholder(base)
	if err != nil {
		t.Fatalf("FormatJWTPlaceholder(%q): %v", base, err)
	}
	return p
}

func TestJWTPlaceholderSelectionAndInjection(t *testing.T) {
	t.Parallel()
	jwtA := mustJWTPlaceholder(t, "scro-openai.a")
	jwtB := mustJWTPlaceholder(t, "scro-openai.b")

	if strings.Count(jwtA, ".") != 2 || strings.Count(jwtB, ".") != 2 {
		t.Fatalf("expected exactly 3 dot-separated segments: %q, %q", jwtA, jwtB)
	}

	// Ungated multi-credential disambiguation via byPlaceholder.
	credA := store.Credential{
		ID:          "openai.a",
		Placeholder: jwtA,
		Allow:       []allowlist.Rule{{Host: "api.openai.com", Methods: []string{"POST"}, Path: "/v1/**"}},
		Inject:      []store.Injection{{Host: "api.openai.com", Scheme: store.SchemeBearer}},
	}
	credB := store.Credential{
		ID:          "openai.b",
		Placeholder: jwtB,
		Allow:       []allowlist.Rule{{Host: "api.openai.com", Methods: []string{"POST"}, Path: "/v1/**"}},
		Inject:      []store.Injection{{Host: "api.openai.com", Scheme: store.SchemeBearer}},
	}
	reqB := httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	reqB.Header.Set("Authorization", "Bearer "+jwtB)
	picked, ok := byPlaceholder([]store.Credential{credA, credB}, "api.openai.com:443", reqB)
	if !ok || picked.ID != "openai.b" {
		t.Fatalf("byPlaceholder(openai) = (%q, %v), want (openai.b, true)", picked.ID, ok)
	}

	// Full-token replacement via Inject leaks zero JWT placeholder bytes.
	reqInject := reqB.Clone(reqB.Context())
	reqInject.Header = reqB.Header.Clone()
	inj, err := InjectionFor(credB, "api.openai.com:443")
	if err != nil {
		t.Fatalf("InjectionFor: %v", err)
	}
	if _, err := Inject(reqInject, inj, []byte("real-secret-value"), time.Now()); err != nil {
		t.Fatalf("Inject: %v", err)
	}
	authHeader := reqInject.Header.Get("Authorization")
	if authHeader != "Bearer real-secret-value" {
		t.Fatalf("upstream Authorization = %q, want %q", authHeader, "Bearer real-secret-value")
	}
	for _, seg := range strings.Split(jwtB, ".") {
		if strings.Contains(authHeader, seg) {
			t.Fatalf("JWT placeholder segment %q leaked in upstream Authorization %q", seg, authHeader)
		}
	}

	// Cloudflare gated multi-credential disambiguation via byPlaceholder.
	cfJWT1 := mustJWTPlaceholder(t, "scro-cf-one")
	cfJWT2 := mustJWTPlaceholder(t, "scro-cf-two")
	cfCred1 := store.Credential{
		ID:          "cf-one",
		Gate:        cloudflare.Gate,
		Placeholder: cfJWT1,
		Allow:       []allowlist.Rule{{Host: "api.cloudflare.com", Methods: []string{"GET"}, Path: "/client/v4/**"}},
		Inject:      []store.Injection{{Host: "api.cloudflare.com", Scheme: store.SchemeBearer}},
	}
	cfCred2 := store.Credential{
		ID:          "cf-two",
		Gate:        cloudflare.Gate,
		Placeholder: cfJWT2,
		Allow:       []allowlist.Rule{{Host: "api.cloudflare.com", Methods: []string{"GET"}, Path: "/client/v4/**"}},
		Inject:      []store.Injection{{Host: "api.cloudflare.com", Scheme: store.SchemeBearer}},
	}
	cfReq := httptest.NewRequest(http.MethodGet, "/client/v4/zones", nil)
	cfReq.Header.Set("Authorization", "Bearer "+cfJWT2)
	cfPicked, ok := byPlaceholder([]store.Credential{cfCred1, cfCred2}, "api.cloudflare.com:443", cfReq)
	if !ok || cfPicked.ID != "cf-two" {
		t.Fatalf("byPlaceholder(cloudflare) = (%q, %v), want (cf-two, true)", cfPicked.ID, ok)
	}

	// byBearer (GCP/Azure/Workspace/Search Console).
	gcpJWT1 := mustJWTPlaceholder(t, "scro-gcp-one")
	gcpJWT2 := mustJWTPlaceholder(t, "scro-gcp-two")
	gcpCred1 := store.Credential{ID: "gcp-one", Gate: gcp.Gate, Placeholder: gcpJWT1}
	gcpCred2 := store.Credential{ID: "gcp-two", Gate: gcp.Gate, Placeholder: gcpJWT2}
	gcpReq := httptest.NewRequest(http.MethodGet, "/v1/projects", nil)
	gcpReq.Header.Set("Authorization", "Bearer "+gcpJWT2)
	gcpPicked, ok := byBearer([]store.Credential{gcpCred1, gcpCred2}, gcp.Gate, gcpReq.Header)
	if !ok || gcpPicked.ID != "gcp-two" {
		t.Fatalf("byBearer(gcp) = (%q, %v), want (gcp-two, true)", gcpPicked.ID, ok)
	}

	// carriesFields (header, basic, query).
	fieldJWT := mustJWTPlaceholder(t, "scro-custom-fields")
	fieldCred := store.Credential{ID: "custom-fields", Placeholder: fieldJWT}
	fieldInj := store.Injection{
		Host:   "api.example.com",
		Scheme: store.SchemeFields,
		Place: []store.Placement{
			{In: store.PlaceHeader, Name: "X-App-Key", Value: "{app_key}"},
			{In: store.PlaceBasic, Value: "{user}:{password}"},
			{In: store.PlaceQuery, Name: "api_key", Value: "{app_key}"},
		},
	}
	hdrReq := httptest.NewRequest(http.MethodGet, "/v1/data", nil)
	hdrReq.Header.Set("X-App-Key", fieldJWT)
	if !carriesFields(hdrReq, fieldCred, fieldInj) {
		t.Fatalf("carriesFields failed to match JWT placeholder in header")
	}
	basicReq := httptest.NewRequest(http.MethodGet, "/v1/data", nil)
	basicReq.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("u:"+fieldJWT)))
	if !carriesFields(basicReq, fieldCred, fieldInj) {
		t.Fatalf("carriesFields failed to match JWT placeholder in Basic password")
	}
	queryReq := httptest.NewRequest(http.MethodGet, "/v1/data?api_key="+url.QueryEscape(fieldJWT), nil)
	if !carriesFields(queryReq, fieldCred, fieldInj) {
		t.Fatalf("carriesFields failed to match JWT placeholder in query")
	}
}

func TestJWTPlaceholderOwnLoginGCPAndWebSocketGuards(t *testing.T) {
	t.Parallel()
	storedJWT := mustJWTPlaceholder(t, "scro-openai-live")
	staleJWT := mustJWTPlaceholder(t, "scro-openai-deleted")
	staleGCPJWT := mustJWTPlaceholder(t, "scro-gcp-deleted")
	staleCramGCPJWT := mustJWTPlaceholder(t, "cram-gcp-legacy")

	p := &Proxy{
		cfg: Config{
			Credentials: staticCredSource{creds: []store.Credential{
				{
					ID:          "openai-live",
					Placeholder: storedJWT,
					Allow:       []allowlist.Rule{{Host: "api.openai.com", Methods: []string{"POST"}, Path: "/v1/**"}},
					Inject:      []store.Injection{{Host: "api.openai.com", Scheme: store.SchemeBearer}},
				},
			}},
		},
	}

	// carriesOwnLogin returns false for both stored and stale/unknown JWT placeholders.
	for _, val := range []string{storedJWT, staleJWT} {
		req := httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		req.Header.Set("Authorization", "Bearer "+val)
		if p.carriesOwnLogin(req, "api.openai.com:443") {
			t.Errorf("carriesOwnLogin returned true for JWT placeholder %q", val)
		}
	}

	// isGCPPlaceholderValue catches stale JWT-shaped scro-gcp- and cram-gcp- values.
	for _, val := range []string{staleGCPJWT, staleCramGCPJWT} {
		if !p.isGCPPlaceholderValue(val) {
			t.Errorf("isGCPPlaceholderValue(%q) = false, want true", val)
		}
	}
	if p.isGCPPlaceholderValue(staleJWT) {
		t.Errorf("isGCPPlaceholderValue(%q) = true, want false", staleJWT)
	}

	// keyOutsideHeaders rejects JWT placeholder in raw query, percent-encoded query, and Sec-WebSocket-Protocol.
	tok := store.Token{ID: "tok1", Credentials: []string{"openai-live"}}
	for _, tc := range []struct {
		name string
		req  *http.Request
	}{
		{"raw query", httptest.NewRequest(http.MethodGet, "/v1/realtime?key="+storedJWT, nil)},
		{"encoded query", httptest.NewRequest(http.MethodGet, "/v1/realtime?key="+url.QueryEscape(storedJWT), nil)},
		{"subprotocol", func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/v1/realtime", nil)
			r.Header.Set("Sec-WebSocket-Protocol", "openai-insecure-api-key."+storedJWT)
			return r
		}()},
	} {
		if !p.keyOutsideHeaders(tok, tc.req) {
			t.Errorf("keyOutsideHeaders(%s) = false, want true", tc.name)
		}
	}
}

func TestJWTPlaceholderBreachCanaryParity(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	mgr, err := canaries.Open(canaries.Options{
		DataDir: t.TempDir(),
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	decoy, err := mgr.SamplePlaceholderDecoyWithFormat("openai", store.PlaceholderFormatJWT, nil)
	if err != nil {
		t.Fatalf("SamplePlaceholderDecoyWithFormat: %v", err)
	}
	if !store.IsJWTPlaceholder(decoy) {
		t.Fatalf("decoy %q is not a valid JWT placeholder", decoy)
	}
	if err := store.ValidatePlaceholder(decoy); err != nil {
		t.Fatalf("ValidatePlaceholder(%q): %v", decoy, err)
	}
	entry, err := mgr.RegisterPrepared("tokAAAAAAAA", "m1", canaries.SurfaceProxyHTTPHeader, canaries.PlaceholderDecoyTag(mgr.Key(), decoy), 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Activate("tokAAAAAAAA", entry.CanaryID, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}

	p := &Proxy{cfg: Config{Now: func() time.Time { return now }, CanaryDecoys: mgr}, log: slog.New(slog.DiscardHandler)}
	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+decoy)
	var buf bytes.Buffer
	bw := bufio.NewWriter(&buf)
	if !p.checkPlaceholderDecoy(bw, req, &session{}, &requestLog{method: http.MethodGet, path: "/v1/models"}) {
		t.Fatal("expected JWT placeholder decoy to trigger checkPlaceholderDecoy")
	}
	_ = bw.Flush()
	if !strings.Contains(buf.String(), "401 Unauthorized") {
		t.Fatalf("unexpected wire response: %s", buf.String())
	}
	if got := len(mgr.Incidents()); got != 1 {
		t.Fatalf("recorded %d incidents, want 1", got)
	}
}

func TestCheckOfferPlaceholderFormat(t *testing.T) {
	t.Parallel()
	if msg := checkOfferPlaceholderFormat("openai", store.PlaceholderFormatJWT); msg != "" {
		t.Fatalf("openai + jwt refused: %s", msg)
	}
	if msg := checkOfferPlaceholderFormat(presets.Custom, store.PlaceholderFormatJWT); msg != "" {
		t.Fatalf("custom + jwt refused: %s", msg)
	}
	for _, bad := range []string{"aws", "cloudflare-r2", "slack", "slack-user", "mcp", "mcp-oauth", "pydantic-ai-gateway"} {
		if msg := checkOfferPlaceholderFormat(bad, store.PlaceholderFormatJWT); msg == "" {
			t.Errorf("%s + jwt allowed, want refusal", bad)
		}
	}
	if msg := checkOfferPlaceholderFormat("openai", "jws"); msg == "" {
		t.Errorf("invalid format allowed, want refusal")
	}
}
