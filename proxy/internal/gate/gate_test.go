package gate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/requests"
	"github.com/dsfaccini/scro/proxy/internal/uds"
)

const testSecret = "seam-secret-0123456789abcdef0123456789"

func testGateProcess(t *testing.T, url string) config.GateProcess {
	t.Helper()
	c, err := config.Parse([]string{
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
		"SCRO_PROXY_GATE_URL=" + url,
		"SCRO_PROXY_SEAM_SECRET=" + testSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	return *c.GateProcess
}

func TestBodyHMACVectors(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/body_hmac.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		SeamSecret string `json:"seam_secret"`
		BodyKey    string `json:"body_key"`
		Vectors    []struct {
			Name       string `json:"name"`
			Body       string `json:"body"`
			BodySHA256 string `json:"body_sha256"`
			BodyHMAC   string `json:"body_hmac"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	key := BodyKey(file.SeamSecret)
	if got := hex.EncodeToString(key); got != file.BodyKey {
		t.Fatalf("body key %s, want %s", got, file.BodyKey)
	}
	for _, v := range file.Vectors {
		if got := BodySHA256([]byte(v.Body)); got != v.BodySHA256 {
			t.Errorf("%s: body sha %s, want %s", v.Name, got, v.BodySHA256)
		}
		if got := BodyHMAC(key, v.BodySHA256); got != v.BodyHMAC {
			t.Errorf("%s: body hmac %s, want %s", v.Name, got, v.BodyHMAC)
		}
	}
}

func TestRequestHashVectors(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/request_hash.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			CredentialID string            `json:"credential_id"`
			Method       string            `json:"method"`
			URL          string            `json:"url"`
			Headers      map[string]string `json:"headers"`
			Body         string            `json:"body"`
			BodySHA256   string            `json:"body_sha256"`
			RequestHash  string            `json:"request_hash"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range file.Vectors {
		if got := BodySHA256([]byte(v.Body)); got != v.BodySHA256 {
			t.Errorf("%s %s: body sha %s, want %s", v.Method, v.URL, got, v.BodySHA256)
		}
		if v.CredentialID == "" {
			t.Errorf("%s %s: vector has no credential_id", v.Method, v.URL)
		}
		if got := RequestHash(v.CredentialID, v.Method, v.URL, v.Headers, v.BodySHA256); got != v.RequestHash {
			t.Errorf("%s %s: request hash %s, want %s", v.Method, v.URL, got, v.RequestHash)
		}
	}
}

type captured struct {
	auth string
	path string
	body wireRequest
}

// fakeGateProcess answers every call with respond(request) and records the request.
func fakeGateProcess(t *testing.T, respond func(w http.ResponseWriter, req wireRequest)) (*httptest.Server, *[]captured) {
	t.Helper()
	var calls []captured
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req wireRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode authorize request: %v", err)
		}
		calls = append(calls, captured{auth: r.Header.Get("Authorization"), path: r.URL.Path, body: req})
		respond(w, req)
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

// allowAs answers allow for credential id with a matching request hash.
func allowAs(id string) func(w http.ResponseWriter, req wireRequest) {
	return func(w http.ResponseWriter, req wireRequest) {
		h := RequestHash(id, req.Method, req.URL, req.Headers, req.BodySHA256)
		json.NewEncoder(w).Encode(map[string]string{"decision": "allow", "credential_id": id, "request_hash": h})
	}
}

var allowWithHash = allowAs("github-main")

const stampMain, stampAlice = "00112233445566778899aabbccddeeff", "ffeeddccbbaa99887766554433221100"

func sampleRequest(body []byte) Request {
	return Request{
		RequestID:        "req_1",
		Gate:             "github",
		AgentID:          "laptop",
		AgentAddr:        "203.0.113.7",
		CredentialIDs:    []string{"github-main"},
		CredentialStamps: map[string]string{"github-main": stampMain},
		Method:           "PUT",
		URL:              "https://api.github.com/repos/o/r/pulls/1/merge",
		Headers:          map[string]string{"accept": "application/json", "content-type": "application/json"},
		Body:             body,
	}
}

func TestAllow(t *testing.T) {
	srv, calls := fakeGateProcess(t, allowWithHash)
	c := New(testGateProcess(t, srv.URL+"/base"), time.Minute, nil, nil)
	body := bytes.Repeat([]byte("x"), GitHubBodyPreviewLimit+10)
	d, err := c.Authorize(context.Background(), sampleRequest(body))
	if err != nil || !d.Allow || d.CredentialID != "github-main" {
		t.Fatalf("Authorize = %+v, %v; want allow github-main", d, err)
	}
	got := (*calls)[0]
	if got.auth != "Bearer "+testSecret {
		t.Errorf("authorization header not the bearer secret")
	}
	if got.path != "/base/v1/authorize" {
		t.Errorf("path %q", got.path)
	}
	preview, err := base64.RawURLEncoding.DecodeString(got.body.BodyB64)
	if err != nil || len(preview) != GitHubBodyPreviewLimit {
		t.Errorf("preview len %d, err %v", len(preview), err)
	}
	if !got.body.BodyTruncated || got.body.BodySHA256 != BodySHA256(body) {
		t.Errorf("truncated %v sha %s", got.body.BodyTruncated, got.body.BodySHA256)
	}
	if got.body.RequestID != "req_1" || got.body.Gate != "github" || got.body.AgentID != "laptop" || got.body.AgentAddr != "203.0.113.7" || !slices.Equal(got.body.CredentialIDs, []string{"github-main"}) ||
		!maps.Equal(got.body.CredentialStamps, map[string]string{"github-main": stampMain}) {
		t.Errorf("ids %+v", got.body)
	}
}

// The github gate reads up to 1 MiB of a body whole, and every other gate
// keeps the 64 KiB preview.
func TestPreviewLimitPerGate(t *testing.T) {
	for _, tc := range []struct {
		gate      string
		size      int
		preview   int
		truncated bool
	}{
		{"github", 80 << 10, 80 << 10, false},
		{"github", GitHubBodyPreviewLimit, GitHubBodyPreviewLimit, false},
		{"github", GitHubBodyPreviewLimit + 1, GitHubBodyPreviewLimit, true},
		{"cloudflare", 80 << 10, BodyPreviewLimit, true},
		{"aws", BodyPreviewLimit, BodyPreviewLimit, false},
		{"azure", AzureBodyPreviewLimit, AzureBodyPreviewLimit, false},
		{"azure", AzureBodyPreviewLimit + 1, AzureBodyPreviewLimit, true},
		{"ssbroker", SSBrokerBodyPreviewLimit, SSBrokerBodyPreviewLimit, false},
		{"ssbroker", SSBrokerBodyPreviewLimit + 1, SSBrokerBodyPreviewLimit, true},
	} {
		srv, calls := fakeGateProcess(t, allowWithHash)
		r := sampleRequest(bytes.Repeat([]byte("x"), tc.size))
		r.Gate = tc.gate
		if _, err := New(testGateProcess(t, srv.URL), time.Minute, nil, nil).Authorize(context.Background(), r); err != nil {
			t.Fatalf("%s %d: %v", tc.gate, tc.size, err)
		}
		got := (*calls)[0].body
		preview, err := base64.RawURLEncoding.DecodeString(got.BodyB64)
		if err != nil || len(preview) != tc.preview || got.BodyTruncated != tc.truncated || got.BodySHA256 != BodySHA256(r.Body) {
			t.Errorf("%s %d: preview %d truncated %v, want %d %v", tc.gate, tc.size, len(preview), got.BodyTruncated, tc.preview, tc.truncated)
		}
		if got.BodyPreviewLimit != 0 {
			t.Errorf("%s %d: default cap sent body_preview_limit=%d, want omitted", tc.gate, tc.size, got.BodyPreviewLimit)
		}
	}
}

func TestBodyPreviewLimitVectors(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/body_preview_limits.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		DefaultBytes          int            `json:"default_bytes"`
		MinBytes              int            `json:"min_bytes"`
		MaxBytes              int            `json:"max_bytes"`
		EnvelopeOverheadBytes int            `json:"envelope_overhead_bytes"`
		GateDefaults          map[string]int `json:"gate_defaults"`
		Cases                 []struct {
			Name            string         `json:"name"`
			DefaultOverride int            `json:"default_override"`
			PerGate         map[string]int `json:"per_gate"`
			Gate            string         `json:"gate"`
			Want            int            `json:"want"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.DefaultBytes != BodyPreviewLimit || doc.MinBytes != MinBodyPreviewLimit || doc.MaxBytes != MaxBodyPreviewLimit {
		t.Fatalf("constants drift: vectors=(%d,%d,%d) go=(%d,%d,%d)", doc.DefaultBytes, doc.MinBytes, doc.MaxBytes, BodyPreviewLimit, MinBodyPreviewLimit, MaxBodyPreviewLimit)
	}
	for id, want := range doc.GateDefaults {
		if got := PreviewLimit(id); got != want {
			t.Errorf("PreviewLimit(%q) = %d, want %d", id, got, want)
		}
	}
	for _, tc := range doc.Cases {
		pl := PreviewLimits{Default: tc.DefaultOverride, PerGate: tc.PerGate}
		if err := pl.Validate(); err != nil {
			t.Errorf("%s: Validate failed: %v", tc.Name, err)
		}
		if got := pl.Limit(tc.Gate); got != tc.Want {
			t.Errorf("%s: Limit(%q) = %d, want %d", tc.Name, tc.Gate, got, tc.Want)
		}
	}
}

func TestConfigurablePreviewLimitAuthorize(t *testing.T) {
	srv, calls := fakeGateProcess(t, allowWithHash)
	c := New(testGateProcess(t, srv.URL), time.Minute, nil, nil)
	if err := c.SetPreviewLimits(PreviewLimits{
		Default: 256 << 10,
		PerGate: map[string]int{
			"llm":    2 << 20,
			"github": 64 << 10,
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Out-of-bounds limits are rejected and keep existing limits intact.
	if err := c.SetPreviewLimits(PreviewLimits{Default: MinBodyPreviewLimit - 1}); err == nil {
		t.Fatal("expected error for below-min Default")
	}
	if err := c.SetPreviewLimits(PreviewLimits{PerGate: map[string]int{"aws": MaxBodyPreviewLimit + 1}}); err == nil {
		t.Fatal("expected error for above-max PerGate")
	}

	for _, tc := range []struct {
		gate          string
		size          int
		wantPreview   int
		wantTruncated bool
		wantWireLimit int
	}{
		// Non-GitHub gate uses raised 256 KiB global default.
		{"cloudflare", 128 << 10, 128 << 10, false, 256 << 10},
		{"cloudflare", 256<<10 + 1, 256 << 10, true, 256 << 10},
		// Per-gate override lifts llm to 2 MiB.
		{"llm", 1500 << 10, 1500 << 10, false, 2 << 20},
		{"llm", 2<<20 + 1, 2 << 20, true, 2 << 20},
		// Per-gate override lowers github to 64 KiB.
		{"github", 64<<10 + 5, 64 << 10, true, 64 << 10},
		// Unoverridden azure preserves its 1 MiB built-in default (omits wire field).
		{"azure", 512 << 10, 512 << 10, false, 0},
	} {
		*calls = nil
		r := sampleRequest(bytes.Repeat([]byte("a"), tc.size))
		r.Gate = tc.gate
		if _, err := c.Authorize(context.Background(), r); err != nil {
			t.Fatalf("%s %d: %v", tc.gate, tc.size, err)
		}
		got := (*calls)[0].body
		preview, err := base64.RawURLEncoding.DecodeString(got.BodyB64)
		if err != nil {
			t.Fatalf("%s %d: decode preview: %v", tc.gate, tc.size, err)
		}
		if len(preview) != tc.wantPreview || got.BodyTruncated != tc.wantTruncated || got.BodyPreviewLimit != tc.wantWireLimit || got.BodySHA256 != BodySHA256(r.Body) {
			t.Errorf("%s %d: got preview=%d truncated=%v wireLimit=%d, want %d %v %d",
				tc.gate, tc.size, len(preview), got.BodyTruncated, got.BodyPreviewLimit, tc.wantPreview, tc.wantTruncated, tc.wantWireLimit)
		}
	}

	// Concurrent reloads with Authorize stay race-free under -race.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_ = c.SetPreviewLimits(PreviewLimits{Default: (128 + i) << 10})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			r := sampleRequest(bytes.Repeat([]byte("b"), 100<<10))
			r.Gate = "aws"
			if _, err := c.Authorize(context.Background(), r); err != nil {
				t.Errorf("concurrent Authorize: %v", err)
			}
		}
	}()
	wg.Wait()
}

// TestSnapshottedRequestBodyPreviewLimit verifies that Request.BodyPreviewLimit
// stays consistent when a concurrent SIGHUP reload lowers Client's preview cap
// between MCP preview preparation and Authorize, and rejects out-of-range caps.
func TestSnapshottedRequestBodyPreviewLimit(t *testing.T) {
	srv, calls := fakeGateProcess(t, allowWithHash)
	c := New(testGateProcess(t, srv.URL), time.Minute, nil, nil)
	const initialCap = 256 << 10
	if err := c.SetPreviewLimits(PreviewLimits{PerGate: map[string]int{"mcp": initialCap}}); err != nil {
		t.Fatal(err)
	}

	// Caller snapshots mcpLimit = 256 KiB before a concurrent SIGHUP lowers mcp to 64 KiB.
	snapshotted := c.PreviewLimit("mcp")
	if err := c.SetPreviewLimits(PreviewLimits{PerGate: map[string]int{"mcp": BodyPreviewLimit}}); err != nil {
		t.Fatal(err)
	}

	// Untrimmed 150 KiB body prepared under the 256 KiB snapshot must still pass whole with body_preview_limit=262144.
	r1 := sampleRequest(bytes.Repeat([]byte("m"), 150<<10))
	r1.Gate = "mcp"
	r1.BodyPreviewLimit = snapshotted
	if _, err := c.Authorize(context.Background(), r1); err != nil {
		t.Fatalf("snapshotted untrimmed MCP Authorize failed after lower reload: %v", err)
	}
	got1 := (*calls)[0].body
	p1, err := base64.RawURLEncoding.DecodeString(got1.BodyB64)
	if err != nil || len(p1) != 150<<10 || got1.BodyTruncated || got1.BodyPreviewLimit != initialCap {
		t.Fatalf("untrimmed snapshotted: preview=%d truncated=%v limit=%d err=%v", len(p1), got1.BodyTruncated, got1.BodyPreviewLimit, err)
	}

	// Structurally trimmed BodyPreview of 128 KiB prepared under the 256 KiB snapshot must not spuriously fail.
	*calls = nil
	r2 := sampleRequest(bytes.Repeat([]byte("n"), 300<<10))
	r2.Gate = "mcp"
	r2.BodyPreview = bytes.Repeat([]byte("p"), 128<<10)
	r2.BodyPreviewLimit = snapshotted
	if _, err := c.Authorize(context.Background(), r2); err != nil {
		t.Fatalf("snapshotted trimmed MCP Authorize failed after lower reload: %v", err)
	}
	got2 := (*calls)[0].body
	p2, err := base64.RawURLEncoding.DecodeString(got2.BodyB64)
	if err != nil || len(p2) != 128<<10 || got2.BodyPreviewLimit != initialCap {
		t.Fatalf("trimmed snapshotted: preview=%d limit=%d err=%v", len(p2), got2.BodyPreviewLimit, err)
	}

	// Out-of-range snapshotted Request.BodyPreviewLimit fails closed.
	for _, bad := range []int{-1, MinBodyPreviewLimit - 1, MaxBodyPreviewLimit + 1} {
		rBad := sampleRequest([]byte("{}"))
		rBad.Gate = "mcp"
		rBad.BodyPreviewLimit = bad
		if _, err := c.Authorize(context.Background(), rBad); err == nil {
			t.Errorf("BodyPreviewLimit=%d unexpectedly succeeded", bad)
		}
	}
}

// The request record holds every member of the call but the body and the
// credential stamps, held
// while the call waits; an allowed call leaves the table once it returns, and
// a failed one is answered.
func TestAuthorizeRecordsTheCall(t *testing.T) {
	table := requests.New(nil, 0)
	var during requests.Entry
	srv, calls := fakeGateProcess(t, func(w http.ResponseWriter, req wireRequest) {
		during, _ = table.Lookup(req.RequestID)
		allowWithHash(w, req)
	})
	r := sampleRequest(bytes.Repeat([]byte("x"), GitHubBodyPreviewLimit+1))
	r.URL = "https://api.github.com/repos/O/r/pulls/1/merge?a=1&b=%2F"
	p := testGateProcess(t, srv.URL)
	if _, err := New(p, time.Minute, nil, table).Authorize(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	sent := (*calls)[0].body
	want := requests.Record{
		RequestID: sent.RequestID, Gate: sent.Gate, AgentID: sent.AgentID, AgentAddr: sent.AgentAddr,
		CredentialIDs: sent.CredentialIDs, Method: sent.Method, URL: sent.URL, Headers: sent.Headers,
		BodyHMAC: BodyHMAC(BodyKey(p.SeamSecret.Reveal()), sent.BodySHA256), BodyTruncated: sent.BodyTruncated, Signing: sent.Signing,
	}
	if during.State != requests.Held || !reflect.DeepEqual(during.Record, want) {
		t.Fatalf("during the call: %v %+v, want held %+v", during.State, during.Record, want)
	}
	if during.URL != r.URL || !during.BodyTruncated {
		t.Fatalf("record url %q truncated %v", during.URL, during.BodyTruncated)
	}
	if after, ok := table.Lookup(r.RequestID); ok {
		t.Fatalf("an allowed call kept its record: %v", after.State)
	}

	failing := requests.New(nil, 0)
	r.RequestID = "req_2"
	if _, err := New(testGateProcess(t, "http://127.0.0.1:1"), time.Minute, nil, failing).Authorize(context.Background(), r); err == nil {
		t.Fatal("authorize to a closed port succeeded")
	}
	if e, ok := failing.Lookup("req_2"); !ok || e.State != requests.Answered {
		t.Fatalf("a failed call: %v %v, want an answered record", e.State, ok)
	}
}

func TestDeny(t *testing.T) {
	srv, _ := fakeGateProcess(t, func(w http.ResponseWriter, _ wireRequest) {
		io.WriteString(w, `{"decision":"deny","status":403,"content_type":"application/json","body":"{\"message\":\"denied by scro\"}","pending_approval":false}`)
	})
	d, err := New(testGateProcess(t, srv.URL), time.Minute, nil, nil).Authorize(context.Background(), sampleRequest(nil))
	if err != nil {
		t.Fatal(err)
	}
	if d.Allow || d.Status != 403 || d.ContentType != "application/json" || string(d.Body) != `{"message":"denied by scro"}` || d.PendingApproval {
		t.Fatalf("deny = %+v", d)
	}
}

// pending_approval is required on every deny, the JSON boolean true or false,
// and absent from every allow; the request table keeps a deny that names a
// pending approval as pending.
func TestPendingApproval(t *testing.T) {
	table := requests.New(nil, 0)
	srv, _ := fakeGateProcess(t, func(w http.ResponseWriter, _ wireRequest) {
		io.WriteString(w, `{"decision":"deny","status":403,"content_type":"text/plain","body":"scro: waiting","pending_approval":true}`)
	})
	d, err := New(testGateProcess(t, srv.URL), time.Minute, nil, table).Authorize(context.Background(), sampleRequest(nil))
	if err != nil || !d.PendingApproval {
		t.Fatalf("Authorize = %+v, %v; want a deny with a pending approval", d, err)
	}
	if e, ok := table.Lookup("req_1"); !ok || e.State != requests.Pending {
		t.Fatalf("record %v %v, want pending", e.State, ok)
	}
	for name, answer := range map[string]string{
		"absent":      `{"decision":"deny","status":403,"content_type":"text/plain","body":"no"}`,
		"null":        `{"decision":"deny","status":403,"content_type":"text/plain","body":"no","pending_approval":null}`,
		"string":      `{"decision":"deny","status":403,"content_type":"text/plain","body":"no","pending_approval":"true"}`,
		"number":      `{"decision":"deny","status":403,"content_type":"text/plain","body":"no","pending_approval":1}`,
		"case folded": `{"decision":"deny","status":403,"content_type":"text/plain","body":"no","Pending_Approval":false}`,
		"on an allow": `{"decision":"allow","credential_id":"github-main","request_hash":"{hash}","pending_approval":false}`,
		"allow, true": `{"decision":"allow","credential_id":"github-main","request_hash":"{hash}","pending_approval":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := fakeGateProcess(t, func(w http.ResponseWriter, req wireRequest) {
				io.WriteString(w, strings.ReplaceAll(answer, "{hash}", RequestHash("github-main", req.Method, req.URL, req.Headers, req.BodySHA256)))
			})
			if d, err := New(testGateProcess(t, srv.URL), time.Minute, nil, nil).Authorize(context.Background(), sampleRequest(nil)); err == nil {
				t.Fatalf("Authorize = %+v, nil; want an invalid answer", d)
			}
		})
	}
}

func TestFailures(t *testing.T) {
	cases := map[string]func(w http.ResponseWriter, req wireRequest){
		"status 500": func(w http.ResponseWriter, _ wireRequest) { w.WriteHeader(500) },
		"bad json":   func(w http.ResponseWriter, _ wireRequest) { io.WriteString(w, `{"decision":`) },
		"trailing": func(w http.ResponseWriter, _ wireRequest) {
			io.WriteString(w, `{"decision":"deny","status":403,"pending_approval":false} {}`)
		},
		"unknown": func(w http.ResponseWriter, _ wireRequest) { io.WriteString(w, `{"decision":"maybe"}`) },
		"no hash": func(w http.ResponseWriter, _ wireRequest) {
			io.WriteString(w, `{"decision":"allow","credential_id":"github-main"}`)
		},
		"wrong hash": func(w http.ResponseWriter, req wireRequest) {
			h := RequestHash("github-main", req.Method, req.URL+"x", req.Headers, req.BodySHA256)
			json.NewEncoder(w).Encode(map[string]string{"decision": "allow", "credential_id": "github-main", "request_hash": h})
		},
		"uppercase hash": func(w http.ResponseWriter, req wireRequest) {
			h := strings.ToUpper(RequestHash("github-main", req.Method, req.URL, req.Headers, req.BodySHA256))
			json.NewEncoder(w).Encode(map[string]string{"decision": "allow", "credential_id": "github-main", "request_hash": h})
		},
		"no credential_id": func(w http.ResponseWriter, req wireRequest) {
			h := RequestHash("github-main", req.Method, req.URL, req.Headers, req.BodySHA256)
			json.NewEncoder(w).Encode(map[string]string{"decision": "allow", "request_hash": h})
		},
		"non-candidate credential_id": allowAs("github-other"),
		"hash over another candidate": func(w http.ResponseWriter, req wireRequest) {
			h := RequestHash("github-other", req.Method, req.URL, req.Headers, req.BodySHA256)
			json.NewEncoder(w).Encode(map[string]string{"decision": "allow", "credential_id": "github-main", "request_hash": h})
		},
		"deny 200": func(w http.ResponseWriter, _ wireRequest) {
			io.WriteString(w, `{"decision":"deny","status":200,"pending_approval":false}`)
		},
		"deny bad ct": func(w http.ResponseWriter, _ wireRequest) {
			io.WriteString(w, `{"decision":"deny","status":403,"content_type":"a\nb","pending_approval":false}`)
		},
		"redirect": func(w http.ResponseWriter, _ wireRequest) {
			w.Header().Set("Location", "/v1/authorize2")
			w.WriteHeader(307)
		},
		"oversized answer": func(w http.ResponseWriter, _ wireRequest) { w.Write(bytes.Repeat([]byte(" "), maxResponseBytes+1)) },
	}
	for name, respond := range cases {
		t.Run(name, func(t *testing.T) {
			srv, _ := fakeGateProcess(t, respond)
			d, err := New(testGateProcess(t, srv.URL), time.Minute, nil, nil).Authorize(context.Background(), sampleRequest([]byte("{}")))
			if err == nil {
				t.Fatalf("Authorize = %+v, nil; want error", d)
			}
			if d.Allow {
				t.Fatal("error result allows")
			}
			if strings.Contains(err.Error(), testSecret) {
				t.Fatal("error contains the seam secret")
			}
		})
	}
}

func TestTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	_, err := New(testGateProcess(t, srv.URL), 20*time.Millisecond, nil, nil).Authorize(context.Background(), sampleRequest(nil))
	if err == nil {
		t.Fatal("want timeout error")
	}
}

func TestConnectionError(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	if _, err := New(testGateProcess(t, url), time.Minute, nil, nil).Authorize(context.Background(), sampleRequest(nil)); err == nil {
		t.Fatal("want connection error")
	}
}

func TestAllowPicksCandidate(t *testing.T) {
	srv, calls := fakeGateProcess(t, allowAs("github-alice"))
	r := sampleRequest(nil)
	r.CredentialIDs = []string{"github-acme", "github-alice"}
	r.CredentialStamps = map[string]string{"github-acme": stampMain, "github-alice": stampAlice}
	d, err := New(testGateProcess(t, srv.URL), time.Minute, nil, nil).Authorize(context.Background(), r)
	if err != nil || !d.Allow || d.CredentialID != "github-alice" {
		t.Fatalf("Authorize = %+v, %v; want allow github-alice", d, err)
	}
	if got := (*calls)[0].body; !slices.Equal(got.CredentialIDs, r.CredentialIDs) || !maps.Equal(got.CredentialStamps, r.CredentialStamps) {
		t.Fatalf("credential_ids %v, credential_stamps %v", got.CredentialIDs, got.CredentialStamps)
	}
}

// A call goes out only with one credential stamp per candidate.
func TestStampPerCandidate(t *testing.T) {
	srv, calls := fakeGateProcess(t, allowWithHash)
	for name, stamps := range map[string]map[string]string{
		"none":         nil,
		"empty":        {"github-main": ""},
		"another id":   {"github-other": stampMain},
		"one too many": {"github-main": stampMain, "github-other": stampAlice},
		"one too few":  {},
	} {
		r := sampleRequest(nil)
		r.CredentialStamps = stamps
		if _, err := New(testGateProcess(t, srv.URL), time.Minute, nil, nil).Authorize(context.Background(), r); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if len(*calls) != 0 {
		t.Fatal("gate process called without one stamp per candidate")
	}
}

func TestNoCandidate(t *testing.T) {
	srv, calls := fakeGateProcess(t, allowWithHash)
	r := sampleRequest(nil)
	r.CredentialIDs = nil
	if _, err := New(testGateProcess(t, srv.URL), time.Minute, nil, nil).Authorize(context.Background(), r); err == nil {
		t.Fatal("want error for no candidate")
	}
	if len(*calls) != 0 {
		t.Fatal("gate process called with no candidate")
	}
}

func TestNoGate(t *testing.T) {
	srv, calls := fakeGateProcess(t, allowWithHash)
	r := sampleRequest(nil)
	r.Gate = ""
	if _, err := New(testGateProcess(t, srv.URL), time.Minute, nil, nil).Authorize(context.Background(), r); err == nil {
		t.Fatal("want error for no gate")
	}
	if len(*calls) != 0 {
		t.Fatal("gate process called with no gate")
	}
}

// closingConn models a gate that closes a connection once it has sat idle for
// closeAfter: a request that arrives later is reset unread, as the gate's
// kernel resets one that races its close.
type closingConn struct {
	*net.TCPConn
	closeAfter time.Duration
	mu         sync.Mutex
	answeredAt time.Time
}

func (c *closingConn) Read(b []byte) (int, error) {
	n, err := c.TCPConn.Read(b)
	c.mu.Lock()
	idle := !c.answeredAt.IsZero() && time.Since(c.answeredAt) >= c.closeAfter
	c.mu.Unlock()
	if n > 0 && idle {
		c.SetLinger(0)
		c.Close()
		return 0, net.ErrClosed
	}
	return n, err
}

func (c *closingConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.answeredAt = time.Now()
	c.mu.Unlock()
	return c.TCPConn.Write(b)
}

type closingListener struct {
	net.Listener
	closeAfter time.Duration
}

func (l closingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return nil, errors.New("not a TCP connection")
	}
	return &closingConn{TCPConn: tcp, closeAfter: l.closeAfter}, nil
}

// A call after an idle spell never goes out on a connection the gate closes:
// the transport would not resend the POST, and the request would get a 503.
func TestNoCallOnAConnectionTheGateClosed(t *testing.T) {
	t.Parallel()
	closeAfter := GateIdleTimeout + 250*time.Millisecond
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req wireRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode authorize request: %v", err)
		}
		allowWithHash(w, req)
	}))
	srv.Listener = closingListener{Listener: srv.Listener, closeAfter: closeAfter}
	srv.Start()
	t.Cleanup(srv.Close)
	c := New(testGateProcess(t, srv.URL), time.Minute, nil, nil)
	if _, err := c.Authorize(context.Background(), sampleRequest(nil)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(closeAfter)
	if d, err := c.Authorize(context.Background(), sampleRequest(nil)); err != nil || !d.Allow {
		t.Fatalf("Authorize after %v idle = %+v, %v; want allow", closeAfter, d, err)
	}
}

func testUnixSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "scro-uds-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestGateTransportForUnixSocketFailClosed(t *testing.T) {
	// Ensure HTTP_PROXY never intercepts UDS calls.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")

	dir := testUnixSocketDir(t)
	sockPath := filepath.Join(dir, "gate.sock")

	ln, err := uds.Listen(sockPath)
	if err != nil {
		t.Fatalf("uds.Listen: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/authorize":
			var req wireRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode authorize: %v", err)
				http.Error(w, "bad", http.StatusBadRequest)
				return
			}
			allowWithHash(w, req)
		case "/v1/vault/ping":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
		default:
			http.NotFound(w, r)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	cfg, err := config.Parse([]string{
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
		"SCRO_PROXY_GATE_SOCKET=" + sockPath,
		"SCRO_PROXY_SEAM_SECRET=" + testSecret,
	})
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}
	gp := *cfg.GateProcess

	// Valid 0700 dir + 0600 socket succeeds for both authorize and relay.
	client := New(gp, 5*time.Second, nil, nil)
	if d, err := client.Authorize(context.Background(), sampleRequest(nil)); err != nil || !d.Allow {
		t.Fatalf("Authorize over UDS failed: %+v %v", d, err)
	}
	relay := NewRelay(gp, "https://vault.example.com", 5*time.Second, nil)
	if status, body, err := relay.Relay(context.Background(), "ping", "application/json", []byte(`{}`)); err != nil || status != http.StatusOK || string(body) != `{"ok":true}` {
		t.Fatalf("Relay over UDS failed: %d %q %v", status, body, err)
	}

	// Wrong socket mode 0644 refused.
	if err := os.Chmod(sockPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := uds.DialContext(context.Background(), sockPath); err == nil {
		t.Fatal("expected dial refusal for mode 0644 socket")
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		t.Fatal(err)
	}

	// Wrong parent dir mode 0755 refused.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := uds.DialContext(context.Background(), sockPath); err == nil {
		t.Fatal("expected dial refusal for mode 0755 dir")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Symlink socket refused.
	symSock := filepath.Join(dir, "sym.sock")
	if err := os.Symlink(sockPath, symSock); err != nil {
		t.Fatal(err)
	}
	if _, err := uds.DialContext(context.Background(), symSock); err == nil {
		t.Fatal("expected dial refusal for symlink socket")
	}

	// Symlink parent dir refused.
	symDir := filepath.Join(testUnixSocketDir(t), "link")
	if err := os.Symlink(dir, symDir); err != nil {
		t.Fatal(err)
	}
	if _, err := uds.DialContext(context.Background(), filepath.Join(symDir, "gate.sock")); err == nil {
		t.Fatal("expected dial refusal for symlink parent directory")
	}

	// Regular file refused.
	regFile := filepath.Join(dir, "regular.sock")
	if err := os.WriteFile(regFile, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := uds.DialContext(context.Background(), regFile); err == nil {
		t.Fatal("expected dial refusal for regular file")
	}

	// Missing socket refused.
	if _, err := uds.DialContext(context.Background(), filepath.Join(dir, "missing.sock")); err == nil {
		t.Fatal("expected dial refusal for missing socket")
	}
}

func TestWorkspaceIDAndActorWireOmissionAndValidation(t *testing.T) {
	t.Parallel()
	var seen []map[string]json.RawMessage
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			return
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil {
			t.Errorf("decode raw: %v", err)
			return
		}
		mu.Lock()
		seen = append(seen, raw)
		mu.Unlock()
		var req wireRequest
		if err := json.Unmarshal(body, &req); err != nil {
			t.Errorf("decode wireRequest: %v", err)
			return
		}
		allowWithHash(w, req)
	}))
	t.Cleanup(srv.Close)

	c := New(testGateProcess(t, srv.URL), time.Second, nil, nil)

	// 1. Omitted when unset — zero wire change for solo mode.
	base := sampleRequest(nil)
	if d, err := c.Authorize(context.Background(), base); err != nil || !d.Allow {
		t.Fatalf("baseline Authorize = %+v, %v", d, err)
	}
	// 2. Included when set, and request_hash still matches (allowWithHash verifies).
	withActor := sampleRequest(nil)
	withActor.WorkspaceID = "payments-prod"
	withActor.Actor = &Actor{
		PrincipalID: "alice@example.com",
		Subject:     "sub-123",
		Issuer:      "https://idp.example.com",
		Groups:      []string{"platform-oncall"},
		AuthMethod:  "oidc",
	}
	if d, err := c.Authorize(context.Background(), withActor); err != nil || !d.Allow {
		t.Fatalf("withActor Authorize = %+v, %v", d, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 {
		t.Fatalf("seen %d requests, want 2", len(seen))
	}
	if _, ok := seen[0]["workspace_id"]; ok {
		t.Errorf("unset workspace_id must be omitted from wire JSON")
	}
	if _, ok := seen[0]["actor"]; ok {
		t.Errorf("nil actor must be omitted from wire JSON")
	}
	if got := string(seen[1]["workspace_id"]); got != `"payments-prod"` {
		t.Errorf("workspace_id = %s, want %q", got, "payments-prod")
	}
	var gotActor Actor
	if err := json.Unmarshal(seen[1]["actor"], &gotActor); err != nil {
		t.Fatalf("unmarshal actor: %v", err)
	}
	if !reflect.DeepEqual(&gotActor, withActor.Actor) {
		t.Errorf("actor = %+v, want %+v", gotActor, *withActor.Actor)
	}

	// 3. Invalid workspace_id or actor fails closed before hitting the gate.
	for name, mutate := range map[string]func(*Request){
		"workspace space":      func(r *Request) { r.WorkspaceID = "bad space" },
		"workspace too long":   func(r *Request) { r.WorkspaceID = strings.Repeat("w", 65) },
		"actor bad principal":  func(r *Request) { r.Actor = &Actor{PrincipalID: "alice smith"} },
		"actor control issuer": func(r *Request) { r.Actor = &Actor{Issuer: "https://idp\n.example"} },
		"actor bidi subject":   func(r *Request) { r.Actor = &Actor{Subject: "alice\u202ebob"} },
		"actor c1 subject":     func(r *Request) { r.Actor = &Actor{Subject: "alice\u0085bob"} },
		"actor invalid utf8":   func(r *Request) { r.Actor = &Actor{Subject: "alice\xff"} },
		"actor empty group":    func(r *Request) { r.Actor = &Actor{Groups: []string{""}} },
		"actor too many groups": func(r *Request) {
			groups := make([]string, 65)
			for i := range groups {
				groups[i] = "g"
			}
			r.Actor = &Actor{Groups: groups}
		},
	} {
		bad := sampleRequest(nil)
		mutate(&bad)
		if _, err := c.Authorize(context.Background(), bad); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}
}
