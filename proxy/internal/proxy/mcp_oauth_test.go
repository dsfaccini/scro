package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMCPOAuthEnrollIntentLocked503AndSSRFBlock(t *testing.T) {
	h, _, _ := newKeysHarness(t)

	// POST /v1/mcp/enroll-intent registers host for this machine token only.
	r := h.intakePost("POST", enrollIntentPath, `{"host":"mcp.enroll.example"}`)
	if r.status != http.StatusOK || !strings.Contains(r.body, "mcp.enroll.example:443") {
		t.Fatalf("enroll-intent = (%d, %q)", r.status, r.body)
	}
	if !h.proxy.oauth.Intents.Has(h.tokenID, "mcp.enroll.example:443") {
		t.Fatal("expected enroll-intent stored for token")
	}
	if h.proxy.oauth.Intents.Has("other-token", "mcp.enroll.example:443") {
		t.Fatal("enroll-intent must not apply to other tokens")
	}

	// While vault is locked, Leg 1 /token on an enroll-intent host returns HTTP 503 (never 401).
	h.state.setUnlocked(false)
	tc, br := h.terminated("mcp.enroll.example:443")
	defer tc.Close()
	req, err := http.NewRequest(http.MethodPost, "https://mcp.enroll.example/token", strings.NewReader("grant_type=refresh_token&refresh_token=scro-mcp-test"))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "mcp.enroll.example"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.Write(tc); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("locked /token status = %d, want 503", resp.StatusCode)
	}
	h.state.setUnlocked(true)

	// Hostile token_endpoint targeting loopback/RFC1918 is rejected by network guard.
	for _, target := range []string{"127.0.0.1:8082", "10.0.0.1:443", "192.168.1.1:443", "169.254.169.254:80"} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := h.proxy.dialPublic(ctx, "tcp", target)
		cancel()
		if err == nil {
			_ = conn.Close()
			t.Fatalf("dialPublic unexpectedly allowed %s", target)
		}
	}

	// /oauth/complete returns 400 when offer query param is missing and 404 when not stored.
	tc2, br2 := h.terminated("mcp.enroll.example:443")
	defer tc2.Close()
	for _, tcCase := range []struct {
		path       string
		wantStatus int
	}{
		{"/oauth/complete", http.StatusBadRequest},
		{"/oauth/complete?offer=missing", http.StatusNotFound},
	} {
		cReq, err := http.NewRequest(http.MethodGet, "https://mcp.enroll.example"+tcCase.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		cReq.Host = "mcp.enroll.example"
		if err := cReq.Write(tc2); err != nil {
			t.Fatal(err)
		}
		cResp, err := http.ReadResponse(br2, cReq)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(cResp.Body)
		_ = cResp.Body.Close()
		if cResp.StatusCode != tcCase.wantStatus {
			t.Fatalf("GET %s status = %d, want %d", tcCase.path, cResp.StatusCode, tcCase.wantStatus)
		}
	}

	// writeOAuthJSONError encodes control characters into valid JSON.
	rec := httptest.NewRecorder()
	writeOAuthJSONError(rec, http.StatusBadRequest, "invalid_request", "bad\x00line\n\"quote\"")
	var decoded map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("writeOAuthJSONError produced invalid JSON %q: %v", rec.Body.String(), err)
	}
	if decoded["error_description"] != "bad\x00line\n\"quote\"" {
		t.Fatalf("unexpected decoded description: %q", decoded["error_description"])
	}

	// DropMCPOAuth clears enroll intents on vault close.
	h.proxy.DropMCPOAuth()
	if h.proxy.oauth.Intents.Has(h.tokenID, "mcp.enroll.example:443") {
		t.Fatal("expected enroll-intent cleared on DropMCPOAuth")
	}
}
