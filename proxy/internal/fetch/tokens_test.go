package fetch

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

func (hs *harness) readTokenExpiries(t *testing.T, method, secret string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, TokenExpiriesPath, nil)
	if secret != "" {
		r.Header.Set("Authorization", "Bearer "+secret)
	}
	w := httptest.NewRecorder()
	hs.h.ServeHTTP(w, r)
	return w
}

// GET /v1/token-expiries serves, while unlocked, the id, agent id, label,
// expiry and alerts of every token with an alert, in state order, and nothing
// else a token record holds (docs/seam.md §9, C179). It answers 503 while the
// vault is not unlocked and logs only a refused bearer or method.
func TestTokenExpiriesRead(t *testing.T) {
	hs := newHarness(t)
	expires := time.Date(2026, 11, 27, 12, 25, 0, 987654321, time.FixedZone("EST", -5*3600))
	hs.state.mu.Lock()
	hs.state.tokens = []store.Token{
		{ID: "AAECAwQFBgc", AgentID: "buildbox", Label: "Mac / zeppelin-claude", Alerts: []int64{86400, 14400}, ExpiresAt: expires,
			SecretHash: []byte("hash"), Credentials: []string{"github-ro"}, MAC: []byte("mac")},
		{ID: "BBECAwQFBgc", AgentID: "laptop", ExpiresAt: expires},
		{ID: "CCECAwQFBgc", AgentID: "Runner", Alerts: []int64{3600}, ExpiresAt: expires},
	}
	hs.state.mu.Unlock()

	for _, state := range []VaultState{{Vault: "locked", Since: t0, LockedBy: "start"}, {Vault: "uninitialized", Since: t0}} {
		hs.vaultState.set(state)
		if w := hs.readTokenExpiries(t, http.MethodGet, seamSecret); w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"vault locked"}`+"\n" {
			t.Fatalf("%s: %d %s", state.Vault, w.Code, w.Body.String())
		}
	}
	hs.vaultState.set(VaultState{Vault: "unlocked", Since: t0, WindowEndsAt: t0.Add(time.Hour)})
	w := hs.readTokenExpiries(t, http.MethodGet, seamSecret)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("read = %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	want := `{"tokens":[` +
		`{"id":"AAECAwQFBgc","agent_id":"buildbox","label":"Mac / zeppelin-claude","expires_at":"2026-11-27T17:25:00Z","alerts_s":[86400,14400]},` +
		`{"id":"CCECAwQFBgc","agent_id":"runner","label":"","expires_at":"2026-11-27T17:25:00Z","alerts_s":[3600]}]}` + "\n"
	if w.Body.String() != want {
		t.Fatalf("read body\n got %s\nwant %s", w.Body.String(), want)
	}

	for _, secret := range []string{"", otherSecret, seamSecret + "x"} {
		if w := hs.readTokenExpiries(t, http.MethodGet, secret); w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" || strings.Contains(w.Body.String(), "buildbox") {
			t.Fatalf("bearer %q: %d %s", secret, w.Code, w.Body.String())
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead} {
		if w := hs.readTokenExpiries(t, method, seamSecret); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodGet {
			t.Fatalf("%s: %d", method, w.Code)
		}
	}
	logs := hs.logs.String()
	if n := strings.Count(logs, `msg="token expiry read refused" status=401`); n != 3 {
		t.Errorf("%d log lines for the 3 refused bearers:\n%s", n, logs)
	}
	if n := strings.Count(logs, `msg="token expiry read refused" status=405`); n != 4 {
		t.Errorf("%d log lines for the 4 refused methods:\n%s", n, logs)
	}
	if strings.Contains(logs, "status=503") || strings.Contains(logs, seamSecret) || strings.Contains(logs, otherSecret) {
		t.Errorf("the log holds a locked read or a bearer:\n%s", logs)
	}
	if n := len(hs.audit.records()); n != 0 {
		t.Fatalf("token expiry reads wrote %d audit records", n)
	}
}
