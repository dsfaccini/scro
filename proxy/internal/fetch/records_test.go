package fetch

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/requests"
)

func (hs *harness) readRequestRecord(t *testing.T, method, secret, id string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, RequestRecordsPath+id, nil)
	if secret != "" {
		r.Header.Set("Authorization", "Bearer "+secret)
	}
	w := httptest.NewRecorder()
	hs.h.ServeHTTP(w, r)
	return w
}

// GET /v1/request-records/{request_id} answers, while unlocked, whether the
// proxy process holds the record, and no member of it (docs/seam.md §11). It
// answers 503 while the vault is not unlocked and logs only a refused bearer,
// method or id.
func TestRequestRecordRead(t *testing.T) {
	hs := newHarness(t)
	held, gone := "req_"+strings.Repeat("A", 22), "req_"+strings.Repeat("B", 22)
	hs.records.Held(requests.Record{RequestID: held, Gate: "github", AgentID: "buildbox", URL: "https://api.github.com/repos/o/r?secret=1"})

	for _, state := range []VaultState{{Vault: "locked", Since: t0, LockedBy: "start"}, {Vault: "uninitialized", Since: t0}} {
		hs.vaultState.set(state)
		if w := hs.readRequestRecord(t, http.MethodGet, seamSecret, held); w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"vault locked"}`+"\n" {
			t.Fatalf("%s: %d %s", state.Vault, w.Code, w.Body.String())
		}
	}
	hs.vaultState.set(VaultState{Vault: "unlocked", Since: t0, WindowEndsAt: t0.Add(time.Hour)})
	for id, want := range map[string]string{held: `{"kept":true}`, gone: `{"kept":false}`} {
		w := hs.readRequestRecord(t, http.MethodGet, seamSecret, id)
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" || w.Body.String() != want+"\n" {
			t.Fatalf("%s: %d %v %s", id, w.Code, w.Header(), w.Body.String())
		}
	}

	for _, id := range []string{"", "req_short", held + "/x", "apr_" + strings.Repeat("A", 22)} {
		if w := hs.readRequestRecord(t, http.MethodGet, seamSecret, id); w.Code != http.StatusBadRequest {
			t.Fatalf("id %q: %d %s", id, w.Code, w.Body.String())
		}
	}
	for _, secret := range []string{"", otherSecret, seamSecret + "x"} {
		if w := hs.readRequestRecord(t, http.MethodGet, secret, held); w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" || strings.Contains(w.Body.String(), "kept") {
			t.Fatalf("bearer %q: %d %s", secret, w.Code, w.Body.String())
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead} {
		if w := hs.readRequestRecord(t, method, seamSecret, held); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodGet {
			t.Fatalf("%s: %d", method, w.Code)
		}
	}
	logs := hs.logs.String()
	for status, n := range map[string]int{"400": 4, "401": 3, "405": 4} {
		if got := strings.Count(logs, `msg="request record read refused" status=`+status); got != n {
			t.Errorf("%d log lines with status %s, want %d:\n%s", got, status, n, logs)
		}
	}
	if strings.Contains(logs, "status=503") || strings.Contains(logs, "secret=1") || strings.Contains(logs, seamSecret) {
		t.Errorf("the log holds a locked read, a record member or the bearer:\n%s", logs)
	}
	if n := len(hs.audit.records()); n != 0 {
		t.Fatalf("request record reads wrote %d audit records", n)
	}
}
