package fetch

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func (hs *harness) readPasskeys(t *testing.T, method, secret string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, PasskeysPath, nil)
	if secret != "" {
		r.Header.Set("Authorization", "Bearer "+secret)
	}
	w := httptest.NewRecorder()
	hs.h.ServeHTTP(w, r)
	return w
}

var (
	unlocksSPKI  = []byte("spki-of-the-phone-passkey-0123456789")
	approvesSPKI = []byte("spki-of-the-laptop-passkey-0123456789")
)

func verifiedList() []store.Passkey {
	at := time.Date(2026, 11, 1, 9, 30, 0, 0, time.UTC)
	return []store.Passkey{
		{CredentialID: []byte{1, 2, 3}, Name: "phone", PublicKey: unlocksSPKI, Alg: -7, SignCount: 9, CreatedAt: at,
			PRFSalt: bytes.Repeat([]byte{4}, 32), WrappedVaultKey: bytes.Repeat([]byte{5}, 60), MAC: bytes.Repeat([]byte{6}, 32)},
		{CredentialID: []byte{7, 8, 9}, Name: "laptop", PublicKey: approvesSPKI, Alg: -8, CreatedAt: at.Add(time.Hour), MAC: bytes.Repeat([]byte{10}, 32)},
	}
}

// GET /v1/passkeys serves the verified list with exactly the seam members, and
// nothing a passkey record holds besides them.
func TestPasskeysRead(t *testing.T) {
	hs := newHarness(t)
	hs.passkeys.set(verifiedList())
	w := hs.readPasskeys(t, http.MethodGet, seamSecret)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("read = %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	b64 := base64.RawURLEncoding.EncodeToString
	want := `{"passkeys":[` +
		`{"credential_id":"` + b64([]byte{1, 2, 3}) + `","name":"phone","public_key":"` + b64(unlocksSPKI) + `","alg":-7,"kind":"unlocks","created_at":"2026-11-01T09:30:00Z"},` +
		`{"credential_id":"` + b64([]byte{7, 8, 9}) + `","name":"laptop","public_key":"` + b64(approvesSPKI) + `","alg":-8,"kind":"approves only","created_at":"2026-11-01T10:30:00Z"}]}` + "\n"
	if w.Body.String() != want {
		t.Fatalf("read body\n got %s\nwant %s", w.Body.String(), want)
	}
	logs := hs.logs.String()
	for _, leak := range []string{b64(unlocksSPKI), b64(approvesSPKI), b64([]byte{1, 2, 3}), "phone", seamSecret} {
		if strings.Contains(logs, leak) {
			t.Errorf("the log holds %q:\n%s", leak, logs)
		}
	}
	if !strings.Contains(logs, `msg="passkey read" status=200 passkeys=2`) {
		t.Errorf("no log line for the read:\n%s", logs)
	}
}

// Before the first unlock since start there is no verified list: 503, and an
// empty list is not served in its place.
func TestPasskeysReadBeforeFirstUnlock(t *testing.T) {
	hs := newHarness(t)
	w := hs.readPasskeys(t, http.MethodGet, seamSecret)
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusServiceUnavailable || body["error"] == "" || strings.Contains(w.Body.String(), "passkeys\":") {
		t.Fatalf("read before the first unlock = %d %s", w.Code, w.Body.String())
	}
}

// The read authenticates as a fetch does, takes only GET, and spends no fetch
// budget and writes no audit record.
func TestPasskeysReadRefusals(t *testing.T) {
	hs := newHarness(t, "SCRO_PROXY_GATE_GITHUB_FETCH_GET_PER_MINUTE=1")
	hs.passkeys.set(verifiedList())
	for _, secret := range []string{"", otherSecret, seamSecret + "x"} {
		w := hs.readPasskeys(t, http.MethodGet, secret)
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" || strings.Contains(w.Body.String(), "public_key") {
			t.Fatalf("bearer %q: %d %s", secret, w.Code, w.Body.String())
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead} {
		if w := hs.readPasskeys(t, method, seamSecret); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodGet {
			t.Fatalf("%s: %d", method, w.Code)
		}
	}
	for range 5 {
		if w := hs.readPasskeys(t, http.MethodGet, seamSecret); w.Code != http.StatusOK {
			t.Fatalf("read = %d", w.Code)
		}
	}
	if n := len(hs.audit.records()); n != 0 {
		t.Fatalf("passkey reads wrote %d audit records", n)
	}
	// The one fetch GET the budget holds still goes through.
	if w := hs.do(t, seamSecret, fetchBody("github-ro", "GET", "https://api.example.com/repos/o/r/pulls/2", "")); w.Code != http.StatusOK {
		t.Fatalf("fetch GET after passkey reads = %d %s", w.Code, w.Body.String())
	}

	// Without a gate process there is no seam secret, and nothing authenticates.
	cfg := hs.h.cfg
	cfg.SeamSecret = config.Secret{}
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	hs.h = h
	for _, secret := range []string{seamSecret, ""} {
		if w := hs.readPasskeys(t, http.MethodGet, secret); w.Code != http.StatusUnauthorized {
			t.Fatalf("no gate process, bearer %q: %d", secret, w.Code)
		}
	}
}

func TestPasskeysReadPropagatesPrincipalAndRoles(t *testing.T) {
	hs := newHarness(t)
	at := time.Date(2026, 11, 1, 9, 30, 0, 0, time.UTC)
	hs.passkeys.set([]store.Passkey{
		{
			CredentialID:    []byte{1, 2, 3},
			Name:            "legacy",
			PublicKey:       unlocksSPKI,
			Alg:             -7,
			PRFSalt:         bytes.Repeat([]byte{4}, 32),
			WrappedVaultKey: bytes.Repeat([]byte{5}, 60),
			CreatedAt:       at,
			MAC:             bytes.Repeat([]byte{6}, 32),
		},
		{
			CredentialID: []byte{7, 8, 9},
			Name:         "alice-phone",
			PublicKey:    approvesSPKI,
			Alg:          -8,
			PrincipalID:  "alice@example.com",
			Roles:        []string{"approver"},
			CreatedAt:    at.Add(time.Hour),
			MAC:          bytes.Repeat([]byte{10}, 32),
		},
	})
	w := hs.readPasskeys(t, http.MethodGet, seamSecret)
	if w.Code != http.StatusOK {
		t.Fatalf("read = %d %s", w.Code, w.Body.String())
	}
	var decoded struct {
		Passkeys []map[string]any `json:"passkeys"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Passkeys) != 2 {
		t.Fatalf("got %d passkeys, want 2", len(decoded.Passkeys))
	}
	if _, ok := decoded.Passkeys[0]["principal_id"]; ok {
		t.Errorf("legacy passkey should omit principal_id: %v", decoded.Passkeys[0])
	}
	if _, ok := decoded.Passkeys[0]["roles"]; ok {
		t.Errorf("legacy passkey should omit roles: %v", decoded.Passkeys[0])
	}
	if got := decoded.Passkeys[1]["principal_id"]; got != "alice@example.com" {
		t.Errorf("principal_id = %v, want alice@example.com", got)
	}
	roles, ok := decoded.Passkeys[1]["roles"].([]any)
	if !ok || len(roles) != 1 || roles[0] != "approver" {
		t.Errorf("roles = %v, want [approver]", decoded.Passkeys[1]["roles"])
	}
}
