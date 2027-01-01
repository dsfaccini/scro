package fetch

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

type fakeSSHTargets []store.SSHTarget

func (f fakeSSHTargets) SSHTargets() []store.SSHTarget { return f }

func TestSSHTargetsRead(t *testing.T) {
	hs := newHarness(t)
	hs.h.cfg.SSHTargets = fakeSSHTargets{{ID: "web", Label: "Web", Env: "production", Port: 22, AllowedUsers: []string{"root"}, MAC: []byte("a-mac"), ApproverRequirement: store.ApproverIOSIfPaired}}
	hs.vaultState.set(VaultState{Vault: "unlocked", Since: t0, WindowEndsAt: t0.Add(1)})
	read := func(method, secret string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, SSHTargetsPath, nil)
		r.Header.Set("Authorization", "Bearer "+secret)
		w := httptest.NewRecorder()
		hs.h.ServeHTTP(w, r)
		return w
	}
	w := read(http.MethodGet, seamSecret)
	var body struct{ Targets []store.SSHTargetSummary }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusOK || len(body.Targets) != 1 || body.Targets[0].ID != "web" || body.Targets[0].ContractSHA256 == "" {
		t.Fatalf("read = %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "mac") {
		t.Errorf("the read holds the record MAC: %s", w.Body)
	}
	if w := read(http.MethodGet, otherSecret); w.Code != http.StatusUnauthorized {
		t.Errorf("another secret: %d", w.Code)
	}
	if w := read(http.MethodPost, seamSecret); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
	hs.vaultState.set(VaultState{Vault: "locked", Since: t0, LockedBy: "start"})
	if w := read(http.MethodGet, seamSecret); w.Code != http.StatusServiceUnavailable {
		t.Errorf("locked: %d", w.Code)
	}
}

func TestPasskeysReadNamesPhones(t *testing.T) {
	hs := newHarness(t)
	list := verifiedList()
	list[0].UnwrapKey = make([]byte, 65)
	hs.passkeys.set(list)
	hs.passkeys.enrolled = list[1].CredentialID
	var body struct{ Passkeys []passkeyView }
	if err := json.Unmarshal(hs.readPasskeys(t, http.MethodGet, seamSecret).Body.Bytes(), &body); err != nil || len(body.Passkeys) != 2 {
		t.Fatal(err)
	}
	if a, b := body.Passkeys[0], body.Passkeys[1]; !a.App || a.IOSDeviceEnrolled || b.App || !b.IOSDeviceEnrolled {
		t.Errorf("%+v %+v", a, b)
	}
}
