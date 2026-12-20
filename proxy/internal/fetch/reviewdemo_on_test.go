//go:build scrodemo

package fetch

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

func TestPasskeysReadLimitsReviewDemoPasskeyToApprovals(t *testing.T) {
	hs := newHarness(t)
	list := verifiedList()
	app := list[0]
	app.CredentialID = []byte{10, 11, 12}
	app.PRFSalt = nil
	app.UnwrapKey = make([]byte, 65)
	app.ReviewDemo = true
	if !app.Unlocks() {
		t.Fatal("the app passkey must still be able to unlock the vault")
	}
	hs.passkeys.set(append(list, app))
	w := hs.readPasskeys(t, http.MethodGet, seamSecret)
	var body struct{ Passkeys []passkeyView }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusOK || len(body.Passkeys) != 3 {
		t.Fatalf("passkey read: %d %s (%v)", w.Code, w.Body, err)
	}
	if body.Passkeys[0].Kind != store.PasskeyUnlocks || body.Passkeys[2].Kind != store.PasskeyApprovesOnly {
		t.Fatalf("unexpected kinds on the passkey read: %+v", body.Passkeys)
	}
}
