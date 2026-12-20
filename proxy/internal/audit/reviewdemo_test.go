package audit

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// reviewDemoLog holds a vault.setup record and the review demo's records of
// two app passkeys, the second removing the first, as the scrodemo build's
// internal/admin writes them: each the app passkey's possession over its
// offer's challenge (docs/design/native-app.md §8.3). Both builds' tests read
// it: only the scrodemo build's audit verify accepts it.
type reviewDemoLog struct {
	setup, app1, app2 Entry
	first, a1, a2     *softpasskey.Credential
	regA1             webauthn.Registration
}

func newReviewDemoLog(t *testing.T) reviewDemoLog {
	t.Helper()
	auth := softpasskey.New("vault.test", "https://vault.test")
	var l reviewDemoLog
	var reg1, regA2 webauthn.Registration
	l.first, reg1, _ = auth.Register([]byte{0})
	l.a1, l.regA1, _ = auth.Register([]byte{0})
	l.a2, regA2, _ = auth.Register([]byte{0})
	b, _ := json.Marshal(map[string]any{"kind": "vault.setup", "credential_id": webauthn.Base64URL(l.first.ID), "public_key": reg1.PublicKey, "alg": reg1.Alg, "wrapped_vault_key": "AAAA"})
	l.setup = signedEntry(t, l.first, t0, string(b))
	l.app1 = reviewDemoEntry(t, l.a1, l.regA1, t0.Add(time.Minute), nil)
	l.app2 = reviewDemoEntry(t, l.a2, regA2, t0.Add(2*time.Minute), []webauthn.Base64URL{l.a1.ID})
	return l
}

// reviewDemoEntry is a review_demo.passkey_add entry for app at, removing
// the passkeys removes names.
func reviewDemoEntry(t *testing.T, app *softpasskey.Credential, reg webauthn.Registration, at time.Time, removes []webauthn.Base64URL) Entry {
	t.Helper()
	return reviewDemoOfferEntry(t, app, reg, at, bytes.Repeat([]byte{byte(at.Minute())}, webauthn.OfferIDSize), removes)
}

// reviewDemoOfferEntry is reviewDemoEntry for the offer id offer.
func reviewDemoOfferEntry(t *testing.T, app *softpasskey.Credential, reg webauthn.Registration, at time.Time, offer []byte, removes []webauthn.Base64URL) Entry {
	t.Helper()
	return reviewDemoKeysEntry(t, app, reg, at, offer, append([]byte{4}, bytes.Repeat([]byte{byte(at.Minute())}, 64)...), make([]byte, 113), removes)
}

// reviewDemoKeysEntry is reviewDemoOfferEntry with the unwrap key unwrapKey
// and the wrapped vault key wrapped.
func reviewDemoKeysEntry(t *testing.T, app *softpasskey.Credential, reg webauthn.Registration, at time.Time, offer, unwrapKey, wrapped []byte, removes []webauthn.Base64URL) Entry {
	t.Helper()
	possession, err := app.Assert(webauthn.OfferChallenge(offer, reg.PublicKey, unwrapKey))
	if err != nil {
		t.Fatal(err)
	}
	if removes == nil {
		removes = []webauthn.Base64URL{}
	}
	raw, _ := json.Marshal(map[string]any{
		"alg": reg.Alg, "credential_id": webauthn.Base64URL(app.ID), "kind": "review_demo.passkey_add", "name": "scro app",
		"offer": webauthn.Base64URL(offer), "public_key": reg.PublicKey, "removes": removes,
		"unwrap_key": webauthn.Base64URL(unwrapKey), "wrapped_vault_key": webauthn.Base64URL(wrapped),
	})
	canonical, err := webauthn.CanonicalAction(raw)
	if err != nil {
		t.Fatal(err)
	}
	return Entry{Time: at, PasskeyID: app.ID, Kind: "review_demo.passkey_add", Action: canonical, Nonce: offer, Assertion: &possession}
}

func writeEntries(t *testing.T, es ...Entry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, e := range es {
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	return path
}
