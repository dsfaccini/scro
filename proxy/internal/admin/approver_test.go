package admin_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/devices"
)

// TestVerifyApproval: only an assertion by a listed passkey over the exact
// challenge approves, and a passkey paired with an iPhone counts as a phone's.
func TestVerifyApproval(t *testing.T) {
	for kind, phone := range map[string]bool{devices.DeviceKindIOS: true, devices.DeviceKindBrowser: false} {
		e := newR21Env(t, nil)
		sr := e.doAtomicR21SetupKind(kind)
		e.unlockVault(sr)
		challenge := sha256.Sum256([]byte("one login"))
		good := mustJSONBytes(t, gateAssertionJSON(e.mustAssert(sr.passkey, challenge[:])))
		got, err := e.h.VerifyApproval(challenge[:], good)
		if err != nil || got.Phone != phone || !bytes.Equal(got.CredentialID, sr.passkey.ID) {
			t.Errorf("%s: %+v %v", kind, got, err)
		}
		if e.h.PhonePaired() != phone || e.h.IOSDeviceEnrolled(sr.passkey.ID) != phone || e.h.IOSDeviceEnrolled([]byte("another")) {
			t.Errorf("%s: phone paired %t", kind, e.h.PhonePaired())
		}
		other := sha256.Sum256([]byte("another login"))
		if _, err := e.h.VerifyApproval(other[:], good); err == nil {
			t.Errorf("%s: an assertion over another challenge approves", kind)
		}
		stranger := newR21Env(t, nil)
		ssr := stranger.doAtomicR21SetupKind(kind)
		for name, raw := range map[string]json.RawMessage{
			"a passkey not on the list": mustJSONBytes(t, gateAssertionJSON(stranger.mustAssert(ssr.passkey, challenge[:]))),
			"no assertion":              json.RawMessage("null"),
			"not JSON":                  json.RawMessage("x"),
		} {
			if _, err := e.h.VerifyApproval(challenge[:], raw); err == nil {
				t.Errorf("%s: %s approves", kind, name)
			}
		}
	}
}
