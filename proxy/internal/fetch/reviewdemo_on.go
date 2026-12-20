//go:build scrodemo

package fetch

import "github.com/dsfaccini/scro/proxy/internal/store"

// The gate verifies restricted finishes against the kind of the same key
// that verifies the assertion. A demo passkey can still unlock the vault.
func passkeyKindForGate(p store.Passkey) string {
	if p.ReviewDemo {
		return store.PasskeyApprovesOnly
	}
	return p.Kind()
}
