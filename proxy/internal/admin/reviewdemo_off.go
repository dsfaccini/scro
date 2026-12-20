//go:build !scrodemo

package admin

import (
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// reviewDemoSwitch is empty: only a build with the scrodemo tag has the
// review demo's switches (docs/design/native-app.md §8.3).
type reviewDemoSwitch struct{}

// acceptForReviewDemo does nothing: in this build only the vault page adds
// an offered passkey.
func (h *Handler) acceptForReviewDemo(*passkeyOffer, *webauthn.Assertion) error { return nil }

// checkReviewDemoSigner refuses nothing: in this build no passkey joins
// without a passkey's tap.
func (h *Handler) checkReviewDemoSigner(string, store.Passkey) error { return nil }

// checkReviewDemoRelay refuses nothing, for the same reason.
func (h *Handler) checkReviewDemoRelay(string, []byte) error { return nil }
