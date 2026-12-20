package store

import (
	"testing"
	"time"
)

func TestExtendPasskeyOfferWindowBeforeOldDeadline(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	oldEnd := start.Add(time.Minute)
	expires := start.Add(10 * time.Minute)
	st := State{PasskeyOfferStatuses: []PasskeyOfferStatus{{State: OfferOffered, ExpiresAt: expires, WindowEndsAt: oldEnd}}}
	st.ExtendPasskeyOfferWindow(oldEnd.Add(-time.Second), start.Add(time.Hour))
	st.PrunePasskeyOfferStatuses(oldEnd.Add(time.Second))
	if got := st.PasskeyOfferStatuses[0]; got.State != OfferOffered || !got.OpenDeadline().Equal(expires) {
		t.Fatalf("a commit after the old window closed an extended offer: %+v", got)
	}
	st.PrunePasskeyOfferStatuses(expires)
	if got := st.PasskeyOfferStatuses[0]; got.State != OfferEnded || !got.ExpiresAt.Equal(expires.Add(OfferReceiptLifetime)) {
		t.Fatalf("a window extension changed the offer's own expiry: %+v", got)
	}
}
