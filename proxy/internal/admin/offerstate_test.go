package admin

import (
	"errors"
	"testing"
)

// TestOfferTransition: the passkey offer state machine accepts exactly
// pending→possessed, possessed→added, and close from pending or possessed.
func TestOfferTransition(t *testing.T) {
	t.Parallel()
	legal := map[[2]uint8]offerState{
		{uint8(offerPending), uint8(offerPossess)}: offerPossessed,
		{uint8(offerPossessed), uint8(offerAdd)}:   offerAdded,
		{uint8(offerPending), uint8(offerClose)}:   offerClosed,
		{uint8(offerPossessed), uint8(offerClose)}: offerClosed,
	}
	for _, s := range []offerState{offerPending, offerPossessed, offerAdded, offerClosed} {
		for _, e := range []offerEvent{offerPossess, offerAdd, offerClose} {
			got, err := offerTransition(s, e)
			want, ok := legal[[2]uint8{uint8(s), uint8(e)}]
			switch {
			case ok && (err != nil || got != want):
				t.Errorf("%s in %s = %s, %v; want %s", e, s, got, err, want)
			case !ok && (!errors.Is(err, errIllegalOfferTransition) || got != s):
				t.Errorf("%s in %s = %s, %v; want refused", e, s, got, err)
			}
		}
	}
	if offerAdded.open() || offerClosed.open() || !offerPending.open() || !offerPossessed.open() {
		t.Error("open() is wrong")
	}
}
