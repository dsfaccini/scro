//go:build !scrodemo

package audit

import (
	"errors"
	"testing"
)

// A release build's audit verify refuses a log that holds a review demo
// record: no passkey of its log signed the add.
func TestVerifyRefusesReviewDemoInDefaultBuild(t *testing.T) {
	l := newReviewDemoLog(t)
	if _, _, err := Verify(writeEntries(t, l.setup)); err != nil {
		t.Fatalf("setup alone: %v", err)
	}
	if _, _, err := Verify(writeEntries(t, l.setup, l.app1)); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("Verify = %v, want ErrBadSignature", err)
	}
}
