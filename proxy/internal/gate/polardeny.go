package gate

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/polar"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// checkPolarDeny accepts a deny for a call of the gate polar only in Polar's
// error shape as polar.ErrorBody writes it: status 400 to 499 except 429,
// which Polar's SDKs retry; application/json; at most 64 KiB of valid UTF-8
// and no duplicate keys; exactly {"error", "detail"}; error
// polar.ErrorApprovalPending exactly for an ask refusal, else
// polar.ErrorDenied; and detail 1 to 4096 code points starting "scro: " with
// no control character except LF.
func checkPolarDeny(d Decision) error {
	if d.Status < 400 || d.Status > 499 || d.Status == 429 {
		return fmt.Errorf("Polar deny status %d is not 400 to 499 except 429", d.Status)
	}
	if d.ContentType != "application/json" {
		return errors.New("Polar deny content_type is not application/json")
	}
	if len(d.Body) > maxAWSDenyBytes || !utf8.Valid(d.Body) {
		return errors.New("Polar deny body is over 64 KiB or not valid UTF-8")
	}
	if _, err := webauthn.CanonicalObject(d.Body); err != nil {
		return errors.New("Polar deny body is not a strict JSON object")
	}
	top, err := exactMembers(d.Body, "error", "detail")
	if err != nil {
		return errors.New("Polar deny body must hold exactly error and detail")
	}
	want := polar.ErrorDenied
	if d.PendingApproval {
		want = polar.ErrorApprovalPending
	}
	if got, ok := jsonString(top["error"]); !ok || got != want {
		return fmt.Errorf("Polar deny error %q is not %q", got, want)
	}
	detail, ok := jsonString(top["detail"])
	if !ok || !strings.HasPrefix(detail, "scro: ") {
		return errors.New("Polar deny detail does not start with scro: ")
	}
	if err := checkAWSMessage(detail); err != nil {
		return errors.New(strings.Replace(err.Error(), "AWS", "Polar", 1))
	}
	return nil
}
