package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/ssbroker"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// checkSSBrokerDeny accepts a deny for a call of the gate ssbroker only in the
// broker's error shape as ssbroker.ErrorBody writes it: status 400 to 499
// except 429; application/json; at most 64 KiB of valid UTF-8 and no duplicate
// keys; exactly {"error", "message"}; error ssbroker.CodeDenied or
// ssbroker.CodeApprovalPending; and message 1 to 4096 code points starting
// "scro: " with no control character except LF.
func checkSSBrokerDeny(d Decision) error {
	fail := func(what string) error { return errors.New("broker deny " + what) }
	if d.Status < 400 || d.Status > 499 || d.Status == 429 {
		return fail(fmt.Sprintf("status %d is not 400 to 499 except 429", d.Status))
	}
	if d.ContentType != "application/json" {
		return fail("content_type is not application/json")
	}
	if len(d.Body) > maxAWSDenyBytes || !utf8.Valid(d.Body) {
		return fail("body is over 64 KiB or not valid UTF-8")
	}
	if _, err := webauthn.CanonicalObject(d.Body); err != nil {
		return fail("body is not a strict JSON object")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(d.Body, &fields); err != nil || len(fields) != 2 || fields["error"] == nil || fields["message"] == nil {
		return fail("body must hold exactly error and message")
	}
	var obj struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(d.Body, &obj); err != nil {
		return fail("fields are not strings")
	}
	if obj.Error != ssbroker.CodeDenied && obj.Error != ssbroker.CodeApprovalPending {
		return fail(fmt.Sprintf("error %q is not %q or %q", obj.Error, ssbroker.CodeDenied, ssbroker.CodeApprovalPending))
	}
	if !strings.HasPrefix(obj.Message, "scro: ") {
		return fail("message does not start with scro: ")
	}
	if err := checkAWSMessage(obj.Message); err != nil {
		return errors.New(strings.Replace(err.Error(), "AWS", "broker", 1))
	}
	return nil
}
