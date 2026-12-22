package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/hetzner"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// checkHetznerDeny accepts a deny for a call of the gate hetzner only in
// Hetzner Cloud's v1 error envelope as hetzner.ErrorBody writes it:
// status 400 to 499 except 429; application/json; at most 64 KiB of valid
// UTF-8 and no duplicate keys; exactly {"error":{"code", "message"}}; code
// hetzner.CodeDenied or hetzner.CodeApprovalPending; and message 1 to 4096
// code points starting "scro: " with no control character except LF.
func checkHetznerDeny(d Decision) error {
	if d.Status < 400 || d.Status > 499 || d.Status == 429 {
		return fmt.Errorf("Hetzner deny status %d is not 400 to 499 except 429", d.Status)
	}
	code, err := codeMessageError("Hetzner", d)
	if err != nil {
		return err
	}
	if code != hetzner.CodeDenied && code != hetzner.CodeApprovalPending {
		return fmt.Errorf("Hetzner deny code %q is not %q or %q", code, hetzner.CodeDenied, hetzner.CodeApprovalPending)
	}
	return nil
}

// codeMessageError checks a deny of the provider named who against the error
// shape {"error":{"code", "message"}} and returns its code: application/json;
// at most 64 KiB of valid UTF-8 and no duplicate keys; no other member; and
// message 1 to 4096 code points starting "scro: " with no control character
// except LF.
func codeMessageError(who string, d Decision) (string, error) {
	fail := func(what string) (string, error) { return "", errors.New(who + " deny " + what) }
	if d.ContentType != "application/json" {
		return fail("content_type is not application/json")
	}
	if len(d.Body) > maxAWSDenyBytes || !utf8.Valid(d.Body) {
		return fail("body is over 64 KiB or not valid UTF-8")
	}
	if _, err := webauthn.CanonicalObject(d.Body); err != nil {
		return fail("body is not a strict JSON object")
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(d.Body, &root); err != nil || len(root) != 1 || root["error"] == nil {
		return fail("body must hold exactly error")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(root["error"], &fields); err != nil || len(fields) != 2 || fields["code"] == nil || fields["message"] == nil {
		return fail("error must hold exactly code and message")
	}
	var obj struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	dec := json.NewDecoder(bytes.NewReader(root["error"]))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&obj); err != nil {
		return fail("error fields are not strings")
	}
	if !strings.HasPrefix(obj.Message, "scro: ") {
		return fail("message does not start with scro: ")
	}
	if err := checkAWSMessage(obj.Message); err != nil {
		return "", errors.New(strings.Replace(err.Error(), "AWS", who, 1))
	}
	return obj.Code, nil
}
