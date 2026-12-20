package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/cloudflare"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// checkCloudflareDeny accepts a deny for a call of the gate cloudflare only in
// Cloudflare's v4 error envelope as cloudflare.ErrorBody writes it
// (docs/formats.md "Deny shapes", Cloudflare): status 400 to 499 but 429,
// which Wrangler retries; application/json; at most 64 KiB of valid UTF-8 and
// no key twice; exactly success false, errors, messages and result null; one
// error whose code is cloudflare.CodeDenied, or cloudflare.CodeApprovalPending
// with a meta that names exactly its approval; each message of the error's
// code; and every message text 1 to 4096 code points, starting "scro: ", with
// no control character but LF. Any other deny is invalid.
func checkCloudflareDeny(d Decision) error {
	if d.Status < 400 || d.Status > 499 || d.Status == 429 {
		return fmt.Errorf("Cloudflare deny status %d is not 400 to 499 but 429", d.Status)
	}
	if d.ContentType != "application/json" {
		return errors.New("Cloudflare deny content_type is not application/json")
	}
	if len(d.Body) > maxAWSDenyBytes || !utf8.Valid(d.Body) {
		return errors.New("Cloudflare deny body is over 64 KiB or not valid UTF-8")
	}
	if _, err := webauthn.CanonicalObject(d.Body); err != nil {
		return errors.New("Cloudflare deny body is not a strict JSON object")
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(d.Body, &members); err != nil || len(members) != 4 ||
		string(members["success"]) != "false" || string(members["result"]) != "null" || members["errors"] == nil || members["messages"] == nil {
		return errors.New("Cloudflare deny body must hold exactly success false, errors, messages and result null")
	}
	var errs, messages []cloudflare.Entry
	if strictEntries(members["errors"], &errs) != nil || strictEntries(members["messages"], &messages) != nil || len(errs) != 1 {
		return errors.New("Cloudflare deny errors must be one {code, message} and messages a list of them")
	}
	e := errs[0]
	switch {
	case e.Code == cloudflare.CodeApprovalPending && (len(e.Meta) != 1 || !googleApproval.MatchString(e.Meta["approval"])):
		return errors.New("Cloudflare ask refusal meta must name exactly its approval")
	case e.Code == cloudflare.CodeDenied && e.Meta != nil:
		return errors.New("Cloudflare deny meta is only for an ask refusal")
	case e.Code != cloudflare.CodeDenied && e.Code != cloudflare.CodeApprovalPending:
		return fmt.Errorf("Cloudflare deny code %d is not %d or %d", e.Code, cloudflare.CodeDenied, cloudflare.CodeApprovalPending)
	}
	for _, m := range messages {
		if m.Code != e.Code || m.Meta != nil {
			return errors.New("Cloudflare deny messages take the error's code and no meta")
		}
	}
	for _, m := range append([]cloudflare.Entry{e}, messages...) {
		if !strings.HasPrefix(m.Message, "scro: ") {
			return errors.New("Cloudflare deny message does not start with scro: ")
		}
		if err := checkAWSMessage(m.Message); err != nil {
			return errors.New(strings.Replace(err.Error(), "AWS", "Cloudflare", 1))
		}
	}
	return nil
}

// strictEntries decodes raw, a JSON array, into entries whose members are
// code and message, and meta at most, each spelled exactly so: Go's decoder
// would also take "Message", which Wrangler and cf do not read.
func strictEntries(raw json.RawMessage, entries *[]cloudflare.Entry) error {
	var objects []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &objects); err != nil || objects == nil {
		return errors.New("not a list of entries")
	}
	for _, o := range objects {
		_, meta := o["meta"]
		if o["code"] == nil || o["message"] == nil || len(o) != 2 && (len(o) != 3 || !meta) {
			return errors.New("an entry is not {code, message} or {code, message, meta}")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(entries)
}
