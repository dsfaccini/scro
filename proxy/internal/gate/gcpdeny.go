package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/gcp"
)

// googleApproval is an approval id as the gates gcp and
// googleworkspace name it in an ask refusal.
var googleApproval = regexp.MustCompile(`^apr_[A-Za-z0-9_-]{16}$`)

// googleReasons are the google.rpc.ErrorInfo reasons a gcp deny may carry.
var googleReasons = []string{"SCRO_DENIED", "SCRO_LOCKED", "SCRO_APPROVAL_PENDING"}

// checkGoogleDeny accepts a deny for a call of the gates gcp and
// googleworkspace only in Google's error shape (docs/design/google-cloud.md §3 item 7), as gcp.ErrorBody writes
// it: status 400 to 499 but 429, which Google's clients retry;
// application/json; at most 64 KiB of valid UTF-8; error.code the status,
// error.status its google.rpc code name, a message of 1 to 4096 code points
// that starts "scro: " with no control character but LF, and one ErrorInfo
// detail of domain scro.dev whose reason is one of googleReasons and whose
// metadata names exactly the approval for SCRO_APPROVAL_PENDING and is absent
// otherwise. No other member is allowed. Any other deny is invalid.
func checkGoogleDeny(d Decision) error {
	if d.Status < 400 || d.Status > 499 || d.Status == 429 {
		return fmt.Errorf("Google deny status %d is not 400 to 499 but 429", d.Status)
	}
	if d.ContentType != "application/json" {
		return errors.New("Google deny content_type is not application/json")
	}
	if len(d.Body) > maxAWSDenyBytes || !utf8.Valid(d.Body) {
		return errors.New("Google deny body is over 64 KiB or not valid UTF-8")
	}
	var e struct {
		Error struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Status  string `json:"status"`
			Details []struct {
				Type     string            `json:"@type"`
				Reason   string            `json:"reason"`
				Domain   string            `json:"domain"`
				Metadata map[string]string `json:"metadata"`
			} `json:"details"`
		} `json:"error"`
	}
	dec := json.NewDecoder(bytes.NewReader(d.Body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil || dec.More() {
		return errors.New("Google deny body is not one error object of Google's shape")
	}
	if e.Error.Code != d.Status || e.Error.Status != gcp.StatusName(d.Status) || len(e.Error.Details) != 1 {
		return errors.New("Google deny code, status or details do not match the deny's status")
	}
	info := e.Error.Details[0]
	if info.Type != "type.googleapis.com/google.rpc.ErrorInfo" || info.Domain != "scro.dev" || !slices.Contains(googleReasons, info.Reason) {
		return errors.New("Google deny detail is not a scro ErrorInfo")
	}
	pending := info.Reason == "SCRO_APPROVAL_PENDING"
	switch {
	case pending && (len(info.Metadata) != 1 || !googleApproval.MatchString(info.Metadata["approval"])):
		return errors.New("Google ask refusal metadata must name exactly its approval")
	case !pending && info.Metadata != nil:
		return errors.New("Google deny metadata is only for an ask refusal")
	}
	if !strings.HasPrefix(e.Error.Message, "scro: ") {
		return errors.New("Google deny message does not start with scro: ")
	}
	if err := checkAWSMessage(e.Error.Message); err != nil {
		return errors.New(strings.Replace(err.Error(), "AWS", "Google", 1))
	}
	return nil
}
