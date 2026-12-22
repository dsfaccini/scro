package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/slack"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// checkSlackDeny accepts a deny for r, a call of the gate slack, only as
// slack.ErrorBody writes it: status 200 on slack.APIHost and 403 on
// slack.FilesHost; application/json; at most 64 KiB of valid UTF-8 with no
// key twice; exactly {"ok": false, "error", "response_metadata":
// {"messages"}}; error slack.CodeApprovalPending exactly for an ask refusal,
// else slack.CodeDenied; and one message, "[ERROR] scro: …", whose text after
// the prefix is 1 to 4096 code points with no control character except LF.
func checkSlackDeny(r Request, d Decision) error {
	u, err := url.Parse(r.URL)
	if err != nil {
		return errors.New("Slack call URL does not parse")
	}
	want := http.StatusForbidden
	if u.Host == slack.APIHost {
		want = http.StatusOK
	}
	if d.Status != want {
		return fmt.Errorf("Slack deny status %d on %s is not %d", d.Status, u.Host, want)
	}
	if d.ContentType != "application/json" {
		return errors.New("Slack deny content_type is not application/json")
	}
	if len(d.Body) > maxAWSDenyBytes || !utf8.Valid(d.Body) {
		return errors.New("Slack deny body is over 64 KiB or not valid UTF-8")
	}
	if _, err := webauthn.CanonicalObject(d.Body); err != nil {
		return errors.New("Slack deny body is not a strict JSON object")
	}
	top, err := exactMembers(d.Body, "ok", "error", "response_metadata")
	if err != nil || string(top["ok"]) != "false" {
		return errors.New("Slack deny body must hold exactly ok false, error and response_metadata")
	}
	code := slack.CodeDenied
	if d.PendingApproval {
		code = slack.CodeApprovalPending
	}
	if got, ok := jsonString(top["error"]); !ok || got != code {
		return fmt.Errorf("Slack deny error %q is not %q", got, code)
	}
	meta, err := exactMembers(top["response_metadata"], "messages")
	var messages []json.RawMessage
	if err != nil || json.Unmarshal(meta["messages"], &messages) != nil || len(messages) != 1 {
		return errors.New("Slack deny response_metadata must hold exactly messages, one message")
	}
	text, _ := jsonString(messages[0])
	msg, ok := strings.CutPrefix(text, slack.MessagePrefix)
	if !ok || !strings.HasPrefix(msg, "scro: ") {
		return errors.New("Slack deny message does not start with [ERROR] scro: ")
	}
	if err := checkAWSMessage(msg); err != nil {
		return errors.New(strings.Replace(err.Error(), "AWS", "Slack", 1))
	}
	return nil
}
