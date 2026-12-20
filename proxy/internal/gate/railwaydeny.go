package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/railway"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// checkRailwayDeny accepts a deny for a call of the gate railway only in the
// shape the Railway CLI prints (docs/formats.md "Deny shapes", Railway;
// docs/design/railway.md §7.2). On the up route (railway.UpRoute): status
// 400 and exactly {"message"}, as railway.UpErrorBody writes it. On any
// other route: status 400 to 499 but 429, which the CLI reports as Railway's
// rate limit, and GraphQL's error envelope as railway.ErrorBody writes it:
// exactly data null and errors, one error of exactly message and
// extensions, whose extensions are exactly the code railway.CodeDenied, or
// railway.CodeApprovalPending and the approval. Both: application/json; at
// most 64 KiB of valid UTF-8 and no key twice; a message of 1 to 4096 code
// points that starts "scro: ", with no control character but LF and no
// phrase the CLI reads as a login or token failure (railway.Misread). Any
// other deny is invalid.
func checkRailwayDeny(r Request, d Decision) error {
	u, err := url.Parse(r.URL)
	if err != nil {
		return errors.New("Railway deny: the request URL does not parse")
	}
	up := railway.UpRoute(r.Method, u.EscapedPath())
	switch {
	case up && d.Status != http.StatusBadRequest:
		return fmt.Errorf("Railway deny status %d on the up route is not 400", d.Status)
	case d.Status < 400 || d.Status > 499 || d.Status == http.StatusTooManyRequests:
		return fmt.Errorf("Railway deny status %d is not 400 to 499 but 429", d.Status)
	case d.ContentType != "application/json":
		return errors.New("Railway deny content_type is not application/json")
	case len(d.Body) > maxAWSDenyBytes || !utf8.Valid(d.Body):
		return errors.New("Railway deny body is over 64 KiB or not valid UTF-8")
	}
	if _, err := webauthn.CanonicalObject(d.Body); err != nil {
		return errors.New("Railway deny body is not a strict JSON object")
	}
	var msg string
	if up {
		top, err := exactMembers(d.Body, "message")
		m, ok := jsonString(top["message"])
		if err != nil || !ok {
			return errors.New(`Railway deny body on the up route must be exactly {"message"}`)
		}
		msg = m
	} else if msg, err = railwayGraphQLMessage(d.Body); err != nil {
		return err
	}
	if !strings.HasPrefix(msg, "scro: ") {
		return errors.New("Railway deny message does not start with scro: ")
	}
	if err := checkAWSMessage(msg); err != nil {
		return errors.New(strings.Replace(err.Error(), "AWS", "Railway", 1))
	}
	if railway.Misread(msg) {
		return errors.New("Railway deny message holds a phrase the Railway CLI reads as a login or token failure")
	}
	return nil
}

// railwayGraphQLMessage returns the message of body, GraphQL's error
// envelope as railway.ErrorBody writes it.
func railwayGraphQLMessage(body []byte) (string, error) {
	top, err := exactMembers(body, "data", "errors")
	if err != nil || string(top["data"]) != "null" {
		return "", errors.New("Railway deny body must hold exactly data null and errors")
	}
	var errs []json.RawMessage
	if json.Unmarshal(top["errors"], &errs) != nil || len(errs) != 1 {
		return "", errors.New("Railway deny errors must be one error")
	}
	e, err := exactMembers(errs[0], "message", "extensions")
	msg, ok := jsonString(e["message"])
	if err != nil || !ok {
		return "", errors.New("Railway deny error must be exactly a string message and extensions")
	}
	ext, err := exactMembers(e["extensions"], "code", "approval")
	if err != nil {
		ext, err = exactMembers(e["extensions"], "code")
	}
	code, ok := jsonString(ext["code"])
	if err != nil || !ok {
		return "", errors.New("Railway deny extensions must be exactly a code and, for an ask refusal, the approval")
	}
	approval, named := ext["approval"]
	switch {
	case code == railway.CodeApprovalPending && !googleApproval.MatchString(approvalID(approval)):
		return "", errors.New("Railway ask refusal extensions must name its approval")
	case code == railway.CodeDenied && named:
		return "", errors.New("Railway deny names an approval only in an ask refusal")
	case code != railway.CodeDenied && code != railway.CodeApprovalPending:
		return "", fmt.Errorf("Railway deny code %q is not %s or %s", code, railway.CodeDenied, railway.CodeApprovalPending)
	}
	return msg, nil
}

// exactMembers decodes raw, a JSON object, whose members are exactly names,
// each spelled exactly so: Go's decoder would also take "Message", which the
// Railway CLI does not read.
func exactMembers(raw json.RawMessage, names ...string) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil || len(m) != len(names) {
		return nil, errors.New("not an object of exactly these members")
	}
	for _, n := range names {
		if _, ok := m[n]; !ok {
			return nil, errors.New("not an object of exactly these members")
		}
	}
	return m, nil
}

// approvalID is raw as a JSON string, or "" when it is none.
func approvalID(raw json.RawMessage) string {
	s, _ := jsonString(raw)
	return s
}
