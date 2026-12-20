package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/fly"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// checkFlyDeny accepts a deny for a call of the gate fly only in the shape
// flyctl prints on the request's route (docs/formats.md "Deny shapes", Fly;
// docs/design/fly.md §5.3), as fly.SurfaceOf picks it:
//
//   - GraphQL: status 200, the one status whose body flyctl's GraphQL client
//     reads, and GraphQL's error envelope as fly.GraphQLErrorBody writes it:
//     exactly data null and errors, one error of exactly message and
//     extensions, whose extensions are exactly the code fly.CodeDenied, or
//     fly.CodeApprovalPending and the approval;
//   - the Machines API and api.fly.io's REST routes: status 403 and exactly
//     {"error", "status"} with status fly.StatusDenied, or {"error",
//     "status", "approval"} with fly.StatusApprovalPending, as
//     fly.RESTErrorBody writes it;
//   - the registry: status 403 and exactly {"errors"}, one error of exactly
//     code fly.RegistryCode and message, and for an ask refusal a detail of
//     exactly the approval, as fly.RegistryErrorBody writes it.
//
// Each: application/json; at most 64 KiB of valid UTF-8 and no key twice; a
// message of 1 to 4096 code points that starts "scro: ", with no control
// character but LF. Any other deny is invalid.
func checkFlyDeny(r Request, d Decision) error {
	u, err := url.Parse(r.URL)
	if err != nil {
		return errors.New("Fly deny: the request URL does not parse")
	}
	surface := fly.SurfaceOf(strings.ToLower(u.Hostname()), u.EscapedPath())
	want := http.StatusForbidden
	if surface == fly.SurfaceGraphQL {
		want = http.StatusOK
	}
	switch {
	case d.Status != want:
		return fmt.Errorf("Fly deny status %d is not %d on this route", d.Status, want)
	case d.ContentType != "application/json":
		return errors.New("Fly deny content_type is not application/json")
	case len(d.Body) > maxAWSDenyBytes || !utf8.Valid(d.Body):
		return errors.New("Fly deny body is over 64 KiB or not valid UTF-8")
	}
	if _, err := webauthn.CanonicalObject(d.Body); err != nil {
		return errors.New("Fly deny body is not a strict JSON object")
	}
	var msg, approval string
	switch surface {
	case fly.SurfaceGraphQL:
		msg, approval, err = flyGraphQLMessage(d.Body)
	case fly.SurfaceRegistry:
		msg, approval, err = flyRegistryMessage(d.Body)
	default:
		msg, approval, err = flyRESTMessage(d.Body)
	}
	if err != nil {
		return err
	}
	if approval != "" && !googleApproval.MatchString(approval) {
		return errors.New("Fly ask refusal must name its approval")
	}
	if !strings.HasPrefix(msg, "scro: ") {
		return errors.New("Fly deny message does not start with scro: ")
	}
	if err := checkAWSMessage(msg); err != nil {
		return errors.New(strings.Replace(err.Error(), "AWS", "Fly", 1))
	}
	return nil
}

// flyGraphQLMessage returns the message and the approval, "" for none, of
// body, GraphQL's error envelope as fly.GraphQLErrorBody writes it.
func flyGraphQLMessage(body []byte) (string, string, error) {
	top, err := exactMembers(body, "data", "errors")
	if err != nil || string(top["data"]) != "null" {
		return "", "", errors.New("Fly GraphQL deny body must hold exactly data null and errors")
	}
	var errs []json.RawMessage
	if json.Unmarshal(top["errors"], &errs) != nil || len(errs) != 1 {
		return "", "", errors.New("Fly GraphQL deny errors must be one error")
	}
	e, err := exactMembers(errs[0], "message", "extensions")
	msg, ok := jsonString(e["message"])
	if err != nil || !ok {
		return "", "", errors.New("Fly GraphQL deny error must be exactly a string message and extensions")
	}
	ext, err := exactMembers(e["extensions"], "code", "approval")
	if err != nil {
		ext, err = exactMembers(e["extensions"], "code")
	}
	code, ok := jsonString(ext["code"])
	if err != nil || !ok {
		return "", "", errors.New("Fly GraphQL deny extensions must be exactly a code and, for an ask refusal, the approval")
	}
	raw, named := ext["approval"]
	approval, isString := jsonString(raw)
	switch {
	case code == fly.CodeApprovalPending && (!named || !isString || approval == ""):
		return "", "", errors.New("Fly ask refusal must name its approval")
	case code == fly.CodeDenied && named:
		return "", "", errors.New("Fly deny names an approval only in an ask refusal")
	case code != fly.CodeDenied && code != fly.CodeApprovalPending:
		return "", "", fmt.Errorf("Fly GraphQL deny code %q is not %s or %s", code, fly.CodeDenied, fly.CodeApprovalPending)
	}
	return msg, approval, nil
}

// flyRESTMessage returns the message and the approval, "" for none, of body,
// flaps' errorResponse as fly.RESTErrorBody writes it.
func flyRESTMessage(body []byte) (string, string, error) {
	top, err := exactMembers(body, "error", "status", "approval")
	if err != nil {
		top, err = exactMembers(body, "error", "status")
	}
	msg, okMsg := jsonString(top["error"])
	status, okStatus := jsonString(top["status"])
	if err != nil || !okMsg || !okStatus {
		return "", "", errors.New(`Fly deny body must be exactly {"error", "status"} and, for an ask refusal, the approval`)
	}
	raw, named := top["approval"]
	approval, isString := jsonString(raw)
	switch {
	case status == fly.StatusApprovalPending && (!named || !isString || approval == ""):
		return "", "", errors.New("Fly ask refusal must name its approval")
	case status == fly.StatusDenied && named:
		return "", "", errors.New("Fly deny names an approval only in an ask refusal")
	case status != fly.StatusDenied && status != fly.StatusApprovalPending:
		return "", "", fmt.Errorf("Fly deny status member %q is not %s or %s", status, fly.StatusDenied, fly.StatusApprovalPending)
	}
	return msg, approval, nil
}

// flyRegistryMessage returns the message and the approval, "" for none, of
// body, the registry's error envelope as fly.RegistryErrorBody writes it.
func flyRegistryMessage(body []byte) (string, string, error) {
	top, err := exactMembers(body, "errors")
	var errs []json.RawMessage
	if err != nil || json.Unmarshal(top["errors"], &errs) != nil || len(errs) != 1 {
		return "", "", errors.New("Fly registry deny body must be exactly errors, one error")
	}
	e, err := exactMembers(errs[0], "code", "message", "detail")
	if err != nil {
		e, err = exactMembers(errs[0], "code", "message")
	}
	code, okCode := jsonString(e["code"])
	msg, okMsg := jsonString(e["message"])
	if err != nil || !okCode || !okMsg || code != fly.RegistryCode {
		return "", "", fmt.Errorf("Fly registry deny error must be exactly code %s, a string message and, for an ask refusal, the detail", fly.RegistryCode)
	}
	raw, named := e["detail"]
	if !named {
		return msg, "", nil
	}
	detail, err := exactMembers(raw, "approval")
	approval, ok := jsonString(detail["approval"])
	if err != nil || !ok || approval == "" {
		return "", "", errors.New("Fly registry deny detail must be exactly the approval")
	}
	return msg, approval, nil
}
