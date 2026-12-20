package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// maxGitDenyBytes bounds a git push rejection body.
const maxGitDenyBytes = 64 << 10

// checkDeny200 accepts a deny with status 200 only in the two shapes of
// docs/formats.md "Deny shapes" (D111): a GraphQL error for POST /graphql, and
// a git push rejection for POST …/git-receive-pack. gh and git show only these
// to the agent; any other 200 would read as success.
func checkDeny200(r Request, contentType string, body []byte) error {
	if r.Method != "POST" {
		return errors.New("deny status 200 needs a POST")
	}
	u, err := url.Parse(r.URL)
	if err != nil {
		return errors.New("deny status 200: request URL does not parse")
	}
	switch path := u.EscapedPath(); {
	case path == "/graphql":
		if contentType != "application/json" {
			return errors.New("GraphQL deny content_type is not application/json")
		}
		return checkGraphQLErrors(body)
	case strings.HasSuffix(path, "/git-receive-pack"):
		if contentType != "application/x-git-receive-pack-result" {
			return errors.New("git deny content_type is not application/x-git-receive-pack-result")
		}
		return checkPushRejection(body)
	}
	return errors.New("deny status 200 is only for POST /graphql and POST …/git-receive-pack")
}

// checkGraphQLErrors accepts a strict JSON object whose only key is errors, a
// non-empty array of objects that each carry a string message.
func checkGraphQLErrors(body []byte) error {
	if _, err := webauthn.CanonicalObject(body); err != nil {
		return errors.New("GraphQL deny body is not a strict JSON object")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return errors.New("GraphQL deny body is not a JSON object")
	}
	if len(top) != 1 || top["errors"] == nil {
		return errors.New("GraphQL deny body must hold exactly the key errors")
	}
	var errs []map[string]json.RawMessage
	if err := json.Unmarshal(top["errors"], &errs); err != nil || len(errs) == 0 {
		return errors.New("GraphQL deny errors must be a non-empty array of objects")
	}
	for _, e := range errs {
		var msg string
		if m := e["message"]; e == nil || len(m) == 0 || m[0] != '"' || json.Unmarshal(m, &msg) != nil {
			return errors.New("every GraphQL deny error needs a string message")
		}
	}
	return nil
}

// checkPushRejection accepts a git report-status that rejects at least one ref
// and accepts none, either plain or inside side-band-64k band 1.
func checkPushRejection(body []byte) error {
	if len(body) > maxGitDenyBytes {
		return errors.New("git deny body is over 64 KiB")
	}
	pkts, err := pktLines(body)
	if err != nil {
		return err
	}
	if len(pkts) > 0 && bytes.HasPrefix(pkts[0], []byte("unpack ")) {
		return checkReportStatus(pkts)
	}
	var report []byte
	for _, p := range pkts {
		if len(p) == 0 {
			return errors.New("git deny side-band packet has no band")
		}
		switch p[0] {
		case 1:
			report = append(report, p[1:]...)
		case 2: // progress, shown as "remote: …"
		default:
			return errors.New("git deny side-band packet is not band 1 or 2")
		}
	}
	inner, err := pktLines(report)
	if err != nil {
		return err
	}
	return checkReportStatus(inner)
}

// pktLines splits b into the payloads of its pkt-lines. b must end in its only
// flush-pkt; delim and response-end packets are refused.
func pktLines(b []byte) ([][]byte, error) {
	var out [][]byte
	for {
		if len(b) < 4 {
			return nil, errors.New("git deny body does not end in a flush-pkt")
		}
		n, err := strconv.ParseUint(string(b[:4]), 16, 16)
		if err != nil {
			return nil, errors.New("git deny pkt-line length is not hex")
		}
		if n == 0 {
			if len(b) != 4 {
				return nil, errors.New("git deny body continues after its flush-pkt")
			}
			return out, nil
		}
		if n < 4 || n > 65520 || int(n) > len(b) {
			return nil, errors.New("git deny pkt-line length is invalid")
		}
		out = append(out, b[4:n])
		b = b[n:]
	}
}

// checkReportStatus accepts "unpack ok" followed by one or more "ng <ref>
// <reason>" lines and nothing else.
func checkReportStatus(pkts [][]byte) error {
	if len(pkts) < 2 || string(bytes.TrimSuffix(pkts[0], []byte("\n"))) != "unpack ok" {
		return errors.New("git deny report-status must start with unpack ok and reject a ref")
	}
	for _, p := range pkts[1:] {
		line, ok := strings.CutPrefix(string(bytes.TrimSuffix(p, []byte("\n"))), "ng ")
		ref, reason, ok2 := strings.Cut(line, " ")
		if !ok || !ok2 || ref == "" || reason == "" {
			return errors.New("git deny report-status may hold only ng <ref> <reason> lines after unpack ok")
		}
	}
	return nil
}
