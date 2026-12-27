// Package ssbroker is what the proxy process knows of the admin API of
// session-syncer's message broker: its gate id, the shape of the admin host a
// person names, the routes the ss-broker preset allows, and its error shape.
// Every broker runs on a host of its own, so no host is fixed here. Pure.
package ssbroker

import (
	"bytes"
	"encoding/json"
	"regexp"
)

// Gate is the gate id of the broker admin gate, which the ss-broker preset
// carries.
const Gate = "ssbroker"

// MaxHostLen is the DNS maximum length of a broker's admin host.
const MaxHostLen = 253

// HostPattern is a broker's admin host: a lowercase DNS name of two labels or
// more, with no port. Its last label starts with a letter, so no IP address
// matches. Go and JavaScript read it alike.
const HostPattern = `^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z]([a-z0-9-]{0,61}[a-z0-9])$`

var hostRe = regexp.MustCompile(HostPattern)

// ValidHost reports whether host is a broker's admin host: lowercase DNS name
// of two labels or more, no port, at most MaxHostLen bytes.
func ValidHost(host string) bool {
	return len(host) > 0 && len(host) <= MaxHostLen && hostRe.MatchString(host)
}

// AdminPrefix is what the path of every admin route starts with.
const AdminPrefix = "/v1/admin/"

// Route is one route of the broker's admin API.
type Route struct {
	Method string
	Path   string
}

// Routes are the admin routes the gate classifies, and so the only ones the
// ss-broker preset allows.
var Routes = []Route{
	{"GET", AdminPrefix + "machines"},
	{"GET", AdminPrefix + "machines/*"},
	{"GET", AdminPrefix + "audit"},
	{"GET", AdminPrefix + "directory"},
	{"GET", AdminPrefix + "pending-devices"},
	{"GET", AdminPrefix + "pending-devices/*"},
	{"POST", AdminPrefix + "enroll"},
	{"POST", AdminPrefix + "revoke"},
	{"POST", AdminPrefix + "directory"},
	{"DELETE", AdminPrefix + "pending-devices/*"},
}

const (
	// CodeDenied is the error of every scro refusal and deny except an ask refusal.
	CodeDenied = "scro_denied"
	// CodeApprovalPending is the error of an ask refusal.
	CodeApprovalPending = "scro_approval_pending"
)

// ErrorBody encodes the broker's error shape, {"error": code, "message":
// message}, which session-syncer's admin client prints. HTML characters stay
// raw.
func ErrorBody(code, message string) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}{code, message}); err != nil {
		return nil
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// RefusalBody returns the status and broker error body for a proxy process
// refusal.
func RefusalBody(status int, message string) (int, []byte) {
	return status, ErrorBody(CodeDenied, message)
}
