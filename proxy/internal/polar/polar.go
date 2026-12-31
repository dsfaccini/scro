// Package polar is what the proxy process knows of Polar's API: its
// production host, gate id, declared headers, default read-through fetch
// paths and error shape. Pure.
package polar

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Gate is the gate id of the Polar gate, which the polar preset carries.
const Gate = "polar"

// APIHost is Polar's production API host. The sandbox,
// sandbox-api.polar.sh, has no gate.
const APIHost = "api.polar.sh"

// DeclaredNames are the headers the proxy process forwards for a credential
// with the gate polar besides the forwarded set, lowercase and sorted (C5,
// docs/testdata/polar_headers.json). Polar-Version selects the API version,
// which changes what a request does and what an answer holds.
// https://polar.sh/docs/api-reference/2027-01/introduction
var DeclaredNames = []string{"polar-version"}

// DefaultFetchPaths are the read-through GET path globs the polar gate may
// read when SCRO_PROXY_GATE_POLAR_FETCH_PATHS is not set: single items, never
// a list. Each lookup is still bound by the credential's own allow and deny
// rules.
var DefaultFetchPaths = []string{
	"/v1/orders/*",
	"/v1/subscriptions/*",
	"/v1/disputes/*",
	"/v1/customers/*",
	"/v1/customers/*/state",
	"/v1/customers/external/*",
	"/v1/products/*",
	"/v1/benefits/*",
	"/v1/discounts/*",
	"/v1/meters/*",
	"/v1/custom-fields/*",
	"/v1/checkout-links/*",
	"/v1/license-keys/*",
}

// IsHost reports whether host, a canonical host name without port, is
// Polar's production API host.
func IsHost(host string) bool {
	return host == APIHost
}

const (
	// ErrorDenied is the error member of every scro refusal and deny except
	// an ask refusal.
	ErrorDenied = "ScroDenied"
	// ErrorApprovalPending is the error member of an ask refusal.
	ErrorApprovalPending = "ScroApprovalPending"
)

// LostStatus is the status of a write whose answer was lost: never a 5xx, which
// a client with retries on would send again by itself.
const LostStatus = 403

// LostAnswer is the reason when Polar's answer to a write was lost after the
// request may have gone out: Polar may have done it, so the agent reads the
// item before it sends the write again. path is the request's path. The status
// is LostStatus.
func LostAnswer(path string) string {
	read := "read the item it changes"
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case len(parts) == 2 && parts[0] == "v1" && parts[1] == "refunds":
		read = "read GET /v1/refunds/?order_id=… for the order"
	case len(parts) == 4 && parts[0] == "v1" && parts[1] == "orders" && parts[3] == "finalize":
		read = "read GET /v1/orders/{id}"
	}
	return "scro: Polar's answer was lost, and Polar may have done it; " + read + " before you send the request again"
}

// ErrorBody encodes Polar's error shape, {"error": name, "detail": detail},
// which its SDKs and CLI print. HTML characters stay raw.
func ErrorBody(name, detail string) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(struct {
		Error  string `json:"error"`
		Detail string `json:"detail"`
	}{name, detail}); err != nil {
		return nil
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// RefusalBody returns the status and Polar error body for a proxy process
// refusal.
func RefusalBody(status int, detail string) (int, []byte) {
	return status, ErrorBody(ErrorDenied, detail)
}
