// Package hetzner is what the proxy process knows of Hetzner Cloud's API:
// its API host, gate id, default read-through
// fetch paths, and error envelope shape (`hcloud-go` ErrorResponse). Pure.
package hetzner

import (
	"bytes"
	"encoding/json"
)

// Gate is the gate id of the Hetzner Cloud gate, which the hetzner-cloud preset carries.
const Gate = "hetzner"

// APIHost is Hetzner Cloud's v1 API host.
const APIHost = "api.hetzner.cloud"

// DefaultFetchPaths are the read-through GET path globs the hetzner gate may
// read when SCRO_PROXY_GATE_HETZNER_FETCH_PATHS is not set.
var DefaultFetchPaths = []string{
	"/v1/servers/*",
}

// IsHost reports whether host, a canonical host name without port, is the
// Hetzner Cloud API host.
func IsHost(host string) bool {
	return host == APIHost
}

const (
	// CodeDenied is the error.code of every scro refusal and deny except an ask refusal.
	CodeDenied = "scro_denied"
	// CodeApprovalPending is the error.code of an ask refusal.
	CodeApprovalPending = "scro_approval_pending"
)

// ErrorBody encodes Hetzner Cloud's error envelope:
// {"error": {"code": code, "message": message}}.
// hcloud-go unmarshals this into schema.ErrorResponse and prints
// "message (code)". HTML characters stay raw.
func ErrorBody(code, message string) []byte {
	type errObj struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(struct {
		Error errObj `json:"error"`
	}{errObj{code, message}}); err != nil {
		return nil
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// RefusalBody returns the status and Hetzner Cloud error body for a proxy
// process refusal.
func RefusalBody(status int, message string) (int, []byte) {
	return status, ErrorBody(CodeDenied, message)
}
