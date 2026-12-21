// Package mcp is what the proxy process knows of remote MCP Streamable HTTP
// connections: the gate id, declared headers, credential header redaction,
// JSON-RPC 2.0 deny envelopes, and passive tools/list inputSchema hashing.
// Pure: no I/O except through the io.Reader observer wrapper in schema.go.
package mcp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
)

// Gate is the gate id of the MCP gate.
const Gate = "mcp"

// DeclaredNames are the headers the proxy process forwards on a Gate: "mcp"
// connection besides the forwarded headers, sorted (docs/seam.md §1,
// docs/testdata/mcp_headers.json).
var DeclaredNames = []string{
	"last-event-id",
	"mcp-protocol-version",
	"mcp-session-id",
}

// CredentialNames are the declared headers that carry a session token. The
// proxy process forwards and hashes them, and the request record keeps their
// names with the value redacted so no page shows them (docs/seam.md §5).
var CredentialNames = []string{
	"mcp-session-id",
}

const (
	// CodeInvalidRequest is the JSON-RPC 2.0 error code for malformed requests.
	CodeInvalidRequest = -32600
	// CodeMethodNotFound is the JSON-RPC 2.0 error code for unknown methods.
	CodeMethodNotFound = -32601
	// CodeInvalidParams is the JSON-RPC 2.0 error code for invalid parameters.
	CodeInvalidParams = -32602
	// CodeInternalError is the JSON-RPC 2.0 error code for internal refusals.
	CodeInternalError = -32603
	// CodeParseError is the JSON-RPC 2.0 error code for unparsable JSON.
	CodeParseError = -32700
	// CodeDenied is the JSON-RPC server error code for scro policy/transport denials.
	CodeDenied = -32001
	// CodeApprovalPending is the JSON-RPC server error code for pending approvals.
	CodeApprovalPending = -32002
)

// IsValidErrorCode reports whether code is a valid JSON-RPC 2.0 error code for
// an MCP refusal or deny response.
func IsValidErrorCode(code int) bool {
	switch code {
	case CodeParseError, CodeInvalidRequest, CodeMethodNotFound, CodeInvalidParams, CodeInternalError,
		CodeDenied, CodeApprovalPending:
		return true
	}
	return code >= -32099 && code <= -32000
}

// IsMCPHost reports whether a host is permitted for Gate: "mcp" when not in
// presets.GatedHosts() or the sigv4/google tables. Arbitrary user-specified
// HTTPS hosts are allowed, including mcp.cloudflare.com, mcp.railway.com,
// mcp.fly.io, and api.githubcopilot.com.
func IsAllowedScheme(scheme string) bool {
	switch scheme {
	case "bearer", "header", "basic", "token":
		return true
	}
	return false
}

// CallToolErrorBody encodes a JSON-RPC 2.0 CallToolResult with isError: true
// for an HTTP 200 MCP deny or ask refusal so harnesses surface the message to
// the model without dropping the MCP session. HTML characters stay raw.
func CallToolErrorBody(id json.RawMessage, message string) []byte {
	type textContent struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	type callToolResult struct {
		IsError bool          `json:"isError"`
		Content []textContent `json:"content"`
	}
	if len(bytes.TrimSpace(id)) == 0 {
		id = json.RawMessage("null")
	}
	v := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  callToolResult  `json:"result"`
	}{
		JSONRPC: "2.0",
		ID:      id,
		Result: callToolResult{
			IsError: true,
			Content: []textContent{{Type: "text", Text: message}},
		},
	}
	return encodeRawJSON(v)
}

// ErrorBody encodes a JSON-RPC 2.0 error envelope with id: null for HTTP
// 400..499 (except 429) malformed or transport refusals. HTML characters stay raw.
func ErrorBody(code int, message string) []byte {
	type rpcError struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	v := struct {
		JSONRPC string   `json:"jsonrpc"`
		ID      any      `json:"id"`
		Error   rpcError `json:"error"`
	}{
		JSONRPC: "2.0",
		ID:      nil,
		Error:   rpcError{Code: code, Message: message},
	}
	return encodeRawJSON(v)
}

// RefusalBody returns the HTTP status and JSON-RPC 2.0 error body for a proxy
// process refusal on an MCP connection. Status 429 is mapped to 403 so clients
// do not silently retry refusals.
func RefusalBody(status int, message string) (int, []byte) {
	if status < 400 || status > 499 || status == http.StatusTooManyRequests {
		status = http.StatusForbidden
	}
	if !strings.HasPrefix(message, "scro: ") {
		message = "scro: " + message
	}
	return status, ErrorBody(CodeDenied, message)
}

func encodeRawJSON(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// ExtractToolCallName extracts params.name from a strict single-object
// JSON-RPC 2.0 tools/call request body. Returns ("", false) on any non-matching,
// duplicate-key, trailing-byte, array, or malformed payload.
func ExtractToolCallName(body []byte) (string, bool) {
	obj, ok := parseStrictObject(body)
	if !ok {
		return "", false
	}
	var rpc string
	if err := json.Unmarshal(obj["jsonrpc"], &rpc); err != nil || rpc != "2.0" {
		return "", false
	}
	var method string
	if err := json.Unmarshal(obj["method"], &method); err != nil || method != "tools/call" {
		return "", false
	}
	rawParams, hasParams := obj["params"]
	if !hasParams {
		return "", false
	}
	params, ok := parseStrictObject(rawParams)
	if !ok {
		return "", false
	}
	rawName, hasName := params["name"]
	if !hasName {
		return "", false
	}
	var name string
	if err := json.Unmarshal(rawName, &name); err != nil || name == "" {
		return "", false
	}
	return name, true
}

// IsToolsListRequest reports whether body is a strict single-object JSON-RPC
// 2.0 tools/list request.
func IsToolsListRequest(body []byte) bool {
	obj, ok := parseStrictObject(body)
	if !ok {
		return false
	}
	var rpc string
	if err := json.Unmarshal(obj["jsonrpc"], &rpc); err != nil || rpc != "2.0" {
		return false
	}
	var method string
	if err := json.Unmarshal(obj["method"], &method); err != nil || method != "tools/list" {
		return false
	}
	return true
}
