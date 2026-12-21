package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/dsfaccini/scro/proxy/internal/mcp"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// checkMCPDeny accepts a deny for a call of Gate: "mcp" only in one of two
// strict JSON-RPC 2.0 shapes (docs/seam.md §1, docs/testdata/mcp_denies.json):
//
//  1. HTTP 200 application/json CallToolResult:
//     {"jsonrpc":"2.0","id":<string|number|null>,"result":{"isError":true,"content":[{"type":"text","text":"scro: ..."}]}}
//  2. HTTP 400..499 (except 429) application/json JSON-RPC error object:
//     {"jsonrpc":"2.0","id":null,"error":{"code":<valid jsonrpc error code>,"message":"scro: ..."}}
//
// Both require valid UTF-8, at most 64 KiB, no duplicate keys at any depth,
// no extra fields, and a message of 1 to 4096 code points starting "scro: "
// with no control characters except LF.
func checkMCPDeny(d Decision) error {
	if d.ContentType != "application/json" {
		return errors.New("MCP deny content_type is not application/json")
	}
	if len(d.Body) > maxAWSDenyBytes || !utf8.Valid(d.Body) {
		return errors.New("MCP deny body is over 64 KiB or not valid UTF-8")
	}
	if _, err := mcp.CanonicalJSON(d.Body); err != nil {
		return errors.New("MCP deny body is not strict JSON")
	}
	if _, err := webauthn.CanonicalObject(d.Body); err != nil {
		return errors.New("MCP deny body is not a strict JSON object")
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(d.Body, &root); err != nil || len(root) != 3 {
		return errors.New("MCP deny body must hold exactly jsonrpc, id, and result or error")
	}
	var rpc string
	if err := json.Unmarshal(root["jsonrpc"], &rpc); err != nil || rpc != "2.0" {
		return errors.New("MCP deny jsonrpc must be \"2.0\"")
	}
	rawID, hasID := root["id"]
	if !hasID {
		return errors.New("MCP deny body missing id")
	}
	if d.Status == 200 {
		if !validMCPID(rawID) {
			return errors.New("MCP 200 deny id must be a string, number, or null")
		}
		rawResult, hasResult := root["result"]
		if !hasResult {
			return errors.New("MCP 200 deny must hold result")
		}
		return checkMCPCallToolResult(rawResult)
	}
	if d.Status < 400 || d.Status > 499 || d.Status == 429 {
		return fmt.Errorf("MCP deny status %d is not 200 or 400 to 499 except 429", d.Status)
	}
	if string(bytes.TrimSpace(rawID)) != "null" {
		return errors.New("MCP error deny id must be null")
	}
	rawErr, hasErr := root["error"]
	if !hasErr {
		return errors.New("MCP error deny must hold error")
	}
	return checkMCPErrorObject(rawErr)
}

func validMCPID(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	if string(trimmed) == "null" {
		return true
	}
	switch trimmed[0] {
	case '"':
		var s string
		return json.Unmarshal(trimmed, &s) == nil
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		var n json.Number
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		return dec.Decode(&n) == nil && !dec.More()
	default:
		return false
	}
}

func checkMCPCallToolResult(raw json.RawMessage) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || len(fields) != 2 || fields["isError"] == nil || fields["content"] == nil {
		return errors.New("MCP 200 deny result must hold exactly isError and content")
	}
	var isError bool
	if err := json.Unmarshal(fields["isError"], &isError); err != nil || !isError {
		return errors.New("MCP 200 deny result.isError must be true")
	}
	var content []json.RawMessage
	if err := json.Unmarshal(fields["content"], &content); err != nil || len(content) == 0 {
		return errors.New("MCP 200 deny result.content must be a non-empty array")
	}
	for _, item := range content {
		var cf map[string]json.RawMessage
		if err := json.Unmarshal(item, &cf); err != nil || len(cf) != 2 || cf["type"] == nil || cf["text"] == nil {
			return errors.New("MCP 200 deny content item must hold exactly type and text")
		}
		var typ, text string
		if err := json.Unmarshal(cf["type"], &typ); err != nil || typ != "text" {
			return errors.New("MCP 200 deny content item type must be \"text\"")
		}
		if err := json.Unmarshal(cf["text"], &text); err != nil {
			return errors.New("MCP 200 deny content item text must be a string")
		}
		if !strings.HasPrefix(text, "scro: ") {
			return errors.New("MCP deny message does not start with scro: ")
		}
		if err := checkAWSMessage(text); err != nil {
			return errors.New(strings.Replace(err.Error(), "AWS", "MCP", 1))
		}
	}
	return nil
}

func checkMCPErrorObject(raw json.RawMessage) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || len(fields) != 2 || fields["code"] == nil || fields["message"] == nil {
		return errors.New("MCP deny error must hold exactly code and message")
	}
	var code int
	if err := json.Unmarshal(fields["code"], &code); err != nil || !mcp.IsValidErrorCode(code) {
		return errors.New("MCP deny error.code is not a valid JSON-RPC 2.0 error code")
	}
	var message string
	if err := json.Unmarshal(fields["message"], &message); err != nil {
		return errors.New("MCP deny error.message must be a string")
	}
	if !strings.HasPrefix(message, "scro: ") {
		return errors.New("MCP deny message does not start with scro: ")
	}
	if err := checkAWSMessage(message); err != nil {
		return errors.New(strings.Replace(err.Error(), "AWS", "MCP", 1))
	}
	return nil
}
