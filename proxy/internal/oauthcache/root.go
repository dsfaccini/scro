package oauthcache

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// MaxRootBytes bounds an immutable MCP OAuth enrollment root sealed in state.json.
const MaxRootBytes = 4 << 10

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// MCPRoot is the immutable enrollment root sealed in Credential.Ciphertext for
// a SchemeMCPOAuth credential. Keeping mutable access/refresh tokens in
// oauth_sessions.json instead of Ciphertext keeps Credential.Stamp() constant
// across hourly refreshes.
type MCPRoot struct {
	ClientSecret              string `json:"client_secret,omitempty"`
	InitialRefreshTokenSHA256 string `json:"initial_refresh_token_sha256"`
	EnrolledAt                string `json:"enrolled_at"`
}

// ErrMCPRoot wraps every validation error from ParseMCPRoot.
var ErrMCPRoot = errors.New("not a valid MCP OAuth enrollment root")

// Marshal encodes r as compact JSON for sealing into Credential.Ciphertext.
func (r MCPRoot) Marshal() ([]byte, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxRootBytes {
		clear(raw)
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrMCPRoot, MaxRootBytes)
	}
	return raw, nil
}

// ParseMCPRoot strictly decodes and validates an MCP OAuth enrollment root.
func ParseMCPRoot(secret []byte) (MCPRoot, error) {
	if len(secret) == 0 || len(secret) > MaxRootBytes {
		return MCPRoot{}, fmt.Errorf("%w: root must be 1 to %d bytes", ErrMCPRoot, MaxRootBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(secret))
	dec.DisallowUnknownFields()
	var r MCPRoot
	if err := dec.Decode(&r); err != nil || dec.More() {
		return MCPRoot{}, fmt.Errorf("%w: malformed JSON", ErrMCPRoot)
	}
	if !sha256Hex.MatchString(r.InitialRefreshTokenSHA256) {
		return MCPRoot{}, fmt.Errorf("%w: initial_refresh_token_sha256 must be 64 lowercase hex digits", ErrMCPRoot)
	}
	if _, err := time.Parse(time.RFC3339, r.EnrolledAt); err != nil {
		return MCPRoot{}, fmt.Errorf("%w: enrolled_at must be RFC3339", ErrMCPRoot)
	}
	return r, nil
}
