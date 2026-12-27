package proxy

import (
	"bytes"
	"io"
	"net/http"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/keycheck"
)

const elevenLabsErrorPeekBytes = 8 << 10

// elevenLabsMissingPermission peeks at a small uncompressed ElevenLabs 401
// response body to distinguish a restricted key lacking a route permission
// (detail.status == "missing_permissions") from a revoked or invalid key.
// It always restores resp.Body so the caller receives the upstream bytes
// unchanged, and returns only a validated lowercase permission identifier
// (such as "models_read") or "missing_permissions".
func elevenLabsMissingPermission(req *http.Request, host string, resp *http.Response) string {
	if resp.StatusCode != http.StatusUnauthorized || req.Method == http.MethodHead {
		return ""
	}
	if !strings.EqualFold(host, "api.elevenlabs.io") || resp.Header.Get("Content-Encoding") != "" {
		return ""
	}
	orig := resp.Body
	if orig == nil {
		return ""
	}
	peek, err := io.ReadAll(io.LimitReader(orig, elevenLabsErrorPeekBytes+1))
	resp.Body = restoredBody{Reader: io.MultiReader(bytes.NewReader(peek), orig), Closer: orig}
	if err != nil || len(peek) > elevenLabsErrorPeekBytes {
		return ""
	}
	elStatus, perm := keycheck.ParseElevenLabsError(peek)
	if elStatus != "missing_permissions" {
		return ""
	}
	if perm != "" {
		return perm
	}
	return "missing_permissions"
}
