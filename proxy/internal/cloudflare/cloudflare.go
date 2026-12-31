// Package cloudflare is what the proxy process knows of Cloudflare's v4 API on
// api.cloudflare.com (docs/design/cloudflare.md §7): the declared headers, the
// checks before the gate, and Cloudflare's error envelope, which every refusal
// and every deny of the gate cloudflare there takes. Pure.
package cloudflare

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Host is the one host of Cloudflare's v4 API.
const Host = "api.cloudflare.com"

// Gate is the gate id of the gate cloudflare.
const Gate = "cloudflare"

// DeclaredNames are the headers the proxy process forwards on Host besides
// the forwarded headers, for a credential with the gate cloudflare or none,
// sorted (C5, docs/design/cloudflare.md §7.6, docs/testdata/cloudflare_headers.json).
// With the gate, the authorize call carries them and the request hash covers
// them. Each changes what a request does, so dropping one would change an
// operation's effect unseen.
var DeclaredNames = []string{
	// An R2 object's own metadata on an object put, beside content-type and
	// content-encoding (wrangler r2/helpers/object.ts putHeaderKeys), as the
	// AWS gate declares them for S3.
	"cache-control",
	// A preview session's token on Wrangler's dev --remote upload: a
	// credential, which the request record keeps out (CredentialNames).
	"cf-preview-upload-config-token",
	// Makes Cloudflare refuse an R2 put or delete that would break a data
	// catalog table; Wrangler sends it without --force.
	"cf-r2-data-catalog-check",
	// The R2 bucket's jurisdiction: dropped, a call for an EU bucket reaches
	// the default jurisdiction's bucket of the same name.
	"cf-r2-jurisdiction",
	"cf-r2-storage-class",
	"cf-worker-body-part",
	"cf-worker-main-module-part",
	"content-disposition",
	"content-language",
	"expires",
	// Stream: the TUS upload's start, and the creator a video records.
	"tus-resumable",
	"upload-creator",
	"upload-length",
	"upload-metadata",
}

// CredentialNames are the declared headers that carry a credential. The
// proxy process forwards and hashes them, and the request record keeps
// their names with the values redacted, so no page shows them
// (docs/seam.md §5).
var CredentialNames = []string{"cf-preview-upload-config-token"}

// RefusedPrefixes are the name prefixes under which every header but a
// declared one is refused rather than dropped: Cloudflare names the headers
// that change a request's effect so.
var RefusedPrefixes = []string{"cf-", "tus-", "upload-"}

// R2KeyNames are the headers that carry an R2 access key, which
// GET …/logs/list and …/logs/retrieve take: a secret the proxy process never
// forwards.
var R2KeyNames = []string{"r2-access-key-id", "r2-secret-access-key"}

// Refusal is why the proxy process refuses a request on Host before it asks
// the gate.
type Refusal int

const (
	RefNone Refusal = iota
	// RefHeader: a cf-*, tus-* or upload-* header that is not declared.
	RefHeader
	// RefR2Key: an R2 access key header.
	RefR2Key
	// RefContentEncoding: a request Content-Encoding off an R2 object put.
	RefContentEncoding
)

// objectPut is the escaped path of an R2 object put,
// PUT /accounts/{account_id}/r2/buckets/{bucket_name}/objects/{object_key+},
// with no percent-encoding in the account or the bucket.
var objectPut = regexp.MustCompile(`^/client/v4/accounts/[^/%]+/r2/buckets/[^/%]+/objects/[^/]`)

// ObjectPut reports whether method and u are an R2 object put, whose body is
// the object itself: Cloudflare stores it as sent, and its Content-Encoding
// is the object's metadata (inference). The gate reads no such body.
func ObjectPut(method string, u *url.URL) bool {
	return method == http.MethodPut && objectPut.MatchString(u.EscapedPath())
}

// Check returns the refusal for a request with method to u with header h on
// Host, and the header it refuses, or RefNone. A pass route is checked by
// the caller instead.
func Check(method string, u *url.URL, h http.Header) (Refusal, string) {
	for key := range h {
		name := strings.ToLower(key)
		switch {
		case slices.Contains(R2KeyNames, name):
			return RefR2Key, name
		case slices.ContainsFunc(RefusedPrefixes, func(p string) bool { return strings.HasPrefix(name, p) }) && !slices.Contains(DeclaredNames, name):
			return RefHeader, name
		}
	}
	if len(h.Values("Content-Encoding")) > 0 && !ObjectPut(method, u) {
		return RefContentEncoding, "content-encoding"
	}
	return RefNone, ""
}

// CheckR2 returns the refusal for a request with header h on an account's R2
// S3 host, and the header it refuses, or RefNone. No cf-*, tus-* or upload-*
// header is declared there (docs/design/cloudflare.md §7.8).
func CheckR2(h http.Header) (Refusal, string) {
	for key := range h {
		name := strings.ToLower(key)
		switch {
		case slices.Contains(R2KeyNames, name):
			return RefR2Key, name
		case slices.ContainsFunc(RefusedPrefixes, func(p string) bool { return strings.HasPrefix(name, p) }):
			return RefHeader, name
		}
	}
	return RefNone, ""
}

const (
	// CodeDenied is the error code of every scro refusal and deny on Host but
	// an ask refusal. Cloudflare's OpenAPI at the pin uses it nowhere, and
	// neither Wrangler nor cf checks it (docs/design/cloudflare.md §7.4).
	CodeDenied = 9403
	// CodeApprovalPending is the error code of an ask refusal, whose error
	// names the approval in its meta.
	CodeApprovalPending = 9428
)

// Entry is one member of the envelope's errors or messages: Cloudflare's
// {code, message}, and for an ask refusal's error the approval as meta.
type Entry struct {
	Code    int               `json:"code"`
	Message string            `json:"message"`
	Meta    map[string]string `json:"meta,omitempty"`
}

// ErrorBody is Cloudflare's v4 error envelope (docs/formats.md "Deny
// shapes", Cloudflare): success false, one error of code with message and,
// when approval is set, the meta {"approval": approval}, each note as a
// message of the same code, and result null. HTML characters stay raw.
func ErrorBody(code int, message, approval string, notes ...string) []byte {
	e := Entry{Code: code, Message: message}
	if approval != "" {
		e.Meta = map[string]string{"approval": approval}
	}
	messages := []Entry{}
	for _, n := range notes {
		messages = append(messages, Entry{Code: code, Message: n})
	}
	v := struct {
		Success  bool      `json:"success"`
		Errors   []Entry   `json:"errors"`
		Messages []Entry   `json:"messages"`
		Result   *struct{} `json:"result"`
	}{false, []Entry{e}, messages, nil}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}
