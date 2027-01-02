package sigv4

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Refusal is why the proxy process refuses a request on a host of the sigv4
// host table before it buffers the body or calls the gate
// (docs/design/aws-proxy.md §4): the gate never classifies a request the
// proxy process would not sign as given.
type Refusal int

const (
	// RefuseQueryAuth: the URL query carries query authentication, as a presigned
	// URL does. The proxy process would send two authentications.
	RefuseQueryAuth Refusal = iota + 1
	// RefuseAWSChunked: the request signals the aws-chunked framing (AWSChunked),
	// whose trailer nobody checks and whose payload goes unsigned (§5).
	RefuseAWSChunked
	// RefuseContentEncoding: a request Content-Encoding on a host but S3, where AWS
	// may read the bytes the gate classified another way.
	RefuseContentEncoding
	// RefuseUndeclaredHeader: an x-amz-*, x-amzn-* or smithy-protocol* header
	// that is not a declared header and not one the proxy process replaces or
	// drops. Dropping it could change the operation, as dropping
	// x-amz-copy-source turns a CopyObject into a PutObject of an empty body.
	RefuseUndeclaredHeader
	// RefuseReservedBucket: an S3 bucket name with a suffix S3 reserves for access
	// points and other resources outside the table (ReservedBucket).
	RefuseReservedBucket
	// RefuseQueryString: a query string, even a bare "?", on a query, ec2 or json
	// protocol host, which take every parameter in the body.
	RefuseQueryString
	// RefuseNoCanonicalForm: a path, query or signed header value with no single
	// canonical form (CheckTarget, CheckHeaderValues).
	RefuseNoCanonicalForm
	// RefuseHeaderName: a header the proxy process would forward or judge as a
	// declared header, any x-amz-*, x-amzn-* or smithy-protocol* name, whose
	// name is not an HTTP token. Go's http.ReadRequest keeps a name with a
	// space before the colon uncanonicalized, and a declared prefix would
	// match it.
	RefuseHeaderName
	// RefuseRangeOrConditional: a range or conditional request header on a
	// host the mint guard checks, which reads only whole answers: a slice can
	// hold a credential's value without the marker before it.
	RefuseRangeOrConditional
	// RefuseUnsupportedProtocol: a wire protocol, header or path outside the
	// row's single supported AWS protocol (smithy-protocol, x-amz-target off a
	// json row, CBOR Accept on any row, CBOR Content-Type off S3, or a path
	// other than / on a query, ec2 or json row).
	RefuseUnsupportedProtocol
)

// queryAuthParams are the query authentication parameters, lowercase: SigV4's,
// then SigV2's and S3's HMAC-SHA1 presigned URLs'. SigV2's Timestamp is left
// out: DataZone's GetLineageNode takes a timestamp query parameter, and a
// SigV2 query always carries Signature too.
var queryAuthParams = []string{
	"x-amz-algorithm", "x-amz-credential", "x-amz-signature", "x-amz-date", "x-amz-signedheaders", "x-amz-expires", "x-amz-security-token",
	"awsaccesskeyid", "signature", "signaturemethod", "signatureversion", "securitytoken", "expires",
}

// rangeAndConditionalHeaders are range and the conditional request headers
// of RFC 9110 §13.1, lowercase.
var rangeAndConditionalHeaders = []string{"range", "if-range", "if-match", "if-none-match", "if-modified-since", "if-unmodified-since"}

// Check returns why the proxy process refuses a request to u, the exact URL
// it would send, on row's host with the header h, or 0 and the empty string.
// name is the header Check refused, for the log only: a header name, never a
// value. The query string refusal comes before the canonical form check, so
// it keeps its own reason.
func Check(row Row, u *url.URL, h http.Header) (r Refusal, name string) {
	hasQuery := u.RawQuery != "" || u.ForceQuery
	if hasQuery && queryAuth(u.RawQuery) {
		return RefuseQueryAuth, ""
	}
	if AWSChunked(h) {
		return RefuseAWSChunked, ""
	}
	if !row.IsS3() && len(headerValues(h, "content-encoding")) > 0 {
		return RefuseContentEncoding, ""
	}
	for k := range h {
		if n := strings.ToLower(k); !FieldName(n) && (awsHeader(n) || Declared(n)) {
			return RefuseHeaderName, n
		}
	}
	if row.MintGuarded() {
		for k := range h {
			if n := strings.ToLower(k); slices.Contains(rangeAndConditionalHeaders, n) {
				return RefuseRangeOrConditional, n
			}
		}
	}
	for k := range h {
		if strings.ToLower(k) == "smithy-protocol" {
			return RefuseUnsupportedProtocol, "smithy-protocol"
		}
	}
	if row.Protocol != ProtocolJSON {
		for k := range h {
			if strings.ToLower(k) == "x-amz-target" {
				return RefuseUnsupportedProtocol, "x-amz-target"
			}
		}
	}
	if classifyMediaTypes(headerValues(h, "accept"), true) != MediaTypeOK {
		return RefuseUnsupportedProtocol, "accept"
	}
	if !row.IsS3() && classifyMediaTypes(headerValues(h, "content-type"), false) != MediaTypeOK {
		return RefuseUnsupportedProtocol, "content-type"
	}
	for k := range h {
		if n := strings.ToLower(k); !allowedAWSHeader(n) {
			return RefuseUndeclaredHeader, n
		}
	}
	if ReservedBucket(u.Host, u.EscapedPath()) {
		return RefuseReservedBucket, ""
	}
	isRPC := row.Protocol == ProtocolQuery || row.Protocol == ProtocolEC2 || row.Protocol == ProtocolJSON
	if hasQuery && isRPC {
		return RefuseQueryString, ""
	}
	if isRPC && u.EscapedPath() != "/" {
		return RefuseUnsupportedProtocol, ""
	}
	if CheckTarget(u) != nil {
		return RefuseNoCanonicalForm, ""
	}
	return 0, ""
}

// headerValues returns all values whose header key matches lower
// case-insensitively, so uncanonicalized http.Header maps behave like wire
// requests.
func headerValues(h http.Header, lower string) []string {
	var out []string
	for k, vals := range h {
		if strings.ToLower(k) == lower {
			out = append(out, vals...)
		}
	}
	return out
}

func isOWS(c byte) bool {
	return c == ' ' || c == '\t'
}

// isTokenChar reports whether c is an RFC 9110 §5.6.2 tchar.
func isTokenChar(c byte) bool {
	if (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

// MediaTypeKind classifies an Accept or Content-Type header under RFC 9110
// §8.3.1 / §12.5.1 for AWS protocol checks.
type MediaTypeKind int

const (
	// MediaTypeOK means every entry is valid and none names CBOR.
	MediaTypeOK MediaTypeKind = iota
	// MediaTypeCBOR means an entry names application/cbor or a +cbor subtype.
	MediaTypeCBOR
	// MediaTypeInvalid means syntax is malformed, or Content-Type is empty or a comma list.
	MediaTypeInvalid
)

// HeaderMediaType classifies the named header (case-insensitive) in h.
// Accept allows comma-separated lists and empty list elements; Content-Type
// requires a single valid media type.
func HeaderMediaType(h http.Header, lowerName string) MediaTypeKind {
	return classifyMediaTypes(headerValues(h, lowerName), lowerName == "accept")
}

// classifyMediaType parses a media-range header value per RFC 9110 §8.3.1,
// §12.5.1, §5.6.6, §5.6.4, and §5.6.2 in one pass. Every media range must
// match strict 1*tchar "/" 1*tchar before parameters or separators. Syntax and
// singleton checks finish across the whole value before returning
// MediaTypeCBOR, so invalid or multi-value headers always return
// MediaTypeInvalid regardless of entry order.
func classifyMediaType(v string, allowList bool) MediaTypeKind {
	n := len(v)
	i := 0
	if !allowList {
		for i < n && isOWS(v[i]) {
			i++
		}
		if i == n {
			return MediaTypeInvalid
		}
	}
	sawCBOR := false
	for i < n {
		for i < n && isOWS(v[i]) {
			i++
		}
		if i == n {
			break
		}
		if v[i] == ',' {
			if !allowList {
				return MediaTypeInvalid
			}
			i++
			continue
		}
		typeStart := i
		for i < n && isTokenChar(v[i]) {
			i++
		}
		if i == typeStart || i == n || v[i] != '/' {
			return MediaTypeInvalid
		}
		i++
		subStart := i
		for i < n && isTokenChar(v[i]) {
			i++
		}
		if i == subStart {
			return MediaTypeInvalid
		}
		mt := strings.ToLower(v[typeStart:i])
		if mt == "application/cbor" || strings.HasSuffix(mt, "+cbor") {
			sawCBOR = true
		}
		for i < n && isOWS(v[i]) {
			i++
		}
		if i < n && v[i] != ';' && v[i] != ',' {
			return MediaTypeInvalid
		}
		for i < n && v[i] == ';' {
			i++
			for i < n && isOWS(v[i]) {
				i++
			}
			if i == n || v[i] == ',' || v[i] == ';' {
				continue
			}
			nameStart := i
			for i < n && isTokenChar(v[i]) {
				i++
			}
			if i == nameStart || i == n || v[i] != '=' {
				return MediaTypeInvalid
			}
			i++
			if i == n {
				return MediaTypeInvalid
			}
			if v[i] == '"' {
				i++
				closed := false
				for i < n {
					c := v[i]
					if c == '\\' {
						i++
						if i == n {
							return MediaTypeInvalid
						}
						i++
						continue
					}
					if c == '"' {
						i++
						closed = true
						break
					}
					i++
				}
				if !closed {
					return MediaTypeInvalid
				}
			} else {
				valStart := i
				for i < n && isTokenChar(v[i]) {
					i++
				}
				if i == valStart {
					return MediaTypeInvalid
				}
			}
			for i < n && isOWS(v[i]) {
				i++
			}
			if i < n && v[i] != ';' && v[i] != ',' {
				return MediaTypeInvalid
			}
		}
		if i == n {
			break
		}
		if v[i] == ',' {
			if !allowList {
				return MediaTypeInvalid
			}
			i++
			continue
		}
		return MediaTypeInvalid
	}
	if sawCBOR {
		return MediaTypeCBOR
	}
	return MediaTypeOK
}

// classifyMediaTypes reports whether any value in values names
// application/cbor or a +cbor structured syntax media type (case-insensitive),
// or is malformed under RFC 9110 §8.3.1 / §12.5.1 / §5.6.6 / §5.6.4 / §5.6.2.
// Any invalid value takes precedence over CBOR regardless of header order.
func classifyMediaTypes(values []string, allowList bool) MediaTypeKind {
	if !allowList && len(values) > 1 {
		return MediaTypeInvalid
	}
	sawCBOR := false
	for _, v := range values {
		switch classifyMediaType(v, allowList) {
		case MediaTypeInvalid:
			return MediaTypeInvalid
		case MediaTypeCBOR:
			sawCBOR = true
		}
	}
	if sawCBOR {
		return MediaTypeCBOR
	}
	return MediaTypeOK
}

// CheckHeaderValues reports whether Sign can sign each of headers, the
// forwarded and declared headers the proxy process sends, lowercase name to
// value: every value but user-agent's, which Sign leaves unsigned, is
// printable ASCII.
func CheckHeaderValues(headers map[string]string) bool {
	for name, v := range headers {
		if name == "user-agent" {
			continue
		}
		if _, err := trimAll(v); err != nil {
			return false
		}
	}
	return true
}

// queryAuth reports whether a raw query names a query authentication
// parameter in any case, percent-encoded or not. A name that does not decode
// is left to the canonical form check.
func queryAuth(query string) bool {
	for _, p := range strings.Split(query, "&") {
		n, _, _ := strings.Cut(p, "=")
		if d, err := unescape(n); err == nil && slices.Contains(queryAuthParams, strings.ToLower(d)) {
			return true
		}
	}
	return false
}

// allowedAWSHeader reports whether a request may carry the header name, in
// lowercase, on a host of the table: any name outside x-amz-*, x-amzn-* and
// smithy-protocol*, a declared header, or one the proxy process replaces or
// drops.
func allowedAWSHeader(name string) bool {
	if !awsHeader(name) {
		return true
	}
	return Declared(name) || slices.Contains(replacedHeaders, name) || slices.Contains(droppedHeaders, name)
}

// awsHeader reports whether name, in lowercase, is an x-amz-*, x-amzn-* or
// smithy-protocol* name, which a table host's request carries only as a
// declared header or one the proxy process replaces or drops.
func awsHeader(name string) bool {
	return strings.HasPrefix(name, "x-amz-") || strings.HasPrefix(name, "x-amzn-") || strings.HasPrefix(name, "smithy-protocol")
}

// FieldName reports whether name is a lowercase HTTP field name: an RFC 9110
// token (§5.1, §5.6.2) in lowercase.
func FieldName(name string) bool {
	return headerNamePattern.MatchString(name)
}

// Declared reports whether name, in lowercase, is a declared header of the
// AWS gate: one of DeclaredNames, or a longer name under one of
// DeclaredPrefixes.
func Declared(name string) bool {
	if slices.Contains(DeclaredNames, name) {
		return true
	}
	for _, p := range DeclaredPrefixes {
		if len(name) > len(p) && strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
