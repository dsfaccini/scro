package sigv4

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Request is the request the proxy process is about to send, as Sign reads it.
type Request struct {
	Method string
	// URL is the URL exactly as sent: Sign reads its host, which names no
	// port, its EscapedPath and its RawQuery.
	URL *url.URL
	// Header is every header the proxy process sends but host and the ones
	// Sign returns, lowercase name to value. Sign signs each but user-agent.
	Header map[string]string
	// BodySHA256 is hex(SHA-256(body)), the empty body's hash for none.
	BodySHA256 string
}

// Signed is what Sign adds to a request.
type Signed struct {
	// AmzDate is the x-amz-date header value.
	AmzDate string
	// Authorization is the Authorization header value.
	Authorization string
	// Signature is the request's signature: 64 hex digits.
	Signature string
	// ContentSHA256 is the x-amz-content-sha256 header value on an S3 host:
	// the body hash, never UNSIGNED-PAYLOAD or a STREAMING- value. Empty on
	// every other host, which takes no such header.
	ContentSHA256 string
}

const (
	algorithm  = "AWS4-HMAC-SHA256"
	amzDateFmt = "20060102T150405Z"
)

var (
	methodPattern = regexp.MustCompile(`^[A-Z]+$`)
	sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// headerNamePattern is a lowercase HTTP token.
	headerNamePattern = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9a-z-]+$")
)

// ownHeaders are the headers Sign or Go's transport sets, which a Request
// never carries: the client's would be a second authentication or a value
// the transport replaces after signing.
var ownHeaders = []string{"authorization", "content-length", "host", "x-amz-content-sha256", "x-amz-date", "x-amz-security-token"}

// Sign signs req with key at now, for the region and signing name of the row
// of the sigv4 host table, or R2's, for req's host (docs/design/aws-proxy.md §4), by
// S3's rules on an S3 host (§5). It refuses a host outside the table, a
// request with no single canonical form, an S3 bucket with a reserved suffix
// and a header that signals the aws-chunked framing.
func Sign(req Request, key KeyPair, now time.Time) (Signed, error) {
	u := req.URL
	if u == nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Fragment != "" {
		return Signed{}, errors.New("sigv4: the URL must be https with no user or fragment")
	}
	if strings.Contains(u.Host, ":") {
		return Signed{}, errors.New("sigv4: the URL host must name no port")
	}
	row, ok := signingRow(u.Host)
	if !ok {
		return Signed{}, errors.New("sigv4: the host is not in the sigv4 host table and not an R2 host")
	}
	if ReservedBucket(u.Host, u.EscapedPath()) {
		return Signed{}, errors.New("sigv4: the request names an S3 bucket with a reserved suffix, which S3 gives another kind of resource")
	}
	if len(key.id) == 0 || len(key.secret) == 0 {
		return Signed{}, errors.New("sigv4: no key pair")
	}
	amzDate := now.UTC().Format(amzDateFmt)
	cr, signed, err := canonicalRequest(req, row, amzDate)
	if err != nil {
		return Signed{}, err
	}
	scope := amzDate[:8] + "/" + row.Region + "/" + row.SigningName + "/aws4_request"
	sum := sha256.Sum256([]byte(cr))
	toSign := algorithm + "\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	sig := hex.EncodeToString(signature(key.secret, amzDate[:8], row, toSign))
	s := Signed{
		AmzDate:       amzDate,
		Authorization: algorithm + " Credential=" + string(key.id) + "/" + scope + ", SignedHeaders=" + signed + ", Signature=" + sig,
		Signature:     sig,
	}
	if row.IsS3() {
		s.ContentSHA256 = req.BodySHA256
	}
	return s, nil
}

// CheckTarget refuses a URL whose host is outside the sigv4 host table and R2 or
// whose path and query have no single canonical form for the host's row, as
// Sign does (docs/design/aws-proxy.md §4, §5): an S3 path not already in
// UriEncode form among them, and any query on a query, ec2 or json protocol host.
func CheckTarget(u *url.URL) error {
	if u == nil {
		return errors.New("sigv4: no URL")
	}
	row, ok := signingRow(u.Host)
	if !ok {
		return errors.New("sigv4: the host is not in the sigv4 host table and not an R2 host")
	}
	_, _, err := canonicalTarget(u, row)
	return err
}

// signature is HMAC(kSigning, toSign), with each derived key cleared after use.
func signature(secret []byte, date string, row Row, toSign string) []byte {
	k := append([]byte("AWS4"), secret...)
	for _, part := range []string{date, row.Region, row.SigningName, "aws4_request", toSign} {
		next := hmacSHA256(k, part)
		clear(k)
		k = next
	}
	return k
}

func hmacSHA256(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// canonicalRequest returns req's canonical request at amzDate and its signed
// headers.
func canonicalRequest(req Request, row Row, amzDate string) (cr, signed string, err error) {
	if !methodPattern.MatchString(req.Method) {
		return "", "", errors.New("sigv4: the method must be uppercase letters")
	}
	if !sha256Pattern.MatchString(req.BodySHA256) {
		return "", "", errors.New("sigv4: the body hash must be 64 lowercase hex digits")
	}
	path, query, err := canonicalTarget(req.URL, row)
	if err != nil {
		return "", "", err
	}
	headers := map[string]string{"host": req.URL.Host, "x-amz-date": amzDate}
	if row.IsS3() {
		headers["x-amz-content-sha256"] = req.BodySHA256
	}
	for name, value := range req.Header {
		if !headerNamePattern.MatchString(name) {
			return "", "", errors.New("sigv4: a header name is not a lowercase HTTP token")
		}
		if slices.Contains(ownHeaders, name) {
			return "", "", fmt.Errorf("sigv4: the request carries %s, which the signer or the transport sets", name)
		}
		if chunkedHeader(name, value) {
			return "", "", fmt.Errorf("sigv4: header %s signals the aws-chunked framing", name)
		}
		if name == "user-agent" {
			continue
		}
		v, err := trimAll(value)
		if err != nil {
			return "", "", fmt.Errorf("sigv4: header %s: %w", name, err)
		}
		headers[name] = v
	}
	names := slices.Sorted(maps.Keys(headers))
	var b strings.Builder
	for _, s := range []string{req.Method, path, query} {
		b.WriteString(s)
		b.WriteByte('\n')
	}
	for _, n := range names {
		b.WriteString(n + ":" + headers[n] + "\n")
	}
	signed = strings.Join(names, ";")
	b.WriteString("\n" + signed + "\n" + req.BodySHA256)
	return b.String(), signed, nil
}

// canonicalTarget returns the canonical URI and query of u for row.
func canonicalTarget(u *url.URL, row Row) (path, query string, err error) {
	path, err = canonicalURI(u.EscapedPath(), row.IsS3())
	if err != nil {
		return "", "", err
	}
	if (row.Protocol == ProtocolQuery || row.Protocol == ProtocolEC2 || row.Protocol == ProtocolJSON) && (u.RawQuery != "" || u.ForceQuery) {
		return "", "", fmt.Errorf("sigv4: a %s protocol host takes no query string", row.Protocol)
	}
	query, err = canonicalQuery(u.RawQuery)
	if err != nil {
		return "", "", err
	}
	return path, query, nil
}

// canonicalURI is the canonical URI of path, a URL's escaped path. Every
// service but S3 signs the path as sent, UriEncoded once more with '/' kept,
// as botocore's SigV4Auth does. S3 signs the path as sent, as botocore's
// S3SigV4Auth does, so with s3 the path must be in UriEncode form already:
// decoding it and encoding it again gives the same bytes. A path with an
// empty or a dot segment, raw or percent-encoded, or a '%' not followed by two
// hex digits has no single canonical form.
func canonicalURI(path string, s3 bool) (string, error) {
	if path == "" || path == "/" {
		return "/", nil
	}
	if path[0] != '/' {
		return "", errors.New("sigv4: the path must start with '/'")
	}
	for _, seg := range strings.Split(path[1:], "/") {
		d, err := unescape(seg)
		if err != nil {
			return "", err
		}
		if d == "" || d == "." || d == ".." {
			return "", errors.New("sigv4: the path has an empty or a dot segment")
		}
	}
	if !s3 {
		return uriEncode(path, true), nil
	}
	if d, err := unescape(path); err != nil || uriEncode(d, true) != path {
		return "", errors.New("sigv4: an S3 path must be in UriEncode form already, with '/' kept")
	}
	return path, nil
}

// canonicalQuery splits raw on '&' and each pair at its first '=',
// percent-decodes and UriEncodes name and value, and sorts by name, then
// value; a bare name gets "=". An empty pair or name, a raw '+' and a '%' not
// followed by two hex digits have no single canonical form.
func canonicalQuery(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	var pairs [][2]string
	for _, p := range strings.Split(raw, "&") {
		if strings.Contains(p, "+") {
			return "", errors.New("sigv4: the query holds a raw '+'")
		}
		n, v, _ := strings.Cut(p, "=")
		name, err := unescape(n)
		if err != nil {
			return "", err
		}
		value, err := unescape(v)
		if err != nil {
			return "", err
		}
		if name == "" {
			return "", errors.New("sigv4: the query has a parameter with no name")
		}
		pairs = append(pairs, [2]string{uriEncode(name, false), uriEncode(value, false)})
	}
	slices.SortFunc(pairs, func(a, b [2]string) int {
		return cmp.Or(strings.Compare(a[0], b[0]), strings.Compare(a[1], b[1]))
	})
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = p[0] + "=" + p[1]
	}
	return strings.Join(out, "&"), nil
}

// uriEncode percent-encodes every byte but A-Z, a-z, 0-9, '-', '.', '_', '~'
// and, with keepSlash, '/', in uppercase hex.
func uriEncode(s string, keepSlash bool) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' || keepSlash && c == '/' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0xf])
	}
	return b.String()
}

// unescape percent-decodes s, refusing a '%' not followed by two hex digits.
func unescape(s string) (string, error) {
	if !strings.Contains(s, "%") {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", errors.New("sigv4: a '%' is not followed by two hex digits")
		}
		hi, ok1 := unhex(s[i+1])
		lo, ok2 := unhex(s[i+2])
		if !ok1 || !ok2 {
			return "", errors.New("sigv4: a '%' is not followed by two hex digits")
		}
		b.WriteByte(hi<<4 | lo)
		i += 2
	}
	return b.String(), nil
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// trimAll trims a header value and collapses each run of spaces to one. A
// value with a byte outside printable ASCII, a tab among them, is refused:
// how AWS trims one is unchecked.
func trimAll(v string) (string, error) {
	for i := 0; i < len(v); i++ {
		if v[i] < ' ' || v[i] > '~' {
			return "", errors.New("the value holds a byte outside printable ASCII")
		}
	}
	return strings.Join(strings.Fields(v), " "), nil
}
