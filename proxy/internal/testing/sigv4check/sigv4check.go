// Package sigv4check is a fake AWS endpoint's check of a SigV4 signature,
// written apart from internal/sigv4's signer, so a test of the signer does not
// grade it by its own rules. It reads only the sigv4 host table there, for
// the scope a host must be signed for. Tests only: make check fails if cmd/scro-proxy depends
// on internal/testing (D21).
package sigv4check

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/sigv4"
)

// Check recomputes the signature of r, as received with body, by AWS's rules
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html),
// written apart from internal/sigv4's signer, with the key pair keyID and
// secretKey. The scope's region and signing name come from the sigv4 host
// table's or R2's row for r's Host, never from Authorization, which must name the
// same; the scope's date and the signed headers come from Authorization, the
// path and query from the request-target as received: the path encoded once more but on S3,
// each query name and value decoded and encoded, sorted by name, then value.
// host, x-amz-date, content-type when present and every x-amz-* header
// received must be signed, and on S3 x-amz-content-sha256 must be the body's
// hash.
func Check(r *http.Request, body []byte, keyID, secretKey string) error {
	fields, ok := strings.CutPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ")
	if !ok || len(r.Header.Values("Authorization")) != 1 {
		return errors.New("no single AWS4-HMAC-SHA256 Authorization")
	}
	var cred, signedHeaders, sig string
	for i, f := range strings.Split(fields, ", ") {
		name, value, _ := strings.Cut(f, "=")
		switch {
		case i == 0 && name == "Credential":
			cred = value
		case i == 1 && name == "SignedHeaders":
			signedHeaders = value
		case i == 2 && name == "Signature":
			sig = value
		default:
			return fmt.Errorf("Authorization field %d is %q", i, name)
		}
	}
	row, ok := sigv4.Lookup(r.Host)
	if !ok {
		row, ok = sigv4.LookupR2(r.Host)
	}
	if !ok {
		return fmt.Errorf("host %q is not in the sigv4 host table", r.Host)
	}
	id, scope, _ := strings.Cut(cred, "/")
	parts := strings.Split(scope, "/")
	if id != keyID || len(parts) != 4 || parts[3] != "aws4_request" {
		return fmt.Errorf("credential %q", cred)
	}
	if parts[1] != row.Region || parts[2] != row.SigningName {
		return fmt.Errorf("scope %q does not name %s's region %s and signing name %s", scope, r.Host, row.Region, row.SigningName)
	}
	s3 := row.IsS3()
	amzDate := r.Header.Get("X-Amz-Date")
	if len(amzDate) != len("20060102T150405Z") || !strings.HasPrefix(amzDate, parts[0]+"T") {
		return fmt.Errorf("x-amz-date %q does not fit the scope %q", amzDate, scope)
	}
	names := strings.Split(signedHeaders, ";")
	if !slices.IsSorted(names) || !slices.Contains(names, "host") || !slices.Contains(names, "x-amz-date") {
		return fmt.Errorf("signed headers %q", signedHeaders)
	}
	for name := range r.Header {
		if n := strings.ToLower(name); (strings.HasPrefix(n, "x-amz-") || n == "content-type") && !slices.Contains(names, n) {
			return fmt.Errorf("%s is not signed", n)
		}
	}
	payload := sha256Hex(body)
	if s3 && r.Header.Get("X-Amz-Content-Sha256") != payload {
		return errors.New("x-amz-content-sha256 is not the body's hash")
	}
	path, query, _ := strings.Cut(r.RequestURI, "?")
	if !s3 {
		path = awsEncode(path, "/")
	}
	var pairs [][2]string
	if query != "" {
		for _, p := range strings.Split(query, "&") {
			n, v, _ := strings.Cut(p, "=")
			dn, err1 := url.PathUnescape(n)
			dv, err2 := url.PathUnescape(v)
			if err1 != nil || err2 != nil {
				return fmt.Errorf("query pair %q", p)
			}
			pairs = append(pairs, [2]string{awsEncode(dn, ""), awsEncode(dv, "")})
		}
	}
	slices.SortFunc(pairs, func(a, b [2]string) int { return cmp.Or(strings.Compare(a[0], b[0]), strings.Compare(a[1], b[1])) })
	var q []string
	for _, p := range pairs {
		q = append(q, p[0]+"="+p[1])
	}
	canonical := r.Method + "\n" + path + "\n" + strings.Join(q, "&") + "\n"
	for _, n := range names {
		v := r.Host
		if n != "host" {
			vals := r.Header.Values(n)
			if len(vals) != 1 {
				return fmt.Errorf("signed header %s has %d values", n, len(vals))
			}
			v = strings.Join(strings.Fields(vals[0]), " ")
		}
		canonical += n + ":" + v + "\n"
	}
	canonical += "\n" + signedHeaders + "\n" + payload
	key := []byte("AWS4" + secretKey)
	for _, p := range []string{parts[0], row.Region, row.SigningName, "aws4_request", "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + sha256Hex([]byte(canonical))} {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(p))
		key = m.Sum(nil)
	}
	if hex.EncodeToString(key) != sig {
		return fmt.Errorf("signature mismatch over\n%s", canonical)
	}
	return nil
}

// awsEncode percent-encodes every byte of s but the unreserved ones and those
// in keep, in uppercase hex.
func awsEncode(s, keep string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || strings.IndexByte("-._~"+keep, c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
