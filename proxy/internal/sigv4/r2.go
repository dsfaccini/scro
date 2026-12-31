package sigv4

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// R2 is an S3-compatible service of Cloudflare's: it takes SigV4 with the
// service name s3 and the region auto on a host per account
// (docs/design/cloudflare.md §7.8). Its hosts are not in the sigv4 host
// table: their credentials carry the gate cloudflare, and nothing the table
// decides, the AWS gate, the mint guard and the fetch listener among them,
// applies to them.

// R2AccountPattern is {a}: a Cloudflare account id.
const R2AccountPattern = `^[0-9a-f]{32}$`

// R2Region is the region R2's signatures name.
const R2Region = "auto"

var (
	r2Host = regexp.MustCompile(`^[0-9a-f]{32}(\.(eu|fedramp))?\.r2\.cloudflarestorage\.com$`)
	// r2AccessKeyID and r2SecretKey are the two parts Cloudflare shows for an
	// R2 API token: its token id, and the SHA-256 of its value.
	r2AccessKeyID = regexp.MustCompile(`^[0-9a-f]{32}$`)
	r2SecretKey   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// LookupR2 returns the signing row of host, a lowercase host name with no
// port or with port 443, when it is an account's R2 S3 host:
// {account}.r2.cloudflarestorage.com, or its eu or fedramp jurisdiction's.
// A bucket's own host is not one: the bucket goes in the path.
func LookupR2(host string) (Row, bool) {
	if !r2Host.MatchString(strings.TrimSuffix(host, ":443")) {
		return Row{}, false
	}
	return Row{ServiceModel: "s3", SigningName: "s3", Region: R2Region, Protocol: ProtocolRestXML}, true
}

// signingRow is the row Sign signs a request to host by: the sigv4 host
// table's, else R2's.
func signingRow(host string) (Row, bool) {
	if row, ok := Lookup(host); ok {
		return row, true
	}
	return LookupR2(host)
}

// ParseSecretOn is the key pair a credential's secret holds for host: on an
// R2 host {access key id}:{secret access key} as Cloudflare shows them, 32
// and 64 lowercase hex digits; on any other host ParseSecret's AWS key pair.
// An error never names the secret or the key id.
func ParseSecretOn(host string, secret []byte) (KeyPair, error) {
	if _, ok := LookupR2(strings.ToLower(host)); !ok {
		return ParseSecret(secret)
	}
	id, key, ok := bytes.Cut(secret, []byte(":"))
	if !ok {
		return KeyPair{}, errors.New("an R2 secret must be {access key id}:{secret access key}")
	}
	if !r2AccessKeyID.Match(id) {
		return KeyPair{}, errors.New("the R2 access key id must be 32 lowercase hex digits")
	}
	if !r2SecretKey.Match(key) {
		return KeyPair{}, errors.New("the R2 secret access key must be 64 lowercase hex digits")
	}
	return KeyPair{id: id, secret: key}, nil
}

// R2DeclaredNames are the headers the proxy process forwards on an R2 host
// besides the forwarded headers, sorted
// (docs/testdata/r2_headers.json). x-amz-content-sha256 is the digest of a
// streamed body and is absent on any other call.
var R2DeclaredNames = []string{
	"cache-control",
	"content-disposition",
	"content-language",
	"content-md5",
	"expires",
	"x-amz-checksum-algorithm",
	"x-amz-checksum-crc32",
	"x-amz-checksum-crc32c",
	"x-amz-checksum-crc64nvme",
	"x-amz-checksum-sha1",
	"x-amz-checksum-sha256",
	"x-amz-checksum-type",
	"x-amz-content-sha256",
	"x-amz-mp-object-size",
	"x-amz-sdk-checksum-algorithm",
	"x-amz-storage-class",
}

// R2DeclaredPrefixes are the declared prefixes on an R2 host: an object's own
// metadata.
var R2DeclaredPrefixes = []string{"x-amz-meta-"}

func r2Declared(name string) bool {
	return slices.Contains(R2DeclaredNames, name) ||
		slices.ContainsFunc(R2DeclaredPrefixes, func(p string) bool { return len(name) > len(p) && strings.HasPrefix(name, p) })
}

// CheckR2 is Check for a request to u on an R2 host.
func CheckR2(u *url.URL, h http.Header) (r Refusal, name string) {
	if queryAuth(u.RawQuery) {
		return RefuseQueryAuth, ""
	}
	if AWSChunked(h) {
		return RefuseAWSChunked, ""
	}
	for k := range h {
		n := strings.ToLower(k)
		if !strings.HasPrefix(n, "x-amz-") {
			continue
		}
		if !FieldName(n) {
			return RefuseHeaderName, n
		}
		if !r2Declared(n) && !slices.Contains(replacedHeaders, n) && !slices.Contains(droppedHeaders, n) {
			return RefuseUndeclaredHeader, n
		}
	}
	if CheckTarget(u) != nil {
		return RefuseNoCanonicalForm, ""
	}
	return 0, ""
}

// R2ObjectPut reports whether method and u, the exact URL the proxy process
// sends, put bytes under an object key: S3's PutObject and UploadPart. The
// gate decides which of the two it is, or refuses it.
func R2ObjectPut(method string, u *url.URL) bool {
	if _, ok := LookupR2(u.Host); !ok || method != http.MethodPut {
		return false
	}
	bucket, key, _ := strings.Cut(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	return bucket != "" && key != ""
}

// ErrDigests means a request declares two different SHA-256 digests.
var ErrDigests = errors.New("x-amz-content-sha256 and x-amz-checksum-sha256 differ")

// DeclaredSHA256 is the SHA-256 a request declares for its whole body, 64
// lowercase hex digits: its x-amz-content-sha256, or its
// x-amz-checksum-sha256, which is base64. "" when it declares none, as with
// UNSIGNED-PAYLOAD.
func DeclaredSHA256(h http.Header) (string, error) {
	sum := h.Get("X-Amz-Content-Sha256")
	if !sha256Pattern.MatchString(sum) {
		sum = ""
	}
	raw, err := base64.StdEncoding.DecodeString(h.Get("X-Amz-Checksum-Sha256"))
	if err != nil || len(raw) != 32 {
		return sum, nil
	}
	checksum := hex.EncodeToString(raw)
	if sum != "" && sum != checksum {
		return "", ErrDigests
	}
	return checksum, nil
}
