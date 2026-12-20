package sigv4

import (
	"net/url"
	"slices"
	"strings"
)

// objectReadQuery are the query parameters of S3's GetObject at botocore
// 1.44.15, the gate's pin: the querystring members of GetObjectRequest.
var objectReadQuery = []string{
	"partNumber", "response-cache-control", "response-content-disposition", "response-content-encoding",
	"response-content-language", "response-content-type", "response-expires", "versionId",
}

// ObjectRead reports whether a request with method to u, the exact URL the
// proxy process sends, is an object read: S3's GetObject, a GET on an S3 row
// that names a bucket and a non-empty key, whose query names only
// GetObject's query parameters (docs/design/aws-proxy.md §8). It reads the
// request alone and fails closed: a subresource such as ?acl, ?attributes or
// ?torrent, ListParts' uploadId, any other or undecodable name, or a path
// with no key is not an object read.
func ObjectRead(method string, u *url.URL) bool {
	if method != "GET" {
		return false
	}
	if bucket, key, ok := BucketAndKey(u); !ok || bucket == "" || key == "" {
		return false
	}
	if u.RawQuery == "" {
		return true
	}
	for _, p := range strings.Split(u.RawQuery, "&") {
		n, _, _ := strings.Cut(p, "=")
		if name, err := unescape(n); err != nil || !slices.Contains(objectReadQuery, name) {
			return false
		}
	}
	return true
}

// reservedBucketSuffixes are the bucket name suffixes S3 reserves for other
// kinds of resource: access point aliases, Object Lambda access point
// aliases, Multi-Region Access Points, directory buckets and table buckets
// (docs/design/aws-proxy.md §5). An access point alias works path-style on
// s3.{r}, so it would reach a resource the sigv4 host table leaves out.
var reservedBucketSuffixes = []string{"-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3"}

// ReservedBucketSuffixes returns the bucket name suffixes S3 reserves for
// another kind of resource, which ReservedBucket refuses.
func ReservedBucketSuffixes() []string {
	return slices.Clone(reservedBucketSuffixes)
}

// ReservedBucket reports whether a request to host, a host of the sigv4 host
// table's S3 rows, names a bucket that ends with a suffix S3 reserves for
// another kind of resource: on a bucket host its {b} label, on
// s3.amazonaws.com or s3.{r}.amazonaws.com the first segment of escapedPath,
// and the first segment of the path percent-decoded, since how S3 splits an
// encoded '/' is unchecked. It matches in any case, since S3 once took
// upper-case bucket names. Any other host names no bucket.
func ReservedBucket(host, escapedPath string) bool {
	row, ok := Lookup(host)
	if !ok || !row.IsS3() {
		return false
	}
	if label, _, _ := strings.Cut(host, "."); label != "s3" {
		return reservedBucketName(label)
	}
	if reservedBucketName(firstSegment(escapedPath)) {
		return true
	}
	d, err := unescape(escapedPath)
	return err == nil && reservedBucketName(firstSegment(d))
}

// firstSegment is path's first segment after any leading '/'.
func firstSegment(path string) string {
	seg, _, _ := strings.Cut(strings.TrimLeft(path, "/"), "/")
	return seg
}

func reservedBucketName(name string) bool {
	name = strings.ToLower(name)
	for _, s := range reservedBucketSuffixes {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}

// AWSChunked reports whether header, a request's headers by name, carries a
// signal of the aws-chunked framing (docs/design/aws-proxy.md §5): a
// content-encoding that names aws-chunked, an x-amz-trailer or an
// x-amz-decoded-content-length header with any value or none, or an
// x-amz-content-sha256 that starts with STREAMING-. Names and values match in
// any case, and aws-chunked anywhere in a content-encoding value counts.
func AWSChunked(header map[string][]string) bool {
	for name, values := range header {
		n := strings.ToLower(name)
		// The empty value finds the names that signal by being present.
		if chunkedHeader(n, "") {
			return true
		}
		for _, v := range values {
			if chunkedHeader(n, v) {
				return true
			}
		}
	}
	return false
}

// chunkedHeader reports whether the header name, in lower case, with value
// signals the aws-chunked framing.
func chunkedHeader(name, value string) bool {
	switch name {
	case "x-amz-trailer", "x-amz-decoded-content-length":
		return true
	case "content-encoding":
		return strings.Contains(strings.ToLower(value), "aws-chunked")
	case "x-amz-content-sha256":
		return strings.HasPrefix(strings.ToUpper(strings.TrimLeft(value, " \t")), "STREAMING-")
	}
	return false
}
