package sigv4

import (
	"net/url"
	"testing"
)

// TestReservedBucket: each reserved suffix of docs/design/aws-proxy.md §5 as a
// path-style first segment and as a {b} label is reserved; a key, a later
// segment or a name that only resembles one is not.
func TestReservedBucket(t *testing.T) {
	for _, suffix := range reservedBucketSuffixes {
		name := "my-bucket" + suffix
		for _, host := range []string{"s3.amazonaws.com", "s3.eu-west-1.amazonaws.com", "s3.amazonaws.com:443"} {
			for _, path := range []string{"/" + name, "/" + name + "/k"} {
				if !ReservedBucket(host, path) {
					t.Errorf("ReservedBucket(%q, %q) = false", host, path)
				}
			}
		}
		for _, host := range []string{name + ".s3.amazonaws.com", name + ".s3.eu-west-1.amazonaws.com"} {
			_, inTable := Lookup(host)
			if suffix == ".mrap" {
				// A dotted name is no {b} label, so its host is not in the table.
				if inTable || ReservedBucket(host, "/k") {
					t.Errorf("%s: in the table or reserved", host)
				}
				continue
			}
			if !inTable || !ReservedBucket(host, "/k") || !ReservedBucket(host, "/") {
				t.Errorf("ReservedBucket(%q, /k) = false or the host is not in the table", host)
			}
		}
	}
	for _, tc := range []struct{ host, path string }{
		{"s3.amazonaws.com", "/MY-AP-S3ALIAS/k"},
		{"s3.amazonaws.com", "/my-ap%2Ds3alias/k"},
		{"s3.us-east-1.amazonaws.com", "/my-ap-s3alias%2Fk"},
		{"s3.us-east-1.amazonaws.com", "/%2Fmy-ap-s3alias/k"},
		{"s3.us-east-1.amazonaws.com", "//my-ap-s3alias/k"},
		{"s3.us-east-1.amazonaws.com", "/my.mrap"},
		{"my-ap-s3alias.s3.amazonaws.com:443", "/k"},
	} {
		if !ReservedBucket(tc.host, tc.path) {
			t.Errorf("ReservedBucket(%q, %q) = false", tc.host, tc.path)
		}
	}
	for _, tc := range []struct{ host, path string }{
		{"s3.amazonaws.com", "/"},
		{"s3.amazonaws.com", ""},
		{"s3.amazonaws.com", "/my-bucket"},
		{"s3.amazonaws.com", "/my-bucket/a-s3alias"},
		{"s3.amazonaws.com", "/my-ap-s3alias-backup/k"},
		{"s3.amazonaws.com", "/mys3alias/k"},
		{"s3.amazonaws.com", "/my-x-s3/k"},
		{"s3.amazonaws.com", "/my-ol-s3/k"},
		{"s3.amazonaws.com", "/mymrap/k"},
		{"my-bucket.s3.amazonaws.com", "/a-s3alias"},
		{"my-bucket.s3.eu-west-1.amazonaws.com", "/my-ap-s3alias/k"},
		{"bedrock-runtime.us-east-1.amazonaws.com", "/my-ap-s3alias/k"},
		{"iam.amazonaws.com", "/my-ap-s3alias"},
		{"my-ap-123456789012.s3-accesspoint.us-east-1.amazonaws.com", "/my-ap-s3alias"},
		{"example.com", "/my-ap-s3alias"},
	} {
		if ReservedBucket(tc.host, tc.path) {
			t.Errorf("ReservedBucket(%q, %q) = true", tc.host, tc.path)
		}
	}
}

// TestAWSChunked: each aws-chunked signal of docs/design/aws-proxy.md §5, in
// any case, and the headers of a plain body.
func TestAWSChunked(t *testing.T) {
	for name, h := range map[string]map[string][]string{
		"content-encoding":                {"Content-Encoding": {"aws-chunked"}},
		"content-encoding in a list":      {"Content-Encoding": {"gzip,aws-chunked"}},
		"content-encoding, second value":  {"Content-Encoding": {"gzip", "AWS-Chunked"}},
		"content-encoding, lowercase key": {"content-encoding": {"aws-chunked"}},
		"x-amz-trailer":                   {"X-Amz-Trailer": {"x-amz-checksum-crc32"}},
		"x-amz-trailer, empty":            {"X-Amz-Trailer": {""}},
		"x-amz-trailer, no value":         {"x-amz-trailer": nil},
		"x-amz-decoded-content-length":    {"X-Amz-Decoded-Content-Length": {"5"}},
		"unsigned trailer payload":        {"X-Amz-Content-Sha256": {"STREAMING-UNSIGNED-PAYLOAD-TRAILER"}},
		"signed chunks":                   {"X-Amz-Content-Sha256": {"STREAMING-AWS4-HMAC-SHA256-PAYLOAD"}},
		"signed chunks, lowercase":        {"x-amz-content-sha256": {"streaming-aws4-hmac-sha256-payload-trailer"}},
		"leading space":                   {"X-Amz-Content-Sha256": {" STREAMING-UNSIGNED-PAYLOAD-TRAILER"}},
		"one of several headers":          {"Content-Type": {"text/plain"}, "X-Amz-Trailer": {"x-amz-checksum-sha256"}},
	} {
		if !AWSChunked(h) {
			t.Errorf("%s: AWSChunked(%v) = false", name, h)
		}
	}
	for name, h := range map[string]map[string][]string{
		"none":                       nil,
		"gzip":                       {"Content-Encoding": {"gzip"}},
		"body hash":                  {"X-Amz-Content-Sha256": {"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"}},
		"unsigned payload":           {"X-Amz-Content-Sha256": {"UNSIGNED-PAYLOAD"}},
		"a checksum header":          {"X-Amz-Checksum-Crc32": {"R/qaEw=="}, "X-Amz-Sdk-Checksum-Algorithm": {"CRC32"}},
		"the name inside a value":    {"X-Amz-Meta-A": {"x-amz-trailer"}},
		"aws-chunked in another one": {"Content-Type": {"aws-chunked"}},
	} {
		if AWSChunked(h) {
			t.Errorf("%s: AWSChunked(%v) = true", name, h)
		}
	}
}

// TestObjectRead: a GET of a bucket and a non-empty key on an S3 row, path
// style or virtual-hosted, with only GetObject's query parameters, is an
// object read; any other method, a subresource, another name, a path with no
// key or another host is not.
func TestObjectRead(t *testing.T) {
	for _, target := range []string{
		"https://s3.us-east-1.amazonaws.com/b/k",
		"https://s3.amazonaws.com/my-bucket/dir/a%20b.txt",
		"https://my-bucket.s3.amazonaws.com/k",
		"https://my-bucket.s3.eu-west-1.amazonaws.com/dir/k",
		"https://s3.us-east-1.amazonaws.com/b/k?",
		"https://s3.us-east-1.amazonaws.com/b/k?versionId=v1&partNumber=2",
		"https://s3.us-east-1.amazonaws.com/b/k?response-cache-control=no-cache&response-content-disposition=x&response-content-encoding=gzip" +
			"&response-content-language=en&response-content-type=text%2Fplain&response-expires=0",
		"https://s3.us-east-1.amazonaws.com/b/k?version%49d=v1",
	} {
		u, err := url.Parse(target)
		if err != nil {
			t.Fatal(err)
		}
		if !ObjectRead("GET", u) {
			t.Errorf("ObjectRead(GET %s) = false", target)
		}
	}
	for _, c := range []struct{ method, target string }{
		{"HEAD", "https://s3.us-east-1.amazonaws.com/b/k"},
		{"PUT", "https://s3.us-east-1.amazonaws.com/b/k"},
		{"get", "https://s3.us-east-1.amazonaws.com/b/k"},
		{"GET", "https://s3.us-east-1.amazonaws.com/b"},
		{"GET", "https://s3.us-east-1.amazonaws.com/b/"},
		{"GET", "https://s3.us-east-1.amazonaws.com/"},
		{"GET", "https://my-bucket.s3.amazonaws.com/"},
		{"GET", "https://my-bucket.s3.amazonaws.com/?list-type=2"},
		{"GET", "https://s3.us-east-1.amazonaws.com/b?list-type=2"},
		{"GET", "https://s3.us-east-1.amazonaws.com/b/k?acl"},
		{"GET", "https://s3.us-east-1.amazonaws.com/b/k?attributes"},
		{"GET", "https://s3.us-east-1.amazonaws.com/b/k?torrent"},
		{"GET", "https://s3.us-east-1.amazonaws.com/b/k?tagging"},
		{"GET", "https://s3.us-east-1.amazonaws.com/b/k?uploadId=u1"},
		{"GET", "https://s3.us-east-1.amazonaws.com/b/k?versionId=v1&acl"},
		{"GET", "https://s3.us-east-1.amazonaws.com/b/k?versionid=v1"},
		{"GET", "https://s3.us-east-1.amazonaws.com/b/k?x-id=GetObject"},
		{"GET", "https://s3.us-east-1.amazonaws.com/b/k?%zz=1"},
		{"GET", "https://iam.amazonaws.com/b/k"},
		{"GET", "https://bedrock-runtime.us-east-1.amazonaws.com/b/k"},
		{"GET", "https://example.com/b/k"},
	} {
		u, err := url.Parse(c.target)
		if err != nil {
			t.Fatal(err)
		}
		if ObjectRead(c.method, u) {
			t.Errorf("ObjectRead(%s %s) = true", c.method, c.target)
		}
	}
}
