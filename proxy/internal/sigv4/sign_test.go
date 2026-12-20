package sigv4

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

type signVector struct {
	Name             string            `json:"name"`
	ServiceModel     string            `json:"service_model"`
	SigningName      string            `json:"signing_name"`
	Region           string            `json:"region"`
	Method           string            `json:"method"`
	URL              string            `json:"url"`
	Headers          map[string]string `json:"headers"`
	Body             string            `json:"body"`
	BodySHA256       string            `json:"body_sha256"`
	CanonicalRequest string            `json:"canonical_request"`
	Authorization    string            `json:"authorization"`
	Signature        string            `json:"signature"`
	// XAmzContentSHA256 is set on S3 vectors only.
	XAmzContentSHA256 string `json:"x_amz_content_sha256"`
}

// TestSignVectors signs each request of docs/testdata/sigv4.json, whose
// expected values botocore's SigV4Auth, or S3SigV4Auth for S3, wrote
// (docs/testdata/sigv4.py). Each host's row must name the service model,
// signing name and region the boto3 client signed for.
func TestSignVectors(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/sigv4.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		AccessKeyID     string       `json:"access_key_id"`
		SecretAccessKey string       `json:"secret_access_key"`
		Time            string       `json:"time"`
		Vectors         []signVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	now, err := time.Parse(amzDateFmt, file.Time)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseSecret([]byte(file.AccessKeyID + ":" + file.SecretAccessKey))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range file.Vectors {
		sum := sha256.Sum256([]byte(v.Body))
		if hex.EncodeToString(sum[:]) != v.BodySHA256 {
			t.Errorf("%s: body_sha256 is not the body's", v.Name)
		}
		u, err := url.Parse(v.URL)
		if err != nil {
			t.Fatal(err)
		}
		row, ok := Lookup(u.Host)
		if !ok || row.ServiceModel != v.ServiceModel || row.SigningName != v.SigningName || row.Region != v.Region {
			t.Errorf("%s: row %+v, want %s signed as %s in %s", v.Name, row, v.ServiceModel, v.SigningName, v.Region)
		}
		req := Request{Method: v.Method, URL: u, Header: v.Headers, BodySHA256: v.BodySHA256}
		if cr, _, err := canonicalRequest(req, row, file.Time); err != nil || cr != v.CanonicalRequest {
			t.Errorf("%s: canonical request\n%s\nwant\n%s\n(%v)", v.Name, cr, v.CanonicalRequest, err)
		}
		got, err := Sign(req, key, now)
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		if got.Authorization != v.Authorization || got.Signature != v.Signature || got.AmzDate != file.Time || got.ContentSHA256 != v.XAmzContentSHA256 {
			t.Errorf("%s: %+v\nwant %s and x-amz-content-sha256 %q", v.Name, got, v.Authorization, v.XAmzContentSHA256)
		}
	}
}

func TestCanonicalURI(t *testing.T) {
	refused := []string{"a", "//", "/a//b", "/a/", "/.", "/a/./b", "/a/..", "/%2e", "/a/%2E%2e/b", "/a%zz", "/a%2", "/%"}
	for path, want := range map[string]string{
		"":                    "/",
		"/":                   "/",
		"/model/a%3A0/invoke": "/model/a%253A0/invoke",
		"/model/a:0/invoke":   "/model/a%3A0/invoke",
		"/a%2Fb":              "/a%252Fb",
		"/a%20b":              "/a%2520b",
		"/~a-b_c.d":           "/~a-b_c.d",
		"/a*b":                "/a%2Ab",
	} {
		if got, err := canonicalURI(path, false); err != nil || got != want {
			t.Errorf("canonicalURI(%q) = %q, %v; want %q", path, got, err, want)
		}
	}
	for _, path := range refused {
		if got, err := canonicalURI(path, false); err == nil {
			t.Errorf("canonicalURI(%q) = %q, want refused", path, got)
		}
	}
	// S3 signs the path as sent, which must be in UriEncode form already.
	for path, want := range map[string]string{
		"":                 "/",
		"/":                "/",
		"/b":               "/b",
		"/b/a/b%20c.txt":   "/b/a/b%20c.txt",
		"/b/a%3Ab":         "/b/a%3Ab",
		"/b/~a-b_c.d":      "/b/~a-b_c.d",
		"/b/%25":           "/b/%25",
		"/b/%E2%82%AC.txt": "/b/%E2%82%AC.txt",
	} {
		if got, err := canonicalURI(path, true); err != nil || got != want {
			t.Errorf("S3 canonicalURI(%q) = %q, %v; want %q", path, got, err, want)
		}
	}
	for _, path := range append(refused, "/b/a b", "/b/a:b", "/b/a%3ab", "/b/%7E", "/b/a%2Fb", "/b/a\\b", "/b/%5c", "/b/a*b", "/b/a+b", "/b/%41", "/b/\xe2\x82\xac") {
		if got, err := canonicalURI(path, true); err == nil {
			t.Errorf("S3 canonicalURI(%q) = %q, want refused", path, got)
		}
	}
}

// TestCanonicalQuery: each name and value UriEncoded, then sorted by name,
// then value, per AWS's "Create a signed AWS API request".
func TestCanonicalQuery(t *testing.T) {
	for raw, want := range map[string]string{
		"":                "",
		"b=2&a=1":         "a=1&b=2",
		"acl":             "acl=",
		"a=2&a=1":         "a=1&a=2",
		"a1=x&a=y":        "a=y&a1=x",
		"a-b=1&a=2":       "a=2&a-b=1",
		"a=%3a":           "a=%3A",
		"a=x*y":           "a=x%2Ay",
		"a=%7E":           "a=~",
		"a=b=c":           "a=b%3Dc",
		"a=%20":           "a=%20",
		"prefix=a%2Fb":    "prefix=a%2Fb",
		"prefix=a/b":      "prefix=a%2Fb",
		"max-keys=&list=": "list=&max-keys=",
	} {
		if got, err := canonicalQuery(raw); err != nil || got != want {
			t.Errorf("canonicalQuery(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"a=b+c", "+", "a=%zz", "a=%2", "a=1&&b=2", "a=1&", "&", "=x", "%zz=1"} {
		if got, err := canonicalQuery(raw); err == nil {
			t.Errorf("canonicalQuery(%q) = %q, want refused", raw, got)
		}
	}
}

func TestSignRefuses(t *testing.T) {
	key, err := ParseSecret([]byte("AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"))
	if err != nil {
		t.Fatal(err)
	}
	empty := hex.EncodeToString(func() []byte { s := sha256.Sum256(nil); return s[:] }())
	base := func(rawURL string) Request {
		u, err := url.Parse(rawURL)
		if err != nil {
			t.Fatal(err)
		}
		return Request{Method: "POST", URL: u, Header: map[string]string{"content-type": "application/json"}, BodySHA256: empty}
	}
	const converse = "https://bedrock-runtime.us-east-1.amazonaws.com/model/m/converse"
	now := time.Date(2026, 11, 1, 12, 34, 56, 0, time.UTC)
	if _, err := Sign(base(converse), key, now); err != nil {
		t.Fatalf("the base request: %v", err)
	}
	ua := base(converse)
	ua.Header["user-agent"] = "agent\té"
	if got, err := Sign(ua, key, now); err != nil || !strings.Contains(got.Authorization, "SignedHeaders=content-type;host;x-amz-date,") || got.ContentSHA256 != "" {
		t.Fatalf("a user agent, which no signature covers: %+v, %v", got, err)
	}
	gzipped := base("https://s3.us-east-1.amazonaws.com/my-bucket/k.gz")
	gzipped.Header["content-encoding"] = "gzip"
	if got, err := Sign(gzipped, key, now); err != nil || !strings.Contains(got.Authorization, "SignedHeaders=content-encoding;content-type;host;x-amz-content-sha256;x-amz-date,") || got.ContentSHA256 != empty {
		t.Fatalf("a gzip content-encoding on S3, which is object metadata there: %+v, %v", got, err)
	}
	for name, tc := range map[string]struct {
		req  func() Request
		key  KeyPair
		want string
	}{
		"http":                           {req: func() Request { return base("http://bedrock-runtime.us-east-1.amazonaws.com/model/m/converse") }, want: "https"},
		"user":                           {req: func() Request { return base("https://u@bedrock-runtime.us-east-1.amazonaws.com/model/m/converse") }, want: "https"},
		"port":                           {req: func() Request { return base("https://bedrock-runtime.us-east-1.amazonaws.com:443/model/m/converse") }, want: "no port"},
		"host outside the table":         {req: func() Request { return base("https://bedrock-runtime-fips.us-east-1.amazonaws.com/model/m/converse") }, want: "not in the sigv4 host table"},
		"S3 path not in UriEncode form":  {req: func() Request { return base("https://s3.us-east-1.amazonaws.com/my-bucket/a:b") }, want: "UriEncode form"},
		"S3 lowercase hex":               {req: func() Request { return base("https://my-bucket.s3.amazonaws.com/a%3ab") }, want: "UriEncode form"},
		"S3 encoded slash":               {req: func() Request { return base("https://s3.us-east-1.amazonaws.com/my-bucket/a%2Fb") }, want: "UriEncode form"},
		"S3 empty segment":               {req: func() Request { return base("https://s3.us-east-1.amazonaws.com/my-bucket//k") }, want: "empty or a dot segment"},
		"S3 key ending in /":             {req: func() Request { return base("https://s3.us-east-1.amazonaws.com/my-bucket/dir/") }, want: "empty or a dot segment"},
		"S3 encoded dot segment":         {req: func() Request { return base("https://my-bucket.s3.eu-west-1.amazonaws.com/%2E/k") }, want: "empty or a dot segment"},
		"S3 raw + in the query":          {req: func() Request { return base("https://s3.us-east-1.amazonaws.com/my-bucket?prefix=a+b") }, want: "raw '+'"},
		"S3 reserved bucket, path-style": {req: func() Request { return base("https://s3.us-east-1.amazonaws.com/my-ap-s3alias/k") }, want: "reserved"},
		"S3 reserved bucket host":        {req: func() Request { return base("https://my-ap--ol-s3.s3.amazonaws.com/k") }, want: "reserved"},
		"aws-chunked content-encoding":   {req: func() Request { r := base(converse); r.Header["content-encoding"] = "aws-chunked"; return r }, want: "aws-chunked"},
		"S3 aws-chunked content-encoding": {req: func() Request {
			r := base("https://s3.us-east-1.amazonaws.com/my-bucket/k")
			r.Header["content-encoding"] = "gzip, AWS-Chunked"
			return r
		}, want: "aws-chunked"},
		"S3 x-amz-trailer": {req: func() Request {
			r := base("https://s3.us-east-1.amazonaws.com/my-bucket/k")
			r.Header["x-amz-trailer"] = "x-amz-checksum-crc32"
			return r
		}, want: "aws-chunked"},
		"S3 x-amz-decoded-content-length": {req: func() Request {
			r := base("https://s3.us-east-1.amazonaws.com/my-bucket/k")
			r.Header["x-amz-decoded-content-length"] = "5"
			return r
		}, want: "aws-chunked"},
		"empty segment":       {req: func() Request { return base("https://bedrock-runtime.us-east-1.amazonaws.com/model//converse") }, want: "empty or a dot segment"},
		"trailing slash":      {req: func() Request { return base(converse + "/") }, want: "empty or a dot segment"},
		"dot segment":         {req: func() Request { return base("https://bedrock-runtime.us-east-1.amazonaws.com/model/../converse") }, want: "empty or a dot segment"},
		"encoded dot segment": {req: func() Request { return base("https://bedrock-runtime.us-east-1.amazonaws.com/model/%2E/converse") }, want: "empty or a dot segment"},
		"raw + in the query":  {req: func() Request { return base("https://bedrock-runtime.us-east-1.amazonaws.com/async-invoke?a=b+c") }, want: "raw '+'"},
		"bad % in the query":  {req: func() Request { return base("https://bedrock-runtime.us-east-1.amazonaws.com/async-invoke?a=%zz") }, want: "two hex digits"},
		"empty query pair":    {req: func() Request { return base("https://bedrock-runtime.us-east-1.amazonaws.com/async-invoke?a=1&&b=2") }, want: "no name"},
		"query on IAM":        {req: func() Request { return base("https://iam.amazonaws.com/?Action=GetRole") }, want: "query protocol host takes no query string"},
		"bare ? on STS":       {req: func() Request { return base("https://sts.amazonaws.com/?") }, want: "query protocol host takes no query string"},
		"query on SSM":        {req: func() Request { return base("https://ssm.us-east-1.amazonaws.com/?a=b") }, want: "json protocol host takes no query string"},
		"bare ? on Secrets Manager": {req: func() Request {
			return base("https://secretsmanager.us-east-1.amazonaws.com/?")
		}, want: "json protocol host takes no query string"},
		"lowercase method":   {req: func() Request { r := base(converse); r.Method = "post"; return r }, want: "method"},
		"short body hash":    {req: func() Request { r := base(converse); r.BodySHA256 = "abc"; return r }, want: "body hash"},
		"upper body hash":    {req: func() Request { r := base(converse); r.BodySHA256 = strings.ToUpper(empty); return r }, want: "body hash"},
		"header name case":   {req: func() Request { r := base(converse); r.Header = map[string]string{"Content-Type": "x"}; return r }, want: "lowercase HTTP token"},
		"header with tab":    {req: func() Request { r := base(converse); r.Header["accept"] = "a\tb"; return r }, want: "printable ASCII"},
		"header with NUL":    {req: func() Request { r := base(converse); r.Header["accept"] = "a\x00b"; return r }, want: "printable ASCII"},
		"header non-ASCII":   {req: func() Request { r := base(converse); r.Header["x-amzn-bedrock-trace"] = "é"; return r }, want: "printable ASCII"},
		"no key pair":        {req: func() Request { return base(converse) }, key: KeyPair{}, want: "no key pair"},
		"nil URL":            {req: func() Request { r := base(converse); r.URL = nil; return r }, want: "https"},
		"own: authorization": {req: own(base(converse), "authorization"), want: "authorization"},
		"own: host":          {req: own(base(converse), "host"), want: "host"},
		"own: x-amz-date":    {req: own(base(converse), "x-amz-date"), want: "x-amz-date"},
		"own: token":         {req: own(base(converse), "x-amz-security-token"), want: "x-amz-security-token"},
		"own: content hash":  {req: own(base(converse), "x-amz-content-sha256"), want: "x-amz-content-sha256"},
		"own: length":        {req: own(base(converse), "content-length"), want: "content-length"},
	} {
		k := key
		if name == "no key pair" {
			k = tc.key
		}
		if got, err := Sign(tc.req(), k, now); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %+v, %v; want an error with %q", name, got, err, tc.want)
		}
	}
}

// TestCheckTarget: a URL Sign gives one canonical form passes, and one it
// refuses is refused.
func TestCheckTarget(t *testing.T) {
	for raw, want := range map[string]string{
		"https://s3.eu-west-1.amazonaws.com/my-bucket/a/b%20c.txt":             "",
		"https://my-bucket.s3.amazonaws.com/?list-type=2&prefix=logs%2F":       "",
		"https://bedrock-runtime.us-east-1.amazonaws.com/model/a%3A0/converse": "",
		"https://s3.eu-west-1.amazonaws.com/my-bucket/a%3ab":                   "UriEncode form",
		"https://s3.eu-west-1.amazonaws.com/my-bucket/a%2Fb":                   "UriEncode form",
		"https://s3.eu-west-1.amazonaws.com/my-bucket//k":                      "empty or a dot segment",
		"https://my-bucket.s3.amazonaws.com/?prefix=a+b":                       "raw '+'",
		"https://iam.amazonaws.com/?Action=GetRole":                            "takes no query string",
		"https://my-bucket.s3-accelerate.amazonaws.com/k":                      "not in the sigv4 host table",
		"https://bedrock-runtime.us-east-1.amazonaws.com/model//converse":      "empty or a dot segment",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		err = CheckTarget(u)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("CheckTarget(%s) = %v; want %q", raw, err, want)
		}
	}
	if err := CheckTarget(nil); err == nil {
		t.Error("CheckTarget(nil) passed")
	}
}

func own(r Request, name string) func() Request {
	return func() Request {
		r.Header = map[string]string{name: "x"}
		return r
	}
}
