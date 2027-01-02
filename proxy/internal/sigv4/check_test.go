package sigv4

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
)

const (
	iamHost     = "iam.amazonaws.com"
	runtimeHost = "bedrock-runtime.us-east-1.amazonaws.com"
	secretsHost = "secretsmanager.us-east-1.amazonaws.com"
	s3Host      = "s3.us-east-1.amazonaws.com"
	bucketHost  = "my-bucket.s3.eu-west-1.amazonaws.com"
)

// TestCheck runs each refusal before the gate (docs/design/aws-proxy.md §4,
// §13 "Tables") against the URL the proxy process would send.
func TestCheck(t *testing.T) {
	h := func(kv ...string) http.Header {
		out := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			out.Add(kv[i], kv[i+1])
		}
		return out
	}
	for _, c := range []struct {
		name, host, target string
		header             http.Header
		want               Refusal
	}{
		{"IAM form", iamHost, "/", h("Content-Type", "application/x-www-form-urlencoded; charset=utf-8"), 0},
		{"Converse by ARN", runtimeHost, "/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Aapplication-inference-profile%2Fabc123/converse", h("X-Amzn-Bedrock-Guardrailidentifier", "g"), 0},
		{"S3 put with metadata, checksum and gzip", s3Host, "/b/a/b%20c.txt", h("X-Amz-Meta-A", "1", "Content-Encoding", "gzip", "X-Amz-Checksum-Crc32", "AAAAAA=="), 0},
		{"S3 subresource", bucketHost, "/?policy", nil, 0},
		{"replaced and dropped headers", runtimeHost, "/model/m/converse", h("X-Amz-Date", "x", "X-Amz-Security-Token", "x", "X-Amz-Content-Sha256", "abc", "X-Amz-User-Agent", "x"), 0},
		{"other headers dropped, not refused", runtimeHost, "/model/m/converse", h("X-Amzn-Trace-Id", "x", "Amz-Sdk-Invocation-Id", "x", "Amz-Sdk-Request", "attempt=1"), 0},

		{"X-Amz-Signature", s3Host, "/b/k?X-Amz-Signature=abc", nil, RefuseQueryAuth},
		{"x-amz-credential lowercase", bucketHost, "/k?x-amz-credential=a%2Fb", nil, RefuseQueryAuth},
		{"X-AMZ-ALGORITHM uppercase", runtimeHost, "/model/m/converse?X-AMZ-ALGORITHM=AWS4-HMAC-SHA256", nil, RefuseQueryAuth},
		{"percent-encoded name", s3Host, "/b/k?X-Amz-%53ignature=abc", nil, RefuseQueryAuth},
		{"X-Amz-Date", s3Host, "/b/k?a=1&X-Amz-Date=20260101T000000Z", nil, RefuseQueryAuth},
		{"X-Amz-SignedHeaders", s3Host, "/b/k?X-Amz-SignedHeaders=host", nil, RefuseQueryAuth},
		{"X-Amz-Expires", s3Host, "/b/k?X-Amz-Expires=60", nil, RefuseQueryAuth},
		{"X-Amz-Security-Token", s3Host, "/b/k?X-Amz-Security-Token", nil, RefuseQueryAuth},
		{"query auth on IAM", iamHost, "/?X-Amz-Credential=x", nil, RefuseQueryAuth},
		{"S3 SigV2 presigned URL", s3Host, "/b/k?AWSAccessKeyId=AKIAEXAMPLE&Signature=abc&Expires=1", nil, RefuseQueryAuth},
		{"signature lowercase", bucketHost, "/k?signature=abc", nil, RefuseQueryAuth},
		{"SigV2 query on IAM", iamHost, "/?SignatureVersion=2&SignatureMethod=HmacSHA256", nil, RefuseQueryAuth},
		{"SecurityToken", s3Host, "/b/k?SecurityToken=t", nil, RefuseQueryAuth},
		{"Expires", s3Host, "/b/k?Expires=1", nil, RefuseQueryAuth},
		{"timestamp is not query auth", s3Host, "/b/k?timestamp=1", nil, 0},

		{"content-encoding aws-chunked", s3Host, "/b/k", h("Content-Encoding", "aws-chunked"), RefuseAWSChunked},
		{"aws-chunked in a list", s3Host, "/b/k", h("Content-Encoding", "gzip, AWS-Chunked"), RefuseAWSChunked},
		{"x-amz-trailer", s3Host, "/b/k", h("X-Amz-Trailer", "x-amz-checksum-crc32"), RefuseAWSChunked},
		{"x-amz-decoded-content-length", bucketHost, "/k", h("X-Amz-Decoded-Content-Length", "5"), RefuseAWSChunked},
		{"STREAMING- payload", s3Host, "/b/k", h("X-Amz-Content-Sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"), RefuseAWSChunked},
		{"aws-chunked on Bedrock", runtimeHost, "/model/m/invoke", h("Content-Encoding", "aws-chunked"), RefuseAWSChunked},

		{"gzip on IAM", iamHost, "/", h("Content-Encoding", "gzip"), RefuseContentEncoding},
		{"gzip on Bedrock", runtimeHost, "/model/m/invoke", h("Content-Encoding", "gzip"), RefuseContentEncoding},
		{"empty content-encoding on Secrets Manager", secretsHost, "/", h("Content-Encoding", ""), RefuseContentEncoding},

		{"x-amz-foo", s3Host, "/b/k", h("X-Amz-Foo", "1"), RefuseUndeclaredHeader},
		{"x-amzn-bedrock-foo", runtimeHost, "/model/m/invoke", h("X-Amzn-Bedrock-Foo", "1"), RefuseUndeclaredHeader},
		{"SSE-C key", s3Host, "/b/k", h("X-Amz-Server-Side-Encryption-Customer-Key", "k"), RefuseUndeclaredHeader},
		{"SSE-C algorithm", s3Host, "/b/k", h("X-Amz-Server-Side-Encryption-Customer-Algorithm", "AES256"), RefuseUndeclaredHeader},
		{"copy source SSE-C key MD5", s3Host, "/b/k", h("X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key-Md5", "m"), RefuseUndeclaredHeader},
		{"x-amz-mfa", s3Host, "/b/k", h("X-Amz-Mfa", "serial 123456"), RefuseUndeclaredHeader},
		{"x-amz-bucket-object-lock-token", s3Host, "/b?object-lock", h("X-Amz-Bucket-Object-Lock-Token", "t"), RefuseUndeclaredHeader},
		{"the bare meta prefix", s3Host, "/b/k", h("X-Amz-Meta-", "1"), RefuseUndeclaredHeader},
		{"Object Lambda header", s3Host, "/b/k", h("X-Amz-Request-Route", "r"), RefuseUndeclaredHeader},

		{"a space before the colon of a meta header", s3Host, "/b/k", h("X-Amz-Meta-A ", "v"), RefuseHeaderName},
		{"a space inside a meta header name", bucketHost, "/k", h("X-Amz-Meta-A b", "v"), RefuseHeaderName},
		{"a space after an undeclared x-amz name", runtimeHost, "/model/m/converse", h("X-Amz-Foo ", "v"), RefuseHeaderName},
		{"a space after a Bedrock header name", runtimeHost, "/model/m/converse", h("X-Amzn-Bedrock-Trace ", "ENABLED"), RefuseHeaderName},
		{"a non-token name outside x-amz-* is dropped, not refused", runtimeHost, "/model/m/converse", h("Content-Type ", "x"), 0},

		{"access point alias, path-style", s3Host, "/ap-abc123-s3alias/k", nil, RefuseReservedBucket},
		{"Object Lambda alias, path-style", s3Host, "/x--ol-s3/k", nil, RefuseReservedBucket},
		{"directory bucket, path-style", s3Host, "/b--usw2-az1--x-s3/k", nil, RefuseReservedBucket},
		{"table bucket, path-style", "s3.amazonaws.com", "/t--table-s3", nil, RefuseReservedBucket},
		{"access point alias label", "ap-abc123-s3alias.s3.eu-west-1.amazonaws.com", "/k", nil, RefuseReservedBucket},
		{"multi-region access point, encoded", s3Host, "/mrap%2Emrap/k", nil, RefuseReservedBucket},

		{"query on IAM", iamHost, "/?Action=GetRole", nil, RefuseQueryString},
		{"bare ? on STS", "sts.amazonaws.com", "/?", nil, RefuseQueryString},
		{"query on Secrets Manager", secretsHost, "/?a+b", nil, RefuseQueryString},

		{"raw + in a query", runtimeHost, "/async-invoke?a=b+c", nil, RefuseNoCanonicalForm},
		{"stray %", s3Host, "/b?list-type=2&prefix=%zz", nil, RefuseNoCanonicalForm},
		{"empty query pair", s3Host, "/b?a=1&&b=2", nil, RefuseNoCanonicalForm},
		{"// on Bedrock", runtimeHost, "/model//converse", nil, RefuseNoCanonicalForm},
		{"%2E on Bedrock", runtimeHost, "/model/%2E/converse", nil, RefuseNoCanonicalForm},
		{"trailing / on Bedrock", runtimeHost, "/model/m/converse/", nil, RefuseNoCanonicalForm},
		{"// in an S3 key", s3Host, "/b/a//c", nil, RefuseNoCanonicalForm},
		{"trailing / in an S3 key", s3Host, "/b/dir/", nil, RefuseNoCanonicalForm},
		{"S3 path not in UriEncode form", s3Host, "/b/a:b", nil, RefuseNoCanonicalForm},
		{"S3 path with lowercase hex", s3Host, "/b/a%2fb", nil, RefuseNoCanonicalForm},
		{"S3 path with an encoded unreserved byte", s3Host, "/b/%41", nil, RefuseNoCanonicalForm},

		// Cross-protocol smuggling guards.
		{"smithy-protocol on IAM", iamHost, "/", h("Smithy-Protocol", "rpc-v2-cbor"), RefuseUnsupportedProtocol},
		{"smithy-protocol on EC2", "ec2.us-east-1.amazonaws.com", "/", h("Smithy-Protocol", "rpc-v2-cbor"), RefuseUnsupportedProtocol},
		{"smithy-protocol on Secrets Manager", secretsHost, "/", h("Smithy-Protocol", "rpc-v2-cbor"), RefuseUnsupportedProtocol},
		{"smithy-protocol on Bedrock", runtimeHost, "/model/m/converse", h("Smithy-Protocol", "rpc-v2-cbor"), RefuseUnsupportedProtocol},
		{"smithy-protocol on S3", s3Host, "/b/k", h("Smithy-Protocol", "rpc-v2-cbor"), RefuseUnsupportedProtocol},
		{"smithy-protocol duplicate", iamHost, "/", h("Smithy-Protocol", "rpc-v2-cbor", "smithy-protocol", "other"), RefuseUnsupportedProtocol},
		{"smithy-protocol mixed case", secretsHost, "/", h("sMiThY-pRoToCoL", "rpc-v2-cbor"), RefuseUnsupportedProtocol},
		{"smithy-protocol space before colon", iamHost, "/", h("Smithy-Protocol ", "rpc-v2-cbor"), RefuseHeaderName},
		{"smithy-protocol-extra undeclared", iamHost, "/", h("Smithy-Protocol-Extra", "1"), RefuseUndeclaredHeader},
		{"x-amzn-target on IAM", iamHost, "/", h("X-Amzn-Target", "IAM.ListUsers"), RefuseUndeclaredHeader},
		{"x-amzn-target on Secrets Manager", secretsHost, "/", h("X-Amzn-Target", "secretsmanager.GetSecretValue"), RefuseUndeclaredHeader},
		{"x-amzn-query-mode on IAM", iamHost, "/", h("X-Amzn-Query-Mode", "true"), RefuseUndeclaredHeader},
		{"unknown x-amzn-* header", runtimeHost, "/model/m/converse", h("X-Amzn-Custom-Mode", "1"), RefuseUndeclaredHeader},
		{"x-amzn-* space before colon", iamHost, "/", h("X-Amzn-Target ", "x"), RefuseHeaderName},
		{"x-amz-target on IAM", iamHost, "/", h("X-Amz-Target", "secretsmanager.GetSecretValue"), RefuseUnsupportedProtocol},
		{"x-amz-target on EC2", "ec2.us-east-1.amazonaws.com", "/", h("X-Amz-Target", "secretsmanager.GetSecretValue"), RefuseUnsupportedProtocol},
		{"x-amz-target on Bedrock", runtimeHost, "/model/m/converse", h("X-Amz-Target", "secretsmanager.GetSecretValue"), RefuseUnsupportedProtocol},
		{"x-amz-target on S3", s3Host, "/b/k", h("X-Amz-Target", "secretsmanager.GetSecretValue"), RefuseUnsupportedProtocol},
		{"x-amz-target on Secrets Manager", secretsHost, "/", h("X-Amz-Target", "secretsmanager.GetSecretValue"), 0},
		{"Accept application/cbor on IAM", iamHost, "/", h("Accept", "application/cbor"), RefuseUnsupportedProtocol},
		{"Accept application/cbor on Secrets Manager", secretsHost, "/", h("Accept", "application/cbor; q=0.9"), RefuseUnsupportedProtocol},
		{"Accept +cbor on Bedrock", runtimeHost, "/model/m/converse", h("Accept", "application/json, application/vnd.amazon.eventstream+cbor"), RefuseUnsupportedProtocol},
		{"Accept application/cbor second value", s3Host, "/b/k", h("Accept", "application/xml", "Accept", "APPLICATION/CBOR"), RefuseUnsupportedProtocol},
		{"Accept application/cbor on S3", s3Host, "/b/k", h("Accept", "application/cbor"), RefuseUnsupportedProtocol},
		{"Accept parameter mentioning cbor allowed", s3Host, "/b/k", h("Accept", "application/xml; profile=\"application/cbor\""), 0},
		{"Accept quoted comma with cbor allowed on S3", s3Host, "/b/k", h("Accept", `application/json; profile="a,application/cbor"`), 0},
		{"Accept quoted comma with cbor allowed on Bedrock", runtimeHost, "/model/m/converse", h("Accept", `application/json; profile="a,application/cbor"`), 0},
		{"Accept escaped quote and comma with cbor allowed", s3Host, "/b/k", h("Accept", `application/json; profile="a\"b,application/cbor"`), 0},
		{"Accept escaped backslash and quote with cbor allowed", s3Host, "/b/k", h("Accept", `application/json; profile="a\\\",application/cbor"`), 0},
		{"Accept escaped backslash then cbor media range refused", s3Host, "/b/k", h("Accept", `application/json; profile="a\\", application/cbor`), RefuseUnsupportedProtocol},
		{"Accept quoted comma then +cbor media range refused", s3Host, "/b/k", h("Accept", `application/json; profile="a,b", application/vnd.amazon+cbor`), RefuseUnsupportedProtocol},
		{"Accept unclosed quote fails closed", s3Host, "/b/k", h("Accept", `application/json; profile="unclosed`), RefuseUnsupportedProtocol},
		{"Accept trailing backslash in quote fails closed", s3Host, "/b/k", h("Accept", `application/json; profile="trailing\`), RefuseUnsupportedProtocol},
		{"Accept quoted media type fails closed", s3Host, "/b/k", h("Accept", `"application/cbor"`), RefuseUnsupportedProtocol},
		{"Accept malformed unquoted quote smuggling refused", s3Host, "/b/k", h("Accept", `application/json; p=x", application/cbor, text/plain; p=y"`), RefuseUnsupportedProtocol},
		{"Accept malformed bare quote param smuggling refused", s3Host, "/b/k", h("Accept", `application/json; ", application/cbor, "`), RefuseUnsupportedProtocol},
		{"Accept malformed adjacent quotes smuggling refused", s3Host, "/b/k", h("Accept", `application/json; p="a""b, application/cbor, q="y`), RefuseUnsupportedProtocol},
		{"Accept malformed escaped quote outside quotes smuggling refused", s3Host, "/b/k", h("Accept", `application/json; p=\"a, application/cbor, q="`), RefuseUnsupportedProtocol},
		{"Content-Type malformed unquoted quote smuggling on Bedrock refused", runtimeHost, "/model/m/invoke", h("Content-Type", `application/json; p=x", application/cbor, text/plain; p=y"`), RefuseUnsupportedProtocol},
		{"Content-Type malformed bare quote param smuggling on Bedrock refused", runtimeHost, "/model/m/invoke", h("Content-Type", `application/json; ", application/cbor, "`), RefuseUnsupportedProtocol},
		{"Content-Type malformed adjacent quotes smuggling on Bedrock refused", runtimeHost, "/model/m/invoke", h("Content-Type", `application/json; p="a""b, application/cbor, q="y`), RefuseUnsupportedProtocol},
		{"Content-Type malformed escaped quote outside quotes smuggling on Bedrock refused", runtimeHost, "/model/m/invoke", h("Content-Type", `application/json; p=\"a, application/cbor, q="`), RefuseUnsupportedProtocol},
		{"Accept empty leading list element allowed", s3Host, "/b/k", h("Accept", `, application/json`), 0},
		{"Accept empty trailing list element allowed", s3Host, "/b/k", h("Accept", `application/json, `), 0},
		{"Accept empty parameter allowed", s3Host, "/b/k", h("Accept", `application/json; ; q=0.8`), 0},
		{"Accept empty media type before semicolon fails closed", s3Host, "/b/k", h("Accept", `; q=0.8`), RefuseUnsupportedProtocol},
		{"Accept semicolon inside quoted param then cbor refused", s3Host, "/b/k", h("Accept", `application/json; profile="a;b", application/cbor`), RefuseUnsupportedProtocol},
		{"Accept semicolon inside quoted param without cbor allowed", s3Host, "/b/k", h("Accept", `application/json; profile="a;b"`), 0},
		{"Content-Type unclosed quote off S3 fails closed", runtimeHost, "/model/m/converse", h("Content-Type", `application/json; profile="unclosed`), RefuseUnsupportedProtocol},
		{"Content-Type quoted comma with cbor passes on Bedrock", runtimeHost, "/model/m/converse", h("Content-Type", `application/json; profile="a,application/cbor"`), 0},
		{"Content-Type quoted comma with cbor passes on IAM", iamHost, "/", h("Content-Type", `application/json; profile="a,application/cbor"`), 0},
		{"Accept space before slash refused", iamHost, "/", h("Accept", "application /cbor"), RefuseUnsupportedProtocol},
		{"Accept space after slash refused", iamHost, "/", h("Accept", "application/ cbor"), RefuseUnsupportedProtocol},
		{"Accept spaces around slash refused", iamHost, "/", h("Accept", "application / cbor"), RefuseUnsupportedProtocol},
		{"Accept trailing comment refused", iamHost, "/", h("Accept", "application/cbor (x)"), RefuseUnsupportedProtocol},
		{"Accept leading comment refused", iamHost, "/", h("Accept", "(x) application/cbor"), RefuseUnsupportedProtocol},
		{"Accept +cbor with trailing comment refused", runtimeHost, "/model/m/converse", h("Accept", "application/vnd.amazon+cbor (x)"), RefuseUnsupportedProtocol},
		{"Accept wildcard media ranges allowed", s3Host, "/b/k", h("Accept", "*/*, application/*, application/json, application/x-amz-json-1.1, application/vnd.amazon.eventstream, text/xml"), 0},
		{"Accept non-CBOR comma list allowed", iamHost, "/", h("Accept", "application/json, text/plain"), 0},
		{"Content-Type non-CBOR comma list off S3 refused", runtimeHost, "/model/m/invoke", h("Content-Type", "application/json, text/plain"), RefuseUnsupportedProtocol},
		{"Content-Type multiple valid lines off S3 refused", runtimeHost, "/model/m/invoke", h("Content-Type", "application/json", "Content-Type", "text/plain"), RefuseUnsupportedProtocol},
		{"Content-Type CBOR first comma list off S3 invalid", runtimeHost, "/model/m/invoke", h("Content-Type", "application/cbor, application/json"), RefuseUnsupportedProtocol},
		{"Content-Type CBOR second comma list off S3 invalid", runtimeHost, "/model/m/invoke", h("Content-Type", "application/json, application/cbor"), RefuseUnsupportedProtocol},
		{"Content-Type spaces around slash on Bedrock refused", runtimeHost, "/model/m/invoke", h("Content-Type", "application / cbor"), RefuseUnsupportedProtocol},
		{"Content-Type trailing comment on Bedrock refused", runtimeHost, "/model/m/invoke", h("Content-Type", "application/cbor (x)"), RefuseUnsupportedProtocol},
		{"Content-Type comma list off S3 refused", runtimeHost, "/model/m/invoke", h("Content-Type", "application/json, application/cbor"), RefuseUnsupportedProtocol},
		{"Content-Type empty off S3 refused", runtimeHost, "/model/m/invoke", h("Content-Type", ""), RefuseUnsupportedProtocol},
		{"Content-Type application/x-amz-json-1.1 allowed", secretsHost, "/", h("Content-Type", "application/x-amz-json-1.1"), 0},
		{"Content-Type application/vnd.amazon.eventstream allowed", runtimeHost, "/model/m/converse", h("Content-Type", "application/vnd.amazon.eventstream"), 0},
		{"Content-Type application/cbor on IAM", iamHost, "/", h("Content-Type", "application/cbor"), RefuseUnsupportedProtocol},
		{"Content-Type +cbor on Secrets Manager", secretsHost, "/", h("Content-Type", "application/vnd.aws+cbor; charset=utf-8"), RefuseUnsupportedProtocol},
		{"Content-Type application/cbor on Bedrock", runtimeHost, "/model/m/converse", h("Content-Type", "application/cbor"), RefuseUnsupportedProtocol},
		{"Content-Type application/cbor on S3 allowed", s3Host, "/my-bucket/service/foo/operation/bar", h("Content-Type", "application/cbor"), 0},
		{"RPC v2 path on IAM", iamHost, "/service/IAM/operation/ListUsers", nil, RefuseUnsupportedProtocol},
		{"RPC v2 path on EC2", "ec2.us-east-1.amazonaws.com", "/service/EC2/operation/DescribeInstances", nil, RefuseUnsupportedProtocol},
		{"RPC v2 path on Secrets Manager", secretsHost, "/service/SecretsManager/operation/GetSecretValue", nil, RefuseUnsupportedProtocol},
		{"RPC v2 path on SSM", "ssm.us-east-1.amazonaws.com", "/service/AmazonSSM/operation/GetParameter", nil, RefuseUnsupportedProtocol},
		{"non-root path with query on IAM still RefuseQueryString", iamHost, "/service/IAM/operation/ListUsers?a=1", nil, RefuseQueryString},
		{"S3 object key matching RPC v2 path allowed", s3Host, "/my-bucket/service/foo/operation/bar", nil, 0},
		{"uncanonicalized accept header map", iamHost, "/", http.Header{"accept": {"application/cbor"}}, RefuseUnsupportedProtocol},
		{"uncanonicalized content-type header map", secretsHost, "/", http.Header{"content-type": {"application/cbor"}}, RefuseUnsupportedProtocol},
		{"uncanonicalized content-encoding header map", iamHost, "/", http.Header{"content-encoding": {"gzip"}}, RefuseContentEncoding},
	} {
		t.Run(c.name, func(t *testing.T) {
			row, ok := Lookup(c.host)
			if !ok {
				t.Fatalf("%s is not in the table", c.host)
			}
			u, err := url.Parse("https://" + c.host + c.target)
			if err != nil || u.RequestURI() != c.target {
				t.Fatalf("target %q does not round-trip: %v", c.target, err)
			}
			if c.header == nil {
				c.header = http.Header{}
			}
			if got, _ := Check(row, u, c.header); got != c.want {
				t.Fatalf("Check = %d, want %d", got, c.want)
			}
		})
	}
}

// On the IAM, STS and SSM rows, range and each conditional request header is
// refused, since the mint guard reads only whole answers; on the other rows
// they pass.
func TestCheckRangeOrConditional(t *testing.T) {
	names := []string{"Range", "If-Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since"}
	for host, want := range map[string]Refusal{
		iamHost: RefuseRangeOrConditional, "sts.amazonaws.com": RefuseRangeOrConditional, "sts.eu-west-1.amazonaws.com": RefuseRangeOrConditional,
		"ssm.us-east-1.amazonaws.com": RefuseRangeOrConditional, s3Host: 0, runtimeHost: 0, secretsHost: 0,
	} {
		row, _ := Lookup(host)
		u, _ := url.Parse("https://" + host + "/")
		for _, name := range names {
			if r, n := Check(row, u, http.Header{name: {"bytes=0-9"}}); r != want || r != 0 && n != strings.ToLower(name) {
				t.Errorf("%s %s: Check = %d %q, want %d", host, name, r, n, want)
			}
		}
	}
}

// Check names the header it refused, never a value.
func TestCheckNamesTheHeader(t *testing.T) {
	row, _ := Lookup(s3Host)
	u, _ := url.Parse("https://" + s3Host + "/b/k")
	r, name := Check(row, u, http.Header{"X-Amz-Mfa": {"serial 123456"}})
	if r != RefuseUndeclaredHeader || name != "x-amz-mfa" {
		t.Fatalf("Check = %d %q", r, name)
	}
}

func TestClassifyMediaTypesRepeatedLines(t *testing.T) {
	for _, tc := range []struct {
		name      string
		values    []string
		allowList bool
		want      MediaTypeKind
	}{
		{"no line", nil, false, MediaTypeOK},
		{"one line", []string{"application/json"}, false, MediaTypeOK},
		{"one CBOR line", []string{"application/cbor"}, false, MediaTypeCBOR},
		{"two different lines", []string{"application/json", "text/plain"}, false, MediaTypeInvalid},
		{"two equal lines", []string{"application/json", "application/json"}, false, MediaTypeInvalid},
		{"CBOR after JSON", []string{"application/json", "application/cbor"}, false, MediaTypeInvalid},
		{"Accept may repeat", []string{"application/json", "text/plain"}, true, MediaTypeOK},
		{"Accept with CBOR", []string{"application/json", "application/cbor"}, true, MediaTypeCBOR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyMediaTypes(tc.values, tc.allowList); got != tc.want {
				t.Fatalf("classifyMediaTypes(%q, %t) = %d, want %d", tc.values, tc.allowList, got, tc.want)
			}
		})
	}
}

func TestCheckHeaderValues(t *testing.T) {
	if !CheckHeaderValues(map[string]string{"x-amz-target": "AmazonSSM.GetParameter", "user-agent": "agent\tü"}) {
		t.Fatal("refused a printable value, or the user-agent Sign leaves unsigned")
	}
	for _, v := range []string{"a\tb", "ü", "a\x7f"} {
		if CheckHeaderValues(map[string]string{"x-amz-meta-a": v}) {
			t.Errorf("%q accepted", v)
		}
	}
}

// TestDeclaredHeadersFile pins the declared headers to
// docs/testdata/aws_headers.json, which the gate's model script writes at its
// botocore pin: any difference fails.
func TestDeclaredHeadersFile(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/aws_headers.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Botocore string   `json:"botocore"`
		Names    []string `json:"names"`
		Prefixes []string `json:"prefixes"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if file.Botocore != "1.45.8" || !slices.Equal(DeclaredNames, file.Names) || !slices.Equal(DeclaredPrefixes, file.Prefixes) {
		t.Fatalf("aws_headers.json at botocore %s names %d headers and prefixes %q; DeclaredNames %d, DeclaredPrefixes %q",
			file.Botocore, len(file.Names), file.Prefixes, len(DeclaredNames), DeclaredPrefixes)
	}
}

// Declared takes the declared names and a longer name under the prefix, and
// none of the forwarded, replaced, framing or secret headers.
func TestDeclared(t *testing.T) {
	for _, n := range []string{"accept", "content-type", "content-encoding", "user-agent", "range", "content-length", "authorization",
		"x-amz-date", "x-amz-content-sha256", "x-amz-security-token", "x-amz-user-agent", "x-amz-trailer", "x-amz-decoded-content-length",
		"x-amz-server-side-encryption-customer-key", "x-amz-mfa", "x-amz-bucket-object-lock-token", "x-amz-fwd-status", "x-amz-meta-"} {
		if Declared(n) {
			t.Errorf("%s is declared", n)
		}
	}
	for _, n := range []string{"x-amz-target", "x-amz-meta-a", "x-amzn-bedrock-trace", "x-amz-copy-source"} {
		if !Declared(n) {
			t.Errorf("%s is not declared", n)
		}
	}
}
