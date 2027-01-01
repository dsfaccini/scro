package sigv4

// The AWS gate's declared headers at botocore 1.44.15, the gate's pin
// (docs/seam.md §1): x-amz-target, then every input member of the service
// models whose location is header or headers, less the forwarded headers,
// content-length, the S3 Object Lambda headers and the header members on the
// gate's reviewed list of secret members (the SSE-C key headers, x-amz-mfa,
// x-amz-bucket-object-lock-token). The gate's model script writes them to
// docs/testdata/aws_headers.json, and TestDeclaredHeadersFile pins these
// lists to that file.
var (
	// DeclaredNames are the declared header names, lowercase and sorted.
	DeclaredNames = []string{
		"cache-control",
		"content-disposition",
		"content-language",
		"content-md5",
		"expires",
		"if-unmodified-since",
		"x-amz-acl",
		"x-amz-bucket-namespace",
		"x-amz-bucket-object-lock-enabled",
		"x-amz-bypass-governance-retention",
		"x-amz-checksum-algorithm",
		"x-amz-checksum-crc32",
		"x-amz-checksum-crc32c",
		"x-amz-checksum-crc64nvme",
		"x-amz-checksum-md5",
		"x-amz-checksum-mode",
		"x-amz-checksum-sha1",
		"x-amz-checksum-sha256",
		"x-amz-checksum-sha512",
		"x-amz-checksum-type",
		"x-amz-checksum-xxhash128",
		"x-amz-checksum-xxhash3",
		"x-amz-checksum-xxhash64",
		"x-amz-client-token",
		"x-amz-confirm-remove-self-bucket-access",
		"x-amz-copy-source",
		"x-amz-copy-source-if-match",
		"x-amz-copy-source-if-modified-since",
		"x-amz-copy-source-if-none-match",
		"x-amz-copy-source-if-unmodified-since",
		"x-amz-copy-source-range",
		"x-amz-create-session-mode",
		"x-amz-expected-bucket-owner",
		"x-amz-grant-full-control",
		"x-amz-grant-read",
		"x-amz-grant-read-acp",
		"x-amz-grant-write",
		"x-amz-grant-write-acp",
		"x-amz-if-match-initiated-time",
		"x-amz-if-match-last-modified-time",
		"x-amz-if-match-size",
		"x-amz-max-parts",
		"x-amz-metadata-directive",
		"x-amz-mp-object-size",
		"x-amz-object-annotation-directive",
		"x-amz-object-attributes",
		"x-amz-object-if-match",
		"x-amz-object-lock-event-hold",
		"x-amz-object-lock-event-hold-duration-days",
		"x-amz-object-lock-event-hold-duration-years",
		"x-amz-object-lock-legal-hold",
		"x-amz-object-lock-mode",
		"x-amz-object-lock-retain-until-date",
		"x-amz-object-ownership",
		"x-amz-optional-object-attributes",
		"x-amz-part-number-marker",
		"x-amz-rename-source",
		"x-amz-rename-source-if-match",
		"x-amz-rename-source-if-modified-since",
		"x-amz-rename-source-if-none-match",
		"x-amz-rename-source-if-unmodified-since",
		"x-amz-request-payer",
		"x-amz-sdk-checksum-algorithm",
		"x-amz-server-side-encryption",
		"x-amz-server-side-encryption-aws-kms-key-id",
		"x-amz-server-side-encryption-bucket-key-enabled",
		"x-amz-server-side-encryption-context",
		"x-amz-skip-destination-validation",
		"x-amz-source-expected-bucket-owner",
		"x-amz-storage-class",
		"x-amz-tagging",
		"x-amz-tagging-directive",
		"x-amz-target",
		"x-amz-transition-default-minimum-object-size",
		"x-amz-website-redirect-location",
		"x-amz-write-offset-bytes",
		"x-amzn-bedrock-accept",
		"x-amzn-bedrock-guardrailidentifier",
		"x-amzn-bedrock-guardrailversion",
		"x-amzn-bedrock-performanceconfig-latency",
		"x-amzn-bedrock-projectidentifier",
		"x-amzn-bedrock-request-metadata",
		"x-amzn-bedrock-service-tier",
		"x-amzn-bedrock-trace",
	}
	// DeclaredPrefixes are the declared header name prefixes, lowercase: S3's
	// user metadata, which boto3 sends for Metadata.
	DeclaredPrefixes = []string{"x-amz-meta-"}
)

// replacedHeaders are the x-amz-* headers the proxy process replaces or
// drops: the signer sets x-amz-date and, on S3, x-amz-content-sha256, and
// never sends x-amz-security-token, since the vault holds no temporary keys.
// droppedHeaders are SDK metadata the proxy process drops.
var (
	replacedHeaders = []string{"x-amz-content-sha256", "x-amz-date", "x-amz-security-token"}
	droppedHeaders  = []string{"x-amz-user-agent", "x-amzn-trace-id"}
)
