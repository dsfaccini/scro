package presets

import (
	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/sigv4"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// The host templates of the preset aws (docs/design/aws-proxy.md §6), one
// service model each, as the sigv4 host table names them.
const (
	awsRuntime        = "bedrock-runtime.{r}.amazonaws.com"
	awsControl        = "bedrock.{r}.amazonaws.com"
	awsIAM            = "iam.amazonaws.com"
	awsSTS            = "sts.{r}.amazonaws.com"
	awsSecretsManager = "secretsmanager.{r}.amazonaws.com"
	awsSSM            = "ssm.{r}.amazonaws.com"
	awsEC2            = "ec2.{r}.amazonaws.com"
	awsServiceQuotas  = "servicequotas.{r}.amazonaws.com"
	awsS3             = "s3.{r}.amazonaws.com"
	// The global forms of the S3 hosts, which botocore addresses in
	// us-east-1 and the vault page adds only with that region.
	awsS3Global     = "s3.amazonaws.com"
	awsBucket       = "{b}.s3.{r}.amazonaws.com"
	awsBucketGlobal = "{b}.s3.amazonaws.com"
)

// AWS returns the preset aws: per region the person picks, the Bedrock
// runtime and control plane, STS, Secrets Manager, SSM, EC2, Service Quotas
// and S3, plus IAM once and, with us-east-1, S3's global host; per bucket the
// person names, its virtual-hosted S3 host, for a client that ignores the path
// style scro setup aws writes. Every host signs with sigv4 and carries the AWS
// gate, which classifies each call. The secret is
// {access key id}:{secret access key}, a long-term AKIA key pair (C31, C33).
// Each call returns fresh slices.
// https://docs.aws.amazon.com/IAM/latest/UserGuide/access-keys-admin-managed.html
func AWS() Preset {
	anyPath := func(host string) allowlist.Rule { return rule(host, anyMethod, "/**") }
	// The Query, EC2 and JSON protocols send every call as POST /, with the
	// operation in the body or x-amz-target, which the gate reads.
	rootPost := func(host string) allowlist.Rule { return rule(host, post, "/") }
	hosts := []string{awsRuntime, awsControl, awsIAM, awsSTS, awsSecretsManager, awsSSM, awsEC2, awsServiceQuotas, awsS3, awsS3Global, awsBucket, awsBucketGlobal}
	inject := make([]store.Injection, 0, len(hosts))
	for _, h := range hosts {
		inject = append(inject, store.Injection{Host: h, Scheme: store.SchemeSigV4})
	}
	return Preset{
		Name:  "aws",
		Title: "AWS",
		Allow: []allowlist.Rule{
			anyPath(awsRuntime), anyPath(awsControl),
			rootPost(awsIAM), rootPost(awsSTS), rootPost(awsSecretsManager), rootPost(awsSSM),
			rootPost(awsEC2), rootPost(awsServiceQuotas),
			anyPath(awsS3), anyPath(awsS3Global), anyPath(awsBucket), anyPath(awsBucketGlobal),
		},
		Deny: []allowlist.Rule{
			// Its input is an event stream whose events are signed one by
			// one, which the proxy process cannot sign (sigv4.md §2).
			rule(awsRuntime, anyMethod, "/model/*/invoke-with-bidirectional-stream"),
		},
		DenyNotes: []DenyNote{
			// "Even if allowed", since the refusal ends by saying the person can
			// allow the route.
			{rule(awsRuntime, anyMethod, "/model/*/invoke-with-bidirectional-stream"), "scro cannot sign its events, so it fails even if allowed",
				"for text use converse-stream"},
		},
		Inject: inject,
		// One placeholder pair serves every service (aws-proxy.md §11, #2);
		// boto3 and pydantic-ai take the default placeholder.
		Env:  []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"},
		Gate: sigv4.Gate,
		// The AWS SDKs ignore SSL_CERT_FILE. aws-chunked is never signed, so
		// SDKs send a plain body with its SHA-256 (aws-proxy.md §5). STS goes
		// to the regional host the credential names (aws-proxy.md §7).
		Setup: []string{
			`export AWS_CA_BUNDLE="$SSL_CERT_FILE"`,
			"export AWS_DEFAULT_REGION={r}",
			"export AWS_REGION={r}",
			"export AWS_REQUEST_CHECKSUM_CALCULATION=when_required",
			"export AWS_STS_REGIONAL_ENDPOINTS=regional",
		},
		// AWS offers no URL that prefills an access key: the person picks the
		// IAM user in the console's Users list and creates the key on its
		// Security credentials tab.
		SecretPage: "https://console.aws.amazon.com/iam/",
		HostParams: map[string]string{RegionParam: sigv4.RegionPattern, BucketParam: sigv4.BucketPattern},
	}
}
