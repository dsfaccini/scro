package sigv4

import (
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// The read-through fetch's floor behind the AWS gate (docs/design/aws-proxy.md
// §9), which holds whatever the configuration says: serve stops on a fetch
// list entry these checks refuse, and the fetch listener checks each fetch
// again.
var (
	// NeverFetch are the operations a fetch never names, as
	// {service model}:{Operation}, sorted: every operation of the gate's
	// data-read and minting rows and the reads whose output holds a secret
	// member, at botocore 1.45.8, the gate's pin. The gate's model script
	// writes them to docs/testdata/aws_floor.json, and TestNeverFetchFile pins
	// this list to that file.
	NeverFetch = []string{
		"ec2:CreateKeyPair",
		"ec2:DescribeBundleTasks",
		"ec2:DescribeConversionTasks",
		"ec2:DescribeImportImageTasks",
		"ec2:DescribeImportSnapshotTasks",
		"ec2:DescribeLaunchTemplateVersions",
		"ec2:DescribeSpotFleetRequests",
		"ec2:DescribeSpotInstanceRequests",
		"ec2:DescribeVerifiedAccessTrustProviders",
		"ec2:DescribeVpnConnections",
		"ec2:ExportClientVpnClientConfiguration",
		"ec2:ExportVerifiedAccessInstanceClientConfiguration",
		"ec2:GetConsoleOutput",
		"ec2:GetConsoleScreenshot",
		"ec2:GetInstanceUefiData",
		"ec2:GetLaunchTemplateData",
		"ec2:GetPasswordData",
		"ec2:GetVpnConnectionDeviceSampleConfiguration",
		"secretsmanager:BatchGetSecretValue",
		"secretsmanager:GetRandomPassword",
		"secretsmanager:GetSecretValue",
		"ssm:CreateActivation",
		"ssm:DescribeAssociation",
		"ssm:DescribeMaintenanceWindowExecutionTaskInvocations",
		"ssm:DescribeMaintenanceWindowTasks",
		"ssm:GetAccessToken",
		"ssm:GetCommandInvocation",
		"ssm:GetDeployablePatchSnapshotForInstance",
		"ssm:GetDocument",
		"ssm:GetMaintenanceWindowExecutionTask",
		"ssm:GetMaintenanceWindowExecutionTaskInvocation",
		"ssm:GetMaintenanceWindowTask",
		"ssm:GetParameter",
		"ssm:GetParameterHistory",
		"ssm:GetParameters",
		"ssm:GetParametersByPath",
		"ssm:GetPatchBaseline",
		"ssm:ListAssociationVersions",
		"ssm:ListCommandInvocations",
		"ssm:ListCommands",
		"sts:AssumeRole",
		"sts:AssumeRoleWithSAML",
		"sts:AssumeRoleWithWebIdentity",
		"sts:AssumeRoot",
		"sts:GetCertificate",
		"sts:GetDelegatedAccessToken",
		"sts:GetFederationToken",
		"sts:GetScopedCredentials",
		"sts:GetSessionToken",
		"sts:GetWebIdentityToken",
		"sts:IssueWorkloadIdentityContext",
	}
	// FetchSubresources are the S3 subresources a fetch GET may name: the
	// bucket configuration reads GET /{Bucket}?{key}, sorted. torrent, for
	// one, returns object data.
	FetchSubresources = []string{"acl", "ownershipControls", "policy", "policyStatus", "publicAccessBlock"}
)

// keySubresource is the one subresource a fetch GET may name on an object
// key: GetObjectAcl's. The others are bucket reads, and how S3 answers one
// on a key is unchecked.
const keySubresource = "acl"

// operationName is an AWS operation name, such as GetRole.
var operationName = regexp.MustCompile(`^[A-Z][A-Za-z0-9]*$`)

// CheckFetchOperation returns why the floor refuses an operation fetch of
// entry, {service model}:{Operation}, or nil: the service model must be a
// query or json service of the table, and the operation a Get, List or
// Describe read off NeverFetch, which it matches ignoring case, so a case
// variant of a never-fetch operation cannot step around it. The Get rule alone would not do, since STS
// GetSessionToken and SSM GetAccessToken mint.
func CheckFetchOperation(entry string) error {
	model, op, _ := strings.Cut(entry, ":")
	if p, ok := ServiceProtocol(model); !ok || p != ProtocolQuery && p != ProtocolJSON {
		return errors.New("an operation fetch names a query or json service of the sigv4 host table: iam, sts, secretsmanager, ssm or servicequotas")
	}
	if !operationName.MatchString(op) {
		return errors.New("an operation fetch names an operation such as GetRole")
	}
	if !strings.HasPrefix(op, "Get") && !strings.HasPrefix(op, "List") && !strings.HasPrefix(op, "Describe") {
		return errors.New("an operation fetch is a Get, List or Describe read")
	}
	if slices.ContainsFunc(NeverFetch, func(n string) bool { return strings.EqualFold(n, entry) }) {
		return errors.New("the operation is on the never-fetch list: a data read, a mint or an output that holds a secret")
	}
	return nil
}

// CheckFetchPathModel returns why the floor refuses a fetch GET path glob of
// the service model, or nil: a path glob serves a rest-json service of the
// table alone. An S3 GET names a subresource instead, and the query and json
// services take only an operation fetch.
func CheckFetchPathModel(model string) error {
	if p, ok := ServiceProtocol(model); !ok || p != ProtocolRestJSON {
		return errors.New("a fetch path names a rest-json service of the sigv4 host table: bedrock or bedrock-runtime")
	}
	return nil
}

// CheckFetchSubresource returns why the floor refuses an S3 fetch GET of the
// subresource, or nil: it must be on FetchSubresources.
func CheckFetchSubresource(name string) error {
	if !slices.Contains(FetchSubresources, name) {
		return errors.New("an S3 fetch names one of the subresources " + strings.Join(FetchSubresources, ", "))
	}
	return nil
}

// SubresourceTakesKey reports whether a fetch GET may name the subresource on
// an object key, not only on a bucket.
func SubresourceTakesKey(name string) bool {
	return name == keySubresource
}

// BucketAndKey splits the escaped path of u, a URL on an S3 row of the table,
// into the bucket and the escaped key it names: on a bucket host the bucket
// is the host's first label and the key the path after its "/"; on
// s3.amazonaws.com and s3.{r}.amazonaws.com the bucket is the path's first
// segment and the key the rest after the next "/". Either may be empty. ok is
// false off the S3 rows and for a path that does not start with "/".
func BucketAndKey(u *url.URL) (bucket, key string, ok bool) {
	if row, onTable := Lookup(u.Host); !onTable || !row.IsS3() {
		return "", "", false
	}
	path, ok := strings.CutPrefix(u.EscapedPath(), "/")
	if !ok {
		return "", "", false
	}
	if label, _, _ := strings.Cut(u.Host, "."); label != "s3" {
		return label, path, true
	}
	bucket, key, _ = strings.Cut(path, "/")
	return bucket, key, true
}
