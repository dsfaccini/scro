package sigv4

import (
	"encoding/json"
	"net/url"
	"os"
	"slices"
	"testing"
)

// TestNeverFetchFile pins NeverFetch to docs/testdata/aws_floor.json, which
// the gate's model script writes at its botocore pin: any difference fails.
func TestNeverFetchFile(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/aws_floor.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Botocore   string   `json:"botocore"`
		NeverFetch []string `json:"never_fetch"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if file.Botocore != "1.45.8" || !slices.Equal(NeverFetch, file.NeverFetch) {
		t.Fatalf("aws_floor.json at botocore %s: never_fetch %q; Go: %q", file.Botocore, file.NeverFetch, NeverFetch)
	}
	for _, entry := range NeverFetch {
		if CheckFetchOperation(entry) == nil {
			t.Errorf("CheckFetchOperation(%q) passed a never-fetch operation", entry)
		}
	}
}

// Each lookup of gate/docs/design/aws-gate.md §8 passes the floor, and each
// stop of docs/design/aws-proxy.md §9 refuses.
func TestCheckFetchOperation(t *testing.T) {
	for _, entry := range []string{
		"iam:GetPolicy", "iam:GetPolicyVersion", "iam:GetRolePolicy", "iam:GetUserPolicy", "iam:GetGroupPolicy",
		"iam:GetRole", "iam:ListAttachedRolePolicies", "iam:ListRolePolicies",
		"secretsmanager:GetResourcePolicy", "sts:GetCallerIdentity", "ssm:DescribeParameters", "secretsmanager:DescribeSecret",
	} {
		if err := CheckFetchOperation(entry); err != nil {
			t.Errorf("CheckFetchOperation(%q) = %v", entry, err)
		}
	}
	for _, entry := range []string{
		// Not a read.
		"iam:CreateAccessKey", "iam:DeleteRole", "sts:AssumeRole", "secretsmanager:PutSecretValue", "ssm:SendCommand",
		// A read on the never-fetch list: a data read, a mint, a presigned link, a fresh secret.
		"secretsmanager:GetSecretValue", "secretsmanager:BatchGetSecretValue", "secretsmanager:GetRandomPassword",
		"ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath", "ssm:GetParameterHistory",
		"ssm:GetCommandInvocation", "ssm:ListCommandInvocations", "ssm:GetDocument", "ssm:GetAccessToken",
		"ssm:GetDeployablePatchSnapshotForInstance",
		"sts:GetSessionToken", "sts:GetFederationToken", "sts:GetDelegatedAccessToken", "sts:GetWebIdentityToken", "sts:GetScopedCredentials",
		"sts:GetCertificate", "sts:IssueWorkloadIdentityContext",
		// A never-fetch operation in another case.
		"ssm:GetPARAMETER", "sts:GetSessionTOKEN", "secretsmanager:GetSecretVALUE", "ssm:GetAccessTOKEN",
		// A service model off the table, or not a query or json one.
		"lambda:GetFunction", "s3:GetBucketPolicy", "bedrock:GetModelInvocationLoggingConfiguration", "IAM:GetRole",
		// Not {service model}:{Operation}.
		"GetRole", "iam:", "iam:getRole", "iam:Get Role", "iam:GetRole:x", ":GetRole", "iam:GetRole ",
	} {
		if CheckFetchOperation(entry) == nil {
			t.Errorf("CheckFetchOperation(%q) passed", entry)
		}
	}
}

func TestCheckFetchPathModelAndSubresource(t *testing.T) {
	for model, ok := range map[string]bool{"bedrock": true, "bedrock-runtime": true, "s3": false, "iam": false, "ssm": false, "lambda": false, "": false} {
		if got := CheckFetchPathModel(model) == nil; got != ok {
			t.Errorf("CheckFetchPathModel(%q) passes = %v, want %v", model, got, ok)
		}
	}
	for name, ok := range map[string]bool{
		"acl": true, "policy": true, "policyStatus": true, "publicAccessBlock": true, "ownershipControls": true,
		"torrent": false, "Policy": false, "attributes": false, "tagging": false, "versions": false, "uploads": false, "": false, "policy=": false,
	} {
		if got := CheckFetchSubresource(name) == nil; got != ok {
			t.Errorf("CheckFetchSubresource(%q) passes = %v, want %v", name, got, ok)
		}
	}
	if !SubresourceTakesKey("acl") || slices.ContainsFunc(FetchSubresources, func(s string) bool { return s != "acl" && SubresourceTakesKey(s) }) {
		t.Fatal("a subresource but acl takes an object key")
	}
}

func TestBucketAndKey(t *testing.T) {
	for _, c := range []struct {
		target, bucket, key string
		ok                  bool
	}{
		{"https://my-bucket.s3.amazonaws.com/", "my-bucket", "", true},
		{"https://my-bucket.s3.eu-west-1.amazonaws.com/dir/a%20b", "my-bucket", "dir/a%20b", true},
		{"https://s3.amazonaws.com/my.dotted.bucket", "my.dotted.bucket", "", true},
		{"https://s3.us-east-1.amazonaws.com/b/k/l", "b", "k/l", true},
		{"https://s3.us-east-1.amazonaws.com/b/", "b", "", true},
		{"https://s3.us-east-1.amazonaws.com/", "", "", true},
		{"https://iam.amazonaws.com/b/k", "", "", false},
		{"https://bedrock.us-east-1.amazonaws.com/b/k", "", "", false},
		{"https://example.com/b/k", "", "", false},
	} {
		u, err := url.Parse(c.target)
		if err != nil {
			t.Fatal(err)
		}
		bucket, key, ok := BucketAndKey(u)
		if bucket != c.bucket || key != c.key || ok != c.ok {
			t.Errorf("BucketAndKey(%s) = %q, %q, %v; want %q, %q, %v", c.target, bucket, key, ok, c.bucket, c.key, c.ok)
		}
	}
}
