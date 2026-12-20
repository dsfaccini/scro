/**
 * The readers on real botocore requests: `aws-requests.fixture.json`, captured
 * from the pinned botocore through a local `before-send` stub
 * (`scripts/capture-aws-requests.py`), headers cut to what the proxy process
 * sends the gate.
 */
import { assert, describe, it } from "@effect/vitest"
import { utf8 } from "../../digest"
import { botocoreVersion } from "../models.gen"
import fixture from "../aws-requests.fixture.json"
import { AwsDocument } from "./values"
import { captured, capturedRequests, outcome, readOk } from "./test-call"

const members = (name: string) => readOk(captured(name)).members

describe("protocol readers on captured botocore requests", () => {
  it("captures at the pinned botocore", () => {
    assert.strictEqual(fixture.botocore, botocoreVersion)
  })

  it.each(capturedRequests.map((r) => [r.name, r.refused ?? `ok:${r.operation}`] as const))("%s reads as %s", (name, expected) => {
    assert.strictEqual(outcome(captured(name)), expected)
  })

  it("query: form members, + as a space, .member.N lists, .entry.N maps and the empty list", () => {
    assert.deepStrictEqual(members("iam PutRolePolicy"), {
      RoleName: "ci",
      PolicyName: "p",
      PolicyDocument: '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}',
    })
    assert.deepStrictEqual(members("iam CreateUser with Tags").Tags, [
      { Key: "team", Value: "a b" },
      { Key: "env", Value: "dev" },
    ])
    assert.deepStrictEqual(members("iam AcquireRole").ReplacementValues, {
      Bucket: { Values: ["b1"] },
      Prefix: { Values: ["p/", "q/"] },
    })
    assert.deepStrictEqual(members("iam CreateRole with an empty Tags list").Tags, [])
    assert.deepStrictEqual(members("iam ListRoles"), { PathPrefix: "/", MaxItems: 10 })
    assert.deepStrictEqual(members("sts AssumeRole").PolicyArns, [{ arn: "arn:aws:iam::aws:policy/ReadOnlyAccess" }])
    assert.deepStrictEqual(members("sts GetCallerIdentity"), {})
  })

  it("json: the body against the input shape", () => {
    assert.strictEqual(members("secretsmanager GetSecretValue").SecretId, "prod/db")
    assert.deepStrictEqual(members("secretsmanager BatchGetSecretValue by filter"), {
      Filters: [{ Key: "name", Values: ["prod/"] }],
    })
    assert.deepStrictEqual(members("ssm GetParameters"), { Names: ["/a", "/b"] })
    assert.deepStrictEqual(members("ssm SendCommand").Parameters, { commands: ["echo hi"] })
    assert.strictEqual(members("ssm SendCommand").ServiceRoleArn, "arn:aws:iam::123456789012:role/ssm")
    assert.strictEqual(members("ssm GetParameter").WithDecryption, true)
    assert.deepStrictEqual(members("ssm DescribeParameters"), {})
  })

  it("rest-json: labels, query, body, an ARN label with its %2F decoded, and a blob payload", () => {
    const job = members("bedrock CreateModelCustomizationJob")
    assert.strictEqual(job.roleArn, "arn:aws:iam::123456789012:role/r")
    assert.deepStrictEqual(job.hyperParameters, { epochCount: "1" })
    assert.deepStrictEqual(members("bedrock GetFoundationModel"), { modelIdentifier: "anthropic.claude-v2" })
    assert.deepStrictEqual(members("bedrock ListFoundationModels"), { byProvider: "Anthropic", byOutputModality: "TEXT" })
    const profile = "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/abc123"
    assert.strictEqual(members("bedrock GetInferenceProfile by ARN").inferenceProfileIdentifier, profile)
    assert.strictEqual(members("bedrock-runtime Converse by inference profile ARN").modelId, profile)
    assert.strictEqual(
      members("bedrock DeleteCustomModel by ARN").modelIdentifier,
      "arn:aws:bedrock:us-east-1:123456789012:custom-model/amazon.titan/abc",
    )
    assert.deepStrictEqual(members("bedrock ListModelCustomizationJobs"), {
      creationTimeAfter: "2026-01-02T00:00:00Z",
      maxResults: 5,
    })
    assert.deepStrictEqual(members("bedrock-runtime Converse with s3Location").messages, [
      {
        role: "user",
        content: [
          { document: { format: "pdf", name: "d", source: { s3Location: { uri: "s3://other-bucket/secret.pdf", bucketOwner: "210987654321" } } } },
        ],
      },
    ])
    const invoke = members("bedrock-runtime InvokeModel")
    assert.deepStrictEqual(invoke.body, utf8('{"prompt": "hi"}'))
    assert.strictEqual(invoke.contentType, "application/json")
    assert.strictEqual(invoke.accept, "application/json")
    const extra = members("bedrock-runtime Converse with additionalModelRequestFields").additionalModelRequestFields
    assert.ok(extra instanceof AwsDocument)
    assert.deepStrictEqual(members("bedrock-runtime ConverseStream").inferenceConfig, { maxTokens: 10, temperature: 0.5 })
  })

  it("rest-xml: bucket and key by host or path, headers, metadata and XML bodies", () => {
    assert.deepStrictEqual(members("s3 GetObject"), { Bucket: "my-bucket", Key: "dir/a b.txt", ChecksumMode: "ENABLED" })
    assert.deepStrictEqual(members("s3 GetObject path style"), {
      Bucket: "my-bucket",
      Key: "dir/a.txt",
      ChecksumMode: "ENABLED",
      ExpectedBucketOwner: "123456789012",
    })
    assert.deepStrictEqual(members("s3 PutObject"), {
      Bucket: "my-bucket",
      Key: "k",
      ContentType: "text/plain",
      IfNoneMatch: "*",
      Metadata: { owner: "me" },
    })
    assert.strictEqual(members("s3 PutObject gzip").ContentEncoding, "gzip")
    assert.strictEqual(members("s3 CopyObject").CopySource, "src-bucket/k1")
    assert.deepStrictEqual(members("s3 UploadPartCopy"), {
      Bucket: "my-bucket",
      Key: "big",
      PartNumber: 2,
      UploadId: "u1",
      CopySource: "src-bucket/k1",
    })
    assert.deepStrictEqual(members("s3 CompleteMultipartUpload").MultipartUpload, { Parts: [{ ETag: '"e1"', PartNumber: 1 }] })
    assert.deepStrictEqual(members("s3 DeleteObjects").Delete, { Objects: [{ Key: "a" }, { Key: "b/c" }], Quiet: true })
    assert.strictEqual(
      members("s3 PutBucketPolicy").Policy,
      '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}',
    )
    assert.deepStrictEqual(members("s3 PutBucketTagging").Tagging, {
      TagSet: [
        { Key: "a", Value: "1" },
        { Key: "b", Value: "2" },
      ],
    })
    assert.deepStrictEqual(members("s3 PutBucketAcl").AccessControlPolicy, {
      Owner: { ID: "o1" },
      Grants: [
        { Grantee: { Type: "CanonicalUser", ID: "u1" }, Permission: "READ" },
        { Grantee: { Type: "Group", URI: "http://acs.amazonaws.com/groups/global/AllUsers" }, Permission: "READ" },
      ],
    })
    assert.deepStrictEqual(members("s3 PutBucketReplication").ReplicationConfiguration, {
      Role: "arn:aws:iam::123456789012:role/rep",
      Rules: [
        {
          Status: "Enabled",
          Priority: 1,
          Filter: {},
          DeleteMarkerReplication: { Status: "Disabled" },
          Destination: { Bucket: "arn:aws:s3:::other-bucket", Account: "210987654321" },
        },
      ],
    })
    assert.deepStrictEqual(members("s3 SelectObjectContent"), {
      Bucket: "my-bucket",
      Key: "data.csv",
      Expression: "SELECT * FROM S3Object",
      ExpressionType: "SQL",
      InputSerialization: { CSV: {} },
      OutputSerialization: { JSON: {} },
    })
    assert.deepStrictEqual(members("s3 GetObjectAttributes").ObjectAttributes, ["ETag", "ObjectSize"])
    assert.strictEqual(members("s3 GetObject with versionId and range").Range, "bytes=0-9")
    assert.deepStrictEqual(members("s3 ListBuckets"), {})
    assert.deepStrictEqual(members("s3 ListObjectsV2"), { Bucket: "my-bucket", Prefix: "logs/", MaxKeys: 10, EncodingType: "url" })
    assert.strictEqual(members("s3 ListObjectsV2 us-west-2").Bucket, "my-bucket")
  })
})
