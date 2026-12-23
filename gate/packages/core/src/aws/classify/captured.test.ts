/**
 * The classifier on real botocore requests (`gate/docs/design/aws-gate.md`
 * §3, "Tests"; 5b step 4): `aws-requests.fixture.json`, captured from
 * the pinned botocore through a local `before-send` stub
 * (`scripts/capture-aws-requests.py`). Every action of the action table has
 * a capture that classifies to it, `s3.session` aside: S3 never selects
 * `CreateSession` on the gate's hosts, so its capture is `Unclassified`.
 */
import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import { type AwsActionName, awsActions } from "../actions"
import type { ReadableCall } from "../read"
import { bodyText, captured, capturedRequests, withBody } from "../read/test-call"
import { type AwsClassification, type AwsClassifiedAction, bucketOwnerMatches, classifyAwsCall } from "./index"

const account = "123456789012"
const other = "210987654321"

const classified = (c: ReadableCall, credentialAccount: string = account): AwsClassification =>
  Result.match(classifyAwsCall(c, { credentialAccount }), {
    onFailure: (u) => {
      throw new Error(`Unclassified ${u.code}: ${u.message}`)
    },
    onSuccess: (r) => r,
  })

const refusal = (c: ReadableCall): string =>
  Result.match(classifyAwsCall(c, { credentialAccount: account }), { onFailure: (u) => u.code, onSuccess: () => "classified" })

/** An action in one line: its name and each target, `@account` when an ARN or owner names one, `@?` when unknown. */
const line = (a: AwsClassifiedAction): string =>
  [
    a.action,
    ...Object.entries(a.targets).map(([kind, t]) => {
      const at = t === undefined ? "" : t.account._tag === "Named" ? `@${t.account.id}` : t.account._tag === "Unknown" ? "@?" : ""
      return `${kind}=${t?.name ?? ""}${at}`
    }),
  ].join(" ")

const lines = (name: string): ReadonlyArray<string> => classified(captured(name)).actions.map(line)
const findings = (name: string) => classified(captured(name)).findings

/** Each capture and the actions it classifies to. */
const expected: ReadonlyArray<readonly [capture: string, actions: ReadonlyArray<string>]> = [
  ["iam ListRoles", ["read"]],
  ["iam GetRole", ["read role=ci"]],
  ["s3 GetObject", ["object.read bucket=my-bucket@? key=dir/a b.txt@?"]],
  ["s3 GetPart", ["object.read bucket=my-bucket@? key=big.bin@?"]],
  ["s3 GetObjectTorrent", ["object.read bucket=my-bucket@? key=k@?"]],
  ["s3 SelectObjectContent", ["object.read bucket=my-bucket@? key=data.csv@?"]],
  ["secretsmanager GetSecretValue", ["secret.read secret=prod/db"]],
  ["secretsmanager BatchGetSecretValue by filter", ["secret.read secret=*"]],
  ["secretsmanager BatchGetSecretValue by id", ["secret.read secret=dev/a", "secret.read secret=dev/b"]],
  ["ssm GetParameter /aws/reference/secretsmanager", ["secret.read secret=prod/db"]],
  ["ssm GetParameter", ["parameter.read parameter=/app/db"]],
  ["ssm GetParameters", ["parameter.read parameter=/a", "parameter.read parameter=/b"]],
  ["ssm GetParametersByPath", ["parameter.read parameter=/app/*"]],
  ["ssm GetCommandInvocation", ["ssm.data_read instance=i-0abc command=01234567-89ab-cdef-0123-456789abcdef"]],
  ["ssm GetMaintenanceWindowTask", ["ssm.data_read window=mw-0123456789abcdef0"]],
  ["bedrock-runtime Converse", ["bedrock.invoke model=anthropic.claude-v2"]],
  ["bedrock-runtime ApplyGuardrail", ["bedrock.invoke guardrail=g1"]],
  [
    "bedrock-runtime StartAsyncInvoke",
    [`bedrock.async_invoke model=amazon.nova-reel-v1:0 bucket=out-bucket@${account} key=runs/@${account}`],
  ],
  [
    "bedrock CreateModelCustomizationJob",
    ["bedrock.job_create model=amazon.titan job=j bucket=b@?", `iam.pass_role role=r@${account}`],
  ],
  ["bedrock CreateProvisionedModelThroughput", ["bedrock.spend_commit model=anthropic.claude-v2@?"]],
  [
    "bedrock PutModelInvocationLoggingConfiguration",
    ["bedrock.logging_write bucket=prompt-logs@? logGroup=prompts", `iam.pass_role role=log@${account}`],
  ],
  ["bedrock UpdateProject data retention", ["write.other", "bedrock.logging_write"]],
  ["bedrock PutAccountDataRetentionStorage", [`bedrock.logging_write bucket=retained@${account}`]],
  ["bedrock StartTrustedAccessProgramAccountApplication", ["bedrock.spend_commit"]],
  ["bedrock CreateGuardrail", ["bedrock.guardrail_write"]],
  ["iam CreateRole with an empty Tags list", ["iam.principal_write role=r"]],
  ["iam CreatePolicy", ["iam.policy_create policy=p"]],
  ["iam DetachRolePolicy", ["iam.policy_revoke role=ci policy=ReadOnlyAccess@aws"]],
  ["iam PutRolePolicy", ["iam.policy_grant role=ci policy=p"]],
  ["iam AttachRolePolicy", [`iam.policy_grant role=ci policy=p@${account}`]],
  ["iam AcquireRole", ["iam.policy_grant"]],
  ["iam CreateUser with Tags", ["iam.principal_write user=bob", "iam.policy_grant user=bob"]],
  ["iam AddRoleToInstanceProfile", ["iam.policy_grant role=web", "iam.pass_role role=web"]],
  ["iam CreateAccessKey", ["iam.credential_write user=bob"]],
  ["iam DeleteAccessKey", ["iam.credential_remove user=bob"]],
  ["iam CreateOpenIDConnectProvider", ["iam.federation_write provider=https://token.actions.githubusercontent.com"]],
  ["iam DeleteSAMLProvider", [`iam.federation_remove provider=okta@${account}`]],
  ["iam UpdateAccountPasswordPolicy", ["iam.account_write"]],
  ["sts AssumeRole", [`sts.credential_mint role=r@${account}`]],
  ["sts GetSessionToken", ["sts.credential_mint"]],
  ["sts GetScopedCredentials", ["sts.credential_mint"]],
  ["secretsmanager PutSecretValue", ["secret.write secret=prod/db"]],
  ["secretsmanager RotateSecret", ["secret.write secret=prod/db", `iam.pass_role role=rotate@${account}`]],
  ["secretsmanager CreateSecret as a cross-account replica", ["secret.write secret=prod/db", "secret.policy_write secret=prod/db"]],
  ["secretsmanager AssociateCrossAccountReplica", ["secret.policy_write secret=prod/db", `iam.pass_role role=replicate@${account}`]],
  ["secretsmanager PutResourcePolicy naming any principal", ["secret.policy_write secret=prod/db"]],
  ["ssm PutParameter with Tags", ["parameter.write parameter=/app/x"]],
  ["ssm ModifyDocumentPermission public", ["ssm.policy_write document=doc"]],
  ["ssm UpdateDocument", ["ssm.node_write document=doc", "iam.pass_role"]],
  ["ssm GetAccessToken", ["ssm.credential_mint"]],
  ["ssm RegisterDefaultHostManagementConfiguration", ["ssm.node_write", `iam.pass_role role=dhmc@${account}`]],
  ["ssm StartSession", ["ssm.session document=AWS-StartPortForwardingSession instance=i-0abc"]],
  [
    "ssm SendCommand",
    ["ssm.run document=AWS-RunShellScript instance=i-0abc", `iam.pass_role role=ssm@${account}`],
  ],
  [
    "ssm SendCommand to two instances",
    ["ssm.run document=AWS-RunShellScript instance=i-0abc", "ssm.run document=AWS-RunShellScript instance=i-0def"],
  ],
  ["ssm SendCommand by tag", ["ssm.run document=AWS-RunShellScript"]],
  ["ssm GetDeployablePatchSnapshotForInstance", ["ssm.snapshot_url instance=i-0abc"]],
  ["s3 PutBucketPolicy", ["bucket.policy_write bucket=my-bucket@?"]],
  ["s3 PutBucketAcl", ["bucket.acl_write bucket=my-bucket@?"]],
  ["s3 PutPublicAccessBlock", ["bucket.public_access_write bucket=my-bucket@?"]],
  [
    "s3 PutBucketReplication",
    [`bucket.export_write bucket=my-bucket@? destination=other-bucket@${other}`, `iam.pass_role role=rep@${account}`],
  ],
  ["s3 PutBucketInventoryConfiguration", [`bucket.export_write bucket=my-bucket@? destination=inv-bucket@${other}`]],
  [
    "s3 PutBucketNotificationConfiguration",
    [`bucket.export_write bucket=my-bucket@? destination=arn:aws:sqs:us-east-1:${account}:q@${account}`],
  ],
  ["s3 PutBucketLifecycleConfiguration", ["bucket.lifecycle_write bucket=my-bucket@?"]],
  ["s3 PutObject", ["object.put bucket=my-bucket@? key=k@?"]],
  [
    "s3 PutObject public-read with owner and KMS key",
    [`object.put bucket=my-bucket@${account} key=pub/k@${account}`, `bucket.acl_write bucket=my-bucket@${account} key=pub/k@${account}`],
  ],
  ["s3 CopyObject", ["object.put bucket=my-bucket@? key=k2@?", "object.read bucket=src-bucket@? key=k1@?"]],
  [
    "s3 CopyObject by version from another account",
    [`object.put bucket=my-bucket@${account} key=dst@${account}`, `object.read bucket=src-bucket@${other} key=a b/c.txt@${other}`],
  ],
  ["s3 UploadPartCopy", ["object.put bucket=my-bucket@? key=big@?", "object.read bucket=src-bucket@? key=k1@?"]],
  ["s3 CreateMultipartUpload", ["object.put bucket=my-bucket@? key=big@?"]],
  ["s3 CompleteMultipartUpload", ["object.put bucket=my-bucket@? key=big@?"]],
  ["s3 RestoreObject", ["object.put bucket=my-bucket@? key=k@?"]],
  ["s3 DeleteObject", ["object.delete bucket=my-bucket@? key=k@?"]],
  ["s3 DeleteObjects", ["object.delete bucket=my-bucket@? key=a@?", "object.delete bucket=my-bucket@? key=b/c@?"]],
  ["s3 PutBucketTagging", ["write.other bucket=my-bucket@?"]],
  ["s3 CreateBucket", ["write.other bucket=my-bucket@?"]],
]

describe("the classifier on captured botocore requests", () => {
  it.each(expected)("%s", (name, actions) => {
    assert.deepStrictEqual(lines(name), actions)
  })

  it("classifies every capture the readers read, or refuses it with a classifier rule", () => {
    for (const r of capturedRequests) {
      if (r.refused !== undefined) continue
      const out = classifyAwsCall(captured(r.name), { credentialAccount: account })
      if (Result.isFailure(out)) assert.include(["reference-path"], out.failure.code, r.name)
    }
  })

  it("has a capture for every action of the action table", () => {
    const seen = new Set<AwsActionName>()
    for (const r of capturedRequests) {
      if (r.refused !== undefined) continue
      const out = classifyAwsCall(captured(r.name), { credentialAccount: account })
      if (Result.isSuccess(out)) for (const a of out.success.actions) seen.add(a.action)
    }
    const actions = Object.keys(awsActions).filter((a): a is AwsActionName => a in awsActions)
    assert.deepStrictEqual(
      actions.filter((a) => !seen.has(a)),
      // EC2 actions are exercised by ec2.test.ts; s3.session is unreachable on general purpose buckets.
      [
        "s3.session",
        "ec2.data_read",
        "ec2.instance_write",
        "ec2.network_write",
        "ec2.storage_write",
        "ec2.key_pair_write",
        "ec2.key_pair_mint",
        "ec2.tag_write",
        "ec2.policy_write",
      ],
    )
    // botocore sends CreateSession to `GET /?session` on a general purpose bucket, which the S3 matcher never selects.
    assert.strictEqual(refusal(captured("s3 CreateSession")), "no-s3-operation")
  })

  it("names write.other's operation and no other action's", () => {
    assert.strictEqual(classified(captured("s3 PutBucketTagging")).actions[0]?.operation, "PutBucketTagging")
    assert.isUndefined(classified(captured("s3 PutObject")).actions[0]?.operation)
  })
})

describe("targets, ARNs and accounts", () => {
  it("parses an ARN into its account, region, name and IAM path", () => {
    const secret = classified(captured("secretsmanager GetSecretValue by ARN of another account")).actions[0]?.targets.secret
    assert.deepStrictEqual(secret, {
      name: "prod/db-AbCdEf",
      arn: `arn:aws:secretsmanager:us-west-2:${other}:secret:prod/db-AbCdEf`,
      account: { _tag: "Named", id: other },
      region: "us-west-2",
      where: "SecretId",
    })
    const policy = classified(captured("iam AttachRolePolicy")).actions[0]?.targets.policy
    assert.deepStrictEqual(policy, {
      name: "p",
      arn: `arn:aws:iam::${account}:policy/team/p`,
      path: "/team/",
      account: { _tag: "Named", id: account },
      region: "us-east-1",
      where: "PolicyArn",
    })
    const parameter = classified(captured("ssm GetParameter by ARN of another account")).actions[0]?.targets.parameter
    assert.strictEqual(parameter?.name, "/app/db")
  })

  it("gives a target by name the credential's account and the call's region", () => {
    assert.deepStrictEqual(classified(captured("secretsmanager GetSecretValue")).actions[0]?.targets.secret, {
      name: "prod/db",
      account: { _tag: "Credential" },
      region: "us-east-1",
      where: "SecretId",
    })
  })

  it("refuses an ARN outside the aws partition, one that does not fit its member, and a malformed one", () => {
    const secret = (id: string) =>
      withBody(captured("secretsmanager GetSecretValue"), JSON.stringify({ SecretId: id }))
    assert.strictEqual(refusal(secret("arn:aws-cn:secretsmanager:cn-north-1:123456789012:secret:x")), "arn-partition")
    assert.strictEqual(refusal(secret("arn:aws:ssm:us-east-1:123456789012:parameter/x")), "arn-service")
    assert.strictEqual(refusal(secret("arn:aws:secretsmanager:us-east-1")), "bad-arn")
    const role = (arn: string) =>
      withBody(captured("sts AssumeRole"), bodyText(captured("sts AssumeRole")).replace(/RoleArn=[^&]*/, `RoleArn=${encodeURIComponent(arn)}`))
    assert.strictEqual(refusal(role(`arn:aws:iam::${account}:user/bob`)), "arn-service")
    assert.strictEqual(refusal(role(`arn:aws-us-gov:iam::${account}:role/r`)), "arn-partition")
  })

  // The other places an account sits (s3BucketOwner, TargetLocations Accounts, TargetPrincipal, a
  // destination with no owner) are in hostile.test.ts.
  it("finds another account in an ARN, an owner or account member, a KMS key and a policy principal", () => {
    assert.deepStrictEqual(findings("secretsmanager GetSecretValue by ARN of another account"), [
      { kind: "other-account", account: other, where: "SecretId" },
    ])
    assert.deepStrictEqual(findings("secretsmanager CreateSecret with a KMS key of another account"), [
      { kind: "other-account", account: other, where: "KmsKeyId" },
    ])
    assert.deepStrictEqual(findings("iam CreateRole trusted by another account"), [
      { kind: "other-account", account: other, where: "AssumeRolePolicyDocument" },
    ])
    // A cross-account replica, either side, triggers secret.policy_write's loophole warning.
    assert.deepStrictEqual(findings("secretsmanager AssociateCrossAccountReplica"), [
      { kind: "other-account", account: other, where: "CrossAccountReplicaARN" },
    ])
    assert.deepStrictEqual(findings("secretsmanager CreateSecret as a cross-account replica"), [
      { kind: "other-account", account: other, where: "CrossAccountPrimaryARN" },
    ])
    assert.deepInclude(findings("s3 PutBucketReplication"), {
      kind: "other-account",
      account: other,
      where: "ReplicationConfiguration.Rules[0].Destination.Account",
    })
    assert.deepInclude(findings("s3 PutObject public-read with owner and KMS key"), {
      kind: "other-account",
      account: other,
      where: "SSEKMSKeyId",
    })
    assert.deepInclude(findings("s3 CopyObject by version from another account"), {
      kind: "other-account",
      account: other,
      where: "CopySource",
    })
    // AWS's own managed policies are not another account's.
    assert.deepStrictEqual(findings("iam DetachRolePolicy"), [])
    // Without a mapped account, every account the request names is another's.
    assert.deepStrictEqual(classified(captured("sts AssumeRole"), "").findings, [
      { kind: "other-account", account, where: "RoleArn" },
    ])
  })

  it("takes a bucket's account from x-amz-expected-bucket-owner, and finds a bucket without one", () => {
    assert.deepStrictEqual(findings("s3 GetObject"), [{ kind: "no-bucket-owner", bucket: "my-bucket", where: "Bucket" }])
    assert.deepStrictEqual(findings("s3 GetObject path style"), [])
    const [unowned] = classified(captured("s3 GetObject")).actions
    const [owned] = classified(captured("s3 GetObject path style")).actions
    if (unowned === undefined || owned === undefined) throw new Error("no action")
    assert.isFalse(bucketOwnerMatches(unowned, account))
    assert.isTrue(bucketOwnerMatches(owned, account))
    assert.isFalse(bucketOwnerMatches(owned, other))
    const [, source] = classified(captured("s3 CopyObject by version from another account")).actions
    if (source === undefined) throw new Error("no source")
    assert.isFalse(bucketOwnerMatches(source, account))
    const [secret] = classified(captured("secretsmanager GetSecretValue")).actions
    if (secret === undefined) throw new Error("no action")
    assert.isTrue(bucketOwnerMatches(secret, account))
  })

  it("refuses a copy source through an access point, a bad %, or no key", () => {
    const copy = (source: string): ReadableCall => {
      const c = captured("s3 CopyObject")
      return { ...c, headers: { ...c.headers, "x-amz-copy-source": source } }
    }
    assert.strictEqual(refusal(copy("arn%3Aaws%3As3%3Aus-west-2%3A123456789012%3Aaccesspoint%2Fap%2Fobject%2Fk")), "bad-copy-source")
    assert.strictEqual(refusal(copy("src-bucket/a%zz")), "bad-copy-source")
    assert.strictEqual(refusal(copy("src-bucket")), "bad-copy-source")
    assert.strictEqual(refusal(copy("src-bucket/k?partNumber=1")), "bad-copy-source")
    assert.deepStrictEqual(classified(copy("/src-bucket/a%2Fb%20c")).actions.map(line)[1], "object.read bucket=src-bucket@? key=a/b c@?")
  })

  it("refuses a call past the most actions it lists", () => {
    const c = captured("s3 DeleteObjects")
    const keys = Array.from({ length: 1001 }, (_, i) => `<Object><Key>k${i}</Key></Object>`).join("")
    const body = `<Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/">${keys}</Delete>`
    assert.strictEqual(refusal(withBody(c, body)), "too-many-targets")
  })

  it("classifies /aws/reference/secretsmanager/ as secret.read and refuses a path or history read under /aws/reference/", () => {
    assert.strictEqual(refusal(captured("ssm GetParametersByPath /aws/reference")), "reference-path")
    const history = withBody(
      { ...captured("ssm GetParameter"), headers: { ...captured("ssm GetParameter").headers, "x-amz-target": "AmazonSSM.GetParameterHistory" } },
      JSON.stringify({ Name: "/aws/reference/secretsmanager/prod/db" }),
    )
    assert.strictEqual(refusal(history), "reference-path")
    const mixed = withBody(captured("ssm GetParameters"), JSON.stringify({ Names: ["/a", "/aws/reference/secretsmanager/b"] }))
    assert.deepStrictEqual(classified(mixed).actions.map(line), ["parameter.read parameter=/a", "secret.read secret=b"])
  })
})

describe("Bedrock reads of S3", () => {
  const truncated = (c: ReadableCall): ReadableCall => ({ ...c, body_truncated: true })

  it("adds object.read for each s3Location, with its owner", () => {
    assert.deepStrictEqual(lines("bedrock-runtime Converse with s3Location"), [
      "bedrock.invoke model=anthropic.claude-v2",
      `object.read bucket=other-bucket@${other} key=secret.pdf@${other}`,
    ])
    assert.strictEqual(
      classified(captured("bedrock-runtime Converse with s3Location")).actions[1]?.targets.key?.where,
      "messages[0].content[0].document.source.s3Location",
    )
  })

  it("refuses an s3Location uri that is not s3://{bucket}/{key}", () => {
    const c = captured("bedrock-runtime Converse with s3Location")
    assert.strictEqual(refusal(withBody(c, bodyText(c).replace("s3://other-bucket/secret.pdf", "https://x/y"))), "bad-s3-uri")
    assert.strictEqual(refusal(withBody(c, bodyText(c).replace("s3://other-bucket/secret.pdf", "s3://other-bucket/"))), "bad-s3-uri")
  })

  it("asks for an InvokeModel body whose JSON names s3:// or s3Location, escaped or not, as an object.read of an unknown object", () => {
    const plain = captured("bedrock-runtime InvokeModel naming an S3 object")
    const escaped = withBody(plain, bodyText(plain).replace("s3Location", "s3\\u004cocation").replaceAll("/", "\\/"))
    assert.notInclude(bodyText(escaped), "s3Location")
    assert.notInclude(bodyText(escaped), "s3://")
    for (const c of [plain, escaped]) {
      const out = classified(c)
      assert.deepStrictEqual(out.actions.map(line), ["bedrock.invoke model=amazon.nova-pro-v1:0", "object.read"])
      assert.deepStrictEqual(out.findings, [{ kind: "body-may-name-s3-object", where: "body" }])
    }
    assert.deepStrictEqual(lines("bedrock-runtime CountTokens with an invokeModel body"), [
      "bedrock.invoke model=anthropic.claude-v2",
      "object.read",
    ])
    assert.deepStrictEqual(lines("bedrock-runtime InvokeModel"), ["bedrock.invoke model=anthropic.claude-v2"])
  })

  it("asks for a runtime body cut at 64 KiB", () => {
    for (const name of ["bedrock-runtime Converse", "bedrock-runtime InvokeModel", "bedrock-runtime CountTokens"]) {
      const c = classified(truncated(captured(name)))
      assert.deepStrictEqual(c.actions.map(line), ["bedrock.invoke model=anthropic.claude-v2", "object.read"], name)
      assert.deepStrictEqual(c.findings, [{ kind: "body-not-read", where: "body" }], name)
    }
  })
})

describe("facts and findings", () => {
  it("says whether an object write creates only, and finds one that may replace an object", () => {
    assert.isTrue(classified(captured("s3 PutObject")).actions[0]?.facts.createsOnly)
    assert.isTrue(classified(captured("s3 CopyObject by version from another account")).actions[0]?.facts.createsOnly)
    for (const name of ["s3 PutObject gzip", "s3 CopyObject", "s3 CompleteMultipartUpload"]) {
      const c = classified(captured(name))
      assert.isFalse(c.actions[0]?.facts.createsOnly, name)
      assert.isTrue(c.findings.some((f) => f.kind === "may-replace-object"), name)
    }
    assert.isUndefined(classified(captured("s3 UploadPart")).actions[0]?.facts.createsOnly)
  })

  it("finds public grants, an open principal, a public document and a public access block turned off", () => {
    assert.deepInclude(findings("s3 PutObject public-read with owner and KMS key"), { kind: "public-grant", grantee: "AllUsers", where: "ACL" })
    assert.deepInclude(findings("s3 PutBucketAcl"), {
      kind: "public-grant",
      grantee: "AllUsers",
      where: "AccessControlPolicy.Grants[1].Grantee.URI",
    })
    assert.deepStrictEqual(findings("secretsmanager PutResourcePolicy naming any principal"), [
      { kind: "any-principal", where: "ResourcePolicy" },
    ])
    assert.deepStrictEqual(findings("ssm ModifyDocumentPermission public"), [
      { kind: "public-document", where: "AccountIdsToAdd[0]" },
    ])
    assert.deepInclude(findings("s3 PutPublicAccessBlock"), {
      kind: "public-access-block-off",
      flags: ["BlockPublicPolicy"],
      where: "PublicAccessBlockConfiguration",
    })
  })

  it("asks iam.pass_role with the role unknown where the gate cannot place it", () => {
    assert.deepStrictEqual(classified(captured("ssm UpdateDocument")).actions[1], {
      action: "iam.pass_role",
      targets: {},
      facts: { unplacedRole: "the document's assumeRole, inside Content" },
      unresolved: [],
    })
  })

  it("never keeps a secret member's value, only its byte length", () => {
    const secrets: ReadonlyArray<readonly [capture: string, value: string, where: string, bytes: number]> = [
      ["secretsmanager PutSecretValue", "hunter2", "SecretString", 7],
      ["secretsmanager CreateSecret with a KMS key of another account", "s3cr3t-value", "SecretString", 12],
      ["ssm PutParameter with Tags", '"v"', "Value", 1],
      ["ssm SendCommand by tag", "cat /etc/passwd", "Parameters", 15],
      ["ssm SendCommand to two instances", "uptime", "Parameters", 6],
    ]
    for (const [name, value, where, bytes] of secrets) {
      const c = classified(captured(name))
      assert.notInclude(JSON.stringify(c), value, name)
      assert.deepStrictEqual(c.secretMembers, [{ where, bytes }], name)
    }
  })

  it("names an account in a secret member nowhere", () => {
    const c = captured("ssm SendCommand by tag")
    const planted = withBody(c, bodyText(c).replace("cat /etc/passwd", `aws s3 cp s3://x arn:aws:s3:::x --account ${other} arn:aws:iam::${other}:root`))
    assert.deepStrictEqual(classified(planted).findings, [])
  })
})

describe("purity", () => {
  it("gives the same answer twice and leaves the call as it was", () => {
    for (const r of capturedRequests) {
      if (r.refused !== undefined) continue
      const c = captured(r.name)
      const before = JSON.stringify(c)
      const once = classifyAwsCall(c, { credentialAccount: account })
      assert.deepStrictEqual(classifyAwsCall(c, { credentialAccount: account }), once, r.name)
      assert.strictEqual(JSON.stringify(c), before, r.name)
    }
  })
})
