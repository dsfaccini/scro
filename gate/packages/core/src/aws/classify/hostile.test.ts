/**
 * The classifier's hostile cases (spar-12 §1 to §3): requests that name an S3
 * object, an account, a grantee, an instance or a lock where a classifier
 * that looked only at the obvious members would miss it. Most start from a
 * botocore capture and change one thing.
 */
import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import { Base64 } from "effect/encoding"
import { utf8 } from "../../digest"
import type { ReadableCall } from "../read"
import { bodyText, call, captured, withBody } from "../read/test-call"
import { awsCallActions, ruleFacts } from "../policy"
import { type AwsClassification, type AwsClassifiedAction, classifyAwsCall } from "./index"

const account = "123456789012"
const other = "210987654321"

const classified = (c: ReadableCall): AwsClassification =>
  Result.match(classifyAwsCall(c, { credentialAccount: account }), {
    onFailure: (u) => {
      throw new Error(`Unclassified ${u.code}: ${u.message}`)
    },
    onSuccess: (r) => r,
  })

const refusal = (c: ReadableCall): string =>
  Result.match(classifyAwsCall(c, { credentialAccount: account }), { onFailure: (u) => u.code, onSuccess: () => "classified" })

const line = (a: AwsClassifiedAction): string =>
  [
    a.action,
    ...Object.entries(a.targets).map(([kind, t]) => {
      const at = t === undefined ? "" : t.account._tag === "Named" ? `@${t.account.id}` : t.account._tag === "Unknown" ? "@?" : ""
      return `${kind}=${t?.name ?? ""}${at}`
    }),
  ].join(" ")

const lines = (c: ReadableCall): ReadonlyArray<string> => classified(c).actions.map(line)
const findings = (c: ReadableCall) => classified(c).findings
const withHeaders = (c: ReadableCall, extra: Readonly<Record<string, string>>): ReadableCall => ({
  ...c,
  headers: { ...c.headers, ...extra },
})
const runtime = "https://bedrock-runtime.us-east-1.amazonaws.com"
const ssm = (operation: string, body: unknown): ReadableCall =>
  call("ssm", "POST", "https://ssm.us-east-1.amazonaws.com/", {
    headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": `AmazonSSM.${operation}` },
    body: JSON.stringify(body),
  })
const s3 = (method: string, path: string, body: string): ReadableCall =>
  call("s3", method, `https://my-bucket.s3.amazonaws.com${path}`, { body })
const s3Xmlns = "http://s3.amazonaws.com/doc/2006-03-01/"
/** A batch inference job whose output bucket another account owns. */
const invocationJob = call("bedrock", "POST", "https://bedrock.us-east-1.amazonaws.com/model-invocation-job", {
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    jobName: "j",
    roleArn: `arn:aws:iam::${account}:role/r`,
    modelId: "m",
    inputDataConfig: { s3InputDataConfig: { s3Uri: "s3://in-bucket/x.jsonl" } },
    outputDataConfig: { s3OutputDataConfig: { s3Uri: "s3://out-bucket/", s3BucketOwner: other } },
  }),
})

describe("an inference body or document that names an S3 object (spar-12 §1.1)", () => {
  const novaInvoke = (path: string, body: string): ReadableCall =>
    withBody({ ...captured("bedrock-runtime InvokeModel naming an S3 object"), url: `${runtime}/model/amazon.nova-pro-v1%3A0/${path}` }, body)
  // JSON escapes the raw bytes do not show: `\/` in a URI, `\u004c` for the L of `s3Location`.
  const uriEscaped = String.raw`{"messages":[{"role":"user","content":[{"image":{"format":"png","source":{"location":{"uri":"s3:\/\/other\/x.png"}}}}]}]}`
  const keyEscaped = String.raw`{"messages":[{"content":[{"image":{"source":{"s3\u004cocation":{"uri":"x"}}}}]}]}`

  it.each([
    ["an escaped s3:// in InvokeModel", novaInvoke("invoke", uriEscaped)],
    ["an escaped s3Location key in InvokeModel", novaInvoke("invoke", keyEscaped)],
    ["an s3Location key in another case", novaInvoke("invoke", '{"S3LOCATION":{"URI":"x"}}')],
    ["InvokeModelWithResponseStream", novaInvoke("invoke-with-response-stream", uriEscaped)],
  ])("%s asks as an object.read of an unknown object", (_, c) => {
    assert.deepStrictEqual(lines(c), ["bedrock.invoke model=amazon.nova-pro-v1:0", "object.read"])
    assert.deepStrictEqual(findings(c), [{ kind: "body-may-name-s3-object", where: "body" }])
  })

  it("reads CountTokens' base64 invokeModel body the same way", () => {
    const c = withBody(
      captured("bedrock-runtime CountTokens with an invokeModel body"),
      JSON.stringify({ input: { invokeModel: { body: Base64.encode(utf8(keyEscaped)) } } }),
    )
    assert.deepStrictEqual(lines(c), ["bedrock.invoke model=anthropic.claude-v2", "object.read"])
    assert.deepStrictEqual(findings(c), [{ kind: "body-may-name-s3-object", where: "input.invokeModel.body" }])
  })

  it("asks for a body that is not strict JSON, as for a cut one", () => {
    for (const body of ["not json", '{"a":1,"a":2}', '{"a":1} x']) {
      const c = novaInvoke("invoke", body)
      assert.deepStrictEqual(lines(c), ["bedrock.invoke model=amazon.nova-pro-v1:0", "object.read"], body)
      assert.deepStrictEqual(findings(c), [{ kind: "body-not-json", where: "body" }], body)
    }
  })

  it("walks a document member: Converse's additionalModelRequestFields and StartAsyncInvoke's modelInput", () => {
    const converse = withBody(
      captured("bedrock-runtime Converse with additionalModelRequestFields"),
      String.raw`{"messages":[{"role":"user","content":[{"text":"hi"}]}],"additionalModelRequestFields":{"x":[{"s3\u004cocation":{"uri":"s3:\/\/o\/k"}}]}}`,
    )
    assert.deepStrictEqual(lines(converse), ["bedrock.invoke model=anthropic.claude-v2", "object.read"])
    assert.deepStrictEqual(findings(converse), [{ kind: "body-may-name-s3-object", where: "additionalModelRequestFields" }])

    const start = captured("bedrock-runtime StartAsyncInvoke")
    const async = withBody(
      start,
      bodyText(start).replace('{"taskType": "TEXT_VIDEO"}', '{"taskType": "TEXT_VIDEO", "images": [{"source": {"s3Location": {"uri": "s3://other/x.png"}}}]}'),
    )
    assert.deepStrictEqual(lines(async), [`bedrock.async_invoke model=amazon.nova-reel-v1:0 bucket=out-bucket@${account} key=runs/@${account}`, "object.read"])
    assert.deepInclude(findings(async), { kind: "body-may-name-s3-object", where: "modelInput" })
  })
})

describe("Object Lock and governance bypass (spar-12 §1.2, §1.5)", () => {
  it.each([
    ["PutObject in compliance mode", "s3 PutObject", { "x-amz-object-lock-mode": "COMPLIANCE", "x-amz-object-lock-retain-until-date": "2099-01-01T00:00:00Z" }, "k"],
    ["CreateMultipartUpload under legal hold", "s3 CreateMultipartUpload", { "x-amz-object-lock-legal-hold": "ON" }, "big"],
    ["CopyObject under an event hold", "s3 CopyObject", { "x-amz-object-lock-event-hold": "x" }, "k2"],
  ])("%s adds object.delete on the object it writes", (_, capture, headers, key) => {
    const out = lines(withHeaders(captured(capture), headers))
    assert.include(out, `object.delete bucket=my-bucket@? key=${key}@?`)
    assert.notInclude(lines(captured(capture)), `object.delete bucket=my-bucket@? key=${key}@?`)
  })

  it("marks a delete that bypasses governance retention", () => {
    const bypass = { "x-amz-bypass-governance-retention": "true" }
    const one = classified(withHeaders({ ...captured("s3 DeleteObject"), url: "https://my-bucket.s3.amazonaws.com/k?versionId=v1" }, bypass))
    assert.isTrue(one.actions[0]?.facts.bypassesGovernance)
    assert.deepInclude(one.findings, { kind: "bypasses-governance", where: "BypassGovernanceRetention" })
    const many = classified(withHeaders(captured("s3 DeleteObjects"), bypass))
    assert.isTrue(many.actions.every((a) => a.facts.bypassesGovernance === true))
    const retention = s3(
      "PUT",
      "/k?retention",
      `<Retention xmlns="${s3Xmlns}"><Mode>GOVERNANCE</Mode><RetainUntilDate>2020-01-01T00:00:00Z</RetainUntilDate></Retention>`,
    )
    assert.isTrue(classified(withHeaders(retention, bypass)).actions[0]?.facts.bypassesGovernance)
    for (const c of [captured("s3 DeleteObject"), withHeaders(captured("s3 DeleteObject"), { "x-amz-bypass-governance-retention": "false" })]) {
      const plain = classified(c)
      assert.isUndefined(plain.actions[0]?.facts.bypassesGovernance)
      assert.isFalse(plain.findings.some((f) => f.kind === "bypasses-governance"))
    }
  })
})

describe("names in another case (spar-12 §1.3, §1.6)", () => {
  it("reads an SSM reference path in any case as a secret", () => {
    assert.deepStrictEqual(lines(ssm("GetParameter", { Name: "/AWS/Reference/SecretsManager/prod/db" })), ["secret.read secret=prod/db"])
    assert.deepStrictEqual(lines(ssm("GetParameters", { Names: ["/a", "/aws/REFERENCE/secretsmanager/b"] })), [
      "parameter.read parameter=/a",
      "secret.read secret=b",
    ])
    assert.strictEqual(refusal(ssm("GetParametersByPath", { Path: "/AWS/reference/secretsmanager" })), "reference-path")
    assert.strictEqual(refusal(ssm("GetParametersByPath", { Path: "/AWS/Reference" })), "reference-path")
  })

  it("cannot read a policy document whose element names differ from IAM's only in case", () => {
    const policy = (statement: string) =>
      withBody(captured("s3 PutBucketPolicy"), `{"Version":"2012-10-17","Statement":[${statement}]}`)
    for (const statement of [
      '{"Effect":"Allow","principal":"*","Action":"s3:GetObject","Resource":"*"}',
      '{"effect":"Allow","NotPrincipal":{"AWS":"x"},"Action":"s3:GetObject","Resource":"*"}',
      `{"Effect":"Allow","Principal":{"aws":"arn:aws:iam::${other}:root"},"Action":"s3:GetObject","Resource":"*"}`,
    ]) {
      assert.deepInclude(findings(policy(statement)), { kind: "unread-document", where: "Policy" }, statement)
    }
    const statementCase = withBody(captured("s3 PutBucketPolicy"), '{"Version":"2012-10-17","statement":[{"Principal":"*"}]}')
    assert.deepInclude(findings(statementCase), { kind: "unread-document", where: "Policy" })
  })
})

describe("instances picked by tag (spar-12 §1.4)", () => {
  // The policy reads an instance the operation names but the request leaves unknown as doubt: an
  // allow on instance i-dev* does not match it, a deny on i-prod* does (aws-gate.md §6, "Conditions").
  const unknownInstance = (c: ReadableCall): boolean =>
    awsCallActions(classified(c), account).every((a) => a.action !== "ssm.run" && a.action !== "ssm.node_write" || ruleFacts(a).unknownNames.includes("instance"))
  const tag = [{ Key: "tag:Env", Values: ["prod"] }]

  it("leaves the instance unknown on every operation that picks nodes by a selector, beside a named instance too", () => {
    assert.deepStrictEqual(lines(captured("ssm SendCommand by tag")), ["ssm.run document=AWS-RunShellScript"])
    for (const c of [
      captured("ssm SendCommand by tag"),
      ssm("StartAutomationExecution", { DocumentName: "d", Targets: tag }),
      ssm("StartAutomationExecution", { DocumentName: "d", TargetLocations: [{ Accounts: [account], Regions: ["us-east-1"] }] }),
      ssm("StartAutomationExecution", { DocumentName: "d", TargetLocationsURL: "https://example.com/t.json" }),
      ssm("CreateAssociation", { Name: "d", Targets: tag }),
      ssm("RegisterTaskWithMaintenanceWindow", { WindowId: "mw-0123456789abcdef0", TaskArn: "d", TaskType: "RUN_COMMAND", Targets: tag }),
      ssm("RegisterTargetWithMaintenanceWindow", { WindowId: "mw-0123456789abcdef0", ResourceType: "INSTANCE", Targets: tag }),
      ssm("StartChangeRequestExecution", { DocumentName: "d", Runbooks: [{ DocumentName: "r", Targets: tag }] }),
      // A named instance beside a selector (spar-13 §1.2).
      ssm("SendCommand", { DocumentName: "d", InstanceIds: ["i-dev1"], Targets: tag }),
      ssm("CreateAssociation", { Name: "d", InstanceId: "i-dev1", Targets: tag }),
    ]) {
      assert.isTrue(unknownInstance(c), bodyText(c))
    }
  })
})

describe("one-time codes and assertions are secret members (spar-12 §2.1)", () => {
  it("keeps their byte lengths only", () => {
    const assume = captured("sts AssumeRole")
    const sts = withBody(assume, `${bodyText(assume)}&SerialNumber=arn%3Aaws%3Aiam%3A%3A${account}%3Amfa%2Fbob&TokenCode=424242`)
    const c = classified(sts)
    assert.deepStrictEqual(c.secretMembers, [{ where: "TokenCode", bytes: 6 }])
    assert.notInclude(JSON.stringify(c), "424242")
    const mfa = call("iam", "POST", "https://iam.amazonaws.com/", {
      headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" },
      body: `Action=EnableMFADevice&Version=2010-05-08&UserName=bob&SerialNumber=arn%3Aaws%3Aiam%3A%3A${account}%3Amfa%2Fbob&AuthenticationCode1=313131&AuthenticationCode2=575757`,
    })
    assert.deepStrictEqual(classified(mfa).secretMembers, [
      { where: "AuthenticationCode1", bytes: 6 },
      { where: "AuthenticationCode2", bytes: 6 },
    ])
  })
})

describe("accounts, owners and grantees (spar-12 §3.1 to §3.3)", () => {
  it("finds another account in s3BucketOwner, TargetLocations Accounts and TargetPrincipal", () => {
    assert.deepInclude(findings(invocationJob), { kind: "other-account", account: other, where: "outputDataConfig.s3OutputDataConfig.s3BucketOwner" })
    const automation = ssm("StartAutomationExecution", { DocumentName: "d", TargetLocations: [{ Accounts: [other], Regions: ["us-east-1"] }] })
    assert.deepInclude(findings(automation), { kind: "other-account", account: other, where: "TargetLocations[0].Accounts[0]" })
    const root = call("sts", "POST", "https://sts.us-east-1.amazonaws.com/", {
      headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" },
      body: `Action=AssumeRoot&Version=2011-06-15&TargetPrincipal=${other}&TaskPolicyArn.arn=arn%3Aaws%3Aiam%3A%3Aaws%3Apolicy%2Froot-task%2FIAMAuditRootUserCredentials`,
    })
    assert.deepInclude(findings(root), { kind: "other-account", account: other, where: "TargetPrincipal" })
  })

  it("finds a destination bucket with no owner", () => {
    const logging = s3(
      "PUT",
      "/?logging",
      `<BucketLoggingStatus xmlns="${s3Xmlns}"><LoggingEnabled><TargetBucket>theirs</TargetBucket><TargetPrefix>p/</TargetPrefix></LoggingEnabled></BucketLoggingStatus>`,
    )
    assert.deepInclude(findings(logging), { kind: "no-bucket-owner", bucket: "theirs", where: "BucketLoggingStatus.LoggingEnabled.TargetBucket" })
    const replication = captured("s3 PutBucketReplication")
    const unowned = withBody(
      replication,
      bodyText(replication).replace("arn:aws:s3:::other-bucket", "arn:aws:s3:::theirs").replace(`<Account>${other}</Account>`, ""),
    )
    assert.deepInclude(findings(unowned), { kind: "no-bucket-owner", bucket: "theirs", where: "ReplicationConfiguration.Rules[0].Destination.Bucket" })
    // A destination's Account is its owner.
    assert.isFalse(findings(replication).some((f) => f.kind === "no-bucket-owner" && f.bucket === "other-bucket"))
  })

  it("finds a grantee named by canonical id or email", () => {
    for (const [header, grantee] of [
      ['id="79a59df900b949e5"', "79a59df900b949e5"],
      ['emailAddress="someone@example.com"', "someone@example.com"],
    ] as const) {
      assert.deepInclude(findings(withHeaders(captured("s3 PutObject"), { "x-amz-grant-read": header })), { kind: "named-grantee", grantee, where: "GrantRead" })
    }
    assert.deepInclude(findings(captured("s3 PutBucketAcl")), { kind: "named-grantee", grantee: "u1", where: "AccessControlPolicy.Grants[0].Grantee.ID" })
    const policy = withBody(
      captured("s3 PutBucketPolicy"),
      '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"CanonicalUser":"79a59df900b949e5"},"Action":"s3:GetObject","Resource":"*"}]}',
    )
    assert.deepInclude(findings(policy), { kind: "named-grantee", grantee: "79a59df900b949e5", where: "Policy" })
  })
})

describe("S3 locations in job and command configurations (spar-12 §3.4)", () => {
  it("are bucket targets, with their owner where the request names one", () => {
    assert.deepStrictEqual(lines(invocationJob), [
      "bedrock.job_create model=m job=j bucket=in-bucket@?",
      `bedrock.job_create model=m job=j bucket=out-bucket@${other}`,
      `iam.pass_role role=r@${account}`,
    ])
    assert.deepStrictEqual(lines(captured("bedrock CreateModelCustomizationJob")), [
      "bedrock.job_create model=amazon.titan job=j bucket=b@?",
      `iam.pass_role role=r@${account}`,
    ])
    assert.deepStrictEqual(lines(ssm("SendCommand", { DocumentName: "AWS-RunShellScript", InstanceIds: ["i-0abc"], OutputS3BucketName: "logs" })), [
      "ssm.run document=AWS-RunShellScript instance=i-0abc bucket=logs@?",
    ])
  })
})

describe("StartAutomationExecution (spar-12 §3.5)", () => {
  it("lists ssm.run once", () => {
    assert.deepStrictEqual(lines(ssm("StartAutomationExecution", { DocumentName: "d" })), ["ssm.run document=d", "iam.pass_role"])
  })
})
