// What the approval page's sentence and target chips say of an AWS request (C-sentence-approval-form).
import { assert, describe, it } from "@effect/vitest"
import { AuthorizeRequest, authorizeRequestBody, sentenceText, sha256 } from "@scro/core"
import { awsCallActions, buildAwsIntent, callAccount, classifyAwsCall, evaluateAws, gatherAwsIntent, type AwsPolicy } from "@scro/core/aws"
import { Effect, Result, Schema } from "effect"
import { Base64, Hex } from "effect/encoding"
import type { ReadableCall } from "../../../../../packages/core/src/aws/read"
import { call as testCall, captured } from "../../../../../packages/core/src/aws/read/test-call"
import { awsAccount, awsPolicy } from "../../../test/aws-gate"
import { awsApprovalPages, awsTargetChips } from "./pages"

const intentFor = (raw: ReadableCall, policy: AwsPolicy = awsPolicy) =>
  Effect.gen(function* () {
    const call = Schema.decodeUnknownSync(AuthorizeRequest)({
      ...raw,
      request_id: "req_1",
      gate: "aws",
      agent_id: "laptop",
      agent_addr: "192.0.2.10",
      credential_ids: ["aws-main"],
      credential_stamps: { "aws-main": "5a".repeat(16) },
      body_sha256: Hex.encode(yield* sha256(authorizeRequestBody(raw))),
    })
    const credentialAccount = callAccount(policy, call.credential_ids) ?? awsAccount
    const classified = Result.getOrThrow(classifyAwsCall(call, { credentialAccount }))
    const decision = evaluateAws(policy, { agentId: call.agent_id, actions: awsCallActions(classified, credentialAccount) })
    return buildAwsIntent({
      call,
      url: classified.url,
      decision,
      gathered: yield* gatherAwsIntent(call, decision, policy),
      credential: { id: "aws-main", account: credentialAccount, stamp: "5a".repeat(16) },
      bodyHmac: "0".repeat(64),
    })
  })

const saidCall = (raw: ReadableCall, policy: AwsPolicy = awsPolicy) =>
  Effect.map(intentFor(raw, policy), (intent) => {
    const parts = awsApprovalPages.requestSentence?.(intent)
    return parts === undefined ? undefined : sentenceText(parts)
  })

const said = (name: string) => saidCall(captured(name))

const ec2Call = (params: Readonly<Record<string, string>>): ReadableCall => {
  const form = Object.entries({ Version: "2016-11-15", ...params })
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&")
  return testCall("ec2", "POST", "https://ec2.us-east-1.amazonaws.com/", {
    region: "us-east-1",
    headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" },
    body: form,
  })
}

describe("the sentence of an AWS approval", () => {
  it.effect("names the credential's account, and on its own the account of a target in another", () =>
    Effect.gen(function* () {
      const own = yield* said("secretsmanager GetSecretValue")
      assert.include(own, `prod/db in account ${awsAccount}`)
      const other = yield* said("secretsmanager GetSecretValue by ARN of another account")
      assert.match(other ?? "", new RegExp(`of account (?!${awsAccount})\\d{12} with the credential of account ${awsAccount}`))
      const object = yield* said("s3 PutObject public-read with owner and KMS key")
      assert.isDefined(object)
      assert.notInclude(object ?? "", "account unknown")
    }),
  )

  it.effect("keeps bucket, key, instance IDs, and distinguishing facts on ungrantable and multi-action calls", () =>
    Effect.gen(function* () {
      // Unowned S3 PutObject (no x-amz-expected-bucket-owner -> ungrantable) still names bucket, key, and overwrite mode.
      const unownedPut = yield* saidCall(
        testCall("s3", "PUT", "https://logs.s3.us-east-1.amazonaws.com/reports/a.json", {
          region: "us-east-1",
          body: "{}",
        }),
      )
      assert.include(unownedPut ?? "", "bucket logs (account unknown), key reports/a.json")
      assert.include(unownedPut ?? "", "may replace")

      // createsOnly PutObject distinguishes If-None-Match: * from overwrite puts.
      const createOnlyPut = yield* saidCall(
        testCall("s3", "PUT", "https://logs.s3.us-east-1.amazonaws.com/reports/a.json", {
          region: "us-east-1",
          headers: { "x-amz-expected-bucket-owner": awsAccount, "if-none-match": "*" },
          body: "{}",
        }),
      )
      assert.include(createOnlyPut ?? "", "creates only")
      assert.notInclude(createOnlyPut ?? "", "may replace")

      // DeleteObject with BypassGovernanceRetention + versionId (ungrantable) names bucket, key, permanent version, and governance bypass.
      const bypassDel = yield* saidCall(
        testCall("s3", "DELETE", "https://logs.s3.us-east-1.amazonaws.com/reports/a.json?versionId=v42", {
          region: "us-east-1",
          headers: { "x-amz-expected-bucket-owner": awsAccount, "x-amz-bypass-governance-retention": "true" },
        }),
      )
      assert.include(bypassDel ?? "", "bucket logs, key reports/a.json")
      assert.include(bypassDel ?? "", "version v42, permanent")
      assert.include(bypassDel ?? "", "bypassing governance retention")

      // DeleteObject without versionId does not show permanent version text.
      const markerDel = yield* saidCall(
        testCall("s3", "DELETE", "https://logs.s3.us-east-1.amazonaws.com/reports/a.json", {
          region: "us-east-1",
          headers: { "x-amz-expected-bucket-owner": awsAccount },
        }),
      )
      assert.notInclude(markerDel ?? "", "permanent")

      // BatchGetSecretValue with Filters (ungrantable) still names secret *.
      const filteredSecrets = yield* saidCall(
        testCall("secretsmanager", "POST", "https://secretsmanager.us-east-1.amazonaws.com/", {
          region: "us-east-1",
          headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": "secretsmanager.BatchGetSecretValue" },
          body: JSON.stringify({ Filters: [{ Key: "name", Values: ["prod/"] }] }),
        }),
      )
      assert.include(filteredSecrets ?? "", `secret * in account ${awsAccount}`)

      // SSM GetParameter distinguishes WithDecryption and parameterVersion.
      const decParam = yield* saidCall(
        testCall("ssm", "POST", "https://ssm.us-east-1.amazonaws.com/", {
          region: "us-east-1",
          headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": "AmazonSSM.GetParameter" },
          body: JSON.stringify({ Name: "/app/db:3", WithDecryption: true }),
        }),
      )
      assert.include(decParam ?? "", "parameter /app/db")
      assert.include(decParam ?? "", "with decryption")
      assert.include(decParam ?? "", "version 3")

      const plainParam = yield* saidCall(
        testCall("ssm", "POST", "https://ssm.us-east-1.amazonaws.com/", {
          region: "us-east-1",
          headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": "AmazonSSM.GetParameter" },
          body: JSON.stringify({ Name: "/app/db" }),
        }),
      )
      assert.notInclude(plainParam ?? "", "with decryption")

      // Multi-action calls: DeleteObjects, CopyObject, and 2-instance TerminateInstances.
      const delMany = yield* saidCall(
        testCall("s3", "POST", "https://logs.s3.us-east-1.amazonaws.com/?delete", {
          region: "us-east-1",
          headers: { "content-type": "application/xml" },
          body: "<Delete><Object><Key>a.json</Key></Object><Object><Key>b.json</Key></Object></Delete>",
        }),
      )
      assert.include(delMany ?? "", "bucket logs (account unknown)")
      assert.include(delMany ?? "", "2 keys (a.json, b.json)")

      const copyObj = yield* saidCall(
        testCall("s3", "PUT", "https://dest.s3.us-east-1.amazonaws.com/out.json", {
          region: "us-east-1",
          headers: { "x-amz-copy-source": "/src/in.json" },
        }),
      )
      assert.include(copyObj ?? "", "bucket dest (account unknown), key out.json from bucket src (account unknown), key in.json")

      const termTwo = yield* saidCall(ec2Call({ Action: "TerminateInstances", "InstanceId.1": "i-111", "InstanceId.2": "i-222" }))
      assert.include(termTwo ?? "", "2 instances (i-111, i-222)")

      // DryRun=true on EC2 surfaces dry run when read is set to ask.
      const askReads: AwsPolicy = { ...awsPolicy, rules: [...awsPolicy.rules, { action: "read", account: awsAccount, mode: "ask" }] }
      const dryRun = yield* saidCall(ec2Call({ Action: "TerminateInstances", "InstanceId.1": "i-111", DryRun: "true" }), askReads)
      assert.include(dryRun ?? "", "instance i-111")
      assert.include(dryRun ?? "", "dry run")
    }),
  )

  it.effect("names the owner scro confirmed on S3 as the account of a bucket, and an upload grant's reach", () =>
    Effect.gen(function* () {
      const intent = yield* intentFor(testCall("s3", "POST", "https://logs.s3.us-east-1.amazonaws.com/reports/a.bin?uploads", { region: "us-east-1" }))
      assert.include(sentenceText(awsApprovalPages.requestSentence?.(intent) ?? []), "account unknown")
      const confirmed = { ...intent, documents: [{ key: "lookup:0:bucket-owner", label: "Owner", document: awsAccount }] }
      assert.notInclude(sentenceText(awsApprovalPages.requestSentence?.(confirmed) ?? []), "account unknown")
      assert.deepStrictEqual(
        awsApprovalPages.grantOffer(awsPolicy, confirmed)?.choices.map((c) => c.label),
        ["Upload or replace this object, in one call or in parts", `Upload or replace any key under s3://logs/reports/ in bucket owner account ${awsAccount}`],
      )
    }),
  )

  it.effect("surfaces S3 key chips (including object.delete) and EC2 target chips", () =>
    Effect.gen(function* () {
      const delIntent = yield* intentFor(
        testCall("s3", "DELETE", "https://logs.s3.us-east-1.amazonaws.com/reports/a.json", {
          region: "us-east-1",
          headers: { "x-amz-expected-bucket-owner": awsAccount },
        }),
      )
      assert.deepStrictEqual(awsTargetChips(delIntent), [
        { tone: "a", label: "Bucket", text: "logs" },
        { tone: "a", label: "Path", text: "reports/a.json" },
        { tone: "b", label: "Region", text: "us-east-1" },
        { tone: "c", label: "Operation", text: "DeleteObject" },
      ])

      const sgIntent = yield* intentFor(
        ec2Call({ Action: "AuthorizeSecurityGroupIngress", GroupId: "sg-1", IpProtocol: "tcp", FromPort: "443", ToPort: "443", CidrIp: "10.0.0.0/8" }),
      )
      assert.deepStrictEqual(awsTargetChips(sgIntent), [
        { tone: "a", label: "Security group", text: "sg-1" },
        { tone: "b", label: "Region", text: "us-east-1" },
        { tone: "c", label: "Operation", text: "AuthorizeSecurityGroupIngress" },
      ])

      const snapIntent = yield* intentFor(ec2Call({ Action: "CreateSnapshot", VolumeId: "vol-1" }))
      assert.deepStrictEqual(awsTargetChips(snapIntent), [
        { tone: "a", label: "Volume", text: "vol-1" },
        { tone: "b", label: "Region", text: "us-east-1" },
        { tone: "c", label: "Operation", text: "CreateSnapshot" },
      ])

      const keyIntent = yield* intentFor(
        ec2Call({ Action: "ImportKeyPair", KeyName: "dev-key", PublicKeyMaterial: Base64.encode(new TextEncoder().encode("ssh-ed25519 AAAA test")) }),
      )
      assert.deepStrictEqual(awsTargetChips(keyIntent), [
        { tone: "a", label: "Key pair", text: "dev-key" },
        { tone: "b", label: "Region", text: "us-east-1" },
        { tone: "c", label: "Operation", text: "ImportKeyPair" },
      ])

      const tagIntent = yield* intentFor(
        ec2Call({ Action: "CreateTags", "ResourceId.1": "i-1", "ResourceId.2": "vol-2", "Tag.1.Key": "env", "Tag.1.Value": "dev" }),
      )
      assert.deepStrictEqual(awsTargetChips(tagIntent), [
        { tone: "a", label: "Resource", text: "i-1, vol-2" },
        { tone: "b", label: "Region", text: "us-east-1" },
        { tone: "c", label: "Operation", text: "CreateTags" },
      ])
    }),
  )
})
