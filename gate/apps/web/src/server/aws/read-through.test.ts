// aws-gate.md §8 (5b step 9): the AWS lookups through the proxy process's
// fetch listener, as `test/fake-aws-proxy.ts` checks them against the fetch
// lists scro ships and the encoding the proxy takes.
import { AuthorizeRequest, authorizeRequestBody, sha256 } from "@scro/core"
import {
  awsCallerAccount,
  awsFetchOperations,
  awsFetchPaths,
  awsFetchSubresources,
  type AwsCallAction,
  type AwsLookupRequest,
  AwsResolver,
  awsDefaultPolicy,
  type AwsPolicy,
  classifyAwsWithLookups,
} from "@scro/core/aws"
import { assert, describe, it } from "@effect/vitest"
import { ConfigProvider, Duration, Effect, Layer, Redacted, Result, Schema } from "effect"
import { Base64Url, Hex } from "effect/encoding"
import { captured } from "../../../../../packages/core/src/aws/read/test-call"
import type { ReadableCall } from "../../../../../packages/core/src/aws/read"
import { type AwsReply, fakeAwsProxy, fakeProxyStamp, floored, type ForwardedLookup, neverFetch, shippedAwsLists } from "../../../test/fake-aws-proxy"
import { brokerSecret } from "../../../test/harness"
import { WebConfig } from "../config"
import { awsResolverFromConfig, brokerAwsResolver } from "./read-through"

const account = "123456789012"
const policy: AwsPolicy = { ...awsDefaultPolicy, credentials: [{ credential: "aws-main", account }] }

const authorize = (c: ReadableCall) =>
  Effect.map(sha256(authorizeRequestBody(c)), (hash) =>
    Schema.decodeUnknownSync(AuthorizeRequest)({
      ...c,
      request_id: "req_1",
      gate: "aws",
      agent_id: "laptop",
      agent_addr: "192.0.2.10",
      credential_ids: ["aws-main"],
      credential_stamps: { "aws-main": fakeProxyStamp },
      body_sha256: Hex.encode(hash),
    }),
  )

const xml = (operation: string, result: string) =>
  `<${operation}Response xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><${operation}Result>${result}</${operation}Result><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></${operation}Response>`
const doc = (d: object) => encodeURIComponent(JSON.stringify(d))
const allowDoc = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "*" }] }

/** AWS behind the fake proxy: one answer per operation, a 404 `NoSuchEntity` for the rest. */
const aws =
  (answers: Readonly<Record<string, string>>) =>
  (lookup: ForwardedLookup): AwsReply => {
    const body = answers[lookup.operation]
    return body === undefined ? { status: 404, body: "<ErrorResponse><Error><Code>NoSuchEntity</Code></Error></ErrorResponse>" } : { status: 200, body }
  }

const lookUp = (url: string, c: ReadableCall) =>
  Effect.gen(function* () {
    const resolver = brokerAwsResolver({ target: { _tag: "Tcp", url: new URL(`${url}/v1/fetch`) }, secret: Redacted.make(brokerSecret), timeout: Duration.seconds(5) })
    const call = yield* authorize(c)
    const classified = yield* Effect.result(Effect.provideService(classifyAwsWithLookups(call, policy), AwsResolver, resolver))
    return Result.getOrThrow(classified).actions
  })

const lookupOf = (actions: ReadonlyArray<AwsCallAction>, name: string) => actions.find((a) => a.action === name)?.lookup

describe("the AWS fetch lists scro ships", () => {
  it("are exactly the lookups' operations, paths and subresources, with no fetch queries", () => {
    const lists = shippedAwsLists()
    assert.deepStrictEqual(lists.operations, awsFetchOperations)
    assert.deepStrictEqual(lists.paths, awsFetchPaths)
    assert.deepStrictEqual(lists.subresources, awsFetchSubresources)
    assert.strictEqual(lists.queries, undefined)
  })
})

describe("the AWS lookups through the proxy process", () => {
  it.live("each §8 lookup passes the proxy's checks and reads its answer", () =>
    Effect.gen(function* () {
      const trust = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Principal: { Service: "bedrock.amazonaws.com" }, Action: "sts:AssumeRole" }] }
      const { proxy, url } = yield* fakeAwsProxy(
        aws({
          "iam:GetPolicy": xml("GetPolicy", "<Policy><DefaultVersionId>v1</DefaultVersionId></Policy>"),
          "iam:GetPolicyVersion": xml("GetPolicyVersion", `<PolicyVersion><Document>${doc(allowDoc)}</Document></PolicyVersion>`),
          "iam:GetRole": xml("GetRole", `<Role><AssumeRolePolicyDocument>${doc(trust)}</AssumeRolePolicyDocument></Role>`),
          "iam:ListAttachedRolePolicies": xml("ListAttachedRolePolicies", "<IsTruncated>false</IsTruncated><AttachedPolicies/>"),
          "iam:ListRolePolicies": xml("ListRolePolicies", "<IsTruncated>false</IsTruncated><PolicyNames/>"),
          "s3:?policy": JSON.stringify(allowDoc),
          "s3:?acl": '<AccessControlPolicy><Owner><ID>o1</ID></Owner><AccessControlList></AccessControlList></AccessControlPolicy>',
          "s3:?publicAccessBlock": "<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls></PublicAccessBlockConfiguration>",
          "secretsmanager:GetResourcePolicy": '{"Name":"prod/db"}',
          "bedrock:GET /logging/modelinvocations": "{}",
        }),
      )
      const looked = [
        ["iam DetachRolePolicy", "iam.policy_revoke"],
        ["bedrock CreateModelCustomizationJob", "iam.pass_role"],
        ["s3 PutBucketPolicy", "bucket.policy_write"],
        ["s3 PutBucketAcl", "bucket.acl_write"],
        ["s3 PutPublicAccessBlock", "bucket.public_access_write"],
        ["secretsmanager PutResourcePolicy naming any principal", "secret.policy_write"],
        ["bedrock PutModelInvocationLoggingConfiguration", "bedrock.logging_write"],
      ]
      for (const [name, action] of looked) {
        const actions = yield* lookUp(url, captured(name ?? ""))
        assert.strictEqual(lookupOf(actions, action ?? "")?._tag, "Found", `${name}: ${JSON.stringify(lookupOf(actions, action ?? ""))}`)
      }
      assert.deepStrictEqual(proxy.refused, [])
      assert.deepStrictEqual([...new Set(proxy.forwarded.map((f) => f.operation))].sort(), [
        "bedrock:GET /logging/modelinvocations",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "iam:GetRole",
        "iam:ListAttachedRolePolicies",
        "iam:ListRolePolicies",
        "s3:?acl",
        "s3:?policy",
        "s3:?publicAccessBlock",
        "secretsmanager:GetResourcePolicy",
      ])
      assert.isTrue(proxy.forwarded.every((f) => f.credential === "aws-main"))
      // spar-13 §3.2: every S3 read names the credential's account as the bucket's owner, and nothing else does.
      assert.deepStrictEqual(
        proxy.forwarded.map((f) => [f.operation.startsWith("s3:"), f.expectedBucketOwner]).filter(([s3, owner]) => s3 || owner !== undefined),
        proxy.forwarded.filter((f) => f.operation.startsWith("s3:")).map(() => [true, account]),
      )
    }),
  )

  it.live("an S3 read of a bucket another account owns fails: AWS refuses the expected owner", () =>
    Effect.gen(function* () {
      const { proxy, url } = yield* fakeAwsProxy((lookup) =>
        lookup.expectedBucketOwner === "210987654321" ? { status: 200, body: JSON.stringify(allowDoc) } : { status: 403, body: "<Error><Code>AccessDenied</Code></Error>" },
      )
      assert.strictEqual(lookupOf(yield* lookUp(url, captured("s3 PutBucketPolicy")), "bucket.policy_write")?._tag, "Failed")
      assert.deepStrictEqual(proxy.forwarded.map((f) => f.expectedBucketOwner), [account])
      assert.deepStrictEqual(proxy.refused, [])
    }),
  )

  it.live("a relayed 404 is none only by the row's code; a proxy refusal fails the lookup", () =>
    Effect.gen(function* () {
      const replies: Array<AwsReply> = [
        { status: 404, body: "<Error><Code>NoSuchBucketPolicy</Code></Error>" },
        { status: 404, body: "<Error><Code>NoSuchBucket</Code></Error>" },
        { proxyStatus: 429, error: "fetch GET budget exhausted" },
        { proxyStatus: 503, error: "vault locked" },
        { proxyStatus: 502, error: "upstream answer withheld" },
      ]
      const { url } = yield* fakeAwsProxy(() => replies.shift() ?? { proxyStatus: 500, error: "no reply" })
      const tags = []
      for (let i = 0; i < 5; i++) tags.push(lookupOf(yield* lookUp(url, captured("s3 PutBucketPolicy")), "bucket.policy_write")?._tag)
      assert.deepStrictEqual(tags, ["Found", "Failed", "Failed", "Failed", "Failed"])
    }),
  )

  it.live("the account check is GetCallerIdentity at the regional STS host", () =>
    Effect.gen(function* () {
      const { proxy, url } = yield* fakeAwsProxy((lookup) =>
        lookup.operation === "sts:GetCallerIdentity"
          ? { status: 200, body: `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>${account}</Account></GetCallerIdentityResult></GetCallerIdentityResponse>` }
          : { proxyStatus: 403, error: "operation is not in the gate's fetch operations" },
      )
      const resolver = brokerAwsResolver({ target: { _tag: "Tcp", url: new URL(`${url}/v1/fetch`) }, secret: Redacted.make(brokerSecret), timeout: Duration.seconds(5) })
      const found = yield* Effect.provideService(awsCallerAccount("aws-main", "eu-west-1"), AwsResolver, resolver)
      assert.deepStrictEqual(found, { account, stamp: fakeProxyStamp })
      assert.deepStrictEqual(proxy.forwarded.map((f) => [f.url, f.body]), [["https://sts.eu-west-1.amazonaws.com/", "Action=GetCallerIdentity&Version=2011-06-15"]])
      // An answer without a credential stamp, or with one that is not 32 lower-case hex characters, fails the check.
      for (const stamp of [undefined, "C0".repeat(16), "c0"]) {
        proxy.stamp = stamp
        assert.isTrue(Result.isFailure(yield* Effect.result(Effect.provideService(awsCallerAccount("aws-main", "eu-west-1"), AwsResolver, resolver))))
      }
    }),
  )
})

/** Sends one envelope to the fake proxy and returns its status. */
const send = (url: string, envelope: Record<string, string>) =>
  Effect.promise(() =>
    fetch(`${url}/v1/fetch`, {
      method: "POST",
      headers: { authorization: `Bearer ${brokerSecret}`, "content-type": "application/json" },
      body: JSON.stringify(envelope),
    }).then((response) => response.status),
  )

describe("the fake proxy refuses what the proxy process refuses", () => {
  const form = (body: string) => ({ credential_id: "aws-main", method: "POST", url: "https://iam.amazonaws.com/", body_b64: Base64Url.encode(body) })

  it.live("a + or raw : in a value, an escaped name, a never-listed operation, %2F or a key on a bucket subresource", () =>
    Effect.gen(function* () {
      const { proxy, url } = yield* fakeAwsProxy(() => ({ status: 200, body: "" }))
      const statuses = [
        yield* send(url, form("Action=GetRole&Version=2010-05-08&RoleName=a+b")),
        yield* send(url, form(new URLSearchParams({ Action: "GetRole", Version: "2010-05-08", RoleName: "a b" }).toString())),
        yield* send(url, form("Action=GetPolicy&Version=2010-05-08&PolicyArn=arn:aws:iam::aws:policy/X")),
        yield* send(url, form("Act%69on=GetRole&Version=2010-05-08")),
        yield* send(url, form("Action=CreateAccessKey&Version=2010-05-08")),
        yield* send(url, { credential_id: "aws-main", method: "GET", url: "https://s3.us-east-1.amazonaws.com/b/a%2Fb?acl" }),
        yield* send(url, { credential_id: "aws-main", method: "GET", url: "https://s3.us-east-1.amazonaws.com/b/k?policy" }),
        yield* send(url, { credential_id: "aws-main", method: "GET", url: "https://s3.us-east-1.amazonaws.com/b?torrent" }),
        yield* send(url, form("Action=GetRole&Version=2010-05-08&RoleName=a%20b")),
      ]
      assert.deepStrictEqual(statuses, [400, 400, 400, 400, 403, 400, 403, 403, 200])
      assert.strictEqual(proxy.forwarded.length, 1)
    }),
  )

  it("ships fetch lists the proxy's floor lets serve start with: no never_fetch operation, and only reads", () => {
    assert.isAbove(neverFetch.length, 0)
    assert.deepStrictEqual(shippedAwsLists().operations.filter(floored), [])
  })

  it.live("refuses each never_fetch operation the proxy's vectors name, whatever the lists say", () =>
    Effect.gen(function* () {
      const { proxy, url } = yield* fakeAwsProxy(() => ({ status: 200, body: "" }))
      const hosts: Readonly<Record<string, { readonly host: string; readonly target?: string; readonly version?: string }>> = {
        secretsmanager: { host: "secretsmanager.us-east-1.amazonaws.com", target: "secretsmanager" },
        ssm: { host: "ssm.us-east-1.amazonaws.com", target: "AmazonSSM" },
        sts: { host: "sts.us-east-1.amazonaws.com", version: "2011-06-15" },
      }
      for (const entry of neverFetch) {
        const [model = "", op = ""] = entry.split(":")
        // EC2 is not a query or json fetch service, so CheckFetchOperation refuses it before the floor check.
        if (model === "ec2") continue
        const row = hosts[model]
        if (row === undefined) return assert.fail(`no host for ${entry}`)
        const status = yield* send(
          `${url}`,
          row.target === undefined
            ? { credential_id: "aws-main", method: "POST", url: `https://${row.host}/`, body_b64: Base64Url.encode(`Action=${op}&Version=${row.version ?? ""}`) }
            : { credential_id: "aws-main", method: "POST", url: `https://${row.host}/`, body_b64: Base64Url.encode("{}"), x_amz_target: `${row.target}.${op}` },
        )
        assert.strictEqual(status, 403, entry)
      }
      assert.deepStrictEqual(new Set(proxy.refused.map((r) => r.error)), new Set(["operation is on the proxy's floor"]))
      assert.strictEqual(proxy.forwarded.length, 0)
    }),
  )
})

describe("the fake proxy's expected_bucket_owner (seam §2, C80)", () => {
  it.live("takes 12 digits on an S3 subresource GET and refuses it malformed or on any other fetch", () =>
    Effect.gen(function* () {
      const { proxy, url } = yield* fakeAwsProxy(() => ({ status: 200, body: "{}" }))
      const s3 = { credential_id: "aws-main", method: "GET", url: "https://s3.us-east-1.amazonaws.com/my-bucket?policy" }
      assert.strictEqual(yield* send(url, { ...s3, expected_bucket_owner: account }), 200)
      assert.strictEqual(yield* send(url, { ...s3, expected_bucket_owner: "12345678901" }), 400)
      assert.strictEqual(
        yield* send(url, { credential_id: "aws-main", method: "GET", url: "https://bedrock.us-east-1.amazonaws.com/logging/modelinvocations", expected_bucket_owner: account }),
        400,
      )
      assert.deepStrictEqual(proxy.forwarded.map((f) => f.expectedBucketOwner), [account])
    }),
  )
})

describe("the live resolver's settings", () => {
  const resolverFrom = (env: Record<string, string>) =>
    awsResolverFromConfig.pipe(Effect.provide(WebConfig.layer.pipe(Layer.provide(ConfigProvider.layer(ConfigProvider.fromEnv({ env }))))))

  it.live("reads through SCRO_GATE_PROXY_FETCH_URL with the seam secret, and fails every lookup without them", () =>
    Effect.gen(function* () {
      const { proxy, url } = yield* fakeAwsProxy(() => ({ status: 200, body: JSON.stringify(allowDoc) }))
      const request: AwsLookupRequest = { operation: "s3:GetBucketPolicy", method: "GET", url: "https://s3.us-east-1.amazonaws.com/b?policy" }
      const live = yield* resolverFrom({ SCRO_GATE_PROXY_FETCH_URL: url, SCRO_GATE_SEAM_SECRET: brokerSecret })
      assert.strictEqual((yield* live.fetch("aws-main", request)).status, 200)
      const unset = yield* resolverFrom({})
      assert.isTrue(Result.isFailure(yield* Effect.result(unset.fetch("aws-main", request))))
      assert.strictEqual(proxy.forwarded.length, 1)
    }),
  )
})
