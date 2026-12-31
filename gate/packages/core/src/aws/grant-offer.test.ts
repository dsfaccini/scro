/**
 * What an AWS approval offers and what the signed grant then covers, through
 * the real path: classify with lookups, evaluate, build the intent, offer,
 * check the signed scope, cover. No offered width may be dead on arrival:
 * each must cover a repeat of the request it came from.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { Base64Url, Hex } from "effect/encoding"
import { AuthorizeRequest, authorizeRequestBody } from "../authorize-request"
import { sha256, utf8 } from "../digest"
import { canonicalJson } from "../intent"
import { decodeRenderModel } from "../render-model"
import { type AwsActionName, awsActionNames, awsActions, ec2GrantActions } from "./actions"
import { classifyAwsCall } from "./classify"
import { type AwsGrant, awsGrantContains, awsGrantCovers, AwsGrantScope, awsGrantScopeFor, type AwsGrantWidth, checkedAwsGrant } from "./grant"
import { type AwsIntent, awsIntentSignedActions, buildAwsIntent, gatherAwsIntent } from "./intent"
import { type AwsLookupAnswer, type AwsLookupRequest, AwsResolver, classifyAwsWithLookups } from "./lookup"
import { type AwsCallAction, awsDefaultPolicy, type AwsPolicy, evaluateAws } from "./policy"
import { awsApprovalContext, awsAskedAction, awsGrantOffer, awsNoGrantReason, awsPresenter } from "./present"
import { awsRecheckDifference } from "./recheck"
import type { ReadableCall } from "./read"
import { call as testCall, captured, capturedRequests } from "./read/test-call"

const account = "123456789012"
const other = "210987654321"
const now = 1_800_000_000_000
const stamp = "5a".repeat(16)
const credentials = [{ credential: "aws-main", account }]
/** Every unlocked action asks, so each grantable one reaches an offer. */
const policy: AwsPolicy = {
  ...awsDefaultPolicy,
  credentials,
  rules: awsActionNames.filter((name) => !awsActions[name].locked).map((action) => ({ action, mode: "ask" as const })),
}

const acl =
  '<AccessControlPolicy><Owner><ID>o1</ID></Owner><AccessControlList><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser"><ID>o1</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant></AccessControlList></AccessControlPolicy>'
const answer = (status: number, body: string): AwsLookupAnswer => ({ status, body: utf8(body), stamp })
const refused = answer(403, "<Error><Code>AccessDenied</Code></Error>")
/** S3 with every bucket in `owner`'s account: another expected owner is refused. */
const s3Of = (owner: string) => (request: AwsLookupRequest) =>
  request.operation === "s3:GetBucketAcl" && request.expectedBucketOwner === owner ? answer(200, acl) : refused

type Aws = (request: AwsLookupRequest) => AwsLookupAnswer

const authorize = (c: ReadableCall) =>
  Effect.map(sha256(authorizeRequestBody(c)), (hash) =>
    Schema.decodeUnknownSync(AuthorizeRequest)({
      ...c,
      request_id: "req_1",
      gate: "aws",
      agent_id: "laptop",
      agent_addr: "192.0.2.10",
      credential_ids: ["aws-main"],
      credential_stamps: { "aws-main": stamp },
      body_sha256: Hex.encode(hash),
    }),
  )

interface Asked {
  readonly intent: AwsIntent
  readonly actions: ReadonlyArray<AwsCallAction>
  readonly seen: ReadonlyArray<AwsLookupRequest>
}

/** One request to the point where its approval opens. */
const ask = (c: ReadableCall, aws: Aws = s3Of(account), p: AwsPolicy = policy): Effect.Effect<Asked> =>
  Effect.gen(function* () {
    const seen: Array<AwsLookupRequest> = []
    const resolver = AwsResolver.of({
      fetch: (_id, request) =>
        Effect.sync(() => {
          seen.push(request)
          return aws(request)
        }),
    })
    const call = yield* authorize(c)
    const classified = Result.getOrThrow(yield* Effect.result(Effect.provideService(classifyAwsWithLookups(call, p), AwsResolver, resolver)))
    const decision = evaluateAws(p, { agentId: "laptop", actions: classified.actions })
    const gathered = yield* gatherAwsIntent(call, decision, p)
    const intent = buildAwsIntent({ call, url: classified.url, decision, gathered, credential: { id: "aws-main", account, stamp }, bodyHmac: "00".repeat(32) })
    return { intent, actions: classified.actions, seen }
  })

const asked = (a: Asked): AwsCallAction => {
  const only = awsAskedAction(a.intent)
  const live = a.actions.find((x) => x.action === only?.action)
  if (live === undefined) throw new Error("not one asked action")
  return live
}

const widths = (a: Asked, p: AwsPolicy = policy) => awsGrantOffer(p, a.intent)?.choices.map((c) => c.width) ?? []

/** The grant the person signs at `width` on this approval, through the server's check. */
const sign = (a: Asked, width: AwsGrantWidth): AwsGrant => {
  const action = awsAskedAction(a.intent)
  if (action === undefined) throw new Error("not one asked action")
  const scope = Result.getOrThrow(awsGrantScopeFor(policy, { agentId: "laptop", action, limit: { minutes: 10, uses: 5 }, width }))
  const text = Result.getOrThrow(canonicalJson(scope))
  Result.getOrThrow(checkedAwsGrant(policy, { agentId: "laptop", action }, scope, text))
  return { id: "g1", scope: Schema.decodeUnknownSync(AwsGrantScope)(JSON.parse(text)), createdAt: now, used: 0 }
}

const covers = (grant: AwsGrant, a: Asked) => awsGrantCovers(policy, grant, { agentId: "laptop", action: asked(a), now })

const s3 = (method: string, target: string, headers: Record<string, string> = {}, body = "") =>
  testCall("s3", method, `https://my-bucket.s3.us-east-1.amazonaws.com/${target}`, { headers, body })
const create = (key: string) => s3("POST", `${key}?uploads`)
const part = (key: string, n: number) => s3("PUT", `${key}?partNumber=${n}&uploadId=u1`)
const complete = (key: string) =>
  s3("POST", `${key}?uploadId=u1`, {}, "<CompleteMultipartUpload><Part><ETag>e</ETag><PartNumber>1</PartNumber></Part></CompleteMultipartUpload>")
const abort = (key: string) => s3("DELETE", `${key}?uploadId=u1`)
const put = (key: string) => s3("PUT", key)

const ec2 = (params: Readonly<Record<string, string>>, region = "us-east-1"): ReadableCall => ({
  method: "POST",
  url: `https://ec2.${region}.amazonaws.com/`,
  headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" },
  body_b64: Base64Url.encode(
    utf8(
      Object.entries({ Version: "2016-11-15", ...params })
        .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
        .join("&"),
    ),
  ),
  body_truncated: false,
  signing: { service: "ec2", region, service_model: "ec2" },
})

const run = { Action: "RunInstances", ImageId: "ami-1", InstanceType: "t3.micro", MinCount: "1", MaxCount: "1", SubnetId: "subnet-1" }
const ingress = (cidr: string) => ({
  Action: "AuthorizeSecurityGroupIngress",
  GroupId: "sg-1",
  "IpPermissions.1.IpProtocol": "tcp",
  "IpPermissions.1.FromPort": "22",
  "IpPermissions.1.ToPort": "22",
  "IpPermissions.1.IpRanges.1.CidrIp": cidr,
})
/** A CreateTags of `count` tags, each of value `value`. */
const manyTags = (value: string, count: number): Readonly<Record<string, string>> => ({
  Action: "CreateTags",
  "ResourceId.1": "i-1",
  ...Object.fromEntries(Array.from({ length: count }, (_, i) => [[`Tag.${i + 1}.Key`, `k${i}`], [`Tag.${i + 1}.Value`, value]]).flat()),
})
const ec2Calls: Readonly<Record<string, ReadableCall>> = {
  "ec2.data_read": ec2({ Action: "GetConsoleOutput", InstanceId: "i-1" }),
  "ec2.instance_write": ec2(run),
  "ec2.network_write": ec2(ingress("10.0.0.0/8")),
  "ec2.storage_write": ec2({ Action: "AttachVolume", InstanceId: "i-1", VolumeId: "vol-1", Device: "/dev/sdf" }),
  "ec2.tag_write": ec2({ Action: "CreateTags", "ResourceId.1": "i-1", "Tag.1.Key": "Name", "Tag.1.Value": "web" }),
}

describe("no offered grant is dead on arrival", () => {
  it.effect("each offered width, once signed, covers a repeat of its own request", () =>
    Effect.gen(function* () {
      const calls: ReadonlyArray<readonly [string, ReadableCall]> = [
        ...capturedRequests.map((r) => [r.name, captured(r.name)] as const).filter(([, c]) => Result.isSuccess(classifyAwsCall(c))),
        ...Object.entries(ec2Calls),
        ...[create, complete, abort, put, (key: string) => part(key, 1)].map((of, i) => [`upload ${i}`, of("dir/file.bin")] as const),
      ]
      const offered = new Set<AwsActionName>()
      for (const [name, c] of calls) {
        const first = yield* ask(c)
        const offer = widths(first)
        if (offer.length === 0) continue
        const again = yield* ask(c)
        offered.add(asked(first).action)
        for (const width of ["exact", "keyPrefix", "exactAnyOp", "exactAnyRegion", "baseModel", "baseModelAnyRegion", "anyModel", "anyModelAnyRegion"] as const) {
          if (!offer.includes(width)) continue
          const grant = sign(first, width)
          assert.isTrue(covers(grant, again), `${name} at ${width}`)
          assert.isTrue(awsGrantContains(grant.scope, grant.scope), `${name} at ${width} contains itself`)
        }
      }
      // An action with a cap that no request here reaches an offer for would pass unseen.
      assert.deepStrictEqual([...offered].sort(), awsActionNames.filter((name) => awsActions[name].grantCap !== "none").toSorted())
    }),
  )
})

describe("an S3 upload grant (C-aws-s3-upload-grants)", () => {
  it.effect("one grant covers the whole multipart upload the CLI sends, with no expected owner in any call", () =>
    Effect.gen(function* () {
      const opened = yield* ask(create("dir/file.bin"))
      assert.deepStrictEqual(widths(opened), ["exact", "keyPrefix"])
      assert.deepStrictEqual(
        opened.seen.map((r) => [r.operation, r.url, r.expectedBucketOwner]),
        [["s3:GetBucketAcl", "https://s3.us-east-1.amazonaws.com/my-bucket?acl", account]],
      )
      const exact = sign(opened, "exact")
      assert.strictEqual(exact.scope.operationMatch, "upload")
      for (const c of [create, complete, abort, put, (key: string) => part(key, 7)]) {
        assert.isTrue(covers(exact, yield* ask(c("dir/file.bin"))))
        assert.isFalse(covers(exact, yield* ask(c("dir/other.bin"))))
      }
      const prefix = sign(opened, "keyPrefix")
      assert.isTrue(covers(prefix, yield* ask(part("dir/other.bin", 1))))
      assert.isFalse(covers(prefix, yield* ask(part("elsewhere/other.bin", 1))))
      assert.isTrue(awsGrantContains(prefix.scope, exact.scope))
      assert.isFalse(awsGrantContains(exact.scope, prefix.scope))
      const subPrefix = sign(yield* ask(create("dir/sub/file.bin")), "keyPrefix")
      const otherPrefix = sign(yield* ask(create("other/file.bin")), "keyPrefix")
      assert.isTrue(awsGrantContains(prefix.scope, subPrefix.scope))
      assert.isFalse(awsGrantContains(subPrefix.scope, prefix.scope))
      assert.isFalse(awsGrantContains(prefix.scope, otherPrefix.scope))
      assert.isFalse(awsGrantContains(otherPrefix.scope, prefix.scope))
    }),
  )

  it.effect("covers no other object.put call, and no read or delete", () =>
    Effect.gen(function* () {
      const grant = sign(yield* ask(create("dir/file.bin")), "exact")
      const tagging = s3("PUT", "dir/file.bin?tagging", {}, "<Tagging><TagSet><Tag><Key>a</Key><Value>b</Value></Tag></TagSet></Tagging>")
      for (const c of [tagging, s3("GET", "dir/file.bin"), s3("DELETE", "dir/file.bin")]) assert.isFalse(covers(grant, yield* ask(c)))
      const tag = sign(yield* ask(tagging), "exact")
      assert.isUndefined(tag.scope.operationMatch)
      assert.isFalse(covers(tag, yield* ask(put("dir/file.bin"))))
      assert.isFalse(awsGrantContains(grant.scope, tag.scope))
    }),
  )

  it.effect("a grant signed for one operation, before uploads matched together, stays on that operation", () =>
    Effect.gen(function* () {
      const { operationMatch: _, ...scope } = sign(yield* ask(put("dir/file.bin")), "exact").scope
      const old: AwsGrant = { id: "g0", scope: Schema.decodeUnknownSync(AwsGrantScope)(scope), createdAt: now, used: 0 }
      assert.isTrue(covers(old, yield* ask(put("dir/file.bin"))))
      assert.isFalse(covers(old, yield* ask(create("dir/file.bin"))))
      const widened = sign(yield* ask(put("dir/file.bin")), "exact").scope
      assert.isTrue(awsGrantContains(widened, old.scope))
      assert.isFalse(awsGrantContains(old.scope, widened))
    }),
  )

  it.effect("a create-only put's grant says so, and covers no call that could replace the object", () =>
    Effect.gen(function* () {
      const opened = yield* ask(s3("PUT", "dir/file.bin", { "if-none-match": "*" }))
      assert.deepStrictEqual(
        awsGrantOffer(policy, opened.intent)?.choices.map((c) => c.label),
        ["Create this object, never replace it", `Create any new key under s3://my-bucket/dir/ in bucket owner account ${account}`],
      )
      for (const c of [put, create, complete]) assert.isFalse(covers(sign(opened, "exact"), yield* ask(c("dir/file.bin"))))
    }),
  )

  it("only an upload scope may match by upload", () => {
    const scope = {
      agentId: "laptop", action: "object.delete", operation: "DeleteObject", account, credential: { id: "aws-main", stamp },
      width: "exact", operationMatch: "upload", targets: {}, facts: {}, limit: { minutes: 1, uses: 1 },
    }  // prettier-ignore
    assert.isTrue(Result.isFailure(Schema.decodeUnknownResult(AwsGrantScope)(scope)))
    assert.isTrue(Result.isFailure(Schema.decodeUnknownResult(AwsGrantScope)({ ...scope, action: "object.put", operation: "PutObjectTagging" })))
  })

  it.effect("another account's bucket gets no grant, and none covers it, also once it changes hands", () =>
    Effect.gen(function* () {
      const foreign = yield* ask(create("dir/file.bin"), s3Of(other))
      assert.deepStrictEqual(widths(foreign), [])
      assert.include(awsNoGrantReason(policy, foreign.intent) ?? "", "could not confirm it with s3:GetBucketAcl")
      assert.isTrue(foreign.intent.facts.some((f) => f.key.endsWith(":no-bucket-owner")))
      const grant = sign(yield* ask(create("dir/file.bin")), "keyPrefix")
      assert.isFalse(covers(grant, foreign))
      const named = yield* ask(s3("PUT", "dir/file.bin", { "x-amz-expected-bucket-owner": other }))
      assert.deepStrictEqual([widths(named), named.seen], [[], []])
      assert.isFalse(covers(grant, named))
    }),
  )

  it.effect("a confirmed owner shows on the approval in place of the unknown-owner finding, and an expected owner needs no lookup", () =>
    Effect.gen(function* () {
      const confirmed = yield* ask(put("dir/file.bin"))
      assert.isFalse(confirmed.intent.facts.some((f) => f.key.endsWith(":no-bucket-owner")))
      assert.deepStrictEqual(confirmed.intent.documents.map((d) => [d.key, d.document]), [["lookup:0:bucket-owner", account]])
      const named = yield* ask(s3("PUT", "dir/file.bin", { "x-amz-expected-bucket-owner": account }))
      assert.deepStrictEqual(named.seen, [])
      assert.isTrue(covers(sign(confirmed, "exact"), named))
      assert.isTrue(covers(sign(named, "exact"), confirmed))
      // The check decides grants alone: an approval of this one request holds whichever way its answer turns.
      const failed = yield* ask(put("dir/file.bin"), () => answer(503, ""))
      assert.deepStrictEqual(widths(failed), [])
      assert.isUndefined(awsRecheckDifference(awsIntentSignedActions(confirmed.intent), failed.actions))
      assert.isUndefined(awsRecheckDifference(awsIntentSignedActions(failed.intent), confirmed.actions))
      assert.isFalse(covers(sign(confirmed, "exact"), failed))
    }),
  )

  it.effect("checks no owner where no grant could follow: many keys, or a cap of none", () =>
    Effect.gen(function* () {
      const many = testCall("s3", "POST", "https://my-bucket.s3.us-east-1.amazonaws.com/?delete", {
        body: "<Delete><Object><Key>a</Key></Object><Object><Key>b</Key></Object></Delete>",
      })
      assert.deepStrictEqual((yield* ask(many)).seen, [])
      assert.deepStrictEqual((yield* ask(put("a/b"), s3Of(account), { ...policy, grantCaps: [{ action: "object.put", cap: "none" }] })).seen, [])
      // The S3 owner rule for rules stands: a confirmed owner turns no ask into an allow.
      const allowing: AwsPolicy = { ...awsDefaultPolicy, credentials, rules: [...awsDefaultPolicy.rules, { action: "object.put", when: { bucket: "my-bucket" }, mode: "allow" }] }
      const ruled = yield* ask(put("a/b"), s3Of(account), allowing)
      assert.strictEqual(evaluateAws(allowing, { agentId: "laptop", actions: ruled.actions }).mode, "ask")
    }),
  )
})

describe("an EC2 grant (C-aws-ec2-grant-settings)", () => {
  it.effect("covers a repeat with a fresh client token, and no other setting or region", () =>
    Effect.gen(function* () {
      const opened = yield* ask(ec2({ ...run, ClientToken: "t1" }))
      assert.deepStrictEqual(widths(opened), ["exact"])
      const grant = sign(opened, "exact")
      assert.isTrue(covers(grant, yield* ask(ec2({ ...run, ClientToken: "t2" }))))
      for (const change of [{ InstanceType: "p5.48xlarge" }, { MaxCount: "50" }, { "SecurityGroupId.1": "sg-9" }, { UserData: "ZWNobyBoaQ==" }]) {
        assert.isFalse(covers(grant, yield* ask(ec2({ ...run, ...change }))), JSON.stringify(change))
      }
      assert.isFalse(covers(grant, yield* ask(ec2(run, "eu-west-1"))))
    }),
  )

  it.effect("keeps ids no target table names, and the region of a call with no target", () =>
    Effect.gen(function* () {
      const route = (table: string) => ec2({ Action: "DeleteRoute", RouteTableId: table, DestinationCidrBlock: "10.1.0.0/16" })
      const grant = sign(yield* ask(route("rtb-1")), "exact")
      assert.isTrue(covers(grant, yield* ask(route("rtb-1"))))
      assert.isFalse(covers(grant, yield* ask(route("rtb-2"))))
      const address = sign(yield* ask(ec2({ Action: "AllocateAddress" })), "exact")
      assert.isFalse(covers(address, yield* ask(ec2({ Action: "AllocateAddress" }, "eu-west-1"))))
    }),
  )

  it.effect("a private ingress grant never opens a wider range", () =>
    Effect.gen(function* () {
      const grant = sign(yield* ask(ec2(ingress("10.0.0.0/8"))), "exact")
      for (const cidr of ["0.0.0.0/0", "0.0.0.0/1", "10.0.0.0/7"]) assert.isFalse(covers(grant, yield* ask(ec2(ingress(cidr)))), cidr)
    }),
  )

  it.effect("offers none for a request scro cannot pin", () =>
    Effect.gen(function* () {
      const calls = {
        "public ingress": ec2(ingress("0.0.0.0/0")),
        "user data": ec2({ ...run, UserData: "ZWNobyBoaQ==" }),
        "launch template": ec2({ Action: "RunInstances", MinCount: "1", MaxCount: "1", "LaunchTemplate.LaunchTemplateId": "lt-1" }),
        "SSM image": ec2({ ...run, ImageId: "resolve:ssm:/golden" }),
        "public ingress by another spelling": ec2(ingress("1.2.3.4/0")),
        "public ingress with trailing space": ec2(ingress("0.0.0.0/0 ")),
        "public IPv6 ingress with spaces": ec2({
          Action: "AuthorizeSecurityGroupIngress",
          GroupId: "sg-1",
          "IpPermissions.1.IpProtocol": "tcp",
          "IpPermissions.1.FromPort": "443",
          "IpPermissions.1.ToPort": "443",
          "IpPermissions.1.Ipv6Ranges.1.CidrIpv6": " ::/0 ",
        }),
        "SSM image uppercase": ec2({ ...run, ImageId: "RESOLVE:ssm:/golden" }),
        "snapshot of an S3 object": ec2({ Action: "ImportSnapshot", "DiskContainer.UserBucket.S3Bucket": "b", "DiskContainer.UserBucket.S3Key": "img.raw" }),
        "snapshot of a URL": ec2({ Action: "ImportSnapshot", "DiskContainer.Url": "s3://b/img.raw" }),
        "image manifest in S3": ec2({ Action: "RegisterImage", Name: "n", ImageLocation: "b/manifest.xml" }),
        "image stored in a bucket": ec2({ Action: "CreateStoreImageTask", ImageId: "ami-1", Bucket: "b" }),
        "flow log to a bucket": ec2({ Action: "CreateFlowLogs", "ResourceId.1": "vpc-1", ResourceType: "VPC", TrafficType: "ALL", LogDestinationType: "s3", LogDestination: "arn:aws:s3:::b" }),
        "flow log to an uppercase S3 ARN": ec2({ Action: "CreateFlowLogs", "ResourceId.1": "vpc-1", ResourceType: "VPC", TrafficType: "ALL", LogDestinationType: "s3", LogDestination: "ARN:aws:s3:::b" }),
        "too long": ec2(manyTags("x".repeat(256), 10)),
        "too long once escaped": ec2(manyTags('"'.repeat(112), 8)),
      }
      for (const [name, c] of Object.entries(calls)) {
        const opened = yield* ask(c)
        assert.deepStrictEqual(widths(opened), [], name)
        assert.include(awsNoGrantReason(policy, opened.intent) ?? "", "with the same settings", name)
      }
      for (const params of [{ Action: "TerminateInstances", "InstanceId.1": "i-1", "InstanceId.2": "i-2" }, { Action: "DeleteKeyPair", KeyName: "k" }, { Action: "ModifySnapshotAttribute", SnapshotId: "snap-1", Attribute: "createVolumePermission", OperationType: "add", "UserId.1": other }]) {
        assert.deepStrictEqual(widths(yield* ask(ec2(params))), [], params.Action)
      }
    }),
  )

  it.effect("drops the grant offer instead of breaking the render model when target + settings exceeds grantScope bounds", () =>
    Effect.gen(function* () {
      const opened = yield* ask(
        ec2({
          Action: "CreateTags",
          "ResourceId.1": `arn:aws:ec2:us-east-1:${account}:instance/${"a".repeat(1400)}`,
          "Tag.1.Key": "k",
          "Tag.1.Value": "v",
        }),
      )
      const offer = awsGrantOffer(policy, opened.intent)
      assert.isNull(offer)
      assert.include(awsNoGrantReason(policy, opened.intent) ?? "", "too long to sign")
      const model = {
        v: 1,
        gate: "aws",
        ceremony: "approval",
        request_id: "req_1234567890123456789012",
        signed: { change: Result.getOrThrow(canonicalJson(opened.intent)), nonce: `${"A".repeat(42)}A` },
        view: awsPresenter.approval(opened.intent),
        context: awsApprovalContext(policy, opened.intent, offer),
        grant: offer,
      }
      assert.isTrue(Result.isSuccess(decodeRenderModel(model)))
    }),
  )

  it("rejects an EC2 grant scope without pinned settings", () => {
    const scope = {
      agentId: "laptop",
      action: "ec2.instance_write",
      operation: "RunInstances",
      account,
      credential: { id: "aws-main", stamp },
      width: "exact",
      targets: {},
      facts: {},
      limit: { minutes: 10, uses: 5 },
    }
    assert.isTrue(Result.isFailure(Schema.decodeUnknownResult(AwsGrantScope)(scope)))
    assert.isTrue(Result.isFailure(Schema.decodeUnknownResult(AwsGrantScope)({ ...scope, facts: { settings: [] } })))
  })

  it("lists every EC2 action with a cap, and no key pair or policy action", () => {
    assert.deepStrictEqual(awsActionNames.filter((name) => name.startsWith("ec2.") && awsActions[name].grantCap !== "none").toSorted(), ec2GrantActions.toSorted())
    for (const name of ["ec2.policy_write", "ec2.key_pair_write", "ec2.key_pair_mint"] as const) assert.strictEqual(awsActions[name].grantCap, "none")
  })
})
