/**
 * AWS grants (`gate/docs/design/aws-gate.md` §6, "Grants"; C31) on captured
 * botocore requests: the widths and caps of the section 6 table, `keyPrefix`
 * among them, under the S3 owner rule.
 */
import { assert, describe, it } from "@effect/vitest"
import { Result, Schema } from "effect"
import { canonicalJson } from "../intent"
import { type AwsActionName, awsActionNames, awsActions } from "./actions"
import { classifyAwsCall } from "./classify"
import {
  type AwsGrant,
  awsGrantContains,
  awsGrantCovers,
  AwsGrantScope,
  awsGrantScopeFor,
  awsGrantWidthIssue,
  type AwsGrantWidth,
  checkedAwsGrant,
  coveringAwsGrants,
  offeredAwsGrantWidths,
} from "./grant"
import { type AwsCallAction, awsCallActions, type AwsCredentialKey, awsDefaultPolicy, awsGrantCapFor, type AwsPolicy, evaluateAws } from "./policy"
import type { ReadableCall } from "./read"
import { bodyText, captured, withBody } from "./read/test-call"

const account = "123456789012"
const other = "210987654321"
const now = 1_800_000_000_000
const key: AwsCredentialKey = { id: "aws-main", stamp: "5a".repeat(16) }
const policy: AwsPolicy = awsDefaultPolicy

/** The capture's actions under a credential the map gives `credentialAccount`, `null` for none. */
const actionsOf = (c: ReadableCall, credentialAccount: string | null = account, credentialKey: AwsCredentialKey | undefined = key): ReadonlyArray<AwsCallAction> =>
  Result.match(classifyAwsCall(c, credentialAccount === null ? {} : { credentialAccount }), {
    onFailure: (u) => {
      throw new Error(`Unclassified ${u.code}`)
    },
    onSuccess: (r) => awsCallActions(r, credentialAccount ?? undefined, credentialAccount === null ? undefined : credentialKey),
  })

const first = (c: ReadableCall, credentialAccount: string | null = account): AwsCallAction => {
  const [a] = actionsOf(c, credentialAccount)
  if (a === undefined) throw new Error("no action")
  return a
}

const owned = (c: ReadableCall, owner: string = account): ReadableCall => ({ ...c, headers: { ...c.headers, "x-amz-expected-bucket-owner": owner } })
const atKey = (c: ReadableCall, key: string): ReadableCall => ({ ...c, url: c.url.replace(/\/[^/?]*(?=\?|$)/, `/${key}`) })
const put = (key: string, owner: string = account) => first(owned(atKey(captured("s3 PutObject"), key), owner))

const grantOf = (action: AwsCallAction, width: AwsGrantWidth, limit = { minutes: 30, uses: 5 }): AwsGrant => {
  const scope = Result.getOrThrow(awsGrantScopeFor(policy, { agentId: "laptop", action, limit, width }))
  return { id: "g1", scope, createdAt: now, used: 0 }
}

const covers = (grant: AwsGrant, action: AwsCallAction, agentId = "laptop") => awsGrantCovers(policy, grant, { agentId, action, now })

describe("the grant caps and widths of section 6", () => {
  const table: ReadonlyArray<readonly [AwsActionName, { readonly minutes: number; readonly uses: number }]> = [
    ["read", { minutes: 60, uses: 50 }],
    ["bedrock.invoke", { minutes: 480, uses: 50_000 }],
    ["object.put", { minutes: 60, uses: 50 }],
    ["object.read", { minutes: 60, uses: 20 }],
    ["bedrock.async_invoke", { minutes: 60, uses: 20 }],
    ["object.delete", { minutes: 60, uses: 20 }],
    ["secret.read", { minutes: 60, uses: 20 }],
    ["parameter.read", { minutes: 60, uses: 20 }],
    ["ec2.data_read", { minutes: 60, uses: 20 }],
    ["ec2.tag_write", { minutes: 60, uses: 20 }],
    ["ec2.instance_write", { minutes: 15, uses: 10 }],
    ["ec2.network_write", { minutes: 15, uses: 10 }],
    ["ec2.storage_write", { minutes: 15, uses: 10 }],
  ]

  it("caps the grantable actions at their built-in limits and gives every other action none", () => {
    for (const name of awsActionNames) {
      const row = table.find(([a]) => a === name)
      assert.deepStrictEqual(awsGrantCapFor(policy, name), row === undefined ? "none" : row[1], name)
    }
    for (const [name] of table) assert.notStrictEqual(awsActions[name].defaultMode, "deny")
  })

  it("offers composable widths for bedrock.invoke and bedrock.async_invoke, exact for read, and keyPrefix for put/read/async_invoke only", () => {
    assert.deepStrictEqual(offeredAwsGrantWidths(policy, first(captured("bedrock-runtime Converse"))), [
      "exact",
      "exactAnyOp",
      "exactAnyRegion",
      "baseModel",
      "baseModelAnyRegion",
      "anyModel",
      "anyModelAnyRegion",
    ])
    assert.deepStrictEqual(offeredAwsGrantWidths(policy, first(captured("s3 ListBuckets"))), ["exact"])
    assert.deepStrictEqual(offeredAwsGrantWidths(policy, put("reports/2026/a.csv")), ["exact", "keyPrefix"])
    assert.deepStrictEqual(offeredAwsGrantWidths(policy, first(owned(atKey(captured("s3 GetObject"), "dir/x")))), ["exact", "keyPrefix"])
    assert.deepStrictEqual(offeredAwsGrantWidths(policy, first(captured("bedrock-runtime StartAsyncInvoke"))), [
      "exact",
      "keyPrefix",
      "exactAnyRegion",
      "baseModel",
      "baseModelAnyRegion",
      "anyModel",
      "anyModelAnyRegion",
    ])
    assert.deepStrictEqual(offeredAwsGrantWidths(policy, first(owned(atKey(captured("s3 DeleteObject"), "reports/a.csv")))), ["exact"])
    assert.deepStrictEqual(offeredAwsGrantWidths(policy, first(captured("secretsmanager GetSecretValue"))), ["exact"])
    assert.deepStrictEqual(offeredAwsGrantWidths(policy, first(captured("ssm GetParameter"))), ["exact"])
    assert.deepStrictEqual(offeredAwsGrantWidths(policy, first(captured("ssm SendCommand"))), [])
  })

  it("gives a key with no / exact only, so no width reaches a whole bucket", () => {
    assert.deepStrictEqual(offeredAwsGrantWidths(policy, put("k")), ["exact"])
  })

  it("refuses a limit over the cap, and a policy cap lower than the table's wins", () => {
    const action = first(captured("secretsmanager GetSecretValue"))
    const over = awsGrantScopeFor(policy, { agentId: "laptop", action, limit: { minutes: 60, uses: 21 }, width: "exact" })
    assert.isTrue(Result.isFailure(over) && over.failure.reason === "cap-exceeded")
    const tight: AwsPolicy = { ...policy, grantCaps: [{ action: "secret.read", cap: { minutes: 10, uses: 2 } }] }
    assert.deepStrictEqual(awsGrantCapFor(tight, "secret.read"), { minutes: 10, uses: 2 })
    assert.isTrue(Result.isFailure(awsGrantScopeFor(tight, { agentId: "laptop", action, limit: { minutes: 30, uses: 2 }, width: "exact" })))
    // A grant made under the table's cap stops covering once the policy tightens it.
    const grant = grantOf(action, "exact")
    assert.isTrue(covers(grant, action))
    assert.isFalse(awsGrantCovers(tight, grant, { agentId: "laptop", action, now }))
  })
})

describe("what a grant covers", () => {
  it("exact: the same operation on the same targets, account and owner", () => {
    const grant = grantOf(put("reports/2026/a.csv"), "exact")
    assert.isTrue(covers(grant, put("reports/2026/a.csv")))
    assert.isFalse(covers(grant, put("reports/2026/b.csv")))
    assert.isFalse(covers(grant, put("reports/2026/a.csv"), "desktop"))
    assert.isFalse(covers(grant, first(owned(atKey(captured("s3 CreateMultipartUpload"), "reports/2026/a.csv")))))
  })

  it("keyPrefix: any key under the approved key's parent in the same bucket, and never a delete there", () => {
    const grant = grantOf(put("reports/2026/a.csv"), "keyPrefix")
    assert.strictEqual(grant.scope.keyPrefix, "reports/2026/")
    assert.isUndefined(grant.scope.targets.key)
    assert.isTrue(covers(grant, put("reports/2026/b.csv")))
    assert.isTrue(covers(grant, put("reports/2026/deeper/c.csv")))
    assert.isFalse(covers(grant, put("reports/2025/a.csv")))
    assert.isFalse(covers(grant, put("reports/2026")))
    const bucket = (c: ReadableCall) => ({ ...c, url: c.url.replace("my-bucket", "other-bucket") })
    assert.isFalse(covers(grant, first(owned(bucket(atKey(captured("s3 PutObject"), "reports/2026/b.csv"))))))
    const del = first(owned(atKey(captured("s3 DeleteObject"), "reports/2026/a.csv")))
    assert.isFalse(covers(grant, del))
    assert.isTrue(Result.isFailure(awsGrantScopeFor(policy, { agentId: "laptop", action: del, limit: { minutes: 1, uses: 1 }, width: "keyPrefix" })))
  })

  it("keyPrefix on an async invoke's output URI keeps the model", () => {
    const action = first(captured("bedrock-runtime StartAsyncInvoke"))
    const grant = grantOf(action, "keyPrefix")
    assert.strictEqual(grant.scope.keyPrefix, "runs/")
    const run = (body: (b: Record<string, unknown>) => Record<string, unknown>) => {
      const c = captured("bedrock-runtime StartAsyncInvoke")
      return first(withBody(c, JSON.stringify(body(JSON.parse(bodyText(c))))))
    }
    const output = (uri: string) => (b: Record<string, unknown>) => ({ ...b, outputDataConfig: { s3OutputDataConfig: { s3Uri: uri, bucketOwner: account } } })
    assert.isTrue(covers(grant, run(output("s3://out-bucket/runs/2"))))
    assert.isFalse(covers(grant, run(output("s3://out-bucket/elsewhere/"))))
    assert.isFalse(covers(grant, run((b) => ({ ...output("s3://out-bucket/runs/2")(b), modelId: "amazon.nova-pro-v1:0" }))))
  })

  it("holds under the S3 owner rule: no grant, and no cover, for a bucket another or no account owns", () => {
    assert.deepStrictEqual(offeredAwsGrantWidths(policy, first(atKey(captured("s3 PutObject"), "reports/a.csv"))), [])
    assert.deepStrictEqual(offeredAwsGrantWidths(policy, put("reports/a.csv", other)), [])
    const grant = grantOf(put("reports/a.csv"), "keyPrefix")
    assert.isFalse(covers(grant, put("reports/b.csv", other)))
    assert.isFalse(covers(grant, first(atKey(captured("s3 PutObject"), "reports/b.csv"))))
  })

  it("gives no grant without the credential's account, for an object it cannot see, or for a filtered secret read", () => {
    assert.deepStrictEqual(offeredAwsGrantWidths(policy, first(captured("secretsmanager GetSecretValue"), null)), [])
    const unseen = actionsOf(captured("bedrock-runtime InvokeModel naming an S3 object")).find((a) => a.action === "object.read" && a.targets.bucket === undefined)
    if (unseen === undefined) throw new Error("the capture names an object the gate cannot see")
    assert.deepStrictEqual(offeredAwsGrantWidths(policy, unseen), [])
    assert.deepStrictEqual(offeredAwsGrantWidths(policy, first(captured("secretsmanager BatchGetSecretValue by filter"))), [])
  })

  it("does not move with the credential's account", () => {
    const grant = grantOf(first(captured("secretsmanager GetSecretValue")), "exact")
    assert.isFalse(covers(grant, first(captured("secretsmanager GetSecretValue"), other)))
  })
})

describe("the facts a grant keeps (spar-13 §1.1)", () => {
  const parameter = (body: string) => first(withBody(captured("ssm GetParameter"), body))
  const secret = (body: string) => first(withBody(captured("secretsmanager GetSecretValue"), body))
  // The captured put sends If-None-Match: *, so it creates only.
  const replacing = (c: ReadableCall): ReadableCall => ({ ...c, headers: Object.fromEntries(Object.entries(c.headers).filter(([name]) => name !== "if-none-match")) })
  const replacingPut = (key: string) => first(owned(replacing(atKey(captured("s3 PutObject"), key))))
  const deleteAt = (query: string) => first(owned({ ...captured("s3 DeleteObject"), url: `https://my-bucket.s3.amazonaws.com/reports/a.csv${query}` }))

  it("covers a decrypted read only when the person approved one", () => {
    const plain = grantOf(parameter('{"Name": "/app/db"}'), "exact")
    assert.isFalse(covers(plain, parameter('{"Name": "/app/db", "WithDecryption": true}')))
    assert.isTrue(covers(plain, parameter('{"Name": "/app/db", "WithDecryption": false}')))
    const decrypting = grantOf(parameter('{"Name": "/app/db", "WithDecryption": true}'), "exact")
    assert.isTrue(covers(decrypting, parameter('{"Name": "/app/db"}')))
  })

  it("covers a put that may replace an object only when the person approved one", () => {
    const creates = grantOf(put("uploads/a.txt"), "keyPrefix")
    assert.isTrue(put("uploads/a.txt").facts.createsOnly)
    assert.isFalse(covers(creates, replacingPut("uploads/b.txt")))
    assert.isTrue(covers(creates, put("uploads/b.txt")))
    const replaces = grantOf(replacingPut("uploads/a.txt"), "keyPrefix")
    assert.isTrue(covers(replaces, put("uploads/b.txt")))
  })

  it("covers only the version the person approved", () => {
    const current = grantOf(deleteAt(""), "exact")
    assert.isFalse(covers(current, deleteAt("?versionId=v1")))
    const v1 = grantOf(deleteAt("?versionId=v1"), "exact")
    assert.isTrue(covers(v1, deleteAt("?versionId=v1")))
    assert.isFalse(covers(v1, deleteAt("?versionId=v2")))
    assert.isFalse(covers(v1, deleteAt("")))
    const read = grantOf(secret('{"SecretId": "prod/db"}'), "exact")
    assert.isFalse(covers(read, secret('{"SecretId": "prod/db", "VersionStage": "AWSPREVIOUS"}')))
    assert.isFalse(covers(read, secret('{"SecretId": "prod/db", "VersionId": "EXAMPLE1-90ab-cdef-fedc-ba987EXAMPLE"}')))
  })
})

describe("the facts of a path read and a parameter version (spar-14 §2.2, §2.3)", () => {
  const byPath = (body: object) => first(withBody(captured("ssm GetParametersByPath"), JSON.stringify(body)))
  const typeFilter = (type: string) => ({ Key: "Type", Option: "Equals", Values: [type] })
  const tierFilter = { Key: "Tier", Values: ["Standard"] }

  it("covers a recursive path read only when the person approved one", () => {
    const oneLevel = grantOf(byPath({ Path: "/app", Recursive: false, WithDecryption: true }), "exact")
    assert.isFalse(covers(oneLevel, byPath({ Path: "/app", Recursive: true, WithDecryption: true })))
    assert.isTrue(covers(oneLevel, byPath({ Path: "/app", WithDecryption: true })))
    const recursive = grantOf(byPath({ Path: "/app", Recursive: true }), "exact")
    assert.isTrue(covers(recursive, byPath({ Path: "/app", Recursive: false })))
  })

  it("covers a filtered path read only with the same filters, in any order", () => {
    const filtered = grantOf(byPath({ Path: "/app", ParameterFilters: [typeFilter("String"), tierFilter] }), "exact")
    assert.isFalse(covers(filtered, byPath({ Path: "/app" })))
    assert.isFalse(covers(filtered, byPath({ Path: "/app", ParameterFilters: [typeFilter("SecureString"), tierFilter] })))
    assert.isFalse(covers(filtered, byPath({ Path: "/app", ParameterFilters: [typeFilter("String")] })))
    assert.isTrue(covers(filtered, byPath({ Path: "/app", ParameterFilters: [tierFilter, typeFilter("String")] })))
    assert.isFalse(covers(grantOf(byPath({ Path: "/app" }), "exact"), byPath({ Path: "/app", ParameterFilters: [typeFilter("String")] })))
  })

  it("the spar-14 probe: a one-level read of plain String parameters does not cover a recursive, unfiltered, decrypted read", () => {
    const approved = byPath({ Path: "/app", Recursive: false, WithDecryption: true, ParameterFilters: [typeFilter("String")] })
    const wider = byPath({ Path: "/app", Recursive: true, WithDecryption: true })
    assert.strictEqual(approved.targets.parameter?.name, "/app/*")
    assert.notDeepEqual(approved.facts, wider.facts)
    assert.isFalse(covers(grantOf(approved, "exact"), wider))
  })

  it("covers only the parameter version or label the person approved", () => {
    const read = (name: string) => first(withBody(captured("ssm GetParameter"), JSON.stringify({ Name: name })))
    const latest = grantOf(read("/app/db"), "exact")
    assert.isFalse(covers(latest, read("/app/db:1")))
    assert.isFalse(covers(latest, read("/app/db:prod")))
    const v1 = grantOf(read("/app/db:1"), "exact")
    assert.isTrue(covers(v1, read("/app/db:1")))
    assert.isFalse(covers(v1, read("/app/db:2")))
    assert.isFalse(covers(v1, read("/app/db")))
  })
})

describe("approval.finish's check and spending", () => {
  it("accepts the scope the policy offers at its width and limit, and nothing else", () => {
    const action = put("reports/2026/a.csv")
    const { scope } = grantOf(action, "keyPrefix")
    const text = Result.getOrThrow(canonicalJson(scope))
    assert.isTrue(Result.isSuccess(checkedAwsGrant(policy, { agentId: "laptop", action }, scope, text)))
    const wider = { ...scope, keyPrefix: "reports/" }
    assert.isTrue(Result.isFailure(checkedAwsGrant(policy, { agentId: "laptop", action }, wider, Result.getOrThrow(canonicalJson(wider)))))
    const del = first(owned(atKey(captured("s3 DeleteObject"), "reports/2026/a.csv")))
    assert.isTrue(Result.isFailure(checkedAwsGrant(policy, { agentId: "laptop", action: del }, scope, text)))
  })

  it("spends one use per asked action it covers", () => {
    const action = put("reports/2026/a.csv")
    const grant = grantOf(action, "keyPrefix")
    const decision = evaluateAws(policy, { agentId: "laptop", actions: [put("reports/2026/b.csv")] })
    assert.deepStrictEqual(coveringAwsGrants(policy, decision, [grant], { agentId: "laptop", now }), [{ id: "g1", count: 1 }])
    const denied = evaluateAws(policy, { agentId: "laptop", actions: actionsOf(captured("ssm SendCommand")) })
    assert.isUndefined(coveringAwsGrants(policy, denied, [grant], { agentId: "laptop", now }))
  })

  it("uses the right indefinite article in object grant issue messages", () => {
    const unscopedRead: AwsCallAction = {
      action: "object.read",
      targets: {},
      facts: {},
      unresolved: [],
      call: { serviceModel: "bedrock-runtime", operation: "InvokeModel", region: "us-east-1", credentialAccount: account },
    }
    assert.strictEqual(
      awsGrantWidthIssue(unscopedRead, "exact"),
      "an object.read grant needs the bucket and key, and this request names no object",
    )
    const unownedPut = first(captured("s3 PutObject"))
    assert.include(awsGrantWidthIssue(unownedPut, "exact") ?? "", "an object.put grant needs the bucket's expected owner")
    const unownedDel = first(captured("s3 DeleteObject"))
    assert.include(awsGrantWidthIssue(unownedDel, "exact") ?? "", "an object.delete grant needs the bucket's expected owner")
  })
})

describe("the key pair a grant keeps", () => {
  const read = owned(captured("s3 GetObject"))
  const withKey = (credentialKey: AwsCredentialKey): AwsCallAction => ({ ...first(read), call: { ...first(read).call, credentialKey } })

  it("covers the identical request only with the key pair the person approved", () => {
    const grant = grantOf(first(read), "exact")
    assert.deepStrictEqual(grant.scope.credential, key)
    assert.isTrue(covers(grant, first(read)))
    // A second key of the same machine and account, mapped after the grant.
    assert.isFalse(covers(grant, withKey({ id: "aws-second", stamp: "6b".repeat(16) })))
    // Neither another credential sealed with the same stamp nor the same credential after a rotation.
    assert.isFalse(covers(grant, withKey({ id: "aws-second", stamp: key.stamp })))
    assert.isFalse(covers(grant, withKey({ id: key.id, stamp: "6b".repeat(16) })))
  })

  it("a grant from before grants kept the key pair still decodes, and covers and contains nothing", () => {
    const grant = grantOf(first(read), "exact")
    const { credential: _, ...legacyScope } = grant.scope
    const scope = Schema.decodeUnknownSync(AwsGrantScope)(legacyScope)
    assert.isFalse(covers({ ...grant, scope }, first(read)))
    const { credentialKey: __, ...legacyCall } = first(read).call
    assert.isFalse(covers({ ...grant, scope }, { ...first(read), call: legacyCall }))
    assert.isFalse(awsGrantContains(scope, grant.scope))
    assert.isFalse(awsGrantContains(scope, scope))
    assert.isTrue(awsGrantContains(grant.scope, grant.scope))
  })

  it("offers no grant on an action whose key pair is unknown", () => {
    const { credentialKey: _, ...call } = first(read).call
    const refused = awsGrantScopeFor(policy, { agentId: "laptop", action: { ...first(read), call }, limit: { minutes: 5, uses: 1 }, width: "exact" })
    assert.isTrue(Result.isFailure(refused))
  })
})
