// aws-gate.md §8 (5b step 9): the lookups. Each failed lookup yields its
// decision, each successful one feeds the lock, the approval's documents and
// the re-check, and the encoders write exactly what the proxy process takes.
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { Hex } from "effect/encoding"
import { AuthorizeRequest, authorizeRequestBody } from "../authorize-request"
import { sha256, utf8 } from "../digest"
import { awsIntentSignedActions, buildAwsIntent, gatherAwsIntent } from "./intent"
import {
  awsCredentialMapIssue,
  awsErrorCode,
  awsEscape,
  type AwsLookupAnswer,
  AwsLookupFailed,
  type AwsLookupRequest,
  AwsResolver,
  classifyAwsWithLookups,
  mayHoldDeny,
  queryForm,
  s3KeyPath,
  s3LookupUrl,
} from "./lookup"
import { type AwsCallAction, type AwsPolicy, awsDefaultPolicy, evaluateAws } from "./policy"
import { awsRecheckDifference, awsSignedAction } from "./recheck"
import type { ReadableCall } from "./read"
import { bodyText, captured, call as testCall, withBody } from "./read/test-call"

const account = "123456789012"
const policy: AwsPolicy = { ...awsDefaultPolicy, credentials: [{ credential: "aws-main", account }] }

const authorize = (c: ReadableCall, credentialIds: ReadonlyArray<string> = ["aws-main"]) =>
  Effect.map(sha256(authorizeRequestBody(c)), (hash) =>
    Schema.decodeUnknownSync(AuthorizeRequest)({
      ...c,
      request_id: "req_1",
      gate: "aws",
      agent_id: "laptop",
      agent_addr: "192.0.2.10",
      credential_ids: credentialIds,
      credential_stamps: Object.fromEntries(credentialIds.map((id) => [id, callStamp])),
      body_sha256: Hex.encode(hash),
    }),
  )

type Answers = (request: AwsLookupRequest) => AwsLookupAnswer | undefined

/** The credential stamp `authorize` sends, which the fake AWS signs each answer with. */
const callStamp = "5a".repeat(16)
const ok = (body: string): AwsLookupAnswer => ({ status: 200, body: utf8(body), stamp: callStamp })
const s3Error = (status: number, code: string): AwsLookupAnswer => ({
  status,
  stamp: callStamp,
  body: utf8(`<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>${code}</Code><Message>m</Message><RequestId>r</RequestId></Error>`),
})
const iam = (operation: string, result: string) =>
  ok(
    `<${operation}Response xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><${operation}Result>${result}</${operation}Result><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></${operation}Response>`,
  )

/** Runs `effect` against a fake AWS answering `answers`; returns its result and every lookup sent. */
const withAws = <A, E>(answers: Answers, effect: Effect.Effect<A, E, AwsResolver>) =>
  Effect.gen(function* () {
    const seen: Array<AwsLookupRequest> = []
    const resolver = AwsResolver.of({
      fetch: (_credentialId, request) =>
        Effect.suspend(() => {
          seen.push(request)
          const answer = answers(request)
          return answer === undefined ? Effect.fail(new AwsLookupFailed({ detail: `${request.operation}: no answer` })) : Effect.succeed(answer)
        }),
    })
    const result = yield* Effect.result(Effect.provideService(effect, AwsResolver, resolver))
    return { result: Result.getOrThrow(result), seen }
  })

const classify = (c: ReadableCall, answers: Answers, p: AwsPolicy = policy) =>
  Effect.gen(function* () {
    const call = yield* authorize(c)
    return { call, ...(yield* withAws(answers, classifyAwsWithLookups(call, p))) }
  })

const byAction = (actions: ReadonlyArray<AwsCallAction>, name: string) => {
  const found = actions.find((a) => a.action === name)
  if (found === undefined) throw new Error(`no ${name} among ${actions.map((a) => a.action).join(", ")}`)
  return found
}

const documentsOf = (action: AwsCallAction) => (action.lookup?._tag === "Found" ? action.lookup.documents.map((d) => [d.key, d.document]) : action.lookup)

const encodedDoc = (doc: object) => encodeURIComponent(JSON.stringify(doc))
const allowDoc = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "*" }] }
const denyDoc = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }, { Effect: "Deny", Action: "iam:*", Resource: "*" }] }

/** IAM answering a managed policy whose default version is `v2` holding `doc`. */
const managedPolicy = (doc: object): Answers => (request) => {
  if (request.operation === "iam:GetPolicy") return iam("GetPolicy", "<Policy><PolicyName>p</PolicyName><DefaultVersionId>v2</DefaultVersionId></Policy>")
  if (request.operation === "iam:GetPolicyVersion") {
    return iam("GetPolicyVersion", `<PolicyVersion><Document>${encodedDoc(doc)}</Document><VersionId>v2</VersionId></PolicyVersion>`)
  }
  return undefined
}

describe("the encoders the proxy process takes", () => {
  it("escape every byte but A-Z a-z 0-9 - . _ ~, as encodeURIComponent and URLSearchParams do not", () => {
    assert.strictEqual(awsEscape("report (1)!*'.pdf"), "report%20%281%29%21%2A%27.pdf")
    assert.strictEqual(awsEscape("arn:aws:iam::123456789012:policy/team/p+q"), "arn%3Aaws%3Aiam%3A%3A123456789012%3Apolicy%2Fteam%2Fp%2Bq")
    assert.strictEqual(awsEscape("a-b.c_d~e"), "a-b.c_d~e")
    assert.strictEqual(awsEscape("é 100%"), "%C3%A9%20100%25")
  })

  it("write a form with raw names, Action and Version first", () => {
    assert.strictEqual(
      queryForm("GetPolicyVersion", "2010-05-08", [["PolicyArn", "arn:aws:iam::aws:policy/ReadOnlyAccess"], ["VersionId", "v1"]]),
      "Action=GetPolicyVersion&Version=2010-05-08&PolicyArn=arn%3Aaws%3Aiam%3A%3Aaws%3Apolicy%2FReadOnlyAccess&VersionId=v1",
    )
  })

  it("escape an S3 key by segment, join with raw /, and refuse the keys the proxy refuses on every path", () => {
    assert.strictEqual(s3KeyPath("report (1)!*'.pdf"), "report%20%281%29%21%2A%27.pdf")
    assert.strictEqual(s3KeyPath("a/b/c.txt"), "a/b/c.txt")
    for (const key of ["a/./b", "a/../b", ".", "..", "a//b", "a/", "/a", "", "a%2Fb", "50%", "a\\b"]) {
      assert.strictEqual(s3KeyPath(key), undefined, key)
    }
  })

  it("address S3 path style in the call's region", () => {
    assert.strictEqual(s3LookupUrl("eu-west-1", "my-bucket", "a/b/c.txt", "acl"), "https://s3.eu-west-1.amazonaws.com/my-bucket/a/b/c.txt?acl")
    assert.strictEqual(s3LookupUrl("us-east-1", "my.dotted.bucket", undefined, "policy"), "https://s3.us-east-1.amazonaws.com/my.dotted.bucket?policy")
    assert.strictEqual(s3LookupUrl("us-gov-west-1", "b", undefined, "policy"), undefined)
    assert.strictEqual(s3LookupUrl("us-east-1", "a/b", undefined, "policy"), undefined)
    assert.strictEqual(s3LookupUrl("us-east-1", "..", undefined, "policy"), undefined)
  })

  it("read an AWS error code from S3's and the query protocol's error bodies", () => {
    assert.strictEqual(awsErrorCode(s3Error(404, "NoSuchBucketPolicy").body), "NoSuchBucketPolicy")
    assert.strictEqual(awsErrorCode(utf8("<ErrorResponse><Error><Type>Sender</Type><Code>NoSuchEntity</Code></Error></ErrorResponse>")), "NoSuchEntity")
    assert.strictEqual(awsErrorCode(utf8('<!DOCTYPE x><Error><Code>NoSuchBucketPolicy</Code></Error>')), undefined)
  })
})

describe("lookups run only on an ask", () => {
  it.effect("an allow and a deny look nothing up", () =>
    Effect.gen(function* () {
      const read = yield* classify(captured("iam ListRoles"), () => undefined)
      assert.strictEqual(evaluateAws(policy, { agentId: "laptop", actions: read.result.actions }).mode, "allow")
      const locked = yield* classify(captured("iam CreateAccessKey"), () => undefined)
      assert.strictEqual(evaluateAws(policy, { agentId: "laptop", actions: locked.result.actions }).mode, "deny")
      assert.deepStrictEqual([...read.seen, ...locked.seen], [])
    }),
  )

  it.effect("a call with several candidates looks nothing up: the credential choice refuses it", () =>
    Effect.gen(function* () {
      const call = yield* authorize(captured("s3 PutBucketPolicy"), ["aws-main", "aws-other"])
      const { seen } = yield* withAws(() => undefined, classifyAwsWithLookups(call, policy))
      assert.deepStrictEqual(seen, [])
    }),
  )
})

describe("the removed document: iam.policy_revoke's lock", () => {
  it.effect("an Allow-only document keeps the revoke an ask and shows the document", () =>
    Effect.gen(function* () {
      const { result, seen } = yield* classify(captured("iam DetachRolePolicy"), managedPolicy(allowDoc))
      const revoke = byAction(result.actions, "iam.policy_revoke")
      assert.deepStrictEqual(documentsOf(revoke), [["removed-policy", allowDoc]])
      assert.deepStrictEqual(
        seen.map((r) => [r.operation, r.method, r.url, r.body]),
        [
          ["iam:GetPolicy", "POST", "https://iam.amazonaws.com/", "Action=GetPolicy&Version=2010-05-08&PolicyArn=arn%3Aaws%3Aiam%3A%3Aaws%3Apolicy%2FReadOnlyAccess"],
          [
            "iam:GetPolicyVersion",
            "POST",
            "https://iam.amazonaws.com/",
            "Action=GetPolicyVersion&Version=2010-05-08&PolicyArn=arn%3Aaws%3Aiam%3A%3Aaws%3Apolicy%2FReadOnlyAccess&VersionId=v2",
          ],
        ],
      )
      assert.strictEqual(evaluateAws(policy, { agentId: "laptop", actions: result.actions }).mode, "ask")
    }),
  )

  it.effect("a Deny in the removed document locks it", () =>
    Effect.gen(function* () {
      const { result } = yield* classify(captured("iam DetachRolePolicy"), managedPolicy(denyDoc))
      const decision = evaluateAws(policy, { agentId: "laptop", actions: result.actions })
      assert.strictEqual(decision.mode, "deny")
      assert.deepStrictEqual(
        decision.actions.map((d) => [d.action.action, d.because._tag]),
        [["iam.policy_grant", "Locked"]],
      )
    }),
  )

  it.effect("an unread document counts as a removed Deny", () =>
    Effect.gen(function* () {
      for (const answers of [() => undefined, managedPolicy({ Statement: { Effect: "Allow" }, statement: [] })]) {
        const { result } = yield* classify(captured("iam DetachRolePolicy"), answers)
        const decision = evaluateAws(policy, { agentId: "laptop", actions: result.actions })
        assert.deepStrictEqual(decision.actions.map((d) => [d.action.action, d.mode]), [["iam.policy_grant", "deny"]])
      }
    }),
  )

  it.effect("an inline policy and a named version read their own documents", () =>
    Effect.gen(function* () {
      const form = (body: string) => testCall("iam", "POST", "https://iam.amazonaws.com/", { body, headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" } })
      const inline = yield* classify(form("Action=DeleteRolePolicy&Version=2010-05-08&RoleName=ci&PolicyName=read%20all"), (r) =>
        r.operation === "iam:GetRolePolicy" ? iam("GetRolePolicy", `<RoleName>ci</RoleName><PolicyName>read all</PolicyName><PolicyDocument>${encodedDoc(allowDoc)}</PolicyDocument>`) : undefined,
      )
      assert.deepStrictEqual(documentsOf(byAction(inline.result.actions, "iam.policy_revoke")), [["removed-policy", allowDoc]])
      assert.deepStrictEqual(inline.seen.map((r) => r.body), ["Action=GetRolePolicy&Version=2010-05-08&RoleName=ci&PolicyName=read%20all"])
      const version = yield* classify(
        form("Action=DeletePolicyVersion&Version=2010-05-08&PolicyArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Apolicy%2Fp&VersionId=v1"),
        (r) => (r.operation === "iam:GetPolicyVersion" ? iam("GetPolicyVersion", `<PolicyVersion><Document>${encodedDoc(denyDoc)}</Document></PolicyVersion>`) : undefined),
      )
      assert.deepStrictEqual(version.result.actions.map((a) => a.action), ["iam.policy_grant"])
      assert.deepStrictEqual(version.seen.map((r) => r.operation), ["iam:GetPolicyVersion"])
    }),
  )

  it.effect("an allow rule decides at most ask for a revoke, so its lookup runs", () =>
    Effect.gen(function* () {
      const allowing: AwsPolicy = { ...policy, rules: [...policy.rules, { action: "iam.policy_revoke", mode: "allow" }] }
      const { result, seen } = yield* classify(captured("iam DetachRolePolicy"), managedPolicy(allowDoc), allowing)
      assert.strictEqual(evaluateAws(allowing, { agentId: "laptop", actions: result.actions }).mode, "ask")
      assert.strictEqual(seen.length, 2)
    }),
  )

  it("reads anything but Allow statements under an exact Statement as a deny", () => {
    assert.isFalse(mayHoldDeny(allowDoc))
    assert.isFalse(mayHoldDeny({ Version: "2012-10-17", Statement: { Effect: "Allow", Action: "*" } }))
    assert.isTrue(mayHoldDeny(denyDoc))
    assert.isTrue(mayHoldDeny({ Statement: [{ Effect: "allow" }] }))
    assert.isTrue(mayHoldDeny({ Statement: [{ effect: "Deny", Effect: "Allow" }] }))
    assert.isTrue(mayHoldDeny([]))
  })
})

/** The lookup message of the action, or its documents. */
const lookupOf = (actions: ReadonlyArray<AwsCallAction>, name: string) => documentsOf(byAction(actions, name))

const failedMessage = (actions: ReadonlyArray<AwsCallAction>, name: string) => {
  const lookup = byAction(actions, name).lookup
  return lookup?._tag === "Failed" ? lookup.message : `not failed: ${JSON.stringify(lookup)}`
}

describe("the S3 lookups", () => {
  it.effect("a bucket policy: the current one, none by its error code, and NoSuchBucket failing", () =>
    Effect.gen(function* () {
      const current = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Principal: { AWS: account }, Action: "s3:*", Resource: "*" }] }
      const found = yield* classify(captured("s3 PutBucketPolicy"), () => ok(JSON.stringify(current)))
      assert.deepStrictEqual(lookupOf(found.result.actions, "bucket.policy_write"), [["bucket-policy", current]])
      assert.deepStrictEqual(found.seen.map((r) => [r.operation, r.method, r.url, r.body]), [["s3:GetBucketPolicy", "GET", "https://s3.us-east-1.amazonaws.com/my-bucket?policy", undefined]])
      const none = yield* classify(captured("s3 PutBucketPolicy"), () => s3Error(404, "NoSuchBucketPolicy"))
      assert.deepStrictEqual(lookupOf(none.result.actions, "bucket.policy_write"), [["bucket-policy", "none: AWS has none"]])
      for (const answer of [s3Error(404, "NoSuchBucket"), s3Error(403, "AccessDenied"), ok("not json"), { status: 404, body: utf8("") }]) {
        const failed = yield* classify(captured("s3 PutBucketPolicy"), () => answer)
        assert.match(failedMessage(failed.result.actions, "bucket.policy_write"), /^scro: denied bucket.policy_write on bucket my-bucket: it could not read on AWS/)
      }
      const denied = yield* classify(captured("s3 PutBucketPolicy"), () => s3Error(403, "AccessDenied"))
      assert.include(failedMessage(denied.result.actions, "bucket.policy_write"), "with 403 AccessDenied")
      assert.include(failedMessage(denied.result.actions, "bucket.policy_write"), "needs s3:GetBucketPolicy")
    }),
  )

  it.effect("a bucket ACL and an object ACL, with the key escaped by segment", () =>
    Effect.gen(function* () {
      const acl = `<?xml version="1.0" encoding="UTF-8"?>\n<AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>o1</ID><DisplayName>ada</DisplayName></Owner><AccessControlList><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser"><ID>o1</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>`
      const shown = {
        owner: "o1",
        grants: [
          { grantee: { type: "CanonicalUser", ID: "o1" }, permission: "FULL_CONTROL" },
          { grantee: { type: "Group", URI: "http://acs.amazonaws.com/groups/global/AllUsers" }, permission: "READ" },
        ],
      }
      const bucket = yield* classify(captured("s3 PutBucketAcl"), () => ok(acl))
      assert.deepStrictEqual(lookupOf(bucket.result.actions, "bucket.acl_write"), [["acl", shown]])
      assert.deepStrictEqual(bucket.seen.map((r) => r.url), ["https://s3.us-east-1.amazonaws.com/my-bucket?acl"])

      const objectAcl = (key: string, query = "acl") =>
        testCall("s3", "PUT", `https://s3.us-east-1.amazonaws.com/my-bucket/${key}?${query}`, { headers: { "x-amz-acl": "private" } })
      const object = yield* classify(objectAcl("dir/report%20%281%29%21%2A%27.pdf"), () => ok(acl))
      assert.deepStrictEqual(object.seen.map((r) => r.url), ["https://s3.us-east-1.amazonaws.com/my-bucket/dir/report%20%281%29%21%2A%27.pdf?acl"])
      assert.deepStrictEqual(lookupOf(object.result.actions, "bucket.acl_write"), [["acl", shown]])

      // The fetch takes no versionId, so a version's ACL is never read as the current one's. The keys the proxy refuses the readers refuse first (`s3KeyPath` above).
      const versioned = yield* classify(objectAcl("a/b", "acl&versionId=v1"), () => ok(acl))
      assert.match(failedMessage(versioned.result.actions, "bucket.acl_write"), /could not read on AWS/)
      assert.deepStrictEqual(versioned.seen, [])
    }),
  )

  it.effect("an ACL header beside an object write looks nothing up: the new object has no ACL to compare", () =>
    Effect.gen(function* () {
      const { result, seen } = yield* classify(captured("s3 PutObject public-read with owner and KMS key"), () => undefined)
      assert.strictEqual(byAction(result.actions, "bucket.acl_write").lookup, undefined)
      assert.deepStrictEqual(seen, [])
    }),
  )

  it.effect("ownership controls and the public access block, none only by their own codes", () =>
    Effect.gen(function* () {
      const ownership = testCall("s3", "PUT", "https://s3.us-east-1.amazonaws.com/my-bucket?ownershipControls", {
        body: '<OwnershipControls xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Rule><ObjectOwnership>ObjectWriter</ObjectOwnership></Rule></OwnershipControls>',
        headers: { "content-md5": "x" },
      })
      const current = yield* classify(ownership, () => ok('<OwnershipControls><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>'))
      assert.deepStrictEqual(lookupOf(current.result.actions, "bucket.acl_write"), [["ownership-controls", { ObjectOwnership: ["BucketOwnerEnforced"] }]])
      assert.deepStrictEqual(current.seen.map((r) => r.url), ["https://s3.us-east-1.amazonaws.com/my-bucket?ownershipControls"])
      const noControls = yield* classify(ownership, () => s3Error(404, "OwnershipControlsNotFoundError"))
      assert.deepStrictEqual(lookupOf(noControls.result.actions, "bucket.acl_write"), [["ownership-controls", "none: AWS has none"]])

      const flags = '<PublicAccessBlockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>'
      const block = yield* classify(captured("s3 PutPublicAccessBlock"), () => ok(flags))
      assert.deepStrictEqual(lookupOf(block.result.actions, "bucket.public_access_write"), [
        ["public-access-block", { BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true }],
      ])
      assert.deepStrictEqual(block.seen.map((r) => r.url), ["https://s3.us-east-1.amazonaws.com/my-bucket?publicAccessBlock"])
      const none = yield* classify(captured("s3 PutPublicAccessBlock"), () => s3Error(404, "NoSuchPublicAccessBlockConfiguration"))
      assert.deepStrictEqual(lookupOf(none.result.actions, "bucket.public_access_write"), [["public-access-block", "none: AWS has none"]])
      for (const answer of [s3Error(404, "NoSuchBucketPolicy"), ok("<PublicAccessBlockConfiguration><BlockPublicAcls>yes</BlockPublicAcls></PublicAccessBlockConfiguration>")]) {
        const failed = yield* classify(captured("s3 PutPublicAccessBlock"), () => answer)
        assert.match(failedMessage(failed.result.actions, "bucket.public_access_write"), /could not read on AWS/)
      }
    }),
  )
})

describe("the S3 lookups' expected owner (spar-13 §3.2)", () => {
  const owned = (owner: string) => {
    const c = captured("s3 PutBucketPolicy")
    return { ...c, headers: { ...c.headers, "x-amz-expected-bucket-owner": owner } }
  }
  const policyDoc = () => ok(JSON.stringify(allowDoc))

  it.effect("names the account the request names as owner, else the credential's, so S3 refuses another account's bucket", () =>
    Effect.gen(function* () {
      const plain = yield* classify(captured("s3 PutBucketPolicy"), policyDoc)
      assert.deepStrictEqual(plain.seen.map((r) => r.expectedBucketOwner), [account])
      const named = yield* classify(owned("210987654321"), policyDoc)
      assert.deepStrictEqual(named.seen.map((r) => r.expectedBucketOwner), ["210987654321"])
      const mismatch = yield* classify(captured("s3 PutBucketPolicy"), () => s3Error(403, "AccessDenied"))
      assert.match(failedMessage(mismatch.result.actions, "bucket.policy_write"), /could not read on AWS/)
    }),
  )

  it.effect("reads nothing for a credential the map names no account for", () =>
    Effect.gen(function* () {
      const { result, seen } = yield* classify(captured("s3 PutBucketPolicy"), policyDoc, { ...policy, credentials: [] })
      assert.include(failedMessage(result.actions, "bucket.policy_write"), "names no account")
      assert.deepStrictEqual(seen, [])
    }),
  )
})

describe("the Secrets Manager, Bedrock and IAM role lookups", () => {
  it.effect("a secret's resource policy: an operation fetch with its target, none when it has no policy", () =>
    Effect.gen(function* () {
      const current = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${account}:root` }, Action: "*", Resource: "*" }] }
      const found = yield* classify(captured("secretsmanager PutResourcePolicy naming any principal"), () =>
        ok(JSON.stringify({ ARN: "arn", Name: "prod/db", ResourcePolicy: JSON.stringify(current) })),
      )
      assert.deepStrictEqual(lookupOf(found.result.actions, "secret.policy_write"), [["secret-policy", current]])
      assert.deepStrictEqual(found.seen.map((r) => [r.operation, r.method, r.url, r.xAmzTarget, r.body]), [
        ["secretsmanager:GetResourcePolicy", "POST", "https://secretsmanager.us-east-1.amazonaws.com/", "secretsmanager.GetResourcePolicy", '{"SecretId":"prod/db"}'],
      ])
      const none = yield* classify(captured("secretsmanager PutResourcePolicy naming any principal"), () => ok('{"ARN":"arn","Name":"prod/db"}'))
      assert.deepStrictEqual(lookupOf(none.result.actions, "secret.policy_write"), [["secret-policy", "none: AWS has none"]])
      const failed = yield* classify(captured("secretsmanager PutResourcePolicy naming any principal"), () => ok('{"ResourcePolicy": 1}'))
      assert.match(failedMessage(failed.result.actions, "secret.policy_write"), /could not read on AWS/)
    }),
  )

  it.effect("invocation logging and a passed role: the configuration, the trust policy and the role's policy names", () =>
    Effect.gen(function* () {
      const trust = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Principal: { Service: "bedrock.amazonaws.com" }, Action: "sts:AssumeRole" }] }
      const role: Answers = (r) => {
        if (r.operation === "iam:GetRole") return iam("GetRole", `<Role><RoleName>log</RoleName><Arn>arn:aws:iam::${account}:role/log</Arn><AssumeRolePolicyDocument>${encodedDoc(trust)}</AssumeRolePolicyDocument></Role>`)
        if (r.operation === "iam:ListAttachedRolePolicies") {
          return iam("ListAttachedRolePolicies", "<IsTruncated>false</IsTruncated><AttachedPolicies><member><PolicyName>Logs</PolicyName><PolicyArn>arn:aws:iam::aws:policy/Logs</PolicyArn></member></AttachedPolicies>")
        }
        if (r.operation === "iam:ListRolePolicies") return iam("ListRolePolicies", "<IsTruncated>false</IsTruncated><PolicyNames><member>inline</member></PolicyNames>")
        if (r.operation === "bedrock:GetModelInvocationLoggingConfiguration") return ok('{"loggingConfig":{"s3Config":{"bucketName":"old-logs"},"textDataDeliveryEnabled":true}}')
        return undefined
      }
      const { result, seen } = yield* classify(captured("bedrock PutModelInvocationLoggingConfiguration"), role)
      assert.deepStrictEqual(lookupOf(result.actions, "bedrock.logging_write"), [["invocation-logging", { s3Config: { bucketName: "old-logs" }, textDataDeliveryEnabled: true }]])
      assert.deepStrictEqual(lookupOf(result.actions, "iam.pass_role"), [
        ["role-trust", trust],
        ["role-policies", { attached: [{ name: "Logs", arn: "arn:aws:iam::aws:policy/Logs" }], inline: ["inline"] }],
      ])
      assert.deepStrictEqual(
        seen.map((r) => [r.operation, r.url, r.body]),
        [
          ["bedrock:GetModelInvocationLoggingConfiguration", "https://bedrock.us-east-1.amazonaws.com/logging/modelinvocations", undefined],
          ["iam:GetRole", "https://iam.amazonaws.com/", "Action=GetRole&Version=2010-05-08&RoleName=log"],
          ["iam:ListAttachedRolePolicies", "https://iam.amazonaws.com/", "Action=ListAttachedRolePolicies&Version=2010-05-08&RoleName=log&MaxItems=1000"],
          ["iam:ListRolePolicies", "https://iam.amazonaws.com/", "Action=ListRolePolicies&Version=2010-05-08&RoleName=log&MaxItems=1000"],
        ].sort(),
      )
      const truncated: Answers = (r) =>
        r.operation === "iam:ListRolePolicies" ? iam("ListRolePolicies", "<IsTruncated>true</IsTruncated><PolicyNames><member>a</member></PolicyNames><Marker>m</Marker>") : role(r)
      const cut = yield* classify(captured("bedrock PutModelInvocationLoggingConfiguration"), truncated)
      assert.include(failedMessage(cut.result.actions, "iam.pass_role"), "longer than one page")
      assert.include(failedMessage(cut.result.actions, "iam.pass_role"), "needs iam:GetRole, iam:ListAttachedRolePolicies and iam:ListRolePolicies")
    }),
  )

  it.effect("no lookup where it would read nothing the request changes: a secret being created, a data retention record, a project's mode", () =>
    Effect.gen(function* () {
      for (const [name, action] of [
        ["secretsmanager CreateSecret as a cross-account replica", "secret.policy_write"],
        ["bedrock PutAccountDataRetentionStorage", "bedrock.logging_write"],
        ["bedrock UpdateProject data retention", "bedrock.logging_write"],
      ] as const) {
        const { result, seen } = yield* classify(captured(name), () => undefined)
        assert.isUndefined(byAction(result.actions, action).lookup, name)
        assert.deepStrictEqual(seen, [], name)
      }
    }),
  )
})

describe("a passed role in another account (spar-13 §3.1)", () => {
  it.effect("fails its lookup, which denies, rather than read a role of the same name in the credential's account", () =>
    Effect.gen(function* () {
      const c = captured("bedrock CreateModelCustomizationJob")
      const job = withBody(c, bodyText(c).replace(`arn:aws:iam::${account}:role/r`, "arn:aws:iam::210987654321:role/r"))
      const { result, seen } = yield* classify(job, () => undefined)
      assert.include(failedMessage(result.actions, "iam.pass_role"), "account 210987654321")
      assert.isFalse(seen.some((r) => r.operation.startsWith("iam:")))
    }),
  )
})

const sortedSeen = (seen: ReadonlyArray<AwsLookupRequest>) => seen.map((r) => [r.operation, r.url, r.body]).sort()

describe("what the lookups feed", () => {
  const current = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Principal: { AWS: account }, Action: "s3:*", Resource: "*" }] }
  const changed = { ...current, Statement: [{ ...current.Statement[0], Principal: "*" }] }

  it.effect("the approval's documents, and a failed lookup makes the call unreviewable", () =>
    Effect.gen(function* () {
      const { call, result } = yield* classify(captured("s3 PutBucketPolicy"), () => ok(JSON.stringify(current)))
      const decision = evaluateAws(policy, { agentId: "laptop", actions: result.actions })
      const gathered = yield* gatherAwsIntent(call, decision, policy)
      assert.deepStrictEqual(gathered.unreviewable, [])
      const looked = (gathered.documents ?? []).filter((d) => d.key.startsWith("lookup:"))
      assert.deepStrictEqual(looked.map((d) => [d.key, d.label, d.document]), [["lookup:0:bucket-policy", "Bucket policy of my-bucket, as S3 has it now", current]])

      const failed = yield* classify(captured("s3 PutBucketPolicy"), () => s3Error(404, "NoSuchBucket"))
      const unreviewable = yield* gatherAwsIntent(call, evaluateAws(policy, { agentId: "laptop", actions: failed.result.actions }), policy)
      assert.strictEqual(unreviewable.unreviewable.length, 1)
      assert.match(unreviewable.unreviewable[0] ?? "", /^scro: denied bucket.policy_write on bucket my-bucket/)

      // spar-14 §3.3: an answer signed with another key pair than the call's, or with none, is a failed lookup.
      for (const stamp of ["7c".repeat(16), undefined]) {
        const other = yield* classify(captured("s3 PutBucketPolicy"), () => ({ status: 200, body: utf8(JSON.stringify(current)), ...(stamp === undefined ? {} : { stamp }) }))
        const lookup = other.result.actions[0]?.lookup
        assert.strictEqual(lookup?._tag, "Failed")
        assert.include(lookup?._tag === "Failed" ? lookup.message : "", "signed with another credential stamp than the call's")
      }
    }),
  )

  it.effect("the re-check: the same state matches, a changed one or a failed lookup does not", () =>
    Effect.gen(function* () {
      const { call, result } = yield* classify(captured("s3 PutBucketPolicy"), () => ok(JSON.stringify(current)))
      const decision = evaluateAws(policy, { agentId: "laptop", actions: result.actions })
      const gathered = yield* gatherAwsIntent(call, decision, policy)
      const intent = buildAwsIntent({ call, url: result.url, decision, gathered, credential: { id: "aws-main", account }, bodyHmac: "0".repeat(64) })
      const signed = awsIntentSignedActions(intent)

      const same = yield* classify(captured("s3 PutBucketPolicy"), () => ok(JSON.stringify(current)))
      assert.strictEqual(awsRecheckDifference(signed, same.result.actions), undefined)
      const moved = yield* classify(captured("s3 PutBucketPolicy"), () => ok(JSON.stringify(changed)))
      assert.match(awsRecheckDifference(signed, moved.result.actions) ?? "", /^scro: bucket.policy_write bucket my-bucket .* changed on AWS since the person approved it/)
      const gone = yield* classify(captured("s3 PutBucketPolicy"), () => s3Error(503, "SlowDown"))
      assert.match(awsRecheckDifference(signed, gone.result.actions) ?? "", /^scro cannot re-check bucket.policy_write/)
      // A grant's re-check compares this call's classified actions with fresh ones.
      assert.strictEqual(awsRecheckDifference(result.actions.map(awsSignedAction), same.result.actions), undefined)
      assert.deepStrictEqual(sortedSeen(same.seen), sortedSeen(moved.seen))
    }),
  )
})

describe("the account check", () => {
  const stamp = "5a".repeat(16)
  const sts = (answerAccount: string, answerStamp: string | null = stamp): Answers => (r) =>
    r.operation === "sts:GetCallerIdentity"
      ? {
          status: 200,
          body: utf8(
            `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::${answerAccount}:user/ada</Arn><Account>${answerAccount}</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`,
          ),
          ...(answerStamp === null ? {} : { stamp: answerStamp }),
        }
      : undefined
  const next: AwsPolicy = { ...policy, credentials: [{ credential: "aws-main", account }, { credential: "aws-new", account: "210987654321" }] }

  it.effect("checks each new entry with GetCallerIdentity in the region named, refuses another account, and returns every account read with its stamp", () =>
    Effect.gen(function* () {
      const fine = yield* withAws(sts("210987654321"), awsCredentialMapIssue(policy, next, { "aws-new": "eu-west-1" }))
      assert.deepStrictEqual(fine.result, { issue: undefined, read: [{ credential: "aws-new", region: "eu-west-1", account: "210987654321", stamp }] })
      assert.deepStrictEqual(fine.seen.map((r) => [r.operation, r.method, r.url, r.body]), [
        ["sts:GetCallerIdentity", "POST", "https://sts.eu-west-1.amazonaws.com/", "Action=GetCallerIdentity&Version=2011-06-15"],
      ])
      const other = yield* withAws(sts("999999999999"), awsCredentialMapIssue(policy, next, { "aws-new": "eu-west-1" }))
      assert.deepStrictEqual(other.result, {
        issue: "aws-new's key pair is in account 999999999999, not 210987654321.",
        read: [{ credential: "aws-new", region: "eu-west-1", account: "999999999999", stamp }],
      })
    }),
  )

  it.effect("refuses an entry with no region, a bad region, a failed lookup or an answer without a credential stamp", () =>
    Effect.gen(function* () {
      const noRegion = yield* withAws(sts("210987654321"), awsCredentialMapIssue(policy, next, {}))
      assert.match(noRegion.result.issue ?? "", /^Name the region to check aws-new in/)
      assert.deepStrictEqual(noRegion.seen, [])
      const badRegion = yield* withAws(sts("210987654321"), awsCredentialMapIssue(policy, next, { "aws-new": "mars-1" }))
      assert.match(badRegion.result.issue ?? "", /^scro could not check which account aws-new is in/)
      const failed = yield* withAws(() => undefined, awsCredentialMapIssue(awsDefaultPolicy, policy, { "aws-main": "us-east-1" }))
      assert.match(failed.result.issue ?? "", /^scro could not check which account aws-main is in .*The vault must be open/)
      const unstamped = yield* withAws(sts(account, null), awsCredentialMapIssue(awsDefaultPolicy, policy, { "aws-main": "us-east-1" }))
      assert.deepStrictEqual(unstamped.result, {
        issue: "scro could not check which account aws-main is in (the proxy process's answer names no credential stamp). The vault must be open, and the credential must name sts.us-east-1.amazonaws.com.",
        read: [],
      })
    }),
  )
})
