/**
 * "From now on" on the gate `gcp` and what settles or ends a yes
 * (`docs/design/gate-parity.md` G2, G3): a Storage object's bucket, which
 * names no project; a Vertex AI resource, then its whole project; each
 * offered only when it allows the request; settling and a version's end of
 * a yes judged on the stored intent.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { Base64Url } from "effect/encoding"
import type { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"
import { classifyGcpCall } from "./classify"
import { type GcpGrant, gcpGrantScopeFor } from "./grant"
import { buildGcpIntent, gatherGcpIntent } from "./intent"
import { evaluateGcp, gcpDefaultPolicy, type GcpPolicy } from "./policy"
import { gcpAskedAction } from "./present"
import { gcpLetsThrough, gcpPolicyEnds, gcpRuleChip, gcpRuleReach, gcpStopAskingDrafts } from "./stop-asking"

const authorize = (method: string, url: string, body: object | string = ""): AuthorizeRequest => ({
  request_id: "req-1",
  gate: "gcp",
  agent_id: "laptop",
  agent_addr: "127.0.0.1",
  credential_ids: ["gcp-main"],
  credential_stamps: { "gcp-main": "0".repeat(32) },
  method,
  url,
  headers: { "content-type": "application/json", "x-goog-user-project": "p1" },
  body_b64: Base64Url.encode(utf8(typeof body === "string" ? body : JSON.stringify(body))),
  body_truncated: false,
  body_sha256: "0".repeat(64),
  signing: null,
})

const intentOf = (policy: GcpPolicy, call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const out = classifyGcpCall(call)
    if (Result.isFailure(out)) return assert.fail(out.failure.message)
    const decision = evaluateGcp(policy, { agentId: call.agent_id, actions: out.success.actions })
    const gathered = yield* gatherGcpIntent(call, decision, policy)
    return buildGcpIntent({ call, url: call.url, decision, gathered, credential: { id: "gcp-main" }, bodyHmac: "1".repeat(64) })
  })

const download = authorize("GET", "https://storage.googleapis.com/storage/v1/b/cassettes/o/a.yaml?alt=media")
const cache = authorize("PATCH", "https://us-central1-aiplatform.googleapis.com/v1/projects/p1/locations/us-central1/cachedContents/c1", { ttl: "60s" })

describe("from now on on Google Cloud", () => {
  it.effect("drafts a Storage object's bucket, with no project, which Storage names none of", () =>
    Effect.gen(function* () {
      const drafts = gcpStopAskingDrafts(gcpDefaultPolicy, yield* intentOf(gcpDefaultPolicy, download))
      assert.deepStrictEqual(
        drafts.map((d) => [d.reach, d.rule]),
        [["resource", { action: "object.read", resource: "gs://cassettes/*", when: { bucket: "cassettes" }, mode: "allow" }]],
      )
      const [bucket] = drafts
      if (bucket === undefined) return assert.fail("no draft")
      assert.strictEqual(gcpRuleReach(bucket.rule), "do object.read on any object in bucket cassettes")
      assert.strictEqual(gcpRuleChip(bucket.rule), "bucket cassettes")
    }),
  )

  it.effect("#6: drops the ephemeral cachedContents narrow reach and offers the whole project", () =>
    Effect.gen(function* () {
      const drafts = gcpStopAskingDrafts(gcpDefaultPolicy, yield* intentOf(gcpDefaultPolicy, cache))
      assert.deepStrictEqual(
        drafts.map((d) => [d.reach, d.rule]),
        [["project", { action: "vertex.cache_write", project: "p1", mode: "allow" }]],
      )
    }),
  )

  it.effect("is not offered where an ask rule the person wrote ties with it", () =>
    Effect.gen(function* () {
      // Narrower in the model condition, wider in the location and the resource: neither outranks the resource draft, and the project draft is outranked.
      const tie: GcpPolicy = {
        ...gcpDefaultPolicy,
        rules: [...gcpDefaultPolicy.rules, { action: "vertex.cache_write", project: "p1", resource: "projects/p1/*", when: { model: "*" }, mode: "ask" }],
      }
      assert.deepStrictEqual(gcpStopAskingDrafts(tie, yield* intentOf(tie, cache)), [])
    }),
  )
})

describe("settling and a version's end of a yes on Google Cloud", () => {
  it.effect("lets a waiting download through by a grant on it or a version that allows it, and ends a yes a version denies", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(gcpDefaultPolicy, download)
      const action = gcpAskedAction(intent) ?? assert.fail("no action")
      const scope = gcpGrantScopeFor(gcpDefaultPolicy, { agentId: "laptop", action, limit: { minutes: 60, uses: 5 } })
      if (Result.isFailure(scope)) return assert.fail(scope.failure.message)
      const grant: GcpGrant = { id: "grt_1", scope: scope.success, createdAt: 0, used: 0 }
      assert.isFalse(gcpLetsThrough(gcpDefaultPolicy, intent, [], 1))
      assert.isTrue(gcpLetsThrough(gcpDefaultPolicy, intent, [grant], 1))
      const [draft] = gcpStopAskingDrafts(gcpDefaultPolicy, intent)
      assert.isTrue(gcpLetsThrough(draft?.policy ?? gcpDefaultPolicy, intent, [], 1))
      assert.isNull(gcpPolicyEnds(gcpDefaultPolicy, intent, grant, 1))
      assert.strictEqual(gcpPolicyEnds(draft?.policy ?? gcpDefaultPolicy, intent, null, 1), "policy")
      const denying: GcpPolicy = { ...gcpDefaultPolicy, rules: [...gcpDefaultPolicy.rules, { action: "object.read", resource: "gs://cassettes/*", mode: "deny" }] }
      assert.strictEqual(gcpPolicyEnds(denying, intent, grant, 1), "forbidden")
    }),
  )
})
