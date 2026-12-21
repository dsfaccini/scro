/**
 * The Google Cloud policy, grants, intent and presenter: each row's default,
 * each lock under every policy, doubt, sets of names, exact grants, the
 * effective diff, and approval views whose every item names a leaf of the
 * signed intent.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import type { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"
import { canonicalJson } from "../intent"
import { asJson, resolvePointer } from "../render-model"
import { gcpActionNames, gcpActions } from "./actions"
import { classifyGcpCall, type GcpAction } from "./classify"
import { coveringGcpGrants, type GcpGrant, gcpGrantScopeFor } from "./grant"
import { buildGcpIntent, gatherGcpIntent, gcpIntentSummary, parseGcpIntent } from "./intent"
import { evaluateGcp, gcpDefaultPolicy, GcpPolicy, type GcpRule } from "./policy"
import { gcpAgentProposalIssue, gcpPolicyDiff } from "./policy-diff"
import { gcpApprovalContext, gcpGrantOffer, gcpPresenter } from "./present"
import { applyGcpEdits } from "./proposal"
import { gcpPayloadVisibilityOf } from "./policy"

const vertex = "https://us-central1-aiplatform.googleapis.com/v1/projects/p1/locations/us-central1"

const authorize = (method: string, url: string, body: object | string = ""): AuthorizeRequest => ({
  request_id: "req-1",
  gate: "gcp",
  agent_id: "agent-1",
  agent_addr: "127.0.0.1",
  credential_ids: ["gcp-main"],
  credential_stamps: { "gcp-main": "0".repeat(32) },
  method,
  url,
  headers: { "content-type": "application/json", "user-agent": "google-genai-sdk/2.32.0", "x-goog-user-project": "p1" },
  body_b64: Base64Url.encode(utf8(typeof body === "string" ? body : JSON.stringify(body))),
  body_truncated: false,
  body_sha256: "0".repeat(64),
  signing: null,
})

const actionsOf = (call: AuthorizeRequest): ReadonlyArray<GcpAction> => {
  const out = classifyGcpCall(call)
  if (Result.isFailure(out)) throw new Error(out.failure.message)
  return out.success.actions
}

const decide = (policy: GcpPolicy, call: AuthorizeRequest) => evaluateGcp(policy, { agentId: call.agent_id, actions: actionsOf(call) })

const generate = authorize("POST", `${vertex}/publishers/google/models/gemini-2.5-flash:generateContent`, { contents: [{ parts: [{ text: "hi" }] }] })
const download = authorize("GET", "https://storage.googleapis.com/storage/v1/b/cassettes/o/a.yaml?alt=media")
const withImage = authorize("POST", `${vertex}/publishers/google/models/gemini-2.5-flash:generateContent`, {
  contents: [{ parts: [{ fileData: { fileUri: "gs://cassettes/cat.png", mimeType: "image/png" } }] }],
})
const keyCreate = authorize("POST", "https://iam.googleapis.com/v1/projects/p1/serviceAccounts/sa@p1.iam.gserviceaccount.com/keys", {})
const projectGrant = authorize("POST", "https://cloudresourcemanager.googleapis.com/v3/projects/p1:setIamPolicy", { policy: {} })

const lockedCalls: ReadonlyArray<AuthorizeRequest> = [
  keyCreate,
  projectGrant,
  authorize("POST", "https://storage.googleapis.com/storage/v1/projects/p1/hmacKeys?serviceAccountEmail=sa%40p1.iam.gserviceaccount.com"),
  authorize("POST", `${vertex}/featureOnlineStores/s/featureViews/v:generateFetchAccessToken`, {}),
  authorize("POST", "https://iam.googleapis.com/v1/projects/p1/locations/global/workloadIdentityPools/gh/providers?workloadIdentityPoolProviderId=x", {}),
]

const allowAll: GcpPolicy = { rules: [{ action: "*", mode: "allow" }], grantCaps: [] }

describe("the default policy", () => {
  it("gives each unlocked action its default mode, and locks the rest", () => {
    for (const name of gcpActionNames) {
      const rule = gcpDefaultPolicy.rules.find((r) => r.action === name)
      assert.strictEqual(rule?.mode, gcpActions[name].locked ? undefined : gcpActions[name].defaultMode, name)
    }
    assert.deepStrictEqual(
      gcpActionNames.filter((n) => gcpActions[n].locked),
      ["vertex.token_mint", "storage.hmac_key_write", "iam.credential_write", "iam.policy_grant", "iam.federation_write"],
    )
  })

  it("allows Vertex AI inference and reads, asks for a download and a gs:// URI, denies a project delete", () => {
    assert.strictEqual(decide(gcpDefaultPolicy, generate).mode, "allow")
    assert.strictEqual(decide(gcpDefaultPolicy, authorize("GET", `${vertex}/endpoints`)).mode, "allow")
    assert.strictEqual(decide(gcpDefaultPolicy, download).mode, "ask")
    assert.deepStrictEqual(decide(gcpDefaultPolicy, withImage).actions.map((d) => [d.action.action, d.mode]), [
      ["vertex.invoke", "allow"],
      ["object.read", "ask"],
    ])
    assert.strictEqual(decide(gcpDefaultPolicy, authorize("DELETE", "https://cloudresourcemanager.googleapis.com/v3/projects/p1")).mode, "deny")
  })
})

describe("locked actions", () => {
  it("are deny under every policy, one that allows * among them", () => {
    for (const policy of [gcpDefaultPolicy, allowAll, { rules: [{ action: "iam.*", mode: "ask" } satisfies GcpRule], grantCaps: [] }]) {
      for (const call of lockedCalls) {
        const decision = decide(policy, call)
        assert.strictEqual(decision.mode, "deny", call.url)
        assert.isTrue(decision.actions.some((d) => d.because._tag === "Locked"), call.url)
      }
    }
  })

  it("cannot be loosened by a rule", () => {
    assert.isTrue(Result.isFailure(Schema.decodeUnknownResult(GcpPolicy)({ rules: [{ action: "iam.credential_write", mode: "allow" }], grantCaps: [] })))
    assert.isTrue(Result.isFailure(applyGcpEdits(gcpDefaultPolicy, [{ _tag: "AddRule", rule: { action: "iam.policy_grant", mode: "ask" } }])))
  })
})

describe("rules", () => {
  const policy = (rules: ReadonlyArray<GcpRule>): GcpPolicy => ({ rules: [...gcpDefaultPolicy.rules, ...rules], grantCaps: [] })

  it("match a project, a location, a resource and a model", () => {
    const deny = policy([{ action: "vertex.invoke", project: "p1", when: { model: "google/gemini-*" }, mode: "deny" }])
    assert.strictEqual(decide(deny, generate).mode, "deny")
    const other = policy([{ action: "vertex.invoke", project: "p2", mode: "deny" }])
    assert.strictEqual(decide(other, generate).mode, "allow")
    const reads = policy([{ action: "object.read", resource: "gs://cassettes/*", mode: "allow" }])
    assert.strictEqual(decide(reads, download).mode, "allow")
    assert.strictEqual(decide(reads, withImage).mode, "allow")
  })

  it("read doubt as fail closed: an unknown target matches an allow only by *", () => {
    const cut = { ...withImage, body_truncated: true }
    const scoped = policy([{ action: "object.read", resource: "gs://cassettes/*", mode: "allow" }])
    assert.strictEqual(decide(scoped, cut).mode, "ask")
    // `resource: "*"` ranks above an absent resource, so it outranks the default `ask`.
    const any = policy([
      { action: "object.read", resource: "*", mode: "allow" },
      { action: "iam.act_as", resource: "*", mode: "allow" },
      { action: "vertex.data_read", resource: "*", mode: "allow" },
    ])
    assert.strictEqual(decide(any, cut).mode, "allow")
    // A bucket names no project, so a project-scoped allow does not reach it, and a project-scoped deny does.
    assert.strictEqual(decide(policy([{ action: "object.read", project: "p1", mode: "allow" }]), download).mode, "ask")
    assert.strictEqual(decide(policy([{ action: "*", project: "p9", mode: "deny" }]), download).mode, "deny")
  })

  it("match a set of names only when the pattern covers all of it", () => {
    const job = authorize("POST", `${vertex}/batchPredictionJobs`, {
      inputConfig: { gcsSource: { uris: ["gs://in/batch/*.jsonl"] } },
      outputConfig: { gcsDestination: { outputUriPrefix: "gs://out/run1/" } },
    })
    const narrow = policy([
      { action: "vertex.job_create", project: "p1", mode: "allow" },
      { action: "object.read", resource: "gs://in/batch/a.jsonl", mode: "allow" },
      { action: "object.write", resource: "gs://out/run1/*", mode: "allow" },
    ])
    assert.deepStrictEqual(decide(narrow, job).actions.map((d) => [d.action.action, d.mode]), [
      ["vertex.job_create", "allow"],
      ["object.read", "ask"],
      ["object.write", "allow"],
    ])
    const deny = policy([{ action: "object.read", resource: "gs://in/batch/a.jsonl", mode: "deny" }])
    assert.strictEqual(decide(deny, job).mode, "deny")
  })
})

describe("grants", () => {
  it("cover the same method on the same targets, and nothing a set or doubt names", () => {
    const [action] = actionsOf(download)
    if (action === undefined) throw new Error("no action")
    const scope = gcpGrantScopeFor(gcpDefaultPolicy, { agentId: "agent-1", action, limit: { minutes: 30, uses: 5 } })
    if (Result.isFailure(scope)) throw new Error(scope.failure.message)
    const grant: GcpGrant = { id: "g1", scope: scope.success, createdAt: 0, used: 0 }
    const covered = (call: AuthorizeRequest) => coveringGcpGrants(gcpDefaultPolicy, decide(gcpDefaultPolicy, call), [grant], { agentId: "agent-1", now: 1000 })
    assert.deepStrictEqual(covered(download), [{ id: "g1", count: 1 }])
    assert.strictEqual(covered(authorize("GET", "https://storage.googleapis.com/storage/v1/b/cassettes/o/b.yaml?alt=media")), undefined)
    assert.isTrue(Result.isFailure(gcpGrantScopeFor(gcpDefaultPolicy, { agentId: "agent-1", action, limit: { minutes: 600, uses: 5 } })))
    const unknown = actionsOf({ ...withImage, body_truncated: true }).find((a) => a.action === "object.read")
    if (unknown === undefined) throw new Error("no object.read")
    assert.isTrue(Result.isFailure(gcpGrantScopeFor(gcpDefaultPolicy, { agentId: "agent-1", action: unknown, limit: { minutes: 1, uses: 1 } })))
  })
})

describe("the effective diff and proposals", () => {
  it("shows a loosening and its loophole warning, and stops an agent from allowing a high-impact action", () => {
    const next: GcpPolicy = { rules: [...gcpDefaultPolicy.rules, { action: "object.write", resource: "gs://cassettes/*", mode: "allow" }], grantCaps: [] }
    const diff = gcpPolicyDiff(gcpDefaultPolicy, next)
    assert.isFalse(diff.tooLargeToCompare)
    assert.isTrue(diff.modes.some((c) => c.action === "object.write" && c.loosens && c.after === "allow"))
    assert.isTrue(gcpPresenter.policyChange(gcpDefaultPolicy, next).loopholes.some((l) => l.change.startsWith("object.write")))
    assert.strictEqual(gcpAgentProposalIssue(gcpDefaultPolicy, next)?._tag, "HighImpact")
    const narrower: GcpPolicy = { rules: [...gcpDefaultPolicy.rules, { action: "vertex.invoke", project: "p9", mode: "deny" }], grantCaps: [] }
    assert.strictEqual(gcpAgentProposalIssue(gcpDefaultPolicy, narrower), undefined)
  })
})

describe("the intent and the approval view", () => {
  const intentOf = (call: AuthorizeRequest) =>
    Effect.gen(function* () {
      const decision = decide(gcpDefaultPolicy, call)
      const gathered = yield* gatherGcpIntent(call, decision)
      return buildGcpIntent({ call, url: call.url, decision, gathered, credential: { id: "gcp-main" }, bodyHmac: "1".repeat(64) })
    })

  it.effect("titles the approval with the method's verb and resource, so a delete reads as one", () =>
    Effect.gen(function* () {
      const title = (call: AuthorizeRequest) => Effect.map(intentOf(call), (intent) => gcpPresenter.approval(intent)[0]?.title)
      assert.strictEqual(yield* title(authorize("DELETE", "https://storage.googleapis.com/storage/v1/b/b1")), "Delete bucket")
      assert.strictEqual(yield* title(authorize("PATCH", "https://storage.googleapis.com/storage/v1/b/b1", { labels: { a: "b" } })), "Patch bucket")
      assert.strictEqual(
        yield* title(authorize("PUT", "https://storage.googleapis.com/storage/v1/b/b1/iam", { bindings: [{ members: ["allUsers"] }] })),
        "Set IAM policy of bucket",
      )
    }),
  )

  it.effect("round-trips through canonical JSON, and every view item names a leaf", () =>
    Effect.gen(function* () {
      for (const call of [download, withImage, { ...withImage, body_truncated: true }, authorize("PUT", "https://storage.googleapis.com/storage/v1/b/b1/iam", { bindings: [{ members: ["allUsers"] }] })]) {
        const intent = yield* intentOf(call)
        const text = canonicalJson(intent)
        if (Result.isFailure(text)) throw new Error("not canonical")
        const parsed = parseGcpIntent(text.success)
        assert.isTrue(Result.isSuccess(parsed), call.url)
        const doc = asJson(intent)
        if (doc === undefined) throw new Error("not JSON")
        for (const section of gcpPresenter.approval(intent)) {
          for (const item of section.items) {
            const node = resolvePointer(doc, item.ref)
            assert.isTrue(node !== undefined && (node === null || typeof node !== "object"), `${call.url}: ${item.ref}`)
          }
        }
        assert.notInclude(text.success, "hi\"")
      }
    }),
  )

  it.effect("signs the quota project and findings, and offers an exact grant for one asked action", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(download)
      assert.deepStrictEqual(
        intent.facts.map((f) => f.key),
        ["gcp:method", "gcp:document", "gcp:quota-project"],
      )
      assert.strictEqual(gcpIntentSummary(intent), "object.read on gs://cassettes/a.yaml")
      const offer = gcpGrantOffer(gcpDefaultPolicy, intent)
      assert.deepStrictEqual(offer?.choices.map((c) => c.width), ["exact"])
      const policyIntent = yield* intentOf(authorize("PUT", "https://storage.googleapis.com/storage/v1/b/b1/iam", { bindings: [{ members: ["allUsers"] }] }))
      assert.deepStrictEqual(
        policyIntent.facts.map((f) => f.key),
        ["gcp:method", "gcp:document", "gcp:quota-project", "request:unshown", "gcp:body-members", "finding:0:public", "loophole:bucket.policy_write"],
      )
    }),
  )

  it.effect("counts a bucket name shown as a target and warns about its unshown labels", () =>
    Effect.gen(function* () {
      const intent = yield* intentOf(authorize("POST", "https://storage.googleapis.com/storage/v1/b?project=p1", {
        name: "example-bucket",
        labels: { sample: "fixture-only" },
      }))
      assert.strictEqual(intent.facts.find((fact) => fact.key === "request:unshown")?.value, "labels")
      assert.strictEqual(gcpPresenter.approval(intent)[0]?.items.find((item) => item.ref === "/actions/0/targets/bucket")?.style, "agent")
      assert.deepStrictEqual(gcpApprovalContext(gcpDefaultPolicy, intent, null)[0], {
        label: "Not shown here", text: "Approving sends these fields unseen.", tone: "warning",
      })
    }),
  )

  it("defaults absent GcpPolicy payloadVisibility to redacted and preserves explicit values across edits", () => {
    assert.strictEqual(gcpPayloadVisibilityOf(gcpDefaultPolicy), "redacted")
    const explicit = { ...gcpDefaultPolicy, payloadVisibility: "summary" as const }
    assert.strictEqual(gcpPayloadVisibilityOf(explicit), "summary")
    const edited = Result.getOrThrow(applyGcpEdits(explicit, [{ _tag: "AddRule", rule: { action: "object.read", mode: "allow" } }]))
    assert.strictEqual(edited.payloadVisibility, "summary")
  })
})
