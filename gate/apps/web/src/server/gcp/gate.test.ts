// The Google Cloud gate through the authorize flow: inference allowed by
// default, a held ask answered with SCRO_APPROVAL_PENDING and let through
// once the person approves on the vault page, each lock denied with
// SCRO_LOCKED under a signed policy that allows `*`, and an unclassified
// call denied.
import type { AuthorizeRequest, AuthorizeResponse } from "@scro/core"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Schema } from "effect"
import { approve, callFor, newAuthenticator, pendingApprovals, runOutHold, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { handlerFor } from "../authorize/flow"
import { createPolicyDraft } from "../policy/handlers"
import { gcpGate } from "./gate"

const flow = handlerFor(gcpGate)

const gcpCall = (method: string, url: string, body?: object): AuthorizeRequest => ({
  ...callFor({
    method,
    url,
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    headers: { "content-type": "application/json", "user-agent": "google-genai-sdk/2.32.0 gl-python/3.13" },
    candidates: ["gcp-main"],
  }),
  gate: "gcp",
  credential_ids: ["gcp-main"],
})

const decide = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const { outcome } = yield* flow.decide(call, new AbortController().signal)
    return yield* flow.answer(call, outcome)
  })

const GoogleError = Schema.fromJsonString(
  Schema.Struct({
    error: Schema.Struct({
      code: Schema.Int,
      message: Schema.String,
      status: Schema.String,
      details: Schema.Array(Schema.Struct({ reason: Schema.String, metadata: Schema.optionalKey(Schema.Struct({ approval: Schema.String })) })),
    }),
  }),
)

const denied = (answer: AuthorizeResponse) => {
  if (answer.decision !== "deny") return assert.fail(`a deny, not ${answer.decision}`)
  assert.strictEqual(answer.content_type, "application/json")
  const { error } = Schema.decodeUnknownSync(GoogleError)(answer.body)
  return { status: answer.status, pending: answer.pending_approval, message: error.message, reason: error.details[0]?.reason, approval: error.details[0]?.metadata?.approval }
}

const vertex = "https://us-central1-aiplatform.googleapis.com/v1beta1/projects/p1/locations/us-central1"
const generate = gcpCall("POST", `${vertex}/publishers/google/models/gemini-2.5-flash:generateContent`, { contents: [{ role: "user", parts: [{ text: "hi" }] }] })
const download = gcpCall("GET", "https://storage.googleapis.com/storage/v1/b/cassettes/o/vertex.yaml?alt=media")
const locked: ReadonlyArray<AuthorizeRequest> = [
  gcpCall("POST", "https://iam.googleapis.com/v1/projects/p1/serviceAccounts/sa@p1.iam.gserviceaccount.com/keys", {}),
  gcpCall("POST", "https://cloudresourcemanager.googleapis.com/v3/projects/p1:setIamPolicy", { policy: {} }),
  gcpCall("POST", "https://storage.googleapis.com/storage/v1/projects/p1/hmacKeys?serviceAccountEmail=sa%40p1.iam.gserviceaccount.com"),
  gcpCall("POST", `${vertex}/notebookRuntimes/r1:generateAccessToken`, {}),
  gcpCall("POST", "https://iam.googleapis.com/v1/projects/p1/locations/global/workloadIdentityPools?workloadIdentityPoolId=gh", {}),
]

const layer = () => worldLayer(new TestWorld())

describe("the Google Cloud gate", () => {
  it.effect("allows Vertex AI inference with the one candidate", () =>
    Effect.gen(function* () {
      const answer = yield* decide(generate)
      assert.deepStrictEqual(answer.decision === "allow" ? answer.credential_id : answer, "gcp-main")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("holds an ask, answers SCRO_APPROVAL_PENDING past the hold, and lets the request through once approved", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, phone)).status, 200)
      const held = yield* Effect.forkChild(decide(download))
      const [id = ""] = yield* pendingApprovals(browser)
      yield* runOutHold()
      const refusal = denied(yield* Fiber.join(held))
      assert.deepStrictEqual([refusal.status, refusal.pending, refusal.reason, refusal.approval], [403, true, "SCRO_APPROVAL_PENDING", id])
      assert.include(refusal.message, `Run scro approval wait ${id}, then send the same request again.`)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      const retry = yield* decide(download)
      assert.strictEqual(retry.decision, "allow")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("denies each locked action with SCRO_LOCKED, under the defaults and a signed policy that allows *", () =>
    Effect.gen(function* () {
      for (const call of locked) {
        const answer = denied(yield* decide(call))
        assert.deepStrictEqual([answer.status, answer.pending, answer.reason], [403, false, "SCRO_LOCKED"], call.url)
      }
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, phone)).status, 200)
      const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "gcp", base: null, policy: { rules: [{ action: "*", mode: "allow" }], grantCaps: [] } })
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)
      assert.strictEqual((yield* decide(download)).decision, "allow")
      for (const call of locked) {
        const answer = denied(yield* decide(call))
        assert.strictEqual(answer.reason, "SCRO_LOCKED", call.url)
        assert.include(answer.message, "the action is locked and no policy can allow it")
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("denies a project delete by default and an unclassified call, with SCRO_DENIED", () =>
    Effect.gen(function* () {
      const remove = denied(yield* decide(gcpCall("DELETE", "https://cloudresourcemanager.googleapis.com/v3/projects/p1")))
      assert.deepStrictEqual([remove.reason, remove.message], ["SCRO_DENIED", "scro: denied project.delete (cloudresourcemanager.projects.delete) on projects/p1: the policy denies it"])
      const unknown = denied(yield* decide(gcpCall("GET", `${vertex}/endpoints/e1:predict`)))
      assert.strictEqual(unknown.reason, "SCRO_DENIED")
      assert.match(unknown.message, /^scro: denied GET us-central1-aiplatform\.googleapis\.com\/v1beta1\/projects\/p1\/locations\/us-central1\/endpoints\/e1:predict: no aiplatform method/)
    }).pipe(Effect.provide(layer())),
  )
})
