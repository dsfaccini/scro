// The Google Workspace gate through the authorize flow: each action's
// default from a real request; a send's hidden Bcc and the domains the policy
// lists as internal on the approval; a share named by its looked-up file, and
// refused when the lookup fails; a draft sent by id refused; grants and
// "from now on" rules for an address and for an internal domain.
import { type AuthorizeRequest, type AuthorizeResponse, sentenceText } from "@scro/core"
import { type WorkspaceActionName, workspaceActions, workspaceDefaultPolicy, workspaceDraftContentMessage, type WorkspacePolicy } from "@scro/core/googleworkspace"
import { assert, beforeEach, describe, it } from "@effect/vitest"
import { Effect, Fiber, Schema } from "effect"
import { utf8 } from "../../../../../packages/core/src/digest"
import { D, events, G, realRequests, send, type Sent, stamp } from "../../../../../packages/core/src/googleworkspace/requests.fixture"
import { Answer, approvalDetail, approve, begin, brokerPost, decode, denyReason, newAuthenticator, pendingApprovals, queue, runOutHold, setUp, signDraft, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import type { SoftwareAuthenticator } from "../../../test/software-authenticator"
import { testWorkspace, testWorkspaceGate, withWorkspaceGate, workspaceCall, workspaceCredentialId } from "../../../test/workspace-gate"
import { chooseRoute, stopAskingRoute } from "../approvals/handlers"
import { handlerFor } from "../authorize/flow"
import { evaluateScopeMode } from "../bundles/floor"
import { createPolicyDraft, getPolicy, reviewPolicy } from "../policy/handlers"

const flow = handlerFor(testWorkspaceGate)
const layer = () => worldLayer(new TestWorld(), undefined, withWorkspaceGate)

const decide = (call: AuthorizeRequest, signal: AbortSignal = new AbortController().signal) =>
  Effect.gen(function* () {
    const { outcome } = yield* flow.decide(call, signal)
    return yield* flow.answer(call, outcome)
  })

const Deny = Schema.fromJsonString(
  Schema.Struct({
    error: Schema.Struct({
      code: Schema.Int,
      message: Schema.String,
      status: Schema.String,
      details: Schema.Tuple([Schema.Struct({ "@type": Schema.String, reason: Schema.String, domain: Schema.String, metadata: Schema.optionalKey(Schema.Struct({ approval: Schema.String })) })]),
    }),
  }),
)

const denied = (answer: AuthorizeResponse) => {
  if (answer.decision !== "deny") return assert.fail(`a deny, not ${answer.decision}`)
  const { error } = Schema.decodeUnknownSync(Deny)(answer.body)
  assert.strictEqual(answer.status, 403)
  assert.match(error.message, /^scro: /)
  const [info] = error.details
  return { message: error.message, reason: info.reason, approval: info.metadata?.approval }
}

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

const signWorkspacePolicy = (browser: TestBrowser, phone: SoftwareAuthenticator, policy: WorkspacePolicy, base: number | null = null) =>
  Effect.gen(function* () {
    const draft = yield* browser.post(createPolicyDraft, "/api/policy/drafts", { gate: "googleworkspace", base, policy })
    assert.strictEqual(draft.status, 200, JSON.stringify(draft.body))
    assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)
  })

/** Holds `sent` until its approval opens, and returns the approval's id and the held call. */
const ask = (browser: TestBrowser, sent: Sent) =>
  Effect.gen(function* () {
    const held = yield* Effect.forkChild(decide(workspaceCall(sent)))
    const [id = ""] = yield* pendingApprovals(browser)
    return { id, held }
  })

const attachment = { name: "budget.pdf", type: "application/pdf", bytes: 2_048, sha256: "b".repeat(64) }

describe("the Google Workspace gate", () => {
  beforeEach(() => testWorkspace.reset())

  it.effect("decides each action's default from a real request", () =>
    Effect.gen(function* () {
      const names = Object.keys(workspaceActions).filter((name): name is WorkspaceActionName => name in realRequests)
      for (const [i, name] of names.entries()) {
        const { defaultMode, locked } = workspaceActions[name]
        // The policy's own row lets an event without guests on the primary calendar through.
        const mode = locked ? "deny" : name === "event.write" ? "allow" : defaultMode
        const aborted = new AbortController()
        if (mode !== "allow") aborted.abort()
        const answer = yield* decide(workspaceCall(realRequests[name], { agentId: `agent-${i}` }), aborted.signal)
        if (mode === "allow") {
          assert.strictEqual(answer.decision === "allow" ? answer.credential_id : answer.body, workspaceCredentialId, name)
          continue
        }
        const d = denied(answer)
        assert.strictEqual(d.reason, locked ? "SCRO_LOCKED" : mode === "deny" ? "SCRO_DENIED" : "SCRO_APPROVAL_PENDING", `${name}: ${d.message}`)
        assert.strictEqual(d.approval !== undefined, mode === "ask", name)
      }
    }).pipe(Effect.provide(layer())),
  )

  it.effect("reads a mail preview in place of the body at its HTTP entry point, on this gate only", () =>
    Effect.gen(function* () {
      const draft = workspaceCall(realRequests["mail.draft"])
      const answer = (call: object) => Effect.flatMap(brokerPost(JSON.stringify(call)), decode(Answer))
      assert.strictEqual((yield* answer(draft)).decision, "allow")
      const elsewhere = yield* answer({ ...draft, gate: "gcp" })
      assert.include(denyReason(elsewhere), "could not read the proxy process's authorize call")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("names a hidden Bcc first and external beside an internal recipient, and offers no grant for the two", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* signWorkspacePolicy(browser, phone, { ...workspaceDefaultPolicy, internalDomains: ["example.com"] })
      const { id } = yield* ask(browser, send({ bcc: [{ address: "eve@evil.example" }], attachments: [attachment] }))
      const detail = yield* approvalDetail(browser, id)
      assert.deepStrictEqual(
        detail.targetChips?.map((c) => c.text),
        ["Bcc eve@evil.example · external", "To ana@example.com · internal", "with attachments"],
      )
      assert.include(detail.intent, "eve@evil.example")
      assert.include(detail.intent, "budget.pdf")
      assert.isNull(detail.options)
    }).pipe(Effect.provide(layer())),
  )

  it.effect("names the shared file by the lookup, and refuses the share when the lookup fails", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      testWorkspace.answer = () => undefined
      const refused = denied(yield* decide(workspaceCall(realRequests["file.share"])))
      assert.strictEqual(refused.reason, "SCRO_DENIED")
      assert.include(refused.message, "scro could not read the file's name")
      assert.deepStrictEqual((yield* queue(browser)).agents.flatMap((a) => a.approvals), [])

      testWorkspace.reset()
      const { id } = yield* ask(browser, realRequests["file.share"])
      assert.include(testWorkspace.seen, `${D}/files/f1?supportsAllDrives=true`)
      const detail = yield* approvalDetail(browser, id)
      assert.includeMembers(detail.targetChips?.map((c) => c.text) ?? [], ["Budget 2027", "reader"])
      assert.deepStrictEqual(detail.options?.forAWhile?.widths.map((w) => w.key), ["exact", "anyRole"])
      assert.include(sentenceText(detail.parts ?? []), "share file “Budget 2027” with ")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("tells the agent the id of a file whose name the approval shows", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const aborted = new AbortController()
      aborted.abort()
      const { message, approval } = denied(yield* decide(workspaceCall(realRequests["file.delete"]), aborted.signal))
      assert.notInclude(message, "Budget 2027")
      assert.include((yield* approvalDetail(browser, approval ?? "")).summary, "Budget 2027")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("refuses a change to an event it cannot read, and asks for the guests the event already has", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const change: Sent = { method: "PATCH", url: `${events}/e1`, body: { summary: "Moved" } }
      testWorkspace.answer = () => undefined
      assert.include(denied(yield* decide(workspaceCall(change))).message, "scro could not read the event it changes")
      const guests = { id: "e1", summary: "Standup", attendees: [{ email: "bo@other.example" }] }
      testWorkspace.answer = () => ({ status: 200, stamp, body: utf8(JSON.stringify(guests)) })
      const { id } = yield* ask(browser, change)
      const invited = yield* approvalDetail(browser, id)
      assert.include(invited.intent, "bo@other.example")
      assert.include(sentenceText(invited.parts ?? []), "this event with bo@other.example (external) on calendar ")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("refuses a draft sent by its id alone, and a call with two credentials", () =>
    Effect.gen(function* () {
      const byId: Sent = { method: "POST", url: `${G}/drafts/send`, mail: { label_ids: [], draft_id: "r1", message: null, fingerprint: "" } }
      const d = denied(yield* decide(workspaceCall(byId)))
      assert.deepStrictEqual([d.reason, d.message], ["SCRO_DENIED", workspaceDraftContentMessage])
      const two = workspaceCall(realRequests["mail.read"], { candidates: ["workspace-me", "workspace-team"] })
      assert.include(denied(yield* decide(two)).message, "several Google Workspace credentials")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("holds a send, answers Google's shape past the hold, and a grant for the address covers no attachment and no other address", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const { id, held } = yield* ask(browser, send())
      yield* runOutHold()
      const refusal = denied(yield* Fiber.join(held))
      assert.deepStrictEqual([refusal.reason, refusal.approval], ["SCRO_APPROVAL_PENDING", id])
      const { options } = yield* approvalDetail(browser, id)
      // example.com is not internal, so no width reaches the whole domain.
      assert.deepStrictEqual(options?.forAWhile?.widths.map((w) => w.key), ["exact", "anyAttachments"])
      const chosen = (width: string) => browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen: { width, minutes: 60 } })
      assert.strictEqual((yield* chosen("internalDomain")).status, 409)
      assert.strictEqual((yield* chosen("exact")).status, 200)
      const begun = yield* begin("approval.begin", { approval_id: id })
      if (begun._tag !== "Success") return assert.fail("approval.begin refused")
      assert.strictEqual((yield* approve(browser, phone, id, { minutes: 60, uses: 20, width: "exact" })).status, 200)
      assert.strictEqual((yield* decide(workspaceCall(send({ subject: "Another", text: "Later" })))).decision, "allow")
      const asks = (sent: Sent) =>
        Effect.gen(function* () {
          const aborted = new AbortController()
          aborted.abort()
          return denied(yield* decide(workspaceCall(sent), aborted.signal)).reason
        })
      assert.strictEqual(yield* asks(send({ attachments: [attachment] })), "SCRO_APPROVAL_PENDING")
      assert.strictEqual(yield* asks(send({ to: [{ address: "bo@example.com" }] })), "SCRO_APPROVAL_PENDING")
      assert.strictEqual(yield* asks(send({ bcc: [{ address: "eve@evil.example" }] })), "SCRO_APPROVAL_PENDING")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("stops asking for an internal domain only once the policy lists it, narrowest reach first", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* signWorkspacePolicy(browser, phone, { ...workspaceDefaultPolicy, internalDomains: ["example.com"] })
      const { id } = yield* ask(browser, send())
      const { options } = yield* approvalDetail(browser, id)
      assert.deepStrictEqual(options?.stopAsking?.reaches.map((r) => r.reach), ["exact", "anyAttachments", "internalDomain", "internalDomainAnyAttachments"])
      const draft = yield* browser.post(stopAskingRoute, "/api/approvals/stop-asking", { approvalId: id, reach: "internalDomain", machine: "everyMachine" })
      assert.strictEqual(draft.status, 200, JSON.stringify(draft.body))
      assert.strictEqual((yield* signDraft(phone, draft, true)).status, 200)
      assert.strictEqual((yield* decide(workspaceCall(send({ to: [{ address: "cy@example.com" }] })))).decision, "allow")
      const aborted = new AbortController()
      aborted.abort()
      const outside = yield* decide(workspaceCall(send({ to: [{ address: "cy@example.com" }], cc: [{ address: "eve@evil.example" }] })), aborted.signal)
      assert.strictEqual(denied(outside).reason, "SCRO_APPROVAL_PENDING")
    }).pipe(Effect.provide(layer())),
  )

  it.effect("suggests the account's own domain on the policy page, never a consumer mail domain, and reviews the change as a loosening", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const policyOf = Effect.map(browser.get(getPolicy, "/api/policy?gate=googleworkspace"), (reply) =>
        Schema.decodeUnknownSync(Schema.Struct({ version: Schema.Null, suggestions: Schema.Array(Schema.String) }))(reply.body),
      )
      assert.deepStrictEqual((yield* policyOf).suggestions, [])
      const aborted = new AbortController()
      aborted.abort()
      yield* decide(workspaceCall(send(), { agentId: "a" }), aborted.signal)
      yield* decide(workspaceCall(send(), { agentId: "b", account: "someone@gmail.com" }), aborted.signal)
      yield* decide(workspaceCall(send(), { agentId: "c", account: "me@outlook.com" }), aborted.signal)
      assert.deepStrictEqual((yield* policyOf).suggestions, ["example.com"])
      const review = yield* browser.post(reviewPolicy, "/api/policy/review", {
        gate: "googleworkspace",
        base: null,
        policy: { ...workspaceDefaultPolicy, internalDomains: ["example.com"] },
      })
      const { loosens, lines } = Schema.decodeUnknownSync(Schema.Struct({ loosens: Schema.Boolean, lines: Schema.Array(Schema.Unknown) }))(review.body)
      assert.isTrue(loosens)
      assert.include(JSON.stringify(lines), "example.com")
    }).pipe(Effect.provide(layer())),
  )
})

describe("a Google Workspace member of a grant bundle", () => {
  it("counts a rule on whatever the grant leaves open", () => {
    const scope = { action: "mail.send", width: "anyAttachments", targets: { recipient: "ana@example.com" } }
    const mode = (rules: WorkspacePolicy["rules"]) =>
      evaluateScopeMode("googleworkspace", { ...workspaceDefaultPolicy, rules: [...workspaceDefaultPolicy.rules, ...rules] }, "laptop", scope)
    assert.strictEqual(mode([]), "ask")
    assert.strictEqual(mode([{ action: "mail.send", when: { attachments: "some" }, mode: "deny" }]), "deny")
    assert.strictEqual(mode([{ action: "mail.send", when: { recipientDomain: "example.com" }, mode: "deny" }]), "deny")
    assert.strictEqual(mode([{ action: "mail.send", when: { recipient: "ana@example.com", attachments: "none" }, mode: "allow" }]), "ask")
  })
})
