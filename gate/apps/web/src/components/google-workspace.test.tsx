// What the app shows of the Google Workspace gate: a send's two switches over
// grants and "from now on" rules, the message open under the decision, and
// the internal domains a person edits.
import { type AuthorizeRequest, canonicalJson, sentenceText } from "@scro/core"
import {
  buildWorkspaceIntent,
  classifyWorkspaceCall,
  evaluateWorkspace,
  gatherWorkspaceIntent,
  workspaceDefaultPolicy,
  type WorkspaceIntent,
  workspaceIntentSummary,
  type WorkspacePolicy,
  workspacePresenter,
  WorkspaceResolver,
} from "@scro/core/googleworkspace"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { renderToStaticMarkup } from "react-dom/server"
import { call, found, realRequests, resolver, send } from "../../../../packages/core/src/googleworkspace/requests.fixture"
import type { ApprovalDetail } from "../lib/approval-api"
import { formParts, notOffered, pickParts, timeChoices } from "../lib/approval-form"
import { workspaceApprovalPages, workspaceTargetChips } from "../server/googleworkspace/pages"
import { type ApprovalPick, pickOnce } from "../ui-flows/approval"
import { GateApprovalDeciding } from "./GateApprovalView"
import { domainsToAdd, InternalDomainsCard } from "./InternalDomainsCard"

const internal: WorkspacePolicy = { ...workspaceDefaultPolicy, internalDomains: ["example.com"] }
const attachment = { name: "budget.pdf", type: "application/pdf", bytes: 2_048, sha256: "b".repeat(64) }

const intentOf = (request: AuthorizeRequest, policy: WorkspacePolicy = workspaceDefaultPolicy): Effect.Effect<WorkspaceIntent> =>
  Effect.gen(function* () {
    const { url, actions } = yield* classifyWorkspaceCall(request, policy)
    const decision = evaluateWorkspace(policy, { agentId: request.agent_id, actions })
    const gathered = yield* gatherWorkspaceIntent(request, decision, policy)
    return buildWorkspaceIntent({ call: request, url, decision, gathered, credential: { id: "workspace-me" }, bodyHmac: "0".repeat(64) })
  }).pipe(Effect.provideService(WorkspaceResolver, resolver(found)), Effect.orDie)

const noop = () => undefined
const optionsOf = (policy: WorkspacePolicy, intent: WorkspaceIntent) => workspaceApprovalPages.options(policy, intent) ?? assert.fail("no options")

/** The words of a send's sentence with the grant `key` picked, each with its choices: `*` the selected, `!` one not offered. */
const words = (policy: WorkspacePolicy, intent: WorkspaceIntent, key?: string) => {
  const parts = workspaceApprovalPages.requestSentence?.(intent)
  const detail = { agentId: "laptop", instanceId: null, summary: "", view: [], options: optionsOf(policy, intent), ...(parts === undefined ? {} : { parts }) }
  const pick: ApprovalPick = key === undefined ? pickOnce : { _tag: "ForAWhile", key, minutes: 15 }
  return {
    detail,
    pick,
    choices: Object.fromEntries(
      formParts(detail, pick).flatMap((p) => (p.axis === undefined || p.choices.length === 0 ? [] : [[p.axis, p.choices.map((c) => `${c.selected ? "*" : ""}${c.text}${c.pick === null ? "!" : ""}`)]])),
    ),
  }
}

describe("a send's sentence", () => {
  it.effect("offers the recipient and the attachments, and says why a domain that is not internal is not offered", () =>
    Effect.gen(function* () {
      const outside = words(workspaceDefaultPolicy, yield* intentOf(call(send())), "exact")
      assert.deepStrictEqual(outside.choices, {
        message: ["this mail", "*any mail"],
        recipient: ["*ana@example.com (external)", "Anyone at example.com (not offered)!"],
        attachments: ["*without attachments", "with or without attachments"],
      })
      assert.lengthOf(notOffered(outside.detail), 1)
      // An outsider's domain is never offered, nor is it one to list as internal.
      const stranger = words(workspaceDefaultPolicy, yield* intentOf(call(send({ to: [{ address: "eve@evil.example" }] }))), "exact")
      assert.isUndefined(stranger.choices.recipient)
      const inside = words(internal, yield* intentOf(call(send()), internal), "internalDomain")
      assert.deepStrictEqual(inside.choices.recipient, ["ana@example.com", "*anyone at example.com"])
    }),
  )

  it.effect("offers no yes without attachments on a message that has some", () =>
    Effect.gen(function* () {
      const { choices } = words(internal, yield* intentOf(call(send({ attachments: [attachment] })), internal), "anyAttachments")
      assert.isFalse((choices.attachments ?? []).some((c) => c.includes("without attachments") && !c.includes("with or without") && !c.endsWith("!")))
      assert.isTrue((choices.recipient ?? []).some((c) => c === "anyone at example.com"))
    }),
  )

  it.effect("offers any role on a share for a time, and says that a lasting rule covers any role", () =>
    Effect.gen(function* () {
      const share = words(workspaceDefaultPolicy, yield* intentOf(call(realRequests["file.share"])), "exact")
      assert.strictEqual(Object.keys(share.choices).length, 1)
const always = timeChoices(share.detail, share.pick).choices.at(-1)?.pick
      if (always == null) return assert.fail("no rule offered")
      assert.include(sentenceText(pickParts(share.detail, always)), "in any role but owner")
    }),
  )
})

describe("a send's approval", () => {
  const detailOf = (intent: WorkspaceIntent): ApprovalDetail => ({
    id: "apr_1",
    gate: "googleworkspace",
    agentId: intent.agentId,
    status: "pending",
    createdAt: 0,
    waiting: true,
    deniedUntil: null,
    denyReason: null,
    expiredBy: null,
    blockedUntil: null,
    intent: Result.getOrThrow(canonicalJson(intent)),
    summary: workspaceIntentSummary(intent),
    view: workspacePresenter.approval(intent),
    targetChips: workspaceTargetChips(intent),
    grantAction: null,
    grantCap: null,
    grantWidths: [],
    noGrant: null,
    options: workspaceApprovalPages.options(workspaceDefaultPolicy, intent),
    grant: null,
    settledBy: null,
    agentPending: [],
    group: [],
    repeatOf: null,
    askContext: null,
    next: null,
    afterDecision: "next",
    firstTime: { repos: [], agent: false },
    previous: null,
    sameAddressAsAgent: "no",
    vaultUrl: null,
  })
  const render = (intent: WorkspaceIntent) =>
    renderToStaticMarkup(
      <GateApprovalDeciding detail={detailOf(intent)} busy={false} error={null} onApprove={noop} onDeny={noop} onLiftBlock={noop} pick={pickOnce} onPick={noop} />,
    )

  it.effect("shows a message open, folds a long one, and keeps each external recipient above the decision", () =>
    Effect.gen(function* () {
      const text = "Hi Ana,\n\nthe budget is attached.\n\nBest"
      const html = render(yield* intentOf(call(send({ text, bcc: [{ address: "eve@evil.example" }], attachments: [attachment] }))))
      assert.include(html, '<div class="agent-payload"><pre')
      assert.include(html, "Written by the agent")
      assert.notInclude(html, "chars</span>")
      assert.include(html, "the budget is attached.")
      assert.isBelow(html.indexOf("Bcc eve@evil.example · external"), html.indexOf("Review and approve"))
      assert.include(html, "budget.pdf")
      const long = render(yield* intentOf(call(send({ text: "word ".repeat(600) }))))
      assert.include(long, '<details class="agent-payload">')
    }),
  )

  it.effect("names four recipients and counts the rest", () =>
    Effect.gen(function* () {
      const to = ["a", "b", "c", "d", "e", "f"].map((name) => ({ address: `${name}@example.com` }))
      const chips = workspaceTargetChips(yield* intentOf(call(send({ to })))).map((c) => c.text)
      assert.strictEqual(chips.length, 5)
      assert.strictEqual(chips.at(-1), "+2 more, all external")
      const mixed = workspaceTargetChips(yield* intentOf(call(send({ to, bcc: [{ address: "eve@evil.example" }] })), internal)).map((c) => c.text)
      assert.deepStrictEqual([mixed[0], mixed.at(-1)], ["Bcc eve@evil.example · external", "+3 more, none external"])
    }),
  )
})

describe("the chips above the decision", () => {
  const texts = (request: AuthorizeRequest, policy?: WorkspacePolicy) => Effect.map(intentOf(request, policy), (intent) => workspaceTargetChips(intent).map((c) => c.text))
  it.effect("name the file or the event, and who gains, loses or is told", () =>
    Effect.gen(function* () {
      const ask: WorkspacePolicy = { ...workspaceDefaultPolicy, rules: [{ action: "*", mode: "ask" }] }
      assert.deepStrictEqual(yield* texts(call(realRequests["file.delete"])), ["Budget 2027"])
      assert.deepStrictEqual(yield* texts(call(realRequests["event.delete"])), ["Standup", "2026-12-23 09:00 UTC", "primary"])
      assert.deepStrictEqual(yield* texts(call(realRequests["event.move"])), ["Standup", "2026-12-23 09:00 UTC", "primary", "To team@group.calendar.google.com"])
      assert.deepStrictEqual(yield* texts(call(realRequests["file.share_public"])), ["Budget 2027", "Gives access to anyone", "reader"])
      assert.deepStrictEqual(yield* texts(call(realRequests["calendar.share"])), ["Gives access to everyone", "primary", "reader"])
      assert.deepStrictEqual(yield* texts(call(realRequests.watch), ask), ["Budget 2027", "Notifies https://hooks.example/x"])
    }),
  )
})

describe("the internal domains", () => {
  it("adds each new domain typed, in lower case, and says what is wrong with the rest", () => {
    assert.deepStrictEqual(domainsToAdd(["example.com"], " @Example.com, team.example  other.example "), { domains: ["team.example", "other.example"] })
    assert.deepStrictEqual(domainsToAdd([], " "), { problem: "Enter a domain first." })
    assert.deepStrictEqual(domainsToAdd([], "ana@example.com"), { problem: "ana@example.com is not a domain. Enter one such as example.com." })
    for (const domain of ["gmail.com", "outlook.com"]) {
      assert.deepStrictEqual(domainsToAdd([], `team.example ${domain}`), { problem: `Anyone can get an address at ${domain}, so it cannot be internal.` })
    }
    assert.deepStrictEqual(domainsToAdd(["example.com"], "example.com"), { problem: "example.com is already listed." })
  })

  it("lists each with a remove button, and suggests only a domain not listed", () => {
    const card = (policy: WorkspacePolicy) =>
      renderToStaticMarkup(<InternalDomainsCard policy={policy} suggested={["example.com"]} busy={false} failure="The review did not open." typed="team.example" onTyped={noop} review={noop} />)
    assert.include(card(workspaceDefaultPolicy), "Every recipient is external.")
    assert.include(card(workspaceDefaultPolicy), "Add example.com, your account")
    assert.include(card(internal), "The review did not open.")
    assert.include(card(internal), 'value="team.example"')
    assert.include(card(internal), 'aria-label="Remove internal domain example.com"')
    assert.notInclude(card(internal), "your account")
  })
})
