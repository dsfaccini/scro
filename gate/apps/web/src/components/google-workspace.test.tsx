// What the app shows of the Google Workspace gate: a send's two switches over
// grants and "from now on" rules, the message open under the decision, and
// the internal domains a person edits.
import { type AuthorizeRequest, canonicalJson } from "@scro/core"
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
import { buildDofSwitches, buildMailSwitches, switchIsGrantOnly } from "../lib/approval-dof"
import { workspaceApprovalPages, workspaceTargetChips } from "../server/googleworkspace/pages"
import { pickOnce } from "../ui-flows/approval"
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

/** Each option as `label=target`, `*` on the active one and `!` on a locked one. */
const shown = (switches: ReturnType<typeof buildMailSwitches>) =>
  (switches ?? []).map((s) => s.options.map((o) => `${o.active ? "*" : ""}${o.label}${o.lockedReason === undefined ? `=${o.widthKey ?? ""}` : "!"}`))

describe("a send's switches", () => {
  it.effect("pair the recipient with the attachments, and lock a domain that is not internal", () =>
    Effect.gen(function* () {
      const outside = optionsOf(workspaceDefaultPolicy, yield* intentOf(call(send())))
      assert.deepStrictEqual(shown(buildMailSwitches(outside, "exact")), [
        ["*ana@example.com=exact", "Anyone at example.com!"],
        ["*None=exact", "Any=anyAttachments"],
      ])
      // An outsider's domain is never offered, nor is it one to list as internal.
      const stranger = optionsOf(workspaceDefaultPolicy, yield* intentOf(call(send({ to: [{ address: "eve@evil.example" }] }))))
      assert.deepStrictEqual(shown(buildMailSwitches(stranger, "exact")), [["*None=exact", "Any=anyAttachments"]])
      const inside = optionsOf(internal, yield* intentOf(call(send()), internal))
      assert.deepStrictEqual(shown(buildMailSwitches(inside, "internalDomain")), [
        ["ana@example.com=exact", "*Anyone at example.com=internalDomain"],
        ["*None=internalDomain", "Any=internalDomainAnyAttachments"],
      ])
    }),
  )

  it.effect("lock None on a message that has attachments", () =>
    Effect.gen(function* () {
      const options = optionsOf(internal, yield* intentOf(call(send({ attachments: [attachment] })), internal))
      assert.deepStrictEqual(shown(buildMailSwitches(options, "anyAttachments")), [
        ["*ana@example.com=anyAttachments", "Anyone at example.com=internalDomainAnyAttachments"],
        ["None!", "*Any=anyAttachments"],
      ])
    }),
  )

  it.effect("are a role switch on a share, which no lasting rule names", () =>
    Effect.gen(function* () {
      const options = optionsOf(workspaceDefaultPolicy, yield* intentOf(call(realRequests["file.share"])))
      assert.isNull(buildMailSwitches(options, "exact"))
      if (options.forAWhile === null) return assert.fail("no grant")
      const [only, ...rest] = buildDofSwitches(options.forAWhile, "exact", options.scopeAxes)
      assert.deepStrictEqual([only?.label, only?.options.map((o) => o.label), rest], ["Role", ["As reader", "Any role"], []])
      assert.isTrue(switchIsGrantOnly(options.scopeAxes))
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
