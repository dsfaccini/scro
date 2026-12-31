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
import { C, call, D, found, realRequests, resolver, send, type Sent } from "../../../../packages/core/src/googleworkspace/requests.fixture"
import { wrongSelections } from "../../test/approval-picks"
import type { ApprovalDetail } from "../lib/approval-api"
import { formParts, notOffered, pickParts, timeChoices } from "../lib/approval-form"
import { otherRuleSentence, workspaceApprovalPages, workspaceTargetChips } from "../server/googleworkspace/pages"
import { type ApprovalPick, pickOnce } from "../ui-flows/approval"
import { GateApprovalDeciding } from "./GateApprovalView"
import { domainsToAdd, InternalDomainsCard } from "./InternalDomainsCard"

const internal: WorkspacePolicy = { ...workspaceDefaultPolicy, internalDomains: ["example.com"] }
const attachment = { name: "budget.pdf", type: "application/pdf", bytes: 2_048, sha256: "b".repeat(64) }

const intentOf = (
  request: AuthorizeRequest,
  policy: WorkspacePolicy = workspaceDefaultPolicy,
  answers: Parameters<typeof resolver>[0] = found,
): Effect.Effect<WorkspaceIntent> =>
  Effect.gen(function* () {
    const { url, actions } = yield* classifyWorkspaceCall(request, policy)
    const decision = evaluateWorkspace(policy, { agentId: request.agent_id, actions })
    const gathered = yield* gatherWorkspaceIntent(request, decision, policy)
    return buildWorkspaceIntent({ call: request, url, decision, gathered, credential: { id: "workspace-me" }, bodyHmac: "0".repeat(64) })
  }).pipe(Effect.provideService(WorkspaceResolver, resolver(answers)), Effect.orDie)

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
        recipient: ["*ana@example.com (external)", "anyone at example.com (not offered)!"],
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
      const { detail, choices } = words(internal, yield* intentOf(call(send({ attachments: [attachment] })), internal), "anyAttachments")
      assert.isFalse((choices.attachments ?? []).some((c) => c.includes("without attachments") && !c.includes("with or without") && !c.endsWith("!")))
      assert.include(choices.attachments ?? [], "without attachments (not offered)!")
      assert.deepStrictEqual(notOffered(detail), [{ text: "without attachments", reason: "This message has attachments." }])
      assert.isTrue((choices.recipient ?? []).some((c) => c === "anyone at example.com"))
    }),
  )

  it.effect("offers any role on a share for a time, and preserves file name and (external) on StopAsking", () =>
    Effect.gen(function* () {
      const share = words(workspaceDefaultPolicy, yield* intentOf(call(realRequests["file.share"])), "exact")
      assert.strictEqual(Object.keys(share.choices).length, 1)
      assert.deepStrictEqual(share.choices.role, ["*as reader", "in any role but owner"])
      const always = timeChoices(share.detail, share.pick).choices.at(-1)?.pick
      if (always == null) return assert.fail("no rule offered")
      const stopText = sentenceText(pickParts(share.detail, always))
      assert.strictEqual(stopText, "share file “Budget 2027” with ana@example.com (external) in any role but owner")
      assert.notInclude(stopText, "f1")
      assert.strictEqual(share.detail.options?.stopAsking?.reaches[0]?.chip, "ana@example.com (external), file “Budget 2027”")
      assert.deepStrictEqual(wrongSelections(share.detail), [])

      const invite = words(workspaceDefaultPolicy, yield* intentOf(call(realRequests["event.invite"])), "exact")
      const inviteAlways = timeChoices(invite.detail, invite.pick).choices.at(-1)?.pick
      if (inviteAlways == null) return assert.fail("no invite rule offered")
      assert.strictEqual(sentenceText(pickParts(invite.detail, inviteAlways)), "create or change any event with bo@other.example (external) on calendar primary")
      assert.deepStrictEqual(wrongSelections(invite.detail), [])
    }),
  )

  it.effect("names files, folders, events, and calendars on non-recipient Drive/Calendar/Gmail sentences and Into folder chip", () =>
    Effect.gen(function* () {
      const move: Sent = { method: "PATCH", url: `${D}/files/f1?addParents=d1&removeParents=d0`, body: {} }
      const moveIntent = yield* intentOf(call(move))
      assert.strictEqual(sentenceText(workspaceApprovalPages.requestSentence?.(moveIntent) ?? []), "move file “Budget 2027” into folder d1")
      assert.deepStrictEqual(workspaceTargetChips(moveIntent), [
        { tone: "a", label: "File", text: "Budget 2027" },
        { tone: "b", label: "Into folder", text: "d1" },
      ])
      const moveWords = words(workspaceDefaultPolicy, moveIntent, "exact")
      assert.strictEqual(sentenceText(pickParts(moveWords.detail, moveWords.pick)), "edit, rename or move file “Budget 2027” into folder d1")
      const moveAlways = timeChoices(moveWords.detail, moveWords.pick).choices.at(-1)?.pick
      if (moveAlways == null) return assert.fail("no move rule offered")
      assert.strictEqual(sentenceText(pickParts(moveWords.detail, moveAlways)), "put file “Budget 2027” in folder d1")
      assert.deepStrictEqual(wrongSelections(moveWords.detail), [])

      // Multi-action drive.files.update (rename + addParents) still shows File + Into folder chips and named sentence.
      const renameAndMove: Sent = { method: "PATCH", url: `${D}/files/f1?addParents=d1`, body: { name: "Budget 2028" } }
      const rmIntent = yield* intentOf(call(renameAndMove))
      assert.strictEqual(sentenceText(workspaceApprovalPages.requestSentence?.(rmIntent) ?? []), "rename and move file “Budget 2027” into folder d1")
      assert.deepStrictEqual(workspaceTargetChips(rmIntent), [
        { tone: "a", label: "File", text: "Budget 2027" },
        { tone: "b", label: "Into folder", text: "d1" },
      ])

      // event.move names the event, source calendar, destination calendar, and notes "to any calendar" on StopAsking.
      const evMoveIntent = yield* intentOf(call(realRequests["event.move"]))
      assert.strictEqual(
        sentenceText(workspaceApprovalPages.requestSentence?.(evMoveIntent) ?? []),
        "move event Standup from calendar primary to calendar team@group.calendar.google.com",
      )
      const evMove = words(workspaceDefaultPolicy, evMoveIntent, "exact")
      const evMoveAlways = timeChoices(evMove.detail, evMove.pick).choices.at(-1)?.pick
      if (evMoveAlways == null) return assert.fail("no event.move rule offered")
      assert.strictEqual(sentenceText(pickParts(evMove.detail, evMoveAlways)), "move any event from calendar primary to any calendar")
      assert.deepStrictEqual(wrongSelections(evMove.detail), [])

      // file.trash, file.comment, file.unshare, event.delete, write.other all produce named sentences (never raw "do ... on files/f1").
      const cases: ReadonlyArray<readonly [keyof typeof realRequests, string]> = [
        ["file.trash", "move file “Budget 2027” to the trash"],
        ["file.delete", "delete file “Budget 2027” for good"],
        ["file.comment", "comment on file “Budget 2027”"],
        ["file.unshare", "take away someone's access to file “Budget 2027”"],
        ["file.share_public", "share file “Budget 2027” with anyone as reader"],
        ["event.delete", "delete event Standup on calendar primary"],
        ["calendar.share", "make calendar primary public (reader)"],
        ["mail.trash", "move a message to the trash"],
        ["mail.delete", "delete 2 messages for good"],
        ["mail.insert", "put a message in the mailbox without sending it"],
        ["mail.settings_write", "set the vacation reply"],
        ["watch", "send change notices for file “Budget 2027” to https://hooks.example/x"],
      ]
      for (const [name, expected] of cases) {
        const intent = yield* intentOf(call(realRequests[name]))
        assert.strictEqual(sentenceText(workspaceApprovalPages.requestSentence?.(intent) ?? []), expected, name)
      }

      // wrongSelections across remaining newly wired actions with grant/stop-asking options.
      const writableCases: ReadonlyArray<Sent> = [
        realRequests["file.write"],
        { method: "POST", url: `${D}/files`, body: { name: "a", parents: ["d1"] } },
        { method: "POST", url: `${D}/files/f1/copy`, body: { parents: ["d1"] } },
        realRequests["file.trash"],
        realRequests["file.comment"],
        realRequests["file.unshare"],
        realRequests["event.delete"],
        realRequests["mail.trash"],
        realRequests["mail.insert"],
        realRequests["write.other"],
      ]
      for (const sent of writableCases) {
        const intent = yield* intentOf(call(sent))
        const w = words(workspaceDefaultPolicy, intent)
        assert.deepStrictEqual(wrongSelections(w.detail), [], `${sent.method} ${sent.url}`)
      }
    }),
  )

  it.effect("uses wildcard wording on write.other StopAsking rules instead of singular one-item copy", () =>
    Effect.gen(function* () {
      const otherCases: ReadonlyArray<readonly [Sent, string]> = [
        [{ method: "PATCH", url: `${D}/drives/drv1`, body: { name: "Shared" } }, "change any shared drive's settings"],
        [{ method: "POST", url: `${D}/files/f1/approvals/a1:approve`, body: {} }, "approve any file approval request on any file"],
        [{ method: "PATCH", url: `${C}/calendars/cal1`, body: { summary: "Team" } }, "change any calendar's settings"],
      ]
      for (const [sent, expectedRule] of otherCases) {
        const intent = yield* intentOf(call(sent))
        const w = words(workspaceDefaultPolicy, intent)
        const always = timeChoices(w.detail, w.pick).choices.at(-1)?.pick
        if (always == null) return assert.fail(`no StopAsking option for ${sent.url}`)
        assert.strictEqual(sentenceText(pickParts(w.detail, always)), expectedRule, sent.url)
        assert.include(w.detail.options?.stopAsking?.reaches[0]?.sentence ?? "", expectedRule)
        assert.deepStrictEqual(wrongSelections(w.detail), [], sent.url)
      }
    }),
  )

  it.effect("never hides co-actions when a multi-action call mixes allow and ask actions or targets multiple folders", () =>
    Effect.gen(function* () {
      // Allowed file.trash + asked file.write on one PATCH call.
      const allowTrash: WorkspacePolicy = {
        ...workspaceDefaultPolicy,
        rules: [...workspaceDefaultPolicy.rules, { action: "file.trash", when: { file: "f1" }, mode: "allow" }],
      }
      const trashAndRename: Sent = { method: "PATCH", url: `${D}/files/f1`, body: { trashed: true, name: "Renamed" } }
      assert.isUndefined(workspaceApprovalPages.requestSentence?.(yield* intentOf(call(trashAndRename), allowTrash)))

      // Allowed file.write into d1 + asked file.write into d2 on one PATCH call.
      const allowD1: WorkspacePolicy = {
        ...workspaceDefaultPolicy,
        rules: [...workspaceDefaultPolicy.rules, { action: "file.write", when: { folder: "d1" }, mode: "allow" }],
      }
      const twoFolders: Sent = { method: "PATCH", url: `${D}/files/f1?addParents=d1,d2`, body: {} }
      assert.isUndefined(workspaceApprovalPages.requestSentence?.(yield* intentOf(call(twoFolders), allowD1)))

      // Allowed file.create + asked file.convert on one upload call.
      assert.isUndefined(workspaceApprovalPages.requestSentence?.(yield* intentOf(call(realRequests["file.convert"]))))
    }),
  )

  it.effect("renders Drive folder shares as folder (never file) across Once, ForAWhile, and StopAsking", () =>
    Effect.gen(function* () {
      const folder = { ...found, file: { name: "Q4 Plans", mimeType: "application/vnd.google-apps.folder" } }
      const intent = yield* intentOf(call(realRequests["file.share"]), workspaceDefaultPolicy, folder)
      const w = words(workspaceDefaultPolicy, intent)
      assert.strictEqual(sentenceText(pickParts(w.detail, pickOnce)), "share folder “Q4 Plans” with ana@example.com (external) as reader")
      assert.strictEqual(
        sentenceText(pickParts(w.detail, { _tag: "ForAWhile", key: "anyRole", minutes: 15 })),
        "share folder “Q4 Plans” with ana@example.com (external) in any role but owner",
      )
      const always = timeChoices(w.detail, w.pick).choices.at(-1)?.pick
      if (always == null) return assert.fail("no folder share StopAsking option")
      assert.strictEqual(
        sentenceText(pickParts(w.detail, always)),
        "share folder “Q4 Plans” with ana@example.com (external) in any role but owner",
      )
      assert.strictEqual(w.detail.options?.stopAsking?.reaches[0]?.chip, "ana@example.com (external), folder “Q4 Plans”")
      assert.deepStrictEqual(wrongSelections(w.detail), [])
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

describe("account-wide rule sentences select the anywhere reach variant", () => {
  it.effect("uses anywhere chips and scopeDetail for file.write, file.read, file.trash, and event.delete", () =>
    Effect.gen(function* () {
      const ask: WorkspacePolicy = { ...workspaceDefaultPolicy, rules: [{ action: "*", mode: "ask" }] }
      const cases = [
        { key: "file.write", chip: "edit files", detail: "creating, copying, editing, renaming, relabeling or moving any file" },
        { key: "file.read", chip: "read files", detail: "reading metadata, content, comments or sharing of any file or shared drive" },
        { key: "file.trash", chip: "trash files", detail: "moving any file to the trash" },
        { key: "event.delete", chip: "delete events", detail: "deleting any event or series of events on any calendar" },
      ] as const
      for (const { key, chip, detail } of cases) {
        const intent = yield* intentOf(call(realRequests[key]), ask)
        const result = otherRuleSentence(intent, { action: key, mode: "allow" })
        assert.isDefined(result, `expected sentence for account-wide ${key}`)
        const text = (result?.parts ?? []).map((p) => p.text).join("")
        assert.include(text, chip, `${key} chip`)
        assert.include(result?.scopeDetail ?? "", detail, `${key} scopeDetail`)
      }
    }),
  )
})
