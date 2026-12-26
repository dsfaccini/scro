/**
 * The Google Workspace policy, grants, options, diff, intent and presenter:
 * each default and lock, rules per recipient, crowds, internal domains,
 * grants that name whom they reach, and approval views the vault page
 * accepts.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { canonicalJson } from "../intent"
import { asJson, decodeRenderModel, renderModelVersion, resolvePointer } from "../render-model"
import { type WorkspaceActionName, workspaceActionNames, workspaceActions } from "./actions"
import { workspaceLockedText, workspacePolicyDenyMessage, workspaceUnclassifiedMessage } from "./answers"
import type { WorkspaceAction } from "./classify"
import { checkedWorkspaceGrant, coveringWorkspaceGrants, type WorkspaceGrant, workspaceGrantContains, workspaceGrantScopeFor, workspaceGrantScopeOf, type WorkspaceGrantWidth } from "./grant"
import { buildWorkspaceIntent, gatherWorkspaceIntent, parseWorkspaceIntent, type WorkspaceIntent, workspaceAgentSummary, workspaceIntentActions, workspaceIntentSummary, workspaceRetryRequest } from "./intent"
import { classifyWorkspaceCall, WorkspaceResolver } from "./lookup"
import { evaluateWorkspace, workspaceDefaultPolicy, WorkspacePolicy, type WorkspaceRule, workspaceSuggestedDomain } from "./policy"
import { workspaceOtherTitle, workspaceTitle } from "./title"
import { workspaceWhen } from "./when"
import { workspaceAgentProposalIssue, workspaceChangeLines, workspacePolicyChange, workspacePolicyDiff } from "./policy-diff"
import { workspaceApprovalContext, workspaceGrantOffer, workspaceNoGrantReason, workspacePresenter } from "./present"
import { applyWorkspaceEdits, workspaceEditsWithoutEffect } from "./proposal"
import { workspaceRecheckDifference, workspaceSignedAction, workspaceStandingDenyKey } from "./recheck"
import { workspaceLetsThrough, workspacePolicyEnds, workspaceRuleChip, workspaceRuleReach, workspaceStopAskingDrafts } from "./stop-asking"
import { call, D, event, events, found, mail, realRequests, resolver, send, type Sent } from "./requests.fixture"

type Answers = Parameters<typeof resolver>[0]

const at = <A>(effect: Effect.Effect<A, unknown, WorkspaceResolver>, answers: Answers = found): A =>
  Effect.runSync(Effect.orDie(Effect.provideService(effect, WorkspaceResolver, resolver(answers))))

const policyOf = (rules: ReadonlyArray<WorkspaceRule>, internalDomains: ReadonlyArray<string> = ["example.com"]): WorkspacePolicy =>
  Schema.decodeUnknownSync(WorkspacePolicy)({ rules: [...workspaceDefaultPolicy.rules, ...rules], grantCaps: [], internalDomains })

const base = policyOf([])
const askAll: WorkspacePolicy = { rules: [{ action: "*", mode: "ask" }], grantCaps: [], internalDomains: ["example.com"] }
const allowAll: WorkspacePolicy = { ...askAll, rules: [{ action: "*", mode: "allow" }] }

const decide = (policy: WorkspacePolicy, sent: Sent, answers?: Answers) => {
  const { actions } = at(classifyWorkspaceCall(call(sent), policy), answers)
  return evaluateWorkspace(policy, { agentId: "agent-1", actions })
}
const mode = (policy: WorkspacePolicy, sent: Sent, answers?: Answers) => decide(policy, sent, answers).mode

const gathered = (policy: WorkspacePolicy, sent: Sent, answers?: Answers) => at(gatherWorkspaceIntent(call(sent), decide(policy, sent, answers), policy), answers)

const intentOf = (policy: WorkspacePolicy, sent: Sent, answers?: Answers): WorkspaceIntent =>
  buildWorkspaceIntent({
    call: call(sent),
    url: sent.url,
    decision: decide(policy, sent, answers),
    gathered: gathered(policy, sent, answers),
    credential: { id: "workspace-me" },
    bodyHmac: "0".repeat(64),
  })

const textOf = (intent: WorkspaceIntent): string => {
  const text = canonicalJson(intent)
  if (Result.isFailure(text)) throw new Error(text.failure.message)
  return text.success
}

/** The model the vault page would get, checked as the gate checks it. */
const modelProblem = (policy: WorkspacePolicy, intent: WorkspaceIntent): string | undefined => {
  const offer = workspaceGrantOffer(policy, intent)
  const model = decodeRenderModel({
    v: renderModelVersion,
    gate: "googleworkspace",
    ceremony: "approval",
    request_id: `req_${"a".repeat(22)}`,
    signed: { change: textOf(intent), nonce: "A".repeat(43) },
    view: workspacePresenter.approval(intent),
    context: workspaceApprovalContext(policy, intent, offer),
    grant: offer,
  })
  return Result.isFailure(model) ? model.failure : undefined
}

/** Each item of the approval as `label: value`, in page order. */
const shown = (intent: WorkspaceIntent): ReadonlyArray<string> => {
  const json = asJson(intent)
  if (json === undefined) throw new Error("the intent is not JSON")
  return workspacePresenter.approval(intent).flatMap((s) => s.items.map((i) => `${i.label}: ${String(resolvePointer(json, i.ref))}`))
}

const one = (actions: ReadonlyArray<WorkspaceAction>): WorkspaceAction => {
  const [action] = actions
  if (action === undefined) throw new Error("no action")
  return action
}

const file = (type: string) => ({ name: "a.pdf", type, bytes: 1200, sha256: "b".repeat(64) })

describe("the default policy", () => {
  it("decides each real request by its action's default", () => {
    for (const name of workspaceActionNames) {
      const expected = name === "event.write" ? "allow" : workspaceActions[name].defaultMode
      assert.strictEqual(mode(workspaceDefaultPolicy, realRequests[name]), expected, name)
      assert.strictEqual(mode(allowAll, realRequests[name]), workspaceActions[name].locked ? "deny" : "allow", name)
    }
    assert.isTrue(Schema.is(WorkspacePolicy)(workspaceDefaultPolicy))
  })

  it("allows an event without guests on the primary calendar only", () => {
    const elsewhere = { ...realRequests["event.write"], url: events.replace("primary", "team@group.calendar.google.com") }
    assert.strictEqual(mode(workspaceDefaultPolicy, elsewhere), "ask")
    const guests = { event: event({ attendees: [{ email: "bo@other.example" }] }) }
    assert.strictEqual(mode(workspaceDefaultPolicy, { method: "PATCH", url: `${events}/e1`, body: { location: "x" } }, guests), "ask")
  })
})

describe("rules", () => {
  const toAna = policyOf([{ action: "mail.send", when: { recipient: "ana@example.com", attachments: "none" }, mode: "allow" }])

  it("never let one recipient's rule cover a second, a hidden Bcc or an attachment", () => {
    assert.strictEqual(mode(toAna, send()), "allow")
    assert.strictEqual(mode(toAna, send({ bcc: [{ address: "eve@evil.example" }] })), "ask")
    assert.strictEqual(mode(toAna, send({ attachments: [file("application/pdf")] })), "ask")
    assert.strictEqual(mode(toAna, send({ to: [] })), "ask")
  })

  it("match a domain exactly, and let a rule for an address win over its domain", () => {
    const domain = policyOf([
      { action: "mail.send", when: { recipientDomain: "example.com" }, mode: "allow" },
      { action: "mail.send", when: { recipient: "boss@example.com" }, mode: "deny" },
    ])
    assert.strictEqual(mode(domain, send()), "allow")
    assert.strictEqual(mode(domain, send({ to: [{ address: "a@mail.example.com" }] })), "ask")
    assert.strictEqual(mode(domain, send({ cc: [{ address: "Boss@example.com" }] })), "deny")
  })

  it("ask above 50 recipients whatever they allow, and still deny", () => {
    const crowd = send({ to: Array.from({ length: 51 }, (_, i) => ({ address: `p${i}@example.com` })) })
    assert.strictEqual(mode(allowAll, crowd), "ask")
    assert.strictEqual(mode(policyOf([{ action: "mail.send", when: { recipient: "p7@example.com" }, mode: "deny" }]), crowd), "deny")
    const intent = intentOf(allowAll, crowd)
    assert.isNull(workspaceGrantOffer(allowAll, intent))
    assert.include(workspaceNoGrantReason(allowAll, intent) ?? "", "many recipients")
    assert.isUndefined(modelProblem(allowAll, intent))
  })

  it("fail closed on a target scro cannot tell", () => {
    const edit = realRequests["file.write"]
    assert.strictEqual(mode(policyOf([{ action: "file.write", when: { folder: "d1" }, mode: "allow" }]), edit), "ask")
    assert.strictEqual(mode(policyOf([{ action: "file.write", when: { folder: "d1" }, mode: "deny" }]), edit), "deny")
    const into = policyOf([{ action: "file.write", when: { folder: "d1" }, mode: "allow" }])
    assert.strictEqual(mode(into, { method: "PATCH", url: `${D}/files/f1?addParents=d1`, body: {} }), "allow")
    assert.strictEqual(mode(into, { method: "PATCH", url: `${D}/files/f1?addParents=d1`, body: { name: "x" } }), "ask")
  })

  it("let a rule for a file cover neither a move into a folder nor a sharing setting", () => {
    const patch = (body: object, query = ""): Sent => ({ method: "PATCH", url: `${D}/files/f1${query}`, body })
    const move = patch({}, "?addParents=d1&removeParents=d0")
    const write = (when?: WorkspaceRule["when"]) => policyOf([{ action: "file.write", ...(when === undefined ? {} : { when }), mode: "allow" }])
    const forFile = write({ file: "f1" })
    assert.strictEqual(mode(forFile, patch({ name: "b" })), "allow")
    for (const sent of [move, patch({ name: "b" }, "?addParents=d1"), patch({ writersCanShare: true }), patch({ name: "b", inheritedPermissionsDisabled: false })]) {
      assert.strictEqual(mode(forFile, sent), "ask", JSON.stringify(sent))
    }
    assert.strictEqual(mode(write({ file: "f1", folder: "d1" }), move), "allow")
    assert.strictEqual(mode(write({ folder: "d1" }), move), "allow")
    assert.strictEqual(mode(write({ folder: "d2" }), move), "ask")
    // Rules that name neither: a new file goes in any folder, a move still asks.
    const any = policyOf([]).rules.filter((r) => r.action !== "file.write")
    const blanket: WorkspacePolicy = { ...base, rules: [...any, { action: "file.write", mode: "allow" }] }
    assert.strictEqual(mode(blanket, { method: "POST", url: `${D}/files`, body: { parents: ["d1"] } }), "allow")
    assert.strictEqual(mode(blanket, move), "ask")
    assert.strictEqual(mode(policyOf([{ action: "file.write", when: { file: "f1" }, mode: "deny" }]), move), "deny")
  })

  it("ask for content that becomes a Google file, whatever a rule for the write allows", () => {
    const writes = policyOf([{ action: "file.write", when: { file: "f1" }, mode: "allow" }])
    const body = { mimeType: "application/vnd.google-apps.spreadsheet" }
    assert.strictEqual(mode(writes, { method: "PATCH", url: "https://www.googleapis.com/upload/drive/v3/files/f1?uploadType=resumable", body }), "ask")
    assert.strictEqual(mode(writes, { method: "POST", url: `${D}/files/f1/copy`, body }), "ask")
    assert.strictEqual(mode(writes, { method: "POST", url: `${D}/files/f1/copy`, body: {} }), "allow")
  })

  it("refuses a public mail provider's domain as internal", () => {

    assert.isFalse(Schema.is(WorkspacePolicy)({ rules: [], grantCaps: [], internalDomains: ["gmail.com"] }))

  })


  it("take only conditions their action has, exact values, and internal domains", () => {
    const valid = (rule: object, internalDomains: ReadonlyArray<string> = []) => Schema.is(WorkspacePolicy)({ rules: [rule], grantCaps: [], internalDomains })
    assert.isTrue(valid({ action: "mail.*", when: { recipient: "ana@example.com" }, mode: "ask" }))
    assert.isFalse(valid({ action: "mail.read", when: { recipient: "ana@example.com" }, mode: "ask" }))
    assert.isFalse(valid({ action: "mail.send", when: { recipient: "ana*" }, mode: "ask" }))
    assert.isFalse(valid({ action: "mail.send", when: { recipient: "Ana@example.com" }, mode: "ask" }))
    assert.isFalse(valid({ action: "mail.delegate_write", mode: "ask" }))
    const domain = { action: "mail.send", when: { recipientDomain: "example.org" }, mode: "allow" }
    assert.isFalse(valid(domain))
    assert.isTrue(valid(domain, ["example.org"]))
    assert.isTrue(valid({ ...domain, mode: "deny" }))
    assert.strictEqual(workspaceSuggestedDomain("Me@Example.com"), "example.com")
  })
})

describe("grants", () => {
  const grantOf = (policy: WorkspacePolicy, sent: Sent, width: WorkspaceGrantWidth): WorkspaceGrant => {
    const scope = workspaceGrantScopeFor(policy, { agentId: "agent-1", action: one(decide(policy, sent).actions.map((d) => d.action)), limit: { minutes: 60, uses: 20 }, width })
    if (Result.isFailure(scope)) throw new Error(scope.failure.message)
    return { id: "g1", scope: scope.success, createdAt: 0, used: 0 }
  }
  const covers = (grant: WorkspaceGrant, sent: Sent, policy = base, answers?: Answers) =>
    coveringWorkspaceGrants(policy, decide(policy, sent, answers), [grant], { agentId: "agent-1", now: 1 }) !== undefined
  const toBo = send({ to: [{ address: "bo@example.com" }] })
  const withFile = (sent: Sent): Sent => send({ to: sent.mail?.message?.to ?? [], attachments: [file("text/plain")] })

  it("cover a send to the address, or the internal domain, with or without attachments as signed", () => {
    const exact = grantOf(base, send(), "exact")
    const anyFile = grantOf(base, send(), "anyAttachments")
    const domain = grantOf(base, send(), "internalDomain")
    assert.deepStrictEqual(
      [send(), withFile(send()), toBo, withFile(toBo)].map((s) => [covers(exact, s), covers(anyFile, s), covers(domain, s)]),
      [
        [true, true, true],
        [false, true, false],
        [false, false, true],
        [false, false, false],
      ],
    )
    assert.isFalse(covers(exact, send({ bcc: [{ address: "eve@evil.example" }] })))
    assert.isFalse(covers(domain, toBo, { ...base, internalDomains: [] }))
    assert.isTrue(workspaceGrantContains(anyFile.scope, exact.scope))
    assert.isTrue(workspaceGrantContains(domain.scope, exact.scope))
    assert.isFalse(workspaceGrantContains(exact.scope, domain.scope))
  })

  it("stay within 60 minutes and 20 uses, and match what the person signed", () => {
    const action = one(decide(base, send()).actions.map((d) => d.action))
    const options = { agentId: "agent-1", action }
    assert.isTrue(Result.isFailure(workspaceGrantScopeFor(base, { ...options, limit: { minutes: 61, uses: 20 } })))
    assert.isTrue(Result.isFailure(workspaceGrantScopeFor(base, { ...options, limit: { minutes: 60, uses: 21 } })))
    const { scope } = grantOf(base, send(), "exact")
    const text = Result.getOrElse(canonicalJson(scope), () => "")
    assert.isTrue(Result.isSuccess(checkedWorkspaceGrant(base, options, scope, text)))
    const other = { ...scope, targets: { ...scope.targets, recipient: "eve@evil.example" } }
    assert.isTrue(Result.isFailure(checkedWorkspaceGrant(base, options, other, Result.getOrElse(canonicalJson(other), () => ""))))
  })

  it("name the file, grantee and role of a share, and the calendar and guest of an invitation", () => {
    const share = realRequests["file.share"]
    const writer = { ...share, body: { type: "user", role: "writer", emailAddress: "ana@example.com" } }
    assert.deepStrictEqual([covers(grantOf(base, share, "exact"), writer), covers(grantOf(base, share, "anyRole"), writer)], [false, true])
    const invite = grantOf(base, realRequests["event.invite"], "exact")
    const later = { method: "PATCH", url: `${events}/e1`, body: { location: "x" } }
    assert.isTrue(covers(invite, later, base, { event: event({ attendees: [{ email: "bo@other.example" }] }) }))
    assert.isFalse(covers(invite, later, base, { event: event({ attendees: [{ email: "bo@other.example" }, { email: "eve@evil.example" }] }) }))
  })

  it("of an edit cover neither a move, a sharing setting nor another folder", () => {
    const patch = (body: object, query = ""): Sent => ({ method: "PATCH", url: `${D}/files/f1${query}`, body })
    const edit = grantOf(base, patch({ name: "b" }), "exact")
    assert.deepStrictEqual(
      [patch({ name: "c" }), patch({}, "?addParents=d1"), patch({ name: "c" }, "?addParents=d1"), patch({ writersCanShare: true })].map((s) => covers(edit, s)),
      [true, false, false, false],
    )
    const move = grantOf(base, patch({}, "?addParents=d1"), "exact")
    assert.deepStrictEqual([covers(move, patch({}, "?addParents=d1")), covers(move, patch({}, "?addParents=d2"))], [true, false])
  })

  it("keep the whole call for every other action, and none where the table gives none", () => {
    const trash = grantOf(base, realRequests["mail.trash"], "exact")
    assert.isTrue(covers(trash, realRequests["mail.trash"]))
    assert.isFalse(covers(trash, { ...realRequests["mail.trash"], url: realRequests["mail.trash"].url.replace("m1", "m2") }))
    const none = workspaceActionNames.filter((n) => workspaceActions[n].grantCap === "none")
    for (const name of none) assert.isNull(workspaceGrantOffer(askAll, intentOf(askAll, realRequests[name])), name)
    const unnamed = one(decide(base, send({ to: [] })).actions.map((d) => d.action))
    assert.isUndefined(workspaceGrantScopeOf(base, { agentId: "agent-1", action: unnamed, limit: { minutes: 1, uses: 1 } }))
  })
})

describe("the approval", () => {
  it("is one the vault page accepts, for every action and every item", () => {
    for (const name of workspaceActionNames) {
      if (workspaceActions[name].locked) continue
      const intent = intentOf(askAll, realRequests[name])
      assert.isUndefined(modelProblem(askAll, intent), name)
      assert.isTrue(Result.isSuccess(parseWorkspaceIntent(textOf(intent))), name)
      const [first] = workspaceIntentActions(intent)
      assert.strictEqual(first?.action, name)
    }
  })

  it("shows every recipient first, then the HTML part before the plain text", () => {
    const intent = intentOf(
      base,
      send({
        from: [{ address: "alias@example.com" }],
        reply_to: [{ address: "eve@evil.example" }],
        bcc: [{ name: "boss@example.com", address: "eve@evil.example" }],
        html_text: "Pay the new account",
        text: "Nothing to see",
        link_hosts: ["evil.example"],
        attachments: [file("application/pdf")],
      }),
    )
    const lines = shown(intent)
    assert.deepStrictEqual(lines.slice(0, 5), [
      "To, internal: ana@example.com",
      "Bcc, external: eve@evil.example",
      "Named, which the agent sets: boss@example.com",
      "Subject: Lunch",
      "From: alias@example.com",
    ])
    assert.include(lines, "Replies go to: eve@evil.example")
    assert.include(lines, "Links and remote content: evil.example")
    assert.include(lines, `Attachment 1: "a.pdf", "application/pdf", 1,200 bytes`)
    assert.include(lines, `Attachment 1 SHA-256: ${"b".repeat(64)}`)
    const html = lines.findIndex((l) => l.endsWith("Pay the new account"))
    assert.isTrue(html >= 0 && html < lines.findIndex((l) => l.endsWith("Nothing to see")))
    const context = workspaceApprovalContext(base, intent, null).map((c) => c.text)
    assert.include(context, "1 recipient is outside your internal domains")
    assert.strictEqual(workspaceIntentSummary(intent), "mail.send to eve@evil.example, external (+1 internal)")
  })

  it("names a file and an event as Google does, and never shows a secret", () => {
    assert.include(shown(intentOf(base, realRequests["file.share"])), "File in Drive: Budget 2027")
    assert.include(shown(intentOf(base, realRequests["event.delete"])), "Title: Standup")
    assert.include(shown(intentOf(base, realRequests["event.delete"])), "Changes: one event")
    const watch = textOf(intentOf(base, realRequests.watch))
    assert.notInclude(watch, "s3cret")
    assert.include(watch, "request:unshown")
  })

  it("shows what an invitation sends open: its title, time and place as facts, its description as the message", () => {
    const body = { summary: "Sync", start: { dateTime: "2026-12-23T09:00:00Z" }, end: { dateTime: "2026-12-23T09:30:00Z" }, location: "Room 2", description: "Bring the plan.", attendees: [{ email: "bo@other.example" }] }
    const intent = intentOf(base, { method: "POST", url: events, body })
    const [first, found, text] = workspacePresenter.approval(intent)
    assert.strictEqual(first?.title, "Invite to a new event")
    assert.deepStrictEqual(shown(intent).slice(0, 5), ["Guest, external: bo@other.example", "Title: Sync", "Starts: 2026-12-23 09:00 UTC", "Ends: 2026-12-23 09:30 UTC", "Place: Room 2"])
    assert.deepStrictEqual([found?.title, text?.title, text?.items.map((i) => i.label)], ["What scro found in the request", "Description", ["Description"]])
    assert.isUndefined(modelProblem(base, intent))
    assert.strictEqual(workspaceIntentSummary(intent), "event.invite of event “Sync” (2026-12-23 09:00 UTC) on calendar primary to bo@other.example, external")
  })

  it("shows a changed event as it is now and after, and what an update leaves out as removed", () => {
    const held = { event: event({ location: "Room 1", description: "Old plan", attendees: [{ email: "bo@other.example" }] }) }
    const patch = shown(intentOf(base, { method: "PATCH", url: `${events}/e1`, body: { summary: "Payday", description: "New plan" } }, held))
    assert.includeMembers([...patch], ["Title now: Standup", "Title after: Payday", "Starts: 2026-12-23 09:00 UTC", "Place: Room 1", "Description now: Old plan", "Description after: New plan"])
    const update = shown(intentOf(base, { method: "PUT", url: `${events}/e1`, body: { summary: "Standup", start: { dateTime: "2026-12-23T09:00:00Z" } } }, held))
    assert.includeMembers([...update], ["Title: Standup", "Place now: Room 1", "Place after: (removed)", "Description after: (removed)"])
    assert.isFalse(update.some((l) => l.startsWith("Title now")))
  })

  it("writes an event's time in words, and any other form as its JSON", () => {
    assert.strictEqual(workspaceWhen({ dateTime: "2026-12-23T09:00:00+01:00", timeZone: "Europe/Madrid" }, "start"), "2026-12-23 09:00 UTC+01:00 (Europe/Madrid)")
    assert.strictEqual(workspaceWhen({ date: "2026-12-23" }, "start"), "2026-12-23, all day")
    assert.strictEqual(workspaceWhen({ date: "2026-12-24" }, "end"), "2026-12-24, not included")
    for (const odd of [{ date: "2026-12-23", dateTime: "2026-12-24T09:00:00Z" }, { dateTime: "2026-12-23T09:00:07Z" }, { date: "2026-12-23", note: "x" }]) {
      assert.strictEqual(workspaceWhen(odd, "start"), JSON.stringify(odd))
    }
  })

  it("shows a comment's and a vacation reply's text open", () => {
    const comment = workspacePresenter.approval(intentOf(base, realRequests["file.comment"]))
    assert.deepStrictEqual([comment[0]?.title, comment.find((s) => s.items[0]?.ref === "/agentText/0/text")?.title], ["Comment on a file", "Comment"])
    const vacation = intentOf(base, { ...realRequests["mail.settings_write"], body: { enableAutoReply: true, responseSubject: "Away", responseBodyPlainText: "Back Monday" } })
    assert.includeMembers([...shown(vacation)], ["Subject: Away", "Reply: Back Monday"])
  })

  it("says that scro cannot tell which message or whose access, with the ids in the first section", () => {
    const first = (sent: Sent) => {
      const intent = intentOf(base, sent)
      const labels = (workspacePresenter.approval(intent)[0]?.items ?? []).map((i) => i.label)
      return { labels, findings: intent.facts.flatMap((f) => (f.key.startsWith("finding:") ? [f.value] : [])), context: workspaceApprovalContext(base, intent, null).map((c) => c.tone) }
    }
    const trash = first(realRequests["mail.trash"])
    assert.include(trash.labels, "Message ID")
    assert.deepStrictEqual(trash.findings, ["scro cannot tell which message this is: the request gives only its ID"])
    assert.include(trash.context, "warning")
    const deleted = first(realRequests["mail.delete"])
    assert.include(deleted.labels, "Message IDs")
    assert.deepStrictEqual(deleted.findings, ["scro cannot tell which 2 messages these are: the request gives only their IDs"])
    const unshare = first(realRequests["file.unshare"])
    assert.include(unshare.labels, "Permission ID")
    assert.deepStrictEqual(unshare.findings, ["scro cannot tell whose access this takes away: the request gives only an ID"])
    const link = intentOf(base, { method: "DELETE", url: `${D}/files/f1/permissions/anyoneWithLink` })
    assert.include(shown(link), "Removes access of: anyone")
  })

  it("titles a request by what it does", () => {
    const title = (sent: Sent, answers?: Answers) => {
      const intent = intentOf(askAll, sent, answers)
      const [action] = intent.actions
      return action === undefined ? "" : workspaceTitle(intent, action)
    }
    const patch = (body: object, query = ""): Sent => ({ method: "PATCH", url: `${D}/files/f1${query}`, body })
    assert.strictEqual(title(patch({ name: "b" })), "Rename a file")
    assert.strictEqual(title(patch({}, "?addParents=d1&removeParents=d0")), "Move a file")
    assert.strictEqual(title(patch({ name: "b" }, "?addParents=d1")), "Rename and move a file")
    assert.strictEqual(title(patch({ name: "b", description: "x" })), "Change a file's details")
    assert.strictEqual(title(patch({ trashed: false })), "Take a file out of the trash")
    assert.strictEqual(title({ method: "PATCH", url: "https://www.googleapis.com/upload/drive/v3/files/f1?uploadType=media", body: "hi", headers: { "content-type": "text/plain" } }), "Replace a file's content")
    assert.strictEqual(title(realRequests["mail.settings_write"]), "Set the vacation reply")
    assert.strictEqual(title({ ...realRequests["mail.settings_write"], body: { enableAutoReply: false } }), "Turn off the vacation reply")
    assert.strictEqual(title(realRequests["mail.delete"]), "Delete 2 messages for good")
    assert.strictEqual(title(realRequests["event.delete"], { event: event({ recurrence: ["RRULE:FREQ=DAILY"] }) }), "Delete a series of events")
    const folder = { file: { name: "Plans", mimeType: "application/vnd.google-apps.folder" } }
    assert.strictEqual(title(realRequests["file.delete"], folder), "Delete a folder and its contents for good")
    for (const name of workspaceActionNames) {
      if (!workspaceActions[name].locked) assert.isAtMost(title(realRequests[name]).length, 80, name)
    }
    // write.other methods get natural verb-first titles instead of awkward "Insert calendars" / "Approve approvals".
    assert.strictEqual(workspaceOtherTitle("calendar.calendars.insert"), "Create a calendar")
    assert.strictEqual(workspaceOtherTitle("drive.approvals.approve"), "Approve a file approval request")
    assert.strictEqual(workspaceOtherTitle("drive.drives.hide"), "Mark a shared drive as hidden")
    assert.strictEqual(workspaceOtherTitle("calendar.channels.stop"), "Stop a Calendar push channel")
  })

  it("names a file and an event to the person, and only their ids to the agent", () => {
    const deleted = intentOf(base, realRequests["file.delete"])
    assert.strictEqual(workspaceIntentSummary(deleted), "file.delete of file “Budget 2027”")
    assert.strictEqual(workspaceAgentSummary(deleted), "file.delete of file f1")
    const moved = intentOf(base, realRequests["event.delete"])
    assert.strictEqual(workspaceIntentSummary(moved), "event.delete of event “Standup” (2026-12-23 09:00 UTC) on calendar primary")
    assert.strictEqual(workspaceAgentSummary(moved), "event.delete of event e1 on calendar primary")
    const forged = intentOf(base, realRequests["file.delete"], { file: { name: "a” of file “b\nc", mimeType: "text/plain" } })
    assert.strictEqual(workspaceIntentSummary(forged), 'file.delete of file “a" of file "b c”')
  })

  it("says who loses calendar access, and whom a push channel notifies", () => {
    const removed = intentOf(base, { method: "DELETE", url: `${events.replace("/events", "")}/acl/user:eve@evil.example` })
    const lines = shown(removed)
    assert.include(lines, "Removes access of: user eve@evil.example")
    assert.isFalse(lines.some((l) => l.startsWith("Role") || l.startsWith("Gives access")))
    assert.strictEqual(workspaceIntentSummary(removed), "calendar.share on calendar primary from user eve@evil.example")
    assert.include(shown(intentOf(base, realRequests.watch)), "Notifies: https://hooks.example/x")
  })

  it("warns of an internal group only when a recipient is internal, and of a narrower rule only where one can be picked", () => {
    const loophole = (sent: Sent) => intentOf(base, sent).facts.find((f) => f.key.startsWith("loophole:"))?.value
    const outside = [{ address: "eve@evil.example" }]
    assert.isUndefined(loophole(send({ to: outside })))
    assert.include(loophole(send()) ?? "", "Narrower: Scope the rule")
    assert.notInclude(loophole(send({ bcc: outside })) ?? "Narrower", "Narrower")
    assert.isUndefined(loophole(realRequests["event.invite"]))
    const colleague = { ...realRequests["event.invite"], body: { summary: "Sync", attendees: [{ email: "ana@example.com" }] } }
    assert.strictEqual(loophole(colleague), "An internal guest can be a group with members outside the organization. Narrower: Scope the rule to one person's address on one calendar.")
  })

  it("shows a finding before the message, and the message before the request", () => {
    const titles = (sent: Sent) => workspacePresenter.approval(intentOf(base, sent)).map((s) => s.title)
    assert.deepStrictEqual(titles(send({ text: "a\u200bb" })), ["Send mail", "What scro found in the request", "Message", "Request"])
    assert.deepStrictEqual(titles(send()), ["Send mail", "Message", "What scro found in the request", "Request"])
  })

  it("counts recipients, not actions, where a mail needs several yeses", () => {
    const two = intentOf(base, send({ cc: [{ address: "bo@example.com" }] }))
    assert.strictEqual(workspaceNoGrantReason(base, two), "2 recipients need your approval, and a grant covers one")
  })

  it("shows the decline message and the Google type, and says what each does", () => {
    const declining = { method: "POST", url: events, body: { outOfOfficeProperties: { autoDeclineMode: "declineAllConflictingInvitations", declineMessage: "Bye" } } }
    const lines = shown(intentOf(base, declining))
    assert.isTrue(lines.some((l) => l.startsWith("Finding: Declines meetings: Google declines every meeting") && l.includes('"Bye"')))
    assert.isTrue(shown(intentOf(base, realRequests["file.convert"])).some((l) => l.startsWith("Finding: Becomes a Google file: ")))
    assert.isNull(workspaceGrantOffer(base, intentOf(base, declining)))
  })

  it("refuses to ask for a share of a file it cannot name, and says so for any other change", () => {
    for (const name of ["file.share", "file.unshare", "file.share_public"] as const) {
      const { unreviewable } = gathered(base, realRequests[name], {})
      assert.strictEqual(unreviewable.length, 1, name)
      assert.include(unreviewable[0] ?? "", "404")
    }
    const trash = gathered(base, realRequests["file.trash"], {})
    assert.deepStrictEqual(trash.unreviewable, [])
    assert.isTrue(trash.facts.some((f) => f.key === "finding:file-unread"))
  })

  it("joins a retry whose MIME boundary changed, and never one whose message did", () => {
    const attempt = (boundary: string, preview = mail()) => workspaceRetryRequest(call({ ...send(), mail: preview, headers: { "content-type": `multipart/related; boundary=${boundary}` } }))
    assert.deepStrictEqual(attempt("a"), attempt("b"))
    assert.notDeepEqual(attempt("a"), attempt("a", mail({}, { fingerprint: "c".repeat(64) })))
    assert.notDeepEqual(attempt("a"), attempt("a", mail({}, { draft_id: "d2" })))
    assert.isUndefined(workspaceRetryRequest(call(realRequests["file.share"])).body)
  })
})

describe("from now on", () => {
  const drafts = (sent: Sent, policy = base) => workspaceStopAskingDrafts(policy, intentOf(policy, sent)).map((d) => [d.reach, d.rule.when])

  it("starts at this address with no attachments, and offers a domain only when it is internal", () => {
    assert.deepStrictEqual(drafts(send()), [
      ["exact", { recipient: "ana@example.com", attachments: "none" }],
      ["anyAttachments", { recipient: "ana@example.com" }],
      ["internalDomain", { recipientDomain: "example.com", attachments: "none" }],
      ["internalDomainAnyAttachments", { recipientDomain: "example.com" }],
    ])
    assert.deepStrictEqual(
      drafts(send({ to: [{ address: "x@gmail.com" }] })).map(([reach]) => reach),
      ["exact", "anyAttachments"],
    )
  })

  it("names the folder of a move", () => {
    const move: Sent = { method: "PATCH", url: `${D}/files/f1?addParents=d1`, body: {} }
    assert.deepStrictEqual(drafts(move), [
      ["file", { file: "f1", folder: "d1" }],
      ["folder", { folder: "d1" }],
    ])
    assert.deepStrictEqual(
      [...workspaceStopAskingDrafts(base, intentOf(base, move)), ...workspaceStopAskingDrafts(base, intentOf(base, realRequests["file.write"]))].map((d) => workspaceRuleReach(d.rule)),
      ["put file f1 in folder d1", "do file.write on any file put in folder d1", "do file.write on file f1, but not put it in another folder"],
    )
  })

  it("offers none where each request needs its own approval", () => {
    for (const name of workspaceActionNames) {
      const { grantCap, defaultMode, locked } = workspaceActions[name]
      if (!locked && grantCap === "none" && defaultMode === "ask") assert.deepStrictEqual(drafts(realRequests[name], askAll), [], name)
    }
  })

  it("settles the approval its rule allows, and ends a yes the policy forbids", () => {
    const intent = intentOf(base, send())
    const [draft] = workspaceStopAskingDrafts(base, intent)
    if (draft === undefined) throw new Error("no draft")
    assert.isTrue(workspaceLetsThrough(draft.policy, intent, [], 1))
    assert.isFalse(workspaceLetsThrough(base, intent, [], 1))
    assert.strictEqual(workspacePolicyEnds(policyOf([{ action: "mail.send", when: { recipient: "ana@example.com" }, mode: "deny" }]), intent, null, 1), "forbidden")
    assert.strictEqual(workspaceRuleReach(draft.rule), "send any mail to ana@example.com, without attachments")
    assert.strictEqual(workspaceRuleChip(draft.rule), "ana@example.com, no attachments")

    // event.move rules note moving to any destination calendar.
    const [moveDraft] = workspaceStopAskingDrafts(base, intentOf(base, realRequests["event.move"]))
    if (moveDraft === undefined) throw new Error("no move draft")
    assert.strictEqual(workspaceRuleReach(moveDraft.rule), "move any event from calendar primary to any calendar")
  })

  it("preserves Drive file names, (external) markers, warning tone, and 'in any role but owner' on Vault grant offers", () => {
    const extShare = intentOf(workspaceDefaultPolicy, realRequests["file.share"])
    const extOffer = workspaceGrantOffer(workspaceDefaultPolicy, extShare)
    assert.isNotNull(extOffer)
    assert.deepStrictEqual(
      extOffer?.choices.map((c) => [c.width, c.tone, c.label]),
      [
        ["exact", "warning", "Share file “Budget 2027” with ana@example.com (external) as reader"],
        ["anyRole", "warning", "Share file “Budget 2027” with ana@example.com (external) in any role but owner"],
      ],
    )
    const intShare = intentOf(base, realRequests["file.share"])
    const intOffer = workspaceGrantOffer(base, intShare)
    assert.strictEqual(intOffer?.choices.find((c) => c.width === "exact")?.tone, "info")
    assert.strictEqual(intOffer?.choices.find((c) => c.width === "exact")?.label, "Share file “Budget 2027” with ana@example.com as reader")

    const extInvite = intentOf(workspaceDefaultPolicy, realRequests["event.invite"])
    const inviteOffer = workspaceGrantOffer(workspaceDefaultPolicy, extInvite)
    assert.deepStrictEqual(
      inviteOffer?.choices.map((c) => [c.width, c.tone, c.label]),
      [["exact", "warning", "Create or change any event with bo@other.example (external) on calendar primary"]],
    )

    // Drive folder share renders "folder" across Vault grant offers, workspaceRuleReach, and workspaceRuleChip.
    const folder = { file: { name: "Plans", mimeType: "application/vnd.google-apps.folder" } }
    const folderShare = intentOf(workspaceDefaultPolicy, realRequests["file.share"], folder)
    const folderOffer = workspaceGrantOffer(workspaceDefaultPolicy, folderShare)
    assert.deepStrictEqual(
      folderOffer?.choices.map((c) => [c.width, c.tone, c.label]),
      [
        ["exact", "warning", "Share folder Plans with ana@example.com (external) as reader"],
        ["anyRole", "warning", "Share folder Plans with ana@example.com (external) in any role but owner"],
      ],
    )
    const [folderDraft] = workspaceStopAskingDrafts(workspaceDefaultPolicy, folderShare)
    if (folderDraft === undefined) throw new Error("no folder share draft")
    assert.strictEqual(workspaceRuleReach(folderDraft.rule, folderShare), "share folder Plans with ana@example.com (external) in any role but owner")
    assert.strictEqual(workspaceRuleChip(folderDraft.rule, folderShare), "ana@example.com (external), folder Plans")

    const moveOffer = workspaceGrantOffer(base, intentOf(base, realRequests["event.move"]))
    assert.strictEqual(moveOffer?.choices[0]?.label, "Move event Standup from calendar primary to calendar team@group.calendar.google.com")
    const trashOffer = workspaceGrantOffer(base, intentOf(base, realRequests["file.trash"]))
    assert.strictEqual(trashOffer?.choices[0]?.label, "Move file “Budget 2027” to the trash")
  })
})

describe("the policy diff and proposals", () => {
  const lines = (after: WorkspacePolicy, before = base) => workspaceChangeLines(workspacePolicyDiff(before, after)).map((l) => l.text)

  it("shows what a rule changes, and only addresses that agree with their domain", () => {
    const rule: WorkspaceRule = { action: "mail.send", when: { recipient: "ana@example.com", attachments: "none" }, mode: "allow" }
    assert.deepStrictEqual(lines(policyOf([rule])), ["mail.send (recipient ana@example.com, attachments none): ask → allow"])
    const domain: WorkspaceRule = { action: "mail.send", when: { recipientDomain: "example.com" }, mode: "allow" }
    assert.deepStrictEqual(lines(policyOf([domain, rule]), policyOf([rule])).sort(), [
      "mail.send (recipient (other), recipient's domain example.com, attachments none): ask → allow",
      "mail.send (recipient (other), recipient's domain example.com, attachments some): ask → allow",
      "mail.send (recipient ana@example.com, recipient's domain example.com, attachments some): ask → allow",
    ])
  })

  it("shows a folder's rule as a loosening for moves where any new file is already allowed", () => {
    const any: WorkspacePolicy = { ...base, rules: [...base.rules.filter((r) => r.action !== "file.write"), { action: "file.write", mode: "allow" }] }
    const folder: WorkspaceRule = { action: "file.write", when: { folder: "d1" }, mode: "allow" }
    assert.deepStrictEqual(lines({ ...any, rules: [...any.rules, folder] }, any), ["file.write (file (other), folder d1): ask → allow"])
    assert.deepStrictEqual(lines(policyOf([folder])).sort(), ["file.write (file (new file), folder d1): ask → allow", "file.write (file (other), folder d1): ask → allow"])
  })

  it("counts an internal domain and a comparison it cannot finish as loosening, with loophole warnings", () => {
    const wider = { ...base, internalDomains: ["example.com", "example.org"] }
    assert.isTrue(workspacePolicyChange(base, wider).summary.loosens)
    assert.isFalse(workspacePolicyChange(wider, base).summary.loosens)
    assert.isTrue(workspacePolicyDiff(base, allowAll, 5).tooLargeToCompare)
    const change = workspacePolicyChange(base, policyOf([{ action: "mail.send", when: { recipient: "ana@example.com" }, mode: "allow" }]))
    assert.include(change.loopholes[0]?.loophole.risk ?? "", "group with members outside")
  })

  it("applies edits, keeps the internal domains, and flags what only the person may allow", () => {
    const rule: WorkspaceRule = { action: "file.write", when: { file: "f1" }, mode: "allow" }
    const applied = applyWorkspaceEdits(base, [{ _tag: "AddRule", rule }])
    if (Result.isFailure(applied)) throw new Error(applied.failure.message)
    assert.deepStrictEqual(applied.success.internalDomains, base.internalDomains)
    assert.strictEqual(workspaceAgentProposalIssue(base, applied.success)?._tag, "HighImpact")
    assert.isUndefined(workspaceAgentProposalIssue(base, policyOf([{ action: "event.write", when: { calendar: "team" }, mode: "allow" }])))
    assert.isTrue(Result.isFailure(applyWorkspaceEdits(applied.success, [{ _tag: "AddRule", rule }])))
    assert.isTrue(Result.isFailure(applyWorkspaceEdits(base, [{ _tag: "AddRule", rule: { action: "mail.send", when: { recipientDomain: "gmail.com" }, mode: "allow" } }])))
    const idle = { _tag: "AddRule" as const, rule: { action: "mail.read", mode: "allow" as const } }
    const same = applyWorkspaceEdits({ ...base, rules: base.rules.slice(1) }, [idle])
    assert.isTrue(Result.isSuccess(same))
    assert.deepStrictEqual(workspaceEditsWithoutEffect(base, base, []), [])
  })
})

describe("the re-check and the denies", () => {
  it("notices a guest added after the approval opened", () => {
    const patch = { method: "PATCH", url: `${events}/e1`, body: { location: "x" } }
    const actions = (attendees: ReadonlyArray<object>) => at(classifyWorkspaceCall(call(patch), base), { event: event({ attendees }) }).actions
    const signed = actions([{ email: "bo@other.example" }]).map(workspaceSignedAction)
    assert.isUndefined(workspaceRecheckDifference(signed, actions([{ email: "BO@other.example" }])))
    assert.include(workspaceRecheckDifference(signed, actions([{ email: "bo@other.example" }, { email: "eve@evil.example" }])) ?? "", "eve@evil.example")
    assert.notStrictEqual(workspaceStandingDenyKey("a", signed), workspaceStandingDenyKey("b", signed))
  })

  it("says what was denied and why", () => {
    const deny = (name: WorkspaceActionName) => workspacePolicyDenyMessage(decide(workspaceDefaultPolicy, realRequests[name]))
    assert.strictEqual(deny("calendar.clear"), `scro: denied calendar.clear (calendar.calendars.clear) on calendar primary${workspaceLockedText}`)
    assert.strictEqual(deny("file.transfer"), "scro: denied file.transfer (drive.permissions.create) of file f1 to eve@evil.example: the policy denies it")
    const failure = { code: "no-method", message: "nothing matches" }
    assert.strictEqual(workspaceUnclassifiedMessage({ method: "GET", url: `${D}/x?q=private` }, failure), "scro: denied GET www.googleapis.com/drive/v3/x: nothing matches")
    assert.strictEqual(workspaceUnclassifiedMessage({ method: "GET", url: D }, { code: "x", message: "scro: whole" }), "scro: whole")
  })
})
