/**
 * The Google Workspace approval options beyond a grant: "from now on", and
 * what settles a waiting approval or ends a yes.
 *
 * A send starts at this address with no attachments. A whole domain is
 * offered only when the policy lists it as internal. A rule cannot name a
 * role, so a share's rule covers any role, which its words say.
 */
import { Schema } from "effect"
import { revealInvisible } from "../intent-schema"
import { shownName } from "../sentence"
import { letsThroughWith, policyEndsWith, type RuleDraft, type RuleDraftCandidate, ruleDraftsWith, type StopAskingMachineReach } from "../stop-asking"
import type { WorkspaceAction } from "./classify"
import { coveringWorkspaceGrants, type WorkspaceGrant } from "./grant"
import { type WorkspaceIntent, workspaceIntentActions } from "./intent"
import { evaluateWorkspace, type WorkspaceConditions, workspaceOtherAction, WorkspacePolicy, workspacePolicyRules, type WorkspaceRule } from "./policy"
import { workspaceAskedAction } from "./present"
import { workspaceOtherRulePhrase } from "./title"

/** Where a Google Workspace "from now on" rule reaches. */
export type WorkspaceStopAskingReach =
  | "exact"
  | "anyAttachments"
  | "internalDomain"
  | "internalDomainAnyAttachments"
  | "file"
  | "folder"
  | "calendar"
  | "action"

export type WorkspaceStopAskingDraft = RuleDraft<WorkspacePolicy, WorkspaceRule, WorkspaceStopAskingReach>

type Candidate = RuleDraftCandidate<WorkspaceRule, WorkspaceStopAskingReach>

const isPolicy = Schema.is(WorkspacePolicy)

const candidatesOf = (policy: WorkspacePolicy, action: WorkspaceAction): ReadonlyArray<Candidate> => {
  const pattern = action.action === workspaceOtherAction ? `${workspaceOtherAction}:${action.operation ?? ""}` : action.action
  const draft = (reach: WorkspaceStopAskingReach, when?: WorkspaceConditions): Candidate => ({
    reach,
    rule: { action: pattern, ...(when === undefined ? {} : { when }), mode: "allow" },
    anyOf: [],
  })
  const { recipient, recipientDomain, attachments, file, folder, calendar } = action.targets
  switch (action.action) {
    case "mail.send": {
      if (recipient === undefined || recipientDomain === undefined) return []
      const plain = attachments === "none"
      return [
        ...(plain ? [draft("exact", { recipient, attachments: "none" })] : []),
        draft("anyAttachments", { recipient }),
        ...(policy.internalDomains.includes(recipientDomain)
          ? [...(plain ? [draft("internalDomain", { recipientDomain, attachments: "none" })] : []), draft("internalDomainAnyAttachments", { recipientDomain })]
          : []),
      ]
    }
    case "file.share":
      return file === undefined || recipient === undefined ? [] : [draft("exact", { file, recipient })]
    case "event.invite":
      return calendar === undefined || recipient === undefined ? [] : [draft("exact", { calendar, recipient })]
    case "file.write":
      // Only a rule that names the folder covers a file put there.
      if (file !== undefined && folder !== undefined) return [draft("file", { file, folder }), draft("folder", { folder })]
      return [...(file === undefined ? [] : [draft("file", { file })]), ...(folder === undefined ? [] : [draft("folder", { folder })])]
    case "file.comment":
    case "file.read":
    case "file.trash":
    case "file.unshare":
      return file === undefined ? [] : [draft("file", { file })]
    case "event.read":
    case "event.write":
    case "event.delete":
    case "event.move":
      return calendar === undefined ? [] : [draft("calendar", { calendar })]
    case "mail.read":
    case "mail.draft":
    case "mail.organize":
    case "mail.trash":
    case "mail.insert":
    case "file.create":
    case "write.other":
      return [draft("action")]
    default:
      return []
  }
}

/** The "from now on" drafts for the intent's one asked action, narrowest first. */
export const workspaceStopAskingDrafts = (policy: WorkspacePolicy, intent: WorkspaceIntent, machine?: StopAskingMachineReach): ReadonlyArray<WorkspaceStopAskingDraft> => {
  const action = workspaceAskedAction(intent)
  return action === undefined
    ? []
    : ruleDraftsWith(workspacePolicyRules, { policy, agentId: intent.agentId, action, candidates: candidatesOf(policy, action), isPolicy, machine })
}

const shownPerson = (intent: WorkspaceIntent | undefined, address: string): string =>
  intent?.actions.some((a) => a.targets.recipient === address && a.party?.standing === "external") === true ? `${address} (external)` : address

const shownFile = (intent: WorkspaceIntent | undefined, file: string): string => {
  const name = intent?.facts.find((f) => f.key === "file:name")?.value
  return name === undefined ? file : shownName(name)
}

const fileNoun = (intent: WorkspaceIntent | undefined): string =>
  intent?.facts.some((f) => f.key === "file:type" && f.value === "application/vnd.google-apps.folder") === true ? "folder" : "file"

/** What a draft's rule lets agents do, after "may". */
export const workspaceRuleReach = (rule: WorkspaceRule, intent?: WorkspaceIntent): string => {
  const { recipient, recipientDomain, attachments, file, folder, calendar } = rule.when ?? {}
  const whom = recipient !== undefined ? shownPerson(intent, recipient) : recipientDomain === undefined ? "anyone" : `anyone at ${recipientDomain}`
  const fileText = file === undefined ? undefined : shownFile(intent, file)
  const noun = fileNoun(intent)
  const text = () => {
    switch (rule.action) {
      case "mail.send":
        return `send any mail to ${whom}, ${attachments === undefined ? "with or without attachments" : attachments === "none" ? "without attachments" : "with attachments"}`
      case "file.share":
        return `share ${fileText === undefined ? "any file" : `${noun} ${fileText}`} with ${whom} in any role but owner`
      case "event.invite":
        return `create or change any event with ${whom} on ${calendar === undefined ? "any calendar" : `calendar ${calendar}`}`
      case "event.move":
        return `move any event from ${calendar === undefined ? "any calendar" : `calendar ${calendar}`} to any calendar`
    }
    if (rule.action.startsWith("write.other:")) {
      return workspaceOtherRulePhrase(rule.action.slice("write.other:".length))
    }
    if (rule.action === "file.write" && fileText !== undefined) {
      return folder === undefined ? `do file.write on ${noun} ${fileText}, but not put it in another folder` : `put ${noun} ${fileText} in folder ${folder}`
    }
    const where = [
      ...(fileText === undefined ? [] : [`${noun} ${fileText}`]),
      ...(folder === undefined ? [] : [`any file put in folder ${folder}`]),
      ...(calendar === undefined ? [] : [`calendar ${calendar}`]),
    ]
    return `do ${rule.action}${where.length === 0 ? "" : ` on ${where.join(", ")}`}`
  }
  return revealInvisible(text())
}

/** A rule's scope in a short chip. */
export const workspaceRuleChip = (rule: WorkspaceRule, intent?: WorkspaceIntent): string => {
  const { recipient, recipientDomain, attachments, file, folder, calendar } = rule.when ?? {}
  const noun = fileNoun(intent)
  return revealInvisible(
    [
      ...(recipient === undefined ? [] : [shownPerson(intent, recipient)]),
      ...(recipientDomain === undefined ? [] : [`anyone at ${recipientDomain}`]),
      ...(attachments === undefined ? [] : [attachments === "none" ? "no attachments" : "with attachments"]),
      ...(file === undefined ? [] : [`${noun} ${shownFile(intent, file)}`]),
      ...(folder === undefined ? [] : [`folder ${folder}`]),
      ...(calendar === undefined ? [] : [`calendar ${calendar}`]),
    ].join(", "),
  )
}

const decide = (policy: WorkspacePolicy, intent: WorkspaceIntent) => evaluateWorkspace(policy, { agentId: intent.agentId, actions: workspaceIntentActions(intent) })

/** Whether `policy` with `grants` lets the stored request through without asking: what settles its approval. */
export const workspaceLetsThrough = (policy: WorkspacePolicy, intent: WorkspaceIntent, grants: ReadonlyArray<WorkspaceGrant>, now: number): boolean => {
  const decision = decide(policy, intent)
  return letsThroughWith(decision.mode, () => coveringWorkspaceGrants(policy, decision, grants, { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined)
}

/** What `policy` does to a yes made for the stored request; `grant` is `null` for an approved request. */
export const workspacePolicyEnds = (policy: WorkspacePolicy, intent: WorkspaceIntent, grant: WorkspaceGrant | null, now: number): "policy" | "forbidden" | null => {
  const decision = decide(policy, intent)
  return policyEndsWith(
    decision.mode,
    grant === null ? null : () => coveringWorkspaceGrants(policy, decision, [grant], { agentId: intent.agentId, instanceId: intent.instanceId, now }) !== undefined,
  )
}

