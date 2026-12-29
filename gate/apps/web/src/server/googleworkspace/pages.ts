/**
 * The Google Workspace gate's stores and page hooks (C74): what its
 * `ServedGate` carries besides the module, so the queue, the approval page,
 * the vault page, the policy page, the proposals pages and the agent API
 * serve its records beside the other gates'.
 */
import {
  approvalSchemas,
  boundText,
  choice,
  type EntityChip,
  fact,
  type GrantError,
  lowerRuleAndGrantCapPolicy,
  resolveScopeAxis,
  revealInvisible,
  type ScopeAxis,
  type Sentence,
  sentence,
  shownName,
  titleWords,
} from "@scro/core"
import {
  applyWorkspaceEdits,
  checkedWorkspaceGrant,
  isWorkspaceGrantWidth,
  parseWorkspaceIntent,
  type WorkspaceAction,
  type WorkspaceActionName,
  workspaceActions,
  workspaceAgentProposalIssue,
  workspaceApprovalContext,
  workspaceAskedAction,
  workspaceAttachmentsAxis,
  workspaceAudienceWords,
  workspaceChangeLines,
  workspaceConsumerDomain,
  workspaceDefaultPolicy,
  workspaceDiffLoosens,
  workspaceDomainOf,
  workspaceEditGuide,
  workspaceEditsWithoutEffect,
  workspaceEditText,
  workspaceShadowedAddedRules,
  workspaceShadowWarnings,
  type WorkspaceGateTypes,
  workspaceGrantContains,
  workspaceGrantOffer,
  WorkspaceGrantScope,
  workspaceGrantScopeOf,
  workspaceGrantSentence,
  type WorkspaceGrantWidth,
  workspaceHighImpactActions,
  type WorkspaceIntent,
  type WorkspaceIntentAction,
  workspaceIntentSummary,
  workspaceLeadAction,
  workspaceLetsThrough,
  workspaceNoGrantReason,
  workspaceOtherRulePhrase,
  workspaceOtherTitle,
  WorkspacePolicy,
  workspacePolicyDiff,
  workspacePolicyEnds,
  WorkspaceProposalChange,
  workspaceReachChips,
  workspaceReachWords,
  workspaceRecipientAxis,
  workspaceRoleAxis,
  workspaceRuleChip,
  workspaceRuleReach,
  workspacePolicyRules,
  workspaceStopAskingDrafts,
  workspaceTitle,
  type WorkspaceRule,
} from "@scro/core/googleworkspace"
import { Effect, Result, Schema } from "effect"
import { ruleLoopholesWith } from "../../lib/policy-view"
import { gateApprovalOptions, shortAnySentence, shortRuleSentence } from "../approvals/gate-options"
import { makeGrantStore } from "../approvals/grant-store"
import { makeApprovalStore } from "../approvals/store"
import type { ApprovalPages, PolicyPages } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { makeProposalStore } from "../policy/proposal-store"
import { makePolicyStore } from "../policy/store"
import { checkedGrantWith } from "../vault/grant-offer"
import { workspaceSuggestedDomains } from "./suggested-domains"

/** The Google Workspace gate's id (C4), as presets name it. */
export const workspaceGateId = "googleworkspace"

const stateJson = Schema.fromJsonString(approvalSchemas(WorkspaceGrantScope).ApprovalState)
const policyJson = Schema.fromJsonString(WorkspacePolicy)
const editsJson = Schema.fromJsonString(WorkspaceProposalChange)

/** The Google Workspace gate's records, each store keyed by the gate. */
export const workspaceStores = {
  approvals: makeApprovalStore(workspaceGateId, { intent: parseWorkspaceIntent, state: stateJson }),
  grants: makeGrantStore(workspaceGateId, Schema.fromJsonString(WorkspaceGrantScope)),
  policies: makePolicyStore(workspaceGateId, policyJson, workspaceDefaultPolicy),
  proposals: makeProposalStore(workspaceGateId, { policy: policyJson, edits: editsJson }),
}

/** What a grant lets the agent do, after "may": `send any mail to ana@example.com, without attachments`. */
export const workspaceGrantReach = (scope: WorkspaceGrantScope, intent?: WorkspaceIntent): string => {
  const text = workspaceGrantSentence(scope, intent)
  return revealInvisible(`${text.slice(0, 1).toLowerCase()}${text.slice(1)}`)
}

/** What a Google Workspace grant covers in one line: its action, then whom and what. */
export const workspaceGrantText = (scope: WorkspaceGrantScope): string =>
  scope.method === undefined ? `${scope.action}: ${workspaceGrantReach(scope)}` : revealInvisible(`${scope.action} (${scope.method}) on ${scope.resource ?? ""}`)

/** A person the request reaches, marked when they are outside the account's own domains. */
const shownPerson = (intent: WorkspaceIntent, address: string): string =>
  intent.actions.some((a) => a.targets.recipient === address && a.party?.standing === "external") ? `${address} (external)` : address

const mailSentence = (what: string, recipient: string, attachments: string): Sentence =>
  sentence`send ${choice("message", what)} to ${choice("recipient", recipient)}, ${choice("attachments", attachments)}`
const shareSentence = (noun: string, file: string, recipient: string, role: string): Sentence =>
  sentence`share ${word(noun)} ${fact(file)} with ${fact(recipient)} ${choice("role", role)}`
const eventSentence = (what: string, recipient: string, calendar: string): Sentence =>
  sentence`create or change ${choice("event", what)} with ${fact(recipient)} on calendar ${fact(calendar)}`

/** The file by the name Google gives it, else by its id. */
const shownFile = (intent: WorkspaceIntent, file: string): string => {
  const name = intent.facts.find((f) => f.key === "file:name")?.value
  return name === undefined ? file : shownName(name)
}

/** The event by the title Google or the request gives it, else by its id. */
const shownEvent = (intent: WorkspaceIntent, event: string | undefined): string | undefined => {
  const summary = intent.facts.find((f) => f.key === "event:summary")?.value ?? intent.facts.find((f) => f.key === "open:summary")?.value
  return summary !== undefined ? shownName(summary) : event
}

const word = (text: string): Sentence[number] => ({ kind: "word", text })

const isFolderIntent = (intent: WorkspaceIntent): boolean =>
  intent.facts.some((f) => f.key === "file:type" && f.value === "application/vnd.google-apps.folder")

const fileNoun = (intent: WorkspaceIntent): string => (isFolderIntent(intent) ? "folder" : "file")

const eventExtentNoun = (extent: string | undefined): string =>
  extent === "a series of events" ? "a series of events" : extent === "one event of a series" ? "one event of a series" : "an event"

const fileWriteRequestSentence = (
  intent: WorkspaceIntent,
  lead: WorkspaceIntentAction,
  file: string | undefined,
  folder: string | undefined,
  useFileChoice: boolean,
): Sentence => {
  const noun = fileNoun(intent)
  const filePart = (text: string) => (useFileChoice ? choice("file", `${noun} ${text}`) : fact(`${noun} ${text}`))
  const { methodId } = intent.request
  if (methodId === "drive.files.create" && folder !== undefined) {
    return sentence`create a file in folder ${fact(folder)}`
  }
  if (file !== undefined) {
    const fileText = shownFile(intent, file)
    if (methodId === "drive.files.copy") {
      return folder === undefined
        ? sentence`copy ${filePart(fileText)}`
        : sentence`copy ${filePart(fileText)} into folder ${fact(folder)}`
    }
    const base = titleWords(workspaceTitle(intent, lead))
    if (folder !== undefined) {
      if (base === `move a ${noun}`) return sentence`move ${filePart(fileText)} into folder ${fact(folder)}`
      if (base === `rename and move a ${noun}`) return sentence`rename and move ${filePart(fileText)} into folder ${fact(folder)}`
      if (base === `change a ${noun}'s details and move it`) return sentence`change ${filePart(fileText)} and move it into folder ${fact(folder)}`
      return sentence`update ${filePart(fileText)} and move it into folder ${fact(folder)}`
    }
    if (base === `rename a ${noun}`) return sentence`rename ${filePart(fileText)}`
    if (base === `move a ${noun}`) return sentence`move ${filePart(fileText)}`
    if (base === `take a ${noun} out of the trash`) return sentence`take ${filePart(fileText)} out of the trash`
    if (base === `change a ${noun}'s details`) return sentence`change details of ${filePart(fileText)}`
    if (base === "replace a file's content") return sentence`replace content of ${filePart(fileText)}`
    if (base === "replace a file's content and change its details") return sentence`replace content and details of ${filePart(fileText)}`
    if (base === "change a file's labels") return sentence`change labels of ${filePart(fileText)}`
    if (base === "change a revision of a file") return sentence`change a revision of ${filePart(fileText)}`
    return sentence`update ${filePart(fileText)}`
  }
  return [fact(titleWords(workspaceTitle(intent, lead)))]
}

/** The approval sentence of the request; a request with multiple actions or several people shows its title and summary instead. */
const requestSentence = (intent: WorkspaceIntent): Sentence | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  // Multi-action file.write (e.g. drive.files.update with edit/rename + addParents) names both file and folder
  // only when every action in the call is file.write on that same single file and single destination folder.
  if (intent.actions.length > 1 && asked.length > 0 && intent.actions.every((a) => a.action === "file.write")) {
    const files = [...new Set(intent.actions.flatMap((a) => (a.targets.file === undefined ? [] : [a.targets.file])))]
    const folders = [...new Set(intent.actions.flatMap((a) => (a.targets.folder === undefined ? [] : [a.targets.folder])))]
    const lead = asked[0]
    if (lead !== undefined && files.length === 1 && files[0] !== undefined && folders.length === 1 && folders[0] !== undefined) {
      return fileWriteRequestSentence(intent, lead, files[0], folders[0], false)
    }
    return undefined
  }
  const action = workspaceAskedAction(intent)
  if (action === undefined || intent.actions.length !== 1) return undefined
  const lead = intent.actions[0]
  if (lead === undefined) return undefined
  const { recipient, attachments, file, folder, role, calendar, event, extent, destination, audience } = action.targets
  const noun = fileNoun(intent)
  if (recipient !== undefined) {
    const person = shownPerson(intent, recipient)
    if (action.action === "mail.send") return mailSentence("this mail", person, attachments === "none" ? "without attachments" : "with attachments")
    if (action.action === "file.share" && file !== undefined && role !== undefined) return shareSentence(noun, shownFile(intent, file), person, `as ${role}`)
    if (action.action === "event.invite" && calendar !== undefined) return eventSentence("this event", person, calendar)
    return undefined
  }
  const fileText = file === undefined ? undefined : shownFile(intent, file)
  const eventText = shownEvent(intent, event)
  const title = titleWords(workspaceTitle(intent, lead))
  switch (action.action) {
    case "file.write":
      return fileWriteRequestSentence(intent, lead, file, folder, file !== undefined && folder !== undefined)
    case "file.convert":
      if (fileText === undefined) return [fact(title)]
      return intent.request.methodId === "drive.files.copy"
        ? sentence`copy ${word(noun)} ${fact(fileText)} as a Google file`
        : sentence`turn ${word(noun)} ${fact(fileText)} into a Google file`
    case "file.comment":
      if (fileText === undefined) return [fact(title)]
      return title.endsWith(" on a file")
        ? sentence`${word(title.slice(0, -" on a file".length))} on ${word(noun)} ${fact(fileText)}`
        : sentence`${word(title)} on ${word(noun)} ${fact(fileText)}`
    case "file.trash":
      return fileText === undefined
        ? [fact(title)]
        : sentence`move ${word(noun)} ${fact(fileText)}${word(isFolderIntent(intent) ? " and its contents" : "")} to the trash`
    case "file.delete":
      if (fileText === undefined) return [fact(title)]
      return intent.request.methodId === "drive.revisions.delete"
        ? sentence`delete a revision of ${word(noun)} ${fact(fileText)} for good`
        : sentence`delete ${word(noun)} ${fact(fileText)}${word(isFolderIntent(intent) ? " and its contents" : "")} for good`
    case "file.unshare":
      return fileText === undefined
        ? [fact(title)]
        : sentence`take away ${audience === undefined ? word("someone's") : fact(`${audience}'s`)} access to ${word(noun)} ${fact(fileText)}`
    case "file.share_public":
      if (fileText === undefined) return [fact(title)]
      if (intent.request.methodId === "drive.revisions.update") return sentence`publish ${word(noun)} ${fact(fileText)}`
      return sentence`share ${word(noun)} ${fact(fileText)} with ${fact(audience ?? "anyone")}${role === undefined ? word("") : word(` as ${role}`)}`
    case "file.share":
      return fileText === undefined
        ? [fact(title)]
        : sentence`${word(title.replace(/ a (?:file|folder)$/, ""))} ${word(noun)} ${fact(fileText)}`
    case "file.create":
      return [fact("create a file")]
    case "file.read":
      return fileText === undefined ? [fact("read files")] : sentence`read ${word(noun)} ${fact(fileText)}`
    case "event.write":
      if (calendar === undefined) return [fact(title)]
      if (eventText !== undefined) {
        const verb = /\.(?:insert|import)$/.test(intent.request.methodId) ? "create" : "change"
        return sentence`${word(verb)} event ${fact(eventText)} on calendar ${fact(calendar)}`
      }
      return sentence`${word(title)} on calendar ${fact(calendar)}`
    case "event.delete":
      if (calendar === undefined) return [fact(title)]
      return eventText !== undefined
        ? sentence`delete event ${fact(eventText)} on calendar ${fact(calendar)}`
        : sentence`delete ${word(eventExtentNoun(extent))} on calendar ${fact(calendar)}`
    case "event.move":
      if (calendar === undefined || destination === undefined) return [fact(title)]
      return eventText !== undefined
        ? sentence`move event ${fact(eventText)} from calendar ${fact(calendar)} to calendar ${fact(destination)}`
        : sentence`move ${word(eventExtentNoun(extent))} from calendar ${fact(calendar)} to calendar ${fact(destination)}`
    case "calendar.share":
      if (calendar === undefined) return [fact(title)]
      if (role === "none") return sentence`take away ${fact(audience ?? "someone")}'s access to calendar ${fact(calendar)}`
      if (audience === "everyone") return sentence`make calendar ${fact(calendar)} public${role === undefined ? word("") : word(` (${role})`)}`
      return sentence`share calendar ${fact(calendar)} with ${fact(audience ?? "someone")}${role === undefined ? word("") : word(` as ${role}`)}`
    case "event.read":
      return calendar === undefined ? [fact("read calendars")] : sentence`read events on calendar ${fact(calendar)}`
    case "mail.trash":
    case "mail.delete":
    case "mail.insert":
    case "mail.settings_write":
    case "mail.organize":
    case "mail.draft":
    case "mail.read":
      return [fact(title)]
    case "watch":
      if (audience === undefined) return [fact(title)]
      if (fileText !== undefined) return sentence`send change notices for ${word(noun)} ${fact(fileText)} to ${fact(audience)}`
      if (calendar !== undefined) return sentence`send change notices for calendar ${fact(calendar)} to ${fact(audience)}`
      return sentence`send change notices to ${fact(audience)}`
    case "write.other": {
      const otherTitle = titleWords(workspaceOtherTitle(intent.request.methodId))
      if (fileText !== undefined) return sentence`${word(otherTitle)} on ${word(noun)} ${fact(fileText)}`
      if (calendar !== undefined) return sentence`${word(otherTitle)} on calendar ${fact(calendar)}`
      return [fact(otherTitle)]
    }
    default:
      return undefined
  }
}

/** The approval sentence of a grant. */
const grantSentence = (intent: WorkspaceIntent, scope: WorkspaceGrantScope): Sentence | undefined => {
  const { recipientDomain, file, folder, role, calendar } = scope.targets
  const recipient = scope.targets.recipient === undefined ? undefined : shownPerson(intent, scope.targets.recipient)
  if (scope.method !== undefined) {
    if (scope.action === "file.write" && file !== undefined && folder !== undefined) {
      const noun = fileNoun(intent)
      const verb = scope.method === "drive.files.copy" ? "copy" : "edit, rename or move"
      return sentence`${word(verb)} ${choice("file", `${noun} ${shownFile(intent, file)}`)} into folder ${fact(folder)}`
    }
    return [fact(workspaceGrantReach(scope, intent))]
  }
  if (scope.action === "mail.send") {
    const whom = recipient ?? (recipientDomain === undefined ? undefined : `anyone at ${recipientDomain}`)
    return whom === undefined ? undefined : mailSentence("any mail", whom, scope.targets.attachments === "none" ? "without attachments" : "with or without attachments")
  }
  if (recipient === undefined) return undefined
  if (scope.action === "file.share" && file !== undefined) {
    return shareSentence(fileNoun(intent), shownFile(intent, file), recipient, role === undefined ? "in any role but owner" : `as ${role}`)
  }
  if (scope.action === "event.invite" && calendar !== undefined) return eventSentence("any event", recipient, calendar)
  return undefined
}

/** The approval sentence of a mail rule, whose recipient and attachments the person picks each on its own. */
const mailRuleSentence = (intent: WorkspaceIntent, rule: WorkspaceRule): Sentence | undefined => {
  const { recipient, recipientDomain, attachments } = rule.when ?? {}
  if (rule.action !== "mail.send" || attachments === "some") return undefined
  return mailSentence(
    "any mail",
    recipient !== undefined ? shownPerson(intent, recipient) : (recipientDomain === undefined ? "anyone" : `anyone at ${recipientDomain}`),
    attachments === undefined ? "with or without attachments" : "without attachments",
  )
}

/** The approval sentence of a `file.share` rule, preserving the Drive file/folder name and `(external)` marker. */
const shareRuleSentence = (intent: WorkspaceIntent, rule: WorkspaceRule): Sentence | undefined => {
  if (rule.action !== "file.share") return undefined
  const { file, recipient, recipientDomain } = rule.when ?? {}
  if (file === undefined) return undefined
  const whom = recipient !== undefined ? shownPerson(intent, recipient) : recipientDomain === undefined ? "anyone" : `anyone at ${recipientDomain}`
  return shareSentence(fileNoun(intent), shownFile(intent, file), whom, "in any role but owner")
}

/** The approval sentence of an `event.invite` rule, preserving the `(external)` marker. */
const eventRuleSentence = (intent: WorkspaceIntent, rule: WorkspaceRule): Sentence | undefined => {
  if (rule.action !== "event.invite") return undefined
  const { calendar, recipient, recipientDomain } = rule.when ?? {}
  if (calendar === undefined) return undefined
  const whom = recipient !== undefined ? shownPerson(intent, recipient) : recipientDomain === undefined ? "anyone" : `anyone at ${recipientDomain}`
  return eventSentence("any event", whom, calendar)
}

const isActionName = (action: string): action is WorkspaceActionName => Object.hasOwn(workspaceActions, action)

/** The approval sentence of a non-recipient rule, naming files, folders, and calendars with `workspaceReachWords`. */
export const otherRuleSentence = (intent: WorkspaceIntent, rule: WorkspaceRule): { readonly parts: Sentence; readonly scopeDetail?: string | undefined } | undefined => {
  const { file, folder, calendar } = rule.when ?? {}
  const noun = fileNoun(intent)
  if (rule.action === "file.write") {
    if (file !== undefined && folder !== undefined) {
      return { parts: sentence`put ${choice("file", `${noun} ${shownFile(intent, file)}`)} in folder ${fact(folder)}` }
    }
    if (folder !== undefined) {
      return { parts: sentence`put ${choice("file", "any file")} in folder ${fact(folder)}` }
    }
    if (file !== undefined) {
      return shortAnySentence("file.write", workspaceReachWords["file.write"], workspaceReachChips["file.write"], `${noun} ${shownFile(intent, file)}`)
    }
  }
  if (rule.action === "event.move" && calendar !== undefined) {
    return { parts: sentence`move any event from calendar ${fact(calendar)} to any calendar` }
  }
  if (rule.action.startsWith("write.other:")) {
    const methodId = rule.action.slice("write.other:".length)
    return { parts: [fact(workspaceOtherRulePhrase(methodId))] }
  }
  if (!isActionName(rule.action)) return undefined
  const phrase = workspaceReachWords[rule.action]
  const chip = workspaceReachChips[rule.action]
  if (file !== undefined) return shortAnySentence(rule.action, phrase, chip, `${noun} ${shownFile(intent, file)}`)
  if (calendar !== undefined) return shortAnySentence(rule.action, phrase, chip, `calendar ${calendar}`)
  if (phrase !== undefined) {
    return shortAnySentence(rule.action, phrase, chip, "", { anywhere: true })
  }
  return undefined
}

const widthChip = (action: WorkspaceAction, width: WorkspaceGrantWidth): string => {
  const domain = action.targets.recipientDomain ?? ""
  switch (width) {
    case "exact":
      return action.action === "mail.send"
        ? "This address, no attachments"
        : action.action === "file.share"
          ? `As ${action.targets.role ?? "this role"}`
          : action.action === "event.invite"
            ? "This guest"
            : "This call"
    case "anyAttachments":
      return "This address, any attachments"
    case "internalDomain":
      return `Anyone at ${domain}, no attachments`
    case "internalDomainAnyAttachments":
      return `Anyone at ${domain}, any attachments`
    case "anyRole":
      return "Any role"
  }
}

/**
 * The scope switches of an approval: a send's recipient and attachments, and
 * a share's role. A send's options carry no width key: the page pairs the
 * two. The whole domain is a choice only for an internal domain, and a
 * locked one for the account's own.
 */
const runtimeAxes = (policy: WorkspacePolicy, action: WorkspaceAction, account: string | undefined): ReadonlyArray<ScopeAxis> => {
  const { recipient, recipientDomain, attachments, role } = action.targets
  if (action.action === "mail.send" && recipient !== undefined && recipientDomain !== undefined) {
    const internal = policy.internalDomains.includes(recipientDomain)
    // An outsider's domain is no choice: the account's own is the one a person may still have to list.
    const own = account !== undefined && workspaceDomainOf(account) === recipientDomain && !workspaceConsumerDomain(recipientDomain)
    const plain = attachments === "none"
    return [
      resolveScopeAxis(workspaceRecipientAxis, {
        options: [
          { id: "exact", label: revealInvisible(recipient), active: true },
          ...(internal || own
            ? [
                {
                  id: "any",
                  label: revealInvisible(`anyone at ${recipientDomain}`),
                  active: false,
                  ...(internal ? {} : { lockedReason: revealInvisible(`${recipientDomain} is your account's domain, but not one of your internal domains. Add it on the policy page first.`) }),
                },
              ]
            : []),
        ],
      }),
      resolveScopeAxis(workspaceAttachmentsAxis, {
        options: [
          { id: "none", label: "without attachments", active: plain, ...(plain ? {} : { lockedReason: "This message has attachments." }) },
          { id: "any", label: "with or without attachments", active: !plain },
        ],
      }),
    ]
  }
  if (action.action === "file.share" && role !== undefined) {
    return [
      resolveScopeAxis(workspaceRoleAxis, {
        options: [
          { id: "exact", label: role, active: true, widthKey: "exact" },
          { id: "any", label: "Any role", active: false, widthKey: "anyRole" },
        ],
      }),
    ]
  }
  return []
}

/** How many recipients the approval page names above the decision. */
const shownRecipients = 4
/** The longest name or address a chip shows; the details below hold it whole. */
const maxChipText = 120

const chip = (tone: EntityChip["tone"], label: string, text: string | undefined): ReadonlyArray<EntityChip> =>
  text === undefined || text === "" ? [] : [{ tone, label, text: boundText(text, maxChipText) }]

const recipientChip = (action: WorkspaceIntentAction): ReadonlyArray<EntityChip> => {
  const { recipient } = action.targets
  if (recipient === undefined) return []
  const { party } = action
  if (party === undefined) return [{ tone: "a", label: "Recipient", text: recipient }]
  const standing = party.standing === "account" ? "this account" : party.standing
  return [{ tone: "a", label: "Recipient", text: `${party.as} ${recipient} · ${standing}` }]
}

/**
 * What the request reaches, above the decision: each recipient with its
 * place on the message and whether it is external, the external ones first,
 * a file and an event by the name Google gave them, and who else gains or
 * loses access. Only values scro read from the request's structure or from
 * Google (D29).
 */
export const workspaceTargetChips = (intent: WorkspaceIntent): ReadonlyArray<EntityChip> => {
  const lead = intent.actions[workspaceLeadAction(intent)]
  if (lead === undefined || lead.mode !== "ask") return []
  const isExternal = (a: WorkspaceIntentAction) => a.party?.standing === "external"
  const named = intent.actions.filter((a) => a.mode === "ask" && a.targets.recipient !== undefined)
  const sorted = [...named.filter(isExternal), ...named.filter((a) => !isExternal(a))]
  const hidden = sorted.slice(shownRecipients)
  const hiddenExternal = hidden.filter(isExternal).length
  const { file, event, calendar, role, attachments, audience, destination } = lead.targets
  const folders = [...new Set(intent.actions.flatMap((a) => (a.mode === "ask" && a.targets.folder !== undefined ? [a.targets.folder] : [])))]
  const read = (key: string) => intent.facts.find((f) => f.key === key)?.value
  return [
    ...sorted.slice(0, shownRecipients).flatMap(recipientChip),
    ...(hidden.length === 0 ? [] : chip("a", "Recipients", `+${hidden.length} more, ${hiddenExternal === 0 ? "none" : hiddenExternal === hidden.length ? "all" : hiddenExternal} external`)),
    ...(attachments === "some" ? chip("c", "Attachments", "with attachments") : []),
    ...(file === undefined ? [] : chip("a", "File", read("file:name") ?? file)),
    ...folders.flatMap((folder) => chip("b", "Into folder", folder)),
    ...(event === undefined ? [] : [...chip("a", "Event", read("event:summary") ?? event), ...chip("c", "Starts", read("event:start"))]),
    ...(audience === undefined ? [] : chip("b", "Who", `${workspaceAudienceWords(lead).label} ${audience}`)),
    ...chip("a", "Calendar", calendar),
    ...(destination === undefined ? [] : chip("b", "To calendar", `To ${destination}`)),
    ...(role === "none" ? [] : chip("c", "Role", role)),
  ]
}

/** The approval page's options: this request, until a time on the vault page's offer, or from now on (`gate-parity.md` G1, G2). */
const workspaceOptions = (policy: WorkspacePolicy, intent: WorkspaceIntent) => {
  const action = workspaceAskedAction(intent)
  if (action === undefined) return null
  return gateApprovalOptions({
    agentId: intent.agentId,
    action: action.action,
    offer: workspaceGrantOffer(policy, intent),
    grantDurations: policy.grantDurations,
    capReason: workspaceActions[action.action].capReason,
    width: (width) => {
      if (!isWorkspaceGrantWidth(width)) return undefined
      const scope = workspaceGrantScopeOf(policy, { agentId: intent.agentId, action, limit: { minutes: 1, uses: 1 }, width })
      if (scope === undefined) return undefined
      const parts = grantSentence(intent, scope)
      return { chip: widthChip(action, width), reach: workspaceGrantReach(scope, intent), ...(parts === undefined ? {} : { parts }) }
    },
    preselected: undefined,
    scopeAxes: runtimeAxes(policy, action, intent.request.account),
    drafts: workspaceStopAskingDrafts(policy, intent).map((draft) => {
      const may = workspaceRuleReach(draft.rule, intent)
      const other = otherRuleSentence(intent, draft.rule)
      const directParts =
        mailRuleSentence(intent, draft.rule) ??
        shareRuleSentence(intent, draft.rule) ??
        eventRuleSentence(intent, draft.rule)
      const fallback =
        directParts === undefined && other === undefined
          ? shortRuleSentence(draft.rule.action, may, undefined, undefined)
          : undefined
      const parts = directParts ?? other?.parts ?? fallback?.parts
      const scopeDetail = other?.scopeDetail ?? fallback?.scopeDetail
      const stillAsks =
        draft.rule.action === "file.write" && draft.rule.when?.file !== undefined && draft.rule.when?.folder === undefined
          ? ["putting it in another folder"]
          : undefined
      return {
        ...(parts === undefined ? {} : { parts }),
        ...(scopeDetail === undefined ? {} : { scopeDetail }),
        ...(stillAsks === undefined ? {} : { stillAsks }),
        reach: draft.reach,
        chip: workspaceRuleChip(draft.rule, intent) || draft.rule.action,
        may,
        anyOf: draft.anyOf,
        highImpact: workspaceAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
      }
    }),
  })
}

export const workspaceApprovalPages: ApprovalPages<WorkspaceGateTypes, GateServices> = {
  targetChips: workspaceTargetChips,
  parseIntent: parseWorkspaceIntent,
  stateJson,
  grantScopeJson: Schema.fromJsonString(WorkspaceGrantScope),
  intentTitle: () => null,
  // No line of a Google Workspace intent is compared with the last approval's yet; the vault page shows the whole intent.
  intentChanges: () => [],
  grantOffer: workspaceGrantOffer,
  checkedGrant: (policy, intent, text) => {
    const action = workspaceAskedAction(intent)
    if (action === undefined) return Result.fail("This approval cannot create a grant.")
    return checkedGrantWith({
      text,
      scope: WorkspaceGrantScope,
      widthsOf: (scope) => [scope],
      expected: (scope) =>
        Result.mapError(
          checkedWorkspaceGrant(policy, { agentId: intent.agentId, instanceId: intent.instanceId, action }, scope, text),
          (error: GrantError) => error.message,
        ),
    })
  },
  approvalContext: workspaceApprovalContext,
  noGrantReason: (policy, intent) => workspaceNoGrantReason(policy, intent) ?? null,
  // The proxy process chooses the credential by its placeholder, so it cannot move.
  credentialMoved: () => Effect.succeed(false),
  // The "First time" lines name GitHub repos; Google Workspace targets get none yet.
  firstTargets: () => Effect.succeed([]),
  grantText: workspaceGrantText,
  grantContains: workspaceGrantContains,
  grantReach: workspaceGrantReach,
  requestSentence,
  requestReach: (intent) => `do ${workspaceIntentSummary(intent)}`,
  letsThrough: workspaceLetsThrough,
  policyEnds: workspacePolicyEnds,
  // A Google Workspace grant keeps nothing out but what its width leaves: no exclusion names why it does not cover.
  notCoveredBy: () => null,
  options: workspaceOptions,
  stopAsking: (policy, intent, reach, machine) => workspaceStopAskingDrafts(policy, intent, machine).find((d) => d.reach === reach)?.policy,
}

export const workspacePolicyPages: PolicyPages<WorkspaceGateTypes> = {
  policySchema: WorkspacePolicy,
  agentGuide: { highImpact: (action) => workspaceHighImpactActions.some((name) => name === action), edits: workspaceEditGuide },
  policyJson,
  editsSchema: WorkspaceProposalChange,
  editsJson,
  applyEdits: applyWorkspaceEdits,
  lowerDesiredPolicy: (base, desired) =>
    lowerRuleAndGrantCapPolicy(base, desired, [
      {
        name: "internalDomains",
        base: base.internalDomains,
        desired: desired.internalDomains,
        message: "internalDomains changes cannot be represented by policy proposal edits.",
      },
    ]),
  editText: workspaceEditText,
  ruleLoopholes: (rule) => ruleLoopholesWith(workspacePolicyRules, rule),
  shadowWarnings: workspaceShadowWarnings,
  shadowedAddedRules: workspaceShadowedAddedRules,
  changeNamesGate: true,
  suggestions: workspaceSuggestedDomains(workspaceGateId),
  // A Google Workspace policy names no owners whose defaults a first version adopts: it is reviewed against the defaults.
  firstBaseline: () => workspaceDefaultPolicy,
  comparer: () => ({
    review: (baseline, next) => {
      const diff = workspacePolicyDiff(baseline, next)
      const loosens = workspaceDiffLoosens(diff)
      return { loosens, json: { loosens, tooLarge: diff.tooLargeToCompare, lines: workspaceChangeLines(diff), ruleWarnings: [] } }
    },
    agentIssue: (inForce, next) => workspaceAgentProposalIssue(inForce, next),
    noEffect: (inForce, next, edits) => workspaceEditsWithoutEffect(inForce, next, edits),
  }),
}
