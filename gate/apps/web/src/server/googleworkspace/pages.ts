/**
 * The Google Workspace gate's stores and page hooks (C74): what its
 * `ServedGate` carries besides the module, so the queue, the approval page,
 * the vault page, the policy page, the proposals pages and the agent API
 * serve its records beside the other gates'.
 */
import { approvalSchemas, boundText, choice, type EntityChip, fact, type GrantError, lowerRuleAndGrantCapPolicy, resolveScopeAxis, revealInvisible, ruleSentence, type ScopeAxis, type Sentence, sentence, shownName } from "@scro/core"
import {
  applyWorkspaceEdits,
  checkedWorkspaceGrant,
  isWorkspaceGrantWidth,
  parseWorkspaceIntent,
  type WorkspaceAction,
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
  WorkspacePolicy,
  workspacePolicyDiff,
  workspacePolicyEnds,
  WorkspaceProposalChange,
  workspaceRecipientAxis,
  workspaceRoleAxis,
  workspaceRuleChip,
  workspaceRuleReach,
  workspaceStopAskingDrafts,
  type WorkspaceRule,
} from "@scro/core/googleworkspace"
import { Effect, Result, Schema } from "effect"
import { workspaceRuleLoopholes } from "../../lib/policy-view"
import { gateApprovalOptions } from "../approvals/gate-options"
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
export const workspaceGrantReach = (scope: WorkspaceGrantScope): string => {
  if (scope.method !== undefined) return revealInvisible(`do ${scope.action} (${scope.method}) on ${scope.resource ?? ""}`)
  const sentence = workspaceGrantSentence(scope)
  return revealInvisible(`${sentence.slice(0, 1).toLowerCase()}${sentence.slice(1)}`)
}

/** What a Google Workspace grant covers in one line: its action, then whom and what. */
export const workspaceGrantText = (scope: WorkspaceGrantScope): string =>
  scope.method === undefined ? `${scope.action}: ${workspaceGrantReach(scope)}` : revealInvisible(`${scope.action} (${scope.method}) on ${scope.resource ?? ""}`)

/** A person the request reaches, marked when they are outside the account's own domains. */
const shownPerson = (intent: WorkspaceIntent, address: string): string =>
  intent.actions.some((a) => a.targets.recipient === address && a.party?.standing === "external") ? `${address} (external)` : address

const mailSentence = (what: string, recipient: string, attachments: string): Sentence =>
  sentence`send ${choice("message", what)} to ${choice("recipient", recipient)}, ${choice("attachments", attachments)}`
const shareSentence = (file: string, recipient: string, role: string): Sentence => sentence`share file ${fact(file)} with ${fact(recipient)} ${choice("role", role)}`
const eventSentence = (what: string, recipient: string, calendar: string): Sentence =>
  sentence`create or change ${choice("event", what)} with ${fact(recipient)} on calendar ${fact(calendar)}`

/** The file by the name Google gives it, else by its id. */
const shownFile = (intent: WorkspaceIntent, file: string) => {
  const name = intent.facts.find((f) => f.key === "file:name")?.value
  return name === undefined ? file : shownName(name)
}

/** The approval sentence of the request; a request to several people shows its title and summary instead. */
const requestSentence = (intent: WorkspaceIntent): Sentence | undefined => {
  const action = workspaceAskedAction(intent)
  if (action === undefined || intent.actions.length !== 1) return undefined
  const { attachments, file, role, calendar } = action.targets
  if (action.targets.recipient === undefined) return undefined
  const recipient = shownPerson(intent, action.targets.recipient)
  if (action.action === "mail.send") return mailSentence("this mail", recipient, attachments === "none" ? "without attachments" : "with attachments")
  if (action.action === "file.share" && file !== undefined && role !== undefined) return shareSentence(shownFile(intent, file), recipient, `as ${role}`)
  if (action.action === "event.invite" && calendar !== undefined) return eventSentence("this event", recipient, calendar)
  return undefined
}

/** The approval sentence of a grant; a grant of one method on its targets reads as its reach. */
const grantSentence = (intent: WorkspaceIntent, scope: WorkspaceGrantScope): Sentence | undefined => {
  const { recipientDomain, file, role, calendar } = scope.targets
  const recipient = scope.targets.recipient === undefined ? undefined : shownPerson(intent, scope.targets.recipient)
  if (scope.method !== undefined) return undefined
  if (scope.action === "mail.send") {
    const whom = recipient ?? (recipientDomain === undefined ? undefined : `anyone at ${recipientDomain}`)
    return whom === undefined ? undefined : mailSentence("any mail", whom, scope.targets.attachments === "none" ? "without attachments" : "with or without attachments")
  }
  if (recipient === undefined) return undefined
  if (scope.action === "file.share" && file !== undefined) return shareSentence(shownFile(intent, file), recipient, role === undefined ? "in any role" : `as ${role}`)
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
                  label: revealInvisible(`Anyone at ${recipientDomain}`),
                  active: false,
                  ...(internal ? {} : { lockedReason: revealInvisible(`${recipientDomain} is your account's domain, but not one of your internal domains. Add it on the policy page first.`) }),
                },
              ]
            : []),
        ],
      }),
      resolveScopeAxis(workspaceAttachmentsAxis, {
        options: [
          { id: "none", label: "None", active: plain, ...(plain ? {} : { lockedReason: "This message has attachments." }) },
          { id: "any", label: "Any", active: !plain },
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
  const read = (key: string) => intent.facts.find((f) => f.key === key)?.value
  return [
    ...sorted.slice(0, shownRecipients).flatMap(recipientChip),
    ...(hidden.length === 0 ? [] : chip("a", "Recipients", `+${hidden.length} more, ${hiddenExternal === 0 ? "none" : hiddenExternal === hidden.length ? "all" : hiddenExternal} external`)),
    ...(attachments === "some" ? chip("c", "Attachments", "with attachments") : []),
    ...(file === undefined ? [] : chip("a", "File", read("file:name") ?? file)),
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
    capReason: workspaceActions[action.action].capReason,
    width: (width) => {
      if (!isWorkspaceGrantWidth(width)) return undefined
      const scope = workspaceGrantScopeOf(policy, { agentId: intent.agentId, action, limit: { minutes: 1, uses: 1 }, width })
      if (scope === undefined) return undefined
      const parts = grantSentence(intent, scope)
      return { chip: widthChip(action, width), reach: workspaceGrantReach(scope), ...(parts === undefined ? {} : { parts }) }
    },
    preselected: undefined,
    scopeAxes: runtimeAxes(policy, action, intent.request.account),
    drafts: workspaceStopAskingDrafts(policy, intent).map((draft) => ({
      parts: mailRuleSentence(intent, draft.rule) ?? ruleSentence(draft.rule.action, workspaceRuleReach(draft.rule)),
      reach: draft.reach,
      chip: workspaceRuleChip(draft.rule) || draft.rule.action,
      may: workspaceRuleReach(draft.rule),
      anyOf: draft.anyOf,
      highImpact: workspaceAgentProposalIssue(policy, draft.policy)?._tag === "HighImpact",
    })),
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
  ruleLoopholes: workspaceRuleLoopholes,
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
