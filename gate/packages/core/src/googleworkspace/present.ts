/**
 * The Google Workspace gate's presenter: labels and order for what the vault
 * page shows of an approval and a grant choice, as JSON Pointers into the
 * signed intent. The page shows every leaf no item names under "Also
 * signed".
 *
 * A message shows its recipients first, each marked external unless its
 * domain is one of the policy's internal domains, then the subject and the
 * attachments, then what scro found, then the HTML part's text before the
 * plain-text part, since most recipients see the HTML part. An invitation, a
 * comment and a vacation reply show what they send the same way.
 *
 * Also the grant offer and the approval's unsigned context: each finding,
 * how many recipients are external, and why no grant is offered.
 */
import { Result } from "effect"
import type { GatePresenter, GateTypes, GrantPresentation } from "../gate-module"
import { grantOfferGroup } from "../grant"
import { canonicalJson } from "../intent"
import {
  approvalTitle,
  boundText,
  type ContextLine,
  contextLine,
  type GrantOffer,
  pointerToken,
  renderBounds,
  requestBodyItem,
  type ViewItem,
  type ViewSection,
} from "../render-model"
import { unshownContext, unshownItem } from "../unshown"
import { workspaceActions } from "./actions"
import { type WorkspaceAction, type WorkspaceStanding, type WorkspaceTargetKind, workspaceTargetKinds } from "./classify"
import {
  offeredWorkspaceGrantWidths,
  type WorkspaceGrant,
  workspaceGrantIssue,
  type WorkspaceGrantScope,
  workspaceGrantScopeOf,
  WorkspaceGrantWidth,
} from "./grant"
import { workspaceAudienceWords, type WorkspaceIntent, type WorkspaceIntentAction, workspaceIntentActions, workspaceLeadAction } from "./intent"
import type { WorkspaceResolver } from "./lookup"
import { type WorkspaceCredential, workspaceGrantCapFor, type WorkspacePolicy, type WorkspaceRule } from "./policy"
import { workspacePolicyChange } from "./policy-diff"
import type { WorkspacePolicyEdit } from "./proposal"
import type { WorkspaceSignedAction } from "./recheck"
import { workspaceTitle } from "./title"

/** The types the Google Workspace gate module is built on. */
export interface WorkspaceGateTypes extends GateTypes {
  readonly targetKey: WorkspaceTargetKind
  readonly classified: WorkspaceAction
  readonly signed: WorkspaceSignedAction
  readonly rule: WorkspaceRule
  readonly policy: WorkspacePolicy
  readonly credential: WorkspaceCredential
  readonly intent: WorkspaceIntent
  readonly grantScope: WorkspaceGrantScope
  readonly grant: WorkspaceGrant
  readonly edit: WorkspacePolicyEdit
  readonly lookups: WorkspaceResolver
}

const label = (text: string) => boundText(text, renderBounds.label)

export const workspaceTargetLabels: Readonly<Record<WorkspaceTargetKind, string>> = {
  recipient: "Recipient",
  recipientDomain: "Recipient's domain",
  attachments: "Attachments",
  file: "File id",
  folder: "Into folder",
  calendar: "Calendar",
  event: "Event id",
  extent: "Changes",
  destination: "To calendar",
  audience: "Gives access to",
  role: "Role",
}

const standingWords: Readonly<Record<WorkspaceStanding, string>> = { account: "this account", internal: "internal", external: "external" }

/** The label of an action's recipient: `Bcc, external`. */
const recipientLabel = (action: WorkspaceIntentAction): string =>
  action.party === undefined ? workspaceTargetLabels.recipient : `${action.party.as}, ${standingWords[action.party.standing]}`

const recipientItems = (i: number, action: WorkspaceIntentAction): ReadonlyArray<ViewItem> =>
  action.targets.recipient === undefined
    ? []
    : [
        { ref: `/actions/${i}/targets/recipient`, label: label(recipientLabel(action)), style: "agent" },
        ...(action.party?.name === undefined ? [] : [{ ref: `/actions/${i}/party/name`, label: "Named, which the agent sets", style: "agent" } satisfies ViewItem]),
      ]

/** The targets the page shows in the item list; the rest stay under "Also signed". */
const quietTargets: ReadonlySet<WorkspaceTargetKind> = new Set(["recipient", "recipientDomain", "attachments"])

const targetLabel = (action: WorkspaceIntentAction, kind: WorkspaceTargetKind): string => (kind === "audience" ? workspaceAudienceWords(action).label : workspaceTargetLabels[kind])

/** The action by its scro name, which the approval's title says in words. */
const nameItems = (i: number, action: WorkspaceIntentAction, prefix: string): ReadonlyArray<ViewItem> => [
  { ref: `/actions/${i}/action`, label: label(`${prefix}Action`), style: "code" },
  ...(action.operation === undefined ? [] : [{ ref: `/actions/${i}/operation`, label: label(`${prefix}Method`), style: "code" } satisfies ViewItem]),
]

const reachItems = (i: number, action: WorkspaceIntentAction, prefix: string): ReadonlyArray<ViewItem> => [
  ...workspaceTargetKinds.flatMap((kind): ReadonlyArray<ViewItem> =>
    // The role of access taken away is "none", which its label already says.
    quietTargets.has(kind) || action.targets[kind] === undefined || (kind === "role" && action.targets.role === "none")
      ? []
      : [{ ref: `/actions/${i}/targets/${pointerToken(kind)}`, label: label(`${prefix}${targetLabel(action, kind)}`), style: "agent" }],
  ),
  ...action.unknown.map((_, j): ViewItem => ({ ref: `/actions/${i}/unknown/${j}`, label: label(`${prefix}scro cannot tell`), style: "code" })),
]

const actionItems = (i: number, action: WorkspaceIntentAction, prefix: string): ReadonlyArray<ViewItem> => [...nameItems(i, action, prefix), ...reachItems(i, action, prefix)]

const prefixed = (...prefixes: ReadonlyArray<string>) => (key: string) => prefixes.some((p) => key.startsWith(p))

const fromAgent = prefixed("mail:", "member:", "open:", "id:", "query:")

const factItems = (intent: WorkspaceIntent, keep: (key: string) => boolean): ReadonlyArray<ViewItem> =>
  intent.facts.flatMap((f, i): ReadonlyArray<ViewItem> =>
    keep(f.key) ? [{ ref: `/facts/${i}/value`, label: label(f.label), style: fromAgent(f.key) ? "agent" : f.code ? "code" : "plain" }] : [],
  )

const textItems = (intent: WorkspaceIntent, key: string): ReadonlyArray<ViewItem> =>
  intent.agentText.flatMap((t, i): ReadonlyArray<ViewItem> => (t.key === key ? [{ ref: `/agentText/${i}/text`, label: label(t.label), style: "agent" }] : []))

const withinBounds = (sections: ReadonlyArray<ViewSection>): ReadonlyArray<ViewSection> => {
  let budget = renderBounds.items
  return sections.flatMap((section) => {
    const items = section.items.slice(0, budget)
    budget -= items.length
    return items.length === 0 ? [] : [{ title: section.title, items }]
  })
}

/** What a send says of the mailbox, not of the message. */
const mailboxFacts = prefixed("mail:draft", "mail:thread")

/** The text the person reads whole, the HTML part first: a mail's message, or what an invitation, a comment or a reply says. */
const textSection = (intent: WorkspaceIntent): ViewSection => {
  const mail = [...textItems(intent, "mail:html"), ...textItems(intent, "mail:text")]
  if (mail.length > 0) return { title: "Message", items: mail }
  const [first] = intent.agentText
  return { title: first === undefined || intent.agentText.length > 1 ? "Text" : first.label, items: intent.agentText.flatMap((t) => textItems(intent, t.key)) }
}

const approval = (intent: WorkspaceIntent): ReadonlyArray<ViewSection> => {
  const hero = workspaceLeadAction(intent)
  const heroAction = intent.actions[hero]
  const recipients = intent.actions.flatMap((action, i) => recipientItems(i, action))
  // Each recipient is an action of its own; the hero stands for those that differ only in whom they reach.
  const others = intent.actions.flatMap((action, i) => (i === hero || action.action === heroAction?.action && action.targets.recipient !== undefined ? [] : actionItems(i, action, `${action.action}: `)))
  const title = heroAction === undefined ? "Google Workspace request" : approvalTitle(workspaceTitle(intent, heroAction), workspaceActions[heroAction.action].description)
  const message = textSection(intent)
  const isMessage = message.items.length > 0
  const found = { title: "What scro found in the request", items: factItems(intent, prefixed("finding:", "loophole:")) }
  // A finding can say that the message shows other text than its recipients see, so it comes before the message.
  const findingFirst = intent.facts.some((f) => f.key.startsWith("finding:"))
  const heroName = heroAction === undefined ? [] : nameItems(hero, heroAction, "")
  return withinBounds([
    {
      title,
      items: [
        ...unshownItem(intent.facts),
        ...recipients,
        ...factItems(intent, prefixed("file:", "event:", "open:")),
        ...factItems(intent, (key) => key.startsWith("mail:") && !mailboxFacts(key)),
        ...factItems(intent, prefixed("id:")),
        ...(isMessage ? [] : heroName),
        ...(heroAction === undefined ? [] : reachItems(hero, heroAction, "")),
      ],
    },
    ...(findingFirst ? [found, message] : [message, found]),
    { title: "What the request carries", items: factItems(intent, prefixed("member:", "query:")) },
    { title: "Other actions in this request", items: others },
    {
      title: "Request",
      items: [
        ...(isMessage ? heroName : []),
        ...factItems(intent, mailboxFacts),
        ...factItems(intent, prefixed("digest:")),
        ...(intent.request.account === undefined ? [] : [{ ref: "/request/account", label: "Google account", style: "code" } satisfies ViewItem]),
        { ref: "/credential/id", label: "Google Workspace credential", style: "code" },
        { ref: "/agentId", label: "Machine name", style: "code" },
        ...(intent.request.userAgent === undefined ? [] : [{ ref: "/request/userAgent", label: "User agent, which the agent sets", style: "agent" } satisfies ViewItem]),
        { ref: "/request/methodId", label: "Google API method", style: "code" },
        { ref: "/request/document", label: "API and version", style: "code" },
        { ref: "/request/method", label: "HTTP method", style: "code" },
        { ref: "/request/sentUrl", label: "URL as sent", style: "code" },
        requestBodyItem(intent.request),
      ],
    },
  ])
}

/** What a grant lets the agent do, in one sentence. */
export const workspaceGrantSentence = (scope: WorkspaceGrantScope): string => {
  const { recipient, recipientDomain, file, role, calendar } = scope.targets
  const files = scope.targets.attachments === "none" ? "without attachments" : "with or without attachments"
  switch (scope.action) {
    case "mail.send":
      return `Send any mail to ${recipient ?? `anyone at ${recipientDomain ?? ""}`}, ${files}`
    case "file.share":
      return `Share file ${file ?? ""} with ${recipient ?? ""} ${role === undefined ? "in any role" : `as ${role}`}`
    case "event.invite":
      return `Create or change any event with ${recipient ?? ""} on calendar ${calendar ?? ""}`
    default:
      return "This method on these targets only"
  }
}

const grant = (_intent: WorkspaceIntent, width: string, scope: WorkspaceGrantScope): GrantPresentation => ({
  label: label(workspaceGrantSentence(scope)),
  tone: width === "exact" ? "info" : "warning",
  items: [
    { ref: "/action", label: "Action", style: "code" },
    ...(scope.method === undefined ? [] : [{ ref: "/method", label: "Google API method", style: "code" } satisfies ViewItem]),
    ...(scope.resource === undefined ? [] : [{ ref: "/resource", label: "Path", style: "code" } satisfies ViewItem]),
    { ref: "/agentId", label: "Machine name", style: "code" },
    { ref: "/width", label: "Width", style: "code" },
    ...workspaceTargetKinds.flatMap((kind): ReadonlyArray<ViewItem> =>
      scope.targets[kind] === undefined ? [] : [{ ref: `/targets/${kind}`, label: workspaceTargetLabels[kind], style: "agent" }],
    ),
    ...(workspaceTargetKinds.some((k) => scope.targets[k] !== undefined) ? [] : [{ ref: "/targets", label: "Targets", style: "plain" } satisfies ViewItem]),
    { ref: "/limit/minutes", label: "Minutes", style: "plain" },
    { ref: "/limit/uses", label: "Uses", style: "plain" },
  ],
})

export const workspacePresenter: GatePresenter<WorkspaceGateTypes> = {
  approval,
  grant,
  policyChange: workspacePolicyChange,
  changes: {},
}

/** The intent's one `ask` action as the policy reads it; `undefined` unless exactly one asks. */
export const workspaceAskedAction = (intent: WorkspaceIntent): WorkspaceAction | undefined => {
  const actions = workspaceIntentActions(intent)
  const asked = intent.actions.flatMap((a, i) => (a.mode === "ask" ? (actions[i] ?? []) : []))
  return asked.length === 1 ? asked[0] : undefined
}

export const isWorkspaceGrantWidth = (width: string): width is WorkspaceGrantWidth => WorkspaceGrantWidth.literals.some((w) => w === width)

/** The grant offer of an approval: each width the policy offers for its one `ask` action, narrowest first; `null` when there is none. */
export const workspaceGrantOffer = (policy: WorkspacePolicy, intent: WorkspaceIntent): GrantOffer | null => {
  const action = workspaceAskedAction(intent)
  if (action === undefined) return null
  const cap = workspaceGrantCapFor(policy, action.action)
  if (cap === "none") return null
  const choices = offeredWorkspaceGrantWidths(policy, action).flatMap((width) => {
    const scope = workspaceGrantScopeOf(policy, { agentId: intent.agentId, action, limit: { minutes: 1, uses: 1 }, width })
    if (scope === undefined) return []
    const { limit: _limit, ...withoutLimit } = scope
    const text = canonicalJson(withoutLimit)
    if (Result.isFailure(text)) return []
    const shown = grant(intent, width, scope)
    return [{ width, label: shown.label, tone: shown.tone, scope: text.success, view: shown.items }]
  })
  const group = grantOfferGroup(intent.instanceId)
  return choices.length === 0 ? null : { action: action.action, cap, choices, chosen: null, ...(group === undefined ? {} : { group }) }
}

/** Why an approval offers no grant, or `undefined` when it offers one. */
export const workspaceNoGrantReason = (policy: WorkspacePolicy, intent: WorkspaceIntent): string | undefined => {
  if (intent.actions.some((a) => a.crowd === true && a.mode === "ask")) return "a request with this many recipients always needs its own approval"
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length > 1 && asked.every((a) => a.action === asked[0]?.action && a.targets.recipient !== undefined)) {
    return `${asked.length} recipients need your approval, and a grant covers one`
  }
  if (asked.length > 1) return `the request needs approval for ${asked.length} actions, and a grant covers one`
  const action = workspaceAskedAction(intent)
  if (action === undefined) return undefined
  if (workspaceGrantCapFor(policy, action.action) === "none") return `${action.action} gets no grant: each request needs its own approval`
  return workspaceGrantIssue(action)
}

const dangerous = prefixed("finding:")
const plainFindings = /^finding:\d+:(?:converts|declines-meetings|guest-emails|guests-told|joins-folder|sharing-setting|mail-unnamed|access-unnamed)$/

/** The Google Workspace lines of an approval's unsigned context, before the generic ones. */
export const workspaceApprovalContext = (policy: WorkspacePolicy, intent: WorkspaceIntent, offer: GrantOffer | null): ReadonlyArray<ContextLine> => {
  const external = new Set(intent.actions.flatMap((a) => (a.party?.standing === "external" ? [a.targets.recipient] : []))).size
  const reason = offer === null ? workspaceNoGrantReason(policy, intent) : undefined
  return [
    ...unshownContext(intent.facts),
    ...(external === 0 ? [] : [contextLine("External", external === 1 ? "1 recipient is outside your internal domains" : `${external} recipients are outside your internal domains`, "warning")]),
    ...intent.facts.flatMap((f) => (dangerous(f.key) ? [contextLine(f.label, f.value, plainFindings.test(f.key) ? "warning" : "danger")] : [])),
    ...(reason === undefined ? [] : [contextLine("No grant", reason, "info")]),
  ].slice(0, renderBounds.context)
}
