/**
 * The Azure gate's presenter: labels and order for what the vault page shows
 * of an Azure approval and grant choice, as JSON Pointers into the signed
 * intent. The page shows every leaf no item names under "Also signed", so
 * the vault page needs no Azure code (C15).
 *
 * Also the grant offer and the approval's unsigned context: each finding as
 * a `danger` line and why no grant is offered.
 */
import { Result } from "effect"
import type { GatePresenter, GateTypes, GrantPresentation } from "../gate-module"
import { agentIdLabel, grantOfferGroup } from "../grant"
import { canonicalJson } from "../intent"
import {
  approvalTitle,
  boundText,
  type ContextLine,
  contextLine,
  type GrantOffer,
  operationWords,
  pointerToken,
  renderBounds,
  requestBodyItem,
  type Tone,
  type ViewItem,
  type ViewSection,
} from "../render-model"
import { anySentence, sentenceLabel } from "../sentence"
import { truncatedContext, truncatedItem, unshownContext, unshownItem } from "../unshown"
import { azureActions } from "./actions"
import { type AzureAction, type AzureTargetKind } from "./classify"
import {
  type AzureGrant,
  type AzureGrantScope,
  azureGrantScopeOf,
  type AzureGrantWidth,
  AzureGrantWidth as AzureGrantWidthSchema,
  azureGrantWidthIssue,
  offeredAzureGrantWidths,
} from "./grant"
import { type AzureIntent, type AzureIntentAction, azureIntentAction } from "./intent"
import type { AzureResolver } from "./lookup"
import { type AzureCredential, azureGrantCapFor, type AzurePolicy, type AzureRule } from "./policy"
import { azurePolicyChange } from "./policy-diff"
import type { AzurePolicyEdit } from "./proposal"
import { azureReachWords } from "./reach-words"
import type { AzureSignedAction } from "./recheck"

/** The types the Azure gate module is built on. */
export interface AzureGateTypes extends GateTypes {
  readonly targetKey: AzureTargetKind
  readonly classified: AzureAction
  readonly signed: AzureSignedAction
  readonly rule: AzureRule
  readonly policy: AzurePolicy
  readonly credential: AzureCredential
  readonly intent: AzureIntent
  readonly grantScope: AzureGrantScope
  readonly grant: AzureGrant
  readonly edit: AzurePolicyEdit
  readonly lookups: AzureResolver
}

const label = (text: string) => boundText(text, renderBounds.label)

export const azureTargetLabels: Readonly<Record<AzureTargetKind, string>> = {
  subscription: "Subscription",
  resourceGroup: "Resource group",
  vault: "Vault",
  role: "Role",
  principal: "Principal",
}

/** The place first, narrowest first, then who gets which role. */
const shownTargets: ReadonlyArray<AzureTargetKind> = ["vault", "resourceGroup", "subscription", "role", "principal"]

/** The looked-up name of the role `action` assigns, right under its id. */
const roleName = (facts: AzureIntent["facts"], action: AzureIntentAction, prefix: string): ReadonlyArray<ViewItem> => {
  const i = facts.findIndex((f) => f.key === `azure:role:${action.targets.role ?? ""}`)
  const fact = facts[i]
  return fact === undefined ? [] : [{ ref: `/facts/${i}/value`, label: label(`${prefix}${fact.label}`), style: "plain" }]
}

const actionItems = (i: number, action: AzureIntentAction, prefix: string, facts: AzureIntent["facts"]): ReadonlyArray<ViewItem> => [
  { ref: `/actions/${i}/action`, label: label(`${prefix}Action`), style: "code" },
  ...(action.resource === ""
    ? []
    : [{ ref: `/actions/${i}/resource`, label: label(`${prefix}${action.resourceSet === true ? "Every name under" : "Resource"}`), style: "agent" } satisfies ViewItem]),
  ...shownTargets.flatMap((kind): ReadonlyArray<ViewItem> =>
    action.targets[kind] === undefined
      ? []
      : [{ ref: `/actions/${i}/targets/${pointerToken(kind)}`, label: label(`${prefix}${azureTargetLabels[kind]}`), style: "agent" }, ...(kind === "role" ? roleName(facts, action, prefix) : [])],
  ),
  { ref: `/actions/${i}/rbacOperation`, label: label(`${prefix}Azure operation`), style: "code" },
  ...(action.operation === undefined ? [] : [{ ref: `/actions/${i}/operation`, label: label(`${prefix}Operation a rule names`), style: "code" } satisfies ViewItem]),
  { ref: `/actions/${i}/mode`, label: label(`${prefix}Mode`), style: "code" },
  ...action.unknown.map((_, j): ViewItem => ({ ref: `/actions/${i}/unknown/${j}`, label: label(`${prefix}Named in a part scro could not read`), style: "code" })),
]

const isFinding = (key: string) => key.startsWith("finding:") || key.startsWith("loophole:")
/** What Azure answered a lookup, or what scro says of one: never the agent's text. */
const isLookup = (key: string) =>
  key.startsWith("azure:subscription:") || key.startsWith("azure:role:") || key === "azure:principal-note" || key.startsWith("azure:group-")
/** What the decision rests on, in a section the page does not fold. */
const isRun = (key: string) => ["azure:script:", "azure:template-resources", "azure:network", "azure:vault-access"].some((start) => key.startsWith(start))
const isCarried = (key: string) => key.startsWith("azure:") && !isLookup(key) && !isRun(key)

const factItems = (intent: AzureIntent, keep: (key: string) => boolean): ReadonlyArray<ViewItem> =>
  intent.facts.flatMap((f, i): ReadonlyArray<ViewItem> =>
    keep(f.key) ? [{ ref: `/facts/${i}/value`, label: label(f.label), style: isCarried(f.key) ? "agent" : f.code ? "code" : "plain" }] : [],
  )

const withinBounds = (sections: ReadonlyArray<ViewSection>): ReadonlyArray<ViewSection> => {
  let budget = renderBounds.items
  const kept: Array<ViewSection> = []
  for (const section of sections.slice(0, renderBounds.sections)) {
    const items = section.items.slice(0, budget)
    budget -= items.length
    if (items.length > 0) kept.push({ title: section.title, items })
  }
  return kept
}

/** A resource type's last part for one of it: `storageAccounts` "storage account", `registries` "registry". */
const oneOf = (collection: string): string =>
  operationWords(collection)
    .toLowerCase()
    .replace(/ies$/, "y")
    .replace(/(ss|x|ch)es$/, "$1")
    .replace(/([^su])s$/, "$1")

const verbs: Readonly<Record<string, string>> = { read: "Read", write: "Create or change", delete: "Delete" }

/** `Microsoft.Storage/storageAccounts/listKeys/action` reads "List keys of storage account". */
export const azureOperationWords = (rbacOperation: string): string => {
  const parts = rbacOperation.split("/")
  const last = parts.at(-1) ?? rbacOperation
  if (last !== "action") {
    const type = parts.at(-2) ?? ""
    return `${verbs[last] ?? operationWords(last)} ${oneOf(type)}`
  }
  const verb = operationWords(parts.at(-2) ?? "")
  const type = parts.at(-3)
  if (type === undefined || type.includes(".")) return verb
  const thing = oneOf(type)
  return verb.toLowerCase().endsWith(thing) ? verb : verb.includes(" ") ? `${verb} of ${thing}` : `${verb} ${thing}`
}

/** The hero action's title: a few actions say more than their operation does. */
const titleOf = (action: AzureIntentAction): string => {
  if (action.action === "key.use" && /^microsoft\.keyvault\/vaults\/rng\/action$/i.test(action.rbacOperation)) return "Generate random bytes"
  const [keyUse] = /\/(sign|verify|encrypt|decrypt|wrap|unwrap)\/action$/i.exec(action.rbacOperation)?.slice(1) ?? []
  if (action.action === "key.use" && keyUse !== undefined) return `${operationWords(keyUse)} with key`
  switch (action.action) {
    case "template.deploy":
      return "Deploy template"
    case "group.delete":
      return "Delete resource group"
    case "access.grant":
      return "Assign role"
    default:
      return approvalTitle(azureOperationWords(action.rbacOperation), azureActions[action.action].description)
  }
}

const approval = (intent: AzureIntent): ReadonlyArray<ViewSection> => {
  const hero = Math.max(
    0,
    intent.actions.findIndex((a) => a.mode === "ask"),
  )
  const heroAction = intent.actions[hero]
  const others = intent.actions.flatMap((action, i) => (i === hero ? [] : actionItems(i, action, `${action.action}: `, intent.facts)))
  return withinBounds([
    {
      title: heroAction === undefined ? "Azure request" : titleOf(heroAction),
      items: [
        ...unshownItem(intent.facts),
        ...truncatedItem(intent.facts),
        ...(heroAction === undefined ? [] : actionItems(hero, heroAction, "", intent.facts)),
        ...factItems(intent, (key) => isLookup(key) && !key.startsWith("azure:role:")),
        { ref: "/credential/id", label: "Azure credential", style: "code" },
      ],
    },
    { title: "What the request sets and runs", items: factItems(intent, isRun) },
    { title: "What scro found in the request", items: factItems(intent, isFinding) },
    { title: "What the request carries", items: factItems(intent, isCarried) },
    { title: "Other actions in this request", items: others },
    {
      title: "Request",
      items: [
        { ref: "/agentId", label: agentIdLabel(intent), style: "code" },
        ...(intent.request.command === undefined ? [] : [{ ref: "/request/command", label: "Command, which the agent sets", style: "agent" } satisfies ViewItem]),
        ...(intent.request.userAgent === undefined ? [] : [{ ref: "/request/userAgent", label: "User agent, which the agent sets", style: "agent" } satisfies ViewItem]),
        { ref: "/request/method", label: "HTTP method", style: "code" },
        { ref: "/request/sentUrl", label: "URL as sent", style: "code" },
        { ref: "/request/url", label: "URL scro classified", style: "code" },
        requestBodyItem(intent.request),
        { ref: "/request/bodyTruncated", label: "Body cut at 1 MiB", style: "plain" },
      ],
    },
  ])
}

const isWidth = (width: string): width is AzureGrantWidth => AzureGrantWidthSchema.literals.some((w) => w === width)

/** Common lower-cased compound Azure resource type segments, for grant scopes whose `rbacOperation` is stored in lower case. */
const lowerResourceNouns: Readonly<Record<string, string>> = {
  accesspolicies: "access policy",
  blobservices: "blob service",
  containerapps: "container app",
  containergroups: "container group",
  databaseaccounts: "database account",
  diagnosticsettings: "diagnostic setting",
  flexibleservers: "flexible server",
  managedclusters: "managed cluster",
  networksecuritygroups: "network security group",
  policyexemptions: "policy exemption",
  publicipaddresses: "public ip address",
  reservationorders: "reservation order",
  resourcegroups: "resource group",
  roleassignments: "role assignment",
  securityrules: "security rule",
  serverfarms: "server farm",
  storageaccounts: "storage account",
  virtualmachines: "virtual machine",
  virtualnetworks: "virtual network",
}

/** The type part of a resource: `microsoft.storage/storageaccounts/logs` is `microsoft.storage/storageaccounts`. */
const typeOf = (rbacOperation: string): string => rbacOperation.replace(/\/(?:read|write|delete|[^/]+\/action)$/i, "")

/** The resource type noun for an Azure RBAC operation: `Microsoft.Storage/storageAccounts/write` -> `"storage account"`. */
export const azureResourceTypeName = (rbacOperation: string | undefined): string => {
  if (rbacOperation === undefined || rbacOperation === "") return "resource"
  const segment = typeOf(rbacOperation).split("/").at(-1)
  if (segment === undefined || segment === "") return "resource"
  return Object.hasOwn(lowerResourceNouns, segment) ? (lowerResourceNouns[segment] ?? oneOf(segment)) : oneOf(segment)
}

const grantSentence = (width: AzureGrantWidth, scope: AzureGrantScope, rbacOperation?: string): string => {
  const place = scope.place.vault === undefined ? `resource group ${scope.place.resourceGroup ?? ""}` : `vault ${scope.place.vault}`
  switch (width) {
    case "exact":
      return "This operation on this resource only"
    case "anyOfType":
      return `This operation on any ${azureResourceTypeName(rbacOperation ?? scope.rbacOperation)} in ${place}`
    case "anyInGroup":
      return sentenceLabel(anySentence(scope.action, azureReachWords[scope.action], `anything in ${place}`))
  }
}

const grant = (intent: AzureIntent, width: string, scope: AzureGrantScope): GrantPresentation => {
  const asked = intent.actions.find((a) => a.mode === "ask")
  const rbacOperation = asked !== undefined && asked.rbacOperation.toLowerCase() === scope.rbacOperation ? asked.rbacOperation : scope.rbacOperation
  const shown: { readonly label: string; readonly tone: Tone } = isWidth(width)
    ? { label: label(grantSentence(width, scope, rbacOperation)), tone: width === "exact" ? "info" : "warning" }
    : { label: "Unknown width", tone: "danger" }
  const place = (kind: "vault" | "resourceGroup" | "subscription"): ReadonlyArray<ViewItem> =>
    scope.place[kind] === undefined ? [] : [{ ref: `/place/${kind}`, label: azureTargetLabels[kind], style: "agent" }]
  return {
    ...shown,
    items: [
      { ref: "/action", label: "Action", style: "code" },
      ...(scope.rbacOperation === undefined ? [] : [{ ref: "/rbacOperation", label: "Azure operation", style: "code" } satisfies ViewItem]),
      ...(scope.resource === undefined || scope.resource === "" ? [] : [{ ref: "/resource", label: "Resource", style: "agent" } satisfies ViewItem]),
      ...place("vault"),
      ...place("resourceGroup"),
      ...place("subscription"),
      { ref: "/agentId", label: agentIdLabel(intent), style: "code" },
      { ref: "/width", label: "Width", style: "code" },
      { ref: "/limit/minutes", label: "Minutes", style: "plain" },
      { ref: "/limit/uses", label: "Uses", style: "plain" },
    ],
  }
}

export const azurePresenter: GatePresenter<AzureGateTypes> = {
  approval,
  grant,
  policyChange: azurePolicyChange,
  changes: {},
}

/** The intent's one `ask` action as the policy reads it; `undefined` unless exactly one asks. */
export const azureAskedAction = (intent: AzureIntent): AzureAction | undefined => {
  const [only, ...rest] = intent.actions.filter((a) => a.mode === "ask")
  return only === undefined || rest.length > 0 ? undefined : azureIntentAction(only)
}

/** The grant offer of an Azure approval: the widths the one `ask` action gets, narrowest first; `null` when it gets none. */
export const azureGrantOffer = (policy: AzurePolicy, intent: AzureIntent): GrantOffer | null => {
  const action = azureAskedAction(intent)
  if (action === undefined) return null
  const cap = azureGrantCapFor(policy, action.action)
  if (cap === "none") return null
  const choices = offeredAzureGrantWidths(policy, action).flatMap((width) => {
    const scope = azureGrantScopeOf({ agentId: intent.agentId, action, limit: { minutes: 1, uses: 1 }, width })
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

export const azureNoGrantReason = (policy: AzurePolicy, intent: AzureIntent): string | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length > 1) return `the request needs approval for ${asked.length} actions, and a grant covers one`
  const action = azureAskedAction(intent)
  if (action === undefined) return undefined
  if (azureGrantCapFor(policy, action.action) === "none") return `${action.action} gets no grant: each request needs its own approval`
  return azureGrantWidthIssue(action, "exact")
}

/** The Azure lines of an approval's unsigned context, before the generic ones. */
export const azureApprovalContext = (policy: AzurePolicy, intent: AzureIntent, offer: GrantOffer | null): ReadonlyArray<ContextLine> => {
  const reason = offer === null ? azureNoGrantReason(policy, intent) : undefined
  return [
    ...unshownContext(intent.facts),
    ...truncatedContext(intent.facts),
    ...intent.facts.flatMap((f) => (f.key.startsWith("finding:") ? [contextLine(f.label, f.value, "danger")] : [])),
    ...(reason === undefined ? [] : [contextLine("No grant", reason, "info")]),
  ].slice(0, renderBounds.context)
}

