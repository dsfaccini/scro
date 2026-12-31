/**
 * The Google Cloud gate's presenter: labels and order for what the vault
 * page shows of a Google Cloud approval and grant choice, as JSON Pointers
 * into the signed intent, under render model version 1. The page shows every
 * leaf no item names under "Also signed", so the vault page needs no Google
 * Cloud code (C15).
 *
 * Also the grant offer and the approval's unsigned context: each finding as
 * a `danger` line and why no grant is offered.
 */
import { Result } from "effect"
import type { GatePresenter, GateTypes, GrantPresentation } from "../gate-module"
import { agentIdLabel, grantOfferGroup } from "../grant"
import { canonicalJson } from "../intent"
import { policyRedactedContext, policyRedactedItem, truncatedContext, truncatedItem, unshownContext, unshownItem } from "../unshown"
import {
  approvalTitle,
  boundText,
  type ContextLine,
  contextLine,
  type GrantOffer,
  offerWithChoiceCaps,
  operationWords,
  pointerToken,
  renderBounds,
  requestBodyItem,
  type Tone,
  type ViewItem,
  type ViewSection,
} from "../render-model"
import { gcpActions } from "./actions"
import { type GcpAction, type GcpTargetKind, gcpTargetKinds } from "./classify"
import {
  type GcpGrant,
  gcpGrantIssue,
  type GcpGrantScope,
  gcpGrantScopeOf,
  gcpGrantWidthIssue,
  type GcpGrantWidth,
  GcpGrantWidth as GcpGrantWidthSchema,
  effectiveGcpMatchers,
  isVertexComposableAction,
  offeredGcpGrantWidths,
} from "./grant"
import { type GcpIntent, type GcpIntentAction, gcpIntentAction } from "./intent"
import { type GcpCredential, gcpGrantCapFor, type GcpPolicy, type GcpRule, type GcpTargetKey } from "./policy"
import { gcpPolicyChange } from "./policy-diff"
import type { GcpPolicyEdit } from "./proposal"
import type { GcpSignedAction } from "./recheck"

/** The types the Google Cloud gate module is built on. It looks nothing up on Google. */
export interface GcpGateTypes extends GateTypes {
  readonly targetKey: GcpTargetKey
  readonly classified: GcpAction
  readonly signed: GcpSignedAction
  readonly rule: GcpRule
  readonly policy: GcpPolicy
  readonly credential: GcpCredential
  readonly intent: GcpIntent
  readonly grantScope: GcpGrantScope
  readonly grant: GcpGrant
  readonly edit: GcpPolicyEdit
  readonly lookups: never
}

const label = (text: string) => boundText(text, renderBounds.label)

export const gcpTargetLabels: Readonly<Record<GcpTargetKind, string>> = {
  project: "Project",
  location: "Location",
  model: "Model",
  endpoint: "Endpoint",
  bucket: "Bucket",
  object: "Object",
  serviceAccount: "Service account",
}

const targetItems = (base: string, targets: GcpIntentAction["targets"], prefix: string): ReadonlyArray<ViewItem> =>
  gcpTargetKinds.flatMap((kind): ReadonlyArray<ViewItem> =>
    targets[kind] === undefined ? [] : [{ ref: `${base}/${pointerToken(kind)}`, label: label(`${prefix}${gcpTargetLabels[kind]}`), style: "agent" }],
  )

const actionItems = (i: number, action: GcpIntentAction, prefix: string): ReadonlyArray<ViewItem> => [
  { ref: `/actions/${i}/action`, label: label(`${prefix}Action`), style: "code" },
  ...(action.operation === undefined ? [] : [{ ref: `/actions/${i}/operation`, label: label(`${prefix}Method`), style: "code" } satisfies ViewItem]),
  { ref: `/actions/${i}/mode`, label: label(`${prefix}Mode`), style: "code" },
  ...targetItems(`/actions/${i}/targets`, action.targets, prefix),
  ...(action.resource === undefined || action.resource === ""
    ? []
    : [{ ref: `/actions/${i}/resource`, label: label(`${prefix}${action.resourceSet === true ? "Every name under" : "Resource"}`), style: "agent" } satisfies ViewItem]),
  ...action.unknown.map(
    (_, j): ViewItem => ({ ref: `/actions/${i}/unknown/${j}`, label: label(`${prefix}Named in a part scro could not read`), style: "code" }),
  ),
]

const keyFromRequest = (key: string) =>
  key === "gcp:quota-project" || key === "gcp:anthropic-beta" || key === "gcp:body-members" || key.startsWith("llm:") || key.startsWith("member:")

const isCarried = (key: string) => key === "gcp:body-members" || key.startsWith("llm:") || key.startsWith("member:")

const factItems = (intent: GcpIntent, keep: (key: string) => boolean): ReadonlyArray<ViewItem> =>
  intent.facts.flatMap((f, i): ReadonlyArray<ViewItem> =>
    keep(f.key) ? [{ ref: `/facts/${i}/value`, label: label(f.label), style: keyFromRequest(f.key) ? "agent" : f.code ? "code" : "plain" }] : [],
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

const isFinding = (key: string) => key.startsWith("finding:") || key.startsWith("loophole:")

/**
 * The approval's view: the action that needs approval, its targets and
 * resource, the Google API method and the credential; what scro found; what
 * the body carries, by member name; the other actions; the request.
 */
/** A resource collection's name for one of it: `cachedContents` "cached content", `policies` "policy". */
const oneOf = (collection: string): string =>
  operationWords(collection)
    .toLowerCase()
    .replace(/ies$/, "y")
    .replace(/([^s])s$/, "$1")

/**
 * A discovery method's operation words: its verb, then the resource it acts
 * on. `storage.buckets.delete` reads "Delete bucket",
 * `storage.buckets.setIamPolicy` "Set IAM policy of bucket".
 */
export const gcpOperationWords = (methodId: string): string => {
  const parts = methodId.split(".")
  const last = parts.at(-1) ?? methodId
  const verb = operationWords(last)
  const collection = parts.length > 2 ? parts.at(-2) : undefined
  if (collection === undefined) return verb
  if (collection === "chat" && last === "completions") return "Chat completions"
  if (collection === "openapi") return `OpenAPI ${verb.toLowerCase()}`
  const effectiveCollection = collection.toLowerCase() === last.toLowerCase() && parts.length > 3 ? parts.at(-3) : collection
  if (effectiveCollection === undefined) return verb
  const thing = oneOf(effectiveCollection)
  if (verb.toLowerCase() === thing || verb.toLowerCase().endsWith(` ${thing}`)) return verb
  return verb.includes(" ") ? `${verb} of ${thing}` : `${verb} ${thing}`
}

const approval = (intent: GcpIntent): ReadonlyArray<ViewSection> => {
  const hero = Math.max(
    0,
    intent.actions.findIndex((a) => a.mode === "ask"),
  )
  const heroAction = intent.actions[hero]
  const others = intent.actions.flatMap((action, i) => (i === hero ? [] : actionItems(i, action, `${action.action}: `)))
  return withinBounds([
    {
      title: heroAction === undefined ? "Google Cloud request" : approvalTitle(gcpOperationWords(intent.request.methodId), gcpActions[heroAction.action].description),
      items: [
        ...unshownItem(intent.facts),
        ...policyRedactedItem(intent.facts),
        ...truncatedItem(intent.facts),
        ...(heroAction === undefined ? [] : actionItems(hero, heroAction, "")),
        { ref: "/request/methodId", label: "Google API method", style: "code" },
        { ref: "/request/document", label: "API and version", style: "code" },
        ...factItems(intent, (key) => key === "gcp:quota-project" || key === "gcp:anthropic-beta"),
        { ref: "/credential/id", label: "Google credential", style: "code" },
      ],
    },
    { title: "What scro found in the request", items: factItems(intent, isFinding) },
    { title: "What the request carries", items: factItems(intent, isCarried) },
    { title: "Other actions in this request", items: others },
    {
      title: "Request",
      items: [
        { ref: "/agentId", label: agentIdLabel(intent), style: "code" },
        ...(intent.request.userAgent === undefined
          ? []
          : [{ ref: "/request/userAgent", label: "User agent, which the agent sets", style: "agent" } satisfies ViewItem]),
        { ref: "/request/method", label: "HTTP method", style: "code" },
        { ref: "/request/sentUrl", label: "URL as sent", style: "code" },
        { ref: "/request/url", label: "URL scro classified", style: "code" },
        requestBodyItem(intent.request),
        { ref: "/request/bodyTruncated", label: "Body cut at 64 KiB", style: "plain" },
      ],
    },
  ])
}

const isWidth = (width: string): width is GcpGrantWidth => GcpGrantWidthSchema.literals.some((w) => w === width)

/** Short method name for display in `vertex.invoke` sentences (e.g. `generateContent`). */
export const vertexMethodShort = (method: string): string => method.split(".").at(-1) ?? method

/** Signed grant sentence for GCP `vertex.invoke` scopes: names method, model/endpoint, location and project verbatim. */
export const vertexInvokeGrantSentence = (intent: GcpIntent, scope: GcpGrantScope): string => {
  const m = effectiveGcpMatchers(scope)
  const opText = m.operationMatch === "anyAction" ? `any ${scope.action} method` : `${vertexMethodShort(scope.method)} (${scope.action})`
  const asked = intent.actions.find((a) => a.mode === "ask")
  const modelName = asked?.targets.model ?? scope.targets.model
  const endpointName = asked?.targets.endpoint ?? scope.targets.endpoint
  const targetText =
    m.modelMatch === "any"
      ? "any model"
      : modelName !== undefined
        ? modelName
        : endpointName !== undefined
          ? `endpoint ${endpointName}`
          : "no target"
  const locationName = asked?.targets.location ?? scope.targets.location ?? ""
  const locationText = m.locationMatch === "any" ? "in any location" : locationName !== "" ? `in ${locationName}` : "in this location"
  const project = scope.targets.project ?? asked?.targets.project ?? ""
  const projectText = project !== "" ? ` of project ${project}` : ""
  return `${opText} on ${targetText} ${locationText}${projectText}`
}

/** One grant choice: `exact` keeps this method on these targets; widened `vertex.invoke` widths carry tone `warning` and disclose every widened axis verbatim. */
const grant = (intent: GcpIntent, width: string, scope: GcpGrantScope): GrantPresentation => {
  const isVertex = isVertexComposableAction(scope.action) && isWidth(width) && (width !== "exact" || scope.targets.model !== undefined || scope.targets.endpoint !== undefined)
  const shown: { readonly label: string; readonly tone: Tone } = isVertex
    ? {
        label: label(vertexInvokeGrantSentence(intent, scope)),
        tone: width === "exact" ? "info" : "warning",
      }
    : {
        label: "This method on these targets only",
        tone: "info",
      }
  return {
    label: shown.label,
    tone: shown.tone,
    items: [
      { ref: "/action", label: "Action", style: "code" },
      { ref: "/method", label: "Google API method", style: "code" },
      ...(scope.operationMatch === undefined ? [] : [{ ref: "/operationMatch", label: "Operation match", style: "code" } satisfies ViewItem]),
      ...(scope.modelMatch === undefined ? [] : [{ ref: "/modelMatch", label: "Model match", style: "code" } satisfies ViewItem]),
      ...(scope.locationMatch === undefined ? [] : [{ ref: "/locationMatch", label: "Location match", style: "code" } satisfies ViewItem]),
      { ref: "/agentId", label: agentIdLabel(intent), style: "code" },
      { ref: "/width", label: "Width", style: "code" },
      ...targetItems("/targets", scope.targets, ""),
      ...(scope.resource === "" ? [] : [{ ref: "/resource", label: "Resource", style: "code" } satisfies ViewItem]),
      ...(gcpTargetKinds.some((k) => scope.targets[k] !== undefined) ? [] : [{ ref: "/targets", label: "Targets", style: "plain" } satisfies ViewItem]),
      { ref: "/limit/minutes", label: "Minutes", style: "plain" },
      { ref: "/limit/uses", label: "Uses", style: "plain" },
    ],
  }
}

export const gcpPresenter: GatePresenter<GcpGateTypes> = {
  approval,
  grant,
  policyChange: gcpPolicyChange,
  changes: {},
}

/** The intent's one `ask` action as the policy reads it; `undefined` unless exactly one asks. */
export const gcpAskedAction = (intent: GcpIntent): GcpAction | undefined => {
  const asked = intent.actions.flatMap((a, i) => (a.mode === "ask" ? [i] : []))
  const [only] = asked
  return asked.length === 1 && only !== undefined ? gcpIntentAction(intent, only) : undefined
}

/** The grant offer of a Google Cloud approval: all widths the policy offers for the one `ask` action, `exact` first; `null` when the policy allows none. */
export const gcpGrantOffer = (policy: GcpPolicy, intent: GcpIntent): GrantOffer | null => {
  const action = gcpAskedAction(intent)
  if (action === undefined) return null
  if (gcpGrantCapFor(policy, action.action) === "none") return null
  const choices = offeredGcpGrantWidths(policy, action).flatMap((width) => {
    const widthCap = gcpGrantCapFor(policy, action.action, width)
    if (widthCap === "none") return []
    const scope = gcpGrantScopeOf({ agentId: intent.agentId, action, limit: { minutes: 1, uses: 1 }, width })
    if (scope === undefined) return []
    const { limit: _limit, ...withoutLimit } = scope
    const text = canonicalJson(withoutLimit)
    if (Result.isFailure(text)) return []
    const shown = grant(intent, width, scope)
    return [{ choice: { width, label: shown.label, tone: shown.tone, scope: text.success, view: shown.items }, cap: widthCap }]
  })
  return offerWithChoiceCaps({ action: action.action, choices, group: grantOfferGroup(intent.instanceId) })
}

export const gcpNoGrantReason = (policy: GcpPolicy, intent: GcpIntent): string | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length > 1) return `the request needs approval for ${asked.length} actions, and a grant covers one`
  const action = gcpAskedAction(intent)
  if (action === undefined) return undefined
  if (gcpGrantCapFor(policy, action.action) === "none") return `${action.action} gets no grant: each request needs its own approval`
  return gcpGrantWidthIssue(action, "exact") ?? gcpGrantIssue(action)
}

/** The Google Cloud lines of an approval's unsigned context, before the generic ones. */
export const gcpApprovalContext = (policy: GcpPolicy, intent: GcpIntent, offer: GrantOffer | null): ReadonlyArray<ContextLine> => {
  const findings = intent.facts.flatMap((f) => (f.key.startsWith("finding:") ? [contextLine(f.label, f.value, "danger")] : []))
  const reason = offer === null ? gcpNoGrantReason(policy, intent) : undefined
  return [
    ...unshownContext(intent.facts),
    ...policyRedactedContext(intent.facts),
    ...truncatedContext(intent.facts),
    ...findings,
    ...(reason === undefined ? [] : [contextLine("No grant", reason, "info")]),
  ].slice(0, renderBounds.context)
}
