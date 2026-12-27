/**
 * The Cloudflare gate's presenter (`docs/design/cloudflare.md` §8.7):
 * labels and order for what the vault page shows of a Cloudflare approval
 * and grant choice, as JSON Pointers into the signed intent, under render
 * model version 1. The page shows every leaf no item names under "Also
 * signed", so the vault page needs no Cloudflare code (C15).
 *
 * Also the grant offer and the approval's unsigned context: each finding as
 * a `danger` line and why no grant is offered. A deploy's approval
 * page opens with `anyOperation` on that one Worker picked at the row's cap,
 * and a D1 export's or import's with `exact`, since their reruns and polls
 * differ in a body a retry never matches (§8.7).
 */
import { Result } from "effect"
import type { GatePresenter, GateTypes, GrantPresentation } from "../gate-module"
import { grantOfferGroup } from "../grant"
import { canonicalJson } from "../intent"
import { unshownContext, unshownItem } from "../unshown"
import {
  approvalTitle,
  boundText,
  type ContextLine,
  contextLine,
  type GrantChoice,
  type GrantOffer,
  operationWords,
  renderBounds,
  requestBodyItem,
  type ViewItem,
  type ViewSection,
} from "../render-model"
import { anyOperation, anySentence, modelSentence, namedTarget, sentenceLabel } from "../sentence"
import { cloudflareActions } from "./actions"
import { type CloudflareGrant, cloudflareGrantIssue, type CloudflareGrantScope, cloudflareGrantScopeOf, type CloudflareGrantWidth, cloudflareGrantWidthsFor } from "./grant"
import { type CloudflareIntent, type CloudflareIntentAction, cloudflareIntentAction } from "./intent"
import type { CloudflareCallAction, CloudflareResolver } from "./lookup"
import { type CloudflareCredential, cloudflareGrantCapFor, type CloudflarePolicy, type CloudflareRule, type CloudflareTargetKey } from "./policy"
import { cloudflarePolicyChange } from "./policy-diff"
import type { CloudflarePolicyEdit } from "./proposal"
import { cloudflareReachPhrase, cloudflareTargetNames } from "./reach-words"
import type { CloudflareSignedAction } from "./recheck"

/** The types the Cloudflare gate module is built on: its lookups go through `CloudflareResolver` (§8.4). */
export interface CloudflareGateTypes extends GateTypes {
  readonly targetKey: CloudflareTargetKey
  readonly classified: CloudflareCallAction
  readonly signed: CloudflareSignedAction
  readonly rule: CloudflareRule
  readonly policy: CloudflarePolicy
  readonly credential: CloudflareCredential
  readonly intent: CloudflareIntent
  readonly grantScope: CloudflareGrantScope
  readonly grant: CloudflareGrant
  readonly edit: CloudflarePolicyEdit
  readonly lookups: CloudflareResolver
}

const label = (text: string) => boundText(text, renderBounds.label)

const code = (ref: string, text: string): ViewItem => ({ ref, label: label(text), style: "code" })

const supplied = (ref: string, text: string): ViewItem => ({ ref, label: label(text), style: "agent" })

const recordItems = (base: string, record: NonNullable<CloudflareIntentAction["record"]>, prefix: string, item: typeof code): ReadonlyArray<ViewItem> => [
  ...(record.id === undefined ? [] : [code(`${base}/id`, `${prefix}id`)]),
  ...(record.name === undefined ? [] : [item(`${base}/name`, `${prefix}name`)]),
  ...(record.type === undefined ? [] : [item(`${base}/type`, `${prefix}type`)]),
  ...(record.content === undefined ? [] : [item(`${base}/content`, `${prefix}content`)]),
  ...(record.proxied === undefined ? [] : [{ ref: `${base}/proxied`, label: label(`${prefix}proxied`), style: "plain" } satisfies ViewItem]),
]

const actionItems = (i: number, a: CloudflareIntentAction, prefix: string): ReadonlyArray<ViewItem> => {
  const at = `/actions/${i}`
  return [
    code(`${at}/action`, `${prefix}Action`),
    ...(a.operation === undefined ? [] : [code(`${at}/operation`, `${prefix}Operation`)]),
    code(`${at}/mode`, `${prefix}Mode`),
    ...(a.zone === undefined ? [] : a.zoneId === undefined
      ? [supplied(`${at}/zone`, `${prefix}Zone from the request`)]
      : [code(`${at}/zone`, `${prefix}Zone from Cloudflare`)]),
    ...(a.zoneId === undefined ? [] : [code(`${at}/zoneId`, `${prefix}Zone id`)]),
    ...(a.account === undefined ? [] : [code(`${at}/account`, `${prefix}Account`)]),
    ...(a.resource === undefined || a.resource === "" ? [] : [code(`${at}/resource`, `${prefix}Resource from the request or Cloudflare`)]),
    ...(a.object === undefined ? [] : [supplied(`${at}/object`, `${prefix}Object key`)]),
    ...(a.key === undefined ? [] : [supplied(`${at}/key`, `${prefix}KV key`)]),
    ...(a.keys === undefined ? [] : [{ ref: `${at}/keys`, label: label(`${prefix}KV keys: how many, and the first ten`), style: "document" } satisfies ViewItem]),
    ...(a.record === undefined ? [] : recordItems(`${at}/record`, a.record, `${prefix}Record after: `, supplied)),
    ...(a.before === undefined ? [] : recordItems(`${at}/before`, a.before, `${prefix}Current record from Cloudflare: `, code)),
    ...(a.worker === undefined
      ? []
      : [
          { ref: `${at}/worker`, label: label(`${prefix}Worker code: bindings, what it keeps of the live Worker, deleted classes`), style: "document" } satisfies ViewItem,
        ]),
    ...(a.kept === undefined ? [] : [{ ref: `${at}/kept`, label: label(`${prefix}Live bindings the code keeps`), style: "document" } satisfies ViewItem]),
    ...a.unknown.map((_, j): ViewItem => code(`${at}/unknown/${j}`, `${prefix}Named in a part scro could not read`)),
  ]
}

const factItems = (intent: CloudflareIntent, keep: (key: string) => boolean): ReadonlyArray<ViewItem> =>
  intent.facts.flatMap((f, i): ReadonlyArray<ViewItem> => (keep(f.key) ? [{ ref: `/facts/${i}/value`, label: label(f.label), style: f.code ? "code" : "plain" }] : []))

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
 * The approval's view: the action that needs approval, its zone, resource,
 * record before and after and Worker code, the operation and the
 * credential; what scro found; the other actions; the request.
 */
/** An operation id's operation words: `worker-delete-script-secret` reads "Worker delete script secret"; a hand row's `scro:` prefix stays out. */
export const cloudflareOperationWords = (operationId: string): string => operationWords(operationId.replace(/^scro:/, ""))

const approval = (intent: CloudflareIntent): ReadonlyArray<ViewSection> => {
  const hero = Math.max(
    0,
    intent.actions.findIndex((a) => a.mode === "ask"),
  )
  const heroAction = intent.actions[hero]
  const others = intent.actions.flatMap((action, i) => (i === hero ? [] : actionItems(i, action, `${action.action}: `)))
  return withinBounds([
    {
      title: heroAction === undefined ? "Cloudflare request" : approvalTitle(cloudflareOperationWords(intent.request.operationId), cloudflareActions[heroAction.action].description),
      items: [
        ...unshownItem(intent.facts),
        ...(heroAction === undefined ? [] : actionItems(hero, heroAction, "")),
        code("/request/operationId", "Cloudflare operation"),
        code("/credential/id", "Cloudflare credential"),
      ],
    },
    { title: "What scro found in the request", items: factItems(intent, isFinding) },
    { title: "Other actions in this request", items: others },
    {
      title: "Request",
      items: [
        code("/agentId", "Machine name"),
        ...(intent.request.userAgent === undefined ? [] : [{ ref: "/request/userAgent", label: "User agent, which the agent sets", style: "agent" } satisfies ViewItem]),
        code("/request/method", "HTTP method"),
        code("/request/sentUrl", "URL as sent"),
        code("/request/url", "URL scro classified"),
        requestBodyItem(intent.request),
        { ref: "/request/bodyTruncated", label: "Body cut at 64 KiB", style: "plain" },
      ],
    },
  ])
}

/** A choice's label, from its scope only: what any request it covers does, in words. */
const widthLabel = (scope: CloudflareGrantScope): string => {
  const { action, width, targets } = scope
  const resource = targets.resource ?? ""
  const phrase = cloudflareReachPhrase(action, targets.resource)
  if (width === "exact") return "This operation on these targets only"
  if (width === "anyOperation" && !resource.startsWith("model/")) {
    const shownZone = targets.zone !== undefined && targets.zone !== "(unknown)" && targets.zone !== "(none)" ? targets.zone : undefined
    const shownType = targets.recordType !== undefined && targets.recordType !== "(unknown)" && targets.recordType !== "(none)" ? targets.recordType : undefined
    const target = `${namedTarget(cloudflareTargetNames, resource)}${shownZone === undefined ? "" : ` (${shownZone})`}${shownType === undefined ? "" : ` of type ${shownType}`}`
    return sentenceLabel(anySentence(action, phrase, target))
  }
  return sentenceLabel(modelSentence({ ...anyOperation(action, phrase), model: width === "anyModel" ? "any model" : resource.replace(/^model\//, "") }))
}

/** One grant choice at `width`. */
const grant = (_intent: CloudflareIntent, width: string, scope: CloudflareGrantScope): GrantPresentation => {
  const targets = Object.keys(scope.targets).toSorted()
  return {
    label: widthLabel(scope),
    tone: width === "exact" ? "info" : "warning",
    items: [
      code("/action", "Action"),
      code("/agentId", "Machine name"),
      code("/width", "Width"),
      ...(scope.operationId === undefined ? [] : [code("/operationId", "Cloudflare operation")]),
      ...(targets.length === 0 ? [{ ref: "/targets", label: "Targets", style: "plain" } satisfies ViewItem] : targets.map((k) => code(`/targets/${k}`, k))),
      { ref: "/limit/minutes", label: "Minutes", style: "plain" },
      { ref: "/limit/uses", label: "Uses", style: "plain" },
    ],
  }
}

export const cloudflarePresenter: GatePresenter<CloudflareGateTypes> = {
  approval,
  grant,
  policyChange: cloudflarePolicyChange,
  changes: {},
}

/** The intent's one `ask` action as the policy reads it; `undefined` unless exactly one asks. */
export const cloudflareAskedAction = (intent: CloudflareIntent): CloudflareCallAction | undefined => {
  const asked = intent.actions.flatMap((a, i) => (a.mode === "ask" ? [i] : []))
  const [only] = asked
  return asked.length === 1 && only !== undefined ? cloudflareIntentAction(intent, only) : undefined
}

/** The D1 export and import, whose polls and steps repeat the start's operation with another body (§8.7). */
const d1Steps: ReadonlySet<string> = new Set(["d1-export-database", "d1-import-database"])

/** The actions whose approval preselects `anyOperation` on the one resource: a deploy's upload, settings and route steps, and a tail's open and close (§8.7, #5). */
const severalSteps: ReadonlySet<string> = new Set(["worker.deploy", "worker.settings_write", "worker.route_write", "worker.tail"])

/** The width a Cloudflare approval preselects for `action`, if any (§8.7, #5). */
export const cloudflarePreselectedWidth = (action: CloudflareCallAction): CloudflareGrantWidth | undefined => {
  const widths = cloudflareGrantWidthsFor(action)
  if (severalSteps.has(action.action) && widths.includes("anyOperation")) {
    if (action.action === "worker.route_write" && action.resource?.startsWith("worker/") !== true) return undefined
    return "anyOperation"
  }
  if (d1Steps.has(action.operationId) && widths.includes("exact")) return "exact"
  return undefined
}

/**
 * The grant offer of a Cloudflare approval for the one `ask` action: its
 * widths; `null` when the policy allows none. The approval page opens with
 * the deploy's, the tail's and the D1 export's width picked
 * (`cloudflarePreselectedWidth`), and the vault page shows what the person
 * picked there, so the offer itself names no choice (C287).
 */
export const cloudflareGrantOffer = (policy: CloudflarePolicy, intent: CloudflareIntent): GrantOffer | null => {
  const action = cloudflareAskedAction(intent)
  if (action === undefined) return null
  const cap = cloudflareGrantCapFor(policy, action.action)
  if (cap === "none") return null
  const choices = cloudflareGrantWidthsFor(action).flatMap((width): ReadonlyArray<GrantChoice> => {
    if (cloudflareGrantCapFor(policy, action.action, width) === "none") return []
    const scope = cloudflareGrantScopeOf({ agentId: intent.agentId, action, width, limit: { minutes: 1, uses: 1 } })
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

export const cloudflareNoGrantReason = (policy: CloudflarePolicy, intent: CloudflareIntent): string | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length > 1) return `the request needs approval for ${asked.length} actions, and a grant covers one`
  const action = cloudflareAskedAction(intent)
  if (action === undefined) return undefined
  if (cloudflareGrantCapFor(policy, action.action) === "none") return `${action.action} gets no grant: each request needs its own approval`
  return cloudflareGrantIssue(action)
}

/** The Cloudflare lines of an approval's unsigned context, before the generic ones. */
export const cloudflareApprovalContext = (policy: CloudflarePolicy, intent: CloudflareIntent, offer: GrantOffer | null): ReadonlyArray<ContextLine> => {
  const findings = intent.facts.flatMap((f) => (f.key.startsWith("finding:") ? [contextLine(f.label, f.value, "danger")] : []))
  const reason = offer === null ? cloudflareNoGrantReason(policy, intent) : undefined
  return [
    ...unshownContext(intent.facts),
    ...findings,
    ...(reason === undefined ? [] : [contextLine("No grant", reason, "info")]),
  ].slice(0, renderBounds.context)
}
