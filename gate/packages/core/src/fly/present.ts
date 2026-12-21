/**
 * The Fly gate's presenter (`docs/design/fly.md` §6.5): labels and order for
 * what the vault page shows of a Fly approval and grant choice, as JSON
 * Pointers into the signed intent, under render model version 1. The page
 * shows every leaf no item names under "Also signed", so the vault page
 * needs no Fly code (C15).
 *
 * Also the grant offer and the approval's unsigned context: each finding as
 * a `danger` line, why no grant is offered, and the offered action's
 * loophole warning of the grant the person picked. A `machine.write`
 * approval opens with `wholeApp` picked at the row's cap, so the other
 * Machine changes, releases and image pushes of one `fly deploy` pass under
 * it; a `machine.exec` approval opens with `anyOperation` on that Machine.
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
  grantLoopholeContext,
  operationWords,
  renderBounds,
  requestBodyItem,
  type ViewItem,
  type ViewSection,
} from "../render-model"
import { flyActionNames, flyActions } from "./actions"
import { type FlyGrant, flyGrantIssue, type FlyGrantScope, flyGrantScopeOf, type FlyGrantWidth, flyGrantWidthsFor } from "./grant"
import { type FlyIntent, type FlyIntentAction, flyIntentAction } from "./intent"
import type { FlyCallAction, FlyResolver } from "./lookup"
import { type FlyCredential, flyGrantCapFor, type FlyPolicy, type FlyRule, type FlyTargetKey } from "./policy"
import { flyPolicyChange } from "./policy-diff"
import type { FlyPolicyEdit } from "./proposal"
import type { FlySignedAction } from "./recheck"

/** The types the Fly gate module is built on: its lookups go through `FlyResolver` (§6.3). */
export interface FlyGateTypes extends GateTypes {
  readonly targetKey: FlyTargetKey
  readonly classified: FlyCallAction
  readonly signed: FlySignedAction
  readonly rule: FlyRule
  readonly policy: FlyPolicy
  readonly credential: FlyCredential
  readonly intent: FlyIntent
  readonly grantScope: FlyGrantScope
  readonly grant: FlyGrant
  readonly edit: FlyPolicyEdit
  readonly lookups: FlyResolver
}

const label = (text: string) => boundText(text, renderBounds.label)

const code = (ref: string, text: string): ViewItem => ({ ref, label: label(text), style: "code" })

const supplied = (ref: string, text: string): ViewItem => ({ ref, label: label(text), style: "agent" })

const actionItems = (i: number, a: FlyIntentAction, prefix: string): ReadonlyArray<ViewItem> => {
  const at = `/actions/${i}`
  return [
    code(`${at}/action`, `${prefix}Action`),
    ...(a.operation === undefined ? [] : [code(`${at}/operation`, `${prefix}Operation`)]),
    code(`${at}/mode`, `${prefix}Mode`),
    ...(a.app === undefined || a.app === "" ? [] : [supplied(`${at}/app`, `${prefix}App`)]),
    ...(a.org === undefined || a.org === "" ? [] : [code(`${at}/org`, `${prefix}Org from the request or Fly.io`)]),
    ...(a.resource === undefined || a.resource === "" ? [] : [supplied(`${at}/resource`, `${prefix}Resource`)]),
    ...a.unknown.map((_, j): ViewItem => code(`${at}/unknown/${j}`, `${prefix}Named in a part scro could not read`)),
  ]
}

const factItems = (intent: FlyIntent, keep: (key: string) => boolean): ReadonlyArray<ViewItem> =>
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

/** An operation's operation words: `Machines_update` reads "Machines update", `graphql:setSecrets` "Set secrets"; a `scro:` or `graphql:` prefix stays out. */
export const flyOperationWords = (operationId: string): string => operationWords(operationId.replace(/^(scro|graphql):/, ""))

/** The approval's view: the action that needs approval, its app and resource, the operation and the credential; what scro found; the other actions; the request. */
const approval = (intent: FlyIntent): ReadonlyArray<ViewSection> => {
  const hero = Math.max(
    0,
    intent.actions.findIndex((a) => a.mode === "ask"),
  )
  const heroAction = intent.actions[hero]
  const others = intent.actions.flatMap((action, i) => (i === hero ? [] : actionItems(i, action, `${action.action}: `)))
  return withinBounds([
    {
      title: heroAction === undefined ? "Fly.io request" : approvalTitle(flyOperationWords(intent.request.operationId), flyActions[heroAction.action].description),
      items: [
        ...unshownItem(intent.facts),
        ...(heroAction === undefined ? [] : actionItems(hero, heroAction, "")), code("/request/operationId", "Fly.io operation"), code("/credential/id", "Fly.io credential"),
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

const widthLabels: Readonly<Record<FlyGrantWidth, string>> = {
  exact: "This operation on these targets only",
  anyOperation: "Any request of this action on this resource",
  wholeApp: "Any request of this action on this app",
}

/** One grant choice at `width`. */
const grant = (_intent: FlyIntent, width: string, scope: FlyGrantScope): GrantPresentation => {
  const targets = Object.keys(scope.targets).toSorted()
  return {
    label: width === "wholeApp" ? widthLabels.wholeApp : width === "anyOperation" ? widthLabels.anyOperation : widthLabels.exact,
    tone: width === "exact" ? "info" : "warning",
    items: [
      code("/action", "Action"),
      code("/agentId", "Machine name"),
      code("/width", "Width"),
      ...(scope.operationId === undefined ? [] : [code("/operationId", "Fly.io operation")]),
      ...(targets.length === 0 ? [{ ref: "/targets", label: "Targets", style: "plain" } satisfies ViewItem] : targets.map((k) => code(`/targets/${k}`, k))),
      { ref: "/limit/minutes", label: "Minutes", style: "plain" },
      { ref: "/limit/uses", label: "Uses", style: "plain" },
    ],
  }
}

export const flyPresenter: GatePresenter<FlyGateTypes> = {
  approval,
  grant,
  policyChange: flyPolicyChange,
  changes: {},
}

/** The intent's one `ask` action as the policy reads it; `undefined` unless exactly one asks. */
export const flyAskedAction = (intent: FlyIntent): FlyCallAction | undefined => {
  const asked = intent.actions.flatMap((a, i) => (a.mode === "ask" ? [i] : []))
  const [only] = asked
  return asked.length === 1 && only !== undefined ? flyIntentAction(intent, only) : undefined
}

/** The width a Fly approval preselects for `action`, if any (§6.5). */
export const flyPreselectedWidth = (action: FlyCallAction): FlyGrantWidth | undefined => {
  const widths = flyGrantWidthsFor(action)
  if (action.action === "machine.write" && widths.includes("wholeApp")) return "wholeApp"
  if (action.action === "machine.exec" && widths.includes("anyOperation")) return "anyOperation"
  return undefined
}

/**
 * The grant offer of a Fly approval for the one `ask` action: its widths;
 * `null` when the policy allows none. The approval page opens with a deploy's
 * and an exec's width picked (`flyPreselectedWidth`), and the vault page shows
 * what the person picked there, so the offer itself names no choice (C287).
 */
export const flyGrantOffer = (policy: FlyPolicy, intent: FlyIntent): GrantOffer | null => {
  const action = flyAskedAction(intent)
  if (action === undefined) return null
  const cap = flyGrantCapFor(policy, action.action)
  if (cap === "none") return null
  const choices = flyGrantWidthsFor(action).flatMap((width): ReadonlyArray<GrantChoice> => {
    const scope = flyGrantScopeOf({ agentId: intent.agentId, action, width, limit: { minutes: 1, uses: 1 } })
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

export const flyNoGrantReason = (policy: FlyPolicy, intent: FlyIntent): string | undefined => {
  const action = flyAskedAction(intent)
  if (action === undefined) return undefined
  if (flyGrantCapFor(policy, action.action) === "none") return `${action.action} gets no grant: each request needs its own approval`
  return flyGrantIssue(action)
}

/** The Fly lines of an approval's unsigned context, before the generic ones. */
export const flyApprovalContext = (policy: FlyPolicy, intent: FlyIntent, offer: GrantOffer | null): ReadonlyArray<ContextLine> => {
  const findings = intent.facts.flatMap((f) => (f.key.startsWith("finding:") ? [contextLine(f.label, f.value, "danger")] : []))
  const reason = offer === null ? flyNoGrantReason(policy, intent) : undefined
  const offered = offer === null ? undefined : flyActionNames.find((a) => a === offer.action)
  return [
    ...unshownContext(intent.facts),
    ...findings,
    ...(reason === undefined ? [] : [contextLine("No grant", reason, "info")]),
    // The loophole warning of the grant the person picked; none for approve once, which grants nothing (C287).
    ...(offer === null || offer.chosen === null || offered === undefined ? [] : grantLoopholeContext(offer.action, flyActions[offered].loophole)),
  ].slice(0, renderBounds.context)
}
