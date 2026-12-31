/**
 * The Fly gate's presenter (`docs/design/fly.md` §6.5): labels and order for
 * what the vault page shows of a Fly approval and grant choice, as JSON
 * Pointers into the signed intent, under render model version 1. The page
 * shows every leaf no item names under "Also signed", so the vault page
 * needs no Fly code (C15).
 *
 * Also the grant offer and the approval's unsigned context: each finding as
 * a `danger` line and why no grant is offered. A `machine.write`
 * approval opens with `wholeApp` picked at the row's cap, so the other
 * Machine changes, releases and image pushes of one `fly deploy` pass under
 * it; a `machine.exec` approval opens with `anyOperation` on that Machine.
 */
import { Result } from "effect"
import type { GatePresenter, GateTypes, GrantPresentation } from "../gate-module"
import { agentIdLabel, grantOfferGroup } from "../grant"
import { canonicalJson } from "../intent"
import { unshownContext, unshownItem } from "../unshown"
import {
  approvalTitle,
  boundText,
  type ContextLine,
  contextLine,
  type GrantOffer,
  offerWithChoiceCaps,
  operationWords,
  renderBounds,
  requestBodyItem,
  type ViewItem,
  type ViewSection,
} from "../render-model"
import { anySentence, namedTarget, sentenceLabel } from "../sentence"
import { teardownWidth } from "../teardown"
import { flyActions } from "./actions"
import { type FlyGrant, flyGrantIssue, type FlyGrantScope, flyGrantScopeOf, type FlyGrantWidth, flyGrantWidthsFor, flyTeardownMode, flyWidthCapFor } from "./grant"
import { type FlyIntent, type FlyIntentAction, flyIntentAction } from "./intent"
import type { FlyCallAction, FlyResolver } from "./lookup"
import { type FlyCredential, flyGrantCapFor, type FlyPolicy, type FlyRule, type FlyTargetKey } from "./policy"
import { flyPolicyChange } from "./policy-diff"
import type { FlyPolicyEdit } from "./proposal"
import { flyReachWords, flyTargetNames } from "./reach-words"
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
    ...(a.orgAlias === undefined ? [] : [code(`${at}/orgAlias`, `${prefix}Org alias`)]),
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

const knownOperationWords: Readonly<Record<string, string>> = {
  Apps_delete: "Delete app",
  "scro:build-create": "Create build",
  "scro:build-finish": "Finish build",
  "scro:release-create": "Create release",
  "scro:release-update": "Update release",
  "scro:egress-ip-promote": "Promote egress IP",
  "scro:registry-manifest-write": "Write image manifest",
  "scro:registry-manifest-delete": "Delete image manifest",
  "scro:registry-blob-delete": "Delete image blob",
  "scro:registry-upload-start": "Start image upload",
  "scro:registry-upload": "Upload image layer",
  "scro:registry-upload-cancel": "Cancel image upload",
  "scro:org-postgres-create": "Create Postgres cluster",
  "scro:org-postgresv2-create": "Create Postgres cluster",
  "scro:postgres-attach": "Attach Postgres cluster",
  "scro:postgresv2-attach": "Attach Postgres cluster",
  "scro:postgres-detach": "Detach Postgres cluster",
  "scro:postgresv2-detach": "Detach Postgres cluster",
  "scro:postgres-backup": "Backup Postgres cluster",
  "scro:postgresv2-backup": "Backup Postgres cluster",
  "scro:postgres-restore": "Restore Postgres cluster",
  "scro:postgresv2-restore": "Restore Postgres cluster",
  "scro:postgres-database-create": "Create Postgres database",
  "scro:postgresv2-database-create": "Create Postgres database",
  "scro:postgres-extension-enable": "Enable Postgres extension",
  "scro:postgresv2-extension-enable": "Enable Postgres extension",
  "scro:postgres-extension-disable": "Disable Postgres extension",
  "scro:postgresv2-extension-disable": "Disable Postgres extension",
  "scro:postgres-user-create": "Create Postgres user",
  "scro:postgresv2-user-create": "Create Postgres user",
  "scro:postgres-user": "Update or delete Postgres user",
  "scro:postgresv2-user": "Update or delete Postgres user",
}

/** An operation's operation words: `Machines_update` reads "Machines update", `graphql:setSecrets` "Set secrets", `scro:release-create` "Create release"; a `scro:` or `graphql:` prefix stays out. */
export const flyOperationWords = (operationId: string): string =>
  knownOperationWords[operationId] ?? operationWords(operationId.replace(/^(scro|graphql):/, "")).replace(/\badd on\b/gi, "add-on")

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
        code("/agentId", agentIdLabel(intent)),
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

const isShownTarget = (value: string | undefined): value is string =>
  value !== undefined && value !== "" && value !== "(none)" && value !== "(unknown)"

/** A choice's label, from its scope only: what any request it covers does, in words. */
const widthLabel = ({ action, width, targets }: FlyGrantScope): string => {
  if (width === "exact") return "This operation on these targets only"
  const shownApp = isShownTarget(targets.app) ? targets.app : undefined
  if (width === teardownWidth) return sentenceLabel([{ kind: "word", text: `create one Machine in app ${shownApp ?? "(unknown)"}, then delete only that Machine` }])
  const shownOrg = isShownTarget(targets.org) ? targets.org : undefined
  if (width === "wholeApp") {
    const place = shownApp !== undefined ? `anything in app ${shownApp}` : shownOrg !== undefined ? `anything in org ${shownOrg}` : "any app"
    return sentenceLabel(anySentence(action, flyReachWords[action], place))
  }
  const resource = isShownTarget(targets.resource) ? namedTarget(flyTargetNames, targets.resource) : ""
  const target =
    resource !== ""
      ? shownApp !== undefined
        ? `${resource} (${shownApp})`
        : resource
      : shownApp !== undefined
        ? `app ${shownApp}`
        : shownOrg !== undefined
          ? `org ${shownOrg}`
          : "any target"
  return sentenceLabel(anySentence(action, flyReachWords[action], target))
}

/** One grant choice at `width`. */
const grant = (intent: FlyIntent, width: string, scope: FlyGrantScope): GrantPresentation => {
  const targets = Object.keys(scope.targets).toSorted()
  return {
    label: widthLabel(scope),
    tone: width === "exact" ? "info" : "warning",
    items: [
      code("/action", "Action"),
      code("/agentId", agentIdLabel(intent)),
      code("/width", "Width"),
      ...(scope.operationId === undefined ? [] : [code("/operationId", "Fly.io operation")]),
      ...(scope.deletes === undefined ? [] : [code("/deletes", "Deletes what the create made, by")]),
      ...(targets.length === 0 ? [{ ref: "/targets", label: "Targets", style: "plain" } satisfies ViewItem] : targets.map((k) => code(`/targets/${k}`, scope.deletes !== undefined && k === "resource" ? "resource before the create" : k))),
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

/** `machine.write` operations that belong to a `fly deploy` sequence and preselect `wholeApp`. */
const deployMachineWriteOperations: ReadonlySet<string> = new Set([
  "Machines_create",
  "Machines_update",
  "Machines_start",
  "Machines_restart",
  "Machines_uncordon",
  "scro:build-create",
  "scro:build-finish",
  "scro:release-create",
  "scro:release-update",
  "scro:registry-manifest-write",
  "graphql:createBuild",
  "graphql:startBuild",
  "graphql:finishBuild",
  "graphql:createRelease",
  "graphql:updateRelease",
])

/** The width a Fly approval preselects for `action`, if any (§6.5). */
export const flyPreselectedWidth = (action: FlyCallAction): FlyGrantWidth | undefined => {
  const widths = flyGrantWidthsFor(action)
  if (action.action === "machine.write" && deployMachineWriteOperations.has(action.operationId) && widths.includes("wholeApp")) return "wholeApp"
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
  if (flyGrantCapFor(policy, action.action) === "none") return null
  const choices = flyGrantWidthsFor(action).flatMap((width) => {
    const cap = flyWidthCapFor(policy, action, width)
    if (cap === "none" || (width === teardownWidth && (intent.actions.length !== 1 || flyTeardownMode(policy, intent.agentId, action) !== "ask"))) return []
    const scope = flyGrantScopeOf({ agentId: intent.agentId, action, width, limit: { minutes: 1, uses: 1 } })
    if (scope === undefined) return []
    const { limit: _limit, ...withoutLimit } = scope
    const text = canonicalJson(withoutLimit)
    if (Result.isFailure(text)) return []
    const shown = grant(intent, width, scope)
    return [{ choice: { width, label: shown.label, tone: shown.tone, scope: text.success, view: shown.items }, cap }]
  })
  return offerWithChoiceCaps({ action: action.action, choices, group: grantOfferGroup(intent.instanceId) })
}

export const flyNoGrantReason = (policy: FlyPolicy, intent: FlyIntent): string | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length > 1) return `the request needs approval for ${asked.length} actions, and a grant covers one`
  const action = flyAskedAction(intent)
  if (action === undefined) return undefined
  if (flyGrantCapFor(policy, action.action) === "none") return `${action.action} gets no grant: each request needs its own approval`
  return flyGrantIssue(action)
}

/** The Fly lines of an approval's unsigned context, before the generic ones. */
export const flyApprovalContext = (policy: FlyPolicy, intent: FlyIntent, offer: GrantOffer | null): ReadonlyArray<ContextLine> => {
  const findings = intent.facts.flatMap((f) => (f.key.startsWith("finding:") ? [contextLine(f.label, f.value, "danger")] : []))
  const reason = offer === null ? flyNoGrantReason(policy, intent) : undefined
  return [
    ...unshownContext(intent.facts),
    ...findings,
    ...(reason === undefined ? [] : [contextLine("No grant", reason, "info")]),
  ].slice(0, renderBounds.context)
}
