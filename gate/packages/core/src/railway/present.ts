/**
 * The Railway gate's presenter (`docs/design/railway.md` §8.7): labels and
 * order for what the vault page shows of a Railway approval and grant
 * choice, as JSON Pointers into the signed intent, under render model
 * version 1. The page shows every leaf no item names under "Also signed",
 * so the vault page needs no Railway code (C15).
 *
 * The project, environment and service show by name and id; a variable
 * write shows the names it sets through its patch members, never a value.
 *
 * Also the grant offer and the approval's unsigned context: each finding as
 * a `danger` line and why no grant is offered. The upload's approval
 * page opens with `exact` picked at the row's cap (15 min, 5 uses), since
 * its rerun's tarball may differ, so a late approval lets the rerun
 * through (§8.7, R§12).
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
import { railwayActions } from "./actions"
import { type RailwayGrant, railwayGrantIssue, type RailwayGrantScope, railwayGrantScopeOf, type RailwayGrantWidth, railwayGrantWidthsFor, railwayTeardownMode, railwayWidthCapFor } from "./grant"
import { type RailwayIntent, type RailwayIntentAction, railwayIntentAction, railwayIntentSummary } from "./intent"
import type { RailwayCallAction, RailwayResolver } from "./lookup"
import { type RailwayCredential, railwayGrantCapFor, type RailwayPolicy, type RailwayRule, type RailwayTargetKey } from "./policy"
import { railwayPolicyChange } from "./policy-diff"
import type { RailwayPolicyEdit } from "./proposal"
import { railwayReachWords, railwayTargetNames } from "./reach-words"
import type { RailwaySignedAction } from "./recheck"

/** The types the Railway gate module is built on: its lookups go through `RailwayResolver` (§8.3). */
export interface RailwayGateTypes extends GateTypes {
  readonly targetKey: RailwayTargetKey
  readonly classified: RailwayCallAction
  readonly signed: RailwaySignedAction
  readonly rule: RailwayRule
  readonly policy: RailwayPolicy
  readonly credential: RailwayCredential
  readonly intent: RailwayIntent
  readonly grantScope: RailwayGrantScope
  readonly grant: RailwayGrant
  readonly edit: RailwayPolicyEdit
  readonly lookups: RailwayResolver
}

const label = (text: string) => boundText(text, renderBounds.label)

const code = (ref: string, text: string): ViewItem => ({ ref, label: label(text), style: "code" })
const supplied = (ref: string, text: string): ViewItem => ({ ref, label: label(text), style: "agent" })
const plain = (ref: string, text: string): ViewItem => ({ ref, label: label(text), style: "plain" })

const targetItems = (at: string, a: RailwayIntentAction, prefix: string): ReadonlyArray<ViewItem> => {
  const shown = (v: string | undefined) => v !== undefined && v !== ""
  return [
    ...(a.named?.project === undefined ? [] : [code(`${at}/named/project`, `${prefix}Project from Railway`)]),
    ...(shown(a.project) ? [code(`${at}/project`, `${prefix}Project id`)] : []),
    ...(a.named?.environment === undefined ? [] : [code(`${at}/named/environment`, `${prefix}Environment from Railway`)]),
    ...(shown(a.environment) ? [code(`${at}/environment`, a.environment === "*" ? `${prefix}Environments: every one` : `${prefix}Environment id`)] : []),
    ...(a.named?.service === undefined ? [] : [code(`${at}/named/service`, `${prefix}Service from Railway`)]),
    ...(a.newService === true ? [plain(`${at}/newService`, `${prefix}A service the request creates`)] : []),
    ...(shown(a.service) ? [code(`${at}/service`, a.service === "*" ? `${prefix}Services: every one` : `${prefix}Service id`)] : []),
    ...(a.serviceName === undefined ? [] : [supplied(`${at}/serviceName`, `${prefix}Service as the request names it`)]),
    ...(shown(a.resource) ? [code(`${at}/resource`, a.idOnly === true ? `${prefix}Resource, shown by id alone` : `${prefix}Resource`)] : []),
    ...(shown(a.workspace) ? [code(`${at}/workspace`, `${prefix}Workspace id`)] : []),
  ]
}

const actionItems = (i: number, a: RailwayIntentAction, prefix: string): ReadonlyArray<ViewItem> => {
  const at = `/actions/${i}`
  return [
    code(`${at}/action`, `${prefix}Action`),
    ...(a.operation === undefined ? [] : [code(`${at}/operation`, `${prefix}Mutation`)]),
    code(`${at}/mode`, `${prefix}Mode`),
    ...targetItems(at, a, prefix),
    ...(a.member === undefined || a.member === "" ? [] : [code(`${at}/member`, `${prefix}Patch member`)]),
    ...(a.variables === undefined ? [] : [{ ref: `${at}/variables`, label: label(`${prefix}Variables, by name only`), style: "document" } satisfies ViewItem]),
    ...(a.reference === undefined ? [] : [supplied(`${at}/reference/text`, `${prefix}Variable reference`)]),
    code(`${at}/field`, `${prefix}Railway field`),
    ...a.unknown.map((_, j): ViewItem => code(`${at}/unknown/${j}`, `${prefix}Named in a way scro could not read`)),
  ]
}

const factItems = (intent: RailwayIntent, keep: (key: string) => boolean): ReadonlyArray<ViewItem> =>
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

/** The approval's view: the action that needs approval, where it acts and the credential; what scro found; the other actions; the request. */
const knownOperationWords: Readonly<Record<string, string>> = {
  up: "Upload and deploy",
  "Query.variables": "Read variables",
  "Query.variablesForServiceDeployment": "Read deployment variables",
  "Query.bucketS3Credentials": "Read bucket S3 credentials",
  "Query.buildLogs": "Read build logs",
  "Query.deploymentLogs": "Read deployment logs",
  "Query.environmentLogs": "Read environment logs",
  "Query.httpLogs": "Read HTTP logs",
  "Query.dnsQueryLogs": "Read DNS query logs",
  "Query.networkFlowLogs": "Read network flow logs",
  "Query.trace": "Read trace",
  "Query.traces": "Read traces",
  "Query.railqlQuery": "Run RailQL query",
  "Query.cloudAgentTask": "Read cloud agent task",
  "Query.cloudAgentTasks": "Read cloud agent tasks",
  "Query.projectInviteCode": "Read project invite code",
  "Environment.config": "Read environment config",
  "EnvironmentPatch.patch": "Read environment patch",
  "DeploymentSnapshot.variables": "Read deployment snapshot variables",
  "Deployment.diagnosis": "Read deployment diagnosis",
  "CloudAgent.sessions": "Read cloud agent sessions",
}

const lowerFirst = (words: string): string =>
  words.length >= 2 && words[0] === words[0]?.toUpperCase() && words[1] === words[1]?.toUpperCase()
    ? words
    : `${words.charAt(0).toLowerCase()}${words.slice(1)}`

/** A field's operation words: `Mutation.variableDelete` reads "Variable delete", `Query.variables` "Read variables", `up` "Upload and deploy". */
export const railwayOperationWords = (field: string): string | undefined => {
  const known = knownOperationWords[field]
  if (known !== undefined) return known
  if (field.startsWith("Mutation.")) return operationWords(field.slice("Mutation.".length))
  if (field.startsWith("Query.")) return `Read ${lowerFirst(operationWords(field.slice("Query.".length)))}`
  return undefined
}

const approval = (intent: RailwayIntent): ReadonlyArray<ViewSection> => {
  const hero = Math.max(
    0,
    intent.actions.findIndex((a) => a.mode === "ask"),
  )
  const heroAction = intent.actions[hero]
  const others = intent.actions.flatMap((action, i) => (i === hero ? [] : actionItems(i, action, `${action.action}: `)))
  return withinBounds([
    {
      title: heroAction === undefined ? "Railway request" : approvalTitle(railwayOperationWords(heroAction.field), railwayActions[heroAction.action].description),
      items: [
        ...unshownItem(intent.facts),
        ...(heroAction === undefined ? [] : actionItems(hero, heroAction, "")), code("/credential/id", "Railway credential"),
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

/** One grant choice at `width`. */
const grant = (intent: RailwayIntent, width: string, scope: RailwayGrantScope): GrantPresentation => {
  const targets = Object.keys(scope.targets).toSorted()
  const summary = railwayIntentSummary(intent)
  const where = summary.startsWith(`${scope.action} `) ? summary.slice(scope.action.length + 1).replace(/^on /, "").replace(/^in /, "anything in ") : "these targets"
  const created = scope.deletes === "environment.delete" ? "environment" : "service"
  return {
    label: width === teardownWidth ? `Create one ${created}, then delete only that ${created}` : width === "anyOperation" ? sentenceLabel(anySentence(scope.action, railwayReachWords[scope.action], namedTarget(railwayTargetNames, where))) : "This field on these targets only",
    tone: width === "anyOperation" ? "warning" : "info",
    items: [
      code("/action", "Action"),
      code("/agentId", agentIdLabel(intent)),
      code("/width", "Width"),
      ...(scope.field === undefined ? [] : [code("/field", "Railway field")]),
      ...(scope.deletes === undefined ? [] : [code("/deletes", "Deletes what the create made, by")]),
      ...(targets.length === 0 ? [plain("/targets", "Targets")] : targets.map((k) => code(`/targets/${k}`, k))),
      plain("/limit/minutes", "Minutes"),
      plain("/limit/uses", "Uses"),
    ],
  }
}

export const railwayPresenter: GatePresenter<RailwayGateTypes> = {
  approval,
  grant,
  policyChange: railwayPolicyChange,
  changes: {},
}

/** The intent's one `ask` action as the policy reads it; `undefined` unless exactly one asks. */
export const railwayAskedAction = (intent: RailwayIntent): RailwayCallAction | undefined => {
  const asked = intent.actions.flatMap((a, i) => (a.mode === "ask" ? [i] : []))
  const [only] = asked
  return asked.length === 1 && only !== undefined ? railwayIntentAction(intent, only) : undefined
}

/**
 * The width a Railway approval preselects for `action`, if any: the
 * upload's deploy, `exact`, since the rerun of `railway up` sends a tarball
 * that may differ byte for byte and so never rides the approval (§8.7).
 */
export const railwayPreselectedWidth = (action: RailwayCallAction): RailwayGrantWidth | undefined =>
  action.field === "up" && action.action === "service.deploy" ? "exact" : undefined

/**
 * The grant offer of a Railway approval for the one `ask` action: its
 * widths; `null` when the policy allows none. The approval page opens with
 * the upload's width picked (`railwayPreselectedWidth`), and the vault page
 * shows what the person picked there, so the offer itself names no choice
 * (C287).
 */
export const railwayGrantOffer = (policy: RailwayPolicy, intent: RailwayIntent): GrantOffer | null => {
  const action = railwayAskedAction(intent)
  if (action === undefined) return null
  if (railwayGrantCapFor(policy, action.action) === "none") return null
  const choices = railwayGrantWidthsFor(action).flatMap((width) => {
    const cap = railwayWidthCapFor(policy, action, width)
    if (cap === "none" || (width === teardownWidth && (intent.actions.length !== 1 || railwayTeardownMode(policy, intent.agentId, action) !== "ask"))) return []
    const scope = railwayGrantScopeOf({ agentId: intent.agentId, action, width, limit: { minutes: 1, uses: 1 } })
    if (scope === undefined) return []
    const { limit: _limit, ...withoutLimit } = scope
    const text = canonicalJson(withoutLimit)
    if (Result.isFailure(text)) return []
    const shown = grant(intent, width, scope)
    return [{ choice: { width, label: shown.label, tone: shown.tone, scope: text.success, view: shown.items }, cap }]
  })
  return offerWithChoiceCaps({ action: action.action, choices, group: grantOfferGroup(intent.instanceId) })
}

export const railwayNoGrantReason = (policy: RailwayPolicy, intent: RailwayIntent): string | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  if (asked.length > 1) return `the request needs approval for ${asked.length} actions, and a grant covers one`
  const action = railwayAskedAction(intent)
  if (action === undefined) return undefined
  if (railwayGrantCapFor(policy, action.action) === "none") return `${action.action} gets no grant: each request needs its own approval`
  return railwayGrantIssue(action)
}

/** The Railway lines of an approval's unsigned context, before the generic ones. */
export const railwayApprovalContext = (policy: RailwayPolicy, intent: RailwayIntent, offer: GrantOffer | null): ReadonlyArray<ContextLine> => {
  const findings = intent.facts.flatMap((f) => (f.key.startsWith("finding:") ? [contextLine(f.label, f.value, "danger")] : []))
  const reason = offer === null ? railwayNoGrantReason(policy, intent) : undefined
  return [
    ...unshownContext(intent.facts),
    ...findings,
    ...(reason === undefined ? [] : [contextLine("No grant", reason, "info")]),
  ].slice(0, renderBounds.context)
}
