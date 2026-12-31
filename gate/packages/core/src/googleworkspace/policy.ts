/**
 * The Google Workspace gate's policy, run by the generic evaluator
 * (`../policy.ts`).
 *
 * A rule is `(action pattern, conditions) → mode`. Every condition but
 * `agent` names one exact value: a recipient or its domain, whether the
 * message has attachments, a file, a folder or a calendar. A domain never
 * covers its subdomains.
 *
 * - **Conditions.** A rule for one action names only conditions that action
 *   has (`ActionMeta.conditions`). A pattern such as `mail.*` matches only
 *   the actions that have each condition it names.
 * - **Internal domains** are a signed list in the policy. An `allow` rule
 *   may name a domain only from that list, so a rule never opens every
 *   address of a mail provider by accident.
 * - **Doubt fails closed.** A target scro cannot tell matches no `allow`
 *   rule that names it, and each `ask` or `deny` rule that does.
 * - **Moves.** A `file.write` that puts an existing file in a folder matches
 *   an `allow` rule only when the rule names the folder: whoever can open the
 *   folder can then open the file.
 * - **Crowds.** An `allow` rule decides `ask` for one of more than
 *   `workspaceCrowdLimit` recipients.
 */
import { Result, Schema } from "effect"
import { CredentialId } from "../credential"
import { GrantCap } from "../grant"
import { GrantDurations } from "../grant-durations"
import { Mode } from "../mode"
import { Glob } from "../pattern"
import {
  type ActionDecisionOf,
  actionPatternMatches,
  actionPatternSchema,
  type DecisionOf,
  evaluateWith,
  grantCapForWith,
  grantCapsIssue,
  lockedRuleIssue,
  match,
  matchAtLeast,
  noMatch,
  type PolicyRules,
  type RuleMatchOf,
} from "../policy"
import { type WorkspaceActionName, workspaceActionNames, workspaceActions, type WorkspaceConditionKey, workspaceConditionKeys } from "./actions"
import { type WorkspaceAction, workspaceDomainOf, type WorkspaceTargetKind } from "./classify"

/** The catch-all action: a write no other row names, keyed by its method id. */
export const workspaceOtherAction = "write.other"

export const WorkspaceActionNameSchema = Schema.Literals(workspaceActionNames)

/** `*`, a dotted action name with `*` for any segment, or `write.other:{method id}`. */
export const WorkspaceActionPattern = actionPatternSchema(workspaceActionNames, workspaceOtherAction)

/** One email address, lower case. */
export const WorkspaceAddress = Schema.String.check(
  Schema.isPattern(/^[^\s@*\p{C}A-Z]+@[^\s@*\p{C}A-Z]+$/u, { message: "expected one email address in lower case" }),
)

/** One domain, lower case. */
export const WorkspaceDomain = Schema.String.check(
  Schema.isPattern(/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/, { message: "expected one domain in lower case, such as example.com" }),
)

/** The id of a file, folder or calendar: one exact value of printable characters. */
const Id = Schema.String.check(Schema.isPattern(/^[\x21-\x29\x2b-\x7e]{1,1024}$/, { message: "expected one exact id, without * or spaces" }))

export const WorkspaceConditions = Schema.Struct({
  agent: Schema.optionalKey(Glob),
  /** Who a send, a share or an invitation reaches. */
  recipient: Schema.optionalKey(WorkspaceAddress),
  recipientDomain: Schema.optionalKey(WorkspaceDomain),
  /** `none`: only a message without attachments; `some`: only one with. */
  attachments: Schema.optionalKey(Schema.Literals(["none", "some"])),
  file: Schema.optionalKey(Id),
  /** The folder a request puts a file in. */
  folder: Schema.optionalKey(Id),
  /** A calendar id; `primary` is the account's own calendar. */
  calendar: Schema.optionalKey(Id),
})
export type WorkspaceConditions = typeof WorkspaceConditions.Type

const meta = (action: WorkspaceActionName) => workspaceActions[action]

const conditionsIssue = (rule: { readonly action: string; readonly when?: WorkspaceConditions }): string | undefined => {
  const named = workspaceConditionKeys.filter((key) => rule.when?.[key] !== undefined)
  const actions = workspaceActionNames.filter((name) => actionPatternMatches(workspaceOtherAction, rule.action, name, rule.action.slice(workspaceOtherAction.length + 1)))
  return actions.some((name) => named.every((key) => meta(name).conditions.includes(key)))
    ? undefined
    : `${rule.action} takes no rule on ${named.join(" and ")}`
}

export const WorkspaceRule = Schema.Struct({
  action: WorkspaceActionPattern,
  when: Schema.optionalKey(WorkspaceConditions),
  mode: Mode,
}).check(
  Schema.makeFilter((rule) => lockedRuleIssue(workspaceActionNames, meta, rule)),
  Schema.makeFilter(conditionsIssue),
)
export type WorkspaceRule = typeof WorkspaceRule.Type

/** Mail providers where anyone can get an address: none of their domains is one organization's. */
const consumerDomains: ReadonlySet<string> = new Set(
  (
    "gmail.com googlemail.com outlook.com outlook.de outlook.es outlook.fr hotmail.com hotmail.co.uk hotmail.de hotmail.es hotmail.fr hotmail.it live.com live.co.uk live.fr live.nl msn.com " +
    "yahoo.com yahoo.co.uk yahoo.co.in yahoo.co.jp yahoo.ca yahoo.de yahoo.es yahoo.fr yahoo.it yahoo.com.ar yahoo.com.br ymail.com rocketmail.com aol.com icloud.com me.com mac.com " +
    "proton.me protonmail.com pm.me tuta.com tutanota.com gmx.com gmx.net gmx.de gmx.at gmx.ch web.de t-online.de freenet.de mail.com email.com fastmail.com hey.com zohomail.com " +
    "yandex.com yandex.ru ya.ru mail.ru bk.ru inbox.ru list.ru qq.com foxmail.com 163.com 126.com yeah.net sina.com naver.com daum.net hanmail.net rediffmail.com " +
    "orange.fr wanadoo.fr free.fr laposte.net sfr.fr libero.it virgilio.it uol.com.br bol.com.br terra.com.br comcast.net verizon.net att.net sbcglobal.net btinternet.com"
  ).split(" "),
)

/** Whether anyone can get an address at `domain`, so "anyone at this domain" is anyone at all. */
export const workspaceConsumerDomain = (domain: string): boolean => consumerDomains.has(domain)

export const WorkspaceGrantCapOverride = Schema.Struct({ action: WorkspaceActionNameSchema, cap: GrantCap })

/** An `allow` rule on a domain outside the internal domains. */
const domainIssue = (policy: { readonly rules: ReadonlyArray<WorkspaceRule>; readonly internalDomains: ReadonlyArray<string> }): string | undefined => {
  const rule = policy.rules.find((r) => r.mode === "allow" && r.when?.recipientDomain !== undefined && !policy.internalDomains.includes(r.when.recipientDomain))
  return rule === undefined ? undefined : `an allow rule names ${rule.when?.recipientDomain}, which is not one of the internal domains`
}

export const WorkspacePolicy = Schema.Struct({
  rules: Schema.Array(WorkspaceRule),
  /** Per-action grant caps. An override can only tighten the cap in `workspaceActions`, or raise it within the ceiling. */
  grantCaps: Schema.Array(WorkspaceGrantCapOverride),
  /** The minutes the approval page offers for a grant. Absent: `defaultGrantDurations`. Owner-only. */
  grantDurations: Schema.optionalKey(GrantDurations),
  /** The person's own organization: every other domain is external on approvals. */
  internalDomains: Schema.Array(WorkspaceDomain).check(
    Schema.isMaxLength(100),
    Schema.makeFilter((domains: ReadonlyArray<string>) => (new Set(domains).size === domains.length ? undefined : "expected each internal domain once")),
    Schema.makeFilter((domains: ReadonlyArray<string>) => {
      const open = domains.find(workspaceConsumerDomain)
      return open === undefined ? undefined : `anyone can get an address at ${open}, so it cannot be an internal domain`
    }),
  ),
}).check(
  Schema.makeFilter((policy) => grantCapsIssue(meta, policy.grantCaps)),
  Schema.makeFilter(domainIssue),
)
export type WorkspacePolicy = typeof WorkspacePolicy.Type

/** The credential an intent names. */
export const WorkspaceCredential = Schema.Struct({ id: CredentialId })
export type WorkspaceCredential = typeof WorkspaceCredential.Type

export type WorkspaceCredentialChoice =
  | { readonly _tag: "Chosen"; readonly credential: WorkspaceCredential }
  | { readonly _tag: "Refused"; readonly message: string }

/** The candidate an `allow` names: the only one. A call with several is refused. */
export const workspaceCredentialChoice = (candidates: ReadonlyArray<string>): WorkspaceCredentialChoice => {
  const [only] = candidates
  return candidates.length === 1 && only !== undefined
    ? { _tag: "Chosen", credential: { id: only } }
    : {
        _tag: "Refused",
        message: `scro: denied a call with several Google Workspace credentials (${candidates.join(", ")}): the proxy process chooses one by its placeholder\nSend the placeholder of one credential as the bearer token.`,
      }
}

/** What the evaluator reads of an action: the classifier's, or one the effective diff samples. */
export type WorkspaceRuleAction = Pick<WorkspaceAction, "action" | "operation" | "targets" | "unknown" | "unresolved" | "crowd">

const matchRule = (_policy: WorkspacePolicy, rule: WorkspaceRule, action: WorkspaceRuleAction): RuleMatchOf<never> => {
  const { conditions } = meta(action.action)
  for (const key of workspaceConditionKeys) {
    const want = rule.when?.[key]
    if (want === undefined) continue
    if (!conditions.includes(key)) return noMatch
    if (action.unknown.includes(key)) {
      if (rule.mode === "allow") return noMatch
    } else if (action.targets[key] !== want) return noMatch
  }
  const moves = action.action === "file.write" && action.targets.file !== undefined && action.targets.folder !== undefined
  if (moves && rule.mode === "allow" && rule.when?.folder === undefined) return noMatch
  return action.crowd === true ? matchAtLeast("ask") : match
}

const rank = (key: WorkspaceConditionKey, when: WorkspaceConditions): number =>
  // An address is narrower than its domain.
  when[key] !== undefined || (key === "recipientDomain" && when.recipient !== undefined) ? Number.POSITIVE_INFINITY : -1

/** The Google Workspace vocabulary for the evaluator. A rule has no scope apart from its conditions. */
export const workspacePolicyRules: PolicyRules<WorkspaceRuleAction, WorkspaceRule, WorkspacePolicy, WorkspaceTargetKind> = {
  actionNames: workspaceActionNames,
  meta,
  otherAction: workspaceOtherAction,
  scopeRank: () => -1,
  conditionRanks: (rule) => workspaceConditionKeys.map((key) => rank(key, rule.when ?? {})),
  matchRule,
}

/** `workspacePolicyRules` over classified actions, as the gate module takes it. */
export const workspaceModuleRules: PolicyRules<WorkspaceAction, WorkspaceRule, WorkspacePolicy, WorkspaceTargetKind> = { ...workspacePolicyRules }

export type WorkspaceActionDecision = ActionDecisionOf<WorkspaceAction, WorkspaceTargetKind>
export type WorkspaceDecision = DecisionOf<WorkspaceAction, WorkspaceTargetKind>

export const evaluateWorkspace = (
  policy: WorkspacePolicy,
  request: { readonly agentId: string; readonly actions: ReadonlyArray<WorkspaceAction> },
): WorkspaceDecision => evaluateWith(workspaceModuleRules, policy, request)

export const workspaceGrantCapFor = (policy: Pick<WorkspacePolicy, "grantCaps">, action: WorkspaceActionName): GrantCap => grantCapForWith(meta, policy, action)

/** The policy before the first signed version: each unlocked action's default mode, and events without guests allowed on the primary calendar. */
export const workspaceDefaultPolicy: WorkspacePolicy = {
  rules: [
    ...workspaceActionNames.filter((name) => !workspaceActions[name].locked).map((name): WorkspaceRule => ({ action: name, mode: workspaceActions[name].defaultMode })),
    { action: "event.write", when: { calendar: "primary" }, mode: "allow" },
  ],
  grantCaps: [],
  internalDomains: [],
}

/** The domain the policy page suggests as internal: the account's own. */
export const workspaceSuggestedDomain = (account: string): string | undefined =>
  Result.getOrUndefined(Schema.decodeUnknownResult(WorkspaceDomain)(workspaceDomainOf(account)))
