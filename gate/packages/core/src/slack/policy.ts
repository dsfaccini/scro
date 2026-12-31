/**
 * The Slack gate's policy, diff and proposal edits.
 *
 * A rule is `{action, workspace?, conversation?, when?: {agent?, audience?,
 * broadcast?, token?}, mode}`. It names a conversation by its id, never its
 * name, and otherwise only facts Slack answers at request time, so scro keeps
 * no list of channels. A fact scro could not read fails closed: an `allow`
 * that names it does not match, an `ask` or `deny` does.
 *
 * An `allow` covers a message that notifies a group only when it says
 * `broadcast: true`, and a conversation shared with another company only when
 * it says `audience: external`. An audience scro could not read may be such a
 * one, so it does not match either. The audience part leaves out
 * `message.read`, which sends nothing outside, and `connect.write`, which is
 * about other companies.
 */
import { Result, Schema } from "effect"
import { CredentialId } from "../credential"
import { type GateEditGuideOf, ruleEditGuide } from "../gate-agent-api"
import type { CredentialChoiceOf, PolicyChangePresentation } from "../gate-module"
import { capWithin, GrantCap } from "../grant"
import { GrantDurations } from "../grant-durations"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { agentDimension, makeShadowChecker } from "../shadow"
import { Mode } from "../mode"
import { Glob } from "../pattern"
import {
  type ActionDecisionOf,
  actionPatternMatches,
  actionPatternSchema,
  type DecisionOf,
  evaluateActionWorkWith,
  evaluateWith,
  grantCapForWith,
  grantCapsIssue,
  lockedRuleIssue,
  type Loophole,
  loopholesOf,
  match,
  noMatch,
  type PolicyRules,
  raisedGrantCapIssue,
} from "../policy"
import { EditConflict } from "../proposal"
import { boundText, renderBounds } from "../render-model"
import { isSlackHighImpact, slackActionNames, type SlackActionName, slackActions, slackConditionKeys } from "./actions"
import type { SlackCallAction, SlackTargetKind, SlackTargets } from "./classify"
import { type SlackAudience, slackAudiences, slackTokenKinds } from "./lookups"

export const SlackActionNameSchema = Schema.Literals(slackActionNames)
const otherAction = "write.other"
export const SlackActionPattern = actionPatternSchema(slackActionNames, otherAction)

export const SlackWorkspaceId = Schema.String.check(Schema.isPattern(/^[TE][A-Z0-9]{2,}$/, { message: "expected a workspace ID, such as T0EXAMPLE" }))
export const SlackConversationId = Schema.String.check(
  Schema.isPattern(/^[CDGUW][A-Z0-9]{8,}$/, { message: "expected a conversation's ID, such as C0EXAMPLE1, or a person's, never a name" }),
)
export const SlackAudienceSchema = Schema.Literals(slackAudiences)
export const SlackTokenKindSchema = Schema.Literals(slackTokenKinds)
/** The audiences a rule may name. `unknown` is not one: no rule can stand for what scro could not read. */
const SlackRuleAudience = Schema.Literals(["external", "everyone", "public", "private", "group_dm", "dm"])

export const SlackConditions = Schema.Struct({
  agent: Schema.optionalKey(Glob),
  /** Who sees the conversation. */
  audience: Schema.optionalKey(SlackRuleAudience),
  /** Whether the message notifies a group. */
  broadcast: Schema.optionalKey(Schema.Boolean),
  /** Whose token it is: a bot's or a person's. */
  token: Schema.optionalKey(SlackTokenKindSchema),
})

const meta = (action: SlackActionName) => slackActions[action]

/** Why a rule for one action names a fact scro does not read for it, so it would never match. */
const conditionIssue = (rule: { readonly action: string; readonly workspace?: string; readonly conversation?: string; readonly when?: typeof SlackConditions.Type }): string | undefined => {
  const name = slackActionNames.find((action) => action === rule.action)
  if (name === undefined) return undefined
  const { conditions, locked } = meta(name)
  if (locked) return undefined
  if (name === "read" && (rule.workspace !== undefined || rule.conversation !== undefined)) return "a read rule names no workspace and no conversation"
  const unread = slackConditionKeys.find((key) => rule.when?.[key] !== undefined && !conditions.includes(key))
  return unread === undefined ? undefined : `a rule for ${name} cannot name ${unread}`
}

export const SlackRule = Schema.Struct({
  action: SlackActionPattern,
  workspace: Schema.optionalKey(SlackWorkspaceId),
  /** A conversation's ID, or a person's for the direct message with them. */
  conversation: Schema.optionalKey(SlackConversationId),
  when: Schema.optionalKey(SlackConditions),
  mode: Mode,
}).check(Schema.makeFilter((rule) => lockedRuleIssue(slackActionNames, meta, rule) ?? conditionIssue(rule)))
export type SlackRule = typeof SlackRule.Type

export const SlackGrantCapOverride = Schema.Struct({ action: SlackActionNameSchema, cap: GrantCap })

export const SlackPolicy = Schema.Struct({
  rules: Schema.Array(SlackRule),
  grantCaps: Schema.Array(SlackGrantCapOverride),
  /** The minutes the approval page offers for a grant. Absent: `defaultGrantDurations`. Owner-only. */
  grantDurations: Schema.optionalKey(GrantDurations),
}).check(Schema.makeFilter((policy) => grantCapsIssue(meta, policy.grantCaps)))
export type SlackPolicy = typeof SlackPolicy.Type

export const slackDefaultPolicy: SlackPolicy = {
  rules: [
    ...slackActionNames.map((action): SlackRule => ({ action, mode: slackActions[action].defaultMode })),
    // A bot reads only conversations someone added it to. A user token also reads its owner's private ones.
    { action: "message.read", when: { token: "bot" }, mode: "allow" },
    { action: "message.read", when: { audience: "public" }, mode: "allow" },
    { action: "message.read", when: { audience: "everyone" }, mode: "allow" },
  ],
  grantCaps: [],
}

export const SlackCredential = Schema.Struct({ id: CredentialId })
export type SlackCredential = typeof SlackCredential.Type

export const slackCredentialChoice = (candidates: ReadonlyArray<string>): CredentialChoiceOf<SlackCredential> => {
  const [only, second] = candidates
  return only !== undefined && second === undefined
    ? { _tag: "Chosen", credential: { id: only } }
    : { _tag: "Refused", message: `scro: several Slack credentials fit this call (${candidates.join(", ")}). Send one credential's placeholder as the token.` }
}

// ---------------------------------------------------------------- matching

type Fit = "yes" | "no" | "doubt"

const isPerson = (id: string): boolean => id.startsWith("U") || id.startsWith("W")

const conversationFit = (wanted: string, { action, targets }: SlackCallAction): Fit => {
  const { conversation, person } = targets
  // A read or a search that names no conversation, or a file scro could not read, can reach the one the rule names.
  if (conversation === undefined) return action.startsWith("message.") || targets.audience === "unknown" ? "doubt" : "no"
  if (wanted === conversation || wanted === person) return "yes"
  if (isPerson(wanted)) return conversation.startsWith("D") && person === undefined ? "doubt" : "no"
  // A direct message addressed by its person's id may be the one the rule names by its own.
  return wanted.startsWith("D") && isPerson(conversation) ? "doubt" : "no"
}

const audienceFit = (wanted: SlackAudience, audience: SlackAudience | undefined): Fit =>
  audience === "unknown" ? "doubt" : wanted === audience ? "yes" : "no"

const same = <A>(wanted: A | undefined, have: A | undefined): Fit => (wanted === undefined || wanted === have ? "yes" : have === undefined ? "doubt" : "no")

/** Whether an `allow` rule for `action` must name `external` to reach a conversation shared with another company. */
const namesExternal = (action: SlackActionName): boolean => meta(action).conditions.includes("audience") && action !== "message.read" && action !== "connect.write"

/** How an `allow` that names no audience fits `audience`. */
const unnamedAudienceFit = (audience: SlackAudience | undefined): Fit => (audience === "external" ? "no" : audience === "unknown" ? "doubt" : "yes")

const ruleFits = (rule: SlackRule, action: SlackCallAction): ReadonlyArray<Fit> => {
  const { targets } = action
  const { conditions, locked } = meta(action.action)
  const when = rule.when ?? {}
  // `read` looks up nothing, so a rule that names a workspace is not about it.
  const readsToken = !locked && conditions.includes("token")
  const unread: Fit = "no"
  return [
    rule.workspace !== undefined && !readsToken ? unread : same(rule.workspace, targets.workspace),
    rule.conversation === undefined ? "yes" : conversationFit(rule.conversation, action),
    when.audience !== undefined ? audienceFit(when.audience, targets.audience) : rule.mode === "allow" && namesExternal(action.action) ? unnamedAudienceFit(targets.audience) : "yes",
    when.broadcast === undefined ? (rule.mode === "allow" && targets.broadcast === true ? "no" : "yes") : !conditions.includes("broadcast") ? unread : when.broadcast === (targets.broadcast ?? false) ? "yes" : "no",
    when.token !== undefined && !readsToken ? unread : same(when.token, targets.token),
  ]
}

const present = (value: unknown): number => (value === undefined ? -1 : 0)

export const slackPolicyRules: PolicyRules<SlackCallAction, SlackRule, SlackPolicy, SlackTargetKind> = {
  actionNames: slackActionNames,
  meta,
  otherAction,
  scopeRank: (rule) => (rule.conversation !== undefined ? 2 : 0) + (rule.workspace !== undefined ? 1 : 0),
  conditionRanks: (rule) => [present(rule.when?.audience), present(rule.when?.broadcast), present(rule.when?.token)],
  matchRule: (_policy, rule, action) => {
    const fits = ruleFits(rule, action)
    return fits.includes("no") || (rule.mode === "allow" && fits.includes("doubt")) ? noMatch : match
  },
}

export type SlackActionDecision = ActionDecisionOf<SlackCallAction, SlackTargetKind>
export type SlackDecision = DecisionOf<SlackCallAction, SlackTargetKind>

export const evaluateSlack = (policy: SlackPolicy, request: { readonly agentId: string; readonly actions: ReadonlyArray<SlackCallAction> }): SlackDecision =>
  evaluateWith(slackPolicyRules, policy, request)

export const slackGrantCapFor = (policy: Pick<SlackPolicy, "grantCaps">, action: SlackActionName): GrantCap => grantCapForWith(meta, policy, action)

// ---------------------------------------------------------------- words

/** An audience in the words the approval page uses. */
export const slackAudienceWords: Readonly<Record<SlackAudience, string>> = {
  external: "Shared with another company",
  everyone: "Everyone in the workspace",
  public: "Public channel",
  private: "Private channel",
  group_dm: "Group direct message",
  dm: "Direct message",
  unknown: "scro could not read who sees this",
}

const whileWords: Readonly<Record<SlackAudience, string>> = {
  external: "shared with another company",
  everyone: "the workspace's general channel",
  public: "a public channel",
  private: "a private channel",
  group_dm: "a group direct message",
  dm: "a direct message",
  unknown: "a conversation scro could not read",
}

const scopeText = (rule: SlackRule): string => {
  const when = rule.when ?? {}
  const parts = [
    rule.conversation === undefined ? undefined : `conversation ${rule.conversation}`,
    rule.workspace === undefined ? undefined : `workspace ${rule.workspace}`,
    when.audience === undefined ? undefined : `${when.audience.replace("_", " ")} audience`,
    when.broadcast === undefined ? undefined : when.broadcast ? "broadcasts" : "no broadcasts",
    when.token === undefined ? undefined : `${when.token} token`,
    when.agent === undefined ? undefined : `machine ${when.agent}`,
  ].filter((part) => part !== undefined)
  return parts.length === 0 ? "anywhere" : revealInvisible(parts.join(", "))
}

/** What an `allow` rule leaves out because it does not name it. */
const leftOut = (rule: SlackRule): ReadonlyArray<string> => {
  if (rule.mode !== "allow") return []
  const actions = slackActionNames.filter((action) => !meta(action).locked && actionPatternMatches(otherAction, rule.action, action, undefined))
  return [
    ...(rule.when?.audience === undefined && actions.some(namesExternal) ? ["conversations shared with another company"] : []),
    ...(rule.when?.broadcast === undefined && actions.some((action) => meta(action).conditions.includes("broadcast")) ? ["broadcasts"] : []),
  ]
}

export const slackRuleText = (rule: SlackRule): string => {
  const scope = scopeText(rule)
  const except = leftOut(rule)
  return `${rule.mode} ${revealInvisible(rule.action)}${scope === "anywhere" ? " anywhere" : ` on ${scope}`}${except.length === 0 ? "" : `, except ${except.join(" and ")}`}`
}

/** What an action does, after "may". */
export const slackActionReach: Readonly<Record<SlackActionName, string>> = {
  read: "look up conversations and people",
  "message.read": "read messages and files",
  "message.search": "search every conversation the token reaches",
  "message.post": "post messages and files",
  "message.edit": "edit messages",
  "message.delete": "delete messages",
  "status.write": "add reactions and set statuses, titles and prompts",
  "interaction.respond": "open and update views",
  "content.write": "change canvases, Lists, bookmarks and pins",
  "channel.write": "change the conversation",
  "member.write": "invite and remove people",
  "file.publish": "make public links to files",
  "share.write": "change who can open content",
  "automation.write": "change Slackbot skills and featured workflows",
  "profile.write": "change the profile and presence",
  "socket.open": "open Socket Mode connections",
  "connect.write": "share channels with another company",
  "app.write": "manage Slack apps",
  "credential.mint": "create Slack tokens",
  "write.other": "call the method",
}

/** What a "From now on" rule lets every machine do, after "may"; `where` names its conversation. */
export const slackRuleReach = (rule: SlackRule, where: string | undefined): string => {
  const action = slackActionNames.find((name) => name === rule.action)
  const does = action !== undefined ? slackActionReach[action] : rule.action.startsWith(`${otherAction}:`) ? `call ${rule.action.slice(otherAction.length + 1)}` : `do ${rule.action}`
  const audience = rule.when?.audience
  const isDm = audience === "dm" || (rule.conversation !== undefined && (rule.conversation.startsWith("D") || isPerson(rule.conversation)))
  const prep = isDm ? (rule.action === "message.post" ? "to" : "with") : "in"
  const place =
    rule.conversation !== undefined
      ? ` ${prep} ${where ?? rule.conversation}${audience === undefined ? "" : ` while it is ${whileWords[audience]}`}`
      : audience === "public"
        ? " in any public channel"
        : rule.workspace !== undefined
          ? rule.action === "message.search"
            ? " in this workspace"
            : " in every conversation in this workspace"
          : ""
  const broadcast = rule.when?.broadcast === undefined ? "" : rule.when.broadcast ? " that notify a group" : " that notify no group"
  return revealInvisible(`${does}${broadcast}${place}`)
}

// ---------------------------------------------------------------- diff

export interface SlackModeChange {
  readonly action: SlackActionName
  readonly operation?: string
  /** The requests it changes, in words; empty for all of them. */
  readonly where: string
  readonly before: Mode
  readonly after: Mode
  readonly loosens: boolean
  /** It already is what the action's `narrower` advice asks for. */
  readonly narrow: boolean
}

export interface SlackGrantCapChange {
  readonly action: SlackActionName
  readonly before: GrantCap
  readonly after: GrantCap
  readonly loosens: boolean
}

export interface SlackPolicyDiff {
  readonly modes: ReadonlyArray<SlackModeChange>
  readonly grantCaps: ReadonlyArray<SlackGrantCapChange>
  /** The policies name too many distinct facts to compare every combination. */
  readonly tooLarge: boolean
}

const strictness: Record<Mode, number> = { allow: 0, ask: 1, deny: 2 }

/** The most rule matches one comparison may do. */
const diffWorkLimit = 2_000_000

/** One value of one dimension: how it reads, and what it sets on a sampled request. */
interface Sample {
  readonly text: string
  readonly agent?: string
  readonly operation?: string
  readonly targets?: Partial<SlackTargets>
  /** It stands for the values no rule names. */
  readonly rest?: true
}

const distinct = <A>(values: ReadonlyArray<A | undefined>): ReadonlyArray<A> => [...new Set(values.filter((value) => value !== undefined))]

/** An agent name `pattern` matches and no narrower one of `patterns` does. */
const agentSample = (pattern: string, patterns: ReadonlyArray<string>): string => {
  if (!pattern.endsWith("*")) return pattern
  const prefix = pattern.slice(0, -1)
  const next = [..."abcdefghijklmnopqrstuvwxyz0123456789-_"].find((c) => !patterns.some((p) => p.toLowerCase().startsWith((prefix + c).toLowerCase())))
  return `${prefix}${next ?? "~"}`
}

/** The values of each fact that the rules tell apart, and one that stands for the rest. */
const dimensions = (rules: ReadonlyArray<SlackRule>, action: SlackActionName): ReadonlyArray<ReadonlyArray<Sample>> => {
  const { conditions } = meta(action)
  const agents = distinct(rules.map((rule) => rule.when?.agent)).filter((agent) => agent !== "*")
  const conversations = distinct(rules.map((rule) => rule.conversation))
  const allows = rules.filter((rule) => rule.mode === "allow")
  const leavesOutExternal = namesExternal(action) && allows.some((rule) => rule.when?.audience === undefined)
  const audiences = conditions.includes("audience") ? distinct([...rules.map((rule) => rule.when?.audience), ...(leavesOutExternal ? ["external" as const] : [])]) : []
  const otherAudience = slackAudiences.find((audience) => audience !== "unknown" && !audiences.some((named) => named === audience))
  const operations = action === otherAction ? distinct(rules.map((rule) => (rule.action.startsWith(`${otherAction}:`) ? rule.action.slice(otherAction.length + 1) : undefined))) : []
  const named = <A>(values: ReadonlyArray<A>, sample: (value: A) => Sample, rest: ReadonlyArray<Sample>): ReadonlyArray<Sample> =>
    values.length === 0 ? [{ text: "" }] : [...values.map(sample), ...rest.map((r) => ({ ...r, rest: true as const }))]
  return [
    named(operations, (operation) => ({ text: operation, operation }), [{ text: "other methods" }]),
    named(conversations, (conversation) => ({ text: `conversation ${conversation}`, targets: { conversation, ...(isPerson(conversation) ? { person: conversation } : {}) } }), [{ text: "other conversations", targets: { conversation: "C0OTHER000" } }]),
    named(distinct(rules.map((rule) => rule.workspace)), (workspace) => ({ text: `workspace ${workspace}`, targets: { workspace } }), [{ text: "other workspaces", targets: { workspace: "T0OTHER000" } }]),
    named(audiences, (audience) => ({ text: `${audience.replace("_", " ")} audience`, targets: { audience } }), [
      ...(otherAudience === undefined ? [] : [{ text: audiences.length === 1 && audiences[0] === "external" ? "audiences inside the company" : "other audiences", targets: { audience: otherAudience } }]),
      { text: "an unknown audience", targets: { audience: "unknown" as const } },
    ]),
    conditions.includes("broadcast") && (rules.some((rule) => rule.when?.broadcast !== undefined) || allows.length > 0)
      ? [{ text: "no broadcast", targets: { broadcast: false } }, { text: "broadcasts", targets: { broadcast: true } }]
      : [{ text: "" }],
    conditions.includes("token") && rules.some((rule) => rule.when?.token !== undefined)
      ? [{ text: "a bot token", targets: { token: "bot" } }, { text: "a user token", targets: { token: "user" } }]
      : [{ text: "" }],
    named(agents, (agent) => ({ text: `machine ${agent}`, agent: agentSample(agent, agents) }), [{ text: "other machines" }]),
  ]
}

interface Cell {
  readonly at: ReadonlyArray<number>
  readonly before: Mode
  readonly after: Mode
}

/** Drops each dimension whose values all decide alike, so a change reads as the rule that made it. */
const collapse = (cells: ReadonlyArray<Cell>, size: number): { readonly cells: ReadonlyArray<Cell>; readonly kept: ReadonlyArray<number> } => {
  const kept: Array<number> = []
  let current = cells
  for (let d = 0; d < size; d++) {
    const groups = new Map<string, Cell>()
    let alike = true
    for (const cell of current) {
      const key = cell.at.filter((_, i) => i !== d).join()
      const first = groups.get(key)
      if (first === undefined) groups.set(key, cell)
      else if (first.before !== cell.before || first.after !== cell.after) alike = false
    }
    if (alike) current = [...groups.values()]
    else kept.push(d)
  }
  return { cells: current, kept }
}

/** Whether an allow of only these requests already is what the action's `narrower` advice asks for. */
const isNarrow = (action: SlackActionName, at: { readonly conversation?: string | undefined; readonly audience?: SlackAudience | undefined; readonly broadcast?: boolean | undefined; readonly token?: string | undefined }): boolean => {
  switch (action) {
    case "message.post":
    case "message.edit":
      return at.conversation !== undefined && at.broadcast !== true
    case "message.read":
      return at.conversation !== undefined || at.token === "bot" || at.audience === "public" || at.audience === "everyone"
    case "message.delete":
      return at.conversation !== undefined
    default:
      return false
  }
}

const riskOf = (loophole: Loophole, narrow: boolean): Loophole => (narrow ? { risk: loophole.risk } : loophole)

export const slackPolicyDiff = (before: SlackPolicy, after: SlackPolicy): SlackPolicyDiff => {
  const rules = [...before.rules, ...after.rules]
  const modes: Array<SlackModeChange> = []
  let work = 0
  let tooLarge = false
  for (const action of slackActionNames) {
    if (meta(action).locked) continue
    const relevant = rules.filter((rule) => rule.action.startsWith(`${otherAction}:`) ? action === otherAction : actionPatternMatches(otherAction, rule.action, action, undefined))
    const axes = dimensions(relevant, action)
    const total = axes.reduce((n, samples) => n * samples.length, 1)
    if (work + total * rules.length > diffWorkLimit) {
      tooLarge = true
      break
    }
    const cells = Array.from({ length: total }, (_, index): Cell => {
      let rest = index
      const at = axes.map((samples) => {
        const i = rest % samples.length
        rest = Math.floor(rest / samples.length)
        return i
      })
      const chosen = at.flatMap((i, d) => axes[d]?.[i] ?? [])
      const operation = chosen.find((sample) => sample.operation !== undefined)?.operation
      const targets = chosen.reduce<SlackTargets>((all, sample) => ({ ...all, ...sample.targets }), {
        method: operation ?? "",
        workspace: "T0OTHER000",
        conversation: "C0OTHER000",
        token: "bot",
        ...(meta(action).conditions.includes("audience") ? { audience: "public" as const } : {}),
      })
      const call: SlackCallAction = { action, targets, unresolved: [], ...(action === otherAction ? { operation: operation ?? "other" } : {}) }
      const agent = chosen.find((sample) => sample.agent !== undefined)?.agent ?? "~other"
      const b = evaluateActionWorkWith(slackPolicyRules, before, agent, call)
      const n = evaluateActionWorkWith(slackPolicyRules, after, agent, call)
      work += b.work + n.work
      return { at, before: b.decision.mode, after: n.decision.mode }
    })
    const { cells: distinctCells, kept } = collapse(cells, axes.length)
    for (const cell of distinctCells) {
      if (cell.before === cell.after) continue
      const chosen = kept.flatMap((d) => axes[d]?.[cell.at[d] ?? 0] ?? [])
      const operation = chosen.find((sample) => sample.operation !== undefined)?.operation
      modes.push({
        action,
        ...(operation === undefined ? {} : { operation }),
        where: chosen.filter((sample) => sample.operation === undefined).map((sample) => sample.text).filter((text) => text !== "").join(", "),
        before: cell.before,
        after: cell.after,
        loosens: strictness[cell.after] < strictness[cell.before],
        narrow: isNarrow(action, {
          broadcast: true,
          ...chosen.reduce<Partial<SlackTargets>>((all, sample) => (sample.rest === true ? all : { ...all, ...sample.targets }), {}),
        }),
      })
    }
  }
  modes.sort((x, y) => Number(y.loosens) - Number(x.loosens))
  const grantCaps = slackActionNames.flatMap((action): ReadonlyArray<SlackGrantCapChange> => {
    const b = slackGrantCapFor(before, action)
    const n = slackGrantCapFor(after, action)
    return capWithin(b, n) && capWithin(n, b) ? [] : [{ action, before: b, after: n, loosens: !capWithin(n, b) }]
  })
  return { modes: tooLarge ? [] : modes, grantCaps, tooLarge }
}

/** A comparison too large to make counts as a loosening. */
export const slackDiffLoosens = (diff: SlackPolicyDiff): boolean => diff.tooLarge || diff.modes.some((m) => m.loosens) || diff.grantCaps.some((g) => g.loosens)

const formatCap = (cap: GrantCap): string => (cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`)

const modeChangeText = (m: SlackModeChange): string => `${m.action}${m.operation === undefined ? "" : `:${m.operation}`}${m.where === "" ? "" : ` on ${m.where}`}`

export interface SlackChangeLine {
  readonly text: string
  readonly loosens: boolean
  readonly loopholes: ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }>
}

/** The diff as review lines, loosening first; a loosening to `allow` carries its action's loophole warning. */
export const slackChangeLines = (diff: SlackPolicyDiff): ReadonlyArray<SlackChangeLine> =>
  [
    ...diff.modes.map((m): SlackChangeLine => ({
      text: `${modeChangeText(m)}: ${m.before} → ${m.after}`,
      loosens: m.loosens,
      loopholes: m.loosens && m.after === "allow" ? loopholesOf(slackPolicyRules, m.action).map(({ action, loophole }) => ({ action, loophole: riskOf(loophole, m.narrow) })) : [],
    })),
    ...diff.grantCaps.map((g): SlackChangeLine => ({ text: `grant cap for ${g.action}: ${formatCap(g.before)} → ${formatCap(g.after)}`, loosens: g.loosens, loopholes: [] })),
  ].toSorted((a, b) => Number(b.loosens) - Number(a.loosens))

export type SlackProposalIssue =
  | { readonly _tag: "HighImpact"; readonly kind: "allow" | "grant-cap"; readonly change: string }
  | { readonly _tag: "TooLarge" }

export const slackAgentProposalIssue = (before: SlackPolicy, after: SlackPolicy): SlackProposalIssue | undefined => {
  const raisedCap = raisedGrantCapIssue(slackActionNames, meta, before, after)
  if (raisedCap !== undefined) return { _tag: "HighImpact", kind: "grant-cap", change: raisedCap }
  const diff = slackPolicyDiff(before, after)
  if (diff.tooLarge) return { _tag: "TooLarge" }
  const loosened = diff.modes.find((m) => m.loosens && m.after === "allow" && isSlackHighImpact(m.action))
  return loosened === undefined ? undefined : { _tag: "HighImpact", kind: "allow", change: `${modeChangeText(loosened)} would become allow` }
}

const sameJson = (a: object, b: object): boolean => {
  const x = canonicalJson(a)
  return Result.isSuccess(x) && Result.getOrUndefined(canonicalJson(b)) === x.success
}

/** The loophole warnings beside `rule`: none for a rule that already is what the warning advises. */
export const slackRuleLoopholes = (rule: SlackRule): ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }> =>
  rule.mode !== "allow"
    ? []
    : loopholesOf(slackPolicyRules, rule.action).filter(({ action }) => {
        const name = slackActionNames.find((known) => known === action)
        return name === undefined || !isNarrow(name, { ...rule.when, conversation: rule.conversation })
      })

/** Each allow rule `after` adds that widens nothing but whose action carries a loophole warning. */
export const slackRuleWarnings = (
  before: SlackPolicy,
  after: SlackPolicy,
  diff: SlackPolicyDiff = slackPolicyDiff(before, after),
): ReadonlyArray<{ readonly change: string; readonly loophole: Loophole }> => {
  const warned = new Set<string>(diff.modes.filter((m) => m.loosens && m.after === "allow").map((m) => m.action))
  return after.rules
    .filter((rule) => !before.rules.some((had) => sameJson(had, rule)))
    .flatMap((rule) =>
      slackRuleLoopholes(rule)
        .filter(({ action }) => !warned.has(action))
        .map(({ action, loophole }) => ({ change: `${action} (${slackRuleText(rule)})`, loophole })),
    )
}

export const slackPolicyChangePresentation = (before: SlackPolicy, after: SlackPolicy): PolicyChangePresentation => {
  const diff = slackPolicyDiff(before, after)
  const lines = slackChangeLines(diff)
  const loosening = lines.filter((line) => line.loosens).map((line) => boundText(line.text, renderBounds.text))
  const shown = loosening.slice(0, renderBounds.loosening)
  return {
    summary: {
      loosens: slackDiffLoosens(diff),
      too_large: diff.tooLarge,
      loosening: shown,
      loosening_omitted: loosening.length - shown.length,
      tightening_count: lines.length - loosening.length,
    },
    loopholes: diff.modes.flatMap((m) => {
      const { loophole } = meta(m.action)
      return m.loosens && m.after === "allow" && loophole !== undefined ? [{ change: modeChangeText(m), loophole: riskOf(loophole, m.narrow) }] : []
    }),
    ruleWarnings: slackRuleWarnings(before, after, diff),
  }
}

// ---------------------------------------------------------------- proposals

export const SlackPolicyEdit = Schema.Union([
  Schema.TaggedStruct("AddRule", { rule: SlackRule }),
  Schema.TaggedStruct("RemoveRule", { rule: SlackRule }),
  Schema.TaggedStruct("SetGrantCap", { override: SlackGrantCapOverride }),
  Schema.TaggedStruct("RemoveGrantCap", { action: SlackActionNameSchema }),
])
export type SlackPolicyEdit = typeof SlackPolicyEdit.Type

/** One example of each edit kind, for `GET /v1/agent/actions?gate=slack`; a test checks that each one decodes. */
export const slackEditGuide: ReadonlyArray<GateEditGuideOf<SlackPolicyEdit>> = ruleEditGuide<SlackPolicyEdit>({
  gate: "slack",
  scope:
    "workspace is a workspace ID; conversation is a conversation's ID, or a person's for the direct message with them, never a name; when.audience is external, everyone, public, private, group_dm or dm; when.broadcast says whether the message notifies a group; when.token is bot or user. An allow rule covers broadcasts only with when.broadcast true, and, except for message.read and connect.write, a conversation shared with another company only with when.audience external",
  addRule: {
    _tag: "AddRule",
    rule: { action: "message.post", workspace: "T0EXAMPLE", conversation: "C0EXAMPLE", when: { audience: "public", broadcast: false }, mode: "allow" },
  },
  removeRule: { _tag: "RemoveRule", rule: { action: "status.write", mode: "allow" } },
  setGrantCap: { _tag: "SetGrantCap", override: { action: "message.post", cap: { minutes: 60, uses: 20 } } },
  removeGrantCap: { _tag: "RemoveGrantCap", action: "message.post" },
})

export const SlackProposalChange = Schema.Array(SlackPolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))

export const applySlackEdits = (policy: SlackPolicy, edits: ReadonlyArray<SlackPolicyEdit>): Result.Result<SlackPolicy, EditConflict> => {
  const rules = [...policy.rules]
  let grantCaps = [...policy.grantCaps]
  for (const [index, edit] of edits.entries()) {
    const conflict = (message: string) => Result.fail(new EditConflict({ edit: index, message }))
    switch (edit._tag) {
      case "AddRule":
        if (rules.some((rule) => sameJson(rule, edit.rule))) return conflict("the rule is already in the policy")
        rules.push(edit.rule)
        break
      case "RemoveRule": {
        const i = rules.findIndex((rule) => sameJson(rule, edit.rule))
        if (i < 0) return conflict("the rule is not in the policy")
        rules.splice(i, 1)
        break
      }
      case "SetGrantCap":
        grantCaps = [...grantCaps.filter((o) => o.action !== edit.override.action), edit.override]
        break
      case "RemoveGrantCap": {
        const i = grantCaps.findIndex((o) => o.action === edit.action)
        if (i < 0) return conflict(`the grant cap override for ${edit.action} is not in the policy`)
        grantCaps.splice(i, 1)
        break
      }
    }
  }
  return Result.mapError(Schema.decodeUnknownResult(SlackPolicy)({ ...policy, rules, grantCaps }), (error) => new EditConflict({ edit: null, message: error.message }))
}

export const slackEditText = (edit: SlackPolicyEdit): string => {
  switch (edit._tag) {
    case "AddRule":
    case "RemoveRule":
      return `${edit._tag} ${slackRuleText(edit.rule)}`
    case "SetGrantCap":
      return `SetGrantCap ${edit.override.action} ${formatCap(edit.override.cap)}`
    case "RemoveGrantCap":
      return `RemoveGrantCap ${edit.action}`
  }
}

/** The indexes of the edits after which every request is decided as before them. */
export const slackEditsWithoutEffect = (policy: SlackPolicy, edits: ReadonlyArray<SlackPolicyEdit>): ReadonlyArray<number> => {
  const without: Array<number> = []
  let current = policy
  for (const [index, edit] of edits.entries()) {
    const next = applySlackEdits(current, [edit])
    if (Result.isFailure(next)) continue
    const diff = slackPolicyDiff(current, next.success)
    if (!diff.tooLarge && diff.modes.length === 0 && diff.grantCaps.length === 0) without.push(index)
    current = next.success
  }
  return without
}

const slackShadows = makeShadowChecker(
  slackPolicyRules,
  [
    { field: "workspace", read: (r) => r.workspace, rankIndex: 1, starCoversUndefined: false },
    { field: "conversation", read: (r) => r.conversation, rankIndex: 1, starCoversUndefined: false },
    agentDimension<SlackRule>(),
    { field: "when.audience", read: (r) => r.when?.audience, rankIndex: 3, starCoversUndefined: false },
    { field: "when.broadcast", read: (r) => r.when?.broadcast, rankIndex: 4, starCoversUndefined: false },
    { field: "when.token", read: (r) => r.when?.token, rankIndex: 5, starCoversUndefined: false },
  ],
  slackRuleText,
)

export const slackShadowWarnings = slackShadows.shadowWarnings
export const slackShadowedAddedRules = slackShadows.shadowedAddedRules
