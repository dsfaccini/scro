/**
 * The SSH gate's policy, diff and proposal edits.
 *
 * A rule is `{action, target?, user?, when?: {agent?}, mode}`: `target` is a
 * glob on the SSH target's id and `user` one on the remote user. No rule may
 * `allow`: the proxy process signs a login only for a passkey assertion it
 * verified, so a standing allow would promise what it refuses. A grant covers
 * repeated logins instead.
 */
import { Result, Schema } from "effect"
import { CredentialId } from "../credential"
import { type GateEditGuideOf, ruleEditGuide } from "../gate-agent-api"
import type { PolicyChangePresentation } from "../gate-module"
import { capWithin, GrantCap } from "../grant"
import { GrantDurations } from "../grant-durations"
import { revealInvisible } from "../intent-schema"
import { lowerRuleAndGrantCapPolicy, sameCanonical } from "../lower-policy"
import { Mode } from "../mode"
import { Glob, globMatches, globRank, sampleGlobCells } from "../pattern"
import {
  actionPatternSchema,
  type DecisionOf,
  evaluateActionWorkWith,
  evaluateWith,
  grantCapForWith,
  grantCapsIssue,
  fromBoolean,
  type PolicyRules,
  raisedGrantCapIssue,
} from "../policy"
import { EditConflict } from "../proposal"
import { boundText, renderBounds } from "../render-model"
import { agentDimension, makeShadowChecker } from "../shadow"
import { isSshHighImpact, type SshActionName, sshActionNames, sshActions } from "./actions"
import {
  SshApproverRequirement,
  sshApproverRequirements,
  sshApproverText,
  SshPeerHintVisibility,
  sshPeerHintVisibilities,
} from "./approver"
import type { SshCallAction, SshTargetKind } from "./classify"

const meta = (action: SshActionName) => sshActions[action]

export const SshActionNameSchema = Schema.Literals(sshActionNames)

export const SshRule = Schema.Struct({
  action: actionPatternSchema(sshActionNames, "ssh.connect_unknown_host"),
  /** An SSH target's id; absent: any server. */
  target: Schema.optionalKey(Glob),
  /** The user on the server; absent: any user. */
  user: Schema.optionalKey(Glob),
  when: Schema.optionalKey(Schema.Struct({ agent: Schema.optionalKey(Glob) })),
  mode: Mode,
}).check(
  Schema.makeFilter((rule) =>
    rule.action.includes(":")
      ? "an SSH action names no operation"
      : rule.mode === "allow"
        ? "no rule can allow an SSH login; use ask, and allow repeated logins with a grant when you approve one"
        : undefined,
  ),
)
export type SshRule = typeof SshRule.Type

export const SshGrantCapOverride = Schema.Struct({ action: SshActionNameSchema, cap: GrantCap })

export const SshPolicy = Schema.Struct({
  rules: Schema.Array(SshRule),
  grantCaps: Schema.Array(SshGrantCapOverride),
  /** What every login asks of its approver; an SSH target can ask for more. Owner-only. */
  approverRequirement: SshApproverRequirement,
  /** How much the approval page shows of the command the client's machine reports. Owner-only. */
  peerHintVisibility: SshPeerHintVisibility,
  /** The minutes the approval page offers for a grant. Absent: `defaultGrantDurations`. Owner-only. */
  grantDurations: Schema.optionalKey(GrantDurations),
}).check(Schema.makeFilter((policy) => grantCapsIssue(meta, policy.grantCaps)))
export type SshPolicy = typeof SshPolicy.Type

export const sshDefaultPolicy: SshPolicy = {
  rules: sshActionNames.map((action): SshRule => ({ action, mode: sshActions[action].defaultMode })),
  grantCaps: [],
  approverRequirement: "ios_if_paired",
  peerHintVisibility: "command_only",
}

export const SshCredential = Schema.Struct({ id: CredentialId })
export type SshCredential = typeof SshCredential.Type

const rank = (pattern: string | undefined): number => (pattern === undefined ? -1 : globRank(pattern))

export const sshPolicyRules: PolicyRules<SshCallAction, SshRule, SshPolicy, SshTargetKind> = {
  actionNames: sshActionNames,
  meta,
  otherAction: "ssh.connect_unknown_host",
  scopeRank: (rule) => rank(rule.target),
  conditionRanks: (rule) => [rank(rule.user)],
  matchRule: (_policy, rule, action) =>
    fromBoolean(
      (rule.target === undefined || globMatches(rule.target, action.targetId)) &&
        (rule.user === undefined || globMatches(rule.user, action.remoteUser)),
    ),
}

export type SshDecision = DecisionOf<SshCallAction, SshTargetKind>

export const evaluateSsh = (policy: SshPolicy, request: { readonly agentId: string; readonly action: SshCallAction }): SshDecision =>
  evaluateWith(sshPolicyRules, policy, { agentId: request.agentId, actions: [request.action] })

// --- Rule text and diff ------------------------------------------------------

interface SshWhere {
  readonly target?: string | undefined
  readonly user?: string | undefined
  readonly agent?: string | undefined
}

const whereText = ({ target, user, agent }: SshWhere): string =>
  revealInvisible(
    [
      ...(target === undefined ? [] : [`on target ${target}`]),
      ...(user === undefined ? [] : [`as user ${user}`]),
      ...(agent === undefined ? [] : [`asked from ${agent}`]),
    ].join(", "),
  )

const withWhere = (text: string, where: SshWhere): string => {
  const at = whereText(where)
  return at === "" ? text : `${text} ${at}`
}

export const sshRuleText = (rule: SshRule): string =>
  withWhere(`${rule.mode} ${revealInvisible(rule.action)}`, { ...rule, agent: rule.when?.agent })

export interface SshChangeLine {
  readonly text: string
  readonly loosens: boolean
  /** The action whose mode a line changes. */
  readonly action?: SshActionName
}

export interface SshPolicyDiff {
  readonly lines: ReadonlyArray<SshChangeLine>
  /** The mode comparison ran past its budget: the change counts as loosening. */
  readonly tooLargeToCompare: boolean
}

/** The most rule evaluations one comparison spends. */
const maxDiffWork = 250_000

const strictness: Record<Mode, number> = { allow: 0, ask: 1, deny: 2 }

const sampleCall = (action: SshActionName, targetId: string, remoteUser: string): SshCallAction => ({
  action,
  unresolved: [],
  targetId,
  targetLabel: targetId,
  environment: "",
  remoteUser,
  hostKeyFingerprint: "",
  keyAlgorithm: "",
  credentialId: "",
  approverRequirement: "ios_if_paired",
  phonePaired: false,
  dataSha256: "",
  requestCommitment: "",
  facts: [],
})

const named = (values: ReadonlyArray<string | undefined>): ReadonlyArray<string> => values.flatMap((v) => (v === undefined ? [] : [v]))

const modeLines = (before: SshPolicy, after: SshPolicy, work: number): ReadonlyArray<SshChangeLine> | undefined => {
  const rules = [...before.rules, ...after.rules]
  const targets = sampleGlobCells(named(rules.map((r) => r.target)))
  const users = sampleGlobCells(named(rules.map((r) => r.user)))
  const agents = sampleGlobCells(named(rules.map((r) => r.when?.agent)), { caseFold: true })
  if (targets === undefined || users === undefined || agents === undefined) return undefined
  if (targets.length * users.length * agents.length * sshActionNames.length * Math.max(1, rules.length) > work) return undefined
  const lines: Array<SshChangeLine> = []
  for (const action of sshActionNames) {
    for (const target of targets) {
      for (const user of users) {
        for (const agent of agents) {
          const call = sampleCall(action, target.value, user.value)
          const was = evaluateActionWorkWith(sshPolicyRules, before, agent.value, call).decision.mode
          const is = evaluateActionWorkWith(sshPolicyRules, after, agent.value, call).decision.mode
          if (was === is) continue
          const label = (cell: { readonly label: string; readonly isOther?: true }) => (cell.isOther === true ? undefined : cell.label)
          const name = withWhere(action, { target: label(target), user: label(user), agent: label(agent) })
          lines.push({ text: `${name}: ${was} → ${is}`, loosens: strictness[is] < strictness[was], action })
        }
      }
    }
  }
  return lines
}

const capText = (cap: GrantCap): string => (cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`)

const peerHintText: Readonly<Record<SshPeerHintVisibility, string>> = {
  hidden: "nothing",
  command_only: "its name",
  redacted_argv: "its name and redacted arguments",
}

export const sshPolicyDiff = (before: SshPolicy, after: SshPolicy, work: number = maxDiffWork): SshPolicyDiff => {
  const modes = modeLines(before, after, work)
  const caps = sshActionNames.flatMap((action): ReadonlyArray<SshChangeLine> => {
    const was = grantCapForWith(meta, before, action)
    const is = grantCapForWith(meta, after, action)
    return capText(was) === capText(is) ? [] : [{ text: `grant cap for ${action}: ${capText(was)} → ${capText(is)}`, loosens: !capWithin(is, was) }]
  })
  const approver: ReadonlyArray<SshChangeLine> =
    before.approverRequirement === after.approverRequirement
      ? []
      : [
          {
            text: `who may approve: ${sshApproverText[before.approverRequirement]} → ${sshApproverText[after.approverRequirement]}`,
            loosens: sshApproverRequirements.indexOf(after.approverRequirement) < sshApproverRequirements.indexOf(before.approverRequirement),
          },
        ]
  const hint: ReadonlyArray<SshChangeLine> =
    before.peerHintVisibility === after.peerHintVisibility
      ? []
      : [
          {
            text: `shown of the client's command: ${peerHintText[before.peerHintVisibility]} → ${peerHintText[after.peerHintVisibility]}`,
            loosens: sshPeerHintVisibilities.indexOf(after.peerHintVisibility) > sshPeerHintVisibilities.indexOf(before.peerHintVisibility),
          },
        ]
  return {
    lines: [...approver, ...(modes ?? []), ...caps, ...hint].toSorted((a, b) => Number(b.loosens) - Number(a.loosens)),
    tooLargeToCompare: modes === undefined,
  }
}

export const sshDiffLoosens = (diff: SshPolicyDiff): boolean => diff.tooLargeToCompare || diff.lines.some((line) => line.loosens)

export const sshAgentProposalIssue = (
  before: SshPolicy,
  after: SshPolicy,
): { readonly _tag: "HighImpact"; readonly kind: "allow" | "grant-cap"; readonly change: string } | { readonly _tag: "TooLarge" } | undefined => {
  const raised = raisedGrantCapIssue(sshActionNames, meta, before, after)
  if (raised !== undefined) return { _tag: "HighImpact", kind: "grant-cap", change: raised }
  const diff = sshPolicyDiff(before, after)
  if (diff.tooLargeToCompare) return { _tag: "TooLarge" }
  const risky = diff.lines.find((line) => line.loosens && line.action !== undefined && isSshHighImpact(line.action))
  return risky === undefined ? undefined : { _tag: "HighImpact", kind: "allow", change: risky.text }
}

export const sshPolicyChangePresentation = (before: SshPolicy, after: SshPolicy): PolicyChangePresentation => {
  const diff = sshPolicyDiff(before, after)
  const loosening = diff.lines.filter((line) => line.loosens)
  const shown = loosening.slice(0, renderBounds.loosening).map((line) => boundText(line.text, renderBounds.text))
  return {
    summary: {
      loosens: sshDiffLoosens(diff),
      too_large: diff.tooLargeToCompare,
      loosening: shown,
      loosening_omitted: loosening.length - shown.length,
      tightening_count: diff.lines.length - loosening.length,
    },
    loopholes: [],
    ruleWarnings: [],
  }
}

// --- Proposals ---------------------------------------------------------------

export const SshPolicyEdit = Schema.Union([
  Schema.TaggedStruct("AddRule", { rule: SshRule }),
  Schema.TaggedStruct("RemoveRule", { rule: SshRule }),
  Schema.TaggedStruct("SetGrantCap", { override: SshGrantCapOverride }),
  Schema.TaggedStruct("RemoveGrantCap", { action: SshActionNameSchema }),
])
export type SshPolicyEdit = typeof SshPolicyEdit.Type

export const SshProposalChange = Schema.Array(SshPolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))

/** One example of each edit kind, for `GET /v1/agent/actions?gate=ssh`. */
export const sshEditGuide: ReadonlyArray<GateEditGuideOf<SshPolicyEdit>> = ruleEditGuide<SshPolicyEdit>({
  gate: "ssh",
  scope: "target is an SSH target's id and user the user on the server, each an exact value, prefix* or *; no rule can allow a login, so mode is ask or deny",
  addRule: { _tag: "AddRule", rule: { action: "ssh.connect", target: "prod-*", mode: "deny" } },
  removeRule: { _tag: "RemoveRule", rule: { action: "ssh.connect", target: "prod-*", mode: "deny" } },
  setGrantCap: { _tag: "SetGrantCap", override: { action: "ssh.connect", cap: { minutes: 60, uses: 20 } } },
  removeGrantCap: { _tag: "RemoveGrantCap", action: "ssh.connect" },
})

export const applySshEdits = (policy: SshPolicy, edits: ReadonlyArray<SshPolicyEdit>): Result.Result<SshPolicy, EditConflict> => {
  const rules = [...policy.rules]
  let grantCaps = [...policy.grantCaps]
  for (const [index, edit] of edits.entries()) {
    const conflict = (message: string) => Result.fail(new EditConflict({ edit: index, message }))
    switch (edit._tag) {
      case "AddRule":
        if (rules.some((r) => sameCanonical(r, edit.rule))) return conflict("the rule is already in the policy")
        rules.push(edit.rule)
        break
      case "RemoveRule": {
        const i = rules.findIndex((r) => sameCanonical(r, edit.rule))
        if (i < 0) return conflict("the rule is not in the policy")
        rules.splice(i, 1)
        break
      }
      case "SetGrantCap":
        grantCaps = [...grantCaps.filter((o) => o.action !== edit.override.action), edit.override]
        break
      case "RemoveGrantCap":
        if (!grantCaps.some((o) => o.action === edit.action)) return conflict(`the grant cap override for ${edit.action} is not in the policy`)
        grantCaps = grantCaps.filter((o) => o.action !== edit.action)
        break
    }
  }
  return Result.mapError(
    Schema.decodeUnknownResult(SshPolicy)({ ...policy, rules, grantCaps }),
    (error) => new EditConflict({ edit: null, message: error.message }),
  )
}

export const lowerSshDesiredPolicy = (base: SshPolicy, desired: SshPolicy): Result.Result<ReadonlyArray<SshPolicyEdit>, string> =>
  lowerRuleAndGrantCapPolicy(base, desired, [
    { name: "approverRequirement", base: base.approverRequirement, desired: desired.approverRequirement },
    { name: "peerHintVisibility", base: base.peerHintVisibility, desired: desired.peerHintVisibility },
  ])

export const sshEditText = (edit: SshPolicyEdit): string => {
  switch (edit._tag) {
    case "AddRule":
    case "RemoveRule":
      return `${edit._tag} ${sshRuleText(edit.rule)}`
    case "SetGrantCap":
      return `SetGrantCap ${edit.override.action} ${capText(edit.override.cap)}`
    case "RemoveGrantCap":
      return `RemoveGrantCap ${edit.action}`
  }
}

/** The indexes of the edits that change no decision. */
export const sshEditsWithoutEffect = (policy: SshPolicy, edits: ReadonlyArray<SshPolicyEdit>): ReadonlyArray<number> => {
  const out: Array<number> = []
  let current = policy
  for (const [index, edit] of edits.entries()) {
    const next = applySshEdits(current, [edit])
    if (Result.isFailure(next)) continue
    const diff = sshPolicyDiff(current, next.success)
    if (!diff.tooLargeToCompare && diff.lines.length === 0) out.push(index)
    current = next.success
  }
  return out
}

const shadows = makeShadowChecker(
  sshPolicyRules,
  [
    { field: "target", read: (r) => r.target, rankIndex: 1 },
    agentDimension<SshRule>(),
    { field: "user", read: (r) => r.user, rankIndex: 3 },
  ],
  sshRuleText,
)

export const sshShadowWarnings = shadows.shadowWarnings
export const sshShadowedAddedRules = shadows.shadowedAddedRules
