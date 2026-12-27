/**
 * The agent API's replies for a gate other than GitHub's, whose replies are
 * in `./github/agent-api.ts`: `GET /v1/agent/actions?gate=<id>`, each action
 * of the gate and one example of each edit kind its proposals take, and
 * `GET /v1/agent/policy?gate=<id>`, its policy in force.
 */
import { Schema } from "effect"
import { GrantCap } from "./grant"
import { ShadowWarning } from "./shadow"

/** One action of the gate as an agent writes a proposal for it. */
export const GateActionView = Schema.Struct({
  name: Schema.String,
  description: Schema.String,
  locked: Schema.Boolean,
  /** An allow of it must be proposed alone and requires the person's red confirmation before signing. */
  highImpact: Schema.Boolean,
  /** The cap in force: the built-in cap, tightened by the policy. */
  grantCap: GrantCap,
  /** The cap a `SetGrantCap` edit may not exceed (owner may raise up to 24 h ceiling on policy page). */
  builtInGrantCap: GrantCap,
  /** One-sentence reason recorded beside `grantCap`. */
  capReason: Schema.optionalKey(Schema.String),
  /** The conditions a rule's `when` may name for it, besides `agent`. */
  conditions: Schema.Array(Schema.String),
})
export type GateActionView = typeof GateActionView.Type

/** One edit kind: what it does, and an edit of that kind as an agent writes it. */
export const GateEditGuide = Schema.Struct({ kind: Schema.String, summary: Schema.String, example: Schema.Unknown })

/** An edit guide whose example is typed by the gate's edit. */
export interface GateEditGuideOf<E> {
  readonly kind: string
  readonly summary: string
  readonly example: E
}

export const GateActionsReply = Schema.Struct({
  gate: Schema.String,
  policyVersion: Schema.NullOr(Schema.Int),
  actions: Schema.Array(GateActionView),
  edits: Schema.Array(GateEditGuide),
})
export type GateActionsReply = typeof GateActionsReply.Type

/**
 * The four edit kinds a gate's proposals take when its policy is rules and
 * grant caps, as every gate's but GitHub's is. `scope` names the rule's
 * target keys and the values each takes.
 */
export const ruleEditGuide = <E>(input: {
  readonly gate: string
  readonly scope: string
  readonly addRule: E
  readonly removeRule: E
  readonly setGrantCap: E
  readonly removeGrantCap: E
}): ReadonlyArray<GateEditGuideOf<E>> => [
  {
    kind: "AddRule",
    summary: `add a rule: action is an action name, a pattern with * for one segment, or *; ${input.scope}; a target key left out matches any; when holds optional conditions: agent, a machine name glob, and the ones scro policy actions --gate ${input.gate} --json lists for the action; mode is allow, ask or deny (an allow of a highImpact action must be proposed alone and requires red confirmation)`,
    example: input.addRule,
  },
  {
    kind: "RemoveRule",
    summary: `remove a rule, written exactly as scro policy show --gate ${input.gate} --json prints it`,
    example: input.removeRule,
  },
  {
    kind: "SetGrantCap",
    summary: 'set the longest grant the person may give for an action: {"minutes", "uses"} within its builtInGrantCap, or "none" for no grants',
    example: input.setGrantCap,
  },
  { kind: "RemoveGrantCap", summary: "drop an action's cap override, back to its built-in cap", example: input.removeGrantCap },
]

/**
 * A loophole warning (glossary) the policy page shows beside a rule: the
 * rule's index in `policy.rules`, from 0, the action it warns about, the
 * risk, and the narrower alternative, if any, in the person's words.
 */
export const RuleLoophole = Schema.Struct({
  rule: Schema.Int,
  action: Schema.String,
  loophole: Schema.Struct({ risk: Schema.String, narrower: Schema.optionalKey(Schema.String) }),
})
export type RuleLoophole = typeof RuleLoophole.Type

/** The gate's policy in force, read-only, and its rules' loophole and shadow warnings. */
export const GatePolicyReply = Schema.Struct({
  gate: Schema.String,
  version: Schema.NullOr(Schema.Int),
  signedAt: Schema.NullOr(Schema.Number),
  policy: Schema.Unknown,
  loopholes: Schema.Array(RuleLoophole),
  shadowWarnings: Schema.optionalKey(Schema.Array(ShadowWarning)),
})
export type GatePolicyReply = typeof GatePolicyReply.Type
