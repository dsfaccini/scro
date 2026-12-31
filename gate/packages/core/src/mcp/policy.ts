/**
 * The MCP gate's policy, 3A schema-pinning evaluation, diff and proposal edits.
 *
 * When a signed `allow` rule pins `when.schemaSha256`, a `tools/call` whose
 * observed `mcp_schema_sha256` differs (or is absent) does NOT match that rule
 * and falls through to `ask`, carrying the schema-drift finding.
 * When `bodyTruncated` is true on a call, evaluation forces `ask` (never
 * `allow`; explicit `deny` stays `deny`).
 */
import { Result, Schema } from "effect"
import { Sha256Hex } from "../authorize-request"
import { CredentialId } from "../credential"
import { type GateEditGuideOf, ruleEditGuide } from "../gate-agent-api"
import type { PolicyChangePresentation } from "../gate-module"
import { capWithin, GrantCap } from "../grant"
import { GrantDurations } from "../grant-durations"
import { canonicalJson } from "../intent"
import { revealInvisible } from "../intent-schema"
import { agentDimension, makeShadowChecker } from "../shadow"
import { Mode } from "../mode"
import { Glob, globMatches, globRank, sampleGlobCells } from "../pattern"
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
  type RuleMatchOf,
  specificityWith,
} from "../policy"
import { EditConflict } from "../proposal"
import { boundText, renderBounds } from "../render-model"
import { type McpActionName, mcpActionNames, mcpActions, isMcpHighImpact } from "./actions"
import type { McpCallAction, McpTargetKind } from "./classify"
import { uriMatches, uriSpellings } from "./uri"

export const McpActionNameSchema = Schema.Literals(mcpActionNames)
export const McpActionPattern = actionPatternSchema(mcpActionNames, "mcp.list")

export const McpConditions = Schema.Struct({
  agent: Schema.optionalKey(Glob),
  schemaSha256: Schema.optionalKey(Sha256Hex),
})
export type McpConditions = typeof McpConditions.Type

const meta = (action: McpActionName) => mcpActions[action]

export const McpRule = Schema.Struct({
  action: McpActionPattern,
  credential: Schema.optionalKey(Glob),
  tool: Schema.optionalKey(Glob),
  uri: Schema.optionalKey(Glob),
  prompt: Schema.optionalKey(Glob),
  when: Schema.optionalKey(McpConditions),
  mode: Mode,
}).check(Schema.makeFilter((rule) => lockedRuleIssue(mcpActionNames, meta, rule)))
export type McpRule = typeof McpRule.Type

export const McpGrantCapOverride = Schema.Struct({ action: McpActionNameSchema, cap: GrantCap })

export const McpPolicy = Schema.Struct({
  rules: Schema.Array(McpRule),
  grantCaps: Schema.Array(McpGrantCapOverride),
  /** The minutes the approval page offers for a grant. Absent: `defaultGrantDurations`. Owner-only. */
  grantDurations: Schema.optionalKey(GrantDurations),
}).check(Schema.makeFilter((policy) => grantCapsIssue(meta, policy.grantCaps)))
export type McpPolicy = typeof McpPolicy.Type

export const mcpDefaultPolicy: McpPolicy = {
  rules: mcpActionNames.map((name): McpRule => ({ action: name, mode: mcpActions[name].defaultMode })),
  grantCaps: [],
}

export const McpCredential = Schema.Struct({ id: CredentialId })
export type McpCredential = typeof McpCredential.Type

export type McpCredentialChoice =
  | { readonly _tag: "Chosen"; readonly credential: McpCredential }
  | { readonly _tag: "Refused"; readonly message: string }

export const mcpCredentialChoice = (candidates: ReadonlyArray<string>): McpCredentialChoice => {
  const [only] = candidates
  return candidates.length === 1 && only !== undefined
    ? { _tag: "Chosen", credential: { id: only } }
    : {
        _tag: "Refused",
        message: `scro: denied an MCP call with several credentials (${candidates.join(", ")}): the proxy process chooses one by its placeholder\nSend the placeholder of one credential.`,
      }
}

const targetMatches = (pattern: string | undefined, value: string | undefined): boolean => {
  if (pattern === undefined || pattern === "*") return true
  if (value === undefined || value === "") return false
  return globMatches(pattern, value)
}

const matchRule = (_policy: McpPolicy, rule: McpRule, action: McpCallAction): RuleMatchOf<McpTargetKind> => {
  if (!targetMatches(rule.credential, action.credential)) return noMatch
  if (!targetMatches(rule.tool, action.tool)) return noMatch
  // A deny or an ask reads the scheme in any case, as a `uriPrefix` grant does, so no spelling slips past one into a grant.
  const uriInAnyCase = rule.mode !== "allow" && rule.uri !== undefined && action.uri !== undefined && uriMatches(rule.uri, action.uri)
  if (!uriInAnyCase && !targetMatches(rule.uri, action.uri)) return noMatch
  if (!targetMatches(rule.prompt, action.prompt)) return noMatch
  if (rule.when?.schemaSha256 !== undefined) {
    if (action.schemaSha256 !== rule.when.schemaSha256) return noMatch
  }
  if ((action.bodyTruncated || (action.trimmedFields?.length ?? 0) > 0) && rule.mode === "allow") return noMatch
  return match
}

const rank = (p: string | undefined) => (p === undefined ? -1 : globRank(p))

export const mcpPolicyRules: PolicyRules<McpCallAction, McpRule, McpPolicy, McpTargetKind> = {
  actionNames: mcpActionNames,
  meta,
  otherAction: "mcp.list",
  scopeRank: (rule) => Math.max(rank(rule.tool), rank(rule.uri), rank(rule.prompt), rank(rule.credential)),
  conditionRanks: (rule) => [rule.when?.schemaSha256 === undefined ? -1 : 1000],
  matchRule,
}

export type McpActionDecision = ActionDecisionOf<McpCallAction, McpTargetKind>
export type McpDecision = DecisionOf<McpCallAction, McpTargetKind>

/**
 * Detects `3A` schema drift: a signed `allow` rule with `when.schemaSha256`
 * existed for this `(agent, credential, tool)` call, but the observed
 * `mcp_schema_sha256` did not match it.
 */
export const hasMcpSchemaDrift = (policy: McpPolicy, agentId: string, action: McpCallAction): boolean => {
  if (action.action !== "mcp.tool_call" || action.tool === undefined) return false
  return policy.rules.some(
    (rule) =>
      rule.mode === "allow" &&
      (rule.action === "mcp.tool_call" || rule.action === "*") &&
      rule.when?.schemaSha256 !== undefined &&
      targetMatches(rule.when.agent, agentId) &&
      targetMatches(rule.credential, action.credential) &&
      targetMatches(rule.tool, action.tool) &&
      action.schemaSha256 !== rule.when.schemaSha256,
  )
}

export const evaluateMcp = (
  policy: McpPolicy,
  request: { readonly agentId: string; readonly actions: ReadonlyArray<McpCallAction> },
): McpDecision => {
  const base = evaluateWith(mcpPolicyRules, policy, request)
  const actions = base.actions.map((entry): McpActionDecision => {
    if ((entry.action.bodyTruncated || (entry.action.trimmedFields?.length ?? 0) > 0) && entry.mode === "allow") {
      return {
        ...entry,
        mode: "ask",
      }
    }
    return entry
  })
  const overallMode = actions.some((a) => a.mode === "deny") ? "deny" : actions.some((a) => a.mode === "ask") ? "ask" : "allow"
  return { mode: overallMode, actions }
}

export const mcpGrantCapFor = (policy: Pick<McpPolicy, "grantCaps">, action: McpActionName): GrantCap =>
  grantCapForWith(meta, policy, action)

export const mcpRuleSpecificity = (rule: McpRule) => specificityWith(mcpPolicyRules, rule)

/** Returns `policy` with a wildcard `allow` rule for all tool calls on `credentialId` (2A store choice). */
export const mcpAllowAllPolicy = (policy: McpPolicy, credentialId: string): McpPolicy => {
  const rule: McpRule = { action: "mcp.tool_call", credential: credentialId, mode: "allow" }
  if (policy.rules.some((r) => sameJson(r, rule))) return policy
  return { ...policy, rules: [...policy.rules, rule] }
}

// --- Rule text & diff --------------------------------------------------------

const scopeText = (rule: McpRule): string => {
  const parts = [
    ...(rule.credential === undefined ? [] : [`server ${rule.credential}`]),
    ...(rule.tool === undefined ? [] : [`tool ${rule.tool}`]),
    ...(rule.uri === undefined ? [] : [`uri ${rule.uri}`]),
    ...(rule.prompt === undefined ? [] : [`prompt ${rule.prompt}`]),
    ...(rule.when?.agent === undefined ? [] : [`machine ${rule.when.agent}`]),
    ...(rule.when?.schemaSha256 === undefined ? [] : [`schema ${rule.when.schemaSha256.slice(0, 12)}`]),
  ]
  return parts.length === 0 ? "any MCP target" : revealInvisible(parts.join(", "))
}

export const mcpRuleText = (rule: McpRule): string => `${rule.mode} ${revealInvisible(rule.action)} on ${scopeText(rule)}`

export const mcpRuleReach = (rule: McpRule): string => {
  if (rule.action === "mcp.tool_call" && rule.tool !== undefined) {
    const pinned = rule.when?.schemaSha256 !== undefined ? " (schema-pinned)" : " (any schema)"
    const srv = rule.credential === undefined ? "" : ` on ${rule.credential}`
    return revealInvisible(`call tool ${rule.tool}${srv}${pinned}`)
  }
  if (rule.action === "mcp.resource_read" && rule.uri !== undefined) {
    const srv = rule.credential === undefined ? "" : ` on ${rule.credential}`
    const verb = rule.uri.includes("*") ? "read resources matching" : "read resource"
    return revealInvisible(`${verb} ${rule.uri}${srv}`)
  }
  if (rule.action === "mcp.prompt_get" && rule.prompt !== undefined) {
    const srv = rule.credential === undefined ? "" : ` on ${rule.credential}`
    return revealInvisible(`get prompt ${rule.prompt}${srv}`)
  }
  return revealInvisible(`do ${rule.action} on ${scopeText(rule)}`)
}

export interface McpModeChange {
  readonly action: McpActionName
  readonly credential: string
  readonly target: string
  readonly agent: string
  readonly before: Mode
  readonly after: Mode
  readonly loosens: boolean
}

export interface McpGrantCapChange {
  readonly action: McpActionName
  readonly before: GrantCap
  readonly after: GrantCap
  readonly loosens: boolean
}

export const maxMcpDiffWork = 250_000

export interface McpPolicyDiff {
  readonly modes: ReadonlyArray<McpModeChange>
  readonly tooLargeToCompare: boolean
  readonly grantCaps: ReadonlyArray<McpGrantCapChange>
}

const strictness: Record<Mode, number> = { allow: 0, ask: 1, deny: 2 }

const ruleKey = (rule: McpRule): string => Result.getOrElse(canonicalJson(rule), () => JSON.stringify(rule))

const ruleCounts = (rules: ReadonlyArray<McpRule>): Map<string, number> => {
  const m = new Map<string, number>()
  for (const r of rules) m.set(ruleKey(r), (m.get(ruleKey(r)) ?? 0) + 1)
  return m
}

const rulesDiffer = (a: ReadonlyArray<McpRule>, b: ReadonlyArray<McpRule>): boolean => {
  const ca = ruleCounts(a)
  const cb = ruleCounts(b)
  if (ca.size !== cb.size) return true
  for (const [k, n] of ca) {
    if (cb.get(k) !== n) return true
  }
  return false
}

export const mcpPolicyDiff = (before: McpPolicy, after: McpPolicy, work: number = maxMcpDiffWork): McpPolicyDiff => {
  const grantCaps: Array<McpGrantCapChange> = []
  for (const action of mcpActionNames) {
    const b = mcpGrantCapFor(before, action)
    const n = mcpGrantCapFor(after, action)
    const same = b === n || (b !== "none" && n !== "none" && b.minutes === n.minutes && b.uses === n.uses)
    if (!same) grantCaps.push({ action, before: b, after: n, loosens: !capWithin(n, b) })
  }

  let left = work
  const modes: Array<McpModeChange> = []
  const seenModes = new Set<string>()
  let tooLargeToCompare = false

  outer: for (const action of mcpActionNames) {
    const matches = (r: McpRule) =>
      actionPatternMatches("mcp.list", r.action, action, undefined) ||
      (action === "mcp.list" && r.action.startsWith("mcp.list:"))
    const was = before.rules.filter(matches)
    const now = after.rules.filter(matches)
    if (!rulesDiffer(was, now)) continue
    const relevant = [...was, ...now]
    const creds = sampleGlobCells(relevant.flatMap((r) => (r.credential === undefined ? [] : [r.credential])))
    const targets =
      action === "mcp.tool_call"
        ? sampleGlobCells(relevant.flatMap((r) => (r.tool === undefined ? [] : [r.tool])))
        : action === "mcp.resource_read"
          ? sampleGlobCells(uriSpellings(relevant.flatMap((r) => (r.uri === undefined ? [] : [r.uri]))))
          : action === "mcp.prompt_get"
            ? sampleGlobCells(relevant.flatMap((r) => (r.prompt === undefined ? [] : [r.prompt])))
            : [{ label: "(any)", value: "" }]
    const agents = sampleGlobCells(
      relevant.flatMap((r) => (r.when?.agent === undefined ? [] : [r.when.agent])),
      { caseFold: true },
    )
    if (creds === undefined || targets === undefined || agents === undefined) {
      tooLargeToCompare = true
      break outer
    }
    const distinctSchemas = [...new Set(relevant.flatMap((r) => (r.when?.schemaSha256 === undefined ? [] : [r.when.schemaSha256])))]
    const schemaSha256s: ReadonlyArray<string | undefined> = [undefined, ...distinctSchemas]
    const distinctOps =
      action === "mcp.list"
        ? [...new Set(relevant.flatMap((r) => (r.action.startsWith("mcp.list:") ? [r.action.slice("mcp.list:".length)] : [])))]
        : []
    const ops: ReadonlyArray<{ readonly label: string; readonly value: string | undefined }> = [
      { label: distinctOps.length > 0 ? "(other)" : "(any)", value: undefined },
      ...distinctOps.map((op) => ({ label: op, value: op })),
    ]
    for (const c of creds) {
      for (const t of targets) {
        for (const a of agents) {
          for (const op of ops) {
            for (const schemaSha256 of schemaSha256s) {
              left -= 1
              if (left < 0) {
                tooLargeToCompare = true
                break outer
              }
              const call: McpCallAction = {
                action,
                ...(op.value === undefined ? {} : { operation: op.value }),
                targets: {
                  credential: c.value,
                  ...(action === "mcp.tool_call" && t.value !== "" ? { tool: t.value } : {}),
                  ...(action === "mcp.resource_read" && t.value !== "" ? { uri: t.value } : {}),
                  ...(action === "mcp.prompt_get" && t.value !== "" ? { prompt: t.value } : {}),
                },
                unresolved: [],
                credential: c.value,
                serverOrigin: "mcp.example",
                method: action,
                ...(action === "mcp.tool_call" && t.value !== "" ? { tool: t.value } : {}),
                ...(action === "mcp.resource_read" && t.value !== "" ? { uri: t.value } : {}),
                ...(action === "mcp.prompt_get" && t.value !== "" ? { prompt: t.value } : {}),
                ...(schemaSha256 === undefined ? {} : { schemaSha256 }),
                bodyTruncated: false,
                scalarArgs: [],
                omittedArgs: [],
              }
              const b = evaluateActionWorkWith(mcpPolicyRules, before, a.value, call)
              const n = evaluateActionWorkWith(mcpPolicyRules, after, a.value, call)
              left -= b.work + n.work
              if (left < 0) {
                tooLargeToCompare = true
                break outer
              }
              if (b.decision.mode !== n.decision.mode) {
                const target = op.value !== undefined ? `${action}:${op.value}` : t.label
                const key = `${action}\0${c.label}\0${target}\0${a.label}\0${b.decision.mode}\0${n.decision.mode}`
                if (!seenModes.has(key)) {
                  seenModes.add(key)
                  modes.push({
                    action,
                    credential: c.label,
                    target,
                    agent: a.label,
                    before: b.decision.mode,
                    after: n.decision.mode,
                    loosens: strictness[n.decision.mode] < strictness[b.decision.mode],
                  })
                }
              }
            }
          }
        }
      }
    }
  }
  if (tooLargeToCompare) return { modes: [], tooLargeToCompare: true, grantCaps }
  modes.sort((x, y) => Number(y.loosens) - Number(x.loosens))
  return { modes, tooLargeToCompare: false, grantCaps }
}

export const mcpDiffLoosens = (diff: McpPolicyDiff): boolean =>
  diff.tooLargeToCompare || diff.modes.some((m) => m.loosens) || diff.grantCaps.some((g) => g.loosens)

const formatCap = (cap: GrantCap): string => (cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`)

export const mcpChangeLines = (
  diff: McpPolicyDiff,
): ReadonlyArray<{ readonly text: string; readonly loosens: boolean; readonly loopholes: ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }> }> =>
  [
    ...diff.modes.map((m) => {
      const where = [
        m.credential === "(other)" ? "other servers" : `server ${m.credential}`,
        ...(m.target === "(other)" || m.target === "(any)" ? [] : [m.target]),
        ...(m.agent === "(other)" ? [] : [`machine ${m.agent}`]),
      ].join(", ")
      return {
        text: `${m.action} on ${where}: ${m.before} → ${m.after}`,
        loosens: m.loosens,
        loopholes: m.loosens && m.after === "allow" ? loopholesOf(mcpPolicyRules, m.action) : [],
      }
    }),
    ...diff.grantCaps.map((g) => ({
      text: `grant cap for ${g.action}: ${formatCap(g.before)} → ${formatCap(g.after)}`,
      loosens: g.loosens,
      loopholes: [],
    })),
  ].toSorted((a, b) => Number(b.loosens) - Number(a.loosens))

export type McpAgentProposalIssue =
  | { readonly _tag: "HighImpact"; readonly kind: "allow" | "grant-cap"; readonly change: string }
  | { readonly _tag: "TooLarge" }

export const mcpAgentProposalIssue = (
  before: McpPolicy,
  after: McpPolicy,
  work: number = maxMcpDiffWork,
): McpAgentProposalIssue | undefined => {
  const raisedCap = raisedGrantCapIssue(mcpActionNames, meta, before, after)
  if (raisedCap !== undefined) return { _tag: "HighImpact", kind: "grant-cap", change: raisedCap }
  const diff = mcpPolicyDiff(before, after, work)
  if (diff.tooLargeToCompare) return { _tag: "TooLarge" }
  for (const m of diff.modes) {
    if (m.loosens && m.after === "allow" && isMcpHighImpact(m.action)) {
      return {
        _tag: "HighImpact",
        kind: "allow",
        change: `${m.action} on ${m.target === "(other)" ? m.credential : m.target} would become allow`,
      }
    }
  }
  return undefined
}

export const mcpRuleWarnings = (
  before: McpPolicy,
  after: McpPolicy,
  diff: McpPolicyDiff = mcpPolicyDiff(before, after),
): ReadonlyArray<{ readonly change: string; readonly loophole: Loophole }> => {
  if (diff.tooLargeToCompare) return []
  const warned = new Set(diff.modes.filter((m) => m.loosens && m.after === "allow").map((m) => m.action))
  return after.rules
    .filter((rule) => rule.mode === "allow" && !before.rules.some((had) => sameJson(had, rule)))
    .flatMap((rule) =>
      loopholesOf(mcpPolicyRules, rule.action)
        .filter(({ action }) => !warned.has(action))
        .map(({ action, loophole }) => ({ change: `${action} (${mcpRuleText(rule)})`, loophole })),
    )
}

export const mcpPolicyChangePresentation = (
  before: McpPolicy,
  after: McpPolicy,
  work: number = maxMcpDiffWork,
): PolicyChangePresentation => {
  const diff = mcpPolicyDiff(before, after, work)
  const lines = mcpChangeLines(diff)
  const looseningLines = lines.filter((l) => l.loosens).map((l) => boundText(l.text, renderBounds.text))
  const tighteningCount = lines.filter((l) => !l.loosens).length
  const shown = looseningLines.slice(0, renderBounds.loosening)
  const loopholes: Array<{ readonly change: string; readonly loophole: Loophole }> = diff.tooLargeToCompare
    ? after.rules
        .filter((rule) => rule.mode === "allow" && !before.rules.some((had) => sameJson(had, rule)))
        .flatMap((rule) =>
          loopholesOf(mcpPolicyRules, rule.action).map(({ loophole }) => ({
            change: `${rule.action}: allow`,
            loophole,
          })),
        )
    : diff.modes.flatMap((m) => {
        if (!m.loosens || m.after !== "allow") return []
        const lp = mcpActions[m.action].loophole
        return lp === undefined ? [] : [{ change: `${m.action} on ${m.credential}`, loophole: lp }]
      })
  return {
    summary: {
      loosens: mcpDiffLoosens(diff),
      too_large: diff.tooLargeToCompare,
      loosening: shown,
      loosening_omitted: Math.max(0, looseningLines.length - shown.length),
      tightening_count: tighteningCount,
    },
    loopholes,
    ruleWarnings: mcpRuleWarnings(before, after, diff),
  }
}

// --- Proposals ---------------------------------------------------------------

export const McpPolicyEdit = Schema.Union([
  Schema.TaggedStruct("AddRule", { rule: McpRule }),
  Schema.TaggedStruct("RemoveRule", { rule: McpRule }),
  Schema.TaggedStruct("SetGrantCap", { override: McpGrantCapOverride }),
  Schema.TaggedStruct("RemoveGrantCap", { action: McpActionNameSchema }),
])
export type McpPolicyEdit = typeof McpPolicyEdit.Type

export const mcpEditGuide: ReadonlyArray<GateEditGuideOf<McpPolicyEdit>> = ruleEditGuide<McpPolicyEdit>({
  gate: "mcp",
  scope: "credential is the MCP server credential id; tool is the tool name; uri supports scheme://* prefix globs; when.schemaSha256 pins the tool inputSchema hash",
  addRule: { _tag: "AddRule", rule: { action: "mcp.tool_call", credential: "mcp-linear", tool: "list_issues", mode: "allow" } },
  removeRule: { _tag: "RemoveRule", rule: { action: "mcp.tool_call", credential: "mcp-linear", tool: "delete_issue", mode: "ask" } },
  setGrantCap: { _tag: "SetGrantCap", override: { action: "mcp.tool_call", cap: { minutes: 60, uses: 100 } } },
  removeGrantCap: { _tag: "RemoveGrantCap", action: "mcp.tool_call" },
})

export const McpProposalChange = Schema.Array(McpPolicyEdit).check(Schema.isMinLength(1), Schema.isMaxLength(50))

const sameJson = (a: object, b: object): boolean => {
  const x = canonicalJson(a)
  return Result.isSuccess(x) && Result.getOrUndefined(canonicalJson(b)) === x.success
}

export const applyMcpEdits = (policy: McpPolicy, edits: ReadonlyArray<McpPolicyEdit>): Result.Result<McpPolicy, EditConflict> => {
  const rules = [...policy.rules]
  let grantCaps = [...policy.grantCaps]
  for (const [index, edit] of edits.entries()) {
    switch (edit._tag) {
      case "AddRule":
        if (rules.some((r) => sameJson(r, edit.rule))) {
          return Result.fail(new EditConflict({ edit: index, message: "the rule is already in the policy" }))
        }
        rules.push(edit.rule)
        break
      case "RemoveRule": {
        const i = rules.findIndex((r) => sameJson(r, edit.rule))
        if (i < 0) return Result.fail(new EditConflict({ edit: index, message: "the rule is not in the policy" }))
        rules.splice(i, 1)
        break
      }
      case "SetGrantCap":
        grantCaps = [...grantCaps.filter((o) => o.action !== edit.override.action), edit.override]
        break
      case "RemoveGrantCap": {
        const i = grantCaps.findIndex((o) => o.action === edit.action)
        if (i < 0) {
          return Result.fail(new EditConflict({ edit: index, message: `the grant cap override for ${edit.action} is not in the policy` }))
        }
        grantCaps.splice(i, 1)
        break
      }
    }
  }
  return Result.mapError(
    Schema.decodeUnknownResult(McpPolicy)({ ...policy, rules, grantCaps }),
    (error) => new EditConflict({ edit: null, message: error.message }),
  )
}

export const mcpEditText = (edit: McpPolicyEdit): string => {
  switch (edit._tag) {
    case "AddRule":
    case "RemoveRule":
      return `${edit._tag} ${mcpRuleText(edit.rule)}`
    case "SetGrantCap":
      return `SetGrantCap ${edit.override.action} ${formatCap(edit.override.cap)}`
    case "RemoveGrantCap":
      return `RemoveGrantCap ${edit.action}`
  }
}

export const mcpEditsWithoutEffect = (policy: McpPolicy, edits: ReadonlyArray<McpPolicyEdit>): ReadonlyArray<number> => {
  const out: Array<number> = []
  let current = policy
  for (const [index, edit] of edits.entries()) {
    const next = applyMcpEdits(current, [edit])
    if (Result.isFailure(next)) continue
    const diff = mcpPolicyDiff(current, next.success)
    if (!diff.tooLargeToCompare && diff.modes.length === 0 && diff.grantCaps.length === 0) out.push(index)
    current = next.success
  }
  return out
}

const mcpShadows = makeShadowChecker(
  mcpPolicyRules,
  [
    { field: "credential", read: (r) => r.credential, rankIndex: 1 },
    { field: "tool", read: (r) => r.tool, rankIndex: 1 },
    { field: "uri", read: (r) => r.uri, rankIndex: 1 },
    { field: "prompt", read: (r) => r.prompt, rankIndex: 1 },
    agentDimension<McpRule>(),
    { field: "when.schemaSha256", read: (r) => r.when?.schemaSha256, rankIndex: 3, starCoversUndefined: false },
  ],
  mcpRuleText,
)

export const mcpShadowWarnings = mcpShadows.shadowWarnings
export const mcpShadowedAddedRules = mcpShadows.shadowedAddedRules
