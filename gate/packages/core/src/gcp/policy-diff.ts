/**
 * The effective difference between two Google Cloud policies: every
 * (action, cell) whose mode changes, loosening first, plus the grant caps.
 * It is what the policy page's review and the vault page's policy ceremony
 * show, with the loophole warnings of each loosening that makes an action
 * carrying one `allow`.
 *
 * As the AWS diff does (`../aws/policy-diff.ts`), it evaluates both policies
 * on sampled facts (`gcpFactsRules`) rather than comparing rule text. Per
 * dimension a pattern is exact or `prefix*`, so one sample per pattern
 * covers every value: the exact value; for `prefix*`, the prefix plus a
 * character no longer pattern has there; `(other)`, a value no pattern
 * names; `(unknown)`, a value the facts cannot tell; for a condition,
 * `(none)`, a kind the action does not name. A resource also samples the
 * set under each `prefix*` and the set of every name.
 *
 * Each action is compared only where a rule one policy has and the other
 * lacks can match. The comparison stops at `maxGcpDiffWork`; a diff that
 * would take more is `tooLargeToCompare` and counts as loosening.
 */
import { raisedGrantCapIssue } from "../policy"
import { capWithin, type GrantCap } from "../grant"
import type { PolicyChangePresentation } from "../gate-module"
import { revealInvisible } from "../intent-schema"
import type { Mode } from "../mode"
import { actionPatternMatches, evaluateActionWorkWith, type Loophole, loopholesOf } from "../policy"
import { boundText, renderBounds } from "../render-model"
import { normalizePayloadVisibility, type PayloadVisibility, payloadVisibilityLoosens } from "../llm-payload"
import { type GcpActionName, gcpActionNames, gcpActions, type GcpConditionKey, gcpConditionKeys } from "./actions"
import { type GcpFactsAction, gcpFactsRules, gcpGrantCapFor, gcpOtherAction, gcpPayloadVisibilityOf, gcpPolicyRules, type GcpPolicy, type GcpRule, type GcpRuleFacts } from "./policy"

export const maxGcpDiffWork = 250_000

export type GcpDiffDimension = "agent" | "project" | "location" | "resource" | GcpConditionKey

export interface GcpModeChange {
  readonly action: string
  readonly where: Readonly<Partial<Record<GcpDiffDimension, string>>>
  readonly before: Mode
  readonly after: Mode
  readonly loosens: boolean
}

export interface GcpGrantCapChange {
  readonly action: GcpActionName
  readonly before: GrantCap
  readonly after: GrantCap
  readonly loosens: boolean
}

export interface GcpPayloadVisibilityChange {
  readonly before: PayloadVisibility
  readonly after: PayloadVisibility
  readonly loosens: boolean
}

export interface GcpPolicyDiff {
  readonly modes: ReadonlyArray<GcpModeChange>
  readonly tooLargeToCompare: boolean
  readonly grantCaps: ReadonlyArray<GcpGrantCapChange>
  readonly payloadVisibility?: GcpPayloadVisibilityChange
}

const strictness: Record<Mode, number> = { allow: 0, ask: 1, deny: 2 }
const other = "(other)"
const unknown = "(unknown)"
const none = "(none)"
/** A condition cell's value for a kind the request may name but the gate cannot read; no sample name has a NUL. */
const unknownName = "\u0000unknown"

interface Cell {
  readonly label: string
  readonly value: string | undefined
  /** A resource cell that names every name under `value`. */
  readonly set?: true
}

const sampleChars = [..."~!#%&+,-.:;=@^_0123456789abcdefghijklmnopqrstuvwxyz/"]

/** A value that starts with `prefix` and matches no pattern in `patterns` that does not match every such value. */
const distinguishing = (prefix: string, patterns: ReadonlyArray<string>): string | undefined => {
  const exact = new Set(patterns.filter((p) => !p.endsWith("*")))
  const next = new Set(
    patterns.flatMap((p) => {
      const text = p.endsWith("*") ? p.slice(0, -1) : p
      return text.length > prefix.length && text.startsWith(prefix) ? [text.charAt(prefix.length)] : []
    }),
  )
  const c = sampleChars.find((ch) => !next.has(ch) && !exact.has(prefix + ch))
  return c === undefined ? undefined : prefix + c
}

const globCells = (patterns: ReadonlyArray<string>): ReadonlyArray<Cell> | undefined => {
  const named = [...new Set(patterns.filter((p) => p !== "*"))]
  const cells: Array<Cell> = []
  for (const p of named) {
    if (!p.endsWith("*")) {
      cells.push({ label: p, value: p })
      continue
    }
    const value = distinguishing(p.slice(0, -1), named)
    if (value === undefined) return undefined
    cells.push({ label: p, value })
  }
  const rest = distinguishing("", named)
  return rest === undefined ? undefined : [...cells, { label: other, value: rest }]
}

interface Dimension {
  readonly name: GcpDiffDimension
  readonly cells: ReadonlyArray<Cell>
}

const patternsOf = (rules: ReadonlyArray<GcpRule>, read: (rule: GcpRule) => string | undefined): ReadonlyArray<string> =>
  rules.flatMap((rule) => {
    const p = read(rule)
    return p === undefined || p === "*" ? [] : [p]
  })

const dimensions = (rules: ReadonlyArray<GcpRule>): ReadonlyArray<Dimension> | undefined => {
  const dims: Array<Dimension> = []
  const glob = (name: GcpDiffDimension, read: (rule: GcpRule) => string | undefined, extra: ReadonlyArray<Cell>): boolean => {
    const patterns = patternsOf(rules, read)
    if (patterns.length === 0) return true
    const cells = globCells(patterns)
    if (cells === undefined) return false
    dims.push({ name, cells: [...cells, ...extra] })
    return true
  }
  if (!glob("agent", (r) => r.when?.agent?.toLowerCase(), [])) return undefined
  if (!glob("project", (r) => r.project, [{ label: unknown, value: undefined }])) return undefined
  if (!glob("location", (r) => r.location, [{ label: unknown, value: undefined }])) return undefined
  const sets = [
    { label: "every name", value: "", set: true } satisfies Cell,
    ...patternsOf(rules, (r) => r.resource)
      .filter((p) => p.endsWith("*"))
      .map((p): Cell => ({ label: `${p} (every name under it)`, value: p.slice(0, -1), set: true })),
  ]
  if (!glob("resource", (r) => r.resource, [{ label: unknown, value: undefined }, ...sets])) return undefined
  for (const key of gcpConditionKeys) {
    if (!rules.some((r) => r.when?.[key] !== undefined)) continue
    const cells = globCells(patternsOf(rules, (r) => r.when?.[key]))
    if (cells === undefined) return undefined
    dims.push({ name: key, cells: [...cells, { label: none, value: undefined }, { label: unknown, value: unknownName }] })
  }
  return dims
}

const sampleFacts = (dims: ReadonlyArray<Dimension>, cells: ReadonlyArray<Cell>): { readonly agentId: string; readonly facts: GcpRuleFacts } => {
  let agentId = "agent"
  let project: string | undefined = "sample-project"
  let location: string | undefined = "us-central1"
  let resource: string | undefined = "sample/resource"
  let resourceSet = false
  const names: Partial<Record<GcpConditionKey, string>> = {}
  const unknownNames: Array<GcpConditionKey> = []
  dims.forEach((dim, i) => {
    const cell = cells[i]
    if (cell === undefined) return
    if (dim.name === "agent") agentId = cell.value ?? agentId
    else if (dim.name === "project") project = cell.value
    else if (dim.name === "location") location = cell.value
    else if (dim.name === "resource") [resource, resourceSet] = [cell.value, cell.set === true]
    else if (cell.value === unknownName) unknownNames.push(dim.name)
    else if (cell.value !== undefined) names[dim.name] = cell.value
  })
  return { agentId, facts: { project, location, resource, resourceSet, names, unknownNames } }
}

/** Whether `rule`'s pattern on `dim` can match `cell`: doubt, absence and sets stay possible. */
const compatible = (rule: GcpRule, dim: Dimension, cell: Cell): boolean => {
  const name = dim.name
  const pattern =
    name === "project" || name === "location" || name === "resource" ? rule[name] : name === "agent" ? rule.when?.agent?.toLowerCase() : rule.when?.[name]
  if (pattern === undefined || pattern === "*") return true
  if (cell.value === undefined || cell.value === unknownName || cell.set === true) return true
  return pattern.endsWith("*") ? cell.value.startsWith(pattern.slice(0, -1)) : cell.value === pattern
}

const otherName: GcpActionName = "write.other"

const subjects = (rules: ReadonlyArray<GcpRule>): ReadonlyArray<{ readonly action: GcpActionName; readonly operation?: string; readonly label: string }> => {
  const operations = [
    ...new Set(rules.flatMap((r) => (r.action.startsWith(`${gcpOtherAction}:`) ? [r.action.slice(gcpOtherAction.length + 1)] : []))),
  ].sort()
  return [
    ...gcpActionNames
      .filter((name) => !gcpActions[name].locked)
      .map((action) => (action === gcpOtherAction ? { action, operation: "", label: action } : { action, label: action })),
    ...operations.map((operation) => ({ action: otherName, operation, label: `${gcpOtherAction}:${operation}` })),
  ]
}

const ruleKey = (rule: GcpRule): string => JSON.stringify(rule)

const counts = (rules: ReadonlyArray<GcpRule>): Map<string, number> => {
  const m = new Map<string, number>()
  for (const r of rules) m.set(ruleKey(r), (m.get(ruleKey(r)) ?? 0) + 1)
  return m
}

const changedRules = (a: ReadonlyArray<GcpRule>, b: ReadonlyArray<GcpRule>): ReadonlyArray<GcpRule> => {
  const ca = counts(a)
  const cb = counts(b)
  return [...a, ...b].filter((r, i, all) => ca.get(ruleKey(r)) !== cb.get(ruleKey(r)) && all.findIndex((x) => ruleKey(x) === ruleKey(r)) === i)
}

export const diffGcpModes = (before: GcpPolicy, after: GcpPolicy, work: number = maxGcpDiffWork): ReadonlyArray<GcpModeChange> | undefined => {
  let left = work
  const changes = new Map<string, GcpModeChange>()
  for (const subject of subjects([...before.rules, ...after.rules])) {
    const matches = (r: GcpRule) => actionPatternMatches(gcpOtherAction, r.action, subject.action, subject.operation)
    const was = before.rules.filter(matches)
    const now = after.rules.filter(matches)
    const changed = changedRules(was, now)
    if (changed.length === 0) continue
    const dims = dimensions([...was, ...now])
    if (dims === undefined) return undefined
    const seen = new Set<string>()
    for (const rule of changed) {
      let combos: ReadonlyArray<ReadonlyArray<Cell>> = [[]]
      for (const dim of dims) {
        const cells = dim.cells.filter((cell) => compatible(rule, dim, cell))
        combos = combos.flatMap((combo) => cells.map((cell) => [...combo, cell]))
        left -= combos.length
        if (left < 0) return undefined
      }
      for (const combo of combos) {
        const key = combo.map((c) => c.label).join("\u0000")
        if (seen.has(key)) continue
        seen.add(key)
        const sample = sampleFacts(dims, combo)
        const action: GcpFactsAction = {
          action: subject.action,
          ...(subject.operation === undefined ? {} : { operation: subject.operation }),
          unresolved: [],
          facts: sample.facts,
        }
        const b = evaluateActionWorkWith(gcpFactsRules, before, sample.agentId, action)
        const a = evaluateActionWorkWith(gcpFactsRules, after, sample.agentId, action)
        left -= b.work + a.work
        if (left < 0) return undefined
        if (b.decision.mode === a.decision.mode) continue
        const where: Partial<Record<GcpDiffDimension, string>> = {}
        dims.forEach((dim, i) => {
          const cell = combo[i]
          if (cell !== undefined) where[dim.name] = cell.label
        })
        const change: GcpModeChange = {
          action: subject.label,
          where,
          before: b.decision.mode,
          after: a.decision.mode,
          loosens: strictness[a.decision.mode] < strictness[b.decision.mode],
        }
        changes.set(JSON.stringify(change), change)
      }
    }
  }
  return [...changes.values()].toSorted((x, y) => Number(y.loosens) - Number(x.loosens))
}

export const diffGcpGrantCaps = (before: GcpPolicy, after: GcpPolicy): ReadonlyArray<GcpGrantCapChange> =>
  gcpActionNames.flatMap((action) => {
    const b = gcpGrantCapFor(before, action)
    const a = gcpGrantCapFor(after, action)
    return JSON.stringify(a) === JSON.stringify(b) ? [] : [{ action, before: b, after: a, loosens: !capWithin(a, b) }]
  })

/** Whether the effective payload visibility changes; reducing visibility loosens. */
export const diffGcpPayloadVisibility = (before: GcpPolicy, after: GcpPolicy): GcpPayloadVisibilityChange | undefined => {
  const b = gcpPayloadVisibilityOf(before)
  const a = gcpPayloadVisibilityOf(after)
  if (normalizePayloadVisibility(b, "gcp") === normalizePayloadVisibility(a, "gcp")) return undefined
  return { before: b, after: a, loosens: payloadVisibilityLoosens(b, a, "gcp") }
}

export const gcpPolicyDiff = (before: GcpPolicy, after: GcpPolicy, work: number = maxGcpDiffWork): GcpPolicyDiff => {
  const modes = diffGcpModes(before, after, work)
  const payloadVisibility = diffGcpPayloadVisibility(before, after)
  return {
    modes: modes ?? [],
    tooLargeToCompare: modes === undefined,
    grantCaps: diffGcpGrantCaps(before, after),
    ...(payloadVisibility === undefined ? {} : { payloadVisibility }),
  }
}

export const gcpDiffLoosens = (diff: GcpPolicyDiff): boolean =>
  diff.tooLargeToCompare ||
  diff.payloadVisibility?.loosens === true ||
  [...diff.modes, ...diff.grantCaps].some((c) => c.loosens)

const dimensionWords: ReadonlyArray<readonly [GcpDiffDimension, string]> = [
  ["agent", "agent"],
  ["project", "project"],
  ["location", "location"],
  ["resource", "resource"],
  ["model", "model"],
  ["endpoint", "endpoint"],
  ["bucket", "bucket"],
  ["serviceAccount", "service account"],
]

/** `object.read (resource gs://bkt/*): ask → allow`. */
export const gcpModeChangeText = (change: GcpModeChange): string => {
  const where = dimensionWords.flatMap(([dim, word]) => {
    const value = change.where[dim]
    return value === undefined ? [] : [`${word} ${revealInvisible(value)}`]
  })
  return `${revealInvisible(change.action)}${where.length === 0 ? "" : ` (${where.join(", ")})`}: ${change.before} → ${change.after}`
}

const capText = (cap: GrantCap): string => (cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`)

export const gcpChangeLines = (
  diff: GcpPolicyDiff,
): ReadonlyArray<{ readonly text: string; readonly loosens: boolean; readonly loopholes: ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }> }> =>
  [
    ...diff.modes.map((c) => ({
      text: gcpModeChangeText(c),
      loosens: c.loosens,
      loopholes: c.loosens && c.after === "allow" ? loopholesOf(gcpPolicyRules, c.action) : [],
    })),
    ...diff.grantCaps.map((c) => ({ text: `${c.action} grant cap: ${capText(c.before)} → ${capText(c.after)}`, loosens: c.loosens, loopholes: [] })),
    ...(diff.payloadVisibility === undefined
      ? []
      : [
          {
            text: diff.payloadVisibility.loosens
              ? `Approval payload visibility: ${diff.payloadVisibility.before} → ${diff.payloadVisibility.after} — approvers will see less request payload text on approvals and in History`
              : normalizePayloadVisibility(diff.payloadVisibility.before, "gcp") === "counts_only" &&
                  normalizePayloadVisibility(diff.payloadVisibility.after, "gcp") === "tool_names"
                ? `Approval payload visibility: ${diff.payloadVisibility.before} → ${diff.payloadVisibility.after} — declared tool names will appear on approvals and in History (no prompt previews)`
                : `Approval payload visibility: ${diff.payloadVisibility.before} → ${diff.payloadVisibility.after} — prompt text previews will appear on approvals and in History`,
            loosens: diff.payloadVisibility.loosens,
            loopholes: [],
          },
        ]),
  ].toSorted((a, b) => Number(b.loosens) - Number(a.loosens))

const addedRules = (baseline: GcpPolicy, next: GcpPolicy): ReadonlyArray<GcpRule> => {
  const had = counts(baseline.rules)
  return next.rules.filter((r) => {
    const n = had.get(ruleKey(r)) ?? 0
    if (n > 0) had.set(ruleKey(r), n - 1)
    return n === 0
  })
}

export const gcpPolicyChange = (baseline: GcpPolicy, next: GcpPolicy): PolicyChangePresentation => {
  const diff = gcpPolicyDiff(baseline, next)
  const lines = gcpChangeLines(diff)
  const loosening = lines.filter((l) => l.loosens)
  const texts = loosening.map((l) => boundText(l.text, renderBounds.text))
  return {
    summary: {
      loosens: gcpDiffLoosens(diff),
      too_large: diff.tooLargeToCompare,
      loosening: texts.slice(0, renderBounds.loosening),
      loosening_omitted: Math.max(0, texts.length - renderBounds.loosening),
      tightening_count: lines.length - loosening.length,
    },
    loopholes: diff.tooLargeToCompare
      ? addedRules(baseline, next)
          .filter((rule) => rule.mode === "allow")
          .flatMap((rule) => loopholesOf(gcpPolicyRules, rule.action).map(({ loophole }) => ({ change: `${rule.action}: allow`, loophole })))
      : loosening.flatMap((line) => line.loopholes.map(({ loophole }) => ({ change: line.text, loophole }))),
    ruleWarnings: [],
  }
}

/** High-impact actions: every `deny` or locked row, and those that hand out access without the proxy. */
export const gcpHighImpactActions: ReadonlyArray<GcpActionName> = gcpActionNames.filter(
  (name) => gcpActions[name].defaultMode === "deny" || gcpActions[name].loophole !== undefined || name === "iam.act_as",
)

export type GcpAgentProposalIssue =
  | { readonly _tag: "HighImpact"; readonly kind: "allow" | "grant-cap"; readonly change: string }
  | { readonly _tag: "TooLarge" }

/**
 * Flags a raised grant cap (`grant-cap`, owner-only), a high-impact action
 * becoming `allow` from `inForce` to `proposed`, or `TooLarge` past the diff
 * budget.
 */
export const gcpAgentProposalIssue = (inForce: GcpPolicy, proposed: GcpPolicy, work: number = maxGcpDiffWork): GcpAgentProposalIssue | undefined => {
  const raisedCap = raisedGrantCapIssue(gcpActionNames, (name) => gcpActions[name], inForce, proposed)
  if (raisedCap !== undefined) return { _tag: "HighImpact", kind: "grant-cap", change: raisedCap }
  const modes = diffGcpModes(inForce, proposed, work)
  if (modes === undefined) return { _tag: "TooLarge" }
  const name = (label: string): GcpActionName | undefined => gcpActionNames.find((n) => n === label || label.startsWith(`${n}:`))
  const allowed = modes.find((c) => {
    const action = name(c.action)
    return c.after === "allow" && action !== undefined && gcpHighImpactActions.includes(action)
  })
  return allowed === undefined ? undefined : { _tag: "HighImpact", kind: "allow", change: `${gcpModeChangeText(allowed)} would become allow` }
}
