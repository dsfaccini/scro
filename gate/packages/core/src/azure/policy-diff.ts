/**
 * The effective difference between two Azure policies: every
 * (action, cell) whose mode changes, loosening first, plus the grant caps.
 * It is what the policy page's review and the vault page's policy ceremony
 * show, with the loophole warnings of each loosening that makes an action
 * carrying one `allow`.
 *
 * As the AWS diff does (`../aws/policy-diff.ts`), it evaluates both policies
 * on sampled facts (`azureFactsRules`) rather than comparing rule text. Per
 * dimension a pattern is exact or `prefix*`, so one sample per pattern
 * covers every value: the exact value; for `prefix*`, the prefix plus a
 * character no longer pattern has there; `(other)`, a value no pattern
 * names; `(unknown)`, a value the facts cannot tell; for a vault,
 * `(none)`, a vault the action does not name. A resource also samples the
 * set under each `prefix*` and the set of every name.
 *
 * Each action is compared only where a rule one policy has and the other
 * lacks can match. The comparison stops at `maxAzureDiffWork`; a diff that
 * would take more is `tooLargeToCompare` and counts as loosening.
 */
import { raisedGrantCapIssue } from "../policy"
import { capWithin, type GrantCap } from "../grant"
import type { PolicyChangePresentation } from "../gate-module"
import { revealInvisible } from "../intent-schema"
import type { Mode } from "../mode"
import { actionPatternMatches, evaluateActionWorkWith, type Loophole, loopholesOf } from "../policy"
import { boundText, renderBounds } from "../render-model"
import { type AzureActionName, azureActionNames, azureActions } from "./actions"
import { type AzureFactsAction, azureFactsRules, azureGrantCapFor, azureOtherAction, azurePolicyRules, type AzurePolicy, type AzureRule, type AzureRuleFacts } from "./policy"

export const maxAzureDiffWork = 250_000

export type AzureDiffDimension = "agent" | "subscription" | "resourceGroup" | "vault" | "resource"

export interface AzureModeChange {
  readonly action: string
  readonly where: Readonly<Partial<Record<AzureDiffDimension, string>>>
  readonly before: Mode
  readonly after: Mode
  readonly loosens: boolean
}

export interface AzureGrantCapChange {
  readonly action: AzureActionName
  readonly before: GrantCap
  readonly after: GrantCap
  readonly loosens: boolean
}

export interface AzurePolicyDiff {
  readonly modes: ReadonlyArray<AzureModeChange>
  readonly tooLargeToCompare: boolean
  readonly grantCaps: ReadonlyArray<AzureGrantCapChange>
}

const strictness: Record<Mode, number> = { allow: 0, ask: 1, deny: 2 }
const other = "(other)"
const unknown = "(unknown)"
const none = "(none)"
/** A vault cell's value for a vault the request names but the gate cannot read; no sample name has a NUL. */
const unknownVault = "\u0000unknown"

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
  readonly name: AzureDiffDimension
  readonly cells: ReadonlyArray<Cell>
}

const patternsOf = (rules: ReadonlyArray<AzureRule>, read: (rule: AzureRule) => string | undefined): ReadonlyArray<string> =>
  rules.flatMap((rule) => {
    const p = read(rule)
    return p === undefined || p === "*" ? [] : [p.toLowerCase()]
  })

const dimensions = (rules: ReadonlyArray<AzureRule>): ReadonlyArray<Dimension> | undefined => {
  const dims: Array<Dimension> = []
  const glob = (name: AzureDiffDimension, read: (rule: AzureRule) => string | undefined, extra: ReadonlyArray<Cell>): boolean => {
    const patterns = patternsOf(rules, read)
    if (patterns.length === 0) return true
    const cells = globCells(patterns)
    if (cells === undefined) return false
    dims.push({ name, cells: [...cells, ...extra] })
    return true
  }
  if (!glob("agent", (r) => r.when?.agent, [])) return undefined
  if (!glob("subscription", (r) => r.subscription, [{ label: unknown, value: undefined }])) return undefined
  if (!glob("resourceGroup", (r) => r.resourceGroup, [{ label: unknown, value: undefined }])) return undefined
  // A `*` vault still tells a vault's calls from Resource Manager's.
  const vaults = patternsOf(rules, (r) => r.vault)
  if (vaults.length > 0 || rules.some((r) => r.vault === "*")) {
    const cells = globCells(vaults)
    if (cells === undefined) return undefined
    dims.push({ name: "vault", cells: [...cells, { label: none, value: undefined }, { label: unknown, value: unknownVault }] })
  }
  const sets = [
    { label: "every name", value: "", set: true } satisfies Cell,
    ...patternsOf(rules, (r) => r.resource)
      .filter((p) => p.endsWith("*"))
      .map((p): Cell => ({ label: `${p} (every name under it)`, value: p.slice(0, -1), set: true })),
  ]
  if (!glob("resource", (r) => r.resource, sets)) return undefined
  return dims
}

const sampleFacts = (dims: ReadonlyArray<Dimension>, cells: ReadonlyArray<Cell>): { readonly agentId: string; readonly facts: AzureRuleFacts } => {
  let agentId = "agent"
  let subscription: string | undefined = "00000000-0000-0000-0000-000000000000"
  let resourceGroup: string | undefined = "sample-group"
  let vault: string | undefined
  let resource = "sample/resource"
  let resourceSet = false
  dims.forEach((dim, i) => {
    const cell = cells[i]
    if (cell === undefined) return
    switch (dim.name) {
      case "agent":
        agentId = cell.value ?? agentId
        return
      case "subscription":
        subscription = cell.value
        return
      case "resourceGroup":
        resourceGroup = cell.value
        return
      case "vault":
        vault = cell.value
        return
      case "resource":
        resource = cell.value ?? resource
        resourceSet = cell.set === true
    }
  })
  const vaultUnknown = vault === unknownVault
  return { agentId, facts: { subscription, resourceGroup, vault: vaultUnknown ? undefined : vault, vaultUnknown, resource, resourceSet } }
}

/** Whether `rule`'s pattern on `dim` can match `cell`: doubt, absence and sets stay possible. */
const compatible = (rule: AzureRule, dim: Dimension, cell: Cell): boolean => {
  const pattern = (dim.name === "agent" ? rule.when?.agent : rule[dim.name])?.toLowerCase()
  if (pattern === undefined || pattern === "*") return true
  if (cell.value === undefined || cell.value === unknownVault || cell.set === true) return true
  return pattern.endsWith("*") ? cell.value.startsWith(pattern.slice(0, -1)) : cell.value === pattern
}

const otherName: AzureActionName = "write.other"

const subjects = (rules: ReadonlyArray<AzureRule>): ReadonlyArray<{ readonly action: AzureActionName; readonly operation?: string; readonly label: string }> => {
  const operations = [
    ...new Set(rules.flatMap((r) => (r.action.startsWith(`${azureOtherAction}:`) ? [r.action.slice(azureOtherAction.length + 1)] : []))),
  ].sort()
  return [
    ...azureActionNames
      .filter((name) => !azureActions[name].locked)
      .map((action) => (action === azureOtherAction ? { action, operation: "", label: action } : { action, label: action })),
    ...operations.map((operation) => ({ action: otherName, operation, label: `${azureOtherAction}:${operation}` })),
  ]
}

const ruleKey = (rule: AzureRule): string => JSON.stringify(rule)

const counts = (rules: ReadonlyArray<AzureRule>): Map<string, number> => {
  const m = new Map<string, number>()
  for (const r of rules) m.set(ruleKey(r), (m.get(ruleKey(r)) ?? 0) + 1)
  return m
}

const changedRules = (a: ReadonlyArray<AzureRule>, b: ReadonlyArray<AzureRule>): ReadonlyArray<AzureRule> => {
  const ca = counts(a)
  const cb = counts(b)
  return [...a, ...b].filter((r, i, all) => ca.get(ruleKey(r)) !== cb.get(ruleKey(r)) && all.findIndex((x) => ruleKey(x) === ruleKey(r)) === i)
}

export const diffAzureModes = (before: AzurePolicy, after: AzurePolicy, work: number = maxAzureDiffWork): ReadonlyArray<AzureModeChange> | undefined => {
  let left = work
  const changes = new Map<string, AzureModeChange>()
  for (const subject of subjects([...before.rules, ...after.rules])) {
    const matches = (r: AzureRule) => actionPatternMatches(azureOtherAction, r.action, subject.action, subject.operation)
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
        const action: AzureFactsAction = {
          action: subject.action,
          ...(subject.operation === undefined ? {} : { operation: subject.operation }),
          unresolved: [],
          facts: sample.facts,
        }
        const b = evaluateActionWorkWith(azureFactsRules, before, sample.agentId, action)
        const a = evaluateActionWorkWith(azureFactsRules, after, sample.agentId, action)
        left -= b.work + a.work
        if (left < 0) return undefined
        if (b.decision.mode === a.decision.mode) continue
        const where: Partial<Record<AzureDiffDimension, string>> = {}
        dims.forEach((dim, i) => {
          const cell = combo[i]
          if (cell !== undefined) where[dim.name] = cell.label
        })
        const change: AzureModeChange = {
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

export const diffAzureGrantCaps = (before: AzurePolicy, after: AzurePolicy): ReadonlyArray<AzureGrantCapChange> =>
  azureActionNames.flatMap((action) => {
    const b = azureGrantCapFor(before, action)
    const a = azureGrantCapFor(after, action)
    return JSON.stringify(a) === JSON.stringify(b) ? [] : [{ action, before: b, after: a, loosens: !capWithin(a, b) }]
  })

export const azurePolicyDiff = (before: AzurePolicy, after: AzurePolicy, work: number = maxAzureDiffWork): AzurePolicyDiff => {
  const modes = diffAzureModes(before, after, work)
  return {
    modes: modes ?? [],
    tooLargeToCompare: modes === undefined,
    grantCaps: diffAzureGrantCaps(before, after),
  }
}

export const azureDiffLoosens = (diff: AzurePolicyDiff): boolean =>
  diff.tooLargeToCompare ||
  [...diff.modes, ...diff.grantCaps].some((c) => c.loosens)

const dimensionWords: ReadonlyArray<readonly [AzureDiffDimension, string]> = [
  ["agent", "agent"],
  ["subscription", "subscription"],
  ["resourceGroup", "resource group"],
  ["vault", "vault"],
  ["resource", "resource"],
]

/** `resource.write (resource group web): ask → allow`. */
export const azureModeChangeText = (change: AzureModeChange): string => {
  const where = dimensionWords.flatMap(([dim, word]) => {
    const value = change.where[dim]
    return value === undefined ? [] : [`${word} ${revealInvisible(value)}`]
  })
  return `${revealInvisible(change.action)}${where.length === 0 ? "" : ` (${where.join(", ")})`}: ${change.before} → ${change.after}`
}

const capText = (cap: GrantCap): string => (cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`)

export const azureChangeLines = (
  diff: AzurePolicyDiff,
): ReadonlyArray<{ readonly text: string; readonly loosens: boolean; readonly loopholes: ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }> }> =>
  [
    ...diff.modes.map((c) => ({
      text: azureModeChangeText(c),
      loosens: c.loosens,
      loopholes: c.loosens && c.after === "allow" ? loopholesOf(azurePolicyRules, c.action) : [],
    })),
    ...diff.grantCaps.map((c) => ({ text: `${c.action} grant cap: ${capText(c.before)} → ${capText(c.after)}`, loosens: c.loosens, loopholes: [] })),
  ].toSorted((a, b) => Number(b.loosens) - Number(a.loosens))

const addedRules = (baseline: AzurePolicy, next: AzurePolicy): ReadonlyArray<AzureRule> => {
  const had = counts(baseline.rules)
  return next.rules.filter((r) => {
    const n = had.get(ruleKey(r)) ?? 0
    if (n > 0) had.set(ruleKey(r), n - 1)
    return n === 0
  })
}

export const azurePolicyChange = (baseline: AzurePolicy, next: AzurePolicy): PolicyChangePresentation => {
  const diff = azurePolicyDiff(baseline, next)
  const lines = azureChangeLines(diff)
  const loosening = lines.filter((l) => l.loosens)
  const texts = loosening.map((l) => boundText(l.text, renderBounds.text))
  return {
    summary: {
      loosens: azureDiffLoosens(diff),
      too_large: diff.tooLargeToCompare,
      loosening: texts.slice(0, renderBounds.loosening),
      loosening_omitted: Math.max(0, texts.length - renderBounds.loosening),
      tightening_count: lines.length - loosening.length,
    },
    loopholes: diff.tooLargeToCompare
      ? addedRules(baseline, next)
          .filter((rule) => rule.mode === "allow")
          .flatMap((rule) => loopholesOf(azurePolicyRules, rule.action).map(({ loophole }) => ({ change: `${rule.action}: allow`, loophole })))
      : loosening.flatMap((line) => line.loopholes.map(({ loophole }) => ({ change: line.text, loophole }))),
    ruleWarnings: [],
  }
}

/** The rows that hand out access, run code or lose what no one can bring back, beside every `deny`, locked or loophole row. */
const alsoHighImpact: ReadonlySet<AzureActionName> = new Set(["access.grant", "code.run", "group.delete", "identity.use", "lock.delete", "network.expose", "secret.export", "spend.commit", "template.deploy"])

/** The actions an agent may not propose to allow beside other edits. */
export const azureHighImpactActions: ReadonlyArray<AzureActionName> = azureActionNames.filter(
  (name) => azureActions[name].defaultMode === "deny" || azureActions[name].loophole !== undefined || alsoHighImpact.has(name),
)

export type AzureAgentProposalIssue =
  | { readonly _tag: "HighImpact"; readonly kind: "allow" | "grant-cap"; readonly change: string }
  | { readonly _tag: "TooLarge" }

/**
 * Flags a raised grant cap (`grant-cap`, owner-only), a high-impact action
 * becoming `allow` from `inForce` to `proposed`, or `TooLarge` past the diff
 * budget.
 */
export const azureAgentProposalIssue = (inForce: AzurePolicy, proposed: AzurePolicy, work: number = maxAzureDiffWork): AzureAgentProposalIssue | undefined => {
  const raisedCap = raisedGrantCapIssue(azureActionNames, (name) => azureActions[name], inForce, proposed)
  if (raisedCap !== undefined) return { _tag: "HighImpact", kind: "grant-cap", change: raisedCap }
  const modes = diffAzureModes(inForce, proposed, work)
  if (modes === undefined) return { _tag: "TooLarge" }
  const name = (label: string): AzureActionName | undefined => azureActionNames.find((n) => n === label || label.startsWith(`${n}:`))
  const allowed = modes.find((c) => {
    const action = name(c.action)
    return c.after === "allow" && action !== undefined && azureHighImpactActions.includes(action)
  })
  return allowed === undefined ? undefined : { _tag: "HighImpact", kind: "allow", change: `${azureModeChangeText(allowed)} would become allow` }
}
