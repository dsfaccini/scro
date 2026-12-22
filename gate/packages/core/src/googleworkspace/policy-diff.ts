/**
 * The effective difference between two Google Workspace policies: every
 * (action, cell) whose mode changes, loosening first, the grant caps and the
 * internal domains. The policy page's review and the vault page's policy
 * ceremony show it, with the loophole warnings of each loosening that makes
 * an action carrying one `allow`.
 *
 * It evaluates both policies on sampled actions rather than comparing rule
 * text. A condition names one exact value, so its samples are each value a
 * rule names, `(other)` and, where scro may not be able to tell the target,
 * `(unknown)`. An address fixes its domain, so only cells that agree are
 * compared. The comparison stops at `maxWorkspaceDiffWork`; a diff that
 * would take more is `tooLargeToCompare` and counts as loosening.
 */
import type { PolicyChangePresentation } from "../gate-module"
import { capWithin, type GrantCap } from "../grant"
import { revealInvisible } from "../intent-schema"
import type { Mode } from "../mode"
import { globMatches } from "../pattern"
import { actionPatternMatches, evaluateActionWorkWith, type Loophole, loopholesOf, raisedGrantCapIssue } from "../policy"
import { boundText, renderBounds } from "../render-model"
import { type WorkspaceActionName, workspaceActionNames, workspaceActions, type WorkspaceConditionKey } from "./actions"
import { workspaceDomainOf } from "./classify"
import { workspaceGrantCapFor, workspaceOtherAction, type WorkspacePolicy, workspacePolicyRules, type WorkspaceRule, type WorkspaceRuleAction } from "./policy"

export const maxWorkspaceDiffWork = 250_000

export type WorkspaceDiffDimension = "agent" | WorkspaceConditionKey

export interface WorkspaceModeChange {
  readonly action: string
  readonly where: Readonly<Partial<Record<WorkspaceDiffDimension, string>>>
  readonly before: Mode
  readonly after: Mode
  readonly loosens: boolean
}

export interface WorkspaceGrantCapChange {
  readonly action: WorkspaceActionName
  readonly before: GrantCap
  readonly after: GrantCap
  readonly loosens: boolean
}

export interface WorkspacePolicyDiff {
  readonly modes: ReadonlyArray<WorkspaceModeChange>
  readonly tooLargeToCompare: boolean
  readonly grantCaps: ReadonlyArray<WorkspaceGrantCapChange>
  /** The internal domains added, which loosens, and removed. */
  readonly internalDomains: { readonly added: ReadonlyArray<string>; readonly removed: ReadonlyArray<string> }
}

const strictness: Record<Mode, number> = { allow: 0, ask: 1, deny: 2 }
const other = "(other)"
const unknown = "(unknown)"
const noTarget = ""

interface Cell {
  readonly label: string
  /** `undefined`: a target scro cannot tell; `noTarget`: one the request does not have. */
  readonly value: string | undefined
}

interface Dimension {
  readonly name: WorkspaceDiffDimension
  readonly cells: ReadonlyArray<Cell>
}

const sampleChars = [..."~!#%&+,-.:;=@^_0123456789abcdefghijklmnopqrstuvwxyz/"]

/** An agent name `prefix*` matches and no longer pattern does. */
const agentUnder = (prefix: string, patterns: ReadonlyArray<string>): string | undefined => {
  const c = sampleChars.find((ch) => !patterns.some((p) => p.length > prefix.length && p.startsWith(prefix + ch)))
  return c === undefined ? undefined : prefix + c
}

const agentCells = (patterns: ReadonlyArray<string>): ReadonlyArray<Cell> | undefined => {
  const cells = [...patterns, "*"].map((p): Cell => ({ label: p === "*" ? other : p, value: p.endsWith("*") ? agentUnder(p.slice(0, -1), patterns) : p }))
  return cells.some((c) => c.value === undefined) ? undefined : cells
}

/** The targets a classified action can leave unknown, by condition. */
const canBeUnknown: ReadonlySet<WorkspaceConditionKey> = new Set(["recipient", "recipientDomain", "folder"])

const distinct = (values: ReadonlyArray<string | undefined>): ReadonlyArray<string> => [...new Set(values.flatMap((v) => (v === undefined ? [] : [v])))].sort()

const dimensions = (action: WorkspaceActionName, rules: ReadonlyArray<WorkspaceRule>): ReadonlyArray<Dimension> | undefined => {
  const agents = agentCells(distinct(rules.map((r) => r.when?.agent?.toLowerCase())).filter((p) => p !== "*"))
  if (agents === undefined) return undefined
  const conditions = workspaceActions[action].conditions.flatMap((key): ReadonlyArray<Dimension> => {
    const named = distinct(rules.map((r) => r.when?.[key]))
    // A rule that names a folder decides a file moved there apart from a new one.
    const moves = action === "file.write" && key === "file" && rules.some((r) => r.when?.folder !== undefined)
    if (named.length === 0 && !moves) return []
    if (key === "attachments") return [{ name: key, cells: ["none", "some"].map((value) => ({ label: value, value })) }]
    return [
      {
        name: key,
        cells: [
          ...named.map((value) => ({ label: value, value })),
          { label: other, value: key === "recipient" ? "\u0000@\u0000" : "\u0000" },
          ...(moves ? [{ label: "(new file)", value: noTarget }] : []),
          ...(canBeUnknown.has(key) ? [{ label: unknown, value: undefined }] : []),
        ],
      },
    ]
  })
  return [...(agents.length === 1 ? [] : [{ name: "agent" as const, cells: agents }]), ...conditions]
}

/** Whether a recipient cell and a domain cell can describe one address. */
const agrees = (dims: ReadonlyArray<Dimension>, combo: ReadonlyArray<Cell>): boolean => {
  const r = dims.findIndex((d) => d.name === "recipient")
  const d = dims.findIndex((x) => x.name === "recipientDomain")
  const recipient = combo[r]
  const domain = combo[d]
  if (recipient === undefined || domain === undefined) return true
  if (recipient.value === undefined || domain.value === undefined) return recipient.value === domain.value
  if (recipient.label === other) return true
  const own = workspaceDomainOf(recipient.value)
  return domain.label === other ? !(dims[d]?.cells.some((c) => c.value === own) ?? false) : domain.value === own
}

interface Subject {
  readonly action: WorkspaceActionName
  readonly operation?: string
  readonly label: string
}

const otherName: WorkspaceActionName = "write.other"

const subjects = (rules: ReadonlyArray<WorkspaceRule>): ReadonlyArray<Subject> => [
  ...workspaceActionNames
    .filter((name) => !workspaceActions[name].locked)
    .map((action): Subject => (action === workspaceOtherAction ? { action, operation: "", label: action } : { action, label: action })),
  ...distinct(rules.map((r) => (r.action.startsWith(`${workspaceOtherAction}:`) ? r.action.slice(workspaceOtherAction.length + 1) : undefined))).map(
    (operation): Subject => ({ action: otherName, operation, label: `${workspaceOtherAction}:${operation}` }),
  ),
]

const ruleKey = (rule: WorkspaceRule): string => JSON.stringify([rule.action, Object.entries(rule.when ?? {}).toSorted(([a], [b]) => (a < b ? -1 : 1)), rule.mode])

/** The rules only one of the two lists holds. */
const changedRules = (a: ReadonlyArray<WorkspaceRule>, b: ReadonlyArray<WorkspaceRule>): ReadonlyArray<WorkspaceRule> => {
  const [ka, kb] = [new Set(a.map(ruleKey)), new Set(b.map(ruleKey))]
  return [...a, ...b].filter((r) => ka.has(ruleKey(r)) !== kb.has(ruleKey(r)))
}

const possible = (rule: WorkspaceRule, dim: Dimension, cell: Cell): boolean => {
  const pattern = dim.name === "agent" ? rule.when?.agent?.toLowerCase() : rule.when?.[dim.name]
  if (pattern === undefined || cell.value === undefined) return true
  return dim.name === "agent" ? globMatches(pattern, cell.value) : pattern === cell.value
}

export const diffWorkspaceModes = (before: WorkspacePolicy, after: WorkspacePolicy, work: number = maxWorkspaceDiffWork): ReadonlyArray<WorkspaceModeChange> | undefined => {
  let left = work
  const changes: Array<WorkspaceModeChange> = []
  for (const subject of subjects([...before.rules, ...after.rules])) {
    const matches = (r: WorkspaceRule) => actionPatternMatches(workspaceOtherAction, r.action, subject.action, subject.operation)
    const was = before.rules.filter(matches)
    const now = after.rules.filter(matches)
    const changed = changedRules(was, now)
    if (changed.length === 0) continue
    const dims = dimensions(subject.action, [...was, ...now])
    if (dims === undefined) return undefined
    const seen = new Set<string>()
    for (const rule of changed) {
      let combos: ReadonlyArray<ReadonlyArray<Cell>> = [[]]
      for (const dim of dims) {
        const cells = dim.cells.filter((cell) => possible(rule, dim, cell))
        combos = combos.flatMap((combo) => cells.map((cell) => [...combo, cell]))
        left -= combos.length
        if (left < 0) return undefined
      }
      for (const combo of combos.filter((c) => agrees(dims, c))) {
        const key = combo.map((c) => c.label).join("\u0000")
        if (seen.has(key)) continue
        seen.add(key)
        const cells = dims.flatMap((dim, i) => {
          const cell = combo[i]
          return cell === undefined ? [] : [{ name: dim.name, ...cell }]
        })
        const agentId = cells.find((c) => c.name === "agent")?.value ?? "agent"
        const conditions = cells.flatMap(({ name, value }) => (name === "agent" ? [] : [{ name, value }]))
        const action: WorkspaceRuleAction = {
          action: subject.action,
          ...(subject.operation === undefined ? {} : { operation: subject.operation }),
          targets: Object.fromEntries(conditions.flatMap(({ name, value }) => (value === undefined || value === noTarget ? [] : [[name, value]]))),
          unknown: conditions.flatMap(({ name, value }) => (value === undefined ? [name] : [])),
          unresolved: [],
        }
        const b = evaluateActionWorkWith(workspacePolicyRules, before, agentId, action)
        const a = evaluateActionWorkWith(workspacePolicyRules, after, agentId, action)
        left -= b.work + a.work
        if (left < 0) return undefined
        if (b.decision.mode === a.decision.mode) continue
        changes.push({
          action: subject.label,
          where: Object.fromEntries(cells.map((c) => [c.name, c.label])),
          before: b.decision.mode,
          after: a.decision.mode,
          loosens: strictness[a.decision.mode] < strictness[b.decision.mode],
        })
      }
    }
  }
  return changes.toSorted((x, y) => Number(y.loosens) - Number(x.loosens))
}

export const diffWorkspaceGrantCaps = (before: WorkspacePolicy, after: WorkspacePolicy): ReadonlyArray<WorkspaceGrantCapChange> =>
  workspaceActionNames.flatMap((action) => {
    const b = workspaceGrantCapFor(before, action)
    const a = workspaceGrantCapFor(after, action)
    return capWithin(a, b) && capWithin(b, a) ? [] : [{ action, before: b, after: a, loosens: !capWithin(a, b) }]
  })

export const workspacePolicyDiff = (before: WorkspacePolicy, after: WorkspacePolicy, work: number = maxWorkspaceDiffWork): WorkspacePolicyDiff => {
  const modes = diffWorkspaceModes(before, after, work)
  return {
    modes: modes ?? [],
    tooLargeToCompare: modes === undefined,
    grantCaps: diffWorkspaceGrantCaps(before, after),
    internalDomains: {
      added: after.internalDomains.filter((d) => !before.internalDomains.includes(d)),
      removed: before.internalDomains.filter((d) => !after.internalDomains.includes(d)),
    },
  }
}

export const workspaceDiffLoosens = (diff: WorkspacePolicyDiff): boolean =>
  diff.tooLargeToCompare || diff.internalDomains.added.length > 0 || [...diff.modes, ...diff.grantCaps].some((c) => c.loosens)

const dimensionWords: ReadonlyArray<readonly [WorkspaceDiffDimension, string]> = [
  ["agent", "agent"],
  ["recipient", "recipient"],
  ["recipientDomain", "recipient's domain"],
  ["attachments", "attachments"],
  ["file", "file"],
  ["folder", "folder"],
  ["calendar", "calendar"],
]

/** `mail.send (recipient ana@example.com, attachments none): ask → allow`. */
export const workspaceModeChangeText = (change: WorkspaceModeChange): string => {
  const where = dimensionWords.flatMap(([dim, word]) => {
    const value = change.where[dim]
    return value === undefined ? [] : [`${word} ${revealInvisible(value)}`]
  })
  return `${revealInvisible(change.action)}${where.length === 0 ? "" : ` (${where.join(", ")})`}: ${change.before} → ${change.after}`
}

export const workspaceCapText = (cap: GrantCap): string => (cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`)

export const workspaceChangeLines = (
  diff: WorkspacePolicyDiff,
): ReadonlyArray<{ readonly text: string; readonly loosens: boolean; readonly loopholes: ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }> }> =>
  [
    ...diff.modes.map((c) => ({
      text: workspaceModeChangeText(c),
      loosens: c.loosens,
      loopholes: c.loosens && c.after === "allow" ? loopholesOf(workspacePolicyRules, c.action) : [],
    })),
    ...diff.grantCaps.map((c) => ({ text: `${c.action} grant cap: ${workspaceCapText(c.before)} → ${workspaceCapText(c.after)}`, loosens: c.loosens, loopholes: [] })),
    ...diff.internalDomains.added.map((d) => ({
      text: `Internal domain added: ${d}. Approvals stop marking its addresses as external, and can offer anyone at ${d}`,
      loosens: true,
      loopholes: [],
    })),
    ...diff.internalDomains.removed.map((d) => ({ text: `Internal domain removed: ${d}`, loosens: false, loopholes: [] })),
  ].toSorted((a, b) => Number(b.loosens) - Number(a.loosens))

export const workspacePolicyChange = (baseline: WorkspacePolicy, next: WorkspacePolicy): PolicyChangePresentation => {
  const diff = workspacePolicyDiff(baseline, next)
  const lines = workspaceChangeLines(diff)
  const loosening = lines.filter((l) => l.loosens)
  const texts = loosening.map((l) => boundText(l.text, renderBounds.text))
  const had = new Set(baseline.rules.map(ruleKey))
  return {
    summary: {
      loosens: workspaceDiffLoosens(diff),
      too_large: diff.tooLargeToCompare,
      loosening: texts.slice(0, renderBounds.loosening),
      loosening_omitted: Math.max(0, texts.length - renderBounds.loosening),
      tightening_count: lines.length - loosening.length,
    },
    loopholes: diff.tooLargeToCompare
      ? next.rules
          .filter((rule) => rule.mode === "allow" && !had.has(ruleKey(rule)))
          .flatMap((rule) => loopholesOf(workspacePolicyRules, rule.action).map(({ loophole }) => ({ change: `${rule.action}: allow`, loophole })))
      : loosening.flatMap((line) => line.loopholes.map(({ loophole }) => ({ change: line.text, loophole }))),
    ruleWarnings: [],
  }
}

/** High-impact actions: those denied by default or locked, those with a loophole warning, and those that ask and get no grant. */
export const workspaceHighImpactActions: ReadonlyArray<WorkspaceActionName> = workspaceActionNames.filter(
  (name) => workspaceActions[name].defaultMode === "deny" || workspaceActions[name].loophole !== undefined || workspaceActions[name].grantCap === "none",
)

export type WorkspaceAgentProposalIssue =
  | { readonly _tag: "HighImpact"; readonly kind: "allow" | "grant-cap"; readonly change: string }
  | { readonly _tag: "TooLarge" }

/** Why an agent may not propose the change: it raises a grant cap, makes a high-impact action `allow`, or is too large to compare. */
export const workspaceAgentProposalIssue = (
  inForce: WorkspacePolicy,
  proposed: WorkspacePolicy,
  work: number = maxWorkspaceDiffWork,
): WorkspaceAgentProposalIssue | undefined => {
  const raisedCap = raisedGrantCapIssue(workspaceActionNames, (name) => workspaceActions[name], inForce, proposed)
  if (raisedCap !== undefined) return { _tag: "HighImpact", kind: "grant-cap", change: raisedCap }
  const modes = diffWorkspaceModes(inForce, proposed, work)
  if (modes === undefined) return { _tag: "TooLarge" }
  const allowed = modes.find((c) => c.after === "allow" && workspaceHighImpactActions.some((name) => c.action === name || c.action.startsWith(`${name}:`)))
  return allowed === undefined ? undefined : { _tag: "HighImpact", kind: "allow", change: `${workspaceModeChangeText(allowed)} would become allow` }
}
