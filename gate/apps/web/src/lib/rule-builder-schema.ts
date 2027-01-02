// Pure schema descriptor and timed grant-cap helpers for the 3-step
// progressive Policy Rule Builder sheet. Contains zero gate-specific core
// imports so lazy gate panels keep their code-splitting intact.
import type { ActionMeta, GrantCap, Loophole, Mode } from "@scro/core"

export interface ObservedEntry {
  readonly dimension: string
  readonly partition: string
  readonly value: string
}

export interface RuleFieldSpec {
  /** Top-level property key on the rule (`"account"`, `"repo"`) or `"when.<key>"` for `rule.when`. */
  readonly key: string
  readonly label: string
  readonly placeholder: string
  /** `inForce.observed` dimension names whose endorsed values appear as quick chips. */
  readonly dimensions?: ReadonlyArray<string>
  /** Static suggested values (for closed enums like provider or tier). */
  readonly choices?: ReadonlyArray<string>
  /** What a grant's scope calls this field, where its name differs from `key`. */
  readonly grantKey?: string
  /** Required default written when left blank (e.g. `"*"` for GitHub's `repo`). */
  readonly requiredDefault?: string
}

export interface RuleActionSpec {
  readonly id: string
  readonly description: string
  readonly locked: boolean
  readonly grantCap: GrantCap
  readonly loophole?: Loophole
}

export interface RuleBuilderSchema {
  readonly gate: string
  readonly name: string
  readonly actions: ReadonlyArray<RuleActionSpec>
  readonly fields: ReadonlyArray<RuleFieldSpec>
  /** The modes a rule of this gate may have. */
  readonly modes: ReadonlyArray<Mode>
  /** Optional filter selecting only the target fields that apply to `action`. */
  readonly fieldsForAction?: (action: string) => ReadonlyArray<RuleFieldSpec>
}

export function makeRuleBuilderSchema<A extends string>(input: {
  readonly gate: string
  readonly name: string
  readonly actionNames: ReadonlyArray<A>
  readonly meta: (action: A) => ActionMeta
  readonly fields: ReadonlyArray<RuleFieldSpec>
  /** Absent: every mode. */
  readonly modes?: ReadonlyArray<Mode>
  readonly fieldsForAction?: (action: string) => ReadonlyArray<RuleFieldSpec>
}): RuleBuilderSchema {
  const actions: Array<RuleActionSpec> = []
  for (const id of input.actionNames) {
    const meta = input.meta(id)
    if (meta.locked) continue
    actions.push({
      id,
      description: meta.description,
      locked: meta.locked,
      grantCap: meta.grantCap,
      ...(meta.loophole === undefined ? {} : { loophole: meta.loophole }),
    })
  }
  return {
    gate: input.gate,
    name: input.name,
    actions,
    fields: input.fields,
    modes: input.modes ?? ["allow", "ask", "deny"],
    ...(input.fieldsForAction === undefined ? {} : { fieldsForAction: input.fieldsForAction }),
  }
}

export interface RuleDraftInput {
  /** Index of the rule in `policy.rules`, or `null` when creating a new rule. */
  readonly index: number | null
  readonly initialStep: 1 | 2 | 3
  readonly action: string
  readonly mode: Mode
  readonly values: Readonly<Record<string, string>>
  /** Initial timed grant cap override for `mode === "ask"`, or `null` for `Once`. */
  readonly cap: { readonly minutes: number; readonly uses: number } | null
  /** Whether a cap override existed before editing (so saving clears or updates it). */
  readonly capConfigured: boolean
  /** Grant bounds that this gate's rule builder cannot represent on a policy rule. */
  readonly promoteWarnings?: ReadonlyArray<string> | undefined
}

export interface RuleBuilderSaveResult {
  readonly index: number | null
  readonly action: string
  readonly mode: Mode
  readonly values: Readonly<Record<string, string>>
  /** `undefined` means leave `policy.grantCaps` unchanged; `null` clears any override; object or `"none"` sets the override. */
  readonly capUpdate: GrantCap | null | undefined
  /** Present when the person explicitly changed a cap preset (`Default` clears via `null`, `Once` sets `"none"`, timed cap sets `{ minutes, uses }`). */
  readonly capExplicit: boolean
}

export interface CapPreset {
  readonly id: string
  readonly label: string
  readonly cap: { readonly minutes: number; readonly uses: number } | null
}

export const CAP_PRESETS: ReadonlyArray<CapPreset> = [
  { id: "once", label: "Once", cap: null },
  { id: "15m-5", label: "15m · 5", cap: { minutes: 15, uses: 5 } },
  { id: "1h-20", label: "1h · 20", cap: { minutes: 60, uses: 20 } },
  { id: "4h-50", label: "4h · 50", cap: { minutes: 240, uses: 50 } },
]

export const formatDurationShort = (minutes: number): string => {
  if (minutes >= 60 && minutes % 60 === 0) return `${minutes / 60}h`
  if (minutes > 60) {
    const h = Math.floor(minutes / 60)
    const m = minutes % 60
    return `${h}h ${m}m`
  }
  return `${minutes}m`
}

export const formatGrantCapShort = (cap: { readonly minutes: number; readonly uses: number }): string =>
  `${formatDurationShort(cap.minutes)} · ${cap.uses} ${cap.uses === 1 ? "use" : "uses"}`

export const formatGrantCapEntry = (cap: GrantCap): string =>
  cap === "none" ? "Once only" : formatGrantCapShort(cap)

export const parseCapDigits = (raw: string): number | null => {
  const digits = raw.replace(/[^0-9]/g, "")
  if (digits === "") return null
  const n = Number(digits)
  if (!Number.isFinite(n) || n < 1) return null
  return Math.round(n)
}

export const presetsForCeiling = (
  ceiling: GrantCap,
): ReadonlyArray<CapPreset> => {
  if (ceiling === "none") return [CAP_PRESETS[0] ?? { id: "once", label: "Once", cap: null }]
  return CAP_PRESETS.filter(
    (p) => p.cap === null || (p.cap.minutes <= ceiling.minutes && p.cap.uses <= ceiling.uses),
  )
}

export const matchingPresetId = (
  cap: { readonly minutes: number; readonly uses: number } | null,
  presets: ReadonlyArray<CapPreset>,
): string | null => {
  if (cap === null) return "once"
  const hit = presets.find((p) => p.cap !== null && p.cap.minutes === cap.minutes && p.cap.uses === cap.uses)
  return hit?.id ?? null
}

export const clampCustomCap = (
  rawMinutes: number,
  rawUses: number,
  ceiling: { readonly minutes: number; readonly uses: number },
  actionId: string,
): {
  readonly cap: { readonly minutes: number; readonly uses: number }
  readonly clamped: boolean
  readonly hint: string
} => {
  const minutes = Math.min(Math.max(1, Math.round(rawMinutes)), ceiling.minutes)
  const uses = Math.min(Math.max(1, Math.round(rawUses)), ceiling.uses)
  const clamped = rawMinutes > ceiling.minutes || rawUses > ceiling.uses
  const maxText = `${formatDurationShort(ceiling.minutes)} · ${ceiling.uses} ${ceiling.uses === 1 ? "use" : "uses"}`
  return {
    cap: { minutes, uses },
    clamped,
    hint: clamped
      ? `Clamped to ${actionId} safety cap (max ${maxText})`
      : `Safety cap for ${actionId}: max ${maxText}`,
  }
}

export const findActionSpec = (schema: RuleBuilderSchema, actionId: string): RuleActionSpec | undefined =>
  schema.actions.find((a) => a.id === actionId)

export const fieldsForRuleAction = (schema: RuleBuilderSchema, actionId: string): ReadonlyArray<RuleFieldSpec> =>
  schema.fieldsForAction === undefined ? schema.fields : schema.fieldsForAction(actionId)

export const ceilingForAction = (
  schema: RuleBuilderSchema,
  actionId: string,
): GrantCap => {
  const found = findActionSpec(schema, actionId)
  if (found !== undefined) return found.grantCap
  // Wildcard action patterns default to the narrowest grant cap among matching unlocked actions.
  const matching = schema.actions.filter((a) => wildcardMatch(actionId, a.id))
  if (matching.length === 0) return "none"
  let minMinutes = Number.POSITIVE_INFINITY
  let minUses = Number.POSITIVE_INFINITY
  for (const act of matching) {
    if (act.grantCap === "none") return "none"
    minMinutes = Math.min(minMinutes, act.grantCap.minutes)
    minUses = Math.min(minUses, act.grantCap.uses)
  }
  return Number.isFinite(minMinutes) && Number.isFinite(minUses)
    ? { minutes: minMinutes, uses: minUses }
    : "none"
}

export const loopholeForAction = (
  schema: RuleBuilderSchema,
  actionId: string,
): Loophole | undefined => findActionSpec(schema, actionId)?.loophole

export const wildcardMatch = (pattern: string, candidate: string): boolean => {
  if (pattern === "*") return true
  if (pattern.endsWith("*")) return candidate.startsWith(pattern.slice(0, -1))
  return pattern === candidate
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

export const readRuleField = (rule: unknown, key: string): string => {
  if (!isRecord(rule)) return ""
  if (key.startsWith("when.")) {
    const subKey = key.slice(5)
    const when = rule["when"]
    if (!isRecord(when)) return ""
    const val = when[subKey]
    return typeof val === "string" ? val : ""
  }
  const val = rule[key]
  return typeof val === "string" ? val : ""
}

export const readRuleValues = (
  rule: unknown,
  fields: ReadonlyArray<RuleFieldSpec>,
): Readonly<Record<string, string>> => {
  const out: Record<string, string> = {}
  for (const field of fields) {
    const val = readRuleField(rule, field.key)
    if (val !== "" && val !== field.requiredDefault) {
      out[field.key] = val
    } else if (val !== "" && field.requiredDefault !== undefined) {
      out[field.key] = val
    }
  }
  return out
}

export const ruleTargetEntries = (
  rule: unknown,
  fields: ReadonlyArray<RuleFieldSpec>,
): ReadonlyArray<{ readonly key: string; readonly label: string; readonly value: string }> => {
  const entries: Array<{ readonly key: string; readonly label: string; readonly value: string }> = []
  for (const field of fields) {
    const val = readRuleField(rule, field.key).trim()
    if (val === "" || val === "*") continue
    entries.push({ key: field.key, label: field.label, value: val })
  }
  if (isRecord(rule) && isRecord(rule["when"])) {
    const knownWhen = new Set(
      fields.filter((f) => f.key.startsWith("when.")).map((f) => f.key.slice(5)),
    )
    for (const [k, v] of Object.entries(rule["when"])) {
      if (knownWhen.has(k)) continue
      if (typeof v === "string" && v !== "" && v !== "*") {
        entries.push({ key: `when.${k}`, label: k, value: v })
      } else if (typeof v === "boolean") {
        entries.push({ key: `when.${k}`, label: k, value: `${k}=${v}` })
      }
    }
  }
  return entries
}

export const buildRuleObject = (input: {
  readonly baseRule: unknown
  readonly fields: ReadonlyArray<RuleFieldSpec>
  readonly action: string
  readonly mode: Mode
  readonly values: Readonly<Record<string, string>>
}): Record<string, unknown> => {
  const out: Record<string, unknown> = {}
  const when: Record<string, unknown> = {}
  if (isRecord(input.baseRule)) {
    for (const [k, v] of Object.entries(input.baseRule)) {
      if (k === "action" || k === "mode" || k === "when") continue
      out[k] = v
    }
    if (isRecord(input.baseRule["when"])) {
      for (const [k, v] of Object.entries(input.baseRule["when"])) {
        when[k] = v
      }
    }
  }
  out["action"] = input.action.trim()
  out["mode"] = input.mode

  for (const field of input.fields) {
    const raw = (input.values[field.key] ?? "").trim()
    if (field.key.startsWith("when.")) {
      const subKey = field.key.slice(5)
      if (raw === "" || raw === "*") delete when[subKey]
      else when[subKey] = raw
    } else if (raw === "" || raw === "*") {
      if (field.requiredDefault !== undefined) out[field.key] = field.requiredDefault
      else delete out[field.key]
    } else {
      out[field.key] = raw
    }
  }
  if (Object.keys(when).length > 0) out["when"] = when
  else delete out["when"]
  return out
}

export const observedValuesForField = (
  observed: ReadonlyArray<ObservedEntry>,
  field: RuleFieldSpec,
): ReadonlyArray<string> => {
  const seen = new Set<string>()
  const out: Array<string> = []
  for (const choice of field.choices ?? []) {
    if (choice !== "" && !seen.has(choice)) {
      seen.add(choice)
      out.push(choice)
    }
  }
  if (field.dimensions !== undefined && field.dimensions.length > 0) {
    const wanted = new Set(field.dimensions)
    for (const entry of observed) {
      if (!wanted.has(entry.dimension)) continue
      if (entry.value !== "" && !seen.has(entry.value)) {
        seen.add(entry.value)
        out.push(entry.value)
      }
    }
  }
  return out.slice(0, 12)
}

export const upsertGrantCapOverride = (
  grantCaps: ReadonlyArray<{ readonly action: string; readonly cap: GrantCap }>,
  action: string,
  ceiling: GrantCap,
  nextCap: GrantCap | null,
): ReadonlyArray<{ readonly action: string; readonly cap: GrantCap }> => {
  const without = grantCaps.filter((c) => c.action !== action)
  if (nextCap === null || ceiling === "none") return without
  if (
    nextCap !== "none" &&
    nextCap.minutes === ceiling.minutes &&
    nextCap.uses === ceiling.uses
  ) {
    return without
  }
  return [...without, { action, cap: nextCap }]
}

/** Builds a clean prefill map from a live grant's `targets` matching a schema's fields. */
export const valuesFromGrantTargets = (
  fields: ReadonlyArray<RuleFieldSpec>,
  targets: Readonly<Record<string, string>> | undefined,
): Readonly<Record<string, string>> => {
  if (targets === undefined) return {}
  const out: Record<string, string> = {}
  for (const field of fields) {
    const bare = field.key.startsWith("when.") ? field.key.slice(5) : field.key
    const match = Object.hasOwn(targets, field.key)
      ? targets[field.key]
      : Object.hasOwn(targets, bare)
        ? targets[bare]
        : field.grantKey !== undefined && Object.hasOwn(targets, field.grantKey)
          ? targets[field.grantKey]
          : undefined
    if (typeof match === "string" && match.trim() !== "") {
      out[field.key] = match.trim()
    }
  }
  return out
}

/**
 * Returns sorted target/pin/bound keys present on a grant that the given rule
 * builder schema cannot encode into a policy rule. Promoting such a grant
 * opens on Scope review with `mode: "ask"` and an inline warning naming them.
 */
export const unrepresentablePromoteBounds = (
  fields: ReadonlyArray<RuleFieldSpec>,
  targets: Readonly<Record<string, string>> | undefined,
): ReadonlyArray<string> => {
  if (targets === undefined) return []
  const represented = new Set<string>()
  for (const field of fields) {
    represented.add(field.key)
    if (field.key.startsWith("when.")) represented.add(field.key.slice(5))
    if (field.grantKey !== undefined) represented.add(field.grantKey)
  }
  const missing: Array<string> = []
  for (const key of Object.keys(targets)) {
    if (!represented.has(key) && !represented.has(`when.${key}`)) {
      missing.push(key)
    }
  }
  return missing.toSorted()
}

/** Search params used by the Active Grants → Policy Rule Builder promote hand-off. */
export interface PolicyPromotePrefill {
  readonly gate: string
  readonly action: string
  readonly targets: Readonly<Record<string, string>>
}

export const parsePolicyPromoteSearch = (
  search: Readonly<Record<string, unknown>>,
): PolicyPromotePrefill | null => {
  if (search["promote"] !== "1" && search["promote"] !== 1) return null
  const action = typeof search["action"] === "string" ? search["action"].trim() : ""
  if (action === "") return null
  const gate = typeof search["gate"] === "string" && search["gate"].trim() !== "" ? search["gate"].trim() : "github"
  const targets: Record<string, string> = {}
  const rawTargets = search["targets"]
  if (typeof rawTargets === "string" && rawTargets.trim() !== "") {
    try {
      const parsed: unknown = JSON.parse(rawTargets)
      if (isRecord(parsed)) {
        for (const [k, v] of Object.entries(parsed)) {
          if (typeof v === "string" && v.trim() !== "") targets[k] = v.trim()
        }
      }
    } catch {
      // Ignore malformed promote target query; sheet still opens with gate + action.
    }
  }
  return { gate, action, targets }
}

/** Derives a safe `BundleName` matching `/^[a-z0-9][a-z0-9_-]{0,47}$/` from selected grants. */
export const suggestBundleName = (
  grants: ReadonlyArray<{ readonly gate: string; readonly action: string }>,
): string => {
  const gates = [...new Set(grants.map((g) => g.gate.toLowerCase().replace(/[^a-z0-9]+/g, "")).filter(Boolean))]
  const prefix = gates.length === 1 && gates[0] !== undefined ? gates[0] : "grants"
  const firstAction = grants[0]?.action.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") ?? "bundle"
  const raw = grants.length === 1 ? `${prefix}-${firstAction}` : `${prefix}-bundle-${grants.length}`
  const cleaned = raw.replace(/[^a-z0-9_-]/g, "").slice(0, 48).replace(/^-+/, "")
  return cleaned === "" ? "saved-bundle" : cleaned
}
