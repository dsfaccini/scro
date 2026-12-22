/**
 * Gate-owned declarative `ScopeAxis` descriptors shared across multi-entity
 * gates (`#69` Part 2).
 *
 * Each gate module declares the scope axes it supports using Pattern A's calm
 * non-semantic entity palette (`a` = blue/indigo, `b` = teal, `c` = violet/slate).
 * The web app renders both Pattern A scope controls and §10 verified target
 * chips directly from these descriptors — zero hardcoded per-gate color maps.
 *
 * `observable` is the `#76` (`product-principles.md` #11) forward-compatibility
 * hook: high-cardinality dimensions (models, regions/locations, buckets, apps,
 * services, workflows, servers, MCP tools) declare their canonical dimension,
 * trust-boundary partition key, and anchored identifier pattern so future
 * observed-set grants (`"set"` matchers) plug in cleanly without changing axis
 * identity.
 *
 * D29 boundary invariant: `entityChipsFromAxes` consumes only scro-verified
 * structured target values — never untrusted agent text or free-text payloads.
 */
import { Schema } from "effect"

/** Non-semantic Pattern A entity color token (never red, green, or amber). */
export const ScopeAxisTone = Schema.Literals(["a", "b", "c"])
export type ScopeAxisTone = typeof ScopeAxisTone.Type

/**
 * Placement hint for phone-width (`390px`) layout:
 * - `primary`: full-width Pattern A segmented switch (at most 2 per approval).
 * - `secondary`: compact inline chip-toggle row (`>= 44px` tap target).
 */
export const ScopeAxisPlacement = Schema.Literals(["primary", "secondary"])
export type ScopeAxisPlacement = typeof ScopeAxisPlacement.Type

/**
 * Forward-compatibility metadata for `#76` observed-set dimensions.
 * `valuePattern` must be an anchored regular expression (`^...$`).
 */
export const ScopeAxisObservable = Schema.Struct({
  dimension: Schema.NonEmptyString,
  partitionKey: Schema.NonEmptyString,
  valuePattern: Schema.NonEmptyString,
})
export type ScopeAxisObservable = typeof ScopeAxisObservable.Type

/** One selectable (or dashed/locked) option along a `ScopeAxis`. */
export const ScopeAxisOption = Schema.Struct({
  id: Schema.NonEmptyString,
  label: Schema.NonEmptyString,
  active: Schema.Boolean,
  /** Grant width key activated by picking this option in timed-grant mode. */
  widthKey: Schema.optionalKey(Schema.NonEmptyString),
  /** Stop-asking reach key activated by picking this option in `From now on` mode. */
  reachKey: Schema.optionalKey(Schema.NonEmptyString),
  /** Tooltip explanation when this option is dashed/locked. */
  lockedReason: Schema.optionalKey(Schema.NonEmptyString),
  /** Optional short badge rendered inside the segment. */
  badge: Schema.optionalKey(Schema.NonEmptyString),
})
export type ScopeAxisOption = typeof ScopeAxisOption.Type

/** Declarative scope axis owned by a gate module. */
export const ScopeAxis = Schema.Struct({
  id: Schema.NonEmptyString,
  label: Schema.NonEmptyString,
  targetSlot: Schema.NonEmptyString,
  tone: ScopeAxisTone,
  placement: Schema.optionalKey(ScopeAxisPlacement),
  appliesToGrant: Schema.Boolean,
  appliesToStopAsking: Schema.Boolean,
  /** When locked to one effective value (e.g. operation widens in policy mode). */
  lockedActiveLabel: Schema.optionalKey(Schema.NonEmptyString),
  /** Explanation shown when tapping a locked active secondary chip. */
  lockedActiveReason: Schema.optionalKey(Schema.NonEmptyString),
  options: Schema.Array(ScopeAxisOption),
  /** `#76` forward-compatibility hook for high-cardinality observed dimensions. */
  observable: Schema.optionalKey(ScopeAxisObservable),
})
export type ScopeAxis = typeof ScopeAxis.Type

/**
 * A scro-verified structured target chip colored to match its Pattern A Scope
 * axis (`--ent-a-*`, `--ent-b-*`, `--ent-c-*`). Never populated from untrusted
 * agent text or free-text payload fields (D29). `plain` and `warning` state a
 * fact no axis covers, such as who sees a message.
 */
export const EntityChip = Schema.Struct({
  tone: Schema.Literals(["a", "b", "c", "plain", "warning"]),
  label: Schema.NonEmptyString,
  text: Schema.NonEmptyString,
})
export type EntityChip = typeof EntityChip.Type

const isVisibleTargetValue = (value: string | undefined): value is string =>
  value !== undefined && value !== "" && value !== "(none)" && value !== "(unknown)"

/**
 * Builds §10 verified target chips from a gate's `ScopeAxis` descriptors and a
 * map of scro-verified structured target values keyed by `targetSlot`.
 */
export const entityChipsFromAxes = (
  axes: ReadonlyArray<ScopeAxis>,
  values: Readonly<Partial<Record<string, string | undefined>>>,
): ReadonlyArray<EntityChip> => {
  const chips: Array<EntityChip> = []
  for (const axis of axes) {
    const raw = values[axis.targetSlot]
    if (!isVisibleTargetValue(raw)) continue
    chips.push({ tone: axis.tone, label: axis.label, text: raw })
  }
  return chips
}

/**
 * Returns a runtime `ScopeAxis` populated with resolved options while
 * preserving the gate-owned descriptor's identity, color tone, placement,
 * applicability flags, and `#76` `observable` metadata.
 */
export const resolveScopeAxis = (
  spec: ScopeAxis,
  resolved: {
    readonly options: ReadonlyArray<ScopeAxisOption>
    readonly lockedActiveLabel?: string | undefined
    readonly lockedActiveReason?: string | undefined
  },
): ScopeAxis => ({
  id: spec.id,
  label: spec.label,
  targetSlot: spec.targetSlot,
  tone: spec.tone,
  ...(spec.placement === undefined ? {} : { placement: spec.placement }),
  appliesToGrant: spec.appliesToGrant,
  appliesToStopAsking: spec.appliesToStopAsking,
  ...(resolved.lockedActiveLabel === undefined ? {} : { lockedActiveLabel: resolved.lockedActiveLabel }),
  ...(resolved.lockedActiveReason === undefined ? {} : { lockedActiveReason: resolved.lockedActiveReason }),
  options: resolved.options,
  ...(spec.observable === undefined ? {} : { observable: spec.observable }),
})

/** Checks that an `observable.valuePattern` is anchored (`^...$`) and compiles cleanly. */
export const isValidObservablePattern = (pattern: string): boolean => {
  if (!pattern.startsWith("^") || !pattern.endsWith("$")) return false
  try {
    new RegExp(pattern)
    return true
  } catch {
    return false
  }
}
