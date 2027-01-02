/**
 * Observed values (C-observed-values): the names a gate has seen the person
 * endorse along one high-cardinality dimension, such as the Workers of a
 * Cloudflare account, so an approval can offer them beside its own.
 *
 * A gate declares each dimension on its module: the partition its values
 * belong to, their strict syntax, and which values an approval, a grant scope
 * or a policy names. The gate process records a value only when the person
 * signs one of those, never from a request that still waits or was denied: an
 * agent could otherwise fill the picker, or plant a look-alike name in it.
 *
 * Pure: the store is the gate process's (`observed-values.ts`).
 */

/** One value of a dimension, in the partition it belongs to, such as an account id. */
export interface ObservedValue {
  readonly partition: string
  readonly value: string
}

/** A high-cardinality dimension of a gate over its intent, grant scope and policy. */
export interface ObservableDimension<Intent, Scope, Policy> {
  /** The dimension's id, unique in its gate: `worker`. */
  readonly dimension: string
  /** What partitions its values: `account`. */
  readonly partitionKey: string
  /** An anchored pattern every value matches; a value that does not is never recorded nor offered. */
  readonly valuePattern: string
  /** The values the intent asks about, which approving it endorses. */
  readonly ofIntent: (intent: Intent) => ReadonlyArray<ObservedValue>
  /** The values a waiting request offers beside `asked`, another request of its agent; `ofIntent`'s without it. */
  readonly ofWaiting?: (waiting: Intent, asked: Intent) => ReadonlyArray<ObservedValue>
  /** The values a signed grant scope names. */
  readonly ofScope: (scope: Scope) => ReadonlyArray<ObservedValue>
  /** The values a signed policy's rules name exactly. */
  readonly ofPolicy: (policy: Policy) => ReadonlyArray<ObservedValue>
}

/** The most values one partition of one dimension keeps: past it, the one endorsed longest ago goes. */
export const maxObservedValues = 64

/** The most values one signed grant or one "from now on" change names. */
export const maxSelectedValues = 16

/** `values` without the ones `pattern` refuses, each once, in code unit order: the form a signed set takes. */
export const canonicalValues = (pattern: string, values: ReadonlyArray<string>): ReadonlyArray<string> => {
  const matches = new RegExp(pattern)
  return [...new Set(values)].filter((value) => matches.test(value)).toSorted((a, b) => (a < b ? -1 : a > b ? 1 : 0))
}

/** Whether `values` is a set a signed scope may hold: 2 to `maxSelectedValues` of them, in canonical form. */
export const isCanonicalSelection = (pattern: string, values: ReadonlyArray<string>): boolean => {
  const canonical = canonicalValues(pattern, values)
  return values.length >= 2 && values.length <= maxSelectedValues && canonical.length === values.length && values.every((value, i) => value === canonical[i])
}

/** The names a sentence spells out before it counts the rest. */
const namedInFull = 3

/** Several values as the target of a sentence: `api and web`, `api, web, docs and 2 more`. */
export const severalValues = (values: ReadonlyArray<string>): string => {
  if (values.length <= 1) return values[0] ?? ""
  if (values.length <= namedInFull) return `${values.slice(0, -1).join(", ")} and ${values.at(-1) ?? ""}`
  return `${values.slice(0, namedInFull).join(", ")} and ${values.length - namedInFull} more`
}

/** What a gate offers beside the request's own value: the values of one dimension a grant or a rule may name together. */
export interface SelectionAxis {
  /** The `ObservableDimension` the values come from. */
  readonly dimension: string
  readonly partition: string
  /** The request's own value, always part of the selection. */
  readonly current: string
  /** A value as the page names it: `api` for `worker/api`. */
  readonly labelOf: (value: string) => string
  /** The grant width that holds a set. */
  readonly width: string
  /** The "from now on" reach that expands into one rule per value. */
  readonly reach: string
  /** One value and several, in words: `Worker`, `Workers`. */
  readonly noun: string
  readonly plural: string
}
