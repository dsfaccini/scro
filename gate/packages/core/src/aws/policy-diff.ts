/**
 * The effective difference between two AWS policies (`gate/docs/design/aws-gate.md`
 * §6): every (action, cell) whose mode changes, loosening first, plus the
 * grant caps and the credential map. It is what the policy page's review and
 * the vault page's policy ceremony show, with the loophole warnings of each
 * loosening that makes an action carrying one `allow`.
 *
 * As the GitHub diff does, it evaluates both policies on samples rather than
 * comparing rule text, so a narrow rule that outranks a broad one shows as
 * the cells it changes. A rule reads an action only as `AwsRuleFacts`, so the
 * samples are facts, evaluated by the same match as a call (`awsFactsRules`).
 * Per dimension a pattern is exact or `prefix*`, so one sample per pattern
 * covers every value: the exact value; for `prefix*`, the prefix plus a
 * character no longer pattern has there; `(other)`, a value no pattern names;
 * `(none)`, a condition's target absent; `(unknown)`, an account, region or
 * resource the facts cannot tell. IAM names are sampled folded, and
 * resource samples are picked apart ignoring case, since an IAM ARN matches
 * so. A rule that names a bucket adds the bucket owner: the credential's
 * account, or not. A secret has a second reading (spar-17 §2): each exact
 * `secret` pattern or secret resource ARN `P`, and each text `P` before a `-`
 * in one, adds samples named `P-` and six characters, read without the
 * suffix as `P`, one inside each pattern that starts with `P-` and one
 * outside them all. A cell without a second reading reads its value as
 * both: no pattern starts with a prefix or `(other)` sample, so its suffixed
 * form stays in its cell, and an exact value's suffixed forms have cells of
 * their own.
 *
 * Each action is compared only where a rule one policy has and the other
 * lacks can match. The comparison stops at `maxAwsDiffWork`; a diff that
 * would take more is `tooLargeToCompare` and counts as loosening.
 */
import { raisedGrantCapIssue } from "../policy"
import { capWithin, type GrantCap } from "../grant"
import type { PolicyChangePresentation } from "../gate-module"
import { revealInvisible } from "../intent-schema"
import type { Mode } from "../mode"
import { fold } from "../fold"
import { actionPatternMatches, evaluateActionWorkWith, type Loophole, loopholesOf } from "../policy"
import { boundText, renderBounds } from "../render-model"
import { type AwsActionName, awsActionNames, awsActions, type AwsConditionKey, awsConditionKeys, isAwsHighImpact } from "./actions"
import { normalizePayloadVisibility, type PayloadVisibility, payloadVisibilityLoosens } from "../llm-payload"
import { bedrockBaseModel } from "./bedrock"
import {
  type AwsFactsAction,
  awsFactsRules,
  awsGrantCapFor,
  awsOtherAction,
  awsPayloadVisibilityOf,
  awsPolicyRules,
  type AwsPolicy,
  type AwsRule,
  type AwsRuleFacts,
  type BucketOwner,
  namesBucket,
  secretArnName,
  secretSuffixWarning,
} from "./policy"

/** The work one diff may do: one unit per rule matched against a sample, one per pair of matching rules ranked. */
export const maxAwsDiffWork = 250_000

export type AwsDiffDimension = "agent" | "account" | "region" | "resource" | AwsConditionKey | "baseModel" | "bucketOwner"

export interface AwsModeChange {
  /** The action, or `write.other:{Operation}`. */
  readonly action: string
  /** The cell, by dimension; a dimension no rule of the action names is left out. */
  readonly where: Readonly<Partial<Record<AwsDiffDimension, string>>>
  readonly before: Mode
  readonly after: Mode
  /** deny→ask, deny→allow or ask→allow. */
  readonly loosens: boolean
}

export interface AwsGrantCapChange {
  readonly action: AwsActionName
  readonly before: GrantCap
  readonly after: GrantCap
  readonly loosens: boolean
}

export interface AwsCredentialChange {
  readonly credential: string
  /** The account the map gives the credential, or `null` for none. */
  readonly before: string | null
  readonly after: string | null
  /** An account given where none was, or another one: account-scoped rules then match its calls. */
  readonly loosens: boolean
}

export interface AwsPayloadVisibilityChange {
  readonly before: PayloadVisibility
  readonly after: PayloadVisibility
  /** Reducing visibility (`full -> summary`, `full -> redacted`, `summary -> redacted`) loosens because approvers inspect less. */
  readonly loosens: boolean
}

export interface AwsPolicyDiff {
  readonly modes: ReadonlyArray<AwsModeChange>
  /** The mode comparison ran past `maxAwsDiffWork`: `modes` is empty and the change counts as loosening. */
  readonly tooLargeToCompare: boolean
  readonly grantCaps: ReadonlyArray<AwsGrantCapChange>
  readonly credentials: ReadonlyArray<AwsCredentialChange>
  readonly payloadVisibility?: AwsPayloadVisibilityChange
}

const strictness: Record<Mode, number> = { allow: 0, ask: 1, deny: 2 }

const other = "(other)"
/** A condition cell's value for a target the operation names but the request leaves unknown; no sample name has a NUL. */
const unknownName = "\u0000unknown"
const none = "(none)"
const unknown = "(unknown)"

/** One sample of one dimension: the value the facts get, and how the change labels it. */
export interface Cell {
  readonly label: string
  readonly value: string | undefined
  /** A secret name or ARN read from a full ARN: the value without its secret suffix, which an `ask` or `deny` also matches. */
  readonly bare?: string
}

/** Characters a distinguishing sample may end in: each its own fold, so folded IAM names stay apart. */
const sampleChars = [..."~!#%&+,-.:;=@^_0123456789abcdefghijklmnopqrstuvwxyz"]

/** Characters a secret suffix may hold: any but `-`. */
const suffixChars = sampleChars.filter((c) => c !== "-")

/**
 * A value that starts with `prefix` and matches no pattern in `patterns` that
 * does not match every such value: no exact value, no longer prefix; with
 * `folded`, ignoring case.
 */
const distinguishing = (prefix: string, patterns: ReadonlyArray<string>, folded: boolean, chars = sampleChars): string | undefined => {
  const f = (t: string) => (folded ? fold(t) : t)
  const head = f(prefix)
  const exact = new Set(patterns.filter((p) => !p.endsWith("*")).map(f))
  const next = new Set(
    patterns.flatMap((p) => {
      const text = f(p.endsWith("*") ? p.slice(0, -1) : p)
      return text.length > head.length && text.startsWith(head) ? [text.charAt(head.length)] : []
    }),
  )
  const c = chars.find((ch) => !next.has(ch) && !exact.has(head + ch))
  return c === undefined ? undefined : prefix + c
}

/** The cells of a glob dimension: each exact value, each prefix, and the rest. `undefined`: too many patterns to sample. */
const globCells = (patterns: ReadonlyArray<string>, folded: boolean): ReadonlyArray<Cell> | undefined => {
  const named = [...new Set(patterns.filter((p) => p !== "*"))]
  const cells: Array<Cell> = []
  for (const p of named) {
    if (!p.endsWith("*")) {
      cells.push({ label: p, value: p })
      continue
    }
    const value = distinguishing(p.slice(0, -1), named, folded)
    if (value === undefined) return undefined
    cells.push({ label: p, value })
  }
  const rest = distinguishing("", named, folded)
  if (rest === undefined) return undefined
  return [...cells, { label: other, value: rest }]
}

/** The `-` and six characters of a secret suffix. */
const suffixLength = 7

/**
 * The second reading's cells of a secret dimension (spar-17 §2): for each
 * `P` that names a secret (`nameOf`), values `P-` and six characters, whose
 * reading without the suffix is `P`. One lies in each pattern that starts
 * with `P-` and holds such a value, picked as `distinguishing` picks, and one
 * outside them all. `P` is each exact pattern, and each text before a `-` in
 * a pattern: a full name under `P-*` reads as `P`, which `P-*` does not
 * match. `undefined`: too many patterns to sample.
 */
const suffixCells = (
  patterns: ReadonlyArray<string>,
  nameOf: (pattern: string) => string | undefined,
  folded: boolean,
): ReadonlyArray<Cell> | undefined => {
  const named = [...new Set(patterns.filter((p) => p !== "*"))]
  const bares = named.flatMap((p) => {
    const text = p.endsWith("*") ? p.slice(0, -1) : p
    const beforeDash = [...text].flatMap((c, i) => (c === "-" && i > 0 ? [text.slice(0, i)] : []))
    return p.endsWith("*") ? beforeDash : [p, ...beforeDash]
  })
  const cells: Array<Cell> = []
  for (const bare of [...new Set(bares)].filter((p) => (nameOf(p) ?? "") !== "")) {
    const head = `${bare}-`
    const length = bare.length + suffixLength
    // A longer pattern under `P-` whose text leaves room for a suffix: a prefix no longer than one, or an exact full name.
    const holds = (p: string) => {
      const text = p.endsWith("*") ? p.slice(0, -1) : p
      const tail = text.slice(head.length)
      return text.startsWith(head) && tail !== "" && !tail.includes("-") && (p.endsWith("*") ? text.length <= length : text.length === length)
    }
    for (const p of [...named.filter(holds), `${head}*`]) {
      const prefix = p.endsWith("*") ? p.slice(0, -1) : p
      const value = prefix.length === length ? prefix : distinguishing(prefix, named, folded, suffixChars)?.padEnd(length, "a")
      if (value === undefined) return undefined
      const label = named.includes(p) ? `${bare} (by full ARN matching ${p})` : `${bare} (by full ARN)`
      cells.push({ label, value, bare })
    }
  }
  return cells
}

/** Each account a rule names, and one no rule names. */
const accountCells = (patterns: ReadonlyArray<string>): ReadonlyArray<Cell> => {
  const named = [...new Set(patterns.filter((p) => p !== "*"))]
  let n = 0
  const id = () => String(n).padStart(12, "0")
  while (named.includes(id())) n++
  return [...named.map((p) => ({ label: p, value: p })), { label: other, value: id() }]
}

export type Dimension =
  | { readonly kind: "scalar"; readonly name: "agent" | "account" | "region" | "resource" | AwsConditionKey | "baseModel"; readonly cells: ReadonlyArray<Cell> }
  | { readonly kind: "owner"; readonly cells: ReadonlyArray<Cell> }

const patternsOf = (rules: ReadonlyArray<AwsRule>, read: (rule: AwsRule) => string | undefined): ReadonlyArray<string> =>
  rules.flatMap((rule) => {
    const p = read(rule)
    return p === undefined ? [] : [p]
  })

/** The kinds a read may name as a set of names, ending in `*` (`conditionMatches`). */
const setKeys: ReadonlySet<string> = new Set(["secret", "parameter"])

/** IAM names, which the rules match ignoring case. */
const foldedKeys: ReadonlySet<string> = new Set(["role", "user", "group", "policy"])

/** The dimensions some rule of the action names, with their cells; `undefined` when one has too many patterns to sample. */
export const dimensions = (rules: ReadonlyArray<AwsRule>): ReadonlyArray<Dimension> | undefined => {
  const dims: Array<Dimension> = []
  const glob = (
    name: "agent" | "region" | "resource" | AwsConditionKey,
    read: (rule: AwsRule) => string | undefined,
    extra: ReadonlyArray<Cell>,
  ): boolean => {
    // `*` matches every value, absent and unknown ones too, so a dimension only `*` names has one cell.
    const patterns = patternsOf(rules, read).filter((p) => p !== "*")
    if (patterns.length === 0) return true
    // An IAM ARN matches ignoring case, so resource samples are told apart so.
    const folded = name === "resource"
    const cells = globCells(foldedKeys.has(name) ? patterns.map((p) => (p.endsWith("*") ? `${fold(p.slice(0, -1))}*` : fold(p))) : patterns, folded)
    const second =
      name === "secret" ? suffixCells(patterns, (p) => p, folded) : name === "resource" ? suffixCells(patterns, secretArnName, folded) : []
    if (cells === undefined || second === undefined) return false
    dims.push({ kind: "scalar", name, cells: [...cells, ...second, ...extra] })
    return true
  }
  if (!glob("agent", (r) => r.when?.agent?.toLowerCase(), [])) return undefined
  const accounts = patternsOf(rules, (r) => r.account).filter((p) => p !== "*")
  if (accounts.length > 0) dims.push({ kind: "scalar", name: "account", cells: [...accountCells(accounts), { label: unknown, value: undefined }] })
  if (!glob("region", (r) => r.region, [{ label: unknown, value: undefined }])) return undefined
  if (!glob("resource", (r) => r.resource, [{ label: unknown, value: undefined }])) return undefined
  for (const key of awsConditionKeys) {
    // A secret or parameter read may name a set: every name, or every name under a prefix a rule names.
    const sets = setKeys.has(key)
      ? [{ label: "* (every name)", value: "*" }, ...patternsOf(rules, (r) => r.when?.[key]).filter((p) => p.endsWith("*") && p !== "*").map((p) => ({ label: `${p} (every name under it)`, value: p }))]
      : []
    if (!glob(key, (r) => r.when?.[key], [{ label: none, value: undefined }, { label: unknown, value: unknownName }, ...sets])) return undefined
  }
  const baseModels = [...new Set(patternsOf(rules, (r) => r.when?.baseModel))]
  if (baseModels.length > 0) {
    let otherBase = "other.model-0"
    let n = 0
    while (baseModels.includes(otherBase)) otherBase = `other.model-${++n}`
    dims.push({
      kind: "scalar",
      name: "baseModel",
      cells: [
        ...baseModels.map((p) => ({ label: p, value: p })),
        { label: other, value: otherBase },
        { label: none, value: undefined },
        { label: unknown, value: unknownName },
      ],
    })
  }
  if (rules.some((r) => r.mode === "allow" && namesBucket(r))) {
    dims.push({
      kind: "owner",
      cells: [
        { label: "none", value: "none" },
        { label: "the credential's account", value: "matches" },
        { label: "another or unknown account", value: "differs" },
      ],
    })
  }
  return dims
}

const ownerOf = (value: string | undefined): BucketOwner => (value === "matches" ? "matches" : value === "differs" ? "differs" : "none")

/** The facts and agent of one sample: a cell per dimension. */
export const sampleFacts = (dims: ReadonlyArray<Dimension>, cells: ReadonlyArray<Cell>): { readonly agentId: string; readonly facts: AwsRuleFacts } | undefined => {
  let agentId = "agent"
  let account: string | undefined = "000000000000"
  let region: string | undefined = "us-east-1"
  let resource: string | undefined = "arn:aws:sample"
  let bucketOwner: BucketOwner | undefined
  let bareResource: string | undefined
  let bareSecret: string | undefined
  let baseModel: string | undefined
  let hasBaseModelDim = false
  let baseModelCell: Cell | undefined
  const names: Partial<Record<AwsConditionKey, string>> = {}
  const unknownNames: Array<AwsConditionKey> = []
  dims.forEach((dim, i) => {
    const cell = cells[i]
    if (cell === undefined) return
    if (dim.kind === "owner") bucketOwner = ownerOf(cell.value)
    else if (dim.name === "agent") agentId = cell.value ?? agentId
    else if (dim.name === "account") account = cell.value
    else if (dim.name === "region") region = cell.value
    else if (dim.name === "resource") [resource, bareResource] = [cell.value, cell.bare]
    else if (dim.name === "baseModel") {
      hasBaseModelDim = true
      baseModelCell = cell
      if (cell.value !== undefined && cell.value !== unknownName) baseModel = cell.value
    } else if (cell.value === unknownName) unknownNames.push(dim.name)
    else if (cell.value !== undefined) {
      names[dim.name] = cell.value
      if (dim.name === "secret") bareSecret = cell.bare
    }
  })
  // Keep `model` and `baseModel` dimensions coherent when both are sampled.
  if (hasBaseModelDim && baseModelCell !== undefined) {
    const hasModelDim = dims.some((d) => d.kind === "scalar" && d.name === "model")
    if (hasModelDim) {
      if (unknownNames.includes("model")) {
        if (baseModelCell.value !== unknownName) return undefined
      } else if (names.model === undefined) {
        if (baseModelCell.value !== undefined) return undefined
      } else {
        const derived = bedrockBaseModel(names.model)
        if (baseModelCell.value === undefined) return undefined
        if (baseModelCell.value === unknownName) {
          if (derived !== undefined) return undefined
        } else if (derived !== undefined && derived !== baseModelCell.value) {
          return undefined
        }
      }
    } else if (baseModelCell.value !== undefined && names.model === undefined) {
      names.model = baseModelCell.value === unknownName ? "opaque-profile" : baseModelCell.value
    }
  }
  // A secret read from a full ARN has the name that ARN gives.
  const bareName = bareSecret ?? names.secret ?? (bareResource === undefined ? undefined : secretArnName(bareResource))
  const secretWithoutSuffix =
    (bareSecret ?? bareResource) === undefined || bareName === undefined ? undefined : { name: bareName, resource: bareResource ?? resource }
  // With a bucket dimension, the owner is `none` exactly when the bucket is absent: skip the samples no call makes.
  const bucketDimension = dims.some((d) => d.kind === "scalar" && d.name === "bucket")
  if (bucketOwner !== undefined && bucketDimension && (bucketOwner === "none") !== (names.bucket === undefined)) return undefined
  return {
    agentId,
    facts: {
      account,
      region,
      resource,
      names,
      ...(baseModel === undefined ? {} : { baseModel }),
      unknownNames,
      bucketOwner: bucketOwner ?? (names.bucket === undefined ? "none" : "matches"),
      ...(secretWithoutSuffix === undefined ? {} : { secretWithoutSuffix }),
    },
  }
}

/** Whether `rule`'s pattern on `dim` can match `cell`: doubt and absence stay possible. */
const compatible = (rule: AwsRule, dim: Dimension, cell: Cell): boolean => {
  if (dim.kind === "owner") return true
  const name = dim.name
  const pattern = name === "account" || name === "region" || name === "resource" ? rule[name] : rule.when?.[name]
  if (pattern === undefined || pattern === "*") return true
  // Doubt, absence and a set of names may each meet any pattern.
  if (cell.value === undefined || cell.value === unknownName || cell.value.endsWith("*")) return true
  // A resource may match ignoring case, as an IAM ARN does.
  const f = (t: string) => (foldedKeys.has(name) || name === "resource" ? fold(t) : t)
  const p = f(pattern)
  const hits = (value: string) => (p.endsWith("*") ? f(value).startsWith(p.slice(0, -1)) : f(value) === p)
  return hits(cell.value) || (rule.mode !== "allow" && cell.bare !== undefined && hits(cell.bare))
}

const otherName: AwsActionName = "write.other"

/** The action names and `write.other:{Operation}` subjects the diff compares; plain `write.other` samples an operation no rule names. */
export const subjects = (rules: ReadonlyArray<AwsRule>): ReadonlyArray<{ readonly action: AwsActionName; readonly operation?: string; readonly label: string }> => {
  const operations = [
    ...new Set(rules.flatMap((r) => (r.action.startsWith(`${awsOtherAction}:`) ? [r.action.slice(awsOtherAction.length + 1)] : []))),
  ].sort()
  return [
    ...awsActionNames
      .filter((name) => !awsActions[name].locked)
      .map((action) => (action === awsOtherAction ? { action, operation: "", label: action } : { action, label: action })),
    ...operations.map((operation) => ({ action: otherName, operation, label: `${awsOtherAction}:${operation}` })),
  ]
}

const ruleKey = (rule: AwsRule): string => JSON.stringify(rule)

const counts = (rules: ReadonlyArray<AwsRule>): Map<string, number> => {
  const m = new Map<string, number>()
  for (const r of rules) m.set(ruleKey(r), (m.get(ruleKey(r)) ?? 0) + 1)
  return m
}

/** The rules one policy has more often than the other. */
const changedRules = (a: ReadonlyArray<AwsRule>, b: ReadonlyArray<AwsRule>): ReadonlyArray<AwsRule> => {
  const ca = counts(a)
  const cb = counts(b)
  return [...a, ...b].filter((r, i, all) => ca.get(ruleKey(r)) !== cb.get(ruleKey(r)) && all.findIndex((x) => ruleKey(x) === ruleKey(r)) === i)
}

/** The mode changes from `before` to `after`, or `undefined` past the budget. */
export const diffAwsModes = (before: AwsPolicy, after: AwsPolicy, work: number = maxAwsDiffWork): ReadonlyArray<AwsModeChange> | undefined => {
  let left = work
  const changes = new Map<string, AwsModeChange>()
  for (const subject of subjects([...before.rules, ...after.rules])) {
    const matches = (r: AwsRule) => actionPatternMatches(awsOtherAction, r.action, subject.action, subject.operation)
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
        if (sample === undefined) continue
        const action: AwsFactsAction = {
          action: subject.action,
          ...(subject.operation === undefined ? {} : { operation: subject.operation }),
          unresolved: [],
          facts: sample.facts,
        }
        const b = evaluateActionWorkWith(awsFactsRules, before, sample.agentId, action)
        const a = evaluateActionWorkWith(awsFactsRules, after, sample.agentId, action)
        left -= b.work + a.work
        if (left < 0) return undefined
        if (b.decision.mode === a.decision.mode) continue
        const where: Partial<Record<AwsDiffDimension, string>> = {}
        dims.forEach((dim, i) => {
          const cell = combo[i]
          if (cell !== undefined) where[dim.kind === "owner" ? "bucketOwner" : dim.name] = cell.label
        })
        const change: AwsModeChange = {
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

/** Every action whose grant cap in force changes; a wider one loosens. */
export const diffAwsGrantCaps = (before: AwsPolicy, after: AwsPolicy): ReadonlyArray<AwsGrantCapChange> =>
  awsActionNames.flatMap((action) => {
    const b = awsGrantCapFor(before, action)
    const a = awsGrantCapFor(after, action)
    return JSON.stringify(a) === JSON.stringify(b) ? [] : [{ action, before: b, after: a, loosens: !capWithin(a, b) }]
  })

/** Every credential whose account changes. */
export const diffAwsCredentials = (before: AwsPolicy, after: AwsPolicy): ReadonlyArray<AwsCredentialChange> => {
  const index = (p: AwsPolicy) => new Map((p.credentials ?? []).map((c) => [c.credential, c.account]))
  const b = index(before)
  const a = index(after)
  return [...new Set([...b.keys(), ...a.keys()])].sort().flatMap((credential) => {
    const was = b.get(credential) ?? null
    const now = a.get(credential) ?? null
    return was === now ? [] : [{ credential, before: was, after: now, loosens: now !== null }]
  })
}

/** Whether the effective payload visibility changes; reducing visibility loosens. */
export const diffAwsPayloadVisibility = (before: AwsPolicy, after: AwsPolicy): AwsPayloadVisibilityChange | undefined => {
  const b = awsPayloadVisibilityOf(before)
  const a = awsPayloadVisibilityOf(after)
  if (normalizePayloadVisibility(b, "aws") === normalizePayloadVisibility(a, "aws")) return undefined
  return { before: b, after: a, loosens: payloadVisibilityLoosens(b, a, "aws") }
}

export const awsPolicyDiff = (before: AwsPolicy, after: AwsPolicy, work: number = maxAwsDiffWork): AwsPolicyDiff => {
  const modes = diffAwsModes(before, after, work)
  const payloadVisibility = diffAwsPayloadVisibility(before, after)
  return {
    modes: modes ?? [],
    tooLargeToCompare: modes === undefined,
    grantCaps: diffAwsGrantCaps(before, after),
    credentials: diffAwsCredentials(before, after),
    ...(payloadVisibility === undefined ? {} : { payloadVisibility }),
  }
}

/** Whether any change gives agents more; a diff too large to compare does. */
export const awsDiffLoosens = (diff: AwsPolicyDiff): boolean =>
  diff.tooLargeToCompare ||
  diff.payloadVisibility?.loosens === true ||
  [...diff.modes, ...diff.grantCaps, ...diff.credentials].some((c) => c.loosens)

/** The dimensions in the order a change names them, with their words. */
const dimensionWords: ReadonlyArray<readonly [AwsDiffDimension, string]> = [
  ["agent", "agent"],
  ["account", "account"],
  ["region", "region"],
  ["resource", "resource"],
  ...awsConditionKeys.map((k): readonly [AwsDiffDimension, string] => [k, k]),
  ["baseModel", "baseModel"],
  ["bucketOwner", "bucket owner"],
]

/** An action and its cell in one text: `ssm.run (document MyDoc, instance i-1)`. */
export const awsCellText = (change: Pick<AwsModeChange, "action" | "where">): string => {
  const where = dimensionWords.flatMap(([dim, word]) => {
    const value = change.where[dim]
    return value === undefined ? [] : [`${word} ${revealInvisible(value)}`]
  })
  return `${revealInvisible(change.action)}${where.length === 0 ? "" : ` (${where.join(", ")})`}`
}

/** `ssm.run (document MyDoc, instance i-1): deny → allow`. */
export const awsModeChangeText = (change: AwsModeChange): string => `${awsCellText(change)}: ${change.before} → ${change.after}`

const capText = (cap: GrantCap): string => (cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`)

/** One line per change, loosening first, with the loophole warnings of each loosening that makes an action `allow`. */
export const awsChangeLines = (
  diff: AwsPolicyDiff,
): ReadonlyArray<{ readonly text: string; readonly loosens: boolean; readonly loopholes: ReadonlyArray<{ readonly action: string; readonly loophole: Loophole }> }> =>
  [
    ...diff.modes.map((c) => ({
      text: awsModeChangeText(c),
      loosens: c.loosens,
      loopholes: c.loosens && c.after === "allow" ? loopholesOf(awsPolicyRules, c.action) : [],
    })),
    ...diff.grantCaps.map((c) => ({ text: `${c.action} grant cap: ${capText(c.before)} → ${capText(c.after)}`, loosens: c.loosens, loopholes: [] })),
    ...diff.credentials.map((c) => ({
      text: `AWS credential ${c.credential}: account ${c.before ?? "none"} → ${c.after ?? "none"}`,
      loosens: c.loosens,
      loopholes: [],
    })),
    ...(diff.payloadVisibility === undefined
      ? []
      : [
          {
            text: diff.payloadVisibility.loosens
              ? `Approval payload visibility: ${diff.payloadVisibility.before} → ${diff.payloadVisibility.after} — approvers will see less request payload text on approvals and in History`
              : normalizePayloadVisibility(diff.payloadVisibility.before, "aws") === "counts_only" &&
                  normalizePayloadVisibility(diff.payloadVisibility.after, "aws") === "tool_names"
                ? `Approval payload visibility: ${diff.payloadVisibility.before} → ${diff.payloadVisibility.after} — declared tool names will appear on approvals and in History (no prompt previews)`
                : `Approval payload visibility: ${diff.payloadVisibility.before} → ${diff.payloadVisibility.after} — prompt text previews will appear on approvals and in History`,
            loosens: diff.payloadVisibility.loosens,
            loopholes: [],
          },
        ]),
  ].toSorted((a, b) => Number(b.loosens) - Number(a.loosens))

/** The rules `next` has that `baseline` lacks: added, or changed. */
const addedRules = (baseline: AwsPolicy, next: AwsPolicy): ReadonlyArray<AwsRule> => {
  const had = counts(baseline.rules)
  return next.rules.filter((r) => {
    const n = had.get(ruleKey(r)) ?? 0
    if (n > 0) had.set(ruleKey(r), n - 1)
    return n === 0
  })
}

/**
 * The warning of each `ask` or `deny` rule `next` adds or changes that
 * `secretSuffixWarning` flags (spar-17 §3). It widens nothing, so it is no
 * loophole, but the person reads it in the review and the ceremony, before
 * they sign.
 */
export const awsRuleWarnings = (baseline: AwsPolicy, next: AwsPolicy): PolicyChangePresentation["ruleWarnings"] =>
  addedRules(baseline, next).flatMap((rule) => {
    const loophole = secretSuffixWarning(rule)
    return loophole === undefined ? [] : [{ change: `${rule.mode} ${rule.action}`, loophole }]
  })

/**
 * The effective diff as the vault page's policy ceremony shows it, the
 * loosenings that need a loophole warning, and the rules the version adds
 * that carry their own (`awsRuleWarnings`). Too large to compare, each allow
 * rule the version adds gets its warnings instead.
 */
export const awsPolicyChange = (baseline: AwsPolicy, next: AwsPolicy): PolicyChangePresentation => {
  const diff = awsPolicyDiff(baseline, next)
  const lines = awsChangeLines(diff)
  const loosening = lines.filter((l) => l.loosens)
  const texts = loosening.map((l) => boundText(l.text, renderBounds.text))
  return {
    summary: {
      loosens: awsDiffLoosens(diff),
      too_large: diff.tooLargeToCompare,
      loosening: texts.slice(0, renderBounds.loosening),
      loosening_omitted: Math.max(0, texts.length - renderBounds.loosening),
      tightening_count: lines.length - loosening.length,
    },
    loopholes: diff.tooLargeToCompare
      ? addedRules(baseline, next)
          .filter((rule) => rule.mode === "allow")
          .flatMap((rule) => loopholesOf(awsPolicyRules, rule.action).map(({ loophole }) => ({ change: `${rule.action}: allow`, loophole })))
      : loosening.flatMap((line) => line.loopholes.map(({ loophole }) => ({ change: line.text, loophole }))),
    ruleWarnings: awsRuleWarnings(baseline, next),
  }
}

/** A high-impact change in `proposed` over `inForce`, or a comparison past its budget. */
export type AwsAgentProposalIssue =
  | { readonly _tag: "HighImpact"; readonly kind: "allow" | "credential-map" | "grant-cap"; readonly change: string }
  | { readonly _tag: "TooLarge" }

/**
 * Flags a high-impact change from `inForce` to `proposed` (§6, "High-impact"),
 * or `undefined` when none applies: a raised grant cap (`grant-cap`,
 * owner-only), a credential map change (`credential-map`), or a high-impact
 * action (`isAwsHighImpact`, every `deny` row among them) becoming `allow` in
 * some cell (`allow`).
 */
export const awsAgentProposalIssue = (inForce: AwsPolicy, proposed: AwsPolicy, work: number = maxAwsDiffWork): AwsAgentProposalIssue | undefined => {
  const raisedCap = raisedGrantCapIssue(awsActionNames, (name) => awsActions[name], inForce, proposed)
  if (raisedCap !== undefined) return { _tag: "HighImpact", kind: "grant-cap", change: raisedCap }
  const modes = diffAwsModes(inForce, proposed, work)
  if (modes === undefined) return { _tag: "TooLarge" }
  const [moved] = diffAwsCredentials(inForce, proposed)
  if (moved !== undefined) {
    return { _tag: "HighImpact", kind: "credential-map", change: `the AWS credential ${moved.credential} would map to account ${moved.after ?? "none"}` }
  }
  const name = (label: string): AwsActionName | undefined => awsActionNames.find((n) => n === label || label.startsWith(`${n}:`))
  const allowed = modes.find((c) => {
    const action = name(c.action)
    return c.after === "allow" && action !== undefined && isAwsHighImpact(action)
  })
  return allowed === undefined ? undefined : { _tag: "HighImpact", kind: "allow", change: `${awsModeChangeText(allowed)} would become allow` }
}
