/**
 * The effective difference between two policies, for the proposal page (D29,
 * spar 2.2): every (action, repo pattern, condition context) whose mode
 * changes, loosening changes first. `policyDiff` adds the grant caps, chatops
 * commands and merge labels that change, the ways a policy widens access
 * without a mode change, and the credential map, which decides which token a
 * request goes out with.
 *
 * The diff evaluates both policies on sample requests, not on rule text, so a
 * narrow rule that outranks a broad one shows as the cells it changes. Because a
 * pattern is only exact or `prefix*` (see `pattern.ts`), one sample per pattern
 * covers every case: a value matches a set of patterns that is either one exact
 * value or a chain of nested prefixes. The sample for "matches this prefix and
 * nothing narrower" is the prefix plus one character that no pattern extending
 * the prefix has at that position, computed from both policies' patterns, so no
 * longer prefix and no exact value can match it. No character is reserved for
 * it. Repo samples also cover every owner either policy lists, so owner-scope
 * changes show up. A target some rule conditions on also gets a sample without
 * it, since a rule that needs a missing target makes the action `deny`.
 *
 * Each action is compared only over the rules that can match it, and only at
 * the samples where a rule one policy has and the other lacks can match: where
 * no such rule matches, both policies match the same rules and decide alike.
 * A rule whose match reads the owner list or the gate labels counts as changed
 * when those change. The comparison stops at `maxDiffWork`; a diff that would
 * take more is `tooLargeToCompare` and counts as loosening (spar-06 §1).
 *
 * Labels in a change: an exact value, `prefix*` for values under that prefix
 * and no narrower pattern, `(other)` for values no pattern names, `(none)` for
 * a request without that target, `(no repo)` for one with neither repo nor
 * owner. A change without a label for a dimension holds for every request,
 * with the target or without it; `*` holds for every value but not for a
 * request without the target. `repo: "*"` means every request; `anyRepo`, the
 * repo's `*`, every request that names a repo or owner. `defaultBranch`
 * says whether the branch, base or ref was the repo's default branch: `yes`,
 * `no`, or `unknown` when the lookup gave none; a request without the branch
 * has no `defaultBranch` label. An exclusion (`forced`, `sensitive`, `fork`)
 * that a rule names is `yes`, `no`, or `unknown` for a fact the gate could
 * not read. `changeCovers` reads a change this way, and
 * every change agrees with `evaluate` on every request it covers.
 */
import {
  type ActionName,
  actionNames,
  actions,
  type ExclusionKey,
  exclusionKeys,
  type GrantCap,
  highImpactPushBranches,
  isHighImpact,
} from "./actions"
import type { ClassifiedAction, RepoName, Targets } from "./classified-action"
import { fold } from "../fold"
import type { Mode } from "../mode"
import {
  raisedGrantCapIssue,
} from "../policy"
import {
  actionPatternMatches,
  capWithin,
  type ChatopsMatch,
  chatopsKey,
  chatopsMatchOf,
  chatopsWordReposOf,
  agentWordCommands,
  defaultBranchToken,
  evaluateActionWork,
  exclusionFact,
  gateLabelToken,
  botAuthorToken,
  selfAuthorToken,
  grantCapFor,
  matchRule,
  type Policy,
  type Rule,
  targetConditionKeys,
} from "./policy"
import { globMatchesFolded } from "../pattern"
import type { PolicyEdit } from "./proposal"

const other = "(other)"
const none = "(none)"
const noRepo = "(no repo)"
const unknownDefault = "unknown"
/** Every value, but not the target's absence. Repos take `anyRepo`, since `repo: "*"` means every request. */
const anyValue = "*"
const anyRepo = "*/*"

export type DiffDimension = "agent" | (typeof targetConditionKeys)[number] | "defaultBranch" | "viewer" | ExclusionKey
type DimensionKey = DiffDimension | "repo"

export interface ModeChange {
  /** Action name, or `write.other:{operationId}`. */
  readonly action: string
  readonly repo: string
  readonly when: Readonly<Partial<Record<DiffDimension, string>>>
  readonly before: Mode
  readonly after: Mode
  /** The change gives the agent more: deny→ask, deny→allow, ask→allow. */
  readonly loosens: boolean
}

/**
 * The work one request's comparisons may do (spar-06 §1). A unit is one rule
 * matched against one sample request, or one pair of matching rules ranked.
 * An agent's proposal of 50 rules could otherwise ask for a cross product of
 * millions of samples and stall the process that answers `/v1/authorize`; at
 * this budget the worst proposal takes about a tenth of a second on Node on a
 * loaded two-core machine, and ordinary ones a few milliseconds.
 */
export const maxDiffWork = 250_000

/** What a comparison may still spend; shared by every comparison one request makes. */
export interface DiffBudget {
  left: number
}

export const diffBudget = (work = maxDiffWork): DiffBudget => ({ left: work })

const spend = (budget: DiffBudget, work: number): boolean => {
  budget.left -= work
  return budget.left >= 0
}

type MutableTargets = { -readonly [K in keyof Targets]: Targets[K] }

/** One sample request under construction. */
interface Point {
  agentId: string
  readonly targets: MutableTargets
}

interface Sample {
  /** `undefined`: the dimension does not apply here, and the row gets no label. */
  readonly label: string | undefined
  /** The sample leaves the target out. A row with it is never merged with value rows. */
  readonly absent: boolean
  readonly apply: (point: Point) => void
}

interface Dimension {
  readonly key: DimensionKey
  /** The samples to try at `point`, which holds the dimensions before this one. */
  readonly samplesAt: (point: Point) => ReadonlyArray<Sample>
  /** The label of every sample with a value. Rows that cover them all merge. */
  readonly valueLabels: ReadonlyArray<string>
  /** The label of the sample without the target, when the dimension has one. */
  readonly absentLabel: string | undefined
  /** The label of a request, split the way the samples split values; `undefined` when the dimension does not apply. */
  readonly classOf: (point: Point) => { readonly label: string; readonly absent: boolean } | undefined
}

const strictness: Record<Mode, number> = { allow: 0, ask: 1, deny: 2 }

const isToken = (p: string) =>
  p === defaultBranchToken || p === gateLabelToken || p === botAuthorToken || p === selfAuthorToken

const noop = () => undefined

/**
 * A value that starts with `prefix` and that no narrower pattern matches:
 * `prefix` plus the first character, from `a` up, that no text in `texts`
 * (exact values and prefixes) extending `prefix` has right after it.
 * `normalize` is the mapping the evaluator applies; the character must be its
 * own image under it.
 */
const freshValue = (prefix: string, texts: Iterable<string>, normalize: (s: string) => string = (s) => s): string => {
  const taken = new Set<number>()
  for (const text of texts) {
    const next = text.length > prefix.length && text.startsWith(prefix) ? text.codePointAt(prefix.length) : undefined
    if (next !== undefined) taken.add(next)
  }
  let code = 0x61
  while (
    taken.has(code) ||
    (code >= 0xd800 && code <= 0xdfff) ||
    normalize(String.fromCodePoint(code)) !== String.fromCodePoint(code)
  ) {
    code++
  }
  return prefix + String.fromCodePoint(code)
}

/**
 * A dimension over the values of one target: a sample per exact value, a
 * `freshValue` per prefix (`""` included), and, with `absentLabel`, one that
 * leaves the target out.
 */
const valueDimension = (
  key: DimensionKey,
  patterns: ReadonlyArray<string>,
  access: { readonly set: (point: Point, value: string) => void; readonly get: (point: Point) => string | undefined },
  options: { readonly normalize?: (s: string) => string; readonly absentLabel?: string } = {},
): Dimension => {
  const normalize = options.normalize ?? ((s: string) => s)
  const exact = new Set<string>()
  const prefixes = new Set<string>([""])
  for (const raw of patterns) {
    if (isToken(raw)) continue
    if (raw.endsWith("*")) prefixes.add(normalize(raw.slice(0, -1)))
    else exact.add(normalize(raw))
  }
  const texts = [...exact, ...prefixes]
  const prefixLabel = (prefix: string) => (prefix === "" ? other : `${prefix}*`)
  const values: ReadonlyArray<Sample> = [
    ...[...exact].map((value) => ({ label: value, absent: false, apply: (p: Point) => access.set(p, value) })),
    ...[...prefixes].map((prefix) => {
      const value = freshValue(prefix, texts, normalize)
      return { label: prefixLabel(prefix), absent: false, apply: (p: Point) => access.set(p, value) }
    }),
  ]
  const absentLabel = options.absentLabel
  const samples =
    absentLabel === undefined ? values : [...values, { label: absentLabel, absent: true, apply: noop }]
  const longestFirst = [...prefixes].sort((a, b) => b.length - a.length)
  return {
    key,
    samplesAt: () => samples,
    valueLabels: values.flatMap((s) => s.label ?? []),
    absentLabel,
    classOf: (point) => {
      const raw = access.get(point)
      // Without an absent sample no rule reads the target, so any value's label will do.
      if (raw === undefined) return absentLabel === undefined ? { label: other, absent: false } : { label: absentLabel, absent: true }
      const value = normalize(raw)
      if (exact.has(value)) return { label: value, absent: false }
      return { label: prefixLabel(longestFirst.find((prefix) => value.startsWith(prefix)) ?? ""), absent: false }
    },
  }
}

/** A login that names a GitHub App's account, as `~BOT` matches it. */
const isBotLogin = (login: string): boolean => fold(login).endsWith("[bot]")

/**
 * A review author's dimension: the values as `valueDimension` splits them,
 * matched ignoring case. When a rule names `~BOT`, each class of a prefix
 * splits again into a GitHub App's account (`name[bot]`) and any other; an
 * exact value is already one or the other.
 */
const authorDimension = (
  patterns: ReadonlyArray<string>,
  access: { readonly set: (point: Point, value: string) => void; readonly get: (point: Point) => string | undefined },
  absentLabel: string | undefined,
): Dimension => {
  const base = valueDimension("author", patterns, access, { normalize: fold, ...(absentLabel === undefined ? {} : { absentLabel }) })
  if (!patterns.includes(botAuthorToken)) return base
  const isPrefixClass = (label: string | undefined): label is string => label !== undefined && (label === other || label.endsWith("*"))
  const asBot = (label: string) => `${label} [bot]`
  return {
    ...base,
    samplesAt: (point) =>
      base.samplesAt(point).flatMap((sample) =>
        sample.absent || !isPrefixClass(sample.label)
          ? [sample]
          : [
              sample,
              {
                label: asBot(sample.label),
                absent: false,
                apply: (p: Point) => {
                  sample.apply(p)
                  access.set(p, `${access.get(p) ?? ""}[bot]`)
                },
              },
            ],
      ),
    valueLabels: base.valueLabels.flatMap((label) => (isPrefixClass(label) ? [label, asBot(label)] : [label])),
    classOf: (point) => {
      const found = base.classOf(point)
      const login = access.get(point)
      return found !== undefined && !found.absent && isPrefixClass(found.label) && login !== undefined && isBotLogin(login)
        ? { ...found, label: asBot(found.label) }
        : found
    },
  }
}

const ownerOfPattern = (pattern: string): string | undefined =>
  pattern === "*" ? undefined : pattern.slice(0, pattern.indexOf("/"))

const repoDimension = (
  name: ActionName,
  rules: ReadonlyArray<Rule>,
  policies: ReadonlyArray<Policy>,
): Dimension | undefined => {
  const conditions = actions[name].conditions
  const repoPatterns = rules.map((r) => r.repo)
  const owners = new Set([
    ...policies.flatMap((p) => p.owners),
    ...repoPatterns.flatMap((r) => ownerOfPattern(r) ?? []),
  ])
  const ownerClass = (owner: string) => ({ label: owners.has(owner) ? `${owner}/*` : other, absent: false })
  if (conditions.includes("repo")) {
    // Every repo pattern but `*` holds a `/`, so only the "(other)" sample lacks
    // one; doubling it keeps its owner out of every pattern and owner list.
    const dimension = valueDimension(
      "repo",
      [...repoPatterns, ...[...owners].map((o) => `${o}/*`)],
      {
        set: (p, value) => {
          p.targets.repo = value.includes("/") ? value : `${value}/${value}`
        },
        get: (p) => p.targets.repo,
      },
      { absentLabel: noRepo },
    )
    // A request with only an owner matches `*` and `{owner}/*`, as its `{owner}/*` sample does.
    return {
      ...dimension,
      classOf: (p) =>
        p.targets.repo === undefined && p.targets.owner !== undefined ? ownerClass(p.targets.owner) : dimension.classOf(p),
    }
  }
  if (conditions.includes("owner")) {
    const unlisted = freshValue("", owners)
    const values: ReadonlyArray<Sample> = [...owners, unlisted].map((owner) => ({
      label: owner === unlisted ? other : `${owner}/*`,
      absent: false,
      apply: (p: Point) => {
        p.targets.owner = owner
      },
    }))
    const samples = [...values, { label: noRepo, absent: true, apply: noop }]
    return {
      key: "repo",
      samplesAt: () => samples,
      valueLabels: values.flatMap((s) => s.label ?? []),
      absentLabel: noRepo,
      classOf: (p) => (p.targets.owner === undefined ? { label: noRepo, absent: true } : ownerClass(p.targets.owner)),
    }
  }
  return undefined
}

/**
 * Whether the branch, base or ref at `key` is the default branch. It applies
 * only to a request that names one; `unknown` is a default branch the lookup
 * did not give, which a `~DEFAULT_BRANCH` rule cannot decide.
 */
const defaultBranchDimension = (key: "base" | "branch" | "ref", usesDefault: boolean): Dimension => ({
  key: "defaultBranch",
  samplesAt: (point) => {
    const value = point.targets[key]
    if (value === undefined) return [{ label: undefined, absent: false, apply: noop }]
    return [
      { label: "no", absent: false, apply: (p) => (p.targets.defaultBranch = `${value}/`) },
      ...(usesDefault
        ? [
            { label: "yes", absent: false, apply: (p: Point) => (p.targets.defaultBranch = value) },
            { label: unknownDefault, absent: true, apply: noop },
          ]
        : []),
    ]
  },
  valueLabels: usesDefault ? ["no", "yes"] : ["no"],
  absentLabel: usesDefault ? unknownDefault : undefined,
  classOf: (point) => {
    const value = point.targets[key]
    if (value === undefined) return undefined
    const branch = point.targets.defaultBranch
    if (!usesDefault) return { label: "no", absent: false }
    if (branch === undefined) return { label: unknownDefault, absent: true }
    return { label: branch === value ? "yes" : "no", absent: false }
  },
})

/**
 * Whether `author` is the vaulted GitHub account (`~SELF`). Applies only to a
 * request that names an author; `unknown` is a viewer the lookup did not give,
 * which a `~SELF` rule cannot decide.
 */
const viewerDimension = (usesSelf: boolean): Dimension => ({
  key: "viewer",
  samplesAt: (point) => {
    const value = point.targets.author
    if (value === undefined) return [{ label: undefined, absent: false, apply: noop }]
    return [
      { label: "no", absent: false, apply: (p) => (p.targets.viewer = `${fold(value)}-other`) },
      ...(usesSelf
        ? [
            { label: "yes", absent: false, apply: (p: Point) => (p.targets.viewer = fold(value)) },
            { label: unknownDefault, absent: true, apply: noop },
          ]
        : []),
    ]
  },
  valueLabels: usesSelf ? ["no", "yes"] : ["no"],
  absentLabel: usesSelf ? unknownDefault : undefined,
  classOf: (point) => {
    const value = point.targets.author
    if (value === undefined) return undefined
    const viewer = point.targets.viewer
    if (!usesSelf) return { label: "no", absent: false }
    if (viewer === undefined) return { label: unknownDefault, absent: true }
    return { label: fold(viewer) === fold(value) ? "yes" : "no", absent: false }
  },
})

/** Closed 2-value dimension for `comment.delete` (`delete` vs `minimize`); every classified `comment.delete` sets `kind`. */
const kindDimension = (): Dimension => {
  const values: ReadonlyArray<Sample> = [
    { label: "delete", absent: false, apply: (p) => (p.targets.kind = "delete") },
    { label: "minimize", absent: false, apply: (p) => (p.targets.kind = "minimize") },
  ]
  return {
    key: "kind",
    samplesAt: () => values,
    valueLabels: ["delete", "minimize"],
    absentLabel: undefined,
    classOf: (point) => ({ label: point.targets.kind ?? "delete", absent: false }),
  }
}

/** Sets an exclusion's fact on a sample: a PR's head in the repo or in another one for `fork`. */
const setFact = (point: Point, key: ExclusionKey, value: boolean) => {
  if (key === "fork") {
    const repo = point.targets.repo
    if (repo !== undefined) point.targets.headRepo = value ? `${repo.slice(0, repo.indexOf("/"))}-fork/x` : repo
  } else point.targets[key] = value
}

/** An exclusion a rule names: the fact `no`, `yes`, or `unknown`, which makes such a rule ask. */
const exclusionDimension = (key: ExclusionKey): Dimension => ({
  key,
  samplesAt: () => [
    { label: "no", absent: false, apply: (p) => setFact(p, key, false) },
    { label: "yes", absent: false, apply: (p) => setFact(p, key, true) },
    { label: unknownDefault, absent: true, apply: noop },
  ],
  valueLabels: ["no", "yes"],
  absentLabel: unknownDefault,
  classOf: (point) => {
    const fact = exclusionFact({ action: "git.push", targets: point.targets, unresolved: [] }, key)
    return fact === undefined ? { label: unknownDefault, absent: true } : { label: fact ? "yes" : "no", absent: false }
  },
})

/** The dimensions `name` is compared over, from the patterns of `rules`, the rules that can match it. */
const dimensionsFor = (
  name: ActionName,
  rules: ReadonlyArray<Rule>,
  policies: ReadonlyArray<Policy>,
): ReadonlyArray<Dimension> => {
  const repo = repoDimension(name, rules, policies)
  const dims: Array<Dimension> = [
    ...(repo === undefined ? [] : [repo]),
    valueDimension(
      "agent",
      rules.flatMap((r) => r.when?.agent ?? []),
      { set: (p, v) => (p.agentId = v), get: (p) => p.agentId },
      { normalize: (v) => v.toLowerCase() },
    ),
  ]
  for (const key of targetConditionKeys) {
    if (!actions[name].conditions.includes(key)) continue
    const patterns = rules.flatMap((r) => r.when?.[key] ?? [])
    const absentLabel = patterns.length > 0 ? none : undefined
    if (key === "kind") {
      dims.push(kindDimension())
      continue
    }
    const access = {
      set: (p: Point, v: string) => (p.targets[key] = v),
      get: (p: Point) => p.targets[key],
    }
    if (key === "label") {
      const gates = patterns.includes(gateLabelToken) ? policies.flatMap((p) => p.gateLabels) : []
      dims.push(
        valueDimension(key, [...patterns, ...gates], access, {
          normalize: fold,
          ...(absentLabel === undefined ? {} : { absentLabel }),
        }),
      )
      continue
    }
    if (key === "author") {
      dims.push(authorDimension(patterns, access, absentLabel))
      dims.push(viewerDimension(patterns.includes(selfAuthorToken)))
      continue
    }
    if (key === "bot" || key === "command") {
      // The evaluator matches a bot and its command ignoring case, as labels (persona-03 §4). Every
      // `bot.invoke` names its bot (`botTargets`), so no request lacks one; a command may be absent.
      const absent = key === "bot" ? undefined : absentLabel
      dims.push(valueDimension(key, patterns, access, { normalize: fold, ...(absent === undefined ? {} : { absentLabel: absent }) }))
      continue
    }
    dims.push(valueDimension(key, patterns, access, absentLabel === undefined ? {} : { absentLabel }))
    if (key === "base" || key === "branch" || key === "ref") {
      dims.push(defaultBranchDimension(key, patterns.includes(defaultBranchToken)))
    }
  }
  for (const key of exclusionKeys) {
    if (actions[name].conditions.includes(key) && rules.some((r) => r.when?.[key] !== undefined)) dims.push(exclusionDimension(key))
  }
  return dims
}

const ruleKeys = new WeakMap<Rule, string>()

/** A rule's identity: two rules with the same key match and decide alike. */
const ruleKey = (rule: Rule): string => {
  const known = ruleKeys.get(rule)
  if (known !== undefined) return known
  const key = JSON.stringify([
    rule.action,
    rule.repo,
    rule.mode,
    Object.entries(rule.when ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  ])
  ruleKeys.set(rule, key)
  return key
}

const sameSet = (a: ReadonlyArray<string>, b: ReadonlyArray<string>) => {
  const x = new Set(a)
  const y = new Set(b)
  return x.size === y.size && [...x].every((v) => y.has(v))
}

/**
 * The rules that can decide differently under the two policies, each once:
 * those only one has, and those whose match reads the owner list or the gate
 * labels when those differ.
 */
const changedRules = (before: Policy, after: Policy): ReadonlyArray<Rule> => {
  const b = new Set(before.rules.map(ruleKey))
  const a = new Set(after.rules.map(ruleKey))
  const ownersDiffer = !sameSet(before.owners, after.owners)
  const gatesDiffer = !sameSet(before.gateLabels, after.gateLabels)
  const changed = new Map<string, Rule>()
  for (const rule of [...before.rules, ...after.rules]) {
    const key = ruleKey(rule)
    if (
      b.has(key) !== a.has(key) ||
      (ownersDiffer && rule.when?.ownerListed !== undefined) ||
      (gatesDiffer && rule.when?.label === gateLabelToken)
    ) {
      changed.set(key, rule)
    }
  }
  return [...changed.values()]
}

/**
 * `rule` with the conditions on dimensions not assigned yet dropped, so it
 * matches whatever they will be. A target condition otherwise stays: a point
 * without the target makes it indeterminate, which still counts as a match,
 * but a `command` condition does not match a point without a command
 * (persona-03 §4), so it waits for its dimension too.
 */
const relaxed = (rule: Rule, assigned: ReadonlySet<DimensionKey>): Rule => {
  const { agent, ownerListed, command, ...rest } = rule.when ?? {}
  const when = {
    ...rest,
    ...(agent === undefined || !assigned.has("agent") ? {} : { agent }),
    ...(ownerListed === undefined || !assigned.has("repo") ? {} : { ownerListed }),
    ...(command === undefined || !assigned.has("command") ? {} : { command }),
  }
  return { ...rule, repo: assigned.has("repo") ? rule.repo : "*", when }
}

interface Row {
  readonly labels: ReadonlyMap<DimensionKey, string>
  readonly before: Mode
  readonly after: Mode
}

/**
 * Merges the rows that differ only in one dimension and cover every sample
 * with a value there: into a row without the dimension's label when the row
 * without the target is among them, else into one labelled `*`.
 */
const collapse = (rows: ReadonlyArray<Row>, dims: ReadonlyArray<Dimension>): ReadonlyArray<Row> => {
  let current = rows
  for (const dim of dims) {
    const kept: Array<Row> = []
    const groups = new Map<string, Array<Row>>()
    for (const row of current) {
      const label = row.labels.get(dim.key)
      if (label === undefined) {
        kept.push(row)
        continue
      }
      const rest = [...row.labels].filter(([k]) => k !== dim.key).map(([k, v]) => `${k}=${v}`)
      const key = JSON.stringify([rest.sort(), row.before, row.after])
      const group = groups.get(key)
      if (group === undefined) groups.set(key, [row])
      else group.push(row)
    }
    for (const group of groups.values()) {
      const first = group[0]
      const seen = new Set(group.map((r) => r.labels.get(dim.key)))
      if (first === undefined || dim.valueLabels.some((label) => !seen.has(label))) {
        kept.push(...group)
        continue
      }
      const labels = new Map(first.labels)
      if (dim.absentLabel === undefined || seen.has(dim.absentLabel)) labels.delete(dim.key)
      else labels.set(dim.key, dim.key === "repo" ? anyRepo : anyValue)
      kept.push({ ...first, labels })
    }
    current = kept
  }
  return current
}

/** The operation ids `write.other:{operationId}` rules name, and `undefined` for every other one. */
const writeOtherOperations = (policies: ReadonlyArray<Policy>): ReadonlyArray<string | undefined> => {
  const ops = new Set<string>()
  for (const rule of policies.flatMap((p) => p.rules)) {
    if (rule.action.startsWith("write.other:")) ops.add(rule.action.slice("write.other:".length))
  }
  return [...ops, undefined]
}

/** One action (one operation of `write.other`) the diff compares. */
interface ActionScope {
  /** The label rows carry: the action, or `write.other:{operationId}`. */
  readonly label: string
  readonly name: ActionName
  /** The operation a sample request carries. */
  readonly operation: string | undefined
}

/** Every unlocked action, `write.other` once per operation a rule names and once for the rest. */
const actionScopes = (before: Policy, after: Policy): ReadonlyArray<ActionScope> => {
  const operations = writeOtherOperations([before, after])
  const otherOperation = freshValue("", operations.flatMap((op) => op ?? []))
  return actionNames.flatMap((name) => {
    if (actions[name].locked) return []
    return (name === "write.other" ? operations : [undefined]).map((named) => ({
      label: name === "write.other" && named !== undefined ? `${name}:${named}` : name,
      name,
      operation: name === "write.other" ? (named ?? otherOperation) : undefined,
    }))
  })
}

const canMatch = (scope: ActionScope) => (rule: Rule) => actionPatternMatches(rule.action, scope.name, scope.operation)

/** A policy with only the rules that can match `scope`'s action; nothing else reads them. */
const narrowed = (policy: Policy, scope: ActionScope): Policy => ({ ...policy, rules: policy.rules.filter(canMatch(scope)) })

/** `samples`: rules neither policy has, whose patterns split the samples too. */
const dimensionsOf = (scope: ActionScope, policies: readonly [Policy, Policy], samples: ReadonlyArray<Rule> = []) =>
  dimensionsFor(scope.name, [...policies[0].rules, ...policies[1].rules, ...samples], policies)

const classified = (scope: ActionScope, point: Point): ClassifiedAction => ({
  action: scope.name,
  targets: point.targets,
  unresolved: [],
  ...(scope.operation === undefined ? {} : { operation: scope.operation }),
})

/**
 * The rows where `scope`'s action changes mode, or `undefined` once `budget`
 * runs out. It walks the samples dimension by dimension and goes deeper only
 * where a changed rule can still match.
 */
const compareAction = (
  scope: ActionScope,
  policies: readonly [Policy, Policy],
  changed: ReadonlyArray<Rule>,
  budget: DiffBudget,
  samples: ReadonlyArray<Rule>,
): ReadonlyArray<ModeChange> | undefined => {
  const dims = dimensionsOf(scope, policies, samples)
  const assigned = new Set<DimensionKey>()
  const relaxedAt = [
    changed.map((rule) => relaxed(rule, assigned)),
    ...dims.map((dim) => {
      assigned.add(dim.key)
      return changed.map((rule) => relaxed(rule, assigned))
    }),
  ]
  /**
   * The changed rules among `alive` that can still match a request extending
   * `point`, with the dimensions up to `depth` assigned; `undefined` once the
   * budget runs out. A rule that cannot match a point cannot match a narrower
   * one, so each point checks only what its parent kept.
   */
  const admitted = (depth: number, point: Point, alive: ReadonlyArray<number>): ReadonlyArray<number> | undefined => {
    if (!spend(budget, 1 + 2 * alive.length)) return undefined
    const rules = relaxedAt[depth] ?? []
    const action = classified(scope, point)
    return alive.filter((i) => {
      const rule = rules[i]
      return (
        rule !== undefined &&
        policies.some((policy) => matchRule(policy, rule, point.agentId, action)._tag !== "NoMatch")
      )
    })
  }
  const rows: Array<Row> = []
  const visit = (
    depth: number,
    point: Point,
    labels: ReadonlyArray<readonly [DimensionKey, string]>,
    alive: ReadonlyArray<number>,
  ): boolean => {
    const dim = dims[depth]
    if (dim === undefined) {
      const action = classified(scope, point)
      const b = evaluateActionWork(policies[0], point.agentId, action)
      const a = evaluateActionWork(policies[1], point.agentId, action)
      if (!spend(budget, b.work + a.work)) return false
      if (a.decision.mode === b.decision.mode) return true
      rows.push({ labels: new Map(labels), before: b.decision.mode, after: a.decision.mode })
      return spend(budget, 4 * dims.length)
    }
    for (const sample of dim.samplesAt(point)) {
      const next: Point = { agentId: point.agentId, targets: { ...point.targets } }
      sample.apply(next)
      const kept = admitted(depth + 1, next, alive)
      if (kept === undefined) return false
      if (kept.length === 0) continue
      const labelled = sample.label === undefined ? labels : [...labels, [dim.key, sample.label] as const]
      if (!visit(depth + 1, next, labelled, kept)) return false
    }
    return true
  }
  const root: Point = { agentId: "", targets: {} }
  const alive = admitted(
    0,
    root,
    changed.map((_, i) => i),
  )
  if (alive === undefined) return undefined
  if (alive.length === 0) return []
  if (!visit(0, root, [], alive)) return undefined
  return collapse(rows, dims).map((row) => {
    const when: Partial<Record<DiffDimension, string>> = {}
    for (const [key, value] of row.labels) if (key !== "repo") when[key] = value
    return {
      action: scope.label,
      repo: row.labels.get("repo") ?? "*",
      when,
      before: row.before,
      after: row.after,
      loosens: strictness[row.after] < strictness[row.before],
    }
  })
}

/** A comparison of some actions only, with more samples. */
export interface DiffFocus {
  readonly actions: ReadonlyArray<ActionName>
  /**
   * Rules neither policy needs to have, whose patterns split the samples too,
   * so no change row mixes values on both sides of one of them.
   */
  readonly samples: ReadonlyArray<Rule>
}

/**
 * Every cell whose effective mode differs between `before` and `after`,
 * loosening first, or `undefined` when the comparison would spend more than
 * `budget`. With `focus`, only its actions, split at its sample patterns too.
 */
export const diffPolicies = (
  before: Policy,
  after: Policy,
  budget: DiffBudget = diffBudget(),
  focus?: DiffFocus,
): ReadonlyArray<ModeChange> | undefined => {
  const changed = changedRules(before, after)
  if (changed.length === 0) return []
  const changes: Array<ModeChange> = []
  for (const scope of actionScopes(before, after)) {
    if (focus !== undefined && !focus.actions.includes(scope.name)) continue
    const here = changed.filter(canMatch(scope))
    if (here.length === 0) continue
    const samples = focus?.samples.filter(canMatch(scope)) ?? []
    const rows = compareAction(scope, [narrowed(before, scope), narrowed(after, scope)], here, budget, samples)
    if (rows === undefined) return undefined
    changes.push(...rows)
  }
  return changes.sort(
    (x, y) =>
      Number(y.loosens) - Number(x.loosens) ||
      strictness[x.after] - strictness[y.after] ||
      strictness[y.before] - strictness[x.before] ||
      x.action.localeCompare(y.action) ||
      x.repo.localeCompare(y.repo),
  )
}

/**
 * Where a concrete request falls in `diffPolicies(before, after)`: its action
 * label, its label in each dimension, and the dimensions it has no value in.
 */
export interface DiffCell {
  readonly action: string
  readonly labels: ReadonlyMap<string, string>
  readonly absent: ReadonlySet<string>
}

export const diffCell = (before: Policy, after: Policy, agentId: string, action: ClassifiedAction): DiffCell => {
  const operations = writeOtherOperations([before, after])
  const named = action.action === "write.other" && operations.includes(action.operation) ? action.operation : undefined
  const label = named === undefined ? action.action : `write.other:${named}`
  const scope = actionScopes(before, after).find((s) => s.label === label)
  const labels = new Map<string, string>()
  const absent = new Set<string>()
  const point: Point = { agentId, targets: { ...action.targets } }
  const dims = scope === undefined ? [] : dimensionsOf(scope, [narrowed(before, scope), narrowed(after, scope)])
  for (const dim of dims) {
    const cell = dim.classOf(point)
    if (cell === undefined) continue
    labels.set(dim.key, cell.label)
    if (cell.absent) absent.add(dim.key)
  }
  return { action: label, labels, absent }
}

/**
 * Whether `change` covers the request in `cell`: each label it names is the
 * request's, or `*` and the request has a value there.
 */
export const changeCovers = (change: ModeChange, cell: DiffCell): boolean => {
  if (change.action !== cell.action) return false
  const named: Array<readonly [string, string]> = Object.entries(change.when).flatMap(([k, v]) =>
    v === undefined ? [] : [[k, v] as const],
  )
  if (change.repo !== "*") named.push(["repo", change.repo])
  return named.every(([key, value]) =>
    value === (key === "repo" ? anyRepo : anyValue)
      ? cell.labels.has(key) && !cell.absent.has(key)
      : cell.labels.get(key) === value,
  )
}

/**
 * `policy`, the result of `edits` on `inForce`, without what edit `index`
 * contributed to it; `undefined` when a later edit undid it.
 */
const withoutEdit = (
  policy: Policy,
  inForce: Policy,
  edits: ReadonlyArray<PolicyEdit>,
  index: number,
): Policy | undefined => {
  const edit = edits[index]
  if (edit === undefined) return undefined
  const listWithout = (list: ReadonlyArray<string>, value: string) =>
    list.includes(value) ? list.filter((v) => v !== value) : undefined
  const listWith = (list: ReadonlyArray<string>, value: string) => (list.includes(value) ? undefined : [...list, value])
  switch (edit._tag) {
    case "AddRule": {
      const key = ruleKey(edit.rule)
      const index = policy.rules.findIndex((r) => ruleKey(r) === key)
      return index < 0 ? undefined : { ...policy, rules: policy.rules.filter((_, i) => i !== index) }
    }
    case "RemoveRule": {
      const key = ruleKey(edit.rule)
      return policy.rules.some((r) => ruleKey(r) === key) ? undefined : { ...policy, rules: [...policy.rules, edit.rule] }
    }
    case "AddOwner": {
      const owners = listWithout(policy.owners, edit.owner)
      return owners === undefined ? undefined : { ...policy, owners }
    }
    case "RemoveOwner": {
      const owners = listWith(policy.owners, edit.owner)
      return owners === undefined ? undefined : { ...policy, owners }
    }
    case "AddGateLabel": {
      const gateLabels = listWithout(policy.gateLabels, edit.label)
      return gateLabels === undefined ? undefined : { ...policy, gateLabels }
    }
    case "RemoveGateLabel": {
      const gateLabels = listWith(policy.gateLabels, edit.label)
      return gateLabels === undefined ? undefined : { ...policy, gateLabels }
    }
    case "AddMergeLabel": {
      const mergeLabels = listWithout(policy.mergeLabels ?? [], edit.label)
      return mergeLabels === undefined ? undefined : { ...policy, mergeLabels }
    }
    case "RemoveMergeLabel": {
      const mergeLabels = listWith(policy.mergeLabels ?? [], edit.label)
      return mergeLabels === undefined ? undefined : { ...policy, mergeLabels }
    }
    case "AddChatopsCommand": {
      const key = chatopsKey(edit.chatops.command)
      const original = inForce.chatops.find((c) => chatopsKey(c.command) === key)
      const index = policy.chatops.findIndex((c) => chatopsKey(c.command) === key)
      if (index < 0) return undefined
      if (original !== undefined) return { ...policy, chatops: policy.chatops.with(index, original) }
      return { ...policy, chatops: policy.chatops.filter((_, i) => i !== index) }
    }
    case "RemoveChatopsCommand": {
      const key = chatopsKey(edit.chatops.command)
      return policy.chatops.some((c) => chatopsKey(c.command) === key)
        ? undefined
        : { ...policy, chatops: [...policy.chatops, edit.chatops] }
    }
    case "SetChatopsMatch": {
      const key = chatopsKey(edit.command)
      const index = policy.chatops.findIndex((c) => chatopsKey(c.command) === key)
      const known = policy.chatops[index]
      if (known === undefined || chatopsMatchOf(known) !== edit.match) return undefined
      const { command, action } = known
      const wordRepos = chatopsWordReposOf(known)
      return {
        ...policy,
        chatops: policy.chatops.with(index, {
          command,
          action,
          ...(edit.match === "word" ? {} : { match: "word" }),
          ...(wordRepos.length === 0 ? {} : { wordRepos }),
        }),
      }
    }
    case "SetGrantCap":
    case "RemoveGrantCap": {
      const action = edit._tag === "SetGrantCap" ? edit.override.action : edit.action
      const capOf = (e: PolicyEdit) =>
        e._tag === "SetGrantCap" && e.override.action === action
          ? [e.override]
          : e._tag === "RemoveGrantCap" && e.action === action
            ? []
            : undefined
      // A later edit sets the cap again, so this one decides nothing.
      if (edits.slice(index + 1).some((e) => capOf(e) !== undefined)) return policy
      const was = edits
        .slice(0, index)
        .reduce((cap, e) => capOf(e) ?? cap, inForce.grantCaps.filter((o) => o.action === action))
      return { ...policy, grantCaps: [...policy.grantCaps.filter((o) => o.action !== action), ...was] }
    }
    case "SetReadCredential": {
      if (edits.slice(index + 1).some((e) => e._tag === "SetReadCredential")) return policy
      const was = edits
        .slice(0, index)
        .reduce<string | undefined>((cred, e) => (e._tag === "SetReadCredential" ? e.credential : cred), inForce.readCredential)
      const { readCredential: _dropped, ...rest } = policy
      return was === undefined ? rest : { ...rest, readCredential: was }
    }
  }
}

/**
 * The edits of a proposal that change nothing about what `policy`, the
 * proposal applied to `inForce`, decides: without the edit every mode, grant
 * cap, chatops command and merge label stays as it is (persona-01 §5). An
 * edit the budget leaves no room to check is not listed.
 */
export const editsWithoutEffect = (
  inForce: Policy,
  policy: Policy,
  edits: ReadonlyArray<PolicyEdit>,
  budget: DiffBudget = diffBudget(),
): ReadonlyArray<number> =>
  edits.flatMap((_, index) => {
    if (budget.left <= 0) return []
    const without = withoutEdit(policy, inForce, edits, index)
    if (without === undefined) return []
    if (
      diffGrantCaps(without, policy).length > 0 ||
      diffChatops(without, policy).length > 0 ||
      diffMergeLabels(without, policy).length > 0 ||
      diffCredentials(without, policy).length > 0
    ) {
      return []
    }
    const modes = diffPolicies(without, policy, budget)
    return modes !== undefined && modes.length === 0 ? [index] : []
  })

export interface GrantCapChange {
  readonly action: ActionName
  readonly before: GrantCap
  readonly after: GrantCap
  /** The new cap allows a grant the old one did not. */
  readonly loosens: boolean
}

/** Every action whose grant cap in force changes. */
export const diffGrantCaps = (before: Policy, after: Policy): ReadonlyArray<GrantCapChange> =>
  actionNames.flatMap((action) => {
    const b = grantCapFor(before, action)
    const a = grantCapFor(after, action)
    if (capWithin(a, b) && capWithin(b, a)) return []
    return [{ action, before: b, after: a, loosens: !capWithin(a, b) }]
  })

export interface ChatopsChange {
  /** The command as the matcher compares it (`chatopsKey`). */
  readonly command: string
  /** The action the command triggers, or `null` where the policy has no such command. */
  readonly before: ActionName | null
  readonly after: ActionName | null
  /** How the command matches (`chatopsMatchOf`), or `null` where the policy has no such command. */
  readonly beforeMatch: ChatopsMatch | null
  readonly afterMatch: ChatopsMatch | null
  /** Exact repos where the command matches as a whole word (skipping inline code), when non-empty (C-chatops-word-repos). */
  readonly beforeWordRepos?: ReadonlyArray<RepoName>
  readonly afterWordRepos?: ReadonlyArray<RepoName>
  /**
   * A removed or remapped command, one that goes from `anywhere` to `word`
   * (C187), or one that adds any repo to `wordRepos` (C-chatops-word-repos):
   * texts carrying it get looser.
   */
  readonly loosens: boolean
}

const sortedRepos = (repos: ReadonlyArray<RepoName>): ReadonlyArray<RepoName> => [...repos].sort()

const sameRepoList = (a: ReadonlyArray<RepoName>, b: ReadonlyArray<RepoName>): boolean =>
  a.length === b.length && a.every((repo, i) => repo === b[i])

const addedWordRepos = (change: ChatopsChange): ReadonlyArray<RepoName> => {
  const before = new Set(change.beforeWordRepos ?? [])
  return (change.afterWordRepos ?? []).filter((repo) => !before.has(repo))
}

/** Every chatops command added, removed, mapped to another action, matched another way or scoped to other repos; loosening first. */
export const diffChatops = (before: Policy, after: Policy): ReadonlyArray<ChatopsChange> => {
  const index = (policy: Policy) => new Map(policy.chatops.map((c) => [chatopsKey(c.command), c]))
  const b = index(before)
  const a = index(after)
  const changes: Array<ChatopsChange> = []
  for (const command of new Set([...b.keys(), ...a.keys()])) {
    const was = b.get(command)
    const now = a.get(command)
    const beforeMatch = was === undefined ? null : chatopsMatchOf(was)
    const afterMatch = now === undefined ? null : chatopsMatchOf(now)
    const beforeWordRepos = was === undefined ? [] : sortedRepos(chatopsWordReposOf(was))
    const afterWordRepos = now === undefined ? [] : sortedRepos(chatopsWordReposOf(now))
    const wasAction = was?.action ?? null
    const nowAction = now?.action ?? null
    if (wasAction === nowAction && beforeMatch === afterMatch && sameRepoList(beforeWordRepos, afterWordRepos)) continue
    const toWord = beforeMatch === "anywhere" && afterMatch === "word"
    const beforeRepoSet = new Set(beforeWordRepos)
    const addsWordRepo = afterWordRepos.some((repo) => !beforeRepoSet.has(repo))
    changes.push({
      command,
      before: wasAction,
      after: nowAction,
      beforeMatch,
      afterMatch,
      ...(beforeWordRepos.length === 0 ? {} : { beforeWordRepos }),
      ...(afterWordRepos.length === 0 ? {} : { afterWordRepos }),
      loosens: wasAction !== null && (nowAction !== wasAction || toWord || addsWordRepo),
    })
  }
  return changes.sort((x, y) => Number(y.loosens) - Number(x.loosens) || x.command.localeCompare(y.command))
}

export interface MergeLabelChange {
  /** A pattern of the policy's `mergeLabels`. */
  readonly label: string
  /** Whether the new policy has it. */
  readonly marked: boolean
  /** A dropped merge label: adding it no longer freezes the PR's head branch. */
  readonly loosens: boolean
}

/** Every merge label the policy adds or drops, compared through `fold`; loosening first (spar-10 §1b). */
export const diffMergeLabels = (before: Policy, after: Policy): ReadonlyArray<MergeLabelChange> => {
  const index = (policy: Policy) => new Map((policy.mergeLabels ?? []).map((label) => [fold(label), label]))
  const b = index(before)
  const a = index(after)
  const changes: Array<MergeLabelChange> = [
    ...[...b].filter(([key]) => !a.has(key)).map(([, label]) => ({ label, marked: false, loosens: true })),
    ...[...a].filter(([key]) => !b.has(key)).map(([, label]) => ({ label, marked: true, loosens: false })),
  ]
  return changes.sort((x, y) => Number(y.loosens) - Number(x.loosens) || x.label.localeCompare(y.label))
}

export interface CredentialChange {
  /** The owner whose credential changes, or `null` for the read credential. */
  readonly owner: string | null
  /** The credential id, or `null` where the policy names none. */
  readonly before: string | null
  readonly after: string | null
  /** A credential named where none was, or another one: requests scro refused may go out with it. */
  readonly loosens: boolean
}

/** Every owner whose credential changes, then the read credential; loosening first. */
export const diffCredentials = (before: Policy, after: Policy): ReadonlyArray<CredentialChange> => {
  const index = (policy: Policy) => new Map((policy.credentials ?? []).map((c) => [c.owner, c.credential]))
  const b = index(before)
  const a = index(after)
  const changes: Array<CredentialChange> = []
  for (const owner of [...new Set([...b.keys(), ...a.keys()])].sort()) {
    const was = b.get(owner) ?? null
    const now = a.get(owner) ?? null
    if (was !== now) changes.push({ owner, before: was, after: now, loosens: now !== null })
  }
  const readBefore = before.readCredential ?? null
  const readAfter = after.readCredential ?? null
  if (readBefore !== readAfter) {
    changes.push({ owner: null, before: readBefore, after: readAfter, loosens: readAfter !== null })
  }
  return changes.sort((x, y) => Number(y.loosens) - Number(x.loosens))
}

/** Everything a new policy changes in effect: modes, grant caps, chatops commands, merge labels, credentials. */
export interface PolicyDiff {
  readonly modes: ReadonlyArray<ModeChange>
  /**
   * The mode comparison ran past its budget (`maxDiffWork`): `modes` is empty,
   * the change counts as loosening, and the person reads the edits instead.
   */
  readonly tooLargeToCompare: boolean
  readonly grantCaps: ReadonlyArray<GrantCapChange>
  readonly chatops: ReadonlyArray<ChatopsChange>
  readonly mergeLabels: ReadonlyArray<MergeLabelChange>
  readonly credentials: ReadonlyArray<CredentialChange>
}

export const policyDiff = (before: Policy, after: Policy, budget: DiffBudget = diffBudget()): PolicyDiff => {
  const modes = diffPolicies(before, after, budget)
  return {
    modes: modes ?? [],
    tooLargeToCompare: modes === undefined,
    grantCaps: diffGrantCaps(before, after),
    chatops: diffChatops(before, after),
    mergeLabels: diffMergeLabels(before, after),
    credentials: diffCredentials(before, after),
  }
}

/** Whether any change gives agents more; such a change needs a second confirm. A diff too large to compare does. */
export const diffLoosens = (diff: PolicyDiff): boolean =>
  diff.tooLargeToCompare ||
  [...diff.modes, ...diff.grantCaps, ...diff.chatops, ...diff.mergeLabels, ...diff.credentials].some(
    (change) => change.loosens,
  )

/** The one event whose rerun is not high-impact (D123): CI the agent can trigger by pushing anyway. */
const routineRerunEvent = "pull_request"

/**
 * Split the `git.push` samples at the default branch and each high-impact
 * branch pattern, and the `workflow.rerun` samples at `routineRerunEvent`.
 */
const highImpactSamples: ReadonlyArray<Rule> = [
  ...[defaultBranchToken, ...highImpactPushBranches].map(
    (branch): Rule => ({ action: "git.push", repo: "*", when: { branch }, mode: "ask" }),
  ),
  { action: "workflow.rerun", repo: "*", when: { event: routineRerunEvent }, mode: "ask" },
]

/**
 * Label actions an agent's proposal cannot make `allow` on a gate label
 * (spar-09 §1.3): adding a gate label runs CI with secrets or deploys.
 */
const gateLabelActions: ReadonlyArray<ActionName> = ["label.add", "label.remove"]

/** Split the label samples at each gate label in force. */
const gateLabelSamples = (gates: ReadonlyArray<string>): ReadonlyArray<Rule> =>
  gateLabelActions.flatMap((action) => gates.map((label): Rule => ({ action, repo: "*", when: { label }, mode: "ask" })))

/**
 * Whether a label change covers a gate label in force: every label, one that
 * matches a gate pattern, or a prefix that overlaps one. With the samples
 * split at each gate, a value no pattern names or no label covers none.
 */
const coversGateLabel = (change: ModeChange, gates: ReadonlyArray<string>): boolean => {
  const label = change.when.label
  if (label === undefined || label === anyValue) return true
  if (label === none || label === other) return false
  if (!label.endsWith("*")) return gates.some((gate) => globMatchesFolded(gate, label))
  const prefix = fold(label.slice(0, -1))
  return gates.some((gate) => {
    const folded = fold(gate)
    if (!folded.endsWith("*")) return folded.startsWith(prefix)
    const gatePrefix = folded.slice(0, -1)
    return gatePrefix.startsWith(prefix) || prefix.startsWith(gatePrefix)
  })
}

/**
 * Whether a `git.push` change covers the default branch or a branch of
 * `highImpactPushBranches`. With the samples split at both, a row off the
 * default branch whose branch label is outside those patterns covers none.
 */
const coversHighImpactPush = (change: ModeChange): boolean => {
  if (change.when.defaultBranch !== "no") return true
  const branch = change.when.branch
  if (branch === undefined || branch === anyValue || branch === none) return true
  const text = branch.endsWith("*") ? branch.slice(0, -1) : branch
  return highImpactPushBranches.some((pattern) =>
    pattern.endsWith("*") ? text.startsWith(pattern.slice(0, -1)) : branch === pattern,
  )
}

/** `pr.merge on acme/web (base main)`, the way an agent reads a change. */
const changeText = (change: ModeChange): string => {
  const where = change.repo === "*" ? "every repo" : change.repo === anyRepo ? "any repo" : change.repo
  const when = Object.entries(change.when).map(([key, value]) => `${key} ${value}`)
  return `${change.action} on ${where}${when.length === 0 ? "" : ` (${when.join(", ")})`}`
}

/**
 * Kind of high-impact change `agentProposalIssue` found. Every kind may be
 * proposed on its own (one edit per proposal) and requires the person's red
 * confirmation on the proposal review before signing.
 */
export type GithubHighImpactKind = "allow" | "gate-label" | "merge-label" | "chatops" | "chatops-scope" | "grant-cap"

/** A high-impact change in `proposed` over `inForce`, or a comparison past its budget. */
export type AgentProposalIssue =
  | { readonly _tag: "HighImpact"; readonly kind: GithubHighImpactKind; readonly change: string }
  | { readonly _tag: "TooLarge" }

/** A loosening chatops change that does not trigger red confirmation: one of `agentWordCommands` from `anywhere` to `word`, nothing else. */
const agentMayLoosen = (change: ChatopsChange): boolean =>
  change.before === "bot.invoke" &&
  change.after === "bot.invoke" &&
  change.beforeMatch === "anywhere" &&
  change.afterMatch === "word" &&
  agentWordCommands.includes(change.command) &&
  addedWordRepos(change).length === 0

/**
 * Flags a high-impact change from `inForce` to `proposed` (D177, spar-07 H4,
 * spar-09 §1.3), or `undefined` when none applies:
 * - `gate-label`: a gate label is dropped, or `label.add`/`label.remove` of a
 *   gate label becomes `allow`.
 * - `merge-label`: a merge label is dropped (spar-10 §1b).
 * - `chatops`: a chatops command is dropped, remapped or changed from
 *   `anywhere` to `word`, unless it is one of `agentWordCommands` changed to
 *   `word` (C211).
 * - `allow`: a high-impact action (`isHighImpact`; `git.push` on the default
 *   branch or a `highImpactPushBranches` branch, `workflow.rerun` of a run
 *   other than `pull_request`) becomes `allow`.
 * - `TooLarge`: the comparison hit `budget`.
 * Any `HighImpact` change may be proposed only as a single-edit proposal and
 * requires red confirmation before signing; `TooLarge` is refused.
 */
export const agentProposalIssue = (
  inForce: Policy,
  proposed: Policy,
  budget: DiffBudget = diffBudget(),
): AgentProposalIssue | undefined => {
  const raisedCap = raisedGrantCapIssue(actionNames, (name) => actions[name], inForce, proposed)
  if (raisedCap !== undefined) {
    return { _tag: "HighImpact", kind: "grant-cap", change: raisedCap }
  }
  const gates = inForce.gateLabels
  const droppedGate = gates.find((gate) => !proposed.gateLabels.some((label) => fold(label) === fold(gate)))
  if (droppedGate !== undefined) {
    return {
      _tag: "HighImpact",
      kind: "gate-label",
      change: `the gate label ${JSON.stringify(droppedGate)} would no longer ask, so an agent could add or remove it without asking`,
    }
  }
  const [unmarked] = diffMergeLabels(inForce, proposed).filter((c) => c.loosens)
  if (unmarked !== undefined) {
    return {
      _tag: "HighImpact",
      kind: "merge-label",
      change: `the merge label ${JSON.stringify(unmarked.label)} would no longer freeze a PR's head branch when added, so a bot could merge whatever an agent pushes after it`,
    }
  }
  const modes = diffPolicies(inForce, proposed, budget, {
    actions: [...actionNames.filter(isHighImpact), ...gateLabelActions],
    samples: [...highImpactSamples, ...gateLabelSamples(gates)],
  })
  if (modes === undefined) return { _tag: "TooLarge" }
  const allowedGateLabel = modes.find(
    (c) => c.after === "allow" && (c.action === "label.add" || c.action === "label.remove") && coversGateLabel(c, gates),
  )
  if (allowedGateLabel !== undefined) {
    return { _tag: "HighImpact", kind: "gate-label", change: `${changeText(allowedGateLabel)} would become allow` }
  }
  const chatopsChanges = diffChatops(inForce, proposed)
  const scoped = chatopsChanges.find((c) => addedWordRepos(c).length > 0)
  if (scoped !== undefined) {
    const added = addedWordRepos(scoped)
    return {
      _tag: "HighImpact",
      kind: "chatops-scope",
      change: `the chatops command ${JSON.stringify(scoped.command)} would match only as a whole word (skipping inline code) in ${added.join(", ")}, which only the person can set on the policy page`,
    }
  }
  const loosened = chatopsChanges.find((c) => c.loosens && !agentMayLoosen(c))
  if (loosened !== undefined && loosened.before !== null) {
    const command = JSON.stringify(loosened.command)
    if (loosened.after !== loosened.before) {
      return {
        _tag: "HighImpact",
        kind: "chatops",
        change: `the chatops command ${command} would no longer count as ${loosened.before}, so an agent could post it without asking`,
      }
    }
    return {
      _tag: "HighImpact",
      kind: "chatops",
      change: `the chatops command ${command} would match only as a whole word, though a workflow may test it with contains(), which also fires inside a longer word, so an agent could start that workflow without asking`,
    }
  }
  const coveredHighImpact = (c: ModeChange) =>
    c.action === "git.push"
      ? coversHighImpactPush(c)
      : c.action === "workflow.rerun"
        ? c.when.event !== routineRerunEvent
        : c.action !== "label.add" && c.action !== "label.remove"
  const allowed = modes.find((c) => c.after === "allow" && coveredHighImpact(c))
  return allowed === undefined ? undefined : { _tag: "HighImpact", kind: "allow", change: `${changeText(allowed)} would become allow` }
}
