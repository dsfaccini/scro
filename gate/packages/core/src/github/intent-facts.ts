/**
 * The facts and agent-written text an intent carries, looked up through the
 * `Resolver` when the approval is created.
 *
 * To show more for an action, add a gatherer to `gatherers`: it receives one
 * classified action with its mode and returns facts (things scro looked up
 * or computed) and agent text (things the agent wrote, stripped when the
 * intent is built). A failed lookup is shown as a fact that could not be
 * looked up; it never fails the approval, because the evaluator already
 * denied every action whose policy-relevant targets did not resolve.
 *
 * An `ask` action is unreviewable when scro cannot show the person what it
 * does (spar 2.4: a default-branch or tag push of a commit GitHub does not
 * have). Its
 * gatherer returns a deny message in `unreviewable`, and scro denies the
 * request instead of asking.
 *
 * Fact keys are `<subject>:<name>`, e.g. `pr:octo/hello#12:checks`. The page
 * marks a fact for attention by its name and value (`factNeedsAttention`).
 */
import { Clock, Effect, Result } from "effect"
import type { ActionName } from "./actions"
import type { ClassifiedAction, CommitSha, RepoName } from "./classified-action"
import { isJsonObject, type JsonValue, parseStrictJsonText } from "./classify/json"
import type { RequestFactsContext } from "./classify/index"
import { fold } from "../fold"
import { canonicalJson } from "../intent"
import { utf8 } from "../digest"
import { lookupFailure, retryNextStep } from "./agent-words"
import { botCommandFreezesPr, freezeTrigger } from "./freeze"
import { type AgentText, actionLabel, type IntentFact, invisibleCount, targetLabel } from "./intent-schema"
import type { Mode } from "../mode"
import { renderBounds } from "../render-model"
import { chatopsKey, isGateLabel, type Policy } from "./policy"
import {
  type BranchComparison,
  type DiffFile,
  type PullRequestFiles,
  type ReleaseAsset,
  Resolver,
  type ResolverError,
  type VariableRef,
  variableKey,
} from "./resolver"
import { isSensitivePath } from "./sensitive-paths"
import { type Unshown, unshownFact, unshownMembers, unshownOfMutations, wholeBody } from "../unshown"

/** One action of the request and its mode under the policy. */
export interface GatherInput {
  readonly action: ClassifiedAction
  readonly mode: Mode
}

export interface GatheredFacts {
  readonly facts: ReadonlyArray<IntentFact>
  readonly agentText: ReadonlyArray<AgentText>
  /** A deny message per unreviewable `ask` action. Any means scro denies instead of asking. */
  readonly unreviewable: ReadonlyArray<string>
}

/** What of the policy in force the facts depend on: which labels make a merge bot merge. */
export type FactsPolicy = Pick<Policy, "gateLabels" | "mergeLabels">

/**
 * A gatherer gets one action, the request's body when scro read it as
 * JSON, for what the request itself sets (a release's notes), and the policy
 * in force.
 */
type Gatherer = (
  input: GatherInput,
  requestJson: JsonValue | undefined,
  policy: FactsPolicy,
  context: RequestFactsContext,
  index: number,
  allActions: ReadonlyArray<GatherInput>,
) => Effect.Effect<GatheredFacts, never, Resolver>

const none: GatheredFacts = { facts: [], agentText: [], unreviewable: [] }

const unknown = "could not be looked up"

/**
 * The reassuring value of each fact name the page marks: no invisible
 * character in a text a bot reads, no sensitive path touched, CI green, no
 * commit dropped from the branch, a workflow run on the default branch, no
 * commit missing from the default branch, no host in a variable's new value.
 */
const reassuring: ReadonlyMap<string, string> = new Map([
  ["invisible", "0"],
  ["sensitive-paths", "none"],
  ["checks", "success"],
  ["behind", "0"],
  ["default-branch", "yes"],
  ["off-default", "0"],
  ["hosts", "none"],
  ["fork", "no"],
  ["visibility", "private"],
  ["gist-visibility", "secret"],
])

/**
 * Whether the page marks a fact for attention: a sensitive path touched, CI
 * not green, commits dropped, commits not on the default branch, or unknown.
 */
export const factNeedsAttention = (fact: IntentFact): boolean => {
  const expected = reassuring.get(fact.key.slice(fact.key.lastIndexOf(":") + 1))
  return expected !== undefined && fact.value !== expected
}

const short = (sha: CommitSha) => sha.slice(0, 7)

/**
 * A gate label's add or remove (persona-03 §5): it makes CI run the PR's head
 * with secrets, or a bot merge it, so the page shows the PR as for a merge.
 */
const isGateLabelAction = (action: ClassifiedAction, policy: FactsPolicy): boolean =>
  (action.action === "label.add" || action.action === "label.remove") &&
  action.targets.label !== undefined &&
  isGateLabel(policy, action.targets.label)

/**
 * Whether a gate label's head branch lives in a fork, from the label action's
 * `headRepo`: `no` when it is the repo's own, the fork when not, unknown when
 * the lookup gave none (a deleted fork or a failed lookup).
 */
const forkFact = (key: string, pr: number, repo: RepoName, headRepo: RepoName | undefined): IntentFact => ({
  key: `${key}:fork`,
  label: `PR #${pr} head branch from a fork`,
  value: headRepo === undefined ? unknown : headRepo === repo ? "no" : `yes: ${headRepo}`,
  code: false,
})

/**
 * The PR an action acts on: base, head and labels as facts, title as agent
 * text; for a gate label, also whether the head comes from a fork. A gate
 * label on an issue, which GitHub says is no PR, gets none.
 */
const pullRequestFacts: Gatherer = ({ action }, _json, policy) => {
  const { repo, pr } = action.targets
  if (repo === undefined || pr === undefined) return Effect.succeed(none)
  const gate = isGateLabelAction(action, policy)
  if (!action.action.startsWith("pr.") && !action.action.startsWith("review.") && !gate) {
    return Effect.succeed(none)
  }
  const key = `pr:${repo}#${pr}`
  return Effect.gen(function* () {
    return yield* (yield* Resolver).pullRequest(repo, pr)
  }).pipe(
    Effect.map(
      (info): GatheredFacts => ({
        facts: [
          { key: `${key}:base`, label: `PR #${pr} base branch`, value: info.base, code: true },
          { key: `${key}:head`, label: `PR #${pr} head commit`, value: info.headSha, code: true },
          ...(gate ? [forkFact(key, pr, repo, action.targets.headRepo)] : []),
          {
            key: `${key}:labels`,
            label: `PR #${pr} labels`,
            value: info.labels.length === 0 ? "none" : info.labels.join(", "),
            code: false,
          },
        ],
        agentText: [{ key: `${key}:title`, label: `PR #${pr} title`, text: info.title }],
        unreviewable: [],
      }),
    ),
    Effect.catch((error) =>
      Effect.succeed<GatheredFacts>(
        gate && error.reason === "not-found"
          ? none
          : { ...none, facts: [{ key: `${key}:lookup`, label: `PR #${pr}`, value: unknown, code: false }] },
      ),
    ),
  )
}

/**
 * One sensitive path per line, then what scro could not check; `none` when
 * there is neither. A submodule is a sensitive path whatever its name
 * (spar-08 §6): its bump brings in the code at another commit, which neither
 * the patch nor the name shows. A path keeps its bytes but a newline in it,
 * which would read as two lines; the page reveals the other invisible
 * characters.
 */
const sensitivePathsValue = (
  paths: ReadonlyArray<string>,
  submodules: ReadonlyArray<string>,
  unchecked: ReadonlyArray<string>,
) => {
  const linked = new Set(submodules)
  const lines = [
    ...paths
      .filter((path) => linked.has(path) || isSensitivePath(path))
      .map((path) => `${path.replaceAll("\n", "⟨U+000A⟩")}${linked.has(path) ? " (submodule)" : ""}`),
    ...unchecked,
  ]
  return lines.length === 0 ? "none" : lines.join("\n")
}

/** CI at `sha`: the combined state, then the counts per state. `label` prefixes each label. */
const checkFacts = (
  key: string,
  label: string,
  repo: RepoName,
  sha: CommitSha | undefined,
): Effect.Effect<ReadonlyArray<IntentFact>, never, Resolver> =>
  Effect.gen(function* () {
    if (sha === undefined) return [{ key: `${key}:checks`, label: `${label}CI`, value: unknown, code: false }]
    const checks = yield* Effect.result((yield* Resolver).commitChecks(repo, sha))
    const atSha = `${label}CI at ${short(sha)}`
    if (Result.isFailure(checks)) return [{ key: `${key}:checks`, label: atSha, value: unknown, code: false }]
    const { state, counts } = checks.success
    const perState = counts.map((c) => `${c.count} ${c.state.replaceAll("_", " ")}`).join(", ")
    return [
      { key: `${key}:checks`, label: atSha, value: state, code: false },
      ...(counts.length === 0 ? [] : [{ key: `${key}:check-counts`, label: `${label}checks`, value: perState, code: false }]),
    ]
  })

const pullRequestFileFacts = (
  key: string,
  pr: number,
  files: Result.Result<PullRequestFiles, ResolverError>,
  pinned: CommitSha | undefined,
): ReadonlyArray<IntentFact> => {
  const fact = (name: string, label: string, value: string, code = false): IntentFact => ({
    key: `${key}:${name}`,
    label: `PR #${pr} ${label}`,
    value,
    code,
  })
  const all = (value: string) => [
    fact("files", "files changed", value),
    fact("lines", "lines", value),
    fact("sensitive-paths", "sensitive paths", value),
  ]
  if (Result.isFailure(files)) return all(unknown)
  const { headSha, changedFiles, additions, deletions, paths, renamed, submodules, complete } = files.success
  if (pinned !== undefined && headSha !== pinned) return all(`not checked: the PR head is now ${headSha}`)
  const sensitive = sensitivePathsValue(paths, submodules, [
    ...(renamed > 0 ? [`${renamed} renamed: old paths not checked`] : []),
    ...(complete ? [] : [`only the first ${paths.length} of ${changedFiles} files checked`]),
  ])
  return [
    fact("files", "files changed", String(changedFiles)),
    fact("lines", "lines", `+${additions} −${deletions}`),
    fact("sensitive-paths", "sensitive paths", sensitive, sensitive !== "none"),
  ]
}

const changeActions: ReadonlySet<ClassifiedAction["action"]> = new Set(["pr.merge", "pr.auto_merge", "review.approve"])

/**
 * What a merge, an approval or a gate label lets into the base or runs:
 * files changed, lines, sensitive paths, and CI at the head the request pins
 * (an approval or a label pins none, so at the PR's head). A gate label on an
 * issue gets none.
 */
const pullRequestChanges: Gatherer = ({ action }, _json, policy) => {
  const { repo, pr, headSha: pinned } = action.targets
  const gate = isGateLabelAction(action, policy)
  if (!(changeActions.has(action.action) || gate) || repo === undefined || pr === undefined) return Effect.succeed(none)
  const key = `pr:${repo}#${pr}`
  return Effect.gen(function* () {
    const resolver = yield* Resolver
    const looked = yield* Effect.result(resolver.pullRequest(repo, pr))
    if (gate && Result.isFailure(looked) && looked.failure.reason === "not-found") return none
    const files = yield* Effect.result(resolver.pullRequestFiles(repo, pr))
    const info = Result.getOrUndefined(looked)
    const head = pinned ?? (Result.isSuccess(files) ? files.success.headSha : info?.headSha)
    const facts = [...pullRequestFileFacts(key, pr, files, pinned), ...(yield* checkFacts(key, `PR #${pr} `, repo, head))]
    const base = info?.baseSha
    if (head === undefined || base === undefined) return { ...none, facts }
    const link: IntentFact = {
      key: `${key}:diff`,
      label: `PR #${pr} diff at ${short(head)}`,
      value: `https://github.com/${repo}/compare/${base}...${head}`,
      code: false,
    }
    return { ...none, facts: [...facts, link], agentText: yield* inlinePatch(key, pr, repo, files, base, head) }
  })
}

/** A PR with at most this many changed lines shows its patch on the approval page (spar-07 H8). */
export const inlinePatchLines = 300
/** The patch shows only up to this many bytes; a longer one has only the link. */
export const inlinePatchBytes = 64 * 1024

// Format and control characters other than tab, newline and carriage return: the intent strips them.
const hiddenInPatch = /\p{Cf}|(?![\t\n\r])\p{Cc}/gu

/** The patch as the page shows it: one header line per file, then its hunks. */
export const patchText = (files: ReadonlyArray<DiffFile>): string => {
  const body = files
    .map((file) => {
      const name = file.previousPath === undefined ? file.path : `${file.previousPath} → ${file.path}`
      const header = `${file.status} ${name} (+${file.additions} −${file.deletions})`
      return `${header}\n${file.patch ?? "(GitHub shows no patch for this file: binary or too large)"}`
    })
    .join("\n\n")
  const hidden = body.match(hiddenInPatch)?.length ?? 0
  return hidden === 0
    ? body
    : `scro removed ${hidden} invisible characters (bidi, zero-width or control) from this diff; the files have them.\n\n${body}`
}

/**
 * The PR's patch at `head` as agent text, when GitHub's file list at that
 * head counts at most `inlinePatchLines` changed lines and the patch fits in
 * `inlinePatchBytes`. The compare is pinned to both commits, so it is the
 * code at the head the page shows.
 */
const inlinePatch = (
  key: string,
  pr: number,
  repo: RepoName,
  files: Result.Result<PullRequestFiles, ResolverError>,
  base: CommitSha,
  head: CommitSha,
) =>
  Effect.gen(function* () {
    if (Result.isFailure(files) || files.success.headSha !== head) return []
    if (files.success.additions + files.success.deletions > inlinePatchLines) return []
    const diff = yield* Effect.result((yield* Resolver).diff(repo, base, head))
    if (Result.isFailure(diff) || !diff.success.complete) return []
    const text = patchText(diff.success.files)
    if (utf8(text).length > inlinePatchBytes) return []
    return [{ key: `${key}:patch`, label: `PR #${pr} diff at ${short(head)}`, text }]
  })

/**
 * What to do about a pushed commit GitHub does not have: `pushFirst`, which
 * pushes it to another branch, or, in a repo whose default branch does not
 * exist yet, how to create that branch and then `onceCreated`. There the first
 * branch pushed becomes the default branch, so `pushFirst` would make its
 * branch the default. GitHub names a default branch for an empty repo too, so
 * the lookup is of the branch, not of its name.
 */
const missingCommitNextStep = (
  repo: RepoName,
  defaultBranch: Effect.Effect<string, ResolverError>,
  pushFirst: string,
  onceCreated: (defaultBranch: string) => string,
): Effect.Effect<string, never, Resolver> =>
  Effect.gen(function* () {
    const resolver = yield* Resolver
    const name = yield* Effect.result(defaultBranch)
    const head = Result.isFailure(name) ? name : yield* Effect.result(resolver.refCommit(repo, `refs/heads/${name.success}`))
    if (Result.isSuccess(head)) return pushFirst
    if (Result.isFailure(name) || head.failure.reason !== "not-found") {
      const failed = lookupFailure(head.failure, yield* Clock.currentTimeMillis)
      return `scro could not check whether the repo has its default branch yet${failed.why === undefined ? "" : `: ${failed.why}`}. ${failed.next}`
    }
    const branch = name.success
    return [
      `The repo has no ${branch} branch yet, and the first branch pushed to an empty repo becomes its default branch, so push no other branch first.`,
      `Create ${branch} with one commit through the contents API (gh api -X PUT repos/${repo}/contents/.gitkeep -f message="Initial commit" -f content="Cg==").`,
      onceCreated(branch),
    ].join("\n")
  })

/**
 * A push to the default branch (spar 2.4): what moving the branch to the new
 * commit changes, and CI at that commit. GitHub must already have the commit,
 * or the person would approve a SHA blind: an `ask` push is then unreviewable.
 */
const defaultBranchPush: Gatherer = ({ action, mode }) => {
  const { repo, branch, defaultBranch, sha } = action.targets
  if (action.action !== "git.push" || repo === undefined || branch === undefined || branch !== defaultBranch) {
    return Effect.succeed(none)
  }
  const key = `push:${repo}:${branch}`
  const subject = `Push to ${branch}`
  const fact = (name: string, label: string, value: string, code = false): IntentFact => ({
    key: `${key}:${name}`,
    label: `${subject}: ${label}`,
    value,
    code,
  })
  if (sha === undefined) {
    return Effect.succeed({ ...none, facts: [fact("changes", "changes", "not shown: the request does not name the new commit")] })
  }
  return Effect.gen(function* () {
    const resolver = yield* Resolver
    const exists = yield* Effect.result(resolver.commitExists(repo, sha))
    if (Result.isFailure(exists) || !exists.success) {
      if (mode !== "ask") {
        const value = Result.isFailure(exists) ? unknown : "not shown: GitHub does not have the commit"
        return { ...none, facts: [fact("changes", "changes", value)] }
      }
      const denied = `scro: denied ${actionLabel(action)} on ${targetLabel(action.targets)}`
      if (Result.isFailure(exists)) {
        const failed = lookupFailure(exists.failure, yield* Clock.currentTimeMillis)
        return {
          ...none,
          unreviewable: [
            `${denied}: it could not check whether GitHub has commit ${sha}${failed.why === undefined ? "" : `: ${failed.why}`}\n${failed.next}`,
          ],
        }
      }
      const next = yield* missingCommitNextStep(
        repo,
        Effect.succeed(branch),
        `Push the commits to another branch first (git push origin ${sha}:refs/heads/<branch>), then push ${branch} again.`,
        (created) =>
          `Then run git fetch origin and git rebase origin/${created}, push the rebased commits to another branch (git push origin HEAD:refs/heads/<branch>), and push ${created} again.`,
      )
      return {
        ...none,
        unreviewable: [
          `${denied}: GitHub does not have commit ${sha}, so the approval page cannot show what the push changes\n${next}`,
        ],
      }
    }
    const [checks, comparison] = yield* Effect.all(
      [checkFacts(key, `${subject}: `, repo, sha), Effect.result(resolver.compareBranch(repo, branch, sha))],
      { concurrency: "unbounded" },
    )
    if (Result.isFailure(comparison)) {
      return {
        ...none,
        facts: [fact("files", "files changed", unknown), fact("sensitive-paths", "sensitive paths", unknown), ...checks],
      }
    }
    const compared = comparisonFacts(fact, `${key}:commits`, subject, comparison.success, {
      base: `${branch} head now`,
      ahead: "commits added",
      behind: `commits dropped from ${branch}`,
      files: "files changed",
    })
    return { ...compared, facts: [...compared.facts, ...checks] }
  })
}

type FactMaker = (name: string, label: string, value: string, code?: boolean) => IntentFact

/**
 * What moving a branch to a commit changes (D142): the branch head, the
 * commits added and dropped, the files that differ and the sensitive paths
 * among them, and the commit headlines as agent text.
 */
const comparisonFacts = (
  fact: FactMaker,
  textKey: string,
  subject: string,
  comparison: BranchComparison,
  labels: { readonly base: string; readonly ahead: string; readonly behind: string; readonly files: string },
): GatheredFacts => {
  const { baseSha, aheadBy, behindBy, commits, paths, submodules, complete } = comparison
  const sensitive = sensitivePathsValue(paths, submodules, complete ? [] : [`only the first ${paths.length} changed paths checked`])
  const first = aheadBy > commits.length ? ` (first ${commits.length} of ${aheadBy})` : ""
  return {
    facts: [
      fact("base", labels.base, baseSha, true),
      fact("ahead", labels.ahead, String(aheadBy)),
      fact("behind", labels.behind, String(behindBy)),
      fact("files", labels.files, complete ? String(paths.length) : `more than ${paths.length}`),
      fact("sensitive-paths", "sensitive paths", sensitive, sensitive !== "none"),
    ],
    agentText:
      commits.length === 0
        ? []
        : [
            {
              key: textKey,
              label: `${subject}: commit messages${first}`,
              text: commits.map((c) => `${short(c.sha)} ${c.headline}`).join("\n"),
            },
          ],
    unreviewable: [],
  }
}

/** A value as the page shows it: a string as written, anything else as JSON. */
const shownValue = (value: JsonValue): string => (typeof value === "string" ? value : JSON.stringify(value))

/**
 * What a dispatch runs and passes to the run (persona-02 §1): the workflow
 * file at the ref, or for a `repository_dispatch` every workflow it triggers,
 * then each input by name. The intent signs both.
 */
const dispatchPassed = (fact: FactMaker, targets: ClassifiedAction["targets"]): ReadonlyArray<IntentFact> => {
  const { workflow, inputs, ref } = targets
  const parsed = inputs === undefined ? undefined : parseStrictJsonText(inputs)
  const passed = parsed !== undefined && Result.isSuccess(parsed) && isJsonObject(parsed.success) ? parsed.success : {}
  const file =
    workflow === undefined
      ? fact("workflow", "workflow files", `every workflow on ${ref ?? "the default branch"} that runs on repository_dispatch`)
      : fact("workflow", "workflow file", `.github/workflows/${workflow}`, true)
  const names = Object.keys(passed).sort()
  if (inputs !== undefined && names.length === 0) return [file, fact("inputs", "inputs", unknown)]
  return [
    file,
    ...(names.length === 0
      ? [fact("inputs", "inputs", "none: the workflow's defaults")]
      : names.map((name) => fact(`input:${name}:value`, `input ${name}`, shownValue(passed[name] ?? null), true))),
  ]
}

/**
 * A workflow dispatch (D178, spar-07 H2). The run uses the workflow file and
 * every script it calls as the ref has them, with the workflow's secrets. On
 * the default branch that is reviewed code; on any other ref the page shows
 * how the ref differs from the default branch, and an `ask` scro cannot
 * compare is unreviewable. Either way the page shows the workflow file, every
 * input (`dispatchPassed`) and the commit the ref points to, which the
 * re-check pins (spar-10 §1a).
 */
const workflowDispatch: Gatherer = ({ action, mode }) => {
  const { repo, ref, defaultBranch, command, sha } = action.targets
  if (
    action.action !== "workflow.dispatch" ||
    command !== undefined ||
    repo === undefined ||
    ref === undefined ||
    defaultBranch === undefined ||
    sha === undefined
  ) {
    return Effect.succeed(none)
  }
  const key = `dispatch:${repo}:${ref}`
  const subject = `Run on ${ref}`
  const fact: FactMaker = (name, label, value, code = false) => ({
    key: `${key}:${name}`,
    label: `${subject}: ${label}`,
    value,
    code,
  })
  const passed = dispatchPassed(fact, action.targets)
  const head = fact("head", "commit the run uses", sha, true)
  if (ref === defaultBranch) {
    return Effect.succeed({ ...none, facts: [fact("default-branch", "the default branch", "yes"), ...passed, head] })
  }
  const offDefault = fact(
    "default-branch",
    "the default branch",
    `no: the run uses the workflow and the scripts it calls as they are on ${ref}, not on ${defaultBranch}`,
  )
  const notShown = (why: string, next = retryNextStep): GatheredFacts =>
    mode === "ask"
      ? {
          ...none,
          unreviewable: [
            `scro: denied ${actionLabel(action)} on ${targetLabel(action.targets)}: ${why}, so the approval page cannot show the code the run uses\n${next} Or dispatch on ${defaultBranch}.`,
          ],
        }
      : { ...none, facts: [offDefault, ...passed, head, fact("files", "files changed", unknown)] }
  return Effect.gen(function* () {
    const resolver = yield* Resolver
    const [checks, comparison] = yield* Effect.all(
      [checkFacts(key, `${subject}: `, repo, sha), Effect.result(resolver.compareBranch(repo, defaultBranch, sha))],
      { concurrency: "unbounded" },
    )
    if (Result.isFailure(comparison)) {
      const failed = lookupFailure(comparison.failure, yield* Clock.currentTimeMillis)
      return notShown(`it could not compare ${ref} with ${defaultBranch}${failed.why === undefined ? "" : `: ${failed.why}`}`, failed.next)
    }
    const compared = comparisonFacts(fact, `${key}:commits`, subject, comparison.success, {
      base: `${defaultBranch} head now`,
      ahead: `commits on ${ref} that ${defaultBranch} lacks`,
      behind: `commits on ${defaultBranch} that ${ref} lacks`,
      files: `files that differ from ${defaultBranch}`,
    })
    return {
      ...compared,
      facts: [offDefault, ...passed, head, ...compared.facts, ...checks],
    }
  })
}

/** One fact of a subject: key `<key>:<name>`, label `<subject>: <label>`. */
const subjectFact =
  (key: string, subject: string) =>
  (name: string, label: string, value: string, code = false): IntentFact => ({
    key: `${key}:${name}`,
    label: `${subject}: ${label}`,
    value,
    code,
  })

/**
 * A commit a tag or release points to, compared with the default branch
 * (spar-01 §2.4): the branch head, the commits the commit has that the branch
 * lacks (marked when there are any), the commits the branch has past it, the
 * files that differ, the sensitive paths among them, and CI at the commit. The
 * headlines of the commits not on the branch are agent text.
 */
const againstDefaultBranch = (
  key: string,
  subject: string,
  repo: RepoName,
  sha: CommitSha,
): Effect.Effect<GatheredFacts, never, Resolver> =>
  Effect.gen(function* () {
    const fact = subjectFact(key, subject)
    const resolver = yield* Resolver
    const checks = yield* checkFacts(key, `${subject}: `, repo, sha)
    const unknownComparison: GatheredFacts = {
      ...none,
      facts: [
        fact("off-default", "commits not on the default branch", unknown),
        fact("sensitive-paths", "sensitive paths that differ from the default branch", unknown),
        ...checks,
      ],
    }
    const branch = yield* Effect.result(resolver.defaultBranch(repo))
    if (Result.isFailure(branch)) return unknownComparison
    const name = branch.success
    const comparison = yield* Effect.result(resolver.compareBranch(repo, name, sha))
    if (Result.isFailure(comparison)) return unknownComparison
    const { baseSha, aheadBy, behindBy, commits, paths, submodules, complete } = comparison.success
    const sensitive = sensitivePathsValue(
      paths,
      submodules,
      complete ? [] : [`only the first ${paths.length} differing paths checked`],
    )
    const first = aheadBy > commits.length ? ` (first ${commits.length} of ${aheadBy})` : ""
    return {
      facts: [
        fact("default-head", `${name} head now`, baseSha, true),
        fact("off-default", `commits not on ${name}`, String(aheadBy)),
        fact("default-ahead", `commits on ${name} it does not have`, String(behindBy)),
        fact("files", `files that differ from ${name}`, complete ? String(paths.length) : `more than ${paths.length}`),
        fact("sensitive-paths", `sensitive paths that differ from ${name}`, sensitive, sensitive !== "none"),
        ...checks,
      ],
      agentText:
        commits.length === 0
          ? []
          : [
              {
                key: `${key}:commits`,
                label: `${subject}: messages of the commits not on ${name}${first}`,
                text: commits.map((c) => `${short(c.sha)} ${c.headline}`).join("\n"),
              },
            ],
      unreviewable: [],
    }
  })

/**
 * A tag push (spar-01 §2.4): the commit the tag points to and how it compares
 * with the default branch. GitHub must already have the commit, or the person
 * would approve a SHA blind: an `ask` tag push is then unreviewable.
 */
const tagPush: Gatherer = ({ action, mode }) => {
  const { repo, tag, sha } = action.targets
  if (action.action !== "tag.push" || repo === undefined || tag === undefined) return Effect.succeed(none)
  const key = `tag:${repo}:${tag}`
  const subject = `Tag ${tag}`
  const fact = subjectFact(key, subject)
  if (sha === undefined) {
    return Effect.succeed({ ...none, facts: [fact("commit", "commit", "not shown: the request does not name the commit")] })
  }
  return Effect.gen(function* () {
    const resolver = yield* Resolver
    const exists = yield* Effect.result(resolver.commitExists(repo, sha))
    if (Result.isFailure(exists) || !exists.success) {
      if (mode !== "ask") {
        const value = Result.isFailure(exists) ? unknown : `${sha}, which GitHub does not have`
        return { ...none, facts: [fact("commit", "commit", value, true)] }
      }
      const denied = `scro: denied ${actionLabel(action)} on ${targetLabel(action.targets)}`
      if (Result.isFailure(exists)) {
        const failed = lookupFailure(exists.failure, yield* Clock.currentTimeMillis)
        return {
          ...none,
          unreviewable: [
            `${denied}: it could not check whether GitHub has commit ${sha}${failed.why === undefined ? "" : `: ${failed.why}`}\n${failed.next}`,
          ],
        }
      }
      const pushFirst = "Push the commit to a branch first (git push origin <commit>:refs/heads/<branch>), then push the tag again."
      const next = yield* missingCommitNextStep(
        repo,
        resolver.defaultBranch(repo),
        pushFirst,
        () => "Then push the commit to another branch (git push origin <commit>:refs/heads/<branch>), and push the tag again.",
      )
      return {
        ...none,
        unreviewable: [
          `${denied}: GitHub does not have the commit the tag points to (${sha}), so the approval page cannot show what it tags\n${next}`,
        ],
      }
    }
    const compared = yield* againstDefaultBranch(key, subject, repo, sha)
    return { ...compared, facts: [fact("commit", "commit", sha, true), ...compared.facts] }
  })
}

/** One asset per line: name, size, digest, and its state when not uploaded. */
const assetsValue = (assets: ReadonlyArray<ReleaseAsset>) =>
  assets.length === 0
    ? "none"
    : [...assets]
        .sort((a, b) => a.id - b.id)
        .map((a) => {
          const state = a.state === "uploaded" ? "" : `, ${a.state}`
          return `${a.name.replaceAll("\n", "⟨U+000A⟩")}: ${a.size} bytes, ${a.digest ?? "no digest"}${state}`
        })
        .join("\n")

/**
 * The notes a release has once the request runs: what the request sets, else
 * what GitHub has now. `undefined` when GitHub writes them itself.
 */
const releaseNotes = (requestJson: JsonValue | undefined, current: string | undefined) => {
  const body = isJsonObject(requestJson) ? requestJson : {}
  if (typeof body["body"] === "string") return { text: body["body"], source: "request" }
  return { text: body["generate_release_notes"] === true ? undefined : current ?? "", source: "lookup" }
}

/**
 * A release's notes as agent text: one text, or consecutive parts of at most
 * `renderBounds.leafString` characters, the longest string the vault page
 * signs, when GitHub's 125,000 characters run past it. No part ends inside a
 * surrogate pair.
 */
const notesText = (key: string, label: string, notes: string): ReadonlyArray<AgentText> => {
  const parts: Array<string> = []
  for (let at = 0; at < notes.length; ) {
    let end = Math.min(at + renderBounds.leafString, notes.length)
    if (end < notes.length && /[\uD800-\uDBFF]/.test(notes.charAt(end - 1))) end -= 1
    parts.push(notes.slice(at, end))
    at = end
  }
  return parts.length === 1
    ? [{ key, label, text: notes }]
    : parts.map((text, i) => ({ key: i === 0 ? key : `${key}-${i + 1}`, label: `${label}, part ${i + 1} of ${parts.length}`, text }))
}

/**
 * A release publish (spar-05 §3): its tag, the commit the tag points to once
 * published, its assets as they are now, the commit compared with the
 * default branch, and its notes as agent text. The intent pins the commit and
 * the assets as targets, so the re-check denies the publish when either
 * changed after the person approved.
 */
const releasePublish: Gatherer = ({ action }, requestJson) => {
  const { repo, tag, sha, releaseId } = action.targets
  if (action.action !== "release.publish" || repo === undefined || tag === undefined) return Effect.succeed(none)
  const key = `release:${repo}:${tag}`
  const subject = `Release ${tag}`
  const fact = subjectFact(key, subject)
  return Effect.gen(function* () {
    const resolver = yield* Resolver
    const tagged = yield* Effect.result(resolver.refCommit(repo, `refs/tags/${tag}`))
    const tagFact = fact(
      "tag",
      "tag",
      Result.isSuccess(tagged)
        ? `${tag}, which exists`
        : Result.isFailure(tagged) && tagged.failure.reason === "not-found"
          ? `${tag}, which GitHub creates at the commit below when it publishes`
          : tag,
      true,
    )
    const commitFact = fact("commit", "commit", sha ?? unknown, true)
    const release = releaseId === undefined ? undefined : yield* Effect.result(resolver.release(repo, releaseId))
    // `assets-now` names only the list GitHub returned, so the page attributes it to GitHub.
    const assets =
      release === undefined
        ? fact("assets", "assets", "none: a new release")
        : Result.isFailure(release)
          ? fact("assets", "assets", unknown)
          : fact("assets-now", "assets", assetsValue(release.success.assets), true)
    const { text: notes, source } = releaseNotes(
      requestJson,
      release !== undefined && Result.isSuccess(release) ? release.success.notes : undefined,
    )
    const notesShown: GatheredFacts =
      release !== undefined && Result.isFailure(release) && notes === ""
        ? { ...none, facts: [fact("notes", "notes", unknown)] }
        : notes === undefined
          ? { ...none, facts: [fact("notes", "notes", "GitHub writes them when it publishes")] }
          : notes === ""
            ? { ...none, facts: [fact("notes", "notes", "none")] }
            : { ...none, agentText: notesText(`${key}:${source}-notes`, `${subject}: notes`, notes) }
    const compared = sha === undefined ? none : yield* againstDefaultBranch(key, subject, repo, sha)
    return {
      ...compared,
      facts: [tagFact, commitFact, assets, ...notesShown.facts, ...compared.facts],
      agentText: [...notesShown.agentText, ...compared.agentText],
    }
  })
}

/**
 * Hosts a value names: the host of each URL, and each bare name with a dot
 * and a top-level label, lower-cased, in order, each once. Workflows read
 * variables as registry hosts and deploy URLs, so a host there is where CI
 * sends requests, and secrets with them.
 */
export const hostsIn = (value: string): ReadonlyArray<string> => {
  const found = value.matchAll(
    /(?:[a-z][a-z0-9+.-]*:\/\/(?:[^\s/@]*@)?(\[[0-9a-f:.]+\]|[^\s/:?#]+)\S*)|(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]|(?:\d{1,3}\.){3}\d{1,3})(?![\w-])/giu,
  )
  return [...new Set([...found].map((m) => (m[1] ?? m[2] ?? "").toLowerCase()).filter((host) => host !== ""))]
}

/**
 * A variable write (D178, spar-07 H3): the value now, the value the request
 * sets, and the hosts in it. Workflows read variables as hosts and URLs, so
 * a changed host redirects the next run, secrets included.
 */
const variableWrite: Gatherer = ({ action }) => {
  const { variable, variableStore, value, repo, owner, environment, renamedFrom } = action.targets
  if (action.action !== "variable.write" || variable === undefined || variableStore === undefined) {
    return Effect.succeed(none)
  }
  const ref: VariableRef | undefined =
    repo !== undefined
      ? { store: variableStore, repo, ...(environment === undefined ? {} : { environment }), name: variable }
      : owner !== undefined
        ? { store: variableStore, org: owner, name: variable }
        : undefined
  if (ref === undefined) return Effect.succeed(none)
  const key = `variable:${variableKey(ref)}`
  const fact: FactMaker = (name, label, text, code = true) => ({ key: `${key}:${name}`, label: `${variable}: ${label}`, value: text, code })
  return Effect.gen(function* () {
    const now = yield* Effect.result((yield* Resolver).variable(ref))
    const current = Result.isSuccess(now)
      ? fact("value-now", "value now", now.success)
      : fact("value-now", "value now", now.failure.reason === "not-found" ? "not set" : unknown, false)
    if (value === undefined) {
      const change =
        renamedFrom === undefined
          ? "none set: the request deletes the variable or changes which repos see it"
          : `the value ${renamedFrom} has`
      return { ...none, facts: [current, fact("new-value", "new value", change, false)] }
    }
    const hosts = hostsIn(value)
    return {
      ...none,
      facts: [
        current,
        fact("new-value", "new value", value),
        fact("hosts", "hosts in the new value", hosts.length === 0 ? "none" : hosts.join("\n")),
      ],
    }
  })
}

/**
 * An action that makes something merge or approve the PR later at whatever
 * its branch holds (core's `freezeTrigger`): GitHub's auto-merge (D176), a
 * bot a chatops command tells to merge, queue or approve it (spar-08 §2,
 * spar-10 §1c), a merge label (spar-10 §1b). Approving it freezes the PR's
 * head branch, so the page says so and names the branch. A merge label on an
 * issue freezes nothing. Agent Merge has Copilot push to the branch itself,
 * around scro, so the page does not promise the head shown.
 */
const mergeFreeze: Gatherer = ({ action }, _json, policy, context) => {
  const { repo, pr } = action.targets
  const trigger = freezeTrigger(policy, action)
  if (trigger === undefined || repo === undefined || pr === undefined) return Effect.succeed(none)
  const lift = "or you unfreeze it on the Now page"
  const ends =
    trigger._tag === "AutoMerge"
      ? "merges or closes, or auto-merge is turned off"
      : trigger._tag === "MergeLabel"
        ? `merges or closes, the label ${trigger.label} is removed, ${lift}`
        : `merges or closes, ${lift}, since GitHub does not show the bot's queue`
  const shown =
    trigger._tag === "BotCommand" && trigger.approves ? "the head the bot approves" : "the head that merges"
  const outcome =
    context.rest?.operationId === "agent-merge/put-agent-merge-enrollment"
      ? "but Copilot can push to it, so another head than the one shown here can merge"
      : `so ${shown} is the one shown here`
  const fact = (value: string): GatheredFacts => ({
    ...none,
    facts: [{ key: `pr:${repo}#${pr}:freeze`, label: "When you approve", value, code: false }],
  })
  return Effect.gen(function* () {
    return yield* (yield* Resolver).pullRequestAutoMerge(repo, pr)
  }).pipe(
    Effect.map(({ headRepo, headBranch }) => {
      const where = headRepo === undefined || headRepo === repo ? headBranch : `${headBranch} in ${headRepo}`
      return fact(
        `scro freezes branch ${where}: every push to it is denied until PR #${pr} ${ends}, ${outcome}`,
      )
    }),
    Effect.catch((error) =>
      Effect.succeed(
        trigger._tag === "MergeLabel" && error.reason === "not-found"
          ? none
          : fact(`scro freezes the PR's head branch; its name ${unknown}`),
      ),
    ),
  )
}

/**
 * A text a bot reads, as the approval page shows it. The intent strips
 * invisible characters from agent text, and a bot reads them, so the text
 * starts by saying how many there were.
 */
const botTextShown = (text: string): string => {
  const hidden = invisibleCount(text)
  return hidden === 0
    ? text
    : `scro removed ${hidden} invisible ${hidden === 1 ? "character" : "characters"} (bidi, zero-width or control) from this text; the bot reads ${hidden === 1 ? "it" : "them"}.\n\n${text}`
}

const capitalized = (text: string) => `${text.charAt(0).toUpperCase()}${text.slice(1)}`

/** What a bot's action names: a `bot.invoke` its bot, since what it tells the bot may be free text, without a command; any other its command. */
const chatopsNamed = (action: ClassifiedAction): string | undefined =>
  action.action === "bot.invoke" ? action.targets.bot : action.targets.command

/** The key of the fact that names what a bot does for `named`. */
const chatopsFactKey = (action: ActionName, named: string) => `chatops:${action}:${named.toLowerCase()}`

/** A chatops command the request carries only inside a longer word: the action it triggers, that word (cut), and whether approving freezes the PR's head branch. */
export interface LongerWordCommand {
  readonly action: ActionName
  readonly command: string
  readonly word: string
  readonly freezesPr?: true
}

/**
 * The chatops commands the `ask` actions carry only inside a longer word
 * (`ClassifiedAction`'s `longerWord`, C445), each once, with its first such
 * word. A command another `ask` action names without one is left out, since
 * the request asks for it anyway: the same bot told something else in a text
 * of its own, or assigned the issue.
 */
export const longerWordCommands = (actions: ReadonlyArray<GatherInput>): ReadonlyArray<LongerWordCommand> => {
  const found = new Map<string, LongerWordCommand | null>()
  for (const { action, mode } of actions) {
    const command = chatopsNamed(action)
    if (mode !== "ask" || command === undefined) continue
    const key = chatopsKey(command)
    const freezesPr = botCommandFreezesPr(action)
    if (action.longerWord === undefined) found.set(key, null)
    else {
      const prev = found.get(key)
      if (prev === undefined) {
        found.set(key, {
          action: action.action,
          command,
          word: action.longerWord,
          ...(freezesPr ? { freezesPr: true as const } : {}),
        })
      } else if (prev !== null && prev.freezesPr !== true && freezesPr) {
        found.set(key, { ...prev, freezesPr: true })
      }
    }
  }
  return [...found.values()].flatMap((c) => (c === null ? [] : [c]))
}

/**
 * The approval page's note for a command the request carries only inside a
 * longer word, right below the fact that names the command. It never names
 * the word: the page shows the whole text the word sits in, and the word,
 * which can carry a secret, would be a second copy in the signed intent,
 * shown again in the glance and in the changes since the last approval.
 */
const longerWordFact = ({ action, command, freezesPr }: LongerWordCommand): IntentFact => ({
  key: `${chatopsFactKey(action, command)}:longer-word`,
  label: `${command} in the text`,
  value: freezesPr
    ? "only inside a longer word, such as a path or a URL; a workflow that tests the text with contains() still fires, so approving freezes the PR's head branch"
    : "only inside a longer word, such as a path or a URL; a workflow that tests the text with contains() still fires",
  code: false,
})

/** What a bot started by a route of its own works from, and the request's fields the page shows for it. */
interface BotRun {
  readonly reads: string
  readonly facts: ReadonlyArray<IntentFact>
  /** Body fields the facts and the bot text account for. */
  readonly shown: ReadonlyArray<string>
}

/**
 * The bot a request starts by a route of its own: what it works from on
 * GitHub, which the page names instead of showing. The request's own text to
 * the bot is a bot text. None for any other request.
 */
const botRun = ({ rest, body }: RequestFactsContext): BotRun | undefined => {
  const fields = isJsonObject(body) ? body : {}
  const fact = (key: string, label: string, value: string | undefined): ReadonlyArray<IntentFact> =>
    value === undefined ? [] : [{ key: `bot-run:${key}`, label, value, code: true }]
  switch (rest?.operationId) {
    case "agent-automations/create-repo-automation-task":
      return {
        reads: "the instructions GitHub stores for the automation, which scro does not show",
        facts: fact("automation", "Automation", rest.params.get("automation_id")),
        shown: ["context", ...(fields["event"] === "manual" ? ["event"] : [])],
      }
    case "agent-tasks/create-task-in-repo": {
      const named = [
        ["base_ref", "Base branch"],
        ["head_ref", "Branch Copilot commits to"],
        ["model", "Model"],
        ["custom_agent", "Custom agent"],
      ] as const
      const opens = fields["create_pull_request"]
      return {
        reads: "the repo",
        facts: [
          ...named.flatMap(([name, label]) => fact(name, label, stringField(fields, name))),
          ...fact("create_pull_request", "Opens a pull request", typeof opens === "boolean" ? (opens ? "yes" : "no") : undefined),
        ],
        shown: [
          "prompt",
          ...named.map(([name]) => name).filter((name) => stringField(fields, name) !== undefined),
          ...(typeof opens === "boolean" ? ["create_pull_request"] : []),
        ],
      }
    }
    case "code-scanning/update-alert":
    case "dependabot/update-alert": {
      const assignees = stringListField(fields, "assignees") ?? []
      const agent = fields["agent_assignment"]
      const onlyInstructions = isJsonObject(agent) && Object.keys(agent).every((name) => name === "custom_instructions")
      return {
        reads: "the alert, as GitHub has it when it runs",
        facts: [
          ...fact("alert", "Alert", `#${rest.params.get("alert_number") ?? ""}`),
          ...fact("assignees", "Assignees", assignees.length === 0 ? undefined : assignees.join(", ")),
        ],
        shown: [...(assignees.length === 0 ? [] : ["assignees"]), ...(onlyInstructions ? ["agent_assignment"] : [])],
      }
    }
    case "agent-merge/put-agent-merge-enrollment":
      return {
        reads: `PR #${rest.params.get("pull_number") ?? ""}, as GitHub has it when it runs, to do what Agent Merge lets it do`,
        facts: [],
        shown: [],
      }
    case "code-scanning/create-agentic-autofix": {
      const alerts = numberListField(fields, "alert_numbers") ?? []
      return {
        reads: "the code scanning alerts named here, as GitHub has them when it runs",
        facts: fact("alerts", "Code scanning alerts", alerts.length === 0 ? undefined : alerts.map((n) => `#${n}`).join(", ")),
        shown: alerts.length > 0 && Array.isArray(fields["alert_numbers"]) && alerts.length === fields["alert_numbers"].length ? ["alert_numbers"] : [],
      }
    }
    case "dependabot/trigger-version-update": {
      const facts = [
        ...fact("ecosystem", "Package ecosystem", stringField(fields, "package_ecosystem")),
        ...fact("directory", "Directory", stringField(fields, "directory")),
        ...fact("branch", "Target branch", stringField(fields, "target_branch")),
      ]
      return {
        reads: "the repo's dependabot.yml, as GitHub has it when it runs",
        facts,
        shown: ["package_ecosystem", "directory", "target_branch"].filter((name) => stringField(fields, name) !== undefined),
      }
    }
    case "dependabot/trigger-multi-ecosystem-group-update":
      return {
        reads: "the repo's dependabot.yml, as GitHub has it when it runs",
        facts: fact("group", "Update group", rest.params.get("group_name")),
        shown: [],
      }
    default:
      return undefined
  }
}

/** The actions Copilot may take on a PR under Agent Merge, when the request lists only names. */
const agentMergeAllowed = ({ rest, body }: RequestFactsContext): ReadonlyArray<string> | undefined => {
  if (rest?.operationId !== "agent-merge/put-agent-merge-enrollment" || !isJsonObject(body)) return undefined
  const names = stringListField(body, "allowed_actions")
  return names === undefined || names.length === 0 ? undefined : names
}

/** What a bot's enrollment on a PR lets it do. */
const agentMerge: Gatherer = ({ action }, _json, _policy, context) => {
  const names = agentMergeAllowed(context)
  if (action.action !== "pr.auto_merge" || names === undefined) return Effect.succeed(none)
  return Effect.succeed({
    ...none,
    facts: [{ key: "agent-merge:allowed", label: "Copilot may", value: names.join(", "), code: true }],
  })
}

/**
 * An action a bot performs for a chatops command, a mention, an assignment or
 * a review request (spar-03 §6, spar-07 H5): what the bot can do, and the
 * whole text it reads (persona-02 §1) in a box for text scro did not
 * check. A text in the request is shown as sent. An assignment or review
 * request sends no text: the bot reads the issue or PR, which scro looks
 * up, and an `ask` scro cannot show it for is unreviewable. The bot acts
 * when it reads the text, on whatever it finds then; a merge takes the PR's
 * head at that time, which nothing pins. A bot a route of its own starts
 * (`botRun`) works from what GitHub holds, which the page names.
 */
const chatopsFacts: Gatherer = ({ action, mode }, _json, _policy, context) => {
  const { command, pr, repo } = action.targets
  const named = chatopsNamed(action)
  if (named === undefined) return Effect.succeed(none)
  const key = chatopsFactKey(action.action, named)
  const merges = action.action === "pr.merge" || action.action === "pr.auto_merge"
  const run = action.action === "bot.invoke" ? botRun(context) : undefined
  const texts = action.botTexts ?? []
  const value = merges
    ? `the bot ${agentMergeAllowed(context) === undefined ? "merges" : "may merge"} whatever head ${pr === undefined ? "the PR" : `PR #${pr}`} has when it runs, not the head shown here`
    : action.action === "bot.invoke"
      ? `the bot acts with its own token and the repo's secrets ${run === undefined ? "when it reads the text below" : `on ${run.reads}${texts.length === 0 ? "" : ", and on the text below"}`}: it can comment, push, review and run workflows as far as its token lets it; scro does not see what it does`
      : `the bot performs ${action.action} when it runs, on whatever it finds then`
  const label =
    action.action !== "bot.invoke"
      ? `Bot command ${named}`
      : command === undefined
        ? `Bot ${named}, told what the ${run !== undefined && texts.length === 0 ? "request" : "text below"} says`
        : `Bot ${named}, told ${command}`
  const commandFact: IntentFact = { key, label, value, code: false }
  const shown = (subject: string, text: string): GatheredFacts => {
    const hidden = invisibleCount(text)
    return {
      facts: [
        commandFact,
        ...(run?.facts ?? []),
        ...(hidden === 0
          ? []
          : [{ key: `${subject}:invisible`, label: "Invisible characters in the text a bot reads", value: String(hidden), code: false }]),
      ],
      agentText: [],
      unreviewable: [],
    }
  }
  if (texts.length > 0) {
    const all = texts.map((t) => t.text).join("")
    return Effect.succeed({
      ...shown(key, all),
      agentText: texts.map((t) => ({
        key: `chatops:${t.where}:bot-text`,
        label: `${capitalized(t.where)} a bot reads`,
        text: botTextShown(t.text),
      })),
    })
  }
  const notShown = (why: string, next = retryNextStep): GatheredFacts =>
    mode === "ask"
      ? {
          ...none,
          unreviewable: [
            `scro: denied ${actionLabel(action)} on ${targetLabel(action.targets)}: ${why}, so the approval page cannot show what the bot reads\n${next}`,
          ],
        }
      : { ...none, facts: [commandFact] }
  if (run !== undefined) return Effect.succeed({ ...none, facts: [commandFact, ...run.facts] })
  if (repo === undefined || pr === undefined) return Effect.succeed(notShown("the request names no issue or PR"))
  const subject = `issue:${repo}#${pr}`
  return Effect.gen(function* () {
    return yield* (yield* Resolver).issueText(repo, pr)
  }).pipe(
    Effect.map(({ title, body }): GatheredFacts => {
      const text = body === "" ? title : `${title}\n\n${body}`
      return {
        ...shown(subject, text),
        agentText: [
          {
            key: `${subject}:issue-text`,
            label: `#${pr} title and body a bot reads, as GitHub has them now; an edit before the bot runs changes what it reads`,
            text: botTextShown(text),
          },
        ],
      }
    }),
    Effect.catch((failure) =>
      Effect.map(Clock.currentTimeMillis, (now) => {
        const failed = lookupFailure(failure, now)
        return notShown(`it could not look up #${pr}${failed.why === undefined ? "" : `: ${failed.why}`}`, failed.next)
      }),
    ),
  )
}

const stringField = (obj: Readonly<Record<string, unknown>> | undefined, key: string): string | undefined => {
  if (obj === undefined || !Object.hasOwn(obj, key)) return undefined
  const value = obj[key]
  return typeof value === "string" && value !== "" ? value : undefined
}

const boolField = (obj: Readonly<Record<string, unknown>> | undefined, key: string): boolean | undefined => {
  if (obj === undefined || !Object.hasOwn(obj, key)) return undefined
  const value = obj[key]
  return typeof value === "boolean" ? value : undefined
}

const stringListField = (obj: Readonly<Record<string, unknown>> | undefined, key: string): ReadonlyArray<string> | undefined => {
  if (obj === undefined || !Object.hasOwn(obj, key)) return undefined
  const value = obj[key]
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : undefined
}

const numberListField = (obj: Readonly<Record<string, unknown>> | undefined, key: string): ReadonlyArray<number> | undefined => {
  if (obj === undefined || !Object.hasOwn(obj, key)) return undefined
  const value = obj[key]
  return Array.isArray(value) ? value.filter((item): item is number => typeof item === "number" && Number.isFinite(item)) : undefined
}

const positiveIntParam = (params: ReadonlyMap<string, string> | undefined, key: string): number | undefined => {
  const raw = params?.get(key)
  if (raw === undefined || !/^[1-9][0-9]*$/.test(raw)) return undefined
  const n = Number(raw)
  return Number.isSafeInteger(n) ? n : undefined
}

const mutationInput = (context: RequestFactsContext, fields: ReadonlyArray<string>): Readonly<Record<string, unknown>> | undefined =>
  context.mutations?.find((m) => fields.includes(m.field))?.input

const requestBodyObject = (requestJson: JsonValue | undefined, context: RequestFactsContext): Readonly<Record<string, JsonValue>> | undefined => {
  const body = context.body ?? requestJson
  return isJsonObject(body) ? body : undefined
}

/**
 * Creating a repository: the repository name,
 * its visibility (public is marked for attention), the template when cloned
 * from one, and the description as agent text.
 */
const repoCreate: Gatherer = ({ action }, requestJson, _policy, context) => {
  if (action.action !== "repo.create") return Effect.succeed(none)
  const gql = mutationInput(context, ["createRepository", "cloneTemplateRepository"])
  const rest = context.rest
  const body = requestBodyObject(requestJson, context)
  const source = gql ?? body
  const name = stringField(source, "name")
  const owner = action.targets.owner
  const fullName = name === undefined ? undefined : owner === undefined ? name : `${owner}/${name}`
  const visibility =
    gql !== undefined
      ? stringField(gql, "visibility")?.toLowerCase()
      : body !== undefined
        ? rest?.operationId === "repos/create-using-template"
          ? boolField(body, "private") === true
            ? "private"
            : "public"
          : (stringField(body, "visibility")?.toLowerCase() ?? (boolField(body, "private") === true ? "private" : "public"))
        : undefined
  const description = stringField(source, "description")
  const facts: Array<IntentFact> = []
  if (fullName !== undefined) facts.push({ key: "repo-create:repo", label: "Repository", value: fullName, code: true })
  if (visibility !== undefined) facts.push({ key: "repo-create:visibility", label: "Visibility", value: visibility, code: false })
  const agentText: Array<AgentText> =
    description === undefined ? [] : [{ key: "repo-create:description", label: "Repository description", text: description }]
  if (rest?.operationId === "repos/create-using-template") {
    const templateOwner = rest.params.get("template_owner")
    const templateRepo = rest.params.get("template_repo")
    if (templateOwner !== undefined && templateRepo !== undefined) {
      facts.push({
        key: "repo-create:template",
        label: "Template",
        value: `${templateOwner}/${templateRepo}`.toLowerCase(),
        code: true,
      })
    }
    return Effect.succeed({ facts, agentText, unreviewable: [] })
  }
  const cloneCall = context.mutations?.find((m) => m.field === "cloneTemplateRepository")
  const templateId = stringField(cloneCall?.input, "repositoryId")
  if (templateId === undefined) return Effect.succeed({ facts, agentText, unreviewable: [] })
  return Effect.gen(function* () {
    const looked = yield* Effect.result((yield* Resolver).node(templateId))
    const template = Result.isSuccess(looked) && looked.success.repo !== undefined ? looked.success.repo : unknown
    return {
      facts: [...facts, { key: "repo-create:template", label: "Template", value: template, code: template !== unknown }],
      agentText,
      unreviewable: [],
    }
  })
}

/** Forking a repository: the source repo being forked and the new fork's name. */
const repoFork: Gatherer = ({ action }, requestJson, _policy, context) => {
  if (action.action !== "repo.fork") return Effect.succeed(none)
  const params = context.rest?.params
  const sourceOwner = params?.get("owner")
  const sourceRepo = params?.get("repo")
  const source = sourceOwner !== undefined && sourceRepo !== undefined ? `${sourceOwner}/${sourceRepo}`.toLowerCase() : undefined
  const body = requestBodyObject(requestJson, context)
  const forkName = stringField(body, "name") ?? sourceRepo
  const owner = action.targets.owner
  const dest = forkName === undefined ? undefined : owner === undefined ? forkName : `${owner}/${forkName}`
  const facts: Array<IntentFact> = []
  if (source !== undefined) facts.push({ key: "repo-fork:source", label: "Forks repository", value: source, code: true })
  if (dest !== undefined) facts.push({ key: "repo-fork:repo", label: "New fork", value: dest, code: true })
  if (boolField(body, "default_branch_only") === true) {
    facts.push({ key: "repo-fork:branches", label: "Branches", value: "default branch only", code: false })
  }
  return Effect.succeed({ facts, agentText: [], unreviewable: [] })
}

/** Creating, updating, deleting, forking or commenting on a gist: id, visibility, files, description. */
const gistWrite: Gatherer = ({ action }, requestJson, _policy, context) => {
  if (action.action !== "gist.write") return Effect.succeed(none)
  const operationId = context.rest?.operationId
  const gistId = context.rest?.params.get("gist_id")
  const body = requestBodyObject(requestJson, context)
  const facts: Array<IntentFact> = []
  const agentText: Array<AgentText> = []
  if (gistId !== undefined) facts.push({ key: "gist:id", label: "Gist id", value: gistId, code: true })
  if (operationId === "gists/create" && body !== undefined) {
    facts.push({
      key: "gist:gist-visibility",
      label: "Visibility",
      value: boolField(body, "public") === true ? "public" : "secret",
      code: false,
    })
  }
  const files = body !== undefined && Object.hasOwn(body, "files") ? body["files"] : undefined
  if (isJsonObject(files)) {
    const names = Object.keys(files)
      .sort()
      .map((name) => (files[name] === null ? `${name} (delete)` : name))
    if (names.length > 0) {
      const shown = names.length <= 20 ? names.join(", ") : `${names.slice(0, 20).join(", ")} (+${names.length - 20} more)`
      facts.push({ key: "gist:files", label: "Gist files", value: shown, code: true })
    }
  }
  const description = stringField(body, "description")
  if (description !== undefined) agentText.push({ key: "gist:description", label: "Gist description", text: description })
  if (operationId === "gists/create-comment" || operationId === "gists/update-comment") {
    const comment = stringField(body, "body")
    if (comment !== undefined) agentText.push({ key: "gist:comment", label: "Gist comment", text: comment })
  }
  return Effect.succeed({ facts, agentText, unreviewable: [] })
}

/** Deleting an issue: the issue's title as GitHub has it now. */
const issueDelete: Gatherer = ({ action }) => {
  const { repo, pr } = action.targets
  if (action.action !== "issue.delete" || repo === undefined || pr === undefined) return Effect.succeed(none)
  const key = `issue:${repo}#${pr}`
  return Effect.gen(function* () {
    return yield* (yield* Resolver).issueText(repo, pr)
  }).pipe(
    Effect.map(
      ({ title }): GatheredFacts => ({
        facts: [],
        agentText: [{ key: `${key}:title`, label: `Issue #${pr} title`, text: title }],
        unreviewable: [],
      }),
    ),
    Effect.catch(() =>
      Effect.succeed<GatheredFacts>({
        ...none,
        facts: [{ key: `${key}:lookup`, label: `Issue #${pr}`, value: unknown, code: false }],
      }),
    ),
  )
}

/** Deleting a release or release asset: the release's tag, draft state and assets, or the asset id. */
const releaseDelete: Gatherer = ({ action }, _json, _policy, context) => {
  if (action.action !== "release.delete") return Effect.succeed(none)
  const { repo, releaseId } = action.targets
  const assetId = context.rest?.params.get("asset_id")
  if (assetId !== undefined) {
    return Effect.succeed({
      ...none,
      facts: [{ key: "release-delete:asset", label: "Release asset id", value: assetId, code: true }],
    })
  }
  if (repo === undefined || releaseId === undefined) return Effect.succeed(none)
  return Effect.gen(function* () {
    const release = yield* Effect.result((yield* Resolver).release(repo, releaseId))
    if (Result.isFailure(release)) {
      return {
        ...none,
        facts: [
          { key: "release-delete:id", label: "Release id", value: String(releaseId), code: true },
          { key: "release-delete:lookup", label: "Release", value: unknown, code: false },
        ],
      }
    }
    const { tag, draft, assets } = release.success
    return {
      ...none,
      facts: [
        { key: "release-delete:tag", label: "Release tag", value: tag, code: true },
        { key: "release-delete:state", label: "Release state", value: draft ? "draft" : "published", code: false },
        ...(assets.length === 0 ? [] : [{ key: "release-delete:assets", label: "Release assets", value: assetsValue(assets), code: true }]),
      ],
    }
  })
}

/** Removing access: the username, invitation id, installation id or repository id from the URL path. */
const accessRemove: Gatherer = ({ action }, _json, _policy, context) => {
  if (action.action !== "access.remove") return Effect.succeed(none)
  const params = context.rest?.params
  if (params === undefined) return Effect.succeed(none)
  const facts: Array<IntentFact> = []
  const user = params.get("username")
  if (user !== undefined) facts.push({ key: "access-remove:user", label: "User", value: user, code: true })
  const invitation = params.get("invitation_id")
  if (invitation !== undefined) facts.push({ key: "access-remove:invitation", label: "Invitation id", value: invitation, code: true })
  const installation = params.get("installation_id")
  if (installation !== undefined) facts.push({ key: "access-remove:installation", label: "App installation id", value: installation, code: true })
  const repository = params.get("repository_id")
  if (repository !== undefined) facts.push({ key: "access-remove:repository", label: "Repository id", value: repository, code: true })
  return Effect.succeed({ ...none, facts })
}

/** Removing a key or installation: path identifiers only, never body fields (which can hold a token). */
const credentialRemove: Gatherer = ({ action }, _json, _policy, context) => {
  if (action.action !== "credential.remove") return Effect.succeed(none)
  const rest = context.rest
  if (rest === undefined) return Effect.succeed(none)
  const facts: Array<IntentFact> = []
  const keyId = rest.params.get("key_id")
  if (keyId !== undefined) {
    facts.push({
      key: "credential-remove:key",
      label: rest.operationId === "repos/delete-deploy-key" ? "Deploy key id" : "SSH key id",
      value: keyId,
      code: true,
    })
  }
  const gpg = rest.params.get("gpg_key_id")
  if (gpg !== undefined) facts.push({ key: "credential-remove:gpg-key", label: "GPG key id", value: gpg, code: true })
  const signing = rest.params.get("ssh_signing_key_id")
  if (signing !== undefined) facts.push({ key: "credential-remove:signing-key", label: "SSH signing key id", value: signing, code: true })
  const installation = rest.params.get("installation_id")
  if (installation !== undefined) facts.push({ key: "credential-remove:installation", label: "App installation id", value: installation, code: true })
  return Effect.succeed({ ...none, facts })
}

/** Creating a deployment or deployment status: ref, status state, deployment id, description. Never `oidc_token`. */
const deploymentCreate: Gatherer = ({ action }, requestJson, _policy, context) => {
  if (action.action !== "deployment.create" || action.targets.command !== undefined) return Effect.succeed(none)
  const body = requestBodyObject(requestJson, context)
  const facts: Array<IntentFact> = []
  const agentText: Array<AgentText> = []
  const mutations = context.mutations?.flatMap(({ field, input }, index) => isDeploymentMutation(field) ? [{ input, index }] : []) ?? []
  const inputFacts = (source: Readonly<Record<string, JsonValue>> | undefined, prefix: string, labelPrefix: string) => {
    const ref = stringField(source, "ref")
    if (ref !== undefined) facts.push({ key: `${prefix}ref`, label: `${labelPrefix}Ref`, value: ref, code: true })
    const state = stringField(source, "state")
    if (state !== undefined) facts.push({ key: `${prefix}state`, label: `${labelPrefix}Deployment state`, value: state.toLowerCase(), code: true })
    const description = stringField(source, "description")
    if (description !== undefined) agentText.push({ key: `${prefix}description`, label: `${labelPrefix}Deployment description`, text: description })
  }
  if (mutations.length === 0) inputFacts(body, "deployment:", "")
  else for (const { input, index } of mutations) {
    const prefix = mutations.length === 1 ? "deployment:" : `deployment:${index + 1}:`
    const labelPrefix = mutations.length === 1 ? "" : `Mutation ${index + 1}: `
    inputFacts(input, prefix, labelPrefix)
    if (mutations.length > 1) {
      const environment = stringField(input, "environment")
      if (environment !== undefined) facts.push({ key: `${prefix}environment`, label: `${labelPrefix}Environment`, value: environment, code: true })
    }
  }
  const deploymentId = context.rest?.params.get("deployment_id")
  if (deploymentId !== undefined) facts.push({ key: "deployment:id", label: "Deployment id", value: deploymentId, code: true })
  const buildVersion = stringField(body, "pages_build_version")
  if (buildVersion !== undefined) facts.push({ key: "deployment:build-version", label: "Pages build version", value: buildVersion, code: true })
  return Effect.succeed({ facts, agentText, unreviewable: [] })
}

const isDeploymentMutation = (field: string): boolean => field === "createDeployment" || field === "createDeploymentStatus"

/** Looks up a workflow run's workflow path, triggering event and ref for `workflow.approve` and `environment.approve`. */
const workflowRunFacts = (
  key: string,
  repo: RepoName | undefined,
  runId: number | undefined,
): Effect.Effect<ReadonlyArray<IntentFact>, never, Resolver> => {
  if (runId === undefined) return Effect.succeed([])
  const base: IntentFact = { key: `${key}:run`, label: "Workflow run id", value: String(runId), code: true }
  if (repo === undefined) return Effect.succeed([base])
  return Effect.gen(function* () {
    const run = yield* Effect.result((yield* Resolver).workflowRun(repo, runId))
    if (Result.isFailure(run)) return [base, { key: `${key}:lookup`, label: "Workflow run", value: unknown, code: false }]
    const { path, event, ref } = run.success
    return [
      { key: `${key}:workflow`, label: "Workflow", value: path, code: true },
      { key: `${key}:event`, label: "Run triggered by", value: event, code: true },
      ...(ref === undefined ? [] : [{ key: `${key}:ref`, label: "Run ref", value: ref.name, code: true }]),
      base,
    ]
  })
}

/** Approving or rejecting a pending deployment: decision state, environment, run details and comment. */
const environmentApprove: Gatherer = ({ action }, requestJson, _policy, context) => {
  if (action.action !== "environment.approve") return Effect.succeed(none)
  const gql = mutationInput(context, ["approveDeployments", "rejectDeployments"])
  const body = requestBodyObject(requestJson, context)
  const source = gql ?? body
  const facts: Array<IntentFact> = []
  const agentText: Array<AgentText> = []
  const state = stringField(body, "state")
  if (state !== undefined) facts.push({ key: "environment-approve:state", label: "Decision", value: state, code: true })
  const envName = stringField(body, "environment_name")
  if (envName !== undefined) facts.push({ key: "environment-approve:environment", label: "Environment", value: envName, code: true })
  const envIds = numberListField(body, "environment_ids")
  if (envIds !== undefined && envIds.length > 0) {
    facts.push({ key: "environment-approve:environments", label: "Environment ids", value: envIds.join(", "), code: true })
  }
  const comment = stringField(source, "comment")
  if (comment !== undefined) agentText.push({ key: "environment-approve:comment", label: "Deployment review comment", text: comment })
  const runId = positiveIntParam(context.rest?.params, "run_id")
  return workflowRunFacts("environment-approve", action.targets.repo, runId).pipe(
    Effect.map((runFacts): GatheredFacts => ({ facts: [...facts, ...runFacts], agentText, unreviewable: [] })),
  )
}

/** Approving a fork PR's workflow run: the run's workflow, event, ref and id. */
const workflowApprove: Gatherer = ({ action }, _json, _policy, context) => {
  if (action.action !== "workflow.approve") return Effect.succeed(none)
  const runId = positiveIntParam(context.rest?.params, "run_id")
  return workflowRunFacts("workflow-approve", action.targets.repo, runId).pipe(
    Effect.map((facts): GatheredFacts => ({ ...none, facts })),
  )
}

/** Dismissing a review: the dismissal message as agent text. */
const reviewDismiss: Gatherer = ({ action }, requestJson, _policy, context) => {
  if (action.action !== "review.dismiss") return Effect.succeed(none)
  const gql = mutationInput(context, ["dismissPullRequestReview"])
  const body = requestBodyObject(requestJson, context)
  const message = stringField(gql ?? body, "message")
  return Effect.succeed(
    message === undefined ? none : { ...none, agentText: [{ key: "review-dismiss:message", label: "Dismissal message", text: message }] },
  )
}

/** Security advisories: GHSA id, collaborators, severity and summary. */
const advisoryFacts: Gatherer = ({ action }, requestJson, _policy, context) => {
  if (
    action.action !== "advisory.publish" &&
    action.action !== "advisory.collaborators" &&
    action.action !== "advisory.report"
  ) {
    return Effect.succeed(none)
  }
  const body = requestBodyObject(requestJson, context)
  const facts: Array<IntentFact> = []
  const agentText: Array<AgentText> = []
  const ghsa = context.rest?.params.get("ghsa_id")
  if (ghsa !== undefined) facts.push({ key: "advisory:id", label: "Advisory", value: ghsa, code: true })
  if (action.action === "advisory.collaborators") {
    const users = stringListField(body, "collaborating_users")
    if (users !== undefined) {
      facts.push({ key: "advisory:users", label: "Collaborating users", value: users.length === 0 ? "none" : users.join(", "), code: true })
    }
    const teams = stringListField(body, "collaborating_teams")
    if (teams !== undefined) {
      facts.push({ key: "advisory:teams", label: "Collaborating teams", value: teams.length === 0 ? "none" : teams.join(", "), code: true })
    }
  }
  const severity = stringField(body, "severity")
  if (severity !== undefined) facts.push({ key: "advisory:severity", label: "Severity", value: severity, code: true })
  const summary = stringField(body, "summary")
  if (summary !== undefined) agentText.push({ key: "advisory:summary", label: "Advisory summary", text: summary })
  return Effect.succeed({ facts, agentText, unreviewable: [] })
}

const commentDeleteSlot = (
  allActions: ReadonlyArray<GatherInput>,
  index: number,
): { readonly multiple: boolean; readonly slot: number; readonly prefix: string; readonly labelPrefix: string } => {
  const total = allActions.filter(({ action: a }) => a.action === "comment.delete").length
  const slot = allActions.slice(0, index + 1).filter(({ action: a }) => a.action === "comment.delete").length
  const multiple = total > 1
  return {
    multiple,
    slot,
    prefix: multiple ? `comment-delete:${slot}:` : "comment-delete:",
    labelPrefix: multiple ? `Comment ${slot}: ` : "",
  }
}

/** Deleting or minimizing a comment: operation reversibility, looked-up author, comment id and minimize reason. */
const commentDelete: Gatherer = ({ action }, _json, _policy, context, index, allActions) => {
  if (action.action !== "comment.delete") return Effect.succeed(none)
  const { prefix, labelPrefix } = commentDeleteSlot(allActions, index)
  const facts: Array<IntentFact> = []
  if (action.targets.kind !== undefined) {
    facts.push({
      key: `${prefix}kind`,
      label: `${labelPrefix}Comment action`,
      value: action.targets.kind === "minimize" ? "minimize (reversible)" : "delete permanently",
      code: false,
    })
  }
  const { author, viewer } = action.targets
  if (author !== undefined) {
    const isSelf = viewer !== undefined && fold(author) === fold(viewer)
    facts.push({
      key: `${prefix}author`,
      label: `${labelPrefix}Comment author`,
      value: isSelf ? `${author} (vaulted account)` : author,
      code: !isSelf,
    })
  } else {
    facts.push({ key: `${prefix}author`, label: `${labelPrefix}Comment author`, value: unknown, code: false })
  }
  const commentId = context.rest?.params.get("comment_id")
  if (commentId !== undefined) facts.push({ key: `${prefix}id`, label: `${labelPrefix}Comment id`, value: commentId, code: true })
  if (action.targets.kind === "minimize") {
    const mutations = context.mutations ?? []
    const matched =
      action.targets.nodeId !== undefined
        ? mutations.filter(({ field, input }) => field === "minimizeComment" && input["subjectId"] === action.targets.nodeId)
        : mutations.length === 1 && mutations[0]?.field === "minimizeComment"
          ? mutations
          : []
    if (matched.length > 0) {
      const classifiers = matched.map(({ input }) => stringField(input, "classifier"))
      if (classifiers.every((c): c is string => c !== undefined)) {
        const normalized = new Set(classifiers.map((c) => c.toLowerCase()))
        const [only] = normalized
        if (normalized.size === 1 && only !== undefined) {
          facts.push({
            key: `${prefix}classifier`,
            label: `${labelPrefix}Minimize reason`,
            value: only,
            code: true,
          })
        }
      }
    }
  }
  return Effect.succeed({ ...none, facts })
}

/** Opening a pull request (when it asks, e.g. on an unlisted owner): head branch, draft state and title. */
const prCreate: Gatherer = ({ action }, requestJson, _policy, context) => {
  if (action.action !== "pr.create") return Effect.succeed(none)
  const gql = mutationInput(context, ["createPullRequest"])
  const body = requestBodyObject(requestJson, context)
  const source = gql ?? body
  const head = gql !== undefined ? stringField(gql, "headRefName") : stringField(body, "head")
  const title = stringField(source, "title")
  const facts: Array<IntentFact> = []
  if (head !== undefined) facts.push({ key: "pr-create:head", label: "Head branch", value: head, code: true })
  if (boolField(source, "draft") === true) facts.push({ key: "pr-create:draft", label: "Draft", value: "yes", code: false })
  const agentText: Array<AgentText> = title === undefined ? [] : [{ key: "pr-create:title", label: "PR title", text: title }]
  return Effect.succeed({ facts, agentText, unreviewable: [] })
}

/** Opening an issue (when it asks, e.g. on an unlisted owner): title. */
const issueCreate: Gatherer = ({ action }, requestJson, _policy, context) => {
  if (action.action !== "issue.create") return Effect.succeed(none)
  const gql = mutationInput(context, ["createIssue"])
  const body = requestBodyObject(requestJson, context)
  const title = stringField(gql ?? body, "title")
  return Effect.succeed(
    title === undefined ? none : { ...none, agentText: [{ key: "issue-create:title", label: "Issue title", text: title }] },
  )
}

const gatherers: ReadonlyArray<Gatherer> = [
  pullRequestFacts,
  pullRequestChanges,
  mergeFreeze,
  agentMerge,
  defaultBranchPush,
  workflowDispatch,
  tagPush,
  variableWrite,
  releasePublish,
  repoCreate,
  repoFork,
  gistWrite,
  issueDelete,
  releaseDelete,
  accessRemove,
  credentialRemove,
  deploymentCreate,
  environmentApprove,
  workflowApprove,
  reviewDismiss,
  advisoryFacts,
  commentDelete,
  prCreate,
  issueCreate,
  chatopsFacts,
]

export const secretPayloadFactKey = "secret:encrypted-payload"
const secretPayloadFields = ["encrypted_value", "key_id"]
const secretPayloadOperations = new Set([
  "actions/create-or-update-repo-secret",
  "actions/create-or-update-org-secret",
  "actions/create-or-update-environment-secret",
])

const secretPayloadFact = (actions: ReadonlyArray<GatherInput>, context: RequestFactsContext): IntentFact | undefined => {
  if (
    context.rest === undefined || !secretPayloadOperations.has(context.rest.operationId) ||
    context.unreadBody === true || !isJsonObject(context.body) ||
    !actions.some(({ action }) => action.action === "secret.write")
  ) return undefined

  const encryptedValue = context.body["encrypted_value"]
  const keyId = context.body["key_id"]
  if (typeof encryptedValue !== "string" || encryptedValue.length === 0 || typeof keyId !== "string" || keyId.length === 0) return undefined
  return {
    key: secretPayloadFactKey,
    label: "Secret value",
    value: "Approving sends an encrypted value to GitHub. Its contents aren’t shown.",
    code: false,
  }
}

/** Body values the approval can account for through its signed facts or action targets. */
const shownRestFields = (actions: ReadonlyArray<GatherInput>, body: Readonly<Record<string, JsonValue>>, context: RequestFactsContext): ReadonlyArray<string> =>
  actions.flatMap(({ action }): ReadonlyArray<string> => {
    switch (action.action) {
      case "repo.create":
        return [
          "name", "description",
          context.rest?.operationId === "repos/create-using-template" || body["visibility"] === undefined ? "private" : "visibility",
          ...(body["owner"] === action.targets.owner ? ["owner"] : []),
        ]
      case "repo.fork":
        return ["name", ...(body["default_branch_only"] === true ? ["default_branch_only"] : []), ...(body["organization"] === action.targets.owner ? ["organization"] : [])]
      case "pr.create":
        return ["head", "title", ...(action.targets.base === body["base"] ? ["base"] : []), ...(body["draft"] === true ? ["draft"] : [])]
      case "pr.merge":
        return body["sha"] !== undefined && body["sha"] === action.targets.headSha ? ["sha"] : []
      case "pr.auto_merge":
        return agentMergeAllowed(context) === undefined ? [] : ["allowed_actions"]
      case "bot.invoke":
        return botRun(context)?.shown ?? []
      case "issue.create":
        return ["title"]
      case "review.dismiss":
        return ["message"]
      case "advisory.report":
      case "advisory.publish":
        return ["severity", "summary"]
      case "advisory.collaborators":
        return ["severity", "summary", "collaborating_users", "collaborating_teams"]
      case "gist.write":
        return [
          "description",
          ...(context.rest?.operationId === "gists/create" ? ["public"] : []),
          ...(context.rest?.operationId?.endsWith("-comment") ? ["body"] : []),
          ...(isJsonObject(body["files"]) && Object.keys(body["files"]).length <= 20 && Object.values(body["files"]).every((file) => file === null) ? ["files"] : []),
        ]
      case "deployment.create":
        return action.targets.command === undefined ? ["ref", "description", "state", "pages_build_version", ...(action.targets.environment === body["environment"] ? ["environment"] : [])] : []
      case "environment.approve":
        return ["state", "environment_name", "environment_ids", "comment"]
      case "variable.write":
        return [
          ...(body["name"] === action.targets.variable ? ["name"] : []),
          ...(body["value"] === action.targets.value ? ["value"] : []),
        ]
      case "workflow.dispatch": {
        const input = body["inputs"] ?? (body["event_type"] === undefined ? undefined : {
          event_type: body["event_type"],
          ...(body["client_payload"] === undefined ? {} : { client_payload: body["client_payload"] }),
        })
        const serialized = input === undefined ? undefined : Result.getOrUndefined(canonicalJson(input))
        return [
          ...(body["ref"] === action.targets.ref || (typeof body["ref"] === "string" && body["ref"] === `refs/heads/${action.targets.ref}`) ? ["ref"] : []),
          ...(serialized !== undefined && serialized === action.targets.inputs ? ["inputs", "event_type", "client_payload"] : []),
        ]
      }
      case "release.publish":
        return ["body", ...(body["tag_name"] === action.targets.tag ? ["tag_name"] : [])]
      case "label.manage":
        return ["name", "new_name"].filter((name) => body[name] !== undefined && body[name] === action.targets.label)
      case "label.add": {
        const labels = body["labels"]
        return Array.isArray(labels) && labels.length > 0 && labels.every((name) => actions.some((a) => a.action.action === "label.add" && a.action.targets.label === name)) ? ["labels"] : []
      }
      default:
        return []
    }
  })

const shownMutationFields = (field: string, input: Readonly<Record<string, JsonValue>>): ReadonlyArray<string> => {
  switch (field) {
    case "createDeployment":
    case "createDeploymentStatus":
      return ["repositoryId", "environment", "description", "state", ...(typeof input["ref"] === "string" ? ["ref"] : [])]
    case "createRepository":
    case "cloneTemplateRepository":
      return ["name", "visibility", "description"]
    case "createPullRequest":
      return ["headRefName", "title", ...(input["draft"] === true ? ["draft"] : [])]
    case "createIssue":
      return ["title"]
    case "dismissPullRequestReview":
      return ["message"]
    case "approveDeployments":
    case "rejectDeployments":
      return ["comment"]
    default:
      return []
  }
}

const unshownRequest = (
  actions: ReadonlyArray<GatherInput>,
  context: RequestFactsContext,
  json: JsonValue | undefined,
  facts: ReadonlyMap<string, IntentFact>,
  agentText: ReadonlyMap<string, AgentText>,
): Unshown => {
  if (context.mutations !== undefined) {
    // Some fact gatherers select the first matching mutation. Grouped requests
    // still name the inputs of each operation whose values may be absent.
    const mutations = context.mutations
    const deployments = mutations.filter(({ field }) => isDeploymentMutation(field)).length
    const shown = (field: string, input: Readonly<Record<string, JsonValue>>): ReadonlyArray<string> => {
      if (field === "mergePullRequest" || field === "enablePullRequestAutoMerge") {
        const actionName = field === "mergePullRequest" ? "pr.merge" : "pr.auto_merge"
        const pullRequest = actions.find(({ action }) => action.action === actionName && action.targets.nodeId !== undefined && action.targets.nodeId === input["pullRequestId"])
        if (pullRequest !== undefined) {
          return ["pullRequestId", ...(pullRequest.action.targets.headSha === input["expectedHeadOid"] ? ["expectedHeadOid"] : [])]
        }
        if (mutations.length === 1 && actions.some(({ action }) => action.action === actionName && action.targets.headSha === input["expectedHeadOid"])) return ["expectedHeadOid"]
      }
      if (field === "minimizeComment") {
        const actionIndex = actions.findIndex(
          ({ action }) =>
            action.action === "comment.delete" &&
            action.targets.kind === "minimize" &&
            action.targets.nodeId !== undefined &&
            action.targets.nodeId === input["subjectId"],
        )
        if (actionIndex === -1) return []
        const { prefix } = commentDeleteSlot(actions, actionIndex)
        const rawClassifier = input["classifier"]
        const classifierShown =
          typeof rawClassifier === "string" &&
          facts.get(`${prefix}classifier`)?.value === rawClassifier.toLowerCase()
        return ["subjectId", ...(classifierShown ? ["classifier"] : [])]
      }
      if (field === "deleteIssueComment" || field === "deletePullRequestReviewComment" || field === "deleteDiscussionComment") {
        const matched = actions.some(
          ({ action }) =>
            action.action === "comment.delete" &&
            action.targets.kind === "delete" &&
            action.targets.nodeId !== undefined &&
            action.targets.nodeId === input["id"],
        )
        return matched ? ["id"] : []
      }
      if (mutations.length === 1) {
        const template = facts.get("repo-create:template")
        return [
          ...shownMutationFields(field, input),
          ...(field === "cloneTemplateRepository" && template !== undefined && template.value !== unknown ? ["repositoryId"] : []),
        ]
      }
      if (isDeploymentMutation(field)) {
        return ["description", "state", ...(deployments > 1 ? ["environment"] : []), ...(typeof input["ref"] === "string" ? ["ref"] : [])]
      }
      return []
    }
    return unshownOfMutations(mutations.map(({ field, input, otherArguments }) => ({
      field,
      unshown: [
        ...unshownMembers(input, ["clientMutationId", ...shown(field, input)]),
        ...(otherArguments ?? []),
      ],
    })))
  }
  if (context.unreadBody === true) return wholeBody
  const body = requestBodyObject(json, context)
  if (body === undefined) return context.body === undefined ? [] : wholeBody
  const botText = agentText.get("chatops:comment:bot-text")
  return unshownMembers(body, [
    ...shownRestFields(actions, body, context),
    ...(facts.has(secretPayloadFactKey) ? secretPayloadFields : []),
    ...(botText !== undefined && botText.text === body["body"] ? ["body"] : []),
  ])
}

/**
 * Facts and agent text for every action, each fact once, and the deny message
 * of each unreviewable action. `requestJson` is the request's body when scro
 * read it as JSON; `context` adds the matched REST operation and path
 * parameters or the evaluated GraphQL mutation inputs.
 */
export const gatherIntentFacts = (
  actions: ReadonlyArray<GatherInput>,
  policy: FactsPolicy,
  requestJson?: JsonValue,
  context: RequestFactsContext = {},
): Effect.Effect<GatheredFacts, never, Resolver> =>
  Effect.forEach(
    actions,
    (input, index) => Effect.forEach(gatherers, (gather) => gather(input, requestJson, policy, context, index, actions), { concurrency: "unbounded" }),
    { concurrency: "unbounded" },
  ).pipe(
    Effect.map((results) => {
      const facts = new Map<string, IntentFact>()
      const agentText = new Map<string, AgentText>()
      const unreviewable = new Set<string>()
      for (const gathered of results.flat()) {
        for (const fact of gathered.facts) facts.set(fact.key, fact)
        for (const text of gathered.agentText) agentText.set(text.key, text)
        for (const message of gathered.unreviewable) unreviewable.add(message)
      }
      const secretPayload = secretPayloadFact(actions, context)
      if (secretPayload !== undefined) facts.set(secretPayload.key, secretPayload)
      const notes = new Map(longerWordCommands(actions).map((c) => [chatopsFactKey(c.action, c.command), longerWordFact(c)]))
      const noted = [...facts.values()].flatMap((fact) => {
        const note = notes.get(fact.key)
        notes.delete(fact.key)
        return note === undefined ? [fact] : [fact, note]
      })
      return { facts: [...noted, ...notes.values(), ...unshownFact(unshownRequest(actions, context, requestJson, facts, agentText))], agentText: [...agentText.values()], unreviewable: [...unreviewable] }
    }),
  )
