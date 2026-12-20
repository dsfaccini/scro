/**
 * The facts an ask's exclusions name (approval-options §6.5), looked up for
 * each action the policy asks about: whether a push drops commits and
 * whether it changes a sensitive path, and whether a merge's PR comes from
 * a fork and changes one, and whether the run a rerun repeats ran on a tag.
 * The authorizer and `scro can` evaluate the policy
 * again with them, so a rule with an exclusion decides only on facts the
 * gate read, and a grant with one covers only what it says. An action the
 * policy allows or denies needs none: an unknown fact never makes a rule
 * allow, and an allow with every fact unknown holds whatever they are. A
 * fact the request already tells, such as a new branch or a REST `force`,
 * costs no lookup; a lookup that fails leaves the fact unknown, which asks.
 */
import { Effect, Result } from "effect"
import type { ClassifiedAction, RepoName } from "./classified-action"
import type { Decision } from "./policy"
import { Resolver } from "./resolver"
import { isSensitivePath } from "./sensitive-paths"

/**
 * Whether changed paths hold a sensitive path: `true` on one or on any
 * submodule, `false` when every path was read and none is, else unknown.
 */
const sensitiveOf = (paths: ReadonlyArray<string>, submodules: ReadonlyArray<string>, complete: boolean): boolean | undefined =>
  submodules.length > 0 || paths.some(isSensitivePath) ? true : complete ? false : undefined

/** The action with each fact it lacks and the lookup gave; a fact the request told stays. */
const withFacts = (
  action: ClassifiedAction,
  facts: { readonly forced?: boolean | undefined; readonly sensitive?: boolean | undefined; readonly headRepo?: RepoName | undefined },
): ClassifiedAction => {
  const { targets } = action
  return {
    ...action,
    targets: {
      ...targets,
      ...(targets.forced === undefined && facts.forced !== undefined ? { forced: facts.forced } : {}),
      ...(targets.sensitive === undefined && facts.sensitive !== undefined ? { sensitive: facts.sensitive } : {}),
      ...(targets.headRepo === undefined && facts.headRepo !== undefined ? { headRepo: facts.headRepo } : {}),
    },
  }
}

/** A push's facts from what moving its branch to the new commit changes: commits dropped, sensitive paths. */
const pushFacts = (action: ClassifiedAction) =>
  Effect.gen(function* () {
    const { repo, branch, sha, forced, sensitive } = action.targets
    if (repo === undefined || branch === undefined || sha === undefined || (forced !== undefined && sensitive !== undefined)) return action
    const comparison = yield* Effect.result((yield* Resolver).compareBranch(repo, branch, sha))
    if (Result.isFailure(comparison)) return action
    const { behindBy, paths, submodules, complete } = comparison.success
    return withFacts(action, { forced: behindBy > 0, sensitive: sensitiveOf(paths, submodules, complete) })
  })

/** A merge's facts: the repo its PR's head branch is in, and whether the PR at the pinned head changes a sensitive path. */
const mergeFacts = (action: ClassifiedAction) =>
  Effect.gen(function* () {
    const { repo, pr, headSha, headRepo, sensitive } = action.targets
    if (repo === undefined || pr === undefined) return action
    const resolver = yield* Resolver
    const head = headRepo === undefined ? Result.getOrUndefined(yield* Effect.result(resolver.pullRequestAutoMerge(repo, pr))) : undefined
    const files = sensitive === undefined ? Result.getOrUndefined(yield* Effect.result(resolver.pullRequestFiles(repo, pr))) : undefined
    const current = files !== undefined && (headSha === undefined || files.headSha === headSha) ? files : undefined
    return withFacts(action, {
      headRepo: head?.headRepo,
      sensitive: current === undefined ? undefined : sensitiveOf(current.paths, current.submodules, current.complete && current.renamed === 0),
    })
  })

/**
 * A rerun's `tagRun` when its run's check suite names a branch: true when a
 * tag of the same name exists, since GitHub may name the branch for a tag's
 * run, false when none does, unknown when the lookup fails otherwise.
 */
const rerunFacts = (action: ClassifiedAction) =>
  Effect.gen(function* () {
    const { repo, ref, tagRun } = action.targets
    if (repo === undefined || ref === undefined || tagRun !== undefined) return action
    const tag = yield* Effect.result((yield* Resolver).refCommit(repo, `refs/tags/${ref}`))
    const fact = Result.isSuccess(tag) ? true : tag.failure.reason === "not-found" ? false : undefined
    return fact === undefined ? action : { ...action, targets: { ...action.targets, tagRun: fact } }
  })

/** The decision's actions, each `ask` one with the facts its exclusions name looked up. */
export const askFacts = (decision: Decision): Effect.Effect<ReadonlyArray<ClassifiedAction>, never, Resolver> =>
  Effect.forEach(decision.actions, ({ action, mode }) => {
    if (mode !== "ask") return Effect.succeed(action)
    if (action.action === "git.push") return pushFacts(action)
    if (action.action === "pr.merge" || action.action === "pr.auto_merge") return mergeFacts(action)
    if (action.action === "workflow.rerun") return rerunFacts(action)
    return Effect.succeed(action)
  })
