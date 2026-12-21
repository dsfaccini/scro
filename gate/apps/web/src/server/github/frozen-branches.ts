/**
 * Frozen branches (D176). GitHub merges an auto-merge PR at whatever head its
 * branch holds once the PR's requirements pass, and cancels auto-merge only
 * on a push by someone without write access. The agent pushes with the
 * person's token, so a push after the approval would merge a head the person
 * never saw. A bot told to merge, queue or approve the PR by a chatops
 * command (`bors r+`, `@mergifyio queue`, `@coderabbitai approve`) acts on
 * whatever the branch holds when it runs, the same way (spar-08 §2, spar-10
 * §1c), and so does a merge bot that merges on a merge label (spar-10 §1b).
 *
 * When scro lets such an action through (core's `freezeTrigger`), by
 * policy, grant or approval, it freezes the PR's head branch. While frozen,
 * every `git.push` or `branch.delete` of the branch (any transport the
 * classifier knows), a merge into it, and `pr.update_branch` or
 * `pr.retarget` of the PR are denied: the merge goes into whatever base the
 * PR has then, too.
 *
 * A freeze ends when a request hits it and scro reads from GitHub that the
 * PR is closed or merged, or that what froze it is over: GitHub's auto-merge
 * off and the PR out of the merge queue, the merge label gone from the PR.
 * Neither ends a freeze younger than `freezeSettleMillis`: the request that
 * froze it may not have reached GitHub yet. GitHub does not show a bot's
 * queue, so only the PR closing ends a bot command's freeze. The person can
 * also unfreeze any branch with a passkey signature, and an agent can ask
 * them to (`agent/unfreeze-requests.ts`).
 *
 * The check reads the PR with one REST `GET` (state, auto-merge, labels),
 * and asks GraphQL only whether the PR is in the merge queue, which REST does
 * not show, and only when auto-merge is off: the vaulted token's GraphQL
 * quota runs out apart from its REST one (C182).
 */
import {
  type ClassifiedAction,
  type CommitSha,
  fold,
  freezeTrigger,
  type Policy,
  lookupFailure,
  type RepoName,
  Resolver,
  type ResolverError,
} from "@scro/core/github"
import { Clock, Context, Effect, Layer, Option, Result, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { Audit } from "../audit"
import { describeAction } from "./answers"

/** Auto-merge that GitHub shows off, or a merge label it does not show, does not end a freeze this young. */
export const freezeSettleMillis = 2 * 60_000

/** A head branch frozen for one PR's auto-merge, bot command or merge label. */
export interface Freeze {
  /** The repo the head branch lives in. */
  readonly repo: RepoName
  readonly branch: string
  /** The PR whose merge froze the branch. */
  readonly prRepo: RepoName
  readonly pr: number
  /** The head the merge pinned, or the PR's head when the bot was told. */
  readonly headSha: CommitSha
  /** The chatops command whose bot merges, queues or approves the PR. */
  readonly command?: string
  /** The merge label whose add froze the branch. */
  readonly label?: string
}

export interface FrozenBranch extends Freeze {
  readonly agentId: string
  readonly frozenAt: number
  /** The agent that asked the person to unfreeze it, and when (C229). */
  readonly unfreezeAsked?: { readonly by: string; readonly at: number }
}

const FrozenRow = Schema.Struct({
  pr_repo: Schema.String,
  pr: Schema.Number,
  repo: Schema.String,
  branch: Schema.String,
  head_sha: Schema.String,
  agent_id: Schema.String,
  frozen_at: Schema.Number,
  command: Schema.NullOr(Schema.String),
  label: Schema.NullOr(Schema.String),
  unfreeze_asked_by: Schema.NullOr(Schema.String),
  unfreeze_asked_at: Schema.NullOr(Schema.Number),
})

const fromRow = (row: typeof FrozenRow.Type): FrozenBranch => ({
  prRepo: row.pr_repo,
  pr: row.pr,
  repo: row.repo,
  branch: row.branch,
  headSha: row.head_sha,
  ...(row.command === null ? {} : { command: row.command }),
  ...(row.label === null ? {} : { label: row.label }),
  agentId: row.agent_id,
  frozenAt: row.frozen_at,
  ...(row.unfreeze_asked_by === null || row.unfreeze_asked_at === null
    ? {}
    : { unfreezeAsked: { by: row.unfreeze_asked_by, at: row.unfreeze_asked_at } }),
})

/** The frozen branches in SQLite, one per PR. */
export class FrozenBranches extends Context.Service<
  FrozenBranches,
  {
    /** Freezes each branch, or renews the freeze of its PR. */
    freeze(freezes: ReadonlyArray<Freeze>, agentId: string, now: number): Effect.Effect<void>
    /** Freezes of `branch` in `repo`, ignoring case: a looser match only denies more. */
    onBranch(repo: RepoName, branch: string): Effect.Effect<ReadonlyArray<FrozenBranch>>
    /** The freeze of one PR's head branch, if any. */
    ofPullRequest(prRepo: RepoName, pr: number): Effect.Effect<ReadonlyArray<FrozenBranch>>
    /** Every freeze, oldest first. */
    readonly all: Effect.Effect<ReadonlyArray<FrozenBranch>>
    unfreeze(prRepo: RepoName, pr: number): Effect.Effect<void>
    /** Ends the PR's freeze if it is still the one frozen at `frozenAt`; the freeze it ended. */
    lift(prRepo: RepoName, pr: number, frozenAt: number): Effect.Effect<Option.Option<FrozenBranch>>
    /**
     * Records `agentId`'s ask to unfreeze the PR's freeze made at `frozenAt`,
     * unless an agent asked already; whether this ask is the first.
     */
    askUnfreeze(prRepo: RepoName, pr: number, frozenAt: number, agentId: string, now: number): Effect.Effect<boolean>
  }
>()("@scro/web/server/github/frozen-branches/FrozenBranches") {
  static readonly layer = Layer.effect(
    FrozenBranches,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const onBranch = SqlSchema.findAll({
        Request: Schema.Struct({ repo: Schema.String, branch: Schema.String }),
        Result: FrozenRow,
        execute: ({ repo, branch }) =>
          sql`SELECT * FROM frozen_branches WHERE repo = ${repo} AND lower(branch) = lower(${branch}) ORDER BY frozen_at`,
      })
      const ofPullRequest = SqlSchema.findAll({
        Request: Schema.Struct({ prRepo: Schema.String, pr: Schema.Number }),
        Result: FrozenRow,
        execute: ({ prRepo, pr }) => sql`SELECT * FROM frozen_branches WHERE pr_repo = ${prRepo} AND pr = ${pr}`,
      })
      const all = SqlSchema.findAll({
        Request: Schema.Void,
        Result: FrozenRow,
        execute: () => sql`SELECT * FROM frozen_branches ORDER BY frozen_at`,
      })
      const lift = SqlSchema.findAll({
        Request: Schema.Struct({ prRepo: Schema.String, pr: Schema.Number, frozenAt: Schema.Number }),
        Result: FrozenRow,
        execute: ({ prRepo, pr, frozenAt }) =>
          sql`DELETE FROM frozen_branches WHERE pr_repo = ${prRepo} AND pr = ${pr} AND frozen_at = ${frozenAt} RETURNING *`,
      })
      return FrozenBranches.of({
        freeze: (freezes, agentId, now) =>
          Effect.forEach(
            freezes,
            (f) =>
              sql`INSERT INTO frozen_branches ${sql.insert({
                pr_repo: f.prRepo,
                pr: f.pr,
                repo: f.repo,
                branch: f.branch,
                head_sha: f.headSha,
                agent_id: agentId.toLowerCase(),
                frozen_at: now,
                command: f.command ?? null,
                label: f.label ?? null,
              })}
              ON CONFLICT (pr_repo, pr) DO UPDATE SET repo = excluded.repo, branch = excluded.branch,
                head_sha = excluded.head_sha, agent_id = excluded.agent_id, frozen_at = excluded.frozen_at,
                command = coalesce(excluded.command, frozen_branches.command),
                label = coalesce(excluded.label, frozen_branches.label),
                unfreeze_asked_by = NULL, unfreeze_asked_at = NULL`,
            { discard: true },
          ).pipe(sql.withTransaction, Effect.orDie),
        onBranch: (repo, branch) => onBranch({ repo, branch }).pipe(Effect.map((rows) => rows.map(fromRow)), Effect.orDie),
        ofPullRequest: (prRepo, pr) =>
          ofPullRequest({ prRepo, pr }).pipe(Effect.map((rows) => rows.map(fromRow)), Effect.orDie),
        all: all().pipe(Effect.map((rows) => rows.map(fromRow)), Effect.orDie),
        unfreeze: (prRepo, pr) =>
          sql`DELETE FROM frozen_branches WHERE pr_repo = ${prRepo} AND pr = ${pr}`.pipe(Effect.asVoid, Effect.orDie),
        lift: (prRepo, pr, frozenAt) =>
          lift({ prRepo, pr, frozenAt }).pipe(
            Effect.map((rows) => Option.map(Option.fromUndefinedOr(rows[0]), fromRow)),
            Effect.orDie,
          ),
        askUnfreeze: (prRepo, pr, frozenAt, agentId, now) =>
          sql<{ readonly pr: number }>`UPDATE frozen_branches SET unfreeze_asked_by = ${agentId.toLowerCase()}, unfreeze_asked_at = ${now}
            WHERE pr_repo = ${prRepo} AND pr = ${pr} AND frozen_at = ${frozenAt} AND unfreeze_asked_at IS NULL
            RETURNING pr`.pipe(
            Effect.map((rows) => rows.length > 0),
            Effect.orDie,
          ),
      })
    }),
  )
}

/**
 * The freezes letting these actions through creates: one per auto-merge, bot
 * command or merge label (core's `freezeTrigger`). Fails with a deny message
 * when scro cannot name the PR or look up its head branch, since a merge
 * it cannot freeze would merge whatever the agent pushes next. A merge label
 * on an issue, which GitHub says is no PR, freezes nothing.
 */
export const freezesFor = (policy: Pick<Policy, "gateLabels" | "mergeLabels">, actions: ReadonlyArray<ClassifiedAction>) =>
  Effect.gen(function* () {
    const resolver = yield* Resolver
    const freezes: Array<Freeze> = []
    for (const action of actions) {
      const trigger = freezeTrigger(policy, action)
      if (trigger === undefined) continue
      const { repo, pr } = action.targets
      const what = `scro: denied ${describeAction(action)}`
      if (trigger._tag === "AutoMerge" && (repo === undefined || pr === undefined || action.targets.headSha === undefined)) {
        return Result.fail(`${what}: the request does not name the PR and its head`)
      }
      if (repo === undefined || pr === undefined) {
        return Result.fail(
          trigger._tag === "MergeLabel"
            ? `${what}: a merge bot merges on ${trigger.label}, and the request names no pull request whose head branch scro can freeze\nAdd the label once the pull request is open.`
            : `${what}: the bot command names no pull request whose head branch scro can freeze\nPost the command as a comment on the pull request.`,
        )
      }
      const info = yield* Effect.result(resolver.pullRequestAutoMerge(repo, pr))
      if (trigger._tag === "MergeLabel" && Result.isFailure(info) && info.failure.reason === "not-found") continue
      // GitHub's auto-merge pins the head; a bot takes the PR's head now, which the classifier usually read already.
      const prLookup =
        action.targets.headSha === undefined ? yield* Effect.result(resolver.pullRequest(repo, pr)) : undefined
      const headSha = action.targets.headSha ?? (prLookup !== undefined && Result.isSuccess(prLookup) ? prLookup.success.headSha : undefined)
      if (headSha === undefined || Result.isFailure(info)) {
        const reason =
          trigger._tag === "AutoMerge"
            ? "auto-merge is on"
            : trigger._tag === "MergeLabel"
              ? `the label ${trigger.label} is on it`
              : trigger.approves
                ? "the bot may approve"
                : "the bot may merge"
        const failure = Result.isFailure(info) ? info.failure : prLookup !== undefined && Result.isFailure(prLookup) ? prLookup.failure : undefined
        const failed = lookupFailure(failure, yield* Clock.currentTimeMillis)
        return Result.fail(
          `${what}: it could not look up the PR's head branch, which it freezes while ${reason}${failed.why === undefined ? "" : `: ${failed.why}`}\n${failed.next}`,
        )
      }
      const { headRepo, headBranch } = info.success
      if (headRepo !== undefined) {
        freezes.push({
          repo: headRepo,
          branch: headBranch,
          prRepo: repo,
          pr,
          headSha,
          ...(trigger._tag === "BotCommand" ? { command: trigger.command } : {}),
          ...(trigger._tag === "MergeLabel" ? { label: trigger.label } : {}),
        })
      }
    }
    return Result.succeed<ReadonlyArray<Freeze>>(freezes)
  })

/** Records the freezes of an allowed request. */
export const freeze = (freezes: ReadonlyArray<Freeze>, agentId: string) =>
  Effect.gen(function* () {
    if (freezes.length === 0) return
    yield* (yield* FrozenBranches).freeze(freezes, agentId, yield* Clock.currentTimeMillis)
    const audit = yield* Audit
    for (const f of freezes) {
      yield* audit.record({
        kind: "branch.freeze",
        gate: "github",
        agentId,
        data: {
          repo: f.repo,
          branch: f.branch,
          prRepo: f.prRepo,
          pr: f.pr,
          headSha: f.headSha,
          ...(f.command === undefined ? {} : { command: f.command }),
          ...(f.label === undefined ? {} : { label: f.label }),
        },
      })
    }
  })

/** The freezes an action would undo: a push or delete of the branch, a merge into it, an update or retarget of its PR. */
const touched = (action: ClassifiedAction) =>
  Effect.gen(function* () {
    const frozen = yield* FrozenBranches
    const { repo, branch, base, pr } = action.targets
    if (repo === undefined) return []
    switch (action.action) {
      case "git.push":
      case "branch.delete":
        return branch === undefined ? [] : yield* frozen.onBranch(repo, branch)
      case "pr.merge":
      case "pr.auto_merge":
        return base === undefined ? [] : yield* frozen.onBranch(repo, base)
      case "pr.update_branch":
      case "pr.retarget":
        return pr === undefined ? [] : yield* frozen.ofPullRequest(repo, pr)
      default:
        return []
    }
  })

const pullRequestName = (f: Freeze) => `${f.prRepo}#${f.pr}`

/**
 * What holds a freeze now: the bot command, the merge label on the PR,
 * GitHub's auto-merge, the PR in GitHub's merge queue, or a freeze too young
 * to trust any of those off.
 */
export type FreezeHold = "command" | "label" | "auto-merge" | "merge-queue" | "young"

/** Why a freeze holds; or that scro could not check it, which keeps it: the lookup that failed and why. */
export type FreezeCheck =
  | { readonly _tag: "Holds"; readonly by: FreezeHold }
  | { readonly _tag: "LookupFailed"; readonly lookup: "pull-request" | "merge-queue"; readonly failure: ResolverError }

/**
 * Whether a freeze still holds, read from GitHub now: the PR is open, and a
 * bot command froze it, its merge label is still on the PR, auto-merge is on,
 * the PR is in the merge queue, or the freeze is too young to trust any of
 * those off. Ends a freeze that no longer holds. A failed lookup keeps it.
 * When details need confirmation, report a failed queue read even while the
 * freeze is young.
 */
export const stillFrozen = (f: FrozenBranch, reportQueueFailure = false) =>
  Effect.gen(function* () {
    const resolver = yield* Resolver
    const info = yield* Effect.result(resolver.pullRequestAutoMerge(f.prRepo, f.pr))
    if (Result.isFailure(info)) return Option.some<FreezeCheck>({ _tag: "LookupFailed", lookup: "pull-request", failure: info.failure })
    const now = yield* Clock.currentTimeMillis
    const { state, autoMerge, labels } = info.success
    const young = now - f.frozenAt < freezeSettleMillis
    const holds = (by: FreezeHold) => Option.some<FreezeCheck>({ _tag: "Holds", by })
    if (state === "open") {
      if (f.command !== undefined) return holds("command")
      if (f.label !== undefined) {
        const label = fold(f.label)
        if (labels.some((name) => fold(name) === label)) return holds("label")
        if (young) return holds("young")
      } else {
        if (autoMerge) return holds("auto-merge")
        const queued = yield* Effect.result(resolver.pullRequestInMergeQueue(f.prRepo, f.pr))
        if (Result.isSuccess(queued) && queued.success) return holds("merge-queue")
        if (young && (!reportQueueFailure || Result.isSuccess(queued))) return holds("young")
        if (Result.isFailure(queued)) return Option.some<FreezeCheck>({ _tag: "LookupFailed", lookup: "merge-queue", failure: queued.failure })
      }
    }
    yield* (yield* FrozenBranches).unfreeze(f.prRepo, f.pr)
    const reason = state !== "open" ? state : f.label !== undefined ? "label-removed" : "auto-merge-off"
    yield* (yield* Audit).record({
      kind: "branch.unfreeze",
      gate: "github",
      data: { repo: f.repo, branch: f.branch, prRepo: f.prRepo, pr: f.pr, reason },
    })
    return Option.none<FreezeCheck>()
  })

const frozenMessage = (action: ClassifiedAction, f: FrozenBranch, by: FreezeHold) => {
  const what = `scro: denied ${describeAction(action)}`
  const where = f.repo === f.prRepo ? f.branch : `${f.branch} in ${f.repo}`
  const name = pullRequestName(f)
  const lift = `or when the person unfreezes it, which scro branch unfreeze ${name} asks them to`
  if (f.command !== undefined) {
    return [
      `${what}: the bot command ${f.command} was allowed for ${name} at ${f.headSha}, so scro froze its head branch ${where}`,
      action.action === "pr.retarget"
        ? "The bot merges the PR into whatever base it has when it runs, and the person approved only the base it had."
        : "The bot merges or approves whatever the branch holds when it runs, and the person approved only that head.",
      `GitHub does not show the bot's queue, so the branch unfreezes only when ${name} merges or closes, ${lift}.`,
    ].join("\n")
  }
  if (f.label !== undefined) {
    return [
      `${what}: the merge label ${f.label} was added to ${name} at ${f.headSha}, so scro froze its head branch ${where}`,
      action.action === "pr.retarget"
        ? "A merge bot merges the PR into whatever base it has when it acts on the label, and the person approved only the base it had."
        : "A merge bot merges whatever the branch holds when it acts on the label, and the person approved only that head.",
      `The branch unfreezes when the label is removed (gh pr edit ${f.pr} --repo ${f.prRepo} --remove-label ${f.label}; removing a gate label asks the person), when ${name} merges or closes, ${lift}. Adding the label again at a new head needs a new approval.`,
    ].join("\n")
  }
  if (by === "merge-queue") {
    return [
      `${what}: auto-merge was allowed for ${name} at ${f.headSha}, and ${name} is in GitHub's merge queue, so scro froze its head branch ${where}`,
      action.action === "pr.retarget"
        ? "The merge queue merges the PR into whatever base it has when its turn comes, and the person approved only the base it had."
        : "The merge queue merges whatever the branch holds when the PR's turn comes, and the person approved only that head.",
      `The branch unfreezes when the queue merges ${name}, when ${name} closes or leaves the merge queue (Remove from queue on the PR's page, or the GraphQL mutation dequeuePullRequest; turning auto-merge off does not take it out), ${lift}. Adding it to the queue again at a new head needs a new approval.`,
    ].join("\n")
  }
  return [
    `${what}: auto-merge was allowed for ${name} at ${f.headSha}, so scro froze its head branch ${where}`,
    action.action === "pr.retarget"
      ? "GitHub merges the PR into whatever base it has when its checks pass, and the person approved only the base it had."
      : "GitHub merges whatever the branch holds when the PR's checks pass, and the person approved only that head.",
    `The branch unfreezes when ${name} merges or closes, when its auto-merge is turned off (gh pr merge ${f.pr} --repo ${f.prRepo} --disable-auto), ${lift}. Turning auto-merge on again at a new head needs a new approval.`,
  ].join("\n")
}

/**
 * The deny message for the first action that would move a frozen branch, or
 * none. Each freeze it meets is checked against GitHub first, so a freeze
 * whose auto-merge is over ends here instead of denying.
 */
export const frozenDenial = (actions: ReadonlyArray<ClassifiedAction>) =>
  Effect.gen(function* () {
    for (const action of actions) {
      for (const f of yield* touched(action)) {
        const check = yield* stillFrozen(f, true)
        if (Option.isNone(check)) continue
        if (check.value._tag === "LookupFailed") {
          return Option.some("scro: this action is blocked by a branch freeze. Ask the person to check the freeze.")
        }
        return Option.some(frozenMessage(action, f, check.value.by))
      }
    }
    return Option.none<string>()
  })

/** Every freeze that still holds, each checked against GitHub first as `frozenDenial` does, with what holds it. */
export const liveFreezes = Effect.gen(function* () {
  const live: Array<{ readonly freeze: FrozenBranch; readonly check: FreezeCheck }> = []
  for (const f of yield* (yield* FrozenBranches).all) {
    const check = yield* stillFrozen(f)
    if (Option.isSome(check)) live.push({ freeze: f, check: check.value })
  }
  return live
})
