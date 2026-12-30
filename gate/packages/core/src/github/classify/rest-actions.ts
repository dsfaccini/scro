/**
 * What each REST operation does, by effect (D20, D21, D23).
 *
 * - `operationActions`: hand-named operations, keyed by operation id. A value
 *   is a fixed action, or a handler that reads body fields and the resolver.
 *   Every operation under a locked-category tag is listed here, reads included
 *   (`locked-category.test.ts`).
 * - `categoryActions`: writes in a category that only holds admin operations
 *   map to that category's `deny`-by-default action. Only `deny`-by-default
 *   actions appear there, so a new GitHub operation in such a category can
 *   never land on `allow`.
 * - Any other read is `read`; any other write is `write.other:{operationId}`.
 */
import { Effect, Option, Result } from "effect"
import { Hex } from "effect/encoding"
import type { ActionName } from "../actions"
import type { BotText, ClassifiedAction, CommitSha, RepoName, Targets } from "../classified-action"
import { sha256, utf8 } from "../../digest"
import { canonicalJson } from "../../intent"
import { type ReleaseAsset, Resolver, type RestCommentKind } from "../resolver"
import {
  accountActions,
  botTargets,
  act,
  type Classification,
  chatops,
  commitSha,
  objectBody,
  optionalBoolean,
  optionalString,
  pinnedHeadIsCurrent,
  posted,
  requiredString,
  withDefaultBranch,
  viewerOwner,
  withPullBase,
  writeOther,
} from "./act"
import { ClassifyError, denied } from "./error"
import { isJsonObject, type JsonObject, type JsonValue } from "./json"
import { isValidRefName, parseBranchName, parseQualifiedRef, parseRefsApiRef, type RefTarget } from "./refs"

export interface OperationContext {
  readonly operationId: string
  readonly params: ReadonlyMap<string, string>
  /** The parsed JSON body; `undefined` when the body is empty. */
  readonly body: JsonValue | undefined
  /** Targets read from the path: repo, owner, PR number, release id, … */
  readonly targets: Targets
}

export type Handler = (ctx: OperationContext) => Classification

const fromResult = Effect.fromResult

const needRepo = (ctx: OperationContext): Effect.Effect<RepoName, ClassifyError> =>
  ctx.targets.repo === undefined
    ? Effect.fail(denied("no-repo", "the route names no repository"))
    : Effect.succeed(ctx.targets.repo)

const one = (action: ClassifiedAction): ReadonlyArray<ClassifiedAction> => [action]

// ---------------------------------------------------------------- refs (D20)

/** One push, branch delete, tag push or tag delete on `ref`. */
const refAction = (
  repo: RepoName,
  ref: RefTarget,
  op: "write" | "delete",
  sha: string | undefined,
): Effect.Effect<ClassifiedAction, never, Resolver> => {
  const base = { repo, ...(sha === undefined ? {} : { sha }) }
  if (ref.kind === "tag") {
    return Effect.succeed(act(op === "write" ? "tag.push" : "tag.delete", { ...base, tag: ref.name }))
  }
  return withDefaultBranch(op === "write" ? "git.push" : "branch.delete", { ...base, branch: ref.name })
}

/** A push to `branch`, or to the default branch when the body names none. */
const pushToBranchOrDefault = (
  repo: RepoName,
  branch: string | undefined,
): Effect.Effect<ClassifiedAction, ClassifyError, Resolver> =>
  Effect.gen(function* () {
    if (branch !== undefined) {
      const name = yield* fromResult(parseBranchName(branch))
      return yield* withDefaultBranch("git.push", { repo, branch: name })
    }
    const resolver = yield* Resolver
    const found = yield* Effect.result(resolver.defaultBranch(repo))
    return Result.isSuccess(found)
      ? act("git.push", { repo, branch: found.success, defaultBranch: found.success })
      : act("git.push", { repo }, ["branch"])
  })

const contentsWrite: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    const body = yield* fromResult(objectBody(ctx.body, ["branch"]))
    return one(yield* pushToBranchOrDefault(repo, yield* fromResult(optionalString(body, "branch"))))
  })

const createRef: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    const body = yield* fromResult(objectBody(ctx.body, ["ref", "sha"]))
    const ref = yield* fromResult(parseQualifiedRef(yield* fromResult(requiredString(body, "ref"))))
    const sha = commitSha(yield* fromResult(requiredString(body, "sha")))
    if (sha === undefined) return yield* denied("bad-sha", "sha must be a full 40-hex commit SHA")
    const action = yield* refAction(repo, ref, "write", sha)
    return one(action.action === "tag.push" ? { ...action, targets: { ...action.targets, forced: false } } : action)
  })

const updateRef: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    const ref = yield* fromResult(parseRefsApiRef(ctx.params.get("ref") ?? ""))
    const body = yield* fromResult(objectBody(ctx.body, ["sha", "force"]))
    const sha = commitSha(yield* fromResult(requiredString(body, "sha")))
    if (sha === undefined) return yield* denied("bad-sha", "sha must be a full 40-hex commit SHA")
    const action = yield* refAction(repo, ref, "write", sha)
    // Any PATCH on an existing tag moves it; only `force: true` lets GitHub move a branch past commits.
    const force = yield* fromResult(optionalBoolean(body, "force"))
    if (action.action === "tag.push") return one({ ...action, targets: { ...action.targets, forced: true } })
    return one(force === true && action.action === "git.push" ? { ...action, targets: { ...action.targets, forced: true } } : action)
  })

const deleteRef: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    const ref = yield* fromResult(parseRefsApiRef(ctx.params.get("ref") ?? ""))
    return one(yield* refAction(repo, ref, "delete", undefined))
  })

const pushToBodyBranch =
  (field: string): Handler =>
  (ctx) =>
    Effect.gen(function* () {
      const repo = yield* needRepo(ctx)
      const body = yield* fromResult(objectBody(ctx.body, [field]))
      const branch = yield* fromResult(parseBranchName(yield* fromResult(requiredString(body, field))))
      return one(yield* withDefaultBranch("git.push", { repo, branch }))
    })

const renameBranch: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    const body = yield* fromResult(objectBody(ctx.body, ["new_name"]))
    const from = yield* fromResult(parseBranchName(ctx.params.get("branch") ?? ""))
    const to = yield* fromResult(parseBranchName(yield* fromResult(requiredString(body, "new_name"))))
    return [
      yield* withDefaultBranch("branch.delete", { repo, branch: from }),
      yield* withDefaultBranch("git.push", { repo, branch: to }),
    ]
  })

const commitAutofix: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    const body = yield* fromResult(objectBody(ctx.body, ["target_ref"]))
    return one(yield* pushToBranchOrDefault(repo, yield* fromResult(optionalString(body, "target_ref"))))
  })

// ------------------------------------------------------------ pulls (D18, D19)

/** The body fields that assign an issue or PR. */
const assigneeFields = ["assignees", "assignee", "agent_assignment"]

/** The logins at `field`: a list of names, one name, or `null` for none. */
const loginsAt = (body: JsonObject, field: string): Result.Result<ReadonlyArray<string>, ClassifyError> => {
  const value = body[field]
  if (value === undefined || value === null) return Result.succeed([])
  if (typeof value === "string") return Result.succeed([value])
  if (Array.isArray(value)) {
    const logins = value.filter((v) => typeof v === "string")
    if (logins.length === value.length) return Result.succeed(logins)
  }
  return Result.fail(denied("bad-field", `body field ${field} must be a list of logins`))
}

/**
 * The bots an issue or PR request assigns (spar-07 H5): `assignees` and
 * `assignee`, and `agent_assignment`, which hands the issue to the Copilot
 * coding agent.
 */
const assignedBots = (body: JsonObject, targets: Targets, reads?: BotText): Classification =>
  Effect.gen(function* () {
    const logins = [...(yield* fromResult(loginsAt(body, "assignees"))), ...(yield* fromResult(loginsAt(body, "assignee")))]
    const actions = [...(yield* accountActions("assign", logins.map((login) => ({ login })), targets, reads))]
    const agent = body["agent_assignment"]
    if (agent !== undefined && agent !== null) {
      const copilot = act("bot.invoke", botTargets(targets, "@copilot", { how: "assign" }))
      actions.push(reads === undefined ? copilot : { ...copilot, botTexts: [reads] })
    }
    return actions
  })

/** An issue or PR `body`, which GitHub lets a request clear with `null`. */
const optionalText = (body: JsonObject, field: string): Result.Result<string | undefined, ClassifyError> =>
  body[field] === null ? Result.succeed(undefined) : optionalString(body, field)

/** A PR's `body` is checked for chatops commands like a comment's (spar-06 §3). */
const createPull: Handler = (ctx) =>
  Effect.gen(function* () {
    const body = yield* fromResult(objectBody(ctx.body, ["base", "body"]))
    const base = yield* fromResult(parseBranchName(yield* fromResult(requiredString(body, "base"))))
    const text = yield* fromResult(optionalText(body, "body"))
    return [act("pr.create", { ...ctx.targets, base }), ...(yield* chatops(posted("PR body", text), ctx.targets, base))]
  })

const updatePull: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    const body = yield* fromResult(objectBody(ctx.body, ["base", "state", "body"]))
    const actions: Array<ClassifiedAction> = []
    const base = yield* fromResult(optionalString(body, "base"))
    const newBase = base === undefined ? undefined : yield* fromResult(parseBranchName(base))
    if (newBase !== undefined) {
      actions.push(yield* withDefaultBranch("pr.retarget", { ...ctx.targets, repo, base: newBase }))
    }
    const state = yield* fromResult(optionalString(body, "state"))
    if (state === "closed") actions.push(act("pr.close", ctx.targets))
    else if (state === "open") actions.push(act("pr.reopen", ctx.targets))
    else if (state !== undefined) return yield* denied("bad-field", "state must be open or closed")
    if (actions.length === 0 || Object.keys(body).some((k) => k !== "base" && k !== "state")) {
      actions.push(act("pr.edit", ctx.targets))
    }
    actions.push(...(yield* chatops(posted("PR body", yield* fromResult(optionalText(body, "body"))), ctx.targets, newBase)))
    return actions
  })

const unpinnedMerge = denied(
  "unpinned-merge",
  "the merge must pin the PR head commit. Rerun with `gh pr merge --match-head-commit <sha>`, or send `sha` in the merge request.",
)

const mergePull =
  (async: boolean): Handler =>
  (ctx) =>
    Effect.gen(function* () {
      const repo = yield* needRepo(ctx)
      const body = yield* fromResult(objectBody(ctx.body, ["sha", "merge_action", "bypass_rules"]))
      const headSha = commitSha(yield* fromResult(optionalString(body, "sha")))
      if (headSha === undefined) return yield* unpinnedMerge
      const targets = { ...ctx.targets, repo, headSha }
      yield* pinnedHeadIsCurrent(repo, targets.pr, headSha)
      const mergeAction = async ? yield* fromResult(optionalString(body, "merge_action")) : "direct_merge"
      const names: ReadonlyArray<ActionName> =
        mergeAction === "direct_merge"
          ? ["pr.merge"]
          : mergeAction === "merge_queue"
            ? ["pr.auto_merge"]
            : mergeAction === undefined || mergeAction === "default"
              ? ["pr.merge", "pr.auto_merge"]
              : []
      if (names.length === 0) return yield* denied("bad-field", "unknown merge_action")
      const actions: Array<ClassifiedAction> = []
      for (const name of names) actions.push(yield* withPullBase(name, targets))
      if ((yield* fromResult(optionalBoolean(body, "bypass_rules"))) === true) {
        actions.push(act("repo.protection", { repo }))
      }
      return actions
    })

const reviewEvents: ReadonlyMap<string, ActionName> = new Map([
  ["APPROVE", "review.approve"],
  ["REQUEST_CHANGES", "review.request_changes"],
  ["COMMENT", "review.comment"],
])

/** Comment bodies inside a review's `comments` array. */
const reviewCommentBodies = (body: JsonObject): Result.Result<ReadonlyArray<string>, ClassifyError> => {
  const comments = body["comments"]
  if (comments === undefined) return Result.succeed([])
  if (!Array.isArray(comments)) return Result.fail(denied("bad-field", "comments must be an array"))
  const bodies: Array<string> = []
  for (const comment of comments) {
    if (!isJsonObject(comment)) return Result.fail(denied("bad-field", "each comment must be an object"))
    const text = comment["body"]
    if (typeof text === "string") bodies.push(text)
    else if (text !== undefined) return Result.fail(denied("bad-field", "comment body must be a string"))
  }
  return Result.succeed(bodies)
}

const review =
  (eventRequired: boolean): Handler =>
  (ctx) =>
    Effect.gen(function* () {
      const repo = yield* needRepo(ctx)
      const body = yield* fromResult(objectBody(ctx.body, ["event", "body", "comments"]))
      const event = yield* fromResult(optionalString(body, "event"))
      if (event === undefined && eventRequired) {
        return yield* denied("missing-field", "body field event is required")
      }
      // No event leaves the review pending: comments only.
      const name = event === undefined ? "review.comment" : reviewEvents.get(event)
      if (name === undefined) return yield* denied("bad-field", "unknown review event")
      const targets = { ...ctx.targets, repo }
      const actions = [
        name === "review.approve" ? yield* withPullBase(name, targets) : act(name, targets),
      ]
      const comments = yield* fromResult(reviewCommentBodies(body))
      const texts = [
        posted("review body", yield* fromResult(optionalString(body, "body"))),
        ...comments.map((text, i) => posted(comments.length === 1 ? "review comment" : `review comment ${i + 1}`, text)),
      ]
      for (const text of texts) actions.push(...(yield* chatops(text, targets)))
      return actions
    })

/**
 * Dismissing a review names its author (`author`), looked up by the review's
 * id, and the vaulted token's login (`viewer`) for `~SELF`. A failed lookup
 * leaves the author unknown, so only a rule that names one is affected: it
 * denies, as a rule on any target the action lacks does.
 */
const dismissReview: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    const resolver = yield* Resolver
    const reviewId = Number(ctx.params.get("review_id"))
    const { pr } = ctx.targets
    const author =
      pr !== undefined && Number.isSafeInteger(reviewId) && reviewId >= 1
        ? yield* Effect.option(resolver.reviewAuthor(repo, pr, reviewId))
        : Option.none<string>()
    const viewer = yield* Effect.option(resolver.viewer(repo))
    return one(
      act("review.dismiss", {
        ...ctx.targets,
        ...(Option.isSome(author) ? { author: author.value } : {}),
        ...(Option.isSome(viewer) ? { viewer: viewer.value } : {}),
      }),
    )
  })

/**
 * Deleting a comment via REST permanently removes it (`kind: "delete"`) and
 * looks up its author and the vaulted token's login (`viewer`). A failed
 * lookup leaves `author` or `viewer` absent so only rules conditioning on them
 * fail closed (indeterminate → deny), while policies without an author rule
 * stay on `ask`.
 */
const deleteComment =
  (commentKind: RestCommentKind): Handler =>
  (ctx) =>
    Effect.gen(function* () {
      const repo = yield* needRepo(ctx)
      const resolver = yield* Resolver
      const commentId = Number(ctx.params.get("comment_id"))
      const author =
        Number.isSafeInteger(commentId) && commentId >= 1
          ? yield* Effect.option(resolver.commentAuthor(repo, commentKind, commentId))
          : Option.none<string>()
      const viewer = yield* Effect.option(resolver.viewer(repo))
      return one(
        act("comment.delete", {
          ...ctx.targets,
          kind: "delete",
          ...(Option.isSome(author) ? { author: author.value } : {}),
          ...(Option.isSome(viewer) ? { viewer: viewer.value } : {}),
        }),
      )
    })

// ------------------------------------------------------ comments and chatops

/** The comment action plus whatever the comment body triggers (D25). */
const comment =
  (action: ActionName, nonPr = false): Handler =>
  (ctx) =>
    Effect.gen(function* () {
      const body = yield* fromResult(objectBody(ctx.body, ["body"]))
      const text = yield* fromResult(optionalString(body, "body"))
      return [act(action, ctx.targets), ...(yield* chatops(posted("comment", text), ctx.targets, undefined, nonPr))]
    })

// ------------------------------------------------------------- labels (D21)

/** Label names from a list of strings or `{ name }` objects. */
const labelNames = (value: JsonValue): Result.Result<ReadonlyArray<string>, ClassifyError> => {
  if (!Array.isArray(value)) return Result.fail(denied("bad-labels", "labels must be an array"))
  const names: Array<string> = []
  for (const item of value) {
    if (typeof item === "string") names.push(item)
    else if (isJsonObject(item) && typeof item["name"] === "string") names.push(item["name"])
    else return Result.fail(denied("bad-labels", "each label must be a name or an object with a name"))
  }
  return Result.succeed(names)
}

/** The labels of an add or set labels body: `{labels: [...]}`, `[...]` or a single name. */
const labelsBody = (body: JsonValue | undefined): Result.Result<ReadonlyArray<string>, ClassifyError> => {
  if (body === undefined) return Result.succeed([])
  if (typeof body === "string") return Result.succeed([body])
  if (Array.isArray(body)) return labelNames(body)
  return Result.flatMap(objectBody(body, ["labels"]), (o) => {
    const keys = Object.keys(o)
    if (keys.some((k) => k !== "labels")) {
      return Result.fail(denied("bad-labels", "unexpected field in a labels body"))
    }
    return o["labels"] === undefined ? Result.succeed([]) : labelNames(o["labels"])
  })
}

const labelActions = (
  action: "label.add" | "label.remove",
  targets: Targets,
  labels: ReadonlyArray<string>,
): ReadonlyArray<ClassifiedAction> => labels.map((label) => act(action, { ...targets, label }))

/**
 * Replace an issue's labels with `next`: `label.add` for each new label and
 * `label.remove` for each dropped one, against the labels the resolver reports.
 * Names compare exactly: GitHub may read two spellings as one label, but
 * folding them here could hide an add or a remove, while an extra pair only
 * asks. Without the current labels the removals are unknown, so a
 * `label.remove` with `label` unresolved denies.
 */
const replaceLabels = (
  repo: RepoName,
  targets: Targets,
  next: ReadonlyArray<string>,
): Effect.Effect<ReadonlyArray<ClassifiedAction>, never, Resolver> =>
  Effect.gen(function* () {
    const resolver = yield* Resolver
    const current =
      targets.pr === undefined ? undefined : yield* Effect.option(resolver.issueLabels(repo, targets.pr))
    if (current === undefined || current._tag === "None") {
      return [...labelActions("label.add", targets, next), act("label.remove", targets, ["label"])]
    }
    const have = new Set(current.value)
    const want = new Set(next)
    return [
      ...labelActions("label.add", targets, next.filter((l) => !have.has(l))),
      ...labelActions("label.remove", targets, current.value.filter((l) => !want.has(l))),
    ]
  })

const addLabels: Handler = (ctx) =>
  Effect.map(fromResult(labelsBody(ctx.body)), (labels) => labelActions("label.add", ctx.targets, labels))

const setLabels: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    return yield* replaceLabels(repo, ctx.targets, yield* fromResult(labelsBody(ctx.body)))
  })

const removeAllLabels: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    return yield* replaceLabels(repo, ctx.targets, [])
  })

const removeLabel: Handler = (ctx) =>
  Effect.succeed([act("label.remove", { ...ctx.targets, label: ctx.params.get("name") ?? "" })])

/** An issue's `body` is checked for chatops commands like a comment's (spar-06 §3). */
const createIssue: Handler = (ctx) =>
  Effect.gen(function* () {
    const body = yield* fromResult(objectBody(ctx.body, ["labels", "body", ...assigneeFields]))
    const labels = body["labels"] === undefined ? [] : yield* fromResult(labelNames(body["labels"]))
    const issueBody = yield* fromResult(optionalText(body, "body"))
    const title = (yield* fromResult(optionalString(body, "title"))) ?? ""
    // A bot assigned the new issue reads its title and body.
    const issue = { where: "issue title and body", text: issueBody === undefined ? title : `${title}\n\n${issueBody}` }
    return [
      act("issue.create", ctx.targets),
      ...labelActions("label.add", ctx.targets, labels),
      ...(yield* chatops(posted("issue body", issueBody), ctx.targets, undefined, true)),
      ...(yield* assignedBots(body, ctx.targets, issue)),
    ]
  })

const updateIssue: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    const body = yield* fromResult(objectBody(ctx.body, ["labels", "state", "body", ...assigneeFields]))
    const actions: Array<ClassifiedAction> = []
    if (body["labels"] !== undefined) {
      const labels = yield* fromResult(labelNames(body["labels"]))
      actions.push(...(yield* replaceLabels(repo, ctx.targets, labels)))
    }
    if ((yield* fromResult(optionalString(body, "state"))) !== undefined) {
      actions.push(act("issue.close", ctx.targets))
    }
    const other = Object.keys(body).filter((k) => k !== "labels" && k !== "state" && k !== "state_reason")
    if (other.length > 0 || Object.keys(body).length === 0) actions.push(act("issue.edit", ctx.targets))
    const text = posted("issue body", yield* fromResult(optionalText(body, "body")))
    actions.push(...(yield* chatops(text, ctx.targets)))
    actions.push(...(yield* assignedBots(body, ctx.targets, text)))
    return actions
  })

/** Assigning an issue or PR, which may hand it to a bot. */
const addAssignees: Handler = (ctx) =>
  Effect.gen(function* () {
    const body = yield* fromResult(objectBody(ctx.body, assigneeFields))
    return [act("issue.edit", ctx.targets), ...(yield* assignedBots(body, ctx.targets))]
  })

/** Asking for reviews, which may make a review bot act. */
const requestReviewers: Handler = (ctx) =>
  Effect.gen(function* () {
    const body = yield* fromResult(objectBody(ctx.body, ["reviewers", "team_reviewers"]))
    const logins = yield* fromResult(loginsAt(body, "reviewers"))
    return [act("pr.edit", ctx.targets), ...(yield* accountActions("review request", logins.map((login) => ({ login })), ctx.targets))]
  })

/** Asking Copilot for a review by its own route: what `requestReviewers` gives for its account. */
const requestCopilotReview: Handler = (ctx) =>
  Effect.succeed([
    act("pr.edit", ctx.targets),
    act("bot.invoke", botTargets(ctx.targets, "@copilot", { how: "review request" })),
  ])

/**
 * Agent Merge has Copilot push to the PR's branch until it can merge. It is
 * a bot's auto-merge (`pr.auto_merge` with a `command`): GitHub's `auto_merge`
 * field does not show it, so the freeze of the head branch must last until the
 * PR closes, and the request pins no head, so the action carries the head the
 * PR has now. Copilot also acts with its own token, so it is `bot.invoke` too:
 * a rule that allows auto-merge alone does not let it through.
 */
const enableAgentMerge: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    const body = yield* fromResult(objectBody(ctx.body, ["allowed_actions"]))
    const allowed = body["allowed_actions"]
    if (!Array.isArray(allowed) || allowed.length === 0 || !allowed.every((name) => typeof name === "string")) {
      return yield* denied("bad-field", "body field allowed_actions must be a list of action names")
    }
    const how = "agent merge"
    return [
      yield* withPullBase("pr.auto_merge", { ...ctx.targets, repo, command: how }, true),
      act("bot.invoke", botTargets(ctx.targets, "@copilot", { how })),
    ]
  })

/** Copilot starting on free text the request carries: no `command`, so no rule for one covers it (D277). */
const copilotReads = (targets: Targets, reads: BotText): ClassifiedAction => {
  const { command: _, ...rest } = targets
  return { ...act("bot.invoke", { ...rest, bot: "@copilot" }), botTexts: [reads] }
}

/**
 * Running an automation: Copilot follows its stored prompt. A `context` the
 * request adds goes into that prompt, so it is free text.
 */
const runAutomation: Handler = (ctx) =>
  Effect.gen(function* () {
    const body = yield* fromResult(objectBody(ctx.body, ["event", "context"]))
    const context = posted("automation context", yield* fromResult(optionalString(body, "context")))
    if (context !== undefined && context.text !== "") return one(copilotReads(ctx.targets, context))
    return one(act("bot.invoke", botTargets(ctx.targets, "@copilot", { how: `run automation ${ctx.params.get("automation_id") ?? ""}` })))
  })

/**
 * Starting a Copilot task on the request's `prompt`. With a `head_ref`,
 * Copilot commits to that branch, so the task is a push to it too: a frozen
 * branch denies it.
 */
const createAgentTask: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    const body = yield* fromResult(objectBody(ctx.body, ["prompt", "head_ref"]))
    const task = copilotReads(ctx.targets, { where: "task prompt", text: yield* fromResult(requiredString(body, "prompt")) })
    const head = yield* fromResult(optionalString(body, "head_ref"))
    return head === undefined ? [task] : [task, yield* pushToBranchOrDefault(repo, head)]
  })

/**
 * Updating a code scanning or Dependabot alert. Assigning it to a bot starts
 * the bot on it, with the `custom_instructions` of `agent_assignment` as free
 * text.
 */
const updateAlert: Handler = (ctx) =>
  Effect.gen(function* () {
    const body = yield* fromResult(objectBody(ctx.body, assigneeFields))
    const update = writeOther(ctx.operationId, ctx.targets)
    const agent = body["agent_assignment"]
    const instructions = isJsonObject(agent)
      ? posted("agent instructions", yield* fromResult(optionalString(yield* fromResult(objectBody(agent, ["custom_instructions"])), "custom_instructions")))
      : undefined
    if (instructions === undefined || instructions.text === "") return [update, ...(yield* assignedBots(body, ctx.targets))]
    const others = (yield* assignedBots({ ...body, agent_assignment: null }, ctx.targets, instructions)).map((action): ClassifiedAction => {
      if (action.action !== "bot.invoke") return action
      const { command: _, ...targets } = action.targets
      return { ...action, targets }
    })
    return [update, ...others.filter((action) => action.targets.bot !== "@copilot"), copilotReads(ctx.targets, instructions)]
  })

/** A route that starts `bot` on work of its own in the repo, with no text in the request. */
const startBot =
  (bot: string, how: string): Handler =>
  (ctx) =>
    Effect.succeed([act("bot.invoke", botTargets(ctx.targets, bot, { how }))])

/**
 * `label.manage` for each label name the request touches. A rename also adds the
 * new name to every issue and PR carrying the old one: `label.add` with
 * `renamedFrom`, so a rename onto a gate label asks like adding it, and no grant
 * covers it.
 */
const labelManage: Handler = (ctx) =>
  Effect.gen(function* () {
    const body = yield* fromResult(objectBody(ctx.body, ["name", "new_name"]))
    const current = ctx.params.get("name")
    const renamed = yield* fromResult(optionalString(body, "new_name"))
    const names = [current, yield* fromResult(optionalString(body, "name")), renamed].filter((n) => n !== undefined)
    if (names.length === 0) return yield* denied("missing-field", "body field name is required")
    return [
      ...names.map((label) => act("label.manage", { ...ctx.targets, label })),
      ...(current === undefined || renamed === undefined
        ? []
        : [act("label.add", { ...ctx.targets, label: renamed, renamedFrom: current })]),
    ]
  })

// ------------------------------------------------------------------ releases

/**
 * `sha256:` and the SHA-256 of the canonical JSON of the assets by id: the
 * `assets` target a publish pins (spar-05 §3). `undefined` when a name cannot
 * be canonical JSON.
 */
const assetsDigest = (assets: ReadonlyArray<ReleaseAsset>): Effect.Effect<string | undefined> =>
  Effect.gen(function* () {
    const listed = [...assets]
      .sort((a, b) => a.id - b.id)
      .map((a) => ({ id: a.id, name: a.name, size: a.size, digest: a.digest ?? null, state: a.state, updatedAt: a.updatedAt }))
    const text = canonicalJson(listed)
    if (Result.isFailure(text)) return undefined
    return `sha256:${Hex.encode(yield* sha256(utf8(text.success)))}`
  })

/**
 * The commit a release's tag points to once it is published (spar-05 §3): the
 * tag's commit when the tag exists, since GitHub then ignores
 * `target_commitish`; else the target, a commit SHA as is and a branch at its
 * head now, the default branch when there is no target. `undefined` when a
 * lookup fails or the target names no branch GitHub has.
 */
const releaseCommit = (
  repo: RepoName,
  tag: string,
  target: string | undefined,
): Effect.Effect<CommitSha | undefined, never, Resolver> =>
  Effect.gen(function* () {
    const resolver = yield* Resolver
    const tagged = yield* Effect.result(resolver.refCommit(repo, `refs/tags/${tag}`))
    if (Result.isSuccess(tagged)) return tagged.success
    if (tagged.failure.reason !== "not-found") return undefined
    const commitish = target ?? Option.getOrUndefined(yield* Effect.option(resolver.defaultBranch(repo)))
    if (commitish === undefined) return undefined
    const sha = commitSha(commitish)
    if (sha !== undefined) return sha
    const branch = parseBranchName(commitish)
    if (Result.isFailure(branch)) return undefined
    return Option.getOrUndefined(yield* Effect.option(resolver.refCommit(repo, `refs/heads/${branch.success}`)))
  })

/**
 * `release.publish` pinned to the commit its tag will point to and, for a
 * release that exists, its assets now. The re-check classifies the request
 * again before an approval lets it through, so a moved branch or a changed
 * asset denies it.
 */
const publishRelease = (
  targets: Targets & { readonly repo: RepoName },
  tag: string,
  target: string | undefined,
  assets: ReadonlyArray<ReleaseAsset> | undefined,
): Effect.Effect<ClassifiedAction, never, Resolver> =>
  Effect.gen(function* () {
    const sha = yield* releaseCommit(targets.repo, tag, target)
    const digest = assets === undefined ? undefined : yield* assetsDigest(assets)
    return act(
      "release.publish",
      { ...targets, tag, ...(sha === undefined ? {} : { sha }), ...(digest === undefined ? {} : { assets: digest }) },
      [...(sha === undefined ? ["sha" as const] : []), ...(assets !== undefined && digest === undefined ? ["assets" as const] : [])],
    )
  })

/** A release body's `tag_name` and `target_commitish`, each a valid name when present. */
const releaseBody = (body: JsonObject) =>
  Effect.gen(function* () {
    const tag = yield* fromResult(optionalString(body, "tag_name"))
    if (tag !== undefined && !isValidRefName(tag)) return yield* denied("bad-ref", "tag_name is not a valid tag name")
    const raw = yield* fromResult(optionalString(body, "target_commitish"))
    const target = raw === undefined || commitSha(raw) !== undefined ? raw : yield* fromResult(parseBranchName(raw))
    return { tag, target }
  })

const createRelease: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    const body = yield* fromResult(objectBody(ctx.body, ["tag_name", "draft", "target_commitish"]))
    const { tag, target } = yield* releaseBody(body)
    if (tag === undefined) return yield* denied("missing-field", "body field tag_name is required")
    if ((yield* fromResult(optionalBoolean(body, "draft"))) === true) return one(act("release.draft", ctx.targets))
    return one(yield* publishRelease({ ...ctx.targets, repo }, tag, target, undefined))
  })

/**
 * `release.draft` while the release is a draft and stays one, else
 * `release.publish` with its tag, commit and assets: publishing, and any
 * change to a published release, unpublishing included. Without the
 * release's state, `release.publish` with `tag` unresolved denies.
 */
export const releaseWrite = (
  targets: Targets,
  draftAfter: boolean | undefined,
  tagAfter: string | undefined,
  targetAfter: string | undefined,
): Effect.Effect<ClassifiedAction, never, Resolver> =>
  Effect.gen(function* () {
    const resolver = yield* Resolver
    const repo = targets.repo
    if (repo === undefined || targets.releaseId === undefined) {
      return act("release.publish", targets, ["tag"])
    }
    const release = yield* Effect.result(resolver.release(repo, targets.releaseId))
    if (Result.isFailure(release)) return act("release.publish", targets, ["tag"])
    const { draft, tag, targetCommitish, assets } = release.success
    return draft && draftAfter !== false
      ? act("release.draft", targets)
      : yield* publishRelease({ ...targets, repo }, tagAfter ?? tag, targetAfter ?? targetCommitish, assets)
  })

const updateRelease: Handler = (ctx) =>
  Effect.gen(function* () {
    const body = yield* fromResult(objectBody(ctx.body, ["tag_name", "draft", "target_commitish"]))
    const draft = yield* fromResult(optionalBoolean(body, "draft"))
    const { tag, target } = yield* releaseBody(body)
    return one(yield* releaseWrite(ctx.targets, draft, tag, target))
  })

// ------------------------------------------------------- security advisories

/** The fields that set who collaborates on an advisory; GitHub replaces the whole list. */
const advisoryCollaboratorFields = ["collaborating_users", "collaborating_teams"]

/**
 * A repository security advisory's create or update: `advisory.publish` when
 * it sets `state` to `published`, which makes the advisory public for good;
 * `advisory.collaborators` when it names a collaborator field, whose users
 * and teams get the advisory and its private fork; `advisory.write` for any
 * other field. A body that does several takes each action, so the strictest
 * mode decides. No GitHub Actions event fires on an advisory, so its text
 * carries no chatops command.
 */
const advisoryWrite: Handler = (ctx) =>
  Effect.gen(function* () {
    const body = yield* fromResult(objectBody(ctx.body, ["state", ...advisoryCollaboratorFields]))
    const state = yield* fromResult(optionalString(body, "state"))
    if (state !== undefined && state !== "published" && state !== "draft" && state !== "closed") {
      return yield* denied("bad-field", "state must be published, draft or closed")
    }
    const actions: Array<ClassifiedAction> = []
    if (state === "published") actions.push(act("advisory.publish", ctx.targets))
    if (advisoryCollaboratorFields.some((field) => body[field] !== undefined)) {
      actions.push(act("advisory.collaborators", ctx.targets))
    }
    const edits = Object.keys(body).filter(
      (key) => !(key === "state" && state === "published") && !advisoryCollaboratorFields.includes(key),
    )
    if (edits.length > 0 || actions.length === 0) actions.push(act("advisory.write", ctx.targets))
    return actions
  })

// ------------------------------------------------- workflows, statuses, deploys

/**
 * A rerun repeats a past run with the repo's secrets, so its mode depends on
 * what triggered that run (D123): the resolver gives the run's event, workflow
 * file and branch. A rerun that names a job, a check run or a check suite has
 * no run id scro can look up, so its `event` stays unresolved and it denies,
 * like a run the lookup cannot find.
 */
const rerunWorkflow: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    const runId = Number(ctx.params.get("run_id"))
    if (!Number.isSafeInteger(runId) || runId < 1) return one(act("workflow.rerun", ctx.targets, ["event"]))
    const targets = { ...ctx.targets, runId }
    const run = yield* Effect.result((yield* Resolver).workflowRun(repo, runId))
    if (Result.isFailure(run)) return one(act("workflow.rerun", targets, ["event"]))
    const { event, path, ref, pr } = run.success
    // A branch run leaves `tagRun` to `askFacts`, which looks for a tag of the same name.
    return one(
      act("workflow.rerun", {
        ...targets,
        event,
        workflow: path.slice(path.lastIndexOf("/") + 1),
        ...(ref === undefined ? {} : { ref: ref.name }),
        ...(ref?.tag === true ? { tagRun: true } : {}),
        ...(pr === undefined ? {} : { pr }),
      }),
    )
  })

/** What a dispatch passes to the run as the `inputs` target: canonical JSON, or none for an empty object. */
const dispatchInputs = (passed: JsonObject): Result.Result<Targets, ClassifyError> =>
  Object.keys(passed).length === 0
    ? Result.succeed({})
    : Result.mapError(
        Result.map(canonicalJson(passed), (inputs) => ({ inputs })),
        () => denied("bad-field", "the dispatch inputs are not JSON scro can show"),
      )

/**
 * The dispatch with `sha`, the commit its ref points to now (spar-10 §1a): a
 * bare name as a branch, as the policy's `ref` conditions read it. The run
 * uses whatever the ref holds when it starts, so the re-check denies a
 * dispatch whose ref moved after the person saw it. A failed lookup leaves
 * `sha` unresolved.
 *
 * A bare name the request sent (`bare`) that is also a tag is denied
 * (spar-08 §6): GitHub may run the tag's commit, not the branch's the page
 * showed. A failed tag lookup leaves `sha` unresolved too.
 */
const withRefHead = (
  dispatch: ClassifiedAction,
  bare: boolean,
): Effect.Effect<ClassifiedAction, ClassifyError, Resolver> =>
  Effect.gen(function* () {
    const { repo, ref } = dispatch.targets
    if (repo === undefined || ref === undefined) return dispatch
    const resolver = yield* Resolver
    const unresolved: ClassifiedAction = { ...dispatch, unresolved: [...dispatch.unresolved, "sha"] }
    if (bare) {
      const tag = yield* Effect.result(resolver.refCommit(repo, `refs/tags/${ref}`))
      if (Result.isSuccess(tag)) {
        return yield* denied(
          "ambiguous-ref",
          `${ref} names both a branch and a tag; name the one to run as refs/heads/${ref} or refs/tags/${ref}`,
        )
      }
      if (tag.failure.reason !== "not-found") return unresolved
    }
    const qualified = ref.startsWith("refs/") ? ref : `refs/heads/${ref}`
    const sha = yield* Effect.result(resolver.refCommit(repo, qualified))
    return Result.isSuccess(sha) ? { ...dispatch, targets: { ...dispatch.targets, sha: sha.success } } : unresolved
  })

/**
 * A `workflow_dispatch`: the ref and the commit it points to, the workflow
 * file and the inputs (persona-02 §1). `gh workflow run` names the workflow by
 * its REST id, which is looked up for its file name; a failed lookup leaves
 * `workflow` unresolved.
 */
const dispatchWorkflow: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    const body = yield* fromResult(objectBody(ctx.body, ["ref", "inputs"]))
    const raw = yield* fromResult(requiredString(body, "ref"))
    const bare = !raw.startsWith("refs/")
    // A branch keeps its bare name, so `~DEFAULT_BRANCH` can match it; a tag keeps `refs/tags/`.
    const ref = raw.startsWith("refs/")
      ? yield* fromResult(Result.map(parseQualifiedRef(raw), (r) => (r.kind === "branch" ? r.name : raw)))
      : isValidRefName(raw)
        ? raw
        : yield* denied("bad-ref", "ref is not a valid branch or tag name")
    const passed = body["inputs"] ?? {}
    if (!isJsonObject(passed)) return yield* denied("bad-field", "inputs must be an object")
    const targets = { ...ctx.targets, repo, ref, ...(yield* fromResult(dispatchInputs(passed))) }
    const id = Number(ctx.params.get("workflow_id"))
    if (targets.workflow !== undefined || !Number.isSafeInteger(id)) {
      return one(yield* withRefHead(yield* withDefaultBranch("workflow.dispatch", targets), bare))
    }
    const file = yield* Effect.result((yield* Resolver).workflowFile(repo, id))
    if (Result.isFailure(file)) return one(act("workflow.dispatch", targets, ["workflow"]))
    const workflow = file.success.slice(file.success.lastIndexOf("/") + 1)
    return one(yield* withRefHead(yield* withDefaultBranch("workflow.dispatch", { ...targets, workflow }), bare))
  })

/**
 * `repository_dispatch` runs workflows on the default branch, at its head now
 * (`withRefHead`). Its `event_type` and `client_payload` are what it passes
 * to them.
 */
const repositoryDispatch: Handler = (ctx) =>
  Effect.gen(function* () {
    const repo = yield* needRepo(ctx)
    const body = yield* fromResult(objectBody(ctx.body, ["event_type", "client_payload"]))
    const eventType = yield* fromResult(requiredString(body, "event_type"))
    const payload = body["client_payload"]
    if (payload !== undefined && !isJsonObject(payload)) {
      return yield* denied("bad-field", "client_payload must be an object")
    }
    const inputs = yield* fromResult(
      dispatchInputs({ event_type: eventType, ...(payload === undefined ? {} : { client_payload: payload }) }),
    )
    const resolver = yield* Resolver
    const branch = yield* Effect.result(resolver.defaultBranch(repo))
    return Result.isSuccess(branch)
      ? one(yield* withRefHead(act("workflow.dispatch", { repo, ref: branch.success, defaultBranch: branch.success, ...inputs }), false))
      : one(act("workflow.dispatch", { repo, ...inputs }, ["ref"]))
  })

// ------------------------------------------------------ variables (D178)

/**
 * A variable name as GitHub stores it: letters, digits and `_`, not starting
 * with a digit, upper-cased (GitHub compares names ignoring case). Anything
 * else is denied: GitHub would reject it or read it as another name.
 */
const variableName = (raw: string): Result.Result<string, ClassifyError> =>
  /^[A-Za-z_][A-Za-z0-9_]*$/.test(raw)
    ? Result.succeed(raw.toUpperCase())
    : Result.fail(denied("bad-variable", "a variable name holds only letters, digits and _ and does not start with a digit"))

const variableStore = (ctx: OperationContext): "actions" | "agents" =>
  ctx.operationId.startsWith("agents/") ? "agents" : "actions"

/** A new variable: its name and value come from the body. */
const createVariable: Handler = (ctx) =>
  Effect.gen(function* () {
    const body = yield* fromResult(objectBody(ctx.body, ["name", "value"]))
    const variable = yield* fromResult(Result.flatMap(requiredString(body, "name"), variableName))
    const value = yield* fromResult(requiredString(body, "value"))
    return one(act("variable.write", { ...ctx.targets, variableStore: variableStore(ctx), variable, value }))
  })

/**
 * A variable the path names: updated, deleted, or its selected repos changed.
 * An update whose body names another variable renames it, so the old name and
 * the new one are each written.
 */
const pathVariable: Handler = (ctx) =>
  Effect.gen(function* () {
    const variable = yield* fromResult(variableName(ctx.params.get("name") ?? ""))
    const body = yield* fromResult(objectBody(ctx.body, ["name", "value"]))
    const renamed = yield* fromResult(optionalString(body, "name"))
    const value = yield* fromResult(optionalString(body, "value"))
    const where = { ...ctx.targets, variableStore: variableStore(ctx) }
    const newName = renamed === undefined ? variable : yield* fromResult(variableName(renamed))
    const setting = value === undefined ? {} : { value }
    if (newName === variable) return one(act("variable.write", { ...where, variable, ...setting }))
    return [
      act("variable.write", { ...where, variable }),
      act("variable.write", { ...where, variable: newName, renamedFrom: variable, ...setting }),
    ]
  })

const commitStatus: Handler = (ctx) =>
  Effect.gen(function* () {
    const body = yield* fromResult(objectBody(ctx.body, ["context", "state"]))
    // GitHub names a status without a context "default".
    const context = (yield* fromResult(optionalString(body, "context"))) ?? "default"
    const state = yield* fromResult(optionalString(body, "state"))
    return one(act("status.set", { ...ctx.targets, context, ...(state === undefined ? {} : { state }) }))
  })

/** A check run: its name is the context; its conclusion, else its status, the state a grant pins. */
const checkRun =
  (shaField: string | undefined): Handler =>
  (ctx) =>
    Effect.gen(function* () {
      const fields = ["name", "status", "conclusion", ...(shaField === undefined ? [] : [shaField])]
      const body = yield* fromResult(objectBody(ctx.body, fields))
      const context = yield* fromResult(optionalString(body, "name"))
      const sha = shaField === undefined ? undefined : commitSha(yield* fromResult(optionalString(body, shaField)))
      const state =
        (yield* fromResult(optionalString(body, "conclusion"))) ?? (yield* fromResult(optionalString(body, "status")))
      return one(
        act("status.set", {
          ...ctx.targets,
          ...(context === undefined ? {} : { context }),
          ...(sha === undefined ? {} : { sha }),
          ...(state === undefined ? {} : { state }),
        }),
      )
    })

const deployment =
  (defaultEnvironment: string | undefined): Handler =>
  (ctx) =>
    Effect.gen(function* () {
      const body = yield* fromResult(objectBody(ctx.body, ["environment"]))
      const environment = (yield* fromResult(optionalString(body, "environment"))) ?? defaultEnvironment
      return one(
        act("deployment.create", {
          ...ctx.targets,
          ...(environment === undefined ? {} : { environment }),
        }),
      )
    })

// ---------------------------------------------------------------- repository

const updateRepo: Handler = (ctx) =>
  Effect.gen(function* () {
    const body = yield* fromResult(objectBody(ctx.body, ["private", "visibility"]))
    const isPrivate = yield* fromResult(optionalBoolean(body, "private"))
    const visibility = yield* fromResult(optionalString(body, "visibility"))
    const actions: Array<ClassifiedAction> = []
    if (isPrivate === false || (visibility !== undefined && visibility !== "private")) {
      actions.push(act("repo.make_public", ctx.targets))
    }
    const other = Object.keys(body).filter(
      (k) => !((k === "private" && isPrivate === false) || (k === "visibility" && visibility !== "private")),
    )
    if (other.length > 0 || actions.length === 0) actions.push(act("repo.settings", ctx.targets))
    return actions
  })

const rawRepoSlugShape = /^[A-Za-z0-9_.-]+$/

const repoSlugFromName = (name: string | undefined): string | undefined => {
  if (name === undefined || name === "." || name === ".." || !rawRepoSlugShape.test(name)) return undefined
  return name.toLowerCase()
}

const withCreatedRepo = (action: ClassifiedAction, name: string | undefined): ClassifiedAction => {
  const owner = action.targets.owner
  const slug = repoSlugFromName(name)
  if (owner === undefined || slug === undefined) return action
  return { ...action, targets: { ...action.targets, repo: `${owner}/${slug}` } }
}

/** The owner a body field names, or the token's user when it names none (D83). */
const ownerFromBody =
  (action: ActionName, field: string): Handler =>
  (ctx) =>
    Effect.gen(function* () {
      const body = yield* fromResult(objectBody(ctx.body, [field]))
      const owner = (yield* fromResult(optionalString(body, field)))?.toLowerCase()
      if (owner === undefined) return one(yield* viewerOwner(action))
      if (!/^[a-z0-9_.-]+$/.test(owner)) return yield* denied("bad-owner", "the owner is not a valid login")
      return one(act(action, { owner }))
    })

const createForViewer: Handler = (ctx) =>
  Effect.gen(function* () {
    const body = yield* fromResult(objectBody(ctx.body, ["name"]))
    const name = yield* fromResult(optionalString(body, "name"))
    const base = yield* viewerOwner("repo.create")
    return one(withCreatedRepo(base, name))
  })

const createInOrg: Handler = (ctx) =>
  Effect.gen(function* () {
    const body = yield* fromResult(objectBody(ctx.body, ["name"]))
    const name = yield* fromResult(optionalString(body, "name"))
    return one(withCreatedRepo(act("repo.create", ctx.targets), name))
  })

const createUsingTemplate: Handler = (ctx) =>
  Effect.gen(function* () {
    const body = yield* fromResult(objectBody(ctx.body, ["owner", "name"]))
    const owner = (yield* fromResult(optionalString(body, "owner")))?.toLowerCase()
    const name = yield* fromResult(optionalString(body, "name"))
    if (owner === undefined) return one(withCreatedRepo(yield* viewerOwner("repo.create"), name))
    if (!/^[a-z0-9_.-]+$/.test(owner)) return yield* denied("bad-owner", "the owner is not a valid login")
    return one(withCreatedRepo(act("repo.create", { owner }), name))
  })

// ------------------------------------------------------------------- tables

const handlers: { readonly [operationId: string]: Handler } = {
  "repos/create-or-update-file-contents": contentsWrite,
  "repos/delete-file": contentsWrite,
  "git/create-ref": createRef,
  "git/update-ref": updateRef,
  "git/delete-ref": deleteRef,
  "repos/merge": pushToBodyBranch("base"),
  "repos/merge-upstream": pushToBodyBranch("branch"),
  "repos/rename-branch": renameBranch,
  "code-scanning/commit-autofix": commitAutofix,

  "pulls/create": createPull,
  "pulls/update": updatePull,
  "pulls/merge": mergePull(false),
  "pulls/merge-async": mergePull(true),
  "pulls/create-review": review(false),
  "pulls/submit-review": review(true),
  "pulls/update-review": comment("review.comment"),
  "pulls/create-review-comment": comment("review.comment"),
  "pulls/create-reply-for-review-comment": comment("review.comment"),
  "pulls/update-review-comment": comment("comment.edit"),
  "pulls/delete-review-comment": deleteComment("review"),
  "pulls/request-reviewers": requestReviewers,
  "pulls/dismiss-review": dismissReview,
  "pulls/rerequest-reviewers": requestReviewers,
  "pulls/request-copilot-code-review": requestCopilotReview,
  "agent-merge/put-agent-merge-enrollment": enableAgentMerge,

  "agent-automations/create-repo-automation-task": runAutomation,
  "agent-tasks/create-task-in-repo": createAgentTask,
  "code-scanning/update-alert": updateAlert,
  "dependabot/update-alert": updateAlert,
  "code-scanning/create-agentic-autofix": startBot("@copilot", "agentic autofix"),
  "dependabot/trigger-version-update": startBot("@dependabot", "version update"),
  "dependabot/trigger-multi-ecosystem-group-update": startBot("@dependabot", "version update"),

  "issues/create": createIssue,
  "issues/update": updateIssue,
  "issues/delete-comment": deleteComment("issue"),
  "repos/delete-commit-comment": deleteComment("commit"),
  "issues/add-assignees": addAssignees,
  "issues/add-labels": addLabels,
  "issues/set-labels": setLabels,
  "issues/remove-all-labels": removeAllLabels,
  "issues/remove-label": removeLabel,
  "issues/create-comment": comment("comment.create"),
  "issues/update-comment": comment("comment.edit"),
  "repos/create-commit-comment": comment("comment.create", true),
  "repos/update-commit-comment": comment("comment.edit", true),
  "issues/create-label": labelManage,
  "issues/update-label": labelManage,
  "issues/delete-label": labelManage,

  "repos/create-release": createRelease,
  "repos/update-release": updateRelease,

  "security-advisories/create-repository-advisory": advisoryWrite,
  "security-advisories/update-repository-advisory": advisoryWrite,

  "actions/create-workflow-dispatch": dispatchWorkflow,
  "actions/re-run-workflow": rerunWorkflow,
  "actions/re-run-workflow-failed-jobs": rerunWorkflow,
  "actions/re-run-job-for-workflow-run": rerunWorkflow,
  "checks/rerequest-run": rerunWorkflow,
  "checks/rerequest-suite": rerunWorkflow,
  "repos/create-dispatch-event": repositoryDispatch,
  "repos/create-commit-status": commitStatus,
  ...Object.fromEntries(
    [
      "actions/create-repo-variable",
      "actions/create-org-variable",
      "actions/create-environment-variable",
      "agents/create-repo-variable",
      "agents/create-org-variable",
    ].map((id): [string, Handler] => [id, createVariable]),
  ),
  ...Object.fromEntries(
    [
      "actions/update-repo-variable",
      "actions/delete-repo-variable",
      "actions/update-org-variable",
      "actions/delete-org-variable",
      "actions/set-selected-repos-for-org-variable",
      "actions/add-selected-repo-to-org-variable",
      "actions/remove-selected-repo-from-org-variable",
      "actions/update-environment-variable",
      "actions/delete-environment-variable",
      "agents/update-repo-variable",
      "agents/delete-repo-variable",
      "agents/update-org-variable",
      "agents/delete-org-variable",
      "agents/set-selected-repos-for-org-variable",
      "agents/add-selected-repo-to-org-variable",
      "agents/remove-selected-repo-from-org-variable",
    ].map((id): [string, Handler] => [id, pathVariable]),
  ),
  "checks/create": checkRun("head_sha"),
  "checks/update": checkRun(undefined),
  "code-scanning/upload-sarif": checkRun("commit_sha"),
  "repos/create-deployment": deployment("production"),
  "repos/create-deployment-status": deployment(undefined),
  "repos/request-pages-build": deployment("github-pages"),
  "repos/create-pages-deployment": deployment("github-pages"),

  "repos/update": updateRepo,
  "repos/create-fork": ownerFromBody("repo.fork", "organization"),
  "repos/create-in-org": createInOrg,
  "repos/create-using-template": createUsingTemplate,
  "repos/create-for-authenticated-user": createForViewer,
}

const fixed = (action: ActionName, ids: ReadonlyArray<string>): ReadonlyArray<[string, ActionName]> =>
  ids.map((id) => [id, action])

/** Operations with one fixed action, whatever the body says. */
const fixedActions: ReadonlyArray<[string, ActionName]> = [
  ...fixed("read", [
    // POSTs that only compute a response.
    "markdown/render",
    "markdown/render-raw",
    "repos/generate-release-notes",
    "orgs/list-attestations-bulk",
    "users/list-attestations-bulk",
    // Reads under locked-category tags, each decided: they return public keys,
    // masked hook config, runner metadata or names, never a credential.
    "actions/get-org-public-key",
    "actions/get-org-secret",
    "actions/get-repo-public-key",
    "actions/get-repo-secret",
    "actions/get-environment-public-key",
    "actions/get-environment-secret",
    "actions/list-org-secrets",
    "actions/list-repo-secrets",
    "actions/list-repo-organization-secrets",
    "actions/list-environment-secrets",
    "actions/list-selected-repos-for-org-secret",
    "agents/get-org-public-key",
    "agents/get-org-secret",
    "agents/get-repo-public-key",
    "agents/get-repo-secret",
    "agents/list-org-secrets",
    "agents/list-repo-secrets",
    "agents/list-repo-organization-secrets",
    "agents/list-selected-repos-for-org-secret",
    "dependabot/get-org-public-key",
    "dependabot/get-org-secret",
    "dependabot/get-repo-public-key",
    "dependabot/get-repo-secret",
    "dependabot/list-org-secrets",
    "dependabot/list-repo-secrets",
    "dependabot/list-selected-repos-for-org-secret",
    "private-registries/list-org-private-registries",
    "private-registries/get-org-public-key",
    "private-registries/get-org-private-registry",
    "repos/list-deploy-keys",
    "repos/get-deploy-key",
    "users/list-public-ssh-keys-for-authenticated-user",
    "users/get-public-ssh-key-for-authenticated-user",
    "users/list-public-keys-for-user",
    "users/list-gpg-keys-for-authenticated-user",
    "users/get-gpg-key-for-authenticated-user",
    "users/list-gpg-keys-for-user",
    "users/list-ssh-signing-keys-for-authenticated-user",
    "users/get-ssh-signing-key-for-authenticated-user",
    "users/list-ssh-signing-keys-for-user",
    "repos/list-webhooks",
    "repos/get-webhook",
    "repos/get-webhook-config-for-repo",
    "repos/list-webhook-deliveries",
    "repos/get-webhook-delivery",
    "orgs/list-webhooks",
    "orgs/get-webhook",
    "orgs/get-webhook-config-for-org",
    "orgs/list-webhook-deliveries",
    "orgs/get-webhook-delivery",
    "apps/get-webhook-config-for-app",
    "apps/list-webhook-deliveries",
    "apps/get-webhook-delivery",
    "actions/list-self-hosted-runners-for-repo",
    "actions/list-runner-applications-for-repo",
    "actions/get-self-hosted-runner-for-repo",
    "actions/list-labels-for-self-hosted-runner-for-repo",
    "actions/list-self-hosted-runners-for-org",
    "actions/list-runner-applications-for-org",
    "actions/get-self-hosted-runner-for-org",
    "actions/list-labels-for-self-hosted-runner-for-org",
    "actions/list-self-hosted-runner-groups-for-org",
    "actions/get-self-hosted-runner-group-for-org",
    "actions/list-repo-access-to-self-hosted-runner-group-in-org",
    "actions/list-self-hosted-runners-in-group-for-org",
    "actions/list-github-hosted-runners-in-group-for-org",
    "actions/list-hosted-runners-for-org",
    "actions/get-hosted-runner-for-org",
    "actions/get-hosted-runners-github-owned-images-for-org",
    "actions/get-hosted-runners-partner-images-for-org",
    "actions/get-hosted-runners-limits-for-org",
    "actions/get-hosted-runners-machine-specs-for-org",
    "actions/get-hosted-runners-platforms-for-org",
    "actions/list-custom-images-for-org",
    "actions/get-custom-image-for-org",
    "actions/list-custom-image-versions-for-org",
    "actions/get-custom-image-version-for-org",
    "repos/list-collaborators",
    "repos/check-collaborator",
    "repos/get-collaborator-permission-level",
    "repos/list-invitations",
    "repos/list-invitations-for-authenticated-user",
    "orgs/list-pending-invitations",
    "orgs/list-failed-invitations",
    "orgs/list-invitation-teams",
    "orgs/list-members",
    "orgs/check-membership-for-user",
    "orgs/list-public-members",
    "orgs/check-public-membership-for-user",
    "orgs/get-membership-for-user",
    "orgs/list-memberships-for-authenticated-user",
    "orgs/get-membership-for-authenticated-user",
    "orgs/list-outside-collaborators",
    "orgs/list-pat-grant-requests",
    "orgs/list-pat-grant-request-repositories",
    "orgs/list-pat-grants",
    "orgs/list-pat-grant-repositories",
    "copilot-spaces/list-collaborators-for-org",
    "copilot-spaces/list-collaborators-for-user",
    "apps/get-authenticated",
    "apps/get-by-slug",
    "apps/list-installations",
    "apps/get-installation",
    "apps/list-installation-requests-for-authenticated-app",
    "apps/get-org-installation",
    "apps/get-repo-installation",
    "apps/get-user-installation",
    "apps/list-repos-accessible-to-installation",
    "apps/list-installations-for-authenticated-user",
    "apps/list-installation-repos-for-authenticated-user",
    "actions/get-runner-version-deprecation-for-org",
    "actions/get-runner-version-deprecation-for-repo",
    "orgs/list-app-installations",
    "orgs/list-org-roles",
    "orgs/get-org-role",
    "orgs/list-org-role-teams",
    "orgs/list-org-role-users",
    "orgs/list-security-manager-teams",
    "orgs/external-properties-for-repos-get-organization-app-installations",
    "orgs/external-properties-for-repos-get-organization-definitions",
    "copilot/get-copilot-seat-details-for-user",
    "teams/list-pending-invitations-in-org",
    "teams/list-members-in-org",
    "teams/get-membership-for-user-in-org",
    "teams/list-pending-invitations-legacy",
    "teams/list-members-legacy",
    "teams/get-member-legacy",
    "teams/get-membership-for-user-legacy",
  ]),

  // Contents, merges and releases are handlers above; these are the rest.
  // Turning Agent Merge off is what GraphQL's `disablePullRequestAutoMerge` is; it lifts no freeze.
  ...fixed("pr.edit", ["pulls/remove-requested-reviewers", "agent-merge/delete-agent-merge-enrollment"]),
  ...fixed("pr.update_branch", ["pulls/update-branch"]),
  // Objects in the git database. Only a ref move (`git/create-ref`, `git/update-ref`) makes one part of a branch.
  ...fixed("git.create_object", ["git/create-blob", "git/create-tree", "git/create-commit", "git/create-tag"]),
  ...fixed("review.comment", ["pulls/delete-pending-review"]),
  ...fixed("comment.edit", ["issues/pin-comment", "issues/unpin-comment"]),
  ...fixed("reaction", [
    "reactions/create-for-commit-comment",
    "reactions/delete-for-commit-comment",
    "reactions/create-for-issue",
    "reactions/delete-for-issue",
    "reactions/create-for-issue-comment",
    "reactions/delete-for-issue-comment",
    "reactions/create-for-pull-request-review-comment",
    "reactions/delete-for-pull-request-comment",
    "reactions/create-for-release",
    "reactions/delete-for-release",
  ]),
  ...fixed("issue.edit", [
    "issues/remove-assignees",
    "issues/lock",
    "issues/unlock",
    "issues/add-sub-issue",
    "issues/remove-sub-issue",
    "issues/reprioritize-sub-issue",
    "issues/add-blocked-by-dependency",
    "issues/remove-dependency-blocked-by",
    "issues/add-relates-to",
    "issues/remove-relates-to",
    "issues/add-issue-field-values",
    "issues/set-issue-field-values",
    "issues/delete-issue-field-value",
  ]),
  ...fixed("release.publish", ["repos/update-release-asset"]),
  ...fixed("release.delete", ["repos/delete-release", "repos/delete-release-asset"]),
  ...fixed("advisory.write", ["security-advisories/create-repository-advisory-comment", "security-advisories/create-fork"]),
  ...fixed("advisory.publish", ["security-advisories/create-repository-advisory-cve-request"]),
  ...fixed("advisory.report", ["security-advisories/create-private-vulnerability-report"]),
  ...fixed("workflow.cancel", ["actions/cancel-workflow-run", "actions/force-cancel-workflow-run"]),
  ...fixed("workflow.approve", ["actions/approve-workflow-run"]),
  ...fixed("workflow.manage", ["actions/enable-workflow", "actions/disable-workflow"]),
  ...fixed("status.set", ["checks/create-suite"]),
  ...fixed("environment.approve", [
    "actions/review-pending-deployments-for-run",
    "actions/review-custom-gates-for-run",
  ]),
  ...fixed("secret.write", [
    "actions/create-or-update-repo-secret",
    "actions/delete-repo-secret",
    "actions/create-or-update-org-secret",
    "actions/delete-org-secret",
    "actions/set-selected-repos-for-org-secret",
    "actions/add-selected-repo-to-org-secret",
    "actions/remove-selected-repo-from-org-secret",
    "actions/create-or-update-environment-secret",
    "actions/delete-environment-secret",
    "agents/create-or-update-repo-secret",
    "agents/delete-repo-secret",
    "agents/create-or-update-org-secret",
    "agents/delete-org-secret",
    "agents/set-selected-repos-for-org-secret",
    "agents/add-selected-repo-to-org-secret",
    "agents/remove-selected-repo-from-org-secret",
    "dependabot/create-or-update-repo-secret",
    "dependabot/delete-repo-secret",
    "dependabot/create-or-update-org-secret",
    "dependabot/delete-org-secret",
    "dependabot/set-selected-repos-for-org-secret",
    "dependabot/add-selected-repo-to-org-secret",
    "dependabot/remove-selected-repo-from-org-secret",
    "private-registries/create-org-private-registry",
    "private-registries/update-org-private-registry",
    "private-registries/delete-org-private-registry",
  ]),
  ...fixed("gist.write", [
    "gists/create",
    "gists/update",
    "gists/delete",
    "gists/fork",
    "gists/create-comment",
    "gists/update-comment",
    "gists/delete-comment",
  ]),
  ...fixed("account.activity", [
    "gists/star",
    "gists/unstar",
    "activity/mark-notifications-as-read",
    "activity/mark-thread-as-read",
    "activity/mark-thread-as-done",
    "activity/set-thread-subscription",
    "activity/delete-thread-subscription",
    "activity/mark-repo-notifications-as-read",
    "activity/set-repo-subscription",
    "activity/delete-repo-subscription",
    "activity/star-repo-for-authenticated-user",
    "activity/unstar-repo-for-authenticated-user",
  ]),
  ...fixed("repo.settings", [
    "repos/replace-all-topics",
    "repos/enable-vulnerability-alerts",
    "repos/disable-vulnerability-alerts",
    "repos/enable-automated-security-fixes",
    "repos/disable-automated-security-fixes",
    "repos/enable-private-vulnerability-reporting",
    "repos/disable-private-vulnerability-reporting",
    "repos/enable-immutable-releases",
    "repos/disable-immutable-releases",
    "checks/set-suites-preferences",
    "code-quality/update-setup",
    "code-scanning/update-default-setup",
    "code-scanning/update-ai-scan-enablement",
    "actions/set-actions-cache-retention-limit-for-repository",
    "actions/set-actions-cache-storage-limit-for-repository",
  ]),
  ...fixed("repo.protection", ["secret-scanning/create-push-protection-bypass"]),
  ...fixed("repo.admin", [
    "actions/delete-self-hosted-runner-from-repo",
    "actions/add-custom-labels-to-self-hosted-runner-for-repo",
    "actions/set-custom-labels-for-self-hosted-runner-for-repo",
    "actions/remove-all-custom-labels-from-self-hosted-runner-for-repo",
    "actions/remove-custom-label-from-self-hosted-runner-for-repo",
    "actions/set-workflow-access-to-repository",
    "actions/set-custom-oidc-sub-claim-for-repo",
    "repos/create-or-update-environment",
    "repos/delete-an-environment",
  ]),
  ...fixed("org.admin", [
    "actions/delete-self-hosted-runner-from-org",
    "actions/add-custom-labels-to-self-hosted-runner-for-org",
    "actions/set-custom-labels-for-self-hosted-runner-for-org",
    "actions/remove-all-custom-labels-from-self-hosted-runner-for-org",
    "actions/remove-custom-label-from-self-hosted-runner-for-org",
    "actions/create-self-hosted-runner-group-for-org",
    "actions/update-self-hosted-runner-group-for-org",
    "actions/delete-self-hosted-runner-group-from-org",
    "actions/set-repo-access-to-self-hosted-runner-group-in-org",
    "actions/add-repo-access-to-self-hosted-runner-group-in-org",
    "actions/remove-repo-access-to-self-hosted-runner-group-in-org",
    "actions/set-self-hosted-runners-in-group-for-org",
    "actions/add-self-hosted-runner-to-group-for-org",
    "actions/remove-self-hosted-runner-from-group-for-org",
    "actions/create-hosted-runner-for-org",
    "actions/update-hosted-runner-for-org",
    "actions/delete-hosted-runner-for-org",
    "actions/delete-custom-image-from-org",
    "actions/delete-custom-image-version-from-org",
    "orgs/remove-member",
    "orgs/remove-membership-for-user",
    "orgs/convert-member-to-outside-collaborator",
    "orgs/remove-outside-collaborator",
    "orgs/remove-security-manager-team",
    "orgs/revoke-all-org-roles-team",
    "orgs/revoke-org-role-team",
    "orgs/revoke-all-org-roles-user",
    "orgs/revoke-org-role-user",
    "orgs/external-properties-for-repos-register-organization-app-installation",
    "orgs/external-properties-for-repos-create-or-update-organization-values",
    "orgs/external-properties-for-repos-create-or-update-values-for-organization-property",
    "orgs/external-properties-for-repos-delete-organization-values",
    "actions/set-actions-cache-retention-limit-for-organization",
    "actions/set-actions-cache-storage-limit-for-organization",
    "actions/set-actions-cache-retention-limit-for-enterprise",
    "actions/set-actions-cache-storage-limit-for-enterprise",
    "code-scanning/update-ai-scan-enablement-for-org",
    "secret-scanning/update-org-pattern-configs",
    "teams/remove-membership-for-user-in-org",
    "teams/remove-membership-for-user-legacy",
    "teams/remove-member-legacy",
    "teams/remove-repo-in-org",
    "teams/remove-repo-legacy",
  ]),
  ...fixed("account.write", [
    "orgs/set-public-membership-for-authenticated-user",
    "orgs/remove-public-membership-for-authenticated-user",
  ]),

  // Locked (D24, D47, C34).
  ...fixed("credential.write", [
    "repos/create-deploy-key",
    "users/create-public-ssh-key-for-authenticated-user",
    "users/create-gpg-key-for-authenticated-user",
    "users/create-ssh-signing-key-for-authenticated-user",
    "actions/create-registration-token-for-repo",
    "actions/create-remove-token-for-repo",
    "actions/generate-runner-jitconfig-for-repo",
    "actions/create-registration-token-for-org",
    "actions/create-remove-token-for-org",
    "actions/generate-runner-jitconfig-for-org",
    "apps/create-from-manifest",
    "apps/create-installation-access-token",
    "apps/reset-token",
    "apps/scope-token",
    "apps/unsuspend-installation",
  ]),
  ...fixed("access.invite", [
    "repos/add-collaborator",
    "repos/update-invitation",
    "repos/accept-invitation-for-authenticated-user",
    "orgs/create-invitation",
    "orgs/set-membership-for-user",
    "orgs/update-membership-for-authenticated-user",
    "orgs/add-security-manager-team",
    "orgs/assign-team-to-org-role",
    "orgs/assign-user-to-org-role",
    "orgs/review-pat-grant-requests-in-bulk",
    "orgs/review-pat-grant-request",
    "orgs/update-pat-accesses",
    "orgs/update-pat-access",
    "teams/add-or-update-membership-for-user-in-org",
    "teams/add-or-update-membership-for-user-legacy",
    "teams/add-member-legacy",
    "teams/add-or-update-repo-permissions-in-org",
    "teams/add-or-update-repo-permissions-legacy",
    "apps/add-repo-to-installation-for-authenticated-user",
    "copilot-spaces/add-collaborator-for-org",
    "copilot-spaces/update-collaborator-for-org",
    "copilot-spaces/add-collaborator-for-user",
    "copilot-spaces/update-collaborator-for-user",
  ]),
  ...fixed("workflow.token_permissions", [
    "actions/set-github-actions-default-workflow-permissions-repository",
    "actions/set-github-actions-default-workflow-permissions-organization",
  ]),
  ...fixed("webhook.write", [
    "repos/create-webhook",
    "repos/update-webhook",
    "repos/delete-webhook",
    "repos/update-webhook-config-for-repo",
    "repos/redeliver-webhook-delivery",
    "repos/ping-webhook",
    "repos/test-push-webhook",
    "orgs/create-webhook",
    "orgs/update-webhook",
    "orgs/delete-webhook",
    "orgs/update-webhook-config-for-org",
    "orgs/redeliver-webhook-delivery",
    "orgs/ping-webhook",
    "apps/update-webhook-config-for-app",
    "apps/redeliver-webhook-delivery",
  ]),
  ...fixed("repo.transfer", ["repos/transfer"]),
  ...fixed("repo.delete", ["repos/delete"]),

  // Removals hand out nothing, so they ask (C34).
  ...fixed("credential.remove", [
    "repos/delete-deploy-key",
    "users/delete-public-ssh-key-for-authenticated-user",
    "users/delete-gpg-key-for-authenticated-user",
    "users/delete-ssh-signing-key-for-authenticated-user",
    "apps/revoke-installation-access-token",
    "apps/check-token",
    "apps/delete-token",
    "apps/delete-authorization",
    "apps/delete-installation",
    "apps/suspend-installation",
    "credentials/revoke",
  ]),
  ...fixed("access.remove", [
    "repos/remove-collaborator",
    "repos/delete-invitation",
    "repos/decline-invitation-for-authenticated-user",
    "orgs/cancel-invitation",
    "apps/remove-repo-from-installation-for-authenticated-user",
    "copilot-spaces/remove-collaborator-for-org",
    "copilot-spaces/remove-collaborator-for-user",
  ]),
]

export type OperationRule = ActionName | Handler

const buildOperationActions = (): { readonly [operationId: string]: OperationRule } => {
  const table: { [operationId: string]: OperationRule } = {}
  for (const [id, rule] of [...fixedActions, ...Object.entries(handlers)]) {
    if (id in table) throw new Error(`operation ${id} is listed twice`)
    table[id] = rule
  }
  return table
}

export const operationActions = buildOperationActions()

/** Every operation in these categories, reads included, is `codespace.access` (D24). */
export const lockedCategories: ReadonlyArray<string> = ["codespaces/"]

/**
 * Write categories that hold only admin operations, mapped to their
 * `deny`-by-default action. The action is chosen by where the route lives:
 * under `/repos/` the repo action, under an org or enterprise `org.admin`,
 * under `/user` `account.write`.
 */
export const categoryActions: { readonly [category: string]: ActionName } = {
  "branches/branch-protection": "repo.protection",
  "repos/rules": "repo.protection",
  "orgs/rules": "repo.protection",
  "pages/pages": "repo.admin",
  "actions/permissions": "repo.admin",
  "actions/policies": "repo.admin",
  "actions/oidc": "repo.admin",
  "deployments/environments": "repo.admin",
  "deployments/branch-policies": "repo.admin",
  "deployments/protection-rules": "repo.admin",
  "repos/autolinks": "repo.settings",
  "repos/custom-properties": "repo.settings",
  "interactions/repos": "repo.settings",
  "interactions/orgs": "org.admin",
  "interactions/user": "account.write",
  "secret-scanning/custom-patterns": "repo.settings",
  "code-security/configurations": "org.admin",
  "orgs/orgs": "org.admin",
  "orgs/members": "org.admin",
  "orgs/blocking": "org.admin",
  "orgs/custom-properties": "org.admin",
  "orgs/issue-fields": "org.admin",
  "orgs/issue-types": "org.admin",
  "orgs/network-configurations": "org.admin",
  "orgs/organization-roles": "org.admin",
  "orgs/outside-collaborators": "org.admin",
  "orgs/security-managers": "org.admin",
  "teams/teams": "org.admin",
  "teams/members": "org.admin",
  "copilot/copilot-code-review": "repo.admin",
  "copilot/copilot-coding-agent-management": "org.admin",
  "copilot/copilot-content-exclusion-management": "org.admin",
  "copilot/copilot-team-customizations": "org.admin",
  "copilot/copilot-user-management": "org.admin",
  "billing/budgets": "org.admin",
  "campaigns/campaigns": "org.admin",
  "dependabot/repository-access": "org.admin",
  "dependabot/runner-settings": "repo.admin",
  "users/users": "account.write",
  "users/emails": "account.write",
  "users/followers": "account.write",
  "users/blocking": "account.write",
  "users/social-accounts": "account.write",
  "users/issue-fields": "account.write",
  "users/issue-types": "account.write",
}

/** A category action at the level of the route: repo, org or account. */
export const categoryActionFor = (category: string, path: string): ActionName | undefined => {
  const action = categoryActions[category]
  if (action === undefined) return undefined
  if (path.startsWith("/repos/")) return action
  if (path.startsWith("/user/") || path === "/user") return "account.write"
  return "org.admin"
}

export const fixedRule = (action: ActionName, ctx: OperationContext): ClassifiedAction =>
  action === "write.other" ? writeOther(ctx.operationId, ctx.targets) : act(action, ctx.targets)
