/**
 * What the classifier emits for one request: one `ClassifiedAction` per action
 * the request performs (a GraphQL document with three mutations, a push of two
 * refs, an issue PATCH that also adds a label).
 *
 * `targets` holds what the classifier read from the request plus what the
 * resolver filled in. `unresolved` lists the target keys that still need a
 * resolver lookup. The policy evaluator denies an action whose `unresolved` is
 * not empty: a missing target is unknown input, and unknown input fails closed.
 */
import { Schema } from "effect"
import { ActionName } from "./actions"

/** `owner/name`, lower-cased (D22). */
export const RepoName = Schema.String.check(
  Schema.isPattern(/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/, { message: "expected lower-case owner/name" }),
)
export type RepoName = typeof RepoName.Type

/** A GitHub login, lower-cased. */
export const Owner = Schema.String.check(
  Schema.isPattern(/^[a-z0-9_.-]+$/, { message: "expected a lower-case owner login" }),
)
export type Owner = typeof Owner.Type

/** A full 40-hex git object id, lower-cased. */
export const CommitSha = Schema.String.check(
  Schema.isPattern(/^[0-9a-f]{40}$/, { message: "expected a 40-hex commit SHA" }),
)
export type CommitSha = typeof CommitSha.Type

const PositiveInt = Schema.Int.check(Schema.isGreaterThanOrEqualTo(1))

/** Whether `comment.delete` permanently deletes a comment or reversibly minimizes it. */
export const CommentDeleteKind = Schema.Literals(["delete", "minimize"])
export type CommentDeleteKind = typeof CommentDeleteKind.Type

export const Targets = Schema.Struct({
  /** Owner of an owner-level action (`repo.create`, `org.admin`). Repo actions set `repo` instead. */
  owner: Schema.optionalKey(Owner),
  repo: Schema.optionalKey(RepoName),
  /** GraphQL node id the request named. A resolver handle, not a policy target. */
  nodeId: Schema.optionalKey(Schema.String),
  /** PR or issue number. */
  pr: Schema.optionalKey(PositiveInt),
  /** PR base branch. For `pr.retarget`, the new base. */
  base: Schema.optionalKey(Schema.String),
  /**
   * For a label action on a PR: the repo the PR's head branch lives in, a
   * fork's when it is not `repo` (spar-10 §2). A resolved fact the grant check
   * needs, absent on an issue, on a PR whose fork GitHub no longer has, and
   * when the lookup failed.
   */
  headRepo: Schema.optionalKey(RepoName),
  /** PR head SHA the request pins (`sha` / `expectedHeadOid`, D18). */
  headSha: Schema.optionalKey(CommitSha),
  /**
   * Commit the action writes: the new tip of a push, the commit a status is set
   * on, the commit a tag points to (an annotated tag's commit, not the tag
   * object), the commit a published release's tag points to. For a dispatch,
   * the commit its ref points to when scro classified the request.
   */
  sha: Schema.optionalKey(CommitSha),
  /** Branch name without `refs/heads/`. */
  branch: Schema.optionalKey(Schema.String),
  /** Tag name without `refs/tags/`. */
  tag: Schema.optionalKey(Schema.String),
  /** Ref a workflow is dispatched on. */
  ref: Schema.optionalKey(Schema.String),
  label: Schema.optionalKey(Schema.String),
  /** GraphQL label node id. A resolver handle for `label`. */
  labelId: Schema.optionalKey(Schema.String),
  /** REST release id. A resolver handle for draft state, `tag`, `sha` and `assets`. */
  releaseId: Schema.optionalKey(PositiveInt),
  /**
   * A release's assets when scro classified the request: `sha256:` and the
   * hex SHA-256 of the canonical JSON of each asset's id, name, size, digest,
   * state and update time, by id. Any asset added, removed or replaced changes it.
   */
  assets: Schema.optionalKey(Schema.String.check(Schema.isPattern(/^sha256:[0-9a-f]{64}$/))),
  environment: Schema.optionalKey(Schema.String),
  /** Workflow file name, e.g. `deploy.yml`. */
  workflow: Schema.optionalKey(Schema.String),
  /**
   * What a `workflow.dispatch` passes to the run, as canonical JSON: a
   * `workflow_dispatch`'s `inputs` object, or a `repository_dispatch`'s
   * `event_type` and `client_payload`. Absent when the dispatch passes none.
   */
  inputs: Schema.optionalKey(Schema.String),
  /** REST workflow run id. A resolver handle for `workflow`, `event` and `ref`. */
  runId: Schema.optionalKey(PositiveInt),
  /** The event that triggered the workflow run a rerun repeats, e.g. `pull_request` (D123). */
  event: Schema.optionalKey(Schema.String),
  /** Commit status context or check run name. */
  context: Schema.optionalKey(Schema.String),
  /**
   * What a `status.set` sets: a commit status's `state`, else a check run's
   * `conclusion`, else its `status`.
   */
  state: Schema.optionalKey(Schema.String),
  secret: Schema.optionalKey(Schema.String),
  /** A variable's name, upper-cased as GitHub stores it (D178). */
  variable: Schema.optionalKey(Schema.String),
  /**
   * Whose variables a `variable.write` changes: GitHub Actions' (`vars.*` in
   * workflows) or the Copilot coding agent's (`agents/*` routes).
   */
  variableStore: Schema.optionalKey(Schema.Literals(["actions", "agents"])),
  /** The value a `variable.write` sets; absent when it deletes, renames without a value, or changes which repos see it. */
  value: Schema.optionalKey(Schema.String),
  /** The repo's default branch. A resolved fact the evaluator needs for `~DEFAULT_BRANCH`. */
  defaultBranch: Schema.optionalKey(Schema.String),
  /**
   * For a `git.push`: whether the move drops commits from the branch, as a
   * force push does. For a `tag.push`: whether the push moves an existing tag
   * (`true`) or creates a new one (`false`). Read from the request where it
   * tells, else looked up. Absent when unknown. A fact for the `forced`
   * condition.
   */
  forced: Schema.optionalKey(Schema.Boolean),
  /**
   * For a `git.push`, `pr.merge` or `pr.auto_merge`: whether what it changes
   * holds a sensitive path (`sensitive-paths.ts`), looked up when an ask
   * needs it. Absent when unknown, also when scro read the change only in
   * part. A fact for the `sensitive` condition.
   */
  sensitive: Schema.optionalKey(Schema.Boolean),
  /**
   * The chatops command in a comment that makes a bot perform this action
   * (D25). The bot acts later, on whatever it finds then. For `bot.invoke`,
   * what the request tells the bot (persona-03 §4): the words after its
   * mention when the text is nothing else (`review`), `assign` or `review
   * request` for an account; absent for any other text, which the bot reads
   * as free instructions.
   */
  command: Schema.optionalKey(Schema.String),
  /**
   * For `bot.invoke`: the bot the request makes act, as the chatops command
   * names it (`@coderabbitai`, `/gemini`), or `@login` for an account no
   * command names (persona-03 §4).
   */
  bot: Schema.optionalKey(Schema.String),
  /**
   * For the `label.add` a label rename performs: the old name. Every issue and
   * PR carrying it gets `label`. For the `variable.write` of a variable
   * rename: the old variable name.
   */
  renamedFrom: Schema.optionalKey(Schema.String),
  /**
   * For a `workflow.rerun`: whether the run it repeats ran on a tag, as a
   * tag push's or a release's run does. True when the run's check suite
   * names a tag, or names a branch that shares its name with a tag; false
   * when it names a branch and no tag of that name exists. Absent when
   * unknown. A fact for the `tagRun` condition.
   */
  tagRun: Schema.optionalKey(Schema.Boolean),
  /**
   * For a `review.dismiss` or `comment.delete`: the login of the review's or
   * comment's author, lower-cased, a GitHub App's account as `name[bot]`.
   * Absent when the lookup failed.
   */
  author: Schema.optionalKey(Schema.String),
  /**
   * The login of the GitHub account the vaulted token belongs to, lower-cased.
   * A resolved fact the evaluator needs for `~SELF`.
   */
  viewer: Schema.optionalKey(Owner),
  /**
   * For a `comment.delete`: `"delete"` for permanent deletion or `"minimize"`
   * for reversible hiding (`minimizeComment`).
   */
  kind: Schema.optionalKey(CommentDeleteKind),
})
export type Targets = typeof Targets.Type

export const targetKeys = [
  "owner",
  "repo",
  "nodeId",
  "pr",
  "base",
  "headRepo",
  "headSha",
  "sha",
  "branch",
  "tag",
  "ref",
  "label",
  "labelId",
  "releaseId",
  "assets",
  "environment",
  "workflow",
  "inputs",
  "runId",
  "event",
  "context",
  "state",
  "secret",
  "variable",
  "variableStore",
  "value",
  "defaultBranch",
  "forced",
  "sensitive",
  "command",
  "bot",
  "renamedFrom",
  "tagRun",
  "author",
  "viewer",
  "kind",
] as const satisfies ReadonlyArray<keyof Targets>

export const TargetKey = Schema.Literals(targetKeys)
export type TargetKey = typeof TargetKey.Type

/**
 * A text a bot reads when it acts (persona-02 §1), as the request sends it:
 * a comment, an issue, PR or review body, a review comment. `where` names it
 * for the approval page, e.g. `comment`, `review comment 2`.
 */
export const BotText = Schema.Struct({ where: Schema.NonEmptyString, text: Schema.String })
export type BotText = typeof BotText.Type

/**
 * One action of one request. `operation` is set exactly when `action` is
 * `write.other`: the REST operationId or GraphQL mutation field name (D23).
 * `botTexts` is set on an action a bot performs (a `command` target): each
 * text in the request the bot reads. It is not a target: a standing deny and
 * the re-check ignore it, so the same command reworded is the same request.
 * `longerWord` is set on an action that a chatops command in a posted text
 * triggers when every such text carries the command only inside a longer
 * word (`chatopsLongerWord`): that word, cut, which the agent's ask message
 * names. It is not a target either, and the intent never carries it.
 */
export const ClassifiedAction = Schema.Struct({
  action: ActionName,
  operation: Schema.optionalKey(Schema.NonEmptyString),
  targets: Targets,
  unresolved: Schema.Array(TargetKey),
  botTexts: Schema.optionalKey(Schema.Array(BotText)),
  longerWord: Schema.optionalKey(Schema.NonEmptyString),
}).check(
  Schema.makeFilter((a) =>
    (a.action === "write.other") === (a.operation !== undefined)
      ? undefined
      : "operation is required for write.other and forbidden otherwise",
  ),
)
export type ClassifiedAction = typeof ClassifiedAction.Type

/** The owner a classified action acts under: the repo's owner, or the owner target. */
export const ownerOf = (targets: Targets): string | undefined => {
  if (targets.repo !== undefined) {
    return targets.repo.slice(0, targets.repo.indexOf("/"))
  }
  return targets.owner
}
