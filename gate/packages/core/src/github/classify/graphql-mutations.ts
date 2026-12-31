/**
 * What each GitHub GraphQL mutation field does, as actions (D20, D21).
 *
 * `mutationRules` names every security-relevant mutation field. A rule reads the
 * field's `input` argument, resolves the node ids it names through `Resolver`,
 * and emits one or more actions. `writeOtherMutations` lists the fields that
 * deliberately stay `write.other:{fieldName}` (D23), each with the reason. A
 * field in neither table, such as one GitHub adds later, is also `write.other`;
 * the completeness test fails until someone puts it in one of the two.
 *
 * Fail closed: an id that does not resolve, or resolves to a type the field does
 * not take, leaves `repo` (and whatever hangs off it) in `unresolved`, and the
 * evaluator denies the action. A value of the wrong shape counts as unresolved.
 */
import { Effect, Option, Result, Schema } from "effect"
import { Base64 } from "effect/encoding"
import type { ActionName } from "../actions"
import {
  type BotText,
  type ClassifiedAction,
  type CommentDeleteKind,
  CommitSha,
  ownerOf,
  RepoName,
  type TargetKey,
  type Targets,
} from "../classified-action"
import { fold } from "../../fold"
import { type ChatopsCommand, chatopsCommandsIn, chatopsKey, chatopsLongerWord } from "../policy"
import { assignmentTells, botTargets, isConfirmedNonPr, nonPrBotTargets, toldFreely, withLongerWord } from "./act"
import { type NodeInfo, Resolver } from "../resolver"
import { ChatopsCommands } from "./chatops"
import { decodeUtf8 } from "./json"
import { isValidRefName } from "./refs"

export type Json = Schema.Json
export type JsonObject = Schema.JsonObject

export class GraphqlClassifyError extends Schema.TaggedError<GraphqlClassifyError>()(
  "GraphqlClassifyError",
  {
    reason: Schema.Literals([
      "unparseable",
      "invalid",
      "no-operation",
      "ambiguous-operation",
      "subscription",
      "too-many-fields",
      "unpinned-merge",
      "head-moved",
      "invalid-ref",
      "cross-owner",
    ]),
    message: Schema.String,
  },
) {}

type NamedAction = Exclude<ActionName, "write.other">

export interface MutationRule {
  /** Every action the rule can emit, besides those a chatops command in a comment triggers. */
  readonly actions: ReadonlyArray<ActionName>
  readonly classify: (
    input: JsonObject,
    field: string,
  ) => Effect.Effect<ReadonlyArray<ClassifiedAction>, GraphqlClassifyError, Resolver>
}

export const writeOther = (field: string): ClassifiedAction => ({
  action: "write.other",
  operation: field,
  targets: {},
  unresolved: [],
})

// --- JSON values -------------------------------------------------------------

const isJsonArray = (value: Json): value is Schema.JsonArray => Array.isArray(value)

export const isJsonObject = (value: Json | undefined): value is JsonObject =>
  typeof value === "object" && value !== null && !isJsonArray(value)

export const get = (object: JsonObject, key: string): Json | undefined =>
  Object.hasOwn(object, key) ? object[key] : undefined

const objectAt = (object: JsonObject, key: string): JsonObject => {
  const value = get(object, key)
  return isJsonObject(value) ? value : {}
}

/** GraphQL input coercion: a single value where a list is expected is a list of one. */
const listAt = (object: JsonObject, key: string): ReadonlyArray<Json> | undefined => {
  const value = get(object, key)
  if (value === undefined) return undefined
  if (value === null) return []
  return isJsonArray(value) ? value : [value]
}

/** An `ID` value. GraphQL accepts an integer literal for an `ID` and reads it as a string. */
const asId = (value: Json | undefined): string | undefined => {
  if (typeof value === "string") return value
  if (typeof value === "number" && Number.isSafeInteger(value)) return String(value)
  return undefined
}

const asString = (value: Json | undefined): string | undefined =>
  typeof value === "string" ? value : undefined

const isCommitSha = Schema.is(CommitSha)
const isRepoName = Schema.is(RepoName)

const asSha = (value: Json | undefined): string | undefined => {
  const sha = asString(value)?.toLowerCase()
  return sha !== undefined && isCommitSha(sha) ? sha : undefined
}

const zeroSha = "0".repeat(40)

// --- Actions -----------------------------------------------------------------

interface Scope {
  readonly targets: Targets
  readonly unresolved: ReadonlyArray<TargetKey>
}

const act = (action: NamedAction, scope: Scope): ClassifiedAction => ({
  action,
  targets: scope.targets,
  unresolved: scope.unresolved,
})

const extend = (scope: Scope, targets: Targets, unresolved: ReadonlyArray<TargetKey> = []): Scope => ({
  targets: { ...scope.targets, ...targets },
  unresolved: [...scope.unresolved, ...unresolved],
})

const noScope: Scope = { targets: {}, unresolved: [] }

// --- Node ids ----------------------------------------------------------------

/** A node id from the request and, when it resolved to one of the expected types, what it is. */
interface Subject {
  readonly nodeId?: string
  readonly node?: NodeInfo
}

const subject = (
  value: Json | undefined,
  types: ReadonlyArray<string>,
): Effect.Effect<Subject, never, Resolver> =>
  Effect.gen(function* () {
    const nodeId = asId(value)
    if (nodeId === undefined) return {}
    const resolver = yield* Resolver
    const node = yield* Effect.option(resolver.node(nodeId))
    return Option.isSome(node) && types.includes(node.value.type)
      ? { nodeId, node: node.value }
      : { nodeId }
  })

/** The repo a subject belongs to, with its PR or issue number. Unresolved `repo` when unknown. */
/** Node types whose `number` is a PR or issue number; a discussion's number is not. */
const numberedTypes = new Set([
  "PullRequest",
  "Issue",
  "PullRequestReview",
  "PullRequestReviewComment",
  "PullRequestReviewThread",
  "IssueComment",
])

const repoScope = (s: Subject): Scope => {
  const nodeId = s.nodeId === undefined ? {} : { nodeId: s.nodeId }
  const repo = s.node?.repo
  if (repo === undefined) return { targets: nodeId, unresolved: ["repo"] }
  const number = s.node !== undefined && numberedTypes.has(s.node.type) ? s.node.number : undefined
  return { targets: { ...nodeId, repo, ...(number === undefined ? {} : { pr: number }) }, unresolved: [] }
}

const repoAt = (input: JsonObject, key: string, types: ReadonlyArray<string>) =>
  subject(get(input, key), types).pipe(Effect.map(repoScope))

/** Adds the repo's default branch when the lookup answers; the evaluator fails closed without it. */
const withDefaultBranch = (scope: Scope): Effect.Effect<Scope, never, Resolver> =>
  Effect.gen(function* () {
    const repo = scope.targets.repo
    if (repo === undefined) return scope
    const resolver = yield* Resolver
    const branch = yield* Effect.option(resolver.defaultBranch(repo))
    return Option.isSome(branch) ? extend(scope, { defaultBranch: branch.value }) : scope
  })

/** Adds the vaulted token's login for the repo's owner when the lookup answers; `~SELF` fails closed without it. */
const withViewer = (scope: Scope): Effect.Effect<Scope, never, Resolver> =>
  Effect.gen(function* () {
    const repo = scope.targets.repo
    if (repo === undefined) return scope
    const viewer = yield* Effect.option((yield* Resolver).viewer(repo))
    return Option.isSome(viewer) ? extend(scope, { viewer: viewer.value }) : scope
  })

/**
 * Adds the PR's base branch, or marks it unresolved. With `head`, also the PR's
 * current head SHA, for a merge the request itself cannot pin (chatops).
 */
const withBase = (scope: Scope, head = false): Effect.Effect<Scope, never, Resolver> =>
  Effect.gen(function* () {
    const { repo, pr } = scope.targets
    if (repo === undefined || pr === undefined) return extend(scope, {}, ["base"])
    const resolver = yield* Resolver
    const info = yield* Effect.option(resolver.pullRequest(repo, pr))
    if (Option.isNone(info)) return extend(scope, {}, ["base"])
    const headSha = head ? { headSha: info.value.headSha } : {}
    return yield* withDefaultBranch(extend(scope, { base: info.value.base, ...headSha }))
  })

const ownerScope = (
  value: Json | undefined,
  types: ReadonlyArray<string>,
): Effect.Effect<Scope, never, Resolver> =>
  Effect.gen(function* () {
    const resolver = yield* Resolver
    if (value === undefined || value === null) {
      const viewer = yield* Effect.option(resolver.viewer())
      return Option.isSome(viewer)
        ? { targets: { owner: viewer.value }, unresolved: [] }
        : { targets: {}, unresolved: ["owner"] }
    }
    const s = yield* subject(value, types)
    const nodeId = s.nodeId === undefined ? {} : { nodeId: s.nodeId }
    const login = s.node?.login
    return login === undefined
      ? { targets: nodeId, unresolved: ["owner"] }
      : { targets: { ...nodeId, owner: login }, unresolved: [] }
  })

// --- Refs --------------------------------------------------------------------

type RefName = { readonly kind: "branch" | "tag"; readonly name: string }

const invalidRef = (field: string, ref: string) =>
  new GraphqlClassifyError({
    reason: "invalid-ref",
    message: `${field}: ${JSON.stringify(ref)} is not a valid refs/heads/ or refs/tags/ name`,
  })

/**
 * A fully qualified ref whose name `isValidRefName` accepts. Any other
 * namespace is denied: its effect is unknown.
 */
const qualifiedRef = (field: string, ref: string): Effect.Effect<RefName, GraphqlClassifyError> => {
  for (const [prefix, kind] of [
    ["refs/heads/", "branch"],
    ["refs/tags/", "tag"],
  ] as const) {
    if (ref.startsWith(prefix) && isValidRefName(ref.slice(prefix.length))) {
      return Effect.succeed({ kind, name: ref.slice(prefix.length) })
    }
  }
  return Effect.fail(invalidRef(field, ref))
}

/**
 * A branch named without `refs/heads/`. A `refs/heads/` prefix is stripped. The
 * rest must pass `isValidRefName`: no `HEAD`, `@`, leading `-`, and no name git
 * would read as another ref (`refs/…`, `heads/…`, `tags/…`, `remotes/…`), which
 * GitHub might resolve to a different branch than the name says.
 */
const branchName = (field: string, value: string): Effect.Effect<string, GraphqlClassifyError> => {
  const name = value.startsWith("refs/heads/") ? value.slice("refs/heads/".length) : value
  return isValidRefName(name) ? Effect.succeed(name) : Effect.fail(invalidRef(field, value))
}

const refAction = (
  ref: RefName,
  push: "push" | "delete",
  scope: Scope,
  sha: string | undefined,
): Effect.Effect<ClassifiedAction, never, Resolver> => {
  const shaTarget = sha === undefined ? {} : { sha }
  if (ref.kind === "tag") {
    return Effect.succeed(
      act(push === "push" ? "tag.push" : "tag.delete", extend(scope, { tag: ref.name, ...shaTarget })),
    )
  }
  return withDefaultBranch(extend(scope, { branch: ref.name, ...shaTarget })).pipe(
    Effect.map((s) => act(push === "push" ? "git.push" : "branch.delete", s)),
  )
}

/** A ref named by a `Ref` node id: the node gives repo and qualified name. */
const refNode = (
  field: string,
  value: Json | undefined,
  push: "push" | "delete",
  sha: string | undefined,
): Effect.Effect<ClassifiedAction, GraphqlClassifyError, Resolver> =>
  Effect.gen(function* () {
    const s = yield* subject(value, ["Ref"])
    const scope = repoScope(s)
    const name = s.node?.name
    if (name === undefined) {
      return act(push === "push" ? "git.push" : "branch.delete", extend(scope, {}, ["branch"]))
    }
    return yield* refAction(yield* qualifiedRef(field, name), push, scope, sha)
  })

// --- Pull requests and reviews -----------------------------------------------

const pullRequestTypes = ["PullRequest"]

/** D18: a merge must pin the head it was approved at. */
const pinnedHead = (input: JsonObject, field: string): Effect.Effect<string, GraphqlClassifyError> => {
  const sha = asSha(get(input, "expectedHeadOid"))
  return sha === undefined
    ? Effect.fail(
        new GraphqlClassifyError({
          reason: "unpinned-merge",
          message:
            `${field} must pin the PR head SHA in expectedHeadOid. ` +
            "Rerun with `gh pr merge --match-head-commit <sha>`.",
        }),
      )
    : Effect.succeed(sha)
}

/**
 * D18: the pinned head must be the PR's head now. GitHub refuses any other, and
 * the approval page shows the head the PR had, so a moved head is denied when
 * the agent asks and again at the re-check. A failed lookup already left
 * `base` unresolved.
 */
const headIsCurrent = (scope: Scope, headSha: string): Effect.Effect<void, GraphqlClassifyError, Resolver> =>
  Effect.gen(function* () {
    const { repo, pr } = scope.targets
    if (repo === undefined || pr === undefined) return
    const current = yield* Effect.option((yield* Resolver).pullRequest(repo, pr))
    if (Option.isNone(current) || current.value.headSha === headSha) return
    return yield* new GraphqlClassifyError({
      reason: "head-moved",
      message: `the merge pins head ${headSha}, but ${repo}#${pr} has head ${current.value.headSha} now. Pin the current head to ask again.`,
    })
  })

const merge = (action: "pr.merge" | "pr.auto_merge"): MutationRule => ({
  actions: [action],
  classify: (input, field) =>
    Effect.gen(function* () {
      const headSha = yield* pinnedHead(input, field)
      const scope = yield* repoAt(input, "pullRequestId", pullRequestTypes).pipe(
        Effect.flatMap((s) => withBase(s)),
      )
      yield* headIsCurrent(scope, headSha)
      return [act(action, extend(scope, { headSha }))]
    }),
})

/** The review action an `event` value performs. Unknown values get the strictest reading. */
const reviewAction = (event: Json | undefined): NamedAction => {
  switch (event) {
    case "COMMENT":
      return "review.comment"
    case "REQUEST_CHANGES":
      return "review.request_changes"
    case "DISMISS":
      return "review.dismiss"
    default:
      return "review.approve"
  }
}

const reviewActions: ReadonlyArray<NamedAction> = [
  "review.comment",
  "review.request_changes",
  "review.dismiss",
  "review.approve",
]

const review = (scope: Scope, action: NamedAction) =>
  (action === "review.approve" ? withBase(scope) : Effect.succeed(scope)).pipe(
    Effect.map((s) => [act(action, s)]),
  )

/** `addPullRequestReview` without `event` starts a pending review: a comment until submitted. */
const addReview: MutationRule = {
  actions: reviewActions,
  classify: (input) =>
    Effect.gen(function* () {
      const event = get(input, "event")
      const action = event === undefined ? "review.comment" : reviewAction(event)
      return yield* review(yield* repoAt(input, "pullRequestId", pullRequestTypes), action)
    }),
}

const submitReview: MutationRule = {
  actions: reviewActions,
  classify: (input) =>
    Effect.gen(function* () {
      const scope =
        get(input, "pullRequestReviewId") === undefined
          ? yield* repoAt(input, "pullRequestId", pullRequestTypes)
          : yield* repoAt(input, "pullRequestReviewId", ["PullRequestReview"])
      return yield* review(scope, reviewAction(get(input, "event")))
    }),
}

// --- Labels ------------------------------------------------------------------

const labelableTypes = ["Discussion", "Issue", "PullRequest"]

/** Label ids from `labelIds` and from `labels[].labelId`. `valid` is false if any entry is not an id. */
const labelIdsIn = (input: JsonObject): { readonly ids: ReadonlyArray<string>; readonly valid: boolean } => {
  const ids: Array<string> = []
  let valid = true
  for (const value of listAt(input, "labelIds") ?? []) {
    const id = asId(value)
    if (id === undefined) valid = false
    else ids.push(id)
  }
  for (const entry of listAt(input, "labels") ?? []) {
    const id = isJsonObject(entry) ? asId(get(entry, "labelId")) : undefined
    if (id === undefined) valid = false
    else ids.push(id)
  }
  return { ids, valid }
}

const setsLabels = (input: JsonObject): boolean =>
  get(input, "labelIds") !== undefined || get(input, "labels") !== undefined

/** One action per label id, each with the label's name so gate labels are recognized. */
const labelsById = (
  action: "label.add" | "label.remove",
  scope: Scope,
  ids: ReadonlyArray<string>,
  valid: boolean,
): Effect.Effect<ReadonlyArray<ClassifiedAction>, never, Resolver> =>
  Effect.gen(function* () {
    const unknown = valid ? [] : [act(action, extend(scope, {}, ["label"]))]
    if (ids.length === 0) return [act(action, extend(scope, {}, ["label"]))]
    const resolver = yield* Resolver
    const names = yield* Effect.option(resolver.labelNames(ids))
    return [
      ...unknown,
      ...ids.map((labelId, i) => {
        const label = Option.isSome(names) ? names.value[i] : undefined
        return label === undefined
          ? act(action, extend(scope, { labelId }, ["label"]))
          : act(action, extend(scope, { labelId, label }))
      }),
    ]
  })

/**
 * A field that replaces the whole label set: `label.add` for each new label and
 * `label.remove` for each current label not kept, diffed by exact name against
 * the issue's current labels. Names that GitHub may read as equal still count
 * as a change: folding them here could hide an add or a remove.
 */
const replaceLabels = (
  scope: Scope,
  input: JsonObject,
): Effect.Effect<ReadonlyArray<ClassifiedAction>, never, Resolver> =>
  Effect.gen(function* () {
    const unknown = [
      act("label.add", extend(scope, {}, ["label"])),
      act("label.remove", extend(scope, {}, ["label"])),
    ]
    const { ids, valid } = labelIdsIn(input)
    const { repo, pr } = scope.targets
    if (!valid || repo === undefined || pr === undefined) return unknown
    const resolver = yield* Resolver
    const names = ids.length === 0 ? Option.some([]) : yield* Effect.option(resolver.labelNames(ids))
    const current = yield* Effect.option(resolver.issueLabels(repo, pr))
    if (Option.isNone(names) || Option.isNone(current)) return unknown
    const kept = new Set(names.value)
    const had = new Set(current.value)
    return [
      ...ids.flatMap((labelId, i) => {
        const label = names.value[i]
        return label === undefined || had.has(label)
          ? []
          : [act("label.add", extend(scope, { labelId, label }))]
      }),
      ...current.value
        .filter((label) => !kept.has(label))
        .map((label) => act("label.remove", extend(scope, { label }))),
    ]
  })

const addLabels: MutationRule = {
  actions: ["label.add"],
  classify: (input) =>
    Effect.gen(function* () {
      const scope = yield* repoAt(input, "labelableId", labelableTypes)
      const { ids, valid } = labelIdsIn(input)
      return yield* labelsById("label.add", scope, ids, valid)
    }),
}

const removeLabels: MutationRule = {
  actions: ["label.remove"],
  classify: (input) =>
    Effect.gen(function* () {
      const scope = yield* repoAt(input, "labelableId", labelableTypes)
      const { ids, valid } = labelIdsIn(input)
      return yield* labelsById("label.remove", scope, ids, valid)
    }),
}

const clearLabels: MutationRule = {
  actions: ["label.remove"],
  classify: (input) =>
    Effect.gen(function* () {
      const scope = yield* repoAt(input, "labelableId", labelableTypes)
      const { repo, pr } = scope.targets
      const unknown = [act("label.remove", extend(scope, {}, ["label"]))]
      if (repo === undefined || pr === undefined) return unknown
      const resolver = yield* Resolver
      const current = yield* Effect.option(resolver.issueLabels(repo, pr))
      if (Option.isNone(current) || current.value.length === 0) return unknown
      return current.value.map((label) => act("label.remove", extend(scope, { label })))
    }),
}

const labelManage = (key: string, types: ReadonlyArray<string>, nameKey?: string): MutationRule => ({
  actions: ["label.manage"],
  classify: (input) =>
    Effect.gen(function* () {
      const s = yield* subject(get(input, key), types)
      const scope = repoScope(s)
      const label = nameKey === undefined ? s.node?.name : asString(get(input, nameKey))
      return [act("label.manage", label === undefined ? extend(scope, {}, ["label"]) : extend(scope, { label }))]
    }),
})

/**
 * `updateLabel`: `label.manage` on the label, and on a new `name` a rename that
 * puts the new name on every issue and PR carrying the old one: `label.manage`
 * on the new name and `label.add` with `renamedFrom`, so a rename onto a gate
 * label asks like adding it and no grant covers it.
 */
const updateLabel: MutationRule = {
  actions: ["label.manage", "label.add"],
  classify: (input, field) =>
    Effect.gen(function* () {
      const [manage, ...rest] = yield* labelManage("id", ["Label"]).classify(input, field)
      const renamed = asString(get(input, "name"))
      if (manage === undefined || renamed === undefined) return [...(manage === undefined ? [] : [manage]), ...rest]
      const scope: Scope = { targets: manage.targets, unresolved: manage.unresolved.filter((k) => k !== "label") }
      const current = manage.targets.label
      return [
        manage,
        act("label.manage", extend(scope, { label: renamed })),
        act(
          "label.add",
          current === undefined
            ? extend(scope, { label: renamed }, ["renamedFrom"])
            : extend(scope, { label: renamed, renamedFrom: current }),
        ),
      ]
    }),
}

// --- Issues and PR edits -----------------------------------------------------

const issueTypes = ["Issue"]

/** Input keys that only identify the object or that a dedicated action covers. */
const isEditKey = (key: string, special: ReadonlyArray<string>): boolean =>
  key !== "clientMutationId" && !special.includes(key)

const updatePullRequest: MutationRule = {
  actions: ["pr.edit", "pr.retarget", "pr.close", "pr.reopen", "label.add", "label.remove"],
  classify: (input, field) =>
    Effect.gen(function* () {
      const scope = yield* repoAt(input, "pullRequestId", pullRequestTypes)
      const actions: Array<ClassifiedAction> = []
      const baseRefName = get(input, "baseRefName")
      if (baseRefName !== undefined) {
        const base = asString(baseRefName)
        actions.push(
          base === undefined
            ? act("pr.retarget", extend(scope, {}, ["base"]))
            : act("pr.retarget", yield* withDefaultBranch(extend(scope, { base: yield* branchName(field, base) }))),
        )
      }
      if (setsLabels(input)) actions.push(...(yield* replaceLabels(scope, input)))
      const state = get(input, "state")
      if (state !== undefined) actions.push(act(state === "OPEN" ? "pr.reopen" : "pr.close", scope))
      const special = ["pullRequestId", "baseRefName", "labelIds", "state"]
      if (actions.length === 0 || Object.keys(input).some((k) => isEditKey(k, special))) {
        actions.push(act("pr.edit", scope))
      }
      return actions
    }),
}

const updateIssue: MutationRule = {
  actions: ["issue.edit", "issue.close", "label.add", "label.remove"],
  classify: (input) =>
    Effect.gen(function* () {
      const scope = yield* repoAt(input, "id", issueTypes)
      const actions: Array<ClassifiedAction> = []
      if (setsLabels(input)) actions.push(...(yield* replaceLabels(scope, input)))
      if (get(input, "state") !== undefined || get(input, "stateInput") !== undefined) {
        actions.push(act("issue.close", scope))
      }
      const special = ["id", "labelIds", "labels", "state", "stateInput"]
      if (actions.length === 0 || Object.keys(input).some((k) => isEditKey(k, special))) {
        actions.push(act("issue.edit", scope))
      }
      return actions
    }),
}

const createIssue: MutationRule = {
  actions: ["issue.create", "label.add"],
  classify: (input) =>
    Effect.gen(function* () {
      const scope = yield* repoAt(input, "repositoryId", ["Repository"])
      const created = act("issue.create", scope)
      if (!setsLabels(input)) return [created]
      const { ids, valid } = labelIdsIn(input)
      if (ids.length === 0 && valid) return [created]
      return [created, ...(yield* labelsById("label.add", scope, ids, valid))]
    }),
}

const createPullRequest: MutationRule = {
  actions: ["pr.create"],
  classify: (input, field) =>
    Effect.gen(function* () {
      const scope = yield* repoAt(input, "repositoryId", ["Repository"])
      const base = asString(get(input, "baseRefName"))
      if (base === undefined) return [act("pr.create", extend(scope, {}, ["base"]))]
      return [act("pr.create", yield* withDefaultBranch(extend(scope, { base: yield* branchName(field, base) })))]
    }),
}

/** `revertPullRequest` opens a PR into the reverted PR's base. */
const revertPullRequest: MutationRule = {
  actions: ["pr.create"],
  classify: (input) =>
    repoAt(input, "pullRequestId", pullRequestTypes).pipe(
      Effect.flatMap((s) => withBase(s)),
      Effect.map((scope) => [act("pr.create", scope)]),
    ),
}

const applySuggestions: MutationRule = {
  actions: ["issue.edit", "label.add"],
  classify: (input) =>
    Effect.gen(function* () {
      const scope = yield* repoAt(input, "issueId", issueTypes)
      const ids: Array<string> = []
      let valid = true
      for (const suggestion of listAt(input, "suggestions") ?? []) {
        if (!isJsonObject(suggestion)) {
          valid = false
          continue
        }
        const labelId = get(suggestion, "labelId")
        if (get(suggestion, "kind") !== "LABEL" && labelId === undefined) continue
        const id = asId(labelId)
        if (id === undefined) valid = false
        else ids.push(id)
      }
      const labels = ids.length === 0 && valid ? [] : yield* labelsById("label.add", scope, ids, valid)
      return [act("issue.edit", scope), ...labels]
    }),
}

// --- Refs --------------------------------------------------------------------

const createRef: MutationRule = {
  actions: ["git.push", "tag.push"],
  classify: (input, field) =>
    Effect.gen(function* () {
      const scope = yield* repoAt(input, "repositoryId", ["Repository"])
      const name = asString(get(input, "name"))
      if (name === undefined) return [act("git.push", extend(scope, {}, ["branch"]))]
      const action = yield* refAction(yield* qualifiedRef(field, name), "push", scope, asSha(get(input, "oid")))
      return [action.action === "tag.push" ? { ...action, targets: { ...action.targets, forced: false } } : action]
    }),
}

/** A push `force: true` lets drop commits (`forced`); `classifyRequest` marks every other API push unforced. */
const forcedIf = (force: Json | undefined) => (action: ClassifiedAction): ClassifiedAction =>
  force === true && action.action === "git.push" ? { ...action, targets: { ...action.targets, forced: true } } : action

const updateRef: MutationRule = {
  actions: ["git.push", "tag.push"],
  classify: (input, field) =>
    refNode(field, get(input, "refId"), "push", asSha(get(input, "oid"))).pipe(
      Effect.map((a) => [a.action === "tag.push" ? { ...a, targets: { ...a.targets, forced: true } } : forcedIf(get(input, "force"))(a)]),
    ),
}

const deleteRef: MutationRule = {
  actions: ["branch.delete", "tag.delete"],
  classify: (input, field) =>
    refNode(field, get(input, "refId"), "delete", undefined).pipe(Effect.map((a) => [a])),
}

/** `updateRefs`: one action per ref update; an all-zero `afterOid` deletes the ref. */
const updateRefs: MutationRule = {
  actions: ["git.push", "tag.push", "branch.delete", "tag.delete"],
  classify: (input, field) =>
    Effect.gen(function* () {
      const scope = yield* repoAt(input, "repositoryId", ["Repository"])
      const updates = listAt(input, "refUpdates") ?? []
      if (updates.length === 0) return [act("git.push", extend(scope, {}, ["branch"]))]
      return yield* Effect.forEach(updates, (update) =>
        Effect.gen(function* () {
          const u = isJsonObject(update) ? update : {}
          const name = asString(get(u, "name"))
          if (name === undefined) return act("git.push", extend(scope, {}, ["branch"]))
          const ref = yield* qualifiedRef(field, name)
          const after = asString(get(u, "afterOid"))?.toLowerCase()
          if (after === zeroSha) return yield* refAction(ref, "delete", scope, undefined)
          const action = yield* refAction(ref, "push", scope, asSha(after))
          if (action.action === "tag.push") {
            const before = asString(get(u, "beforeOid"))?.toLowerCase()
            const force = get(u, "force")
            const forced = before === zeroSha ? false : force === true || (before !== undefined && before !== zeroSha) ? true : undefined
            return forced === undefined ? action : { ...action, targets: { ...action.targets, forced } }
          }
          return forcedIf(get(u, "force"))(action)
        }),
      )
    }),
}

/**
 * `createCommitOnBranch` names its branch by `Ref` id or by repo name plus
 * branch name. Both may be set; each one present yields an action.
 */
const createCommitOnBranch: MutationRule = {
  actions: ["git.push"],
  classify: (input, field) =>
    Effect.gen(function* () {
      const branch = objectAt(input, "branch")
      const actions: Array<ClassifiedAction> = []
      if (get(branch, "id") !== undefined) {
        const s = yield* subject(get(branch, "id"), ["Ref"])
        const name = s.node?.name
        if (name === undefined) actions.push(act("git.push", extend(repoScope(s), {}, ["branch"])))
        else {
          const ref = yield* qualifiedRef(field, name)
          if (ref.kind !== "branch") return yield* Effect.fail(invalidRef(field, name))
          actions.push(yield* refAction(ref, "push", repoScope(s), undefined))
        }
      }
      const nameWithOwner = asString(get(branch, "repositoryNameWithOwner"))?.toLowerCase()
      const name = asString(get(branch, "branchName"))
      if (nameWithOwner !== undefined || name !== undefined || actions.length === 0) {
        const repo = nameWithOwner !== undefined && isRepoName(nameWithOwner) ? { repo: nameWithOwner } : undefined
        let scope: Scope = repo === undefined ? { targets: {}, unresolved: ["repo"] } : { targets: repo, unresolved: [] }
        scope = name === undefined ? extend(scope, {}, ["branch"]) : extend(scope, { branch: yield* branchName(field, name) })
        actions.push(act("git.push", yield* withDefaultBranch(scope)))
      }
      return actions
    }),
}

const mergeBranch: MutationRule = {
  actions: ["git.push"],
  classify: (input, field) =>
    Effect.gen(function* () {
      const scope = yield* repoAt(input, "repositoryId", ["Repository"])
      const base = asString(get(input, "base"))
      if (base === undefined) return [act("git.push", extend(scope, {}, ["branch"]))]
      return [act("git.push", yield* withDefaultBranch(extend(scope, { branch: yield* branchName(field, base) })))]
    }),
}

/** `createLinkedBranch` creates a branch for an issue, in the issue's repo unless `repositoryId` says otherwise. */
const createLinkedBranch: MutationRule = {
  actions: ["git.push"],
  classify: (input, field) =>
    Effect.gen(function* () {
      const scope =
        get(input, "repositoryId") === undefined
          ? yield* repoAt(input, "issueId", issueTypes)
          : yield* repoAt(input, "repositoryId", ["Repository"])
      const sha = asSha(get(input, "oid"))
      const name = asString(get(input, "name"))
      const named = name === undefined ? scope : extend(scope, { branch: yield* branchName(field, name) })
      return [act("git.push", yield* withDefaultBranch(extend(named, sha === undefined ? {} : { sha })))]
    }),
}

// --- Checks, deployments, environments ---------------------------------------

const checkRun: MutationRule = {
  actions: ["status.set"],
  classify: (input) =>
    Effect.gen(function* () {
      const scope = yield* repoAt(input, "repositoryId", ["Repository"])
      const context = asString(get(input, "name"))
      const sha = asSha(get(input, "headSha"))
      // The state a grant pins (D121), spelled as REST spells it.
      const state = (asString(get(input, "conclusion")) ?? asString(get(input, "status")))?.toLowerCase()
      return [
        act(
          "status.set",
          extend(scope, {
            ...(context === undefined ? {} : { context }),
            ...(sha === undefined ? {} : { sha }),
            ...(state === undefined ? {} : { state }),
          }),
        ),
      ]
    }),
}

const deployment = (key: string, types: ReadonlyArray<string>): MutationRule => ({
  actions: ["deployment.create"],
  classify: (input) =>
    Effect.gen(function* () {
      const scope = yield* repoAt(input, key, types)
      const environment = asString(get(input, "environment"))
      return [act("deployment.create", extend(scope, environment === undefined ? {} : { environment }))]
    }),
})

/** `approveDeployments` / `rejectDeployments`: one action per environment. */
const reviewDeployments: MutationRule = {
  actions: ["environment.approve"],
  classify: (input) =>
    Effect.gen(function* () {
      const scope = yield* repoAt(input, "workflowRunId", ["WorkflowRun"])
      const ids = listAt(input, "environmentIds") ?? []
      if (ids.length === 0) return [act("environment.approve", extend(scope, {}, ["environment"]))]
      return yield* Effect.forEach(ids, (id) =>
        subject(id, ["Environment"]).pipe(
          Effect.map((s) => {
            const environment = s.node?.name
            return act(
              "environment.approve",
              environment === undefined ? extend(scope, {}, ["environment"]) : extend(scope, { environment }),
            )
          }),
        ),
      )
    }),
}

// --- Repos, protection, owners -----------------------------------------------

const ownerTypes = ["Organization", "User"]
const rawRepoSlugShape = /^[A-Za-z0-9_.-]+$/

const createRepository = (key: string): MutationRule => ({
  actions: ["repo.create"],
  classify: (input) =>
    ownerScope(get(input, key), ownerTypes).pipe(
      Effect.map((s) => {
        const rawName = get(input, "name")
        const owner = s.targets.owner
        const next =
          owner !== undefined &&
          typeof rawName === "string" &&
          rawName !== "." &&
          rawName !== ".." &&
          rawRepoSlugShape.test(rawName)
            ? extend(s, { repo: `${owner}/${rawName.toLowerCase()}` })
            : s
        return [act("repo.create", next)]
      }),
    ),
})

/**
 * A ruleset on a repo is `repo.protection`; on an organization or enterprise,
 * `org.admin`. The node is the ruleset's source, or the ruleset itself.
 */
const ruleset = (key: string, types: ReadonlyArray<string>): MutationRule => ({
  actions: ["repo.protection", "org.admin"],
  classify: (input) =>
    subject(get(input, key), types).pipe(
      Effect.map((s) => {
        const node = s.node
        const orgLevel =
          node !== undefined &&
          node.repo === undefined &&
          (node.type !== "RepositoryRuleset" || node.login !== undefined)
        return orgLevel ? [act("org.admin", noScope)] : [act("repo.protection", repoScope(s))]
      }),
    ),
})

// --- Chatops -----------------------------------------------------------------

/**
 * The texts a comment, issue, PR or review mutation posts: its `body`, named
 * `where` for the approval page, and a review's inline comments.
 */
const postedTexts = (input: JsonObject, where: string): ReadonlyArray<BotText> => {
  const body = asString(get(input, "body"))
  const comments = ["comments", "threads"].flatMap((key) =>
    (listAt(input, key) ?? []).flatMap((entry) => {
      const text = isJsonObject(entry) ? asString(get(entry, "body")) : undefined
      return text === undefined ? [] : [text]
    }),
  )
  return [
    ...(body === undefined ? [] : [{ where, text: body }]),
    ...comments.map((text, i) => ({ where: comments.length === 1 ? "review comment" : `review comment ${i + 1}`, text })),
  ]
}

/**
 * What a bot assigned the issue reads, as the request sets it: a new issue's
 * title and body, or an edited issue's new body. None when the request sets
 * neither; the approval page then looks the issue up.
 */
const issueRead = (input: JsonObject, field: string, where: string): ReadonlyArray<BotText> => {
  const body = asString(get(input, "body"))
  if (field !== "createIssue") return body === undefined ? [] : [{ where, text: body }]
  const title = asString(get(input, "title")) ?? ""
  return [{ where: "issue title and body", text: body === undefined ? title : `${title}\n\n${body}` }]
}

/** `action` with the texts the bot reads, when a bot performs it. */
const reading = (action: ClassifiedAction, texts: ReadonlyArray<BotText>): ClassifiedAction =>
  (action.targets.command === undefined && action.targets.bot === undefined) || texts.length === 0
    ? action
    : { ...action, botTexts: texts }

/** The subject of `first`, the request's own action: its node, repo and PR, with what makes the bot act. */
const botScope = (first: ClassifiedAction, command: string): Scope => {
  const { nodeId, repo, pr } = first.targets
  return {
    targets: {
      ...(nodeId === undefined ? {} : { nodeId }),
      ...(repo === undefined ? {} : { repo }),
      ...(pr === undefined ? {} : { pr }),
      command,
    },
    unresolved: first.unresolved.filter((key) => key === "repo"),
  }
}

/**
 * The action a bot performs on the subject of `first`, the request's own
 * action: its repo and PR, with `command` saying what makes the bot act. A
 * merge a bot performs cannot be pinned (D18), so it carries the PR's current
 * head for the approval page; the bot merges whatever head exists when it
 * runs. A request that opens or retargets a PR names the base the bot merges
 * into; otherwise the PR's base is looked up.
 */
const triggered = (
  first: ClassifiedAction,
  field: string,
  command: string,
  action: ActionName,
  texts: ReadonlyArray<string> = [],
  nonPr = false,
): Effect.Effect<ReadonlyArray<ClassifiedAction>, never, Resolver> => {
  const scope = botScope(first, command)
  if (action === "bot.invoke") {
    return Effect.succeed([act(action, { ...scope, targets: botTargets(scope.targets, command, { texts }) })])
  }
  if (action === "read") return Effect.succeed([])
  if (action === "write.other") return Effect.succeed([writeOther(field)])
  if (action === "pr.merge" || action === "pr.auto_merge" || action === "review.approve") {
    if (nonPr) {
      return Effect.succeed([act("bot.invoke", { ...scope, targets: nonPrBotTargets(scope.targets, command) })])
    }
    const requestBase = first.action === "pr.create" || first.action === "pr.retarget" ? first.targets.base : undefined
    if (requestBase !== undefined) {
      return Effect.succeed([
        act(
          action,
          extend(scope, {
            base: requestBase,
            ...(first.targets.defaultBranch === undefined ? {} : { defaultBranch: first.targets.defaultBranch }),
          }),
        ),
      ])
    }
    return Effect.gen(function* () {
      const { repo, pr, nodeId } = scope.targets
      // On addComment, nodeId was already resolved to Issue vs PullRequest (memoized).
      if (nodeId !== undefined && field === "addComment") {
        const node = yield* Effect.option((yield* Resolver).node(nodeId))
        if (Option.isSome(node) && node.value.type === "Issue") {
          return [act("bot.invoke", { ...scope, targets: nonPrBotTargets(scope.targets, command) })]
        }
      }
      if (repo === undefined || pr === undefined) return [act(action, extend(scope, {}, ["base"]))]
      const info = yield* Effect.result((yield* Resolver).pullRequest(repo, pr))
      if (Result.isFailure(info)) {
        return isConfirmedNonPr(info.failure)
          ? [act("bot.invoke", { ...scope, targets: nonPrBotTargets(scope.targets, command) })]
          : [act(action, extend(scope, {}, ["base"]))]
      }
      const headSha = action !== "review.approve" ? { headSha: info.success.headSha } : {}
      const resolved = yield* withDefaultBranch(extend(scope, { base: info.success.base, ...headSha }))
      return [act(action, resolved)]
    })
  }
  return Effect.succeed([act(action, scope)])
}

/**
 * Adds the actions chatops commands in the posted text trigger (D25, D68), on
 * the comment's, issue's or PR's repo and PR, each with the `command` that
 * triggers it (`triggered`) and every posted text that carries it. `where`
 * names the mutation's `body` for the approval page.
 */
const withChatops = (rule: MutationRule, where: string, nonPr = false): MutationRule => ({
  actions: rule.actions,
  classify: (input, field) =>
    Effect.gen(function* () {
      const actions = yield* rule.classify(input, field)
      const first = actions[0]
      const texts = postedTexts(input, where)
      if (first === undefined || texts.length === 0) return actions
      const commands = yield* ChatopsCommands
      const found = new Map<string, { readonly chatops: ChatopsCommand; readonly texts: Array<BotText> }>()
      for (const text of texts) {
        for (const chatops of chatopsCommandsIn(commands, text.text, first.targets.repo)) {
          const entry = found.get(chatopsKey(chatops.command))
          if (entry === undefined) found.set(chatopsKey(chatops.command), { chatops, texts: [text] })
          else if (!entry.texts.includes(text)) entry.texts.push(text)
        }
      }
      const extra = yield* Effect.forEach(found.values(), ({ chatops, texts: carrying }) => {
        // A longer word only when every text carries the command only inside one.
        const words = carrying.map((t) => chatopsLongerWord(chatops, t.text, first.targets.repo))
        const word = words.every((w) => w !== undefined) ? words[0] : undefined
        return Effect.map(
          triggered(
            first,
            field,
            chatops.command,
            chatops.action,
            carrying.map((t) => t.text),
            nonPr,
          ),
          (out) => out.map((a) => withLongerWord(reading(a, carrying), word)),
        )
      })
      return [...actions, ...extra.flat()]
    }),
})

// --- Bot accounts ------------------------------------------------------------

/** The type a legacy node id names: `MDQ6VXNlcjE=` is base64 for `04:User1`, a 4-letter type. */
const legacyIdType = (id: string): string | undefined => {
  const bytes = Result.getOrUndefined(Base64.decode(id))
  const text = bytes === undefined ? undefined : decodeUtf8(bytes)
  const match = text === undefined ? null : /^(\d{2}):/.exec(text)
  return match?.[1] === undefined || text === undefined ? undefined : text.slice(3, 3 + Number(match[1]))
}

/**
 * Whether a node id names a user, read from the id itself: the prefix of a new
 * id (`U_kgDO…`) or the type in a legacy one. Any other id may name a bot
 * (`BOT_kgDO…`), and is read as one.
 */
const isUserId = (id: string): boolean => id.startsWith("U_") || legacyIdType(id) === "User"

/** The ids at `key`, ignoring values that are not ids: the mutation fails on them. */
const idsAt = (input: JsonObject, key: string): ReadonlyArray<string> =>
  (listAt(input, key) ?? []).flatMap((value) => asId(value) ?? [])

const loginsAt = (input: JsonObject, key: string): ReadonlyArray<string> =>
  (listAt(input, key) ?? []).flatMap((value) => asString(value) ?? [])

/**
 * Adds what bots do when the request assigns them the issue or PR, or asks for
 * their review (spar-07 H5). A login reads as the text `@login`: each chatops
 * command it carries applies, and an App's account (`…[bot]`) or one the
 * request names as a bot is otherwise `bot.invoke`. An id is read by its own
 * type: anything but a user is `bot.invoke`, since scro cannot name its
 * login without a lookup. `agentAssignment` hands the issue to the Copilot
 * coding agent; one that tells the agent more has no `command`. Each other
 * action's `command` says what the request does with the
 * account (`assign Copilot`), so no grant covers it (D157). An issue body the
 * request sets is what the bot reads (`bodyWhere` names it); without one the
 * approval page looks the issue up.
 */
const withBots = (how: "assign" | "review request", rule: MutationRule, bodyWhere?: string): MutationRule => ({
  actions: [...rule.actions, "bot.invoke"],
  classify: (input, field) =>
    Effect.gen(function* () {
      const actions = yield* rule.classify(input, field)
      const first = actions[0]
      if (first === undefined) return actions
      const commands = yield* ChatopsCommands
      const reads = bodyWhere === undefined ? [] : issueRead(input, field, bodyWhere)
      const extra: Array<ClassifiedAction> = []
      const invoke = (bot: string) => {
        const scope = botScope(first, `${how} ${bot}`)
        extra.push(reading(act("bot.invoke", { ...scope, targets: botTargets(scope.targets, bot, { how }) }), reads))
      }
      const named = [
        ...["actorLogins", "userLogins"].flatMap((key) => loginsAt(input, key).map((login) => ({ login, bot: false }))),
        ...loginsAt(input, "botLogins").map((login) => ({ login, bot: true })),
      ]
      for (const { login, bot } of named) {
        const command = `${how} ${login}`
        const found = chatopsCommandsIn(commands, `@${login}`, first.targets.repo)
        for (const c of found) {
          if (c.action === "bot.invoke") invoke(c.command)
          else extra.push(...(yield* triggered(first, field, command, c.action)).map((a) => reading(a, reads)))
        }
        if (found.length === 0 && (bot || fold(login).endsWith("[bot]"))) invoke(`@${login}`)
      }
      const assignees = (listAt(input, "assignees") ?? []).flatMap((entry) =>
        isJsonObject(entry) ? (asId(get(entry, "actorId")) ?? []) : [],
      )
      const ids = [...["assigneeIds", "actorIds", "userIds"].flatMap((key) => idsAt(input, key)), ...assignees]
      for (const id of ids) if (!isUserId(id)) invoke(id)
      for (const id of idsAt(input, "botIds")) invoke(id)
      const agent = get(input, "agentAssignment")
      if (agent !== undefined && agent !== null) {
        const scope = botScope(first, "assign")
        extra.push(reading(act("bot.invoke", { ...scope, targets: botTargets(scope.targets, "@copilot", { how: "assign" }) }), reads))
      }
      return [...actions, ...(assignmentTells(agent) ? extra.map(toldFreely) : extra)]
    }),
})

// --- Rule builders -----------------------------------------------------------

/** One action on the repo of the node at `key`. */
const onNode = (action: NamedAction, key: string, types: ReadonlyArray<string>): MutationRule => ({
  actions: [action],
  classify: (input) => repoAt(input, key, types).pipe(Effect.map((s) => [act(action, s)])),
})

const onRepo = (action: NamedAction, key = "repositoryId"): MutationRule => onNode(action, key, ["Repository"])

/** An action on a review that names the review's author and the vaulted account when lookups answer. */
const onReview = (action: NamedAction): MutationRule => ({
  actions: [action],
  classify: (input) =>
    Effect.gen(function* () {
      const s = yield* subject(get(input, "pullRequestReviewId"), ["PullRequestReview"])
      const author = s.node?.author
      const base = author === undefined ? repoScope(s) : extend(repoScope(s), { author })
      return [act(action, yield* withViewer(base))]
    }),
})

/** A comment deletion or minimization: names `kind`, the comment's `author` and the vaulted account when lookups answer. */
const onCommentDelete = (key: string, types: ReadonlyArray<string>, kind: CommentDeleteKind): MutationRule => ({
  actions: ["comment.delete"],
  classify: (input) =>
    Effect.gen(function* () {
      const s = yield* subject(get(input, key), types)
      const base = extend(repoScope(s), {
        kind,
        ...(s.node?.author === undefined ? {} : { author: s.node.author }),
      })
      return [act("comment.delete", yield* withViewer(base))]
    }),
})

/** One action chosen by the type of the node at `key`; `fallback` when it does not resolve. */
const byType = (
  key: string,
  byNodeType: Readonly<Record<string, NamedAction>>,
  fallback: NamedAction,
): MutationRule => ({
  actions: [...new Set([...Object.values(byNodeType), fallback])],
  classify: (input) =>
    subject(get(input, key), Object.keys(byNodeType)).pipe(
      Effect.map((s) => {
        const type = s.node?.type
        const action = type === undefined ? fallback : (byNodeType[type] ?? fallback)
        return [act(action, repoScope(s))]
      }),
    ),
})

/** An action with no target the request names: account-level, or locked whatever the target. */
const fixed = (action: NamedAction): MutationRule => ({
  actions: [action],
  classify: () => Effect.succeed([act(action, noScope)]),
})

const reactableTypes = [
  "CommitComment",
  "Discussion",
  "DiscussionComment",
  "Issue",
  "IssueComment",
  "PullRequest",
  "PullRequestReview",
  "PullRequestReviewComment",
  "Release",
]

const minimizableTypes = [
  "CommitComment",
  "DiscussionComment",
  "GistComment",
  "IssueComment",
  "PullRequestReview",
  "PullRequestReviewComment",
]

/**
 * `transferIssue` stays `write.other` (D80): it moves an issue to another repo
 * the token can write and grants no access; ask, since the target may be
 * public. It acts on two repos, the issue's and the one it moves to, each
 * resolved from its node id, so the policy and the credential choice see both.
 * GitHub transfers issues only between repos of one owner
 * (docs.github.com, "Transferring an issue to another repository"), so a
 * request naming two owners is denied here; an id that does not resolve
 * leaves its `repo` unresolved, which denies.
 */
const transferIssue: MutationRule = {
  actions: ["write.other"],
  classify: (input, field) =>
    Effect.gen(function* () {
      const issue = yield* repoAt(input, "issueId", issueTypes)
      const destination = yield* repoAt(input, "repositoryId", ["Repository"])
      const from = issue.targets.repo
      const to = destination.targets.repo
      if (from !== undefined && to !== undefined && ownerOf(issue.targets) !== ownerOf(destination.targets)) {
        return yield* new GraphqlClassifyError({
          reason: "cross-owner",
          message: `transferIssue moves ${from}#${issue.targets.pr ?? "?"} to ${to}, a repo of another owner; GitHub transfers issues only between repos of one owner`,
        })
      }
      return [issue, destination].map((scope) => ({ ...writeOther(field), ...scope }))
    }),
}

const issueOrPr = { Issue: "issue.edit", PullRequest: "pr.edit" } as const
const lockable = { Discussion: "issue.edit", ...issueOrPr } as const

export const mutationRules: Readonly<Record<string, MutationRule>> = {
  // Pull requests
  createPullRequest: withChatops(createPullRequest, "PR body"),
  updatePullRequest: withChatops(updatePullRequest, "PR body"),
  closePullRequest: onNode("pr.close", "pullRequestId", pullRequestTypes),
  reopenPullRequest: onNode("pr.reopen", "pullRequestId", pullRequestTypes),
  markPullRequestReadyForReview: onNode("pr.edit", "pullRequestId", pullRequestTypes),
  convertPullRequestToDraft: onNode("pr.edit", "pullRequestId", pullRequestTypes),
  archivePullRequest: onNode("pr.edit", "pullRequestId", pullRequestTypes),
  unarchivePullRequest: onNode("pr.edit", "pullRequestId", pullRequestTypes),
  requestReviews: withBots("review request", onNode("pr.edit", "pullRequestId", pullRequestTypes)),
  requestReviewsByLogin: withBots("review request", onNode("pr.edit", "pullRequestId", pullRequestTypes)),
  rerequestReviews: withBots("review request", onNode("pr.edit", "pullRequestId", pullRequestTypes)),
  disablePullRequestAutoMerge: onNode("pr.edit", "pullRequestId", pullRequestTypes),
  dequeuePullRequest: onNode("pr.edit", "id", pullRequestTypes),
  updatePullRequestBranch: onNode("pr.update_branch", "pullRequestId", pullRequestTypes),
  mergePullRequest: merge("pr.merge"),
  enablePullRequestAutoMerge: merge("pr.auto_merge"),
  enqueuePullRequest: merge("pr.auto_merge"),
  revertPullRequest: withChatops(revertPullRequest, "PR body"),

  // Reviews
  addPullRequestReview: withChatops(addReview, "review body"),
  submitPullRequestReview: withChatops(submitReview, "review body"),
  dismissPullRequestReview: onReview("review.dismiss"),
  // Only a pending review can be deleted per GitHub's docs; read as a dismissal in case a submitted one can.
  deletePullRequestReview: onReview("review.dismiss"),
  updatePullRequestReview: withChatops(onNode("comment.edit", "pullRequestReviewId", ["PullRequestReview"]), "review body"),
  addPullRequestReviewComment: withChatops({
    actions: ["review.comment"],
    classify: (input) =>
      (get(input, "pullRequestReviewId") === undefined
        ? repoAt(input, "pullRequestId", pullRequestTypes)
        : repoAt(input, "pullRequestReviewId", ["PullRequestReview"])
      ).pipe(Effect.map((s) => [act("review.comment", s)])),
  }, "review comment"),
  addPullRequestReviewThread: withChatops({
    actions: ["review.comment"],
    classify: (input) =>
      (get(input, "pullRequestReviewId") === undefined
        ? repoAt(input, "pullRequestId", pullRequestTypes)
        : repoAt(input, "pullRequestReviewId", ["PullRequestReview"])
      ).pipe(Effect.map((s) => [act("review.comment", s)])),
  }, "review comment"),
  addPullRequestReviewThreadReply: withChatops(
    onNode("review.comment", "pullRequestReviewThreadId", ["PullRequestReviewThread"]),
    "review comment",
  ),
  updatePullRequestReviewComment: withChatops(
    onNode("comment.edit", "pullRequestReviewCommentId", ["PullRequestReviewComment"]),
    "review comment",
  ),
  deletePullRequestReviewComment: onCommentDelete("id", ["PullRequestReviewComment"], "delete"),
  resolveReviewThread: onNode("review.resolve_thread", "threadId", ["PullRequestReviewThread"]),
  unresolveReviewThread: onNode("review.resolve_thread", "threadId", ["PullRequestReviewThread"]),

  // Comments
  addComment: withChatops(onNode("comment.create", "subjectId", ["Issue", "PullRequest"]), "comment"),
  updateIssueComment: withChatops(onNode("comment.edit", "id", ["IssueComment"]), "comment"),
  deleteIssueComment: onCommentDelete("id", ["IssueComment"], "delete"),
  pinIssueComment: onNode("comment.edit", "issueCommentId", ["IssueComment"]),
  unpinIssueComment: onNode("comment.edit", "issueCommentId", ["IssueComment"]),
  addDiscussionComment: withChatops(onNode("comment.create", "discussionId", ["Discussion"]), "comment", true),
  updateDiscussionComment: withChatops(onNode("comment.edit", "commentId", ["DiscussionComment"]), "comment", true),
  deleteDiscussionComment: onCommentDelete("id", ["DiscussionComment"], "delete"),
  markDiscussionCommentAsAnswer: onNode("comment.edit", "id", ["DiscussionComment"]),
  unmarkDiscussionCommentAsAnswer: onNode("comment.edit", "id", ["DiscussionComment"]),
  // Hiding a comment removes it from view like a delete, though it can be undone (`kind: "minimize"`).
  minimizeComment: onCommentDelete("subjectId", minimizableTypes, "minimize"),
  unminimizeComment: onNode("comment.edit", "subjectId", minimizableTypes),

  // Reactions and votes
  addReaction: onNode("reaction", "subjectId", reactableTypes),
  removeReaction: onNode("reaction", "subjectId", reactableTypes),
  addUpvote: onNode("reaction", "subjectId", ["Discussion", "DiscussionComment"]),
  removeUpvote: onNode("reaction", "subjectId", ["Discussion", "DiscussionComment"]),
  addDiscussionPollVote: fixed("reaction"),

  // Issues
  createIssue: withChatops(withBots("assign", createIssue, "issue body"), "issue body", true),
  updateIssue: withChatops(withBots("assign", updateIssue, "issue body"), "issue body", true),
  closeIssue: onNode("issue.close", "issueId", issueTypes),
  reopenIssue: onNode("issue.close", "issueId", issueTypes),
  deleteIssue: onNode("issue.delete", "issueId", issueTypes),
  pinIssue: onNode("issue.edit", "issueId", issueTypes),
  unpinIssue: onNode("issue.edit", "issueId", issueTypes),
  addSubIssue: onNode("issue.edit", "issueId", issueTypes),
  removeSubIssue: onNode("issue.edit", "issueId", issueTypes),
  reprioritizeSubIssue: onNode("issue.edit", "issueId", issueTypes),
  addBlockedBy: onNode("issue.edit", "issueId", issueTypes),
  removeBlockedBy: onNode("issue.edit", "issueId", issueTypes),
  addRelatesTo: onNode("issue.edit", "issueId", issueTypes),
  removeRelatesTo: onNode("issue.edit", "issueId", issueTypes),
  addCloseIssueReferences: onNode("issue.edit", "issueId", issueTypes),
  removeCloseIssueReferences: onNode("issue.edit", "issueId", issueTypes),
  updateIssueIssueType: onNode("issue.edit", "issueId", issueTypes),
  createIssueFieldValue: onNode("issue.edit", "issueId", issueTypes),
  updateIssueFieldValue: onNode("issue.edit", "issueId", issueTypes),
  deleteIssueFieldValue: onNode("issue.edit", "issueId", issueTypes),
  setIssueFieldValue: onNode("issue.edit", "issueId", issueTypes),
  unmarkIssueAsDuplicate: onNode("issue.edit", "duplicateId", ["Issue", "PullRequest"]),
  rejectPendingIssueSuggestions: onNode("issue.edit", "issueId", issueTypes),
  applyPendingIssueSuggestions: applySuggestions,
  convertProjectV2DraftIssueItemToIssue: onRepo("issue.create"),
  lockLockable: byType("lockableId", lockable, "issue.edit"),
  unlockLockable: byType("lockableId", lockable, "issue.edit"),
  addAssigneesToAssignable: withBots("assign", byType("assignableId", issueOrPr, "issue.edit")),
  removeAssigneesFromAssignable: byType("assignableId", issueOrPr, "issue.edit"),
  replaceActorsForAssignable: withBots("assign", byType("assignableId", issueOrPr, "issue.edit")),
  transferIssue,

  // Labels
  addLabelsToLabelable: addLabels,
  removeLabelsFromLabelable: removeLabels,
  clearLabelsFromLabelable: clearLabels,
  createLabel: labelManage("repositoryId", ["Repository"], "name"),
  updateLabel,
  deleteLabel: labelManage("id", ["Label"]),

  // Refs and commits (D20)
  createRef,
  updateRef,
  updateRefs,
  deleteRef,
  createCommitOnBranch,
  mergeBranch,
  createLinkedBranch,

  // Checks and runs
  createCheckRun: checkRun,
  updateCheckRun: checkRun,
  createCheckSuite: checkRun,
  // A check suite names no workflow run scro can look up (D123): `event` stays unresolved, so it denies.
  rerequestCheckSuite: {
    actions: ["workflow.rerun"],
    classify: (input) =>
      repoAt(input, "repositoryId", ["Repository"]).pipe(
        Effect.map((s) => [act("workflow.rerun", extend(s, {}, ["event"]))]),
      ),
  },

  // Deployments and environments
  createDeployment: deployment("repositoryId", ["Repository"]),
  createDeploymentStatus: deployment("deploymentId", ["Deployment"]),
  approveDeployments: reviewDeployments,
  rejectDeployments: reviewDeployments,
  createEnvironment: onRepo("repo.admin"),
  updateEnvironment: onNode("repo.admin", "environmentId", ["Environment"]),
  deleteEnvironment: onNode("repo.admin", "id", ["Environment"]),
  pinEnvironment: onNode("repo.admin", "environmentId", ["Environment"]),
  reorderEnvironment: onNode("repo.admin", "environmentId", ["Environment"]),

  // Protection
  createBranchProtectionRule: onRepo("repo.protection"),
  updateBranchProtectionRule: onNode("repo.protection", "branchProtectionRuleId", ["BranchProtectionRule"]),
  deleteBranchProtectionRule: onNode("repo.protection", "branchProtectionRuleId", ["BranchProtectionRule"]),
  createRepositoryRuleset: ruleset("sourceId", ["Repository", "Organization", "Enterprise"]),
  updateRepositoryRuleset: ruleset("repositoryRulesetId", ["RepositoryRuleset"]),
  deleteRepositoryRuleset: ruleset("repositoryRulesetId", ["RepositoryRuleset"]),

  // Repo settings and admin
  createRepository: createRepository("ownerId"),
  cloneTemplateRepository: createRepository("ownerId"),
  updateRepository: onRepo("repo.settings"),
  archiveRepository: onRepo("repo.settings"),
  unarchiveRepository: onRepo("repo.settings"),
  updateTopics: onRepo("repo.settings"),
  acceptTopicSuggestion: onRepo("repo.settings"),
  declineTopicSuggestion: onRepo("repo.settings"),
  setRepositoryInteractionLimit: onRepo("repo.settings"),
  updateRepositoryWebCommitSignoffSetting: onRepo("repo.settings"),
  setRepositoryCustomPropertyValues: onRepo("repo.settings"),
  addPullRequestCreationCapBypassUsers: onRepo("repo.settings"),
  removePullRequestCreationCapBypassUsers: onRepo("repo.settings"),
  updateCheckSuitePreferences: onRepo("repo.settings"),
  dismissRepositoryVulnerabilityAlert: onNode("repo.admin", "repositoryVulnerabilityAlertId", [
    "RepositoryVulnerabilityAlert",
  ]),

  // Locked: access grants (D24, D47)
  updateTeamsRepository: fixed("access.invite"),
  updateProjectV2Collaborators: fixed("access.invite"),
  addEnterpriseOrganizationMember: fixed("access.invite"),
  inviteEnterpriseAdmin: fixed("access.invite"),
  inviteEnterpriseMember: fixed("access.invite"),
  updateEnterpriseAdministratorRole: fixed("access.invite"),
  grantMigratorRole: fixed("access.invite"),
  grantEnterpriseOrganizationsMigratorRole: fixed("access.invite"),
  transferEnterpriseOrganization: fixed("access.invite"),
  createAttributionInvitation: fixed("access.invite"),

  // Locked: credentials (D24, D47)
  regenerateEnterpriseIdentityProviderRecoveryCodes: fixed("credential.write"),
  setEnterpriseIdentityProvider: fixed("credential.write"),

  // Organization and enterprise administration
  abortQueuedMigrations: fixed("org.admin"),
  abortRepositoryMigration: fixed("org.admin"),
  acceptEnterpriseAdministratorInvitation: fixed("org.admin"),
  acceptEnterpriseMemberInvitation: fixed("org.admin"),
  accessUserNamespaceRepository: fixed("org.admin"),
  addEnterpriseSupportEntitlement: fixed("org.admin"),
  addVerifiableDomain: fixed("org.admin"),
  approveVerifiableDomain: fixed("org.admin"),
  cancelEnterpriseAdminInvitation: fixed("org.admin"),
  cancelEnterpriseMemberInvitation: fixed("org.admin"),
  createEnterpriseOrganization: fixed("org.admin"),
  createIpAllowListEntry: fixed("org.admin"),
  createIssueField: fixed("org.admin"),
  createIssueType: fixed("org.admin"),
  createMigrationSource: fixed("org.admin"),
  createRepositoryCustomProperty: fixed("org.admin"),
  deleteIpAllowListEntry: fixed("org.admin"),
  deleteIssueField: fixed("org.admin"),
  deleteIssueType: fixed("org.admin"),
  deleteRepositoryCustomProperty: fixed("org.admin"),
  deleteVerifiableDomain: fixed("org.admin"),
  promoteRepositoryCustomProperty: fixed("org.admin"),
  regenerateVerifiableDomainToken: fixed("org.admin"),
  removeEnterpriseAdmin: fixed("org.admin"),
  removeEnterpriseIdentityProvider: fixed("org.admin"),
  removeEnterpriseMember: fixed("org.admin"),
  removeEnterpriseOrganization: fixed("org.admin"),
  removeEnterpriseSupportEntitlement: fixed("org.admin"),
  removeOutsideCollaborator: fixed("org.admin"),
  revokeEnterpriseOrganizationsMigratorRole: fixed("org.admin"),
  revokeMigratorRole: fixed("org.admin"),
  setOrganizationInteractionLimit: fixed("org.admin"),
  startOrganizationMigration: fixed("org.admin"),
  startRepositoryMigration: fixed("org.admin"),
  updateEnterpriseAllowPrivateRepositoryForkingSetting: fixed("org.admin"),
  updateEnterpriseDefaultRepositoryPermissionSetting: fixed("org.admin"),
  updateEnterpriseDeployKeySetting: fixed("org.admin"),
  updateEnterpriseMembersCanChangeRepositoryVisibilitySetting: fixed("org.admin"),
  updateEnterpriseMembersCanCreateRepositoriesSetting: fixed("org.admin"),
  updateEnterpriseMembersCanDeleteIssuesSetting: fixed("org.admin"),
  updateEnterpriseMembersCanDeleteRepositoriesSetting: fixed("org.admin"),
  updateEnterpriseMembersCanInviteCollaboratorsSetting: fixed("org.admin"),
  updateEnterpriseMembersCanMakePurchasesSetting: fixed("org.admin"),
  updateEnterpriseMembersCanUpdateProtectedBranchesSetting: fixed("org.admin"),
  updateEnterpriseMembersCanViewDependencyInsightsSetting: fixed("org.admin"),
  updateEnterpriseOrganizationProjectsSetting: fixed("org.admin"),
  updateEnterpriseOwnerOrganizationRole: fixed("org.admin"),
  updateEnterpriseProfile: fixed("org.admin"),
  updateEnterpriseRepositoryProjectsSetting: fixed("org.admin"),
  updateEnterpriseTwoFactorAuthenticationDisallowedMethodsSetting: fixed("org.admin"),
  updateEnterpriseTwoFactorAuthenticationRequiredSetting: fixed("org.admin"),
  updateIpAllowListEnabledSetting: fixed("org.admin"),
  updateIpAllowListEntry: fixed("org.admin"),
  updateIpAllowListForInstalledAppsEnabledSetting: fixed("org.admin"),
  updateIpAllowListUserLevelEnforcementEnabledSetting: fixed("org.admin"),
  updateIssueField: fixed("org.admin"),
  updateIssueType: fixed("org.admin"),
  updateNotificationRestrictionSetting: fixed("org.admin"),
  updateOrganizationAllowPrivateRepositoryForkingSetting: fixed("org.admin"),
  updateOrganizationWebCommitSignoffSetting: fixed("org.admin"),
  updateRepositoryCustomProperty: fixed("org.admin"),
  updateTeamReviewAssignment: fixed("org.admin"),
  verifyVerifiableDomain: fixed("org.admin"),

  // The person's own account
  addStar: fixed("account.activity"),
  removeStar: fixed("account.activity"),
  updateSubscription: fixed("account.activity"),
  markFileAsViewed: fixed("account.activity"),
  unmarkFileAsViewed: fixed("account.activity"),
  createUserList: fixed("account.activity"),
  updateUserList: fixed("account.activity"),
  deleteUserList: fixed("account.activity"),
  updateUserListsForItem: fixed("account.activity"),
  changeUserStatus: fixed("account.write"),
  followUser: fixed("account.write"),
  unfollowUser: fixed("account.write"),
  followOrganization: fixed("account.write"),
  unfollowOrganization: fixed("account.write"),
  setUserInteractionLimit: fixed("account.write"),
}

const projects = "Projects hold planning data; no code, review, label or access effect."
const sponsors = "Sponsorships move money; ask every time, never granted."
const discussions = "Discussions have no action yet; their comments and labels do."

/** Mutation fields that stay `write.other:{fieldName}` on purpose, with the reason. */
export const writeOtherMutations: Readonly<Record<string, string>> = {
  addProjectCard: projects,
  addProjectColumn: projects,
  addProjectV2DraftIssue: projects,
  addProjectV2ItemById: projects,
  archiveProjectV2Item: projects,
  clearProjectV2ItemFieldValue: projects,
  cloneProject: projects,
  convertProjectCardNoteToIssue: projects,
  copyProjectV2: projects,
  createProject: projects,
  createProjectV2: projects,
  createProjectV2Field: projects,
  createProjectV2IssueField: projects,
  createProjectV2StatusUpdate: projects,
  createProjectV2View: projects,
  deleteProject: projects,
  deleteProjectCard: projects,
  deleteProjectColumn: projects,
  deleteProjectV2: projects,
  deleteProjectV2Field: projects,
  deleteProjectV2Item: projects,
  deleteProjectV2StatusUpdate: projects,
  deleteProjectV2View: projects,
  deleteProjectV2Workflow: projects,
  importProject: projects,
  linkProjectV2ToRepository: projects,
  linkProjectV2ToTeam: projects,
  linkRepositoryToProject: projects,
  markProjectV2AsTemplate: projects,
  moveProjectCard: projects,
  moveProjectColumn: projects,
  unarchiveProjectV2Item: projects,
  unlinkProjectV2FromRepository: projects,
  unlinkProjectV2FromTeam: projects,
  unlinkRepositoryFromProject: projects,
  unmarkProjectV2AsTemplate: projects,
  updateProject: projects,
  updateProjectCard: projects,
  updateProjectColumn: projects,
  updateProjectV2: projects,
  updateProjectV2DraftIssue: projects,
  updateProjectV2Field: projects,
  updateProjectV2ItemFieldValue: projects,
  updateProjectV2ItemPosition: projects,
  updateProjectV2StatusUpdate: projects,
  updateProjectV2View: projects,
  cancelSponsorship: sponsors,
  createSponsorsListing: sponsors,
  createSponsorsTier: sponsors,
  createSponsorship: sponsors,
  createSponsorships: sponsors,
  publishSponsorsTier: sponsors,
  retireSponsorsTier: sponsors,
  updatePatreonSponsorability: sponsors,
  updateSponsorshipPreferences: sponsors,
  createDiscussion: discussions,
  updateDiscussion: discussions,
  deleteDiscussion: discussions,
  closeDiscussion: discussions,
  reopenDiscussion: discussions,
  deleteDeployment: "Deletes an inactive deployment record; no environment or code effect.",
  deletePackageVersion: "Deletes a package version; no action covers packages yet.",
  deleteLinkedBranch: "Unlinks a branch from an issue; the branch itself stays.",
}
