/**
 * Helpers the REST and git classifiers share: build classified actions, read
 * body fields strictly, and fill targets through the resolver. A failed lookup
 * leaves its target in `unresolved`, which the evaluator denies.
 */
import { Effect, Result } from "effect"
import type { ActionName } from "../actions"
import type { BotText, ClassifiedAction, RepoName, TargetKey, Targets } from "../classified-action"
import { fold } from "../../fold"
import { botCommandIn, type ChatopsCommand, chatopsCommandsIn, chatopsLongerWord } from "../policy"
import { Resolver, type ResolverError } from "../resolver"
import { ChatopsCommands } from "./chatops"
import { ClassifyError, denied } from "./error"
import { isJsonObject, type JsonObject, type JsonValue } from "./json"

export type Classification = Effect.Effect<ReadonlyArray<ClassifiedAction>, ClassifyError, Resolver>

export const act = (
  action: ActionName,
  targets: Targets,
  unresolved: ReadonlyArray<TargetKey> = [],
): ClassifiedAction => ({ action, targets, unresolved })

export const writeOther = (operation: string, targets: Targets): ClassifiedAction => ({
  action: "write.other",
  operation,
  targets,
  unresolved: [],
})

/**
 * The body as an object whose `fields` are spelled exactly. An empty body reads
 * as `{}`. A key that equals a field only ignoring case is denied, so a field
 * GitHub might read under another spelling cannot hide from the classifier.
 */
export const objectBody = (
  body: JsonValue | undefined,
  fields: ReadonlyArray<string>,
): Result.Result<JsonObject, ClassifyError> => {
  if (body === undefined) return Result.succeed({})
  if (!isJsonObject(body)) return Result.fail(denied("bad-body", "expected a JSON object body"))
  for (const key of Object.keys(body)) {
    const folded = fold(key)
    if (fields.some((f) => fold(f) === folded && f !== key)) {
      return Result.fail(denied("field-case", "a body field is spelled in a case GitHub may not read"))
    }
  }
  return Result.succeed(body)
}

const wrongType = (field: string, type: string): ClassifyError =>
  denied("bad-field", `body field ${field} must be ${type}`)

export const optionalString = (
  body: JsonObject,
  field: string,
): Result.Result<string | undefined, ClassifyError> => {
  const value = body[field]
  if (value === undefined) return Result.succeed(undefined)
  return typeof value === "string" ? Result.succeed(value) : Result.fail(wrongType(field, "a string"))
}

export const requiredString = (body: JsonObject, field: string): Result.Result<string, ClassifyError> =>
  Result.flatMap(optionalString(body, field), (value) =>
    value === undefined
      ? Result.fail(denied("missing-field", `body field ${field} is required`))
      : Result.succeed(value),
  )

export const optionalBoolean = (
  body: JsonObject,
  field: string,
): Result.Result<boolean | undefined, ClassifyError> => {
  const value = body[field]
  if (value === undefined) return Result.succeed(undefined)
  return typeof value === "boolean" ? Result.succeed(value) : Result.fail(wrongType(field, "a boolean"))
}

/** A 40-hex SHA, lower-cased; `undefined` when not one. */
export const commitSha = (value: string | undefined): string | undefined =>
  value !== undefined && /^[0-9a-fA-F]{40}$/.test(value) ? value.toLowerCase() : undefined

/**
 * `targets` plus the repo's default branch when the lookup answers. The default
 * branch is context, not the action's target (D84): without it, a rule on
 * `~DEFAULT_BRANCH` makes the evaluator deny.
 */
export const withDefaultBranch = (
  action: ActionName,
  targets: Targets & { readonly repo: RepoName },
): Effect.Effect<ClassifiedAction, never, Resolver> =>
  Effect.gen(function* () {
    const resolver = yield* Resolver
    const branch = yield* Effect.result(resolver.defaultBranch(targets.repo))
    return Result.isSuccess(branch)
      ? act(action, { ...targets, defaultBranch: branch.success })
      : act(action, targets)
  })

/** The token's user as the owner, or `owner` unresolved. */
export const viewerOwner = (
  action: ActionName,
): Effect.Effect<ClassifiedAction, never, Resolver> =>
  Effect.gen(function* () {
    const resolver = yield* Resolver
    const viewer = yield* Effect.result(resolver.viewer())
    return Result.isSuccess(viewer) ? act(action, { owner: viewer.success }) : act(action, {}, ["owner"])
  })

/** `targets` plus the PR's base (and head when `withHead`), or `base` unresolved. */
export const withPullBase = (
  action: ActionName,
  targets: Targets & { readonly repo: RepoName },
  withHead = false,
): Effect.Effect<ClassifiedAction, never, Resolver> =>
  Effect.gen(function* () {
    if (targets.pr === undefined) return act(action, targets, ["base"])
    const resolver = yield* Resolver
    const pr = yield* Effect.result(resolver.pullRequest(targets.repo, targets.pr))
    if (Result.isFailure(pr)) return act(action, targets, ["base"])
    return act(action, {
      ...targets,
      base: pr.success.base,
      ...(withHead && targets.headSha === undefined ? { headSha: pr.success.headSha } : {}),
    })
  })

/**
 * D18: the head a merge pins must be the PR's head now. GitHub refuses a merge
 * of any other head, and the approval page shows the head the PR had, so a PR
 * whose head moved is denied, when the agent asks and again at the re-check.
 * A failed lookup is left to `withPullBase`, which then leaves `base`
 * unresolved.
 */
export const pinnedHeadIsCurrent = (
  repo: RepoName,
  pr: number | undefined,
  headSha: string,
): Effect.Effect<void, ClassifyError, Resolver> =>
  Effect.gen(function* () {
    if (pr === undefined) return
    const current = yield* Effect.result((yield* Resolver).pullRequest(repo, pr))
    if (Result.isFailure(current) || current.success.headSha === headSha) return
    return yield* denied(
      "head-moved",
      `the merge pins head ${headSha}, but ${repo}#${pr} has head ${current.success.headSha} now. Pin the current head to ask again.`,
    )
  })

/** Actions whose conditions read a PR's base, which chatops actions resolve. */
const needsBase: ReadonlyArray<ActionName> = ["pr.merge", "pr.auto_merge", "review.approve"]

/** A text the request posts, named for the approval page; none when the request sets no text. */
export const posted = (where: string, text: string | undefined): BotText | undefined =>
  text === undefined ? undefined : { where, text }

/**
 * Whether a `pullRequest` lookup proved the target exists as a non-PR (an
 * issue) rather than failing on a missing repo or an unavailable lookup.
 */
export const isConfirmedNonPr = (error: ResolverError): boolean =>
  error.reason === "not-found" && error.detail === "no such pull request"

/** Targets for a PR-only chatops command on a confirmed non-PR surface (C-chatops-issue-scope). */
export const nonPrBotTargets = (targets: Targets, command: string): Targets => {
  const { command: _, ...rest } = targets
  return { ...rest, bot: command }
}

/**
 * The actions a comment, issue or PR body triggers through chatops commands
 * (D25, D68), each with the `command` that triggers it and the text as a bot
 * text. A merge a bot performs cannot pin the head SHA (D18); the action
 * carries the head the resolver reports so the approval shows what the person
 * approved (D88), and the bot merges whatever head exists when it runs.
 *
 * `base` is the base the request itself gives the PR (opening or retargeting
 * it): the bot runs after the request, against that base. On a confirmed
 * non-PR (`nonPr` or a `pullRequest` lookup returning `no such pull request`),
 * a PR-only command emits `bot.invoke` with no `command` target and no base
 * lookup (C-chatops-issue-scope). Otherwise a failed lookup leaves `base`
 * unresolved.
 */
export const chatops = (
  text: BotText | undefined,
  targets: Targets,
  base?: string,
  nonPr = false,
): Effect.Effect<ReadonlyArray<ClassifiedAction>, never, Resolver> =>
  Effect.gen(function* () {
    if (text === undefined) return []
    const triggered = chatopsCommandsIn(yield* ChatopsCommands, text.text, targets.repo)
    return yield* Effect.forEach(triggered, (command) =>
      Effect.map(commandAction(command, text.text, targets, base, nonPr), (action) =>
        withLongerWord({ ...action, botTexts: [text] }, chatopsLongerWord(command, text.text, targets.repo)),
      ),
    )
  })

/** `action` with `longerWord` (`ClassifiedAction`), when `word` is one and the action is a bot's. */
export const withLongerWord = (action: ClassifiedAction, word: string | undefined): ClassifiedAction =>
  word === undefined || (action.targets.command === undefined && action.targets.bot === undefined)
    ? action
    : { ...action, longerWord: word }

/**
 * A `bot.invoke`'s targets (persona-03 §4): `bot`, the chatops command that
 * names the bot, and `command`, what `texts` tell it when they are nothing
 * but its mention and a command, or `how` for an account the request names.
 */
export const botTargets = (targets: Targets, bot: string, said: { readonly texts: ReadonlyArray<string> } | { readonly how: string }): Targets => {
  const { command: _, ...rest } = targets
  const command = "how" in said ? said.how : botCommandIn(bot, said.texts)
  return { ...rest, bot, ...(command === undefined ? {} : { command }) }
}

/**
 * A bot invocation without its `command`, which free text the request gives
 * the bot takes away: no rule for one command may let that text through (D277).
 */
export const toldFreely = (action: ClassifiedAction): ClassifiedAction => {
  if (action.action !== "bot.invoke") return action
  const { command: _, ...targets } = action.targets
  return { ...action, targets }
}

/** Whether an agent assignment tells the agent more than to start: instructions, a custom agent, a model. */
export const assignmentTells = (assignment: JsonValue | undefined): boolean =>
  assignment !== undefined && assignment !== null && !(isJsonObject(assignment) && Object.keys(assignment).length === 0)

/** The action a chatops command found in `body` triggers, without bot texts. */
const commandAction = (
  { command, action }: ChatopsCommand,
  body: string,
  targets: Targets,
  base?: string,
  nonPr = false,
): Effect.Effect<ClassifiedAction, never, Resolver> => {
  if (action === "bot.invoke") return Effect.succeed(act(action, botTargets(targets, command, { texts: [body] })))
  const scoped = { ...targets, command }
  if (!needsBase.includes(action)) return Effect.succeed(act(action, scoped))
  if (nonPr) return Effect.succeed(act("bot.invoke", nonPrBotTargets(targets, command)))
  if (base !== undefined) return Effect.succeed(act(action, { ...scoped, base }))
  const repo = targets.repo
  const prNumber = targets.pr
  if (repo === undefined || prNumber === undefined) return Effect.succeed(act(action, scoped, ["base"]))
  return Effect.gen(function* () {
    const pr = yield* Effect.result((yield* Resolver).pullRequest(repo, prNumber))
    if (Result.isFailure(pr)) {
      return isConfirmedNonPr(pr.failure)
        ? act("bot.invoke", nonPrBotTargets(targets, command))
        : act(action, scoped, ["base"])
    }
    return act(action, {
      ...scoped,
      base: pr.success.base,
      ...(action !== "review.approve" && targets.headSha === undefined ? { headSha: pr.success.headSha } : {}),
    })
  })
}

/** The chatops actions `body` triggers, without bot texts. */
const commandsIn = (body: string, targets: Targets): Effect.Effect<ReadonlyArray<ClassifiedAction>, never, Resolver> =>
  Effect.gen(function* () {
    return yield* Effect.forEach(chatopsCommandsIn(yield* ChatopsCommands, body, targets.repo), (command) =>
      commandAction(command, body, targets),
    )
  })

/** Whether `login` is a GitHub App's account, `name[bot]`. */
export const isAppLogin = (login: string): boolean => fold(login).endsWith("[bot]")

/** An account a request assigns an issue or PR to, or asks for a review. */
export interface NamedAccount {
  readonly login: string
  /** The request names it as a bot (GraphQL `botLogins`). */
  readonly bot?: boolean
}

/**
 * The actions bots perform when a request assigns them an issue or PR or asks
 * for their review (spar-07 H5). An account reads as the text `@login`, so it
 * is classified as each chatops command that text carries (`@copilot` for
 * `Copilot` and `copilot-swe-agent`); a GitHub App's account or one the
 * request names as a bot, if it carries none, is `bot.invoke`. Each action's
 * `command` says what the request does with the account (`assign Copilot`),
 * so no grant covers it (D157). `reads` is the issue or PR body the request
 * sets, which the bot reads; without it the approval page looks the issue up.
 */
export const accountActions = (
  how: "assign" | "review request",
  accounts: ReadonlyArray<NamedAccount>,
  targets: Targets,
  reads?: BotText,
): Effect.Effect<ReadonlyArray<ClassifiedAction>, never, Resolver> =>
  Effect.gen(function* () {
    const out: Array<ClassifiedAction> = []
    const read = reads === undefined ? {} : { botTexts: [reads] }
    for (const { login, bot } of accounts) {
      const command = `${how} ${login}`
      const triggered = yield* commandsIn(`@${login}`, targets)
      if (triggered.length > 0) {
        out.push(
          ...triggered.map((action) => ({
            ...action,
            targets:
              action.action === "bot.invoke"
                ? botTargets(action.targets, action.targets.bot ?? `@${login}`, { how })
                : { ...action.targets, command },
            ...read,
          })),
        )
      } else if (bot === true || isAppLogin(login)) {
        out.push({ ...act("bot.invoke", botTargets(targets, `@${login}`, { how })), ...read })
      }
    }
    return out
  })
