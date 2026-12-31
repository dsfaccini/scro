// Edits to a draft on the policy page. Each returns the new draft, or why the
// edit makes an invalid policy, so the page can refuse it before review.
import {
  applicableEdits,
  applyEdits,
  type ChatopsCommand,
  type ChatopsFinding,
  chatopsKey,
  chatopsWordReposOf,
  type CredentialOwner,
  type Mode,
  Policy,
  type PolicyEdit,
  RepoName,
  Rule,
  type Targets,
} from "@scro/core/github"
import { grantDurationsChange, maxGrantCapMinutes, maxGrantDurations } from "@scro/core"
import { Result, Schema } from "effect"
import { parseDurationInput } from "./duration"

export type DraftResult = Result.Result<Policy, string>

const validate = (draft: unknown): DraftResult =>
  Result.mapError(Schema.decodeUnknownResult(Policy)(draft), (error) => error.message)

export const editDraft = (draft: Policy, edit: PolicyEdit): DraftResult =>
  Result.mapError(applyEdits(draft, [edit]), (conflict) => conflict.message)

export const setRuleMode = (draft: Policy, index: number, mode: Mode): DraftResult =>
  validate({ ...draft, rules: draft.rules.map((rule, i) => (i === index ? { ...rule, mode } : rule)) })

export const removeRule = (draft: Policy, index: number): DraftResult =>
  validate({ ...draft, rules: draft.rules.filter((_, i) => i !== index) })

/** The draft with the rule at `index` replaced by `rules`, in its place. */
export const replaceRule = (draft: Policy, index: number, rules: ReadonlyArray<Rule>): DraftResult =>
  validate({ ...draft, rules: draft.rules.flatMap((rule, i) => (i === index ? rules : [rule])) })

/** The draft with `credentials` as its credential map; an empty map leaves the field out. */
const withCredentials = (draft: Policy, credentials: ReadonlyArray<CredentialOwner>): DraftResult => {
  const { credentials: _, ...rest } = draft
  return validate(credentials.length === 0 ? rest : { ...rest, credentials })
}

/** Maps `credential` to `owner`, replacing what either was mapped to. Both are lower-cased. */
export const mapCredential = (draft: Policy, credential: string, owner: string): DraftResult => {
  const id = credential.trim().toLowerCase()
  const login = owner.trim().replace(/^@/, "").toLowerCase()
  return withCredentials(draft, [
    ...(draft.credentials ?? []).filter((c) => c.credential !== id && c.owner !== login),
    { credential: id, owner: login },
  ])
}

export const unmapCredential = (draft: Policy, credential: string): DraftResult =>
  withCredentials(
    draft,
    (draft.credentials ?? []).filter((c) => c.credential !== credential),
  )

/** Names the read credential, or clears it with `""`. */
export const setReadCredential = (draft: Policy, credential: string): DraftResult => {
  const { readCredential: _, ...rest } = draft
  const id = credential.trim().toLowerCase()
  return validate(id === "" ? rest : { ...rest, readCredential: id })
}

/**
 * Offers the grant durations typed in `text`, such as `30 min, 2 h`, in
 * ascending order and each once; empty text, or the defaults typed out, offers
 * the defaults.
 */
export const setGrantDurations = (draft: Policy, text: string): DraftResult => {
  const { grantDurations: _, ...rest } = draft
  if (text.trim() === "") return validate(rest)
  const minutes = new Set<number>()
  for (const part of text.split(",")) {
    // A bare number would read as hours.
    const parsed = /[a-z]/i.test(part) ? parseDurationInput(part, maxGrantCapMinutes, { allowClock: false }) : undefined
    if (parsed === undefined || parsed._tag === "Empty") return Result.fail("Give each time a unit, such as 30 min, 2 h.")
    if (parsed._tag === "Refused") return Result.fail(parsed.error)
    minutes.add(parsed.minutes)
  }
  if (minutes.size > maxGrantDurations) return Result.fail(`Give at most ${maxGrantDurations} times.`)
  const next = { ...rest, grantDurations: [...minutes].sort((a, b) => a - b) }
  return validate(grantDurationsChange({}, next) === undefined ? rest : next)
}

const withChatopsWordRepos = (entry: ChatopsCommand, wordRepos: ReadonlyArray<RepoName>): ChatopsCommand => {
  const { wordRepos: _dropped, ...rest } = entry
  return wordRepos.length === 0 ? rest : { ...rest, wordRepos }
}

/** Adds `repo` to `command`'s per-repo whole-word scope (owner-only draft edit, C-chatops-word-repos). */
export const addChatopsWordRepo = (draft: Policy, command: string, repo: string): DraftResult => {
  const parsed = Schema.decodeUnknownResult(RepoName)(repo.trim().toLowerCase())
  if (Result.isFailure(parsed)) return Result.fail("Name the repo as owner/name.")
  const key = chatopsKey(command)
  const index = draft.chatops.findIndex((c) => chatopsKey(c.command) === key)
  const known = draft.chatops[index]
  if (known === undefined) return Result.fail(`chatops command ${key} is not in the policy`)
  const current = chatopsWordReposOf(known)
  if (current.includes(parsed.success)) return Result.fail(`${known.command} already matches as a whole word in ${parsed.success}`)
  const next = [...current, parsed.success].sort()
  return validate({ ...draft, chatops: draft.chatops.with(index, withChatopsWordRepos(known, next)) })
}

/** Removes `repo` from `command`'s per-repo whole-word scope, tightening that repo back to `match`. */
export const removeChatopsWordRepo = (draft: Policy, command: string, repo: RepoName): DraftResult => {
  const key = chatopsKey(command)
  const index = draft.chatops.findIndex((c) => chatopsKey(c.command) === key)
  const known = draft.chatops[index]
  if (known === undefined) return Result.fail(`chatops command ${key} is not in the policy`)
  const current = chatopsWordReposOf(known)
  if (!current.includes(repo)) return Result.fail(`${known.command} is not scoped to ${repo}`)
  const next = current.filter((r) => r !== repo)
  return validate({ ...draft, chatops: draft.chatops.with(index, withChatopsWordRepos(known, next)) })
}

/**
 * Applies a chatops discovery finding for `repo` to `policy`: where a
 * discovered command already exists as `anywhere` with `repo` in `wordRepos`,
 * tightens only `repo` back out of `wordRepos` (leaving other repos' scopes
 * intact); otherwise applies the finding's edits as usual. Returns `undefined`
 * when the policy already covers the finding.
 */
export const applyDiscoveryFinding = (
  policy: Policy,
  finding: ChatopsFinding,
  repo?: string,
): Policy | undefined => {
  const normalized = repo === undefined ? undefined : Result.getOrUndefined(Schema.decodeUnknownResult(RepoName)(repo.trim().toLowerCase()))
  let current = policy
  let changed = false
  const remaining: Array<PolicyEdit> = []
  for (const edit of finding.edits) {
    if (edit._tag === "AddChatopsCommand" && normalized !== undefined) {
      const key = chatopsKey(edit.chatops.command)
      const known = current.chatops.find((c) => chatopsKey(c.command) === key)
      if (known !== undefined && known.match !== "word" && chatopsWordReposOf(known).length > 0) {
        if (chatopsWordReposOf(known).includes(normalized)) {
          const tightened = removeChatopsWordRepo(current, known.command, normalized)
          if (Result.isSuccess(tightened)) {
            current = tightened.success
            changed = true
          }
        }
        // In other repos, the command already matches `anywhere`; no edit needed.
        continue
      }
    }
    remaining.push(edit)
  }
  if (remaining.length > 0) {
    const { applied, policy: next } = applicableEdits(current, remaining)
    if (applied.length > 0) {
      current = next
      changed = true
    }
  }
  return changed ? current : undefined
}

/** A rule from the add-rule form. Empty condition fields are left out. */
export const parseRule = (form: {
  readonly action: string
  readonly repo: string
  readonly mode: string
  readonly conditions: Readonly<Record<string, string>>
  readonly ownerListed: "any" | "listed" | "unlisted"
}): Result.Result<Rule, string> => {
  const when: Record<string, string | boolean> = {}
  for (const [key, value] of Object.entries(form.conditions)) {
    if (value.trim() !== "") when[key] = value.trim()
  }
  if (form.ownerListed !== "any") when["ownerListed"] = form.ownerListed === "listed"
  const rule = {
    action: form.action.trim(),
    repo: form.repo.trim().toLowerCase(),
    mode: form.mode,
    ...(Object.keys(when).length === 0 ? {} : { when }),
  }
  return Result.mapError(Schema.decodeUnknownResult(Rule)(rule), (error) => error.message)
}

/** A bot and the exact command to always allow on one repo (persona-03 §4). */
export interface BotCommand {
  readonly repo: string
  readonly bot: string
  readonly command: string
}

/** The bot command an asked `bot.invoke` carries, when it names a repo, a bot and a command. */
export const botCommandOf = (action: { readonly action: string; readonly targets: Targets }): BotCommand | undefined => {
  const { repo, bot, command } = action.targets
  return action.action === "bot.invoke" && repo !== undefined && bot !== undefined && command !== undefined
    ? { repo, bot, command }
    : undefined
}

/** The policy page's address with a draft rule that always allows `wanted`. */
export const alwaysAllowHref = (wanted: BotCommand): string =>
  `/policy?${new URLSearchParams({ repo: wanted.repo, bot: wanted.bot, command: wanted.command }).toString()}`

/** The bot command a policy page address asks to always allow, if it names one. */
export const botCommandFromSearch = (search: string): BotCommand | undefined => {
  const params = new URLSearchParams(search)
  const [repo, bot, command] = [params.get("repo"), params.get("bot"), params.get("command")]
  return repo === null || bot === null || command === null ? undefined : { repo, bot, command }
}

/**
 * The rule that always allows a bot command on a repo: `allow bot.invoke`
 * naming the bot and the exact command, so the same bot with any other text
 * still asks.
 */
export const botCommandRule = (wanted: BotCommand): Result.Result<Rule, string> =>
  Result.mapError(
    Schema.decodeUnknownResult(Rule)({
      action: "bot.invoke",
      repo: wanted.repo,
      when: { bot: wanted.bot, command: wanted.command },
      mode: "allow",
    }),
    (error) => error.message,
  )
