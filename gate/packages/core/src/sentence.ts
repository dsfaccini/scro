/**
 * The approval sentence: "Let laptop merge pull request 12 into main of
 * octo/hello just once". A gate writes what follows the machine's name as
 * parts, for the request, for each grant width and for each "From now on"
 * reach; the app adds who and how long. A part that names an axis is a word
 * the person can change: the app offers that axis's words from the other
 * widths, so a new service needs no page code of its own.
 */
import { Schema } from "effect"
import { revealInvisible } from "./intent-schema"
import { boundText, renderBounds } from "./render-model"

export const SentencePart = Schema.Struct({
  text: Schema.String,
  /** A connecting word is muted; a fact names what the request or the grant reaches. */
  kind: Schema.Literals(["word", "fact"]),
  /** The axis whose words the person may pick here. The same axis has the same id in every sentence of one approval. */
  axis: Schema.optionalKey(Schema.NonEmptyString),
})
export type SentencePart = typeof SentencePart.Type
export type Sentence = ReadonlyArray<SentencePart>

/** A fact of the sentence, in full ink. */
export const fact = (text: string): SentencePart => ({ kind: "fact", text: revealInvisible(text) })

/** A fact the person can change along `axis`. */
export const choice = (axis: string, text: string): SentencePart => ({ kind: "fact", axis, text: revealInvisible(text) })

const maxName = 80

/** A name a provider or a request gives freely, on one line in quotation marks it cannot close, so it never reads as words of the sentence. */
export const quotedName = (name: string): string =>
  `“${boundText(revealInvisible(name.replace(/[“”]/g, '"').replace(/[\s\u2028\u2029]+/g, " ")), maxName)}”`

/** A free name in the sentence: as it is when it is one plain token, else in quotation marks. */
export const shownName = (name: string): string => (/^[\w.:/@+-]{1,80}$/.test(name) ? name : quotedName(name))

/** Writes a sentence: the literal text is its connecting words, each value a fact, a choice or more parts. */
export const sentence = (words: TemplateStringsArray, ...values: ReadonlyArray<SentencePart | Sentence>): Sentence =>
  words
    .flatMap((text, i): Sentence => {
      const value = values[i]
      return [{ kind: "word", text }, ...(value === undefined ? [] : "text" in value ? [value] : value)]
    })
    .filter((part) => part.text !== "")

/** The sentence as plain text. */
export const sentenceText = (parts: Sentence): string => parts.map((part) => part.text).join("")

/** A sentence as a grant's label, which the vault page reads on from the machine's name. */
export const sentenceLabel = (parts: Sentence): string => {
  const text = sentenceText(parts)
  return boundText(`${text.charAt(0).toUpperCase()}${text.slice(1)}`, renderBounds.label)
}

/** The words a title of an operation opens with when it already reads as something to do. The vault page keeps the same list (`SENTENCE_VERBS`). */
export const sentenceVerbs: ReadonlySet<string> = new Set(
  (
    "abort accept activate add advertise allocate apply approve archive assign associate attach authorize backup batch begin bulk " +
    "bundle buy cancel change charge clear close comment commit complete configure confirm control converse convert copy count create " +
    "deactivate deallocate decode decrypt delete deploy deprovision deregister describe destroy detach disable disassociate dispatch " +
    "dismiss download edit embed enable encrypt enroll execute expire export extend expose fetch finish fork generate get give import insert " +
    "install invalidate invite invoke issue join kick label leave list lock make manage mark merge mint modify monitor move open organize pass " +
    "patch pause pin post predict provision publish purchase purge push put query re-run read reboot rebuild register reject " +
    "release remove rename renew reopen replace replicate report request rerun reset resize resolve restart restore resume retry " +
    "revoke roll rotate run scale schedule search select send set share sign start stop stream submit subscribe suspend swap sync " +
    "tag tail take terminate transfer trash trigger turn unarchive unassign undelete undeploy uninstall unlabel unlink unlock unmerge " +
    "unmonitor unpin unpublish unshare unsubscribe untag unwrap update upgrade upload use validate verify watch withdraw wrap " +
    "write"
  ).split(" "),
)

/**
 * What a request does, from its title alone, to follow the machine's name:
 * `Delete a Hetzner server` gives `delete a Hetzner server`, and an operation
 * that names no verb first gives `run Machines update`.
 */
export const titleWords = (title: string): string => {
  const [first = ""] = title.split(/[\s,]/, 1)
  return sentenceVerbs.has(first.toLowerCase()) ? `${first.toLowerCase()}${title.slice(first.length)}` : `run ${title}`
}

/** The sentence of a request whose gate writes none: its title, as one word the person changes along `scope` when a grant offers more. */
export const titleSentence = (title: string): Sentence => [choice(scopeAxisId, titleWords(title))]

/** The axis of a sentence that names its whole reach in one word. */
export const scopeAxisId = "scope"

/** The sentence of a grant or a policy change whose gate writes none: its reach, whole. */
export const reachSentence = (reach: string): Sentence => [choice(scopeAxisId, reach)]

/**
 * What a yes to any request of an action lets the agent do, ending where its
 * target follows: `deploy any code to`. A pair adds the words for a yes that
 * names a place and no one target: `deploy any code to any Worker`, in account 1a2b.
 */
export type ReachPhrase = string | readonly [named: string, anywhere: string]

/**
 * Short inline verb chip and optional always-visible scope subtitle for a
 * reach phrase. The chip stays concise (at most 3 words and 36 characters),
 * and `chip` + `scopeDetail` together cover the full scope of the action.
 * `joins` is the word placed between `chip` and the target (such as `" on"`
 * or `" in"`, or `""` when the verb takes a direct object). `anywhere` gives
 * the chip and subtitle for a grant or rule scoped to a place instead of one
 * target, matching the second entry of a `[named, anywhere]` `ReachPhrase`.
 */
export interface ReachChipVariant {
  readonly chip: string
  readonly joins?: string | undefined
  readonly scopeDetail?: string | undefined
}

export interface ReachChip extends ReachChipVariant {
  readonly anywhere?: ReachChipVariant | undefined
}

/** Maximum UTF-16 code units allowed in an inline `ReachChip.chip`. */
export const maxReachChipLength = 36

/** Maximum whitespace-separated words allowed in an inline `ReachChip.chip`. */
export const maxReachChipWords = 3

/** What a yes to any request of `action` lets the agent do, and what joins its target: ` to`, ` of` or nothing. */
export const anyOperation = (action: string, phrase: ReachPhrase | undefined): { readonly operation: string; readonly joins: string } => {
  const named = phrase === undefined ? `run any ${action} operation on` : typeof phrase === "string" ? phrase : phrase[0]
  // The joining word stands outside the word the person picks, and trailing commas never leak into either part.
  const trimmed = named.replace(/,+$/, "")
  const [, operation = trimmed, joins = ""] = /^(.+?)( (?:at|from|in|for|of|on|over|to|with))?$/.exec(trimmed) ?? []
  return { operation: operation.replace(/,+$/, ""), joins }
}

const isPlaceTarget = (target: string | undefined): boolean =>
  target !== undefined && (/^any(?:thing| target) .+$/s.test(target) || /^(?:account|app|org|zone) /.test(target))

/**
 * Short inline chip, joining preposition, and optional always-visible scope
 * subtitle for an action's reach phrase. Uses an explicit chip override (and
 * its `anywhere` variant when `target` is a place) when provided; otherwise
 * uses `anyOperation`'s phrase verbatim when it already fits within 3 words
 * and 36 characters.
 */
export const reachChipOf = (
  action: string,
  phrase: ReachPhrase | undefined,
  override?: ReachChip,
  target?: string,
  options?: { readonly anywhere?: boolean },
): { readonly chip: string; readonly joins: string; readonly scopeDetail?: string | undefined } => {
  const useAnywhere = options?.anywhere === true || isPlaceTarget(target)
  if (override !== undefined) {
    const selected: ReachChipVariant = useAnywhere && override.anywhere !== undefined ? override.anywhere : override
    return {
      chip: selected.chip,
      joins: selected.joins ?? "",
      ...(selected.scopeDetail === undefined ? {} : { scopeDetail: selected.scopeDetail }),
    }
  }
  const { operation, joins } =
    useAnywhere && phrase !== undefined && typeof phrase !== "string"
      ? { operation: phrase[1].replace(/,+$/, ""), joins: "" }
      : anyOperation(action, phrase)
  const clean = operation.trim()
  if (clean.length <= maxReachChipLength && clean.split(/\s+/).filter(Boolean).length <= maxReachChipWords) {
    return { chip: clean, joins }
  }
  const short = clean.split(/\s+/).slice(0, maxReachChipWords).join(" ").replace(/[,;]+$/, "")
  return {
    chip: short.length <= maxReachChipLength ? short : boundText(short, maxReachChipLength),
    joins,
    scopeDetail: `Covers ${clean}.`,
  }
}

/** Structured input for `decidedTitle` (never regex-parses `summary`). */
export interface DecidedActionInput {
  /** The gate's action id, such as `worker.deploy`. */
  readonly action?: string | undefined
  /** Short plain-English verb override, such as `deploy`. */
  readonly operation?: string | undefined
  /** Humanized target name (never raw `worker/...`), such as `api-staging`. */
  readonly target?: string | undefined
  /** Optional pre-resolved reach chip for the action. */
  readonly chip?: ReachChip | undefined
  /** Optional reach phrase for the action. */
  readonly phrase?: ReachPhrase | undefined
  /** Structured sentence parts when available (e.g. `ApprovalDetail.parts`). */
  readonly parts?: Sentence | undefined
  /** Fallback summary text used only when no structured phrase or parts exist. */
  readonly summary: string
}

const singleLine = (text: string): string => revealInvisible(text.replace(/[\s\u2028\u2029]+/g, " ").trim())

/**
 * Plain-English wording for "Last approved: ..." / "Last denied: ..." built
 * from structured action fields or sentence parts — never by regex-parsing
 * `summary`. Formats untrusted targets via `shownName`, collapses newlines and
 * tabs, reveals invisible characters, and bounds the result to
 * `renderBounds.label`. Falls back to `summary` only when no structured phrase
 * or parts are available.
 */
export const decidedTitle = (input: DecidedActionInput): string => {
  const rawTarget = input.target === undefined ? "" : input.target.trim()
  const target = rawTarget === "" ? "" : shownName(rawTarget)
  if (input.operation !== undefined && input.operation.trim() !== "") {
    const op = singleLine(input.operation)
    return boundText(target === "" ? op : `${op} ${target}`, renderBounds.label)
  }
  if (input.chip !== undefined && input.chip.chip.trim() !== "") {
    const selected = isPlaceTarget(rawTarget) && input.chip.anywhere !== undefined ? input.chip.anywhere : input.chip
    const op = singleLine(selected.chip)
    const joins = selected.joins ?? ""
    return boundText(target === "" ? op : `${op}${joins} ${target}`, renderBounds.label)
  }
  if (input.phrase !== undefined && input.action !== undefined) {
    const { operation, joins } = anyOperation(input.action, input.phrase)
    const op = singleLine(operation)
    if (op !== "") return boundText(target === "" ? op : `${op}${joins} ${target}`, renderBounds.label)
  }
  if (input.parts !== undefined && input.parts.length > 0) {
    const text = singleLine(sentenceText(input.parts))
    if (text !== "") return boundText(text, renderBounds.label)
  }
  return boundText(singleLine(input.summary), renderBounds.label)
}

/** Alias of `decidedTitle` for approval action summary callers. */
export const approvalActionSummary = decidedTitle

/** `text` with the kind before its first slash in words: `the Worker api` for `worker/api`. */
export const namedTarget = (names: Readonly<Partial<Record<string, string>>>, text: string): string => {
  const [, kind = "", rest = ""] = /^([a-z0-9-]+)\/(.+)$/s.exec(text) ?? []
  const name = Object.hasOwn(names, kind) ? names[kind] : undefined
  return name === undefined ? text : `${name} ${rest}`
}

const joined = (operation: string, joins: string, target: string): Sentence => {
  const cleanOperation = operation.replace(/,+$/, "")
  const cleanJoins = joins.replace(/,+$/, "")
  return target === ""
    ? [choice("operation", cleanOperation)]
    : sentence`${choice("operation", cleanOperation)}${{ kind: "word", text: `${cleanJoins} ` }}${choice("target", target)}`
}

/**
 * The sentence of a yes to any request of `action` on `target`. A target that
 * is a place, such as `anything in org acme` or `zone example.com`, takes the
 * phrase's words for a place.
 */
export const anySentence = (action: string, phrase: ReachPhrase | undefined, target: string): Sentence => {
  const place = /^any(?:thing| target) (.+)$/s.exec(target)?.[1] ?? (/^(?:account|app|org|zone) /.test(target) ? `in ${target}` : undefined)
  if (phrase !== undefined && typeof phrase !== "string" && place !== undefined) return joined(phrase[1], "", place)
  const { operation, joins } = anyOperation(action, phrase)
  // `read any log of` anything in an org is `read any log` in it.
  if (place !== undefined && joins === " of" && !/^(?:account|app|org|zone) /.test(target)) return joined(operation, "", place)
  return joined(operation, joins, target)
}

/** What an operation gate's request does: the operation in words, and what it acts on after `on`. */
export interface OperationWords {
  /** The gate's action, such as `d1.query`. */
  readonly action: string
  /** The one operation the request calls, from its title. */
  readonly operation: string
  readonly target: string
  /** What a yes to any request of the action lets the agent do. */
  readonly any?: ReachPhrase | undefined
}

/** The sentence of an operation: `D1 query database on d1/app-db`; `any` reads as every operation of the action. */
export const operationSentence = (words: OperationWords, reach: { readonly any?: boolean; readonly target?: string } = {}): Sentence => {
  const target = reach.target ?? words.target
  if (reach.any === true) return anySentence(words.action, words.any, target)
  return target === "" ? [choice("operation", words.operation)] : sentence`${choice("operation", words.operation)} on ${choice("target", target)}`
}

/**
 * The sentence of a rule from what it lets the agent do, `do d1.query on
 * d1/app-db`: a rule names no operation, so it covers every one of the action.
 */
export const ruleSentence = (action: string, may: string, phrase?: ReachPhrase, names: Readonly<Record<string, string>> = {}): Sentence => {
  const start = `do ${action} `
  if (!may.startsWith(start)) return reachSentence(may)
  const where = may.slice(start.length)
  return anySentence(action, phrase, where.startsWith("on ") ? namedTarget(names, where.slice(3)) : `anything ${where}`)
}

/** The sentence of a request to a model: the operation, the model and where it runs, each the person's to widen; `rest` follows. */
export const modelSentence = (words: {
  readonly operation: string
  readonly joins?: string
  readonly model: string
  readonly place?: string
  readonly rest?: string | Sentence
}): Sentence =>
  sentence`${choice("operation", words.operation.replace(/,+$/, ""))}${{ kind: "word", text: `${(words.joins ?? " on").replace(/,+$/, "")} ` }}${choice("model", words.model)}${words.place === undefined ? [] : sentence` ${choice("region", words.place)}`}${words.rest === undefined ? [] : typeof words.rest === "string" ? [fact(words.rest)] : words.rest}`
