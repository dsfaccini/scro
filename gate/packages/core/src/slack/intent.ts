/**
 * The Slack gate's signed intent: what the approval shows, gathered fresh.
 *
 * Text other people or the agent wrote, such as the message, a channel's name
 * or a display name, sits in facts whose key starts with `slack:text:`, which
 * the presenter marks as text scro did not check.
 */
import { Effect, Result, Schema } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import type { GatheredIntent } from "../gate-module"
import { canonicalJson } from "../intent"
import { type IntentFact, intentActionSchema, intentSchemas, intentVersion, parseIntentWith, revealInvisible } from "../intent-schema"
import { recheckDifferenceWith, type RecheckRules, standingDenyKeyWith } from "../recheck"
import type { Json } from "../render-model"
import { unshownFact } from "../unshown"
import { type SlackActionName, slackActions } from "./actions"
import { idsArgument, isList, isObject, readSlackCall, type SlackArguments, slackUserPattern, textArgument } from "./arguments"
import { classifySlack, type SlackCallAction, slackTargetKinds, type SlackTargetKind, type SlackTargets } from "./classify"
import { slackFile, type SlackFileInfo, slackName, type SlackResolver } from "./lookups"
import { renderSlackMessage, slackMentions, slackMessageArguments } from "./message"
import type { SlackMethod } from "./methods"
import { SlackActionNameSchema, slackAudienceWords, SlackAudienceSchema, SlackCredential, type SlackDecision, SlackTokenKindSchema } from "./policy"
import { describeSlack, describeSlackToAgent, messageTimeWords, slackPlace, slackTitle, timeWords } from "./words"

const optional = Schema.optionalKey

export const SlackTargetsSchema = Schema.Struct({
  method: Schema.String,
  workspace: optional(Schema.String),
  token: optional(SlackTokenKindSchema),
  conversation: optional(Schema.String),
  person: optional(Schema.String),
  audience: optional(SlackAudienceSchema),
  broadcast: optional(Schema.Boolean),
  replyBroadcast: optional(Schema.Boolean),
  thread: optional(Schema.String),
  file: optional(Schema.String),
  resource: optional(Schema.String),
})

export const SlackIntentAction = intentActionSchema(SlackActionNameSchema, SlackTargetsSchema)
export type SlackIntentAction = typeof SlackIntentAction.Type

const schemas = intentSchemas(SlackIntentAction, SlackCredential)
export const SlackIntent = schemas.Intent
export type SlackIntent = typeof SlackIntent.Type
export const SlackIntentV3 = schemas.IntentV3
export type SlackIntentV3 = typeof SlackIntentV3.Type
export const parseSlackIntent = parseIntentWith(SlackIntent)

// ---------------------------------------------------------------- re-check

const nouns: Partial<Record<SlackTargetKind, string>> = {
  audience: "audience",
  broadcast: "group notification",
  replyBroadcast: "reply shown in the channel",
  file: "file",
  resource: "item",
}

type Comparable = { readonly action: SlackActionName; readonly operation?: string; readonly targets: SlackTargets }

const recheckRules: RecheckRules<SlackTargetKind, Comparable> = {
  recheckedTargets: slackTargetKinds,
  targetNouns: nouns,
  describe: (action) => describeSlackToAgent({ ...action, unresolved: [] }),
  cannotRecheck: (described) => `scro: denied ${described}: scro could not read it again`,
  standingDenyForm: (action) => action,
}

export const slackRecheckDifference = (signed: ReadonlyArray<SlackIntentAction | SlackCallAction>, fresh: ReadonlyArray<SlackCallAction>): string | undefined =>
  recheckDifferenceWith(recheckRules, signed, fresh)

export const slackStandingDenyKey = (agentId: string, actions: ReadonlyArray<SlackCallAction>): string => standingDenyKeyWith(recheckRules, agentId, actions)

// ---------------------------------------------------------------- facts

const fact = (key: string, label: string, value: string, code = false): IntentFact => ({ key: `slack:${key}`, label, value, code })
/** Text scro did not check. */
const supplied = (key: string, label: string, value: string): IntentFact => fact(`text:${key}`, label, revealInvisible(value))

/** The most mentions, invited people and shared files whose names one approval looks up. */
const nameLimit = 5
/** Longer than this, the approval page could not hold the message. */
const shownLimit = 60_000

const sizeWords = (bytes: number): string => (bytes < 1024 ? `${bytes} bytes` : bytes < 1024 * 1024 ? `${Math.round(bytes / 1024)} KB` : `${(bytes / (1024 * 1024)).toFixed(1)} MB`)

const fileFacts = (key: string, label: string, file: SlackFileInfo, title?: string): ReadonlyArray<IntentFact> => [
  file.name === undefined && title === undefined ? fact(`${key}:id`, label, file.id, true) : supplied(key, label, [file.name ?? file.id, ...(title === undefined || title === file.name ? [] : [`titled ${title}`])].join(", ")),
  ...(file.kind === undefined && file.size === undefined ? [] : [fact(`${key}:kind`, "Type and size", revealInvisible([file.kind, file.size === undefined ? undefined : sizeWords(file.size)].filter((part) => part !== undefined).join(" · ")))]),
]

const argumentText = (value: Json): string => (typeof value === "string" ? value : isList(value) && value.every((item) => typeof item === "string") ? value.join(", ") : Result.getOrElse(canonicalJson(value), () => ""))

const placeFacts = (action: SlackCallAction, index: number, count: number): ReadonlyArray<IntentFact> => {
  const { audience, conversation } = action.targets
  const info = action.conversationInfo
  const at = count === 1 ? "" : `:${index}`
  const members = info?.members === undefined ? "" : ` · ${info.members} members`
  const place = slackPlace(conversation, info)
  const problem = info?.problem ?? (conversation === undefined ? action.fileInfo?.problem : undefined)
  const draftUpload = action.targets.method === "files.completeUploadExternal" && conversation === undefined && audience === undefined
  return [
    ...(audience !== undefined
      ? [fact(`audience${at}`, "Who sees it", `${slackAudienceWords[audience]}${members}`)]
      : draftUpload
        ? [fact(`audience${at}`, "Who sees it", "Not shared in any channel")]
        : []),
    ...(action.targets.broadcast === true ? [fact(`notifies${at}`, "Notifies", "Everyone in the channel or in a user group")] : []),
    ...(info?.name !== undefined && action.targets.audience !== "group_dm" ? [supplied(`channel${at}`, "Channel", `#${info.name}`)] : []),
    ...(info?.personName !== undefined ? [supplied(`person${at}`, "Person", info.personName)] : []),
    ...(info?.topic !== undefined ? [supplied(`topic${at}`, "Topic", info.topic)] : []),
    ...(problem !== undefined ? [fact(`problem${at}`, "Not read", problem)] : []),
    ...(conversation === undefined || place === undefined ? [] : [fact(`conversation${at}`, "Conversation ID", conversation, true)]),
  ]
}

/** The arguments the page shows in its own words, or that only say where. */
const shownElsewhere: ReadonlySet<string> = new Set([...slackMessageArguments, "username", "icon_url", "icon_emoji", "post_at"])

/** Arguments whose names say nothing to a person. */
const argumentLabels: ReadonlyMap<string, string> = new Map([
  ["users", "People"],
  ["user_ids", "People"],
  ["user", "Person"],
  ["ts", "Message sent"],
  ["timestamp", "Message sent"],
  ["message_ts", "Message sent"],
  ["thread_ts", "Thread started"],
])
const messageTimes: ReadonlySet<string> = new Set(["ts", "timestamp", "message_ts", "thread_ts"])

/** What an upload's `files` hold besides the id and the title the page shows. */
const unshownUploads = (files: Json | undefined): ReadonlyArray<string> => {
  if (!isList(files)) return []
  const unshown = files.flatMap((item) => {
    if (!isObject(item) || typeof item.id !== "string") return ["files"]
    return Object.entries(item).flatMap(([key, value]) => (key === "id" || (key === "title" && typeof value === "string") ? [] : [`files.${key}`]))
  })
  return [...new Set(unshown)].sort()
}

const callFacts = (credentialId: string, method: SlackMethod, args: SlackArguments, first: SlackCallAction): Effect.Effect<{ readonly facts: ReadonlyArray<IntentFact>; readonly unshown: ReadonlyArray<string> }, never, SlackResolver> =>
  Effect.gen(function* () {
    const identity = first.identity ?? {}
    const people = [...new Set([...idsArgument(args, "users"), ...idsArgument(args, "user_ids"), ...idsArgument(args, "user")])].filter((id) => slackUserPattern.test(id))
    const names = new Map<string, string>()
    for (const id of [...new Set([...people, ...slackMentions(args)])].slice(0, nameLimit)) {
      const name = yield* slackName(credentialId, id, identity)
      if (name !== undefined) names.set(id, name)
    }
    const message = renderSlackMessage(args, (id) => names.get(id))
    const uploadsUnshown = method.name === "files.completeUploadExternal" ? unshownUploads(args.files) : []
    const uploads = method.name === "files.completeUploadExternal" && isList(args.files) ? args.files.flatMap((item) => (isObject(item) && typeof item.id === "string" ? [{ id: item.id, title: item.title }] : [])) : undefined
    const files = yield* Effect.forEach((uploads ?? []).slice(0, nameLimit), ({ id, title }) => Effect.map(slackFile(credentialId, id, true), (file) => ({ file, title })))
    const shownAs = [textArgument(args, "username"), textArgument(args, "icon_emoji"), textArgument(args, "icon_url")].filter((part) => part !== undefined)
    const named = new Set([...shownElsewhere, ...(method.conversation ?? []), ...(uploads === undefined || uploads.length > nameLimit ? [] : ["files"])])
    if (method.file !== undefined && first.fileInfo?.name !== undefined) named.add(method.file)
    const peopleText = (ids: ReadonlyArray<string>) => ids.map((id) => (names.has(id) ? `${names.get(id) ?? ""} (${id})` : id)).join(", ")
    const facts = [
      ...(method.name === "chat.update" ? [fact("replaces", "Edit", "Replaces the message people see now")] : []),
      ...(first.fileInfo === undefined ? [] : fileFacts("file", "File", first.fileInfo)),
      ...files.flatMap(({ file, title }, i) => fileFacts(`file:${i}`, files.length === 1 ? "File" : `File ${i + 1}`, file, typeof title === "string" ? title : undefined)),
      ...(textArgument(args, "post_at") === undefined ? [] : [fact("sends_at", "Sends at", timeWords(textArgument(args, "post_at") ?? ""))]),
      ...(shownAs.length === 0 ? [] : [supplied("shown_as", "Shown as", shownAs.join(", "))]),
      ...message.parts.map((part) => supplied(part.key, part.label, part.text)),
      ...Object.entries(args).flatMap(([name, value]): ReadonlyArray<IntentFact> => {
        if (named.has(name)) return []
        const ids = name === "users" || name === "user_ids" || name === "user" ? idsArgument(args, name) : []
        const label = name === "thread_ts" && first.action === "message.post" ? "Reply in the thread started" : (argumentLabels.get(name) ?? revealInvisible(name).slice(0, 60))
        return [supplied(`argument:${name}`, label, ids.length > 0 ? peopleText(ids) : messageTimes.has(name) ? messageTimeWords(argumentText(value)) : argumentText(value))]
      }),
    ]
    return { facts, unshown: [...message.unshown, ...uploadsUnshown] }
  })

/** Reads the request again with fresh lookups and builds what its approval shows. */
export const gatherSlackIntent = (call: AuthorizeRequest, decision: SlackDecision): Effect.Effect<GatheredIntent, never, SlackResolver> =>
  Effect.gen(function* () {
    const refuse = (message: string): GatheredIntent => ({ facts: [], agentText: [], unreviewable: [message] })
    const read = readSlackCall(call)
    const fresh = yield* Effect.result(classifySlack(call, { fresh: true }))
    if (Result.isFailure(read) || Result.isFailure(fresh)) return refuse("scro: could not read the request again. Send the same request again.")
    if (slackRecheckDifference(decision.actions.map((d) => d.action), fresh.success.actions) !== undefined) {
      return refuse("scro: who sees this changed while scro read it. Send the same request again.")
    }
    const asked = fresh.success.actions.filter((_, i) => decision.actions[i]?.mode === "ask")
    const [first] = asked
    if (first === undefined) return { facts: [], agentText: [], unreviewable: [] }
    const credentialId = call.credential_ids[0]
    const request =
      read.success._tag === "Method"
        ? yield* callFacts(credentialId, read.success.method, read.success.args, first)
        : { facts: first.fileInfo === undefined ? [] : fileFacts("file", "File", first.fileInfo), unshown: [] }
    const summary = asked.length === 1 ? describeSlack(first) : `${describeSlack(first)} and ${asked.length - 1} more`
    const facts = [
      fact("title", "Request", slackTitle(first, asked.length)),
      fact("summary", "Summary", summary),
      fact("does", "What it does", slackActions[first.action].description),
      ...asked.flatMap((action, i) => placeFacts(action, i, asked.length)),
      ...request.facts,
      ...(first.identity?.workspaceName === undefined ? [] : [supplied("workspace", "Workspace", first.identity.workspaceName)]),
      ...unshownFact(request.unshown),
    ]
    return facts.reduce((n, f) => n + f.value.length, 0) > shownLimit
      ? refuse("scro: this message is too long to review. Split it, or upload it as a file.")
      : { facts, agentText: [], unreviewable: [] }
  })

export const buildSlackIntent = (input: {
  readonly call: AuthorizeRequest
  readonly url: string
  readonly decision: SlackDecision
  readonly gathered: GatheredIntent
  readonly credential: SlackCredential
  readonly bodyHmac: string
}): SlackIntentV3 => ({
  version: intentVersion,
  agentId: input.call.agent_id,
  ...(input.call.instance_id === undefined ? {} : { instanceId: input.call.instance_id }),
  request: { method: input.call.method, url: input.url, sentUrl: input.call.url, bodyHmac: input.bodyHmac, bodyTruncated: input.call.body_truncated },
  actions: input.decision.actions.map(({ action, mode }) => ({
    action: action.action,
    ...(action.operation === undefined ? {} : { operation: action.operation }),
    mode,
    targets: action.targets,
  })),
  facts: input.gathered.facts,
  agentText: [],
  credential: input.credential,
})

// ---------------------------------------------------------------- reading an intent

export const slackFact = (intent: SlackIntent, key: string): string | undefined => intent.facts.find((f) => f.key === `slack:${key}`)?.value

export const slackIntentSummary = (intent: SlackIntent): string => slackFact(intent, "summary") ?? `${intent.request.method} ${intent.request.url}`

const toCallAction = ({ action, operation, targets }: SlackIntentAction): SlackCallAction => ({ action, ...(operation === undefined ? {} : { operation }), targets, unresolved: [] })

/** The summary the agent reads (`describeSlackToAgent`). */
export const slackAgentSummary = (intent: SlackIntent): string => {
  const asked = intent.actions.filter((action) => action.mode === "ask")
  const [first] = asked
  if (first === undefined || asked.every(({ targets }) => targets.audience === "public" || targets.audience === "everyone")) return slackIntentSummary(intent)
  const summary = describeSlackToAgent(toCallAction(first))
  return asked.length === 1 ? summary : `${summary} and ${asked.length - 1} more`
}

export const slackIntentActions = (intent: SlackIntent): ReadonlyArray<SlackCallAction> => intent.actions.map(toCallAction)

export const slackIntentSubject = (intent: SlackIntent): string => slackStandingDenyKey(intent.agentId, slackIntentActions(intent))

export const slackIntentMatchesCredential = (intent: SlackIntent, credential: SlackCredential): boolean => "credential" in intent && intent.credential.id === credential.id

export const slackIntentSignedActions = (intent: SlackIntent): ReadonlyArray<SlackIntentAction> => intent.actions

/** The one action the approval is about; `undefined` when several ask, which no grant or rule can answer. */
export const slackAskedAction = (intent: SlackIntent): SlackCallAction | undefined => {
  const [only, second] = intent.actions.filter((action) => action.mode === "ask")
  return only === undefined || second !== undefined ? undefined : toCallAction(only)
}

/** The conversation as the person knows it: `#general`, a person's name, or its id. */
export const slackIntentPlace = (intent: SlackIntent): string | undefined => {
  const channel = slackFact(intent, "text:channel")
  return channel ?? slackFact(intent, "text:person") ?? slackAskedAction(intent)?.targets.conversation
}
