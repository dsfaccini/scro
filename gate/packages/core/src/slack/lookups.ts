/**
 * What the gate reads from Slack before it decides: whose token it is, who
 * sees a conversation, and what a file is. A lookup that fails never denies:
 * it leaves the audience `unknown` and says which scope would answer it. No
 * grant matches it, and only a rule that allows `message.read` for a token,
 * such as the default one for a bot, or `connect.write` still allows it.
 */
import { Context, Effect, Result, Schema } from "effect"
import { slackApiHost, slackConversationPattern, slackFilePattern, slackUserPattern } from "./arguments"

declare const TextDecoder: new () => { decode(input: Uint8Array): string }

/** Who sees what is sent to a conversation, the widest reading first. */
export const slackAudiences = ["external", "everyone", "public", "private", "group_dm", "dm", "unknown"] as const
export type SlackAudience = (typeof slackAudiences)[number]

export const slackTokenKinds = ["bot", "user"] as const
export type SlackTokenKind = (typeof slackTokenKinds)[number]

export interface SlackFetched {
  readonly status: number
  readonly body: Uint8Array
}

export class SlackLookupFailed extends Schema.TaggedError<SlackLookupFailed>()("SlackLookupFailed", { detail: Schema.String }) {}

export class SlackResolver extends Context.Service<
  SlackResolver,
  {
    /** `fresh`: an answer read since this call began, never an earlier one. */
    readonly fetch: (credentialId: string, url: string, options: { readonly fresh: boolean }) => Effect.Effect<SlackFetched, SlackLookupFailed>
  }
>()("@scro/core/slack/SlackResolver") {}

export const unavailableSlackResolver: SlackResolver["Service"] = SlackResolver.of({
  fetch: () => Effect.fail(new SlackLookupFailed({ detail: "read-through fetch is not configured" })),
})

/** The token a call goes out with, as `auth.test` describes it. */
export interface SlackIdentity {
  readonly workspace?: string
  readonly workspaceName?: string
  readonly organization?: string
  readonly token?: SlackTokenKind
  /** Why scro could not read it. */
  readonly problem?: string
}

export interface SlackConversationInfo {
  readonly id: string
  readonly audience: SlackAudience
  /** A channel's name, without `#`. Other Slack users write it. */
  readonly name?: string
  readonly topic?: string
  readonly members?: number
  /** The other person in a direct message. */
  readonly person?: string
  readonly personName?: string
  /** Why the audience is `unknown`. */
  readonly problem?: string
}

export interface SlackFileInfo {
  readonly id: string
  readonly name?: string
  readonly kind?: string
  readonly size?: number
  /** The conversations it is shared in, public channels first, then private ones, then direct messages. */
  readonly sharedIn: ReadonlyArray<string>
  readonly problem?: string
}

const optional = Schema.optionalKey
const Text = optional(Schema.NullOr(Schema.String))
const Flag = optional(Schema.NullOr(Schema.Boolean))

const Refused = Schema.Struct({ ok: Schema.Literal(false), error: Schema.String, needed: Text })
const Identity = Schema.Struct({ ok: Schema.Literal(true), team_id: Schema.String, team: Text, bot_id: Text, user_id: Schema.String, enterprise_id: Text })
const Conversation = Schema.Struct({
  ok: Schema.Literal(true),
  channel: Schema.Struct({
    id: Schema.String,
    name: Text,
    is_im: Flag,
    is_mpim: Flag,
    is_private: Flag,
    is_general: Flag,
    is_ext_shared: Flag,
    is_pending_ext_shared: Flag,
    user: Text,
    num_members: optional(Schema.NullOr(Schema.Number)),
    topic: optional(Schema.NullOr(Schema.Struct({ value: Text }))),
  }),
})
const Person = Schema.Struct({
  ok: Schema.Literal(true),
  user: Schema.Struct({
    id: Schema.String,
    team_id: Text,
    name: Text,
    real_name: Text,
    is_stranger: Flag,
    enterprise_user: optional(Schema.NullOr(Schema.Struct({ enterprise_id: Text }))),
    profile: optional(Schema.NullOr(Schema.Struct({ display_name: Text, real_name: Text }))),
  }),
})
const Ids = optional(Schema.NullOr(Schema.Array(Schema.String)))
const File = Schema.Struct({
  ok: Schema.Literal(true),
  file: Schema.Struct({ id: Schema.String, name: Text, title: Text, pretty_type: Text, size: optional(Schema.NullOr(Schema.Number)), channels: Ids, groups: Ids, ims: Ids }),
})

const decodeRefused = Schema.decodeUnknownResult(Schema.fromJsonString(Refused))

/** One lookup: Slack's answer, or why there is none. Slack's words appear only where they are a plain error code or scope. */
const ask = <S extends Schema.ConstraintDecoder<unknown>>(schema: S, credentialId: string, query: string, fresh: boolean): Effect.Effect<Result.Result<S["Type"], string>, never, SlackResolver> =>
  Effect.gen(function* () {
    const resolver = yield* SlackResolver
    const method = query.split("?")[0] ?? query
    const fetched = yield* Effect.result(resolver.fetch(credentialId, `https://${slackApiHost}/api/${query}`, { fresh }))
    if (Result.isFailure(fetched)) return Result.fail(`${method} failed: ${fetched.failure.detail}`)
    if (fetched.success.status !== 200) return Result.fail(`${method} answered ${fetched.success.status}`)
    const text = new TextDecoder().decode(fetched.success.body)
    const decoded = Schema.decodeUnknownResult(Schema.fromJsonString(schema))(text)
    if (Result.isSuccess(decoded)) return Result.succeed(decoded.success)
    const refused = decodeRefused(text)
    if (Result.isFailure(refused)) return Result.fail(`${method} sent an answer scro cannot read`)
    const { error, needed } = refused.success
    if (error === "missing_scope" && typeof needed === "string" && /^[a-z][a-z.:_]*(?:,[a-z][a-z.:_]*)*$/.test(needed)) {
      return Result.fail(`the Slack app lacks the scope ${needed.split(",").join(" or ")}`)
    }
    return Result.fail(/^[a-z_]{1,64}$/.test(error) ? `${method} answered ${error}` : `${method} answered an error`)
  })

export const slackIdentity = (credentialId: string): Effect.Effect<SlackIdentity, never, SlackResolver> =>
  Effect.map(ask(Identity, credentialId, "auth.test", false), (answer): SlackIdentity => {
    if (Result.isFailure(answer)) return { problem: answer.failure }
    const { team_id, team, bot_id, enterprise_id } = answer.success
    if (!/^[TE][A-Z0-9]{2,}$/.test(team_id)) return { problem: "auth.test names no workspace" }
    return {
      workspace: team_id,
      token: typeof bot_id === "string" && bot_id !== "" ? "bot" : "user",
      ...(typeof team === "string" && team !== "" ? { workspaceName: team } : {}),
      ...(typeof enterprise_id === "string" && enterprise_id !== "" ? { organization: enterprise_id } : {}),
    }
  })

const firstText = (...values: ReadonlyArray<string | null | undefined>): string | undefined =>
  values.find((value): value is string => typeof value === "string" && value.trim() !== "")

interface SlackPerson {
  readonly name?: string
  readonly external: boolean
}

const readPerson = (credentialId: string, id: string, identity: SlackIdentity, fresh: boolean): Effect.Effect<Result.Result<SlackPerson, string>, never, SlackResolver> =>
  Effect.map(ask(Person, credentialId, `users.info?user=${id}`, fresh), (answer) => {
    if (Result.isFailure(answer)) return Result.fail(answer.failure)
    const { user } = answer.success
    if (user.id !== id) return Result.fail("users.info answered for someone else")
    const name = firstText(user.profile?.display_name, user.profile?.real_name, user.real_name, user.name)
    const organization = user.enterprise_user?.enterprise_id
    const inside =
      user.is_stranger !== true &&
      ((identity.workspace !== undefined && user.team_id === identity.workspace) ||
        (identity.organization !== undefined && typeof organization === "string" && organization === identity.organization))
    return Result.succeed({ external: !inside, ...(name === undefined ? {} : { name }) })
  })

/** A direct message with `person`, by its own id or the person's. */
const directMessage = (credentialId: string, id: string, person: string, identity: SlackIdentity, fresh: boolean) =>
  Effect.map(readPerson(credentialId, person, identity, fresh), (read): SlackConversationInfo => {
    if (Result.isFailure(read)) return { id, person, audience: "unknown", problem: read.failure }
    const named = read.success.name === undefined ? {} : { personName: read.success.name }
    return identity.workspace === undefined
      ? { id, person, ...named, audience: "unknown", problem: identity.problem ?? "the token names no workspace" }
      : { id, person, ...named, audience: read.success.external ? "external" : "dm" }
  })

/** Who sees a message sent to `id`, a conversation id or a person's, whose direct message it then is. */
export const slackConversation = (credentialId: string, id: string, identity: SlackIdentity, fresh: boolean): Effect.Effect<SlackConversationInfo, never, SlackResolver> =>
  Effect.gen(function* () {
    if (slackUserPattern.test(id)) return yield* directMessage(credentialId, id, id, identity, fresh)
    const answer = yield* ask(Conversation, credentialId, `conversations.info?channel=${id}&include_num_members=true`, fresh)
    if (Result.isFailure(answer)) return { id, audience: "unknown", problem: answer.failure }
    const { channel } = answer.success
    if (channel.id !== id) return { id, audience: "unknown", problem: "conversations.info answered for another conversation" }
    const name = firstText(channel.name)
    const topic = firstText(channel.topic?.value)
    const known = {
      id,
      ...(name === undefined ? {} : { name }),
      ...(topic === undefined ? {} : { topic }),
      ...(typeof channel.num_members === "number" && Number.isSafeInteger(channel.num_members) ? { members: channel.num_members } : {}),
    }
    const external = channel.is_ext_shared === true || channel.is_pending_ext_shared === true
    if (channel.is_im === true) {
      if (typeof channel.user !== "string" || !slackUserPattern.test(channel.user)) return { ...known, audience: external ? "external" : "unknown", problem: "conversations.info names nobody" }
      const dm = yield* directMessage(credentialId, id, channel.user, identity, fresh)
      return external ? { ...dm, audience: "external" } : dm
    }
    if (external) return { ...known, audience: "external" }
    if (channel.is_general === true) return { ...known, audience: "everyone" }
    // Slack marks a group direct message `is_private` too, so this comes first.
    if (channel.is_mpim === true) return { ...known, audience: "group_dm" }
    if (channel.is_private === true) return { ...known, audience: "private" }
    return channel.is_private === false ? { ...known, audience: "public" } : { ...known, audience: "unknown", problem: "conversations.info does not say whether it is private" }
  })

const conversationIds = (ids: ReadonlyArray<string> | null | undefined): ReadonlyArray<string> => (ids ?? []).filter((id) => slackConversationPattern.test(id)).toSorted()

export const slackFile = (credentialId: string, id: string, fresh: boolean): Effect.Effect<SlackFileInfo, never, SlackResolver> =>
  Effect.gen(function* () {
    if (!slackFilePattern.test(id)) return { id, sharedIn: [], problem: "it is not a file ID" }
    const answer = yield* ask(File, credentialId, `files.info?file=${id}`, fresh)
    if (Result.isFailure(answer)) return { id, sharedIn: [], problem: answer.failure }
    const { file } = answer.success
    if (file.id !== id) return { id, sharedIn: [], problem: "files.info answered for another file" }
    const name = firstText(file.name, file.title)
    const kind = firstText(file.pretty_type)
    return {
      id,
      ...(name === undefined ? {} : { name }),
      ...(kind === undefined ? {} : { kind }),
      ...(typeof file.size === "number" && Number.isSafeInteger(file.size) ? { size: file.size } : {}),
      sharedIn: [...conversationIds(file.channels), ...conversationIds(file.groups), ...conversationIds(file.ims)],
    }
  })

/** The name of a person or a channel a message mentions; `undefined` when Slack does not say. */
export const slackName = (credentialId: string, id: string, identity: SlackIdentity): Effect.Effect<string | undefined, never, SlackResolver> =>
  slackUserPattern.test(id)
    ? Effect.map(readPerson(credentialId, id, identity, false), (person) => (Result.isSuccess(person) ? person.success.name : undefined))
    : slackConversationPattern.test(id)
      ? Effect.map(slackConversation(credentialId, id, identity, false), (info) => info.name)
      : Effect.succeed(undefined)
