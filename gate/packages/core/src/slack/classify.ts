/**
 * The Slack classifier. One call names one method, whose action the method
 * table gives; a call that names several conversations, or a file shared in
 * several, gives one action for each, and the strictest decides. The conversation's audience is looked up,
 * never taken from the request.
 */
import { Effect, Result } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import type { ClassifiedCall, Unclassified } from "../gate-module"
import { type SlackActionName, slackActions } from "./actions"
import {
  idsArgument,
  readSlackCall,
  slackApiHost,
  type SlackArguments,
  slackConversationPattern,
  slackFilesHost,
  slackUserPattern,
  textArgument,
} from "./arguments"
import {
  type SlackAudience,
  slackConversation,
  type SlackConversationInfo,
  slackFile,
  type SlackFileInfo,
  type SlackIdentity,
  slackIdentity,
  type SlackResolver,
  type SlackTokenKind,
} from "./lookups"
import { isSlackBroadcast } from "./message"
import type { SlackMethod } from "./methods"

export const slackGateId = "slack"
export const slackHosts: ReadonlyArray<string> = [slackApiHost, slackFilesHost]

export const slackTargetKinds = [
  "method",
  "workspace",
  "token",
  "conversation",
  "person",
  "audience",
  "broadcast",
  "replyBroadcast",
  "thread",
  "file",
  "resource",
] as const
export type SlackTargetKind = (typeof slackTargetKinds)[number]

/** What an action does it to, as the person signs it. A fact scro did not look up for the action is absent. */
export interface SlackTargets {
  /** The Slack method, or `download` for a file download. */
  readonly method: string
  readonly workspace?: string
  readonly token?: SlackTokenKind
  /** A conversation's id, or the id of the person whose direct message it is. */
  readonly conversation?: string
  readonly person?: string
  readonly audience?: SlackAudience
  /** Whether the message notifies a group, on an action that sends text. */
  readonly broadcast?: boolean
  /** A thread reply Slack also shows in the channel. */
  readonly replyBroadcast?: boolean
  readonly thread?: string
  readonly file?: string
  readonly resource?: string
}

export interface SlackCallAction {
  readonly action: SlackActionName
  /** The method, on `write.other`. */
  readonly operation?: string
  readonly targets: SlackTargets
  readonly unresolved: ReadonlyArray<SlackTargetKind>
  readonly conversationInfo?: SlackConversationInfo
  readonly fileInfo?: SlackFileInfo
  readonly identity?: SlackIdentity
}

export const slackDownload = "download"

/** The most conversations one call may name: each one costs a lookup and a line on the approval page. */
const conversationLimit = 10

/** The conversations a call names, once each. */
const conversationsOf = (method: SlackMethod, args: SlackArguments): Result.Result<ReadonlyArray<string>, Unclassified> => {
  const named = (method.conversation ?? []).flatMap((name) => idsArgument(args, name))
  // One person in `users` opens a direct message with them.
  const people = method.name === "conversations.open" && named.length === 0 ? idsArgument(args, "users") : []
  const ids = [...new Set([...named, ...(people.length === 1 ? people : [])])]
  if (!ids.every((id) => slackConversationPattern.test(id) || slackUserPattern.test(id))) {
    return Result.fail({ code: "channel_name", message: "send the channel's ID, not its name. conversations.list gives it." })
  }
  return ids.length > conversationLimit
    ? Result.fail({ code: "too_many", message: `name at most ${conversationLimit} conversations in one call.` })
    : Result.succeed(ids)
}

const sendsMessage = (action: SlackActionName): boolean => action === "message.post" || action === "message.edit"
const readsAudience = (action: SlackActionName): boolean => slackActions[action].conditions.includes("audience")

const definedTargets = (targets: { readonly [K in keyof SlackTargets]: SlackTargets[K] | undefined } & { readonly method: string }): SlackTargets => {
  const { method, workspace, token, conversation, person, audience, broadcast, replyBroadcast, thread, file, resource } = targets
  return {
    method,
    ...(workspace === undefined ? {} : { workspace }),
    ...(token === undefined ? {} : { token }),
    ...(conversation === undefined ? {} : { conversation }),
    ...(person === undefined ? {} : { person }),
    ...(audience === undefined ? {} : { audience }),
    ...(broadcast === undefined ? {} : { broadcast }),
    ...(replyBroadcast === undefined ? {} : { replyBroadcast }),
    ...(thread === undefined ? {} : { thread }),
    ...(file === undefined ? {} : { file }),
    ...(resource === undefined ? {} : { resource }),
  }
}

/** What one call does before scro knows where it does it. */
interface SlackAct {
  readonly action: SlackActionName
  readonly method: string
  readonly conversations: ReadonlyArray<string>
  readonly file?: string | undefined
  /** Whether it acts on a file, a canvas or a List that scro cannot tell from its arguments. */
  readonly unseenItem?: boolean | undefined
  readonly resource?: string | undefined
  readonly thread?: string | undefined
  readonly broadcast?: boolean | undefined
  readonly replyBroadcast?: boolean | undefined
}

const locate = (credentialId: string, act: SlackAct, fresh: boolean): Effect.Effect<ReadonlyArray<SlackCallAction>, never, SlackResolver> =>
  Effect.gen(function* () {
    const { action, method } = act
    const operation = action === "write.other" ? { operation: method } : {}
    if (action === "read" || slackActions[action].locked) return [{ action, targets: { method }, unresolved: [] }]
    const identity = yield* slackIdentity(credentialId)
    const fileInfo = act.file !== undefined && action !== "status.write" ? yield* slackFile(credentialId, act.file, fresh) : undefined
    const of = (conversation: string | undefined, info: SlackConversationInfo | undefined, audience: SlackAudience | undefined): SlackCallAction => ({
      action,
      ...operation,
      targets: definedTargets({
        method,
        workspace: identity.workspace,
        token: identity.token,
        conversation,
        person: info?.person,
        audience,
        broadcast: act.broadcast,
        replyBroadcast: act.replyBroadcast,
        thread: act.thread,
        file: act.file,
        resource: act.resource,
      }),
      unresolved: [],
      ...(info === undefined ? {} : { conversationInfo: info }),
      ...(fileInfo === undefined ? {} : { fileInfo }),
      identity,
    })
    if (!readsAudience(action)) return act.conversations.length === 0 ? [of(undefined, undefined, undefined)] : act.conversations.map((id) => of(id, undefined, undefined))
    // Acting on a file acts in every conversation it is shared in. A post only sends it to the ones the call names.
    const item = action === "message.post" ? undefined : fileInfo
    const conversations = [...new Set([...act.conversations, ...(item?.sharedIn ?? [])])]
    const located = conversations.slice(0, conversationLimit)
    const draftUpload = method === "files.completeUploadExternal" && conversations.length === 0
    const needsPlace = (action.startsWith("message.") && !draftUpload) || action === "file.publish" || action === "connect.write"
    const unseen =
      act.unseenItem === true ||
      item?.problem !== undefined ||
      conversations.length > located.length ||
      (needsPlace && (conversations.length === 0 || item?.sharedIn.length === 0))
    const places = yield* Effect.forEach(located, (id) => Effect.map(slackConversation(credentialId, id, identity, fresh), (info) => of(id, info, info.audience)))
    if (unseen) return [...places, of(undefined, undefined, "unknown")]
    if (places.length === 0) return [of(undefined, undefined, undefined)]
    return method === "conversations.info" ? places.map((place): SlackCallAction => (isPublicPlace(place) ? { action: "read", targets: { method }, unresolved: [] } : place)) : places
  })

const isPublicPlace = ({ targets }: SlackCallAction): boolean => targets.audience === "public" || targets.audience === "everyone"

const actOf = (method: SlackMethod, args: SlackArguments): Result.Result<SlackAct, Unclassified> =>
  Result.flatMap(method.action === "read" ? Result.succeed([]) : conversationsOf(method, args), (conversations) => {
    const sends = sendsMessage(method.action)
    const thread = textArgument(args, "thread_ts")
    const file = method.file === undefined ? undefined : textArgument(args, method.file)
    if (method.name === "chat.unfurl" && (args.unfurl_id !== undefined || args.source !== undefined) && (args.channel !== undefined || args.ts !== undefined)) {
      return Result.fail({ code: "two_messages", message: "name the message by channel and ts, or by unfurl_id and source, not both." })
    }
    const replyBroadcast = sends && textArgument(args, "reply_broadcast") !== undefined && textArgument(args, "reply_broadcast") !== "false"
    return Result.succeed({
      action: method.action,
      method: method.name,
      conversations,
      ...(method.file === undefined ? {} : { file, unseenItem: args.file_comment !== undefined || (file === undefined && conversations.length === 0) }),
      ...(method.resource === undefined ? {} : { resource: textArgument(args, method.resource) }),
      ...(sends ? { broadcast: isSlackBroadcast(method.name, args), thread, ...(replyBroadcast ? { replyBroadcast } : {}) } : {}),
    })
  })

/** Classifies one Slack call. `fresh` reads every fact again, for an approval. */
export const classifySlack = (
  call: AuthorizeRequest,
  options: { readonly fresh: boolean } = { fresh: false },
): Effect.Effect<ClassifiedCall<SlackCallAction>, Unclassified, SlackResolver> =>
  Effect.gen(function* () {
    const read = yield* Effect.fromResult(readSlackCall(call))
    const [credentialId, second] = call.credential_ids
    if (second !== undefined) {
      return yield* Effect.fail({ code: "several_credentials", message: `several Slack credentials fit this call (${call.credential_ids.join(", ")}). Send one credential's placeholder as the token.` })
    }
    if (read._tag === "Download") {
      return { url: read.url, actions: yield* locate(credentialId, { action: "message.read", method: slackDownload, conversations: [], file: read.file }, options.fresh) }
    }
    const act = yield* Effect.fromResult(actOf(read.method, read.args))
    return { url: read.url, actions: yield* locate(credentialId, act, options.fresh) }
  })
