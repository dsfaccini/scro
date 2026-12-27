/**
 * Slack grants, over the generic bounds and spending of `../grant.ts`.
 *
 * Every grant names the workspace. A grant for messages also names the
 * audience its conversation had, so it stops the moment the channel is shared
 * with another company, and it leaves out a message that notifies a group
 * unless the approved one did. An action whose audience scro could not read
 * gets no grant.
 *
 * Widths:
 * - `thread`: replies in one thread, not ones also shown in the channel;
 * - `conversation`: one conversation;
 * - `anyPublic`: every public channel of the workspace, never the general
 *   channel or one shared with another company;
 * - `…PostEdit`: the same, for both posts and edits;
 * - `…Broadcast`: the same, for messages that notify a group too;
 * - `method`: one method on the same conversation, file and item, for actions
 *   that send no message.
 */
import { Result, Schema } from "effect"
import {
  coveringGrantsWith,
  fitsCap,
  type GrantCap,
  GrantError,
  grantGroupContains,
  grantGroupMatches,
  GrantLimit,
  grantSchema,
  grantStatus,
  type GrantUse,
  groupOf,
  tighterCap,
} from "../grant"
import { canonicalJson } from "../intent"
import type { SlackCallAction, SlackTargets } from "./classify"
import { SlackActionNameSchema, SlackAudienceSchema, SlackConversationId, type SlackDecision, slackGrantCapFor, type SlackPolicy, SlackWorkspaceId } from "./policy"

export const slackGrantWidths = [
  "thread",
  "conversation",
  "conversationPostEdit",
  "anyPublic",
  "anyPublicPostEdit",
  "conversationBroadcast",
  "conversationPostEditBroadcast",
  "method",
] as const
export const SlackGrantWidth = Schema.Literals(slackGrantWidths)
export type SlackGrantWidth = typeof SlackGrantWidth.Type

export const SlackGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: SlackActionNameSchema,
  width: SlackGrantWidth,
  workspace: SlackWorkspaceId,
  conversation: Schema.optionalKey(SlackConversationId),
  audience: Schema.optionalKey(SlackAudienceSchema),
  thread: Schema.optionalKey(Schema.NonEmptyString),
  /** Covers both `message.post` and `message.edit`. */
  postAndEdit: Schema.optionalKey(Schema.Literal(true)),
  /** Covers messages that notify a group. */
  broadcast: Schema.optionalKey(Schema.Literal(true)),
  method: Schema.optionalKey(Schema.NonEmptyString),
  file: Schema.optionalKey(Schema.NonEmptyString),
  resource: Schema.optionalKey(Schema.NonEmptyString),
  limit: GrantLimit,
})
export type SlackGrantScope = typeof SlackGrantScope.Type

export const SlackGrant = grantSchema(SlackGrantScope)
export type SlackGrant = typeof SlackGrant.Type

type Place = "thread" | "conversation" | "anyPublic" | "method"

const widthParts: Readonly<Record<SlackGrantWidth, { readonly place: Place; readonly postAndEdit: boolean; readonly broadcast: boolean }>> = {
  thread: { place: "thread", postAndEdit: false, broadcast: false },
  conversation: { place: "conversation", postAndEdit: false, broadcast: false },
  conversationPostEdit: { place: "conversation", postAndEdit: true, broadcast: false },
  anyPublic: { place: "anyPublic", postAndEdit: false, broadcast: false },
  anyPublicPostEdit: { place: "anyPublic", postAndEdit: true, broadcast: false },
  conversationBroadcast: { place: "conversation", postAndEdit: false, broadcast: true },
  conversationPostEditBroadcast: { place: "conversation", postAndEdit: true, broadcast: true },
  method: { place: "method", postAndEdit: false, broadcast: false },
}

export const slackPlaceOf = (width: SlackGrantWidth): Place => widthParts[width].place

const isPostOrEdit = (action: string): boolean => action === "message.post" || action === "message.edit"
const isMessageAction = (action: string): boolean => action.startsWith("message.") && action !== "message.search"

/** The cap in force for `action` at `width`: the tighter of the two when it covers both posts and edits. */
export const slackWidthCapFor = (policy: Pick<SlackPolicy, "grantCaps">, action: SlackGrantScope["action"], width: SlackGrantWidth): GrantCap =>
  widthParts[width].postAndEdit ? tighterCap(slackGrantCapFor(policy, "message.post"), slackGrantCapFor(policy, "message.edit")) : slackGrantCapFor(policy, action)

/** Why `action` gets no grant, without its final period, or `undefined` when it can. The cap is checked apart. */
export const slackGrantIssue = (action: SlackCallAction): string | undefined => {
  const { targets, conversationInfo, fileInfo, identity } = action
  const problem = conversationInfo?.problem ?? (targets.conversation === undefined ? fileInfo?.problem : undefined)
  if (targets.workspace === undefined) return `scro could not read the token's workspace${identity?.problem === undefined ? "" : `: ${identity.problem}`}, so it gets no grant`
  if (isMessageAction(action.action) && targets.conversation === undefined && targets.file === undefined) return "The request names no conversation, so it gets no grant"
  if (targets.audience === "unknown") {
    const hint = problem !== undefined && problem.includes("lacks the scope") ? " (add it at api.slack.com/apps)" : ""
    return `scro could not read who sees this${problem === undefined ? "" : `: ${problem}${hint}`}, so it gets no grant`
  }
  return undefined
}

/** The widths offered for `action`, narrowest first. */
export const slackGrantWidthsFor = (action: SlackCallAction): ReadonlyArray<SlackGrantWidth> => {
  if (slackGrantIssue(action) !== undefined) return []
  if (!isMessageAction(action.action)) return ["method"]
  const { audience, broadcast, replyBroadcast, thread } = action.targets
  const both = isPostOrEdit(action.action)
  if (broadcast === true) return both ? ["conversationBroadcast", "conversationPostEditBroadcast"] : ["conversationBroadcast"]
  return [
    ...(action.action === "message.post" && thread !== undefined && replyBroadcast !== true ? (["thread"] as const) : []),
    "conversation",
    ...(both ? (["conversationPostEdit"] as const) : []),
    ...(audience === "public" && action.action !== "message.delete" ? (["anyPublic"] as const) : []),
    ...(audience === "public" && both ? (["anyPublicPostEdit"] as const) : []),
  ]
}

export interface SlackGrantOptions {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: SlackCallAction
  readonly width: SlackGrantWidth
  readonly limit: GrantLimit
}

/** The scope `width` gives `action`; `undefined` when the action is not offered it. */
export const slackGrantScopeOf = ({ agentId, groupId, action, width, limit }: SlackGrantOptions): SlackGrantScope | undefined => {
  const { targets } = action
  if (targets.workspace === undefined || !slackGrantWidthsFor(action).includes(width)) return undefined
  const { place, postAndEdit, broadcast } = widthParts[width]
  return {
    agentId,
    ...(groupId === undefined ? {} : { groupId }),
    action: action.action,
    width,
    workspace: targets.workspace,
    ...(place === "anyPublic" || targets.conversation === undefined ? {} : { conversation: targets.conversation }),
    ...(targets.audience === undefined ? {} : { audience: targets.audience }),
    ...(place === "thread" && targets.thread !== undefined ? { thread: targets.thread } : {}),
    ...(postAndEdit ? { postAndEdit: true } : {}),
    ...(broadcast ? { broadcast: true } : {}),
    ...(place !== "method"
      ? {}
      : { method: targets.method, ...(targets.file === undefined ? {} : { file: targets.file }), ...(targets.resource === undefined ? {} : { resource: targets.resource }) }),
    limit,
  }
}

export const checkedSlackGrant = (
  policy: Pick<SlackPolicy, "grantCaps">,
  options: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: SlackCallAction },
  scope: SlackGrantScope,
  signedText: string,
): Result.Result<SlackGrantScope, GrantError> => {
  const fail = (reason: string, message: string) => Result.fail(new GrantError({ reason, message }))
  if (scope.groupId !== undefined && scope.groupId !== groupOf(options.instanceId)) return fail("scope-mismatch", "the grant names another session or group")
  const cap = slackWidthCapFor(policy, options.action.action, scope.width)
  if (cap === "none") return fail("not-grantable", `${options.action.action} cannot be granted`)
  const issue = slackGrantIssue(options.action)
  if (issue !== undefined) return fail("not-grantable", issue)
  if (!fitsCap(scope.limit, cap)) return fail("cap-exceeded", `${options.action.action} grants are capped at ${cap.minutes} min and ${cap.uses} uses`)
  const expected = slackGrantScopeOf({ agentId: options.agentId, groupId: scope.groupId, action: options.action, width: scope.width, limit: scope.limit })
  return expected !== undefined && Result.getOrUndefined(canonicalJson(expected)) === signedText
    ? Result.succeed(expected)
    : fail("scope-mismatch", "the grant is not one the policy in force offers for this approval")
}

const coversAction = (scope: SlackGrantScope, action: string): boolean => scope.action === action || (scope.postAndEdit === true && isPostOrEdit(action))

const coversPlace = (scope: SlackGrantScope, targets: Partial<SlackTargets>): boolean => {
  switch (slackPlaceOf(scope.width)) {
    case "anyPublic":
      return targets.audience === "public"
    case "thread":
      return scope.thread !== undefined && scope.thread === targets.thread && targets.replyBroadcast !== true && scope.conversation === targets.conversation && scope.audience === targets.audience
    case "conversation":
      return scope.conversation !== undefined && scope.conversation === targets.conversation && scope.audience === targets.audience
    case "method":
      return (
        scope.method === targets.method &&
        scope.conversation === targets.conversation &&
        scope.audience === targets.audience &&
        scope.file === targets.file &&
        scope.resource === targets.resource
      )
  }
}

export const slackGrantCovers = (
  policy: Pick<SlackPolicy, "grantCaps">,
  grant: SlackGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: SlackCallAction; readonly now: number },
): boolean => {
  const { scope } = grant
  const { action } = request
  return (
    grantStatus(grant, request.now) === "active" &&
    fitsCap(scope.limit, slackWidthCapFor(policy, scope.action, scope.width)) &&
    scope.agentId.toLowerCase() === request.agentId.toLowerCase() &&
    grantGroupMatches(scope.groupId, request.instanceId) &&
    slackGrantIssue(action) === undefined &&
    coversAction(scope, action.action) &&
    scope.workspace === action.targets.workspace &&
    (scope.broadcast === true || action.targets.broadcast !== true) &&
    coversPlace(scope, action.targets)
  )
}

/** Whether `a` covers every request `b` covers. */
export const slackGrantContains = (a: SlackGrantScope, b: SlackGrantScope): boolean => {
  if (a.agentId.toLowerCase() !== b.agentId.toLowerCase() || !grantGroupContains(a.groupId, b.groupId) || a.workspace !== b.workspace) return false
  if (!coversAction(a, b.action) || (b.postAndEdit === true && a.postAndEdit !== true) || (b.broadcast === true && a.broadcast !== true)) return false
  const placeA = slackPlaceOf(a.width)
  const placeB = slackPlaceOf(b.width)
  if (placeA === "method" || placeB === "method") return placeA === placeB && coversPlace(a, { ...b })
  if (placeB === "anyPublic") return placeA === "anyPublic"
  if (placeA === "thread" && placeB !== "thread") return false
  return coversPlace(a, { ...b })
}

export const coveringSlackGrants = (
  policy: Pick<SlackPolicy, "grantCaps">,
  decision: SlackDecision,
  grants: ReadonlyArray<SlackGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined => coveringGrantsWith((grant: SlackGrant, action: SlackCallAction) => slackGrantCovers(policy, grant, { ...request, action }), decision, grants)
