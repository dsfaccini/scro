/**
 * Gate-owned `ScopeAxis` descriptors for Slack: the conversation, the thread
 * and the action. Only the conversation is observable (#76): threads are
 * short-lived.
 */
import type { ScopeAxis } from "../scope-axis"

export const slackConversationAxis: ScopeAxis = {
  id: "conversation",
  label: "Conversation",
  targetSlot: "conversation",
  tone: "a",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: { dimension: "conversation", partitionKey: "workspace", valuePattern: "^[CDG][A-Z0-9]{8,}$" },
}

export const slackThreadAxis: ScopeAxis = {
  id: "thread",
  label: "Thread",
  targetSlot: "thread",
  tone: "b",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: false,
  options: [],
}

export const slackActionAxis: ScopeAxis = {
  id: "action",
  label: "Action",
  targetSlot: "action",
  tone: "c",
  placement: "secondary",
  appliesToGrant: true,
  appliesToStopAsking: false,
  options: [],
}

export const slackScopeAxes: ReadonlyArray<ScopeAxis> = [slackConversationAxis, slackThreadAxis, slackActionAxis]
