/** How a Slack action and the place it acts in read, for the agent, the audit log and the approval page. */
import { boundText } from "../render-model"
import { revealInvisible } from "../intent-schema"
import type { SlackCallAction } from "./classify"
import type { SlackConversationInfo } from "./lookups"
import type { SlackMethodName } from "./methods"

/** A channel name as Slack allows one: no space or punctuation, so it cannot pass for scro's own words. */
const channelName = /^[\p{L}\p{N}_-]{1,80}$/u

/**
 * The conversation in one word: `#general`, or an id. It never holds a
 * person's display name, which anyone in Slack may write, since the agent
 * and the queue read it as scro's.
 */
export const slackPlace = (conversation: string | undefined, info: SlackConversationInfo | undefined): string | undefined =>
  info?.name !== undefined && info.audience !== "group_dm" && channelName.test(info.name) ? `#${info.name}` : conversation

const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"] as const
const two = (n: number): string => String(n).padStart(2, "0")

/** `09:00 UTC on 3 Jan 2027`, or the argument itself when it is no time. */
export const timeWords = (seconds: string): string => {
  const at = new Date(Number(seconds) * 1000)
  return !/^\d{1,12}$/.test(seconds) || Number.isNaN(at.getTime())
    ? revealInvisible(seconds)
    : `${two(at.getUTCHours())}:${two(at.getUTCMinutes())} UTC on ${at.getUTCDate()} ${months[at.getUTCMonth()] ?? ""} ${at.getUTCFullYear()}`
}

const isMessage = (action: string): boolean => action.startsWith("message.")

/** The action and its place in one line. */
export const describeSlack = (action: SlackCallAction): string => {
  const { method, conversation, file, resource } = action.targets
  const what = isMessage(action.action) || action.action === "write.other" ? action.action : `${action.action} (${method})`
  const named = action.action === "write.other" ? `${what}:${method}` : what
  const place = slackPlace(conversation, action.conversationInfo)
  if (place !== undefined) return revealInvisible(`${named} ${action.action === "message.post" ? "to" : "in"} ${place}`)
  const item = file ?? resource
  return revealInvisible(item === undefined ? named : `${named} on ${boundText(item, 100)}`)
}

/**
 * `describeSlack` for what the agent reads. It names a conversation the whole
 * workspace can see by its name, and any other by id: the policy may deny the
 * agent the read that gave scro the name.
 */
export const describeSlackToAgent = ({ conversationInfo, ...action }: SlackCallAction): string =>
  describeSlack(action.targets.audience === "public" || action.targets.audience === "everyone" ? { ...action, ...(conversationInfo === undefined ? {} : { conversationInfo }) } : action)

const titles: Partial<Record<SlackMethodName | "download", string>> = {
  "chat.postMessage": "Post to {place}",
  "chat.meMessage": "Post to {place}",
  "chat.postEphemeral": "Show a message to one person in {place}",
  "chat.scheduleMessage": "Schedule a message to {place}",
  "chat.startStream": "Start a live message in {place}",
  "chat.appendStream": "Add to a live message in {place}",
  "chat.stopStream": "Finish a live message in {place}",
  "files.completeUploadExternal": "Share a file in {place}",
  "files.remote.share": "Share a file in {place}",
  "chat.update": "Edit a message in {place}",
  "chat.unfurl": "Add link previews in {place}",
  "chat.delete": "Delete a message in {place}",
  "chat.deleteScheduledMessage": "Cancel a scheduled message in {place}",
  "files.delete": "Delete a file",
  "files.comments.delete": "Delete a file comment",
  "files.sharedPublicURL": "Make a public link to a file",
  "files.revokePublicURL": "Remove a file's public link",
  "conversations.history": "Read messages in {place}",
  "conversations.replies": "Read a thread in {place}",
  "conversations.info": "Read the details and latest message of {place}",
  "reactions.get": "Read a message or a file and its reactions",
  "files.info": "Read a file",
  download: "Download a file",
  "canvases.getContent": "Read a canvas",
  "search.all": "Search messages and files",
  "search.messages": "Search messages",
  "search.files": "Search files",
  "assistant.search.context": "Search messages and files",
  "conversations.create": "Create a channel",
  "conversations.open": "Open a direct message",
  "conversations.join": "Join {place}",
  "conversations.leave": "Leave {place}",
  "conversations.rename": "Rename {place}",
  "conversations.setTopic": "Set the topic of {place}",
  "conversations.setPurpose": "Set the description of {place}",
  "conversations.archive": "Archive {place}",
  "conversations.unarchive": "Unarchive {place}",
  "conversations.invite": "Invite people to {place}",
  "conversations.kick": "Remove someone from {place}",
  "usergroups.create": "Create a user group",
  "usergroups.users.update": "Change who is in a user group",
  "users.profile.set": "Change the profile",
  "canvases.create": "Create a canvas",
  "canvases.edit": "Edit a canvas",
  "canvases.delete": "Delete a canvas",
  "canvases.access.set": "Change who can open a canvas",
  "slackLists.access.set": "Change who can open a List",
  "reminders.add": "Add a reminder",
}
const titleOf: Readonly<Partial<Record<string, string>>> = titles

/** `09:00 UTC on 3 Jan 2027 (1798966800.000100)`: Slack names a message by its time, and the digits tell two of one minute apart. */
export const messageTimeWords = (ts: string): string => (/^\d{10}\.\d{6}$/.test(ts) ? `${timeWords(ts.slice(0, 10))} (${ts})` : revealInvisible(ts))

const dmTitles: Partial<Record<SlackMethodName, string>> = {
  "chat.postEphemeral": "Show an ephemeral message to {place}",
  "chat.startStream": "Start a live message to {place}",
  "chat.appendStream": "Add to a live message to {place}",
  "chat.stopStream": "Finish a live message to {place}",
  "files.completeUploadExternal": "Share a file to {place}",
  "files.remote.share": "Share a file to {place}",
}
const dmTitleOf: Readonly<Partial<Record<string, string>>> = dmTitles

/** The approval page's heading: at most 80 characters, with the person's name for a direct message. */
export const slackTitle = (action: SlackCallAction, count: number): string => {
  const { method, conversation } = action.targets
  const info = action.conversationInfo
  if (count === 1 && method === "files.completeUploadExternal" && conversation === undefined) {
    return "Upload a file (unshared)"
  }
  const person = info?.person === undefined ? undefined : boundText(revealInvisible(info.personName ?? info.person), 50)
  const reply = method === "chat.postMessage" && action.targets.thread !== undefined
  if (count === 1 && method === "chat.postMessage" && person !== undefined) return reply ? `Reply in a thread with ${person}` : `Message ${person}`
  const place = count > 1 ? `${count} conversations` : (person ?? slackPlace(conversation, info) ?? "no conversation")
  const template = (reply ? "Reply in a thread in {place}" : (count === 1 && person !== undefined ? dmTitleOf[method] : undefined) ?? titleOf[method]) ?? (conversation === undefined ? method : `${method} in {place}`)
  return boundText(template.replace("{place}", () => place), 80)
}
