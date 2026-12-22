/**
 * The Slack gate's actions. A post, a search and anything that lets someone
 * new see or act on something asks; plain lookups and status changes are
 * allowed. Giving another company lasting access and managing apps are denied
 * until the person changes the policy. Minting a token and opening a Socket Mode
 * connection are locked.
 */
import type { GrantCap, GrantLimit } from "../grant"
import type { Mode } from "../mode"
import type { ActionMeta } from "../policy"

export const slackActionNames = [
  "read",
  "message.read",
  "message.search",
  "message.post",
  "message.edit",
  "message.delete",
  "status.write",
  "interaction.respond",
  "content.write",
  "channel.write",
  "member.write",
  "file.publish",
  "share.write",
  "automation.write",
  "profile.write",
  "socket.open",
  "connect.write",
  "app.write",
  "credential.mint",
  "write.other",
] as const
export type SlackActionName = (typeof slackActionNames)[number]

/** The conditions a rule may name besides `when.agent`. */
export const slackConditionKeys = ["audience", "broadcast", "token"] as const
export type SlackConditionKey = (typeof slackConditionKeys)[number]

export type SlackActionMeta = ActionMeta<SlackConditionKey>

const limit = (minutes: number, uses: number): GrantLimit => ({ minutes, uses })
const hour = 60

/** scro looks up the token and the workspace for every action but `read`. */
const token: ReadonlyArray<SlackConditionKey> = ["token"]
/** The actions whose conversation scro looks up before it decides. */
const audience: ReadonlyArray<SlackConditionKey> = ["audience", "token"]
const message: ReadonlyArray<SlackConditionKey> = ["audience", "broadcast", "token"]

const meta = (
  description: string,
  defaultMode: Mode,
  conditions: ReadonlyArray<SlackConditionKey>,
  grantCap: GrantCap = "none",
  extra: Pick<SlackActionMeta, "capReason" | "loophole"> = {},
): SlackActionMeta => ({ description, defaultMode, grantCap, locked: false, conditions, ...extra })

const why = (capReason: string) => ({ capReason })
const loophole = (risk: string, narrower?: string) => ({ loophole: narrower === undefined ? { risk } : { risk, narrower } })
const oneChannel = "Allow it in one conversation, without broadcasts."

export const slackActions: Readonly<Record<SlackActionName, SlackActionMeta>> = {
  read: meta("Look up conversations, people, emoji and settings", "allow", [], limit(hour, 100), why("A lookup changes nothing in Slack.")),
  "message.read": meta("Read messages, files and canvases", "ask", audience, limit(8 * hour, 1000), {
    ...why("An agent that follows a conversation reads it again and again."),
    ...loophole("A user token reads every private channel and direct message of the person it belongs to.", "Allow it in one conversation, or in public channels only."),
  }),
  "message.search": meta("Search messages and files", "ask", token, limit(hour, 100), {
    ...why("One query can cover every conversation the token reaches, so a grant stays short."),
    ...loophole("One query can return text from every conversation the token reaches, private ones included.", "Allow message.read in the conversations the agent needs."),
  }),
  "message.post": meta("Post a message or share a file", "ask", message, limit(8 * hour, 200), {
    ...why("An agent working in a conversation posts many short messages."),
    ...loophole("An agent can send anything it read to everyone in the conversation, in your workspace's name.", oneChannel),
  }),
  "message.edit": meta("Edit a message", "ask", message, limit(8 * hour, 200), {
    ...why("A bot often edits its own message to show progress."),
    ...loophole("An edit replaces a message people already read.", oneChannel),
  }),
  "message.delete": meta("Delete a message or a file", "ask", audience, limit(hour, 20), {
    ...why("A deleted message cannot be restored, so a grant stays short."),
    ...loophole("A deleted message or file cannot be restored.", oneChannel),
  }),
  "status.write": meta("Add reactions, mark as read, start a file upload, or set a thread's status, title or prompts, which take free text", "allow", token, limit(hour, 100), why("A reaction, or a thread's short status, title or prompts, posts no message.")),
  "interaction.respond": meta("Open or update a view, or finish a workflow step", "ask", token, limit(8 * hour, 200), why("Each answers something a person just did in Slack.")),
  "content.write": meta("Change canvases, Lists, bookmarks, pins, reminders, to-dos or calls", "ask", audience, limit(hour, 20), why("These change content other people rely on, so a grant stays short.")),
  "channel.write": meta("Create, open, join, rename or archive a conversation, or set its topic", "ask", audience, limit(hour, 20), why("These change a conversation for everyone in it, so a grant stays short.")),
  "member.write": meta("Invite or remove people, or change user groups", "ask", audience, "none",
    loophole("An invite shows a private channel's whole history to someone new.", "Keep it asking, so you see each person.")),
  "file.publish": meta("Make a public link to a file", "ask", audience, "none",
    loophole("Anyone with the link can read the file, with no Slack account.", "Share the file in a channel instead.")),
  "share.write": meta("Change who can open a canvas, List, function or workflow", "ask", audience, "none",
    loophole("It can open private content to people who could not see it.", "Keep it asking, so you see who gets access.")),
  "automation.write": meta("Change Slackbot skills or featured workflows", "ask", token, "none",
    loophole("Slackbot then acts on the text outside scro.", "Keep it asking, so you read each change.")),
  "profile.write": meta("Change the profile, presence or Do Not Disturb", "ask", token, "none"),
  "socket.open": { description: "Open a Socket Mode connection, which scro does not support yet", defaultMode: "deny", grantCap: "none", locked: true, conditions: [] },
  "connect.write": meta("Share a channel with another company", "deny", audience, "none",
    loophole("It gives another company lasting access to a channel.", "Send the invite in Slack yourself.")),
  "app.write": meta("Install, change or remove Slack apps, or revoke the token", "deny", token, "none",
    loophole("It can remove an app from your workspace or change what the app may do.", "Manage the app at api.slack.com/apps yourself.")),
  "credential.mint": { description: "Create a Slack token or a connection that needs none", defaultMode: "deny", grantCap: "none", locked: true, conditions: [] },
  "write.other": meta("Any other listed method that changes something", "ask", token, limit(hour, 20), why("The rule and the grant name one method, and a grant stays short.")),
}

/** The actions an `allow` of which needs the person's explicit confirmation. */
const highImpact: ReadonlySet<SlackActionName> = new Set([
  "message.search",
  "message.post",
  "message.edit",
  "message.delete",
  "member.write",
  "file.publish",
  "share.write",
  "automation.write",
  "connect.write",
  "app.write",
])

export const isSlackHighImpact = (action: SlackActionName): boolean => highImpact.has(action)
