/**
 * The Google Workspace gate's action table: each action's default mode,
 * grant cap, loophole warning, the conditions its rules may name and whether
 * it is locked. Which methods land in which action is `method-actions.ts`.
 */
import type { GrantCap, GrantLimit } from "../grant"
import type { Mode } from "../mode"
import type { ActionMeta } from "../policy"

export const workspaceActionNames = [
  "mail.read",
  "mail.draft",
  "mail.organize",
  "mail.trash",
  "mail.send",
  "mail.insert",
  "mail.delete",
  "mail.settings_write",
  "mail.forward_write",
  "mail.sender_write",
  "mail.delegate_write",
  "file.read",
  "file.create",
  "file.convert",
  "file.write",
  "file.comment",
  "file.trash",
  "file.delete",
  "file.share",
  "file.unshare",
  "file.share_public",
  "file.transfer",
  "file.token_mint",
  "drive.destroy",
  "event.read",
  "event.write",
  "event.invite",
  "event.delete",
  "event.move",
  "calendar.share",
  "calendar.destroy",
  "calendar.clear",
  "watch",
  "write.other",
] as const
export type WorkspaceActionName = (typeof workspaceActionNames)[number]

/** The conditions a rule can name besides `agent`. `recipient` is who a send, a share or an invitation reaches. */
export const workspaceConditionKeys = ["recipient", "recipientDomain", "attachments", "file", "folder", "calendar"] as const
export type WorkspaceConditionKey = (typeof workspaceConditionKeys)[number]

export type WorkspaceActionMeta = ActionMeta<WorkspaceConditionKey>

const hour20: GrantLimit = { minutes: 60, uses: 20 }

type Conditions = ReadonlyArray<WorkspaceConditionKey>

const meta = (description: string, defaultMode: Mode, conditions: Conditions, grantCap: GrantCap = "none"): WorkspaceActionMeta => ({
  description,
  defaultMode,
  grantCap,
  locked: false,
  conditions,
})
const capped = (description: string, defaultMode: Mode, conditions: Conditions, capReason: string): WorkspaceActionMeta => ({
  ...meta(description, defaultMode, conditions, hour20),
  capReason,
})
const locked = (description: string, conditions: Conditions = []): WorkspaceActionMeta => ({ ...meta(description, "deny", conditions), locked: true })
const loophole = (m: WorkspaceActionMeta, risk: string, narrower: string): WorkspaceActionMeta => ({ ...m, loophole: { risk, narrower } })

export const workspaceActions: Readonly<Record<WorkspaceActionName, WorkspaceActionMeta>> = {
  "mail.read": loophole(
    capped("Read mail: messages, threads, attachments, labels and settings", "allow", [], "Each read can expose a private message, so grants stay capped at 1 h and 20 uses."),
    "Mail holds password-reset links and sign-in codes for other services, and an agent that reads them can sign in there without scro.",
    "Set mail.read to ask, or connect the account without a Gmail scope.",
  ),
  "mail.draft": capped("Create or update a draft", "allow", [], "A draft reaches nobody until it is sent, so grants stay capped at 1 h and 20 uses."),
  "mail.organize": capped(
    "Change labels, archive, mark as read or take out of the trash",
    "allow",
    [],
    "Changing labels can move mail out of sight, so grants stay capped at 1 h and 20 uses.",
  ),
  "mail.trash": capped("Move mail to the trash or to spam", "ask", [], "Google deletes trashed mail after 30 days, so grants stay capped at 1 h and 20 uses."),
  "mail.send": loophole(
    capped(
      "Send mail",
      "ask",
      ["recipient", "recipientDomain", "attachments"],
      "Sent mail cannot be taken back and a grant covers any content, so grants stay capped at 1 h and 20 uses.",
    ),
    "An internal address can be a group with members outside the organization, or can forward its mail outside it.",
    "Scope the rule to one person's address, with no attachments.",
  ),
  "mail.insert": loophole(
    capped("Put a message in the mailbox without sending it", "ask", [], "An inserted message can look like received mail, so grants stay capped at 1 h and 20 uses."),
    "An inserted message can carry any sender, so it can pass for mail that person sent you.",
    "Leave mail.insert asking, so each message shows its sender before it is added.",
  ),
  "mail.delete": meta("Delete messages, threads, drafts or labels for good", "ask", []),
  "mail.settings_write": loophole(
    meta("Change mail settings: a filter, the vacation reply, IMAP, POP, the language or an alias", "ask", []),
    "A filter can hide future mail such as security alerts, and an alias's reply address can send replies to someone else.",
    "Leave mail.settings_write asking, so each change shows what it does.",
  ),
  "mail.forward_write": loophole(
    meta("Forward mail to another address: a forwarding filter, address or auto-forwarding", "deny", []),
    "Google keeps forwarding every matching message to that address, without scro.",
    "Keep it denied, and set up forwarding yourself in Gmail's settings.",
  ),
  "mail.sender_write": loophole(
    meta("Add a sender address, relay mail through another server, or change a signing or encryption key", "deny", []),
    "Mail sent as an alias can pass through another server, which reads each message without scro.",
    "Keep it denied, and add the alias yourself in Gmail's settings.",
  ),
  "mail.delegate_write": locked("Give another person access to the mailbox, or take it away"),
  "file.read": capped(
    "Read files: metadata, content, comments, sharing and shared drives",
    "allow",
    ["file"],
    "Each read can expose a private file, so grants stay capped at 1 h and 20 uses.",
  ),
  "file.create": capped("Create a file outside any named folder", "allow", [], "A new file takes the account's default sharing, so grants stay capped at 1 h and 20 uses."),
  "file.convert": loophole(
    meta("Turn uploaded or copied content into a Google Docs, Sheets, Slides or Drawings file, or make an Apps Script project", "ask", ["file"]),
    "A formula in the content may make Google fetch an outside address, which can carry data out without scro.",
    "Upload the file in its own format, without a Google type.",
  ),
  "file.write": loophole(
    capped(
      "Change a file, or put one in a folder: edit, copy, rename, move, create in a named folder",
      "ask",
      ["file", "folder"],
      "An edit replaces a file's content, so grants stay capped at 1 h and 20 uses.",
    ),
    "Everyone who can open a shared file or folder sees what is written there, and moving a file into a shared folder shares it with them.",
    "Scope the rule to one file or folder that only you can open.",
  ),
  "file.comment": capped(
    "Add, change or delete a comment or reply on a file",
    "ask",
    ["file"],
    "Google can email a comment to people who can open the file, so grants stay capped at 1 h and 20 uses.",
  ),
  "file.trash": capped("Move a file to the trash", "ask", ["file"], "Google deletes trashed files after 30 days, so grants stay capped at 1 h and 20 uses."),
  "file.delete": meta("Delete a file or a revision for good; a folder takes its contents with it", "ask", ["file"]),
  "file.share": loophole(
    capped(
      "Share a file with a person or group, or change what they may do with it or who can share, copy or open it",
      "ask",
      ["file", "recipient", "recipientDomain"],
      "The grantee keeps the access after the grant ends, so grants stay capped at 1 h and 20 uses.",
    ),
    "The grantee opens the file without scro, a group can have members outside the organization, and sharing a folder shares everything put in it later.",
    "Scope the rule to one file and one person's address.",
  ),
  "file.unshare": capped("Take away someone's access to a file", "ask", ["file"], "Removed access has to be given again by hand, so grants stay capped at 1 h and 20 uses."),
  "file.share_public": loophole(
    meta("Share a file with anyone who has the link or a whole domain, or publish it", "ask", ["file"]),
    "Anyone with the link reads the file without scro.",
    "Share the file with named people instead.",
  ),
  "file.transfer": loophole(
    meta("Make someone else the owner of a file", "deny", ["file", "recipient", "recipientDomain"]),
    "The new owner can take away your access to the file.",
    "Keep it denied, and transfer the file yourself in Drive.",
  ),
  "file.token_mint": locked("Mint a token for client-side encryption keys"),
  "drive.destroy": loophole(
    meta("Empty the trash or delete a shared drive", "deny", []),
    "Every file in the trash is gone at once, and nobody can restore it.",
    "Keep it denied, and delete files one by one.",
  ),
  "event.read": capped("Read events, calendars and free/busy times", "allow", ["calendar"], "Each read can expose a private event, so grants stay capped at 1 h and 20 uses."),
  "event.write": capped(
    "Create or change an event that has no guests",
    "ask",
    ["calendar"],
    "Everyone who can see the calendar sees the event, so grants stay capped at 1 h and 20 uses.",
  ),
  "event.invite": loophole(
    capped(
      "Create or change an event that has guests, or that declines meetings for you",
      "ask",
      ["calendar", "recipient", "recipientDomain"],
      "Google can email each guest the event's text, so grants stay capped at 1 h and 20 uses.",
    ),
    "Google emails the event's text to guests, an event that declines meetings answers their organizers, and an internal guest can be a group with members outside the organization.",
    "Scope the rule to one person's address on one calendar.",
  ),
  "event.delete": capped("Delete an event or a series of events", "ask", ["calendar"], "A deleted event is cancelled for every guest, so grants stay capped at 1 h and 20 uses."),
  "event.move": capped("Move an event to another calendar, which changes its organizer", "ask", ["calendar"], "A moved event gets another organizer, so grants stay capped at 1 h and 20 uses."),
  "calendar.share": loophole(
    meta("Change who can see or edit a calendar", "ask", ["calendar"]),
    "Whoever gets access reads the calendar without scro, and the scope type default makes it public.",
    "Share the calendar with one person's address.",
  ),
  "calendar.destroy": loophole(
    meta("Delete a calendar or transfer its ownership", "deny", ["calendar"]),
    "Every event on the calendar is gone or under someone else's control.",
    "Keep it denied, and do it yourself in Calendar's settings.",
  ),
  "calendar.clear": locked("Delete every event on the primary calendar", ["calendar"]),
  watch: loophole(
    meta("Open a push channel, which tells an outside address about each change", "ask", ["file", "calendar"]),
    "Google notifies that address of each change without scro, until the channel expires.",
    "Leave watch asking, so each channel shows the address it notifies.",
  ),
  "write.other": capped("Any other write method of the pinned documents", "ask", [], "scro knows only the method and its path, so grants stay capped at 1 h and 20 uses."),
}
