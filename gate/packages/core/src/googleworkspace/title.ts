/**
 * What a Google Workspace request does, in a few words: the title of its
 * approval, from the method and what the classifier found, never from text
 * the agent chose.
 */
import { operationWords } from "../render-model"
import { workspaceActions } from "./actions"
import { workspaceUploads } from "./facts"
import type { WorkspaceIntent, WorkspaceIntentAction } from "./intent"
import { workspaceOtherAction } from "./policy"

const otherTitles: Readonly<Record<string, string>> = {
  "gmail.users.stop": "Stop Gmail push notices",
  "calendar.channels.stop": "Stop a Calendar push channel",
  "drive.channels.stop": "Stop a Drive push channel",
  "drive.accessproposals.resolve": "Reject a request for access to a file",
  "drive.approvals.approve": "Approve a file approval request",
  "drive.approvals.cancel": "Cancel a file approval request",
  "drive.approvals.comment": "Comment on a file approval request",
  "drive.approvals.decline": "Reject a file approval request",
  "drive.approvals.reassign": "Assign a file approval request to someone else",
  "drive.approvals.start": "Start a file approval request",
  "drive.drives.create": "Create a shared drive",
  "drive.drives.hide": "Mark a shared drive as hidden",
  "drive.drives.unhide": "Restore a hidden shared drive to view",
  "drive.drives.update": "Change a shared drive's settings",
  "drive.teamdrives.create": "Create a shared drive",
  "drive.teamdrives.update": "Change a shared drive's settings",
  "calendar.calendars.insert": "Create a calendar",
  "calendar.calendars.patch": "Change a calendar's settings",
  "calendar.calendars.update": "Change a calendar's settings",
  "calendar.calendarList.insert": "Add a calendar to your list",
  "calendar.calendarList.delete": "Remove a calendar from your list",
  "calendar.calendarList.patch": "Change a calendar's list settings",
  "calendar.calendarList.update": "Change a calendar's list settings",
}

/** Human-readable title for a `write.other` Google Workspace discovery method. */
export const workspaceOtherTitle = (methodId: string): string =>
  otherTitles[methodId] ?? operationWords(methodId.split(".").slice(-2).toReversed().join("."))

const otherRulePhrases: Readonly<Record<string, string>> = {
  "gmail.users.stop": "stop Gmail push notices",
  "calendar.channels.stop": "stop any Calendar push channel",
  "drive.channels.stop": "stop any Drive push channel",
  "drive.accessproposals.resolve": "reject any request for access to any file",
  "drive.approvals.approve": "approve any file approval request on any file",
  "drive.approvals.cancel": "cancel any file approval request on any file",
  "drive.approvals.comment": "comment on any file approval request on any file",
  "drive.approvals.decline": "reject any file approval request on any file",
  "drive.approvals.reassign": "assign any file approval request on any file to someone else",
  "drive.approvals.start": "start any file approval request on any file",
  "drive.drives.create": "create any shared drive",
  "drive.drives.hide": "mark any shared drive as hidden",
  "drive.drives.unhide": "restore any hidden shared drive to view",
  "drive.drives.update": "change any shared drive's settings",
  "drive.teamdrives.create": "create any shared drive",
  "drive.teamdrives.update": "change any shared drive's settings",
  "calendar.calendars.insert": "create any calendar",
  "calendar.calendars.patch": "change any calendar's settings",
  "calendar.calendars.update": "change any calendar's settings",
  "calendar.calendarList.insert": "add any calendar to your list",
  "calendar.calendarList.delete": "remove any calendar from your list",
  "calendar.calendarList.patch": "change any calendar's list settings",
  "calendar.calendarList.update": "change any calendar's list settings",
}

/** Wildcard-scoped phrase for an unscoped `write.other:<methodId>` stop-asking rule. */
export const workspaceOtherRulePhrase = (methodId: string): string =>
  otherRulePhrases[methodId] ?? `run any ${methodId} operation`

const isFolder = (intent: WorkspaceIntent): boolean => intent.facts.some((f) => f.key === "file:type" && f.value === "application/vnd.google-apps.folder")

/** The value of a body member the approval shows. */
const sentMember = (intent: WorkspaceIntent, name: string): string | undefined => intent.facts.find((f) => f.key === `open:${name}` || f.key === `member:${name}`)?.value

const mailNouns: Readonly<Record<string, string>> = { messages: "message", threads: "conversation", drafts: "draft", labels: "label" }

/** `a message`, `2 messages`: what a Gmail method acts on. */
const mailWhat = (intent: WorkspaceIntent): string => {
  const [, , resource = ""] = intent.request.methodId.split(".")
  const noun = mailNouns[resource] ?? "message"
  if (!/\.batch(?:Delete|Modify)$/.test(intent.request.methodId)) return `a ${noun}`
  const count = sentMember(intent, "ids")?.split(", ").length
  return count === undefined ? "several messages" : count === 1 ? "a message" : `${count} messages`
}

const fileUpdateWords = (intent: WorkspaceIntent): string => {
  const moves = intent.actions.some((a) => a.action === "file.write" && a.targets.folder !== undefined) || intent.facts.some((f) => f.key === "query:removeParents")
  const names = intent.facts.flatMap((f) => (/^(?:open|member):/.test(f.key) ? [f.key.slice(f.key.indexOf(":") + 1)] : []))
  const renames = names.includes("name")
  const other = names.some((name) => name !== "name" && name !== "parents")
  const what = isFolder(intent) ? "a folder" : "a file"
  if (workspaceUploads(intent.request.sentUrl)) return moves || names.length > 0 ? "Replace a file's content and change its details" : "Replace a file's content"
  if (other || intent.facts.some((f) => f.key === "request:unshown")) return names.length === 1 && sentMember(intent, "trashed") === "false" ? `Take ${what} out of the trash` : `Change ${what}'s details${moves ? " and move it" : ""}`
  if (renames) return moves ? `Rename and move ${what}` : `Rename ${what}`
  return moves ? `Move ${what}` : `Change ${what}'s details`
}

const eventWhat = (action: WorkspaceIntentAction): string =>
  action.targets.extent === "a series of events" ? "a series of events" : action.targets.extent === "one event of a series" ? "one event of a series" : "an event"

const eventWords = (intent: WorkspaceIntent, action: WorkspaceIntentAction): string => {
  const { methodId } = intent.request
  if (methodId.endsWith(".quickAdd")) return "Create an event from text, which can invite guests"
  const what = eventWhat(action)
  const declines = intent.facts.some((f) => /^finding:\d+:declines-meetings$/.test(f.key))
  const guests = intent.actions.some((a) => a.action === "event.invite" && a.targets.recipient !== undefined)
  if (/\.(?:insert|import)$/.test(methodId)) {
    if (guests) return `Invite to ${what === "an event" ? "a new event" : "a new series of events"}${declines ? " that declines meetings" : ""}`
    return `Create ${what}${declines ? " that declines meetings" : ""}`
  }
  return `Change ${what}${guests ? " that has guests" : ""}${declines ? `${guests ? " and" : " that"} declines meetings` : ""}`
}

const words = (intent: WorkspaceIntent, action: WorkspaceIntentAction): string | undefined => {
  const { methodId } = intent.request
  const verb = methodId.split(".").at(-1) ?? ""
  switch (action.action) {
    case "mail.draft":
      return verb === "create" ? "Create a draft" : "Change a draft"
    case "mail.organize":
      return verb === "create" ? "Create a label" : verb === "untrash" ? `Take ${mailWhat(intent)} out of the trash` : methodId.includes(".labels.") ? "Change a label" : `Change the labels of ${mailWhat(intent)}`
    case "mail.trash":
      return `Move ${mailWhat(intent)} to ${/spam/i.test(sentMember(intent, "addLabelIds") ?? "") ? "spam" : "the trash"}`
    case "mail.insert":
      return "Put a message in the mailbox without sending it"
    case "mail.delete":
      return `Delete ${mailWhat(intent)} for good`
    case "mail.settings_write":
      if (verb === "updateVacation") return sentMember(intent, "enableAutoReply") === "true" ? "Set the vacation reply" : "Turn off the vacation reply"
      if (verb === "updateImap" || verb === "updatePop") return `Change the ${verb === "updateImap" ? "IMAP" : "POP"} settings`
      if (verb === "updateLanguage") return "Change the mail language"
      if (methodId.includes(".filters.")) return verb === "create" ? "Create a mail filter" : "Delete a mail filter"
      return verb === "delete" ? "Delete a sender alias" : "Change a sender alias"
    case "mail.forward_write":
      if (methodId.includes(".filters.")) return "Create a filter that forwards mail"
      if (verb === "updateAutoForwarding") return "Change where mail is forwarded"
      return verb === "delete" ? "Remove a forwarding address" : "Add a forwarding address"
    case "mail.sender_write":
      if (/\.sendAs\.(?:patch|update)$/.test(methodId)) return "Relay an alias's mail through another server"
      if (/\.sendAs\.(?:create|verify)$/.test(methodId)) return verb === "create" ? "Add a sender alias" : "Verify a sender alias"
      return "Change a signing or encryption key for mail"
    case "file.create":
      return "Create a file"
    case "file.convert":
      return verb === "copy" ? "Copy a file as a Google file" : verb === "update" ? "Turn a file into a Google file" : "Create a Google file"
    case "file.write":
      if (methodId === "drive.files.update") return fileUpdateWords(intent)
      if (methodId === "drive.files.create") return "Create a file in a folder"
      if (methodId === "drive.files.copy") return action.targets.folder === undefined ? "Copy a file" : "Copy a file into a folder"
      return verb === "modifyLabels" ? "Change a file's labels" : "Change a revision of a file"
    case "file.comment": {
      const what = methodId.includes(".replies.") ? "a reply to a comment" : "a comment"
      return verb === "create" ? (methodId.includes(".replies.") ? "Reply to a comment on a file" : "Comment on a file") : `${verb === "delete" ? "Delete" : "Change"} ${what}`
    }
    case "file.trash":
      return isFolder(intent) ? "Move a folder and its contents to the trash" : "Move a file to the trash"
    case "file.delete":
      if (methodId === "drive.revisions.delete") return "Delete a revision of a file for good"
      return isFolder(intent) ? "Delete a folder and its contents for good" : "Delete a file for good"
    case "file.share":
      if (methodId === "drive.permissions.create") return isFolder(intent) ? "Share a folder" : "Share a file"
      if (methodId === "drive.permissions.update") return "Change someone's access to a file"
      return methodId === "drive.accessproposals.resolve" ? "Accept a request for access to a file" : "Change who can share, copy or open a file"
    case "file.unshare":
      return "Take away someone's access to a file"
    case "file.share_public":
      if (methodId === "drive.revisions.update") return "Publish a file"
      return action.targets.audience === "anyone" ? "Share a file with anyone who has the link" : "Share a file with a whole domain"
    case "drive.destroy":
      return verb === "emptyTrash" ? "Empty the trash" : "Delete a shared drive"
    case "event.write":
    case "event.invite":
      return eventWords(intent, action)
    case "event.delete":
      return `Delete ${eventWhat(action)}`
    case "event.move":
      return `Move ${eventWhat(action)} to another calendar`
    case "calendar.share":
      if (action.targets.role === "none") return "Take away access to a calendar"
      return action.targets.audience === "everyone" ? "Make a calendar public" : verb === "insert" ? "Share a calendar" : "Change someone's access to a calendar"
    case "calendar.destroy":
      return verb === "delete" ? "Delete a calendar" : "Give a calendar to a new owner"
    case "watch":
      return "Send change notices to an outside address"
    case workspaceOtherAction:
      return workspaceOtherTitle(methodId)
    default:
      return undefined
  }
}

/** The words for `action` of the request, or the action's description where no words of its own are needed. */
export const workspaceTitle = (intent: WorkspaceIntent, action: WorkspaceIntentAction): string => words(intent, action) ?? workspaceActions[action.action].description
