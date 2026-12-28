import { quoteSuppliedText } from "../intent-schema"
import type { WorkspaceFinding } from "./classify"

const guestEmails = (mode: string): string => {
  switch (mode) {
    case "all":
      return "Google emails every guest"
    case "none":
      return "Google is told to email no guest, though some emails can still go out"
    case "externalOnly":
      return "Google emails the guests who do not use Google Calendar"
    default:
      return `The sendUpdates setting is ${quoteSuppliedText(mode)}, which scro does not know`
  }
}

const declines = (mode: string): string => {
  switch (mode) {
    case "declineAllConflictingInvitations":
      return "Google declines every meeting that overlaps the event, those already accepted included"
    case "declineOnlyNewConflictingInvitations":
      return "Google declines each new meeting invitation that overlaps the event"
    default:
      return `The autoDeclineMode setting is ${quoteSuppliedText(mode)}, which scro does not know, so Google may decline meetings that overlap the event`
  }
}

/** A finding as the approval shows it. */
export const workspaceFindingText = (finding: WorkspaceFinding): { readonly label: string; readonly text: string } => {
  switch (finding.kind) {
    case "from-other":
      return { label: "Sent from another address", text: `The message names the sender ${quoteSuppliedText(finding.from)}, not the account's address` }
    case "reply-elsewhere":
      return { label: "Replies go elsewhere", text: `A reply goes to ${quoteSuppliedText(finding.replyTo)}, not to the sender` }
    case "html-differs":
      return { label: "Two different texts", text: "The HTML part and the plain-text part say different things, and most recipients see the HTML part" }
    case "message-cut":
      return { label: "Message cut", text: "The message is longer than scro shows, so its end is unseen" }
    case "invisible-text":
      return { label: "Invisible characters", text: `The message holds ${finding.count} invisible characters, which the text shown leaves out` }
    case "crowd":
      return { label: "Many recipients", text: `The request reaches ${finding.count} people, so it always needs its own approval` }
    case "hides-mail":
      return { label: "Hides future mail", text: "Matching mail skips the inbox or goes to the trash or spam, so you may not see it" }
    case "forwards":
      return { label: "Forwards mail", text: `Google forwards every matching message to ${quoteSuppliedText(finding.to)}` }
    case "alias-reply-to":
      return { label: "Replies go elsewhere", text: `Replies to mail from this address go to ${quoteSuppliedText(finding.to)}` }
    case "public":
      return { label: "Public", text: `Gives access to ${quoteSuppliedText(finding.audience)}` }
    case "grantee-unknown":
      return { label: "Grantee not named", text: "The request does not say who gets the access, and scro cannot read it" }
    case "sharing-setting":
      return { label: "Sharing settings", text: `Changes who can share, copy or open the file: ${finding.names.join(", ")}` }
    case "converts":
      return {
        label: "Becomes a Google file",
        text: `The file becomes ${quoteSuppliedText(finding.type)}, where a formula or script in the content may make Google fetch an outside address, and scro does not show the content`,
      }
    case "joins-folder":
      return { label: "Folder access", text: "Everyone who can open the folder can open the file" }
    case "guest-emails":
      return { label: "Guest emails", text: guestEmails(finding.mode) }
    case "declines-meetings":
      return {
        label: "Declines meetings",
        text: `${declines(finding.mode)}, and ${finding.message === undefined ? "the request sets no message to their organizers" : `tells their organizers ${quoteSuppliedText(finding.message)}`}`,
      }
    case "guests-told":
      return { label: "Guests", text: finding.count === 1 ? "The event has 1 guest" : `The event has ${finding.count} guests` }
    case "mail-unnamed":
      return finding.count === 1
        ? { label: `Which ${finding.what}`, text: `Scro cannot tell which ${finding.what} this is: the request gives only its ID` }
        : { label: "Which messages", text: `Scro cannot tell which ${finding.count} messages these are: the request gives only their IDs` }
    case "access-unnamed":
      return { label: "Whose access", text: "Scro cannot tell whose access this takes away: the request gives only an ID" }
    case "notifies":
      return { label: "Notifies an outside address", text: `Google sends a notice of each change to ${quoteSuppliedText(finding.address)}` }
  }
}
