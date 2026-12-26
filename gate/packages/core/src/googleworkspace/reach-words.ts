/**
 * What a grant or a rule that covers any request of a Google Workspace action
 * lets the agent do, in words that go before its target: `trash` file
 * "Budget 2027". Write each from every operation the action takes, deletes
 * included, and not from the action's description: the words must never say
 * less than the yes allows. A pair adds the words for a yes with no one
 * target. An action with none reads `run any <action> operation on`.
 */
import type { ReachPhrase } from "../sentence"
import type { WorkspaceActionName } from "./actions"

export const workspaceReachWords: Partial<Readonly<Record<WorkspaceActionName, ReachPhrase>>> = {
  "mail.read": "read any mail, labels or mail settings",
  "mail.draft": "create or change any mail draft",
  "mail.organize": "change labels on, archive, untrash or manage labels for any mail",
  "mail.trash": "move any mail to the trash or spam",
  "mail.insert": "put any message in the mailbox without sending it",
  "file.read": [
    "read metadata, content, comments or sharing of",
    "read metadata, content, comments or sharing of any file or shared drive",
  ],
  "file.create": "create any file outside a named folder",
  "file.write": [
    "edit, rename, copy, relabel or change revisions of",
    "create, copy, edit, rename, relabel or move any file",
  ],
  "file.comment": [
    "add, change or delete any comment or reply on",
    "add, change or delete any comment or reply on any file",
  ],
  "file.trash": ["trash", "move any file to the trash"],
  "file.unshare": ["take away anyone's access to", "take away anyone's access to any file"],
  "event.read": [
    "read any event, calendar or free/busy time of",
    "read any event, calendar or free/busy time",
  ],
  "event.write": [
    "create or change any guestless event on",
    "create or change any guestless event on any calendar",
  ],
  "event.delete": [
    "delete any event or series of events on",
    "delete any event or series of events on any calendar",
  ],
  "event.move": [
    "move any event to any calendar from",
    "move any event to any calendar",
  ],
}
