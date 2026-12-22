/**
 * Which action each discovery method lands in: rows of method id patterns.
 * A method is decided by its id, never by its HTTP method. There is no
 * default: `decisions.test.ts` fails on a method no row names.
 *
 * The classifier refines a few rows per request (`classify.ts`): a share
 * with anyone is `file.share_public`, a filter that forwards is
 * `mail.forward_write`, an event with guests is `event.invite`, and so on.
 */
import type { WorkspaceActionName } from "./actions"

/** The rows: every method id one pattern matches lands in the action. Rows never overlap (`decisions.test.ts`). */
export const workspaceMethodRows: ReadonlyArray<readonly [WorkspaceActionName, ReadonlyArray<RegExp>]> = [
  [
    "mail.read",
    [
      /^gmail\.users\.(getProfile|history\.list)$/,
      /^gmail\.users\.(messages|threads|drafts|labels)\.(get|list)$/,
      /^gmail\.users\.messages\.attachments\.get$/,
      /^gmail\.users\.settings\.get(AutoForwarding|Imap|Language|Pop|Vacation)$/,
      /^gmail\.users\.settings\.(sendAs|sendAs\.smimeInfo|filters|forwardingAddresses|delegates|cse\.identities|cse\.keypairs)\.(get|list)$/,
    ],
  ],
  ["mail.draft", [/^gmail\.users\.drafts\.(create|update)$/]],
  ["mail.organize", [/^gmail\.users\.messages\.(modify|batchModify|untrash)$/, /^gmail\.users\.threads\.(modify|untrash)$/, /^gmail\.users\.labels\.(create|patch|update)$/]],
  ["mail.trash", [/^gmail\.users\.(messages|threads)\.trash$/]],
  ["mail.send", [/^gmail\.users\.(messages|drafts)\.send$/]],
  ["mail.insert", [/^gmail\.users\.messages\.(insert|import)$/]],
  ["mail.delete", [/^gmail\.users\.(messages|threads|drafts|labels)\.delete$/, /^gmail\.users\.messages\.batchDelete$/]],
  [
    "mail.settings_write",
    [
      /^gmail\.users\.settings\.update(Imap|Language|Pop|Vacation)$/,
      /^gmail\.users\.settings\.filters\.(create|delete)$/,
      /^gmail\.users\.settings\.sendAs\.(delete|patch|update)$/,
    ],
  ],
  ["mail.forward_write", [/^gmail\.users\.settings\.updateAutoForwarding$/, /^gmail\.users\.settings\.forwardingAddresses\.(create|delete)$/]],
  [
    "mail.sender_write",
    [
      /^gmail\.users\.settings\.sendAs\.(create|verify)$/,
      /^gmail\.users\.settings\.sendAs\.smimeInfo\.(delete|insert|setDefault)$/,
      /^gmail\.users\.settings\.cse\.identities\.(create|delete|patch)$/,
      /^gmail\.users\.settings\.cse\.keypairs\.(create|disable|enable|obliterate)$/,
    ],
  ],
  ["mail.delegate_write", [/^gmail\.users\.settings\.delegates\.(create|delete)$/]],
  [
    "file.read",
    [
      /^drive\.(about|operations)\.get$/,
      /^drive\.changes\.(getStartPageToken|list)$/,
      /^drive\.files\.(download|export|generateIds|listLabels)$/,
      /^drive\.(accessproposals|approvals|apps|comments|drives|files|permissions|replies|revisions|teamdrives)\.(get|list)$/,
    ],
  ],
  ["file.token_mint", [/^drive\.files\.generateCseToken$/]],
  ["file.create", [/^drive\.files\.create$/]],
  ["file.write", [/^drive\.files\.(copy|modifyLabels|update)$/, /^drive\.revisions\.update$/]],
  ["file.comment", [/^drive\.(comments|replies)\.(create|delete|update)$/]],
  ["file.delete", [/^drive\.(files|revisions)\.delete$/]],
  ["file.share", [/^drive\.permissions\.(create|update)$/, /^drive\.accessproposals\.resolve$/]],
  ["file.unshare", [/^drive\.permissions\.delete$/]],
  ["drive.destroy", [/^drive\.files\.emptyTrash$/, /^drive\.(drives|teamdrives)\.delete$/]],
  [
    "event.read",
    [/^calendar\.(acl|calendarList|settings)\.(get|list)$/, /^calendar\.events\.(get|instances|list)$/, /^calendar\.(calendars|colors)\.get$/, /^calendar\.freebusy\.query$/],
  ],
  ["event.write", [/^calendar\.events\.(import|insert|patch|update)$/]],
  ["event.invite", [/^calendar\.events\.quickAdd$/]],
  ["event.delete", [/^calendar\.events\.delete$/]],
  ["event.move", [/^calendar\.events\.move$/]],
  ["calendar.share", [/^calendar\.acl\.(delete|insert|patch|update)$/]],
  ["calendar.destroy", [/^calendar\.calendars\.(delete|transferOwnership)$/]],
  ["calendar.clear", [/^calendar\.calendars\.clear$/]],
  ["watch", [/^gmail\.users\.watch$/, /^drive\.(changes|files)\.watch$/, /^calendar\.(acl|calendarList|events|settings)\.watch$/]],
  [
    "write.other",
    [
      /^gmail\.users\.stop$/,
      /^(calendar|drive)\.channels\.stop$/,
      /^drive\.approvals\.(approve|cancel|comment|decline|reassign|start)$/,
      /^drive\.drives\.(create|hide|unhide|update)$/,
      /^drive\.teamdrives\.(create|update)$/,
      /^calendar\.calendars\.(insert|patch|update)$/,
      /^calendar\.calendarList\.(delete|insert|patch|update)$/,
    ],
  ],
]

/** The actions of the rows that name `id`; more than one is a mistake `decisions.test.ts` reports. */
export const workspaceRowsOf = (id: string): ReadonlyArray<WorkspaceActionName> =>
  workspaceMethodRows.flatMap(([action, patterns]) => patterns.flatMap((p) => (p.test(id) ? [action] : [])))

/** The action `id` lands in; `undefined` when no row names it. */
export const workspaceMethodAction = (id: string): WorkspaceActionName | undefined => workspaceRowsOf(id)[0]
