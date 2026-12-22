/**
 * The Google Workspace gate's `ScopeAxis` descriptors: whom a send, a share
 * or an invitation reaches, and what it may carry. Each names an observed
 * dimension of one credential.
 */
import type { ScopeAxis } from "../scope-axis"
import type { WorkspaceActionName } from "./actions"

const addressPattern = "^[^\\s@]+@[^\\s@]+$"
const idPattern = "^[\\x21-\\x7e]+$"

const observable = (dimension: string, valuePattern: string) => ({ dimension, partitionKey: "credential", valuePattern })

/** Send: this address, or this internal domain. */
export const workspaceRecipientAxis: ScopeAxis = {
  id: "recipient",
  label: "Recipient",
  targetSlot: "recipient",
  tone: "a",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: observable("recipient", addressPattern),
}

/** Send: no attachments, or any. */
export const workspaceAttachmentsAxis: ScopeAxis = {
  id: "attachments",
  label: "Attachments",
  targetSlot: "attachments",
  tone: "c",
  placement: "secondary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: observable("attachments", "^(?:none|some)$"),
}

/** Share: the file. */
export const workspaceFileAxis: ScopeAxis = {
  id: "file",
  label: "File",
  targetSlot: "file",
  tone: "a",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: observable("file", idPattern),
}

/** Share: the person or group. */
export const workspaceGranteeAxis: ScopeAxis = {
  id: "grantee",
  label: "Grantee",
  targetSlot: "recipient",
  tone: "b",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: observable("grantee", addressPattern),
}

/** Share: this role, or any. No rule names a role. */
export const workspaceRoleAxis: ScopeAxis = {
  id: "role",
  label: "Role",
  targetSlot: "role",
  tone: "c",
  placement: "secondary",
  appliesToGrant: true,
  appliesToStopAsking: false,
  options: [],
  observable: observable("role", "^[A-Za-z]+$"),
}

/** Invite: the calendar. */
export const workspaceCalendarAxis: ScopeAxis = {
  id: "calendar",
  label: "Calendar",
  targetSlot: "calendar",
  tone: "a",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: observable("calendar", idPattern),
}

/** Invite: the guest. */
export const workspaceGuestAxis: ScopeAxis = {
  id: "guest",
  label: "Guest",
  targetSlot: "recipient",
  tone: "b",
  placement: "primary",
  appliesToGrant: true,
  appliesToStopAsking: true,
  options: [],
  observable: observable("guest", addressPattern),
}

/** The axes of an action; none for one whose grants keep the whole call. */
export const workspaceScopeAxesForAction = (action: WorkspaceActionName): ReadonlyArray<ScopeAxis> => {
  switch (action) {
    case "mail.send":
      return [workspaceRecipientAxis, workspaceAttachmentsAxis]
    case "file.share":
      return [workspaceFileAxis, workspaceGranteeAxis, workspaceRoleAxis]
    case "event.invite":
      return [workspaceCalendarAxis, workspaceGuestAxis]
    default:
      return []
  }
}

/** Every Google Workspace `ScopeAxis` descriptor. */
export const workspaceScopeAxes: ReadonlyArray<ScopeAxis> = [
  workspaceRecipientAxis,
  workspaceAttachmentsAxis,
  workspaceFileAxis,
  workspaceGranteeAxis,
  workspaceRoleAxis,
  workspaceCalendarAxis,
  workspaceGuestAxis,
]
