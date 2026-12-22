/**
 * What the Google Workspace gate says in a deny. The body around it is
 * Google's error shape, which the gate `gcp` already answers with: a locked
 * action's message holds `workspaceLockedText`, which that shape turns into
 * the reason `SCRO_LOCKED`.
 */
import type { Unclassified } from "../gate-module"
import { revealInvisible } from "../intent-schema"
import type { WorkspaceAction } from "./classify"
import { workspaceActionWhere } from "./intent"
import type { WorkspaceDecision } from "./policy"

/** The text a locked action's deny holds. */
export const workspaceLockedText = ": the action is locked and no policy can allow it"

/** One action, its method and what it reaches: `mail.send (gmail.users.messages.send) to ana@example.com`. */
export const workspaceActionText = (action: WorkspaceAction): string => {
  const where = workspaceActionWhere(action)
  if (action.operation !== undefined) return where
  return `${action.action} (${action.method})${where.slice(action.action.length)}`
}

/** Why scro could not classify a call: a message that is whole as it is, or the request line and the reason. */
export const workspaceUnclassifiedMessage = (call: { readonly method: string; readonly url: string }, failure: Unclassified): string => {
  if (failure.message.startsWith("scro: ")) return failure.message
  const where = call.url.replace(/^https:\/\//, "").split("?", 1)[0] ?? ""
  return `scro: denied ${call.method} ${revealInvisible(where)}: ${failure.message}`
}

/** Why the policy denied a call. */
export const workspacePolicyDenyMessage = (decision: WorkspaceDecision): string => {
  const denied = decision.actions.find((d) => d.mode === "deny")
  if (denied === undefined) return "scro: denied the Google Workspace call: no action found in it"
  const what = workspaceActionText(denied.action)
  return denied.because._tag === "Locked" ? `scro: denied ${what}${workspaceLockedText}` : `scro: denied ${what}: the policy denies it`
}
