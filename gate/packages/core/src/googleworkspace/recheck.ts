/**
 * The Google Workspace re-check and standing deny key (`../recheck.ts`),
 * over an action as the person signs it: every target and the path as text.
 * A change to an event reads the event again, so guests added since the
 * approval opened make the call another one.
 */
import { type RecheckRules, recheckDifferenceWith, standingDenyKeyWith } from "../recheck"
import type { WorkspaceActionName } from "./actions"
import { type WorkspaceAction, type WorkspaceTargetKind, workspaceTargetKinds } from "./classify"

/** What the re-check compares in each action. */
export type WorkspaceSignedKey = WorkspaceTargetKind | "resource"
export const workspaceSignedKeys: ReadonlyArray<WorkspaceSignedKey> = [...workspaceTargetKinds, "resource"]

/** An action as the person signed it. */
export interface WorkspaceSignedAction {
  readonly action: WorkspaceActionName
  readonly operation?: string
  readonly targets: Readonly<Partial<Record<WorkspaceSignedKey, string>>>
}

export const workspaceSignedAction = (action: Pick<WorkspaceAction, "action" | "operation" | "targets" | "unknown" | "resource">): WorkspaceSignedAction => ({
  action: action.action,
  ...(action.operation === undefined ? {} : { operation: action.operation }),
  targets: { ...action.targets, ...Object.fromEntries(action.unknown.map((key) => [key, "(unknown)"])), resource: action.resource },
})

const nouns: Partial<Record<WorkspaceSignedKey, string>> = {
  recipientDomain: "recipient's domain",
  extent: "reach",
  resource: "path",
}

const describe = (action: WorkspaceSignedAction): string => {
  const label = action.operation === undefined ? action.action : `${action.action}:${action.operation}`
  const targets = workspaceTargetKinds.flatMap((key) => {
    const value = action.targets[key]
    return value === undefined || key === "recipientDomain" ? [] : [`${key} ${value}`]
  })
  return [label, ...targets].join(" ")
}

export const workspaceRecheckRules: RecheckRules<WorkspaceSignedKey, WorkspaceSignedAction> = {
  recheckedTargets: workspaceSignedKeys,
  targetNouns: nouns,
  describe,
  cannotRecheck: (described, keys) => `scro cannot re-check ${described}: it could not read its ${keys.join(", ")}`,
  standingDenyForm: (action) => action,
}

/** Why the call classified again now differs from what was signed, or `undefined` when it does not. */
export const workspaceRecheckDifference = (signed: ReadonlyArray<WorkspaceSignedAction>, fresh: ReadonlyArray<WorkspaceAction>): string | undefined =>
  recheckDifferenceWith(
    workspaceRecheckRules,
    signed,
    fresh.map((action) => ({ ...workspaceSignedAction(action), unresolved: action.unresolved })),
  )

export const workspaceStandingDenyKey = (agentId: string, actions: ReadonlyArray<WorkspaceSignedAction>): string =>
  standingDenyKeyWith(workspaceRecheckRules, agentId, actions)
