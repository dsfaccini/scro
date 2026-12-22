/**
 * The Azure re-check and standing deny key (`../recheck.ts`), over an action
 * as the person signs it: each target, the operation and the resource as
 * text. The re-check classifies the call again and looks its roles up again,
 * so a custom role that gained the right to assign roles after the tap no
 * longer matches what was signed.
 */
import { type RecheckRules, recheckDifferenceWith, standingDenyKeyWith } from "../recheck"
import type { AzureActionName } from "./actions"
import { type AzureAction, type AzureTargetKind, azureTargetKinds } from "./classify"

export type AzureSignedKey = AzureTargetKind | "rbacOperation" | "resource"

export const azureSignedKeys: ReadonlyArray<AzureSignedKey> = [...azureTargetKinds, "rbacOperation", "resource"]

export interface AzureSignedAction {
  readonly action: AzureActionName
  readonly operation?: string
  readonly targets: Readonly<Partial<Record<AzureSignedKey, string>>>
}

/** The resource as one text: a set, the scope itself, or the name. */
export const azureResourceText = (resource: string, set: boolean): string => (set ? `${resource}*` : resource === "" ? "(none)" : resource)

export const azureSignedAction = (action: Omit<AzureAction, "unresolved">): AzureSignedAction => ({
  action: action.action,
  ...(action.operation === undefined ? {} : { operation: action.operation }),
  targets: {
    ...action.targets,
    ...Object.fromEntries(action.unknown.map((kind) => [kind, "(unknown)"])),
    rbacOperation: action.rbacOperation.toLowerCase(),
    resource: azureResourceText(action.resource, action.resourceSet === true),
  },
})

const describe = (action: AzureSignedAction): string => {
  const targets = azureSignedKeys.flatMap((key) => {
    const value = action.targets[key]
    return value === undefined || key === "rbacOperation" ? [] : [`${nouns[key] ?? key} ${value}`]
  })
  return [action.operation === undefined ? action.action : `${action.action}:${action.operation}`, ...targets].join(" ")
}

const nouns: Partial<Record<AzureSignedKey, string>> = { resourceGroup: "resource group", rbacOperation: "operation" }

export const azureRecheckRules: RecheckRules<AzureSignedKey, AzureSignedAction> = {
  recheckedTargets: azureSignedKeys,
  targetNouns: nouns,
  describe,
  cannotRecheck: (described, keys) => `scro cannot re-check ${described}: it could not read its ${keys.map((k) => nouns[k] ?? k).join(", ")}`,
  standingDenyForm: (action) => action,
}

/** Why the call classified again now differs from what was signed, or `undefined` when it does not. */
export const azureRecheckDifference = (signed: ReadonlyArray<AzureSignedAction>, fresh: ReadonlyArray<AzureAction>): string | undefined =>
  recheckDifferenceWith(
    azureRecheckRules,
    signed,
    fresh.map((action) => ({ ...azureSignedAction(action), unresolved: action.unresolved })),
  )

export const azureStandingDenyKey = (agentId: string, actions: ReadonlyArray<AzureSignedAction>): string => standingDenyKeyWith(azureRecheckRules, agentId, actions)
