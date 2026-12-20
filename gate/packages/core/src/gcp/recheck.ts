/**
 * The Google Cloud re-check and standing deny key (`../recheck.ts`), over an
 * action as the person signs it: each target and the resource as text. The
 * gate looks nothing up on Google, so the re-check compares what the request
 * names: the same actions on the same targets.
 */
import { type RecheckRules, recheckDifferenceWith, standingDenyKeyWith } from "../recheck"
import type { GcpActionName } from "./actions"
import { type GcpAction, type GcpTargetKind, gcpTargetKinds } from "./classify"

/** What the re-check compares in each action: every target kind and the resource. */
export type GcpSignedKey = GcpTargetKind | "resource"

export const gcpSignedKeys: ReadonlyArray<GcpSignedKey> = [...gcpTargetKinds, "resource"]

/** A Google Cloud action as the person signed it. */
export interface GcpSignedAction {
  readonly action: GcpActionName
  readonly operation?: string
  readonly targets: Readonly<Partial<Record<GcpSignedKey, string>>>
}

/** The resource as one text: unknown, a set, or the name. */
export const gcpResourceText = (resource: string | undefined, set: boolean): string =>
  resource === undefined ? "(unknown)" : set ? `${resource}*` : resource === "" ? "(none)" : resource

export const gcpSignedAction = (action: GcpAction): GcpSignedAction => ({
  action: action.action,
  ...(action.operation === undefined ? {} : { operation: action.operation }),
  targets: {
    ...action.targets,
    ...Object.fromEntries(action.unknown.map((k) => [k, "(unknown)"])),
    resource: gcpResourceText(action.resource, action.resourceSet === true),
  },
})

const describe = (action: GcpSignedAction): string => {
  const label = action.operation === undefined ? action.action : `${action.action}:${action.operation}`
  const targets = gcpSignedKeys.flatMap((k) => {
    const v = action.targets[k]
    return v === undefined ? [] : [`${k} ${v}`]
  })
  return [label, ...targets].join(" ")
}

export const gcpRecheckRules: RecheckRules<GcpSignedKey, GcpSignedAction> = {
  recheckedTargets: gcpSignedKeys,
  targetNouns: { serviceAccount: "service account" },
  describe,
  cannotRecheck: (described, keys) => `scro cannot re-check ${described}: it could not read its ${keys.join(", ")}`,
  standingDenyForm: (action) => action,
}

/** Why the call classified again now differs from what was signed, or `undefined` when it does not. */
export const gcpRecheckDifference = (signed: ReadonlyArray<GcpSignedAction>, fresh: ReadonlyArray<GcpAction>): string | undefined =>
  recheckDifferenceWith(
    gcpRecheckRules,
    signed,
    fresh.map((action) => ({ ...gcpSignedAction(action), unresolved: action.unresolved })),
  )

export const gcpStandingDenyKey = (agentId: string, actions: ReadonlyArray<GcpSignedAction>): string =>
  standingDenyKeyWith(gcpRecheckRules, agentId, actions)
