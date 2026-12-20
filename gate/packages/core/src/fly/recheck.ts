/**
 * The Fly re-check and standing deny key (`../recheck.ts`), over an action
 * as the person signs it: its targets as text. The app lookup reads Fly's
 * state, so the re-check compares the org it reads again.
 */
import { type RecheckRules, recheckDifferenceWith, standingDenyKeyWith } from "../recheck"
import type { FlyActionName } from "./actions"
import type { FlyCallAction } from "./lookup"

/** What the re-check compares in each action. */
export const flySignedKeys = ["org", "app", "resource"] as const
export type FlySignedKey = (typeof flySignedKeys)[number]

/** A Fly action as the person signed it. */
export interface FlySignedAction {
  readonly action: FlyActionName
  readonly operation?: string
  readonly targets: Readonly<Partial<Record<FlySignedKey, string>>>
}

const unknownText = "(unknown)"

/** A target as one text: unknown, none, or the name. */
export const flyTargetText = (value: string | undefined): string => (value === undefined ? unknownText : value === "" ? "(none)" : value)

export const flySignedAction = (action: Pick<FlyCallAction, "action" | "operation" | "org" | "app" | "resource" | "unknown">): FlySignedAction => {
  const doubt = (kind: FlyCallAction["unknown"][number]) => action.unknown.includes(kind)
  return {
    action: action.action,
    ...(action.operation === undefined ? {} : { operation: action.operation }),
    targets: {
      org: doubt("org") ? unknownText : flyTargetText(action.org),
      app: doubt("app") ? unknownText : flyTargetText(action.app),
      resource: doubt("resource") ? unknownText : flyTargetText(action.resource),
    },
  }
}

const describe = (action: FlySignedAction): string => {
  const label = action.operation === undefined ? action.action : `${action.action}:${action.operation}`
  const targets = flySignedKeys.flatMap((k) => {
    const v = action.targets[k]
    return v === undefined ? [] : [`${k} ${v}`]
  })
  return [label, ...targets].join(" ")
}

export const flyRecheckRules: RecheckRules<FlySignedKey, FlySignedAction> = {
  recheckedTargets: flySignedKeys,
  targetNouns: {},
  describe,
  cannotRecheck: (described, keys) => `scro cannot re-check ${described}: it could not read its ${keys.join(", ")}`,
  standingDenyForm: (action) => action,
}

/** Why the call classified again now differs from what was signed, or `undefined` when it does not. */
export const flyRecheckDifference = (signed: ReadonlyArray<FlySignedAction>, fresh: ReadonlyArray<FlyCallAction>): string | undefined =>
  recheckDifferenceWith(
    flyRecheckRules,
    signed,
    // Every lookup fills or fails its targets, so a fresh action leaves none unresolved for the generic check.
    fresh.map((action) => ({ ...flySignedAction(action), unresolved: [] })),
  )

export const flyStandingDenyKey = (agentId: string, actions: ReadonlyArray<FlySignedAction>): string => standingDenyKeyWith(flyRecheckRules, agentId, actions)
