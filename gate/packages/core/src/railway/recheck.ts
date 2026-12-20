/**
 * The Railway re-check and standing deny key (`../recheck.ts`), over an
 * action as the person signs it: its targets as text. The lookups read
 * Railway's state, so the re-check compares what they read again: the
 * project an environment is in, the service a deployment or a volume is on,
 * the workspace of the project, the service a reference names, and whether
 * a delete reaches a volume, which turns it into another action.
 */
import { type RecheckRules, recheckDifferenceWith, standingDenyKeyWith } from "../recheck"
import type { RailwayActionName } from "./actions"
import type { RailwayAction } from "./classified"

/** What the re-check compares in each action. */
export const railwaySignedKeys = ["workspace", "project", "environment", "service", "resource", "member", "reference"] as const
export type RailwaySignedKey = (typeof railwaySignedKeys)[number]

/** A Railway action as the person signed it. */
export interface RailwaySignedAction {
  readonly action: RailwayActionName
  readonly operation?: string
  readonly targets: Readonly<Partial<Record<RailwaySignedKey, string>>>
}

const unknownText = "(unknown)"

/** A target as one text: unknown, none, every one (`*`), a service the request creates, or the id. */
export const railwayTargetText = (value: string | undefined, options: { readonly unknown: boolean; readonly newService?: boolean }): string =>
  options.unknown || value === undefined ? unknownText : value === "" ? (options.newService === true ? "(new)" : "(none)") : value

export const railwaySignedAction = (action: Pick<RailwayAction, "action" | "operation" | "workspace" | "project" | "environment" | "service" | "resource" | "member" | "reference" | "newService" | "unknown">): RailwaySignedAction => {
  const text = (key: "workspace" | "project" | "environment" | "service" | "resource") =>
    railwayTargetText(action[key], { unknown: action.unknown.includes(key), newService: key === "service" && action.newService === true })
  return {
    action: action.action,
    ...(action.operation === undefined ? {} : { operation: action.operation }),
    targets: {
      workspace: text("workspace"),
      project: text("project"),
      environment: text("environment"),
      service: text("service"),
      resource: text("resource"),
      ...(action.member === undefined ? {} : { member: action.member }),
      ...(action.reference === undefined ? {} : { reference: action.reference.text }),
    },
  }
}

const describe = (action: RailwaySignedAction): string => {
  const label = action.operation === undefined ? action.action : `${action.action}:${action.operation}`
  const targets = railwaySignedKeys.flatMap((k) => {
    const v = action.targets[k]
    return v === undefined || v === "(none)" ? [] : [`${k} ${v}`]
  })
  return [label, ...targets].join(" ")
}

export const railwayRecheckRules: RecheckRules<RailwaySignedKey, RailwaySignedAction> = {
  recheckedTargets: railwaySignedKeys,
  targetNouns: { member: "patch member", reference: "variable reference" },
  describe,
  cannotRecheck: (described, keys) => `scro: cannot re-check ${described}: it could not read its ${keys.join(", ")}`,
  standingDenyForm: (action) => action,
}

/** Why the call classified again now differs from what was signed, or `undefined` when it does not. */
export const railwayRecheckDifference = (
  signed: ReadonlyArray<RailwaySignedAction>,
  fresh: ReadonlyArray<RailwayAction>,
): string | undefined =>
  recheckDifferenceWith(
    railwayRecheckRules,
    signed,
    fresh.map((action) => ({
      ...railwaySignedAction(action),
      // A staged patch scro could not read leaves the action unresolved: it cannot be re-checked.
      unresolved: action.unresolved.flatMap((k): ReadonlyArray<RailwaySignedKey> => (k === "patch" ? ["member"] : [])),
    })),
  )

export const railwayStandingDenyKey = (agentId: string, actions: ReadonlyArray<RailwaySignedAction>): string =>
  standingDenyKeyWith(railwayRecheckRules, agentId, actions)
