/**
 * The Railway gate's classifier (`docs/design/railway.md` §8.2 to §8.6): one
 * authorize call to its actions, with their targets, the lookups that name
 * what the call carries only by id, and the findings the approval shows.
 * Pure: what a lookup would tell is a lookup the call still needs, never a
 * guess. The gate module (step 3) runs the lookups, through the
 * read-through fetch, and fills or confirms what each `unresolved` names:
 *
 * - `workspace`, `project`, `environment`, `service`: the ids each lookup
 *   answers; a request whose `projectId` is not the project of its
 *   environment is denied (R§8), as is one whose workspace is not its
 *   project's.
 * - `fork`: a `serviceCreate` whose environment is not a fork creates the
 *   service in every environment that is not one, so its environment is `*`
 *   (A2).
 * - `stores`: a service or environment delete that reaches a volume or a
 *   bucket, or whose lookup failed, is `store.destroy`.
 * - `patch`: a staged commit or a restage takes the actions of the patch
 *   the lookup reads (`railwayPatchActions`), each on that environment, a
 *   commit's `service.deploy` one per service the patch names; a locked
 *   member denies it.
 * - `service` with `serviceName`: a reference or a change set names a
 *   service by name; the project lookup names its id, and a name it does
 *   not know leaves the service unknown.
 *
 * **The upload** (§8.2 step 10): `service.deploy` on the path's project and
 * environment and the query's `serviceId`; with `serviceId` empty,
 * `service.create` and `service.deploy` of a new service in that
 * environment. The gate reads no tarball.
 */
import { Result } from "effect"
import { Refusal } from "../aws/read/refusal"
import type { ClassifiedCall, Unclassified } from "../gate-module"
import { type Unshown, wholeBody } from "../unshown"
import { distinct, type RailwayAction, type RailwayFinding, type RailwayLookup, RailwayRefusal, refuse, targetsOf } from "./classified"
import { classifyRailwayGraphql } from "./graphql"
import { type RailwayCall, readRailwayCall } from "./read"

export interface RailwayClassification extends ClassifiedCall<RailwayAction> {
  readonly findings: ReadonlyArray<RailwayFinding>
  /** Every action's lookups, each once. */
  readonly lookups: ReadonlyArray<RailwayLookup>
  readonly unshown: Unshown
}

/** The upload's actions (§8.2 step 10). */
const upActions = (projectId: string, environmentId: string, serviceId: string): ReadonlyArray<RailwayAction> => {
  const targets = targetsOf("service", { project: projectId, environment: environmentId, service: serviceId })
  if (serviceId !== "") return [{ action: "service.deploy", field: "up", ...targets }]
  return [
    { action: "service.create", field: "up", ...targets, newService: true },
    { action: "service.deploy", field: "up", ...targets, newService: true },
  ]
}

const classify = (call: RailwayCall): RailwayClassification => {
  const route = readRailwayCall(call)
  const { actions, findings, unshown }: { readonly actions: ReadonlyArray<RailwayAction>; readonly findings: ReadonlyArray<RailwayFinding>; readonly unshown: Unshown } =
    route._tag === "Graphql"
      ? classifyRailwayGraphql(route.payload)
      : { actions: upActions(route.projectId, route.environmentId, route.serviceId), findings: [], unshown: wholeBody }
  const kept = distinct(actions)
  if (kept.length === 0) refuse("graphql-no-operation", "the request performs no action scro knows")
  return {
    url: call.url,
    actions: kept,
    findings: distinct(findings),
    unshown,
    lookups: distinct(kept.flatMap((a) => a.lookups)),
  }
}

/** Classifies one call: its actions with their targets, the findings and the lookups it needs, or why the gate cannot. */
export const classifyRailwayCall = (call: RailwayCall): Result.Result<RailwayClassification, Unclassified> => {
  try {
    return Result.succeed(classify(call))
  } catch (error) {
    if (error instanceof RailwayRefusal || error instanceof Refusal) return Result.fail({ code: error.code, message: error.message })
    throw error
  }
}

export type { RailwayCall } from "./read"
