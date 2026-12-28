/**
 * What the Fly classifier emits (`docs/design/fly.md` §6.3): one action per
 * operation, or per GraphQL root field, with its targets, and the findings
 * the approval signs.
 *
 * - **Targets:** `org`, a slug; `app`, a name; `resource`, `{kind}/{id}`.
 *   `""` where the operation names none.
 * - **Unresolved** names what a lookup fills before a rule can match: the
 *   org of an app the request names by name, on an action that asks
 *   (`app` lookup); whether a destroyed volume has snapshots (`volume`
 *   lookup); whether a deleted app holds a volume (`app-volumes` lookup). The evaluator denies an action with any left.
 * - **Unknown** names what neither the request nor a lookup can tell, such as
 *   an org a GraphQL input names by id: doubt, which matches only `*` in an
 *   `allow` rule (§6.3). So is the org `personal`: Fly takes it as an alias of
 *   the person's personal org, whose app lookups answer the org's own slug, so
 *   a rule naming either one would miss the other (dogfood, §9).
 */
import { type FlyActionName, flyActions } from "./actions"
import { refuse } from "./read"

export const flyTargetKinds = ["org", "app", "resource", "snapshots", "volumes"] as const
export type FlyTargetKind = (typeof flyTargetKinds)[number]

/** A read-through fetch the gate needs before a rule can match (§6.3). */
export type FlyLookup =
  /** `GET /v1/apps/{app_name}`: the app's org. */
  | { readonly kind: "app"; readonly app: string }
  /** `GET /v1/apps/{app_name}/volumes/{volume_id}`: whether its snapshots are on. */
  | { readonly kind: "volume"; readonly app: string; readonly volumeId: string }
  /** `GET /v1/apps/{app_name}/volumes`: whether the app holds a volume. */
  | { readonly kind: "app-volumes"; readonly app: string }
  /** `GET /v1/tokens/current`: the token's org slug, for resolving the `"personal"` alias. */
  | { readonly kind: "personal-org" }

/** One action of one call, as the policy and grants read it. */
export interface FlyAction {
  readonly action: FlyActionName
  /** Set exactly on `write.other`: the operation it is keyed by. */
  readonly operation?: string
  /** The Machines `operationId`, `graphql:{root field}`, or the hand row's `scro:` id. */
  readonly operationId: string
  readonly org: string | undefined
  /** Set when the request named Fly's `"personal"` alias and no real org slug replaced it. */
  readonly orgAlias?: "personal"
  readonly app: string | undefined
  /** `{kind}/{id}`; `""` when the operation names none; `undefined` while unknown. */
  readonly resource: string | undefined
  /** Set on a stream route's action: the gate decided it without the body (§7). */
  readonly streamed?: true
  readonly unknown: ReadonlyArray<FlyTargetKind>
  readonly unresolved: ReadonlyArray<FlyTargetKind>
  readonly lookups: ReadonlyArray<FlyLookup>
}

/** A fact the request shows, which the approval signs. */
export type FlyFinding =
  /** The command a Machine exec runs. */
  | { readonly kind: "exec-command"; readonly command: string }
  /** The image a Machine create or update, or a release, sets. */
  | { readonly kind: "image"; readonly image: string }
  /** The names of the secrets a write sets or removes; never a value. */
  | { readonly kind: "secret-names"; readonly names: ReadonlyArray<string> }
  /** A public IP address the request allocates. */
  | { readonly kind: "public-ip"; readonly type: string }
  /** A body the action reads runs past the 64 KiB the call carries. */
  | { readonly kind: "body-not-read" }
  /** A destroyed volume whose snapshots are off: nothing restores it. */
  | { readonly kind: "no-snapshots" }
  /** An app delete: Fly.io deletes the snapshots of the app's volumes with it. */
  | { readonly kind: "app-snapshots" }

export interface Targets {
  readonly org: string | undefined
  readonly orgAlias?: "personal"
  readonly app: string | undefined
  readonly resource: string | undefined
  readonly unknown: ReadonlyArray<FlyTargetKind>
  readonly unresolved: ReadonlyArray<FlyTargetKind>
  readonly lookups: ReadonlyArray<FlyLookup>
}

/** An id or name from a request: printable ASCII, no `/` but where a route takes one, at most 256 characters. */
export const checkedName = (value: string, what: string): string => {
  if (value === "" || value.length > 256 || !/^[\x21-\x7e]+$/.test(value)) return refuse("bad-value", `${what} is not a printable name`)
  return value
}

/** Whether the row's targets stand as the request names them, with no lookup: a locked row, which no rule loosens, or an `allow` row. */
const carries = (action: FlyActionName): boolean => flyActions[action].locked || flyActions[action].defaultMode === "allow"

/** Fly's alias of the person's personal org in a request, such as `fly apps create --org personal`. */
const personalOrgAlias = "personal"

/**
 * The targets of an action on what the request names. An app with no org
 * takes the `app` lookup on a row that asks; on a row that carries its
 * targets, the org is unknown.
 */
export const targetsFor = (action: FlyActionName, named: { readonly org?: string; readonly app?: string; readonly resource?: string; readonly orgUnknown?: boolean }): Targets => {
  const app = named.app ?? ""
  const resource = named.resource ?? ""
  const alias = named.org === personalOrgAlias
  if (named.org !== undefined && !alias) return { org: named.org, app, resource, unknown: [], unresolved: [], lookups: [] }
  if (alias) {
    return carries(action)
      ? { org: undefined, orgAlias: personalOrgAlias, app, resource, unknown: ["org"], unresolved: [], lookups: [] }
      : { org: undefined, orgAlias: personalOrgAlias, app, resource, unknown: [], unresolved: ["org"], lookups: [{ kind: "personal-org" }] }
  }
  if (named.orgUnknown === true || (app !== "" && carries(action))) return { org: undefined, app, resource, unknown: ["org"], unresolved: [], lookups: [] }
  if (app !== "") return { org: undefined, app, resource, unknown: [], unresolved: ["org"], lookups: [{ kind: "app", app }] }
  return { org: "", app, resource, unknown: [], unresolved: [], lookups: [] }
}

/** The targets of an app delete, which waits for the `app-volumes` lookup. One that names no app keeps `volumes` unresolved, a deny. */
export const appDeleteTargets = (targets: Targets): Targets => ({
  ...targets,
  unresolved: [...targets.unresolved, "volumes"],
  lookups: targets.app === undefined || targets.app === "" ? targets.lookups : [...targets.lookups, { kind: "app-volumes", app: targets.app }],
})

export const flyAction = (action: FlyActionName, operationId: string, targets: Targets, extra: { readonly operation?: string; readonly streamed?: true } = {}): FlyAction => ({
  action,
  ...(action === "write.other" ? { operation: extra.operation ?? operationId } : {}),
  operationId,
  ...targets,
  ...(extra.streamed === true ? { streamed: true } : {}),
})
