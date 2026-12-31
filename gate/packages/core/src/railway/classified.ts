/**
 * What the Railway classifier emits (`docs/design/railway.md` §8.2, §8.3):
 * one action per thing a request does, with its targets, the lookups that
 * name what the request carries only by id, and the findings the approval
 * shows. And how it refuses: a refusal names the rule and the member, never
 * a value.
 *
 * Targets are ids, never names: `workspace`, `project`, `environment`,
 * `service` and a `resource` of the form `{kind}/{id}`. Each holds:
 *
 * - the id the request or a lookup names;
 * - `*` for an environment or service the action reaches every one of, such
 *   as a `serviceDelete` with no `environmentId` (R§8);
 * - `""` for a kind the action does not act within, such as the project of a
 *   workspace setting, or a service the request creates;
 * - `undefined`, with the kind in `unresolved` when a lookup the action
 *   names fills it, or in `unknown` when nothing can.
 */
import type { RailwayActionName } from "./actions"

/** What a target or a lookup can leave open. */
export const railwayTargetKinds = ["workspace", "project", "environment", "service", "resource", "stores", "fork", "patch"] as const
export type RailwayTargetKind = (typeof railwayTargetKinds)[number]

/**
 * A read-through fetch the gate needs before a rule can match (§8.3). The
 * classifier names them; the gate module runs them (step 3). Every one is a
 * persisted query to `/graphql/v2` that writes `decryptVariables: false` as a
 * literal where it reads a patch (R§4).
 */
export type RailwayLookup =
  /** `project(id)`: its workspace, which fills or confirms `workspace`; its environments and services by name for the approval page and a reference. */
  | { readonly kind: "project"; readonly projectId: string }
  /**
   * `environment(id)`: its project, which fills or confirms `project`;
   * whether it is a fork (`sourceEnvironment`), for `fork`; whether it holds
   * a volume instance or a bucket, for `stores`.
   */
  | { readonly kind: "environment"; readonly environmentId: string }
  /** `environment(id){sourceEnvironment{id}}`: the base environment a fork copies a volume from, which fills `environment`. */
  | { readonly kind: "base-environment"; readonly environmentId: string }
  /** `service(id)`: its project, and the volumes mounted on it per environment, for `stores`. */
  | { readonly kind: "service"; readonly serviceId: string }
  /** `deployment(id)`: its project, environment and service. */
  | { readonly kind: "deployment"; readonly deploymentId: string }
  /** `volumeInstance(id)`: its project, environment and service, and its volume. */
  | { readonly kind: "volume-instance"; readonly volumeInstanceId: string }
  /** `environmentStagedChanges(environmentId){patch(decryptVariables: false)}`: the patch a commit applies, for `patch`. */
  | { readonly kind: "staged-patch"; readonly environmentId: string }
  /** `environmentPatch(id){environmentId patch(decryptVariables: false)}`: the patch a restage stages again, for `patch`. */
  | { readonly kind: "environment-patch"; readonly patchId: string }

/** A `${{…}}` reference a written value holds (R§2): the service it names by name, or the shared variables. */
export interface RailwayReference {
  /** The service's name as the reference spells it; `shared` for the shared variables; `undefined` for one the gate cannot parse. */
  readonly service: string | undefined
  /** The reference as written, `${{Postgres.DATABASE_URL}}`. A name, never a value. */
  readonly text: string
}

/** One action of one request, as the policy and grants read it. */
export interface RailwayAction {
  readonly action: RailwayActionName
  /** Set exactly on `write.other`: the mutation field it is keyed by. */
  readonly operation?: string
  /** The schema coordinate the action comes from (`Mutation.serviceCreate`, `Query.variables`, `Environment.config`), or `up` for the upload route. */
  readonly field: string
  /** The patch member the action comes from, keys as sent: `services.{id}.deploy.startCommand`. */
  readonly member?: string
  readonly workspace: string | undefined
  readonly project: string | undefined
  /** `*`: every environment of the project. */
  readonly environment: string | undefined
  /** `*`: every service; `""` with `newService`: the service the request creates. */
  readonly service: string | undefined
  /** `{kind}/{id}`, such as `volume/…`, `domain/…`; `""` when the action names none. */
  readonly resource: string | undefined
  /** The service is one the request creates, shown as new. */
  readonly newService?: true
  /**
   * The answer's `id` is the created resource's own: the document is one
   * mutation of one field, whose answer picks a plain `id` and no alias. An
   * agent writes the selection, so with an alias `id` could name another
   * resource, such as the environment a new one was copied from.
   */
  readonly answersCreatedId?: true
  /** The service as the request names it, by name: a change set's address. The project lookup names its id. */
  readonly serviceName?: string
  /** The variable names a variable write sets or deletes (§8.7): never a value. */
  readonly variables?: ReadonlyArray<string>
  /** A `secret.read` a reference in a written value adds. */
  readonly reference?: RailwayReference
  /**
   * The ask shows the resource id alone (§8.3): no lookup names this
   * action's project, environment or service, and an `allow` rule narrower
   * than `*` on them cannot match it. Any other ask with such a target
   * unknown is unreviewable.
   */
  readonly idOnly?: true
  /** What neither the request nor a lookup can name: doubt. */
  readonly unknown: ReadonlyArray<RailwayTargetKind>
  /** What `lookups` fill. The evaluator denies an action with any left. */
  readonly unresolved: ReadonlyArray<RailwayTargetKind>
  readonly lookups: ReadonlyArray<RailwayLookup>
}

/** A fact the request shows, which the approval signs (§8.6). */
export type RailwayFinding =
  /** `replace: true` on a variable collection: every other variable of the service goes. */
  | { readonly kind: "variables-replaced" }
  /** A variable write with `skipDeploys` not `true`: the services redeploy. */
  | { readonly kind: "redeploys" }
  /** A written value that references another service's or the shared variables. */
  | { readonly kind: "variable-reference"; readonly reference: string }
  /** A TCP proxy, which on a database service opens the database to the internet. */
  | { readonly kind: "tcp-proxy"; readonly service: string | undefined }
  /** Railway Authentication turned off. */
  | { readonly kind: "authentication-off" }
  /** A volume attached to a service, whose code then reads the volume's data. */
  | { readonly kind: "volume-attached"; readonly service: string }
  /** An environment created from another, with its services, volumes and variables. */
  | { readonly kind: "environment-copied"; readonly source: string }
  /** Pull request deploys turned on, or their base environment changed. */
  | { readonly kind: "pr-deploys" }
  /** A compose file scro does not read: images, commands and environment of its choosing. */
  | { readonly kind: "compose-unread" }
  /** Shared variables handed to services' code. */
  | { readonly kind: "shared-variable-enabled"; readonly services: ReadonlyArray<string> }
  /** Public HTTP domains published on a new sandbox. */
  | { readonly kind: "sandbox-public-domains"; readonly domains: ReadonlyArray<{ readonly port: number; readonly prefix?: string }> }
  /** Durable volume instances forked into a new sandbox, whose exec can read their data. */
  | { readonly kind: "sandbox-volume-fork"; readonly volumeInstance: string; readonly mountPath: string }
  /** Bucket object expiry rules that permanently delete matching files after `days`. */
  | { readonly kind: "bucket-expiry"; readonly bucket: string; readonly rules: ReadonlyArray<{ readonly prefix: string; readonly days: number }> }

// ---------------------------------------------------------------- refusals

/** Why the Railway classifier refused a call. */
export type RailwayCode =
  /** A host other than `backboard.railway.com`, or a URL that does not parse. */
  | "host"
  | "bad-url"
  /** Neither `POST /graphql/v2` nor the `up` route. */
  | "no-route"
  /** A query string on `/graphql/v2`, or a query key the `up` route does not take. */
  | "query-string"
  /** Not `application/json` on `/graphql/v2`, or not `application/gzip` on the `up` route. */
  | "content-type"
  | "content-encoding"
  /** A GraphQL body cut at 64 KiB. */
  | "body-truncated"
  /** A body that is not strict JSON, a batch, or a member other than `query`, `variables` and `operationName`. */
  | "bad-json"
  | "graphql-batch"
  | "graphql-body"
  /** A document that does not parse, or runs past the token cap. */
  | "graphql-parse"
  /** A document the vendored schema rejects: Railway rejects it too. */
  | "graphql-invalid"
  | "graphql-no-operation"
  | "graphql-ambiguous-operation"
  | "graphql-subscription"
  /** More mutation fields, or expanded selections, than one request may carry. */
  | "graphql-too-many-fields"
  | "graphql-too-many-selections"
  /** Variables or arguments the schema's coercion rejects. */
  | "graphql-bad-variables"
  /** A secret field reached through another object, or selected in a mutation's answer (§8.2 step 7). */
  | "secret-through-edge"
  | "secret-in-mutation"
  /** An id the gate would make a target that is not one. */
  | "bad-id"
  /** A value of the wrong shape where the classifier reads it. */
  | "bad-value"
  /** A patch member, change set kind or member the vendored schema or the reader does not know. */
  | "unknown-member"
  /** `templateRevert` without `stageOnly: true` (A1). */
  | "unstaged-revert"
  /** A selection the gate cannot place, such as `Query.inviteCode` without its locked row. */
  | "unplaced"

export class RailwayRefusal {
  readonly _tag = "RailwayRefusal"
  constructor(
    readonly code: RailwayCode,
    readonly message: string,
  ) {}
}

/** Throws the refusal; `classifyRailwayCall` returns it as `Unclassified`. */
export const refuse = (code: RailwayCode, message: string): never => {
  throw new RailwayRefusal(code, message)
}

// ---------------------------------------------------------------- targets

/** A Railway id as a target: a UUID in practice; refused when a glob or a name could read it as something else. */
const idPattern = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/

export const checkedId = (value: string, what: string): string => (idPattern.test(value) ? value : refuse("bad-id", `${what} is not a Railway id`))

/** How deep an action reaches: the kinds below its level are `""`. */
export type RailwayLevel = "account" | "workspace" | "project" | "environment" | "service"

const levelRank: Readonly<Record<RailwayLevel, number>> = { account: 0, workspace: 1, project: 2, environment: 3, service: 4 }

/** The ids a request names for one action, before lookups. */
export interface NamedIds {
  readonly workspace?: string
  readonly project?: string
  /** `*`: every environment. */
  readonly environment?: string
  /** `*`: every service; `""`: none, such as the shared variables. */
  readonly service?: string
  readonly deployment?: string
  readonly volumeInstance?: string
  /** An environment patch's id, whose lookup names its environment. */
  readonly patch?: string
  readonly resource?: string
}

export type Targets = Pick<RailwayAction, "workspace" | "project" | "environment" | "service" | "resource" | "unknown" | "unresolved" | "lookups">

/**
 * The targets of an action at `level` from the ids the request names:
 * each concrete environment is looked up for its project (filling it, or
 * confirming the one the request names, R§8), each concrete project for its
 * workspace, a service with no environment or project for its project, a
 * deployment or volume instance for all three. A kind at or above `level`
 * that nothing names is unknown; one below it is `""`.
 */
export const targetsOf = (level: RailwayLevel, ids: NamedIds): Targets => {
  const unresolved = new Set<RailwayTargetKind>()
  const lookups: Array<RailwayLookup> = []
  const concrete = (v: string | undefined): v is string => v !== undefined && v !== "" && v !== "*"
  const filledByObject = ids.deployment !== undefined || ids.volumeInstance !== undefined
  if (ids.deployment !== undefined) lookups.push({ kind: "deployment", deploymentId: ids.deployment })
  if (ids.volumeInstance !== undefined) lookups.push({ kind: "volume-instance", volumeInstanceId: ids.volumeInstance })
  if (filledByObject) {
    if (ids.project === undefined) unresolved.add("project")
    if (ids.environment === undefined) unresolved.add("environment")
    if (ids.service === undefined) unresolved.add("service")
  }
  if (ids.patch !== undefined) {
    lookups.push({ kind: "environment-patch", patchId: ids.patch })
    if (ids.environment === undefined) unresolved.add("environment")
    if (ids.project === undefined) unresolved.add("project")
  }
  if (concrete(ids.environment)) {
    lookups.push({ kind: "environment", environmentId: ids.environment })
    unresolved.add("project")
  } else if (concrete(ids.service) && ids.project === undefined && !filledByObject && ids.patch === undefined) {
    lookups.push({ kind: "service", serviceId: ids.service })
    unresolved.add("project")
  }
  if (concrete(ids.project)) lookups.push({ kind: "project", projectId: ids.project })
  if (ids.workspace === undefined && (ids.project !== undefined || unresolved.has("project"))) unresolved.add("workspace")
  else if (concrete(ids.workspace) && concrete(ids.project)) unresolved.add("workspace")
  const rank = levelRank[level]
  const unknown: Array<RailwayTargetKind> = []
  const at = (kind: "workspace" | "project" | "environment" | "service", r: number, value: string | undefined): string | undefined => {
    if (value !== undefined) return value
    if (unresolved.has(kind)) return undefined
    if (rank < r) return ""
    unknown.push(kind)
    return undefined
  }
  return {
    workspace: at("workspace", 1, ids.workspace),
    project: at("project", 2, ids.project),
    environment: at("environment", 3, ids.environment),
    service: at("service", 4, ids.service),
    resource: ids.resource ?? "",
    unknown,
    unresolved: [...unresolved],
    lookups,
  }
}

/**
 * The targets an action carries, with no lookup: what the request names,
 * else `""`. For the rows a rule never loosens (locked) or that allow by
 * default (`read`, `telemetry.send`, `account.activity`), whose targets only
 * show what the request named (§8.5: "the ids it carries").
 */
export const carriedTargets = (ids: NamedIds): Targets => ({
  workspace: ids.workspace ?? "",
  project: ids.project ?? "",
  environment: ids.environment ?? "",
  service: ids.service ?? "",
  resource: ids.resource ?? "",
  unknown: [],
  unresolved: [],
  lookups: [],
})

/** One item per JSON key, so actions and lookups that are equal are kept once. */
export const distinct = <T>(items: ReadonlyArray<T>): ReadonlyArray<T> => {
  const seen = new Set<string>()
  return items.filter((item) => {
    const key = JSON.stringify(item)
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}
