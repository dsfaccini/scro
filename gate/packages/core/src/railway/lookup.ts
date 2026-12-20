/**
 * The Railway gate's lookups (`docs/design/railway.md` §8.3, §8.4): what the
 * gate reads on Railway through the read-through fetch
 * (`proxy/docs/seam.md` §2) before a rule can match, with the one credential
 * the call would use. Each is one persisted query `POST`ed to
 * `/graphql/v2`, whose SHA-256 the proxy process allows
 * (`SCRO_PROXY_GATE_RAILWAY_FETCH_QUERIES`); a query that reads a patch
 * writes `decryptVariables: false` as a literal (R§4).
 *
 * - **What each fills** (`classify.ts`'s header): a deployment, a volume
 *   instance or an environment patch names its project, environment and
 *   service; an environment and a service name their project; a project
 *   its workspace, and its environments' and services' names for the
 *   approval page and a service a reference names by name. Whenever a
 *   lookup names the project, the project lookup follows. A request whose
 *   project, environment or workspace is not the one Railway places its
 *   object in is denied (R§8).
 * - **Forks** (A2): a service create whose environment is not a fork
 *   creates the service in every environment that is not one: `*`.
 * - **Stores**: a service delete whose service has a volume mounted in the
 *   environments it reaches, an environment delete whose environment holds a
 *   volume instance or whose project holds a bucket, is `store.destroy`;
 *   so is one whose stores scro could not read whole.
 * - **Patches** (§8.4): a staged commit or a restage takes the actions of
 *   the patch the lookup reads, each on that environment, and a commit one
 *   `service.deploy` per service the patch names; the actions' own lookups
 *   then run. A patch the reader refuses denies the call.
 * - **Cached** for the process, per credential and credential stamp: an
 *   environment's project and source, a service's project and a
 *   deployment's place, which never change. Everything else is read fresh.
 * - **Fail closed.** A lookup that fails leaves what it would fill unknown,
 *   which a rule reads as doubt, and a message on the action: the approval
 *   cannot show it, so an ask is denied. A patch that could not be read
 *   stays unresolved, which the evaluator denies. An answer signed with
 *   another credential stamp than the call's fails.
 */
import { Context, Effect, Result, Schema } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import type { ClassifiedCall, Unclassified } from "../gate-module"
import { decodeUtf8, isJsonObject, type JsonObject, type JsonValue, parseStrictJsonText } from "../github/classify/json"
import type { RailwayActionName } from "./actions"
import { distinct, type RailwayAction, type RailwayFinding, type RailwayLookup, RailwayRefusal, type RailwayTargetKind, type Targets } from "./classified"
import { classifyRailwayCall, type RailwayClassification } from "./classify"
import { patchAction } from "./graphql"
import { patchServices, railwayPatchActions } from "./patch"

// ---------------------------------------------------------------- the persisted queries

export type RailwayLookupQuery = "project" | "environment" | "service" | "deployment" | "volumeInstance" | "stagedPatch" | "environmentPatch" | "stores"

/**
 * The documents the gate sends, byte for byte: the proxy process forwards a
 * fetch `POST` only when the SHA-256 of its `query` is listed
 * (`railwayLookupHashes`, `deploy/proxy-gate.env.example`). None selects a
 * secret field of §8.6; the patches are read with `decryptVariables: false`.
 */
export const railwayLookupQueries: { readonly [Q in RailwayLookupQuery]: string } = {
  project:
    "query scroRailwayProject($id: String!) { project(id: $id) { id name workspaceId environments { edges { node { id name } } pageInfo { hasNextPage } } services { edges { node { id name } } pageInfo { hasNextPage } } } }",
  environment: "query scroRailwayEnvironment($id: String!) { environment(id: $id) { id projectId sourceEnvironment { id } } }",
  service: "query scroRailwayService($id: String!) { service(id: $id) { id projectId } }",
  deployment: "query scroRailwayDeployment($id: String!) { deployment(id: $id) { id projectId environmentId serviceId } }",
  volumeInstance: "query scroRailwayVolumeInstance($id: String!) { volumeInstance(id: $id) { id environmentId serviceId volume { id projectId } } }",
  stagedPatch:
    "query scroRailwayStagedPatch($environmentId: String!) { environmentStagedChanges(environmentId: $environmentId) { id environmentId patch(decryptVariables: false) } }",
  environmentPatch: "query scroRailwayEnvironmentPatch($id: String!) { environmentPatch(id: $id) { id environmentId patch(decryptVariables: false) } }",
  stores:
    "query scroRailwayStores($id: String!) { project(id: $id) { id buckets { edges { node { id } } pageInfo { hasNextPage } } environments { edges { node { id volumeInstances { edges { node { id serviceId } } pageInfo { hasNextPage } } } } pageInfo { hasNextPage } } } }",
}

/** The SHA-256 of each document, for `SCRO_PROXY_GATE_RAILWAY_FETCH_QUERIES`; `lookup.test.ts` checks them. */
export const railwayLookupHashes: { readonly [Q in RailwayLookupQuery]: string } = {
  project: "54b52afd721a03aed62f4a6aafab495fd31e74ac1353908ad9865d251b0b9b56",
  environment: "222df4ad737f84141e8b020aec87b4fb51398bcfde380e81745756534f069fc5",
  service: "571bea17d96b280a4131835742e7c3c249b0c0d07d7c95171b4afd198d58ae23",
  deployment: "16f91ad5e40718cf169d4ba47bbdfe62b0fa2668ba43bc2a2982697c5546afce",
  volumeInstance: "8bd1878d6b836b162f0c1a80700a2edd1984930519233b2d97df24c8b6704ccd",
  stagedPatch: "d5a2d8a0c7527daae3b42f71eb72e86a0e3267413415e5feeab209d22ff4f1a0",
  environmentPatch: "ba7f02c944ed50f057bcf72e812c17538c1063914500b8363ab0dcbe9cd9a4b1",
  stores: "388444970a18580e5d0834d22942ae5c2bc73fc07281d6be5c61e8ccf0770ed5",
}

/** The root field each query reads, and the variable that names its object. */
const roots: { readonly [Q in RailwayLookupQuery]: readonly [field: string, variable: string] } = {
  project: ["project", "id"],
  environment: ["environment", "id"],
  service: ["service", "id"],
  deployment: ["deployment", "id"],
  volumeInstance: ["volumeInstance", "id"],
  stagedPatch: ["environmentStagedChanges", "environmentId"],
  environmentPatch: ["environmentPatch", "id"],
  stores: ["project", "id"],
}

/** The answers that never change for an id, which the process keeps. */
const cachedQueries: ReadonlySet<RailwayLookupQuery> = new Set(["environment", "service", "deployment"])

// ---------------------------------------------------------------- the resolver

/** Railway's answer, as the proxy process relays it inside its envelope. */
export interface RailwayLookupAnswer {
  readonly status: number
  readonly body: Uint8Array
  /** The credential stamp of the token the proxy process attached (`credential_stamp`, seam §2). */
  readonly stamp?: string
}

/** Why a lookup gave no answer. `detail` names the lookup and a status, never a body, an error message or a secret. */
export class RailwayLookupFailed extends Schema.TaggedError<RailwayLookupFailed>()("RailwayLookupFailed", { detail: Schema.String }) {}

/** The answers the gate keeps, by credential, credential stamp, query and id. */
export interface RailwayLookupCache {
  readonly get: (key: string) => JsonObject | undefined
  readonly set: (key: string, node: JsonObject) => void
}

/** A cache of at most `max` answers; past it, the oldest read leaves first. */
export const makeRailwayLookupCache = (max = 10_000): RailwayLookupCache => {
  const nodes = new Map<string, JsonObject>()
  return {
    get: (key) => nodes.get(key),
    set: (key, node) => {
      nodes.delete(key)
      nodes.set(key, node)
      for (const oldest of nodes.keys()) {
        if (nodes.size <= max) break
        nodes.delete(oldest)
      }
    },
  }
}

/**
 * The Railway gate's resolver: one read-through fetch `POST` of a GraphQL
 * body with a credential, and the answers kept so far. The live one sends
 * the envelope to the proxy process's fetch listener
 * (`apps/web/src/server/railway/read-through.ts`); tests answer from a fake.
 */
export class RailwayResolver extends Context.Service<
  RailwayResolver,
  {
    readonly fetch: (credentialId: string, body: string) => Effect.Effect<RailwayLookupAnswer, RailwayLookupFailed>
    readonly cache: RailwayLookupCache
  }
>()("@scro/core/railway/RailwayResolver") {}

/** A resolver that fails every lookup: no proxy process to read through. */
export const unavailableRailwayResolver: RailwayResolver["Service"] = RailwayResolver.of({
  fetch: () => Effect.fail(new RailwayLookupFailed({ detail: "scro reads nothing through the proxy process" })),
  cache: makeRailwayLookupCache(0),
})

// ---------------------------------------------------------------- answers

type Looked<A> = { readonly _tag: "Found"; readonly value: A } | { readonly _tag: "Failed"; readonly detail: string }

const found = <A>(value: A): Looked<A> => ({ _tag: "Found", value })
const failed = (detail: string): Looked<never> => ({ _tag: "Failed", detail })

const queryWords: { readonly [Q in RailwayLookupQuery]: string } = {
  project: "the project lookup",
  environment: "the environment lookup",
  service: "the service lookup",
  deployment: "the deployment lookup",
  volumeInstance: "the volume lookup",
  stagedPatch: "the staged changes lookup",
  environmentPatch: "the environment patch lookup",
  stores: "the stores lookup",
}

/** Sends one lookup and returns its root object from a `200` answer without errors; every other answer fails. */
const send = (credentialId: string, stamp: string, query: RailwayLookupQuery, id: string) =>
  Effect.gen(function* () {
    const resolver = yield* RailwayResolver
    const key = cachedQueries.has(query) ? `${credentialId}\u0000${stamp}\u0000${query}\u0000${id}` : undefined
    const kept = key === undefined ? undefined : resolver.cache.get(key)
    if (kept !== undefined) return found(kept)
    const [field, variable] = roots[query]
    const answer = yield* Effect.result(resolver.fetch(credentialId, JSON.stringify({ query: railwayLookupQueries[query], variables: { [variable]: id } })))
    if (Result.isFailure(answer)) return failed(answer.failure.detail)
    const text = decodeUtf8(answer.success.body)
    const parsed = text === undefined ? undefined : parseStrictJsonText(text)
    const body = parsed !== undefined && Result.isSuccess(parsed) ? parsed.success : undefined
    const errors = isJsonObject(body) ? body["errors"] : undefined
    const erred = errors !== undefined && errors !== null && !(Array.isArray(errors) && errors.length === 0)
    const data = isJsonObject(body) ? body["data"] : undefined
    const node = isJsonObject(data) ? data[field] : undefined
    if (answer.success.status !== 200 || erred || !isJsonObject(node)) {
      return failed(`Railway answered ${queryWords[query]} with ${answer.success.status}${erred ? " and an error" : ""}`)
    }
    if (key !== undefined) resolver.cache.set(key, node)
    return found(node)
  })

const railwayId = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/

/** An id as an answer names it, or `undefined` for one the gate would not make a target. */
const idOf = (value: JsonValue | undefined): string | undefined => (typeof value === "string" && railwayId.test(value) ? value : undefined)

/** A connection's nodes, and whether it has none past them; `undefined` for one that does not read. */
const nodesOf = (connection: JsonValue | undefined): { readonly nodes: ReadonlyArray<JsonObject>; readonly complete: boolean } | undefined => {
  if (!isJsonObject(connection)) return undefined
  const edges = connection["edges"]
  const page = connection["pageInfo"]
  if (!Array.isArray(edges) || !isJsonObject(page) || typeof page["hasNextPage"] !== "boolean") return undefined
  const nodes: Array<JsonObject> = []
  for (const e of edges) {
    const node = isJsonObject(e) ? e["node"] : undefined
    if (!isJsonObject(node)) return undefined
    nodes.push(node)
  }
  return { nodes, complete: !page["hasNextPage"] }
}

interface Named {
  readonly id: string
  readonly name: string
}

const namedNodes = (connection: JsonValue | undefined): { readonly nodes: ReadonlyArray<Named>; readonly complete: boolean } | undefined => {
  const read = nodesOf(connection)
  if (read === undefined) return undefined
  const nodes: Array<Named> = []
  for (const n of read.nodes) {
    const id = idOf(n["id"])
    const name = n["name"]
    if (id === undefined || typeof name !== "string") return undefined
    nodes.push({ id, name })
  }
  return { nodes, complete: read.complete }
}

interface ProjectRead {
  readonly name: string
  /** `undefined`: Railway names no workspace. */
  readonly workspace: string | undefined
  readonly environments: ReadonlyArray<Named>
  readonly services: ReadonlyArray<Named>
  /** Whether the services listed are every service of the project. */
  readonly servicesComplete: boolean
}

const projectOf =
  (id: string) =>
  (node: JsonObject): ProjectRead | undefined => {
    const environments = namedNodes(node["environments"])
    const services = namedNodes(node["services"])
    const workspace = node["workspaceId"]
    const name = node["name"]
    if (node["id"] !== id || typeof name !== "string" || environments === undefined || services === undefined) return undefined
    if (workspace !== null && idOf(workspace) === undefined) return undefined
    return { name, workspace: idOf(workspace), environments: environments.nodes, services: services.nodes, servicesComplete: services.complete }
  }

interface EnvironmentRead {
  readonly project: string
  /** The environment it was forked from; `undefined`: it is no fork. */
  readonly source: string | undefined
}

const environmentOf =
  (id: string) =>
  (node: JsonObject): EnvironmentRead | undefined => {
    const project = idOf(node["projectId"])
    const source = node["sourceEnvironment"]
    const sourceId = isJsonObject(source) ? idOf(source["id"]) : undefined
    if (node["id"] !== id || project === undefined || (source !== null && sourceId === undefined)) return undefined
    return { project, source: sourceId }
  }

const serviceOf =
  (id: string) =>
  (node: JsonObject): { readonly project: string } | undefined => {
    const project = idOf(node["projectId"])
    return node["id"] !== id || project === undefined ? undefined : { project }
  }

/** Where a deployment or a volume instance is: `service` `null` when Railway names none. */
interface PlaceRead {
  readonly project: string
  readonly environment: string
  readonly service: string | null
}

const serviceIdOf = (value: JsonValue | undefined): string | null | undefined => (value === null ? null : idOf(value))

const deploymentOf =
  (id: string) =>
  (node: JsonObject): PlaceRead | undefined => {
    const project = idOf(node["projectId"])
    const environment = idOf(node["environmentId"])
    const service = serviceIdOf(node["serviceId"])
    return node["id"] !== id || project === undefined || environment === undefined || service === undefined ? undefined : { project, environment, service }
  }

const volumeInstanceOf =
  (id: string) =>
  (node: JsonObject): PlaceRead | undefined => {
    const volume = node["volume"]
    const project = isJsonObject(volume) ? idOf(volume["projectId"]) : undefined
    const environment = idOf(node["environmentId"])
    const service = serviceIdOf(node["serviceId"])
    return node["id"] !== id || project === undefined || environment === undefined || service === undefined ? undefined : { project, environment, service }
  }

interface PatchRead {
  readonly environment: string
  readonly patch: JsonValue
}

const patchOf = (node: JsonObject): PatchRead | undefined => {
  const environment = idOf(node["environmentId"])
  const patch = node["patch"]
  return environment === undefined || patch === undefined ? undefined : { environment, patch }
}

interface StoresRead {
  /** The project holds a bucket, or scro could not list them all. */
  readonly buckets: boolean
  /** Each environment's mounted volume instances: the service each is on, `""` for none. */
  readonly volumes: ReadonlyMap<string, ReadonlyArray<string>>
  /** Whether every environment and every volume instance is listed. */
  readonly complete: boolean
}

const storesOf =
  (id: string) =>
  (node: JsonObject): StoresRead | undefined => {
    const buckets = nodesOf(node["buckets"])
    const environments = nodesOf(node["environments"])
    if (node["id"] !== id || buckets === undefined || environments === undefined) return undefined
    const volumes = new Map<string, ReadonlyArray<string>>()
    let complete = environments.complete
    for (const e of environments.nodes) {
      const environment = idOf(e["id"])
      const instances = nodesOf(e["volumeInstances"])
      if (environment === undefined || instances === undefined) return undefined
      if (!instances.complete) complete = false
      const services: Array<string> = []
      for (const v of instances.nodes) {
        const service = serviceIdOf(v["serviceId"])
        if (service === undefined) return undefined
        services.push(service ?? "")
      }
      volumes.set(environment, services)
    }
    return { buckets: buckets.nodes.length > 0 || !buckets.complete, volumes, complete }
  }

// ---------------------------------------------------------------- one call's lookups

/** One query of one object, as the round reads it. */
interface Need {
  readonly query: RailwayLookupQuery
  readonly id: string
}

type Reads = ReadonlyMap<string, Looked<JsonObject>>

const need = (query: RailwayLookupQuery, id: string): Need => ({ query, id })

const needKey = (n: Need): string => `${n.query}\u0000${n.id}`

const needOf = (l: RailwayLookup): Need => {
  switch (l.kind) {
    case "project":
      return { query: "project", id: l.projectId }
    case "environment":
    case "base-environment":
      return { query: "environment", id: l.environmentId }
    case "service":
      return { query: "service", id: l.serviceId }
    case "deployment":
      return { query: "deployment", id: l.deploymentId }
    case "volume-instance":
      return { query: "volumeInstance", id: l.volumeInstanceId }
    case "staged-patch":
      return { query: "stagedPatch", id: l.environmentId }
    case "environment-patch":
      return { query: "environmentPatch", id: l.patchId }
  }
}

/** What a query read for `id`, parsed; `undefined` when it did not run. */
const read = <A>(reads: Reads, query: RailwayLookupQuery, id: string, parse: (node: JsonObject) => A | undefined): Looked<A> | undefined => {
  const r = reads.get(needKey({ query, id }))
  if (r === undefined || r._tag === "Failed") return r
  const value = parse(r.value)
  return value === undefined ? failed(`Railway's answer to ${queryWords[query]} does not read`) : found(value)
}

const concrete = (v: string | undefined): v is string => v !== undefined && v !== "" && v !== "*"

/** A request whose targets Railway places elsewhere (R§8), or a patch the reader refuses: the call is denied. */
class LookupRefusal {
  readonly _tag = "LookupRefusal"
  constructor(
    readonly code: string,
    readonly message: string,
  ) {}
}

/** One action of a call with what its lookups read. */
export interface RailwayCallAction extends RailwayAction {
  /** The names the project lookup read, shown beside the ids: never a rule key, since an agent can rename them. */
  readonly named?: { readonly project?: string; readonly environment?: string; readonly service?: string }
  /** The findings of the staged patch the action comes from. */
  readonly findings?: ReadonlyArray<RailwayFinding>
  /** Why a lookup the action needed failed, as its deny says it; what it would fill is unknown. */
  readonly lookupFailed?: string
}

/** The project an action's request or lookups name, as far as they have run. */
const projectNamed = (a: RailwayAction, reads: Reads): string | undefined => {
  if (concrete(a.project)) return a.project
  for (const l of a.lookups) {
    const n = needOf(l)
    const project =
      n.query === "deployment"
        ? read(reads, n.query, n.id, deploymentOf(n.id))
        : n.query === "volumeInstance"
          ? read(reads, n.query, n.id, volumeInstanceOf(n.id))
          : n.query === "environment" && l.kind === "environment"
            ? read(reads, n.query, n.id, environmentOf(n.id))
            : n.query === "service"
              ? read(reads, n.query, n.id, serviceOf(n.id))
              : undefined
    if (project?._tag === "Found") return project.value.project
  }
  return undefined
}

/** The queries an action needs: its lookups, the project they name, and the project's stores for a delete. */
const needsOf = (a: RailwayAction, reads: Reads): ReadonlyArray<Need> => {
  if (a.lookups.length === 0) return []
  const project = projectNamed(a, reads)
  return [
    ...a.lookups.map(needOf),
    ...(project === undefined ? [] : [need("project", project)]),
    ...(project !== undefined && a.unresolved.includes("stores") ? [need("stores", project)] : []),
  ]
}

/**
 * A commit's or a restage's placeholder replaced by the actions of the patch
 * its lookup read (§8.4), on the patch's environment; the placeholder as it
 * is until then, or when the lookup failed.
 */
const expand = (a: RailwayAction, reads: Reads): ReadonlyArray<RailwayCallAction> => {
  if (!a.unresolved.includes("patch")) return [a]
  const lookup = a.lookups.find((l) => l.kind === "staged-patch" || l.kind === "environment-patch")
  if (lookup === undefined) return [a]
  const looked =
    lookup.kind === "staged-patch"
      ? read(reads, "stagedPatch", lookup.environmentId, patchOf)
      : lookup.kind === "environment-patch"
        ? read(reads, "environmentPatch", lookup.patchId, patchOf)
        : undefined
  if (looked === undefined || looked._tag === "Failed") return [a]
  const { environment, patch } = looked.value
  if (concrete(a.environment) && a.environment !== environment) {
    throw new LookupRefusal("target-mismatch", `scro: denied ${a.action} (${a.field}): the staged changes Railway answered are environment ${environment}'s, not ${a.environment}'s`)
  }
  const rest = a.lookups.filter((l) => l !== lookup)
  const base: Targets = {
    workspace: a.workspace,
    project: a.project,
    environment,
    service: a.service,
    resource: a.resource,
    unknown: a.unknown,
    unresolved: a.unresolved.filter((k) => k !== "patch" && k !== "environment" && k !== "service"),
    lookups: concrete(a.environment) ? rest : [...rest, { kind: "environment", environmentId: environment }],
  }
  if (a.action === "service.deploy") {
    if (!isJsonObject(patch)) return []
    return patchServices(patch).map((service): RailwayCallAction => ({ ...a, ...base, service }))
  }
  const reading = railwayPatchActions(patch)
  if (reading.actions.length === 0) return [{ ...a, ...base }]
  return reading.actions.map((p): RailwayCallAction => ({ ...patchAction(a.field, base, p), ...(reading.findings.length === 0 ? {} : { findings: reading.findings }) }))
}

const lookupWords: { readonly [Q in RailwayLookupQuery]: string } = {
  project: "the project's workspace, environments and services",
  environment: "the environment's project",
  service: "the service's project",
  deployment: "the deployment's project, environment and service",
  volumeInstance: "the volume's project, environment and service",
  stagedPatch: "the staged changes the commit applies",
  environmentPatch: "the changes the request stages again",
  stores: "the volumes and buckets the delete reaches",
}

/** The deny message of an action whose lookup failed: what scro could not read, and why. */
const notShown = (a: RailwayAction, query: RailwayLookupQuery, detail: string): string =>
  [
    `scro: denied ${a.action} (${a.field}): scro could not read ${lookupWords[query]} on Railway, so the approval cannot show what the request changes (${detail})`,
    "If it exists, Railway or the proxy process did not answer: send the same request again in a minute, and tell the person if it fails again.",
  ].join("\n")

type Place = "workspace" | "project" | "environment" | "service"

/** Fills what one action's lookups read (`classify.ts`'s header); throws a `LookupRefusal` on a mismatch. */
const resolve = (a: RailwayCallAction, reads: Reads): RailwayCallAction => {
  const unresolved = new Set<RailwayTargetKind>(a.unresolved)
  const unknown = new Set<RailwayTargetKind>(a.unknown)
  const failures: Array<string> = []
  const at: Record<Place, string | undefined> = { workspace: a.workspace, project: a.project, environment: a.environment, service: a.service }
  let action: RailwayActionName = a.action
  /** A failed lookup: each kind it would fill that is still open becomes unknown. */
  const fail = (query: RailwayLookupQuery, detail: string, ...kinds: ReadonlyArray<Place>) => {
    const open = kinds.filter((k) => unresolved.delete(k))
    for (const k of open) unknown.add(k)
    if (open.length > 0) failures.push(notShown(a, query, detail))
  }
  const detailOf = (looked: Looked<unknown> | undefined) => (looked === undefined ? "the lookup did not run" : looked._tag === "Failed" ? looked.detail : "")
  /** What a lookup says a kind is: a project, environment or workspace that differs from the request's is a mismatch (R§8). */
  const place = (kind: Place, value: string, from: string) => {
    const now = at[kind]
    if (kind !== "service" && concrete(now) && now !== value) {
      throw new LookupRefusal("target-mismatch", `scro: denied ${a.action} (${a.field}): the request names ${kind} ${now}, but Railway places ${from} in ${kind} ${value}`)
    }
    if (!unresolved.delete(kind)) return
    if (now === undefined) at[kind] = value
  }

  for (const l of a.lookups) {
    switch (l.kind) {
      case "deployment": {
        const looked = read(reads, "deployment", l.deploymentId, deploymentOf(l.deploymentId))
        if (looked?._tag !== "Found") {
          fail("deployment", detailOf(looked), "project", "environment", "service")
          break
        }
        const { project, environment, service } = looked.value
        place("project", project, `deployment ${l.deploymentId}`)
        place("environment", environment, `deployment ${l.deploymentId}`)
        if (service === null) fail("deployment", "Railway names no service for the deployment", "service")
        else place("service", service, `deployment ${l.deploymentId}`)
        break
      }
      case "volume-instance": {
        const looked = read(reads, "volumeInstance", l.volumeInstanceId, volumeInstanceOf(l.volumeInstanceId))
        if (looked?._tag !== "Found") {
          fail("volumeInstance", detailOf(looked), "project", "environment", "service")
          break
        }
        const { project, environment, service } = looked.value
        place("project", project, `volume instance ${l.volumeInstanceId}`)
        place("environment", environment, `volume instance ${l.volumeInstanceId}`)
        place("service", service ?? "", `volume instance ${l.volumeInstanceId}`)
        break
      }
      case "environment": {
        const looked = read(reads, "environment", l.environmentId, environmentOf(l.environmentId))
        if (looked?._tag !== "Found") {
          fail("environment", detailOf(looked), "project")
          // The fork scro could not read: every environment that is not one (A2).
          if (unresolved.delete("fork")) at.environment = "*"
          break
        }
        place("project", looked.value.project, `environment ${l.environmentId}`)
        if (unresolved.delete("fork") && looked.value.source === undefined) at.environment = "*"
        break
      }
      case "base-environment": {
        const looked = read(reads, "environment", l.environmentId, environmentOf(l.environmentId))
        if (looked?._tag === "Found" && looked.value.source !== undefined) {
          if (unresolved.delete("environment")) at.environment = looked.value.source
        } else fail("environment", looked?._tag === "Found" ? `environment ${l.environmentId} is no fork, so it has no base` : detailOf(looked), "environment")
        break
      }
      case "service": {
        const looked = read(reads, "service", l.serviceId, serviceOf(l.serviceId))
        if (looked?._tag === "Found") place("project", looked.value.project, `service ${l.serviceId}`)
        else fail("service", detailOf(looked), "project")
        break
      }
      case "project":
      case "staged-patch":
      case "environment-patch":
        break
    }
  }

  const projectId = concrete(at.project) && !unknown.has("project") ? at.project : undefined
  const project = projectId === undefined ? undefined : read(reads, "project", projectId, projectOf(projectId))
  const projectDetail = projectId === undefined ? "scro could not name the project" : detailOf(project)

  // A service a reference or a change set names by name (C396): one service of that name, else unknown.
  if (a.serviceName !== undefined && unresolved.has("service")) {
    if (project?._tag === "Found") {
      unresolved.delete("service")
      const matches = project.value.services.filter((s) => s.name === a.serviceName)
      const [only] = matches
      if (matches.length === 1 && only !== undefined) at.service = only.id
      else unknown.add("service")
    } else fail("project", projectDetail, "service")
  }

  if (unresolved.delete("stores")) {
    const stores = projectId === undefined ? undefined : read(reads, "stores", projectId, storesOf(projectId))
    if (stores?._tag !== "Found" || !stores.value.complete) {
      action = "store.destroy"
      const why = stores?._tag === "Found" ? "Railway listed only part of the project's volumes" : stores === undefined ? projectDetail : stores.detail
      failures.push(`scro: denied ${a.action} (${a.field}): scro could not tell whether it destroys a volume or a bucket, so it counts as one (${why})`)
    } else {
      const { volumes, buckets } = stores.value
      const environment = at.environment
      const reached = [...volumes.entries()].filter(([e]) => environment === "*" || e === environment)
      const destroys =
        a.action === "environment.delete" ? buckets || reached.some(([, services]) => services.length > 0) : reached.some(([, services]) => services.includes(at.service ?? ""))
      if (destroys) action = "store.destroy"
    }
  }

  if (unresolved.has("workspace")) {
    if (project?._tag === "Found") {
      const { workspace } = project.value
      if (workspace === undefined) {
        unresolved.delete("workspace")
        unknown.add("workspace")
      } else place("workspace", workspace, `project ${projectId ?? ""}`)
    } else fail("project", projectDetail, "workspace")
  }

  // Whatever no lookup named stays unknown; a patch scro could not read stays unresolved, which the evaluator denies.
  fail("project", "no lookup named it", "workspace", "project", "environment", "service")
  if (unresolved.delete("fork")) at.environment = "*"
  if (unresolved.has("patch")) {
    const lookup = a.lookups.find((l) => l.kind === "staged-patch" || l.kind === "environment-patch")
    const looked =
      lookup?.kind === "staged-patch"
        ? read(reads, "stagedPatch", lookup.environmentId, patchOf)
        : lookup?.kind === "environment-patch"
          ? read(reads, "environmentPatch", lookup.patchId, patchOf)
          : undefined
    failures.push(notShown(a, lookup?.kind === "environment-patch" ? "environmentPatch" : "stagedPatch", detailOf(looked)))
  }

  const named =
    project?._tag === "Found"
      ? {
          project: project.value.name,
          ...(concrete(at.environment) ? optionalName(project.value.environments, at.environment, "environment") : {}),
          ...(concrete(at.service) ? optionalName(project.value.services, at.service, "service") : {}),
        }
      : undefined
  return {
    ...a,
    action,
    workspace: at.workspace,
    project: at.project,
    environment: at.environment,
    service: at.service,
    unknown: [...unknown],
    unresolved: [...unresolved],
    ...(named === undefined ? {} : { named }),
    ...(failures.length === 0 ? {} : { lookupFailed: failures.join("\n") }),
  }
}

const optionalName = (list: ReadonlyArray<Named>, id: string, key: "environment" | "service"): { readonly environment?: string; readonly service?: string } => {
  const name = list.find((n) => n.id === id)?.name
  return name === undefined ? {} : { [key]: name }
}

/** How many rounds of lookups one call may take: its own, the projects they name, a patch's own, their projects and stores. */
const maxRounds = 5

/** Runs `f`, returning a refusal it throws as the call's `Unclassified`. */
const attempt = <A>(f: () => A): Result.Result<A, Unclassified> => {
  try {
    return Result.succeed(f())
  } catch (error) {
    if (error instanceof LookupRefusal || error instanceof RailwayRefusal) return Result.fail({ code: error.code, message: error.message })
    throw error
  }
}

const expandAll = (classification: RailwayClassification, reads: Reads) => attempt(() => classification.actions.flatMap((a) => expand(a, reads)))

/** Runs every lookup of the call, in rounds until none is left, and fills each action from what they read. */
const lookUp = (classification: RailwayClassification, credentialId: string, stamp: string) =>
  Effect.gen(function* () {
    const reads = new Map<string, Looked<JsonObject>>()
    for (let round = 0; round < maxRounds; round++) {
      const actions = yield* Effect.fromResult(expandAll(classification, reads))
      const missing = distinct(actions.flatMap((a) => needsOf(a, reads))).filter((n) => !reads.has(needKey(n)))
      if (missing.length === 0) break
      yield* Effect.forEach(missing, (n) => Effect.map(send(credentialId, stamp, n.query, n.id), (r) => void reads.set(needKey(n), r)), { concurrency: 4, discard: true })
    }
    const actions = yield* Effect.fromResult(expandAll(classification, reads))
    return yield* Effect.fromResult(attempt(() => actions.map((a) => resolve(a, reads))))
  })

/**
 * The resolver as one call's lookups see it: an answer with another
 * credential stamp than the call's, or with none, fails the lookup, so a
 * token sealed again between the authorize call and a lookup never feeds a
 * rule another token's project.
 */
const stampedResolver = (resolver: RailwayResolver["Service"], stamp: string | undefined): RailwayResolver["Service"] =>
  RailwayResolver.of({
    cache: resolver.cache,
    fetch: (credentialId, body) =>
      Effect.flatMap(resolver.fetch(credentialId, body), (answer) =>
        stamp !== undefined && answer.stamp === stamp
          ? Effect.succeed(answer)
          : Effect.fail(new RailwayLookupFailed({ detail: "the answer was signed with another credential stamp than the call's" })),
      ),
  })

/** The message of a call that needs a lookup and offers several candidates, which the proxy process never sends (§7.1). */
export const severalRailwayCredentialsMessage = (candidates: ReadonlyArray<string>): string =>
  `scro: denied a call with several Railway credentials (${candidates.join(", ")}): the proxy process sends the gate the one whose placeholder the request carries\nTell the person the message: the proxy process is set up wrong.`

/**
 * The Railway gate's classifier with its lookups: classifies the call, runs
 * each lookup it needs once with the call's one candidate, each answer
 * checked against the call's credential stamp, and fills each action from
 * what they read.
 */
export const classifyRailwayWithLookups = (call: AuthorizeRequest): Effect.Effect<ClassifiedCall<RailwayCallAction>, Unclassified, RailwayResolver> =>
  Effect.gen(function* () {
    const classified = yield* Effect.fromResult(classifyRailwayCall(call))
    if (classified.lookups.length === 0) return { url: classified.url, actions: classified.actions }
    const [credentialId] = call.credential_ids
    if (credentialId === undefined || call.credential_ids.length !== 1) {
      return yield* Effect.fail({ code: "several-credentials", message: severalRailwayCredentialsMessage(call.credential_ids) })
    }
    const stamp = call.credential_stamps[credentialId] ?? ""
    const resolver = stampedResolver(yield* RailwayResolver, call.credential_stamps[credentialId])
    const actions = yield* Effect.provideService(lookUp(classified, credentialId, stamp), RailwayResolver, resolver)
    return { url: classified.url, actions }
  })

// ---------------------------------------------------------------- reviewability

/**
 * The coordinates whose ask shows its object by id alone, beside §8.3's
 * id-only rows: a CLI command of the pinned release sends each, and no
 * lookup names its project, environment or service (C397). The approval
 * shows the id; an `allow` rule narrower than `*` on those targets cannot
 * match it, and its grant is `exact`. `lookup.test.ts` checks that a CLI
 * document sends each.
 */
export const railwayIdShownFields: ReadonlySet<string> = new Set([
  "Mutation.cloudAgentArchive",
  "Mutation.cloudAgentDelete",
  "Mutation.cloudAgentMarkSeen",
  "Mutation.cloudAgentSleep",
  "Mutation.cloudAgentUnarchive",
  "Mutation.cloudAgentWake",
  "Mutation.cloudAgentTaskCancel",
  "Mutation.cloudAgentTaskRespond",
  "Mutation.deploymentInstanceExecutionCreate",
  "Mutation.privateNetworkEndpointRename",
  "Query.cloudAgentTask",
  "CloudAgent.sessions",
])

/**
 * The project, environment or service an ask leaves unnamed that makes it
 * unreviewable (§8.3): none for an id-only row or one of
 * `railwayIdShownFields`, and for a reference's `secret.read` none but what
 * the request around it leaves, since the approval shows the reference.
 */
export const railwayUnshownTargets = (a: RailwayAction): ReadonlyArray<RailwayTargetKind> => {
  if (a.idOnly === true || railwayIdShownFields.has(a.field)) return []
  const unshown = a.unknown.filter((k) => k === "project" || k === "environment" || k === "service")
  return a.reference === undefined ? unshown : unshown.filter((k) => k !== "service")
}
