/**
 * A fake Railway behind the gate's lookups, and the proxy process's
 * authorize call for a Railway request: the project `shop` of workspace
 * `ids.workspace`, with the environments `staging` (`ids.environment`) and
 * `production`, the services `api` (`ids.service`) and `Postgres`
 * (`ids.database`), a deployment of `api` in `staging`, and the volume
 * instance `ids.volumeInstance` mounted on `Postgres` in `production`. A test
 * lays its own answers over these.
 */
import { Effect } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import { utf8 } from "../digest"
import type { JsonObject, JsonValue } from "../github/classify/json"
import { type RailwayLookupAnswer, RailwayLookupFailed, type RailwayLookupQuery, railwayLookupQueries, RailwayResolver, makeRailwayLookupCache } from "./lookup"
import { call, ids, type Sent } from "./requests.fixture"

export const credential = "railway-main"
export const stamp = "a1".repeat(16)

/** The proxy process's authorize call for `sent`, from agent `laptop`, with `candidates`. */
export const authorize = (sent: Sent, candidates: readonly [string, ...Array<string>] = [credential]): AuthorizeRequest => ({
  ...call(sent),
  request_id: "req_railway_0001",
  gate: "railway",
  agent_id: "laptop",
  agent_addr: "192.0.2.10",
  credential_ids: candidates,
  credential_stamps: Object.fromEntries(candidates.map((c) => [c, stamp])),
  body_sha256: "0".repeat(64),
  signing: null,
})

const connection = (nodes: ReadonlyArray<JsonValue>, hasNextPage = false): JsonObject => ({ edges: nodes.map((node) => ({ node })), pageInfo: { hasNextPage } })

/** The root object each lookup answers, by query and id; `undefined` fails the lookup. */
export type RailwayWorld = (query: RailwayLookupQuery, id: string) => JsonObject | undefined

/** The project the default world answers. */
export const shop: JsonObject = {
  id: ids.project,
  name: "shop",
  workspaceId: ids.workspace,
  environments: connection([
    { id: ids.environment, name: "staging" },
    { id: ids.production, name: "production" },
  ]),
  services: connection([
    { id: ids.service, name: "api" },
    { id: ids.database, name: "Postgres" },
  ]),
}

/** The staged patch the default world answers for `staging`: one start command. */
export const stagedPatch: JsonObject = { services: { [ids.service]: { deploy: { startCommand: "bun run start" } } } }

export const defaultWorld: RailwayWorld = (query, id) => {
  switch (query) {
    case "project":
      return id === ids.project ? shop : undefined
    case "environment":
      return id === ids.environment || id === ids.production ? { id, projectId: ids.project, sourceEnvironment: null } : undefined
    case "service":
      return id === ids.service || id === ids.database ? { id, projectId: ids.project } : undefined
    case "deployment":
      return id === ids.deployment ? { id, projectId: ids.project, environmentId: ids.environment, serviceId: ids.service } : undefined
    case "volumeInstance":
      return id === ids.volumeInstance ? { id, environmentId: ids.production, serviceId: ids.database, volume: { id: ids.volume, projectId: ids.project } } : undefined
    case "stagedPatch":
      return id === ids.environment ? { id: "patch-1", environmentId: ids.environment, patch: stagedPatch } : undefined
    case "environmentPatch":
      return id === "patch-1" ? { id, environmentId: ids.environment, patch: stagedPatch } : undefined
    case "stores":
      return id === ids.project
        ? {
            id,
            buckets: connection([]),
            environments: connection([
              { id: ids.environment, volumeInstances: connection([]) },
              { id: ids.production, volumeInstances: connection([{ id: ids.volumeInstance, serviceId: ids.database }]) },
            ]),
          }
        : undefined
  }
}

const queryNames: ReadonlyArray<RailwayLookupQuery> = ["project", "environment", "service", "deployment", "volumeInstance", "stagedPatch", "environmentPatch", "stores"]

const queryNamed = (document: unknown): RailwayLookupQuery | undefined => queryNames.find((q) => railwayLookupQueries[q] === document)

/** One answer of the fake: a `200` with the root object under `data`. */
export const graphqlAnswer = (root: string, node: JsonValue, status = 200): RailwayLookupAnswer => ({ status, stamp, body: utf8(JSON.stringify({ data: { [root]: node } })) })

const rootOf: Readonly<Record<RailwayLookupQuery, string>> = {
  project: "project",
  environment: "environment",
  service: "service",
  deployment: "deployment",
  volumeInstance: "volumeInstance",
  stagedPatch: "environmentStagedChanges",
  environmentPatch: "environmentPatch",
  stores: "project",
}

/**
 * The fake Railway: it answers a persisted query of `railwayLookupQueries`
 * from `world`, and fails anything else as a proxy process refusal would.
 * `seen` lists each query and id it was sent.
 */
export const fakeRailway = (world: RailwayWorld = defaultWorld, seen: Array<string> = []) => {
  const resolver = RailwayResolver.of({
    cache: makeRailwayLookupCache(),
    fetch: (_credentialId, body) =>
      Effect.suspend(() => {
        const parsed: unknown = JSON.parse(body)
        const document = typeof parsed === "object" && parsed !== null ? Reflect.get(parsed, "query") : undefined
        const variables = typeof parsed === "object" && parsed !== null ? Reflect.get(parsed, "variables") : undefined
        const query = queryNamed(document)
        const id = typeof variables === "object" && variables !== null ? (Reflect.get(variables, "id") ?? Reflect.get(variables, "environmentId")) : undefined
        if (query === undefined || typeof id !== "string") return Effect.fail(new RailwayLookupFailed({ detail: "the fake Railway takes only the persisted queries" }))
        seen.push(`${query} ${id}`)
        const node = world(query, id)
        return node === undefined ? Effect.fail(new RailwayLookupFailed({ detail: `the fake Railway has no ${query} ${id}` })) : Effect.succeed(graphqlAnswer(rootOf[query], node))
      }),
  })
  return { resolver, seen }
}
