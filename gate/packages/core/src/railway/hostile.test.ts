/**
 * The hostile-request corpus for the Railway gate (`docs/design/railway.md`
 * §8.2, the review's R1, R3, R7, R9 and A1): requests scro and Railway
 * could read differently, or that scro cannot read confidently. Each fails
 * with the code of the rule that catches it.
 */
import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import type { JsonObject } from "../github/classify/json"
import { classifyRailwayCall } from "./classify"
import { railwayMaxMutationFields } from "./graphql"
import { op } from "./real-requests.fixture"
import { call, gql, graphqlUrl, ids, type Sent, up } from "./requests.fixture"

const { project, environment, service, deployment } = ids
const json = { "content-type": "application/json" }

interface Hostile {
  readonly name: string
  readonly sent: Sent
  readonly code: string
}

const me = gql("query { me { id } }")
const upload = (query: string, headers: Readonly<Record<string, string>> = { "content-type": "application/gzip" }): Sent => ({
  url: `https://backboard.railway.com/project/${project}/environment/${environment}/up${query}`,
  headers,
  body: "x",
  truncated: true,
})

const hygiene: ReadonlyArray<Hostile> = [
  { name: "GraphQL over GET", sent: { ...me, method: "GET" }, code: "no-route" },
  { name: "a lower-case method", sent: { ...me, method: "post" }, code: "no-route" },
  { name: "a query string on /graphql/v2", sent: { ...me, url: `${graphqlUrl}?query=x` }, code: "query-string" },
  { name: "text/plain", sent: { ...me, headers: { "content-type": "text/plain" } }, code: "content-type" },
  { name: "another charset", sent: { ...me, headers: { "content-type": "application/json; charset=latin1" } }, code: "content-type" },
  { name: "no content type", sent: { ...me, headers: {} }, code: "content-type" },
  { name: "a Content-Encoding (R§7)", sent: { ...me, headers: { ...json, "content-encoding": "gzip" } }, code: "content-encoding" },
  { name: "a batch", sent: { body: [{ query: "{ me { id } }" }] }, code: "graphql-batch" },
  { name: "a persisted-query hash in extensions (R§7)", sent: { body: { query: "{ me { id } }", extensions: { persistedQuery: { version: 1, sha256Hash: "a" } } } }, code: "graphql-body" },
  { name: "extensions with no query", sent: { body: { extensions: { persistedQuery: { version: 1, sha256Hash: "a" } } } }, code: "graphql-body" },
  { name: "variables that are a list", sent: { body: { query: "{ me { id } }", variables: [] } }, code: "graphql-body" },
  { name: "an operationName that is a number", sent: { body: { query: "{ me { id } }", operationName: 1 } }, code: "graphql-body" },
  { name: "a key twice", sent: { body: '{"query":"{ me { id } }","query":"mutation { projectDelete(id: \\"x\\") }"}' }, code: "bad-json" },
  { name: "a body cut at 64 KiB", sent: { ...me, truncated: true }, code: "body-truncated" },
  { name: "another host", sent: { ...me, url: "https://backboard.railway.app/graphql/v2" }, code: "host" },
  { name: "plain http", sent: { ...me, url: "http://backboard.railway.com/graphql/v2" }, code: "bad-url" },
  { name: "the internal endpoint (§6)", sent: { ...me, url: "https://backboard.railway.com/graphql/internal" }, code: "no-route" },
  { name: "the login flow (§6)", sent: { ...me, url: "https://backboard.railway.com/oauth/token" }, code: "no-route" },
  { name: "a trailing slash", sent: { ...me, url: `${graphqlUrl}/` }, code: "bad-encoding" },
  { name: "an upload with another query key", sent: upload(`?serviceId=${service}&environmentId=x`), code: "query-string" },
  { name: "an upload naming serviceId twice", sent: upload(`?serviceId=${service}&serviceId=other`), code: "repeated-name" },
  { name: "an upload that is not gzip", sent: upload(`?serviceId=${service}`, json), code: "content-type" },
  { name: "an upload with a Content-Encoding", sent: upload(`?serviceId=${service}`, { "content-type": "application/gzip", "content-encoding": "gzip" }), code: "content-encoding" },
  { name: "an upload to a path id that is not an id", sent: { ...up(service), url: `https://backboard.railway.com/project/*/environment/${environment}/up?serviceId=${service}` }, code: "bad-id" },
]

const documents: ReadonlyArray<Hostile> = [
  { name: "a document that does not parse", sent: gql("query {"), code: "graphql-parse" },
  { name: "a document past the token cap", sent: gql(`query { ${"me { id } ".repeat(4000)} }`), code: "graphql-parse" },
  { name: "a field the vendored schema lacks", sent: gql("mutation { projectNuke(id: \"x\") }"), code: "graphql-invalid" },
  { name: "a directive the schema does not declare", sent: gql("query { me { id @defer } }"), code: "graphql-invalid" },
  { name: "a subscription over POST", sent: gql(`subscription { deploymentLogs(deploymentId: "${deployment}") { message } }`), code: "graphql-subscription" },
  { name: "two operations and no operationName", sent: gql("query A { me { id } } query B { me { id } }"), code: "graphql-ambiguous-operation" },
  {
    name: `more than ${railwayMaxMutationFields} mutation fields`,
    sent: gql(`mutation { ${Array.from({ length: railwayMaxMutationFields + 1 }, (_, i) => `a${i}: projectFavoriteSet(projectId: "${project}", favorite: true)`).join(" ")} }`),
    code: "graphql-too-many-fields",
  },
  { name: "variables that do not coerce", sent: gql("query($id: String!) { project(id: $id) { id } }", { id: 7 }), code: "graphql-bad-variables" },
  { name: "a mutation that selects only __typename", sent: gql("mutation { __typename }"), code: "graphql-no-operation" },
  { name: "an unstaged templateRevert (A1)", sent: op("mutation($input: TemplateRevertInput!) { templateRevert(input: $input) { workflowId } }", { input: { environmentId: environment, projectId: project, rootServiceId: service, templateCode: "ha-postgres" } }), code: "unstaged-revert" },
]

/** R§1: every document validates against the schema, and reaches a secret through an object the root does not name. */
const throughEdges: ReadonlyArray<Hostile> = [
  { name: "service → project → environments → config", sent: gql(`query { service(id: "${service}") { project { environments { edges { node { config(decryptVariables: true) } } } } } }`), code: "secret-through-edge" },
  { name: "environment → sourceEnvironment → config", sent: gql(`query { environment(id: "${environment}") { sourceEnvironment { config(decryptVariables: true) } } }`), code: "secret-through-edge" },
  { name: "deployment → service → project → baseEnvironment → config", sent: gql(`query { deployment(id: "${deployment}") { service { project { baseEnvironment { config } } } } }`), code: "secret-through-edge" },
  { name: "me → workspaces → projects → environments → config", sent: gql("query { me { workspaces { projects { edges { node { environments { edges { node { config } } } } } } } } }"), code: "secret-through-edge" },
  { name: "a fragment that hides the edge", sent: gql(`query { environment(id: "${environment}") { ...F } } fragment F on Environment { sourceEnvironment { config } }`), code: "secret-through-edge" },
  { name: "a skipped field still counts", sent: gql(`query { environment(id: "${environment}") { sourceEnvironment @skip(if: true) { config } } }`), code: "secret-through-edge" },
  { name: "a token through a connection", sent: gql("query { apiTokens { edges { node { displayToken } } } }"), code: "secret-through-edge" },
  { name: "a token on a root that names nothing", sent: gql("query { projectToken { displayToken } }"), code: "secret-through-edge" },
  { name: "a staged patch through its environment", sent: gql(`query { environmentStagedChanges(environmentId: "${environment}") { environment { config } } }`), code: "secret-through-edge" },
  {
    name: "serviceCreate's answer walks to every environment's config",
    sent: gql(`mutation { serviceCreate(input: { projectId: "${project}", environmentId: "${environment}" }) { project { environments { edges { node { config(decryptVariables: true) } } } } } }`),
    code: "secret-in-mutation",
  },
  { name: "environmentCreate's answer holds the config", sent: gql(`mutation { environmentCreate(input: { projectId: "${project}", name: "x" }) { config(decryptVariables: true) } }`), code: "secret-in-mutation" },
  { name: "environmentStageChanges's answer holds the patch", sent: gql(`mutation { environmentStageChanges(environmentId: "${environment}", input: {}) { patch } }`), code: "secret-in-mutation" },
]

/** R§3: a JSON-typed input the gate reads is an object, never read as empty. */
const notObjects: ReadonlyArray<Hostile> = [
  { name: "a patch sent as a string", sent: gql("mutation($e: String!, $p: EnvironmentConfig!) { environmentStageChanges(environmentId: $e, input: $p) { id } }", { e: environment, p: '{"services":{}}' }), code: "bad-value" },
  { name: "a patch sent as a list", sent: gql("mutation($e: String!, $p: EnvironmentConfig) { environmentPatchCommit(environmentId: $e, patch: $p) }", { e: environment, p: [] }), code: "bad-value" },
  {
    name: "variables sent as a string",
    sent: gql("mutation($input: VariableCollectionUpsertInput!) { variableCollectionUpsert(input: $input) }", { input: { projectId: project, environmentId: environment, variables: "A=1" } }),
    code: "bad-value",
  },
  { name: "a change set sent as a string", sent: gql("mutation($e: String!, $i: JSON!) { environmentApplyChangeSet(environmentId: $e, input: $i) { id } }", { e: environment, i: '{"version":1}' }), code: "bad-value" },
  { name: "a change set preview sent as a string", sent: gql("mutation($e: String!, $i: JSON!) { environmentPreviewChangeSet(environmentId: $e, input: $i) { changeSet } }", { e: environment, i: "x" }), code: "bad-value" },
  {
    name: "a template config sent as a string",
    sent: gql("mutation($input: TemplateDeployV2Input!) { templateDeployV2(input: $input) { workflowId } }", { input: { projectId: project, templateId: "t", serializedConfig: "{}" } }),
    code: "bad-value",
  },
  { name: "an agent's variables sent as a string", sent: gql('mutation($v: JSON) { cloudAgentFork(id: "a", variables: $v) { id } }', { v: "X=1" }), code: "bad-value" },
]

const patch = (input: JsonObject): Sent => gql("mutation($e: String!, $p: EnvironmentConfig!) { environmentStageChanges(environmentId: $e, input: $p) { id } }", { e: environment, p: input })

const patches: ReadonlyArray<Hostile> = [
  { name: "a member the environment schema lacks", sent: patch({ services: { [service]: { deploy: { entrypointOverride: "sh" } } } }), code: "unknown-member" },
  { name: "a top-level member it lacks", sent: patch({ secrets: {} }), code: "unknown-member" },
  { name: "degraded", sent: patch({ degraded: [service] }), code: "unknown-member" },
  { name: "a shared variable's encryptedValue", sent: patch({ sharedVariables: { A: { encryptedValue: "x" } } }), code: "unknown-member" },
  { name: "every service set to null", sent: patch({ services: null }), code: "bad-value" },
  { name: "a service key that is not an id", sent: patch({ services: { "*": { isCreated: true } } }), code: "bad-id" },
  { name: "isDeleted as a string", sent: patch({ volumes: { [ids.volume]: { isDeleted: "true" } } }), code: "bad-value" },
  { name: "an object where the schema takes a value", sent: patch({ services: { [service]: { configFile: { path: "x" } } } }), code: "bad-value" },
  { name: "a change set kind scro does not know", sent: gql("mutation($e: String!, $i: JSON!) { environmentApplyChangeSet(environmentId: $e, input: $i) { id } }", { e: environment, i: { version: 1, changes: [{ kind: "resource.adopt", address: "service.web" }] } }), code: "unknown-member" },
  { name: "a change set member scro does not know", sent: gql("mutation($e: String!, $i: JSON!) { environmentApplyChangeSet(environmentId: $e, input: $i) { id } }", { e: environment, i: { version: 1, changes: [], apply: "now" } }), code: "unknown-member" },
]

describe("hostile Railway requests", () => {
  const groups: ReadonlyArray<readonly [string, ReadonlyArray<Hostile>]> = [
    ["request hygiene (R§7)", hygiene],
    ["documents", documents],
    ["secrets through an edge (R§1)", throughEdges],
    ["JSON inputs that are not objects (R§3)", notObjects],
    ["patches (R§3)", patches],
  ]
  for (const [group, corpus] of groups) {
    describe(group, () => {
      for (const h of corpus) {
        it(`${h.name} → ${h.code}`, () => {
          const out = classifyRailwayCall(call(h.sent))
          if (Result.isSuccess(out)) throw new Error(`classified as ${out.success.actions.map((a) => a.action).join(", ")}`)
          assert.strictEqual(out.failure.code, h.code, out.failure.message)
        })
      }
    })
  }

  it("names the field the vendored schema lacks", () => {
    const out = classifyRailwayCall(call(gql('mutation { projectNuke(id: "x") }')))
    assert.isTrue(Result.isFailure(out) && out.failure.message.includes("Mutation.projectNuke"))
  })

  it("never puts a value in a refusal", () => {
    const out = classifyRailwayCall(call(gql("mutation($input: VariableUpsertInput!) { variableUpsert(input: $input) }", { input: { projectId: project, environmentId: environment, name: "A", value: 1234567 } })))
    assert.isTrue(Result.isFailure(out) && !out.failure.message.includes("1234567"))
  })
})

describe("doubled fragments (R§9)", () => {
  /** `F0` spreads `F1` twice, `F1` spreads `F2` twice, and so on: a walk that expands each spread visits 2^(n+1) nodes. */
  const doubled = (n: number): string =>
    `query { me { ...F0 } } ${Array.from({ length: n }, (_, i) => (i === n - 1 ? `fragment F${i} on User { id }` : `fragment F${i} on User { id ...F${i + 1} ...F${i + 1} }`)).join(" ")}`

  for (const n of [30, 40]) {
    it(`classifies ${n} doubled fragments as one read, in well under a second`, () => {
      const started = performance.now()
      const out = classifyRailwayCall(call(gql(doubled(n))))
      assert.isBelow(performance.now() - started, 1000)
      assert.isTrue(Result.isSuccess(out) && out.success.actions.map((a) => a.action).join() === "read")
    })
  }

  it("refuses a chain of fragments that expands past the cap", () => {
    const n = 400
    const doc = `query { me { ...F0 } } ${Array.from({ length: n }, (_, i) => (i === n - 1 ? `fragment F${i} on User { id }` : `fragment F${i} on User { id ...F${i + 1} }`)).join(" ")}`
    const out = classifyRailwayCall(call(gql(doc)))
    assert.isTrue(Result.isFailure(out) && out.failure.code === "graphql-too-many-selections")
  })
})

declare const performance: { now(): number }
