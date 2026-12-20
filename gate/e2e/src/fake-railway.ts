/**
 * The fake Railway of the railway e2e (`docs/design/railway.md` §10): one
 * HTTPS listener for `backboard.railway.com` with Railway's two routes.
 *
 * - `POST /graphql/v2` executes Railway's public schema, the copy the gate
 *   vendors (`@scro/core/railway` `railwaySchema`), with graphql-js over the
 *   world below, so a document Railway would refuse fails validation here
 *   too. A field resolves from its fixture when there is one; otherwise a
 *   nullable field is `null` and a non-null one its type's zero, so the CLI's
 *   documents, `src/gql` at `v5.76.2`, and the gate's lookups
 *   (`lookup.ts` `railwayLookupQueries`) get well-typed answers.
 * - `POST /project/{id}/environment/{id}/up` takes `railway up`'s gzip
 *   tarball and answers what `src/controllers/upload.rs` `UpResponse`
 *   reads; with `serviceId` empty it creates the service, as Railway does.
 *
 * It takes only the vaulted tokens, each in the header its preset injects:
 * the account and workspace tokens as `Authorization: Bearer`, the project
 * token as `project-access-token` (`src/client.rs`
 * `GQLClient::new_authorized`). A request with anything else, the
 * placeholder included, gets Railway's `Not Authorized`. A project token
 * reaches its one project and environment. It answers `me` to the account
 * token alone: Railway refuses the `me` query to a workspace token
 * (`docs/design/railway.md` §3).
 * It records each request before it checks the credential: route, which
 * credential it carried, the operation and its top-level fields, and its own
 * answer. No header value and no body.
 */
import { randomBytes, randomUUID } from "node:crypto"
import { mkdirSync, readFileSync } from "node:fs"
import type { IncomingMessage, ServerResponse } from "node:http"
import { createServer, type Server } from "node:https"
import { gunzipSync } from "node:zlib"
import { railwaySchema } from "@scro/core/railway"
import { Option, Schema } from "effect"
import {
  type GraphQLFieldResolver,
  type GraphQLOutputType,
  type GraphQLTypeResolver,
  graphql,
  isEnumType,
  isListType,
  isNonNullType,
  isScalarType,
  Kind,
  parse,
} from "graphql"
import { makeUpstreamCertificates } from "./fake-github/certs"

export const railwayHost = "backboard.railway.com"

const id = (n: number) => `e2e0a11a-0000-4000-8000-${String(n).padStart(12, "0")}`

/** The fixed ids and names of the fake's world. Ids are Railway's shape, UUIDs. */
export const railwayWorld = {
  workspace: { id: id(1), name: "scro e2e" },
  user: { id: id(2), name: "e2e person", email: "e2e@scro-e2e.dev" },
  /** The project the agents work in: one environment, one service with variables and a deployment. */
  project: { id: id(10), name: "scro-e2e-shop" },
  environment: { id: id(11), name: "production" },
  service: { id: id(12), name: "api" },
  deployment: { id: id(13) },
  /** A project with no service, where `railway up` sends `serviceId` empty. */
  emptyProject: { id: id(20), name: "scro-e2e-empty" },
  emptyEnvironment: { id: id(21), name: "production" },
  /** Railway's PostgreSQL template, which `railway add --database postgres` reads without a token. */
  template: { id: id(30), code: "postgres", name: "Postgres" },
  /** The service's variables; the secret ones must reach the agent only after an approval. */
  variables: {
    PORT: "8080",
    DATABASE_URL: "postgresql://app:e2e-db-password-5f2c9a@postgres.railway.internal:5432/app",
    API_SECRET: "e2e-api-secret-0b7d41e6",
    OLD_FLAG: "1",
  },
  /** The log lines the deployment printed. */
  logs: ["listening on :8080", "GET /healthz 200"],
} as const

/**
 * Railway's PostgreSQL template's `serializedConfig`, in the shape
 * `template(code: "postgres")` answered on 2026-12-01 (`classify.test.ts`),
 * variables shortened.
 */
const postgresTemplate = {
  services: {
    "f685ce60-490a-4bec-8ac0-3ab3e89b42d2": {
      icon: "https://devicons.railway.app/i/postgresql.svg",
      name: "Postgres",
      build: {},
      deploy: { requiredMountPath: "/var/lib/postgresql/data" },
      source: { image: "ghcr.io/railwayapp-templates/postgres-ssl:18" },
      variables: {
        PGUSER: { isOptional: false, defaultValue: "${{ POSTGRES_USER }}" },
        POSTGRES_PASSWORD: { isOptional: false, defaultValue: '${{ secret(32, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") }}' },
      },
      networking: {},
      volumeMounts: { "f685ce60-490a-4bec-8ac0-3ab3e89b42d2": { mountPath: "/var/lib/postgresql/data" } },
    },
  },
}

/** Which credential a request carried. */
export type CarriedCredential = "account-token" | "workspace-token" | "project-token" | "other" | "none"

/** Whether `credential` is one of the vaulted tokens. */
const vaulted = (credential: CarriedCredential) => credential === "account-token" || credential === "workspace-token" || credential === "project-token"

/** One request the fake received. No header value and no body. */
export interface RailwayRequest {
  readonly method: string
  readonly path: string
  /** The query as sent, without its `?`. */
  readonly query: string
  readonly credential: CarriedCredential
  /** On `/graphql/v2`: the operation's name, type and top-level fields, and its variables. */
  readonly operationName: string | null
  readonly operation: "query" | "mutation" | "subscription" | "unreadable" | null
  readonly fields: ReadonlyArray<string>
  readonly variables: Readonly<Record<string, unknown>>
  /** The messages of the GraphQL errors the fake answered with: a document the schema refuses, an object the world lacks. */
  readonly errors: ReadonlyArray<string>
  /** What the fake answered: `graphql`, `up`, `unauthorized`, `no-route`, … */
  readonly kind: string
  readonly status: number
}

interface ProjectState {
  readonly id: string
  readonly name: string
  readonly environments: Array<{ readonly id: string; readonly name: string }>
  readonly services: Array<{ readonly id: string; readonly name: string }>
  deletedAt: string | null
}

interface DeploymentState {
  readonly id: string
  readonly projectId: string
  readonly environmentId: string
  readonly serviceId: string
  readonly createdAt: string
}

type Args = Readonly<Record<string, unknown>>

type FixtureValue = string | number | boolean | null | Fixture | ReadonlyArray<FixtureValue> | ((args: Args) => FixtureValue)

interface Fixture {
  readonly [field: string]: FixtureValue
}

const isFixture = (value: unknown): value is Fixture => typeof value === "object" && value !== null && !Array.isArray(value)

const scalarFillers: Readonly<Record<string, string | number | boolean>> = {
  Int: 0,
  Float: 0,
  Boolean: false,
  DateTime: "2026-11-01T00:00:00.000Z",
}

/** A plain value for a field the fixtures leave out: `null` when allowed, else the type's zero. */
const filler = (type: GraphQLOutputType): unknown => {
  if (!isNonNullType(type)) return null
  const inner = type.ofType
  if (isListType(inner)) return []
  if (isEnumType(inner)) return inner.getValues()[0]?.value
  if (isScalarType(inner)) return scalarFillers[inner.name] ?? (["JSON", "EnvironmentVariables", "EnvironmentConfig", "SerializedTemplateConfig"].includes(inner.name) ? {} : "")
  return {}
}

/** Railway's answer to a request it cannot place, as its GraphQL server writes it. */
class RailwayError extends Error {}

const fieldResolver: GraphQLFieldResolver<unknown, unknown> = (source, args, _context, info) => {
  const value = isFixture(source) ? source[info.fieldName] : undefined
  if (typeof value === "function") return value(args)
  if (value !== undefined) return value
  return filler(info.returnType)
}

const typeResolver: GraphQLTypeResolver<unknown, unknown> = (value, _context, info, abstractType) =>
  isFixture(value) && typeof value["__typename"] === "string" ? value["__typename"] : info.schema.getPossibleTypes(abstractType)[0]?.name

const GraphqlBody = Schema.Struct({
  query: Schema.String,
  variables: Schema.optionalKey(Schema.NullOr(Schema.Record(Schema.String, Schema.Unknown))),
  operationName: Schema.optionalKey(Schema.NullOr(Schema.String)),
})
const decodeBody = Schema.decodeUnknownOption(Schema.fromJsonString(GraphqlBody))

const connection = (nodes: ReadonlyArray<Fixture>): Fixture => ({
  edges: nodes.map((node, i) => ({ cursor: String(i), node })),
  pageInfo: { hasNextPage: false, hasPreviousPage: false, startCursor: null, endCursor: null },
})

const str = (value: unknown): string => (typeof value === "string" ? value : "")

const notAuthorized = JSON.stringify({ data: null, errors: [{ message: "Not Authorized", extensions: { code: "UNAUTHENTICATED" } }] })

export class FakeRailway {
  readonly requests: Array<RailwayRequest> = []
  readonly projects = new Map<string, ProjectState>()
  /** Variables by `{environment}/{service}`. */
  readonly variables = new Map<string, Map<string, string>>()
  readonly deployments: Array<DeploymentState> = []
  /** The service domains created, by service. */
  readonly domains = new Map<string, string>()
  /** The operations whose next request waits for the test before the fake answers it, by operation name. */
  readonly #paused = new Map<string, { readonly arrived: () => void; readonly released: Promise<void> }>()

  private constructor(
    /** The vaulted account token: a bearer the API takes, and the only one `me` answers. */
    readonly accountToken: string,
    /** The vaulted workspace token: the other bearer the API takes. */
    readonly workspaceToken: string,
    /** The vaulted project token: the only `project-access-token` the API takes. */
    readonly projectToken: string,
    private readonly server: Server,
    /** `backboard.railway.com=127.0.0.1:port`, for `SCRO_PROXY_TEST_UPSTREAM`. */
    readonly testUpstream: string,
    readonly caPem: string,
  ) {
    const w = railwayWorld
    this.projects.set(w.project.id, { id: w.project.id, name: w.project.name, environments: [{ ...w.environment }], services: [{ ...w.service }], deletedAt: null })
    this.projects.set(w.emptyProject.id, { id: w.emptyProject.id, name: w.emptyProject.name, environments: [{ ...w.emptyEnvironment }], services: [], deletedAt: null })
    this.variables.set(`${w.environment.id}/${w.service.id}`, new Map(Object.entries(w.variables)))
    this.deployments.push({ id: w.deployment.id, projectId: w.project.id, environmentId: w.environment.id, serviceId: w.service.id, createdAt: "2026-11-30T10:00:00.000Z" })
  }

  static async start(input: { readonly dir: string }): Promise<FakeRailway> {
    mkdirSync(input.dir, { recursive: true, mode: 0o700 })
    const certs = await makeUpstreamCertificates(input.dir, [railwayHost])
    // Railway's API tokens are UUIDs; a project token too.
    const accountToken = randomUUID()
    const workspaceToken = randomUUID()
    const projectToken = randomUUID()
    let fake: FakeRailway | undefined
    const server = createServer({ cert: readFileSync(certs.certPem), key: readFileSync(certs.keyPem) }, (request, response) => {
      void fake?.handle(request, response)
    })
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
    const address = server.address()
    if (typeof address !== "object" || address === null) throw new Error("the fake Railway has no address")
    fake = new FakeRailway(accountToken, workspaceToken, projectToken, server, `${railwayHost}=127.0.0.1:${address.port}`, certs.caPem)
    return fake
  }

  /** The requests from index `mark` on. */
  since(mark: number): ReadonlyArray<RailwayRequest> {
    return this.requests.slice(mark)
  }

  /** The GraphQL requests from `mark` on whose operation selects `field` at its root. */
  calls(field: string, mark = 0): ReadonlyArray<RailwayRequest> {
    return this.since(mark).filter((r) => r.fields.includes(field))
  }

  /** The requests from `mark` on that the fake answered as `kind`. */
  kinds(kind: string, mark = 0): ReadonlyArray<RailwayRequest> {
    return this.since(mark).filter((r) => r.kind === kind)
  }

  /**
   * Holds the answer to the next GraphQL request whose operation is named
   * `operationName`: `arrived` settles once it reaches the fake, and the
   * fake answers it after `release`. The test acts between a CLI's calls so.
   */
  pause(operationName: string): { readonly arrived: Promise<void>; readonly release: () => void } {
    let arrived = () => {}
    let release = () => {}
    const arriving = new Promise<void>((resolve) => {
      arrived = resolve
    })
    const released = new Promise<void>((resolve) => {
      release = resolve
    })
    this.#paused.set(operationName, { arrived, released })
    return { arrived: arriving, release }
  }

  /** The variables of the world's service. */
  serviceVariables(): ReadonlyMap<string, string> {
    return this.variables.get(`${railwayWorld.environment.id}/${railwayWorld.service.id}`) ?? new Map()
  }

  #carried(request: IncomingMessage): CarriedCredential {
    const project = request.headers["project-access-token"]
    const bearer = /^Bearer (.+)$/.exec(request.headers.authorization ?? "")?.[1]
    if (project !== undefined) return project === this.projectToken && bearer === undefined ? "project-token" : "other"
    if (request.headers.authorization === undefined) return "none"
    if (bearer === this.accountToken) return "account-token"
    return bearer === this.workspaceToken ? "workspace-token" : "other"
  }

  private async handle(request: IncomingMessage, response: ServerResponse) {
    const chunks: Array<Buffer> = []
    for await (const chunk of request) chunks.push(Buffer.from(chunk))
    const body = Buffer.concat(chunks)
    const raw = request.url ?? "/"
    const at = raw.indexOf("?")
    const path = at < 0 ? raw : raw.slice(0, at)
    const query = at < 0 ? "" : raw.slice(at + 1)
    const credential = this.#carried(request)
    const method = request.method ?? ""
    let described: Pick<RailwayRequest, "operationName" | "operation" | "fields" | "variables"> = { operationName: null, operation: null, fields: [], variables: {} }
    let answer: { readonly kind: string; readonly status: number; readonly body: string }
    let errors: ReadonlyArray<string> = []
    if (method === "POST" && path === "/graphql/v2") {
      described = describe(body.toString("utf8"))
      const paused = described.operationName === null ? undefined : this.#paused.get(described.operationName)
      if (paused !== undefined && described.operationName !== null) {
        this.#paused.delete(described.operationName)
        paused.arrived()
        await paused.released
      }
      if (vaulted(credential)) {
        const result = await this.#graphql(body.toString("utf8"), credential)
        errors = result.errors?.map((e) => e.message) ?? []
        answer = { kind: "graphql", status: 200, body: JSON.stringify(result) }
      } else {
        answer = { kind: "unauthorized", status: 200, body: notAuthorized }
      }
    } else {
      const up = /^\/project\/([^/]+)\/environment\/([^/]+)\/up$/.exec(path)
      answer =
        method === "POST" && up?.[1] !== undefined && up[2] !== undefined
          ? vaulted(credential)
            ? this.#up(decodeURIComponent(up[1]), decodeURIComponent(up[2]), new URLSearchParams(query), body, request.headers["content-type"], credential)
            : { kind: "unauthorized", status: 401, body: JSON.stringify({ message: "Not Authorized" }) }
          : { kind: "no-route", status: 404, body: JSON.stringify({ message: "Not Found" }) }
    }
    this.requests.push({ method, path, query, credential, ...described, errors, kind: answer.kind, status: answer.status })
    response.writeHead(answer.status, { "content-type": "application/json" })
    response.end(answer.body)
  }

  /** Whether `credential` reaches the project and environment: a project token reaches the world's one. */
  #reaches(credential: CarriedCredential, projectId: string, environmentId?: string): boolean {
    if (credential === "account-token" || credential === "workspace-token") return true
    return projectId === railwayWorld.project.id && (environmentId === undefined || environmentId === railwayWorld.environment.id)
  }

  #up(projectId: string, environmentId: string, query: URLSearchParams, body: Buffer, contentType: string | undefined, credential: CarriedCredential) {
    const project = this.projects.get(projectId)
    if (project === undefined || !project.environments.some((e) => e.id === environmentId) || !this.#reaches(credential, projectId, environmentId)) {
      return { kind: "up.missing", status: 404, body: JSON.stringify({ message: "Project not found" }) }
    }
    if (contentType !== "application/gzip") return { kind: "up.bad-type", status: 400, body: JSON.stringify({ message: "Expected a gzip tarball" }) }
    try {
      gunzipSync(body)
    } catch {
      return { kind: "up.bad-body", status: 400, body: JSON.stringify({ message: "The upload is not a gzip tarball" }) }
    }
    let serviceId = query.get("serviceId") ?? ""
    if (serviceId === "") {
      serviceId = randomUUID()
      project.services.push({ id: serviceId, name: `${project.name}-app` })
    } else if (!project.services.some((s) => s.id === serviceId)) {
      return { kind: "up.no-service", status: 400, body: JSON.stringify({ message: "Service not found" }) }
    }
    const deploymentId = randomUUID()
    this.deployments.push({ id: deploymentId, projectId, environmentId, serviceId, createdAt: new Date().toISOString() })
    return {
      kind: "up",
      status: 200,
      body: JSON.stringify({
        deploymentId,
        url: `https://railway.com/project/${projectId}/service/${serviceId}?environmentId=${environmentId}`,
        logsUrl: `https://railway.com/project/${projectId}/service/${serviceId}?environmentId=${environmentId}&id=${deploymentId}`,
        deploymentDomain: "",
      }),
    }
  }

  async #graphql(text: string, credential: CarriedCredential): Promise<{ readonly data?: unknown; readonly errors?: ReadonlyArray<{ readonly message: string }> }> {
    const decoded = decodeBody(text)
    if (Option.isNone(decoded)) return { data: null, errors: [{ message: "Invalid JSON body" }] }
    const { query, variables, operationName } = decoded.value
    const result = await graphql({
      schema: railwaySchema,
      source: query,
      rootValue: this.#root(credential),
      variableValues: variables ?? {},
      operationName: operationName ?? undefined,
      fieldResolver,
      typeResolver,
    })
    // Railway answers a resolver's refusal with its message and no data.
    return result.errors !== undefined && result.errors.length > 0 ? { data: null, errors: result.errors.map((e) => ({ message: e.message })) } : result
  }

  /** The root of one request's execution, for `credential`. */
  #root(credential: CarriedCredential): Fixture {
    const w = railwayWorld
    const project = (p: ProjectState): Fixture => ({
      __typename: "Project",
      id: p.id,
      name: p.name,
      workspaceId: w.workspace.id,
      workspace: workspace(),
      deletedAt: p.deletedAt,
      createdAt: "2026-11-01T00:00:00.000Z",
      updatedAt: "2026-11-30T00:00:00.000Z",
      environments: () => connection(p.environments.map((e) => environment(p, e))),
      services: () => connection(p.services.map((s) => service(p, s))),
      buckets: connection([]),
    })
    const environment = (p: ProjectState, e: { readonly id: string; readonly name: string }): Fixture => ({
      __typename: "Environment",
      id: e.id,
      name: e.name,
      projectId: p.id,
      canAccess: true,
      sourceEnvironment: null,
      unmergedChangesCount: 0,
      serviceInstances: () => connection(p.services.map((s) => serviceInstance(p, e.id, s))),
      volumeInstances: connection([]),
    })
    const service = (p: ProjectState, s: { readonly id: string; readonly name: string }): Fixture => ({
      __typename: "Service",
      id: s.id,
      name: s.name,
      projectId: p.id,
      project: () => project(p),
    })
    const deployment = (d: DeploymentState): Fixture => ({
      __typename: "Deployment",
      id: d.id,
      projectId: d.projectId,
      environmentId: d.environmentId,
      serviceId: d.serviceId,
      status: "SUCCESS",
      createdAt: d.createdAt,
      updatedAt: d.createdAt,
      meta: {},
      canRedeploy: true,
      canRollback: true,
    })
    const serviceInstance = (p: ProjectState, environmentId: string, s: { readonly id: string; readonly name: string }): Fixture => {
      const latest = this.deployments.findLast((d) => d.environmentId === environmentId && d.serviceId === s.id)
      return {
        __typename: "ServiceInstance",
        id: `${environmentId}:${s.id}`,
        serviceId: s.id,
        serviceName: s.name,
        environmentId,
        service: () => service(p, s),
        latestDeployment: latest === undefined ? null : deployment(latest),
        activeDeployments: latest === undefined ? [] : [deployment(latest)],
        restartPolicyType: "ON_FAILURE",
        domains: () => domainsOf(environmentId, s.id),
      }
    }
    const domainsOf = (environmentId: string, serviceId: string): Fixture => {
      const domain = this.domains.get(serviceId)
      return {
        serviceDomains:
          domain === undefined
            ? []
            : [{ __typename: "ServiceDomain", id: `${serviceId}-domain`, domain, environmentId, serviceId, projectId: w.project.id, syncStatus: "ACTIVE", targetPort: 8080, suffix: "up.railway.app" }],
        customDomains: [],
      }
    }
    const workspace = (): Fixture => ({
      __typename: "Workspace",
      id: w.workspace.id,
      name: w.workspace.name,
      team: null,
      projects: () => connection([...this.projects.values()].filter((p) => p.deletedAt === null).map(project)),
    })
    const projectNamed = (projectId: unknown, environmentId?: unknown): ProjectState => {
      const p = this.projects.get(str(projectId))
      if (p === undefined || p.deletedAt !== null || !this.#reaches(credential, p.id, environmentId === undefined ? undefined : str(environmentId))) {
        throw new RailwayError("Project not found")
      }
      return p
    }
    const placeOf = (environmentId: unknown): { readonly p: ProjectState; readonly e: { readonly id: string; readonly name: string } } => {
      for (const p of this.projects.values()) {
        const e = p.environments.find((x) => x.id === environmentId)
        if (e !== undefined && this.#reaches(credential, p.id, e.id)) return { p, e }
      }
      throw new RailwayError("Environment not found")
    }
    const serviceNamed = (serviceId: unknown) => {
      for (const p of this.projects.values()) {
        const s = p.services.find((x) => x.id === serviceId)
        if (s !== undefined && this.#reaches(credential, p.id)) return { p, s }
      }
      throw new RailwayError("Service not found")
    }
    const variablesOf = (args: Args): Fixture => {
      projectNamed(args["projectId"], args["environmentId"])
      return Object.fromEntries(this.variables.get(`${str(args["environmentId"])}/${str(args["serviceId"])}`) ?? [])
    }
    /** Refuses all but an account or workspace token: Railway's API tokens. */
    const apiTokenOnly = () => {
      if (credential !== "account-token" && credential !== "workspace-token") throw new RailwayError("Not Authorized")
    }
    const input = (args: Args): Args => (isFixture(args["input"]) ? args["input"] : {})

    return {
      // Queries.
      me: () => {
        if (credential !== "account-token") throw new RailwayError("Not Authorized")
        return { __typename: "User", id: w.user.id, name: w.user.name, email: w.user.email, workspaces: () => [workspace()] }
      },
      externalWorkspaces: [],
      projectToken: () => {
        if (credential !== "project-token") throw new RailwayError("Not Authorized")
        const p = projectNamed(w.project.id)
        return { __typename: "ProjectToken", id: id(40), name: "e2e", projectId: p.id, environmentId: w.environment.id, project: project(p), environment: environment(p, w.environment) }
      },
      project: (args) => project(projectNamed(args["id"])),
      projects: (args) => {
        apiTokenOnly()
        return args["workspaceId"] === undefined || args["workspaceId"] === null || args["workspaceId"] === w.workspace.id
          ? connection([...this.projects.values()].filter((p) => p.deletedAt === null).map(project))
          : connection([])
      },
      environment: (args) => {
        const { p, e } = placeOf(args["id"])
        return environment(p, e)
      },
      environments: (args) => {
        const p = projectNamed(args["projectId"])
        return connection(p.environments.filter((e) => this.#reaches(credential, p.id, e.id)).map((e) => environment(p, e)))
      },
      service: (args) => {
        const { p, s } = serviceNamed(args["id"])
        return service(p, s)
      },
      serviceInstance: (args) => {
        const { p } = placeOf(args["environmentId"])
        const s = p.services.find((x) => x.id === args["serviceId"])
        if (s === undefined) throw new RailwayError("ServiceInstance not found")
        return serviceInstance(p, str(args["environmentId"]), s)
      },
      deployment: (args) => {
        const d = this.deployments.find((x) => x.id === args["id"])
        if (d === undefined || !this.#reaches(credential, d.projectId, d.environmentId)) throw new RailwayError("Deployment not found")
        return deployment(d)
      },
      deployments: (args) => {
        const i = input(args)
        return connection(
          this.deployments
            .filter((d) => this.#reaches(credential, d.projectId, d.environmentId))
            .filter((d) => (i["projectId"] ?? d.projectId) === d.projectId && (i["environmentId"] ?? d.environmentId) === d.environmentId && (i["serviceId"] ?? d.serviceId) === d.serviceId)
            .toReversed()
            .map(deployment),
        )
      },
      deploymentLogs: (args) => {
        const d = this.deployments.find((x) => x.id === args["deploymentId"])
        if (d === undefined || !this.#reaches(credential, d.projectId, d.environmentId)) throw new RailwayError("Deployment not found")
        return w.logs.map((message, i) => ({ timestamp: `2026-11-30T10:00:0${i}.000000000Z`, message, severity: "info", attributes: [] }))
      },
      variables: variablesOf,
      variablesForServiceDeployment: variablesOf,
      domains: (args) => {
        projectNamed(args["projectId"], args["environmentId"])
        return domainsOf(str(args["environmentId"]), str(args["serviceId"]))
      },
      template: (args) => {
        if (args["code"] !== w.template.code && args["id"] !== w.template.id) throw new RailwayError("Template not found")
        return { __typename: "Template", id: w.template.id, code: w.template.code, name: w.template.name, status: "PUBLISHED", serializedConfig: postgresTemplate }
      },
      workflowStatus: () => ({ status: "Complete", error: null }),
      environmentStagedChanges: (args) => {
        const { e } = placeOf(args["environmentId"])
        return { __typename: "EnvironmentPatch", id: id(50), environmentId: e.id, patch: {}, status: "STAGED" }
      },

      // Mutations.
      projectCreate: (args) => {
        apiTokenOnly()
        const i = input(args)
        const created: ProjectState = {
          id: randomUUID(),
          name: str(i["name"]) || `e2e-${randomBytes(3).toString("hex")}`,
          environments: [{ id: randomUUID(), name: str(i["defaultEnvironmentName"]) || "production" }],
          services: [],
          deletedAt: null,
        }
        this.projects.set(created.id, created)
        return project(created)
      },
      projectScheduleDelete: (args) => {
        apiTokenOnly()
        projectNamed(args["id"]).deletedAt = new Date().toISOString()
        return true
      },
      templateDeployV2: (args) => {
        const i = input(args)
        const p = projectNamed(i["projectId"], i["environmentId"])
        const config = isFixture(i["serializedConfig"]) ? i["serializedConfig"]["services"] : undefined
        for (const s of isFixture(config) ? Object.values(config) : []) {
          p.services.push({ id: randomUUID(), name: isFixture(s) ? str(s["name"]) || "service" : "service" })
        }
        return { projectId: p.id, workflowId: `wf-${randomBytes(6).toString("hex")}` }
      },
      variableDelete: (args) => {
        const i = input(args)
        projectNamed(i["projectId"], i["environmentId"])
        return this.variables.get(`${str(i["environmentId"])}/${str(i["serviceId"])}`)?.delete(str(i["name"])) ?? false
      },
      variableCollectionUpsert: (args) => {
        const i = input(args)
        projectNamed(i["projectId"], i["environmentId"])
        const key = `${str(i["environmentId"])}/${str(i["serviceId"])}`
        const vars = this.variables.get(key) ?? new Map<string, string>()
        for (const [k, v] of Object.entries(isFixture(i["variables"]) ? i["variables"] : {})) vars.set(k, str(v))
        this.variables.set(key, vars)
        return true
      },
      serviceDomainCreate: (args) => {
        const i = input(args)
        const { p } = placeOf(i["environmentId"])
        const s = p.services.find((x) => x.id === i["serviceId"])
        if (s === undefined) throw new RailwayError("Service not found")
        const domain = `${s.name}-${p.environments[0]?.name ?? "production"}-e2e0.up.railway.app`
        this.domains.set(s.id, domain)
        return { __typename: "ServiceDomain", id: `${s.id}-domain`, domain, environmentId: str(i["environmentId"]), serviceId: s.id, projectId: p.id, syncStatus: "CREATING", targetPort: 8080, suffix: "up.railway.app" }
      },
      cliEventTrack: true,
    }
  }

  close(): Promise<void> {
    return new Promise<void>((resolve) => this.server.close(() => resolve()))
  }
}

/** What a GraphQL request asked for: the operation's name and type, its top-level fields and its variables. */
const describe = (text: string): Pick<RailwayRequest, "operationName" | "operation" | "fields" | "variables"> => {
  const unreadable = { operationName: null, operation: "unreadable" as const, fields: [], variables: {} }
  const decoded = decodeBody(text)
  if (Option.isNone(decoded)) return unreadable
  const { query, variables, operationName } = decoded.value
  try {
    const operations = parse(query).definitions.filter((d) => d.kind === Kind.OPERATION_DEFINITION)
    const operation = operationName == null ? operations[0] : operations.find((d) => d.name?.value === operationName)
    if (operation === undefined) return unreadable
    return {
      operationName: operation.name?.value ?? null,
      operation: operation.operation,
      fields: operation.selectionSet.selections.flatMap((s) => (s.kind === Kind.FIELD ? [s.name.value] : [])),
      variables: variables ?? {},
    }
  } catch {
    return unreadable
  }
}
