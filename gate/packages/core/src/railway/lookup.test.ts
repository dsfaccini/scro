/**
 * The Railway lookups (`lookup.ts`, `docs/design/railway.md` §8.3, §8.4):
 * the persisted queries, what each lookup fills, the mismatch deny, stores,
 * forks, staged patches and names, the cache, and every way a lookup fails
 * closed: a failed answer, another credential stamp, several candidates.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { Hex } from "effect/encoding"
import { sha256, utf8 } from "../digest"
import { Kind, OperationTypeNode, parse, validate } from "graphql"
import type { AuthorizeRequest } from "../authorize-request"
import type { JsonObject } from "../github/classify/json"
import { classifyRailwayCall } from "./classify"
import { gatherRailwayIntent } from "./intent"
import { classifyRailwayWithLookups, type RailwayCallAction, railwayIdShownFields, railwayLookupHashes, railwayLookupQueries, RailwayResolver, railwayUnshownTargets } from "./lookup"
import { authorize, defaultWorld, fakeRailway, type RailwayWorld, stamp } from "./lookup.fixture"
import { evaluateRailway, railwayDefaultPolicy } from "./policy"
import { cli, op } from "./real-requests.fixture"
import { call, cliDocumentsByPath, gql, ids, sampleVariables, type Sent, up } from "./requests.fixture"
import { railwaySchema } from "./schema"

const { workspace, project, otherProject, environment, production, service, database, deployment, volumeInstance } = ids

const looked = (request: AuthorizeRequest, fake: ReturnType<typeof fakeRailway>) =>
  Effect.provideService(Effect.result(classifyRailwayWithLookups(request)), RailwayResolver, fake.resolver)

const actionsOf = (sent: Sent, fake = fakeRailway()) =>
  Effect.gen(function* () {
    const out = yield* looked(authorize(sent), fake)
    if (Result.isFailure(out)) return assert.fail(`${out.failure.code}: ${out.failure.message}`)
    return out.success.actions
  })

const oneOf = (actions: ReadonlyArray<RailwayCallAction>): RailwayCallAction => {
  const [a] = actions
  assert.strictEqual(actions.length, 1, JSON.stringify(actions.map((x) => x.action)))
  if (a === undefined) throw new Error("no action")
  return a
}

const place = (a: RailwayCallAction) => ({
  action: a.action,
  workspace: a.workspace,
  project: a.project,
  environment: a.environment,
  service: a.service,
  unknown: a.unknown,
  unresolved: a.unresolved,
})

/** `world` with `overrides` laid over it. */
const over =
  (overrides: (query: Parameters<RailwayWorld>[0], id: string) => JsonObject | undefined | null): RailwayWorld =>
  (query, id) => {
    const o = overrides(query, id)
    return o === null ? undefined : (o ?? defaultWorld(query, id))
  }

const serviceDelete = (serviceId: string, environmentId?: string) =>
  environmentId === undefined
    ? op("mutation($id: String!) { serviceDelete(id: $id) }", { id: serviceId })
    : cli("gql/mutations/strings/ServiceDelete.graphql", { serviceId, environmentId })

describe("the persisted queries", () => {
  it.effect("are each one query Railway's schema accepts, with the SHA-256 the proxy process lists", () =>
    Effect.gen(function* () {
      for (const [name, document] of Object.entries(railwayLookupQueries)) {
        assert.deepStrictEqual(
          validate(railwaySchema, parse(document)).map((e) => e.message),
          [],
          name,
        )
        const [operation, ...more] = parse(document).definitions
        assert.deepStrictEqual([operation?.kind, more.length], [Kind.OPERATION_DEFINITION, 0], name)
        assert.strictEqual(operation?.kind === Kind.OPERATION_DEFINITION ? operation.operation : undefined, OperationTypeNode.QUERY, name)
        assert.strictEqual(Hex.encode(yield* sha256(utf8(document))), Reflect.get(railwayLookupHashes, name), name)
      }
      assert.deepStrictEqual(Object.keys(railwayLookupHashes).toSorted(), Object.keys(railwayLookupQueries).toSorted())
    }),
  )

  it("read a patch only with decryptVariables: false as a literal (R§4), and select no secret field the classifier would ask for", () => {
    for (const document of Object.values(railwayLookupQueries)) {
      if (document.includes("patch(")) assert.include(document, "patch(decryptVariables: false)")
      assert.notMatch(document, /\b(variables|config|displayToken|payload)\b/)
    }
  })
})

describe("the upload's lookups", () => {
  it.effect("confirm the project by the environment, fill the workspace, and name the project, environment and service", () =>
    Effect.gen(function* () {
      const fake = fakeRailway()
      const a = oneOf(yield* actionsOf(up(service), fake))
      assert.deepStrictEqual(place(a), { action: "service.deploy", workspace, project, environment, service, unknown: [], unresolved: [] })
      assert.deepStrictEqual(a.named, { project: "shop", environment: "staging", service: "api" })
      assert.isUndefined(a.lookupFailed)
      assert.deepStrictEqual(fake.seen.toSorted(), [`environment ${environment}`, `project ${project}`])
    }),
  )

  it.effect("keep an environment's project for the process, per credential and stamp, and read the project afresh", () =>
    Effect.gen(function* () {
      const fake = fakeRailway()
      yield* actionsOf(up(service), fake)
      yield* actionsOf(up(service), fake)
      assert.deepStrictEqual(fake.seen.filter((s) => s.startsWith("environment")).length, 1)
      assert.deepStrictEqual(fake.seen.filter((s) => s.startsWith("project")).length, 2)
      const resealed = yield* looked({ ...authorize(up(service)), credential_stamps: { "railway-main": "d2".repeat(16) } }, fake)
      assert.isTrue(Result.isSuccess(resealed))
      assert.strictEqual(fake.seen.filter((s) => s.startsWith("environment")).length, 2, "a token sealed again reads the environment again")
    }),
  )

  it.effect("deny a request whose project is not its environment's (R§8)", () =>
    Effect.gen(function* () {
      const sent: Sent = { ...up(service), url: (up(service).url ?? "").replace(project, otherProject) }
      const out = yield* looked(authorize(sent), fakeRailway())
      if (Result.isSuccess(out)) return assert.fail("a mismatch classified")
      assert.strictEqual(out.failure.code, "target-mismatch")
      assert.include(out.failure.message, `names project ${otherProject}, but Railway places environment ${environment} in project ${project}`)
    }),
  )

  it.effect("deny a request whose workspace is not its project's", () =>
    Effect.gen(function* () {
      const rule = (w: string) =>
        authorize(op("mutation($input: CreateNotificationRuleInput!) { notificationRuleCreate(input: $input) { id } }", { input: { workspaceId: w, projectId: project, eventTypes: ["deploy.failed"], channelConfigs: [] } }))
      const fine = yield* looked(rule(workspace), fakeRailway())
      if (Result.isFailure(fine)) return assert.fail(fine.failure.message)
      assert.deepStrictEqual(fine.success.actions.map((a) => [a.workspace, a.project, a.unresolved]), [[workspace, project, []]])
      const other = "0b1c2d3e-0000-4000-8000-00000000a002"
      const out = yield* looked(rule(other), fakeRailway())
      if (Result.isSuccess(out)) return assert.fail("a mismatch classified")
      assert.include(out.failure.message, `names workspace ${other}, but Railway places project ${project} in workspace ${workspace}`)
    }),
  )
})

describe("objects by id", () => {
  it.effect("name a deployment's project, environment and service", () =>
    Effect.gen(function* () {
      const a = oneOf(yield* actionsOf(cli("gql/mutations/strings/DeploymentRestart.graphql", { id: deployment })))
      assert.deepStrictEqual(place(a), { action: "deployment.control", workspace, project, environment, service, unknown: [], unresolved: [] })
    }),
  )

  it.effect("name a volume instance's place, the service it is mounted on included", () =>
    Effect.gen(function* () {
      const a = oneOf(yield* actionsOf(cli("gql/mutations/strings/VolumeInstanceBackupDelete.graphql", { volumeInstanceId: volumeInstance })))
      assert.deepStrictEqual(place(a), { action: "backup.delete", workspace, project, environment: production, service: database, unknown: [], unresolved: [] })
    }),
  )

  it.effect("read a service a reference names by name, and leave one no service has unknown but shown", () =>
    Effect.gen(function* () {
      const actions = yield* actionsOf(
        cli("gql/mutations/strings/VariableCollectionUpsert.graphql", {
          projectId: project,
          environmentId: environment,
          serviceId: service,
          variables: { DATABASE_URL: "${{Postgres.DATABASE_URL}}", OTHER: "${{Redis.URL}}" },
        }),
      )
      const reads = actions.filter((a) => a.action === "secret.read")
      assert.deepStrictEqual(
        reads.map((a) => [a.reference?.text, a.service, a.unknown, railwayUnshownTargets(a)]),
        [
          ["${{Postgres.DATABASE_URL}}", database, [], []],
          ["${{Redis.URL}}", undefined, ["service"], []],
        ],
      )
      const write = actions.find((a) => a.action === "variable.write")
      assert.deepStrictEqual(write?.variables, ["DATABASE_URL", "OTHER"])
    }),
  )
})

describe("stores (§8.5 store.destroy)", () => {
  it.effect("make a service delete store.destroy where a volume is mounted on it, in its environment or in any", () =>
    Effect.gen(function* () {
      assert.strictEqual(oneOf(yield* actionsOf(serviceDelete(service, environment))).action, "service.delete")
      assert.strictEqual(oneOf(yield* actionsOf(serviceDelete(database, production))).action, "store.destroy")
      assert.strictEqual(oneOf(yield* actionsOf(serviceDelete(database, environment))).action, "service.delete")
      const every = oneOf(yield* actionsOf(serviceDelete(database)))
      assert.deepStrictEqual([every.action, every.environment, every.project], ["store.destroy", "*", project])
    }),
  )

  it.effect("make an environment delete store.destroy where it holds a volume or the project a bucket", () =>
    Effect.gen(function* () {
      const remove = (id: string, world?: RailwayWorld) => actionsOf(cli("gql/mutations/strings/EnvironmentDelete.graphql", { id }), fakeRailway(world))
      assert.strictEqual(oneOf(yield* remove(production)).action, "store.destroy")
      assert.strictEqual(oneOf(yield* remove(environment)).action, "environment.delete")
      const bucket = over((q, id) => {
        const stores = q === "stores" ? defaultWorld(q, id) : undefined
        return stores === undefined ? undefined : { ...stores, buckets: { edges: [{ node: { id: ids.bucket } }], pageInfo: { hasNextPage: false } } }
      })
      assert.strictEqual(oneOf(yield* remove(environment, bucket)).action, "store.destroy")
    }),
  )

  it.effect("count a delete whose stores scro could not read whole as store.destroy, saying why", () =>
    Effect.gen(function* () {
      const failing = oneOf(yield* actionsOf(serviceDelete(service, environment), fakeRailway(over((q) => (q === "stores" ? null : undefined)))))
      assert.strictEqual(failing.action, "store.destroy")
      assert.include(failing.lookupFailed ?? "", "scro could not tell whether it destroys a volume or a bucket, so it counts as one")
      const paged = over((q, id) => {
        const stores = q === "stores" ? defaultWorld(q, id) : undefined
        return stores === undefined ? undefined : { ...stores, environments: { edges: [], pageInfo: { hasNextPage: true } } }
      })
      assert.strictEqual(oneOf(yield* actionsOf(serviceDelete(service, environment), fakeRailway(paged))).action, "store.destroy")
    }),
  )
})

describe("forks (A2)", () => {
  const create = (environmentId: string) => cli("gql/mutations/strings/ServiceCreate.graphql", { projectId: project, environmentId })

  it.effect("target every environment for a service created in one that is not a fork, and that one for a fork", () =>
    Effect.gen(function* () {
      const plain = oneOf(yield* actionsOf(create(environment)))
      assert.deepStrictEqual([plain.action, plain.environment, plain.newService, plain.unresolved], ["service.create", "*", true, []])
      const fork = oneOf(yield* actionsOf(create(environment), fakeRailway(over((q, id) => (q === "environment" ? { id, projectId: project, sourceEnvironment: { id: production } } : undefined)))))
      assert.strictEqual(fork.environment, environment)
    }),
  )
})

describe("staged patches (§8.4)", () => {
  it.effect("classify a staged commit by the patch the lookup reads, with a deploy of each service it names", () =>
    Effect.gen(function* () {
      const fake = fakeRailway()
      const actions = yield* actionsOf(cli("gql/mutations/strings/EnvironmentPatchCommitStaged.graphql", { environmentId: environment }), fake)
      assert.deepStrictEqual(
        actions.map((a) => [a.action, a.member, a.service, a.environment, a.project, a.unresolved]),
        [
          ["service.source_write", `services.${service}.deploy.startCommand`, service, environment, project, []],
          ["service.deploy", undefined, service, environment, project, []],
        ],
      )
      assert.include(fake.seen, `stagedPatch ${environment}`)
      const skipped = yield* actionsOf(cli("gql/mutations/strings/EnvironmentPatchCommitStaged.graphql", { environmentId: environment, skipDeploys: true }))
      assert.deepStrictEqual(
        skipped.map((a) => a.action),
        ["service.source_write"],
      )
    }),
  )

  it.effect("classify a restage on the environment its patch names", () =>
    Effect.gen(function* () {
      const actions = yield* actionsOf(op("mutation($id: String!) { environmentPatchRestage(patchId: $id) { id } }", { id: "patch-1" }))
      assert.deepStrictEqual(
        actions.map((a) => [a.action, a.environment, a.project, a.workspace, a.unresolved]),
        [["service.source_write", environment, project, workspace, []]],
      )
    }),
  )

  it.effect("deny a commit whose patch holds a member the reader refuses, and leave one it could not read unresolved", () =>
    Effect.gen(function* () {
      const refused = yield* looked(
        authorize(cli("gql/mutations/strings/EnvironmentPatchCommitStaged.graphql", { environmentId: environment })),
        fakeRailway(over((q, id) => (q === "stagedPatch" ? { id: "patch-1", environmentId: id, patch: { services: { [service]: { degraded: true } } } } : undefined))),
      )
      assert.isTrue(Result.isFailure(refused))
      const unread = yield* actionsOf(cli("gql/mutations/strings/EnvironmentPatchCommitStaged.graphql", { environmentId: environment }), fakeRailway(over((q) => (q === "stagedPatch" ? null : undefined))))
      for (const a of unread) assert.include(a.unresolved, "patch")
      assert.strictEqual(evaluateRailway(railwayDefaultPolicy, { agentId: "laptop", actions: unread }).mode, "deny")
    }),
  )

  it.effect("deny a patch with a store member as store.destroy, which the policy cannot allow", () =>
    Effect.gen(function* () {
      const fake = fakeRailway(over((q, id) => (q === "stagedPatch" ? { id: "patch-1", environmentId: id, patch: { volumes: { [ids.volume]: { isDeleted: true } } } } : undefined)))
      const actions = yield* actionsOf(cli("gql/mutations/strings/EnvironmentPatchCommitStaged.graphql", { environmentId: environment, skipDeploys: true }), fake)
      assert.deepStrictEqual(
        actions.map((a) => a.action),
        ["store.destroy"],
      )
      assert.strictEqual(evaluateRailway({ rules: [{ action: "*", mode: "allow" }], grantCaps: [] }, { agentId: "laptop", actions }).mode, "deny")
    }),
  )
})

describe("failures fail closed", () => {
  it.effect("leave what a failed lookup would fill unknown, and the ask unreviewable", () =>
    Effect.gen(function* () {
      const request = authorize(up(service))
      const a = oneOf(yield* actionsOf(up(service), fakeRailway(() => undefined)))
      assert.deepStrictEqual([a.unknown.toSorted(), a.unresolved], [["project", "workspace"], []])
      assert.include(a.lookupFailed ?? "", "scro could not read the environment's project on Railway")
      const decision = evaluateRailway(railwayDefaultPolicy, { agentId: "laptop", actions: [a] })
      assert.strictEqual(decision.mode, "ask")
      const gathered = yield* gatherRailwayIntent(request, decision)
      assert.lengthOf(gathered.unreviewable, 1)
      // An allow rule on that project cannot match an action whose project scro could not confirm.
      const scoped = evaluateRailway({ rules: [{ action: "service.deploy", project, mode: "allow" }], grantCaps: [] }, { agentId: "laptop", actions: [a] })
      assert.strictEqual(scoped.mode, "ask")
    }),
  )

  it.effect("fail an answer signed with another credential stamp", () =>
    Effect.gen(function* () {
      const fake = fakeRailway()
      const other = RailwayResolver.of({ cache: fake.resolver.cache, fetch: (c, b) => Effect.map(fake.resolver.fetch(c, b), (a) => ({ ...a, stamp: "d2".repeat(16) })) })
      const out = yield* Effect.provideService(Effect.result(classifyRailwayWithLookups(authorize(up(service)))), RailwayResolver, other)
      if (Result.isFailure(out)) return assert.fail(out.failure.message)
      assert.include(oneOf(out.success.actions).lookupFailed ?? "", "another credential stamp")
      assert.notStrictEqual(stamp, "d2".repeat(16))
    }),
  )

  it.effect("deny a call that needs a lookup with several candidates, and look nothing up for a read", () =>
    Effect.gen(function* () {
      const fake = fakeRailway()
      const several = yield* looked(authorize(up(service), ["railway-a", "railway-b"]), fake)
      assert.isTrue(Result.isFailure(several) && several.failure.code === "several-credentials")
      const read = oneOf(yield* actionsOf(cli("gql/queries/strings/UserMeta.graphql"), fake))
      assert.strictEqual(read.action, "read")
      assert.deepStrictEqual(fake.seen, [])
    }),
  )
})

describe("asks shown by id (§8.3, C397)", () => {
  it("each field a CLI document sends, with no lookup that names its place", () => {
    const sent = new Map<string, ReadonlyArray<string>>()
    for (const document of Object.values(cliDocumentsByPath)) {
      const out = classifyRailwayCall(call(gql(document, sampleVariables(document))))
      if (Result.isFailure(out)) continue
      for (const a of out.success.actions) sent.set(a.field, a.unknown)
    }
    for (const field of railwayIdShownFields) {
      const unknown = sent.get(field)
      assert.isDefined(unknown, `${field}: no CLI document sends it`)
      assert.isTrue(
        (unknown ?? []).some((k) => k === "project" || k === "environment" || k === "service"),
        `${field}: a lookup names its place`,
      )
    }
  })

  it("leave any other ask with an unnamed project, environment or service unreviewable", () => {
    const out = classifyRailwayCall(call(op("mutation($id: String!) { projectTokenDelete(id: $id) }", { id: "tok-1" })))
    if (Result.isFailure(out)) return assert.fail(out.failure.message)
    assert.deepStrictEqual(out.success.actions.map(railwayUnshownTargets), [["project"]])
  })
})
