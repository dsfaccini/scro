/**
 * The patch reader (`patch.ts`, `docs/design/railway.md` §8.4): each row of
 * the member table on a patch as the CLI's verbs build one, `null` entries,
 * references, and change sets.
 */
import { assert, describe, it } from "@effect/vitest"
import type { JsonObject } from "../github/classify/json"
import { RailwayRefusal, refuse } from "./classified"
import { type PatchAction, railwayChangeSetActions, railwayPatchActions, railwayTemplateActions, referencesIn } from "./patch"
import { ids } from "./requests.fixture"

const { service, database, volume, bucket } = ids

const rows = (patch: JsonObject): ReadonlyArray<readonly [string, string, string]> =>
  railwayPatchActions(patch).actions.map((a: PatchAction) => [a.action, a.member, a.service === "" ? a.resource : a.service])

const refusal = (f: () => unknown): string => {
  try {
    f()
  } catch (error) {
    if (error instanceof RailwayRefusal) return error.code
    throw error
  }
  return refuse("bad-value", "expected a refusal")
}

describe("the member table", () => {
  it("sends what code a service runs to service.source_write and its other settings to service.settings_write", () => {
    const s = `services.${service}`
    assert.deepStrictEqual(
      rows({
        services: {
          [service]: {
            source: { image: "nginx" },
            build: { buildCommand: "make", watchPatterns: ["src/**"] },
            deploy: { startCommand: "node a.js", healthcheckCommand: "true", healthcheckType: "EXEC", healthcheckPort: 8080, restartOnLivenessFailure: true, multiRegionConfig: {} },
            configFile: "railway.json",
            cdn: { enabled: true },
            databaseSpec: { protocol: "postgres", credentials: { user: "PGUSER", password: "PGPASSWORD", database: "PGDATABASE" } },
          },
        },
      }),
      [
        ["service.source_write", `${s}.source`, service],
        ["service.source_write", `${s}.build.buildCommand`, service],
        ["service.settings_write", `${s}.build.watchPatterns`, service],
        ["service.source_write", `${s}.deploy.startCommand`, service],
        ["service.source_write", `${s}.deploy.healthcheckCommand`, service],
        ["service.source_write", `${s}.deploy.healthcheckType`, service],
        ["service.settings_write", `${s}.deploy.healthcheckPort`, service],
        ["service.settings_write", `${s}.deploy.restartOnLivenessFailure`, service],
        ["service.settings_write", `${s}.deploy.multiRegionConfig`, service],
        ["service.source_write", `${s}.configFile`, service],
        ["service.settings_write", `${s}.cdn`, service],
        ["database.write", `${s}.databaseSpec`, service],
      ],
    )
  })

  it("refuses a deploy member the vendored schema lacks, though Railway's schema takes more there (R§3)", () => {
    assert.strictEqual(refusal(() => railwayPatchActions({ services: { [service]: { deploy: { numReplicas: 2 } } } })), "unknown-member")
  })

  it("reads variables, domains, volumes, buckets and the cluster members", () => {
    assert.deepStrictEqual(
      rows({
        services: {
          [service]: {
            variables: { PORT: { value: "8080" } },
            networking: { serviceDomains: { "api.up.railway.app": { port: 8080 } }, tcpProxies: { "5432": {} }, customDomains: { "old.example.com": null } },
            volumeMounts: { [volume]: { mountPath: "/data" } },
            isCreated: true,
          },
          [database]: { clusterRole: "root", groupId: "g-1" },
        },
        sharedVariables: { API_KEY: { value: "x" }, OLD: null },
        volumes: { [volume]: { sizeMB: 5000 } },
        buckets: { [bucket]: { region: "us-west2" } },
        groups: { "g-1": { name: "HA" } },
        privateNetworkDisabled: true,
        stopServices: [database],
      }),
      [
        ["variable.write", `services.${service}.variables`, service],
        ["network.expose", `services.${service}.networking.serviceDomains.api.up.railway.app`, service],
        ["network.expose", `services.${service}.networking.tcpProxies.5432`, service],
        ["domain.write", `services.${service}.networking.customDomains.old.example.com`, service],
        ["volume.write", `services.${service}.volumeMounts`, service],
        ["service.create", `services.${service}.isCreated`, service],
        ["database.write", `services.${database}.clusterRole`, database],
        ["database.write", `services.${database}.groupId`, database],
        ["variable.write", "sharedVariables.API_KEY.value", ""],
        ["variable.write", "sharedVariables.OLD", ""],
        ["volume.write", `volumes.${volume}`, `volume/${volume}`],
        ["bucket.write", `buckets.${bucket}.region`, `bucket/${bucket}`],
        ["database.write", "groups", ""],
        ["network.write", "privateNetworkDisabled", ""],
        ["deployment.control", "stopServices", database],
      ],
    )
  })

  it("reads a delete: a service's for a lookup of its volumes, a volume's or a bucket's as store.destroy", () => {
    const read = railwayPatchActions({ services: { [service]: null, [database]: { isDeleted: true } }, volumes: { [volume]: { isDeleted: true } }, buckets: { [bucket]: null } })
    assert.deepStrictEqual(
      read.actions.map((a) => [a.action, a.stores === true]),
      [
        ["service.delete", true],
        ["service.delete", true],
        ["store.destroy", false],
        ["store.destroy", false],
      ],
    )
  })

  it("adds the base environment as a target of a volume forked from it", () => {
    const read = railwayPatchActions({ volumes: { [volume]: { forkFromBaseEnvironment: true } } })
    assert.deepStrictEqual(
      read.actions.map((a) => [a.action, a.base === true]),
      [
        ["volume.write", false],
        ["volume.write", true],
      ],
    )
  })

  it("adds secret.read for a reference a written value holds (R§2)", () => {
    const read = railwayPatchActions({ services: { [service]: { variables: { URL: { value: "${{Postgres.DATABASE_URL}}" } } } }, sharedVariables: { K: { value: "${{shared.OTHER}}" } } })
    assert.deepStrictEqual(
      read.actions.map((a) => [a.action, a.reference?.service]),
      [
        ["variable.write", undefined],
        ["secret.read", "Postgres"],
        ["variable.write", undefined],
        ["secret.read", "shared"],
      ],
    )
  })

  it("is refused when it is not an object", () => {
    for (const value of ["{}", [], 1, null]) assert.strictEqual(refusal(() => railwayPatchActions(value)), "bad-value")
  })

  it("guards buckets.*.expiryRules (empty prefix -> store.destroy, scoped prefix -> bucket.write + finding, refused in templates) and names corsRules", () => {
    const wholeBucket = railwayPatchActions({ buckets: { [bucket]: { expiryRules: [{ id: "r1", prefix: "", days: 1 }] } } })
    assert.deepStrictEqual(
      wholeBucket.actions.map((a) => [a.action, a.member, a.resource]),
      [["store.destroy", `buckets.${bucket}.expiryRules`, `bucket/${bucket}`]],
    )
    assert.deepStrictEqual(wholeBucket.findings, [{ kind: "bucket-expiry", bucket: `bucket/${bucket}`, rules: [{ prefix: "", days: 1 }] }])

    const scoped = railwayPatchActions({ buckets: { [bucket]: { expiryRules: [{ id: "r2", prefix: "tmp/", days: 7 }], corsRules: [{ id: "c1", methods: ["GET"], origins: ["https://example.com"] }] } } })
    assert.deepStrictEqual(
      scoped.actions.map((a) => [a.action, a.member, a.resource]),
      [
        ["bucket.write", `buckets.${bucket}.expiryRules`, `bucket/${bucket}`],
        ["bucket.write", `buckets.${bucket}.corsRules`, `bucket/${bucket}`],
      ],
    )
    assert.deepStrictEqual(scoped.findings, [{ kind: "bucket-expiry", bucket: `bucket/${bucket}`, rules: [{ prefix: "tmp/", days: 7 }] }])

    assert.deepStrictEqual(
      railwayPatchActions({ buckets: { [bucket]: { expiryRules: [] } } }).actions.map((a) => [a.action, a.member]),
      [["bucket.write", `buckets.${bucket}.expiryRules`]],
    )
    assert.deepStrictEqual(
      railwayPatchActions({ buckets: { [bucket]: { expiryRules: null } } }).actions.map((a) => [a.action, a.member]),
      [["bucket.write", `buckets.${bucket}.expiryRules`]],
    )
    assert.strictEqual(refusal(() => railwayTemplateActions({ buckets: { [bucket]: { expiryRules: [{ id: "r1", prefix: "tmp/", days: 1 }] } } })), "unknown-member")
  })
})

describe("references (R§2)", () => {
  it("names another service or the shared variables, and not the service's own variables or a generator", () => {
    assert.deepStrictEqual(referencesIn("${{Postgres.DATABASE_URL}} ${{ shared.KEY }} ${{PORT}} ${{ secret(32) }} ${{randomInt(1, 9)}}"), [
      { service: "Postgres", text: "${{Postgres.DATABASE_URL}}" },
      { service: "shared", text: "${{ shared.KEY }}" },
    ])
  })

  it("reads what it cannot parse, or a reference left open, as naming an unknown service", () => {
    assert.deepStrictEqual(referencesIn("${{ env('X') }}"), [{ service: undefined, text: "${{ env('X') }}" }])
    assert.deepStrictEqual(referencesIn("a ${{ Postgres.X"), [{ service: undefined, text: "${{" }])
  })
})

describe("change sets (§8.4)", () => {
  const changes = (...items: ReadonlyArray<JsonObject>) => railwayChangeSetActions({ version: 1, changes: [...items], diagnostics: [] }).actions.map((a) => [a.action, a.address])

  it("map each kind to the row of its noun", () => {
    assert.deepStrictEqual(
      changes(
        { kind: "resource.create", address: "service.web", resource: { type: "service", name: "web" } },
        { kind: "resource.update", address: "service.web", field: "deploy" },
        { kind: "resource.create", address: "volume.data", resource: { type: "volume" } },
        { kind: "resource.update", address: "bucket.files", field: "region" },
        { kind: "variable.set", address: "service.web", variable: "PORT", after: "8080" },
        { kind: "variable.delete", address: "service.web", variable: "OLD" },
      ),
      [
        ["service.create", "service.web"],
        ["service.source_write", "service.web"],
        ["volume.write", "volume.data"],
        ["bucket.write", "bucket.files"],
        ["variable.write", "service.web"],
        ["variable.write", "service.web"],
      ],
    )
  })

  it("destroy on a delete of a volume, a bucket, a database, or a service the gate cannot look up by name", () => {
    assert.deepStrictEqual(
      changes(
        { kind: "resource.delete", address: "volume.data" },
        { kind: "resource.delete", address: "database.pg" },
        { kind: "resource.delete", address: "bucket.files" },
        { kind: "resource.delete", address: "service.web" },
      ).map(([a]) => a),
      ["store.destroy", "store.destroy", "store.destroy", "store.destroy"],
    )
  })

  it("add secret.read for a reference a variable set writes", () => {
    assert.deepStrictEqual(changes({ kind: "variable.set", address: "service.web", variable: "DB", after: "${{Postgres.DATABASE_URL}}" }), [
      ["variable.write", "service.web"],
      ["secret.read", "service.web"],
    ])
  })

  it("refuse a kind, an address type or a version the reader does not know", () => {
    assert.strictEqual(refusal(() => changes({ kind: "resource.import", address: "service.web" })), "unknown-member")
    assert.strictEqual(refusal(() => changes({ kind: "resource.create", address: "cron.nightly" })), "unknown-member")
    assert.strictEqual(refusal(() => railwayChangeSetActions({ version: 2, changes: [] })), "unknown-member")
  })
})
