import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { Result, Schema } from "effect"
import {
  batchOfferOutcomes,
  bucketOf,
  credentialGates,
  countedGates,
  credentialRequestKinds,
  denyReasons,
  encodeReport,
  gateActions,
  fieldPlacements,
  googleScopes,
  incidentKinds,
  jwtProfiles,
  keyTiers,
  machineOfferOutcomes,
  maxReportBytes,
  passkeyKinds,
  presetNames,
  previewOverrideKeys,
  ProxyCounterRead,
  proxyRefusalKinds,
  recoveryTransitions,
  searchConsoleModes,
  TelemetryReport,
  vaultChangeNames,
  windows,
} from "@scro/core/telemetry"

const Fixture = Schema.fromJsonString(
  Schema.Struct({
    lists: Schema.Record(Schema.String, Schema.Array(Schema.String)),
    answers: Schema.Record(Schema.String, Schema.Record(Schema.String, Schema.Unknown)),
  }),
)
/** The counter read as both sides hold it; the proxy's `counters_test.go` checks the same file. */
const { lists, answers } = Schema.decodeUnknownSync(Fixture)(
  readFileSync(new URL("../../../../../../proxy/docs/testdata/counter_read.json", import.meta.url), "utf8"),
)
const readCounters = Schema.decodeUnknownResult(ProxyCounterRead, { onExcessProperty: "error" })
const sorted = (keys: ReadonlyArray<string>) => [...keys].sort()

const minimal = {
  schema: 1,
  install_id: "0123456789abcdef0123456789abcdef",
  week: "2026-W48",
  version: "v0.3.1",
  ahead: false,
  arch: "x64",
  deployment: "host-kit",
  network: "tailnet",
  gate_seam_secret_file: true,
  ntfy: false,
  ntfy_token: false,
}
const refused = (report: unknown) => {
  const encoded = encodeReport(report)
  return Result.isFailure(encoded) ? encoded.failure.why : undefined
}

describe("the counter read's contract", () => {
  it("both sides hold the same closed lists", () => {
    const ours: Readonly<Record<string, ReadonlyArray<string>>> = {
      batch_offers: batchOfferOutcomes,
      credential_gates: [...credentialGates, "none"],
      credential_requests: credentialRequestKinds,
      field_placements: fieldPlacements,
      gates: credentialGates,
      google_scopes: googleScopes,
      incidents: incidentKinds,
      jwt_profiles: jwtProfiles,
      key_tiers: keyTiers,
      machine_offers: machineOfferOutcomes,
      passkey_kinds: passkeyKinds,
      presets: presetNames,
      preview_overrides: previewOverrideKeys,
      recovery_roles: recoveryTransitions,
      refusals: proxyRefusalKinds,
      search_console_tokens: searchConsoleModes,
      vault_changes: vaultChangeNames,
      windows,
    }
    assert.deepStrictEqual(sorted(Object.keys(ours)), sorted(Object.keys(lists)))
    for (const [name, keys] of Object.entries(ours)) assert.deepStrictEqual(sorted(keys), sorted(lists[name] ?? []), name)
  })

  it("reads both answers, and refuses one with a member or a key the lists lack", () => {
    for (const answer of Object.values(answers)) {
      assert.isTrue(Result.isSuccess(readCounters(answer)))
      assert.isTrue(Result.isFailure(readCounters({ ...answer, token_id: 1 })))
      assert.isTrue(Result.isFailure(readCounters({ ...answer, refusals: { "octo/hello": 1 } })))
      assert.isTrue(Result.isFailure(readCounters({ ...answer, read_taps: -1 })))
    }
    const { inventory } = Schema.decodeUnknownSync(Schema.Struct({ inventory: Schema.Record(Schema.String, Schema.Unknown) }))(answers["unlocked"])
    assert.isTrue(Result.isFailure(readCounters({ ...answers["unlocked"], inventory: { ...inventory, label: "prod key" } })))
  })
})

describe("the closed lists", () => {
  it("hold every gate, the llm and fly actions and the newer deny reasons", () => {
    assert.isTrue(credentialGates.includes("llm"))
    assert.isTrue(gateActions.fly.includes("app.delete"))
    assert.isTrue(denyReasons.includes("waiting"))
    assert.isTrue(denyReasons.includes("account-mismatch"))
    assert.isFalse(countedGates.includes("pg"))
  })
})

describe("the counter list", () => {
  it("in docs/design/telemetry.md §2 names every counter of the schema, and no other", () => {
    const doc = readFileSync(new URL("../../../../../../docs/design/telemetry.md", import.meta.url), "utf8")
    const tables = doc.slice(doc.indexOf("### 2.2 Install"), doc.indexOf("### 2.6 "))
    const listed = [...tables.matchAll(/^\| `([a-z_]+)` \|/gm)].flatMap((row) => (row[1] === undefined ? [] : [row[1]]))
    const header = new Set(["schema", "install_id", "week"])
    assert.deepStrictEqual(sorted(listed), sorted(Object.keys(TelemetryReport.fields).filter((name) => !header.has(name))))
  })
})

describe("the report schema", () => {
  it("sends counts as buckets", () => {
    assert.deepStrictEqual([0, 1, 2, 3, 37, 65_535, 65_536, 1_000_000].map(bucketOf), [0, 1, 2, 2, 32, 32_768, 65_536, 65_536])
  })

  it("encodes a report as canonical JSON", () => {
    assert.deepStrictEqual(
      encodeReport({ ...minimal, agents: 2, decisions: { github: { "git.push": { allow: 4 } } } }),
      Result.succeed(
        '{"agents":2,"ahead":false,"arch":"x64","decisions":{"github":{"git.push":{"allow":4}}},"deployment":"host-kit","gate_seam_secret_file":true,"install_id":"0123456789abcdef0123456789abcdef","network":"tailnet","ntfy":false,"ntfy_token":false,"schema":1,"version":"v0.3.1","week":"2026-W48"}',
      ),
    )
  })

  it("accepts laptop deployment and optional UDS seam and cookie-free session flags", () => {
    const encoded = encodeReport({
      ...minimal,
      deployment: "laptop",
      gate_uds_seam: true,
      gate_cookie_free_session: true,
    })
    assert.isTrue(Result.isSuccess(encoded))
    if (Result.isSuccess(encoded)) {
      assert.include(encoded.success, '"deployment":"laptop"')
      assert.include(encoded.success, '"gate_cookie_free_session":true')
      assert.include(encoded.success, '"gate_uds_seam":true')
    }
  })

  const bad: ReadonlyArray<readonly [string, object]> = [
    ["a member it lacks", { hostname: "scro-vm" }],
    ["a gate it lacks", { decisions: { "octo/hello": { "git.push": { allow: 1 } } } }],
    ["a gate telemetry leaves out", { decisions: { pg: {} } }],
    ["another gate's action", { decisions: { github: { "app.delete": { allow: 1 } } } }],
    ["an outcome it lacks", { decisions: { github: { "git.push": { "10.0.0.1": 1 } } } }],
    ["a deny reason it lacks", { deny_reasons: { github: { "no rule for octo/hello": 1 } } }],
    ["a preset it lacks", { credentials_by_preset: { "my-company": 1 } }],
    ["an exact count", { agents: 3 }],
    ["an exact count in a map", { locks: { start: 3 } }],
    ["text for a count", { agents: "laptop" }],
    ["text for a flag", { ntfy: "https://ntfy.example/topic" }],
    ["a commit in the version", { version: "v0.3.1-4-gabcdef0" }],
    ["a CLI version that is text", { cli_versions: { "curl/8 ada@example.com": 1 } }],
    ["nine CLI versions", { cli_versions: Object.fromEntries(Array.from({ length: 9 }, (_, i) => [`v0.0.${i}`, 1])) }],
    ["an install id of another shape", { install_id: "ada-laptop" }],
    ["a day for the week", { week: "2026-11-27" }],
  ]
  it.each(bad)("refuses %s", (_, extra) => {
    assert.strictEqual(refused({ ...minimal, ...extra }), "schema")
  })

  it("fits every counter at once within the report's cap", () => {
    // The cap refuses rather than cuts, so the largest report must fit or be known not to.
    const all = Object.fromEntries(Object.entries(gateActions).map(([gate, actions]) => [gate, Object.fromEntries(actions.map((a) => [a, { allow: 1024, deny: 1024 }]))]))
    const encoded = encodeReport({ ...minimal, decisions: all })
    assert.isTrue(Result.isSuccess(encoded) && encoded.success.length <= maxReportBytes)
  })
})
