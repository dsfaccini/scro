import { mkdtempDisposableSync, readFileSync, statSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { defaultPolicy } from "@scro/core/github"
import { encodeReport, ProxyCounterRead } from "@scro/core/telemetry"
import { Effect, Fiber, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import { approve, brokerCall, holding, newAuthenticator, pendingApprovals, runOutHold, setUp, signPolicy, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { sessionStatus } from "../session-routes"
import { telemetryRoute } from "./handlers"
import { LogLine, readLog, writeLog } from "./log"
import { assembleReport, emptyWeek } from "./assemble"
import { Telemetry } from "./service"
import { UsageCounts } from "./usage"
import { WebConfig } from "../config"

const hour = 60 * 60_000
const day = 24 * hour
/** Wednesday of 2026-W48. */
const wednesday = Date.UTC(2026, 10, 25, 12)
const mondayAfter = Date.UTC(2026, 10, 30)
const endpoint = "https://telemetry.example/v1/reports"

const counters = Schema.decodeUnknownSync(
  Schema.fromJsonString(Schema.Struct({ answers: Schema.Struct({ unlocked: ProxyCounterRead, locked: ProxyCounterRead }) })),
)(readFileSync(new URL("../../../../../../proxy/docs/testdata/counter_read.json", import.meta.url), "utf8")).answers

const tempDir = Effect.acquireRelease(
  Effect.sync(() => mkdtempDisposableSync(join(tmpdir(), "scro-telemetry-"))),
  (dir) => Effect.sync(() => dir.remove()),
).pipe(Effect.map((dir) => dir.path))

const readLines = (dir: string) =>
  readFileSync(join(dir, "telemetry.jsonl"), "utf8")
    .trimEnd()
    .split("\n")
    .map((line) => Schema.decodeUnknownSync(Schema.fromJsonString(LogLine))(line))

const hasLog = (dir: string) => statSync(join(dir, "telemetry.jsonl"), { throwIfNoEntry: false }) !== undefined

const State = Schema.Tuple([Schema.Struct({ install_id: Schema.NullOr(Schema.String), started_at: Schema.NullOr(Schema.Int) })])
const install = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const [row] = yield* sql`SELECT install_id, started_at FROM telemetry_state`.pipe(Effect.flatMap(Schema.decodeUnknownEffect(State)))
  return row
})
/** Reports are due from the first minute of the week, not at a random one. */
const slotAtStart = Effect.flatMap(SqlClient.SqlClient, (sql) => sql`UPDATE telemetry_state SET slot_ms = 0`)
const tick = Effect.flatMap(Telemetry, (telemetry) => telemetry.tick)

/** A world whose log lands in `dir`, that may send to `endpoint`. */
const sendingWorld = (dir: string, telemetry: "on" | "ask" | "local" | "off") => {
  const world = new TestWorld(defaultPolicy(["octo"]))
  world.databasePath = join(dir, "gate.db")
  world.telemetry = telemetry
  world.telemetryEndpoint = endpoint
  world.origin = "https://gate.example"
  world.counters = Option.some(counters.unlocked)
  return world
}
const sentReports = (world: TestWorld) => world.sent.filter((r) => r.url === endpoint)

/** An install outside the EU, counting since Wednesday, at the Monday its first report is due. */
const untilFirstReport = Effect.gen(function* () {
  const telemetry = yield* Telemetry
  yield* TestClock.setTime(wednesday)
  yield* telemetry.place("outside")
  yield* tick
  yield* slotAtStart
  yield* TestClock.setTime(mondayAfter - hour)
  yield* tick
})

describe("telemetry", () => {
  it.effect("by default counts nothing, reads nothing, logs nothing and sends nothing", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      const world = sendingWorld(dir, "off")
      world.telemetry = undefined
      yield* Effect.gen(function* () {
        const telemetry = yield* Telemetry
        yield* TestClock.setTime(wednesday)
        yield* telemetry.place("outside")
        yield* telemetry.answer("send")
        yield* (yield* UsageCounts).count("agent_api", "whoami")
        for (let at = wednesday; at < wednesday + 21 * day; at += 6 * hour) {
          yield* TestClock.setTime(at)
          yield* tick
        }
        assert.deepStrictEqual(yield* telemetry.view, { wantsPlace: false, question: false })
        assert.strictEqual((yield* install).install_id, null)
        assert.deepStrictEqual(yield* (yield* UsageCounts).take, {})
      }).pipe(Effect.provide(worldLayer(world)))
      assert.deepStrictEqual(world.sent, [])
      assert.deepStrictEqual(world.counterReads, [])
      assert.isFalse(hasLog(dir))
    }).pipe(Effect.scoped),
  )

  it.effect("on, with the build's empty endpoint, writes the report and sends nothing", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      const world = sendingWorld(dir, "on")
      world.telemetryEndpoint = undefined
      yield* Effect.gen(function* () {
        yield* untilFirstReport
        yield* TestClock.setTime(mondayAfter + 60_000)
        yield* tick
        yield* TestClock.adjust("3 days")
      }).pipe(Effect.provide(worldLayer(world)))
      assert.deepStrictEqual(world.sent, [])
      assert.deepStrictEqual(
        readLines(dir).map(({ week, outcome, status }) => ({ week, outcome, status })),
        [{ week: "2026-W48", outcome: "local", status: null }],
      )
    }).pipe(Effect.scoped),
  )

  it.effect("local writes the report and sends nothing, whatever the endpoint", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      const world = sendingWorld(dir, "local")
      yield* Effect.gen(function* () {
        yield* untilFirstReport
        yield* TestClock.setTime(mondayAfter + 60_000)
        yield* tick
        yield* TestClock.adjust("3 days")
      }).pipe(Effect.provide(worldLayer(world)))
      assert.deepStrictEqual(world.sent, [])
      assert.deepStrictEqual(readLines(dir).map((l) => l.outcome), ["local"])
    }).pipe(Effect.scoped),
  )

  it.effect("sends the bytes it logged, once a week, from the install's second week", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      const world = sendingWorld(dir, "on")
      yield* Effect.gen(function* () {
        const usage = yield* UsageCounts
        yield* untilFirstReport
        assert.isFalse(hasLog(dir))
        yield* usage.count("agent_api", "whoami")
        yield* usage.count("cli_versions", "v0.3.1")
        world.counters = Option.some({ ...counters.unlocked, read_taps: 9, refusals: { vault_locked: 45 } })
        yield* TestClock.setTime(mondayAfter + 60_000)
        yield* tick
        yield* TestClock.adjust("1 minute")
        yield* tick
      }).pipe(Effect.provide(worldLayer(world)))

      const [sent, ...more] = sentReports(world)
      const [line] = readLines(dir)
      assert.deepStrictEqual(more, [])
      assert.deepStrictEqual(line, { week: "2026-W48", outcome: "sent", status: 204, body: sent?.body ?? "" })
      assert.deepStrictEqual(sent?.headers, { "content-type": "application/json" })
      assert.strictEqual(sent?.method, "POST")
      assert.strictEqual(sent?.redirect, "manual")
      const report = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Record(Schema.String, Schema.Unknown)))(sent?.body ?? "")
      const { install_id, version, ahead: _, arch: _a, ...rest } = report
      assert.match(String(install_id), /^[0-9a-f]{32}$/)
      assert.match(String(version), /^(v\d+\.\d+\.\d+|dev)$/)
      assert.deepStrictEqual(rest, {
        schema: 1,
        week: "2026-W48",
        deployment: "other",
        network: "unknown",
        gate_seam_secret_file: false,
        ntfy: true,
        ntfy_token: false,
        proxy_mount_wait: true,
        proxy_seam_secret_file: false,
        proxy_body_preview_overrides: { default: true, llm: true },
        credentials: 8,
        credentials_by_gate: { github: 2, llm: 1, none: 4 },
        credentials_skipping_gate: { hetzner: 1 },
        credentials_by_preset: { custom: 2, github: 2, openai: 2 },
        credential_field_placements: { header: 1, query: 1 },
        google_workspace_access: { "gmail.readonly": 1 },
        tokens: 8,
        tokens_by_key_tier: { bearer: 8, tpm2: 1 },
        tokens_wide: 1,
        tokens_with_alerts: 4,
        jwt_trusts: 1,
        jwt_trusts_by_profile: { "github-actions": 1 },
        passkeys: { "approves only": 1, unlocks: 2 },
        machines_with_canaries: 2,
        push_devices: 0,
        apns_devices: 0,
        listed_owners: 0,
        chatops_word_repos: 0,
        frozen_branches: 0,
        agents: 0,
        standing_denies: 0,
        agent_blocks: 0,
        group_blocks: 0,
        instance_blocks: 0,
        group_grants: 0,
        grants_several: 0,
        grants_revoked: 0,
        sign_ins: 0,
        mcp_stdio_authorizes: 0,
        vault_changes: { "block.start": 1, "token.mint": 2, "vault.unlock": 4 },
        unlock_windows: { "24h": 4 },
        security_incidents_total: { "canary.placeholder": 1 },
        // Since the last read: 9 - 6 taps and 45 - 40 refusals.
        read_taps: 2,
        proxy_refusals: { vault_locked: 4 },
        public_github_release_redirects: 0,
        mcp_oauth_enrollments: 0,
        mcp_oauth_refreshes: 0,
        agent_api: { whoami: 1 },
        cli_versions: { "v0.3.1": 1 },
      })
    }).pipe(Effect.scoped),
  )

  it.effect("holds no text of the week's requests, approvals or machines", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      const world = sendingWorld(dir, "local")
      world.origin = "http://localhost:3000"
      for (const number of [12, 13]) {
        world.setPullRequest({ repo: "octo/hello", number, base: "main", headSha: "a".repeat(40), title: "Rotate the prod key", labels: [] })
      }
      yield* Effect.gen(function* () {
        yield* TestClock.setTime(wednesday)
        const phone = newAuthenticator()
        const browser = new TestBrowser()
        yield* setUp(browser, phone)
        const policy = { ...defaultPolicy(["octo"]), grantDurations: [30, 60] }
        assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy, confirmLoosening: true })).status, 200)
        yield* tick
        yield* slotAtStart
        const merge = (pr: number) => ({ method: "PUT", url: `https://api.github.com/repos/octo/hello/pulls/${pr}/merge`, body: JSON.stringify({ sha: "a".repeat(40) }) })
        const ask = Effect.fnUntraced(function* (pr: number, known: ReadonlyArray<string>) {
          const held = yield* Effect.forkChild(brokerCall(merge(pr)))
          yield* holding(1)
          const ids = yield* pendingApprovals(browser)
          yield* runOutHold()
          yield* Fiber.join(held)
          return ids.find((id) => !known.includes(id)) ?? ""
        })
        const once = yield* ask(13, [])
        assert.strictEqual((yield* approve(browser, phone, once)).status, 200)
        const granted = yield* ask(12, [once])
        assert.strictEqual((yield* approve(browser, phone, granted, { minutes: 60, uses: 3, width: "anyPr" })).status, 200)
        assert.strictEqual((yield* brokerCall({ method: "DELETE", url: "https://api.github.com/repos/octo/hello" })).decision, "deny")
        yield* TestClock.setTime(mondayAfter + 60_000)
        yield* tick
      }).pipe(Effect.provide(worldLayer(world)))
      const [line] = readLines(dir)
      assert.strictEqual(line?.outcome, "local")
      const body = line?.body ?? ""
      assert.isTrue(Result.isSuccess(encodeReport(JSON.parse(body))))
      const report = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Record(Schema.String, Schema.Unknown)))(body)
      assert.deepStrictEqual(report["grant_durations_set"], { github: true })
      const { agents, approvals, approval_reach, approval_wait, decisions, deny_reasons, grants_created, grant_hours, sign_ins } = report
      assert.deepStrictEqual(
        { agents, approvals, approval_reach, approval_wait, decisions, deny_reasons, grants_created, grant_hours, sign_ins },
        {
          agents: 1,
          // The one-time approval ran out unused, so it is approved and then expired.
          approvals: { github: { "pr.merge": { asked: 2, approved: 2, expired: 1 } } },
          approval_reach: { github: { grant: 1, once: 1 } },
          approval_wait: { "90s": 2 },
          decisions: { github: { "pr.merge": { deny: 2 }, "repo.delete": { deny: 1 } } },
          deny_reasons: { github: { waiting: 2, policy: 1 } },
          grants_created: { anyPr: 1 },
          grant_hours: { "1h": 1 },
          sign_ins: 1,
        },
      )
      for (const text of ["octo", "hello", "prod", "laptop", "example", "localhost", "aaaa", "vault.example", "/data", dir]) assert.notInclude(body, text)
    }).pipe(Effect.scoped),
  )

  it.effect("writes the report before it sends, tries again after 1 h, 6 h and 24 h, then drops the week", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      const world = sendingWorld(dir, "on")
      world.telemetryAnswers = [null, 503, 429, 500]
      yield* Effect.gen(function* () {
        yield* untilFirstReport
        yield* TestClock.setTime(mondayAfter + 60_000)
        yield* tick
        yield* TestClock.adjust("1 second")
        assert.deepStrictEqual(readLines(dir).map((l) => l.outcome), ["pending"])
        for (const [wait, tries] of [["1 hour", 2], ["6 hours", 3], ["24 hours", 4], ["48 hours", 4]] as const) {
          yield* TestClock.adjust(wait)
          assert.strictEqual(sentReports(world).length, tries)
        }
      }).pipe(Effect.provide(worldLayer(world)))
      assert.deepStrictEqual(readLines(dir).map(({ outcome, status }) => [outcome, status]), [["failed", 500]])
      assert.strictEqual(new Set(sentReports(world).map((r) => r.body)).size, 1)
    }).pipe(Effect.scoped),
  )

  it.effect("does not try again after the endpoint refuses the report", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      const world = sendingWorld(dir, "on")
      world.telemetryAnswers = [400]
      yield* Effect.gen(function* () {
        yield* untilFirstReport
        yield* TestClock.setTime(mondayAfter + 60_000)
        yield* tick
        yield* TestClock.adjust("3 days")
      }).pipe(Effect.provide(worldLayer(world)))
      assert.strictEqual(sentReports(world).length, 1)
      assert.deepStrictEqual(readLines(dir).map(({ outcome, status }) => [outcome, status]), [["failed", 400]])
    }).pipe(Effect.scoped),
  )

  it.effect("stops a waiting send, and drops the install id and the counts, when telemetry goes off", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      const world = sendingWorld(dir, "on")
      world.telemetryAnswers = [500]
      yield* Effect.gen(function* () {
        const telemetry = yield* Telemetry
        yield* untilFirstReport
        yield* TestClock.setTime(mondayAfter + 60_000)
        yield* tick
        yield* TestClock.adjust("1 second")
        assert.isNotNull((yield* install).install_id)
        // A browser in the EU: the install stops and asks.
        yield* telemetry.place("eu")
        assert.deepStrictEqual(yield* install, { install_id: null, started_at: null })
        assert.deepStrictEqual(yield* (yield* SqlClient.SqlClient)`SELECT week FROM telemetry_weeks`, [])
        yield* TestClock.adjust("3 days")
        assert.strictEqual(sentReports(world).length, 1)
        assert.deepStrictEqual(yield* telemetry.view, { wantsPlace: false, question: true })
        yield* telemetry.answer("dont_send")
        assert.deepStrictEqual(yield* telemetry.view, { wantsPlace: false, question: false })
        // A second answer meets no open question.
        yield* telemetry.answer("send")
        assert.strictEqual((yield* telemetry.mode)._tag, "Off")
      }).pipe(Effect.provide(worldLayer(world)))
      assert.deepStrictEqual(readLines(dir).map((l) => l.outcome), ["failed"])
    }).pipe(Effect.scoped),
  )

  it.effect("a Send tapped while no build could send does not let a later build send: it asks again", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      const world = sendingWorld(dir, "ask")
      const answered = (value: "send" | "dont_send") =>
        Effect.gen(function* () {
          const telemetry = yield* Telemetry
          yield* telemetry.answer(value)
          return (yield* telemetry.mode)._tag
        }).pipe(Effect.provide(worldLayer(world)))
      const mode = Effect.flatMap(Telemetry, (telemetry) => telemetry.mode)
      world.telemetryEndpoint = undefined
      assert.strictEqual(yield* answered("send"), "On")
      world.telemetryEndpoint = endpoint
      assert.deepStrictEqual(yield* mode.pipe(Effect.provide(worldLayer(world))), { _tag: "Asking" })
      assert.strictEqual(yield* answered("send"), "On")
      assert.deepStrictEqual(yield* mode.pipe(Effect.provide(worldLayer(world))), { _tag: "On", send: true })
    }).pipe(Effect.scoped),
  )

  it.effect("counts on, and still goes off, over a state another release wrote with other members", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      const world = sendingWorld(dir, "local")
      yield* Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        yield* TestClock.setTime(wednesday)
        yield* tick
        yield* sql`UPDATE telemetry_state SET last_read = json_remove(last_read, '$.live.read_taps')`
        yield* sql`UPDATE telemetry_weeks SET counts = json_set(json_set(counts, '$.gate', json('{}')), '$.totals.read_taps', 7)`
        yield* TestClock.adjust("1 hour")
        yield* tick
        assert.isFalse((yield* (yield* Telemetry).view).question)
        const [row] = yield* sql`SELECT json_extract(counts, '$.totals.read_taps') AS taps, json_extract(counts, '$.gate.push_devices') AS devices FROM telemetry_weeks`
        assert.deepStrictEqual({ ...row }, { taps: 7, devices: 0 })
        yield* sql`UPDATE telemetry_state SET last_read = '{}'`
        yield* sql`UPDATE telemetry_weeks SET counts = '{}'`
      }).pipe(Effect.provide(worldLayer(world)))
      world.telemetry = "off"
      yield* Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        yield* tick
        assert.deepStrictEqual(yield* sql`SELECT install_id, last_read FROM telemetry_state`, [{ install_id: null, last_read: null }])
        assert.deepStrictEqual(yield* sql`SELECT week FROM telemetry_weeks`, [])
      }).pipe(Effect.provide(worldLayer(world)))
    }).pipe(Effect.scoped),
  )

  it.effect("a restart on off deletes the install id and keeps the log; the next on makes a new id", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      const world = sendingWorld(dir, "local")
      const first = yield* Effect.gen(function* () {
        yield* untilFirstReport
        yield* TestClock.setTime(mondayAfter + 60_000)
        yield* tick
        return (yield* install).install_id
      }).pipe(Effect.provide(worldLayer(world)))
      world.telemetry = "off"
      yield* Effect.gen(function* () {
        yield* tick
        assert.strictEqual((yield* install).install_id, null)
      }).pipe(Effect.provide(worldLayer(world)))
      assert.strictEqual(readLines(dir).length, 1)
      world.telemetry = "local"
      yield* Effect.gen(function* () {
        yield* tick
        const second = (yield* install).install_id
        assert.isNotNull(second)
        assert.notStrictEqual(second, first)
      }).pipe(Effect.provide(worldLayer(world)))
    }).pipe(Effect.scoped),
  )

  it.effect("keeps a week's counts over a restart, and a restart of the proxy process", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      const world = sendingWorld(dir, "local")
      yield* Effect.gen(function* () {
        const telemetry = yield* Telemetry
        yield* TestClock.setTime(wednesday)
        yield* tick
        yield* slotAtStart
        yield* (yield* UsageCounts).count("agent_api", "whoami")
        yield* telemetry.flush
      }).pipe(Effect.provide(worldLayer(world)))
      // The proxy process started again and refused 8 requests since.
      world.counters = Option.some({ ...counters.locked, started_at: "2026-11-26T08:00:00Z", refusals: { vault_locked: 8 } })
      yield* Effect.gen(function* () {
        yield* TestClock.setTime(wednesday + 2 * day)
        yield* tick
        yield* (yield* UsageCounts).count("agent_api", "whoami")
        yield* TestClock.setTime(mondayAfter + 60_000)
        yield* tick
      }).pipe(Effect.provide(worldLayer(world)))
      const body = readLines(dir)[0]?.body ?? ""
      assert.include(body, '"agent_api":{"whoami":2}')
      assert.include(body, '"proxy_refusals":{"vault_locked":8}')
      // The inventory is the last one read while the vault was unlocked.
      assert.include(body, '"credentials":8')
      assert.strictEqual(statSync(join(dir, "telemetry.jsonl")).mode & 0o777, 0o600)
    }).pipe(Effect.scoped),
  )

  it.effect("sets deployment laptop, gate_uds_seam, and gate_cookie_free_session when configured and omits flags when false", () =>
    Effect.gen(function* () {
      const activity = { totals: {}, tallies: {}, decisions: {}, approvals: {}, byGate: {} }
      const laptopCfg = yield* WebConfig.make({
        origin: "http://scro-gate.localhost:8444",
        databasePath: ":memory:",
        deployment: "laptop",
        seamSocket: "/run/scro/gate.sock",
        cookieFreeSession: true,
      })
      const laptopReport = assembleReport({
        installId: "0123456789abcdef0123456789abcdef",
        week: "2026-W48",
        described: "v0.14.0",
        arch: "arm64",
        config: laptopCfg,
        counts: emptyWeek,
        activity,
      })
      assert.strictEqual(laptopReport.deployment, "laptop")
      assert.strictEqual(laptopReport.gate_uds_seam, true)
      assert.strictEqual(laptopReport.gate_cookie_free_session, true)
      assert.isTrue(Result.isSuccess(encodeReport(laptopReport)))

      const defaultCfg = yield* WebConfig.make({
        origin: "https://gate.example.com",
        databasePath: ":memory:",
        deployment: "host-kit",
      })
      const defaultReport = assembleReport({
        installId: "0123456789abcdef0123456789abcdef",
        week: "2026-W48",
        described: "v0.14.0",
        arch: "x64",
        config: defaultCfg,
        counts: emptyWeek,
        activity,
      })
      assert.notProperty(defaultReport, "gate_uds_seam")
      assert.notProperty(defaultReport, "gate_cookie_free_session")
    }),
  )

  it.effect("still reports while the proxy process is out of reach", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      const world = sendingWorld(dir, "local")
      world.counters = Option.none()
      yield* Effect.gen(function* () {
        yield* untilFirstReport
        yield* TestClock.setTime(mondayAfter + 60_000)
        yield* tick
      }).pipe(Effect.provide(worldLayer(world)))
      const [line] = readLines(dir)
      assert.strictEqual(line?.outcome, "local")
      assert.notInclude(line?.body ?? "", '"tokens"')
    }).pipe(Effect.scoped),
  )

  it.effect("counts aws_mapping_proposals by outcome without leaking credential or account ids", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      const world = sendingWorld(dir, "local")
      yield* Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        yield* untilFirstReport
        const mapEdits = JSON.stringify([{ _tag: "MapCredential", credential: "aws-secret-cred", account: "123456789012" }])
        const ruleEdits = JSON.stringify([{ _tag: "AddRule", rule: { action: "object.read", mode: "allow" } }])
        yield* sql`INSERT INTO policy_versions (gate, version, policy, change, signed_by, signature, created_at)
                   VALUES ('aws', 1, '{"rules":[],"grantCaps":[]}', '{}', 'pk', 'sig', ${wednesday})`
        yield* sql`INSERT INTO proposals (id, gate, agent_id, reason, edits, policy, base, status, version, created_at, closed_at)
                   VALUES ('prp_map_1', 'aws', 'laptop', 'map prod', ${mapEdits}, '{}', 1, 'applied', 1, ${wednesday}, ${wednesday + 1000})`
        yield* sql`INSERT INTO proposals (id, gate, agent_id, reason, edits, policy, base, status, created_at, closed_at)
                   VALUES ('prp_map_2', 'aws', 'laptop', 'map staging', ${mapEdits}, '{}', 1, 'withdrawn', ${wednesday}, ${wednesday + 2000})`
        yield* sql`INSERT INTO proposals (id, gate, agent_id, reason, edits, policy, base, status, created_at, closed_at)
                   VALUES ('prp_rule_1', 'aws', 'laptop', 'add rule', ${ruleEdits}, '{}', 1, 'rejected', ${wednesday}, ${wednesday + 3000})`
        yield* TestClock.setTime(mondayAfter + 60_000)
        yield* tick
      }).pipe(Effect.provide(worldLayer(world)))
      const [line] = readLines(dir)
      assert.strictEqual(line?.outcome, "local")
      const body = line?.body ?? ""
      const report = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Record(Schema.String, Schema.Unknown)))(body)
      assert.deepStrictEqual(report["aws_mapping_proposals"], { created: 2, signed: 1, withdrawn: 1 })
      for (const leak of ["aws-secret-cred", "123456789012", "prp_map_1"]) assert.notInclude(body, leak)
    }).pipe(Effect.scoped),
  )

  it.effect("counts the grants that name several Workers, and none of their names", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      yield* Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        yield* untilFirstReport
        const targets = { account: "023e105f4ecef8ad9ca31a8372d0c353" }
        const scopes = [{ targets, resources: ["worker/api", "worker/billing"] }, { targets: { ...targets, resource: "worker/shop" } }]
        for (const [i, scope] of scopes.entries()) {
          const text = JSON.stringify({ action: "worker.deploy", agentId: "laptop", width: "anyOperation", limit: { minutes: 15, uses: 5 }, ...scope })
          yield* sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, created_at, deadline, approved_at)
                     VALUES (${`apr_cf_${i}`}, 'cloudflare', 'laptop', ${`fp${i}`}, 'worker.deploy', '{"actions":[{"action":"worker.deploy"}]}', ${`req_cf_${i}`}, 'approved', '{}', ${wednesday}, ${wednesday + 60_000}, ${wednesday + 1000})`
          yield* sql`INSERT INTO grants (id, gate, approval_id, agent_id, scope, created_at, expires_at, uses, used)
                     VALUES (${`gr_cf_${i}`}, 'cloudflare', ${`apr_cf_${i}`}, 'laptop', ${text}, ${wednesday}, ${mondayAfter + day}, 5, 0)`
        }
        yield* TestClock.setTime(mondayAfter + 60_000)
        yield* tick
      }).pipe(Effect.provide(worldLayer(sendingWorld(dir, "local"))))
      const body = readLines(dir)[0]?.body ?? ""
      assert.include(body, '"grants_several":1')
      assert.include(body, '"grants_created":{"anyOperation":2}')
      for (const name of ["api", "billing", "shop"]) assert.notInclude(body, `worker/${name}`)
    }).pipe(Effect.scoped),
  )

  it.effect("leaves pg grants and approvals out of the report so an uncounted gate never refuses it", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      const world = sendingWorld(dir, "local")
      yield* Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        yield* untilFirstReport
        const scope = JSON.stringify({ action: "op.exec", agentId: "laptop", width: "operation", limit: { minutes: 60, uses: 5 } })
        yield* sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, created_at, deadline, approved_at)
                   VALUES ('apr_pg_1', 'pg', 'laptop', 'fp', 'op.exec', '{"actions":[{"action":"op.exec"}]}', 'req_pg_1', 'approved', '{}', ${wednesday}, ${wednesday + 60_000}, ${wednesday + 1000})`
        yield* sql`INSERT INTO grants (id, gate, approval_id, agent_id, scope, created_at, expires_at, uses, used)
                   VALUES ('gr_pg_1', 'pg', 'apr_pg_1', 'laptop', ${scope}, ${wednesday}, ${mondayAfter + day}, 5, 0)`
        yield* TestClock.setTime(mondayAfter + 60_000)
        yield* tick
      }).pipe(Effect.provide(worldLayer(world)))
      const [line] = readLines(dir)
      assert.strictEqual(line?.outcome, "local")
      assert.isNotNull(line?.body)
      const body = line?.body ?? ""
      assert.notInclude(body, '"operation"')
      assert.notInclude(body, '"grants_active"')
      assert.notInclude(body, '"grants_created"')
      assert.notInclude(body, '"approval_wait"')
    }).pipe(Effect.scoped),
  )

  it.effect("logs a report its schema refuses without its body, and does not send it", () =>
    Effect.gen(function* () {
      const dir = yield* tempDir
      const world = sendingWorld(dir, "on")
      yield* Effect.gen(function* () {
        yield* untilFirstReport
        yield* (yield* UsageCounts).count("locks", "octo/hello")
        yield* TestClock.setTime(mondayAfter + 60_000)
        yield* tick
        yield* TestClock.adjust("3 days")
      }).pipe(Effect.provide(worldLayer(world)))
      assert.deepStrictEqual(sentReports(world), [])
      assert.deepStrictEqual(readLines(dir), [{ week: "2026-W48", outcome: "refused", status: null, body: null }])
    }).pipe(Effect.scoped),
  )

  it.effect("the log keeps 52 weeks, one line each, and reads as empty before the first", () =>
    Effect.gen(function* () {
      const path = join(yield* tempDir, "telemetry.jsonl")
      assert.deepStrictEqual(yield* readLog(path), [])
      const line = (week: number, outcome: LogLine["outcome"]): LogLine => ({ week: `w${week}`, outcome, status: null, body: "{}" })
      for (let week = 0; week < 54; week++) yield* writeLog(path, line(week, "pending"))
      yield* writeLog(path, line(10, "sent"))
      const lines = yield* readLog(path)
      assert.strictEqual(lines.length, 52)
      assert.deepStrictEqual([lines[0]?.week, lines[8], lines[51]?.week], ["w2", line(10, "sent"), "w53"])
    }).pipe(Effect.scoped),
  )
})

describe("the telemetry question's API", () => {
  const ask = () => {
    const world = new TestWorld("signed")
    world.telemetry = "ask"
    return worldLayer(world)
  }
  it.effect("the session read carries the question to a signed-in page only, and a tap answers it", () =>
    Effect.gen(function* () {
      const signedOut = new TestBrowser()
      const browser = new TestBrowser()
      yield* setUp(browser, newAuthenticator())
      assert.notProperty((yield* signedOut.get(sessionStatus, "/api/session")).body, "telemetry")
      assert.strictEqual((yield* signedOut.post(telemetryRoute, "/api/telemetry", { answer: "send" })).status, 401)
      assert.nestedPropertyVal((yield* browser.get(sessionStatus, "/api/session")).body, "telemetry.question", true)
      assert.strictEqual((yield* browser.post(telemetryRoute, "/api/telemetry", { answer: "yes" })).status, 400)
      assert.deepStrictEqual((yield* browser.post(telemetryRoute, "/api/telemetry", { answer: "send" })).body, { wantsPlace: false, question: false })
      assert.notProperty((yield* browser.get(sessionStatus, "/api/session")).body, "telemetry")
      assert.deepStrictEqual(yield* (yield* Telemetry).mode, { _tag: "On", send: true })
    }).pipe(Effect.provide(ask())),
  )
})
