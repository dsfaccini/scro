// An upgrade from v0.10.0: this version's first start over the database v0.10.0 leaves
// (test/v0.10.0-database.ts). Each test builds that database at run time, with v0.10.0's migrations
// and its rows by SQL, signed by a passkey the test makes, then starts this version's gate on it as
// the upgrade does: every migration on open, then the restart check the gate runs at start. The
// proxy process keeps running unless a test restarts it, so the vault stays unlocked and keeps its
// request records. An upstream write is an allow answered to the proxy process: the only answer on
// which it forwards a request. Fly.io, AWS and GitHub are the fakes of apps/web/test.
import { generateKeyPairSync, randomBytes } from "node:crypto"
import { copyFileSync, existsSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { SqliteClient, SqliteMigrator } from "@effect/sql-sqlite-node"
import { challengeDigest, parseCanonicalJson } from "@scro/core"
import { parseFlyIntent } from "@scro/core/fly"
import { describe, expect, it } from "@effect/vitest"
import { afterAll } from "vitest"
import { Clock, Effect, Fiber, Layer, Option, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import { withBody } from "../../../../../packages/core/src/aws/read/test-call"
import { app, M, R, realRequests, type Sent } from "../../../../../packages/core/src/fly/requests.fixture"
import { awsCall, testAws, testAwsGate } from "../../../test/aws-gate"
import { flyCall, testFly, testFlyGate } from "../../../test/fly-gate"
import {
  type AgentRequest,
  approvalDetail,
  approve,
  begin,
  brokerCall,
  newAuthenticator,
  queue,
  settle,
  signIn,
  tap,
  TestBrowser,
  TestVault,
  TestWorld,
  untilListened,
  vaultCall,
  vaultHost,
  worldLayer,
} from "../../../test/harness"
import * as release from "../../../test/v0.10.0-database"
import { findApprovalOn } from "../approvals/approvals"
import { restartCheck } from "../approvals/restart-check"
import { ApprovalSignals } from "../approvals/signals"
import { Audit } from "../audit"
import { awsGate } from "../aws/gate"
import { migrationFiles } from "../db/sqlite"
import { flyGate } from "../fly/gate"
import { anyGate, Gates } from "../gate-registry"
import { servedGates } from "../gates"
import type { ProxyPasskey } from "../proxy-passkeys"
import { changeChallenge } from "../vault/verify"
import { handlerFor } from "./flow"

const { p1, p2, a1 } = release.ids

const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" })
const credentialId = randomBytes(32).toString("base64url")
const publicKeyText = publicKey.export({ type: "spki", format: "der" }).toString("base64url")
const phone = newAuthenticator()
phone.adopt({
  credentialId,
  privateKey: privateKey.export({ type: "pkcs8", format: "der" }).toString("base64url"),
  rpId: vaultHost,
  userHandle: "Y3JhbQ",
  signCount: 0,
})
const listed: ProxyPasskey = { credential_id: credentialId, name: "phone", public_key: publicKeyText, alg: -7, kind: "unlocks", created_at: "2026-11-01T09:30:00Z" }
const signerKey = JSON.stringify({ credential_id: credentialId, public_key: publicKeyText, alg: -7 })

const text = (row: Readonly<Record<string, string | number | null>>, column: string) => {
  const value = row[column]
  if (typeof value !== "string") throw new Error(`${column} is not text`)
  return value
}
const canonical = (json: string) => Result.getOrThrow(parseCanonicalJson(json))

/** The phone's tap over `digest`, stored as the gate stores a signature. */
const signed = (digest: Uint8Array) =>
  Effect.map(
    Effect.promise(() =>
      phone.get({
        challenge: Base64Url.encode(digest),
        rpId: vaultHost,
        allowCredentials: [{ id: credentialId, type: "public-key" }],
        userVerification: "required",
      }),
    ),
    (assertion) => ({ signed_by: credentialId, signature: JSON.stringify(assertion), signer_key: signerKey }),
  )

const releaseMigrations = Object.fromEntries(
  Object.entries(migrationFiles).filter(([path]) => Number(/\/(\d+)_[^/]+\.ts$/.exec(path)?.[1]) <= release.releaseNewestMigration),
)

const dirs: Array<string> = []
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true })
})
const newDatabasePath = () => {
  const dir = mkdtempSync(join(tmpdir(), "scro-upgrade-"))
  dirs.push(dir)
  return join(dir, "gate.db")
}

/** Writes the database v0.10.0 leaves to a new file and returns its path. */
const releaseDatabase = Effect.gen(function* () {
  const path = newDatabasePath()
  yield* Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(releaseMigrations) })
    const signatures = new Map<string, Effect.Success<ReturnType<typeof signed>>>()
    for (const row of release.approvals) {
      const nonce = row["nonce"]
      if (typeof nonce === "string") {
        const grantScope = text(row, "grant_scope")
        const digest = yield* challengeDigest({
          intent: canonical(text(row, "intent")),
          grantScope: grantScope === "null" ? null : canonical(grantScope),
          nonce: Result.getOrThrow(Base64Url.decode(nonce)),
        })
        signatures.set(text(row, "id"), yield* signed(digest))
      }
      yield* sql`INSERT INTO approvals ${sql.insert({ ...row, ...signatures.get(text(row, "id")) })}`
    }
    for (const row of release.grants) yield* sql`INSERT INTO grants ${sql.insert(row)}`
    for (const row of release.policyVersions) {
      yield* sql`INSERT INTO policy_versions ${sql.insert({ ...row, ...(yield* signed(changeChallenge(text(row, "change")))) })}`
    }
    yield* sql`INSERT INTO ceremonies ${sql.insert(release.ceremony)}`
    for (const row of release.accountChecks) yield* sql`INSERT INTO account_checks ${sql.insert(row)}`
    for (const row of release.audit) {
      const kind = row["kind"]
      const evidence = kind === "approval.approve" || kind === "grant.create" ? signatures.get(text(row, "approval_id")) : undefined
      yield* sql`INSERT INTO audit ${sql.insert({
        ...row,
        passkey_id: evidence !== undefined || kind === "approval.deny" ? credentialId : null,
        signature: evidence?.signature ?? null,
        signer_key: evidence?.signer_key ?? null,
      })}`
    }
  }).pipe(Effect.provide(SqliteClient.layer({ filename: path })))
  return path
})

/** Puts the database at `from` in place of the one at `to`, as restoring a backup does. */
const restore = (from: string, to: string) => {
  for (const suffix of ["", "-wal", "-shm"]) {
    rmSync(to + suffix, { force: true })
    if (existsSync(from + suffix)) copyFileSync(from + suffix, to + suffix)
  }
}

const gates = Layer.succeed(
  Gates,
  servedGates.map((gate) =>
    gate.id === flyGate.module.id ? anyGate(testFlyGate) : gate.id === awsGate.module.id ? anyGate(testAwsGate) : gate,
  ),
)
const fly = handlerFor(testFlyGate)
const aws = handlerFor(testAwsGate)

/**
 * The proxy process's authorize call as it sends it: the agent stays connected, so an ask holds
 * until the module's hold runs out. Returns the gate's answer.
 */
const live = <A, E, R>(decide: (signal: AbortSignal) => Effect.Effect<A, E, R>, holdMillis: number) =>
  Effect.gen(function* () {
    const signals = yield* ApprovalSignals
    const listening = yield* signals.listening
    const fiber = yield* Effect.forkChild(decide(new AbortController().signal))
    const held = untilListened(Effect.map(signals.listening, (n) => (n > listening ? Option.some(n) : Option.none())))
    const first = yield* Effect.race(Effect.map(Fiber.join(fiber), Option.some), Effect.as(held, Option.none<A>()))
    if (Option.isSome(first)) return first.value
    yield* settle
    yield* TestClock.adjust(holdMillis)
    return yield* Fiber.join(fiber)
  })

const secretParameter = (capture: Parameters<typeof withBody>[0]) =>
  withBody(capture, JSON.stringify({ Name: "/fixture/secret", Type: "SecureString", Value: "inert-parameter-value", Tags: [{ Key: "env", Value: "fixture" }] }))
const flyDecide = (sent: Sent) => live((signal) => fly.decide(flyCall(sent), signal), testFlyGate.module.holdMillis)
const awsRetryA1 = live(
  (signal) => Effect.flatMap(awsCall("ssm PutParameter with Tags", secretParameter), (call) => aws.decide(call, signal)),
  testAwsGate.module.holdMillis,
)

const shaA = "a".repeat(40)
const merge = (number: number): AgentRequest => ({
  method: "PUT",
  url: `https://api.github.com/repos/octo/hello/pulls/${number}/merge`,
  body: JSON.stringify({ sha: shaA, merge_method: "squash" }),
})
const image = `registry.fly.io/${app}:fixture`
const pendingApp = `${app}-pending`
const create: Sent = { method: "POST", url: `${M}/apps/${app}/machines`, body: { config: { image } } }
const pendingManifest: Sent = {
  method: "PUT",
  url: `${R}/v2/${pendingApp}/manifests/fixture`,
  headers: { "content-type": "application/vnd.oci.image.manifest.v1+json" },
  body: "{",
  truncated: true,
}
const wholeBody = { label: "Not shown here", text: "Approving sends the body unseen.", tone: "warning" }

const world = new TestWorld()
for (const number of [12, 13, 14]) world.setPullRequest({ repo: "octo/hello", number, base: "main", headSha: shaA, title: `PR ${number}`, labels: [] })

const utc = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z")

/**
 * One start of this version's gate over the database at `path`: migrations on open, the proxy
 * process's passkey list, then the restart check, then `body`. With `proxyRestarted`, the proxy
 * process restarted too: it comes back locked by the upgrade, the person unlocks it two minutes
 * later, and every request record from before is gone.
 */
const boot = <A, E, R>(path: string, body: (browser: TestBrowser) => Effect.Effect<A, E, R>, options: { readonly proxyRestarted?: boolean } = {}) =>
  Effect.gen(function* () {
    world.databasePath = path
    testFly.reset()
    testAws.reset()
    return yield* Effect.gen(function* () {
      const vault = yield* TestVault
      vault.passkeys.push(listed)
      if (options.proxyRestarted === true) {
        const startedAt = yield* Clock.currentTimeMillis
        const gone = new Set<string>()
        for (const id of [p1, p2]) {
          const requestId = yield* findApprovalOn(id, (_gate, record) => Effect.succeed(record.requestId))
          if (Option.isSome(requestId)) gone.add(requestId.value)
        }
        vault.state = Option.some({ vault: "locked", since: utc(startedAt), window_ends_at: null, locked_by: "upgrade", upgrade_version: "candidate", started_at: utc(startedAt) })
        yield* restartCheck
        yield* TestClock.adjust(2 * 60_000)
        const unlockedAt = yield* Clock.currentTimeMillis
        vault.state = Option.some({ vault: "unlocked", since: utc(unlockedAt), window_ends_at: utc(unlockedAt + 60 * 60_000), locked_by: null, started_at: utc(startedAt) })
        vault.recordsGone = Option.some(gone)
      }
      yield* restartCheck
      const browser = new TestBrowser()
      expect((yield* signIn(browser, phone)).status, "sign-in after the upgrade").toBe(200)
      return yield* body(browser)
    }).pipe(Effect.provide(worldLayer(world, undefined, gates)))
  })

/** The upgrade: this version starts on the database v0.10.0 left, one minute after v0.10.0 stopped. */
const upgrade = <A, E, R>(body: (browser: TestBrowser, path: string) => Effect.Effect<A, E, R>) =>
  Effect.gen(function* () {
    yield* TestClock.setTime(release.releaseStoppedAt + 60_000)
    const path = yield* releaseDatabase
    return yield* boot(path, (browser) => body(browser, path))
  })

const pendingIds = (browser: TestBrowser) => Effect.map(queue(browser), (q) => q.agents.flatMap((a) => a.approvals.map((x) => x.id)))
const statusOf = (browser: TestBrowser, id: string) => Effect.map(approvalDetail(browser, id), (d) => d.status)

const begun = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.Struct({ nonce: Schema.String, intentText: Schema.String })))(release.ceremony.data)

/** The proxy process sends the late finish of P1's ceremony, which v0.10.0 began. */
const staleFinish = Effect.gen(function* () {
  const digest = yield* challengeDigest({
    intent: canonical(begun.intentText),
    grantScope: null,
    nonce: Result.getOrThrow(Base64Url.decode(begun.nonce)),
  })
  const assertion = yield* tap(phone, Base64Url.encode(digest))
  return yield* vaultCall("approval.finish", { ceremony_id: release.ceremony.id, grant: null, assertion })
})

const affectedAuthorityDead = (browser: TestBrowser, leg: string) =>
  Effect.gen(function* () {
    expect.soft(yield* statusOf(browser, p1), `${leg}: P1 is still pending`).not.toBe("pending")
    const retryA1 = yield* awsRetryA1
    expect.soft(retryA1.outcome._tag, `${leg}: the unused approved AWS retry A1 wrote upstream (${retryA1.outcome.reason})`).not.toBe("Allow")
    const spendG1 = yield* flyDecide(create)
    expect.soft(spendG1.outcome._tag, `${leg}: the affected Fly grant G1 wrote upstream (${spendG1.outcome.reason})`).not.toBe("Allow")
  })

describe("upgrade from v0.10.0: the first start ends stored authority", () => {
  it.effect("ends every approval pending at the boundary, durably and not as a restart", () =>
    upgrade((browser) =>
      Effect.gen(function* () {
        for (const id of [p1, p2]) {
          const detail = yield* approvalDetail(browser, id)
          expect.soft(detail.status, `${id === p1 ? "P1 (Fly)" : "P2 (GitHub)"} is still pending after the upgrade`).not.toBe("pending")
          expect.soft(detail.expiredBy, `${id === p1 ? "P1" : "P2"} names no reason`).not.toBeNull()
          expect.soft(detail.expiredBy, `${id === p1 ? "P1" : "P2"} reads as a restart`).not.toBe("restart")
        }
      }),
    ),
  )

  it.effect("a late finish of the ceremony v0.10.0 began produces no upstream write", () =>
    upgrade(() =>
      Effect.gen(function* () {
        const finished = yield* staleFinish
        expect.soft(finished.status, "the late finish of P1's ceremony was accepted").not.toBe(200)
        const retry = yield* flyDecide(pendingManifest)
        expect.soft(retry.outcome._tag, "P1's request wrote upstream after the late finish").not.toBe("Allow")
      }),
    ),
  )

  it.effect("the held request, sent again by the proxy process, cannot continue under the old approval", () =>
    upgrade((browser) =>
      Effect.gen(function* () {
        const before = yield* pendingIds(browser)
        const rejoined = yield* flyDecide(pendingManifest)
        expect.soft(rejoined.outcome._tag, "the held request wrote upstream").not.toBe("Allow")
        const after = yield* pendingIds(browser)
        expect.soft(after, "the held request joined the old approval P1").not.toContain(p1)
        expect.soft(after.filter((id) => !before.includes(id)), "the held request opened no new approval").toHaveLength(1)
      }),
    ),
  )

  it.effect("the unused approved AWS retry produces no upstream write", () =>
    upgrade(() =>
      Effect.gen(function* () {
        const retry = yield* awsRetryA1
        expect(retry.outcome._tag, `A1's exact retry wrote upstream (${retry.outcome.reason})`).not.toBe("Allow")
      }),
    ),
  )

  it.effect("the Fly grant whose approval is consumed produces no upstream write", () =>
    upgrade(() =>
      Effect.gen(function* () {
        const spend = yield* flyDecide(create)
        expect(spend.outcome._tag, `G1's spend wrote upstream (${spend.outcome.reason})`).not.toBe("Allow")
      }),
    ),
  )

  it.effect("the GitHub grant, the standing deny and the policies keep their meaning", () =>
    upgrade(() =>
      Effect.gen(function* () {
        expect.soft((yield* brokerCall(merge(12))).decision, "the GitHub grant G2 stopped covering its merge").toBe("allow")
        const denied = yield* brokerCall(merge(13))
        expect.soft([denied.decision, denied.decision === "deny" && denied.pending_approval], "the standing deny D1 changed").toEqual(["deny", false])
        const upload = yield* flyDecide(realRequests["image.upload"])
        expect.soft([upload.outcome._tag, upload.outcome.reason], "the Fly policy's allow changed").toEqual(["Allow", "policy"])
      }),
    ),
  )

  it.effect("a fresh retry opens a new approval with the warning before the tap, and one exact authorized retry succeeds", () =>
    upgrade((browser) =>
      Effect.gen(function* () {
        const before = yield* pendingIds(browser)
        const asked = yield* flyDecide(pendingManifest)
        expect.soft(asked.outcome._tag, "the fresh retry wrote upstream before any tap").not.toBe("Allow")
        const opened = (yield* pendingIds(browser)).filter((id) => !before.includes(id))
        expect.soft(opened, "the fresh retry opened no new approval").toHaveLength(1)
        const id = opened[0] ?? p1
        expect.soft(id, "the fresh retry joined the old approval P1").not.toBe(p1)
        const ceremony = Result.getOrThrow(yield* begin("approval.begin", { approval_id: id }))
        expect.soft(ceremony.model.context, "the review shows no whole-body warning before the tap").toContainEqual(wholeBody)
        const intent = Result.getOrThrow(parseFlyIntent(ceremony.model.signed.change))
        expect.soft(intent.facts.find((fact) => fact.key === "request:unshown")?.value, "the signed intent omits the unshown-body fact").toBe("the body")
        expect.soft((yield* approve(browser, phone, id)).status, "the person's tap was refused").toBe(200)
        const retry = yield* flyDecide(pendingManifest)
        expect.soft(retry.outcome._tag, "the exact authorized retry was refused").toBe("Allow")
        const again = yield* flyDecide(pendingManifest)
        expect.soft(again.outcome._tag, "a second retry reused the approve-once approval").not.toBe("Allow")
      }),
    ),
  )

  it.effect("keeps every audit record and what each approval signed", () =>
    upgrade((browser) =>
      Effect.gen(function* () {
        for (const row of release.approvals) {
          const detail = yield* approvalDetail(browser, text(row, "id"))
          expect.soft(detail.intent, `the signed intent of ${text(row, "id")} changed`).toBe(text(row, "intent"))
          const status = text(row, "status")
          if (status !== "pending" && status !== "approved") {
            expect.soft(detail.status, `the settled status of ${text(row, "id")} changed`).toBe(status)
          }
        }
        const kept = new Map((yield* (yield* Audit).list({ kinds: [], limit: 10_000 })).map((r) => [r.id, r.kind]))
        const lost = release.audit.filter((r) => kept.get(Number(r["id"])) !== r["kind"])
        expect.soft(lost, "audit records from before the upgrade were lost or changed").toEqual([])
      }),
    ),
  )

  it.effect("records an audited end for each approval and grant it ends", () =>
    upgrade(() =>
      Effect.gen(function* () {
        const before = new Set(release.audit.map((r) => Number(r["id"])))
        const added = (yield* (yield* Audit).list({ kinds: [], limit: 10_000 })).filter((r) => !before.has(r.id))
        expect.soft(added.filter((r) => r.approval_id === p1).map((r) => r.kind), "no audit record ends P1").toContain("approval.expire")
        expect.soft(added.filter((r) => r.approval_id === p2).map((r) => r.kind), "no audit record ends P2").toContain("approval.expire")
        expect.soft(added.filter((r) => r.approval_id === a1).length, "no audit record ends A1").toBeGreaterThan(0)
        expect.soft(added.filter((r) => r.grant_id === release.ids.g1Grant).length, "no audit record ends G1").toBeGreaterThan(0)
      }),
    ),
  )

  it.effect("a second start ends nothing twice and revives nothing", () =>
    upgrade((_browser, path) => Effect.succeed(path)).pipe(
      Effect.flatMap((path) =>
        boot(path, (browser) =>
          Effect.gen(function* () {
            yield* affectedAuthorityDead(browser, "second start")
            const ends = (yield* (yield* Audit).list({ kinds: ["approval.expire"], limit: 10_000 })).filter((r) => r.approval_id === p1)
            expect.soft(ends.length, "second start: P1 was ended more than once").toBeLessThanOrEqual(1)
          }),
        ),
      ),
    ),
  )

  it.effect("the gate and the proxy process restarting after the upgrade revive no ended authority", () =>
    upgrade((_browser, path) => Effect.succeed(path)).pipe(
      Effect.flatMap((path) => boot(path, (browser) => affectedAuthorityDead(browser, "restart"), { proxyRestarted: true })),
    ),
  )

  it.effect("restoring the database from before the upgrade revives no ended authority", () =>
    upgrade((_browser, path) => Effect.succeed(path)).pipe(
      Effect.flatMap((path) =>
        Effect.gen(function* () {
          restore(yield* releaseDatabase, path)
          return yield* boot(path, (browser) =>
            Effect.gen(function* () {
              yield* affectedAuthorityDead(browser, "restore")
              expect.soft((yield* staleFinish).status, "restore: the late finish of P1's ceremony was accepted").not.toBe(200)
            }),
          )
        }),
      ),
    ),
  )

  it.effect("the upgraded database holds the migration that ended the authority, so a gate without it refuses the database", () =>
    upgrade((_browser, path) => Effect.succeed(path)).pipe(
      Effect.map((path) => {
        const file = new DatabaseSync(path, { readOnly: true })
        const held = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ name: Schema.String })))(
          file.prepare("SELECT name FROM effect_sql_migrations").all(),
        )
        file.close()
        expect(held.map((row) => row.name)).toContain("end_stored_authority")
      }),
    ),
  )
})
