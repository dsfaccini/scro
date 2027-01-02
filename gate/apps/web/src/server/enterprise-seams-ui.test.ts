import { assert, describe, it } from "@effect/vitest"
import { Effect, Option, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import { decode, enroll, newAuthenticator, setUp, signIn, TestBrowser, TestVault, TestWorld, worldLayer } from "../../test/harness"
import { AuditChainReply } from "../lib/activity-api"
import { SettingsResponse } from "../lib/approval-api"
import { timeChoices } from "../lib/approval-form"
import { getAuditChain } from "./activity"
import { Audit } from "./audit"
import { getSettings, PersonSettings, settingsRoute } from "./person-settings"
import { listPasskeys, logoutEverywhere, logoutEverywhereVaultWide } from "./session-routes"
import { Sessions } from "./sessions"

const makeDurationDetail = (capMinutes: number, principalGrantDurations: ReadonlyArray<number>) => ({
  agentId: "laptop",
  instanceId: null,
  summary: "deploy worker",
  view: [],
  parts: [
    { text: "deploy", kind: "word" as const },
    { text: "worker", kind: "fact" as const, axis: "target" },
  ],
  options: {
    once: "This deploy only",
    forAWhile: {
      label: "Deploys",
      widths: [
        {
          key: "exact",
          chip: "This worker",
          reach: "deploy worker",
          parts: [
            { text: "deploy", kind: "word" as const },
            { text: "worker", kind: "fact" as const, axis: "target" },
          ],
          stillAsks: [],
          cap: { minutes: capMinutes, uses: 5 },
        },
      ],
      durations: [capMinutes],
      principalGrantDurations,
      uses: 5,
      usesNoun: "deploys",
      preselected: null,
    },
    stopAsking: null,
  },
})

describe("enterprise seams backend & UI contracts", () => {
  it.effect("migration 0066 adds grant_durations_json with JSON array check and scopes unsigned shortcuts per principal", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const cols = yield* sql`PRAGMA table_info(person_settings)`
      assert.isTrue(cols.some((c) => c["name"] === "grant_durations_json"))

      const vault = yield* TestVault
      const ownerKey = newAuthenticator()
      const aliceKey = newAuthenticator()
      const ownerBrowser = new TestBrowser()
      assert.strictEqual((yield* setUp(ownerBrowser, ownerKey)).status, 200)
      const aliceListed = yield* enroll(aliceKey, "approves only")
      vault.passkeys[vault.passkeys.length - 1] = {
        ...aliceListed,
        name: "alice key",
        principal_id: "alice",
        roles: ["approver"],
      }

      const aliceSession = yield* (yield* Sessions).start(aliceListed.credential_id, "alice")
      const aliceBrowser = new TestBrowser()
      aliceBrowser.cookie = `scro-session=${aliceSession}`

      // Default NULL omits grantDurations on GET /api/settings for backward compatibility.
      const ownerInitial = yield* ownerBrowser.get(getSettings, "/api/settings")
      assert.strictEqual(ownerInitial.status, 200)
      const ownerInitBody = yield* decode(SettingsResponse)(ownerInitial)
      assert.isUndefined(ownerInitBody.grantDurations)
      assert.isNull(yield* (yield* PersonSettings).forPrincipal("owner").customGrantDurations)

      // Save unsorted/duplicate shortcuts for alice: deduped, sorted ascending, zero passkey tap.
      const saveAlice = yield* aliceBrowser.post(settingsRoute, "/api/settings", {
        grantDurations: [60, 5, 60, 30, 120],
      })
      assert.strictEqual(saveAlice.status, 200)

      // Rejects empty array and out-of-range shortcuts (> 1440 min).
      assert.strictEqual((yield* aliceBrowser.post(settingsRoute, "/api/settings", { grantDurations: [] })).status, 400)
      assert.strictEqual((yield* aliceBrowser.post(settingsRoute, "/api/settings", { grantDurations: [1441] })).status, 400)

      // Owner stays untouched while alice reads her saved shortcuts.
      const aliceAfter = yield* decode(SettingsResponse)(yield* aliceBrowser.get(getSettings, "/api/settings"))
      assert.deepStrictEqual(aliceAfter.grantDurations, [5, 30, 60, 120])
      const ownerAfter = yield* decode(SettingsResponse)(yield* ownerBrowser.get(getSettings, "/api/settings"))
      assert.isUndefined(ownerAfter.grantDurations)

      // Empty stored array falls back safely to defaults/omitted.
      yield* sql`UPDATE person_settings SET grant_durations_json = '[]' WHERE principal_id = 'alice'`
      assert.isNull(yield* (yield* PersonSettings).forPrincipal("alice").customGrantDurations)
      const aliceEmptyFallback = yield* decode(SettingsResponse)(yield* aliceBrowser.get(getSettings, "/api/settings"))
      assert.isUndefined(aliceEmptyFallback.grantDurations)

      // Resetting with null restores defaults and clears custom override.
      const resetAlice = yield* aliceBrowser.post(settingsRoute, "/api/settings", { grantDurations: null })
      assert.strictEqual(resetAlice.status, 200)
      assert.isNull(yield* (yield* PersonSettings).forPrincipal("alice").customGrantDurations)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("clamps principalGrantDurations strictly to cap and prevents timed-grant lockout", () =>
    Effect.sync(() => {
      const clamped = timeChoices(makeDurationDetail(15, [5, 15, 60, 240]), { _tag: "Once" }, 1_700_000_000_000)
      const clampedTexts = clamped.choices.map((c) => c.text)
      assert.isTrue(clampedTexts.some((t) => t.startsWith("for 5 min")))
      assert.isTrue(clampedTexts.some((t) => t.startsWith("for 15 min")))
      assert.isFalse(clampedTexts.some((t) => t.includes("1 h")))
      assert.isFalse(clampedTexts.some((t) => t.includes("4 h")))

      // All saved shortcuts exceed cap (15m): falls back to [15] and keeps custom input reachable.
      const fallback15 = timeChoices(makeDurationDetail(15, [60, 240]), { _tag: "Once" }, 1_700_000_000_000)
      assert.isTrue(fallback15.custom)
      assert.isTrue(fallback15.choices.some((c) => c.text.startsWith("for 15 min")))

      // All saved shortcuts exceed cap (30m): falls back to [30] and keeps custom input reachable.
      const fallback30 = timeChoices(makeDurationDetail(30, [60, 240]), { _tag: "Once" }, 1_700_000_000_000)
      assert.isTrue(fallback30.custom)
      assert.isTrue(fallback30.choices.some((c) => c.text.startsWith("for 30 min")))

      // Single short shortcut [5] on cap=15 keeps custom input reachable.
      const shortCustom = timeChoices(makeDurationDetail(15, [5]), { _tag: "Once" }, 1_700_000_000_000)
      assert.isTrue(shortCustom.custom)
      assert.isTrue(shortCustom.choices.some((c) => c.text.startsWith("for 5 min")))
    }),
  )

  it.effect("logoutEverywhereVaultWide fails closed on unavailable passkeys (503), revoked passkeys (403), non-owner (403), and approves-only (403)", () =>
    Effect.gen(function* () {
      const vault = yield* TestVault
      const owner = newAuthenticator()
      const approvesOnlyOwner = newAuthenticator()
      const alice = newAuthenticator()
      const ownerBrowser = new TestBrowser()
      assert.strictEqual((yield* setUp(ownerBrowser, owner)).status, 200)
      const ownerListed = vault.passkeys[0]
      assert.isDefined(ownerListed)
      const limitedListed = yield* enroll(approvesOnlyOwner, "approves only")
      const aliceListed = yield* enroll(alice, "approves only")
      vault.passkeys[vault.passkeys.length - 1] = {
        ...aliceListed,
        name: "alice key",
        principal_id: "alice",
        roles: ["approver"],
      }

      const sessions = yield* Sessions
      const ownerTok = yield* sessions.start(ownerListed.credential_id, "owner")
      const limitedTok = yield* sessions.start(limitedListed.credential_id, "owner")
      const revokedTok = yield* sessions.start("pk_revoked_owner_1", "owner")
      const aliceTok = yield* sessions.start(aliceListed.credential_id, "alice")
      ownerBrowser.cookie = `scro-session=${ownerTok}`
      const limitedBrowser = new TestBrowser()
      const revokedBrowser = new TestBrowser()
      const aliceBrowser = new TestBrowser()
      limitedBrowser.cookie = `scro-session=${limitedTok}`
      revokedBrowser.cookie = `scro-session=${revokedTok}`
      aliceBrowser.cookie = `scro-session=${aliceTok}`

      // GET /api/passkeys exposes optional principalId/roles for multi-principal UI.
      const pkRes = yield* ownerBrowser.get(listPasskeys, "/api/passkeys")
      assert.strictEqual(pkRes.status, 200)
      const pkSchema = Schema.Struct({
        available: Schema.Boolean,
        passkeys: Schema.Array(
          Schema.Struct({
            id: Schema.String,
            principalId: Schema.optionalKey(Schema.String),
            roles: Schema.optionalKey(Schema.Array(Schema.String)),
          }),
        ),
      })
      const pkJson = yield* decode(pkSchema)(pkRes)
      assert.isTrue(pkJson.passkeys.some((p) => p.principalId === "alice"))

      // Unavailable passkey list fails closed with 503.
      vault.available = false
      assert.strictEqual((yield* ownerBrowser.post(logoutEverywhereVaultWide, "/api/logout-everywhere/vault", {})).status, 503)
      vault.available = true

      // Missing/revoked passkey, non-owner, and approves-only owner all fail closed with 403.
      assert.strictEqual((yield* revokedBrowser.post(logoutEverywhereVaultWide, "/api/logout-everywhere/vault", {})).status, 403)
      assert.strictEqual((yield* aliceBrowser.post(logoutEverywhereVaultWide, "/api/logout-everywhere/vault", {})).status, 403)
      assert.strictEqual((yield* limitedBrowser.post(logoutEverywhereVaultWide, "/api/logout-everywhere/vault", {})).status, 403)

      // Alice's scoped logoutEverywhere ends only alice's session.
      assert.strictEqual((yield* aliceBrowser.post(logoutEverywhere, "/api/logout-everywhere", {})).status, 200)
      assert.isTrue(Option.isNone(yield* sessions.find(aliceTok)))
      assert.isTrue(Option.isSome(yield* sessions.find(ownerTok)))

      // Owner's emergency vault-wide sign-out ends all remaining sessions and logs principal_id + vaultWide.
      assert.strictEqual((yield* ownerBrowser.post(logoutEverywhereVaultWide, "/api/logout-everywhere/vault", {})).status, 200)
      assert.isTrue(Option.isNone(yield* sessions.find(ownerTok)))
      assert.isTrue(Option.isNone(yield* sessions.find(limitedTok)))

      const sql = yield* SqlClient.SqlClient
      const auditRows = yield* sql`SELECT principal_id, data FROM audit WHERE kind = 'session.end_all' ORDER BY id DESC LIMIT 1`
      assert.strictEqual(auditRows[0]?.["principal_id"], "owner")
      assert.include(String(auditRows[0]?.["data"] ?? ""), '"vaultWide":true')
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("GET /api/audit/chain reports intact chain and accurate verified prefix count on tamper", () =>
    Effect.gen(function* () {
      const key = newAuthenticator()
      const browser = new TestBrowser()
      assert.strictEqual((yield* setUp(browser, key)).status, 200)
      assert.strictEqual((yield* signIn(browser, key)).status, 200)

      const audit = yield* Audit
      for (let i = 0; i < 15; i++) {
        yield* audit.record({ kind: "grant.use", gate: "github", agentId: "laptop", data: { count: i }, principalId: "owner", workspaceId: "default" })
      }

      const intact = yield* decode(AuditChainReply)(yield* browser.get(getAuditChain, "/api/audit/chain"))
      assert.isTrue(intact.ok)
      assert.isAtLeast(intact.checkedCount, 15)
      assert.isNotNull(intact.latestSeq)
      assert.isNotEmpty(intact.recent)

      const sql = yield* SqlClient.SqlClient
      yield* sql`UPDATE audit SET data = '{"count":999}' WHERE seq = 14`
      // After the short TTL elapses, the endpoint re-verifies and reports exact verified prefix count.
      yield* TestClock.adjust("11 seconds")
      const tampered = yield* decode(AuditChainReply)(yield* browser.get(getAuditChain, "/api/audit/chain"))
      assert.isFalse(tampered.ok)
      assert.strictEqual(tampered.brokenSeq, 14)
      assert.strictEqual(tampered.checkedCount, 13)
      assert.isString(tampered.reason)

      // Concurrent calls coalesce cleanly onto a single in-flight verification.
      yield* TestClock.adjust("11 seconds")
      const concurrent = yield* Effect.all(
        [
          browser.get(getAuditChain, "/api/audit/chain"),
          browser.get(getAuditChain, "/api/audit/chain"),
          browser.get(getAuditChain, "/api/audit/chain"),
        ],
        { concurrency: "unbounded" },
      )
      for (const reply of concurrent) {
        const body = yield* decode(AuditChainReply)(reply)
        assert.isFalse(body.ok)
        assert.strictEqual(body.brokenSeq, 14)
        assert.strictEqual(body.checkedCount, 13)
      }
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("verifyAuditChain rejects tampered rows with seq <= 0", () =>
    Effect.gen(function* () {
      const audit = yield* Audit
      const sql = yield* SqlClient.SqlClient
      yield* audit.record({ kind: "grant.use", gate: "github", agentId: "laptop", data: { n: 1 } })
      yield* sql`INSERT INTO audit (at, kind, data, seq, prev_hash, entry_hash) VALUES (10, 'decision', '{}', 0, 'genesis', 'deadbeef')`
      const zeroSeq = yield* decode(AuditChainReply)(
        yield* (() => {
          const browser = new TestBrowser()
          const key = newAuthenticator()
          return setUp(browser, key).pipe(
            Effect.andThen(signIn(browser, key)),
            Effect.andThen(browser.get(getAuditChain, "/api/audit/chain")),
          )
        })(),
      )
      assert.isFalse(zeroSeq.ok)
      assert.strictEqual(zeroSeq.brokenSeq, 0)
      assert.strictEqual(zeroSeq.checkedCount, 0)
      assert.include(zeroSeq.reason ?? "", "non-positive seq 0")
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )
})
