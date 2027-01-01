import { assert, describe, it } from "@effect/vitest"
import { Effect, Option, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { decode, enroll, newAuthenticator, setUp, signIn, TestBrowser, TestVault, TestWorld, worldLayer } from "../../test/harness"
import { AuditChainReply } from "../lib/activity-api"
import { SettingsResponse } from "../lib/approval-api"
import { timeChoices } from "../lib/approval-form"
import { getAuditChain } from "./activity"
import { Audit } from "./audit"
import { defaultPersonGrantDurations, getSettings, PersonSettings, settingsRoute } from "./person-settings"
import { listPasskeys, logoutEverywhere, logoutEverywhereVaultWide } from "./session-routes"
import { Sessions } from "./sessions"

describe("enterprise seams backend & UI contracts", () => {
  it.effect("migration 0066 adds grant_durations_json and scopes unsigned shortcuts per principal", () =>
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

      // Default NULL falls back to [5, 15, 60, 240] without creating custom override.
      const ownerInitial = yield* ownerBrowser.get(getSettings, "/api/settings")
      assert.strictEqual(ownerInitial.status, 200)
      const ownerInitBody = yield* decode(SettingsResponse)(ownerInitial)
      assert.deepStrictEqual(ownerInitBody.grantDurations, defaultPersonGrantDurations)
      assert.isNull(yield* (yield* PersonSettings).forPrincipal("owner").customGrantDurations)

      // Save unsorted/duplicate shortcuts for alice: deduped, sorted ascending, zero passkey tap.
      const saveAlice = yield* aliceBrowser.post(settingsRoute, "/api/settings", {
        grantDurations: [60, 5, 60, 30, 120],
      })
      assert.strictEqual(saveAlice.status, 200)

      // Rejects out-of-range shortcuts (> 1440 min).
      const badAlice = yield* aliceBrowser.post(settingsRoute, "/api/settings", {
        grantDurations: [1441],
      })
      assert.strictEqual(badAlice.status, 400)

      // Owner stays untouched while alice reads her saved shortcuts.
      const aliceAfter = yield* decode(SettingsResponse)(yield* aliceBrowser.get(getSettings, "/api/settings"))
      assert.deepStrictEqual(aliceAfter.grantDurations, [5, 30, 60, 120])
      const ownerAfter = yield* decode(SettingsResponse)(yield* ownerBrowser.get(getSettings, "/api/settings"))
      assert.deepStrictEqual(ownerAfter.grantDurations, defaultPersonGrantDurations)

      // Resetting with null restores defaults and clears custom override.
      const resetAlice = yield* aliceBrowser.post(settingsRoute, "/api/settings", { grantDurations: null })
      assert.strictEqual(resetAlice.status, 200)
      assert.isNull(yield* (yield* PersonSettings).forPrincipal("alice").customGrantDurations)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("clamps principalGrantDurations strictly to the action cap and omits over-cap choices", () =>
    Effect.sync(() => {
      const result = timeChoices(
        {
          agentId: "laptop",
          instanceId: null,
          summary: "deploy worker",
          view: [],
          parts: [
            { text: "deploy", kind: "word" },
            { text: "worker", kind: "fact", axis: "target" },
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
                    { text: "deploy", kind: "word" },
                    { text: "worker", kind: "fact", axis: "target" },
                  ],
                  stillAsks: [],
                },
              ],
              durations: [15],
              principalGrantDurations: [5, 15, 60, 240],
              uses: 5,
              usesNoun: "deploys",
              preselected: null,
            },
            stopAsking: null,
          },
        },
        { _tag: "Once" },
        1_700_000_000_000,
      )
      const texts = result.choices.map((c) => c.text)
      assert.isTrue(texts.some((t) => t.startsWith("for 5 min")))
      assert.isTrue(texts.some((t) => t.startsWith("for 15 min")))
      assert.isFalse(texts.some((t) => t.includes("1 h")))
      assert.isFalse(texts.some((t) => t.includes("4 h")))
    }),
  )

  it.effect("logoutEverywhereVaultWide enforces owner authority (403 for non-owner and approves-only) while logoutEverywhere stays scoped", () =>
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
      const aliceTok = yield* sessions.start(aliceListed.credential_id, "alice")
      ownerBrowser.cookie = `scro-session=${ownerTok}`
      const limitedBrowser = new TestBrowser()
      const aliceBrowser = new TestBrowser()
      limitedBrowser.cookie = `scro-session=${limitedTok}`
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

      // Non-owner and approves-only passkey both receive 403 on vault-wide emergency sign-out.
      assert.strictEqual((yield* aliceBrowser.post(logoutEverywhereVaultWide, "/api/logout-everywhere/vault", {})).status, 403)
      assert.strictEqual((yield* limitedBrowser.post(logoutEverywhereVaultWide, "/api/logout-everywhere/vault", {})).status, 403)

      // Alice's scoped logoutEverywhere ends only alice's session.
      assert.strictEqual((yield* aliceBrowser.post(logoutEverywhere, "/api/logout-everywhere", {})).status, 200)
      assert.isTrue(Option.isNone(yield* sessions.find(aliceTok)))
      assert.isTrue(Option.isSome(yield* sessions.find(ownerTok)))

      // Owner's emergency vault-wide sign-out ends all remaining sessions and logs vaultWide.
      assert.strictEqual((yield* ownerBrowser.post(logoutEverywhereVaultWide, "/api/logout-everywhere/vault", {})).status, 200)
      assert.isTrue(Option.isNone(yield* sessions.find(ownerTok)))
      assert.isTrue(Option.isNone(yield* sessions.find(limitedTok)))

      const sql = yield* SqlClient.SqlClient
      const auditRows = yield* sql`SELECT data FROM audit WHERE kind = 'session.end_all' ORDER BY id DESC LIMIT 1`
      assert.include(String(auditRows[0]?.["data"] ?? ""), '"vaultWide":true')
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("GET /api/audit/chain reports intact chain and detects SQLite tampering", () =>
    Effect.gen(function* () {
      const key = newAuthenticator()
      const browser = new TestBrowser()
      assert.strictEqual((yield* setUp(browser, key)).status, 200)
      assert.strictEqual((yield* signIn(browser, key)).status, 200)

      const audit = yield* Audit
      yield* audit.record({ kind: "grant.use", gate: "github", agentId: "laptop", data: { count: 1 }, principalId: "owner", workspaceId: "default" })
      yield* audit.record({ kind: "grant.use", gate: "aws", agentId: "ci", data: { count: 2 }, principalId: "owner", workspaceId: "default" })

      const intact = yield* decode(AuditChainReply)(yield* browser.get(getAuditChain, "/api/audit/chain"))
      assert.isTrue(intact.ok)
      assert.isAtLeast(intact.checkedCount, 2)
      assert.isNotNull(intact.latestSeq)
      assert.isNotEmpty(intact.recent)

      const sql = yield* SqlClient.SqlClient
      yield* sql`UPDATE audit SET data = '{"count":999}' WHERE seq = 1`
      const tampered = yield* decode(AuditChainReply)(yield* browser.get(getAuditChain, "/api/audit/chain"))
      assert.isFalse(tampered.ok)
      assert.strictEqual(tampered.brokenSeq, 1)
      assert.isString(tampered.reason)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )
})
