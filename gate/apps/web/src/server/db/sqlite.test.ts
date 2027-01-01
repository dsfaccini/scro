import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { SqliteClient, SqliteMigrator } from "@effect/sql-sqlite-node"
import { Effect, Layer, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import { ApprovalState, canonicalJson, defaultPolicy, evaluate, grantCovers, GrantScope, type Policy } from "@scro/core/github"
import { GrantStore } from "../approvals/grant-store"
import { ApprovalStore } from "../approvals/store"
import { ProposalStore } from "../policy/proposal-store"
import { PolicyStore } from "../policy/store"
import grantWholeRepo from "./migrations/0006_grant_whole_repo"
import gateKeys from "./migrations/0023_gate_keys"
import settledMigration from "./migrations/0027_settled"
import withdrawnMigration from "./migrations/0037_withdrawn"
import lowercaseAgentIdsMigration from "./migrations/0039_lowercase_agent_ids"
import { migrationFiles, sqliteLayer } from "./sqlite"

const idOf = (path: string) => Number(/\/(\d+)_[^/]+\.ts$/.exec(path)?.[1])
const migrationIds = Object.keys(migrationFiles).map(idOf)
/** The migrations whose id `keep` takes. */
const only = (keep: (id: number) => boolean) => Object.fromEntries(Object.entries(migrationFiles).filter(([path]) => keep(idOf(path))))

const tables = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const rows = yield* sql`SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name`
  return (yield* Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ name: Schema.String })))(rows)).map(
    (row) => row.name,
  )
})

describe("sqlite", () => {
  it("numbers migrations 1, 2, 3, … with no gap or duplicate", () => {
    assert.deepStrictEqual(
      migrationIds.toSorted((a, b) => a - b),
      migrationIds.map((_, index) => index + 1),
    )
  })

  it.effect("migrates a new database", () =>
    Effect.gen(function* () {
      const names = yield* tables
      for (const table of [
        "account_checks",
        "agent_blocks",
        "approval_messages",
        "approval_signatures",
        "approvals",
        "audit",
        "ceremonies",
        "consumed_relay_auths",
        "deferred_block_narrowings",
        "effect_sql_migrations",
        "gate_commit_ledger",
        "gate_commit_watermarks",
        "gate_meta",
        "grants",
        "hetzner_grant_servers",
        "notice_settlement_outbox",
        "observed_values",
        "passkey_changes",
        "pending_commits",
        "person_settings",
        "policy_drafts",
        "policy_versions",
        "poll_watermark",
        "principal_signout_epochs",
        "proposals",
        "push_subscriptions",
        "revocation_cursor",
        "revoked_devices",
        "security_notice_cursor",
        "security_notice_deliveries",
        "sessions",
        "sign_counts",
        "signins",
        "staged_agent_notes",
        "staged_start_over_authorizations",
        "teardown_resources",
        "update_check_state",
        "vapid_keys",
      ]) {
        assert.include(names, table)
      }
      // The gate keeps no passkeys, setup code or recovery code of its own (C2).
      for (const table of ["passkeys", "recovery_code", "setup_code"]) {
        assert.notInclude(names, table)
      }
    }).pipe(Effect.provide(sqliteLayer(":memory:"))),
  )

  it.effect("applies each migration once across restarts", () =>
    Effect.gen(function* () {
      const file = join(mkdtempSync(join(tmpdir(), "scro-")), "scro.db")
      const applied = Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        return (yield* sql`SELECT migration_id FROM effect_sql_migrations`).length
      })
      const first = yield* applied.pipe(Effect.provide(sqliteLayer(file)))
      const second = yield* applied.pipe(Effect.provide(Layer.fresh(sqliteLayer(file))))
      assert.deepStrictEqual([first, second], [migrationIds.length, migrationIds.length])
    }),
  )

  it.effect("upgrades an older database, and refuses to start on one a newer gate migrated", () => {
    const dir = mkdtempSync(join(tmpdir(), "scro-"))
    const file = join(dir, "scro.db")
    const newest = Math.max(...migrationIds)
    return Effect.gen(function* () {
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(only((id) => id < newest)) }).pipe(
        Effect.provide(SqliteClient.layer({ filename: file })),
      )
      yield* Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        assert.lengthOf(yield* sql`SELECT migration_id FROM effect_sql_migrations`, migrationIds.length)
        yield* sql`INSERT INTO effect_sql_migrations (migration_id, name) VALUES (${newest + 1}, 'from_a_newer_gate')`
      }).pipe(Effect.provide(Layer.fresh(sqliteLayer(file))))
      const refused = yield* Effect.flip(Effect.void.pipe(Effect.provide(Layer.fresh(sqliteLayer(file)))))
      assert.strictEqual(refused._tag, "MigrationError")
      assert.include(refused.message, `holds migration ${newest + 1}, and this scro gate knows migrations up to ${newest} only`)
    }).pipe(Effect.ensuring(Effect.sync(() => rmSync(dir, { recursive: true, force: true }))))
  })

  it.effect("0058 keeps the Workers the person already signed for, and none a request only asked about", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(only((id) => id < 58)) })
      const account = "a".repeat(32)
      const approval = (id: string, resource: string, approvedAt: number | null, action = "worker.deploy", gate = "cloudflare") => {
        const intent = JSON.stringify({ actions: [{ action, mode: "ask", account, resource }] })
        return sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, created_at, approved_at)
                   VALUES (${id}, ${gate}, 'laptop', ${id}, 's', ${intent}, 'r', ${approvedAt === null ? "denied" : "approved"}, '{}', 7, ${approvedAt})`
      }
      yield* approval("apr_1", "worker/api", 100)
      yield* approval("apr_2", "worker/denied", null)
      yield* approval("apr_3", "worker/gone", 101, "worker.delete")
      yield* approval("apr_4", "worker/*", 102)
      yield* approval("apr_5", "worker/other-gate", 103, "worker.deploy", "aws")
      const rule = (resource: string, mode: string) => ({ action: "worker.deploy", account, resource, mode })
      const version = (n: number, rules: ReadonlyArray<object>) =>
        sql`INSERT INTO policy_versions (version, gate, policy, change, signed_by, signature, created_at, signer_key)
            VALUES (${n}, 'cloudflare', ${JSON.stringify({ rules, grantCaps: [] })}, '{}', 'pk', '{}', ${200 + n}, '{}')`
      yield* version(1, [rule("worker/dropped", "allow")])
      yield* version(2, [rule("worker/web", "allow"), rule("worker/no", "deny")])
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(only((id) => id >= 58)) })
      const rows = yield* sql`SELECT gate, partition, dimension, value, endorsed_at FROM observed_values ORDER BY endorsed_at`
      assert.deepStrictEqual(
        rows.map((r) => ({ ...r })),
        [
          { gate: "cloudflare", partition: account, dimension: "worker", value: "worker/api", endorsed_at: 100 },
          { gate: "cloudflare", partition: account, dimension: "worker", value: "worker/web", endorsed_at: 202 },
        ],
      )
    }).pipe(Effect.provide(SqliteClient.layer({ filename: ":memory:" }))),
  )

  it.effect("enforces foreign keys", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const insert = sql`INSERT INTO grants (id, approval_id, agent_id, scope, created_at, expires_at, uses, used)
                         VALUES ('g', 'missing', 'a', '{}', 0, 1, 1, 0)`
      const error = yield* Effect.flip(insert)
      assert.strictEqual(error._tag, "SqlError")
    }).pipe(Effect.provide(sqliteLayer(":memory:"))),
  )

  it.effect("0006 states the width of every stored grant scope (spar-05 §7)", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const old = (targets: object) =>
        JSON.stringify({ agentId: "a", action: "label.add", repo: "o/r", targets, limit: { minutes: 1, uses: 1 } })
      const state = JSON.stringify({ _tag: "Approved", createdAt: 0, approvedAt: 1, grant: JSON.parse(old({})) })
      yield* sql`INSERT INTO approvals (id, agent_id, fingerprint, subject, intent, request_id, status, state, created_at)
                 VALUES ('ap', 'a', 'f', 's', '{}', 'r', 'approved', ${state}, 0)`
      for (const [id, targets] of [["wide", {}], ["exact", { label: "lgtm" }]] as const) {
        yield* sql`INSERT INTO grants (id, approval_id, agent_id, scope, created_at, expires_at, uses, used)
                   VALUES (${id}, 'ap', 'a', ${old(targets)}, 0, 1, 1, 0)`
      }
      yield* grantWholeRepo
      const grants = Schema.decodeUnknownSync(
        Schema.Array(Schema.Struct({ id: Schema.String, scope: Schema.fromJsonString(GrantScope) })),
      )(yield* sql`SELECT id, scope FROM grants ORDER BY id`)
      assert.deepStrictEqual(
        grants.map((g) => [g.id, g.scope.wholeRepo]),
        [
          ["exact", false],
          ["wide", true],
        ],
      )
      const [approval] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ state: Schema.fromJsonString(ApprovalState) })))(
        yield* sql`SELECT state FROM approvals`,
      )
      assert.isTrue(approval?.state._tag === "Approved" && approval.state.grant?.wholeRepo === true)
    }).pipe(Effect.provide(sqliteLayer(":memory:"))),
  )

  it.effect("0023 keeps every GitHub record readable, keyed by the gate github (C74)", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      yield* sql`PRAGMA foreign_keys = ON`
      // Every migration but 0023 before the rows go in, as when 0023 was the last; 0027 rebuilds approvals with 0023's gate column, so it and later ones run after.
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(only((id) => id !== 23 && id < 27)) })
      const policy = JSON.stringify(defaultPolicy(["octo"]))
      yield* sql`INSERT INTO policy_versions (version, policy, change, signed_by, signature, created_at, signer_key)
                 VALUES (1, ${policy}, '{"kind":"policy.version"}', 'pk', '{}', 5, '{}')`
      yield* sql`INSERT INTO proposals (id, agent_id, reason, edits, policy, base, status, created_at)
                 VALUES ('p1', 'laptop', 'why', '[{"_tag":"AddOwner","owner":"acme"}]', ${policy}, 1, 'open', 6)`
      const intent = Result.getOrThrow(canonicalJson({ version: 1, agentId: "laptop", request: { method: "GET", url: "https://api.github.com/x", bodySha256: "a".repeat(64), bodyTruncated: false }, actions: [], facts: [], agentText: [] }))
      const scope = JSON.stringify({ agentId: "laptop", action: "label.add", repo: "octo/hello", wholeRepo: false, targets: { label: "lgtm" }, limit: { minutes: 30, uses: 5 } })
      const state = JSON.stringify({ _tag: "Approved", createdAt: 7, approvedAt: 8, grant: JSON.parse(scope) })
      yield* sql`INSERT INTO approvals (id, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at, approved_at)
                 VALUES ('apr_1', 'laptop', 'f', 's', ${intent}, 'r', 'approved', ${state}, 99999999999, 7, 8)`
      yield* sql`INSERT INTO grants (id, approval_id, agent_id, scope, created_at, expires_at, uses, used)
                 VALUES ('gr_1', 'apr_1', 'laptop', ${scope}, 8, 99999999999, 5, 0)`
      yield* gateKeys
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(only((id) => id >= 27)) })

      const stores = Layer.mergeAll(PolicyStore.layer, ProposalStore.layer, ApprovalStore.layer, GrantStore.layer)
      yield* Effect.gen(function* () {
        const inForce = yield* (yield* PolicyStore).current
        assert.deepStrictEqual([inForce.version, inForce.change, inForce.vaultSigned], [1, '{"kind":"policy.version"}', true])
        const proposal = yield* (yield* ProposalStore).find("p1")
        assert.isTrue(Option.isSome(proposal) && proposal.value.state._tag === "Open" && proposal.value.state.base === 1)
        const approval = yield* (yield* ApprovalStore).find("apr_1")
        assert.isTrue(Option.isSome(approval) && approval.value.state._tag === "Approved")
        assert.deepStrictEqual((yield* (yield* GrantStore).active("laptop", 10)).map((g) => g.id), ["gr_1"])
      }).pipe(Effect.provide(stores))
      const gates = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ gate: Schema.String })))(
        yield* sql`SELECT gate FROM policy_versions UNION ALL SELECT gate FROM proposals UNION ALL SELECT gate FROM approvals UNION ALL SELECT gate FROM grants`,
      )
      assert.deepStrictEqual(gates.map((g) => g.gate), ["github", "github", "github", "github"])
      // A proposal names a version of its own gate.
      const orphan = yield* Effect.flip(
        sql`INSERT INTO proposals (id, gate, agent_id, reason, edits, policy, base, status, created_at)
            VALUES ('p2', 'aws', 'laptop', 'why', '[]', '{}', 1, 'open', 9)`,
      )
      assert.strictEqual(orphan._tag, "SqlError")
    }).pipe(Effect.provide(SqliteClient.layer({ filename: ":memory:" }))),
  )
  it.effect("0027 keeps approvals and grants, the grant's reference to its approval, and takes a settled approval", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      yield* sql`PRAGMA foreign_keys = ON`
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(only((id) => id < 27)) })
      yield* sql`INSERT INTO approvals (id, agent_id, fingerprint, subject, intent, request_id, status, state, created_at, denied_by_person)
                 VALUES ('apr_1', 'laptop', 'f', 's', '{}', 'r', 'approved', '{}', 7, NULL)`
      yield* sql`INSERT INTO grants (id, approval_id, agent_id, scope, created_at, expires_at, uses, used)
                 VALUES ('gr_1', 'apr_1', 'laptop', '{}', 8, 9, 5, 1)`
      yield* settledMigration
      const rows = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ id: Schema.String, used: Schema.Number })))(
        yield* sql`SELECT g.id, g.used FROM grants g JOIN approvals a ON a.id = g.approval_id`,
      )
      assert.deepStrictEqual(rows, [{ id: "gr_1", used: 1 }])
      yield* sql`INSERT INTO approvals (id, agent_id, fingerprint, subject, intent, request_id, status, state, created_at)
                 VALUES ('apr_2', 'laptop', 'g', 's', '{}', 'r', 'settled', '{}', 9)`
      const orphan = yield* Effect.flip(
        sql`INSERT INTO grants (id, approval_id, agent_id, scope, created_at, expires_at, uses, used)
            VALUES ('gr_2', 'apr_none', 'laptop', '{}', 8, 9, 5, 0)`,
      )
      assert.strictEqual(orphan._tag, "SqlError")
    }).pipe(Effect.provide(SqliteClient.layer({ filename: ":memory:" }))),
  )
  it.effect("0037 keeps approvals and grants with newer columns, and takes a withdrawn approval", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      yield* sql`PRAGMA foreign_keys = ON`
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(only((id) => id < 37)) })
      yield* sql`INSERT INTO approvals (id, agent_id, fingerprint, subject, intent, request_id, status, state, created_at, chosen, ended_by, notified_at)
                 VALUES ('apr_1', 'laptop', 'f', 's', '{}', 'r', 'approved', '{}', 7, '{"width":"exact","minutes":60}', NULL, 7)`
      yield* sql`INSERT INTO grants (id, approval_id, agent_id, scope, created_at, expires_at, uses, used, revoke_reason)
                 VALUES ('gr_1', 'apr_1', 'laptop', '{}', 8, 9, 5, 1, 'person')`
      yield* withdrawnMigration
      const rows = Schema.decodeUnknownSync(
        Schema.Array(Schema.Struct({ id: Schema.String, chosen: Schema.NullOr(Schema.String), revoke_reason: Schema.NullOr(Schema.String) })),
      )(yield* sql`SELECT g.id, a.chosen, g.revoke_reason FROM grants g JOIN approvals a ON a.id = g.approval_id`)
      assert.deepStrictEqual(rows, [{ id: "gr_1", chosen: '{"width":"exact","minutes":60}', revoke_reason: "person" }])
      yield* sql`INSERT INTO approvals (id, agent_id, fingerprint, subject, intent, request_id, status, state, created_at)
                 VALUES ('apr_2', 'laptop', 'g', 's', '{}', 'r', 'withdrawn', '{}', 9)`
    }).pipe(Effect.provide(SqliteClient.layer({ filename: ":memory:" }))),
  )

  it.effect("0039 lowercases every stored machine name while keeping signed grant scopes and policies working", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      yield* sql`PRAGMA foreign_keys = ON`
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(only((id) => id < 39)) })
      const signedScope = Result.getOrThrow(
        canonicalJson({
          agentId: "Mac",
          action: "label.add",
          repo: "octo/hello",
          wholeRepo: true,
          targets: {},
          limit: { minutes: 60, uses: 5 },
        }),
      )
      const denyKey = Result.getOrThrow(canonicalJson({ agentId: "Mac", actions: [{ action: "pr.merge", targets: { repo: "octo/hello" } }] }))
      yield* sql`INSERT INTO proposals (id, gate, agent_id, reason, edits, policy, base, status, created_at)
                 VALUES ('prop_1', 'github', 'Mac', 'why', '[]', '{}', NULL, 'open', 10)`
      yield* sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, deny_key, subject, intent, request_id, status, state, created_at)
                 VALUES ('apr_1', 'github', 'Mac', 'fp_1', ${denyKey}, 's', '{}', 'req_1', 'denied', '{}', 10)`
      yield* sql`INSERT INTO grants (id, gate, approval_id, agent_id, scope, created_at, expires_at, uses, used)
                 VALUES ('gr_1', 'github', 'apr_1', 'Mac', ${signedScope}, 10, 1000000, 5, 0)`
      yield* sql`INSERT INTO agent_blocks (agent_id, until, blocked_by, created_at) VALUES ('Mac', 500, 'pk_1', 10)`
      yield* sql`INSERT INTO agent_blocks (agent_id, until, blocked_by, created_at) VALUES ('mac', 200, 'pk_2', 5)`
      yield* sql`INSERT INTO audit (at, kind, agent_id, data) VALUES (10, 'decision', 'Mac', '{}')`
      yield* sql`INSERT INTO frozen_branches (pr_repo, pr, repo, branch, head_sha, agent_id, frozen_at, unfreeze_asked_by, unfreeze_asked_at)
                 VALUES ('octo/hello', 1, 'octo/hello', 'feat', 'abc', 'Mac', 10, 'Mac', 12)`

      yield* lowercaseAgentIdsMigration

      const [proposal] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ agent_id: Schema.String })))(
        yield* sql`SELECT agent_id FROM proposals WHERE id = 'prop_1'`,
      )
      const [approval] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ agent_id: Schema.String, deny_key: Schema.String })))(
        yield* sql`SELECT agent_id, deny_key FROM approvals WHERE id = 'apr_1'`,
      )
      const [grantRow] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ agent_id: Schema.String, scope: Schema.String })))(
        yield* sql`SELECT agent_id, scope FROM grants WHERE id = 'gr_1'`,
      )
      const blocks = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ agent_id: Schema.String, until: Schema.Number })))(
        yield* sql`SELECT agent_id, until FROM agent_blocks`,
      )
      const [auditRow] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ agent_id: Schema.String })))(
        yield* sql`SELECT agent_id FROM audit`,
      )
      const [frozen] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ agent_id: Schema.String, unfreeze_asked_by: Schema.String })))(
        yield* sql`SELECT agent_id, unfreeze_asked_by FROM frozen_branches`,
      )
      assert.strictEqual(proposal?.agent_id, "mac")
      assert.strictEqual(approval?.agent_id, "mac")
      assert.strictEqual(
        approval?.deny_key,
        Result.getOrThrow(canonicalJson({ agentId: "mac", actions: [{ action: "pr.merge", targets: { repo: "octo/hello" } }] })),
      )
      assert.isDefined(grantRow)
      assert.strictEqual(grantRow.agent_id, "mac")
      // Signed grant scope stays untouched on disk, and still covers the lowercased agent id.
      assert.strictEqual(grantRow.scope, signedScope)
      const decodedScope = Schema.decodeUnknownSync(Schema.fromJsonString(GrantScope))(grantRow.scope)
      const basePolicy = defaultPolicy(["octo"])
      assert.isTrue(
        grantCovers(
          basePolicy,
          { id: "gr_1", scope: decodedScope, createdAt: 10, used: 0 },
          { agentId: "mac", action: { action: "label.add", targets: { repo: "octo/hello", pr: 1, label: "bug" }, unresolved: [] }, now: 20 },
        ),
      )
      assert.deepStrictEqual(blocks, [{ agent_id: "mac", until: 500 }])
      assert.strictEqual(auditRow?.agent_id, "mac")
      assert.deepStrictEqual(frozen, { agent_id: "mac", unfreeze_asked_by: "mac" })

      // A stored policy rule with a capitalized agent pattern still matches the lowercased agent id.
      const legacyPolicy: Policy = {
        ...basePolicy,
        rules: [...basePolicy.rules, { action: "label.add", repo: "octo/hello", when: { agent: "Mac" }, mode: "allow" }],
      }
      assert.strictEqual(
        evaluate(legacyPolicy, {
          agentId: "mac",
          actions: [{ action: "label.add", targets: { repo: "octo/hello", pr: 1, label: "bug" }, unresolved: [] }],
        }).mode,
        "allow",
      )
    }).pipe(Effect.provide(SqliteClient.layer({ filename: ":memory:" }))),
  )

  it.effect("0041 keeps every Web Push subscription; each row is a Web Push subscription or an APNs device, never both", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(only((id) => id < 41)) })
      yield* sql`INSERT INTO push_subscriptions (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, user_agent, muted, passkey_gone_at, lapse_noticed_at)
                 VALUES ('https://push.example/a', 'p', 'a', 's', 'pk', 1, 2, 'ua', '["proposal"]', 3, 4)`
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(only((id) => id <= 41)) })
      assert.deepStrictEqual(yield* sql`SELECT * FROM push_subscriptions`, [
        {
          endpoint: "https://push.example/a",
          p256dh: "p",
          auth: "a",
          device_key: null,
          relay_token: null,
          relay_expires_at: null,
          session_hash: "s",
          passkey_id: "pk",
          created_at: 1,
          seen_at: 2,
          user_agent: "ua",
          muted: '["proposal"]',
          passkey_gone_at: 3,
          lapse_noticed_at: 4,
        },
      ])
      const insert = (endpoint: string | null, deviceKey: string | null, relayToken: string | null) =>
        sql`INSERT INTO push_subscriptions (endpoint, p256dh, auth, device_key, relay_token, relay_expires_at, session_hash, passkey_id, created_at, seen_at)
            VALUES (${endpoint}, ${endpoint === null ? null : "p"}, ${endpoint === null ? null : "a"}, ${deviceKey}, ${relayToken}, ${relayToken === null ? null : 9}, 's', 'pk', 1, 2)`
      yield* insert(null, "BKey", "token")
      for (const refused of [insert("https://push.example/b", "BKey2", "token"), insert(null, "BKey3", null), insert(null, null, null)]) {
        assert.strictEqual((yield* Effect.flip(refused))._tag, "SqlError")
      }
      // One row per device key, as per endpoint.
      assert.strictEqual((yield* Effect.flip(insert(null, "BKey", "other")))._tag, "SqlError")
    }).pipe(Effect.provide(SqliteClient.layer({ filename: ":memory:" }))),
  )

  it.effect("0042 sets user_version 42, upgrades legacy sessions and subscriptions, and enforces staging constraints", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      yield* sql`PRAGMA foreign_keys = ON`
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(only((id) => id <= 41)) })
      yield* sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at) VALUES ('legacy_sess', 'pk1', 1, 100)`
      yield* sql`INSERT INTO push_subscriptions (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, user_agent, muted)
                 VALUES ('https://push.example/legacy', 'p', 'a', 'legacy_sess', 'pk1', 1, 2, 'ua', '["proposal"]')`
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(migrationFiles) })

      const [uv] = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ user_version: Schema.Number })))(
        yield* sql`PRAGMA user_version`,
      )
      assert.strictEqual(uv?.user_version, 42)

      // Existing staged session stays published; new sessions default to published = 0 (invisible until Tx #3a wins).
      yield* sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at) VALUES ('new_staged', 'pk1', 2, 200)`
      const sessRows = Schema.decodeUnknownSync(
        Schema.Array(Schema.Struct({ token_hash: Schema.String, published: Schema.Number })),
      )(yield* sql`SELECT token_hash, published FROM sessions ORDER BY token_hash`)
      assert.deepStrictEqual(sessRows, [
        { token_hash: "legacy_sess", published: 1 },
        { token_hash: "new_staged", published: 0 },
      ])

      // Legacy unbound subscription defaults ordinary_eligible = 0, and a staged row for the same endpoint coexists without overwriting it.
      yield* sql`INSERT INTO push_subscriptions (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, ordinary_eligible, status, staged_row_id, subscription_revision)
                 VALUES ('https://push.example/legacy', 'p2', 'a2', 'new_staged', 'pk1', 3, 3, 0, 'staged', 'staged_1', 2)`
      // A second live row for the same endpoint is still rejected.
      const dupLive = yield* Effect.flip(
        sql`INSERT INTO push_subscriptions (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, status)
            VALUES ('https://push.example/legacy', 'p3', 'a3', 'new_staged', 'pk1', 4, 4, 'active')`,
      )
      assert.strictEqual(dupLive._tag, "SqlError")

      // Partial unique index on pending_commits reserves target_scope across prepared and staged_unpublished.
      yield* sql`INSERT INTO pending_commits (commit_id, target_scope, commit_class, op_kind, payload_json, payload_sha256, passkey_id, enforcement_generation, state, created_at, expires_at)
                 VALUES ('c1', 'approval:apr_1', 'historic_decision', 'approval.finish', '{}', '00', 'pk1', 1, 'prepared', 10, 20)`
      const conflict = yield* Effect.flip(
        sql`INSERT INTO pending_commits (commit_id, target_scope, commit_class, op_kind, payload_json, payload_sha256, passkey_id, enforcement_generation, state, created_at, expires_at)
            VALUES ('c2', 'approval:apr_1', 'historic_decision', 'approval.finish', '{}', '00', 'pk1', 1, 'staged_unpublished', 11, 21)`,
      )
      assert.strictEqual(conflict._tag, "SqlError")
      yield* sql`UPDATE pending_commits SET state = 'committed' WHERE commit_id = 'c1'`
      yield* sql`INSERT INTO pending_commits (commit_id, target_scope, commit_class, op_kind, payload_json, payload_sha256, passkey_id, enforcement_generation, state, created_at, expires_at)
                 VALUES ('c2', 'approval:apr_1', 'historic_decision', 'approval.finish', '{}', '00', 'pk1', 1, 'prepared', 12, 22)`
    }).pipe(Effect.provide(SqliteClient.layer({ filename: ":memory:" }))),
  )

  it.effect("0043 ends every pending approval and the Fly and AWS authority approved before it, audited and once, and keeps the rest", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      yield* sql`PRAGMA foreign_keys = ON`
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(only((id) => id < 43)) })
      const now = 10_000_000
      const later = now + 3_600_000
      yield* TestClock.setTime(now)
      const approval = (id: string, gate: string, status: string, state: object, deadline: number | null) =>
        sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at, approved_at, signature)
            VALUES (${id}, ${gate}, 'mac', ${`fp_${id}`}, 's', ${`{"signed":"${id}"}`}, ${`req_${id}`}, ${status}, ${JSON.stringify(state)}, ${deadline}, 1,
                    ${status === "pending" ? null : 2}, ${status === "pending" ? null : `sig_${id}`})`
      const pending: typeof ApprovalState.Type = { _tag: "Pending", createdAt: 1 }
      const approved: typeof ApprovalState.Type = { _tag: "Approved", createdAt: 1, approvedAt: 2, grant: null }
      const consumed: typeof ApprovalState.Type = { _tag: "Consumed", createdAt: 1, approvedAt: 2, consumedAt: 3, grant: null }
      yield* approval("pending_github", "github", "pending", pending, later)
      yield* approval("pending_fly", "fly", "pending", pending, later)
      yield* approval("approved_aws", "aws", "approved", approved, later)
      // Its retry window closed during a restart lock, so the unlock would open it again (Q9).
      yield* approval("lapsed_fly", "fly", "approved", approved, now - 1)
      yield* approval("approved_github", "github", "approved", approved, later)
      yield* approval("consumed_fly", "fly", "consumed", consumed, null)
      const grant = (id: string, gate: string, approvalId: string, uses: number, used: number) =>
        sql`INSERT INTO grants (id, gate, approval_id, agent_id, scope, created_at, expires_at, uses, used)
            VALUES (${id}, ${gate}, ${approvalId}, 'mac', '{}', 3, ${later}, ${uses}, ${used})`
      yield* grant("spent_in_part_fly", "fly", "consumed_fly", 50, 1)
      yield* grant("used_up_fly", "fly", "consumed_fly", 1, 1)
      yield* grant("live_aws", "aws", "approved_aws", 5, 0)
      yield* grant("live_github", "github", "approved_github", 5, 0)

      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(migrationFiles) })

      const approvals = Schema.decodeUnknownSync(
        Schema.Array(
          Schema.Struct({
            id: Schema.String,
            status: Schema.String,
            deadline: Schema.NullOr(Schema.Number),
            ended_by: Schema.NullOr(Schema.String),
            state: Schema.fromJsonString(ApprovalState),
            intent: Schema.String,
            signature: Schema.NullOr(Schema.String),
          }),
        ),
      )(yield* sql`SELECT id, status, deadline, ended_by, state, intent, signature FROM approvals ORDER BY id`)
      const expiredPending: typeof ApprovalState.Type = { _tag: "Expired", createdAt: 1, expiredAt: now, reason: "upgrade" }
      const endedApproved: typeof ApprovalState.Type = { _tag: "Expired", createdAt: 1, expiredAt: now, approvedAt: 2 }
      type Row = [id: string, status: string, deadline: number | null, endedBy: string | null, state: typeof ApprovalState.Type]
      const expected: Array<Row> = [
        ["approved_aws", "expired", null, "upgrade", endedApproved],
        ["approved_github", "approved", later, null, approved],
        ["consumed_fly", "consumed", null, null, consumed],
        ["lapsed_fly", "expired", null, "upgrade", endedApproved],
        ["pending_fly", "expired", null, null, expiredPending],
        ["pending_github", "expired", null, null, expiredPending],
      ]
      assert.deepStrictEqual(
        approvals.map((row): Row => [row.id, row.status, row.deadline, row.ended_by, row.state]),
        expected,
      )
      // What the person signed stays as signed.
      for (const row of approvals) {
        assert.deepStrictEqual([row.intent, row.signature], [`{"signed":"${row.id}"}`, row.id.startsWith("pending_") ? null : `sig_${row.id}`])
      }
      const grants = Schema.decodeUnknownSync(
        Schema.Array(Schema.Struct({ id: Schema.String, revoked_at: Schema.NullOr(Schema.Number), revoke_reason: Schema.NullOr(Schema.String) })),
      )(yield* sql`SELECT id, revoked_at, revoke_reason FROM grants ORDER BY id`)
      assert.deepStrictEqual(grants, [
        { id: "live_aws", revoked_at: now, revoke_reason: "upgrade" },
        { id: "live_github", revoked_at: null, revoke_reason: null },
        { id: "spent_in_part_fly", revoked_at: now, revoke_reason: "upgrade" },
        { id: "used_up_fly", revoked_at: null, revoke_reason: null },
      ])
      const audit = Schema.decodeUnknownSync(
        Schema.Array(
          Schema.Struct({
            at: Schema.Number,
            kind: Schema.String,
            agent_id: Schema.String,
            approval_id: Schema.NullOr(Schema.String),
            grant_id: Schema.NullOr(Schema.String),
            data: Schema.String,
          }),
        ),
      )
      const records = audit(yield* sql`SELECT at, kind, agent_id, approval_id, grant_id, data FROM audit ORDER BY kind, approval_id, grant_id`)
      assert.deepStrictEqual(records, [
        { at: now, kind: "approval.end", agent_id: "mac", approval_id: "approved_aws", grant_id: null, data: '{"reason":"upgrade"}' },
        { at: now, kind: "approval.end", agent_id: "mac", approval_id: "lapsed_fly", grant_id: null, data: '{"reason":"upgrade"}' },
        { at: now, kind: "approval.expire", agent_id: "mac", approval_id: "pending_fly", grant_id: null, data: '{"reason":"upgrade","requestId":"req_pending_fly"}' },
        { at: now, kind: "approval.expire", agent_id: "mac", approval_id: "pending_github", grant_id: null, data: '{"reason":"upgrade","requestId":"req_pending_github"}' },
        { at: now, kind: "grant.revoke", agent_id: "mac", approval_id: null, grant_id: "live_aws", data: '{"reason":"upgrade"}' },
        { at: now, kind: "grant.revoke", agent_id: "mac", approval_id: null, grant_id: "spent_in_part_fly", data: '{"reason":"upgrade"}' },
      ])

      // It runs once: authority given after the upgrade stays.
      yield* approval("pending_after", "fly", "pending", pending, later)
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(migrationFiles) })
      const after = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ status: Schema.String })))(
        yield* sql`SELECT status FROM approvals WHERE id = 'pending_after'`,
      )
      assert.deepStrictEqual(after, [{ status: "pending" }])
      assert.lengthOf(yield* sql`SELECT id FROM audit`, records.length)
    }).pipe(Effect.provide(SqliteClient.layer({ filename: ":memory:" }))),
  )

  it.effect("0047 adds audit.gate and history pagination indexes", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const cols = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ name: Schema.String })))(
        yield* sql`PRAGMA table_info(audit)`,
      )
      assert.include(cols.map((c) => c.name), "gate")
      const indexes = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ name: Schema.String })))(
        yield* sql`SELECT name FROM sqlite_master WHERE type = 'index' ORDER BY name`,
      ).map((row) => row.name)
      for (const name of [
        "audit_at_id",
        "audit_agent_id",
        "audit_kind_id",
        "audit_gate_id",
        "audit_approval_id",
        "approvals_created_id",
        "approvals_gate_created",
        "approvals_agent_created",
        "grants_gate_ended",
        "grants_bundle_activation",
      ]) {
        assert.include(indexes, name)
      }
    }).pipe(Effect.provide(sqliteLayer(":memory:"))),
  )

  it.effect("0052 rebuilds grants preserving existing rows, hetzner_grant_servers FKs, and XOR check", () => {
    const dir = mkdtempSync(join(tmpdir(), "scro-0052-"))
    const file = join(dir, "scro.db")
    return Effect.gen(function* () {
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(only((id) => id < 52)) }).pipe(
        Effect.provide(SqliteClient.layer({ filename: file })),
      )
      yield* Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        yield* sql`PRAGMA foreign_keys = ON`
        yield* sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, created_at)
                   VALUES ('ap_pre', 'hetzner', 'mac', 'f', 's', '{}', 'r', 'approved', '{}', 0)`
        yield* sql`INSERT INTO grants (id, gate, approval_id, agent_id, scope, created_at, expires_at, uses, used)
                   VALUES ('g_pre', 'hetzner', 'ap_pre', 'mac', '{}', 0, 9999999999, 10, 0)`
        yield* sql`INSERT INTO hetzner_grant_servers (request_id, grant_id, approval_id, agent_id, credential_id, prefix, requested_name, authorized_at, status)
                   VALUES ('req_pre', 'g_pre', 'ap_pre', 'mac', 'hz-1', 'srv-', 'srv-1', 0, 'tracked')`
      }).pipe(Effect.provide(SqliteClient.layer({ filename: file })))

      yield* Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        const fkViolations = yield* sql`PRAGMA foreign_key_check`
        assert.lengthOf(fkViolations, 0)
        const grants = Schema.decodeUnknownSync(
          Schema.Array(
            Schema.Struct({
              id: Schema.String,
              approval_id: Schema.NullOr(Schema.String),
              bundle_activation_id: Schema.NullOr(Schema.String),
            }),
          ),
        )(yield* sql`SELECT id, approval_id, bundle_activation_id FROM grants`)
        assert.deepStrictEqual(grants, [{ id: "g_pre", approval_id: "ap_pre", bundle_activation_id: null }])
        const tracked = Schema.decodeUnknownSync(Schema.Array(Schema.Struct({ grant_id: Schema.String })))(
          yield* sql`SELECT grant_id FROM hetzner_grant_servers`,
        )
        assert.deepStrictEqual(tracked, [{ grant_id: "g_pre" }])

        // XOR CHECK: neither set fails; both set fails.
        const neither = yield* Effect.flip(
          sql`INSERT INTO grants (id, gate, approval_id, bundle_activation_id, agent_id, scope, created_at, expires_at, uses, used)
              VALUES ('g_bad1', 'github', NULL, NULL, 'mac', '{}', 0, 1, 1, 0)`,
        )
        assert.strictEqual(neither._tag, "SqlError")
        const both = yield* Effect.flip(
          sql`INSERT INTO grants (id, gate, approval_id, bundle_activation_id, agent_id, scope, created_at, expires_at, uses, used)
              VALUES ('g_bad2', 'github', 'ap_pre', 'bda_fake', 'mac', '{}', 0, 1, 1, 0)`,
        )
        assert.strictEqual(both._tag, "SqlError")
      }).pipe(Effect.provide(Layer.fresh(sqliteLayer(file))))
    }).pipe(Effect.ensuring(Effect.sync(() => rmSync(dir, { recursive: true, force: true }))))
  })

  it.effect("0055 rebuilds proposals preserving rows, adding instance_id, and accepting withdrawn status", () => {
    const dir = mkdtempSync(join(tmpdir(), "scro-0055-"))
    const file = join(dir, "scro.db")
    return Effect.gen(function* () {
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(only((id) => id < 55)) }).pipe(
        Effect.provide(SqliteClient.layer({ filename: file })),
      )
      yield* Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        yield* sql`PRAGMA foreign_keys = ON`
        yield* sql`INSERT INTO policy_versions (gate, version, policy, change, signed_by, signature, created_at)
                   VALUES ('github', 1, '{}', '{}', 'pk_1', '{}', 50)`
        yield* sql`INSERT INTO policy_versions (gate, version, policy, change, signed_by, signature, created_at)
                   VALUES ('github', 2, '{}', '{}', 'pk_1', '{}', 90)`
        yield* sql`INSERT INTO proposals (id, gate, agent_id, reason, edits, policy, base, status, created_at, notified_at)
                   VALUES ('prop_old', 'github', 'laptop', 'old reason', '[]', '{}', 1, 'open', 100, 100)`
        yield* sql`INSERT INTO proposals (id, gate, agent_id, reason, edits, policy, base, status, version, created_at, closed_at, applied_edits, notified_at)
                   VALUES ('prop_applied', 'github', 'laptop', 'applied reason', '[]', '{}', 1, 'applied', 2, 80, 90, '[0]', 80)`
      }).pipe(Effect.provide(SqliteClient.layer({ filename: file })))

      yield* Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        const fkViolations = yield* sql`PRAGMA foreign_key_check`
        assert.lengthOf(fkViolations, 0)
        const existing = Schema.decodeUnknownSync(
          Schema.Array(
            Schema.Struct({
              id: Schema.String,
              instance_id: Schema.NullOr(Schema.String),
              status: Schema.String,
              base: Schema.NullOr(Schema.Int),
              version: Schema.NullOr(Schema.Int),
            }),
          ),
        )(yield* sql`SELECT id, instance_id, status, base, version FROM proposals ORDER BY id`)
        assert.deepStrictEqual(existing, [
          { id: "prop_applied", instance_id: null, status: "applied", base: 1, version: 2 },
          { id: "prop_old", instance_id: null, status: "open", base: 1, version: null },
        ])

        yield* sql`INSERT INTO proposals (id, gate, agent_id, instance_id, reason, edits, policy, base, status, created_at, closed_at)
                   VALUES ('prop_w', 'aws', 'ci', 'jwt:ci:run-1', 'superseded', '[]', '{}', NULL, 'withdrawn', 200, 250)`
        const badFk = yield* Effect.flip(
          sql`INSERT INTO proposals (id, gate, agent_id, instance_id, reason, edits, policy, base, status, created_at)
              VALUES ('prop_orphan', 'github', 'ci', NULL, 'orphan', '[]', '{}', 99, 'open', 200)`,
        )
        assert.strictEqual(badFk._tag, "SqlError")
        const missingClosed = yield* Effect.flip(
          sql`INSERT INTO proposals (id, gate, agent_id, instance_id, reason, edits, policy, base, status, created_at, closed_at)
              VALUES ('prop_bad', 'aws', 'ci', NULL, 'bad', '[]', '{}', NULL, 'withdrawn', 200, NULL)`,
        )
        assert.strictEqual(missingClosed._tag, "SqlError")
      }).pipe(Effect.provide(Layer.fresh(sqliteLayer(file))))
    }).pipe(Effect.ensuring(Effect.sync(() => rmSync(dir, { recursive: true, force: true }))))
  })

  it.effect("0063 migrates person_settings, remembered_picks, sessions, and approvals with owner/default defaults and approval_signatures uniqueness", () => {
    const dir = mkdtempSync(join(tmpdir(), "scro-0063-"))
    const file = join(dir, "scro.db")
    return Effect.gen(function* () {
      yield* SqliteMigrator.run({ loader: SqliteMigrator.fromGlob(only((id) => id < 63)) }).pipe(
        Effect.provide(SqliteClient.layer({ filename: file })),
      )
      yield* Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        yield* sql`INSERT INTO person_settings (id, after_decision, skip_approval_done, agent_note_max_chars, default_reply_timeout_seconds, org_max_reply_timeout_seconds)
                   VALUES (1, 'list', 1, 800, 60, 240)`
        yield* sql`INSERT INTO remembered_picks (gate, agent_id, kind, grant_id, signed_at)
                   VALUES ('github', 'laptop', 'k1', 'gr_1', 1234)`
        yield* sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at, published)
                   VALUES ('tok_legacy', 'pk_1', 100, 200, 1)`
        yield* sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, created_at)
                   VALUES ('apr_legacy', 'github', 'laptop', 'fp', 's', '{}', 'req', 'pending', '{}', 100)`
      }).pipe(Effect.provide(SqliteClient.layer({ filename: file })))

      yield* Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        const settings = yield* sql`SELECT principal_id, after_decision, skip_approval_done, agent_note_max_chars, default_reply_timeout_seconds, org_max_reply_timeout_seconds FROM person_settings`
        assert.deepStrictEqual(settings, [
          {
            principal_id: "owner",
            after_decision: "list",
            skip_approval_done: 1,
            agent_note_max_chars: 800,
            default_reply_timeout_seconds: 60,
            org_max_reply_timeout_seconds: 240,
          },
        ])
        const picks = yield* sql`SELECT principal_id, gate, agent_id, kind, grant_id, signed_at FROM remembered_picks`
        assert.deepStrictEqual(picks, [
          { principal_id: "owner", gate: "github", agent_id: "laptop", kind: "k1", grant_id: "gr_1", signed_at: 1234 },
        ])
        const sess = yield* sql`SELECT token_hash, principal_id FROM sessions`
        assert.deepStrictEqual(sess, [{ token_hash: "tok_legacy", principal_id: "owner" }])
        const appr = yield* sql`SELECT id, workspace_id, actor_json FROM approvals`
        assert.deepStrictEqual(appr, [{ id: "apr_legacy", workspace_id: "default", actor_json: null }])

        // approval_signatures enforces UNIQUE(target_kind, target_id, principal_id).
        yield* sql`INSERT INTO approval_signatures (id, target_kind, target_id, principal_id, passkey_id, challenge_digest, signature_json, signed_at)
                   VALUES ('sig_1', 'approval', 'apr_legacy', 'alice', 'pk_a', 'aa', '{}', 100)`
        const dup = yield* Effect.flip(
          sql`INSERT INTO approval_signatures (id, target_kind, target_id, principal_id, passkey_id, challenge_digest, signature_json, signed_at)
              VALUES ('sig_2', 'approval', 'apr_legacy', 'alice', 'pk_a2', 'bb', '{}', 101)`,
        )
        assert.strictEqual(dup._tag, "SqlError")
        yield* sql`INSERT INTO approval_signatures (id, target_kind, target_id, principal_id, passkey_id, challenge_digest, signature_json, signed_at)
                   VALUES ('sig_3', 'approval', 'apr_legacy', 'bob', 'pk_b', 'aa', '{}', 102)`
      }).pipe(Effect.provide(Layer.fresh(sqliteLayer(file))))
    }).pipe(Effect.ensuring(Effect.sync(() => rmSync(dir, { recursive: true, force: true }))))
  })
})
