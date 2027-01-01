import { assert, describe, it } from "@effect/vitest"
import { Capability, hasAuthority, type PrincipalRole } from "@scro/core"
import { Effect } from "effect"
import { SqlClient } from "effect/sql"
import type { Signer } from "../assertion"
import { sha256 } from "../crypto"
import { sqliteLayer } from "../db/sqlite"
import { recordApprovalSignature, requireAuthority } from "./verify"

const baseSigner = (overrides: Partial<Signer> = {}): Signer => ({
  credentialId: "cred_1",
  publicKey: "pk_1",
  alg: -7,
  kind: "unlocks",
  ...overrides,
})

const allCapabilities: ReadonlyArray<typeof Capability.Type> = [
  "approval.decide",
  "policy.sign",
  "bundle.template",
  "bundle.activate",
  "grant.revoke",
  "agent.block",
  "audit.export",
  "vault.admin",
]

describe("requireAuthority and hasAuthority", () => {
  it("preserves exact solo/legacy semantics when roles are omitted", () => {
    for (const cap of allCapabilities) {
      assert.isTrue(hasAuthority({ kind: "unlocks" }, cap), `unlocks should allow ${cap}`)
    }
    const expectedApprovesOnly = new Set(["approval.decide", "bundle.activate", "grant.revoke", "agent.block"])
    for (const cap of allCapabilities) {
      assert.strictEqual(
        hasAuthority({ kind: "approves only" }, cap),
        expectedApprovesOnly.has(cap),
        `approves only capability ${cap}`,
      )
    }
    // Missing kind and roles fails closed.
    for (const cap of allCapabilities) {
      assert.isFalse(hasAuthority({}, cap), `empty principal should fail closed for ${cap}`)
    }
  })

  it("enforces explicit least-privilege roles even when passkey kind is unlocks", () => {
    const cases: ReadonlyArray<readonly [PrincipalRole, ReadonlyArray<typeof Capability.Type>]> = [
      ["owner", allCapabilities],
      ["org_admin", ["vault.admin", "agent.block", "grant.revoke"]],
      ["security_owner", ["policy.sign", "bundle.template", "audit.export", "grant.revoke", "agent.block"]],
      ["approver", ["approval.decide", "bundle.activate", "grant.revoke", "agent.block"]],
      ["developer", ["approval.decide"]],
      ["auditor", ["audit.export"]],
    ]
    for (const [role, allowed] of cases) {
      const allowedSet = new Set(allowed)
      for (const cap of allCapabilities) {
        assert.strictEqual(
          hasAuthority({ kind: "unlocks", roles: [role] }, cap),
          allowedSet.has(cap),
          `role=${role} cap=${cap}`,
        )
      }
    }
  })

  it.effect("returns VaultError unlocks_required when denied and succeeds when authorized", () =>
    Effect.gen(function* () {
      const ok = yield* requireAuthority(baseSigner({ kind: "unlocks" }), "policy.sign", { gate: "github" }, "Signing a policy")
      assert.strictEqual(ok.credentialId, "cred_1")

      const deniedLegacy = yield* Effect.flip(
        requireAuthority(baseSigner({ kind: "approves only" }), "policy.sign", { gate: "github" }, "Signing a policy"),
      )
      assert.strictEqual(deniedLegacy.code, "unlocks_required")
      assert.include(deniedLegacy.message, "requires a passkey that unlocks the vault.")

      const deniedRole = yield* Effect.flip(
        requireAuthority(
          baseSigner({ kind: "unlocks", roles: ["auditor"] }),
          "approval.decide",
          { gate: "github" },
          "Approving this request",
        ),
      )
      assert.strictEqual(deniedRole.code, "unlocks_required")
      assert.include(deniedRole.message, "approval.decide")
    }),
  )
})

describe("recordApprovalSignature (ApprovalProofSet)", () => {
  it.effect("persists one proof per (target_kind, target_id, principal_id) and supports multiple co-signers", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const challenge = sha256("canonical-change")
      yield* recordApprovalSignature({
        targetKind: "approval",
        targetId: "apr_1",
        signer: baseSigner({ credentialId: "pk_alice", principalId: "alice" }),
        challenge,
        signatureJson: '{"sig":"a1"}',
        signedAt: 100,
      })
      yield* recordApprovalSignature({
        targetKind: "approval",
        targetId: "apr_1",
        signer: baseSigner({ credentialId: "pk_bob", principalId: "bob" }),
        challenge,
        signatureJson: '{"sig":"b1"}',
        signedAt: 101,
      })
      // Re-signing by the same principal replaces its row instead of duplicating.
      yield* recordApprovalSignature({
        targetKind: "approval",
        targetId: "apr_1",
        signer: baseSigner({ credentialId: "pk_alice_2", principalId: "alice" }),
        challenge,
        signatureJson: '{"sig":"a2"}',
        signedAt: 102,
      })
      // Legacy signer without principalId defaults to "owner".
      yield* recordApprovalSignature({
        targetKind: "policy_version",
        targetId: "github:v1",
        signer: baseSigner({ credentialId: "pk_owner" }),
        challenge,
        signatureJson: '{"sig":"o1"}',
        signedAt: 103,
      })
      const rows = yield* sql`
        SELECT target_kind, target_id, principal_id, passkey_id, challenge_digest, signature_json, signed_at
        FROM approval_signatures
        ORDER BY target_kind, target_id, principal_id
      `
      assert.deepStrictEqual(rows, [
        {
          target_kind: "approval",
          target_id: "apr_1",
          principal_id: "alice",
          passkey_id: "pk_alice_2",
          challenge_digest: Buffer.from(challenge).toString("hex"),
          signature_json: '{"sig":"a2"}',
          signed_at: 102,
        },
        {
          target_kind: "approval",
          target_id: "apr_1",
          principal_id: "bob",
          passkey_id: "pk_bob",
          challenge_digest: Buffer.from(challenge).toString("hex"),
          signature_json: '{"sig":"b1"}',
          signed_at: 101,
        },
        {
          target_kind: "policy_version",
          target_id: "github:v1",
          principal_id: "owner",
          passkey_id: "pk_owner",
          challenge_digest: Buffer.from(challenge).toString("hex"),
          signature_json: '{"sig":"o1"}',
          signed_at: 103,
        },
      ])
    }).pipe(Effect.provide(sqliteLayer(":memory:"))),
  )
})
