import { assert, describe, it } from "@effect/vitest"
import { Capability, effectiveRoles, hasAuthority, type PrincipalRole } from "@scro/core"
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
  it("preserves exact solo/legacy semantics when roles are omitted and enforces kind as a hard ceiling", () => {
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
      // Hard ceiling: even explicit roles: ["owner"] cannot bypass approves only.
      assert.strictEqual(
        hasAuthority({ kind: "approves only", roles: ["owner"] }, cap),
        expectedApprovesOnly.has(cap),
        `approves only + owner role capability ${cap}`,
      )
    }
    // Missing kind fails closed even when roles: ["owner"] is supplied.
    for (const cap of allCapabilities) {
      assert.isFalse(hasAuthority({}, cap), `empty principal should fail closed for ${cap}`)
      assert.isFalse(hasAuthority({ roles: ["owner"] }, cap), `missing kind should fail closed for ${cap}`)
    }
    // effectiveRoles defaults approves only to ["approver"] and unlocks to ["owner"].
    assert.deepStrictEqual(effectiveRoles(undefined, "approves only"), ["approver"])
    assert.deepStrictEqual(effectiveRoles(undefined, "unlocks"), ["owner"])
    assert.deepStrictEqual(effectiveRoles(undefined), ["approver"])
    assert.deepStrictEqual(effectiveRoles(["developer"], "unlocks"), ["developer"])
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

  it("grants nothing for an explicit empty role list, whatever the passkey's kind", () => {
    for (const kind of ["unlocks", "approves only"] as const) {
      for (const cap of allCapabilities) {
        assert.isFalse(hasAuthority({ kind, roles: [] }, cap), `${kind} with no roles should fail closed for ${cap}`)
      }
      assert.deepStrictEqual(effectiveRoles([], kind), [])
    }
  })

  it.effect("returns VaultError unlocks_required when denied and succeeds when authorized", () =>
    Effect.gen(function* () {
      const deniedEmpty = yield* Effect.flip(
        requireAuthority(baseSigner({ kind: "unlocks", roles: [] }), "policy.sign", { gate: "github" }, "Signing a policy"),
      )
      assert.strictEqual(deniedEmpty.code, "unlocks_required")
      assert.include(deniedEmpty.message, "requires authority for policy.sign")

      const ok = yield* requireAuthority(baseSigner({ kind: "unlocks" }), "policy.sign", { gate: "github" }, "Signing a policy")
      assert.strictEqual(ok.credentialId, "cred_1")

      const deniedLegacy = yield* Effect.flip(
        requireAuthority(baseSigner({ kind: "approves only" }), "policy.sign", { gate: "github" }, "Signing a policy"),
      )
      assert.strictEqual(deniedLegacy.code, "unlocks_required")
      assert.include(deniedLegacy.message, "requires a passkey that unlocks the vault.")

      const deniedEscalated = yield* Effect.flip(
        requireAuthority(
          baseSigner({ kind: "approves only", roles: ["owner"] }),
          "vault.admin",
          undefined,
          "Administering vault",
        ),
      )
      assert.strictEqual(deniedEscalated.code, "unlocks_required")
      assert.include(deniedEscalated.message, "requires a passkey that unlocks the vault.")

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
  it.effect("persists one proof per (target_kind, target_id, principal_id), allows idempotent retry, and rejects conflicts", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const challenge = sha256("canonical-change")
      const otherChallenge = sha256("different-change")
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
      // Idempotent retry with identical challenge_digest succeeds without overwriting original row.
      yield* recordApprovalSignature({
        targetKind: "approval",
        targetId: "apr_1",
        signer: baseSigner({ credentialId: "pk_alice_2", principalId: "alice" }),
        challenge,
        signatureJson: '{"sig":"a2"}',
        signedAt: 102,
      })
      // Conflicting challenge_digest for the same principal fails with ApprovalSignatureConflictError.
      const conflict = yield* Effect.flip(
        recordApprovalSignature({
          targetKind: "approval",
          targetId: "apr_1",
          signer: baseSigner({ credentialId: "pk_alice_2", principalId: "alice" }),
          challenge: otherChallenge,
          signatureJson: '{"sig":"a3"}',
          signedAt: 103,
        }),
      )
      assert.strictEqual(conflict._tag, "ApprovalSignatureConflictError")
      // Legacy signer without principalId defaults to "owner".
      yield* recordApprovalSignature({
        targetKind: "policy_version",
        targetId: "github:v1",
        signer: baseSigner({ credentialId: "pk_owner" }),
        challenge,
        signatureJson: '{"sig":"o1"}',
        signedAt: 104,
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
          passkey_id: "pk_alice",
          challenge_digest: Buffer.from(challenge).toString("hex"),
          signature_json: '{"sig":"a1"}',
          signed_at: 100,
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
          signed_at: 104,
        },
      ])
    }).pipe(Effect.provide(sqliteLayer(":memory:"))),
  )
})
