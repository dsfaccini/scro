import { readFileSync } from "node:fs"
import { resolve } from "node:path"
import { assert, describe, it } from "vitest"
import { Effect, Schema } from "effect"
import { Hex } from "effect/encoding"
import {
  ActionV1,
  actionDigestFromAction,
  actionPermitHash,
  actionRequestCommitment,
  canonicalActionV1Bytes,
  hasDuplicateJsonKeys,
  maxCanonicalActionBytes,
} from "@scro/core"
import { classifyPgActionV1, evaluatePgAction, pgCredentialChoice, PgOperationPin, PgPolicy, PgRule } from "@scro/core/pg"

const VectorSchema = Schema.Struct({
  seam_secret: Schema.String,
  policy_version: Schema.Int,
  action: ActionV1,
  expected_action_digest: Schema.String,
  expected_request_commitment: Schema.String,
  expected_permit_hash: Schema.String,
})

describe("action.v1 and pg gate", () => {
  it("matches shared cross-language vectors in proxy/docs/testdata/action_v1.json", async () => {
    const vectorPath = resolve(import.meta.dirname, "../../../../../../proxy/docs/testdata/action_v1.json")
    const raw = readFileSync(vectorPath, "utf8")
    const vec = Schema.decodeUnknownSync(VectorSchema)(JSON.parse(raw))

    const digest = await Effect.runPromise(actionDigestFromAction(vec.action))
    assert.strictEqual(Hex.encode(digest), vec.expected_action_digest)

    const commitment = await Effect.runPromise(actionRequestCommitment(vec.seam_secret, digest))
    assert.strictEqual(commitment, vec.expected_request_commitment)

    const permit = await Effect.runPromise(
      actionPermitHash(
        vec.action.operation.action_id,
        vec.action.operation.credential_id,
        vec.action.operation.credential_stamp,
        vec.policy_version,
        vec.expected_request_commitment,
      ),
    )
    assert.strictEqual(permit, vec.expected_permit_hash)
  })

  it("rejects duplicate JSON keys and oversized canonical actions", () => {
    assert.isTrue(hasDuplicateJsonKeys('{"a":1,"a":2}'))
    assert.isTrue(hasDuplicateJsonKeys('{"outer":{"k":1,"k":2}}'))
    assert.isFalse(hasDuplicateJsonKeys('{"outer":{"k1":1,"k2":2}}'))

    const vectorPath = resolve(import.meta.dirname, "../../../../../../proxy/docs/testdata/action_v1.json")
    const vec = Schema.decodeUnknownSync(VectorSchema)(JSON.parse(readFileSync(vectorPath, "utf8")))
    const oversized: ActionV1 = {
      ...vec.action,
      operation: {
        ...vec.action.operation,
        display_effect: "x".repeat(maxCanonicalActionBytes),
      },
    }
    const res = canonicalActionV1Bytes(oversized)
    assert.strictEqual(res._tag, "Failure")
  })

  it("enforces pg.mutation standing-allow floor and whole-version contract pinning", () => {
    const badOp = Schema.decodeUnknownOption(PgOperationPin)({
      operationId: "item.retry",
      kind: "mutation",
      opSha256: "3".repeat(64),
      sqlRevision: "2026-12-22.1",
      expectedObjectSha256: "4".repeat(64),
      mode: "allow",
    })
    assert.strictEqual(badOp._tag, "None")

    const badRule = Schema.decodeUnknownOption(PgRule)({
      action: "pg.mutation",
      mode: "allow",
    })
    assert.strictEqual(badRule._tag, "None")

    const policy = Schema.decodeUnknownSync(PgPolicy)({
      targets: [
        {
          targetId: "sample-prod",
          targetRevision: 1,
          environment: "production",
          endpointHostPortDb: "db.internal.example:5432/appdb",
          tlsCaSha256: "1".repeat(64),
          readCredentialId: "pg-sample-reader",
          readDbUser: "scro_reader",
          execCredentialId: "pg-sample-exec",
          execDbUser: "scro_exec",
          contractSha256: "2".repeat(64),
          operations: [
            {
              operationId: "item.retry",
              kind: "mutation",
              opSha256: "3".repeat(64),
              sqlRevision: "2026-12-22.1",
              expectedObjectSha256: "4".repeat(64),
              mode: "ask",
            },
          ],
        },
      ],
      rules: [],
      grantCaps: [],
    })

    const vectorPath = resolve(import.meta.dirname, "../../../../../../proxy/docs/testdata/action_v1.json")
    const vec = Schema.decodeUnknownSync(VectorSchema)(JSON.parse(readFileSync(vectorPath, "utf8")))
    const call = classifyPgActionV1(vec.action)
    assert.strictEqual(evaluatePgAction(policy, call).mode, "ask")

    const drifted = classifyPgActionV1({
      ...vec.action,
      state: { ...vec.action.state, expected_object_sha256: "9".repeat(64) },
    })
    const driftRes = evaluatePgAction(policy, drifted)
    assert.strictEqual(driftRes.mode, "deny")
    assert.strictEqual(driftRes.reason, "contract_drift")

    assert.deepStrictEqual(pgCredentialChoice(["pg-sample-exec"]), { _tag: "Chosen", credential: { id: "pg-sample-exec" } })
    assert.strictEqual(pgCredentialChoice(["pg-sample-reader", "pg-sample-exec"])._tag, "Refused")

    const wrongCred = classifyPgActionV1({
      ...vec.action,
      operation: { ...vec.action.operation, credential_id: "pg-other-exec" },
    })
    const wrongCredRes = evaluatePgAction(policy, wrongCred)
    assert.strictEqual(wrongCredRes.mode, "deny")
    assert.strictEqual(wrongCredRes.reason, "contract_drift")
  })
})
