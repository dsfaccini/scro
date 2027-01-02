/**
 * Shared `action.v1` non-HTTP seam schema, strict duplicate-key check,
 * length-prefixed commitment (`action_digest` / `request_commitment`), and
 * `permit_hash` matching `proxy/internal/gate/action_v1.go` and
 * `proxy/docs/testdata/action_v1.json`.
 */
import { Effect, Result, Schema } from "effect"
import { Hex } from "effect/encoding"
import { hmacSha256, sameDigest, sha256, utf8 } from "./digest"
import { canonicalJson } from "./intent"

export const actionV1Schema = "action.v1"
export const actionV1DecisionSchema = "action.v1.decision"
export const actionV1OutcomeSchema = "action.v1.outcome"
export const maxCanonicalActionBytes = 64 * 1024

const actionCommitmentDomain = "scro/action.v1/commitment\x00"
const actionCommitmentKeyDomain = "scro/v1/action-commitment-key"
const actionPermitDomain = "scro/action.v1/permit\x00"

const Sha256HexSchema = Schema.String.check(Schema.isPattern(/^[0-9a-f]{64}$/))
const NonEmptyText = Schema.String.check(Schema.isMinLength(1))

export const ActionIdentity = Schema.Struct({
  tenant_id: NonEmptyText,
  tenant_label: NonEmptyText,
  agent_id: NonEmptyText,
  token_id: NonEmptyText,
  instance_id: Schema.optionalKey(Schema.String),
  session_generation: Schema.Int,
  display_hint: Schema.optionalKey(Schema.String),
  agent_addr: Schema.String,
  origin_tool: NonEmptyText,
  target_id: NonEmptyText,
  target_revision: Schema.Int,
  environment: NonEmptyText,
  endpoint_host_port_db: NonEmptyText,
  protocol: NonEmptyText,
  dialect_version: NonEmptyText,
  adapter_revision: NonEmptyText,
})
export type ActionIdentity = typeof ActionIdentity.Type

export const ActionLimits = Schema.Struct({
  max_rows: Schema.Int,
  max_bytes: Schema.Int,
  timeout_ms: Schema.Int,
})
export type ActionLimits = typeof ActionLimits.Type

export const ActionOperation = Schema.Struct({
  request_id: NonEmptyText,
  action_id: NonEmptyText,
  sequence: Schema.Int,
  kind: Schema.Literals(["read", "mutation"]),
  operation_id: NonEmptyText,
  mcp_tool_name: NonEmptyText,
  resource_type: NonEmptyText,
  resource_id: Schema.String,
  arg_types: Schema.Record(Schema.String, Schema.String),
  display_args: Schema.Record(Schema.String, Schema.Unknown),
  display_effect: NonEmptyText,
  requested_role: Schema.Literals(["read", "exec"]),
  credential_id: NonEmptyText,
  credential_stamp: NonEmptyText,
  output_schema_sha256: Sha256HexSchema,
  limits: ActionLimits,
})
export type ActionOperation = typeof ActionOperation.Type

export const ActionState = Schema.Struct({
  connection_epoch: Schema.Int,
  contract_sha256: Sha256HexSchema,
  op_sha256: Sha256HexSchema,
  sql_revision: NonEmptyText,
  expected_object_sha256: Sha256HexSchema,
  tls_ca_sha256: Sha256HexSchema,
  expected_revision: Schema.optionalKey(Schema.String),
  idempotency_key_sha256: Schema.optionalKey(Sha256HexSchema),
  request_commitment: Sha256HexSchema,
})
export type ActionState = typeof ActionState.Type

export const ActionAuthority = Schema.Struct({
  issued_at_ms: Schema.Int,
  deadline_at_ms: Schema.Int,
  grant_mode: Schema.Literals(["single_use_only", "policy_or_grant"]),
})
export type ActionAuthority = typeof ActionAuthority.Type

/** 32 bytes, base64url without padding. */
const Nonce32 = Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/))

export const ActionV1 = Schema.Struct({
  schema: Schema.Literal(actionV1Schema),
  /** The gate that decides; absent for `pg`. */
  gate: Schema.optionalKey(Schema.Literal("ssh")),
  identity: ActionIdentity,
  operation: ActionOperation,
  state: ActionState,
  authority: ActionAuthority,
  /** The nonce the person's passkey signs for an SSH login, which the proxy process minted and checks. */
  ssh_nonce: Schema.optionalKey(Nonce32),
  /** The grants whose assertion the proxy process verified and still holds: an SSH login may use no other. */
  proxy_verified_grant_ids: Schema.optionalKey(Schema.Array(NonEmptyText).check(Schema.isMaxLength(1024))),
  /** The command the client's machine reports, unverified: shown while the login waits, and never stored, signed or hashed. */
  peer_hint: Schema.optionalKey(Schema.String),
})
export type ActionV1 = typeof ActionV1.Type

/** The person's assertion over an SSH login, which the proxy process verifies itself. */
export const ActionProof = Schema.Struct({
  intent_text: NonEmptyText,
  grant_text: NonEmptyText,
  assertion: Schema.Json,
})
export type ActionProof = typeof ActionProof.Type

export const ActionV1Decision = Schema.Struct({
  schema: Schema.Literal(actionV1DecisionSchema),
  decision: Schema.Literals(["allow", "deny"]),
  action_id: NonEmptyText,
  request_id: NonEmptyText,
  credential_id: Schema.optionalKey(Schema.String),
  credential_stamp: Schema.optionalKey(Schema.String),
  policy_version: Schema.optionalKey(Schema.Int),
  approval_id: Schema.optionalKey(Schema.String),
  grant_id: Schema.optionalKey(Schema.String),
  dispatch_deadline_ms: Schema.optionalKey(Schema.Int),
  permit_hash: Schema.optionalKey(Sha256HexSchema),
  status: Schema.optionalKey(Schema.Int),
  reason: Schema.optionalKey(Schema.String),
  message: Schema.optionalKey(Schema.String),
  pending_approval: Schema.optionalKey(Schema.Boolean),
  approval_url: Schema.optionalKey(Schema.String),
  proof: Schema.optionalKey(ActionProof),
})
export type ActionV1Decision = typeof ActionV1Decision.Type

export const ActionOutcomeState = Schema.Literals([
  "succeeded",
  "succeeded_reconciled",
  "conflict",
  "refused_pre_exec",
  "failed_safe",
  "outcome_unknown",
])
export type ActionOutcomeState = typeof ActionOutcomeState.Type

export const ActionOutcomeReport = Schema.Struct({
  schema: Schema.Literal(actionV1OutcomeSchema),
  action_id: NonEmptyText,
  request_id: NonEmptyText,
  state: ActionOutcomeState,
  row_count: Schema.optionalKey(Schema.Int),
  result_bytes: Schema.optionalKey(Schema.Int),
  duration_ms: Schema.Int,
  refusal_reason: Schema.optionalKey(Schema.String),
})
export type ActionOutcomeReport = typeof ActionOutcomeReport.Type

/**
 * Rejects duplicate object keys at any depth in raw JSON text.
 */
export const hasDuplicateJsonKeys = (text: string): boolean => {
  let i = 0
  const n = text.length
  const skipWs = () => {
    while (i < n) {
      const ch = text.charCodeAt(i)
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) i++
      else break
    }
  }
  const readString = (): string | null => {
    if (text[i] !== '"') return null
    const start = i
    i++
    while (i < n) {
      const ch = text[i]
      if (ch === "\\") {
        i += 2
        continue
      }
      if (ch === '"') {
        i++
        try {
          const parsed: unknown = JSON.parse(text.slice(start, i))
          return typeof parsed === "string" ? parsed : null
        } catch {
          return null
        }
      }
      i++
    }
    return null
  }
  const scanValue = (depth: number): boolean => {
    if (depth > 32) return true
    skipWs()
    const ch = text[i]
    if (ch === "{") {
      i++
      skipWs()
      const keys = new Set<string>()
      if (text[i] === "}") {
        i++
        return false
      }
      while (i < n) {
        skipWs()
        const key = readString()
        if (key === null) return true
        if (keys.has(key)) return true
        keys.add(key)
        skipWs()
        if (text[i] !== ":") return true
        i++
        if (scanValue(depth + 1)) return true
        skipWs()
        if (text[i] === ",") {
          i++
          continue
        }
        if (text[i] === "}") {
          i++
          return false
        }
        return true
      }
      return true
    }
    if (ch === "[") {
      i++
      skipWs()
      if (text[i] === "]") {
        i++
        return false
      }
      while (i < n) {
        if (scanValue(depth + 1)) return true
        skipWs()
        if (text[i] === ",") {
          i++
          continue
        }
        if (text[i] === "]") {
          i++
          return false
        }
        return true
      }
      return true
    }
    if (ch === '"') return readString() === null
    if (text.startsWith("true", i)) {
      i += 4
      return false
    }
    if (text.startsWith("false", i)) {
      i += 5
      return false
    }
    if (text.startsWith("null", i)) {
      i += 4
      return false
    }
    const rest = text.slice(i)
    const m = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(rest)
    if (m === null) return true
    i += m[0].length
    return false
  }
  const dup = scanValue(0)
  skipWs()
  return dup || i !== n
}

const u32be = (n: number): Uint8Array =>
  new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff])

const appendLP = (chunks: Array<Uint8Array>, value: string) => {
  const bytes = utf8(value)
  chunks.push(u32be(bytes.byteLength), bytes)
}

const concatBytes = (chunks: ReadonlyArray<Uint8Array>): Uint8Array => {
  let total = 0
  for (const c of chunks) total += c.byteLength
  const out = new Uint8Array(total)
  let offset = 0
  for (const c of chunks) {
    out.set(c, offset)
    offset += c.byteLength
  }
  return out
}

export interface ActionCommitmentFields {
  readonly tenant_id: string
  readonly agent_id: string
  readonly instance_id: string
  readonly target_id: string
  readonly target_revision: number
  readonly endpoint_host_port_db: string
  readonly tls_ca_sha256: string
  readonly operation_id: string
  readonly kind: string
  readonly requested_role: string
  readonly credential_id: string
  readonly credential_stamp: string
  readonly contract_sha256: string
  readonly op_sha256: string
  readonly sql_revision: string
  readonly expected_object_sha256: string
  readonly expected_revision: string
  readonly idempotency_key_sha256: string
  readonly canonical_params_json: string
}

export const actionDigestBytes = (f: ActionCommitmentFields): Effect.Effect<Uint8Array> => {
  const chunks: Array<Uint8Array> = [utf8(actionCommitmentDomain)]
  appendLP(chunks, f.tenant_id)
  appendLP(chunks, f.agent_id)
  appendLP(chunks, f.instance_id)
  appendLP(chunks, f.target_id)
  appendLP(chunks, String(f.target_revision))
  appendLP(chunks, f.endpoint_host_port_db)
  appendLP(chunks, f.tls_ca_sha256)
  appendLP(chunks, f.operation_id)
  appendLP(chunks, f.kind)
  appendLP(chunks, f.requested_role)
  appendLP(chunks, f.credential_id)
  appendLP(chunks, f.credential_stamp)
  appendLP(chunks, f.contract_sha256)
  appendLP(chunks, f.op_sha256)
  appendLP(chunks, f.sql_revision)
  appendLP(chunks, f.expected_object_sha256)
  appendLP(chunks, f.expected_revision)
  appendLP(chunks, f.idempotency_key_sha256)
  appendLP(chunks, f.canonical_params_json)
  return sha256(concatBytes(chunks))
}

export const actionDigestFromAction = (action: ActionV1): Effect.Effect<Uint8Array, Error> =>
  Effect.gen(function* () {
    const canonParams = canonicalJson(action.operation.display_args)
    if (Result.isFailure(canonParams)) {
      return yield* Effect.fail(new Error(`cannot canonicalize display_args: ${canonParams.failure.message}`))
    }
    return yield* actionDigestBytes({
      tenant_id: action.identity.tenant_id,
      agent_id: action.identity.agent_id,
      instance_id: action.identity.instance_id ?? "",
      target_id: action.identity.target_id,
      target_revision: action.identity.target_revision,
      endpoint_host_port_db: action.identity.endpoint_host_port_db,
      tls_ca_sha256: action.state.tls_ca_sha256,
      operation_id: action.operation.operation_id,
      kind: action.operation.kind,
      requested_role: action.operation.requested_role,
      credential_id: action.operation.credential_id,
      credential_stamp: action.operation.credential_stamp,
      contract_sha256: action.state.contract_sha256,
      op_sha256: action.state.op_sha256,
      sql_revision: action.state.sql_revision,
      expected_object_sha256: action.state.expected_object_sha256,
      expected_revision: action.state.expected_revision ?? "",
      idempotency_key_sha256: action.state.idempotency_key_sha256 ?? "",
      canonical_params_json: canonParams.success,
    })
  })

export const actionRequestCommitment = (seamSecret: string, digest: Uint8Array): Effect.Effect<string> =>
  Effect.gen(function* () {
    const key = yield* hmacSha256(utf8(seamSecret), utf8(actionCommitmentKeyDomain))
    const mac = yield* hmacSha256(key, digest)
    return Hex.encode(mac)
  })

export const actionPermitHash = (
  actionId: string,
  credentialId: string,
  credentialStamp: string,
  policyVersion: number,
  requestCommitment: string,
): Effect.Effect<string> => {
  const chunks: Array<Uint8Array> = [utf8(actionPermitDomain)]
  appendLP(chunks, actionId)
  appendLP(chunks, credentialId)
  appendLP(chunks, credentialStamp)
  appendLP(chunks, String(policyVersion))
  appendLP(chunks, requestCommitment)
  return sha256(concatBytes(chunks)).pipe(Effect.map(Hex.encode))
}

export const verifyActionCommitment = (seamSecret: string, action: ActionV1): Effect.Effect<boolean> =>
  Effect.gen(function* () {
    const digest = yield* actionDigestFromAction(action)
    const want = yield* actionRequestCommitment(seamSecret, digest)
    return sameDigest(want, action.state.request_commitment)
  }).pipe(Effect.orElseSucceed(() => false))

export const canonicalActionV1Bytes = (action: ActionV1): Result.Result<Uint8Array, string> => {
  const canon = canonicalJson(action)
  if (Result.isFailure(canon)) return Result.fail(canon.failure.message)
  const bytes = utf8(canon.success)
  if (bytes.byteLength > maxCanonicalActionBytes) {
    return Result.fail(`canonical action.v1 exceeds ${maxCanonicalActionBytes} bytes`)
  }
  return Result.succeed(bytes)
}
