/**
 * The approval lifecycle (D27):
 *
 * ```
 * pending ──approve──▶ approved ──consume──▶ consumed
 *    │                    │
 *    ├──deny──▶ denied    ├──withdraw──▶ withdrawn
 *    ├──settle──▶ settled └──expire──▶ expired
 *    ├──withdraw──▶ withdrawn
 *    └──expire──▶ expired
 * ```
 *
 * An approval that expires approved keeps `approvedAt`, so what reads it can
 * tell it from one nobody approved.
 *
 * `settle` is a grant or a policy version the person signed for another
 * request that lets this one through too (approval-options §6.7): the
 * approval ends, and the request goes through by that grant or rule.
 *
 * Generic over a gate module's grant scope (`approvalSchemas`): an approval
 * that creates a grant carries the scope the person signed.
 *
 * Every other (state, event) pair is an `IllegalTransition`. A pending approval
 * lives `pendingTtlMs`; an approved one can be consumed for `approvedTtlMs`
 * after the approval, the window for the agent's retry. An event at or after
 * the state's deadline fails with `DeadlinePassed`, except `Expire`, which the
 * store may also send early (what it approved changed, the person revoked it).
 *
 * The store applies a transition and its check in one transaction, so two
 * retries cannot both consume one approval.
 */
import { Effect, Result, Schema } from "effect"
import { Hex } from "effect/encoding"
import { allowRequestHash, type AuthorizeRequest, callBodyDigest, labelledRequestLines } from "./authorize-request"
import { hmacSha256, sha256, utf8 } from "./digest"
import type { RetryRequest } from "./gate-module"

/** A pending approval expires after one hour. */
export const pendingTtlMs = 60 * 60_000
/** An approval not consumed within 15 minutes expires (D27). */
export const approvedTtlMs = 15 * 60_000

const Millis = Schema.Int

export type ApprovalStateOf<G> =
  | { readonly _tag: "Pending"; readonly createdAt: number; readonly extendedUntil?: number }
  | {
      readonly _tag: "Approved"
      readonly createdAt: number
      readonly approvedAt: number
      /** The grant the person created with this approval; `null` for approve once. */
      readonly grant: G | null
      /** Set once when a restart lock ends after this approval: the new deadline (unlock + 15 min; Q9). */
      readonly extendedUntil?: number
    }
  | { readonly _tag: "Denied"; readonly createdAt: number; readonly deniedAt: number }
  | {
      readonly _tag: "Expired"
      readonly createdAt: number
      readonly expiredAt: number
      /** When the person approved it; absent when it expired pending. */
      readonly approvedAt?: number
      /** Why it ended before its deadline, when that changes what the person and the agent read. */
      readonly reason?: ExpireReason
    }
  | { readonly _tag: "Settled"; readonly createdAt: number; readonly settledAt: number; readonly by: SettledBy }
  | {
      readonly _tag: "Withdrawn"
      readonly createdAt: number
      readonly withdrawnAt: number
      /** When the person approved it; absent when it was withdrawn pending. */
      readonly approvedAt?: number
    }
  | {
      readonly _tag: "Consumed"
      readonly createdAt: number
      readonly approvedAt: number
      readonly consumedAt: number
      readonly grant: G | null
    }

/**
 * Why an approval expired early, when that changes what the person and the
 * agent read: `restart`, the proxy process no longer holds the request record
 * it names, so the person can no longer approve it (the restart check);
 * `start-over`, the vault was replaced by a start-over; `upgrade`, scro was
 * upgraded to a version whose review the person had not seen it with.
 */
export const ExpireReason = Schema.Literals(["restart", "start-over", "upgrade"])
export type ExpireReason = typeof ExpireReason.Type

/** What settled an approval: a grant the person created, or a policy version they signed. */
export type SettledBy = { readonly _tag: "Grant"; readonly grantId: string } | { readonly _tag: "Version"; readonly version: number }

export type ApprovalEventOf<G> =
  | { readonly _tag: "Approve"; readonly at: number; readonly grant: G | null }
  | { readonly _tag: "Deny"; readonly at: number }
  | { readonly _tag: "Settle"; readonly at: number; readonly by: SettledBy }
  | { readonly _tag: "Withdraw"; readonly at: number }
  | { readonly _tag: "Expire"; readonly at: number; readonly reason?: ExpireReason }
  | { readonly _tag: "ExtendAfterRestart"; readonly at: number }
  | { readonly _tag: "Consume"; readonly at: number }

/** The approval state and event schemas for a gate module's grant scope schema. */
export const approvalSchemas = <S extends Schema.Top>(grantScope: S) => {
  const grant = Schema.NullOr(grantScope)
  const Pending = Schema.TaggedStruct("Pending", {
    createdAt: Millis,
    extendedUntil: Schema.optionalKey(Millis),
  })
  const Approved = Schema.TaggedStruct("Approved", {
    createdAt: Millis,
    approvedAt: Millis,
    /** The grant the person created with this approval; `null` for approve once. */
    grant,
    extendedUntil: Schema.optionalKey(Millis),
  })
  const Denied = Schema.TaggedStruct("Denied", { createdAt: Millis, deniedAt: Millis })
  const Expired = Schema.TaggedStruct("Expired", {
    createdAt: Millis,
    expiredAt: Millis,
    /** When the person approved it; absent when it expired pending. */
    approvedAt: Schema.optionalKey(Millis),
    reason: Schema.optionalKey(ExpireReason),
  })
  const by = Schema.Union([
    Schema.TaggedStruct("Grant", { grantId: Schema.String }),
    Schema.TaggedStruct("Version", { version: Schema.Int }),
  ])
  const Settled = Schema.TaggedStruct("Settled", { createdAt: Millis, settledAt: Millis, by })
  const Withdrawn = Schema.TaggedStruct("Withdrawn", {
    createdAt: Millis,
    withdrawnAt: Millis,
    /** When the person approved it; absent when it was withdrawn pending. */
    approvedAt: Schema.optionalKey(Millis),
  })
  const Consumed = Schema.TaggedStruct("Consumed", {
    createdAt: Millis,
    approvedAt: Millis,
    consumedAt: Millis,
    grant,
  })
  return {
    Pending,
    Approved,
    Denied,
    Expired,
    Settled,
    Withdrawn,
    Consumed,
    ApprovalState: Schema.Union([Pending, Approved, Denied, Expired, Settled, Withdrawn, Consumed]),
    ApprovalEvent: Schema.Union([
      Schema.TaggedStruct("Approve", { at: Millis, grant }),
      Schema.TaggedStruct("Deny", { at: Millis }),
      Schema.TaggedStruct("Settle", { at: Millis, by }),
      Schema.TaggedStruct("Withdraw", { at: Millis }),
      Schema.TaggedStruct("Expire", { at: Millis, reason: Schema.optionalKey(ExpireReason) }),
      Schema.TaggedStruct("ExtendAfterRestart", { at: Millis }),
      Schema.TaggedStruct("Consume", { at: Millis }),
    ]),
  }
}

export class IllegalTransition extends Schema.TaggedError<IllegalTransition>()(
  "IllegalTransition",
  { from: Schema.String, event: Schema.String },
) {}

export class DeadlinePassed extends Schema.TaggedError<DeadlinePassed>()("DeadlinePassed", {
  from: Schema.String,
  event: Schema.String,
  deadline: Millis,
  at: Millis,
}) {}

export const pending = <G>(createdAt: number): ApprovalStateOf<G> => ({ _tag: "Pending", createdAt })

/** When the state expires on its own, or `undefined` for a final state. */
export const approvalDeadline = <G>(state: ApprovalStateOf<G>): number | undefined => {
  switch (state._tag) {
    case "Pending":
      return state.extendedUntil ?? state.createdAt + pendingTtlMs
    case "Approved":
      return state.extendedUntil ?? state.approvedAt + approvedTtlMs
    default:
      return undefined
  }
}

const next = <G>(state: ApprovalStateOf<G>, event: ApprovalEventOf<G>): ApprovalStateOf<G> | undefined => {
  if (state._tag === "Pending") {
    const { createdAt } = state
    switch (event._tag) {
      case "Approve":
        return { _tag: "Approved", createdAt, approvedAt: event.at, grant: event.grant }
      case "Deny":
        return { _tag: "Denied", createdAt, deniedAt: event.at }
      case "Settle":
        return { _tag: "Settled", createdAt, settledAt: event.at, by: event.by }
      case "Withdraw":
        return { _tag: "Withdrawn", createdAt, withdrawnAt: event.at }
      case "Expire":
        return { _tag: "Expired", createdAt, expiredAt: event.at, ...(event.reason === undefined ? {} : { reason: event.reason }) }
      case "Consume":
      case "ExtendAfterRestart":
        return undefined
    }
  }
  if (state._tag === "Approved") {
    const { createdAt, approvedAt, grant } = state
    switch (event._tag) {
      case "Consume":
        return { _tag: "Consumed", createdAt, approvedAt, consumedAt: event.at, grant }
      case "Withdraw":
        return { _tag: "Withdrawn", createdAt, withdrawnAt: event.at, approvedAt }
      case "Expire":
        return { _tag: "Expired", createdAt, expiredAt: event.at, approvedAt, ...(event.reason === undefined ? {} : { reason: event.reason }) }
      case "ExtendAfterRestart":
        if (state.extendedUntil !== undefined) return undefined
        return {
          _tag: "Approved",
          createdAt,
          approvedAt,
          grant,
          extendedUntil: Math.max(approvedAt + approvedTtlMs, event.at + approvedTtlMs),
        }
      case "Approve":
      case "Deny":
      case "Settle":
        return undefined
    }
  }
  return undefined
}

export const transition = <G>(
  state: ApprovalStateOf<G>,
  event: ApprovalEventOf<G>,
): Result.Result<ApprovalStateOf<G>, IllegalTransition | DeadlinePassed> => {
  const after = next(state, event)
  if (after === undefined) {
    return Result.fail(new IllegalTransition({ from: state._tag, event: event._tag }))
  }
  const deadline = approvalDeadline(state)
  if (deadline !== undefined && event._tag !== "Expire" && event._tag !== "ExtendAfterRestart" && event.at >= deadline) {
    return Result.fail(
      new DeadlinePassed({ from: state._tag, event: event._tag, deadline, at: event.at }),
    )
  }
  return Result.succeed(after)
}

export interface FingerprintInput {
  readonly agentId: string
  /** Proxy-verified instance id when present, so two distinct instances never coalesce onto one approval. */
  readonly instanceId?: string
  /** The proxy process's `request_hash` of the request, as `allowRequestHash` computes it. */
  readonly requestHash: string
}

/**
 * The request fingerprint that coalesces identical pending requests and matches
 * a retry to its approval (D27, D122): lower-case hex of
 *
 * ```
 * HMAC-SHA-256(retry key, UTF-8(agentId) ‖ requestHash)
 * HMAC-SHA-256(retry key, UTF-8(agentId) ‖ 0x00 ‖ UTF-8(instanceId) ‖ requestHash)
 * ```
 *
 * the second when the call carries an instance id, so two instances of one
 * agent never share an approval; neither id holds a 0x00. `requestHash` is
 * the 64 lower-case hex characters of the proxy process's
 * `request_hash`, which covers the credential it attaches, the exact
 * method, URL, forwarded headers and full-body hash the proxy process sends upstream. The hash has a fixed length, so the
 * split is unambiguous. A retry that differs upstream in any of those gets
 * another fingerprint and never rides an approval, whatever the classifier's
 * canonical URL makes of it. The approval keeps the fingerprint, so it is
 * keyed: `request_hash` covers the plain `body_sha256`, and an unkeyed
 * fingerprint would let a reader test guesses at a secret in the body. The
 * retry key comes from the seam secret, so a restart still matches.
 */
export const requestFingerprint = (input: FingerprintInput, key: Uint8Array) =>
  Effect.map(
    hmacSha256(key, utf8(input.instanceId === undefined ? `${input.agentId}${input.requestHash}` : `${input.agentId}\0${input.instanceId}${input.requestHash}`)),
    Hex.encode,
  )

/**
 * `requestFingerprint` for the proxy process's authorize call that attaches
 * `credentialId`: its agent and the `request_hash` an `allow` would carry.
 * That hash names the credential, so an approval opened for one credential
 * never matches a request that goes out with another.
 */
export const authorizeRequestFingerprint = (request: AuthorizeRequest, credentialId: string, key: Uint8Array) =>
  Effect.flatMap(allowRequestHash(request, credentialId), (hash) =>
    requestFingerprint(
      { agentId: request.agent_id, ...(request.instance_id === undefined ? {} : { instanceId: request.instance_id }), requestHash: hash },
      key,
    ),
  )

/**
 * The retry digest of a call whose gate module gives its retry request
 * (`GateModule.retryRequest`, `gate/docs/design/aws-gate.md` §7): lower-case
 * hex of
 *
 * ```
 * HMAC-SHA-256(retry key,
 *   "cram/v1/{gate}-retry" ‖ LF ‖ credential_id ‖ LF ‖ METHOD ‖ LF ‖ url ‖ LF ‖
 *   for each header of the retry request, sorted by name: name ‖ ":" ‖ value ‖ LF
 *   LF ‖ digest)
 * ```
 *
 * with `digest` the SHA-256 of the retry request's body, or the call's
 * `body_sha256` when the module keeps the body. Two calls that differ only in
 * what the module leaves out share it. The retry key is the gate's, never
 * stored with an approval: a body with no idempotency token, or with one
 * taken out, is a hash of a secret member a reader could test guesses
 * against (spar-13 §4).
 */
export const retryDigest = (call: AuthorizeRequest, credentialId: string, retry: RetryRequest, key: Uint8Array) =>
  Effect.gen(function* () {
    const bodySha256 = retry.body === undefined ? callBodyDigest(call) : Hex.encode(yield* sha256(retry.body))
    const lines = labelledRequestLines(`cram/v1/${call.gate}-retry`, {
      credentialId,
      method: call.method,
      url: call.url,
      headers: retry.headers,
      bodySha256,
    })
    return Hex.encode(yield* hmacSha256(key, utf8(lines)))
  })

/**
 * The fingerprint of an authorize call that attaches `credentialId`, under
 * the retry key `key`: `requestFingerprint` over the retry digest when the
 * module gives a retry request, else over the `request_hash` an `allow`
 * would carry.
 */
export const callFingerprint = (call: AuthorizeRequest, credentialId: string, retry: RetryRequest | undefined, key: Uint8Array) =>
  retry === undefined
    ? authorizeRequestFingerprint(call, credentialId, key)
    : Effect.flatMap(retryDigest(call, credentialId, retry, key), (hash) =>
        requestFingerprint(
          { agentId: call.agent_id, ...(call.instance_id === undefined ? {} : { instanceId: call.instance_id }), requestHash: hash },
          key,
        ),
      )
