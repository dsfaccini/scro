/**
 * `POST /v1/authorize`: the proxy process asks whether it may attach a
 * credential to one request (`proxy/docs/seam.md` section 1).
 *
 * Checks the seam secret, decodes the call, picks the gate it names
 * (`gates.ts`) and runs that gate's flow (`flow.ts`), then records the
 * decision in the gate audit log. A call it cannot read, a call for a gate
 * this process does not run, and every error answer `deny`.
 */
import { createHash, timingSafeEqual } from "node:crypto"
import {
  AuthorizeRequest,
  type AuthorizeResponse,
  authorizeRequestBody,
  effectiveBodyPreviewLimit,
  maxAuthorizeCallBytes,
  maxBodyPreviewLimit,
  sha256,
} from "@scro/core"
import { Effect, Option, Redacted, Schema } from "effect"
import { Hex } from "effect/encoding"
import {
  AuthorizeAuthorityContext,
  syncStartOverForAuthorize,
} from "../approvals/start-over"
import { Audit } from "../audit"
import { WebConfig } from "../config"
import { gateFor } from "../gates"
import { readTextAtMost } from "../http"
import { deny, type Outcome } from "./flow"

export { heldApprovalsPerAgent, pendingApprovalsCap } from "./flow"

/** 1 MiB for everything but the body, plus the base64url of the largest configurable preview cap. */
const maxCallBytes = maxAuthorizeCallBytes(maxBodyPreviewLimit)

const sha256Hex = (text: string) => createHash("sha256").update(text).digest()

export const bearerMatches = (header: string | null, secret: Redacted.Redacted<string>): boolean => {
  const match = /^Bearer (.+)$/.exec(header ?? "")
  return match?.[1] !== undefined && timingSafeEqual(sha256Hex(match[1]), sha256Hex(Redacted.value(secret)))
}

const readCall = (request: Request) =>
  Effect.gen(function* () {
    if (Number(request.headers.get("content-length") ?? 0) > maxCallBytes) return Option.none<AuthorizeRequest>()
    const text = Option.flatMap(yield* Effect.tryPromise(() => readTextAtMost(request, maxCallBytes)).pipe(Effect.option), Option.fromNullishOr)
    if (Option.isNone(text)) return Option.none<AuthorizeRequest>()
    const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(AuthorizeRequest))(text.value)
    if (Option.isNone(decoded)) return decoded
    const normalized: AuthorizeRequest = { ...decoded.value, agent_id: decoded.value.agent_id.toLowerCase() }
    return (yield* wellFormed(normalized)) ? Option.some(normalized) : Option.none<AuthorizeRequest>()
  })

/**
 * Checks what the schema cannot: an upper-case method, an https URL, header
 * names and values the request hash can encode, and a body that matches its
 * hash when it is whole. A header name is a lower-case HTTP token, so a
 * gate's declared headers pass, `x-amz-meta-*` with any key S3 takes among
 * them.
 */
const hasDisallowedHeaderControl = (value: string): boolean => {
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i)
    if ((c < 0x20 && c !== 0x09) || c === 0x7f) return true
  }
  return false
}

const wellFormed = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    if (!/^[A-Z]+$/.test(call.method) || URL.parse(call.url)?.protocol !== "https:") return false
    for (const [name, value] of Object.entries(call.headers)) {
      if (!/^[a-z0-9!#$%&'*+.^_`|~-]+$/.test(name) || hasDisallowedHeaderControl(value)) return false
    }
    const body = authorizeRequestBody(call)
    if (call.body_streamed === true) return body.length === 0
    // The mail preview stands in for the body, which the schema then requires empty and truncated (`proxy/docs/seam.md` §1).
    if (call.mail !== undefined) return call.gate === "googleworkspace"
    const limit = effectiveBodyPreviewLimit(call)
    if (call.gate === "mcp" && call.mcp_trimmed_fields !== undefined && call.mcp_trimmed_fields.length > 0) {
      return call.body_truncated && body.length <= limit
    }
    if (call.body_truncated) return body.length === limit
    return body.length <= limit && Hex.encode(yield* sha256(body)) === call.body_sha256
  })

/** The deny for a call the gate process cannot read. */
const unreadableAnswer = (outcome: Outcome, origin: string): AuthorizeResponse => ({
  decision: "deny",
  status: outcome._tag === "Deny" ? outcome.status : 503,
  content_type: "application/json; charset=utf-8",
  body: JSON.stringify({
    message: outcome._tag === "Deny" ? outcome.message : "scro failed to decide",
    documentation_url: `${origin}/approvals`,
  }),
  pending_approval: false,
})

/** The deny for a call whose gate this gate process does not run: plain text, which every client prints. */
const noGateAnswer = (message: string): AuthorizeResponse => ({
  decision: "deny",
  status: 403,
  content_type: "text/plain",
  body: message,
  pending_approval: false,
})

const describeCall = (call: AuthorizeRequest) => ({
  requestId: call.request_id,
  method: call.method,
  path: URL.parse(call.url)?.pathname ?? "",
  ...(call.instance_id === undefined ? {} : { instanceId: call.instance_id }),
  ...(call.display_hint === undefined ? {} : { displayHint: call.display_hint }),
})

export const authorize = (request: Request) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    if (config.seamSecret === undefined) {
      return Response.json({ error: "SCRO_GATE_SEAM_SECRET is not set" }, { status: 503 })
    }
    if (!bearerMatches(request.headers.get("authorization"), config.seamSecret)) {
      return Response.json({ error: "Unauthorized" }, { status: 401, headers: { "www-authenticate": "Bearer" } })
    }
    const audit = yield* Audit
    const call = yield* readCall(request)
    if (Option.isNone(call)) {
      const outcome = deny(502, "malformed", "scro could not read the proxy process's authorize call")
      yield* audit.record({ kind: "decision", data: { decision: "deny", reason: outcome.reason } })
      return Response.json(unreadableAnswer(outcome, config.origin))
    }
    const gate = gateFor(call.value)
    if (Option.isNone(gate)) {
      const message = `scro: this gate process runs no gate ${call.value.gate}`
      const outcome = deny(403, "no-gate", message)
      yield* audit.record({
        kind: "decision",
        gate: call.value.gate,
        agentId: call.value.agent_id,
        data: { ...describeCall(call.value), decision: "deny", reason: outcome.reason, actions: [], status: 403 },
      })
      return Response.json(noGateAnswer(message))
    }
    const confirmedAuthority = yield* syncStartOverForAuthorize(call.value.agent_id)
    if (confirmedAuthority === undefined) {
      const outcome = deny(503, "start-over-uncertain", "scro could not confirm vault identity; the request was not sent")
      const answer = yield* gate.value.answer(call.value, outcome)
      yield* audit.record({
        kind: "decision",
        gate: call.value.gate,
        agentId: call.value.agent_id,
        data: { ...describeCall(call.value), decision: answer.decision, reason: outcome.reason, actions: [], status: 503 },
      })
      const warningHeader = outcome._tag === "Deny" ? outcome.warning : undefined
    return Response.json(
      answer,
      warningHeader === undefined ? undefined : { headers: { "x-scro-warning": warningHeader } },
    )
    }
    // Every `Allow` path inside `gate.value.decide` (policy-allow, `consumeApproved`,
    // `spendGrants`) rechecks `confirmedAuthority` and commits its costs atomically
    // inside one SQLite write transaction, so no separate post-commit check can turn
    // an already-committed consumption or grant debit into a `503` refusal.
    const { outcome, actions, actionNames } = yield* gate.value.decide(call.value, request.signal).pipe(
      Effect.provideService(AuthorizeAuthorityContext, AuthorizeAuthorityContext.of({ confirmed: confirmedAuthority })),
      Effect.catchCause((cause) =>
        Effect.logError("authorize failed", cause).pipe(
          Effect.as({ outcome: deny(503, "internal", "scro failed to decide; the request was not sent"), actions: [], actionNames: [] }),
        ),
      ),
    )
    const answer = yield* gate.value.answer(call.value, outcome)
    yield* audit.record({
      kind: "decision",
      gate: call.value.gate,
      agentId: call.value.agent_id,
      ...(outcome._tag === "Deny" && outcome.approvalId !== undefined ? { approvalId: outcome.approvalId } : {}),
      ...(outcome._tag === "Allow" && outcome.approvalId !== undefined ? { approvalId: outcome.approvalId } : {}),
      data: {
        ...describeCall(call.value),
        decision: answer.decision,
        reason: outcome.reason,
        actions,
        ...(actionNames.length === 0 ? {} : { actionNames }),
        ...(answer.decision === "deny" ? { status: answer.status } : {}),
        ...(outcome._tag === "Allow" ? { credential: outcome.credential } : {}),
        ...(outcome._tag === "Allow" && outcome.grantIds !== undefined ? { grants: outcome.grantIds } : {}),
      },
    })
    const warningHeader = outcome._tag === "Deny" ? outcome.warning : undefined
    return Response.json(
      answer,
      warningHeader === undefined ? undefined : { headers: { "x-scro-warning": warningHeader } },
    )
  })
