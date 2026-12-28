/**
 * `POST /v1/agent/mcp/authorize`: inline authorization for local `stdio` MCP
 * JSON-RPC 2.0 frames sent by `scro mcp wrap`.
 *
 * Reuses `mcpGate` (`handlerFor(mcpGate)`), authority checks
 * (`syncStartOverForAuthorize`), audit recording, 50 s hold, active grants,
 * and `when.schemaSha256` drift downgrade identically to remote Streamable HTTP
 * MCP requests.
 */
import { createHash, randomBytes } from "node:crypto"
import { type AuthorizeRequest, bodyPreviewLimit } from "@scro/core"
import { extractMcpRpcId, McpAgentAuthorizeRequest } from "@scro/core/mcp"
import type { DenyReasonCode } from "@scro/core/telemetry"
import { Clock, Effect, Option } from "effect"
import { Base64Url } from "effect/encoding"
import { AgentBlocks } from "../approvals/agent-blocks"
import { AuthorizeAuthorityContext, syncStartOverForAuthorize } from "../approvals/start-over"
import { Audit } from "../audit"
import { deny, handlerFor } from "../authorize/flow"
import { WebConfig } from "../config"
import { ApiError } from "../http"
import { mcpGate } from "../mcp/gate"
import { agentJson, readBody } from "./handlers"
import type { AgentCall } from "./signature"

const mcpHandler = handlerFor(mcpGate)
const encoder = new TextEncoder()

/**
 * Maps a stdio MCP server name to a valid `CredentialId` (`^[a-z0-9][a-z0-9._-]{0,63}$`).
 * Adds a short deterministic hash suffix whenever normalization changes characters
 * or truncates length so distinct server names never collide.
 */
export const stdioCredentialId = (serverName: string): string => {
  const lower = serverName.trim().toLowerCase()
  const slug = lower.replace(/[^a-z0-9._-]+/g, "-").replace(/^[-._]+|[-._]+$/g, "")
  const exact = slug !== "" && slug === lower && slug.length <= 58
  if (exact) return `stdio-${slug}`
  const hash = createHash("sha256").update(serverName, "utf8").digest("hex").slice(0, 8)
  const head = (slug === "" ? "server" : slug).slice(0, 49).replace(/[-._]+$/, "")
  return `stdio-${head}-${hash}`
}

const sanitizeDisplayHint = (raw: string): string =>
  [...raw.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/gu, "")].slice(0, 80).join("")

const jsonRpcError = (id: string | number | null, code: number, message: string): string =>
  JSON.stringify({
    jsonrpc: "2.0",
    id,
    error: { code, message },
  })

export const authorizeStdioMcp = (call: AgentCall) =>
  Effect.gen(function* () {
    const body = yield* readBody(McpAgentAuthorizeRequest, call)
    const serverName = body.serverName.trim()
    if (serverName === "") {
      return yield* new ApiError({ status: 400, message: "serverName must not be empty" })
    }
    const rawBytes = encoder.encode(body.rawJsonRpcBody)
    if (rawBytes.length > bodyPreviewLimit) {
      const rpcId = extractMcpRpcId(rawBytes)
      return agentJson({
        decision: "deny",
        jsonRpcResponse: jsonRpcError(rpcId, -32600, "scro: stdio MCP JSON-RPC frame exceeds 64 KiB limit"),
      })
    }

    let resolvedCredId: string
    if (body.credentialId !== undefined) {
      const isStdioScoped = body.credentialId === stdioCredentialId(serverName)
      const heldByToken = call.credentials.some((c) => c.gate === "mcp" && c.id === body.credentialId)
      if (!isStdioScoped && !heldByToken) {
        return yield* new ApiError({
          status: 403,
          message: `Token does not hold MCP credential ${body.credentialId}`,
        })
      }
      resolvedCredId = body.credentialId
    } else {
      resolvedCredId = stdioCredentialId(serverName)
      if (call.credentials.some((c) => c.gate === "mcp" && c.id === resolvedCredId)) {
        const suffix = createHash("sha256").update(`stdio:${serverName}`, "utf8").digest("hex").slice(0, 8)
        resolvedCredId = `${resolvedCredId.slice(0, 55)}-${suffix}`
      }
    }

    const agentId = call.agentId.toLowerCase()
    const bodySha256 = createHash("sha256").update(rawBytes).digest("hex")
    const stamp = createHash("sha256").update(`scro/v1/stdio-stamp:${agentId}:${resolvedCredId}`, "utf8").digest("hex").slice(0, 32)
    const requestId = `req_${randomBytes(16).toString("base64url")}`
    const path = `/${encodeURIComponent(serverName)}/mcp`
    const url = `https://stdio.scro.local${path}`
    const displayHint = sanitizeDisplayHint(`stdio:${serverName}`)

    const authReq: AuthorizeRequest = {
      request_id: requestId,
      gate: "mcp",
      agent_id: agentId,
      ...(call.instanceId === undefined ? {} : { instance_id: call.instanceId }),
      ...(displayHint === "" ? {} : { display_hint: displayHint }),
      agent_addr: call.agentAddr,
      credential_ids: [resolvedCredId],
      credential_stamps: { [resolvedCredId]: stamp },
      method: "POST",
      url,
      headers: { "content-type": "application/json" },
      body_b64: Base64Url.encode(rawBytes),
      body_truncated: false,
      body_sha256: bodySha256,
      signing: null,
      ...(body.schemaSha256 === undefined ? {} : { mcp_schema_sha256: body.schemaSha256 }),
    }

    const audit = yield* Audit
    const blocks = yield* AgentBlocks
    const config = yield* WebConfig
    const activeBlockUntil = () =>
      Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        const machineBlock = yield* blocks.blockedUntil(agentId, now)
        if (Option.isSome(machineBlock)) return machineBlock.value
        if (call.instanceId !== undefined) {
          const instBlock = yield* blocks.instanceBlockedUntil(agentId, call.instanceId, now)
          if (Option.isSome(instBlock)) return instBlock.value
        }
        return undefined
      })
    const blockDenyResponse = (untilMs: number, approvalId?: string) =>
      Effect.gen(function* () {
        yield* audit.record({
          kind: "decision",
          gate: "mcp",
          agentId,
          ...(approvalId === undefined ? {} : { approvalId }),
          data: {
            requestId,
            method: "POST",
            path,
            ...(call.instanceId === undefined ? {} : { instanceId: call.instanceId }),
            ...(displayHint === "" ? {} : { displayHint }),
            decision: "deny",
            reason: "blocked" satisfies DenyReasonCode,
            actions: [],
            status: 403,
          },
        })
        return agentJson({
          decision: "deny",
          jsonRpcResponse: jsonRpcError(
            extractMcpRpcId(rawBytes),
            -32001,
            `scro: the person blocked your requests until ${new Date(untilMs).toISOString()}`,
          ),
        })
      })

    const preBlockUntil = yield* activeBlockUntil()
    if (preBlockUntil !== undefined) {
      return yield* blockDenyResponse(preBlockUntil)
    }

    const confirmedAuthority = yield* syncStartOverForAuthorize(agentId)
    if (confirmedAuthority === undefined) {
      const text = "scro: could not confirm vault identity; the request was not sent"
      yield* audit.record({
        kind: "decision",
        gate: "mcp",
        agentId,
        data: { requestId, method: "POST", path, decision: "deny", reason: "start-over-uncertain" satisfies DenyReasonCode, actions: [], status: 503 },
      })
      return agentJson({
        decision: "deny",
        jsonRpcResponse: jsonRpcError(extractMcpRpcId(rawBytes), -32001, text),
      })
    }

    const controller = new AbortController()
    const signal = call.signal ?? controller.signal
    const { outcome, actions, actionNames } = yield* mcpHandler.decide(authReq, signal).pipe(
      Effect.provideService(AuthorizeAuthorityContext, AuthorizeAuthorityContext.of({ confirmed: confirmedAuthority })),
      Effect.catchCause((cause) =>
        Effect.logError("stdio mcp authorize failed", cause).pipe(
          Effect.as({
            outcome: deny(503, "internal", "scro: failed to decide; the request was not sent"),
            actions: [],
            actionNames: [],
          }),
        ),
      ),
    )

    const answer = yield* mcpHandler.answer(authReq, outcome)
    if (answer.decision === "allow") {
      const postBlockUntil = yield* activeBlockUntil()
      if (postBlockUntil !== undefined) {
        return yield* blockDenyResponse(postBlockUntil, outcome.approvalId)
      }
    }
    yield* audit.record({
      kind: "decision",
      gate: "mcp",
      agentId,
      ...(outcome.approvalId === undefined ? {} : { approvalId: outcome.approvalId }),
      data: {
        requestId,
        method: "POST",
        path,
        ...(call.instanceId === undefined ? {} : { instanceId: call.instanceId }),
        ...(displayHint === "" ? {} : { displayHint }),
        decision: answer.decision,
        reason: outcome.reason,
        actions,
        ...(actionNames.length === 0 ? {} : { actionNames }),
        ...(answer.decision === "deny" ? { status: answer.status } : {}),
        ...(outcome._tag === "Allow" ? { credential: outcome.credential } : {}),
        ...(outcome._tag === "Allow" && outcome.grantIds !== undefined ? { grants: outcome.grantIds } : {}),
      },
    })

    if (answer.decision === "allow") {
      return agentJson({ decision: "allow" })
    }
    const approvalId = outcome._tag === "Deny" && outcome.pendingApproval ? outcome.approvalId : undefined
    return agentJson({
      decision: "deny",
      jsonRpcResponse: answer.body,
      ...(answer.pending_approval ? { pendingApproval: true } : {}),
      ...(approvalId === undefined ? {} : { approvalId, approvalUrl: `${config.origin}/approvals/${approvalId}` }),
    })
  })
