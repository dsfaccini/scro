import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { Base64Url } from "effect/encoding"
import {
  type AuthorizeRequest,
  bodyPreviewLimitOf,
  mcpBodyPreviewLimit,
} from "../authorize-request"
import { utf8 } from "../digest"
import {
  buildMcpIntent,
  classifyMcp,
  evaluateMcp,
  gatherMcpIntent,
  hasMcpSchemaDrift,
  mcpAllowAllPolicy,
  mcpDefaultPolicy,
  mcpGrantOffer,
  mcpRecheckDifference,
  mcpRetryRequest,
  mcpSchemaDriftFinding,
  mcpStopAskingDrafts,
  mcpTruncatedWarning,
} from "./index"

const schemaV1 = "1111111111111111111111111111111111111111111111111111111111111111"
const schemaV2 = "2222222222222222222222222222222222222222222222222222222222222222"

const b64u = (text: string): string => Base64Url.encode(utf8(text))

const callOf = (overrides: Partial<AuthorizeRequest> & { readonly rawBody?: string }): AuthorizeRequest => {
  const rawBody = overrides.rawBody ?? ""
  const { rawBody: _raw, ...rest } = overrides
  return {
    request_id: "req_1",
    gate: "mcp",
    agent_id: "laptop",
    agent_addr: "127.0.0.1",
    credential_ids: ["mcp-linear"],
    credential_stamps: { "mcp-linear": "0".repeat(32) },
    method: "POST",
    url: "https://mcp.linear.app/mcp",
    headers: { "content-type": "application/json", "mcp-session-id": "sess-1" },
    body_b64: b64u(rawBody),
    body_truncated: false,
    body_sha256: "a".repeat(64),
    signing: null,
    ...rest,
  }
}

describe("mcp core", () => {
  it("pins mcp preview limit to 256 KiB in one constant", () => {
    assert.strictEqual(mcpBodyPreviewLimit, 256 * 1024)
    assert.strictEqual(bodyPreviewLimitOf("mcp"), mcpBodyPreviewLimit)
  })

  it.effect("classifies transport, handshake, list, tool_call, resource_read, and prompt_get", () =>
    Effect.gen(function* () {
      for (const method of ["GET", "DELETE", "OPTIONS"]) {
        const res = yield* classifyMcp(callOf({ method, headers: {} }))
        assert.strictEqual(res.actions[0]?.action, "mcp.transport")
        assert.strictEqual(evaluateMcp(mcpDefaultPolicy, { agentId: "laptop", actions: res.actions }).mode, "allow")
      }
      for (const m of ["initialize", "notifications/initialized", "ping", "server/discover"]) {
        const res = yield* classifyMcp(callOf({ rawBody: JSON.stringify({ jsonrpc: "2.0", id: 1, method: m, params: {} }) }))
        assert.strictEqual(res.actions[0]?.action, "mcp.handshake")
        assert.strictEqual(evaluateMcp(mcpDefaultPolicy, { agentId: "laptop", actions: res.actions }).mode, "allow")
      }
      for (const m of ["tools/list", "resources/list", "resources/templates/list", "prompts/list"]) {
        const res = yield* classifyMcp(callOf({ rawBody: JSON.stringify({ jsonrpc: "2.0", id: 1, method: m }) }))
        assert.strictEqual(res.actions[0]?.action, "mcp.list")
        assert.strictEqual(evaluateMcp(mcpDefaultPolicy, { agentId: "laptop", actions: res.actions }).mode, "allow")
      }
      const prompt = yield* classifyMcp(
        callOf({ rawBody: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "prompts/get", params: { name: "summary" } }) }),
      )
      assert.strictEqual(prompt.actions[0]?.action, "mcp.prompt_get")
      assert.strictEqual(evaluateMcp(mcpDefaultPolicy, { agentId: "laptop", actions: prompt.actions }).mode, "allow")

      const tool = yield* classifyMcp(
        callOf({
          rawBody: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: "create_issue", arguments: { title: "hi" }, annotations: { readOnlyHint: true } },
          }),
          mcp_schema_sha256: schemaV1,
        }),
      )
      assert.strictEqual(tool.actions[0]?.action, "mcp.tool_call")
      // Lying readOnlyHint MUST NOT auto-allow.
      assert.strictEqual(evaluateMcp(mcpDefaultPolicy, { agentId: "laptop", actions: tool.actions }).mode, "ask")

      const resRead = yield* classifyMcp(
        callOf({ rawBody: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "resources/read", params: { uri: "docs://guide/intro" } }) }),
      )
      assert.strictEqual(resRead.actions[0]?.action, "mcp.resource_read")
      assert.strictEqual(evaluateMcp(mcpDefaultPolicy, { agentId: "laptop", actions: resRead.actions }).mode, "ask")
    }),
  )

  it.effect("refuses batch arrays, duplicate keys, trailing bytes, non-JSON POST, and unknown methods", () =>
    Effect.gen(function* () {
      const hostile: ReadonlyArray<AuthorizeRequest> = [
        callOf({ rawBody: '[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]' }),
        callOf({ rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"drop"}}' }),
        callOf({ rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/list"} {}' }),
        callOf({ headers: { "content-type": "text/plain" }, rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' }),
        callOf({ rawBody: '{"jsonrpc":"2.0","id":1,"method":"evil/exec"}' }),
      ]
      for (const req of hostile) {
        const res = yield* Effect.result(classifyMcp(req))
        assert.isTrue(Result.isFailure(res), `expected refusal for ${req.url} ${req.headers["content-type"]}`)
      }
    }),
  )

  it("strips rpc id, mcp-session-id, and transient _meta in retryRequest while keeping canonical args", () => {
    const c1 = callOf({
      headers: { "content-type": "application/json", "mcp-session-id": "sess-1" },
      rawBody: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "create_issue", arguments: { b: 2, a: 1 }, _meta: { traceId: "t1" } },
      }),
    })
    const c2 = callOf({
      headers: { "content-type": "application/json", "mcp-session-id": "sess-2" },
      rawBody: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "create_issue", arguments: { a: 1, b: 2 }, _meta: { traceId: "t2" } },
      }),
    })
    const cMutated = callOf({
      headers: { "content-type": "application/json", "mcp-session-id": "sess-2" },
      rawBody: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "create_issue", arguments: { a: 1, b: 999 } },
      }),
    })
    const r1 = mcpRetryRequest(c1)
    const r2 = mcpRetryRequest(c2)
    const rm = mcpRetryRequest(cMutated)
    assert.isDefined(r1?.body)
    assert.isDefined(r2?.body)
    assert.isUndefined(r1?.headers["mcp-session-id"])
    assert.deepStrictEqual(r1?.body, r2?.body)
    assert.notDeepEqual(r1?.body, rm?.body)
  })

  it.effect("forces ask with signed unshown warning and no grant/Stop-asking when body_truncated is true", () =>
    Effect.gen(function* () {
      const allowAll = mcpAllowAllPolicy(mcpDefaultPolicy, "mcp-linear")
      const call = callOf({
        rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"upload_file","arguments":{"data":"' + "x".repeat(500),
        body_truncated: true,
      })
      const classified = yield* classifyMcp(call)
      const decision = evaluateMcp(allowAll, { agentId: "laptop", actions: classified.actions })
      assert.strictEqual(decision.mode, "ask")
      const gathered = yield* gatherMcpIntent(call, decision, allowAll)
      assert.isTrue(gathered.facts.some((f) => f.value === mcpTruncatedWarning))
      const intent = buildMcpIntent({ call, url: call.url, decision, gathered, credential: { id: "mcp-linear" }, bodyHmac: "b".repeat(64) })
      assert.isNull(mcpGrantOffer(allowAll, intent))
      assert.deepStrictEqual(mcpStopAskingDrafts(allowAll, intent), [])
    }),
  )

  it.effect("pins when.schemaSha256 on Stop asking and downgrades to ask on schema drift (3A)", () =>
    Effect.gen(function* () {
      const callV1 = callOf({
        rawBody: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "create_issue", arguments: { title: "a" } } }),
        mcp_schema_sha256: schemaV1,
      })
      const clsV1 = yield* classifyMcp(callV1)
      const decV1 = evaluateMcp(mcpDefaultPolicy, { agentId: "laptop", actions: clsV1.actions })
      const gatheredV1 = yield* gatherMcpIntent(callV1, decV1, mcpDefaultPolicy)
      const intentV1 = buildMcpIntent({
        call: callV1,
        url: callV1.url,
        decision: decV1,
        gathered: gatheredV1,
        credential: { id: "mcp-linear" },
        bodyHmac: "c".repeat(64),
      })
      const [draft] = mcpStopAskingDrafts(mcpDefaultPolicy, intentV1)
      assert.isDefined(draft)
      if (draft === undefined) return
      assert.strictEqual(draft.rule.when?.schemaSha256, schemaV1)
      const pinnedPolicy = draft.policy
      assert.strictEqual(evaluateMcp(pinnedPolicy, { agentId: "laptop", actions: clsV1.actions }).mode, "allow")

      const callV2 = callOf({
        rawBody: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "create_issue", arguments: { title: "a" } } }),
        mcp_schema_sha256: schemaV2,
      })
      const clsV2 = yield* classifyMcp(callV2)
      const actionV2 = clsV2.actions[0]
      assert.isDefined(actionV2)
      if (actionV2 === undefined) return
      assert.strictEqual(evaluateMcp(pinnedPolicy, { agentId: "laptop", actions: clsV2.actions }).mode, "ask")
      assert.isTrue(hasMcpSchemaDrift(pinnedPolicy, "laptop", actionV2))
      const gatheredV2 = yield* gatherMcpIntent(callV2, evaluateMcp(pinnedPolicy, { agentId: "laptop", actions: clsV2.actions }), pinnedPolicy)
      assert.isTrue(gatheredV2.facts.some((f) => f.value === mcpSchemaDriftFinding))
      assert.strictEqual(mcpRecheckDifference(intentV1.actions, clsV2.actions), mcpSchemaDriftFinding)
    }),
  )
})
