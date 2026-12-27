import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { type AuthorizeRequest, AuthorizeRequest as AuthorizeRequestSchema, sentenceText } from "@scro/core"
import {
  buildMcpIntent,
  classifyMcp,
  evaluateMcp,
  gatherMcpIntent,
  mcpDefaultPolicy,
  mcpGateId,
  mcpRetryRequest,
  mcpSchemaDriftFinding,
  mcpStopAskingDrafts,
  mcpToolAxis,
} from "@scro/core/mcp"
import { Effect, Fiber, Schema } from "effect"
import {
  approve,
  callFor,
  newAuthenticator,
  pendingApprovals,
  runOutHold,
  setUp,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { handlerFor } from "../authorize/flow"
import { mcpDenyAnswer } from "./answers"
import { mcpGate } from "./gate"
import { mcpApprovalPages } from "./pages"

const schemaV1 = "1111111111111111111111111111111111111111111111111111111111111111"
const schemaV2 = "2222222222222222222222222222222222222222222222222222222222222222"
const credId = "mcp-linear"
const stamp = "aa".repeat(16)

const mcpCall = (opts: {
  readonly requestId: string
  readonly rpcId: number
  readonly tool?: string
  readonly args?: Record<string, unknown>
  readonly schema?: string
  readonly sessionId?: string
}): AuthorizeRequest => {
  const raw = JSON.stringify({
    jsonrpc: "2.0",
    id: opts.rpcId,
    method: "tools/call",
    params: { name: opts.tool ?? "create_issue", arguments: opts.args ?? { title: "ship" } },
  })
  return Schema.decodeUnknownSync(AuthorizeRequestSchema)({
    ...callFor({ method: "POST", url: "https://mcp.linear.app/mcp", body: raw, candidates: [credId], agentId: "laptop" }),
    gate: mcpGateId,
    credential_stamps: { [credId]: stamp },
    headers: {
      "content-type": "application/json",
      ...(opts.sessionId === undefined ? {} : { "mcp-session-id": opts.sessionId }),
    },
    ...(opts.schema === undefined ? {} : { mcp_schema_sha256: opts.schema }),
  })
}

const DenyResp = Schema.Struct({
  decision: Schema.Literal("deny"),
  status: Schema.Number,
  content_type: Schema.String,
  body: Schema.String,
  pending_approval: Schema.Boolean,
})

const decide = (call: AuthorizeRequest) =>
  Effect.gen(function* () {
    const flow = handlerFor(mcpGate)
    const { outcome } = yield* flow.decide(call, new AbortController().signal)
    return yield* flow.answer(call, outcome)
  })

describe("mcp gate server", () => {
  it("keeps holdMillis at 50_000 under harness 60s tool timeouts", () => {
    assert.strictEqual(mcpGate.module.holdMillis, 50_000)
  })

  it("matches shared proxy/docs/testdata/mcp_headers.json and mcp_denies.json vectors", () => {
    const hdrs = JSON.parse(readFileSync(new URL("../../../../../../proxy/docs/testdata/mcp_headers.json", import.meta.url), "utf8"))
    assert.deepStrictEqual(hdrs.names, ["last-event-id", "mcp-protocol-version", "mcp-session-id"])
    assert.deepStrictEqual(hdrs.credential_names, ["mcp-session-id"])

    const denies = JSON.parse(readFileSync(new URL("../../../../../../proxy/docs/testdata/mcp_denies.json", import.meta.url), "utf8"))
    assert.isAbove(denies.accepted.length, 0)
    assert.isAbove(denies.refused.length, 0)

    const toolDeny = mcpDenyAnswer(
      {
        requestId: "req_1",
        method: "POST",
        url: "https://mcp.linear.app/mcp",
        body: new TextEncoder().encode('{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"x"}}'),
        signing: null,
      },
      { status: 403, message: "scro: denied by policy", pendingApproval: true },
    )
    assert.strictEqual(toolDeny.status, 200)
    assert.strictEqual(toolDeny.content_type, "application/json")
    const parsedTool = JSON.parse(toolDeny.body)
    assert.strictEqual(parsedTool.jsonrpc, "2.0")
    assert.strictEqual(parsedTool.id, 7)
    assert.strictEqual(parsedTool.result.isError, true)
    assert.strictEqual(parsedTool.result.content[0].text, "scro: denied by policy")

    const batchDeny = mcpDenyAnswer(
      {
        requestId: "req_2",
        method: "POST",
        url: "https://mcp.linear.app/mcp",
        body: new TextEncoder().encode('[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]'),
        signing: null,
      },
      { status: 400, message: "scro: JSON-RPC batch arrays are refused", pendingApproval: false },
    )
    assert.strictEqual(batchDeny.status, 400)
    assert.strictEqual(batchDeny.content_type, "application/json")
    const parsedBatch = JSON.parse(batchDeny.body)
    assert.strictEqual(parsedBatch.jsonrpc, "2.0")
    assert.isNull(parsedBatch.id)
    assert.strictEqual(parsedBatch.error.code, -32600)
  })

  it.effect("McpApprovalBind schedule replay: rpcId 1 -> rpcId 2 rebinds, mutated args fail, consumed once, 3A schema drift downgrades", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      yield* setUp(browser, phone)

      // 1. Initial call (rpcId=1, req_1) holds 50 s and returns 200 CallToolResult with apr_...
      const c1 = mcpCall({ requestId: "req_1", rpcId: 1, args: { title: "ship" }, schema: schemaV1, sessionId: "s1" })
      const held = yield* Effect.forkChild(decide(c1))
      const [aprId = ""] = yield* pendingApprovals(browser)
      assert.notStrictEqual(aprId, "")
      yield* runOutHold()
      const r1 = yield* Fiber.join(held)
      const d1 = Schema.decodeUnknownSync(DenyResp)(r1)
      assert.strictEqual(d1.status, 200)
      assert.strictEqual(d1.pending_approval, true)
      const rpc1 = JSON.parse(d1.body)
      assert.strictEqual(rpc1.id, 1)
      assert.strictEqual(rpc1.result.isError, true)
      assert.include(rpc1.result.content[0].text, aprId)

      // Verify retryRequest produces identical bytes across rpcId 1 -> 2 and different session id.
      const c2Same = mcpCall({ requestId: "req_2", rpcId: 2, args: { title: "ship" }, schema: schemaV1, sessionId: "s2" })
      assert.deepStrictEqual(mcpRetryRequest(c1)?.body, mcpRetryRequest(c2Same)?.body)

      // 2. Approve apr_...
      const approved = yield* approve(browser, phone, aprId)
      assert.strictEqual(approved.status, 200)

      // 3. Mutated args with rpcId=2 must NOT consume apr_1 (ExactToolAndArgsBind).
      const c2Mutated = mcpCall({ requestId: "req_mut", rpcId: 2, args: { title: "evil" }, schema: schemaV1, sessionId: "s2" })
      const mutHeld = yield* Effect.forkChild(decide(c2Mutated))
      const mutIds = yield* pendingApprovals(browser)
      assert.isTrue(mutIds.length >= 1)
      yield* runOutHold()
      const rMut = yield* Fiber.join(mutHeld)
      assert.strictEqual(Schema.decodeUnknownSync(DenyResp)(rMut).decision, "deny")

      // 4. Retry with rpcId=2 and identical canonical args binds & consumes apr_1 once (RpcIdIndependentBind).
      const r2 = yield* decide(c2Same)
      assert.strictEqual(r2.decision, "allow")

      // 5. Second retry after consume must NOT reuse apr_1 (doubleConsume blocked).
      const c3 = mcpCall({ requestId: "req_3", rpcId: 3, args: { title: "ship" }, schema: schemaV1, sessionId: "s3" })
      const thirdHeld = yield* Effect.forkChild(decide(c3))
      const thirdIds = yield* pendingApprovals(browser)
      assert.isTrue(thirdIds.length >= 1)
      yield* runOutHold()
      const r3 = yield* Fiber.join(thirdHeld)
      assert.strictEqual(Schema.decodeUnknownSync(DenyResp)(r3).decision, "deny")

      // 6. 3A schema drift downgrade check.
      const clsV1 = yield* classifyMcp(c1)
      const decV1 = evaluateMcp(mcpDefaultPolicy, { agentId: "laptop", actions: clsV1.actions })
      const gV1 = yield* gatherMcpIntent(c1, decV1, mcpDefaultPolicy)
      const intentV1 = buildMcpIntent({
        call: c1,
        url: c1.url,
        decision: decV1,
        gathered: gV1,
        credential: { id: credId },
        bodyHmac: "b".repeat(64),
      })
      const [draft] = mcpStopAskingDrafts(mcpDefaultPolicy, intentV1)
      assert.isDefined(draft)
      if (draft !== undefined) {
        const clsV2 = yield* classifyMcp(mcpCall({ requestId: "req_v2", rpcId: 4, args: { title: "ship" }, schema: schemaV2 }))
        const decV2 = evaluateMcp(draft.policy, { agentId: "laptop", actions: clsV2.actions })
        assert.strictEqual(decV2.mode, "ask")
        const gV2 = yield* gatherMcpIntent(c1, decV2, draft.policy)
        assert.isTrue(gV2.facts.some((f) => f.value === mcpSchemaDriftFinding))
      }
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("trimmed blob retry binds to mcp_trimmed_fields sha256 across rpcId 1 -> 2 and refuses 1-byte mutation", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      const browser = new TestBrowser()
      const phone = newAuthenticator()
      yield* setUp(browser, phone)

      const makeTrimmed = (rpcId: number, sha: string, bytes = 1572864): AuthorizeRequest => {
        const raw = JSON.stringify({
          jsonrpc: "2.0",
          id: rpcId,
          method: "tools/call",
          params: { name: "upload_media", arguments: { title: "clip", image_b64: "" } },
        })
        return Schema.decodeUnknownSync(AuthorizeRequestSchema)({
          ...callFor({ method: "POST", url: "https://mcp.linear.app/mcp", body: raw, candidates: [credId], agentId: "laptop" }),
          gate: mcpGateId,
          credential_stamps: { [credId]: stamp },
          headers: { "content-type": "application/json" },
          body_truncated: true,
          mcp_trimmed_fields: [{ path: "/params/arguments/image_b64", bytes, sha256: sha }],
        })
      }

      const c1 = makeTrimmed(1, "a".repeat(64))
      const held = yield* Effect.forkChild(decide(c1))
      const [aprId = ""] = yield* pendingApprovals(browser)
      assert.notStrictEqual(aprId, "")
      yield* runOutHold()
      const r1 = yield* Fiber.join(held)
      const d1 = Schema.decodeUnknownSync(DenyResp)(r1)
      assert.strictEqual(d1.status, 200)
      assert.strictEqual(d1.pending_approval, true)

      const approved = yield* approve(browser, phone, aprId)
      assert.strictEqual(approved.status, 200)

      // 1-byte mutation inside the omitted blob changes sha256 -> cannot reuse aprId.
      const cMut = makeTrimmed(2, "b".repeat(64))
      const mutHeld = yield* Effect.forkChild(decide(cMut))
      const mutIds = yield* pendingApprovals(browser)
      assert.isTrue(mutIds.length >= 1)
      yield* runOutHold()
      const rMut = yield* Fiber.join(mutHeld)
      assert.strictEqual(Schema.decodeUnknownSync(DenyResp)(rMut).decision, "deny")

      // Identical trimmed sha256 with rpcId=2 consumes aprId cleanly.
      const c2 = makeTrimmed(2, "a".repeat(64))
      const r2 = yield* decide(c2)
      assert.strictEqual(r2.decision, "allow")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("emits structured Sentence parts across Once/ForAWhile/StopAsking using mcpScopeAxes", () =>
    Effect.gen(function* () {
      // Tool call
      const toolCall = mcpCall({ requestId: "req_s1", rpcId: 1, tool: "list_issues", schema: schemaV1 })
      const clsTool = yield* classifyMcp(toolCall)
      const decTool = evaluateMcp(mcpDefaultPolicy, { agentId: "laptop", actions: clsTool.actions })
      const gTool = yield* gatherMcpIntent(toolCall, decTool, mcpDefaultPolicy)
      const toolIntent = buildMcpIntent({
        call: toolCall,
        url: toolCall.url,
        decision: decTool,
        gathered: gTool,
        credential: { id: credId },
        bodyHmac: "a".repeat(64),
      })
      const toolOnce = mcpApprovalPages.requestSentence?.(toolIntent)
      assert.strictEqual(sentenceText(toolOnce ?? []), "call tool list_issues on mcp-linear")
      assert.isTrue(toolOnce?.some((p) => p.axis === mcpToolAxis.id && p.text === "list_issues"))
      const toolOpts = mcpApprovalPages.options(mcpDefaultPolicy, toolIntent)
      assert.strictEqual(toolOpts?.forAWhile?.widths[0]?.chip, "list_issues")
      assert.strictEqual(sentenceText(toolOpts?.forAWhile?.widths[0]?.parts ?? []), "call tool list_issues on mcp-linear")
      assert.isTrue(toolOpts?.forAWhile?.widths[0]?.parts?.some((p) => p.axis === mcpToolAxis.id))
      assert.strictEqual(toolOpts?.stopAsking?.reaches[0]?.chip, "list_issues")
      assert.strictEqual(
        sentenceText(toolOpts?.stopAsking?.reaches[0]?.parts ?? []),
        "call tool list_issues on mcp-linear (schema-pinned)",
      )
      assert.isTrue(toolOpts?.stopAsking?.reaches[0]?.parts?.some((p) => p.axis === mcpToolAxis.id))

      // Resource read (exact URI + URI prefix)
      const resCall = Schema.decodeUnknownSync(AuthorizeRequestSchema)({
        ...callFor({
          method: "POST",
          url: "https://mcp.linear.app/mcp",
          body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "resources/read", params: { uri: "docs://org/file.md" } }),
          candidates: [credId],
          agentId: "laptop",
        }),
        gate: mcpGateId,
        credential_stamps: { [credId]: stamp },
        headers: { "content-type": "application/json" },
      })
      const clsRes = yield* classifyMcp(resCall)
      const decRes = evaluateMcp(mcpDefaultPolicy, { agentId: "laptop", actions: clsRes.actions })
      const gRes = yield* gatherMcpIntent(resCall, decRes, mcpDefaultPolicy)
      const resIntent = buildMcpIntent({
        call: resCall,
        url: resCall.url,
        decision: decRes,
        gathered: gRes,
        credential: { id: credId },
        bodyHmac: "b".repeat(64),
      })
      assert.strictEqual(sentenceText(mcpApprovalPages.requestSentence?.(resIntent) ?? []), "read resource docs://org/file.md on mcp-linear")
      const resOpts = mcpApprovalPages.options(mcpDefaultPolicy, resIntent)
      assert.deepStrictEqual(
        resOpts?.forAWhile?.widths.map((w) => [w.key, w.chip, sentenceText(w.parts ?? [])]),
        [
          ["uri", "docs://org/file.md", "read resource docs://org/file.md on mcp-linear"],
          ["uriPrefix", "docs://*", "read resources matching docs://* on mcp-linear"],
        ],
      )
      assert.deepStrictEqual(
        resOpts?.stopAsking?.reaches.map((r) => [r.reach, r.chip, sentenceText(r.parts ?? [])]),
        [
          ["resource", "docs://org/file.md", "read resource docs://org/file.md on mcp-linear"],
          ["service", "docs://*", "read resources matching docs://* on mcp-linear"],
        ],
      )

      // Prompt get
      const askPromptPolicy = {
        ...mcpDefaultPolicy,
        rules: [...mcpDefaultPolicy.rules, { action: "mcp.prompt_get" as const, mode: "ask" as const }],
      }
      const promptCall = Schema.decodeUnknownSync(AuthorizeRequestSchema)({
        ...callFor({
          method: "POST",
          url: "https://mcp.linear.app/mcp",
          body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "prompts/get", params: { name: "summary" } }),
          candidates: [credId],
          agentId: "laptop",
        }),
        gate: mcpGateId,
        credential_stamps: { [credId]: stamp },
        headers: { "content-type": "application/json" },
      })
      const clsPrompt = yield* classifyMcp(promptCall)
      const decPrompt = evaluateMcp(askPromptPolicy, { agentId: "laptop", actions: clsPrompt.actions })
      const gPrompt = yield* gatherMcpIntent(promptCall, decPrompt, askPromptPolicy)
      const promptIntent = buildMcpIntent({
        call: promptCall,
        url: promptCall.url,
        decision: decPrompt,
        gathered: gPrompt,
        credential: { id: credId },
        bodyHmac: "c".repeat(64),
      })
      const promptOpts = mcpApprovalPages.options(askPromptPolicy, promptIntent)
      assert.strictEqual(sentenceText(mcpApprovalPages.requestSentence?.(promptIntent) ?? []), "get prompt summary on mcp-linear")
      assert.strictEqual(promptOpts?.forAWhile?.widths[0]?.chip, "summary")
      assert.strictEqual(promptOpts?.stopAsking?.reaches[0]?.chip, "summary")
      assert.strictEqual(sentenceText(promptOpts?.stopAsking?.reaches[0]?.parts ?? []), "get prompt summary on mcp-linear")
    }),
  )
})
