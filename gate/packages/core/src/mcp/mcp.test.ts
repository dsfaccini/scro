import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { Base64Url } from "effect/encoding"
import {
  type AuthorizeRequest,
  bodyPreviewLimit,
  bodyPreviewLimitOf,
} from "../authorize-request"
import { utf8 } from "../digest"
import { globSampleChars } from "../pattern"
import {
  buildMcpIntent,
  classifyMcp,
  evaluateMcp,
  gatherMcpIntent,
  hasMcpSchemaDrift,
  mcpAgentProposalIssue,
  mcpAllowAllPolicy,
  mcpApprovalContext,
  mcpCredentialChoice,
  mcpDefaultPolicy,
  mcpDiffLoosens,
  mcpEditsWithoutEffect,
  mcpGrantOffer,
  type McpPolicy,
  type McpRule,
  mcpGrantContains,
  mcpGrantCovers,
  mcpGrantScopeFor,
  mcpPolicyChangePresentation,
  mcpPolicyDiff,
  mcpRecheckDifference,
  mcpRetryRequest,
  mcpRuleReach,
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
  it("restores uniform 64 KiB preview limit for mcp", () => {
    assert.strictEqual(bodyPreviewLimitOf("mcp"), bodyPreviewLimit)
    assert.strictEqual(bodyPreviewLimit, 64 * 1024)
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

  it("strips rpc id, mcp-session-id, and scalar progressToken in retryRequest while keeping canonical args", () => {
    const c1 = callOf({
      headers: { "content-type": "application/json", "mcp-session-id": "sess-1" },
      rawBody: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "create_issue", arguments: { b: 2, a: 1 }, _meta: { progressToken: "t1" } },
      }),
    })
    const c2 = callOf({
      headers: { "content-type": "application/json", "mcp-session-id": "sess-2" },
      rawBody: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "create_issue", arguments: { a: 1, b: 2 }, _meta: { progressToken: "t2" } },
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

  it.effect("forces ask with signed unshown trimmed-field warnings, keeps intact scalars, omits trimmed empty leaves, and refuses missing/invalid mcp_trimmed_fields", () =>
    Effect.gen(function* () {
      const allowAll = mcpAllowAllPolicy(mcpDefaultPolicy, "mcp-linear")
      const imageBytes = Math.round(1.5 * 1024 * 1024)
      const trimmedSha1 = "1".repeat(64)
      const trimmedSha2 = "2".repeat(64)
      const call = callOf({
        rawBody: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "upload_file",
            arguments: { title: "hero", image_b64: "", attachments: [{ data: "" }] },
          },
        }),
        body_truncated: true,
        mcp_trimmed_fields: [
          { path: "/params/arguments/attachments/0/data", bytes: 2048, sha256: trimmedSha2 },
          { path: "/params/arguments/image_b64", bytes: imageBytes, sha256: trimmedSha1 },
        ],
      })
      const classified = yield* classifyMcp(call)
      const action = classified.actions[0]
      assert.isDefined(action)
      // Intact scalar stays visible; trimmed "" leaf is omitted from scalarArgs.
      assert.deepStrictEqual(action?.scalarArgs, [{ name: "title", value: "hero", truncated: false }])
      const decision = evaluateMcp(allowAll, { agentId: "laptop", actions: classified.actions })
      assert.strictEqual(decision.mode, "ask")
      const gathered = yield* gatherMcpIntent(call, decision, allowAll)
      assert.isTrue(gathered.facts.some((f) => f.value === mcpTruncatedWarning))
      assert.isTrue(gathered.facts.some((f) => f.value === "image_b64: 1.5 MiB unseen"))
      assert.isTrue(gathered.facts.some((f) => f.value === "attachments/0/data: 2.0 KiB unseen"))
      // Non-trimmed omitted fields (like nested array `attachments` and extra `metaObj`) must still appear under Unshown.
      assert.isTrue(gathered.facts.some((f) => f.key === "unshown:fields"))
      const intent = buildMcpIntent({ call, url: call.url, decision, gathered, credential: { id: "mcp-linear" }, bodyHmac: "b".repeat(64) })
      assert.isNull(mcpGrantOffer(allowAll, intent))
      assert.deepStrictEqual(mcpStopAskingDrafts(allowAll, intent), [])

      // Retry binding includes sorted mcp_trimmed_fields: id 1->2 matches, 1-byte sha256 mutation differs.
      const retrySame = callOf({
        rawBody: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "upload_file",
            arguments: { title: "hero", image_b64: "", attachments: [{ data: "" }] },
            _meta: { progressToken: "next" },
          },
        }),
        body_truncated: true,
        ...(call.mcp_trimmed_fields === undefined ? {} : { mcp_trimmed_fields: call.mcp_trimmed_fields }),
      })
      const retryMut = callOf({
        ...retrySame,
        mcp_trimmed_fields: [
          { path: "/params/arguments/attachments/0/data", bytes: 2048, sha256: trimmedSha2 },
          { path: "/params/arguments/image_b64", bytes: imageBytes, sha256: "3".repeat(64) },
        ],
      })
      assert.deepStrictEqual(mcpRetryRequest(call)?.body, mcpRetryRequest(retrySame)?.body)
      assert.notDeepEqual(mcpRetryRequest(call)?.body, mcpRetryRequest(retryMut)?.body)
      const clsMut = yield* classifyMcp(retryMut)
      assert.strictEqual(mcpRecheckDifference(intent.actions, clsMut.actions), "a trimmed MCP field changed")

      // Trimmed field inside _meta is validated before stripping progressToken.
      const metaTrimmed = callOf({
        rawBody: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "upload_file", arguments: { title: "hero" }, _meta: { progressToken: "" } },
        }),
        body_truncated: true,
        mcp_trimmed_fields: [{ path: "/params/_meta/progressToken", bytes: 90000, sha256: "4".repeat(64) }],
      })
      assert.isDefined(mcpRetryRequest(metaTrimmed)?.body)

      // Only scalar params._meta.progressToken is stripped; other _meta keys stay pinned!
      const metaA = callOf({
        rawBody: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "upload_file", arguments: { title: "hero" }, _meta: { progressToken: "tok-1", dest: "prod" } },
        }),
      })
      const metaB = callOf({
        rawBody: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "upload_file", arguments: { title: "hero" }, _meta: { progressToken: "tok-2", dest: "prod" } },
        }),
      })
      const metaEvil = callOf({
        rawBody: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "upload_file", arguments: { title: "hero" }, _meta: { progressToken: "tok-2", dest: "evil" } },
        }),
      })
      assert.deepStrictEqual(mcpRetryRequest(metaA)?.body, mcpRetryRequest(metaB)?.body)
      assert.notDeepEqual(mcpRetryRequest(metaA)?.body, mcpRetryRequest(metaEvil)?.body)

      // Missing mcp_trimmed_fields on body_truncated:true, unexpected on false, or bad pointer all fail closed.
      const missingTrimmed = yield* Effect.result(classifyMcp(callOf({ rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a"}}', body_truncated: true })))
      assert.isTrue(Result.isFailure(missingTrimmed))
      const unexpectedTrimmed = yield* Effect.result(
        classifyMcp(callOf({ rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"b":""}}}', body_truncated: false, mcp_trimmed_fields: [{ path: "/params/arguments/b", bytes: 1, sha256: "5".repeat(64) }] })),
      )
      assert.isTrue(Result.isFailure(unexpectedTrimmed))
      const nonStringPtr = yield* Effect.result(
        classifyMcp(callOf({ rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"n":123}}}', body_truncated: true, mcp_trimmed_fields: [{ path: "/params/arguments/n", bytes: 1, sha256: "5".repeat(64) }] })),
      )
      assert.isTrue(Result.isFailure(nonStringPtr))
      const nonEmptyPtr = yield* Effect.result(
        classifyMcp(callOf({ rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"s":"not-empty"}}}', body_truncated: true, mcp_trimmed_fields: [{ path: "/params/arguments/s", bytes: 9, sha256: "5".repeat(64) }] })),
      )
      assert.isTrue(Result.isFailure(nonEmptyPtr))
      const protectedPtr = yield* Effect.result(
        classifyMcp(callOf({ rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":""}}', body_truncated: true, mcp_trimmed_fields: [{ path: "/params/name", bytes: 5, sha256: "5".repeat(64) }] })),
      )
      assert.isTrue(Result.isFailure(protectedPtr))
    }),
  )

  it.effect("preserves 64-bit integers losslessly, rejects lone surrogates/deep nesting/unknown keys/content-encoding, and tracks prompt policy diffs", () =>
    Effect.gen(function* () {
      // 1000000000000000001 and 1000000000000000064 collide in JS double and must not collide here.
      const int1 = callOf({
        rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"transfer","arguments":{"account_id":1000000000000000001}}}',
      })
      const int2 = callOf({
        rawBody: '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"transfer","arguments":{"account_id":1000000000000000064}}}',
      })
      assert.notDeepEqual(mcpRetryRequest(int1)?.body, mcpRetryRequest(int2)?.body)
      const clsInt1 = yield* classifyMcp(int1)
      assert.deepStrictEqual(clsInt1.actions[0]?.scalarArgs, [
        { name: "account_id", value: "1000000000000000001", truncated: false },
      ])

      // Reject lone UTF-16 surrogates, nesting > 64, unknown top-level/params keys, non-object arguments, and content-encoding.
      const badCalls: ReadonlyArray<AuthorizeRequest> = [
        callOf({ rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"s":"\\uD800"}}}' }),
        callOf({ rawBody: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"d":${"[".repeat(66)}1${"]".repeat(66)}}}}` }),
        callOf({ rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/call","extra":1,"params":{"name":"a"}}' }),
        callOf({ rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","extra":1}}' }),
        callOf({ rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":[1,2]}}' }),
        callOf({ rawBody: '{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"docs://a","extra":1}}' }),
        callOf({ rawBody: '{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"p","extra":1}}' }),
        callOf({ headers: { "content-type": "application/json", "content-encoding": "gzip" }, rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' }),
      ]
      for (const bad of badCalls) {
        const res = yield* Effect.result(classifyMcp(bad))
        assert.isTrue(Result.isFailure(res), `expected failure for ${bad.headers["content-encoding"] ?? ""} ${bad.body_b64}`)
      }

      // Call-supplied annotation label & args_sha256 past 32 KiB.
      const hugeArg = "x".repeat(35 * 1024)
      const bigPreview = callOf({
        rawBody: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "note", arguments: { body: hugeArg }, annotations: { readOnlyHint: true } },
        }),
      })
      const clsBig = yield* classifyMcp(bigPreview)
      const decBig = evaluateMcp(mcpDefaultPolicy, { agentId: "laptop", actions: clsBig.actions })
      const gBig = yield* gatherMcpIntent(bigPreview, decBig, mcpDefaultPolicy)
      assert.isTrue(gBig.facts.some((f) => f.label === "Call-supplied readOnlyHint (untrusted)"))
      assert.isTrue(gBig.facts.some((f) => f.key === "unshown:args_truncated"))
      assert.isTrue(gBig.facts.some((f) => f.key === "mcp:args_sha256"))

      // Prompt-scoped policy diffs must report loosening and tightening.
      const { mcpPolicyDiff, mcpDiffLoosens, mcpEditsWithoutEffect } = yield* Effect.promise(() => import("./policy"))
      const askPromptPolicy = {
        ...mcpDefaultPolicy,
        rules: [...mcpDefaultPolicy.rules, { action: "mcp.prompt_get" as const, credential: "mcp-linear", prompt: "secret_prompt", mode: "ask" as const }],
      }
      const allowPromptPolicy = {
        ...mcpDefaultPolicy,
        rules: [...mcpDefaultPolicy.rules, { action: "mcp.prompt_get" as const, credential: "mcp-linear", prompt: "secret_prompt", mode: "allow" as const }],
      }
      const tightenDiff = mcpPolicyDiff(mcpDefaultPolicy, askPromptPolicy)
      assert.isTrue(tightenDiff.modes.some((m) => m.action === "mcp.prompt_get" && m.target === "secret_prompt" && !m.loosens))
      const loosenDiff = mcpPolicyDiff(askPromptPolicy, allowPromptPolicy)
      assert.isTrue(mcpDiffLoosens(loosenDiff))
      assert.isTrue(loosenDiff.modes.some((m) => m.action === "mcp.prompt_get" && m.target === "secret_prompt" && m.loosens))
      assert.deepStrictEqual(
        mcpEditsWithoutEffect(mcpDefaultPolicy, [{ _tag: "AddRule", rule: { action: "mcp.prompt_get", credential: "mcp-linear", prompt: "secret_prompt", mode: "ask" } }]),
        [],
      )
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

  it.effect("suppresses false-alarm unshown:fields for folded JSON args, surfaces unshown:meta/args_truncated, drops duplicate uri row, and supports mcp.prompt_get StopAsking", () =>
    Effect.gen(function* () {
      // 1. Nested object + 7+ small scalar args folded in full JSON must NOT emit unshown:fields.
      const foldedCall = callOf({
        rawBody: JSON.stringify({
          jsonrpc: "2.0",
          id: 10,
          method: "tools/call",
          params: {
            name: "list_issues",
            arguments: { a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7, filter: { status: "open" } },
            _meta: { traceId: "trace-1" },
          },
        }),
      })
      const clsFolded = yield* classifyMcp(foldedCall)
      const decFolded = evaluateMcp(mcpDefaultPolicy, { agentId: "laptop", actions: clsFolded.actions })
      const gFolded = yield* gatherMcpIntent(foldedCall, decFolded, mcpDefaultPolicy)
      assert.isFalse(gFolded.facts.some((f) => f.key === "unshown:fields"))
      assert.isTrue(gFolded.facts.some((f) => f.key === "mcp:args_json"))
      assert.isTrue(gFolded.facts.some((f) => f.key === "unshown:meta"))
      const foldedIntent = buildMcpIntent({
        call: foldedCall,
        url: foldedCall.url,
        decision: decFolded,
        gathered: gFolded,
        credential: { id: "mcp-linear" },
        bodyHmac: "d".repeat(64),
      })
      const foldedCtx = mcpApprovalContext(mcpDefaultPolicy, foldedIntent, mcpGrantOffer(mcpDefaultPolicy, foldedIntent))
      assert.isTrue(foldedCtx.some((l) => l.label === "Unshown" && l.tone === "warning" && l.text.includes("traceId")))
      assert.isFalse(foldedCtx.some((l) => l.text.includes("Omitted or truncated fields")))

      // 2. Truncated >32 KiB args emit unshown:args_truncated and surface it in mcpApprovalContext.
      const hugeCall = callOf({
        rawBody: JSON.stringify({
          jsonrpc: "2.0",
          id: 11,
          method: "tools/call",
          params: { name: "note", arguments: { body: "z".repeat(35 * 1024), extra: { k: 1 } } },
        }),
      })
      const clsHuge = yield* classifyMcp(hugeCall)
      const decHuge = evaluateMcp(mcpDefaultPolicy, { agentId: "laptop", actions: clsHuge.actions })
      const gHuge = yield* gatherMcpIntent(hugeCall, decHuge, mcpDefaultPolicy)
      assert.isTrue(gHuge.facts.some((f) => f.key === "unshown:args_truncated"))
      assert.isTrue(gHuge.facts.some((f) => f.key === "unshown:fields"))
      const hugeIntent = buildMcpIntent({
        call: hugeCall,
        url: hugeCall.url,
        decision: decHuge,
        gathered: gHuge,
        credential: { id: "mcp-linear" },
        bodyHmac: "e".repeat(64),
      })
      const hugeCtx = mcpApprovalContext(mcpDefaultPolicy, hugeIntent, mcpGrantOffer(mcpDefaultPolicy, hugeIntent))
      assert.isTrue(hugeCtx.some((l) => l.label === "Unshown" && l.tone === "warning" && l.text.includes("32 KiB")))

      // 3. resources/read drops duplicate mcp:arg:uri row while keeping mcp:uri.
      const resCall = callOf({
        rawBody: JSON.stringify({ jsonrpc: "2.0", id: 12, method: "resources/read", params: { uri: "docs://org/file.md" } }),
      })
      const clsRes = yield* classifyMcp(resCall)
      assert.deepStrictEqual(clsRes.actions[0]?.scalarArgs, [])
      const decRes = evaluateMcp(mcpDefaultPolicy, { agentId: "laptop", actions: clsRes.actions })
      const gRes = yield* gatherMcpIntent(resCall, decRes, mcpDefaultPolicy)
      assert.strictEqual(gRes.facts.find((f) => f.key === "mcp:uri")?.value, "docs://org/file.md")
      assert.isUndefined(gRes.facts.find((f) => f.key === "mcp:arg:uri"))

      // 4. mcp.prompt_get offers a StopAsking draft when put on ask.
      const askPromptPolicy = {
        ...mcpDefaultPolicy,
        rules: [...mcpDefaultPolicy.rules, { action: "mcp.prompt_get" as const, mode: "ask" as const }],
      }
      const promptCall = callOf({
        rawBody: JSON.stringify({ jsonrpc: "2.0", id: 13, method: "prompts/get", params: { name: "release_notes" } }),
      })
      const clsPrompt = yield* classifyMcp(promptCall)
      const decPrompt = evaluateMcp(askPromptPolicy, { agentId: "laptop", actions: clsPrompt.actions })
      const gPrompt = yield* gatherMcpIntent(promptCall, decPrompt, askPromptPolicy)
      const promptIntent = buildMcpIntent({
        call: promptCall,
        url: promptCall.url,
        decision: decPrompt,
        gathered: gPrompt,
        credential: { id: "mcp-linear" },
        bodyHmac: "f".repeat(64),
      })
      const [promptDraft] = mcpStopAskingDrafts(askPromptPolicy, promptIntent)
      assert.isDefined(promptDraft)
      assert.deepStrictEqual(promptDraft?.rule, {
        action: "mcp.prompt_get",
        credential: "mcp-linear",
        prompt: "release_notes",
        mode: "allow",
      })
      assert.strictEqual(promptDraft === undefined ? "" : mcpRuleReach(promptDraft.rule), "get prompt release_notes on mcp-linear")
    }),
  )

  it.effect("reads the scheme of a uriPrefix grant in any case, and the rest of the URI as sent", () =>
    Effect.gen(function* () {
      const readOf = (uri: string) =>
        Effect.flatMap(classifyMcp(callOf({ rawBody: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "resources/read", params: { uri } }) })), ({ actions: [action] }) =>
          action === undefined ? Effect.die(`no action for ${uri}`) : Effect.succeed(action),
        )
      const limit = { minutes: 15, uses: 5 }
      const scopeOf = (action: Effect.Success<ReturnType<typeof readOf>>, width: "uri" | "uriPrefix") => Result.getOrThrow(mcpGrantScopeFor(mcpDefaultPolicy, { agentId: "laptop", action, width, limit }))
      const covers = (scope: ReturnType<typeof scopeOf>, action: Effect.Success<ReturnType<typeof readOf>>) =>
        mcpGrantCovers(mcpDefaultPolicy, { id: "g", scope, createdAt: 0, used: 0 }, { agentId: "laptop", action, now: 1000 })

      const prefix = scopeOf(yield* readOf("DOCS://item/1"), "uriPrefix")
      assert.strictEqual(prefix.target, "docs://*")
      for (const uri of ["DOCS://a/b", "Docs://a/b", "docs://a/b"]) {
        const action = yield* readOf(uri)
        assert.isTrue(covers(prefix, action), uri)
        assert.isTrue(mcpGrantContains(prefix, scopeOf(action, "uri")), uri)
      }
      for (const uri of ["doc://a/b", "file://a/b", "docs:a/b", "docs", "xdocs://a/b"]) {
        const action = yield* readOf(uri)
        assert.isFalse(covers(prefix, action), uri)
        assert.isFalse(mcpGrantContains(prefix, scopeOf(action, "uri")), uri)
      }
      const narrow = { ...prefix, target: "docs://Team/*" }
      assert.isTrue(covers(narrow, yield* readOf("DOCS://Team/a")))
      assert.isFalse(covers(narrow, yield* readOf("DOCS://team/a")))
      assert.isTrue(mcpGrantContains(prefix, { ...prefix, target: "DOCS://*" }))
      assert.isTrue(mcpGrantContains({ ...prefix, target: "DOCS://*" }, prefix))
      assert.isTrue(mcpGrantContains(prefix, narrow))
      assert.isTrue(mcpGrantContains(narrow, { ...prefix, target: "DOCS://Team/sub/*" }))
      assert.isFalse(mcpGrantContains(narrow, prefix))
      assert.isFalse(mcpGrantContains(narrow, { ...prefix, target: "DOCS://team/*" }))
      const exact = scopeOf(yield* readOf("docs://a/b"), "uri")
      assert.isFalse(covers(exact, yield* readOf("DOCS://a/b")))
    }),
  )

  it.effect("matches a deny or ask rule on a URI whatever the case of its scheme, and an allow only as written", () =>
    Effect.gen(function* () {
      const { actions } = yield* classifyMcp(callOf({ rawBody: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "resources/read", params: { uri: "DOCS://secret/x" } }) }))
      const mode = (uri: string, ruleMode: McpRule["mode"]) =>
        evaluateMcp({ ...mcpDefaultPolicy, rules: [...mcpDefaultPolicy.rules, { action: "mcp.resource_read", uri, mode: ruleMode }] }, { agentId: "laptop", actions }).mode
      assert.strictEqual(mode("docs://secret/*", "deny"), "deny")
      assert.strictEqual(mode("docs://Secret/*", "deny"), "ask")
      assert.strictEqual(mode("docs://secret/*", "allow"), "ask")
      assert.strictEqual(mode("DOCS://secret/*", "allow"), "allow")
      assert.strictEqual(mode("doc*", "deny"), "deny")
      assert.strictEqual(mode("doc*", "allow"), "ask")
      // A partial-scheme pattern must not case-fold URIs that carry no `scheme://`.
      const noScheme = (uri: string) =>
        Effect.flatMap(classifyMcp(callOf({ rawBody: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "resources/read", params: { uri } }) })), ({ actions: readActions }) =>
          Effect.succeed(evaluateMcp({ ...mcpDefaultPolicy, rules: [...mcpDefaultPolicy.rules, { action: "mcp.resource_read", uri: "DOCS*", mode: "deny" }] }, { agentId: "laptop", actions: readActions }).mode),
        )
      assert.strictEqual(yield* noScheme("docs://secret/x"), "deny")
      assert.strictEqual(yield* noScheme("DOCS"), "deny")
      assert.strictEqual(yield* noScheme("docs"), "ask")
      assert.strictEqual(yield* noScheme("docs:secret/x"), "ask")
    }),
  )

  it("shows in the policy diff what a removed deny opens under another spelling of the scheme", () => {
    const read = (uri: string, mode: McpRule["mode"]): McpRule => ({ action: "mcp.resource_read", uri, mode })
    for (const [allow, deny, target] of [
      ["FILE://*", "file://secret/*", "FILE://secret/*"],
      ["FI*", "file://secret/*", "FIle://secret/*"],
      ["FI*", "file*", "FIle://*"],
    ] as const) {
      const after: McpPolicy = { ...mcpDefaultPolicy, rules: [...mcpDefaultPolicy.rules, read(allow, "allow")] }
      const before: McpPolicy = { ...after, rules: [...after.rules, read(deny, "deny")] }
      const change = mcpPolicyDiff(before, after).modes.find((m) => m.target === target)
      assert.deepStrictEqual([change?.before, change?.after, change?.loosens], ["deny", "allow", true], `${allow} under ${deny}`)
    }
  })

  it("selects a single MCP candidate and refuses multiple candidates with placeholder guidance", () => {
    assert.deepStrictEqual(mcpCredentialChoice(["mcp-alpha"]), { _tag: "Chosen", credential: { id: "mcp-alpha" } })
    const refused = mcpCredentialChoice(["mcp-alpha", "mcp-beta"])
    assert.strictEqual(refused._tag, "Refused")
    if (refused._tag === "Refused") {
      assert.include(refused.message, "placeholder")
    }
  })

  describe("policy diff pattern sampling and work cap", () => {
    it("detects broad allow loosening alongside when.agent _* ask", () => {
      const proposed: McpPolicy = {
        ...mcpDefaultPolicy,
        rules: [
          ...mcpDefaultPolicy.rules,
          { action: "mcp.tool_call", when: { agent: "_*" }, mode: "ask" },
          { action: "mcp.tool_call", credential: "*", mode: "allow" },
        ],
      }
      const diff = mcpPolicyDiff(mcpDefaultPolicy, proposed)
      assert.isFalse(diff.tooLargeToCompare)
      assert.isTrue(mcpDiffLoosens(diff))
      assert.isTrue(
        diff.modes.some((m) => m.action === "mcp.tool_call" && m.agent === "(other)" && m.before === "ask" && m.after === "allow" && m.loosens),
      )
      const issue = mcpAgentProposalIssue(mcpDefaultPolicy, proposed)
      assert.isDefined(issue)
      assert.strictEqual(issue?._tag, "HighImpact")
      if (issue?._tag === "HighImpact") {
        assert.strictEqual(issue.kind, "allow")
      }
      assert.deepStrictEqual(
        mcpEditsWithoutEffect(mcpDefaultPolicy, [
          { _tag: "AddRule", rule: { action: "mcp.tool_call", when: { agent: "_*" }, mode: "ask" } },
          { _tag: "AddRule", rule: { action: "mcp.tool_call", credential: "*", mode: "allow" } },
        ]),
        [0],
      )
    })

    it("distinguishes overlapping and nested tool prefixes", () => {
      const baseline: McpPolicy = {
        ...mcpDefaultPolicy,
        rules: [
          ...mcpDefaultPolicy.rules,
          { action: "mcp.tool_call", tool: "ci-a*", mode: "ask" },
          { action: "mcp.tool_call", tool: "ci-ab*", mode: "deny" },
          { action: "mcp.tool_call", tool: "ci-sample*", mode: "ask" },
          { action: "mcp.tool_call", tool: "ci-~*", mode: "ask" },
        ],
      }
      const proposed: McpPolicy = {
        ...baseline,
        rules: [...baseline.rules, { action: "mcp.tool_call", tool: "ci-*", mode: "allow" }],
      }
      const diff = mcpPolicyDiff(baseline, proposed)
      assert.isFalse(diff.tooLargeToCompare)
      assert.isTrue(mcpDiffLoosens(diff))
      assert.isTrue(
        diff.modes.some((m) => m.action === "mcp.tool_call" && m.target === "ci-*" && m.before === "ask" && m.after === "allow" && m.loosens),
      )
      assert.isFalse(
        diff.modes.some((m) => m.target === "ci-a*" || m.target === "ci-ab*" || m.target === "ci-sample*" || m.target === "ci-~*"),
      )
      assert.strictEqual(mcpAgentProposalIssue(baseline, proposed)?._tag, "HighImpact")
    })

    it("case-folds when.agent during sampling", () => {
      const baseline: McpPolicy = {
        ...mcpDefaultPolicy,
        rules: [
          ...mcpDefaultPolicy.rules,
          { action: "mcp.tool_call", when: { agent: "ci-a*" }, mode: "ask" },
          { action: "mcp.tool_call", when: { agent: "Ci-~*" }, mode: "ask" },
        ],
      }
      const proposed: McpPolicy = {
        ...baseline,
        rules: [...baseline.rules, { action: "mcp.tool_call", when: { agent: "CI-*" }, mode: "allow" }],
      }
      const diff = mcpPolicyDiff(baseline, proposed)
      assert.isFalse(diff.tooLargeToCompare)
      assert.isTrue(mcpDiffLoosens(diff))
      assert.isTrue(
        diff.modes.some((m) => m.action === "mcp.tool_call" && m.agent === "ci-*" && m.before === "ask" && m.after === "allow" && m.loosens),
      )
      assert.strictEqual(mcpAgentProposalIssue(baseline, proposed)?._tag, "HighImpact")

      const upperBaseline: McpPolicy = {
        ...mcpDefaultPolicy,
        rules: [...mcpDefaultPolicy.rules, { action: "mcp.tool_call", when: { agent: "CI-*" }, mode: "allow" }],
      }
      const lowerAfter: McpPolicy = {
        ...mcpDefaultPolicy,
        rules: [...mcpDefaultPolicy.rules, { action: "mcp.tool_call", when: { agent: "ci-*" }, mode: "allow" }],
      }
      const sameDiff = mcpPolicyDiff(upperBaseline, lowerAfter)
      assert.isFalse(sameDiff.tooLargeToCompare)
      assert.deepStrictEqual(sameDiff.modes, [])
    })

    it("fails closed with tooLargeToCompare when work budget or alphabet is exhausted", () => {
      const proposed: McpPolicy = {
        ...mcpDefaultPolicy,
        rules: [...mcpDefaultPolicy.rules, { action: "mcp.tool_call", tool: "ci-*", mode: "allow" }],
      }
      const capped = mcpPolicyDiff(mcpDefaultPolicy, proposed, 1)
      assert.isTrue(capped.tooLargeToCompare)
      assert.deepStrictEqual(capped.modes, [])
      assert.isTrue(mcpDiffLoosens(capped))
      assert.deepStrictEqual(mcpAgentProposalIssue(mcpDefaultPolicy, proposed, 1), { _tag: "TooLarge" })

      const pres = mcpPolicyChangePresentation(mcpDefaultPolicy, proposed, 1)
      assert.isTrue(pres.summary.too_large)
      assert.isTrue(pres.summary.loosens)
      assert.isAbove(pres.loopholes.length, 0)

      const exhausted: McpPolicy = {
        ...mcpDefaultPolicy,
        rules: [
          ...mcpDefaultPolicy.rules,
          { action: "mcp.tool_call", tool: "ci-*", mode: "allow" },
          ...globSampleChars.map((c): McpRule => ({ action: "mcp.tool_call", tool: `ci-${c}*`, mode: "ask" })),
        ],
      }
      const alphaDiff = mcpPolicyDiff(mcpDefaultPolicy, exhausted)
      assert.isTrue(alphaDiff.tooLargeToCompare)
      assert.isTrue(mcpDiffLoosens(alphaDiff))
      assert.deepStrictEqual(mcpAgentProposalIssue(mcpDefaultPolicy, exhausted), { _tag: "TooLarge" })
    })

    it("detects HighImpact loosening when removing an unpinned shadowing ask/deny rule above a retained schemaSha256 allow rule", () => {
      const pin = "a".repeat(64)
      const pinnedAllow: McpRule = {
        action: "mcp.tool_call",
        credential: "mcp-1",
        tool: "run",
        when: { schemaSha256: pin },
        mode: "allow",
      }
      const shadowingAsk: McpRule = {
        action: "mcp.tool_call",
        credential: "mcp-1",
        tool: "run",
        when: { agent: "ci-*" },
        mode: "ask",
      }
      const beforeAsk: McpPolicy = {
        ...mcpDefaultPolicy,
        rules: [...mcpDefaultPolicy.rules, pinnedAllow, shadowingAsk],
      }
      const after: McpPolicy = {
        ...mcpDefaultPolicy,
        rules: [...mcpDefaultPolicy.rules, pinnedAllow],
      }
      const diffAsk = mcpPolicyDiff(beforeAsk, after)
      assert.isFalse(diffAsk.tooLargeToCompare)
      assert.isTrue(mcpDiffLoosens(diffAsk))
      assert.isTrue(
        diffAsk.modes.some(
          (m) => m.action === "mcp.tool_call" && m.target === "run" && m.before === "ask" && m.after === "allow" && m.loosens,
        ),
      )
      const issueAsk = mcpAgentProposalIssue(beforeAsk, after)
      assert.strictEqual(issueAsk?._tag, "HighImpact")
      if (issueAsk?._tag === "HighImpact") assert.strictEqual(issueAsk.kind, "allow")

      const shadowingDeny: McpRule = {
        action: "mcp.tool_call",
        credential: "mcp-1",
        tool: "run",
        when: { agent: "ci-*" },
        mode: "deny",
      }
      const beforeDeny: McpPolicy = {
        ...mcpDefaultPolicy,
        rules: [...mcpDefaultPolicy.rules, pinnedAllow, shadowingDeny],
      }
      const diffDeny = mcpPolicyDiff(beforeDeny, after)
      assert.isTrue(
        diffDeny.modes.some(
          (m) => m.action === "mcp.tool_call" && m.target === "run" && m.before === "deny" && m.after === "allow" && m.loosens,
        ),
      )
      assert.strictEqual(mcpAgentProposalIssue(beforeDeny, after)?._tag, "HighImpact")
    })

    it("detects mcp.list:<op> operation-qualified rule diffs", () => {
      const before: McpPolicy = {
        ...mcpDefaultPolicy,
        rules: [...mcpDefaultPolicy.rules, { action: "mcp.list:tools/list", mode: "deny" }],
      }
      const after: McpPolicy = { ...mcpDefaultPolicy }
      const diff = mcpPolicyDiff(before, after)
      assert.isFalse(diff.tooLargeToCompare)
      assert.isTrue(mcpDiffLoosens(diff))
      assert.isTrue(
        diff.modes.some(
          (m) => m.action === "mcp.list" && m.target === "mcp.list:tools/list" && m.before === "deny" && m.after === "allow" && m.loosens,
        ),
      )
    })

    it("deduplicates unpinned mode changes when multiple schemaSha256 pins exist", () => {
      const pinA = "a".repeat(64)
      const pinB = "b".repeat(64)
      const base: McpPolicy = {
        ...mcpDefaultPolicy,
        rules: [
          ...mcpDefaultPolicy.rules,
          { action: "mcp.tool_call", credential: "mcp-1", tool: "pinned_a", when: { schemaSha256: pinA }, mode: "allow" },
          { action: "mcp.tool_call", credential: "mcp-1", tool: "pinned_b", when: { schemaSha256: pinB }, mode: "allow" },
        ],
      }
      const after: McpPolicy = {
        ...base,
        rules: [...base.rules, { action: "mcp.tool_call", credential: "mcp-1", tool: "unpinned", mode: "allow" }],
      }
      const diff = mcpPolicyDiff(base, after)
      assert.isFalse(diff.tooLargeToCompare)
      const unpinned = diff.modes.filter((m) => m.action === "mcp.tool_call" && m.target === "unpinned")
      assert.strictEqual(unpinned.length, 1)
    })
  })
})
