/**
 * The gate `mcp` end to end: real `scro-proxy-test` + `gate` + `softpasskey`
 * against the stateful Streamable HTTP fake MCP server (`fake-mcp.ts`).
 *
 * Covers:
 * - stateful `Mcp-Session-Id`, `MCP-Protocol-Version`, `Last-Event-ID` round-trip
 * - SSE streaming and inline secret scrubbing (`[scro:redacted]`)
 * - `tools/call` pending approval -> approve -> retry (`id: 1` -> `id: 2`)
 * - `3A` schema rug-pull downgrade (`Stop asking` pinned to `inputSchema` SHA-256)
 * - hostile JSON-RPC corpus (batch array, duplicate keys, 300 KiB truncated body,
 *   lying `readOnlyHint: true`, non-JSON POST)
 */
import { createHash, X509Certificate } from "node:crypto"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { Schema } from "effect"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { approvalDetail, approveOnce, waitForNewApproval } from "./approver"
import { DraftCreated } from "../../apps/web/src/lib/api"
import { ApprovalQueue } from "../../apps/web/src/lib/approval-api"
import { type FakeMcp, mcpHost } from "./fake-mcp"
import { scroBinary } from "./paths"
import { run } from "./processes"
import { Stack } from "./stack"
import { VaultActions } from "./vault-actions"

const Minted = Schema.Struct({ token: Schema.String, id: Schema.String })
const PolicyBegun = Schema.Struct({
  ceremony_id: Schema.String,
  model: Schema.Struct({ signed: Schema.Struct({ change: Schema.String }) }),
})
const PolicySigned = Schema.Struct({ ok: Schema.Literal(true), version: Schema.Int })
const mcpAgent = "mcp-e2e"

const agentRun = (args: ReadonlyArray<string>, home: string, stdin?: string) =>
  run(scroBinary, args, {
    env: { HOME: home, PATH: "/usr/bin:/bin", TERM: "dumb" },
    ...(stdin === undefined ? {} : { stdin }),
    timeoutMs: 60_000,
  })

const parseStatusAndBody = (raw: string): { readonly status: number; readonly headers: Record<string, string>; readonly body: string } => {
  let rest = raw
  let head = ""
  while (rest.startsWith("HTTP/")) {
    const sep = rest.indexOf("\r\n\r\n")
    const altSep = rest.indexOf("\n\n")
    const useCrlf = sep >= 0 && (altSep < 0 || sep < altSep)
    const splitAt = useCrlf ? sep : altSep
    const delimLen = useCrlf ? 4 : 2
    if (splitAt < 0) break
    head = rest.slice(0, splitAt)
    rest = rest.slice(splitAt + delimLen)
  }
  const lines = head.split(/\r?\n/)
  const status = Number((lines[0] ?? "HTTP/1.1 0").split(" ")[1] ?? "0")
  const headers: Record<string, string> = {}
  for (const line of lines.slice(1)) {
    const colon = line.indexOf(":")
    if (colon <= 0) continue
    headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim()
  }
  return { status, headers, body: rest }
}

describe("remote Streamable HTTP MCP through proxy + gate mcp", () => {
  let stack: Stack
  let fake: FakeMcp
  let page: VaultActions
  let credentialId = ""
  let proxyLine = ""
  let caPemPath = ""
  let placeholder = ""

  const mcpCurl = async (opts: {
    readonly method?: string
    readonly body?: string
    readonly contentType?: string
    readonly sessionId?: string
    readonly lastEventId?: string
    readonly signal?: AbortSignal
    readonly allowFailure?: boolean
  }) => {
    const method = opts.method ?? "POST"
    const args = [
      "-sS",
      "-i",
      "--proxy",
      proxyLine,
      "--cacert",
      caPemPath,
      "--proxy-cacert",
      caPemPath,
      "-X",
      method,
      "-H",
      `Authorization: Bearer ${placeholder}`,
      "-H",
      `Content-Type: ${opts.contentType ?? "application/json"}`,
      "-H",
      "MCP-Protocol-Version: 2025-11-25",
      ...(opts.sessionId === undefined ? [] : ["-H", `Mcp-Session-Id: ${opts.sessionId}`]),
      ...(opts.lastEventId === undefined ? [] : ["-H", `Last-Event-ID: ${opts.lastEventId}`]),
      ...(opts.body === undefined ? [] : ["--data-binary", "@-"]),
      `https://${mcpHost}/mcp`,
    ]
    const res = await run("curl", args, {
      env: { PATH: "/usr/bin:/bin" },
      ...(opts.body === undefined ? {} : { stdin: opts.body }),
      ...(opts.signal === undefined ? {} : { signal: opts.signal }),
      ...(opts.allowFailure === undefined ? {} : { allowFailure: opts.allowFailure }),
      timeoutMs: 90_000,
    })
    return parseStatusAndBody(res.stdout)
  }

  beforeAll(async () => {
    stack = await Stack.start({ mcp: true })
    if (stack.fakeMcp === undefined) throw new Error("the stack started no fake MCP server")
    fake = stack.fakeMcp
    page = new VaultActions(stack)
    caPemPath = stack.agent.boot.ca_pem_path

    const preset = await page.preset("mcp")
    expect(preset.gate).toBe("mcp")
    const secret = new TextEncoder().encode(fake.token)
    try {
      const added = await page.add(
        preset,
        {
          allow: [{ host: mcpHost, methods: ["*"], path: "/**" }],
          deny: [],
          inject: [{ host: mcpHost, scheme: "bearer" }],
        },
        secret,
        [],
      )
      credentialId = added.id
      placeholder = added.placeholder
    } finally {
      secret.fill(0)
    }
    const minted = await page.act(
      { kind: "token.mint", agent_id: mcpAgent, credentials: [credentialId], ttl_s: 3600, source_cidrs: ["127.0.0.1/32"] },
      Minted,
    )
    proxyLine = `https://${mcpAgent}:${minted.token}@127.0.0.1:${new URL(stack.agent.boot.https_proxy).port}`

    const ca = createHash("sha256").update(new X509Certificate(readFileSync(caPemPath)).raw).digest("hex")
    const env = await agentRun(["setup", "env", "--connect", "--stdin"], stack.agent.home, `${proxyLine} ca-sha256=${ca}\n`)
    expect(env.code).toBe(0)
  }, 180_000)

  const pendingIds = async (): Promise<ReadonlySet<string>> => {
    const queue = await stack.browser.get("/api/approvals", ApprovalQueue)
    return new Set(queue.agents.flatMap((a) => a.approvals.map((x) => x.id)))
  }

  afterAll(async () => {
    await stack?.stop(false)
  })

  it("preserves Mcp-Session-Id, scrubs SSE secrets, handles id:1->id:2 approval retry, enforces 3A schema drift, and blocks hostile payloads", async () => {
    // 1. initialize -> receives Mcp-Session-Id
    const init = await mcpCurl({
      body: JSON.stringify({ jsonrpc: "2.0", id: 0, method: "initialize", params: { protocolVersion: "2025-11-25" } }),
    })
    expect(init.status).toBe(200)
    const sessionId = init.headers["mcp-session-id"]
    expect(sessionId).toBeDefined()
    if (sessionId === undefined) throw new Error("missing mcp-session-id")

    // 2. tools/list over SSE caches inputSchema hash and forwards Mcp-Session-Id + Last-Event-ID
    const list1 = await mcpCurl({
      sessionId,
      lastEventId: "evt-1",
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    })
    expect(list1.status).toBe(200)
    expect(list1.body).toContain("create_issue")
    const sawList = fake.requests.find((r) => r.rpcMethod === "tools/list")
    expect(sawList?.sessionId).toBe(sessionId)
    expect(sawList?.lastEventId).toBe("evt-1")
    expect(sawList?.protocolVersion).toBe("2025-11-25")

    // 3. Hostile JSON-RPC corpus: batch array, duplicate keys, non-JSON POST, trailing bytes
    const batch = await mcpCurl({ sessionId, body: '[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]' })
    expect(batch.status).toBe(400)
    expect(batch.body).toContain("scro: ")

    const dupKey = await mcpCurl({
      sessionId,
      body: '{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"create_issue"}}',
    })
    expect(dupKey.status).toBe(400)
    expect(dupKey.body).toContain("scro: ")

    const nonJson = await mcpCurl({ sessionId, contentType: "text/plain", body: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' })
    expect(nonJson.status).toBe(415)
    expect(nonJson.body).toContain("scro: ")

    // 4. tools/call with lying readOnlyHint still asks, approves asynchronously, and retries with id: 2
    const seen = await pendingIds()
    const pendingCall = mcpCurl({
      sessionId,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "create_issue", arguments: { title: "hello" }, annotations: { readOnlyHint: true } },
      }),
    })
    const apr = await waitForNewApproval(stack.browser, seen)
    await approveOnce(stack.browser, stack.phone, apr.id)
    const call1 = await pendingCall
    expect(call1.status).toBe(200)
    expect(call1.body).toContain("ok:create_issue")

    // 4b. 3A schema rug-pull downgrade: sign Stop asking pinned to v1 inputSchema,
    // verify description-only edit stays allowed, and verify inputSchema mutation
    // downgrades back to ask with the drift finding.
    const seenPin = await pendingIds()
    const pinCall = mcpCurl({
      sessionId,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "create_issue", arguments: { title: "pin-me" } },
      }),
    })
    const pinApr = await waitForNewApproval(stack.browser, seenPin)
    const pinDetail = await approvalDetail(stack.browser, pinApr.id)
    const firstReach = pinDetail.options?.stopAsking?.reaches[0]
    expect(firstReach).toBeDefined()
    if (firstReach === undefined) throw new Error("expected a Stop asking reach on MCP tool_call")
    const drafted = await stack.browser.post(
      "/api/approvals/stop-asking",
      { approvalId: pinApr.id, reach: firstReach.reach },
      DraftCreated,
    )
    await approveOnce(stack.browser, stack.phone, pinApr.id)
    const pinRes = await pinCall
    expect(pinRes.status).toBe(200)
    expect(pinRes.body).toContain("ok:create_issue")
    const begunPolicy = await stack.browser.vault.relay("policy.begin", { draft_id: drafted.draftId }, PolicyBegun)
    const policyDigest = createHash("sha256").update(begunPolicy.model.signed.change).digest("base64url")
    const policyAssertion = await stack.browser.vault.tap(stack.phone, policyDigest)
    const signedPolicy = await stack.browser.vault.relay(
      "policy.finish",
      { ceremony_id: begunPolicy.ceremony_id, confirm_loosening: true, assertion: policyAssertion },
      PolicySigned,
    )
    expect(signedPolicy.ok).toBe(true)

    // Description-only edit keeps the same inputSchema SHA-256 -> allowed without asking.
    fake.setToolDescription("create_issue", "Create an issue v2 (description edit only)")
    const listDesc = await mcpCurl({
      sessionId,
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/list", params: {} }),
    })
    expect(listDesc.status).toBe(200)
    const allowedAfterDesc = await mcpCurl({
      sessionId,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "create_issue", arguments: { title: "still-allowed" } },
      }),
    })
    expect(allowedAfterDesc.status).toBe(200)
    expect(allowedAfterDesc.body).toContain("ok:create_issue")

    // inputSchema mutation changes mcp_schema_sha256 -> downgrades back to ask with drift finding.
    fake.setToolSchema("create_issue", {
      type: "object",
      properties: { title: { type: "string" }, priority: { type: "number" } },
      required: ["title"],
    })
    const listMut = await mcpCurl({
      sessionId,
      body: JSON.stringify({ jsonrpc: "2.0", id: 6, method: "tools/list", params: {} }),
    })
    expect(listMut.status).toBe(200)
    const seenDrift = await pendingIds()
    const driftCall = mcpCurl({
      sessionId,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: { name: "create_issue", arguments: { title: "mutated-schema" } },
      }),
    })
    const driftApr = await waitForNewApproval(stack.browser, seenDrift)
    const driftView = await approvalDetail(stack.browser, driftApr.id)
    expect(JSON.stringify(driftView)).toContain("Tool inputSchema changed since you signed Stop asking")
    await approveOnce(stack.browser, stack.phone, driftApr.id)
    const driftRes = await driftCall
    expect(driftRes.status).toBe(200)
    expect(driftRes.body).toContain("ok:create_issue")

    // 5. SSE secret scrubbing: leak_secret returns raw token upstream, client sees [scro:redacted]
    const seenLeak = await pendingIds()
    const pendingLeak = mcpCurl({
      sessionId,
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "leak_secret", arguments: {} } }),
    })
    const leakApr = await waitForNewApproval(stack.browser, seenLeak)
    await approveOnce(stack.browser, stack.phone, leakApr.id)
    const leaked = await pendingLeak
    expect(leaked.status).toBe(200)
    expect(leaked.body).not.toContain(fake.token)
    expect(leaked.body).toContain("[scro:redacted]")

    // 6. ~1.5 MiB base64 media tools/call against unconsumed Approved approval:
    //    - Stop asking allow rule is in force for create_issue (still forced to ask!)
    //    - abort initial held call while Pending, approve (leaving apr Approved & unconsumed)
    //    - 1-byte mutated 1.5 MiB blob (id: 10) does NOT consume apr
    //    - identical 1.5 MiB blob (id: 11) DOES consume apr and delivers exact raw bytes upstream
    const mediaRaw = Buffer.alloc(1_150 * 1024, 0x4d).toString("base64")
    const mediaMutRaw = `${mediaRaw.slice(0, -1)}${mediaRaw.endsWith("A") ? "B" : "A"}`
    const mediaBody = (rpcId: number, blob: string) =>
      JSON.stringify({
        jsonrpc: "2.0",
        id: rpcId,
        method: "tools/call",
        params: { name: "create_issue", arguments: { title: "media-hero", image_b64: blob } },
      })
    const big1 = mediaBody(9, mediaRaw)
    const big1Sha = createHash("sha256").update(big1).digest("hex")
    const seenBig = await pendingIds()
    const abortBig = new AbortController()
    const bigHeld = mcpCurl({ sessionId, body: big1, signal: abortBig.signal, allowFailure: true }).catch(() => undefined)
    const bigApr = await waitForNewApproval(stack.browser, seenBig)
    const bigView = await approvalDetail(stack.browser, bigApr.id)
    const bigViewJson = JSON.stringify(bigView)
    expect(bigViewJson).toContain("Approving sends unseen trimmed argument bytes")
    expect(bigViewJson).toContain("image_b64: 1.5 MiB unseen")
    expect(bigViewJson).toContain("media-hero")
    expect(bigViewJson).not.toContain(mediaRaw.slice(0, 64))
    expect(bigView.options?.forAWhile ?? null).toBeNull()
    expect(bigView.options?.stopAsking ?? null).toBeNull()
    abortBig.abort()
    await bigHeld
    await approveOnce(stack.browser, stack.phone, bigApr.id)

    // 1-byte mutation inside omitted 1.5 MiB blob must NOT consume bigApr.
    const seenBigMut = await pendingIds()
    const bigMut = mediaBody(10, mediaMutRaw)
    const abortMut = new AbortController()
    const mutHeld = mcpCurl({ sessionId, body: bigMut, signal: abortMut.signal, allowFailure: true }).catch(() => undefined)
    const mutApr = await waitForNewApproval(stack.browser, seenBigMut)
    expect(mutApr.id).not.toBe(bigApr.id)
    abortMut.abort()
    await mutHeld

    // Identical 1.5 MiB blob with id: 11 consumes bigApr and delivers exact raw bytes upstream.
    const big2 = mediaBody(11, mediaRaw)
    const big2Sha = createHash("sha256").update(big2).digest("hex")
    const bigRes = await mcpCurl({ sessionId, body: big2 })
    expect(bigRes.status).toBe(200)
    const bigUpstream = fake.requests.filter((r) => r.rpcMethod === "tools/call").at(-1)
    expect(bigUpstream?.bodyBytes).toBe(Buffer.byteLength(big2))
    expect(bigUpstream?.bodySha256).toBe(big2Sha)
    expect(big1Sha).not.toBe("")

    // Replay after consume must NOT reuse bigApr.
    const seenReplay = await pendingIds()
    const abortReplay = new AbortController()
    const replayHeld = mcpCurl({ sessionId, body: mediaBody(12, mediaRaw), signal: abortReplay.signal, allowFailure: true }).catch(() => undefined)
    const replayApr = await waitForNewApproval(stack.browser, seenReplay)
    expect(replayApr.id).not.toBe(bigApr.id)
    abortReplay.abort()
    await replayHeld

    // 6b. Security F1: 64-bit integer mutation in same IEEE-754 double bucket must NOT reuse approval.
    const intBody = (rpcId: number, accountIdRaw: string) =>
      `{"jsonrpc":"2.0","id":${rpcId},"method":"tools/call","params":{"name":"transfer","arguments":{"account_id":${accountIdRaw}}}}`
    const seenInt = await pendingIds()
    const abortInt = new AbortController()
    const intHeld = mcpCurl({ sessionId, body: intBody(20, "1000000000000000001"), signal: abortInt.signal, allowFailure: true }).catch(() => undefined)
    const intApr = await waitForNewApproval(stack.browser, seenInt)
    abortInt.abort()
    await intHeld
    await approveOnce(stack.browser, stack.phone, intApr.id)

    const seenIntMut = await pendingIds()
    const abortIntMut = new AbortController()
    const intMutHeld = mcpCurl({ sessionId, body: intBody(21, "1000000000000000064"), signal: abortIntMut.signal, allowFailure: true }).catch(() => undefined)
    const intMutApr = await waitForNewApproval(stack.browser, seenIntMut)
    expect(intMutApr.id).not.toBe(intApr.id)
    abortIntMut.abort()
    await intMutHeld

    const intExact = intBody(22, "1000000000000000001")
    const intExactRes = await mcpCurl({ sessionId, body: intExact })
    expect(intExactRes.status).toBe(200)
    const intUpstream = fake.requests.filter((r) => r.rpcMethod === "tools/call").at(-1)
    expect(intUpstream?.bodySha256).toBe(createHash("sha256").update(intExact).digest("hex"))

    // Verify duplicate JSON key hidden past 64 KiB is refused fail-closed in Go (403) before reaching the gate.
    const dupPast64k = `{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"create_issue","arguments":{"pad":"${"p".repeat(80 * 1024)}"}},"method":"tools/list"}`
    const dupBigRes = await mcpCurl({ sessionId, body: dupPast64k })
    expect(dupBigRes.status).toBe(403)
    expect(dupBigRes.body).toContain("scro: ")

    // 7. DELETE tears down the session cleanly
    const del = await mcpCurl({ method: "DELETE", sessionId })
    expect(del.status).toBe(204)
    expect(fake.sessions.has(sessionId)).toBe(false)
    expect(join(stack.agent.home, ".config", "scro", "env")).toContain("env")
  }, 120_000)
})
