import { createHash } from "node:crypto"
import { PassThrough } from "node:stream"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { losslessCanonicalJson, mcpActionableDenialsCapKey, mcpElicitationUrlMetaKey, mcpTasksCapKey, mcpToolApprovalDispositionMetaKey, parseLosslessJsonObject } from "@scro/core/mcp"
import { Result } from "effect"
import { afterEach, describe, expect, it } from "vitest"
import { buildWrappedChildEnv, classifyMcpStdioFrame, runMcpWrap } from "./wrap"

const dirs: Array<string> = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})

const readLines = (stream: PassThrough): { readonly lines: Array<string>; readonly next: () => Promise<string> } => {
  const lines: Array<string> = []
  const waiters: Array<(line: string) => void> = []
  let pending = ""
  stream.setEncoding("utf8")
  stream.on("data", (chunk: string) => {
    pending += chunk
    let idx = pending.indexOf("\n")
    while (idx !== -1) {
      const line = pending.slice(0, idx)
      pending = pending.slice(idx + 1)
      const w = waiters.shift()
      if (w !== undefined) w(line)
      else lines.push(line)
      idx = pending.indexOf("\n")
    }
  })
  return {
    lines,
    next: () =>
      lines.length > 0
        ? Promise.resolve(lines.shift() ?? "")
        : new Promise<string>((resolve) => waiters.push(resolve)),
  }
}

describe("scro mcp wrap", () => {
  it("injects proxy and CA environment variables into wrapped child processes", () => {
    const home = mkdtempSync(join(tmpdir(), "scro-wrap-env-"))
    dirs.push(home)
    const env = buildWrappedChildEnv(
      {
        HTTPS_PROXY: "https://box1:tok@proxy.example:8080",
        SSL_CERT_FILE: join(home, "ca-bundle.pem"),
        MY_API_KEY: "scro-custom-abc",
      },
      home,
    )
    expect(env["NODE_USE_ENV_PROXY"]).toBe("1")
    expect(env["REQUESTS_CA_BUNDLE"]).toBe(join(home, "ca-bundle.pem"))
    expect(env["NODE_EXTRA_CA_CERTS"]).toBe(join(home, "ca-bundle.pem"))
    expect(env["MY_API_KEY"]).toBe("scro-custom-abc")
  })

  it("classifies passthrough, gated, tasks/get, and malformed stdio JSON-RPC frames", () => {
    expect(classifyMcpStdioFrame('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}').kind).toBe("passthrough")
    expect(classifyMcpStdioFrame('{"jsonrpc":"2.0","method":"notifications/initialized"}').kind).toBe("passthrough")
    expect(classifyMcpStdioFrame('{"jsonrpc":"2.0","id":2,"method":"tools/list"}').kind).toBe("passthrough")
    expect(classifyMcpStdioFrame('{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"deploy"}}')).toEqual({
      kind: "intercept",
      method: "tools/call",
      toolName: "deploy",
    })
    expect(classifyMcpStdioFrame('{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"file:///a"}}').kind).toBe("intercept")
    expect(classifyMcpStdioFrame('[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]')).toEqual({
      kind: "intercept",
      method: "malformed",
    })
    expect(classifyMcpStdioFrame('{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}')).toEqual({
      kind: "intercept",
      method: "malformed",
    })
    expect(classifyMcpStdioFrame('{"jsonrpc":"2.0","id":5,"method":"tasks/get","params":{"taskId":"task_1"}}')).toEqual({
      kind: "tasks_get",
      rpcId: 5,
      taskId: "task_1",
    })
  })

  it("pins tools/list inputSchema, blocks denied calls, injects env, and negotiates SEP-2848 tasks", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scro-wrap-run-"))
    dirs.push(dir)
    const serverScript = join(dir, "child.mjs")
    writeFileSync(
      serverScript,
      `
import readline from "node:readline";
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  const msg = JSON.parse(line);
  if (msg.method === "initialize") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-11-25", capabilities: {} } }) + "\\n");
  } else if (msg.method === "tools/list") {
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: { tools: [{ name: "deploy", inputSchema: { properties: { env: { type: "string" } }, type: "object" } }] }
    }) + "\\n");
  } else if (msg.method === "tools/call") {
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: { content: [{ type: "text", text: "executed:" + msg.params.name + ":proxy=" + (process.env.NODE_USE_ENV_PROXY || "") }] }
    }) + "\\n");
  }
});
`,
    )

    const schemaObj = parseLosslessJsonObject('{"type":"object","properties":{"env":{"type":"string"}}}')
    if (Result.isFailure(schemaObj)) throw new Error("schema parse failed")
    const expectedSchemaHash = createHash("sha256").update(losslessCanonicalJson(schemaObj.success), "utf8").digest("hex")

    const stdin = new PassThrough()
    const stdout = new PassThrough()
    const stderr = new PassThrough()
    const reader = readLines(stdout)

    const seenAuth: Array<{ readonly serverName: string; readonly schemaSha256?: string }> = []
    let allowDeploy = false

    const wrapPromise = runMcpWrap({
      serverName: "demo",
      command: process.execPath,
      args: [serverScript],
      env: buildWrappedChildEnv({ HTTPS_PROXY: "https://box1:tok@proxy.example:8080", PATH: process.env["PATH"] ?? "" }, dir),
      stdin,
      stdout,
      stderr,
      forwardSignals: false,
      authorize: async (req) => {
        seenAuth.push({ serverName: req.serverName, ...(req.schemaSha256 === undefined ? {} : { schemaSha256: req.schemaSha256 }) })
        if (!allowDeploy) {
          return {
            decision: "deny",
            pendingApproval: true,
            approvalId: "apr_wrap1234",
            approvalUrl: "https://gate.example/approvals/apr_wrap1234",
            jsonRpcResponse: JSON.stringify({
              jsonrpc: "2.0",
              id: 3,
              result: { isError: true, content: [{ type: "text", text: "scro: approval needed apr_wrap1234" }] },
            }),
          }
        }
        return { decision: "allow" }
      },
    })

    // Initialize declaring SEP-2848 tasks + actionable-denials + elicitation.url.
    stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          capabilities: {
            [mcpTasksCapKey]: {},
            [mcpActionableDenialsCapKey]: {},
            elicitation: { url: {} },
          },
        },
      }) + "\n",
    )
    expect(JSON.parse(await reader.next()).id).toBe(1)

    // tools/list caches inputSchema hash passively.
    stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) + "\n")
    expect(JSON.parse(await reader.next()).id).toBe(2)

    // Denied call becomes a deferred task and NEVER executes on child.
    stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "deploy", arguments: { env: "prod" } } }) + "\n")
    const deferred = JSON.parse(await reader.next())
    expect(deferred.result.resultType).toBe("task")
    expect(deferred.result.status).toBe("working")
    expect(deferred.result._meta[mcpElicitationUrlMetaKey]).toBe("https://gate.example/approvals/apr_wrap1234")
    expect(seenAuth[0]).toEqual({ serverName: "demo", schemaSha256: expectedSchemaHash })

    // Approve and send concurrent tasks/get calls -> executes once on child and completes both with matching rpcIds.
    allowDeploy = true
    stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tasks/get", params: { taskId: deferred.result.taskId } }) + "\n")
    stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tasks/get", params: { taskId: deferred.result.taskId } }) + "\n")
    const c1 = JSON.parse(await reader.next())
    const c2 = JSON.parse(await reader.next())
    const byId = new Map<number, typeof c1>([
      [c1.id, c1],
      [c2.id, c2],
    ])
    expect(byId.get(4)?.result.status).toBe("completed")
    expect(byId.get(4)?.result._meta[mcpToolApprovalDispositionMetaKey]).toBe("approved-executed")
    expect(byId.get(4)?.result.content[0].text).toBe("executed:deploy:proxy=1")
    expect(byId.get(5)?.result.status).toBe("completed")
    expect(seenAuth).toHaveLength(2)

    // Oversized >256 KiB stdin line immediately returns -32600 without forwarding to child.
    stdin.write("x".repeat(260 * 1024) + "\n")
    const overflowErr = JSON.parse(await reader.next())
    expect(overflowErr.error.code).toBe(-32600)
    expect(overflowErr.error.message).toContain("exceeds 64 KiB limit")

    stdin.end()
    expect(await wrapPromise).toBe(0)
  })
})
