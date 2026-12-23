/**
 * Credential-free stdio-to-Streamable-HTTP bridge for `scro mcp wrap --url`.
 *
 * Strictly restricts `--url` to `https://pg.scro.agent/mcp/<target_id>`, relays
 * newline-delimited JSON-RPC 2.0 frames over `openProxyTunnel`, and implements
 * `SEP-2848` `tasks/get` deferred approval polling and replay.
 */
import { existsSync, readFileSync } from "node:fs"
import { request as httpRequest } from "node:http"
import { join } from "node:path"
import {
  attachMcpElicitationUrlHint,
  buildCompletedMcpTaskResponse,
  buildDeferredMcpTaskResponse,
  buildWorkingMcpTaskResponse,
  canDeferMcpTask,
  emptyMcpClientCapabilities,
  extractMcpClientCapabilities,
  extractMcpRpcId,
  losslessObjectField,
  type McpClientCapabilities,
  parseLosslessJsonObject,
  parseTasksGetRequest,
} from "@scro/core/mcp"
import { Result, Schema } from "effect"
import { openProxyTunnel } from "../gateway/server"

const maxBridgeLineBytes = 64 * 1024
const maxDeferredTasks = 256
const pgTargetPathPattern = /^\/mcp\/([a-z][a-z0-9-]{1,47})$/

export interface BridgeHttpResponse {
  readonly status: number
  readonly headers: Readonly<Record<string, string | undefined>>
  readonly body: string
}

export interface RemoteBridgeDeps {
  readonly postTarget?: (targetUrl: URL, body: string) => Promise<BridgeHttpResponse>
  readonly getApprovalStatus?: (approvalId: string) => Promise<BridgeHttpResponse>
}

/** Strictly validates that `--url` points to `https://pg.scro.agent/mcp/<target_id>`. */
export const validatePgTargetUrl = (raw: string): URL => {
  const targetUrl = new URL(raw)
  if (targetUrl.protocol !== "https:") {
    throw new Error("scro mcp wrap --url requires an https://pg.scro.agent/mcp/<target_id> URL")
  }
  if (targetUrl.hostname.toLowerCase() !== "pg.scro.agent") {
    throw new Error("scro mcp wrap --url only permits host pg.scro.agent")
  }
  if (targetUrl.port !== "" && targetUrl.port !== "443") {
    throw new Error("scro mcp wrap --url only permits port 443")
  }
  if (targetUrl.username !== "" || targetUrl.password !== "") {
    throw new Error("scro mcp wrap --url must not include userinfo")
  }
  if (targetUrl.search !== "" || targetUrl.hash !== "") {
    throw new Error("scro mcp wrap --url must not include query parameters or fragments")
  }
  if (!pgTargetPathPattern.test(targetUrl.pathname)) {
    throw new Error("scro mcp wrap --url path must be /mcp/<target_id>")
  }
  return targetUrl
}

const requestOverTunnel = async (
  proxyUrl: URL,
  proxyCaPem: string,
  method: "GET" | "POST",
  url: URL,
  body?: string,
): Promise<BridgeHttpResponse> => {
  const port = url.port === "" ? 443 : Number(url.port)
  const opened = await openProxyTunnel(proxyUrl, url.hostname, port, proxyCaPem)
  if (opened._tag !== "Connected") {
    throw new Error(opened.reason)
  }
  const socket = opened.socket
  const headers: Record<string, string | number> = {
    Host: url.host,
    Accept: "application/json, text/event-stream",
    Connection: "close",
  }
  if (body !== undefined) {
    headers["Content-Type"] = "application/json"
    headers["Content-Length"] = Buffer.byteLength(body, "utf8")
  }
  return await new Promise<BridgeHttpResponse>((resolve, reject) => {
    const req = httpRequest(
      {
        host: url.hostname,
        port,
        path: `${url.pathname}${url.search}`,
        method,
        headers,
        createConnection: () => socket,
      },
      (res) => {
        const chunks: Array<Buffer> = []
        res.on("data", (chunk: Buffer) => chunks.push(chunk))
        res.on("end", () => {
          const outHeaders: Record<string, string | undefined> = {}
          for (const [k, v] of Object.entries(res.headers)) {
            if (typeof v === "string") outHeaders[k.toLowerCase()] = v
            else if (Array.isArray(v) && v.length > 0) outHeaders[k.toLowerCase()] = v[0]
          }
          resolve({
            status: res.statusCode ?? 502,
            headers: outHeaders,
            body: Buffer.concat(chunks).toString("utf8"),
          })
        })
      },
    )
    req.on("error", reject)
    if (body !== undefined) req.write(body)
    req.end()
  })
}

const ApprovalPollBody = Schema.fromJsonString(
  Schema.Struct({
    status: Schema.String,
    message: Schema.optionalKey(Schema.String),
  }),
)

const CompletedToolResult = Schema.fromJsonString(
  Schema.Struct({
    result: Schema.optionalKey(
      Schema.Struct({
        isError: Schema.optionalKey(Schema.Boolean),
        content: Schema.optionalKey(Schema.Array(Schema.Struct({ type: Schema.String, text: Schema.optionalKey(Schema.String) }))),
        structuredContent: Schema.optionalKey(Schema.Unknown),
      }),
    ),
    error: Schema.optionalKey(Schema.Struct({ message: Schema.String })),
  }),
)

interface DeferredPgTask {
  readonly taskId: string
  readonly approvalId: string
  readonly approvalUrl: string
  readonly originalLine: string
  status: "working" | "completed"
  inFlight?: Promise<void> | undefined
  completedReply?: {
    readonly disposition: "approved-executed" | "denied-not-executed" | "execution-error"
    readonly isError: boolean
    readonly content: ReadonlyArray<{ readonly type: "text"; readonly text: string }>
    readonly structuredContent?: unknown
  }
}

export const runRemoteMcpBridge = async (input: {
  readonly url: string
  readonly proxyUrl: URL
  readonly home: string
  readonly stdin?: NodeJS.ReadableStream
  readonly stdout?: NodeJS.WritableStream
  readonly deps?: RemoteBridgeDeps
}): Promise<number> => {
  const targetUrl = validatePgTargetUrl(input.url)
  const readCaPem = () => {
    const defaultCaPath = join(input.home, ".config", "scro", "ca.pem")
    const caPath = existsSync(defaultCaPath) ? defaultCaPath : (process.env["SSL_CERT_FILE"] ?? defaultCaPath)
    return readFileSync(caPath, "utf8")
  }
  const postTarget =
    input.deps?.postTarget ??
    ((url: URL, body: string) => requestOverTunnel(input.proxyUrl, readCaPem(), "POST", url, body))
  const getApprovalStatus =
    input.deps?.getApprovalStatus ??
    ((approvalId: string) => {
      const statusUrl = new URL(`https://scro.agent/v1/agent/approvals/${encodeURIComponent(approvalId)}`)
      return requestOverTunnel(input.proxyUrl, readCaPem(), "GET", statusUrl)
    })

  const stdin = input.stdin ?? process.stdin
  const stdout = input.stdout ?? process.stdout
  let caps: McpClientCapabilities = emptyMcpClientCapabilities
  const deferredTasks = new Map<string, DeferredPgTask>()
  let buffer = ""
  let discardingOversized = false

  const writeLine = (line: string) => {
    stdout.write(`${line}\n`)
  }

  const pruneDeferredTasks = () => {
    if (deferredTasks.size <= maxDeferredTasks) return
    for (const [id, entry] of deferredTasks) {
      if (deferredTasks.size <= maxDeferredTasks) break
      if (entry.status === "completed") {
        deferredTasks.delete(id)
      }
    }
  }

  const resolveTaskPoll = async (task: DeferredPgTask): Promise<void> => {
    const poll = await getApprovalStatus(task.approvalId)
    if (poll.status !== 200) return
    const decoded = Schema.decodeUnknownOption(ApprovalPollBody)(poll.body)
    if (decoded._tag === "None") return
    const st = decoded.value.status
    if (st === "pending") return
    if (st !== "approved") {
      task.status = "completed"
      task.completedReply = {
        disposition: "denied-not-executed",
        isError: true,
        content: [
          {
            type: "text",
            text: decoded.value.message ?? `scro: approval ${task.approvalId} is ${st}`,
          },
        ],
      }
      pruneDeferredTasks()
      return
    }
    // Approved: replay stored tools/call once over the tunnel.
    const replay = await postTarget(targetUrl, task.originalLine)
    const parsedReply = Schema.decodeUnknownOption(CompletedToolResult)(replay.body)
    if (parsedReply._tag === "None" || parsedReply.value.error !== undefined) {
      const errText =
        parsedReply._tag === "Some" && parsedReply.value.error !== undefined
          ? parsedReply.value.error.message
          : `scro: replay failed (HTTP ${replay.status})`
      task.status = "completed"
      task.completedReply = {
        disposition: "execution-error",
        isError: true,
        content: [{ type: "text", text: errText }],
      }
      pruneDeferredTasks()
      return
    }
    const r = parsedReply.value.result
    const isErr = r?.isError === true
    const textContent = (r?.content ?? []).map((item) => ({
      type: "text" as const,
      text: item.text ?? "",
    }))
    task.status = "completed"
    task.completedReply = {
      disposition: isErr ? "execution-error" : "approved-executed",
      isError: isErr,
      content: textContent.length > 0 ? textContent : [{ type: "text", text: replay.body.trim() }],
      ...(r?.structuredContent === undefined ? {} : { structuredContent: r.structuredContent }),
    }
    pruneDeferredTasks()
  }

  const handleTasksGet = async (rpcId: string | number | null, taskId: string) => {
    const task = deferredTasks.get(taskId)
    if (task === undefined) {
      writeLine(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpcId,
          error: { code: -32602, message: `scro: unknown taskId ${taskId}` },
        }),
      )
      return
    }
    if (task.status === "completed" && task.completedReply !== undefined) {
      writeLine(buildCompletedMcpTaskResponse({ rpcId, taskId: task.taskId, ...task.completedReply }))
      return
    }
    if (task.inFlight === undefined) {
      task.inFlight = resolveTaskPoll(task).finally(() => {
        task.inFlight = undefined
      })
    }
    await task.inFlight
    if (task.status === "completed" && task.completedReply !== undefined) {
      writeLine(buildCompletedMcpTaskResponse({ rpcId, taskId: task.taskId, ...task.completedReply }))
      return
    }
    writeLine(
      buildWorkingMcpTaskResponse({
        rpcId,
        taskId: task.taskId,
        approvalId: task.approvalId,
        message: `scro: waiting for approval ${task.approvalId}`,
        approvalUrl: task.approvalUrl,
      }),
    )
  }

  const handleLine = async (raw: string) => {
    if (Buffer.byteLength(raw, "utf8") > maxBridgeLineBytes) {
      const rpcId = extractMcpRpcId(Buffer.from(raw, "utf8"))
      writeLine(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpcId,
          error: { code: -32600, message: "scro: request exceeds 64 KiB limit" },
        }),
      )
      return
    }
    const parsed = parseLosslessJsonObject(raw)
    if (Result.isSuccess(parsed)) {
      const methodNode = losslessObjectField(parsed.success, "method")
      if (methodNode?.kind === "string" && methodNode.value === "initialize") {
        caps = extractMcpClientCapabilities(raw)
      }
      if (methodNode?.kind === "string" && methodNode.value === "tasks/get") {
        const tg = parseTasksGetRequest(raw)
        if (tg !== undefined) {
          try {
            await handleTasksGet(tg.rpcId, tg.taskId)
          } catch (err) {
            const message = err instanceof Error ? err.message : "bridge transport failed"
            writeLine(
              JSON.stringify({
                jsonrpc: "2.0",
                id: tg.rpcId,
                error: { code: -32001, message: message.startsWith("scro:") ? message : `scro: ${message}` },
              }),
            )
          }
          return
        }
      }
    }
    try {
      const reply = await postTarget(targetUrl, raw)
      if (reply.status === 202 || reply.body.trim() === "") return
      const approvalId = reply.headers["scro-approval-id"]
      const approvalUrl = reply.headers["scro-approval-url"]
      if (approvalId !== undefined && approvalUrl !== undefined) {
        const rpcId = extractMcpRpcId(Buffer.from(raw, "utf8"))
        if (canDeferMcpTask(caps)) {
          deferredTasks.set(approvalId, {
            taskId: approvalId,
            approvalId,
            approvalUrl,
            originalLine: raw,
            status: "working",
          })
          pruneDeferredTasks()
          writeLine(
            buildDeferredMcpTaskResponse({
              rpcId,
              taskId: approvalId,
              approvalId,
              message: `scro: [SCRO_PENDING_APPROVAL] approval required (${approvalId}) — approve in scro and retry with identical arguments`,
              approvalUrl,
            }),
          )
          return
        }
        writeLine(attachMcpElicitationUrlHint(reply.body.trim(), approvalUrl))
        return
      }
      writeLine(reply.body.trim())
    } catch (err) {
      const rpcId = extractMcpRpcId(Buffer.from(raw, "utf8"))
      const message = err instanceof Error ? err.message : "bridge transport failed"
      writeLine(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpcId,
          error: { code: -32001, message: message.startsWith("scro:") ? message : `scro: ${message}` },
        }),
      )
    }
  }

  await new Promise<void>((resolve) => {
    const chain = { current: Promise.resolve() }
    stdin.setEncoding("utf8")
    stdin.on("data", (chunk: string) => {
      if (discardingOversized) {
        const nl = chunk.indexOf("\n")
        if (nl === -1) return
        discardingOversized = false
        const rest = chunk.slice(nl + 1)
        if (rest === "") return
        chunk = rest
      }
      if (Buffer.byteLength(buffer, "utf8") + Buffer.byteLength(chunk, "utf8") > maxBridgeLineBytes * 2) {
        const nl = chunk.indexOf("\n")
        if (nl === -1) {
          buffer = ""
          discardingOversized = true
          writeLine(
            JSON.stringify({
              jsonrpc: "2.0",
              id: null,
              error: { code: -32600, message: "scro: request exceeds 64 KiB limit" },
            }),
          )
          return
        }
        const firstLine = `${buffer}${chunk.slice(0, nl)}`.replace(/\r$/, "")
        buffer = ""
        if (Buffer.byteLength(firstLine, "utf8") > maxBridgeLineBytes) {
          writeLine(
            JSON.stringify({
              jsonrpc: "2.0",
              id: extractMcpRpcId(Buffer.from(firstLine, "utf8")),
              error: { code: -32600, message: "scro: request exceeds 64 KiB limit" },
            }),
          )
        } else if (firstLine.trim() !== "") {
          chain.current = chain.current.then(() => handleLine(firstLine))
        }
        chunk = chunk.slice(nl + 1)
      }
      buffer += chunk
      let idx = buffer.indexOf("\n")
      while (idx !== -1) {
        const line = buffer.slice(0, idx).replace(/\r$/, "")
        buffer = buffer.slice(idx + 1)
        if (line.trim() !== "") {
          chain.current = chain.current.then(() => handleLine(line))
        }
        idx = buffer.indexOf("\n")
      }
    })
    stdin.on("end", () => {
      if (!discardingOversized) {
        const tail = buffer.replace(/\r$/, "").trim()
        if (tail !== "") {
          chain.current = chain.current.then(() => handleLine(tail))
        }
      }
      void chain.current.then(() => resolve())
    })
  })
  return 0
}
