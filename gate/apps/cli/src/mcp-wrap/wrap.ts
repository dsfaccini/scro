/**
 * `scro mcp wrap --name <server> [--agent <id>] [--credential <id>] -- <cmd> [args...]`:
 *
 * Wraps a local `stdio` MCP server subprocess:
 * 1. Loads the machine's scro env file (defeating default stdio env stripping in
 *    Codex and Pax across both Mode A and Mode B) and forwards `HTTPS_PROXY`,
 *    `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`,
 *    `NODE_USE_ENV_PROXY=1`, and vaulted placeholders to the child process.
 * 2. Passively observes `tools/list` responses on child `stdout` to cache
 *    `SHA-256(canonical(inputSchema))` per tool name.
 * 3. Intercepts client `tools/call`, `resources/read`, `prompts/get`, unknown
 *    methods, and malformed/batch JSON-RPC frames on `stdin`, authorizing each
 *    via `POST https://scro.agent/v1/agent/mcp/authorize` before forwarding to
 *    child `stdin`.
 * 4. Negotiates `SEP-2848` deferred tasks and `elicitation.url` hints strictly
 *    when declared by the client.
 */
import { spawn } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { existsSync } from "node:fs"
import { join } from "node:path"
import type { Readable, Writable } from "node:stream"
import {
  attachMcpElicitationUrlHint,
  buildCompletedMcpTaskResponse,
  buildDeferredMcpTaskResponse,
  buildWorkingMcpTaskResponse,
  canDeferMcpTask,
  emptyMcpClientCapabilities,
  extractJsonRpcContent,
  extractMcpClientCapabilities,
  extractMcpRpcId,
  extractToolsListCanonicalSchemas,
  losslessObjectField,
  type McpAgentAuthorizeRequest,
  McpAgentAuthorizeResponse,
  type McpClientCapabilities,
  parseLosslessJsonObject,
  parseTasksGetRequest,
} from "@scro/core/mcp"
import { agentPaths } from "@scro/core/github"
import { Console, Effect, Result } from "effect"
import { ScroClient } from "../client"
import { AgentMachine } from "../intake/source"
import { UsageError } from "../operations"
import { agentEnvFile, withEnvFileLoaded } from "../run"
import { escapeTerminal } from "../terminal"

const passthroughMethods = new Set([
  "initialize",
  "ping",
  "server/discover",
  "tools/list",
  "resources/list",
  "resources/templates/list",
  "prompts/list",
])

export type McpFrameRoute =
  | { readonly kind: "passthrough" }
  | { readonly kind: "tasks_get"; readonly rpcId: string | number | null; readonly taskId: string }
  | { readonly kind: "intercept"; readonly method: string; readonly toolName?: string }

/** Classifies one newline-delimited client JSON-RPC line for inline gating. */
export const classifyMcpStdioFrame = (rawLine: string): McpFrameRoute => {
  const parsed = parseLosslessJsonObject(rawLine)
  if (Result.isFailure(parsed)) {
    return { kind: "intercept", method: "malformed" }
  }
  const obj = parsed.success
  const methodNode = losslessObjectField(obj, "method")
  if (methodNode === undefined) {
    // JSON-RPC response (e.g. client answering server ping): pass through.
    if (losslessObjectField(obj, "result") !== undefined || losslessObjectField(obj, "error") !== undefined) {
      return { kind: "passthrough" }
    }
    return { kind: "intercept", method: "malformed" }
  }
  if (methodNode.kind !== "string" || methodNode.value === "") {
    return { kind: "intercept", method: "malformed" }
  }
  const method = methodNode.value
  if (passthroughMethods.has(method) || method.startsWith("notifications/")) {
    return { kind: "passthrough" }
  }
  if (method === "tasks/get") {
    const tg = parseTasksGetRequest(rawLine)
    if (tg !== undefined) return { kind: "tasks_get", rpcId: tg.rpcId, taskId: tg.taskId }
    return { kind: "intercept", method }
  }
  if (method === "tools/call") {
    const params = losslessObjectField(obj, "params")
    const nameNode = params !== undefined && params.kind === "object" ? losslessObjectField(params, "name") : undefined
    const toolName = nameNode !== undefined && nameNode.kind === "string" && nameNode.value !== "" ? nameNode.value : undefined
    return toolName === undefined ? { kind: "intercept", method } : { kind: "intercept", method, toolName }
  }
  return { kind: "intercept", method }
}

/**
 * Ensures the child process receives all proxy & CA variables needed across
 * Node/Bun, Python (`httpx`/`requests`), Rust (`rustls`), and Go clients.
 */
export const buildWrappedChildEnv = (
  baseEnv: Readonly<Record<string, string | undefined>>,
  home: string,
): Record<string, string> => {
  const out: Record<string, string> = {}
  for (const [key, value] of Object.entries(baseEnv)) {
    if (value !== undefined) out[key] = value
  }
  const hasProxy = (out["HTTPS_PROXY"] ?? "") !== "" || (out["https_proxy"] ?? "") !== ""
  if (hasProxy) {
    out["NODE_USE_ENV_PROXY"] = "1"
    const caBundle = join(home, ".config", "scro", "ca-bundle.pem")
    const caPem = join(home, ".config", "scro", "ca.pem")
    if ((out["SSL_CERT_FILE"] ?? "") === "" && existsSync(caBundle)) {
      out["SSL_CERT_FILE"] = caBundle
    }
    if ((out["REQUESTS_CA_BUNDLE"] ?? "") === "" && (out["SSL_CERT_FILE"] ?? "") !== "") {
      out["REQUESTS_CA_BUNDLE"] = out["SSL_CERT_FILE"] ?? ""
    }
    if ((out["NODE_EXTRA_CA_CERTS"] ?? "") === "") {
      if (existsSync(caPem)) out["NODE_EXTRA_CA_CERTS"] = caPem
      else if ((out["SSL_CERT_FILE"] ?? "") !== "") out["NODE_EXTRA_CA_CERTS"] = out["SSL_CERT_FILE"] ?? ""
    }
  }
  return out
}

/** Splits a byte stream into complete newline-delimited UTF-8 lines. */
const attachLineReader = (stream: Readable, onLine: (line: string) => void, onEnd?: () => void): void => {
  let pending = ""
  stream.setEncoding("utf8")
  stream.on("data", (chunk: string) => {
    pending += chunk
    let idx = pending.indexOf("\n")
    while (idx !== -1) {
      const line = pending.slice(0, idx).replace(/\r$/, "")
      pending = pending.slice(idx + 1)
      if (line.trim() !== "") onLine(line)
      idx = pending.indexOf("\n")
    }
  })
  stream.on("end", () => {
    const tail = pending.replace(/\r$/, "")
    if (tail.trim() !== "") onLine(tail)
    onEnd?.()
  })
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v)

const rpcIdKey = (id: string | number | null): string => `${typeof id}:${String(id)}`

const extractResponseRpcId = (rawJson: string): string | number | null | undefined => {
  let parsed: unknown
  try {
    parsed = JSON.parse(rawJson)
  } catch {
    return undefined
  }
  if (!isRecord(parsed) || parsed["method"] !== undefined) return undefined
  if (parsed["result"] === undefined && parsed["error"] === undefined) return undefined
  const id = parsed["id"]
  if (id === null || typeof id === "string" || typeof id === "number") return id
  return undefined
}

const messageTextFromJsonRpc = (rawJson: string): string => {
  try {
    const parsed: unknown = JSON.parse(rawJson)
    if (isRecord(parsed) && isRecord(parsed["result"]) && Array.isArray(parsed["result"]["content"])) {
      const first = parsed["result"]["content"][0]
      if (isRecord(first) && typeof first["text"] === "string") return first["text"]
    }
    if (isRecord(parsed) && isRecord(parsed["error"]) && typeof parsed["error"]["message"] === "string") {
      return parsed["error"]["message"]
    }
  } catch {
    // Fall through to default message.
  }
  return "scro: approval needed before this MCP tool call can run"
}

interface DeferredStdioTask {
  readonly taskId: string
  readonly approvalId: string
  readonly originalLine: string
  readonly originalRpcId: string | number | null
  readonly toolName?: string
  readonly approvalUrl?: string
  status: "working" | "completed"
  completedReply?: {
    readonly disposition: "approved-executed" | "denied-not-executed" | "approved-not-executed" | "execution-error" | "outcome-unknown"
    readonly isError: boolean
    readonly content: ReadonlyArray<unknown>
    readonly structuredContent?: unknown
  }
}

export interface RunMcpWrapOptions {
  readonly serverName: string
  readonly credentialId?: string
  readonly command: string
  readonly args: ReadonlyArray<string>
  readonly env: Readonly<Record<string, string>>
  readonly stdin: Readable
  readonly stdout: Writable
  readonly stderr: Writable
  readonly authorize: (req: McpAgentAuthorizeRequest) => Promise<McpAgentAuthorizeResponse>
  readonly forwardSignals?: boolean
}

/** Runs the wrapped stdio MCP server until the child exits. */
export const runMcpWrap = (options: RunMcpWrapOptions): Promise<number> =>
  new Promise<number>((resolve) => {
    const child = spawn(options.command, [...options.args], {
      env: options.env,
      stdio: ["pipe", "pipe", "pipe"],
    })
    const schemaHashes = new Map<string, string>()
    const deferredTasks = new Map<string, DeferredStdioTask>()
    const pendingTaskResponses = new Map<
      string,
      { readonly task: DeferredStdioTask; readonly taskGetRpcId: string | number | null; readonly resolve: () => void }
    >()
    let clientCaps: McpClientCapabilities = emptyMcpClientCapabilities
    let childExited = false
    let stdinEnded = false
    let pendingAuthCalls = 0
    let settled = false

    const writeOut = (line: string): void => {
      if (!options.stdout.destroyed && options.stdout.writable) {
        options.stdout.write(`${line}\n`)
      }
    }
    const writeChild = (line: string): void => {
      if (!childExited && !child.stdin.destroyed && child.stdin.writable) {
        child.stdin.write(`${line}\n`)
      }
    }
    const maybeEndChildStdin = (): void => {
      if (stdinEnded && pendingAuthCalls === 0 && pendingTaskResponses.size === 0 && !child.stdin.destroyed) {
        child.stdin.end()
      }
    }

    const onSigInt = () => {
      if (!childExited) child.kill("SIGINT")
    }
    const onSigTerm = () => {
      if (!childExited) child.kill("SIGTERM")
    }
    if (options.forwardSignals !== false) {
      process.once("SIGINT", onSigInt)
      process.once("SIGTERM", onSigTerm)
    }
    const finish = (code: number) => {
      if (settled) return
      settled = true
      if (options.forwardSignals !== false) {
        process.off("SIGINT", onSigInt)
        process.off("SIGTERM", onSigTerm)
      }
      resolve(code)
    }

    child.stderr.pipe(options.stderr, { end: false })
    options.stdout.on("error", () => undefined)
    child.stdin.on("error", () => undefined)

    attachLineReader(child.stdout, (line) => {
      // Passively cache inputSchema SHA-256 values from tools/list responses.
      for (const [toolName, canonical] of extractToolsListCanonicalSchemas(line)) {
        schemaHashes.set(toolName, createHash("sha256").update(canonical, "utf8").digest("hex"))
      }
      const respId = extractResponseRpcId(line)
      if (respId !== undefined) {
        const key = rpcIdKey(respId)
        const waiting = pendingTaskResponses.get(key)
        if (waiting !== undefined) {
          pendingTaskResponses.delete(key)
          const extracted = extractJsonRpcContent(line)
          waiting.task.status = "completed"
          waiting.task.completedReply = {
            disposition: extracted.isError ? "execution-error" : "approved-executed",
            isError: extracted.isError,
            content: extracted.content,
            ...(extracted.structuredContent === undefined ? {} : { structuredContent: extracted.structuredContent }),
          }
          writeOut(
            buildCompletedMcpTaskResponse({
              rpcId: waiting.taskGetRpcId,
              taskId: waiting.task.taskId,
              ...waiting.task.completedReply,
            }),
          )
          waiting.resolve()
          maybeEndChildStdin()
          return
        }
      }
      writeOut(line)
    })

    const handleFrame = async (line: string): Promise<void> => {
      clientCaps = extractMcpClientCapabilities(line, clientCaps)
      const route = classifyMcpStdioFrame(line)
      if (route.kind === "passthrough") {
        writeChild(line)
        return
      }
      if (route.kind === "tasks_get") {
        const task = deferredTasks.get(route.taskId)
        if (task === undefined) {
          writeOut(
            JSON.stringify({
              jsonrpc: "2.0",
              id: route.rpcId,
              error: { code: -32602, message: `scro: unknown taskId ${route.taskId}` },
            }),
          )
          return
        }
        if (task.status === "completed" && task.completedReply !== undefined) {
          writeOut(buildCompletedMcpTaskResponse({ rpcId: route.rpcId, taskId: task.taskId, ...task.completedReply }))
          return
        }
        const observedSchema = task.toolName === undefined ? undefined : schemaHashes.get(task.toolName)
        let decision: McpAgentAuthorizeResponse
        try {
          decision = await options.authorize({
            serverName: options.serverName,
            ...(options.credentialId === undefined ? {} : { credentialId: options.credentialId }),
            rawJsonRpcBody: task.originalLine,
            ...(observedSchema === undefined ? {} : { schemaSha256: observedSchema }),
          })
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err)
          writeOut(
            buildWorkingMcpTaskResponse({
              rpcId: route.rpcId,
              taskId: task.taskId,
              approvalId: task.approvalId,
              message: `scro: could not check approval ${task.approvalId}: ${msg}`,
              ...(task.approvalUrl === undefined ? {} : { approvalUrl: task.approvalUrl }),
            }),
          )
          return
        }
        if (decision.decision === "deny") {
          if (decision.pendingApproval) {
            writeOut(
              buildWorkingMcpTaskResponse({
                rpcId: route.rpcId,
                taskId: task.taskId,
                approvalId: decision.approvalId ?? task.approvalId,
                message: messageTextFromJsonRpc(decision.jsonRpcResponse),
                ...(decision.approvalUrl === undefined ? {} : { approvalUrl: decision.approvalUrl }),
              }),
            )
            return
          }
          task.status = "completed"
          task.completedReply = {
            disposition: "denied-not-executed",
            isError: true,
            content: [{ type: "text", text: messageTextFromJsonRpc(decision.jsonRpcResponse) }],
          }
          writeOut(buildCompletedMcpTaskResponse({ rpcId: route.rpcId, taskId: task.taskId, ...task.completedReply }))
          return
        }
        // Approved: forward the original call to child stdin and complete the task on response.
        const key = rpcIdKey(task.originalRpcId)
        await new Promise<void>((resolveWait) => {
          pendingTaskResponses.set(key, { task, taskGetRpcId: route.rpcId, resolve: resolveWait })
          writeChild(task.originalLine)
        })
        return
      }

      // Intercepted frame: ask gate inline before sending anything to child stdin.
      const observedSchema = route.toolName === undefined ? undefined : schemaHashes.get(route.toolName)
      let decision: McpAgentAuthorizeResponse
      try {
        decision = await options.authorize({
          serverName: options.serverName,
          ...(options.credentialId === undefined ? {} : { credentialId: options.credentialId }),
          rawJsonRpcBody: line,
          ...(observedSchema === undefined ? {} : { schemaSha256: observedSchema }),
        })
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        const rpcId = extractMcpRpcId(Buffer.from(line, "utf8"))
        writeOut(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpcId,
            error: { code: -32001, message: `scro: authorization failed: ${msg}` },
          }),
        )
        return
      }

      if (decision.decision === "allow") {
        writeChild(line)
        return
      }

      if (decision.pendingApproval && decision.approvalId !== undefined && canDeferMcpTask(clientCaps)) {
        const rpcId = extractMcpRpcId(Buffer.from(line, "utf8"))
        const taskId = `task_${randomBytes(12).toString("base64url")}`
        const approvalUrl = clientCaps.elicitationUrl ? decision.approvalUrl : undefined
        deferredTasks.set(taskId, {
          taskId,
          approvalId: decision.approvalId,
          originalLine: line,
          originalRpcId: rpcId,
          ...(route.toolName === undefined ? {} : { toolName: route.toolName }),
          ...(approvalUrl === undefined ? {} : { approvalUrl }),
          status: "working",
        })
        writeOut(
          buildDeferredMcpTaskResponse({
            rpcId,
            taskId,
            approvalId: decision.approvalId,
            message: messageTextFromJsonRpc(decision.jsonRpcResponse),
            ...(approvalUrl === undefined ? {} : { approvalUrl }),
          }),
        )
        return
      }

      if (clientCaps.elicitationUrl && decision.approvalUrl !== undefined) {
        writeOut(attachMcpElicitationUrlHint(decision.jsonRpcResponse, decision.approvalUrl))
        return
      }
      writeOut(decision.jsonRpcResponse)
    }

    attachLineReader(
      options.stdin,
      (line) => {
        pendingAuthCalls++
        void handleFrame(line).finally(() => {
          pendingAuthCalls--
          maybeEndChildStdin()
        })
      },
      () => {
        stdinEnded = true
        maybeEndChildStdin()
      },
    )

    child.on("error", (err: Error) => {
      childExited = true
      if (!options.stderr.destroyed && options.stderr.writable) {
        options.stderr.write(`scro: could not run ${options.command}: ${escapeTerminal(err.message)}\n`)
      }
      finish(127)
    })
    child.on("close", (code, signal) => {
      childExited = true
      for (const waiting of pendingTaskResponses.values()) {
        waiting.task.status = "completed"
        waiting.task.completedReply = {
          disposition: "outcome-unknown",
          isError: true,
          content: [{ type: "text", text: "scro: MCP child process exited before replying" }],
        }
        writeOut(
          buildCompletedMcpTaskResponse({
            rpcId: waiting.taskGetRpcId,
            taskId: waiting.task.taskId,
            ...waiting.task.completedReply,
          }),
        )
        waiting.resolve()
      }
      pendingTaskResponses.clear()
      if (signal !== null) finish(128)
      else finish(code ?? 0)
    })
  })

/** Effect wrapper for CLI `scro mcp wrap`. */
export const mcpWrap = (input: {
  readonly serverName: string
  readonly agent?: string
  readonly credentialId?: string
  readonly command: ReadonlyArray<string>
}) =>
  Effect.gen(function* () {
    const serverName = input.serverName.trim()
    if (serverName === "") {
      return yield* new UsageError({ message: "--name requires a non-empty MCP server name" })
    }
    const [cmd, ...args] = input.command
    if (cmd === undefined || cmd === "") {
      return yield* new UsageError({ message: "scro mcp wrap requires a command after --" })
    }
    const machine = yield* AgentMachine
    const envPath = input.agent === undefined ? undefined : yield* agentEnvFile(machine.home, input.agent)
    const reexecArgs = [
      "mcp",
      "wrap",
      "--name",
      serverName,
      ...(input.agent === undefined ? [] : ["--agent", input.agent]),
      ...(input.credentialId === undefined ? [] : ["--credential", input.credentialId]),
      "--",
      ...input.command,
    ]
    return yield* withEnvFileLoaded(
      reexecArgs,
      Effect.gen(function* () {
        const client = yield* ScroClient
        const childEnv = buildWrappedChildEnv(process.env, machine.home)
        const exitCode = yield* Effect.promise(() =>
          runMcpWrap({
            serverName,
            ...(input.credentialId === undefined ? {} : { credentialId: input.credentialId }),
            command: cmd,
            args,
            env: childEnv,
            stdin: process.stdin,
            stdout: process.stdout,
            stderr: process.stderr,
            authorize: (req) =>
              Effect.runPromise(
                client.call("POST", agentPaths.mcpAuthorize, McpAgentAuthorizeResponse, {
                  body: req,
                  // Exceeds the gate's 50 s hold so pending apr_… responses arrive cleanly.
                  timeoutMillis: 70_000,
                }),
              ),
          }),
        )
        if (exitCode !== 0) {
          yield* Console.error(`scro: wrapped MCP server ${escapeTerminal(serverName)} exited with ${exitCode}`)
        }
        return exitCode
      }),
      undefined,
      envPath,
    )
  })
