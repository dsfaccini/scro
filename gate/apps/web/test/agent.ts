// Test-only helpers that call the agent API the way the proxy process's agent host
// forwards an agent's call: same path and body, plus the signed agent id.
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import { createServer as createTlsServer } from "node:https"
import type { AddressInfo } from "node:net"
import { Clock, Effect } from "effect"
import { agentApi } from "../src/server/agent/api"
import { agentSignature } from "../src/server/agent/signature"
import type { GateFence } from "../src/server/fence"
import type { AppServices } from "../src/server/runtime"
import { brokerSecret, origin } from "./harness"

export interface SignedCall {
  readonly method: string
  /** Path and query, as the agent sent them. */
  readonly path: string
  readonly body?: string | Uint8Array<ArrayBuffer>
  readonly headers?: Record<string, string>
  /** The agent's peer IP the proxy process signs; default `agentAddr`. */
  readonly agentAddr?: string
  /** The calling token's gated credentials (`gate:id,...`); default `defaultAgentCredentials`. */
  readonly agentCredentials?: string
  /** The ephemeral token's instance id; none for a capability token from token.mint. */
  readonly instanceId?: string
}

/** The agent's peer IP the test broker reports unless a call names another. */
export const agentAddr = "192.0.2.10"

/** The gated credentials the test broker signs unless a call or agent names others. */
export const defaultAgentCredentials = "github:github-main"

const encoder = new TextEncoder()

/** The headers the proxy process adds for `agentId`, signed at `timestamp` (unix seconds). */
export const brokerHeaders = (agentId: string, timestamp: string, call: SignedCall, secret = brokerSecret) => ({
  "x-scro-agent-id": agentId,
  "x-scro-agent-addr": call.agentAddr ?? agentAddr,
  "x-scro-agent-credentials": call.agentCredentials ?? defaultAgentCredentials,
  ...(call.instanceId === undefined ? {} : { "x-scro-instance-id": call.instanceId }),
  "x-scro-timestamp": timestamp,
  "x-scro-signature": agentSignature(secret, {
    agentId,
    ...(call.instanceId === undefined ? {} : { instanceId: call.instanceId }),
    agentAddr: call.agentAddr ?? agentAddr,
    agentCredentials: call.agentCredentials ?? defaultAgentCredentials,
    timestamp,
    method: call.method,
    pathAndQuery: call.path,
    body: typeof call.body === "string" ? encoder.encode(call.body) : (call.body ?? new Uint8Array()),
  }),
})

/** The request scro receives for a forwarded call, signed now by the clock. */
export const brokerRequest = (agentId: string, call: SignedCall) =>
  Effect.gen(function* () {
    const timestamp = String(Math.floor((yield* Clock.currentTimeMillis) / 1000))
    return new Request(`${origin}${call.path}`, {
      method: call.method,
      headers: {
        ...(call.body === undefined ? {} : { "content-type": "application/json" }),
        ...call.headers,
        ...brokerHeaders(agentId, timestamp, call),
      },
      ...(call.body === undefined ? {} : { body: call.body }),
    })
  })

export interface AgentReply {
  readonly status: number
  readonly body: unknown
  readonly headers: Headers
}

export const send = (request: Request) =>
  agentApi(request).pipe(
    Effect.flatMap((response) =>
      Effect.promise((): Promise<unknown> => response.json()).pipe(
        Effect.map((body): AgentReply => ({ status: response.status, body, headers: response.headers })),
      ),
    ),
  )

let nonce = 0

/**
 * An agent behind the proxy process. Each call carries a fresh `n` query parameter,
 * as the CLI does, so two equal calls in one second sign differently.
 */
export class TestAgent {
  constructor(
    readonly agentId: string,
    readonly agentCredentials: string = defaultAgentCredentials,
    /** The ephemeral token's instance id; none for a capability token from token.mint. */
    readonly instanceId?: string,
  ) {}

  get(path: string) {
    return this.call({ method: "GET", path })
  }

  post(path: string, body: unknown) {
    return this.call({ method: "POST", path, body: JSON.stringify(body) })
  }

  call(call: SignedCall) {
    const path = `${call.path}${call.path.includes("?") ? "&" : "?"}n=${nonce++}`
    const instance = this.instanceId === undefined ? {} : { instanceId: this.instanceId }
    return Effect.flatMap(brokerRequest(this.agentId, { agentCredentials: this.agentCredentials, ...instance, ...call, path }), send)
  }
}

/**
 * An HTTP server on 127.0.0.1 that plays the proxy process's agent host in front of
 * the agent API: it drops the client's `X-Scro-*` headers and signs each
 * call for `agentId`, or forwards it unsigned when `agentId` is `null`. With
 * `tls` it serves HTTPS with that key and certificate. Returns its URL; the
 * server closes with the scope.
 */
export interface ServeAgentApiOptions {
  readonly tls?: { readonly key: string; readonly cert: string }
  readonly agentCredentials?: string
  /** The ephemeral token's instance id the agent host signs; none for a capability token from token.mint. */
  readonly instanceId?: string
  /** Optional reply served for `GET /v1/token`, as the proxy agent host serves it. */
  readonly token?: unknown
}

export const serveAgentApi = (
  agentId: string | null,
  options?: { readonly key: string; readonly cert: string } | ServeAgentApiOptions,
) =>
  Effect.gen(function* () {
    const tls = options !== undefined && "key" in options ? options : options?.tls
    const agentCredentials = options !== undefined && !("key" in options) ? options.agentCredentials : undefined
    const tokenReply = options !== undefined && !("key" in options) ? options.token : undefined
    const instanceId = options !== undefined && !("key" in options) ? options.instanceId : undefined
    const context = yield* Effect.context<Exclude<AppServices, GateFence>>()
    const forward = (method: string, path: string, headers: Headers, body: Uint8Array<ArrayBuffer>) =>
      Effect.runPromiseWith(context)(
        Effect.gen(function* () {
          if (method === "GET" && path === "/v1/token") {
            return tokenReply === undefined
              ? Response.json({ error: "not_found", message: "scro: not found" }, { status: 404 })
              : Response.json(tokenReply, { status: 200 })
          }
          const egress = Array.from(headers.keys()).filter((name) => name.startsWith("x-scro-"))
          for (const name of egress) headers.delete(name)
          if (agentId !== null) {
            const timestamp = String(Math.floor((yield* Clock.currentTimeMillis) / 1000))
            for (const [name, value] of Object.entries(
              brokerHeaders(agentId, timestamp, {
                method,
                path,
                body,
                ...(agentCredentials === undefined ? {} : { agentCredentials }),
                ...(instanceId === undefined ? {} : { instanceId }),
              }),
            )) {
              headers.set(name, value)
            }
          }
          const hasBody = method !== "GET" && method !== "HEAD"
          return yield* agentApi(new Request(`${origin}${path}`, { method, headers, ...(hasBody ? { body } : {}) }))
        }),
      )
    const handle = (req: IncomingMessage, res: ServerResponse) => {
      const chunks: Array<Uint8Array> = []
      req.on("data", (chunk: Uint8Array) => chunks.push(chunk))
      req.on("end", () => {
        const headers = new Headers()
        for (const [name, value] of Object.entries(req.headers)) {
          const hopByHop = ["host", "connection", "content-length", "transfer-encoding", "keep-alive"].includes(name)
          if (typeof value === "string" && !hopByHop) headers.set(name, value)
        }
        void forward(req.method ?? "GET", req.url ?? "/", headers, Buffer.concat(chunks)).then(async (response) => {
          res.writeHead(response.status, Object.fromEntries(response.headers))
          res.end(Buffer.from(await response.arrayBuffer()))
        })
      })
    }
    const server = tls === undefined ? createServer(handle) : createTlsServer(tls, handle)
    yield* Effect.acquireRelease(
      Effect.callback<void>((resume) => {
        server.listen(0, "127.0.0.1", () => resume(Effect.void))
      }),
      () =>
        Effect.callback<void>((resume) => {
          server.closeAllConnections()
          server.close(() => resume(Effect.void))
        }),
    )
    const address: AddressInfo | string | null = server.address()
    if (address === null || typeof address === "string") return yield* Effect.die("server has no port")
    return `${tls === undefined ? "http" : "https"}://127.0.0.1:${address.port}`
  })
