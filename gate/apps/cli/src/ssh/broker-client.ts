/**
 * Calls `https://ssh.scro.agent`, the proxy process's SSH broker
 * (`proxy/docs/seam.md`), through the machine's own `HTTPS_PROXY`: the token
 * forwarder or a session it minted, or the proxy listener itself.
 */
import { readFile } from "node:fs/promises"
import { request as httpRequest } from "node:http"
import { join } from "node:path"
import { Option, Schema } from "effect"
import { openProxyTunnel } from "../gateway/server"

export const sshBrokerHost = "ssh.scro.agent"

/** Past the proxy process's own 92 s hold, so its refusal arrives and not a timeout. */
export const signTimeoutMillis = 95_000
const callTimeoutMillis = 15_000
const maxReplyBytes = 1024 * 1024

/** The proxy a caller's requests go through, and the CA that proves it. */
export interface BrokerEndpoint {
  readonly proxyUrl: string
  readonly caPem: string
}

/** How scro refused, or why no answer came. */
export interface BrokerRefusal {
  /** The refusal's code, or `unreachable` when none came. */
  readonly code: string
  readonly message: string
  readonly approval_url?: string
}

export type BrokerReply<A> = { readonly _tag: "Ok"; readonly value: A } | ({ readonly _tag: "Refused" } & BrokerRefusal)

const RefusalBody = Schema.Struct({
  error: Schema.String,
  message: Schema.String,
  approval_url: Schema.optionalKey(Schema.String),
})

const Base64 = Schema.String.check(Schema.isPattern(/^[A-Za-z0-9+/]*={0,2}$/))

export const SshIdentity = Schema.Struct({
  credential_id: Schema.String,
  algorithm: Schema.String,
  public_key_blob_b64: Base64,
  public_key_line: Schema.String,
  fingerprint_sha256: Schema.String,
  comment: Schema.String,
  deprecated_after: Schema.optionalKey(Schema.String),
})
export type SshIdentity = typeof SshIdentity.Type
export const IdentitiesReply = Schema.Struct({ identities: Schema.Array(SshIdentity) })

export const SshTargetView = Schema.Struct({
  id: Schema.String,
  label: Schema.String,
  env: Schema.String,
  dial_host: Schema.String,
  port: Schema.Int,
  host_keys: Schema.Array(Schema.Struct({ algorithm: Schema.String, public_key_b64: Schema.String, fingerprint_sha256: Schema.String })),
  allowed_users: Schema.Array(Schema.String),
  allowed_credential_ids: Schema.Array(Schema.String),
  approver_requirement: Schema.String,
  revision: Schema.Int,
  contract_sha256: Schema.String,
  updated_at: Schema.String,
})
export type SshTargetView = typeof SshTargetView.Type
export const TargetsReply = Schema.Struct({ targets: Schema.Array(SshTargetView) })

export const SignReply = Schema.Struct({ signature_b64: Base64 })
export const DialCheckReply = Schema.Struct({ ok: Schema.Literal(true), lease_ttl_ms: Schema.Int.check(Schema.isGreaterThan(0)) })

const unreachable = (message: string): { readonly _tag: "Refused" } & BrokerRefusal => ({
  _tag: "Refused",
  code: "unreachable",
  message: message.startsWith("scro:") ? message : `scro: ${message}`,
})

/** One call to the SSH broker. `signal` ends it early, and with it a login that waits for approval. */
export const callSshBroker = async <A>(
  endpoint: BrokerEndpoint,
  method: "GET" | "POST",
  path: string,
  schema: Schema.Decoder<A>,
  options: { readonly body?: unknown; readonly timeoutMillis?: number; readonly signal?: AbortSignal } = {},
): Promise<BrokerReply<A>> => {
  const proxyUrl = URL.parse(endpoint.proxyUrl)
  if (proxyUrl === null) return unreachable("HTTPS_PROXY is no URL")
  const opened = await openProxyTunnel(proxyUrl, sshBrokerHost, 443, endpoint.caPem)
  if (opened._tag !== "Connected") {
    // A refused CONNECT is scro's answer; a broken one is no answer.
    return { ...unreachable(opened.reason), ...(opened._tag === "Refused" ? { code: "connect_refused" } : {}) }
  }
  const { socket } = opened
  if (options.signal?.aborted === true) {
    socket.destroy()
    return unreachable("the SSH client went away")
  }
  const payload = options.body === undefined ? undefined : Buffer.from(JSON.stringify(options.body), "utf8")
  const reply = await new Promise<{ readonly status: number; readonly text: string } | string>((resolve) => {
    let settled = false
    const settle = (value: { readonly status: number; readonly text: string } | string) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      options.signal?.removeEventListener("abort", onAbort)
      socket.destroy()
      resolve(value)
    }
    const onAbort = () => settle("the SSH client went away")
    const timer = setTimeout(() => settle("the proxy process did not answer in time"), options.timeoutMillis ?? callTimeoutMillis)
    options.signal?.addEventListener("abort", onAbort, { once: true })
    const req = httpRequest(
      {
        host: sshBrokerHost,
        port: 443,
        method,
        path,
        headers: {
          Host: sshBrokerHost,
          Accept: "application/json",
          Connection: "close",
          ...(payload === undefined ? {} : { "Content-Type": "application/json", "Content-Length": payload.length }),
        },
        createConnection: () => socket,
      },
      (res) => {
        const chunks: Array<Buffer> = []
        let total = 0
        res.on("data", (chunk: Buffer) => {
          total += chunk.length
          if (total > maxReplyBytes) settle("the proxy process sent an oversized reply")
          else chunks.push(chunk)
        })
        res.on("end", () => settle({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8") }))
        res.on("error", (error) => settle(error.message))
      },
    )
    req.on("error", (error) => settle(error.message))
    req.end(payload)
  })
  if (typeof reply === "string") return unreachable(reply)
  if (reply.status !== 200) {
    const refusal = Schema.decodeUnknownOption(Schema.fromJsonString(RefusalBody))(reply.text)
    if (Option.isNone(refusal)) return { ...unreachable(`the proxy process answered ${reply.status}; it may be older than this CLI`), code: `http_${reply.status}` }
    const { error, message, approval_url } = refusal.value
    return { _tag: "Refused", code: error, message, ...(approval_url === undefined ? {} : { approval_url }) }
  }
  const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(schema))(reply.text)
  return Option.isSome(decoded) ? { _tag: "Ok", value: decoded.value } : unreachable("the proxy process sent a reply this CLI cannot read")
}

/** `endpoint` for `proxyUrl` with the proxy CA this machine pins, or why there is none. */
export const brokerEndpoint = async (home: string, proxyUrl: string | undefined): Promise<BrokerEndpoint | string> => {
  if (proxyUrl === undefined || proxyUrl === "") return "scro: this machine has no machine token; run scro setup forwarder first"
  const caPem = await readFile(join(home, ".config", "scro", "ca.pem"), "utf8").catch(() => undefined)
  return caPem === undefined ? "scro: cannot read the proxy CA at ~/.config/scro/ca.pem; run scro setup env" : { proxyUrl, caPem }
}
