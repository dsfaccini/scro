/**
 * Bounded offline retry queue and machine-key-authenticated client for
 * `POST https://scro.agent/v1/forwarder/canary-{prepare,activate,retire,report,status}`.
 *
 * Caps queued reports at 64 entries with a 15-minute TTL, deduplicated by
 * `event_id`. Never carries raw decoy values, target URLs, or argv.
 */
import { createHash, randomBytes } from "node:crypto"
import { isIP } from "node:net"
import { connect as connectTls } from "node:tls"
import { exportConnectKeyingMaterial, KEY_PROOF_HEADER, type MachineKeySigner, signKeyProofHeader, tokenIdFromCapabilityToken } from "./keys"
import type { AgentTokenRecord } from "./store"

export const forwarderCanaryRpcDomain = "scro/v1/forwarder-canary-rpc\0"
export const forwarderTimestampHeader = "X-Scro-Forwarder-Timestamp"
export const forwarderNonceHeader = "X-Scro-Forwarder-Nonce"
export const forwarderSignatureHeader = "X-Scro-Forwarder-Signature"

/** Canonical message signed by `<agent>.key` on every inner `/v1/forwarder/canary-*` request. */
export const forwarderCanaryRpcMessage = (input: {
  readonly method: string
  readonly path: string
  readonly timestampSec: string
  readonly nonceHex: string
  readonly rawBody: Uint8Array
}): Buffer => {
  const bodySha = createHash("sha256").update(input.rawBody).digest("hex")
  return Buffer.concat([
    Buffer.from(forwarderCanaryRpcDomain, "utf8"),
    Buffer.from(input.method, "utf8"),
    Buffer.from([0]),
    Buffer.from(input.path, "utf8"),
    Buffer.from([0]),
    Buffer.from(input.timestampSec, "utf8"),
    Buffer.from([0]),
    Buffer.from(input.nonceHex, "utf8"),
    Buffer.from([0]),
    Buffer.from(bodySha, "utf8"),
  ])
}

export const maxOfflineCanaryReports = 64
export const offlineCanaryReportTtlMillis = 15 * 60_000

export interface LocalPeerEvidence {
  readonly uid?: number
  readonly pid?: number
  readonly executable_path?: string
}

export interface PendingCanaryReport {
  readonly event_id: string
  readonly agent_id: string
  readonly canary_id: string
  readonly generation: number
  readonly local_peer?: LocalPeerEvidence
  readonly queued_at_ms: number
}

/** Bounded in-memory offline retry queue for forwarder canary reports. */
export class CanaryReportQueue {
  private readonly items: Array<PendingCanaryReport> = []
  private readonly seenIds = new Set<string>()
  private readonly nowFn: () => number

  constructor(nowFn: () => number = () => Date.now()) {
    this.nowFn = nowFn
  }

  enqueue(input: Omit<PendingCanaryReport, "event_id" | "queued_at_ms"> & { readonly event_id?: string }): PendingCanaryReport {
    const now = this.nowFn()
    this.prune(now)
    const eventId = input.event_id ?? `evt_${randomBytes(16).toString("hex")}`
    if (this.seenIds.has(eventId)) {
      const existing = this.items.find((r) => r.event_id === eventId)
      if (existing !== undefined) return existing
    }
    const item: PendingCanaryReport = {
      event_id: eventId,
      agent_id: input.agent_id,
      canary_id: input.canary_id,
      generation: input.generation,
      ...(input.local_peer === undefined ? {} : { local_peer: input.local_peer }),
      queued_at_ms: now,
    }
    this.items.push(item)
    this.seenIds.add(eventId)
    while (this.items.length > maxOfflineCanaryReports) {
      const dropped = this.items.shift()
      if (dropped !== undefined) this.seenIds.delete(dropped.event_id)
    }
    return item
  }

  pending(): ReadonlyArray<PendingCanaryReport> {
    this.prune(this.nowFn())
    return [...this.items]
  }

  remove(eventId: string): void {
    const idx = this.items.findIndex((r) => r.event_id === eventId)
    if (idx >= 0) this.items.splice(idx, 1)
  }

  size(): number {
    this.prune(this.nowFn())
    return this.items.length
  }

  private prune(nowMs: number): void {
    const cutoff = nowMs - offlineCanaryReportTtlMillis
    while (this.items.length > 0 && (this.items[0]?.queued_at_ms ?? 0) < cutoff) {
      const old = this.items.shift()
      if (old !== undefined) this.seenIds.delete(old.event_id)
    }
  }
}

export interface AgentCanaryHttpResponse {
  readonly status: number
  readonly body: string
}

/**
 * Sends a machine-key-authenticated JSON POST to
 * `https://<agentHost>/v1/forwarder/canary-*` over a TLS 1.3 `CONNECT` tunnel
 * signed with `Scro-Key-Proof` bound to the tunnel's exported keying material.
 */
export const sendForwarderCanaryRequest = async (input: {
  readonly record: AgentTokenRecord
  readonly signer: MachineKeySigner
  readonly agentHost: string
  readonly path: string
  readonly payload: Record<string, unknown>
  readonly timeoutMillis?: number
}): Promise<AgentCanaryHttpResponse> => {
  const timeout = input.timeoutMillis ?? 5_000
  const proxyHost = input.record.proxy_host
  const proxyPort = input.record.proxy_port
  const target = `${input.agentHost}:443`
  const tokenId = tokenIdFromCapabilityToken(input.record.token)
  if (tokenId === undefined) throw new Error("cannot derive token id for canary request")
  const basic = Buffer.from(`${input.record.agent_id}:${input.record.token}`, "utf8").toString("base64")
  const jsonBody = Buffer.from(JSON.stringify(input.payload), "utf8")

  const outer = connectTls({
    host: proxyHost,
    port: proxyPort,
    ca: input.record.ca_pem,
    minVersion: "TLSv1.3",
    ...(isIP(proxyHost) === 0 ? { servername: proxyHost } : {}),
    ALPNProtocols: ["http/1.1"],
    timeout,
  })

  try {
    await new Promise<void>((resolve, reject) => {
      outer.once("secureConnect", () => resolve())
      outer.once("error", reject)
    })
    const ekm = exportConnectKeyingMaterial(outer)
    const proof = await signKeyProofHeader(input.signer, {
      ekm,
      tokenId,
      agentId: input.record.agent_id,
      target,
    })
    const connectReq = [
      `CONNECT ${target} HTTP/1.1`,
      `Host: ${target}`,
      `Proxy-Authorization: Basic ${basic}`,
      `${KEY_PROOF_HEADER}: ${proof}`,
      "",
      "",
    ].join("\r\n")
    outer.write(connectReq)

    const connectStatus = await new Promise<number>((resolve, reject) => {
      let buf = ""
      const onData = (chunk: Buffer) => {
        buf += chunk.toString("latin1")
        if (buf.includes("\r\n\r\n")) {
          outer.off("data", onData)
          const first = buf.split("\r\n")[0] ?? ""
          const m = /^HTTP\/\d\.\d\s+(\d{3})/.exec(first)
          resolve(m === null ? 0 : Number(m[1]))
        }
      }
      outer.on("data", onData)
      outer.once("error", reject)
    })
    if (connectStatus !== 200) {
      return { status: connectStatus, body: "" }
    }

    const inner = connectTls({
      socket: outer,
      ca: input.record.ca_pem,
      servername: input.agentHost,
      ALPNProtocols: ["http/1.1"],
      timeout,
    })
    await new Promise<void>((resolve, reject) => {
      inner.once("secureConnect", () => resolve())
      inner.once("error", reject)
    })
    const timestampSec = String(Math.floor(Date.now() / 1000))
    const nonceHex = randomBytes(16).toString("hex")
    const rpcMsg = forwarderCanaryRpcMessage({
      method: "POST",
      path: input.path,
      timestampSec,
      nonceHex,
      rawBody: jsonBody,
    })
    const rpcSig = await input.signer.sign(rpcMsg)
    const reqHead = [
      `POST ${input.path} HTTP/1.1`,
      `Host: ${input.agentHost}`,
      "Content-Type: application/json",
      `Content-Length: ${jsonBody.length}`,
      `${forwarderTimestampHeader}: ${timestampSec}`,
      `${forwarderNonceHeader}: ${nonceHex}`,
      `${forwarderSignatureHeader}: ${rpcSig.toString("base64url")}`,
      "Connection: close",
      "",
      "",
    ].join("\r\n")
    inner.write(reqHead)
    inner.write(jsonBody)

    const rawResp = await new Promise<string>((resolve, reject) => {
      const chunks: Array<Buffer> = []
      inner.on("data", (c: Buffer) => chunks.push(c))
      inner.once("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
      inner.once("error", reject)
    })
    const splitAt = rawResp.indexOf("\r\n\r\n")
    if (splitAt < 0) return { status: 0, body: "" }
    const headFirst = rawResp.slice(0, splitAt).split("\r\n")[0] ?? ""
    const statusMatch = /^HTTP\/\d\.\d\s+(\d{3})/.exec(headFirst)
    return {
      status: statusMatch === null ? 0 : Number(statusMatch[1]),
      body: rawResp.slice(splitAt + 4),
    }
  } finally {
    outer.destroy()
  }
}
