/**
 * Test helper: an SSH broker behind a loopback proxy listener. It answers each
 * route as the test says and records what it was asked.
 */
import { createServer as createHttpServer } from "node:http"
import { createServer as createTlsServer } from "node:https"
import { connect, type Server, type Socket } from "node:net"
import { testProxyCA } from "../keys/test-proxy-listener"
import type { BrokerEndpoint } from "./broker-client"
import { publicKeyLine, type SshPublicKey, sshFingerprint } from "./public-key"

/** The port `server` listens on, once it does. */
export const listenOnLoopback = (server: Server): Promise<number> =>
  new Promise((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", () => {
      const address = server.address()
      if (typeof address === "object" && address !== null) resolve(address.port)
      else reject(new Error("no port"))
    })
  })

/** What the test broker answers, or that it never answers. */
export type TestAnswer = { readonly status: number; readonly body: unknown } | "hang"

export interface TestBroker {
  readonly endpoint: BrokerEndpoint
  /** Each call's path and decoded body, in order. */
  readonly calls: Array<{ readonly path: string; readonly body: unknown }>
  /** The calls whose client went away before an answer. */
  readonly abandoned: Array<string>
  readonly answers: Map<string, (body: unknown) => TestAnswer>
  readonly close: () => Promise<void>
}

/** A proxy listener that takes `CONNECT ssh.scro.agent:443` alone. */
export const startTestBroker = async (): Promise<TestBroker> => {
  const ca = testProxyCA(["DNS:ssh.scro.agent"])
  const [leaf] = ca.leaves
  if (leaf === undefined) throw new Error("no leaf")
  const calls: TestBroker["calls"] = []
  const abandoned: Array<string> = []
  const answers: TestBroker["answers"] = new Map()
  const sockets = new Set<Socket>()
  const inner = createTlsServer({ key: leaf.key, cert: `${leaf.cert}${ca.pem}` }, (req, res) => {
    const chunks: Array<Buffer> = []
    const path = req.url ?? ""
    res.on("close", () => {
      if (!res.writableEnded) abandoned.push(path)
    })
    req.on("data", (chunk: Buffer) => chunks.push(chunk))
    req.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8")
      const body: unknown = text === "" ? undefined : JSON.parse(text)
      calls.push({ path, body })
      const answer = answers.get(path)?.(body) ?? { status: 404, body: { error: "not_found", message: "scro: no such route" } }
      if (answer === "hang") return
      res.writeHead(answer.status, { "Content-Type": "application/json" })
      res.end(JSON.stringify(answer.body))
    })
  })
  const innerPort = await listenOnLoopback(inner)
  const outer = createHttpServer()
  outer.on("connect", (req, client: Socket) => {
    sockets.add(client)
    client.on("error", () => client.destroy())
    if (req.url !== "ssh.scro.agent:443") {
      client.end("HTTP/1.1 403 Forbidden\r\n\r\n")
      return
    }
    const upstream = connect(innerPort, "127.0.0.1", () => {
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n")
      client.pipe(upstream)
      upstream.pipe(client)
    })
    upstream.on("error", () => client.destroy())
    client.on("close", () => upstream.destroy())
  })
  const port = await listenOnLoopback(outer)
  return {
    endpoint: { proxyUrl: `http://laptop:x@127.0.0.1:${port}`, caPem: ca.pem },
    calls,
    abandoned,
    answers,
    close: async () => {
      for (const socket of sockets) socket.destroy()
      inner.closeAllConnections()
      await Promise.all([inner, outer].map((server) => new Promise<void>((resolve) => server.close(() => resolve()))))
    },
  }
}

/** The `GET /v1/identities` row of a key. */
export const identityRow = (id: string, key: SshPublicKey) => ({
  credential_id: id,
  algorithm: key.algorithm,
  public_key_blob_b64: key.blob.toString("base64"),
  public_key_line: `${publicKeyLine(key)} ${id}`,
  fingerprint_sha256: sshFingerprint(key.blob),
  comment: id,
})
