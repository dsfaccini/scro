import { assert, describe, it } from "@effect/vitest"
import { createServer } from "node:tls"
import { Effect } from "effect"
import { testProxyCA } from "./keys/test-proxy-listener"
import { machineTokenStatus, refusalIn, tokenStatusIn } from "./proxy-refusal"

const answer = (head: string, body: string) => Buffer.from(`${head}\r\nContent-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`)

describe("refusalIn", () => {
  it("reads the scro: line of a complete 407 answer, and waits for an incomplete one", () => {
    const reason = "scro: machine token missing, unknown or expired"
    assert.strictEqual(refusalIn(answer("HTTP/1.1 407 Proxy Authentication Required", `${reason}\n`)), reason)
    const whole = answer("HTTP/1.1 407 Proxy Authentication Required", `${reason}\n`)
    assert.strictEqual(refusalIn(whole.subarray(0, whole.length - 5)), undefined)
    assert.strictEqual(refusalIn(Buffer.from("HTTP/1.1 407 Proxy Authent")), undefined)
  })

  it("reads no reason from another status, a body without scro:, a control character or a missing length", () => {
    assert.strictEqual(refusalIn(answer("HTTP/1.1 200 Connection Established", "")), null)
    assert.strictEqual(refusalIn(answer("HTTP/1.1 403 Forbidden", "scro: no\n")), null)
    assert.strictEqual(refusalIn(answer("HTTP/1.1 407 Proxy Authentication Required", "denied\n")), null)
    assert.strictEqual(refusalIn(answer("HTTP/1.1 407 Proxy Authentication Required", "scro: a\u001b[2Jb\n")), null)
    assert.strictEqual(refusalIn(Buffer.from("HTTP/1.1 407 Proxy Authentication Required\r\n\r\nscro: x\n")), null)
  })
})

describe("machineTokenStatus", () => {
  const refused = (body: string) => answer("HTTP/1.1 407 Proxy Authentication Required", `${body}\n`)

  it("tells a working token from a revoked or expired one, and says nothing on any other answer", () => {
    assert.strictEqual(tokenStatusIn(Buffer.from("HTTP/1.1 200 Connection Established\r\n\r\n")), "active")
    assert.strictEqual(tokenStatusIn(refused("scro: machine token missing, unknown or expired; if it is an ephemeral token, exchange a new JWT")), "inactive")
    assert.strictEqual(tokenStatusIn(refused("scro: machine token expired at 2026-11-26 12:00 UTC; ask the person to renew it on the vault page")), "inactive")
    // The vault still lists a token it refuses from this address, before its first use, or without its key.
    assert.strictEqual(tokenStatusIn(refused("scro: machine token not valid from this address; the person changes its source CIDRs")), "active")
    assert.strictEqual(tokenStatusIn(refused("scro: machine token waits for its first use, which binds it to this address")), "active")
    assert.strictEqual(tokenStatusIn(refused("scro: machine token requires its enrolled machine key")), "active")
    assert.strictEqual(tokenStatusIn(refused("scro: something new")), null)
    assert.strictEqual(tokenStatusIn(answer("HTTP/1.1 502 Bad Gateway", "")), null)
    assert.strictEqual(tokenStatusIn(Buffer.from("HTTP/1.1 200 Connection")), undefined)
  })

  it.effect("asks the proxy listener under the pinned proxy CA only", () =>
    Effect.gen(function* () {
      const ca = testProxyCA(["IP:127.0.0.1"])
      const other = testProxyCA([])
      const leaf = ca.leaves[0]
      if (leaf === undefined) return assert.fail("no leaf")
      const requests: Array<string> = []
      const listener = yield* Effect.acquireRelease(
        Effect.callback<{ readonly port: number; readonly close: () => void }>((resume) => {
          const server = createServer({ key: leaf.key, cert: `${leaf.cert}${ca.pem}` }, (socket) => {
            socket.on("error", () => undefined)
            socket.once("data", (chunk) => {
              requests.push(chunk.toString("latin1"))
              socket.end(refused("scro: machine token missing, unknown or expired"))
            })
          })
          server.listen(0, "127.0.0.1", () => {
            const address = server.address()
            resume(Effect.succeed({ port: typeof address === "object" && address !== null ? address.port : 0, close: () => server.close() }))
          })
        }),
        (server) => Effect.sync(server.close),
      )
      const url = new URL(`https://laptop:scro_old@127.0.0.1:${listener.port}`)
      assert.strictEqual(yield* machineTokenStatus(url, other.pem), "unknown")
      assert.deepStrictEqual(requests, [])
      assert.strictEqual(yield* machineTokenStatus(url, ca.pem), "inactive")
      assert.include(requests[0] ?? "", "CONNECT scro.agent:443 HTTP/1.1")
    }).pipe(Effect.scoped),
  )
})
