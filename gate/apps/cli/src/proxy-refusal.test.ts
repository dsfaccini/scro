import { assert, describe, it } from "@effect/vitest"
import { refusalIn } from "./proxy-refusal"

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
