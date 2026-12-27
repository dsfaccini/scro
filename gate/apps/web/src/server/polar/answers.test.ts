/**
 * The Polar vectors the proxy process and the gate share, read in place: the
 * gate writes each deny the proxy process passes on, byte for byte
 * (`polar_denies.json`), and reads only the headers it declares
 * (`polar_headers.json`).
 */
import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { polarVersionHeader } from "@scro/core/polar"
import { Schema } from "effect"
import { polarDenyAnswer } from "./answers"

const vector = (name: string) => readFileSync(new URL(`../../../../../../proxy/docs/testdata/${name}`, import.meta.url), "utf8")

const Denies = Schema.fromJsonString(
  Schema.Struct({
    accepted: Schema.NonEmptyArray(
      Schema.Struct({ name: Schema.String, status: Schema.Int, content_type: Schema.String, pending_approval: Schema.Boolean, body: Schema.String }),
    ),
  }),
)
const Body = Schema.fromJsonString(Schema.Struct({ error: Schema.String, detail: Schema.String }))

const { accepted } = Schema.decodeUnknownSync(Denies)(vector("polar_denies.json"))

const answer = (message: string, pendingApproval = false, status = 403) =>
  polarDenyAnswer({ requestId: "req_1", method: "POST", url: "https://api.polar.sh/v1/refunds/", body: new Uint8Array(), signing: null }, { status, message, pendingApproval })
const detailIn = (body: string) => Schema.decodeUnknownSync(Body)(body).detail

describe("the Polar vectors", () => {
  for (const { name, pending_approval, ...expected } of accepted) {
    it(`answers "${name}" as the proxy process passes it`, () => {
      assert.deepStrictEqual(answer(detailIn(expected.body), pending_approval, expected.status), { decision: "deny", ...expected })
    })
  }

  it("keeps a message inside what the proxy process passes, and never answers 429", () => {
    assert.strictEqual(detailIn(answer("scro: a\u0000b\r\nc\u0085d").body), "scro: ab\ncd")
    assert.strictEqual(detailIn(answer("no prefix").body), "scro: no prefix")
    assert.strictEqual([...detailIn(answer(`scro: ${"\u{1F600}".repeat(5000)}`).body)].length, 4096)
    assert.strictEqual(answer("x", false, 429).status, 403)
  })

  it("reads the version header the proxy process declares", () => {
    assert.include(vector("polar_headers.json"), `"${polarVersionHeader}"`)
  })
})
