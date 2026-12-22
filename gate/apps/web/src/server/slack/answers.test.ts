/**
 * The Slack deny vectors (`proxy/docs/testdata/slack_denies.json`), read in
 * place: the gate writes each one the proxy process passes on, byte for byte.
 */
import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import { slackDenyAnswer } from "./answers"

const Vectors = Schema.fromJsonString(
  Schema.Struct({
    accepted: Schema.NonEmptyArray(
      Schema.Struct({
        name: Schema.String,
        url: Schema.String,
        status: Schema.Int,
        content_type: Schema.String,
        pending_approval: Schema.Boolean,
        body: Schema.String,
      }),
    ),
  }),
)
const Body = Schema.fromJsonString(Schema.Struct({ response_metadata: Schema.Struct({ messages: Schema.Tuple([Schema.String]) }) }))

const vectors = new URL("../../../../../../proxy/docs/testdata/slack_denies.json", import.meta.url)
const { accepted } = Schema.decodeUnknownSync(Vectors)(readFileSync(vectors, "utf8"))

const answer = (message: string, pendingApproval = false, url = "https://slack.com/api/chat.postMessage") =>
  slackDenyAnswer({ requestId: "req_1", method: "POST", url, body: new Uint8Array(), signing: null }, { message, pendingApproval })
const messageIn = (body: string) => Schema.decodeUnknownSync(Body)(body).response_metadata.messages[0]

describe("slack_denies.json", () => {
  for (const vector of accepted) {
    it(`answers "${vector.name}" as the proxy process passes it`, () => {
      const { name: _name, url, pending_approval, ...expected } = vector
      assert.deepStrictEqual(answer(messageIn(vector.body).replace("[ERROR] ", ""), pending_approval, url), { decision: "deny", ...expected })
    })
  }

  it("keeps a message inside what the proxy process passes: no control character but a line break, at most 4096 characters", () => {
    assert.strictEqual(messageIn(answer("scro: a\u0000b\r\nc\u0085d").body), "[ERROR] scro: ab\ncd")
    assert.strictEqual(messageIn(answer("no prefix").body), "[ERROR] scro: no prefix")
    assert.strictEqual([...messageIn(answer(`scro: ${"\u{1F600}".repeat(5000)}`).body)].length, "[ERROR] ".length + 4096)
  })
})
