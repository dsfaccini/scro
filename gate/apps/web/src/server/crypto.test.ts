// The body key and body HMAC against the proxy process's vectors
// (`proxy/docs/formats.md`, "Body HMAC"): both sides derive the same values
// from the seam secret.
import { readFileSync } from "node:fs"
import { bodyHmac } from "@scro/core"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { bodyKey } from "./crypto"

const vectors = new URL("../../../../../proxy/docs/testdata/body_hmac.json", import.meta.url)

const File = Schema.Struct({
  seam_secret: Schema.String,
  body_key: Schema.String,
  vectors: Schema.Array(Schema.Struct({ name: Schema.String, body_sha256: Schema.String, body_hmac: Schema.String })),
})

const file = Schema.decodeUnknownSync(Schema.fromJsonString(File))(readFileSync(vectors, "utf8"))

describe("body HMAC (proxy/docs/testdata/body_hmac.json)", () => {
  it("derives the body key from the seam secret", () => {
    assert.strictEqual(Buffer.from(bodyKey(file.seam_secret)).toString("hex"), file.body_key)
  })

  for (const vector of file.vectors) {
    it.effect(vector.name, () =>
      Effect.gen(function* () {
        const hmac = yield* bodyHmac(bodyKey(file.seam_secret), vector.body_sha256)
        assert.strictEqual(hmac, vector.body_hmac)
        assert.notStrictEqual(hmac, vector.body_sha256)
      }),
    )
  }
})
