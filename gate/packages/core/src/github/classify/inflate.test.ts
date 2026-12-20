import { assert, describe, it } from "@effect/vitest"
import { Hex } from "effect/encoding"
import { Result } from "effect"
import { utf8 } from "../../digest"
import { inflateZlib } from "./inflate"

const hex = (s: string) => Result.getOrThrow(Hex.decode(s))

// zlib streams Python's zlib wrote: a fixed Huffman block, a dynamic one, and an empty stream.
const fixed = {
  data: utf8("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor a <a@b> 1 +0000\n\nfix fix fix\n"),
  stream: hex(
    "78012b294a4d553049b230324d493633314a4e324b4db24c343033483535494ab34831b334b2b0484b4a4d35b13430e14a2c2dc9c82f524854b0497448b2533054d03600022eaeb4cc0a0528e60200dbae174b",
  ),
}
const dynamic = {
  data: utf8(Array.from({ length: 20 }, (_, i) => `line ${i} of the message\n`).join("")),
  stream: hex(
    "78da75cfb90d80301045c19c2ab6043e878172081663c93681e95f8898473ad9e454dd7abb0ebb4fb7e2adedd1bbfcaa5007d41175429d5103ea82baa26ebcf8c9f14edc13ffc441f1505c141fc5497d960f4cde9589",
  ),
}
const empty = { data: new Uint8Array(0), stream: hex("78da030000000001") }

/** A stream of one stored block, as zlib writes data it cannot compress. */
const stored = (data: Uint8Array): Uint8Array => {
  let a = 1
  let b = 0
  for (const byte of data) {
    a = (a + byte) % 65521
    b = (b + a) % 65521
  }
  const check = ((b << 16) | a) >>> 0
  const n = data.length
  return new Uint8Array([
    0x78, 0x01, 0x01, n & 0xff, n >> 8, ~n & 0xff, (~n >> 8) & 0xff, ...data,
    check >>> 24, (check >>> 16) & 0xff, (check >>> 8) & 0xff, check & 0xff,
  ])
}

describe("inflateZlib", () => {
  it("decodes fixed and dynamic Huffman and stored blocks, and says where each stream ends", () => {
    const plain = utf8("stored bytes")
    for (const { data, stream } of [fixed, dynamic, empty, { data: plain, stream: stored(plain) }]) {
      const input = new Uint8Array([9, 9, ...stream, 7, 7, 7])
      const out = inflateZlib(input, 2, data.length)
      assert.deepStrictEqual(out?.data, data)
      assert.strictEqual(out?.end, 2 + stream.length)
    }
  })

  it("refuses a stream over the limit, cut short, with a wrong check value or no zlib header", () => {
    const { data, stream } = dynamic
    assert.isUndefined(inflateZlib(stream, 0, data.length - 1))
    assert.isUndefined(inflateZlib(stream.subarray(0, stream.length - 1), 0, data.length))
    const wrong = stream.slice()
    wrong[wrong.length - 1] = (wrong[wrong.length - 1] ?? 0) ^ 1
    assert.isUndefined(inflateZlib(wrong, 0, data.length))
    assert.isUndefined(inflateZlib(stream.subarray(2), 0, data.length))
    assert.isUndefined(inflateZlib(new Uint8Array(0), 0, data.length))
  })
})
