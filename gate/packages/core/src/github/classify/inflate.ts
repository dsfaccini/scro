/**
 * A zlib stream decoder (RFC 1950 around RFC 1951) that says where the
 * stream ends. A git pack stores each object as one zlib stream with no
 * length, so finding the next object needs the end of this one, which
 * `DecompressionStream` does not report. Written after zlib's `puff.c`:
 * plain, bounded, and failing on anything malformed.
 */

/** A decoded stream: its bytes and the offset just past its Adler-32 trailer. */
export interface Inflated {
  readonly data: Uint8Array
  readonly end: number
}

class Malformed extends Error {}

const lengthBase = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258]
const lengthExtra = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0]
const distBase = [
  1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193,
  12289, 16385, 24577,
]
const distExtra = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13]
/** The order code length code lengths come in (RFC 1951 §3.2.7). */
const codeOrder = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]

/** A canonical Huffman code: how many codes of each length, and the symbols in code order. */
interface Huffman {
  readonly counts: Uint16Array
  readonly symbols: Uint16Array
}

const huffman = (lengths: ArrayLike<number>, n: number): Huffman => {
  const counts = new Uint16Array(16)
  for (let i = 0; i < n; i++) counts[lengths[i] ?? 0] = (counts[lengths[i] ?? 0] ?? 0) + 1
  const offsets = new Uint16Array(16)
  for (let len = 1; len < 15; len++) offsets[len + 1] = (offsets[len] ?? 0) + (counts[len] ?? 0)
  const symbols = new Uint16Array(n)
  for (let i = 0; i < n; i++) {
    const len = lengths[i] ?? 0
    if (len !== 0) {
      symbols[offsets[len] ?? 0] = i
      offsets[len] = (offsets[len] ?? 0) + 1
    }
  }
  return { counts, symbols }
}

const fixedLiterals = (() => {
  const lengths = new Uint8Array(288)
  lengths.fill(8, 0, 144)
  lengths.fill(9, 144, 256)
  lengths.fill(7, 256, 280)
  lengths.fill(8, 280, 288)
  return huffman(lengths, 288)
})()
const fixedDistances = huffman(new Uint8Array(30).fill(5), 30)

class Reader {
  bit = 0
  bits = 0
  constructor(
    readonly input: Uint8Array,
    public at: number,
  ) {}

  need(n: number): number {
    let value = this.bits
    while (this.bit < n) {
      const byte = this.input[this.at]
      if (byte === undefined) throw new Malformed("input ended")
      this.at++
      value |= byte << this.bit
      this.bit += 8
    }
    this.bits = value >>> n
    this.bit -= n
    return value & ((1 << n) - 1)
  }

  decode(code: Huffman): number {
    let value = 0
    let first = 0
    let index = 0
    for (let len = 1; len <= 15; len++) {
      value |= this.need(1)
      const count = code.counts[len] ?? 0
      if (value - count < first) return code.symbols[index + (value - first)] ?? 0
      index += count
      first = (first + count) << 1
      value <<= 1
    }
    throw new Malformed("bad code")
  }
}

class Output {
  data = new Uint8Array(256)
  length = 0
  constructor(readonly limit: number) {}

  push(byte: number) {
    if (this.length >= this.limit) throw new Malformed("over the limit")
    if (this.length === this.data.length) {
      const grown = new Uint8Array(Math.min(this.limit, this.data.length * 2))
      grown.set(this.data)
      this.data = grown
    }
    this.data[this.length++] = byte
  }
}

const codes = (reader: Reader, out: Output, literals: Huffman, distances: Huffman) => {
  for (;;) {
    const symbol = reader.decode(literals)
    if (symbol < 256) out.push(symbol)
    else if (symbol === 256) return
    else {
      const l = symbol - 257
      if (l >= 29) throw new Malformed("bad length")
      const length = (lengthBase[l] ?? 0) + reader.need(lengthExtra[l] ?? 0)
      const d = reader.decode(distances)
      if (d >= 30) throw new Malformed("bad distance")
      const distance = (distBase[d] ?? 0) + reader.need(distExtra[d] ?? 0)
      if (distance > out.length) throw new Malformed("distance too far")
      for (let i = 0; i < length; i++) out.push(out.data[out.length - distance] ?? 0)
    }
  }
}

const dynamic = (reader: Reader, out: Output) => {
  const nlen = reader.need(5) + 257
  const ndist = reader.need(5) + 1
  const ncode = reader.need(4) + 4
  if (nlen > 286 || ndist > 30) throw new Malformed("bad counts")
  const lengths = new Uint8Array(320)
  for (let i = 0; i < ncode; i++) lengths[codeOrder[i] ?? 0] = reader.need(3)
  const lencode = huffman(lengths, 19)
  lengths.fill(0)
  for (let i = 0; i < nlen + ndist; ) {
    const symbol = reader.decode(lencode)
    if (symbol < 16) {
      lengths[i++] = symbol
      continue
    }
    let repeat: number
    let value = 0
    if (symbol === 16) {
      if (i === 0) throw new Malformed("repeat with no length")
      value = lengths[i - 1] ?? 0
      repeat = 3 + reader.need(2)
    } else repeat = symbol === 17 ? 3 + reader.need(3) : 11 + reader.need(7)
    if (i + repeat > nlen + ndist) throw new Malformed("too many lengths")
    while (repeat-- > 0) lengths[i++] = value
  }
  if ((lengths[256] ?? 0) === 0) throw new Malformed("no end code")
  codes(reader, out, huffman(lengths, nlen), huffman(lengths.subarray(nlen), ndist))
}

/** Adler-32 of `data` (RFC 1950 §8.2). */
const adler32 = (data: Uint8Array, length: number): number => {
  let a = 1
  let b = 0
  for (let i = 0; i < length; i++) {
    a = (a + (data[i] ?? 0)) % 65521
    b = (b + a) % 65521
  }
  return ((b << 16) | a) >>> 0
}

/**
 * Decodes the zlib stream that starts at `start` in `input`, at most `limit`
 * bytes of it. `undefined` when the stream is malformed, its check value
 * does not match, it holds more than `limit` bytes, or `input` ends first.
 */
export const inflateZlib = (input: Uint8Array, start: number, limit: number): Inflated | undefined => {
  try {
    const cmf = input[start]
    const flg = input[start + 1]
    if (cmf === undefined || flg === undefined) return undefined
    if ((cmf & 15) !== 8 || cmf >> 4 > 7 || (cmf * 256 + flg) % 31 !== 0 || flg & 32) return undefined
    const reader = new Reader(input, start + 2)
    const out = new Output(limit)
    let last = 0
    while (last === 0) {
      last = reader.need(1)
      const type = reader.need(2)
      if (type === 0) {
        reader.bits = 0
        reader.bit = 0
        const at = reader.at
        if (at + 4 > input.length) return undefined
        const len = (input[at] ?? 0) | ((input[at + 1] ?? 0) << 8)
        const nlen = (input[at + 2] ?? 0) | ((input[at + 3] ?? 0) << 8)
        if (len !== (~nlen & 0xffff) || at + 4 + len > input.length) return undefined
        for (let i = 0; i < len; i++) out.push(input[at + 4 + i] ?? 0)
        reader.at = at + 4 + len
      } else if (type === 1) codes(reader, out, fixedLiterals, fixedDistances)
      else if (type === 2) dynamic(reader, out)
      else return undefined
    }
    const end = reader.at
    if (end + 4 > input.length) return undefined
    const check = (((input[end] ?? 0) << 24) | ((input[end + 1] ?? 0) << 16) | ((input[end + 2] ?? 0) << 8) | (input[end + 3] ?? 0)) >>> 0
    if (check !== adler32(out.data, out.length)) return undefined
    return { data: out.data.slice(0, out.length), end: end + 4 }
  } catch (error) {
    if (error instanceof Malformed) return undefined
    throw error
  }
}
