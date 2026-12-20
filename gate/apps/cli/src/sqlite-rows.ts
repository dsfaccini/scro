/**
 * Whether a table of an SQLite database file holds a row, read from the file
 * itself (https://www.sqlite.org/fileformat2.html): the schema table on page
 * 1, then the table's root page. `scro doctor` reads gcloud's login store
 * this way, with no SQLite library.
 */

const header = "SQLite format 3\u0000"

/** A varint at `at`: its value and the index after it. */
const varint = (b: Uint8Array, at: number): readonly [number, number] => {
  let value = 0
  for (let i = 0; i < 9; i++) {
    const byte = b[at + i] ?? 0
    if (i === 8) return [value * 256 + byte, at + 9]
    value = value * 128 + (byte & 0x7f)
    if (byte < 0x80) return [value, at + i + 1]
  }
  return [value, at + 9]
}

const u16 = (b: Uint8Array, at: number) => ((b[at] ?? 0) << 8) | (b[at + 1] ?? 0)
const u32 = (b: Uint8Array, at: number) => u16(b, at) * 65536 + u16(b, at + 2)

/** A record's columns: a string, a number, or `undefined` for any other value. */
const record = (b: Uint8Array): ReadonlyArray<string | number | undefined> => {
  const [size, start] = varint(b, 0)
  const types: Array<number> = []
  for (let at = start; at < size; ) {
    const [t, next] = varint(b, at)
    types.push(t)
    at = next
  }
  const out: Array<string | number | undefined> = []
  let at = size
  for (const t of types) {
    const width = t >= 12 ? Math.floor((t - 12) / 2) : ([0, 1, 2, 3, 4, 6, 8, 8, 0, 0, 0, 0][t] ?? 0)
    const bytes = b.subarray(at, at + width)
    if (t >= 13 && t % 2 === 1) out.push(new TextDecoder().decode(bytes))
    else if (t >= 1 && t <= 4) out.push(bytes.reduce((n, x) => n * 256 + x, 0))
    else if (t === 9) out.push(1)
    else if (t === 8) out.push(0)
    else out.push(undefined)
    at += width
  }
  return out
}

interface Db {
  readonly bytes: Uint8Array
  readonly pageSize: number
  readonly usable: number
}

/** Page `n`'s bytes, and where its b-tree header starts: after the file header on page 1. */
const page = (db: Db, n: number) => ({ bytes: db.bytes.subarray((n - 1) * db.pageSize, n * db.pageSize), at: n === 1 ? 100 : 0 })

/** The local payloads of every row of the table b-tree rooted at page `n`, or `undefined` when the file does not read as one. */
const rows = (db: Db, n: number, depth = 0): ReadonlyArray<Uint8Array> | undefined => {
  if (n < 1 || n * db.pageSize > db.bytes.length || depth > 20) return undefined
  const { bytes, at } = page(db, n)
  const kind = bytes[at]
  const cells = u16(bytes, at + 3)
  if (kind === 0x05) {
    const out: Array<Uint8Array> = []
    const children = [...Array.from({ length: cells }, (_, i) => u32(bytes, u16(bytes, at + 12 + 2 * i))), u32(bytes, at + 8)]
    for (const child of children) {
      const below = rows(db, child, depth + 1)
      if (below === undefined) return undefined
      out.push(...below)
    }
    return out
  }
  if (kind !== 0x0d) return undefined
  return Array.from({ length: cells }, (_, i) => {
    const [size, afterSize] = varint(bytes, u16(bytes, at + 8 + 2 * i))
    const [, start] = varint(bytes, afterSize)
    const max = db.usable - 35
    const min = Math.floor(((db.usable - 12) * 32) / 255) - 23
    const spill = min + ((size - min) % (db.usable - 4))
    return bytes.subarray(start, start + (size <= max ? size : spill <= max ? spill : min))
  })
}

/** Whether table `name` of the database `bytes` holds a row, or `undefined` when the file does not read as an SQLite database with that table. */
export const tableHasRows = (bytes: Uint8Array, name: string): boolean | undefined => {
  if (new TextDecoder().decode(bytes.subarray(0, 16)) !== header) return undefined
  const size = u16(bytes, 16)
  const pageSize = size === 1 ? 65536 : size
  if (pageSize < 512) return undefined
  const db: Db = { bytes, pageSize, usable: pageSize - (bytes[20] ?? 0) }
  const schema = rows(db, 1)
  const table = schema?.map(record).find((r) => r[0] === "table" && r[1] === name)
  const root = table?.[3]
  if (typeof root !== "number") return undefined
  const { bytes: p, at } = page(db, root)
  if (p[at] === 0x05) return true
  return p[at] === 0x0d ? u16(p, at + 3) > 0 : undefined
}
