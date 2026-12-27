/**
 * Reads rows of an SQLite database file from the file itself
 * (https://www.sqlite.org/fileformat2.html): the schema table on page 1, then
 * the table's pages. `scro doctor` reads gcloud's and opencode's login stores
 * this way, with no SQLite library.
 */

/** Bytes read by position: a whole file in memory, or an open file. */
export interface ByteSource {
  readonly size: number
  readonly read: (offset: number, length: number) => Uint8Array
}

const inMemory = (bytes: Uint8Array): ByteSource => ({ size: bytes.length, read: (offset, length) => bytes.subarray(offset, offset + length) })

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
  /** Page `n`'s bytes, or `undefined` when the database has no such page. */
  readonly page: (n: number) => Uint8Array | undefined
  readonly usable: number
}

/** Where a page's b-tree header starts: after the file header on page 1. */
const headerAt = (n: number) => (n === 1 ? 100 : 0)

/**
 * Where the write-ahead log holds each page, by number, up to its last commit
 * (https://www.sqlite.org/fileformat2.html#the_write_ahead_log). Each is newer
 * than the page in the database file. A frame whose salts differ from the
 * header's is left from before the log was reset.
 */
const walPages = (wal: ByteSource, pageSize: number): ReadonlyMap<number, number> => {
  const committed = new Map<number, number>()
  const head = wal.read(0, 32)
  const magic = u32(head, 0)
  if (head.length < 32 || (magic !== 0x377f0682 && magic !== 0x377f0683) || u32(head, 8) !== pageSize) return committed
  const pending = new Map<number, number>()
  for (let at = 32; at + 24 + pageSize <= wal.size; at += 24 + pageSize) {
    const frame = wal.read(at, 24)
    if (u32(frame, 8) !== u32(head, 16) || u32(frame, 12) !== u32(head, 20)) break
    pending.set(u32(frame, 0), at + 24)
    if (u32(frame, 4) === 0) continue
    for (const [n, offset] of pending) committed.set(n, offset)
    pending.clear()
  }
  return committed
}

const openDb = (file: ByteSource, wal?: ByteSource): Db | undefined => {
  const head = file.read(0, 100)
  if (new TextDecoder().decode(head.subarray(0, 16)) !== header) return undefined
  const size = u16(head, 16)
  const pageSize = size === 1 ? 65536 : size
  if (pageSize < 512) return undefined
  const newer = wal === undefined ? new Map<number, number>() : walPages(wal, pageSize)
  return {
    usable: pageSize - (head[20] ?? 0),
    page: (n) => {
      if (n < 1) return undefined
      const offset = newer.get(n)
      if (wal !== undefined && offset !== undefined) return wal.read(offset, pageSize)
      return n * pageSize > file.size ? undefined : file.read((n - 1) * pageSize, pageSize)
    },
  }
}

/** The longest payload read whole: a longer one is no login. */
const maxPayloadBytes = 1024 * 1024

/** A payload of `size` bytes: its `local` part, then the overflow pages chained from page `next`. */
const withOverflow = (db: Db, local: Uint8Array, next: number, size: number): Uint8Array => {
  const out = new Uint8Array(size)
  out.set(local)
  let at = local.length
  for (let n = next; at < size; ) {
    const bytes = db.page(n)
    if (bytes === undefined) return out.subarray(0, at)
    const part = bytes.subarray(4, Math.min(db.usable, 4 + size - at))
    out.set(part, at)
    at += part.length
    n = u32(bytes, 0)
  }
  return out
}

/** The payloads of every row of the table b-tree rooted at page `n`, or `undefined` when the file does not read as one. */
const rows = (db: Db, n: number, depth = 0): ReadonlyArray<Uint8Array> | undefined => {
  const bytes = depth > 20 ? undefined : db.page(n)
  if (bytes === undefined) return undefined
  const at = headerAt(n)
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
    if (size <= max) return bytes.subarray(start, start + size)
    const min = Math.floor(((db.usable - 12) * 32) / 255) - 23
    const spill = min + ((size - min) % (db.usable - 4))
    const kept = spill <= max ? spill : min
    const local = bytes.subarray(start, start + kept)
    return size > maxPayloadBytes ? local : withOverflow(db, local, u32(bytes, start + kept), size)
  })
}

/** The root page of table `name`, or `undefined` when the database has no such table. */
const rootOf = (db: Db, name: string): number | undefined => {
  const root = rows(db, 1)?.map(record).find((r) => r[0] === "table" && r[1] === name)?.[3]
  return typeof root === "number" ? root : undefined
}

/** Whether table `name` of the database `bytes` holds a row, or `undefined` when the file does not read as an SQLite database with that table. */
export const tableHasRows = (bytes: Uint8Array, name: string): boolean | undefined => {
  const db = openDb(inMemory(bytes))
  const root = db === undefined ? undefined : rootOf(db, name)
  const p = root === undefined ? undefined : db?.page(root)
  if (root === undefined || p === undefined) return undefined
  const at = headerAt(root)
  if (p[at] === 0x05) return true
  return p[at] === 0x0d ? u16(p, at + 3) > 0 : undefined
}

/**
 * The text columns of each row of table `name`, with what the write-ahead log
 * `wal` committed over `file`; `undefined` when the file does not read as an
 * SQLite database with that table.
 */
export const tableTexts = (file: ByteSource, wal: ByteSource | undefined, name: string): ReadonlyArray<ReadonlyArray<string>> | undefined => {
  const db = openDb(file, wal)
  const root = db === undefined ? undefined : rootOf(db, name)
  if (db === undefined || root === undefined) return undefined
  return rows(db, root)?.map((payload) => record(payload).filter((column) => typeof column === "string"))
}
