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
const u32 = (b: Uint8Array, at: number) => (u16(b, at) * 65536 + u16(b, at + 2)) >>> 0
const u32le = (b: Uint8Array, at: number) =>
  (((b[at] ?? 0) | ((b[at + 1] ?? 0) << 8) | ((b[at + 2] ?? 0) << 16)) + (b[at + 3] ?? 0) * 16777216) >>> 0

/** SQLite's cumulative WAL checksum over 8-byte chunks (`bigEndian` for magic `0x377f0683`, little-endian for `0x377f0682`). */
const walChecksum = (b: Uint8Array, offset: number, length: number, bigEndian: boolean, init: readonly [number, number]): readonly [number, number] => {
  let [s0, s1] = init
  const readWord = bigEndian ? u32 : u32le
  for (let i = offset; i + 8 <= offset + length; i += 8) {
    s0 = (s0 + readWord(b, i) + s1) >>> 0
    s1 = (s1 + readWord(b, i + 4) + s0) >>> 0
  }
  return [s0, s1]
}

/** A record's columns: a string, a number, or `undefined` for any other value. */
const record = (b: Uint8Array): ReadonlyArray<string | number | undefined> => {
  if (b.length === 0) return []
  const [size, start] = varint(b, 0)
  if (size < start || size > b.length) return []
  const types: Array<number> = []
  for (let at = start; at < size; ) {
    const [t, next] = varint(b, at)
    if (next <= at || next > size) return []
    types.push(t)
    at = next
  }
  const out: Array<string | number | undefined> = []
  let at = size
  for (const t of types) {
    const width = t >= 12 ? Math.floor((t - 12) / 2) : ([0, 1, 2, 3, 4, 6, 8, 8, 0, 0, 0, 0][t] ?? 0)
    if (at + width > b.length) break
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

/** Maximum WAL file size (64 MiB) and frame count scanned before stopping cleanly. */
const maxWalBytes = 64 * 1024 * 1024
const maxWalFrames = 8192

/**
 * Where the write-ahead log holds each page, by number, up to its last valid
 * commit (https://www.sqlite.org/fileformat2.html#the_write_ahead_log). Each
 * is newer than the page in the database file. Reading stops at the first frame
 * whose salts or cumulative checksum do not match, or once the WAL size or
 * frame cap is reached, so torn writes, leftover frames and huge sparse WALs
 * are bounded.
 */
const walPages = (wal: ByteSource, pageSize: number): ReadonlyMap<number, number> => {
  const committed = new Map<number, number>()
  if (wal.size > maxWalBytes) return committed
  const head = wal.read(0, 32)
  const magic = u32(head, 0)
  if (head.length < 32 || (magic !== 0x377f0682 && magic !== 0x377f0683) || u32(head, 8) !== pageSize) return committed
  const bigEndian = magic === 0x377f0683
  const [hs0, hs1] = walChecksum(head, 0, 24, bigEndian, [0, 0])
  if (hs0 !== u32(head, 24) || hs1 !== u32(head, 28)) return committed
  const salt1 = u32(head, 16)
  const salt2 = u32(head, 20)
  let sum: readonly [number, number] = [hs0, hs1]
  const pending = new Map<number, number>()
  let frames = 0
  for (let at = 32; at + 24 + pageSize <= wal.size && frames < maxWalFrames; at += 24 + pageSize, frames++) {
    const frame = wal.read(at, 24)
    if (frame.length !== 24 || u32(frame, 8) !== salt1 || u32(frame, 12) !== salt2) break
    const page = wal.read(at + 24, pageSize)
    if (page.length !== pageSize) break
    sum = walChecksum(frame, 0, 8, bigEndian, sum)
    sum = walChecksum(page, 0, pageSize, bigEndian, sum)
    if (sum[0] !== u32(frame, 16) || sum[1] !== u32(frame, 20)) break
    pending.set(u32(frame, 0), at + 24)
    if (u32(frame, 4) === 0) continue
    for (const [n, offset] of pending) committed.set(n, offset)
    pending.clear()
  }
  return committed
}

const openDb = (file: ByteSource, wal?: ByteSource): Db | undefined => {
  const head = file.read(0, 100)
  if (head.length < 100 || new TextDecoder().decode(head.subarray(0, 16)) !== header) return undefined
  const size = u16(head, 16)
  const pageSize = size === 1 ? 65536 : size
  if (pageSize < 512 || pageSize > 65536 || (pageSize & (pageSize - 1)) !== 0) return undefined
  const usable = pageSize - (head[20] ?? 0)
  if (usable < 480) return undefined
  const newer = wal === undefined ? new Map<number, number>() : walPages(wal, pageSize)
  return {
    usable,
    page: (n) => {
      if (!Number.isInteger(n) || n < 1) return undefined
      const offset = newer.get(n)
      if (wal !== undefined && offset !== undefined) {
        const bytes = wal.read(offset, pageSize)
        return bytes.length === pageSize ? bytes : undefined
      }
      if (n * pageSize > file.size) return undefined
      const bytes = file.read((n - 1) * pageSize, pageSize)
      return bytes.length === pageSize ? bytes : undefined
    },
  }
}

/** The longest payload read whole: a longer one is no login. */
const maxPayloadBytes = 1024 * 1024

/** Shared traversal caps bounding pages, rows, and allocated payload bytes per table scan. */
const maxVisitedPages = 4096
const maxTableRows = 16_384
const maxTotalPayloadBytes = 16 * 1024 * 1024

interface ScanBudget {
  readonly visited: Set<number>
  rows: number
  bytes: number
}

const newBudget = (): ScanBudget => ({ visited: new Set<number>(), rows: 0, bytes: 0 })

/** A payload of `size` bytes: its `local` part, then the overflow pages chained from page `next`. */
const withOverflow = (db: Db, local: Uint8Array, next: number, size: number): Uint8Array => {
  if (local.length >= size || next === 0) return local.subarray(0, Math.min(local.length, size))
  const parts: Array<Uint8Array> = [local]
  let at = local.length
  const seen = new Set<number>()
  const maxHops = Math.ceil(maxPayloadBytes / (db.usable - 4))
  for (let n = next, hops = 0; at < size && n !== 0 && !seen.has(n) && hops < maxHops; hops++) {
    seen.add(n)
    const bytes = db.page(n)
    if (bytes === undefined || bytes.length < 4) break
    const part = bytes.subarray(4, Math.min(db.usable, bytes.length, 4 + size - at))
    if (part.length === 0) break
    parts.push(part)
    at += part.length
    n = u32(bytes, 0)
  }
  if (parts.length === 1) return local
  const out = new Uint8Array(at)
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}

/** The payloads of every row of the table b-tree rooted at page `n`, or `undefined` when the file does not read as one. */
const rows = (db: Db, n: number, depth = 0, budget: ScanBudget = newBudget()): ReadonlyArray<Uint8Array> | undefined => {
  if (depth > 20 || budget.visited.has(n) || budget.visited.size >= maxVisitedPages) return undefined
  const bytes = db.page(n)
  if (bytes === undefined) return undefined
  budget.visited.add(n)
  const at = headerAt(n)
  if (at + 8 > bytes.length) return undefined
  const kind = bytes[at]
  const cells = u16(bytes, at + 3)
  if (kind === 0x05) {
    if (at + 12 + 2 * cells > bytes.length) return undefined
    const out: Array<Uint8Array> = []
    const children = [...Array.from({ length: cells }, (_, i) => u32(bytes, u16(bytes, at + 12 + 2 * i))), u32(bytes, at + 8)]
    for (const child of children) {
      if (budget.rows >= maxTableRows || budget.bytes >= maxTotalPayloadBytes) break
      const below = rows(db, child, depth + 1, budget)
      if (below === undefined) return undefined
      for (const row of below) out.push(row)
    }
    return out
  }
  if (kind !== 0x0d || at + 8 + 2 * cells > bytes.length) return undefined
  const out: Array<Uint8Array> = []
  for (let i = 0; i < cells; i++) {
    if (budget.rows >= maxTableRows || budget.bytes >= maxTotalPayloadBytes) break
    const cellOffset = u16(bytes, at + 8 + 2 * i)
    if (cellOffset >= bytes.length) continue
    const [size, afterSize] = varint(bytes, cellOffset)
    const [, start] = varint(bytes, afterSize)
    if (start > bytes.length) continue
    const max = db.usable - 35
    if (size <= max) {
      if (start + size <= bytes.length && budget.bytes + size <= maxTotalPayloadBytes) {
        out.push(bytes.subarray(start, start + size))
        budget.rows++
        budget.bytes += size
      }
      continue
    }
    const min = Math.floor(((db.usable - 12) * 32) / 255) - 23
    const spill = min + ((size - min) % (db.usable - 4))
    const kept = spill <= max ? spill : min
    if (kept < 0 || start + kept > bytes.length) continue
    const local = bytes.subarray(start, start + kept)
    const readWhole = size <= maxPayloadBytes && start + kept + 4 <= bytes.length && budget.bytes + size <= maxTotalPayloadBytes
    const payload = readWhole ? withOverflow(db, local, u32(bytes, start + kept), size) : local
    if (budget.bytes + payload.length > maxTotalPayloadBytes) break
    out.push(payload)
    budget.rows++
    budget.bytes += payload.length
  }
  return out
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
 * The raw row payloads of table `name`, with what the write-ahead log `wal`
 * committed over `file`; `undefined` when the file does not read as an SQLite
 * database with that table.
 */
export const tablePayloads = (file: ByteSource, wal: ByteSource | undefined, name: string): ReadonlyArray<Uint8Array> | undefined => {
  const db = openDb(file, wal)
  const root = db === undefined ? undefined : rootOf(db, name)
  return db === undefined || root === undefined ? undefined : rows(db, root)
}

/**
 * The text columns of each row of table `name`, with what the write-ahead log
 * `wal` committed over `file`; `undefined` when the file does not read as an
 * SQLite database with that table.
 */
export const tableTexts = (file: ByteSource, wal: ByteSource | undefined, name: string): ReadonlyArray<ReadonlyArray<string>> | undefined =>
  tablePayloads(file, wal, name)?.map((payload) => record(payload).filter((column) => typeof column === "string"))
