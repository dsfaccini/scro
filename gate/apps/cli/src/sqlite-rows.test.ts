import { mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { afterEach, describe, expect, it } from "vitest"
import { type ByteSource, tableHasRows, tablePayloads, tableTexts } from "./sqlite-rows"

const dirs: Array<string> = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})

const mem = (bytes: Uint8Array): ByteSource => ({
  size: bytes.length,
  read: (offset, length) => bytes.subarray(offset, offset + length),
})

const writeU16 = (b: Uint8Array, at: number, v: number) => {
  b[at] = (v >>> 8) & 0xff
  b[at + 1] = v & 0xff
}

const writeU32 = (b: Uint8Array, at: number, v: number) => {
  b[at] = (v >>> 24) & 0xff
  b[at + 1] = (v >>> 16) & 0xff
  b[at + 2] = (v >>> 8) & 0xff
  b[at + 3] = v & 0xff
}

const makeHeader = (pageSize: number, reserved = 0): Uint8Array => {
  const b = new Uint8Array(pageSize * 2)
  b.set(new TextEncoder().encode("SQLite format 3\u0000"), 0)
  writeU16(b, 16, pageSize === 65536 ? 1 : pageSize)
  b[20] = reserved
  return b
}

describe("sqlite-rows", () => {
  it("ignores torn WAL frames whose checksum fails while keeping earlier committed frames", () => {
    const dir = mkdtempSync(join(tmpdir(), "scro-sqlite-"))
    dirs.push(dir)
    const dbPath = join(dir, "test.db")
    const db = new DatabaseSync(dbPath)
    try {
      db.exec("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0")
      db.exec("CREATE TABLE credential (id TEXT PRIMARY KEY, value TEXT NOT NULL)")
      db.prepare("INSERT INTO credential VALUES (?, ?)").run("base", "base-value")
      db.exec("PRAGMA wal_checkpoint(TRUNCATE)")
      db.prepare("INSERT INTO credential VALUES (?, ?)").run("wal1", "committed-1")
      db.prepare("INSERT INTO credential VALUES (?, ?)").run("wal2", "committed-2")

      const dbBytes = new Uint8Array(readFileSync(dbPath))
      const walBytes = new Uint8Array(readFileSync(`${dbPath}-wal`))

      const clean = tableTexts(mem(dbBytes), mem(walBytes), "credential")
      expect(clean?.flat()).toContain("base-value")
      expect(clean?.flat()).toContain("committed-1")
      expect(clean?.flat()).toContain("committed-2")

      // Corrupt the last byte of the last WAL frame so its checksum no longer matches.
      const tornWal = new Uint8Array(walBytes)
      const last = tornWal.length - 1
      tornWal[last] = (tornWal[last] ?? 0) ^ 0xff

      const afterTorn = tableTexts(mem(dbBytes), mem(tornWal), "credential")
      expect(afterTorn?.flat()).toContain("base-value")
      expect(afterTorn?.flat()).toContain("committed-1")
      expect(afterTorn?.flat()).not.toContain("committed-2")
    } finally {
      db.close()
    }
  })

  it("rejects non-power-of-two page sizes and too-small usable page sizes", () => {
    expect(tableHasRows(makeHeader(1000), "credential")).toBeUndefined()
    expect(tableTexts(mem(makeHeader(512, 200)), undefined, "credential")).toBeUndefined()
  })

  it("terminates cleanly on overflow cycles, interior b-tree cycles, bogus cell counts and huge record header sizes", () => {
    // 1. Interior b-tree cycle: page 1 (schema) points to itself as child.
    const cycle = makeHeader(512)
    cycle[100] = 0x05 // interior table b-tree on page 1
    writeU16(cycle, 103, 0) // 0 cells
    writeU32(cycle, 108, 1) // right-most child = page 1 (self cycle)
    expect(tableTexts(mem(cycle), undefined, "credential")).toBeUndefined()

    // 2. Bogus cell count exceeding page length.
    const hugeCells = makeHeader(512)
    hugeCells[100] = 0x0d
    writeU16(hugeCells, 103, 5000)
    expect(tableTexts(mem(hugeCells), undefined, "credential")).toBeUndefined()

    // 3. Leaf cell with an overflow page that loops back to itself and a corrupt huge record header size.
    const overflowCycle = makeHeader(512)
    overflowCycle[100] = 0x0d // leaf page 1
    writeU16(overflowCycle, 103, 1) // 1 cell
    writeU16(overflowCycle, 108, 200) // cell offset = 200
    // Cell at 200: payload size = 1000 (varint 0x87 0x68), rowid = 1 (0x01), local payload starts at 203.
    overflowCycle[200] = 0x87
    overflowCycle[201] = 0x68
    overflowCycle[202] = 0x01
    // Record header size = huge varint (0xff 0xff 0x7f = > 2M) inside payload.
    overflowCycle[203] = 0xff
    overflowCycle[204] = 0xff
    overflowCycle[205] = 0x7f
    // Overflow next-page pointer right after local bytes (usable=512, min=39, spill=39+(961%508)=492 > max=477 -> kept=39).
    writeU32(overflowCycle, 203 + 39, 2) // overflow page 2
    // Page 2 points back to page 2 (self-cycle).
    writeU32(overflowCycle, 512, 2)
    expect(tableTexts(mem(overflowCycle), undefined, "credential")).toBeUndefined()
  })

  it("caps oversized sparse WALs and enforces total payload byte budget on crafted leaf pages", () => {
    const dir = mkdtempSync(join(tmpdir(), "scro-sqlite-cap-"))
    dirs.push(dir)
    const dbPath = join(dir, "test.db")
    const db = new DatabaseSync(dbPath)
    try {
      db.exec("CREATE TABLE credential (id TEXT PRIMARY KEY, value TEXT NOT NULL)")
      db.prepare("INSERT INTO credential VALUES (?, ?)").run("ok", "from-main-db")
      const dbBytes = new Uint8Array(readFileSync(dbPath))

      // Huge sparse WAL (1 GiB reported size) must be skipped immediately without reading frames.
      let walReads = 0
      const hugeWal: ByteSource = {
        size: 1024 * 1024 * 1024,
        read: (offset, length) => {
          walReads++
          return new Uint8Array(Math.min(length, Math.max(0, 32 - offset)))
        },
      }
      const rows = tableTexts(mem(dbBytes), hugeWal, "credential")
      expect(rows?.flat()).toContain("from-main-db")
      expect(walReads).toBe(0)
    } finally {
      db.close()
    }

    // Crafted leaf page with 200 cells all pointing to the same 1 MiB payload cell must stop at the 16 MiB budget.
    const pageSize = 4096
    const crafted = new Uint8Array(pageSize * 3)
    crafted.set(new TextEncoder().encode("SQLite format 3\u0000"), 0)
    writeU16(crafted, 16, pageSize)
    // Page 1: sqlite_schema leaf with 1 row ("table", "credential", "credential", 2, "")
    crafted[100] = 0x0d
    writeU16(crafted, 103, 1)
    writeU16(crafted, 108, 200)
    const schemaRec = new Uint8Array([
      6, // header size
      23, // "table" (5 bytes -> 13 + 2*5 = 23)
      33, // "credential" (10 bytes -> 13 + 2*10 = 33)
      33, // "credential"
      1, // 1-byte int = 2
      13, // "" (0 bytes)
      ...new TextEncoder().encode("tablecredentialcredential"),
      2,
    ])
    crafted[200] = schemaRec.length
    crafted[201] = 1
    crafted.set(schemaRec, 202)
    // Page 2: leaf table page with 200 cells pointing to a single 1 MiB overflow cell at offset 3000.
    const p2 = pageSize
    crafted[p2] = 0x0d
    writeU16(crafted, p2 + 3, 200)
    for (let i = 0; i < 200; i++) writeU16(crafted, p2 + 8 + 2 * i, 3000)
    // Payload size = 1,000,000 (varint 0xbd 0x84 0x40), rowid = 1, followed by overflow page 3 -> self-cycle.
    crafted[p2 + 3000] = 0xbd
    crafted[p2 + 3001] = 0x84
    crafted[p2 + 3002] = 0x40
    crafted[p2 + 3003] = 0x01
    // Page 3 points to page 3 (cycle) so each overflow terminates after 1 page, still accounting for budget.
    writeU32(crafted, pageSize * 2, 3)

    const result = tableTexts(mem(crafted), undefined, "credential")
    expect(result).toBeDefined()
    expect((result ?? []).length).toBeLessThanOrEqual(200)
  })

  it("does not allocate or retain oversized backing buffers on truncated overflow chains", () => {
    const pageSize = 4096
    // Page 1: schema ("credential" -> root page 2).
    // Page 2: interior b-tree pointing to 8 leaf pages (pages 3..10).
    // Pages 3..10: repeated cells (>1,200 per leaf, >10,000 total) pointing to one 1,000,000-byte overflow cell.
    // Page 11: self-cycling overflow page for the 1-hop truncated chain variant.
    const buildCrafted = (overflowPage: number): Uint8Array => {
      const buf = new Uint8Array(pageSize * 11)
      buf.set(new TextEncoder().encode("SQLite format 3\u0000"), 0)
      writeU16(buf, 16, pageSize)

      buf[100] = 0x0d
      writeU16(buf, 103, 1)
      writeU16(buf, 108, 200)
      const schemaRec = new Uint8Array([
        6,
        23,
        33,
        33,
        1,
        13,
        ...new TextEncoder().encode("tablecredentialcredential"),
        2,
      ])
      buf[200] = schemaRec.length
      buf[201] = 1
      buf.set(schemaRec, 202)

      // Page 2: interior table b-tree with 7 cell pointers (pages 3..9) + rightmost child page 10.
      const p2 = pageSize
      buf[p2] = 0x05
      writeU16(buf, p2 + 3, 7)
      writeU32(buf, p2 + 8, 10)
      for (let i = 0; i < 7; i++) {
        const cellAt = 200 + i * 8
        writeU16(buf, p2 + 12 + 2 * i, cellAt)
        writeU32(buf, p2 + cellAt, 3 + i)
        buf[p2 + cellAt + 4] = i + 1
      }

      // Pages 3..10: repeated cell pointers to one 1,000,000-byte overflow cell near the end of each leaf.
      const size = 1_000_000
      const min = Math.floor(((pageSize - 12) * 32) / 255) - 23
      const max = pageSize - 35
      const spill = min + ((size - min) % (pageSize - 4))
      const kept = spill <= max ? spill : min
      const safeCellOffset = pageSize - kept - 16
      const perLeaf = Math.min(1500, Math.floor((safeCellOffset - 8) / 2))
      for (let p = 3; p <= 10; p++) {
        const base = (p - 1) * pageSize
        buf[base] = 0x0d
        writeU16(buf, base + 3, perLeaf)
        for (let i = 0; i < perLeaf; i++) writeU16(buf, base + 8 + 2 * i, safeCellOffset)
        buf[base + safeCellOffset] = 0xbd
        buf[base + safeCellOffset + 1] = 0x84
        buf[base + safeCellOffset + 2] = 0x40
        buf[base + safeCellOffset + 3] = 0x01
        writeU32(buf, base + safeCellOffset + 4 + kept, overflowPage)
      }

      // Page 11: self-cycling overflow page.
      writeU32(buf, 10 * pageSize, 11)
      return buf
    }

    const totalUniqueBackingBytes = (payloads: ReadonlyArray<Uint8Array>) => {
      const seen = new Set<ArrayBufferLike>()
      let total = 0
      for (const row of payloads) {
        if (seen.has(row.buffer)) continue
        seen.add(row.buffer)
        total += row.buffer.byteLength
      }
      return total
    }

    // Use a per-page-copying ByteSource to model disk reads (fresh 4 KiB buffer per page read).
    const paged = (bytes: Uint8Array): ByteSource => ({
      size: bytes.length,
      read: (offset, length) => bytes.slice(offset, offset + length),
    })

    // 1. next = 0: zero overflow buffers allocated; retains only the 8 leaf page buffers.
    const nextZero = tablePayloads(paged(buildCrafted(0)), undefined, "credential")
    expect(nextZero).toBeDefined()
    expect((nextZero ?? []).length).toBeGreaterThan(5000)
    expect(totalUniqueBackingBytes(nextZero ?? [])).toBeLessThanOrEqual(8 * pageSize)

    // 2. Missing overflow page (999): falls back to local page slice without allocating 1 MiB.
    const missingPage = tablePayloads(paged(buildCrafted(999)), undefined, "credential")
    expect(missingPage).toBeDefined()
    expect((missingPage ?? []).length).toBeGreaterThan(5000)
    expect(totalUniqueBackingBytes(missingPage ?? [])).toBeLessThanOrEqual(8 * pageSize)

    // 3. 1-hop self-cycling overflow page (11): assembled rows match exact truncated length, fallback local rows share 4 KiB leaf pages.
    const selfCycle = tablePayloads(paged(buildCrafted(11)), undefined, "credential")
    expect(selfCycle).toBeDefined()
    const assembled = (selfCycle ?? []).filter((row) => row.length > pageSize)
    expect(assembled.length).toBeGreaterThan(0)
    for (const row of assembled) {
      expect(row.buffer.byteLength).toBe(row.length)
      expect(row.buffer.byteLength).toBeLessThan(16 * 1024)
    }
    for (const row of selfCycle ?? []) {
      expect(row.buffer.byteLength).toBeLessThan(16 * 1024)
    }
    expect(totalUniqueBackingBytes(selfCycle ?? [])).toBeLessThanOrEqual(16 * 1024 * 1024 + 8 * pageSize)
  })

  it("reassembles multi-page overflow payloads intact from a real SQLite database", () => {
    const dir = mkdtempSync(join(tmpdir(), "scro-sqlite-overflow-"))
    dirs.push(dir)
    const dbPath = join(dir, "test.db")
    const db = new DatabaseSync(dbPath)
    const longValue = "overflow-".repeat(1500)
    try {
      db.exec("CREATE TABLE credential (id TEXT PRIMARY KEY, value TEXT NOT NULL)")
      db.prepare("INSERT INTO credential VALUES (?, ?)").run("big", longValue)
      const bytes = new Uint8Array(readFileSync(dbPath))
      const rows = tableTexts(mem(bytes), undefined, "credential")
      expect(rows).toEqual([["big", longValue]])
    } finally {
      db.close()
    }
  })
})
