/**
 * `.env` files: `.env` and `.env.*` in the current directory, plus the paths
 * given as arguments. The parser follows the vault page's `.env` import
 * (`proxy/internal/admin/assets/dotenv.js`, proxy D150), so a file reads the
 * same in both, and it also returns where each value sits for the rewrite.
 */
import { lstat, readdir, realpath } from "node:fs/promises"
import { isAbsolute, join, resolve } from "node:path"
import { Effect } from "effect"
import {
  AgentMachine,
  type Candidate,
  type CredentialSource,
  type Discovery,
  displayPath,
  fileValue,
  type LineRange,
  lineRanges,
  readBytes,
  type Skipped,
} from "../source"

const TAB = 0x09
const SPACE = 0x20
const HASH = 0x23
const EQUALS = 0x3d
const SLASH = 0x2f
const BACKSLASH = 0x5c
const DOUBLE = 0x22
const SINGLE = 0x27
const EXPORT = [0x65, 0x78, 0x70, 0x6f, 0x72, 0x74]

const NAME = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/

const ESCAPES = new Map([
  [0x6e, 0x0a],
  [0x72, 0x0d],
  [0x74, TAB],
  [BACKSLASH, BACKSLASH],
  [DOUBLE, DOUBLE],
  [0x24, 0x24],
])

const isSpace = (c: number | undefined) => c === SPACE || c === TAB

const skipSpace = (b: Uint8Array, i: number, end: number) => {
  while (i < end && isSpace(b[i])) i++
  return i
}

/** The quoted value at the quote `b[i]` and the index after its closing quote, or `undefined` when the line does not close it. */
const readQuoted = (b: Uint8Array, i: number, end: number) => {
  const quote = b[i]
  const out: Array<number> = []
  for (let p = i + 1; p < end; p++) {
    const c = b[p] ?? 0
    if (c === quote) {
      const value = Uint8Array.from(out)
      out.fill(0)
      return { value, end: p + 1 }
    }
    if (quote === DOUBLE && c === BACKSLASH && p + 1 < end) {
      const e = b[++p] ?? 0
      const escaped = ESCAPES.get(e)
      if (escaped === undefined) out.push(BACKSLASH, e)
      else out.push(escaped)
      continue
    }
    out.push(c)
  }
  out.fill(0)
  return undefined
}

const closesQuote = (b: Uint8Array, line: LineRange, quote: number) => {
  for (let p = line.start; p < line.end; p++) {
    if (quote === DOUBLE && b[p] === BACKSLASH) p++
    else if (b[p] === quote) return true
  }
  return false
}

const hasControl = (value: Uint8Array) => value.some((c) => c < SPACE || c === 0x7f)

export interface DotenvEntry {
  readonly name: string
  readonly value: Uint8Array
  readonly line: LineRange
  /** The value as written, quotes included: what the rewrite replaces. */
  readonly valueStart: number
  readonly valueEnd: number
}

export interface DotenvDiagnostic {
  readonly line: number
  readonly reason: string
  readonly name?: string
}

/**
 * Parses a `.env` file by `dotenv.js`'s rules: `NAME=value`, `export
 * NAME=value`, spaces around `=`, single quotes literal, double quotes with
 * `\n \r \t \\ \" \$` escapes, a `#` comment after an unquoted value only
 * after a space or tab, full-line `#` and `//` comments, CRLF and a BOM. It
 * refuses, with a diagnostic and no entry, what `dotenv.js` refuses, and when a
 * name is set twice the last one wins.
 */
export const parseDotenv = (b: Uint8Array) => {
  const all = lineRanges(b)
  const entries = new Map<string, DotenvEntry>()
  const diagnostics: Array<DotenvDiagnostic> = []
  for (let n = 0; n < all.length; n++) {
    const line = all[n]
    if (line === undefined) continue
    const end = line.end
    let i = skipSpace(b, line.start, end)
    if (i === end || b[i] === HASH || (b[i] === SLASH && b[i + 1] === SLASH)) continue
    if (EXPORT.every((c, k) => i + k < end && b[i + k] === c) && isSpace(b[i + EXPORT.length])) {
      i = skipSpace(b, i + EXPORT.length, end)
    }
    let j = i
    while (j < end && b[j] !== EQUALS && !isSpace(b[j])) j++
    const name = j - i <= 64 ? String.fromCharCode(...b.subarray(i, j)) : ""
    const eq = skipSpace(b, j, end)
    if (eq === end || b[eq] !== EQUALS) {
      diagnostics.push({ line: line.number, reason: "not a NAME=value line" })
      continue
    }
    if (!NAME.test(name)) {
      diagnostics.push({
        line: line.number,
        reason: "the name must be letters, digits and _, not start with a digit, and be at most 64 characters",
      })
      continue
    }
    const v = skipSpace(b, eq + 1, end)
    let value: Uint8Array
    let valueEnd: number
    const quote = b[v]
    if (v < end && (quote === DOUBLE || quote === SINGLE)) {
      const q = readQuoted(b, v, end)
      if (q === undefined) {
        let m = n + 1
        while (m < all.length) {
          const next = all[m]
          if (next === undefined || closesQuote(b, next, quote)) break
          m++
        }
        if (m < all.length) {
          diagnostics.push({ line: line.number, reason: "a quoted value that spans lines is not supported", name })
          n = m
        } else {
          diagnostics.push({ line: line.number, reason: "the quote is never closed", name })
        }
        continue
      }
      const after = skipSpace(b, q.end, end)
      if (after < end && b[after] !== HASH) {
        q.value.fill(0)
        diagnostics.push({ line: line.number, reason: "text after the closing quote", name })
        continue
      }
      value = q.value
      valueEnd = q.end
    } else {
      let stop = v
      while (stop < end && !(b[stop] === HASH && stop > eq + 1 && isSpace(b[stop - 1]))) stop++
      while (stop > v && isSpace(b[stop - 1])) stop--
      value = b.slice(v, stop)
      valueEnd = stop
    }
    if (value.length === 0) {
      diagnostics.push({ line: line.number, reason: "empty value", name })
      continue
    }
    if (hasControl(value)) {
      value.fill(0)
      diagnostics.push({ line: line.number, reason: "the value holds a control character or a line break", name })
      continue
    }
    const earlier = entries.get(name)
    if (earlier !== undefined) {
      earlier.value.fill(0)
      entries.delete(name)
      diagnostics.push({
        line: earlier.line.number,
        reason: `set again on line ${line.number}; the last one wins, and this line stays on disk`,
        name,
      })
    }
    entries.set(name, { name, value, line, valueStart: v, valueEnd })
  }
  diagnostics.sort((a, z) => a.line - z.line)
  return { entries: [...entries.values()], diagnostics }
}

/** `.env.*` names that hold examples, not keys. Read only when passed as an argument. */
const templateSuffixes = [".example", ".sample", ".template", ".dist"]

const isDotenvName = (name: string) => name === ".env" || name.startsWith(".env.")

const discoverFile = (path: string, home: string): Effect.Effect<Discovery> =>
  Effect.gen(function* () {
    const source = displayPath(path, home)
    const read = yield* Effect.result(readBytes(path))
    if (read._tag === "Failure") return { candidates: [], skipped: [{ source, reason: read.failure }] }
    const bytes = read.success
    const parsed = parseDotenv(bytes)
    const candidates: Array<Candidate> = parsed.entries.map((entry) => ({
      source,
      name: entry.name,
      value: entry.value,
      place: fileValue(path, bytes, entry.line, entry.valueStart, entry.valueEnd),
    }))
    const skipped: Array<Skipped> = parsed.diagnostics.map((d) => ({
      source,
      line: d.line,
      reason: d.reason,
      ...(d.name === undefined ? {} : { name: d.name }),
    }))
    bytes.fill(0)
    return { candidates, skipped }
  })

/** The real path of a regular file, or why it is not read. A symlink is refused: the atomic rename would replace the link. */
const regularFile = (path: string) =>
  Effect.tryPromise({
    try: async () => {
      const stat = await lstat(path)
      if (stat.isSymbolicLink()) return { reason: "a symlink; pass the file it points to" }
      if (!stat.isFile()) return { reason: "not a file" }
      return { path: await realpath(path) }
    },
    catch: () => "no such file",
  }).pipe(Effect.catch((reason) => Effect.succeed({ reason })))

export const dotenvSource: CredentialSource = {
  id: "env",
  discover: ({ paths }) =>
    Effect.gen(function* () {
      const machine = yield* AgentMachine
      const names = yield* Effect.tryPromise(() => readdir(machine.cwd)).pipe(
        Effect.orElseSucceed((): ReadonlyArray<string> => []),
      )
      const skipped: Array<Skipped> = []
      const wanted: Array<string> = []
      for (const name of [...names].filter(isDotenvName).sort()) {
        const path = join(machine.cwd, name)
        if (templateSuffixes.some((s) => name.endsWith(s))) {
          skipped.push({ source: displayPath(path, machine.home), reason: "an example file; pass it as an argument to read it" })
        } else wanted.push(path)
      }
      for (const path of paths) wanted.push(isAbsolute(path) ? path : resolve(machine.cwd, path))
      const seen = new Set<string>()
      const discoveries: Array<Discovery> = [{ candidates: [], skipped }]
      for (const path of wanted) {
        const file = yield* regularFile(path)
        if ("reason" in file) {
          skipped.push({ source: displayPath(path, machine.home), reason: file.reason })
          continue
        }
        if (seen.has(file.path)) continue
        seen.add(file.path)
        discoveries.push(yield* discoverFile(file.path, machine.home))
      }
      return {
        candidates: discoveries.flatMap((d) => d.candidates),
        skipped: discoveries.flatMap((d) => d.skipped),
      }
    }),
}
