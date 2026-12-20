/**
 * The rewrite after `sealed`: each sealed value in a file becomes its
 * placeholder, and nothing else in the file changes (`proxy/docs/intake.md`
 * §3). One atomic write per file: a temp file in the same directory, then a
 * rename, at mode 600 or the file's own mode where that is stricter.
 */
import { randomBytes } from "node:crypto"
import { chmod, open, readFile, rename, stat, unlink } from "node:fs/promises"
import { basename, dirname, join } from "node:path"
import { Effect } from "effect"
import { lineRanges, sha256Hex } from "./source"

/** Bytes `valueStart` to `valueEnd` of line `line`, counted from the line's start, become `placeholder` while the line's SHA-256 is `lineDigest`. */
export interface Edit {
  readonly path: string
  readonly line: number
  readonly valueStart: number
  readonly valueEnd: number
  readonly lineDigest: string
  readonly placeholder: string
}

/** What became of one edit. `changed`: the line differs from what the CLI read, so it stays as it is. */
export type EditOutcome = "replaced" | "changed" | "failed"

/** Writes `bytes` to `path` through a temp file in the same directory and a rename, leaving the file at `mode`. */
export const writeAtomically = async (
  path: string,
  bytes: Uint8Array,
  mode: number,
  tag: string,
  hooks?: { readonly onRenamed?: () => void },
) => {
  const temp = join(dirname(path), `.${basename(path)}.scro-${tag}-${randomBytes(6).toString("hex")}`)
  const handle = await open(temp, "wx", 0o600)
  try {
    await handle.writeFile(bytes)
    await handle.sync()
  } finally {
    await handle.close()
  }
  try {
    await chmod(temp, mode)
    await rename(temp, path)
  } catch (error) {
    await unlink(temp).catch(() => undefined)
    throw error
  }
  hooks?.onRenamed?.()
  const directory = await open(dirname(path), "r").catch(() => undefined)
  await directory?.sync().catch(() => undefined)
  await directory?.close().catch(() => undefined)
}

/** Applies the edits for one file. Returns each edit's outcome, in the order given. */
export const rewriteFile = (path: string, edits: ReadonlyArray<Edit>): Effect.Effect<ReadonlyArray<EditOutcome>> =>
  Effect.promise(async () => {
    const before = await readFile(path).then(
      (b) => new Uint8Array(b),
      () => undefined,
    )
    if (before === undefined) return edits.map((): EditOutcome => "failed")
    const lines = lineRanges(before)
    const spans = edits.map((edit) => {
      const line = lines[edit.line - 1]
      if (line === undefined || edit.valueEnd > line.end - line.start) return undefined
      if (sha256Hex(before.subarray(line.start, line.end)) !== edit.lineDigest) return undefined
      return { start: line.start + edit.valueStart, end: line.start + edit.valueEnd, placeholder: edit.placeholder }
    })
    const outcomes = spans.map((span): EditOutcome => (span === undefined ? "changed" : "replaced"))
    const applied = spans.flatMap((span) => (span === undefined ? [] : [span])).toSorted((a, z) => z.start - a.start)
    if (applied.length === 0) return outcomes
    const encoder = new TextEncoder()
    let after = before
    for (const span of applied) {
      const replacement = encoder.encode(span.placeholder)
      const next = new Uint8Array(after.length - (span.end - span.start) + replacement.length)
      next.set(after.subarray(0, span.start), 0)
      next.set(replacement, span.start)
      next.set(after.subarray(span.end), span.start + replacement.length)
      if (after !== before) after.fill(0)
      after = next
    }
    const written = await stat(path)
      .then((s) => writeAtomically(path, after, s.mode & 0o600, "import"))
      .then(
        () => true,
        () => false,
      )
    before.fill(0)
    after.fill(0)
    return written ? outcomes : outcomes.map((o): EditOutcome => (o === "replaced" ? "failed" : o))
  })
