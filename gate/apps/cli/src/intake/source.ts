/**
 * A credential source: one place on the agent machine where credentials
 * live. Each source is one module that discovers candidates; the import
 * flow uploads them and the rewrite replaces the sealed ones. To add a
 * source, write a module that returns a `CredentialSource` and list it in
 * `sources.ts`.
 */
import { createHash } from "node:crypto"
import { readFile } from "node:fs/promises"
import { Context, Effect, Layer } from "effect"

/**
 * Where a candidate's value sits, so the rewrite can replace it.
 * - `FileValue`: bytes `valueStart` to `valueEnd` of line `line` of a file,
 *   counted from the line's start, on a line whose SHA-256 is `lineDigest`.
 *   The rewrite puts the placeholder there only while that line is unchanged.
 * - `Setting`: a local setting on line `line`, such as an AWS profile's
 *   `region`, uploaded so the vault page can prefill it. The intake never
 *   seals it, so the CLI never rewrites it (proxy D164).
 */
export type Place =
  | {
      readonly _tag: "FileValue"
      readonly path: string
      readonly line: number
      readonly valueStart: number
      readonly valueEnd: number
      readonly lineDigest: string
    }
  | { readonly _tag: "Setting"; readonly line: number }

/** One credential found, with its value. The value never reaches the terminal, a log or a file. */
export interface Candidate {
  /** Where it was found, as the person would write it: a path with `~` for the home directory. */
  readonly source: string
  readonly name: string
  readonly value: Uint8Array
  readonly place: Place
}

/** Something the CLI found and does not upload, and why. Never holds a value. */
export interface Skipped {
  readonly source: string
  readonly name?: string
  readonly line?: number
  readonly reason: string
}

/**
 * A left-behind source: a place `scro import` does not seal that still gives
 * credentials to any process that reads it. Named by a path, a profile, a
 * variable name or the CLI that holds a login; never holds a value.
 */
export interface LeftBehind {
  readonly source: string
  readonly name?: string
  readonly reason: string
}

export interface Discovery {
  readonly candidates: ReadonlyArray<Candidate>
  readonly skipped: ReadonlyArray<Skipped>
  readonly leftBehind?: ReadonlyArray<LeftBehind>
}

export const emptyDiscovery: Discovery = { candidates: [], skipped: [] }

export const mergeDiscoveries = (all: ReadonlyArray<Discovery>): Discovery => ({
  candidates: all.flatMap((d) => d.candidates),
  skipped: all.flatMap((d) => d.skipped),
  leftBehind: all.flatMap((d) => d.leftBehind ?? []),
})

/** The facts about the agent machine a source reads. */
export class AgentMachine extends Context.Service<
  AgentMachine,
  {
    readonly cwd: string
    readonly home: string
    /** The system configuration directory, `/etc`. */
    readonly etc: string
    /** The environment a source's child process gets, e.g. for `gh`. */
    readonly env: Readonly<Record<string, string>>
  }
>()("@scro/cli/intake/AgentMachine") {
  static readonly layer = Layer.sync(AgentMachine, () =>
    AgentMachine.of({
      cwd: process.cwd(),
      home: process.env["HOME"] ?? "",
      etc: "/etc",
      env: Object.fromEntries(Object.entries(process.env).flatMap(([k, v]) => (v === undefined ? [] : [[k, v]]))),
    }),
  )
}

export interface CredentialSource {
  /** The `--source` name. */
  readonly id: string
  readonly discover: (input: {
    readonly paths: ReadonlyArray<string>
  }) => Effect.Effect<Discovery, never, AgentMachine>
}

/** `path` as the person would write it, with `~` for the home directory. */
export const displayPath = (path: string, home: string): string => {
  let end = home.length
  while (end > 1 && home[end - 1] === "/") end--
  const h = home.slice(0, end)
  return h !== "" && h !== "/" && path.startsWith(`${h}/`) ? `~${path.slice(h.length)}` : path
}

export const sha256Hex = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex")

/** A file's bytes, or the reason it could not be read. */
export const readBytes = (path: string): Effect.Effect<Uint8Array, string> =>
  Effect.tryPromise({
    try: () => readFile(path),
    catch: (error) =>
      error instanceof Error && "code" in error && error.code === "ENOENT" ? "no such file" : "could not be read",
  }).pipe(
    Effect.map((buffer) => {
      const copy = new Uint8Array(buffer)
      buffer.fill(0)
      return copy
    }),
  )

/** One line of a file: bytes `start` to `end`, without its CR LF or LF. */
export interface LineRange {
  readonly number: number
  readonly start: number
  readonly end: number
}

/** The lines of a file, CRLF read like LF, a UTF-8 BOM before the first. */
export const lineRanges = (bytes: Uint8Array): ReadonlyArray<LineRange> => {
  const out: Array<LineRange> = []
  let start = bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf ? 3 : 0
  for (let number = 1; start <= bytes.length; number++) {
    let end = bytes.indexOf(0x0a, start)
    if (end < 0) end = bytes.length
    const stop = end > start && bytes[end - 1] === 0x0d ? end - 1 : end
    out.push({ number, start, end: stop })
    start = end + 1
  }
  return out
}

/** A `FileValue` place for a value at bytes `valueStart`–`valueEnd` of the file, on `line`. */
export const fileValue = (
  path: string,
  bytes: Uint8Array,
  line: LineRange,
  valueStart: number,
  valueEnd: number,
): Place => ({
  _tag: "FileValue",
  path,
  line: line.number,
  valueStart: valueStart - line.start,
  valueEnd: valueEnd - line.start,
  lineDigest: sha256Hex(bytes.subarray(line.start, line.end)),
})
