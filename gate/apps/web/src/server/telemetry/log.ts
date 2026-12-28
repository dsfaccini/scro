/**
 * The telemetry log (`docs/design/telemetry.md` §4.7): `telemetry.jsonl`
 * beside the gate's database, one line a week, written before the first try
 * to send and again with the outcome. A write replaces the file whole, so a
 * stop never leaves half a line. The calls block: a weekly write of a small
 * file, and no other fiber can write between its read and its rename.
 */
import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, writeSync } from "node:fs"
import { dirname, join } from "node:path"
import { Effect, Option, Schema } from "effect"

export const LogLine = Schema.Struct({
  week: Schema.String,
  /** `local`: written and not sent, since nothing here may send. `pending`: written, and the first try has no answer yet. */
  outcome: Schema.Literals(["pending", "local", "sent", "failed", "refused"]),
  /** The endpoint's HTTP status, or `null`. */
  status: Schema.NullOr(Schema.Int),
  /** The report's exact bytes; `null` when the closed schema refused it. */
  body: Schema.NullOr(Schema.String),
})
export type LogLine = typeof LogLine.Type

export const keptWeeks = 52

/** The telemetry log beside `databasePath`; an in-memory database has none, so it makes no report. */
export const telemetryLogPath = (databasePath: string): string | undefined =>
  databasePath === ":memory:" ? undefined : join(dirname(databasePath), "telemetry.jsonl")

export class LogFailed extends Schema.TaggedError<LogFailed>()("LogFailed", {}) {}

const decodeLine = Schema.decodeUnknownOption(Schema.fromJsonString(LogLine))

const missing = (cause: unknown) => cause instanceof Error && "code" in cause && cause.code === "ENOENT"

const linesOf = (path: string): ReadonlyArray<LogLine> => {
  let text = ""
  try {
    text = readFileSync(path, "utf8")
  } catch (cause) {
    if (!missing(cause)) throw cause
  }
  return text.split("\n").flatMap((line) => Option.toArray(decodeLine(line)))
}

/** The log's lines, oldest first; none before the first report. */
export const readLog = (path: string) => Effect.try({ try: () => linesOf(path), catch: () => new LogFailed() })

/** Writes `line` in place of its week's line, or after the last one, and keeps the latest `keptWeeks`. */
export const writeLog = (path: string, line: LogLine) =>
  Effect.try({
    try: () => {
      const lines = linesOf(path)
      const at = lines.findIndex((l) => l.week === line.week)
      const next = at === -1 ? [...lines, line] : lines.with(at, line)
      mkdirSync(dirname(path), { recursive: true })
      const file = openSync(`${path}.next`, "w", 0o600)
      try {
        writeSync(file, next.slice(-keptWeeks).map((l) => `${JSON.stringify(l)}\n`).join(""))
        fsyncSync(file)
      } finally {
        closeSync(file)
      }
      renameSync(`${path}.next`, path)
    },
    catch: () => new LogFailed(),
  })
