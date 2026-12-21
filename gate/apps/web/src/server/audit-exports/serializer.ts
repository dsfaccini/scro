/**
 * Allowlist serializer and bound pagination cursor codec for audit exports
 * (`decisions/audit-export.md`).
 *
 * Every exported row is constructed by explicit allowlist projection. Raw DB
 * rows, signatures, source addresses, session/relay/push identifiers, and
 * human security-ops event kinds can never pass through.
 */
import {
  auditExportIdPattern,
  type AuditExportKind,
  auditExportMaxBytesPerPage,
  auditExportMaxRowsPerPage,
  type AuditExportRow,
  auditKindPrefixes,
  excludedAuditPrefixes,
} from "@scro/core"
import { Result, Schema } from "effect"

const encoder = new TextEncoder()

/** Bound cursor tying every page read to one export and its frozen snapshot. */
export const ExportCursorPayload = Schema.Struct({
  e: Schema.String.check(Schema.isPattern(auditExportIdPattern)),
  s: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  a: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  i: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
})
export type ExportCursorPayload = typeof ExportCursorPayload.Type

export const encodeExportCursor = (payload: ExportCursorPayload): string =>
  Buffer.from(JSON.stringify(payload), "utf8").toString("base64url")

/** Decodes a cursor and verifies it binds to `exportId` and `snapshotAuditId`. */
export const decodeExportCursor = (
  raw: string,
  expectedExportId: string,
  expectedSnapshotAuditId: number,
): Result.Result<ExportCursorPayload, string> => {
  if (raw.length === 0 || raw.length > 512) return Result.fail("Invalid cursor")
  let parsed: unknown
  try {
    const bytes = Buffer.from(raw, "base64url")
    if (bytes.toString("base64url") !== raw) return Result.fail("Invalid cursor encoding")
    parsed = JSON.parse(bytes.toString("utf8"))
  } catch {
    return Result.fail("Invalid cursor")
  }
  const decoded = Schema.decodeUnknownResult(ExportCursorPayload, { onExcessProperty: "error" })(parsed)
  if (Result.isFailure(decoded)) return Result.fail("Invalid cursor payload")
  if (decoded.success.e !== expectedExportId || decoded.success.s !== expectedSnapshotAuditId) {
    return Result.fail("Cursor does not match this export snapshot")
  }
  return Result.succeed(decoded.success)
}

/** True when `kind` is permanently excluded from agent audit exports. */
export const isExcludedAuditKind = (kind: string): boolean =>
  excludedAuditPrefixes.some((prefix) => kind.startsWith(prefix))

/** Expands closed `AuditExportKind` values into exact `audit.kind` match rules. */
export const expandedAuditKindMatchers = (kinds: ReadonlyArray<AuditExportKind>): ReadonlyArray<string> => {
  const out = new Set<string>()
  for (const kind of kinds) {
    for (const matcher of auditKindPrefixes[kind]) out.add(matcher)
  }
  return [...out]
}

/** Reduces a URL or request path to its pathname only (strips query string and fragment). */
export const pathnameOnly = (value: string): string => {
  if (value.startsWith("/")) {
    const cut = value.search(/[?#]/)
    return cut === -1 ? value : value.slice(0, cut)
  }
  try {
    return new URL(value).pathname
  } catch {
    const cut = value.search(/[?#]/)
    return cut === -1 ? value : value.slice(0, cut)
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

const strField = (obj: Record<string, unknown>, key: string): string | undefined => {
  const value = obj[key]
  return typeof value === "string" && value.length > 0 ? value : undefined
}

const intField = (obj: Record<string, unknown>, key: string): number | undefined => {
  const value = obj[key]
  return typeof value === "number" && Number.isSafeInteger(value) ? value : undefined
}

/** Raw SQLite row read from `audit` (only columns allowed into the serializer). */
export interface RawAuditRow {
  readonly id: number
  readonly at: number
  readonly kind: string
  readonly gate: string | null
  readonly agent_id: string | null
  readonly approval_id: string | null
  readonly grant_id: string | null
  readonly data: string
}

const parseDataObject = (raw: string): Record<string, unknown> => {
  try {
    const parsed: unknown = JSON.parse(raw)
    return isRecord(parsed) ? parsed : {}
  } catch {
    return {}
  }
}

/** Allowlisted projection of a single `audit.data` action list entry. */
const sanitizeActions = (value: unknown): ReadonlyArray<unknown> | undefined => {
  if (!Array.isArray(value)) return undefined
  const out: Array<unknown> = []
  for (const item of value) {
    if (typeof item === "string") {
      out.push(item)
      continue
    }
    if (!isRecord(item)) continue
    const clean: Record<string, unknown> = {}
    const action = strField(item, "action")
    if (action !== undefined) clean.action = action
    const operation = strField(item, "operation")
    if (operation !== undefined) clean.operation = operation
    const mode = strField(item, "mode")
    if (mode !== undefined) clean.mode = mode
    const targets = item.targets
    if (isRecord(targets)) {
      const cleanTargets: Record<string, unknown> = {}
      for (const key of Object.keys(targets)) {
        const tv = targets[key]
        if (typeof tv === "string" || typeof tv === "number" || typeof tv === "boolean") {
          cleanTargets[key] = tv
        }
      }
      if (Object.keys(cleanTargets).length > 0) clean.targets = cleanTargets
    }
    if (Object.keys(clean).length > 0) out.push(clean)
  }
  return out.length > 0 ? out : undefined
}

/**
 * Projects one `audit` row through the strict allowlist. Returns `undefined`
 * if `row.kind` is permanently excluded.
 */
export const projectAuditRow = (
  row: RawAuditRow,
  includeDenyReasons: boolean,
): AuditExportRow | undefined => {
  if (isExcludedAuditKind(row.kind)) return undefined
  const data = parseDataObject(row.data)
  const instanceId = strField(data, "instanceId") ?? strField(data, "instance_id")
  const approvalId = row.approval_id ?? undefined
  const grantId = row.grant_id ?? undefined
  const decision = strField(data, "decision")
  const actions = sanitizeActions(data.actions)
  const isDenyEvent = row.kind === "approval.deny"
  const reason = isDenyEvent ? undefined : strField(data, "reason")
  const denyReason = includeDenyReasons
    ? (isDenyEvent ? strField(data, "reason") : undefined) ?? strField(data, "denyReason") ?? strField(data, "deny_reason")
    : undefined
  const method = strField(data, "method")
  const rawPath = strField(data, "path") ?? strField(data, "url")
  const path = rawPath === undefined ? undefined : pathnameOnly(rawPath)
  const outcome = strField(data, "outcome")
  const grantReach = strField(data, "grantReach") ?? strField(data, "reach")
  const used = intField(data, "used")
  const uses = intField(data, "uses")
  const endedReason = strField(data, "endedReason") ?? strField(data, "ended_by")
  const policyVersion = intField(data, "policyVersion") ?? intField(data, "version")

  const displayHint = strField(data, "displayHint") ?? strField(data, "display_hint")
  const title = strField(data, "title")
  const untrusted =
    displayHint !== undefined || title !== undefined
      ? {
          ...(displayHint === undefined ? {} : { displayHint }),
          ...(title === undefined ? {} : { title }),
        }
      : undefined

  return {
    id: row.id,
    at: row.at,
    kind: row.kind,
    gate: row.gate,
    agentId: row.agent_id,
    ...(instanceId === undefined ? {} : { instanceId }),
    ...(approvalId === undefined ? {} : { approvalId }),
    ...(grantId === undefined ? {} : { grantId }),
    ...(decision === undefined ? {} : { decision }),
    ...(actions === undefined ? {} : { actions }),
    ...(reason === undefined ? {} : { reason }),
    ...(denyReason === undefined ? {} : { denyReason }),
    ...(method === undefined ? {} : { method }),
    ...(path === undefined ? {} : { path }),
    ...(outcome === undefined ? {} : { outcome }),
    ...(grantReach === undefined ? {} : { grantReach }),
    ...(used === undefined ? {} : { used }),
    ...(uses === undefined ? {} : { uses }),
    ...(endedReason === undefined ? {} : { endedReason }),
    ...(policyVersion === undefined ? {} : { policyVersion }),
    ...(untrusted === undefined ? {} : { untrusted }),
  }
}

export interface PackedExportPage {
  readonly rows: ReadonlyArray<AuditExportRow>
  readonly bytes: number
  readonly hasMoreByLimit: boolean
}

/**
 * Packs projected rows under BOTH the row cap (`<= 500`) and the serialized
 * UTF-8 byte cap (`<= 1 MiB`), reserving envelope overhead.
 */
export const packExportPage = (
  projected: ReadonlyArray<AuditExportRow>,
  requestedLimit: number,
  envelopeReserveBytes = 512,
): PackedExportPage => {
  const rowCap = Math.min(Math.max(1, requestedLimit), auditExportMaxRowsPerPage)
  const byteBudget = Math.max(1024, auditExportMaxBytesPerPage - envelopeReserveBytes)
  const rows: Array<AuditExportRow> = []
  let bytes = 2 // "[]"
  for (let idx = 0; idx < projected.length && rows.length < rowCap; idx++) {
    const row = projected[idx]
    if (row === undefined) break
    const encodedLen = encoder.encode(JSON.stringify(row)).byteLength + (rows.length > 0 ? 1 : 0)
    // Always allow at least 1 row if a single row somehow fits within the hard 1 MiB limit,
    // otherwise stop before crossing the page byte cap.
    if (rows.length > 0 && bytes + encodedLen > byteBudget) {
      return { rows, bytes, hasMoreByLimit: true }
    }
    rows.push(row)
    bytes += encodedLen
  }
  const hasMoreByLimit = projected.length > rows.length
  return { rows, bytes, hasMoreByLimit }
}
