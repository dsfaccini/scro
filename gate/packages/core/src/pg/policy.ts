/**
 * Whole-version policy schema and evaluation for the `pg` gate.
 *
 * A signed `PgPolicy` pins each enrolled target's endpoint, TLS CA SHA-256,
 * read/exec credentials and DB users, `contractSha256`, and each operation's
 * `opSha256`, `sqlRevision`, `expectedObjectSha256`, and `mode`.
 *
 * Security floor: `pg.mutation` rejects standing `allow` rules and always
 * enforces `grantCap: "none"` (fresh WebAuthn passkey tap required every time).
 */
import { Result, Schema } from "effect"
import { Sha256Hex } from "../authorize-request"
import { CredentialId } from "../credential"
import type { PolicyChangePresentation } from "../gate-module"
import { capWithin, GrantCap } from "../grant"
import { GrantDurations } from "../grant-durations"
import { grantDurationsUnchanged, sameCanonical } from "../lower-policy"
import { Mode } from "../mode"
import { globRank } from "../pattern"
import {
  actionPatternSchema,
  grantCapForWith,
  grantCapsIssue,
  type PolicyRules,
  match,
  noMatch,
  type RuleMatchOf,
} from "../policy"
import { EditConflict } from "../proposal"
import { boundText, renderBounds } from "../render-model"
import { pgActionNames, pgActions } from "./actions"
import type { PgCallAction, PgTargetKind } from "./classify"

export const PgActionNameSchema = Schema.Literals(pgActionNames)
export const PgActionPattern = actionPatternSchema(pgActionNames, "pg.mutation")

export const PgOperationPin = Schema.Struct({
  operationId: Schema.String.check(Schema.isMinLength(1)),
  kind: Schema.Literals(["read", "mutation"]),
  opSha256: Sha256Hex,
  sqlRevision: Schema.String.check(Schema.isMinLength(1)),
  expectedObjectSha256: Sha256Hex,
  mode: Mode,
}).check(
  Schema.makeFilter((op) =>
    op.kind === "mutation" && op.mode === "allow"
      ? "pg.mutation operations cannot use standing allow mode; choose ask or deny"
      : undefined,
  ),
)
export type PgOperationPin = typeof PgOperationPin.Type

export const PgTargetPin = Schema.Struct({
  targetId: Schema.String.check(Schema.isMinLength(1)),
  targetRevision: Schema.Int,
  environment: Schema.String.check(Schema.isMinLength(1)),
  endpointHostPortDb: Schema.String.check(Schema.isMinLength(1)),
  tlsCaSha256: Sha256Hex,
  readCredentialId: CredentialId,
  readDbUser: Schema.String.check(Schema.isMinLength(1)),
  execCredentialId: CredentialId,
  execDbUser: Schema.String.check(Schema.isMinLength(1)),
  contractSha256: Sha256Hex,
  operations: Schema.Array(PgOperationPin),
})
export type PgTargetPin = typeof PgTargetPin.Type

export const PgRule = Schema.Struct({
  action: PgActionPattern,
  targetId: Schema.optionalKey(Schema.String),
  operationId: Schema.optionalKey(Schema.String),
  mode: Mode,
}).check(
  Schema.makeFilter((rule) =>
    rule.action === "pg.mutation" && rule.mode === "allow"
      ? "pg.mutation rules cannot use standing allow mode; choose ask or deny"
      : undefined,
  ),
)
export type PgRule = typeof PgRule.Type

export const PgGrantCapOverride = Schema.Struct({
  action: PgActionNameSchema,
  cap: GrantCap,
}).check(
  Schema.makeFilter((override) =>
    override.action === "pg.mutation" && override.cap !== "none"
      ? "pg.mutation grantCap must be none"
      : undefined,
  ),
)

export const PgPolicy = Schema.Struct({
  targets: Schema.Array(PgTargetPin),
  rules: Schema.Array(PgRule),
  grantCaps: Schema.Array(PgGrantCapOverride),
  /** The minutes the approval page offers for a grant. Absent: `defaultGrantDurations`. Owner-only. */
  grantDurations: Schema.optionalKey(GrantDurations),
}).check(Schema.makeFilter((policy) => grantCapsIssue((action) => pgActions[action], policy.grantCaps)))
export type PgPolicy = typeof PgPolicy.Type

export const pgDefaultPolicy: PgPolicy = {
  targets: [],
  rules: [
    { action: "pg.read", mode: "allow" },
    { action: "pg.mutation", mode: "ask" },
  ],
  grantCaps: [],
}

export const PgCredential = Schema.Struct({ id: CredentialId })
export type PgCredential = typeof PgCredential.Type

export const pgCredentialChoice = (candidates: ReadonlyArray<string>) => {
  const [only] = candidates
  return candidates.length === 1 && only !== undefined
    ? ({ _tag: "Chosen", credential: { id: only } } satisfies { readonly _tag: "Chosen"; readonly credential: PgCredential })
    : ({ _tag: "Refused", message: "scro: pg operation requires exactly one credential id" } satisfies { readonly _tag: "Refused"; readonly message: string })
}

const matchRule = (_policy: PgPolicy, rule: PgRule, action: PgCallAction): RuleMatchOf<PgTargetKind> => {
  if (rule.targetId !== undefined && rule.targetId !== "*" && rule.targetId !== action.targetId) return noMatch
  if (rule.operationId !== undefined && rule.operationId !== "*" && rule.operationId !== action.operationId) return noMatch
  return match
}

export const pgPolicyRules: PolicyRules<PgCallAction, PgRule, PgPolicy, PgTargetKind> = {
  actionNames: pgActionNames,
  meta: (action) => pgActions[action],
  otherAction: "pg.mutation",
  scopeRank: (rule) => Math.max(rule.targetId ? globRank(rule.targetId) : -1, rule.operationId ? globRank(rule.operationId) : -1),
  conditionRanks: () => [],
  matchRule,
}

export type PgContractCheckResult =
  | { readonly ok: true; readonly pin: PgTargetPin; readonly opPin: PgOperationPin }
  | { readonly ok: false; readonly reason: string; readonly message: string }

/**
 * Verifies the whole-version policy pin against an incoming `action.v1` call.
 * Any missing pin or single-field mismatch returns `contract_drift`.
 */
export const verifyPgContractPin = (policy: PgPolicy, action: PgCallAction): PgContractCheckResult => {
  const pin = policy.targets.find((t) => t.targetId === action.targetId)
  if (pin === undefined) {
    return { ok: false, reason: "contract_drift", message: `scro: target ${action.targetId} is not pinned in the signed pg policy` }
  }
  if (
    pin.targetRevision !== action.targetRevision ||
    pin.environment !== action.environment ||
    pin.endpointHostPortDb !== action.endpointHostPortDb ||
    pin.tlsCaSha256 !== action.tlsCaSha256 ||
    pin.contractSha256 !== action.contractSha256
  ) {
    return { ok: false, reason: "contract_drift", message: `scro: target ${action.targetId} contract or endpoint differs from the signed pg policy` }
  }
  const wantCred = action.kind === "mutation" ? pin.execCredentialId : pin.readCredentialId
  const wantRole = action.kind === "mutation" ? "exec" : "read"
  if (action.credentialId !== wantCred || action.requestedRole !== wantRole) {
    return { ok: false, reason: "contract_drift", message: `scro: credential or role for ${action.operationId} differs from the signed pg policy` }
  }
  const opPin = pin.operations.find((o) => o.operationId === action.operationId)
  if (opPin === undefined) {
    return { ok: false, reason: "contract_drift", message: `scro: operation ${action.operationId} is not pinned in the signed pg policy` }
  }
  if (
    opPin.kind !== action.kind ||
    opPin.opSha256 !== action.opSha256 ||
    opPin.sqlRevision !== action.sqlRevision ||
    opPin.expectedObjectSha256 !== action.expectedObjectSha256
  ) {
    return { ok: false, reason: "contract_drift", message: `scro: operation ${action.operationId} digest or revision differs from the signed pg policy` }
  }
  return { ok: true, pin, opPin }
}

export const evaluatePgAction = (policy: PgPolicy, action: PgCallAction): { readonly mode: Mode; readonly reason: string; readonly message?: string } => {
  const checked = verifyPgContractPin(policy, action)
  if (!checked.ok) {
    return { mode: "deny", reason: checked.reason, message: checked.message }
  }
  // Security floor: mutations never execute on standing allow.
  if (action.kind === "mutation") {
    return checked.opPin.mode === "deny"
      ? { mode: "deny", reason: "policy", message: `scro: policy denies ${action.operationId}` }
      : { mode: "ask", reason: "ask" }
  }
  if (checked.opPin.mode === "deny") {
    return { mode: "deny", reason: "policy", message: `scro: policy denies ${action.operationId}` }
  }
  return { mode: checked.opPin.mode, reason: checked.opPin.mode }
}

const modeStrictness: Readonly<Record<Mode, number>> = { allow: 0, ask: 1, deny: 2 }

const formatCap = (cap: GrantCap): string => (cap === "none" ? "no grant" : `${cap.minutes} min, ${cap.uses} uses`)

const targetMetadataChanged = (before: PgTargetPin, after: PgTargetPin): boolean =>
  before.targetRevision !== after.targetRevision ||
  before.environment !== after.environment ||
  before.endpointHostPortDb !== after.endpointHostPortDb ||
  before.tlsCaSha256 !== after.tlsCaSha256 ||
  before.readCredentialId !== after.readCredentialId ||
  before.readDbUser !== after.readDbUser ||
  before.execCredentialId !== after.execCredentialId ||
  before.execDbUser !== after.execDbUser ||
  before.contractSha256 !== after.contractSha256

const operationDefinitionChanged = (before: PgOperationPin, after: PgOperationPin): boolean =>
  before.kind !== after.kind ||
  before.opSha256 !== after.opSha256 ||
  before.sqlRevision !== after.sqlRevision ||
  before.expectedObjectSha256 !== after.expectedObjectSha256

export interface PgPolicyChangeLine {
  readonly text: string
  readonly loosens: boolean
}

export const pgPolicyChangeLines = (before: PgPolicy, after: PgPolicy): ReadonlyArray<PgPolicyChangeLine> => {
  const lines: Array<PgPolicyChangeLine> = []
  const beforeById = new Map<string, PgTargetPin>(before.targets.map((t) => [t.targetId, t]))
  const afterById = new Map<string, PgTargetPin>(after.targets.map((t) => [t.targetId, t]))

  for (const afterTarget of after.targets) {
    const beforeTarget = beforeById.get(afterTarget.targetId)
    if (beforeTarget === undefined) {
      const hasOpenOp = afterTarget.operations.some((op) => op.mode !== "deny")
      lines.push({
        text: `Pin target ${afterTarget.targetId}@rev${afterTarget.targetRevision} (${afterTarget.operations.length} ops)`,
        loosens: hasOpenOp || afterTarget.operations.length === 0,
      })
      continue
    }
    if (targetMetadataChanged(beforeTarget, afterTarget)) {
      lines.push({
        text: `Update target ${afterTarget.targetId}@rev${afterTarget.targetRevision} (${afterTarget.environment})`,
        loosens: true,
      })
    }
    const beforeOps = new Map<string, PgOperationPin>(beforeTarget.operations.map((o) => [o.operationId, o]))
    const afterOps = new Map<string, PgOperationPin>(afterTarget.operations.map((o) => [o.operationId, o]))
    for (const afterOp of afterTarget.operations) {
      const beforeOp = beforeOps.get(afterOp.operationId)
      if (beforeOp === undefined) {
        lines.push({
          text: `Pin ${afterTarget.targetId}/${afterOp.operationId} (${afterOp.mode})`,
          loosens: afterOp.mode !== "deny",
        })
        continue
      }
      const defChanged = operationDefinitionChanged(beforeOp, afterOp)
      const modeChanged = beforeOp.mode !== afterOp.mode
      if (defChanged && afterOp.mode !== "deny") {
        lines.push({
          text: `Update ${afterTarget.targetId}/${afterOp.operationId} (${afterOp.sqlRevision}, ${afterOp.mode})`,
          loosens: true,
        })
      }
      if (modeChanged) {
        lines.push({
          text: `${afterTarget.targetId}/${afterOp.operationId}: ${beforeOp.mode} → ${afterOp.mode}`,
          loosens: modeStrictness[afterOp.mode] < modeStrictness[beforeOp.mode],
        })
      }
    }
    for (const beforeOp of beforeTarget.operations) {
      if (!afterOps.has(beforeOp.operationId)) {
        lines.push({
          text: `Unpin ${beforeTarget.targetId}/${beforeOp.operationId}`,
          loosens: false,
        })
      }
    }
  }

  for (const beforeTarget of before.targets) {
    if (!afterById.has(beforeTarget.targetId)) {
      lines.push({
        text: `Unpin target ${beforeTarget.targetId}@rev${beforeTarget.targetRevision}`,
        loosens: false,
      })
    }
  }

  for (const action of pgActionNames) {
    const bCap = grantCapForWith((a) => pgActions[a], before, action)
    const aCap = grantCapForWith((a) => pgActions[a], after, action)
    const same = capWithin(bCap, aCap) && capWithin(aCap, bCap)
    if (!same) {
      lines.push({
        text: `grant cap for ${action}: ${formatCap(bCap)} → ${formatCap(aCap)}`,
        loosens: !capWithin(aCap, bCap),
      })
    }
  }

  return lines.toSorted((x, y) => Number(y.loosens) - Number(x.loosens))
}

export const pgPolicyChangePresentation = (before: PgPolicy, after: PgPolicy): PolicyChangePresentation => {
  const lines = pgPolicyChangeLines(before, after)
  const looseningAll = lines.filter((l) => l.loosens).map((l) => boundText(l.text, renderBounds.text))
  const shown = looseningAll.slice(0, renderBounds.loosening)
  const tighteningCount = lines.filter((l) => !l.loosens).length
  return {
    summary: {
      loosens: looseningAll.length > 0,
      too_large: false,
      loosening: shown,
      loosening_omitted: Math.max(0, looseningAll.length - shown.length),
      tightening_count: tighteningCount,
    },
    loopholes: [],
    ruleWarnings: [],
  }
}

export const PgPolicyEdit = Schema.Union([
  Schema.TaggedStruct("PinTarget", { target: PgTargetPin }),
  Schema.TaggedStruct("UnpinTarget", { targetId: Schema.String.check(Schema.isMinLength(1)) }),
])
export type PgPolicyEdit = typeof PgPolicyEdit.Type

export const applyPgEdits = (policy: PgPolicy, edits: ReadonlyArray<PgPolicyEdit>): Result.Result<PgPolicy, EditConflict> => {
  let targets = [...policy.targets]
  for (const edit of edits) {
    if (edit._tag === "PinTarget") {
      targets = [...targets.filter((t) => t.targetId !== edit.target.targetId), edit.target]
    } else {
      targets = targets.filter((t) => t.targetId !== edit.targetId)
    }
  }
  return Result.mapError(
    Schema.decodeUnknownResult(PgPolicy)({ ...policy, targets }),
    (error) => new EditConflict({ edit: null, message: error.message }),
  )
}

/**
 * Lowers a desired `PgPolicy` against `base` into `PinTarget`/`UnpinTarget` edits.
 * Refuses `rules` or `grantCaps` changes, which have no pg proposal edits.
 */
export const lowerPgDesiredPolicy = (
  base: PgPolicy,
  desired: PgPolicy,
): Result.Result<ReadonlyArray<PgPolicyEdit>, string> => {
  if (!sameCanonical(base.rules, desired.rules)) {
    return Result.fail("pg rules changes cannot be represented by policy proposal edits")
  }
  if (!sameCanonical(base.grantCaps, desired.grantCaps)) {
    return Result.fail("pg grantCaps changes cannot be represented by policy proposal edits")
  }
  const durations = grantDurationsUnchanged(base, desired)
  if (!sameCanonical(durations.base, durations.desired)) return Result.fail(durations.message)
  const baseById = new Map<string, PgTargetPin>()
  for (const target of base.targets) baseById.set(target.targetId, target)
  const desiredById = new Map<string, PgTargetPin>()
  for (const target of desired.targets) {
    if (desiredById.has(target.targetId)) {
      return Result.fail(`Duplicate pg target ${target.targetId} in desired policy cannot be represented by proposal edits`)
    }
    desiredById.set(target.targetId, target)
  }
  const edits: Array<PgPolicyEdit> = []
  for (const target of base.targets) {
    if (!desiredById.has(target.targetId)) {
      edits.push({ _tag: "UnpinTarget", targetId: target.targetId })
    }
  }
  for (const target of desired.targets) {
    const prev = baseById.get(target.targetId)
    if (prev === undefined || !sameCanonical(prev, target)) {
      edits.push({ _tag: "PinTarget", target })
    }
  }
  if (edits.length === 0) {
    return Result.fail("Desired policy makes no changes to the base policy")
  }
  return Result.succeed(edits)
}
