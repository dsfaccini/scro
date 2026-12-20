/**
 * The proxy process's three reads that say what waits for the person, each
 * with the latest answer it gave: the vault state read, the notice read and
 * the token expiry read (`proxy/docs/seam.md` §7, §9, §10). The pollers read
 * through it, so the latest answer is never older than their poll. A page's
 * waiting list (`waiting.ts`) reads each again, so it shows what the person
 * just did on the vault page; a push takes what was last read, so it never
 * waits on the proxy process. It also holds since when the lock alerts count the proxy
 * process out of reach.
 */
import { Clock, Context, Effect, Layer, Option, Ref, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { conflictsWithPinnedEnforcedVault } from "./approvals/start-over"
import {
  type DurableAuthoritySnapshot,
  durableSnapshotAuthorityKey,
  mergeLowerDurableAuthoritySnapshot,
  openDurablePreWriteTracker,
  readDurableAuthorityEpoch,
} from "./durable-authority-epoch"
import { type NoticesUnavailable, type ProxyNotice, ProxyNotices } from "./proxy-notices"
import { ProxyTokenExpiries, type TokenExpiry, type TokenExpiriesUnavailable } from "./proxy-token-expiries"
import {
  allocateVaultStateReadSeq,
  isValidEstablishedVersionedState,
  parseUint64Decimal,
  ProxyVaultState,
  tagVaultStateRead,
  type VaultState,
  VaultStateUnavailable,
  vaultStateReadWindow,
} from "./proxy-vault-state"

/** One read's latest answer, and when it came. */
export interface Answer<A, E> {
  readonly at: number
  readonly result: Result.Result<A, E>
}

/** One read through its latest answer. */
export interface CachedRead<A, E> {
  /** Reads now, and keeps the answer. */
  readonly fresh: Effect.Effect<Result.Result<A, E>>
  /** The answer kept, `None` before the first read. */
  readonly latest: Effect.Effect<Option.Option<Answer<A, E>>>
}

export interface CachedEntry<A, E, M = undefined> {
  readonly startSeq: number
  readonly endSeq: number
  readonly answer: Option.Option<Answer<A, E>>
  readonly meta: M | undefined
}

export interface IncomingEntry<A, E> {
  readonly startSeq: number
  readonly endSeq: number
  readonly at: number
  readonly result: Result.Result<A, E>
}

export interface VaultStateRevGuard {
  /** `null` represents an accepted identity-less authority (e.g., `uninitialized` reset), distinct from untouched `undefined`. */
  readonly vaultId: string | null
  /** Normalized authority generation (`0` for both explicit `"0"` staged and omitted pre-enforcement legacy). */
  readonly effectiveGen: number
  readonly epoch: number | undefined
  readonly fenceSeq: number | undefined
  readonly blocksRev: bigint | undefined
  /** True when the latest accepted observation for this authority was restricted (`fenced` / `reset_pending`). */
  readonly restricted: boolean
  /**
   * Completion sequence of the latest state-absent gen-0 fence accepted for this authority.
   * Because a state-absent fence carries no `fence_seq` or `blocks_rev`, ANY active reply with
   * `startSeq <= requireNonOverlappingRecoveryAfterSeq` is unordered against the fence and MUST
   * be refused even when its counters exceed Gate's stored durable floor.
   */
  readonly requireNonOverlappingRecoveryAfterSeq: number | undefined
  /** Highest completion sequence (`endSeq`) of an accepted observation for this authority; cross-identity transitions require strictly non-overlapping `startSeq > acceptedEndSeq`. */
  readonly acceptedEndSeq: number
  /**
   * True when a state-absent restriction was recorded on a cold cache while durable authority
   * was transiently unreadable; preserves `requireNonOverlappingRecoveryAfterSeq` without
   * attributing a Vault or authority floors until readable durable authority confirms or unwinds it.
   */
  readonly unresolvedDurableAuthority?: boolean | undefined
}

const parseSafeNonNeg = (value: string | number | undefined): number | undefined => {
  if (value === undefined) return undefined
  const num = typeof value === "number" ? value : Number(value)
  return Number.isSafeInteger(num) && num >= 0 ? num : undefined
}

const normalizeAuthorityGen = (gen: string | undefined): number => parseSafeNonNeg(gen) ?? 0

const maxOptNum = (a: number | undefined, b: number | undefined): number | undefined => {
  if (a === undefined) return b
  if (b === undefined) return a
  return a >= b ? a : b
}

/**
 * Validates the wire shape of a versioned `VaultState` reply for SAME-VAULT UI/alert visibility,
 * permitting current-Vault restricted postures (`fenced`, `reset_pending`) alongside `staged` and
 * `enforced` while keeping `fenced` / `reset_pending` ineligible for cross-Vault adoption and
 * durable block/witness writes (`isValidEstablishedVersionedState` + `conflictsWithPinnedEnforcedVault`).
 */
const isWellFormedVersionedVaultState = (state: VaultState): boolean =>
  state.vault !== "uninitialized" &&
  state.vault_id !== undefined &&
  state.vault_id !== null &&
  state.vault_id.length > 0 &&
  state.blocks !== undefined &&
  parseUint64Decimal(state.blocks_rev) !== undefined &&
  state.enforcement_mode !== "uninitialized"

const hasAdditionalOrExtendedBlock = (
  prevBlocks: VaultState["blocks"],
  nextBlocks: VaultState["blocks"],
): boolean => {
  if (nextBlocks === undefined) return false
  const prevMap = new Map<string, number>()
  for (const b of prevBlocks ?? []) {
    prevMap.set(`${b.agent_id.toLowerCase()}\0${b.instance_id}`, Date.parse(b.ends_at))
  }
  for (const b of nextBlocks) {
    const prevUntil = prevMap.get(`${b.agent_id.toLowerCase()}\0${b.instance_id}`)
    const nextUntil = Date.parse(b.ends_at)
    if (prevUntil === undefined || nextUntil > prevUntil) return true
  }
  return false
}

export interface DurableRestrictionSeed {
  readonly vaultId: string | null
  readonly effectiveGen: number
  readonly epoch: number | undefined
  readonly fenceSeq: number | undefined
  readonly blocksRev: bigint | undefined
  readonly durableAnchored: boolean
}

export interface VaultStateCachePermission {
  readonly allowed: boolean
  readonly authorizedFromVaultId: string | null
  readonly authorizedToVaultId: string | null
  /**
   * True when Proxy returned a state-absent `fenced` reply (`enforcement_mode: "fenced"`,
   * `enforcement_generation: "0"`, no `fence_seq` and no `blocks_rev`) for the current or
   * state-absent Vault: retires any warm or overlapping open-window answer to
   * `VaultStateUnavailable` and seeds/retains `meta.restricted = true` (even on a cold cache)
   * without promoting it to durable authority or changing blocks.
   */
  readonly retireAsUnavailable?: boolean
  readonly durableRestrictionSeed?: DurableRestrictionSeed
  readonly checkedPrevVaultId?: string | null | undefined
  /**
   * True when a well-formed state-absent restriction arrived while durable authority was
   * unreadable/corrupt: preserves the restriction observation and read-order barrier fail-closed
   * without attributing it to a Vault until durable authority is readable and confirms or disproves it.
   */
  readonly indeterminateDurableBinding?: boolean
}

const DurableAuthoritySnapshotRow = Schema.Struct({
  meta_vault_id: Schema.NullOr(Schema.String),
  meta_enforcement_mode: Schema.NullOr(Schema.String),
  meta_enforcement_generation: Schema.NullOr(Schema.Number),
  meta_global_signout_epoch: Schema.NullOr(Schema.Number),
  meta_last_fence_seq: Schema.NullOr(Schema.Number),
  meta_pending_reconcile_vault_id: Schema.NullOr(Schema.String),
  meta_pending_reconcile_generation: Schema.NullOr(Schema.Number),
  wm_vault_id: Schema.NullOr(Schema.String),
  wm_enforcement_generation: Schema.NullOr(Schema.Number),
  wm_legacy_authority_observed: Schema.NullOr(Schema.Number),
  wm_fence_seq: Schema.NullOr(Schema.Number),
  wm_global_signout_epoch: Schema.NullOr(Schema.Number),
  wm_blocks_applied_fence_seq: Schema.NullOr(Schema.Number),
  wm_blocks_applied_global_signout_epoch: Schema.NullOr(Schema.Number),
  wm_blocks_applied_rev: Schema.NullOr(Schema.String),
  wm_blocks_observed_rev: Schema.NullOr(Schema.String),
  vw_vault_id: Schema.NullOr(Schema.String),
})

export type { DurableAuthoritySnapshot }

const denyCachePermission: VaultStateCachePermission = {
  allowed: false,
  authorizedFromVaultId: null,
  authorizedToVaultId: null,
}

const retireStateAbsentFencedPermission = (
  seed?: DurableRestrictionSeed,
  checkedPrevVaultId?: string | null,
): VaultStateCachePermission => ({
  allowed: false,
  authorizedFromVaultId: null,
  authorizedToVaultId: null,
  retireAsUnavailable: true,
  ...(seed === undefined ? {} : { durableRestrictionSeed: seed }),
  ...(checkedPrevVaultId === undefined ? {} : { checkedPrevVaultId }),
})

const indeterminateStateAbsentPermission = (
  checkedPrevVaultId?: string | null,
): VaultStateCachePermission => ({
  allowed: false,
  authorizedFromVaultId: null,
  authorizedToVaultId: null,
  retireAsUnavailable: true,
  indeterminateDurableBinding: true,
  ...(checkedPrevVaultId === undefined ? {} : { checkedPrevVaultId }),
})

const confirmedIdentifiedRestrictionPermission = (
  state: VaultState,
  checkedPrevVaultId?: string | null,
): VaultStateCachePermission =>
  retireStateAbsentFencedPermission(
    {
      vaultId: state.vault_id ?? null,
      effectiveGen: normalizeAuthorityGen(state.enforcement_generation),
      epoch: parseSafeNonNeg(state.global_signout_epoch),
      fenceSeq: parseSafeNonNeg(state.fence_seq),
      blocksRev: parseUint64Decimal(state.blocks_rev),
      durableAnchored: true,
    },
    checkedPrevVaultId,
  )

const isWellFormedStateAbsentRestriction = (state: VaultState): boolean => {
  if (isStateAbsentGen0Fenced(state)) return true
  if (!isStateJsonAbsentRestricted(state)) return false
  const nGen = parseSafeNonNeg(state.enforcement_generation)
  const nRev = parseUint64Decimal(state.blocks_rev)
  return nGen !== undefined && (state.blocks_rev === undefined || nRev !== undefined)
}

const isWellFormedIdentifiedRestriction = (state: VaultState): boolean =>
  !isStateAbsentGen0Fenced(state) &&
  state.vault !== "uninitialized" &&
  state.vault_id !== undefined &&
  state.vault_id !== null &&
  state.vault_id.length > 0 &&
  (state.enforcement_mode === "fenced" || state.enforcement_mode === "reset_pending") &&
  (state.enforcement_generation === undefined || parseSafeNonNeg(state.enforcement_generation) !== undefined) &&
  (state.blocks_rev === undefined || parseUint64Decimal(state.blocks_rev) !== undefined)

const isWellFormedOutageRestriction = (state: VaultState): boolean =>
  isWellFormedStateAbsentRestriction(state) || isWellFormedIdentifiedRestriction(state)

const allowCachePermission: VaultStateCachePermission = {
  allowed: true,
  authorizedFromVaultId: null,
  authorizedToVaultId: null,
}

const isStateAbsentGen0Fenced = (state: VaultState): boolean =>
  state.enforcement_mode === "fenced" &&
  state.enforcement_generation === "0" &&
  state.fence_seq === undefined &&
  state.blocks_rev === undefined

/**
 * Proxy 92ab5b5c second state-absent restricted shape: `state.json` is absent alongside a readable
 * `devices.json`, so Proxy emits `vault: "uninitialized"`, `vault_id: null`, and `enforcement_mode`
 * `"fenced"` (or `"reset_pending"`) WITH the loaded projection counters (`enforcement_generation`,
 * `global_signout_epoch`, `fence_seq`, `blocks_rev`).
 */
const isStateJsonAbsentRestricted = (state: VaultState): boolean =>
  state.vault === "uninitialized" &&
  (state.vault_id === undefined || state.vault_id === null) &&
  (state.enforcement_mode === "fenced" || state.enforcement_mode === "reset_pending") &&
  !isStateAbsentGen0Fenced(state)

const readDurableAuthoritySnapshot = (sql: SqlClient.SqlClient) =>
  Effect.result(
    sql`
      SELECT
        m.vault_id AS meta_vault_id,
        m.enforcement_mode AS meta_enforcement_mode,
        m.enforcement_generation AS meta_enforcement_generation,
        m.global_signout_epoch AS meta_global_signout_epoch,
        m.last_fence_seq AS meta_last_fence_seq,
        m.pending_reconcile_vault_id AS meta_pending_reconcile_vault_id,
        m.pending_reconcile_generation AS meta_pending_reconcile_generation,
        w.vault_id AS wm_vault_id,
        w.enforcement_generation AS wm_enforcement_generation,
        w.legacy_authority_observed AS wm_legacy_authority_observed,
        w.fence_seq AS wm_fence_seq,
        w.global_signout_epoch AS wm_global_signout_epoch,
        w.blocks_applied_fence_seq AS wm_blocks_applied_fence_seq,
        w.blocks_applied_global_signout_epoch AS wm_blocks_applied_global_signout_epoch,
        w.blocks_applied_rev AS wm_blocks_applied_rev,
        w.blocks_observed_rev AS wm_blocks_observed_rev,
        vw.vault_id AS vw_vault_id
      FROM (SELECT 1 AS id) anchor
      LEFT JOIN gate_meta m ON m.id = anchor.id
      LEFT JOIN poll_watermark w ON w.id = anchor.id
      LEFT JOIN vault_witness vw ON vw.id = anchor.id
    `.pipe(Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(DurableAuthoritySnapshotRow)))),
  )

export type DurableRetirementAuthority =
  | { readonly _tag: "invalid" }
  | { readonly _tag: "unobserved" }
  | { readonly _tag: "observed"; readonly vaultId: string | null }

const resolveDurableRetirementAuthority = (
  snap: typeof DurableAuthoritySnapshotRow.Type,
): DurableRetirementAuthority => {
  const hasMeta = snap.meta_enforcement_mode !== null
  const hasWm = snap.wm_enforcement_generation !== null
  if (
    (hasMeta && snap.meta_vault_id !== null && snap.meta_vault_id.length === 0) ||
    (hasWm && snap.wm_vault_id !== null && snap.wm_vault_id.length === 0) ||
    (snap.vw_vault_id !== null && snap.vw_vault_id.length === 0)
  ) {
    return { _tag: "invalid" }
  }
  const isPinnedMeta =
    hasMeta &&
    (snap.meta_enforcement_mode === "enforced" ||
      snap.meta_enforcement_mode === "reset_pending" ||
      snap.meta_enforcement_mode === "fenced" ||
      snap.meta_vault_id !== null ||
      (snap.meta_enforcement_generation ?? 0) >= 1)
  if (isPinnedMeta) {
    if (snap.meta_vault_id === null || snap.meta_vault_id.length === 0) {
      return { _tag: "invalid" }
    }
    return { _tag: "observed", vaultId: snap.meta_vault_id }
  }
  if (hasWm && (snap.wm_enforcement_generation ?? 0) >= 1) {
    return { _tag: "invalid" }
  }
  if (hasWm && snap.wm_enforcement_generation === 0 && snap.wm_legacy_authority_observed === 1) {
    return {
      _tag: "observed",
      vaultId: snap.wm_vault_id,
    }
  }
  if (snap.vw_vault_id !== null) {
    return { _tag: "observed", vaultId: snap.vw_vault_id }
  }
  return { _tag: "unobserved" }
}

export type RetirementValidation<P = VaultStateCachePermission> =
  | { readonly _tag: "valid"; readonly upgradedPermission?: P | undefined }
  | { readonly _tag: "invalid" }
  | { readonly _tag: "indeterminate" }

type RetirementChainLookup<P = VaultStateCachePermission> =
  | { readonly _tag: "found"; readonly index: number; readonly upgradedPermission?: P | undefined }
  | { readonly _tag: "none" }
  | { readonly _tag: "indeterminate" }

const sameObservedVaultAuthority = (a: DurableRetirementAuthority, b: DurableRetirementAuthority): boolean =>
  a._tag === "observed" && b._tag === "observed" && a.vaultId !== null && a.vaultId === b.vaultId

const capturePreWriterAuthoritySnapshot = (
  sqlOpt: Option.Option<SqlClient.SqlClient>,
): Effect.Effect<Option.Option<DurableAuthoritySnapshot> | "indeterminate"> =>
  Effect.gen(function* () {
    if (Option.isNone(sqlOpt)) return Option.none()
    const snapQuery = yield* readDurableAuthoritySnapshot(sqlOpt.value)
    if (Result.isFailure(snapQuery)) return "indeterminate"
    const snap = snapQuery.success[0]
    if (snap === undefined) return "indeterminate"
    const authority = resolveDurableRetirementAuthority(snap)
    if (authority._tag === "invalid") return "indeterminate"
    const hasWm = snap.wm_enforcement_generation !== null
    if (
      (hasWm && snap.wm_blocks_applied_rev !== null && parseUint64Decimal(snap.wm_blocks_applied_rev) === undefined) ||
      (hasWm && snap.wm_blocks_observed_rev !== null && parseUint64Decimal(snap.wm_blocks_observed_rev) === undefined)
    ) {
      return "indeterminate"
    }
    return Option.some(snap)
  })

const validateVaultStateRetirementForSnapshot = (
  snap: DurableAuthoritySnapshot,
  authority: DurableRetirementAuthority,
  state: VaultState,
  permission: VaultStateCachePermission | undefined,
  preWriterSnaps?: ReadonlyArray<DurableAuthoritySnapshot>,
): RetirementValidation<VaultStateCachePermission> => {
  if (authority._tag === "invalid") return { _tag: "indeterminate" }
  if (permission?.indeterminateDurableBinding === true) {
    const nVaultId = state.vault_id !== undefined && state.vault_id !== null ? state.vault_id : null
    // Only trustworthy producer identity (`state.vault_id !== null`) can retire an unconfirmed
    // outage fence on a cross-Vault transition. A warm cached `checkedPrevVaultId = A` alone
    // cannot attribute a `vault_id: null` reply (which may have sampled successor B after adoption).
    if (nVaultId !== null && authority._tag === "observed" && authority.vaultId !== nVaultId) {
      return { _tag: "invalid" }
    }
    const sameBoundVault =
      permission.checkedPrevVaultId !== undefined &&
      permission.checkedPrevVaultId !== null &&
      authority._tag === "observed" &&
      authority.vaultId === permission.checkedPrevVaultId
    const admOpts = {
      ...(sameBoundVault ? { ignoreSameVaultPollWatermarkFloor: true } : {}),
      ...(permission.checkedPrevVaultId === undefined
        ? {}
        : { checkedPrevVaultIdOverride: permission.checkedPrevVaultId }),
    }
    let resolved = checkDurableVaultStateCacheAdmissionFromSnapshot(snap, undefined, state, admOpts)
    const isIdentified = isWellFormedIdentifiedRestriction(state)
    const isConfirmed = (p: VaultStateCachePermission): boolean =>
      p.indeterminateDurableBinding !== true &&
      (p.retireAsUnavailable === true || (isIdentified && p.allowed === true))
    // When an overlapping `beforeAdmit` writer stayed on the same durable Vault, a provisional
    // fence recorded while that writer was in flight may see the writer's own `poll_watermark`
    // advance on live `snap`; confirm against the writer's pre-write durable snapshot so the
    // writer cannot disprove the fence while genuinely stale/foreign fences still fail.
    if (
      resolved.indeterminateDurableBinding !== true &&
      !isConfirmed(resolved) &&
      preWriterSnaps !== undefined
    ) {
      for (const pw of preWriterSnaps) {
        if (!sameObservedVaultAuthority(resolveDurableRetirementAuthority(pw), authority)) continue
        const candidate = checkDurableVaultStateCacheAdmissionFromSnapshot(pw, undefined, state, admOpts)
        if (isConfirmed(candidate)) {
          resolved = candidate
          break
        }
      }
    }
    if (resolved.indeterminateDurableBinding === true) return { _tag: "indeterminate" }
    if (resolved.retireAsUnavailable === true) {
      return { _tag: "valid", upgradedPermission: resolved }
    }
    if (isIdentified && resolved.allowed === true) {
      return {
        _tag: "valid",
        upgradedPermission: confirmedIdentifiedRestrictionPermission(state, permission.checkedPrevVaultId),
      }
    }
    return { _tag: "invalid" }
  }
  if (authority._tag === "unobserved") return { _tag: "valid" }
  const nVaultId = state.vault_id !== undefined && state.vault_id !== null ? state.vault_id : null
  const origSeed = permission?.durableRestrictionSeed
  if (nVaultId !== null && nVaultId !== authority.vaultId) return { _tag: "invalid" }
  if (origSeed !== undefined && origSeed.vaultId !== authority.vaultId) return { _tag: "invalid" }
  return { _tag: "valid" }
}

/**
 * Revalidates one or more state-absent retirements against a SINGLE atomic SQLite authority read:
 * - `"invalid"`: verified cross-Vault adoption, confirmed legacy reset to `null`
 *   (`{ _tag: "observed", vaultId: null }`, distinct from never-observed `{ _tag: "unobserved" }`),
 *   or disproved provisional indeterminate-binding fence (foreign Vault or stale projection)
 *   invalidates and unwinds the retired Vault's restriction guard.
 * - `"indeterminate"`: transient SQLite/decode error or unreadable/corrupt durable authority
 *   (including malformed non-NULL empty TEXT `vault_id`); withholds presentation WITHOUT erasing
 *   the stored restriction history or recovery barrier.
 * - `"valid"`: same-Vault authority (including durable floor advances such as Fence 4 -> 5),
 *   unobserved durable DB, or a newly confirmed provisional restriction (carrying `upgradedPermission`)
 *   preserves the restriction and `requireNonOverlappingRecoveryAfterSeq`.
 */
const revalidateVaultStateRetirement = (
  sqlOpt: Option.Option<SqlClient.SqlClient>,
  state: VaultState,
  permission: VaultStateCachePermission | undefined,
  preWriterSnaps?: ReadonlyArray<DurableAuthoritySnapshot>,
  readLiveSnaps?: () => ReadonlyArray<DurableAuthoritySnapshot> | undefined,
): Effect.Effect<RetirementValidation<VaultStateCachePermission>> =>
  Effect.gen(function* () {
    if (Option.isNone(sqlOpt)) return { _tag: "valid" }
    const snapQuery = yield* readDurableAuthoritySnapshot(sqlOpt.value)
    if (Result.isFailure(snapQuery)) return { _tag: "indeterminate" }
    const snap = snapQuery.success[0]
    if (snap === undefined) return { _tag: "indeterminate" }
    // Read live tracker evidence AFTER the SQLite snapshot query resolves so any concurrent
    // foreground writer whose commit is visible in `snap` has its pre-write floor included.
    const liveSnaps = readLiveSnaps?.()
    const combinedSnaps =
      preWriterSnaps !== undefined && liveSnaps !== undefined && liveSnaps.length > 0
        ? [...preWriterSnaps, ...liveSnaps]
        : liveSnaps !== undefined && liveSnaps.length > 0
          ? liveSnaps
          : preWriterSnaps
    return validateVaultStateRetirementForSnapshot(
      snap,
      resolveDurableRetirementAuthority(snap),
      state,
      permission,
      combinedSnaps,
    )
  })

const findFirstValidVaultStateRetirement = (
  sqlOpt: Option.Option<SqlClient.SqlClient>,
  items: ReadonlyArray<{
    readonly value: VaultState
    readonly permission: VaultStateCachePermission | undefined
    readonly preWriterSnaps?: ReadonlyArray<DurableAuthoritySnapshot> | undefined
    readonly readLiveSnaps?: () => ReadonlyArray<DurableAuthoritySnapshot> | undefined
  }>,
  extraPreWriterSnaps?: ReadonlyArray<DurableAuthoritySnapshot>,
): Effect.Effect<RetirementChainLookup<VaultStateCachePermission>> =>
  Effect.gen(function* () {
    if (items.length === 0) return { _tag: "none" }
    if (Option.isNone(sqlOpt)) return { _tag: "found", index: 0 }
    const snapQuery = yield* readDurableAuthoritySnapshot(sqlOpt.value)
    if (Result.isFailure(snapQuery)) return { _tag: "indeterminate" }
    const snap = snapQuery.success[0]
    if (snap === undefined) return { _tag: "indeterminate" }
    const authority = resolveDurableRetirementAuthority(snap)
    if (authority._tag === "invalid") return { _tag: "indeterminate" }
    for (let i = 0; i < items.length; i += 1) {
      const item = items[i]
      if (item === undefined) continue
      const liveItemSnaps = item.readLiveSnaps?.()
      const baseSnaps =
        item.preWriterSnaps !== undefined && liveItemSnaps !== undefined && liveItemSnaps.length > 0
          ? [...item.preWriterSnaps, ...liveItemSnaps]
          : liveItemSnaps !== undefined && liveItemSnaps.length > 0
            ? liveItemSnaps
            : item.preWriterSnaps
      const itemSnaps =
        baseSnaps !== undefined && extraPreWriterSnaps !== undefined
          ? [...baseSnaps, ...extraPreWriterSnaps]
          : (baseSnaps ?? extraPreWriterSnaps)
      const status = validateVaultStateRetirementForSnapshot(
        snap,
        authority,
        item.value,
        item.permission,
        itemSnaps,
      )
      if (status._tag === "indeterminate") {
        return { _tag: "indeterminate" }
      }
      if (status._tag === "valid") {
        return { _tag: "found", index: i, upgradedPermission: status.upgradedPermission }
      }
    }
    return { _tag: "none" }
  })

const vaultStateRetirementKey = (state: VaultState, permission: VaultStateCachePermission | undefined): string => {
  const nVaultId = state.vault_id !== undefined && state.vault_id !== null ? state.vault_id : "<null>"
  const seed = permission?.durableRestrictionSeed
  const seedVaultId = seed !== undefined && seed.vaultId !== null ? seed.vaultId : "<null>"
  const anchored = seed?.durableAnchored === true ? "1" : "0"
  const indet = permission?.indeterminateDurableBinding === true ? "1" : "0"
  const checkedPrev =
    permission?.checkedPrevVaultId === undefined
      ? "<undef>"
      : permission.checkedPrevVaultId === null
        ? "<null>"
        : permission.checkedPrevVaultId
  const shape = isStateAbsentGen0Fenced(state)
    ? "gen0"
    : isStateJsonAbsentRestricted(state)
      ? "proj"
      : "ident"
  if (indet === "1" && shape !== "gen0") {
    const gen = state.enforcement_generation ?? ""
    const epoch = state.global_signout_epoch ?? ""
    const fence = state.fence_seq ?? ""
    const rev = state.blocks_rev ?? ""
    return `${nVaultId}\0${seedVaultId}\0${anchored}\0${indet}\0${checkedPrev}\0${shape}\0${gen}\0${epoch}\0${fence}\0${rev}`
  }
  return `${nVaultId}\0${seedVaultId}\0${anchored}\0${indet}\0${checkedPrev}\0${shape}`
}

const observedPrevVaultId = (prevMeta: VaultStateRevGuard | undefined): string | null | undefined =>
  prevMeta === undefined || prevMeta.unresolvedDurableAuthority === true ? undefined : prevMeta.vaultId

const checkDurableVaultStateCacheAdmissionFromSnapshot = (
  snap: typeof DurableAuthoritySnapshotRow.Type,
  prevMeta: VaultStateRevGuard | undefined,
  nextState: VaultState,
  opts?: {
    readonly ignoreSameVaultPollWatermarkFloor?: boolean
    readonly checkedPrevVaultIdOverride?: string | null
  },
): VaultStateCachePermission => {
  const effectiveCheckedPrevVaultId =
    opts?.checkedPrevVaultIdOverride !== undefined ? opts.checkedPrevVaultIdOverride : observedPrevVaultId(prevMeta)
  const nVaultId = nextState.vault_id !== undefined && nextState.vault_id !== null ? nextState.vault_id : null
  const stateAbsentFenced = isStateAbsentGen0Fenced(nextState)
  const stateJsonAbsentRestricted = isStateJsonAbsentRestricted(nextState)
  const isRestrictedReply =
    nextState.enforcement_mode === "fenced" || nextState.enforcement_mode === "reset_pending"
  const fallbackOnIndeterminateDurable = (): VaultStateCachePermission =>
    isWellFormedOutageRestriction(nextState)
      ? indeterminateStateAbsentPermission(effectiveCheckedPrevVaultId)
      : denyCachePermission

  const hasMeta = snap.meta_enforcement_mode !== null
  const hasWm = snap.wm_enforcement_generation !== null
  const nRev = parseUint64Decimal(nextState.blocks_rev)
  const wmAppliedRev =
    hasWm && snap.wm_blocks_applied_rev !== null ? parseUint64Decimal(snap.wm_blocks_applied_rev) : undefined
  const wmObservedRev =
    hasWm && snap.wm_blocks_observed_rev !== null ? parseUint64Decimal(snap.wm_blocks_observed_rev) : undefined
  if (
    (hasMeta && snap.meta_vault_id !== null && snap.meta_vault_id.length === 0) ||
    (hasWm && snap.wm_vault_id !== null && snap.wm_vault_id.length === 0) ||
    (snap.vw_vault_id !== null && snap.vw_vault_id.length === 0) ||
    (hasWm && snap.wm_blocks_applied_rev !== null && wmAppliedRev === undefined) ||
    (hasWm && snap.wm_blocks_observed_rev !== null && wmObservedRev === undefined)
  ) {
    return fallbackOnIndeterminateDurable()
  }
  const durableRevFloor =
    wmAppliedRev !== undefined && wmObservedRev !== undefined
      ? wmAppliedRev > wmObservedRev
        ? wmAppliedRev
        : wmObservedRev
      : (wmAppliedRev ?? wmObservedRev)

  if (hasMeta) {
    const metaTuple = {
      vaultId: snap.meta_vault_id,
      enforcementGeneration: snap.meta_enforcement_generation ?? -1,
      enforcementMode: snap.meta_enforcement_mode,
      globalSignoutEpoch: snap.meta_global_signout_epoch ?? -1,
      lastFenceSeq: snap.meta_last_fence_seq ?? -1,
      pendingReconcileVaultId: snap.meta_pending_reconcile_vault_id,
      pendingReconcileGeneration: snap.meta_pending_reconcile_generation ?? -1,
    }
    const isValidBoundStagedMeta =
      metaTuple.enforcementMode === "staged" &&
      metaTuple.vaultId !== null &&
      /^[0-9a-f]{64}$/.test(metaTuple.vaultId) &&
      metaTuple.enforcementGeneration === 0 &&
      Number.isSafeInteger(metaTuple.globalSignoutEpoch) &&
      metaTuple.globalSignoutEpoch >= 1 &&
      Number.isSafeInteger(metaTuple.lastFenceSeq) &&
      metaTuple.lastFenceSeq >= 1 &&
      metaTuple.pendingReconcileVaultId === null &&
      metaTuple.pendingReconcileGeneration === 0
    const isPinnedMeta =
      !isValidBoundStagedMeta &&
      (metaTuple.enforcementMode === "enforced" ||
        metaTuple.enforcementMode === "reset_pending" ||
        metaTuple.enforcementMode === "fenced" ||
        metaTuple.vaultId !== null ||
        metaTuple.enforcementGeneration >= 1)
    if (isPinnedMeta) {
      if (
        metaTuple.vaultId === null ||
        metaTuple.vaultId.length === 0 ||
        !Number.isSafeInteger(metaTuple.enforcementGeneration) ||
        metaTuple.enforcementGeneration < 1 ||
        !Number.isSafeInteger(metaTuple.globalSignoutEpoch) ||
        metaTuple.globalSignoutEpoch < 1 ||
        !Number.isSafeInteger(metaTuple.lastFenceSeq) ||
        metaTuple.lastFenceSeq < 0
      ) {
        return fallbackOnIndeterminateDurable()
      }
      if (stateAbsentFenced && (nVaultId === null || nVaultId === metaTuple.vaultId)) {
        const wmMatchesPinned =
          hasWm &&
          snap.wm_vault_id === metaTuple.vaultId &&
          (snap.wm_enforcement_generation ?? -1) === metaTuple.enforcementGeneration
        const seedEpoch = wmMatchesPinned
          ? Math.max(
              metaTuple.globalSignoutEpoch,
              snap.wm_global_signout_epoch ?? 0,
              snap.wm_blocks_applied_global_signout_epoch ?? 0,
            )
          : metaTuple.globalSignoutEpoch
        const seedFence = wmMatchesPinned
          ? Math.max(
              metaTuple.lastFenceSeq,
              snap.wm_fence_seq ?? 0,
              snap.wm_blocks_applied_fence_seq ?? 0,
            )
          : metaTuple.lastFenceSeq
        const seedRev =
          hasWm &&
          snap.wm_vault_id === metaTuple.vaultId &&
          (snap.wm_enforcement_generation ?? -1) <= metaTuple.enforcementGeneration
            ? durableRevFloor
            : undefined
        return retireStateAbsentFencedPermission(
          {
            vaultId: metaTuple.vaultId,
            effectiveGen: metaTuple.enforcementGeneration,
            epoch: seedEpoch,
            fenceSeq: seedFence,
            blocksRev: seedRev,
            durableAnchored: true,
          },
          effectiveCheckedPrevVaultId,
        )
      }
      if (stateJsonAbsentRestricted) {
        const nGen = parseSafeNonNeg(nextState.enforcement_generation)
        if (nGen === undefined || nGen < metaTuple.enforcementGeneration) {
          return denyCachePermission
        }
        if (nextState.blocks_rev !== undefined && nRev === undefined) {
          return denyCachePermission
        }
        const replyEpoch = parseSafeNonNeg(nextState.global_signout_epoch)
        const replyFenceSeq = parseSafeNonNeg(nextState.fence_seq)
        if (nGen === metaTuple.enforcementGeneration) {
          if (
            replyEpoch === undefined ||
            replyEpoch < metaTuple.globalSignoutEpoch ||
            replyFenceSeq === undefined ||
            replyFenceSeq < metaTuple.lastFenceSeq
          ) {
            return denyCachePermission
          }
        }
        if (opts?.ignoreSameVaultPollWatermarkFloor !== true) {
          const wmMatchesGen =
            hasWm &&
            snap.wm_vault_id === metaTuple.vaultId &&
            (snap.wm_enforcement_generation ?? -1) === nGen
          const wmEpochFloor = wmMatchesGen
            ? Math.max(snap.wm_global_signout_epoch ?? 0, snap.wm_blocks_applied_global_signout_epoch ?? 0)
            : 0
          const wmFenceFloor = wmMatchesGen
            ? Math.max(snap.wm_fence_seq ?? 0, snap.wm_blocks_applied_fence_seq ?? 0)
            : 0
          if (wmMatchesGen) {
            if (
              replyEpoch === undefined ||
              replyEpoch < wmEpochFloor ||
              replyFenceSeq === undefined ||
              replyFenceSeq < wmFenceFloor
            ) {
              return denyCachePermission
            }
          }
          const wmRevApplies =
            hasWm &&
            snap.wm_vault_id === metaTuple.vaultId &&
            (snap.wm_enforcement_generation ?? -1) <= nGen
          if (wmRevApplies && durableRevFloor !== undefined && (nRev === undefined || nRev < durableRevFloor)) {
            return denyCachePermission
          }
        }
        // Identity-less (`vault_id: null`) projection counters are unattributed: validate them
        // against durable floors to reject stale replies, then seed ONLY from Gate's last
        // independently bound durable authority for `metaTuple.vaultId` so an unmatched higher
        // projection cannot raise A's guard and block a later genuine A recovery.
        const wmMatchesPinned =
          hasWm &&
          snap.wm_vault_id === metaTuple.vaultId &&
          (snap.wm_enforcement_generation ?? -1) === metaTuple.enforcementGeneration
        const seedEpoch = wmMatchesPinned
          ? Math.max(
              metaTuple.globalSignoutEpoch,
              snap.wm_global_signout_epoch ?? 0,
              snap.wm_blocks_applied_global_signout_epoch ?? 0,
            )
          : metaTuple.globalSignoutEpoch
        const seedFence = wmMatchesPinned
          ? Math.max(
              metaTuple.lastFenceSeq,
              snap.wm_fence_seq ?? 0,
              snap.wm_blocks_applied_fence_seq ?? 0,
            )
          : metaTuple.lastFenceSeq
        const seedRev =
          hasWm &&
          snap.wm_vault_id === metaTuple.vaultId &&
          (snap.wm_enforcement_generation ?? -1) <= metaTuple.enforcementGeneration
            ? durableRevFloor
            : undefined
        return retireStateAbsentFencedPermission(
          {
            vaultId: metaTuple.vaultId,
            effectiveGen: metaTuple.enforcementGeneration,
            epoch: seedEpoch,
            fenceSeq: seedFence,
            blocksRev: seedRev,
            durableAnchored: true,
          },
          effectiveCheckedPrevVaultId,
        )
      }
      if (nextState.vault === "uninitialized" || nVaultId !== metaTuple.vaultId) {
        return denyCachePermission
      }
      if (isRestrictedReply) {
        // Same-Vault restricted observation (`fenced` / `reset_pending`) from the pinned Vault:
        // kept ineligible for adoption and durable writes by `conflictsWithPinnedEnforcedVault`,
        // while admitted for UI/alert visibility once it satisfies the durable authority floors
        // so it retires/replaces any stale open-window snapshot on warm and cold caches.
        const nGen = parseSafeNonNeg(nextState.enforcement_generation)
        if (nGen === undefined || nGen < metaTuple.enforcementGeneration) {
          return denyCachePermission
        }
        if (nGen === metaTuple.enforcementGeneration) {
          const replyEpoch = parseSafeNonNeg(nextState.global_signout_epoch)
          const replyFenceSeq = parseSafeNonNeg(nextState.fence_seq)
          if (
            replyEpoch === undefined ||
            replyEpoch < metaTuple.globalSignoutEpoch ||
            replyFenceSeq === undefined ||
            replyFenceSeq < metaTuple.lastFenceSeq
          ) {
            return denyCachePermission
          }
        }
      } else {
        // Reuse the exact durable writer authority guard (`conflictsWithPinnedEnforcedVault`):
        // refuses `enforced` replies during pause/fence, mismatched generation, or older epoch/Fence.
        if (conflictsWithPinnedEnforcedVault(metaTuple, nextState)) {
          return denyCachePermission
        }
      }
      if (
        hasWm &&
        snap.wm_vault_id === metaTuple.vaultId &&
        !(isRestrictedReply && opts?.ignoreSameVaultPollWatermarkFloor === true)
      ) {
        const wmGen = snap.wm_enforcement_generation ?? -1
        const nGen = parseSafeNonNeg(nextState.enforcement_generation) ?? metaTuple.enforcementGeneration
        if (!isRestrictedReply && wmGen > metaTuple.enforcementGeneration) {
          return denyCachePermission
        }
        if (wmGen === nGen) {
          const replyEpoch = parseSafeNonNeg(nextState.global_signout_epoch)
          const replyFenceSeq = parseSafeNonNeg(nextState.fence_seq)
          const wmEpochFloor = Math.max(
            snap.wm_global_signout_epoch ?? 0,
            snap.wm_blocks_applied_global_signout_epoch ?? 0,
          )
          const wmFenceFloor = Math.max(
            snap.wm_fence_seq ?? 0,
            snap.wm_blocks_applied_fence_seq ?? 0,
          )
          if (
            replyEpoch === undefined ||
            replyEpoch < wmEpochFloor ||
            replyFenceSeq === undefined ||
            replyFenceSeq < wmFenceFloor
          ) {
            return denyCachePermission
          }
        }
        if (
          wmGen <= nGen &&
          durableRevFloor !== undefined &&
          (nRev === undefined || nRev < durableRevFloor)
        ) {
          return denyCachePermission
        }
      }
      if (prevMeta !== undefined && prevMeta.vaultId !== nVaultId && prevMeta.blocksRev !== undefined && prevMeta.vaultId !== null) {
        return {
          allowed: true,
          authorizedFromVaultId: prevMeta.vaultId,
          authorizedToVaultId: nVaultId,
        }
      }
      return allowCachePermission
    }
    // Non-pinned (`staged`) `gate_meta`: validate metadata integrity via `conflictsWithPinnedEnforcedVault`
    // unless the reply is a same-Vault restricted observation (handled below after staged-identity check).
    if (!isRestrictedReply && conflictsWithPinnedEnforcedVault(metaTuple, nextState)) {
      return denyCachePermission
    }
  }
  // Never fall through to unpinned admission when `poll_watermark` already holds an enforced generation
  // or a malformed empty non-NULL TEXT Vault ID!
  if (hasWm && (snap.wm_enforcement_generation ?? 0) >= 1) {
    return fallbackOnIndeterminateDurable()
  }
  if (
    (hasWm && snap.wm_vault_id !== null && snap.wm_vault_id.length === 0) ||
    (snap.vw_vault_id !== null && snap.vw_vault_id.length === 0)
  ) {
    return fallbackOnIndeterminateDurable()
  }
  if (prevMeta !== undefined && prevMeta.effectiveGen >= 1 && prevMeta.vaultId !== nVaultId) {
    return denyCachePermission
  }
  const durableStagedVaultId =
    hasWm &&
    snap.wm_enforcement_generation === 0 &&
    snap.wm_legacy_authority_observed === 1 &&
    snap.wm_vault_id !== null &&
    durableRevFloor !== undefined
      ? snap.wm_vault_id
      : null
  const cachedStagedVaultId =
    prevMeta !== undefined && prevMeta.effectiveGen === 0 && prevMeta.blocksRev !== undefined && prevMeta.vaultId !== null
      ? prevMeta.vaultId
      : null
  // Durable Vault authority ALWAYS governs UI cache admission: withhold any pre-adoption
  // candidate successor B (even when unconsumed `A -> B` evidence exists) until an atomic
  // adoption writer commits B into `gate_meta` or `poll_watermark`.
  const activeStagedVaultId = durableStagedVaultId ?? cachedStagedVaultId
  // Derive the known Vault identity even for unversioned older producers (no `blocks_rev`) so
  // a foreign state-absent gen-0 `fenced` reply (or foreign restricted reply) cannot retire or
  // restrict the known unversioned Vault on warm or cold caches.
  const durableObservedNull =
    hasWm &&
    snap.wm_enforcement_generation === 0 &&
    snap.wm_legacy_authority_observed === 1 &&
    snap.wm_vault_id === null
  const durableKnownVaultId =
    hasWm && snap.wm_enforcement_generation === 0 && snap.wm_legacy_authority_observed === 1
      ? snap.wm_vault_id
      : snap.vw_vault_id
  const cachedKnownVaultId =
    prevMeta !== undefined && prevMeta.vaultId !== null && prevMeta.vaultId.length > 0
      ? prevMeta.vaultId
      : null
  const knownVaultId = activeStagedVaultId ?? durableKnownVaultId ?? cachedKnownVaultId
  if (stateAbsentFenced) {
    if (durableObservedNull) {
      if (nVaultId !== null) {
        return denyCachePermission
      }
      const stagedEpoch =
        hasMeta && snap.meta_global_signout_epoch !== null && snap.meta_global_signout_epoch >= 1
          ? snap.meta_global_signout_epoch
          : undefined
      return retireStateAbsentFencedPermission(
        {
          vaultId: null,
          effectiveGen: 0,
          epoch: stagedEpoch,
          fenceSeq: undefined,
          blocksRev: undefined,
          durableAnchored: true,
        },
        effectiveCheckedPrevVaultId,
      )
    }
    if (knownVaultId === null || nVaultId === null || nVaultId === knownVaultId) {
      const stagedEpoch =
        hasMeta && snap.meta_global_signout_epoch !== null && snap.meta_global_signout_epoch >= 1
          ? snap.meta_global_signout_epoch
          : undefined
      const anchoredVaultId = durableStagedVaultId ?? durableKnownVaultId
      return retireStateAbsentFencedPermission(
        {
          vaultId: knownVaultId ?? nVaultId,
          effectiveGen: 0,
          epoch: stagedEpoch,
          fenceSeq: undefined,
          blocksRev: durableStagedVaultId !== null ? durableRevFloor : prevMeta?.blocksRev,
          durableAnchored: anchoredVaultId !== null,
        },
        effectiveCheckedPrevVaultId,
      )
    }
    return denyCachePermission
  }
  if (stateJsonAbsentRestricted) {
    const nGen = parseSafeNonNeg(nextState.enforcement_generation)
    if (nGen === undefined || (nextState.blocks_rev !== undefined && nRev === undefined)) {
      return denyCachePermission
    }
    if (
      opts?.ignoreSameVaultPollWatermarkFloor !== true &&
      durableStagedVaultId !== null &&
      durableRevFloor !== undefined &&
      (nRev === undefined || nRev < durableRevFloor)
    ) {
      return denyCachePermission
    }
    const stagedEpoch =
      hasMeta && snap.meta_global_signout_epoch !== null && snap.meta_global_signout_epoch >= 1
        ? snap.meta_global_signout_epoch
        : undefined
    const anchoredVaultId = durableStagedVaultId ?? durableKnownVaultId
    // Identity-less (`vault_id: null`) projection counters are unattributed: retire presentation
    // while preserving Gate's independently bound staged floors (never raising gen/epoch/fence/rev).
    return retireStateAbsentFencedPermission(
      {
        vaultId: knownVaultId,
        effectiveGen: 0,
        epoch: stagedEpoch,
        fenceSeq: undefined,
        blocksRev: durableStagedVaultId !== null ? durableRevFloor : prevMeta?.blocksRev,
        durableAnchored: anchoredVaultId !== null,
      },
      effectiveCheckedPrevVaultId,
    )
  }
  if (isRestrictedReply) {
    const nGen = parseSafeNonNeg(nextState.enforcement_generation)
    if (knownVaultId === null || nVaultId !== knownVaultId || (nGen !== undefined && nGen >= 1)) {
      return denyCachePermission
    }
  }
  if (activeStagedVaultId !== null && nVaultId !== activeStagedVaultId) {
    return denyCachePermission
  }
  // Enforce persisted same-Vault staged revision floor even on a cold cache and during revalidation!
  if (
    durableStagedVaultId !== null &&
    nVaultId === durableStagedVaultId &&
    durableRevFloor !== undefined &&
    (nRev === undefined || nRev < durableRevFloor)
  ) {
    return denyCachePermission
  }
  if (
    durableStagedVaultId !== null &&
    nVaultId === durableStagedVaultId &&
    prevMeta !== undefined &&
    prevMeta.vaultId !== durableStagedVaultId &&
    prevMeta.blocksRev !== undefined &&
    prevMeta.vaultId !== null
  ) {
    return {
      allowed: true,
      authorizedFromVaultId: prevMeta.vaultId,
      authorizedToVaultId: durableStagedVaultId,
    }
  }
  return allowCachePermission
}

const checkDurableVaultStateCacheAdmission = (
  sqlOpt: Option.Option<SqlClient.SqlClient>,
  prevMeta: VaultStateRevGuard | undefined,
  nextState: VaultState,
): Effect.Effect<VaultStateCachePermission> =>
  Effect.gen(function* () {
    const nVaultId = nextState.vault_id !== undefined && nextState.vault_id !== null ? nextState.vault_id : null
    const stateAbsentFenced = isStateAbsentGen0Fenced(nextState)
    const stateJsonAbsentRestricted = isStateJsonAbsentRestricted(nextState)
    const isRestrictedReply =
      nextState.enforcement_mode === "fenced" || nextState.enforcement_mode === "reset_pending"
    if (Option.isNone(sqlOpt)) {
      if (stateAbsentFenced) {
        if (prevMeta === undefined || prevMeta.vaultId === null || nVaultId === null || nVaultId === prevMeta.vaultId) {
          return retireStateAbsentFencedPermission(
            prevMeta !== undefined
              ? {
                  vaultId: prevMeta.vaultId ?? nVaultId,
                  effectiveGen: prevMeta.effectiveGen,
                  epoch: prevMeta.epoch,
                  fenceSeq: prevMeta.fenceSeq,
                  blocksRev: prevMeta.blocksRev,
                  durableAnchored: false,
                }
              : {
                  vaultId: nVaultId,
                  effectiveGen: 0,
                  epoch: undefined,
                  fenceSeq: undefined,
                  blocksRev: undefined,
                  durableAnchored: false,
                },
            observedPrevVaultId(prevMeta),
          )
        }
        return denyCachePermission
      }
      if (stateJsonAbsentRestricted) {
        const nGen = parseSafeNonNeg(nextState.enforcement_generation)
        const nRev = parseUint64Decimal(nextState.blocks_rev)
        if (nGen === undefined || (nextState.blocks_rev !== undefined && nRev === undefined)) {
          return denyCachePermission
        }
        // Identity-less (`vault_id: null`) projection counters are unattributed: treat the reply as
        // a restriction signal only and preserve the last independently bound authority floors.
        return retireStateAbsentFencedPermission(
          prevMeta !== undefined
            ? {
                vaultId: prevMeta.vaultId,
                effectiveGen: prevMeta.effectiveGen,
                epoch: prevMeta.epoch,
                fenceSeq: prevMeta.fenceSeq,
                blocksRev: prevMeta.blocksRev,
                durableAnchored: false,
              }
            : {
                vaultId: null,
                effectiveGen: 0,
                epoch: undefined,
                fenceSeq: undefined,
                blocksRev: undefined,
                durableAnchored: false,
              },
          observedPrevVaultId(prevMeta),
        )
      }
      if (prevMeta !== undefined && prevMeta.vaultId !== nVaultId) {
        if (isRestrictedReply && prevMeta.vaultId !== null) {
          return denyCachePermission
        }
        if (prevMeta.effectiveGen >= 1) {
          return denyCachePermission
        }
        if (prevMeta.blocksRev !== undefined && prevMeta.vaultId !== null) {
          return denyCachePermission
        }
      }
      return allowCachePermission
    }
    const sql = sqlOpt.value
    // Read `gate_meta`, `poll_watermark`, and `vault_witness` in ONE atomic SQLite statement so no concurrent
    // adoption or legacy identity write can interleave between authority tables.
    const snapQuery = yield* readDurableAuthoritySnapshot(sql)
    if (Result.isFailure(snapQuery)) {
      // Fail closed on SQL or decode errors: preserve well-formed restrictions (both state-absent
      // and identified fenced/reset_pending) with indeterminate durable binding (withholding open
      // answers and recording the read-order barrier without attributing or promoting floors until
      // durable authority is readable), and deny all other replies.
      return isWellFormedOutageRestriction(nextState)
        ? indeterminateStateAbsentPermission(observedPrevVaultId(prevMeta))
        : denyCachePermission
    }
    const snap = snapQuery.success[0]
    if (snap === undefined) {
      return isWellFormedOutageRestriction(nextState)
        ? indeterminateStateAbsentPermission(observedPrevVaultId(prevMeta))
        : denyCachePermission
    }
    return checkDurableVaultStateCacheAdmissionFromSnapshot(snap, prevMeta, nextState)
  })

const upgradeIndeterminateVaultStateEntry = (
  entry: CachedEntry<VaultState, VaultStateUnavailable, VaultStateRevGuard>,
  _state: VaultState,
  upgradedPermission: VaultStateCachePermission,
): CachedEntry<VaultState, VaultStateUnavailable, VaultStateRevGuard> => {
  const seed = upgradedPermission.durableRestrictionSeed
  if (entry.meta === undefined) {
    if (seed === undefined) return entry
    return {
      ...entry,
      meta: {
        vaultId: seed.vaultId,
        effectiveGen: seed.effectiveGen,
        epoch: seed.epoch,
        fenceSeq: seed.fenceSeq,
        blocksRev: seed.blocksRev,
        restricted: true,
        requireNonOverlappingRecoveryAfterSeq: entry.endSeq,
        acceptedEndSeq: entry.endSeq,
      },
    }
  }
  const prevMeta = entry.meta
  const nextRecoveryFloor = maxOptNum(prevMeta.requireNonOverlappingRecoveryAfterSeq, entry.endSeq)
  const acceptedEndSeq = Math.max(prevMeta.acceptedEndSeq, entry.endSeq)
  if (seed === undefined) {
    return {
      ...entry,
      meta: {
        ...prevMeta,
        restricted: true,
        requireNonOverlappingRecoveryAfterSeq: nextRecoveryFloor,
        acceptedEndSeq,
        unresolvedDurableAuthority: undefined,
      },
    }
  }
  if (prevMeta.unresolvedDurableAuthority === true) {
    return {
      ...entry,
      meta: {
        vaultId: seed.vaultId,
        effectiveGen: seed.effectiveGen,
        epoch: seed.epoch,
        fenceSeq: seed.fenceSeq,
        blocksRev: seed.blocksRev,
        restricted: true,
        requireNonOverlappingRecoveryAfterSeq: nextRecoveryFloor,
        acceptedEndSeq,
      },
    }
  }
  if (prevMeta.vaultId === seed.vaultId && prevMeta.effectiveGen === seed.effectiveGen) {
    const mergedRev =
      prevMeta.blocksRev !== undefined && seed.blocksRev !== undefined
        ? seed.blocksRev > prevMeta.blocksRev
          ? seed.blocksRev
          : prevMeta.blocksRev
        : (seed.blocksRev ?? prevMeta.blocksRev)
    return {
      ...entry,
      meta: {
        vaultId: prevMeta.vaultId,
        effectiveGen: prevMeta.effectiveGen,
        epoch: maxOptNum(prevMeta.epoch, seed.epoch),
        fenceSeq: maxOptNum(prevMeta.fenceSeq, seed.fenceSeq),
        blocksRev: mergedRev,
        restricted: true,
        requireNonOverlappingRecoveryAfterSeq: nextRecoveryFloor,
        acceptedEndSeq,
      },
    }
  }
  if (seed.effectiveGen > prevMeta.effectiveGen || (seed.durableAnchored === true && prevMeta.vaultId !== seed.vaultId)) {
    return {
      ...entry,
      meta: {
        vaultId: seed.vaultId,
        effectiveGen: seed.effectiveGen,
        epoch: seed.epoch,
        fenceSeq: seed.fenceSeq,
        blocksRev: seed.blocksRev,
        restricted: true,
        requireNonOverlappingRecoveryAfterSeq: nextRecoveryFloor,
        acceptedEndSeq,
      },
    }
  }
  return {
    ...entry,
    meta: {
      ...prevMeta,
      restricted: true,
      requireNonOverlappingRecoveryAfterSeq: nextRecoveryFloor,
      acceptedEndSeq,
      unresolvedDurableAuthority: undefined,
    },
  }
}

const updateVaultStateEntry = (
  prev: CachedEntry<VaultState, VaultStateUnavailable, VaultStateRevGuard>,
  next: IncomingEntry<VaultState, VaultStateUnavailable>,
  permission: VaultStateCachePermission,
): CachedEntry<VaultState, VaultStateUnavailable, VaultStateRevGuard> => {
  const accept = (
    nextMeta: VaultStateRevGuard | undefined,
  ): CachedEntry<VaultState, VaultStateUnavailable, VaultStateRevGuard> => ({
    startSeq: next.startSeq,
    endSeq: next.endSeq,
    answer: Option.some({ at: next.at, result: next.result }),
    meta: nextMeta,
  })

  if (Result.isFailure(next.result)) {
    if (Option.isNone(prev.answer)) return accept(prev.meta)
    const prevResult = prev.answer.value.result
    const replace = Result.isFailure(prevResult) ? next.startSeq >= prev.startSeq : next.startSeq > prev.endSeq
    // Preserve the accepted authority & `blocks_rev` guard across transport failures!
    return replace ? accept(prev.meta) : prev
  }

  if (permission.retireAsUnavailable === true) {
    const nVaultId =
      next.result.success.vault_id !== undefined && next.result.success.vault_id !== null
        ? next.result.success.vault_id
        : null
    const seed = permission.durableRestrictionSeed
    // Never let a stale retirement seed overwrite a different live cached Vault B that was
    // adopted/cached after `checkPermission` ran: only replace a different `prev.meta.vaultId`
    // when the seed is durably anchored AND `prev.meta.vaultId` is still the exact stale Vault
    // observed at `checkPermission` time (and revalidated against SQLite after publication).
    if (
      prev.meta !== undefined &&
      prev.meta.vaultId !== null &&
      ((nVaultId !== null && prev.meta.vaultId !== nVaultId) ||
        (seed?.vaultId !== null && seed?.vaultId !== undefined && prev.meta.vaultId !== seed.vaultId)) &&
      !(
        seed?.durableAnchored === true &&
        (prev.meta.vaultId === permission.checkedPrevVaultId ||
          (prev.meta.effectiveGen === 0 && seed.effectiveGen >= 1)) &&
        (nVaultId === null || seed.vaultId === nVaultId)
      )
    ) {
      return prev
    }
    // For identity-less state-absent projections, only reject against `prev.meta`'s higher cached
    // counters when `prev` started strictly AFTER `next` finished (`next.endSeq < prev.startSeq`,
    // i.e. `prev` is a non-overlapping post-fence recovery). For identified same-Vault restrictions
    // (`vault_id === prev.meta.vaultId`), reject strictly older counters unconditionally (even
    // while SQLite is unreadable) — matching the normal identified-restriction path so a stale
    // `fence=4` fence never overwrites or poisons an already-accepted `fence=5`.
    const isIdentifiedRestriction = isWellFormedIdentifiedRestriction(next.result.success)
    if (
      prev.meta !== undefined &&
      prev.meta.unresolvedDurableAuthority !== true &&
      ((isIdentifiedRestriction && prev.meta.vaultId === nVaultId) ||
        (next.endSeq < prev.startSeq &&
          !isStateAbsentGen0Fenced(next.result.success) &&
          permission.indeterminateDurableBinding !== true &&
          (seed === undefined || prev.meta.vaultId === seed.vaultId)))
    ) {
      const rGen = parseSafeNonNeg(next.result.success.enforcement_generation)
      const rEpoch = parseSafeNonNeg(next.result.success.global_signout_epoch)
      const rFenceSeq = parseSafeNonNeg(next.result.success.fence_seq)
      const rRev = parseUint64Decimal(next.result.success.blocks_rev)
      if (rGen === undefined || rGen < prev.meta.effectiveGen) {
        return prev
      }
      if (rGen === prev.meta.effectiveGen) {
        if (prev.meta.epoch !== undefined && (rEpoch === undefined || rEpoch < prev.meta.epoch)) {
          return prev
        }
        if (prev.meta.fenceSeq !== undefined && (rFenceSeq === undefined || rFenceSeq < prev.meta.fenceSeq)) {
          return prev
        }
        if (prev.meta.blocksRev !== undefined && (rRev === undefined || rRev < prev.meta.blocksRev)) {
          return prev
        }
      }
    }
    // Fail closed on any overlapping OR sequential state-absent fence (`next.endSeq >= prev.startSeq`),
    // AND whenever `prev` is an unchanged same-Vault authority tuple that has not strictly advanced
    // past `seed` (so an equal-counter reply cannot escape a fence merely by racing ahead to `Ref.modify`).
    // Only ignore a fence that finished strictly BEFORE a strictly-advanced post-fence recovery started.
    const prevIsUnchangedSameVault = (() => {
      if (prev.meta === undefined || seed === undefined) return false
      if (prev.meta.vaultId !== seed.vaultId) return false
      if (prev.meta.effectiveGen > seed.effectiveGen) return false
      if (prev.meta.effectiveGen < seed.effectiveGen) return true
      const fenceAdv =
        seed.fenceSeq !== undefined && prev.meta.fenceSeq !== undefined && prev.meta.fenceSeq > seed.fenceSeq
      const epochAdv =
        seed.epoch !== undefined && prev.meta.epoch !== undefined && prev.meta.epoch > seed.epoch
      return !fenceAdv && !epochAdv
    })()
    const canRetire =
      Option.isNone(prev.answer) ||
      Result.isFailure(prev.answer.value.result) ||
      next.endSeq >= prev.startSeq ||
      prevIsUnchangedSameVault
    if (!canRetire) return prev
    const unavailable: Result.Result<VaultState, VaultStateUnavailable> = Result.fail(
      new VaultStateUnavailable({ detail: "proxy is fenced without device state" }),
    )
    const mergedMeta = (): VaultStateRevGuard | undefined => {
      const acceptedEndSeq =
        prev.meta !== undefined ? Math.max(prev.meta.acceptedEndSeq, next.endSeq) : next.endSeq
      const nextRecoveryFloor =
        prev.meta !== undefined && (seed === undefined || prev.meta.vaultId === seed.vaultId)
          ? maxOptNum(prev.meta.requireNonOverlappingRecoveryAfterSeq, next.endSeq)
          : next.endSeq
      if (prev.meta !== undefined && seed !== undefined) {
        if (prev.meta.vaultId === seed.vaultId && prev.meta.effectiveGen === seed.effectiveGen) {
          const mergedRev =
            prev.meta.blocksRev !== undefined && seed.blocksRev !== undefined
              ? seed.blocksRev > prev.meta.blocksRev
                ? seed.blocksRev
                : prev.meta.blocksRev
              : (seed.blocksRev ?? prev.meta.blocksRev)
          return {
            vaultId: prev.meta.vaultId,
            effectiveGen: prev.meta.effectiveGen,
            epoch: maxOptNum(prev.meta.epoch, seed.epoch),
            fenceSeq: maxOptNum(prev.meta.fenceSeq, seed.fenceSeq),
            blocksRev: mergedRev,
            restricted: true,
            requireNonOverlappingRecoveryAfterSeq: nextRecoveryFloor,
            acceptedEndSeq,
          }
        }
        if (
          seed.effectiveGen > prev.meta.effectiveGen ||
          (seed.durableAnchored === true && prev.meta.vaultId !== seed.vaultId)
        ) {
          return {
            vaultId: seed.vaultId,
            effectiveGen: seed.effectiveGen,
            epoch: seed.epoch,
            fenceSeq: seed.fenceSeq,
            blocksRev: seed.blocksRev,
            restricted: true,
            requireNonOverlappingRecoveryAfterSeq: nextRecoveryFloor,
            acceptedEndSeq,
          }
        }
      }
      if (prev.meta !== undefined) {
        return {
          ...prev.meta,
          restricted: true,
          requireNonOverlappingRecoveryAfterSeq: nextRecoveryFloor,
          acceptedEndSeq,
        }
      }
      if (seed !== undefined) {
        return {
          vaultId: seed.vaultId,
          effectiveGen: seed.effectiveGen,
          epoch: seed.epoch,
          fenceSeq: seed.fenceSeq,
          blocksRev: seed.blocksRev,
          restricted: true,
          requireNonOverlappingRecoveryAfterSeq: nextRecoveryFloor,
          acceptedEndSeq,
        }
      }
      if (permission.indeterminateDurableBinding === true) {
        return {
          vaultId: null,
          effectiveGen: 0,
          epoch: undefined,
          fenceSeq: undefined,
          blocksRev: undefined,
          restricted: true,
          requireNonOverlappingRecoveryAfterSeq: nextRecoveryFloor,
          acceptedEndSeq,
          unresolvedDurableAuthority: true,
        }
      }
      return undefined
    }
    return {
      startSeq: Math.max(prev.startSeq, next.startSeq),
      endSeq: Math.max(prev.endSeq, next.endSeq),
      answer: Option.some({ at: next.at, result: unavailable }),
      meta: mergedMeta(),
    }
  }

  if (!permission.allowed) {
    return prev
  }

  const n = next.result.success
  if (
    (n.enforcement_generation !== undefined && parseSafeNonNeg(n.enforcement_generation) === undefined) ||
    (n.blocks_rev !== undefined && !isWellFormedVersionedVaultState(n))
  ) {
    return prev
  }
  const nVaultId = n.vault_id !== undefined && n.vault_id !== null ? n.vault_id : null
  const nEffectiveGen = normalizeAuthorityGen(n.enforcement_generation)
  const nEpoch = parseSafeNonNeg(n.global_signout_epoch)
  const nFenceSeq = parseSafeNonNeg(n.fence_seq)
  const nRev = parseUint64Decimal(n.blocks_rev)
  const nRestricted = n.enforcement_mode === "fenced" || n.enforcement_mode === "reset_pending"

  // Independently of sequential timing or intervening transport failures:
  // (1) For the same authority (`prev.meta.vaultId === nVaultId`, including both `null` for an
  //     accepted identity-less `uninitialized` reset):
  //     - Never allow a strictly older generation (e.g., gen 1 or pre-enforcement 0/omitted after gen 2)
  //       to replace the cached answer or reset the guard.
  //     - Within the same normalized generation (treating explicit `"0"` and omitted pre-enforcement
  //       generation identically), never allow an older `global_signout_epoch`, older `fence_seq`,
  //       missing-`blocks_rev`, lower-`blocks_rev`, or non-`uninitialized` identity-less reply to
  //       regress an already-accepted authority floor (even on sequential non-overlapping reads).
  //     - Once a current-Vault restriction (`fenced` / `reset_pending`) is accepted, preserve it across
  //       same-tuple active replies (including across transport failures) until authority strictly advances
  //       (`enforcement_generation`, `fence_seq`, or `global_signout_epoch`).
  // (2) Across an authority transition (`prev.meta.vaultId !== nVaultId`, including `Vault A -> null`
  //     and `null -> Vault A`):
  //     - Require a strictly non-overlapping fresh observation (`next.startSeq > acceptedEndSeq`) so
  //       neither a pre-reset reply nor an overlapping later-started reply that sampled the retired
  //       Vault before the transition can resurrect it (even across transport failures).
  //     - Never allow an `uninitialized`, identity-less, or foreign Vault reply to clear an enforced
  //       guard (`effectiveGen >= 1`).
  //     - Never allow `fenced` or `reset_pending` to cross Vault identities.
  //     - Under the bound Option (B) contract, once a versioned staged Vault (`prev.meta.blocksRev !== undefined`)
  //       is accepted, reject every `uninitialized`, identity-less, unversioned, `fenced`, `reset_pending`,
  //       OR unauthorized foreign versioned Vault B until durable Gate authority adopts B
  //       (`permission.authorizedFromVaultId === prev.meta.vaultId && permission.authorizedToVaultId === nVaultId`).
  if (prev.meta !== undefined) {
    if (prev.meta.unresolvedDurableAuthority === true) {
      return prev
    }
    if (prev.meta.vaultId === nVaultId) {
      if (
        !nRestricted &&
        prev.meta.requireNonOverlappingRecoveryAfterSeq !== undefined &&
        next.startSeq <= prev.meta.requireNonOverlappingRecoveryAfterSeq
      ) {
        return prev
      }
      if (nEffectiveGen < prev.meta.effectiveGen) {
        return prev
      }
      if (nEffectiveGen === prev.meta.effectiveGen) {
        if (prev.meta.epoch !== undefined && (nEpoch === undefined || nEpoch < prev.meta.epoch)) {
          return prev
        }
        if (prev.meta.fenceSeq !== undefined && (nFenceSeq === undefined || nFenceSeq < prev.meta.fenceSeq)) {
          return prev
        }
        if (prev.meta.blocksRev !== undefined) {
          if (
            nRev === undefined ||
            nRev < prev.meta.blocksRev ||
            (nVaultId === null && n.vault !== "uninitialized")
          ) {
            return prev
          }
        }
        if (prev.meta.restricted && !nRestricted) {
          const fenceAdvanced =
            prev.meta.fenceSeq !== undefined && nFenceSeq !== undefined && nFenceSeq > prev.meta.fenceSeq
          const epochAdvanced =
            prev.meta.epoch !== undefined && nEpoch !== undefined && nEpoch > prev.meta.epoch
          if (!fenceAdvanced && !epochAdvanced) {
            return prev
          }
        }
      }
    } else {
      if (next.startSeq <= prev.meta.acceptedEndSeq) {
        return prev
      }
      if (nRestricted) {
        return prev
      }
      if (prev.meta.effectiveGen >= 1) {
        return prev
      }
      if (prev.meta.blocksRev !== undefined) {
        if (!isValidEstablishedVersionedState(n)) {
          return prev
        }
        if (
          prev.meta.vaultId !== null &&
          (permission.authorizedFromVaultId !== prev.meta.vaultId || permission.authorizedToVaultId !== nVaultId)
        ) {
          return prev
        }
      }
    }
  }

  const nextMetaForAccepted = (): VaultStateRevGuard | undefined => {
    const acceptedEndSeq =
      prev.meta !== undefined ? Math.max(prev.meta.acceptedEndSeq, next.endSeq) : next.endSeq
    if (prev.meta !== undefined && prev.meta.vaultId === nVaultId) {
      if (nEffectiveGen === prev.meta.effectiveGen) {
        const nextRev =
          prev.meta.blocksRev !== undefined && nRev !== undefined
            ? nRev > prev.meta.blocksRev
              ? nRev
              : prev.meta.blocksRev
            : (nRev ?? prev.meta.blocksRev)
        return {
          vaultId: nVaultId,
          effectiveGen: nEffectiveGen,
          epoch: maxOptNum(prev.meta.epoch, nEpoch),
          fenceSeq: maxOptNum(prev.meta.fenceSeq, nFenceSeq),
          blocksRev: nextRev,
          restricted: nRestricted,
          requireNonOverlappingRecoveryAfterSeq: nRestricted
            ? maxOptNum(prev.meta.requireNonOverlappingRecoveryAfterSeq, next.endSeq)
            : undefined,
          acceptedEndSeq,
        }
      }
      // Strictly newer generation for the same authority: adopt new generation and its counters.
      return {
        vaultId: nVaultId,
        effectiveGen: nEffectiveGen,
        epoch: nEpoch,
        fenceSeq: nFenceSeq,
        blocksRev: nRev,
        restricted: nRestricted,
        requireNonOverlappingRecoveryAfterSeq: nRestricted
          ? maxOptNum(prev.meta.requireNonOverlappingRecoveryAfterSeq, next.endSeq)
          : undefined,
        acceptedEndSeq,
      }
    }
    return {
      vaultId: nVaultId,
      effectiveGen: nEffectiveGen,
      epoch: nEpoch,
      fenceSeq: nFenceSeq,
      blocksRev: nRev,
      restricted: nRestricted,
      requireNonOverlappingRecoveryAfterSeq: nRestricted ? next.endSeq : undefined,
      acceptedEndSeq,
    }
  }

  if (Option.isNone(prev.answer)) return accept(nextMetaForAccepted())
  const prevResult = prev.answer.value.result
  if (Result.isFailure(prevResult)) {
    const replace = next.endSeq >= prev.endSeq || next.startSeq >= prev.startSeq
    return replace ? accept(nextMetaForAccepted()) : prev
  }

  // Non-overlapping reads are ordered in real time (after the independent authority & revision guard above).
  if (next.startSeq > prev.endSeq) return accept(nextMetaForAccepted())
  if (next.endSeq < prev.startSeq) return prev

  // Overlapping reads: give attested producer ordering (including `blocks_rev`) precedence over HTTP initiation order.
  const p = prevResult.success
  const pVaultId = p.vault_id !== undefined && p.vault_id !== null ? p.vault_id : null
  const sameAuthority = pVaultId === nVaultId
  const pEffectiveGen = normalizeAuthorityGen(p.enforcement_generation)
  const pRev = parseUint64Decimal(p.blocks_rev)
  if (sameAuthority) {
    if (pEffectiveGen !== nEffectiveGen) {
      return nEffectiveGen > pEffectiveGen ? accept(nextMetaForAccepted()) : prev
    }
    const pairs: ReadonlyArray<readonly [number | undefined, number | undefined]> = [
      [parseSafeNonNeg(p.fence_seq), parseSafeNonNeg(n.fence_seq)],
      [parseSafeNonNeg(p.global_signout_epoch), parseSafeNonNeg(n.global_signout_epoch)],
      [parseSafeNonNeg(p.state_seq), parseSafeNonNeg(n.state_seq)],
      [parseSafeNonNeg(p.audit_records), parseSafeNonNeg(n.audit_records)],
    ]
    let anyHigher = false
    let anyLower = false
    if (pRev !== undefined && nRev !== undefined) {
      if (nRev > pRev) anyHigher = true
      if (nRev < pRev) anyLower = true
    }
    for (const [pv, nv] of pairs) {
      if (pv === undefined || nv === undefined) continue
      if (nv > pv) anyHigher = true
      if (nv < pv) anyLower = true
    }
    if (anyLower) return prev
    if (anyHigher) return accept(nextMetaForAccepted())
    if (pRev === undefined && nRev !== undefined) return accept(nextMetaForAccepted())
    const nextAdds = hasAdditionalOrExtendedBlock(p.blocks, n.blocks)
    const prevAdds = hasAdditionalOrExtendedBlock(n.blocks, p.blocks)
    if (nextAdds && !prevAdds) return accept(nextMetaForAccepted())
    if (prevAdds && !nextAdds) return prev
    const nextRestricted = n.enforcement_mode === "fenced" || n.enforcement_mode === "reset_pending"
    const prevRestricted = p.enforcement_mode === "fenced" || p.enforcement_mode === "reset_pending"
    if (nextRestricted && !prevRestricted) return accept(nextMetaForAccepted())
    if (prevRestricted && !nextRestricted) return prev
  }
  return next.startSeq >= prev.startSeq ? accept(nextMetaForAccepted()) : prev
}

const cachedRead = <A, E, M = undefined, P = undefined, S = undefined>(
  read: Effect.Effect<A, E>,
  options?: {
    readonly tagRead?: (value: A, startSeq: number, endSeq: number) => A
    readonly readWindow?: (value: A) => { readonly startSeq: number; readonly endSeq: number } | undefined
    readonly checkPermission?: (prevMeta: M | undefined, value: A) => Effect.Effect<P>
    readonly isRetirement?: (permission: P | undefined) => boolean
    readonly isIndeterminateRetirement?: (permission: P | undefined) => boolean
    readonly isStateAbsentRestriction?: (value: A) => boolean
    readonly isRestrictedValue?: (value: A) => boolean
    readonly capturePreWriterSnapshot?: () => Effect.Effect<Option.Option<S> | "indeterminate">
    readonly onAfterPermissionCheck?: Effect.Effect<void>
    readonly onBeforePostRevalidate?: Effect.Effect<void>
    readonly onAfterRevalidate?: Effect.Effect<void>
    readonly revalidateCached?: (value: A) => Effect.Effect<boolean>
    readonly revalidateRestricted?: (
      value: A,
      preWriterSnaps?: ReadonlyArray<S>,
      readLiveSnaps?: () => ReadonlyArray<S> | undefined,
    ) => Effect.Effect<RetirementValidation<P>>
    readonly promotedRestrictionPermissionFor?: (prevMeta: M | undefined, value: A) => P | undefined
    readonly revalidateRetirement?: (
      value: A,
      permission: P | undefined,
      preWriterSnaps?: ReadonlyArray<S>,
      readLiveSnaps?: () => ReadonlyArray<S> | undefined,
    ) => Effect.Effect<RetirementValidation<P>>
    readonly findFirstValidRetirement?: (
      items: ReadonlyArray<{
        readonly value: A
        readonly permission: P | undefined
        readonly preWriterSnaps?: ReadonlyArray<S> | undefined
        readonly readLiveSnaps?: () => ReadonlyArray<S> | undefined
      }>,
      extraPreWriterSnaps?: ReadonlyArray<S>,
    ) => Effect.Effect<RetirementChainLookup<P>>
    readonly upgradeIndeterminateEntry?: (
      entry: CachedEntry<A, E, M>,
      value: A,
      upgradedPermission: P,
    ) => CachedEntry<A, E, M>
    readonly retirementKey?: (value: A, permission: P | undefined) => string
    readonly updateEntry?: (prev: CachedEntry<A, E, M>, next: IncomingEntry<A, E>, permission: P | undefined) => CachedEntry<A, E, M>
    readonly readAuthorityEpoch?: () => { readonly inFlight: number; readonly gen: number }
    readonly openPreWriteTracker?: (startSeq: number) => {
      readonly setWindow: (startSeq: number, endSeq: number) => void
      readonly snapshots: () => ReadonlyArray<S>
      readonly version: () => number
      readonly close: () => void
    }
    readonly snapAuthorityKey?: (snap: S) => string
    readonly mergeSameAuthoritySnap?: (a: S, b: S) => S
    readonly onRetirementStats?: (stats: {
      readonly chainLength: number
      readonly maxNodePreWriterSnaps: number
      readonly totalNodePreWriterSnaps: number
    }) => void
    readonly returnAdmittedOnly?: boolean
    readonly onRejectedEmpty?: (rejected: Result.Result<A, E>) => Result.Result<A, E>
  },
) =>
  Effect.gen(function* () {
    interface PreWriteTrackerHandle {
      readonly setWindow: (startSeq: number, endSeq: number) => void
      readonly snapshots: () => ReadonlyArray<S>
      readonly version: () => number
      readonly close: () => void
    }
    interface RetirementNode {
      readonly key: string | undefined
      readonly value: A
      readonly permission: P | undefined
      readonly entry: CachedEntry<A, E, M>
      /** Pre-writer durable snapshots captured from overlapping `beforeAdmit` or coalesced writers; kept for the lifetime of an unresolved restriction until resolved or unwound. */
      readonly preWriterSnaps?: ReadonlyArray<S> | undefined
      /** Consumer-bound external writer tracker pinned to this unresolved restriction until it resolves or unwinds. */
      readonly preWriteTracker?: PreWriteTrackerHandle | undefined
    }
    interface RetirementHistory {
      readonly basePrevEntry: CachedEntry<A, E, M>
      readonly chain: ReadonlyArray<RetirementNode>
    }
    interface TentativeToken {
      readonly id: object
      readonly isRestricted: boolean
      readonly prevEntry: CachedEntry<A, E, M>
      readonly prevRetirement: RetirementHistory | undefined
    }
    interface StoredEntry {
      readonly entry: CachedEntry<A, E, M>
      readonly retirement?: RetirementHistory
      /** Set on tentative open/identified `runFresh` inserts while post-validation awaits SQLite so concurrent `latest` and `fresh` callers never serve, promote, or strand rollback of unvalidated metadata and interruption restores the prior restriction. */
      readonly tentative?: TentativeToken
    }
    const kept = yield* Ref.make<StoredEntry>({
      entry: {
        startSeq: 0,
        endSeq: 0,
        answer: Option.none(),
        meta: undefined,
      },
    })
    let nextWriterId = 0
    let inFlightBeforeAdmitCount = 0
    let beforeAdmitGen = 0
    const activeWriters = yield* Ref.make<
      ReadonlyArray<{ readonly id: number; readonly startSeq: number; readonly snap: S }>
    >([])
    const collectLiveTrackers = (stored: StoredEntry): Set<PreWriteTrackerHandle> => {
      const live = new Set<PreWriteTrackerHandle>()
      if (stored.retirement !== undefined) {
        for (const n of stored.retirement.chain) {
          if (n.preWriteTracker !== undefined) live.add(n.preWriteTracker)
        }
      }
      if (stored.tentative?.prevRetirement !== undefined) {
        for (const n of stored.tentative.prevRetirement.chain) {
          if (n.preWriteTracker !== undefined) live.add(n.preWriteTracker)
        }
      }
      return live
    }
    const collectRemovedTrackers = (prev: StoredEntry, next: StoredEntry): ReadonlyArray<PreWriteTrackerHandle> => {
      const prevTrackers = collectLiveTrackers(prev)
      if (prevTrackers.size === 0) return []
      const keptTrackers = collectLiveTrackers(next)
      const removed: Array<PreWriteTrackerHandle> = []
      for (const t of prevTrackers) {
        if (!keptTrackers.has(t)) removed.push(t)
      }
      return removed
    }
    const closeRemovedTrackers = (prev: StoredEntry, next: StoredEntry): void => {
      for (const t of collectRemovedTrackers(prev, next)) {
        t.close()
      }
    }
    const closeDetachedTrackers = (
      candidates: ReadonlyArray<PreWriteTrackerHandle>,
    ): Effect.Effect<void> =>
      candidates.length === 0
        ? Effect.void
        : Ref.get(kept).pipe(
            Effect.tap((cur) =>
              Effect.sync(() => {
                const live = collectLiveTrackers(cur)
                for (const t of candidates) {
                  if (!live.has(t)) t.close()
                }
              }),
            ),
            Effect.asVoid,
          )
    const chainTrackerVersion = (ret: RetirementHistory | undefined): number => {
      if (ret === undefined) return 0
      let sum = 0
      for (const n of ret.chain) {
        if (n.preWriteTracker !== undefined) sum += n.preWriteTracker.version()
      }
      return sum
    }
    const evidenceStableForUnwind = (
      ret: RetirementHistory,
      retVerBefore: number,
      authGenBefore: number,
    ): boolean => {
      if (chainTrackerVersion(ret) !== retVerBefore) return false
      const authNow = options?.readAuthorityEpoch?.()
      if (authNow !== undefined && (authNow.inFlight > 0 || authNow.gen !== authGenBefore)) {
        return false
      }
      return true
    }
    const emitRetirementStats = (stored: StoredEntry): void => {
      if (options?.onRetirementStats === undefined) return
      const chain = stored.retirement?.chain ?? []
      let maxNodePreWriterSnaps = 0
      let totalNodePreWriterSnaps = 0
      for (const n of chain) {
        const len = n.preWriterSnaps?.length ?? 0
        if (len > maxNodePreWriterSnaps) maxNodePreWriterSnaps = len
        totalNodePreWriterSnaps += len
      }
      options.onRetirementStats({
        chainLength: chain.length,
        maxNodePreWriterSnaps,
        totalNodePreWriterSnaps,
      })
    }
    const modifyKept = <R>(
      fn: (cur: StoredEntry) => readonly [R, StoredEntry],
    ): Effect.Effect<R> =>
      Ref.modify(kept, (cur) => {
        const [out, next] = fn(cur)
        return [{ out, prev: cur, next }, next] as const
      }).pipe(
        Effect.tap(({ prev, next }) =>
          Effect.sync(() => {
            if (prev !== next) {
              closeRemovedTrackers(prev, next)
              emitRetirementStats(next)
            }
          }),
        ),
        Effect.map(({ out }) => out),
      )
    const overlappingPollWriterSnaps = (targetEndSeq: number): Effect.Effect<ReadonlyArray<S>> =>
      Ref.get(activeWriters).pipe(
        Effect.map((list) => list.filter((w) => w.startSeq <= targetEndSeq).map((w) => w.snap)),
      )
    const mergeUniqueSnaps = (
      a: ReadonlyArray<S> | undefined,
      b: ReadonlyArray<S> | undefined,
    ): ReadonlyArray<S> | undefined => {
      if ((a === undefined || a.length === 0) && (b === undefined || b.length === 0)) return undefined
      const keyFn = options?.snapAuthorityKey
      if (keyFn !== undefined) {
        const byKey = new Map<string, S>()
        const mergeFn = options?.mergeSameAuthoritySnap
        const insert = (s: S) => {
          const k = keyFn(s)
          const existing = byKey.get(k)
          if (existing === undefined) {
            byKey.set(k, s)
          } else if (mergeFn !== undefined) {
            byKey.set(k, mergeFn(existing, s))
          }
        }
        for (const s of a ?? []) insert(s)
        for (const s of b ?? []) insert(s)
        return byKey.size > 0 ? [...byKey.values()] : undefined
      }
      const out: Array<S> = []
      for (const s of a ?? []) {
        if (!out.includes(s)) out.push(s)
      }
      for (const s of b ?? []) {
        if (!out.includes(s)) out.push(s)
      }
      return out.length > 0 ? out : undefined
    }
    const nodePreWriterSnapsOf = (node: RetirementNode | undefined): ReadonlyArray<S> | undefined =>
      node === undefined ? undefined : mergeUniqueSnaps(node.preWriterSnaps, node.preWriteTracker?.snapshots())
    type FallbackResolution =
      | { readonly _tag: "resolved"; readonly stored: StoredEntry }
      | { readonly _tag: "indeterminate" }
    // Walk distinct predecessor retirements in ONE durable snapshot read (via `findFirstValidRetirement`
    // when provided), restoring the nearest still-valid restriction and its recovery bound, unwinding
    // to `basePrevEntry` (`answer: None`) only on a verified authority change, and returning
    // `indeterminate` without erasing the restriction barrier when durable authority is unreadable.
    const resolveValidRetirementFallback = (
      history: RetirementHistory,
      extraPreWriterSnaps?: ReadonlyArray<S>,
    ): Effect.Effect<FallbackResolution> =>
      Effect.gen(function* () {
        const predecessors = history.chain.slice(1)
        if (predecessors.length === 0) {
          return { _tag: "resolved", stored: { entry: { ...history.basePrevEntry, answer: Option.none() } } }
        }
        let lookup: RetirementChainLookup<P> = { _tag: "none" }
        if (options?.findFirstValidRetirement !== undefined) {
          const items = predecessors.map((p) => ({
            value: p.value,
            permission: p.permission,
            preWriterSnaps: nodePreWriterSnapsOf(p),
            readLiveSnaps: () => p.preWriteTracker?.snapshots(),
          }))
          lookup = yield* options.findFirstValidRetirement(items, extraPreWriterSnaps)
        } else if (options?.revalidateRetirement !== undefined) {
          for (let i = 0; i < predecessors.length; i += 1) {
            const p = predecessors[i]
            if (p === undefined) continue
            const status = yield* options.revalidateRetirement(
              p.value,
              p.permission,
              mergeUniqueSnaps(nodePreWriterSnapsOf(p), extraPreWriterSnaps),
              () => p.preWriteTracker?.snapshots(),
            )
            if (status._tag === "indeterminate") {
              lookup = { _tag: "indeterminate" }
              break
            }
            if (status._tag === "valid") {
              lookup = { _tag: "found", index: i, upgradedPermission: status.upgradedPermission }
              break
            }
          }
        } else {
          lookup = { _tag: "found", index: 0 }
        }
        if (lookup._tag === "indeterminate") {
          return { _tag: "indeterminate" }
        }
        if (lookup._tag === "found") {
          const restoredNode = predecessors[lookup.index]
          if (restoredNode !== undefined) {
            const upgradedEntry =
              lookup.upgradedPermission !== undefined && options?.upgradeIndeterminateEntry !== undefined
                ? options.upgradeIndeterminateEntry(restoredNode.entry, restoredNode.value, lookup.upgradedPermission)
                : restoredNode.entry
            const upgradedNode: RetirementNode =
              lookup.upgradedPermission !== undefined
                ? {
                    key: options?.retirementKey?.(restoredNode.value, lookup.upgradedPermission),
                    value: restoredNode.value,
                    permission: lookup.upgradedPermission,
                    entry: upgradedEntry,
                  }
                : restoredNode
            return {
              _tag: "resolved",
              stored: {
                entry: upgradedNode.entry,
                retirement: {
                  basePrevEntry: history.basePrevEntry,
                  chain: [upgradedNode, ...predecessors.slice(lookup.index + 1)],
                },
              },
            }
          }
        }
        return { _tag: "resolved", stored: { entry: { ...history.basePrevEntry, answer: Option.none() } } }
      })
    const latest: Effect.Effect<Option.Option<Answer<A, E>>> = Effect.gen(function* () {
      while (true) {
        const stored = yield* Ref.get(kept)
        // Never serve or evict an unvalidated tentative open/identified answer while its owning
        // `runFresh` fiber is still running post-validation: withhold fail-closed without mutating
        // `kept` so the owning fiber can commit or restore its prior restriction cleanly.
        if (stored.tentative !== undefined) return Option.none<Answer<A, E>>()
        const entry = stored.entry
        if (Option.isNone(entry.answer)) return Option.none<Answer<A, E>>()
        const ans = entry.answer.value
        if (Result.isSuccess(ans.result) && options?.revalidateCached !== undefined) {
          const genBefore = beforeAdmitGen
          const authGenBefore = options.readAuthorityEpoch?.().gen ?? 0
          const stillAllowed = yield* options.revalidateCached(ans.result.success)
          if (options.onAfterRevalidate !== undefined) {
            yield* options.onAfterRevalidate
          }
          if (!stillAllowed) {
            const evicted = yield* modifyKept((cur): readonly [boolean, StoredEntry] =>
              Option.isSome(cur.entry.answer) && cur.entry.answer.value === ans
                ? [true, { entry: { ...cur.entry, answer: Option.none() } }]
                : [false, cur],
            )
            if (evicted) return Option.none<Answer<A, E>>()
            continue
          }
          // Withhold cached open presentation while any durable authority writer (background
          // `beforeAdmit` OR foreground `syncStartOverForAuthorize` / `syncVaultStartOver`) is
          // actively mutating SQLite.
          const authAfter = options.readAuthorityEpoch?.()
          if (inFlightBeforeAdmitCount > 0 || (authAfter !== undefined && authAfter.inFlight > 0)) {
            return Option.none<Answer<A, E>>()
          }
          // Re-check live Ref, local writer generation, and shared durable authority epoch: if a
          // newer observation replaced `kept.entry.answer` OR any authority writer ran and exited
          // while `revalidateCached` was awaiting SQLite, retry against live durable & cache state!
          const live = yield* Ref.get(kept)
          if (
            Option.isNone(live.entry.answer) ||
            live.entry.answer.value !== ans ||
            beforeAdmitGen !== genBefore ||
            (authAfter !== undefined && authAfter.gen !== authGenBefore)
          ) {
            continue
          }
        } else if (
          Result.isFailure(ans.result) &&
          stored.retirement !== undefined &&
          options?.revalidateRetirement !== undefined
        ) {
          const ret = stored.retirement
          const head = ret.chain[0]
          const retVerBefore = chainTrackerVersion(ret)
          const authGenBefore = options.readAuthorityEpoch?.().gen ?? 0
          const activeSnaps = yield* overlappingPollWriterSnaps(stored.entry.endSeq)
          const headSnaps = mergeUniqueSnaps(nodePreWriterSnapsOf(head), activeSnaps)
          const status: RetirementValidation<P> =
            head !== undefined
              ? yield* options.revalidateRetirement(
                  head.value,
                  head.permission,
                  headSnaps,
                  () => head.preWriteTracker?.snapshots(),
                )
              : { _tag: "invalid" }
          if (options.onAfterRevalidate !== undefined) {
            yield* options.onAfterRevalidate
          }
          if (status._tag === "indeterminate") {
            // Preserve stored restriction history and recovery barrier while durable authority is unreadable;
            // withhold presentation without mutating `kept`.
            return Option.none<Answer<A, E>>()
          }
          if (status._tag === "invalid") {
            if (!evidenceStableForUnwind(ret, retVerBefore, authGenBefore)) {
              const authNow = options.readAuthorityEpoch?.()
              if (authNow !== undefined && authNow.inFlight > 0) {
                return Option.none<Answer<A, E>>()
              }
              continue
            }
            const fallback = yield* resolveValidRetirementFallback(
              ret,
              activeSnaps.length > 0 ? activeSnaps : undefined,
            )
            if (fallback._tag === "indeterminate") {
              return Option.none<Answer<A, E>>()
            }
            if (!evidenceStableForUnwind(ret, retVerBefore, authGenBefore)) {
              const authNow = options.readAuthorityEpoch?.()
              if (authNow !== undefined && authNow.inFlight > 0) {
                return Option.none<Answer<A, E>>()
              }
              continue
            }
            const evicted = yield* modifyKept((cur): readonly [boolean, StoredEntry] =>
              cur.retirement === ret && evidenceStableForUnwind(ret, retVerBefore, authGenBefore)
                ? [true, fallback.stored]
                : [false, cur],
            )
            if (evicted && fallback.stored.retirement === undefined) return Option.none<Answer<A, E>>()
            continue
          }
          const upgradeEntry = options.upgradeIndeterminateEntry
          if (status.upgradedPermission !== undefined && head !== undefined && upgradeEntry !== undefined) {
            const upgradedPerm = status.upgradedPermission
            const upgradedAnswer = yield* modifyKept(
              (cur): readonly [Option.Option<Answer<A, E>> | null, StoredEntry] => {
                if (cur.retirement !== ret) return [null, cur]
                const upgradedEntry = upgradeEntry(cur.entry, head.value, upgradedPerm)
                const upgradedNode: RetirementNode = {
                  key: options.retirementKey?.(head.value, upgradedPerm),
                  value: head.value,
                  permission: upgradedPerm,
                  entry: upgradedEntry,
                }
                return [
                  upgradedEntry.answer,
                  {
                    entry: upgradedEntry,
                    retirement: {
                      basePrevEntry: ret.basePrevEntry,
                      chain: [upgradedNode, ...ret.chain.slice(1)],
                    },
                  },
                ]
              },
            )
            if (upgradedAnswer === null) continue
            return upgradedAnswer
          }
          const live = yield* Ref.get(kept)
          if (Option.isNone(live.entry.answer) || live.entry.answer.value !== ans) {
            continue
          }
        }
        return entry.answer
      }
    })
    const runFresh = <R = never, E2 = never>(
      beforeAdmit?: (value: A) => Effect.Effect<void, E2, R>,
    ): Effect.Effect<Result.Result<A, E>, E2, R> =>
      Effect.gen(function* () {
        const outerStartSeq = allocateVaultStateReadSeq()
        const preWriteTracker = options?.openPreWriteTracker?.(outerStartSeq)
        const deferredCloseCandidates: Array<PreWriteTrackerHandle> = []
        if (preWriteTracker !== undefined) deferredCloseCandidates.push(preWriteTracker)
        let activeTentativeToken: TentativeToken | undefined
        let activeTentativeValue: A | undefined
        let activeTentativeOutput: Result.Result<A, E> | undefined
        let activeTentativeAt = 0
        let activeTentativeEndSeq = 0
        let tentativeFinalized = false
        const buildPromotedRestrictedStored = (
          cur: StoredEntry,
          tok: TentativeToken,
          val: A,
          atMs: number,
          output: Result.Result<A, E>,
          postSnaps: ReadonlyArray<S>,
        ): StoredEntry => {
          const promotedPerm = options?.promotedRestrictionPermissionFor?.(tok.prevEntry.meta, val)
          const isStillIndet = options?.isIndeterminateRetirement?.(promotedPerm) === true
          const key = options?.retirementKey?.(val, promotedPerm)
          const baseRet = tok.prevRetirement
          const existingMatch =
            key !== undefined ? baseRet?.chain.find((existing) => existing.key === key) : undefined
          const nodeSnaps = isStillIndet ? mergeUniqueSnaps(nodePreWriterSnapsOf(existingMatch), postSnaps) : undefined
          const withheldAnswer: Option.Option<Answer<A, E>> =
            options?.onRejectedEmpty !== undefined
              ? Option.some({ at: atMs, result: options.onRejectedEmpty(output) })
              : Option.none()
          const withheldEntry: CachedEntry<A, E, M> = {
            ...cur.entry,
            answer: withheldAnswer,
          }
          const node: RetirementNode = {
            key,
            value: val,
            permission: promotedPerm,
            entry: withheldEntry,
            ...(nodeSnaps === undefined ? {} : { preWriterSnaps: nodeSnaps }),
            ...(isStillIndet && preWriteTracker !== undefined ? { preWriteTracker } : {}),
          }
          const nextRet: RetirementHistory =
            baseRet !== undefined
              ? {
                  basePrevEntry: baseRet.basePrevEntry,
                  chain: [
                    node,
                    ...(key !== undefined
                      ? baseRet.chain.filter((existing) => existing.key !== key)
                      : baseRet.chain),
                  ],
                }
              : {
                  basePrevEntry: tok.prevEntry,
                  chain: [node],
                }
          return { entry: withheldEntry, retirement: nextRet }
        }
        const restoreTentativeIfUnfinalized: Effect.Effect<void> = Effect.suspend(() => {
          const tok = activeTentativeToken
          if (tok === undefined || tentativeFinalized) return Effect.void
          tentativeFinalized = true
          if (tok.isRestricted && activeTentativeValue !== undefined && activeTentativeOutput !== undefined) {
            const val = activeTentativeValue
            const out = activeTentativeOutput
            const atMs = activeTentativeAt
            const eSeq = activeTentativeEndSeq
            return Effect.gen(function* () {
              const postSnaps = yield* overlappingPollWriterSnaps(eSeq)
              yield* modifyKept((cur): readonly [void, StoredEntry] => {
                if (cur.tentative?.id !== tok.id) return [undefined, cur]
                return [undefined, buildPromotedRestrictedStored(cur, cur.tentative, val, atMs, out, postSnaps)]
              })
            })
          }
          return modifyKept((cur): readonly [void, StoredEntry] => {
            if (cur.tentative?.id !== tok.id) return [undefined, cur]
            const restoredEntry = cur.tentative.prevEntry
            const restoredRet = cur.tentative.prevRetirement
            const restored: StoredEntry =
              restoredRet !== undefined
                ? { entry: { ...restoredEntry, answer: Option.none() }, retirement: restoredRet }
                : { entry: { ...restoredEntry, answer: Option.none() } }
            return [undefined, restored]
          })
        })
        return yield* Effect.gen(function* () {
        const raw = yield* Effect.result(read)
        const outerEndSeq = allocateVaultStateReadSeq()
        const result =
          Result.isSuccess(raw) && options?.tagRead !== undefined
            ? Result.succeed(options.tagRead(raw.success, outerStartSeq, outerEndSeq))
            : raw
        const taggedWindow =
          Result.isSuccess(result) && options?.readWindow !== undefined
            ? options.readWindow(result.success)
            : undefined
        const startSeq = taggedWindow?.startSeq ?? outerStartSeq
        const endSeq = taggedWindow?.endSeq ?? outerEndSeq
        preWriteTracker?.setWindow(startSeq, endSeq)
        // Capture durable authority BEFORE `beforeAdmit` runs AND resolve any already-pending
        // indeterminate-binding retirement. If durable authority is unreadable right before
        // `beforeAdmit`: fail closed without running the writer for active replies (while letting
        // a state-absent restriction still proceed to be recorded provisionally). Registering
        // `preWriterSnap` in `activeWriters` — and stamping it onto any overlapping unresolved
        // `RetirementNode` before unregistering (even on fiber interruption or indeterminate
        // post-writer revalidation) — binds the pre-write evidence to the pending restriction's
        // lifetime rather than the polling fiber's lifetime.
        let preWriterSnap: S | undefined
        let runBeforeAdmit = Result.isSuccess(result) && beforeAdmit !== undefined
        if (runBeforeAdmit && Result.isSuccess(result)) {
          if (options?.capturePreWriterSnapshot !== undefined) {
            const captured = yield* options.capturePreWriterSnapshot()
            if (captured === "indeterminate") {
              if (options.isStateAbsentRestriction?.(result.success) === true) {
                runBeforeAdmit = false
              } else {
                return options.onRejectedEmpty !== undefined ? options.onRejectedEmpty(result) : result
              }
            } else if (Option.isSome(captured)) {
              preWriterSnap = captured.value
            }
          }
          if (
            runBeforeAdmit &&
            options?.revalidateRetirement !== undefined &&
            options.isIndeterminateRetirement !== undefined
          ) {
            const preAdmitStored = yield* Ref.get(kept)
            const preAdmitRet = preAdmitStored.retirement
            const preAdmitHead = preAdmitRet?.chain[0]
            if (
              preAdmitRet !== undefined &&
              preAdmitHead !== undefined &&
              options.isIndeterminateRetirement(preAdmitHead.permission)
            ) {
              const preVerBefore = chainTrackerVersion(preAdmitRet)
              const preAuthGenBefore = options.readAuthorityEpoch?.().gen ?? 0
              const preSnaps = yield* overlappingPollWriterSnaps(preAdmitStored.entry.endSeq)
              const combinedPreSnaps = mergeUniqueSnaps(
                nodePreWriterSnapsOf(preAdmitHead),
                preWriterSnap !== undefined ? [preWriterSnap, ...preSnaps] : preSnaps,
              )
              const preAdmitStatus = yield* options.revalidateRetirement(
                preAdmitHead.value,
                preAdmitHead.permission,
                combinedPreSnaps,
                () => preAdmitHead.preWriteTracker?.snapshots(),
              )
              if (preAdmitStatus._tag === "indeterminate") {
                if (options.isStateAbsentRestriction?.(result.success) === true) {
                  runBeforeAdmit = false
                } else {
                  return options.onRejectedEmpty !== undefined ? options.onRejectedEmpty(result) : result
                }
              } else if (preAdmitStatus._tag === "invalid") {
                if (evidenceStableForUnwind(preAdmitRet, preVerBefore, preAuthGenBefore)) {
                  const fallback = yield* resolveValidRetirementFallback(
                    preAdmitRet,
                    preWriterSnap !== undefined ? [preWriterSnap, ...preSnaps] : preSnaps,
                  )
                  if (
                    fallback._tag === "resolved" &&
                    evidenceStableForUnwind(preAdmitRet, preVerBefore, preAuthGenBefore)
                  ) {
                    yield* modifyKept((cur): readonly [void, StoredEntry] =>
                      cur.retirement === preAdmitRet &&
                      evidenceStableForUnwind(preAdmitRet, preVerBefore, preAuthGenBefore)
                        ? [undefined, fallback.stored]
                        : [undefined, cur],
                    )
                  }
                }
              } else if (
                preAdmitStatus._tag === "valid" &&
                preAdmitStatus.upgradedPermission !== undefined &&
                options.upgradeIndeterminateEntry !== undefined
              ) {
                const upgradeEntry = options.upgradeIndeterminateEntry
                const upgradedPerm = preAdmitStatus.upgradedPermission
                yield* modifyKept((cur): readonly [void, StoredEntry] => {
                  if (cur.retirement !== preAdmitRet) return [undefined, cur]
                  const upgradedEntry = upgradeEntry(cur.entry, preAdmitHead.value, upgradedPerm)
                  const upgradedNode: RetirementNode = {
                    key: options.retirementKey?.(preAdmitHead.value, upgradedPerm),
                    value: preAdmitHead.value,
                    permission: upgradedPerm,
                    entry: upgradedEntry,
                  }
                  return [
                    undefined,
                    {
                      entry: upgradedEntry,
                      retirement: {
                        basePrevEntry: preAdmitRet.basePrevEntry,
                        chain: [upgradedNode, ...preAdmitRet.chain.slice(1)],
                      },
                    },
                  ]
                })
              }
            }
          }
        }
        const registeredWriterId =
          runBeforeAdmit && preWriterSnap !== undefined ? ++nextWriterId : undefined
        if (registeredWriterId !== undefined && preWriterSnap !== undefined) {
          const snapToRegister = preWriterSnap
          yield* Ref.update(activeWriters, (list) => [
            ...list,
            { id: registeredWriterId, startSeq, snap: snapToRegister },
          ])
        }
        let writerUnregistered = false
        const unregisterWriter =
          registeredWriterId !== undefined && preWriterSnap !== undefined
            ? (() => {
                const snapToKeep = preWriterSnap
                return Effect.gen(function* () {
                  if (writerUnregistered) return
                  writerUnregistered = true
                  // Stamp this writer's pre-write durable snapshot onto any still-unresolved
                  // indeterminate `RetirementNode` that overlapped this writer before removing it
                  // from `activeWriters`, so post-commit interruption or indeterminate post-writer
                  // revalidation never strands a pending restriction against the advanced floor.
                  yield* Ref.update(kept, (cur): StoredEntry => {
                    if (options?.isIndeterminateRetirement === undefined) return cur
                    const isIndet = options.isIndeterminateRetirement
                    const stampHistory = (ret: RetirementHistory): RetirementHistory | undefined => {
                      let changed = false
                      const nextChain = ret.chain.map((node) => {
                        if (!isIndet(node.permission) || node.entry.endSeq < startSeq) return node
                        const merged = mergeUniqueSnaps(node.preWriterSnaps, [snapToKeep])
                        if (
                          merged !== undefined &&
                          node.preWriterSnaps !== undefined &&
                          merged.length === node.preWriterSnaps.length &&
                          merged.every((m, idx) => m === node.preWriterSnaps?.[idx])
                        ) {
                          return node
                        }
                        changed = true
                        return {
                          ...node,
                          ...(merged === undefined ? {} : { preWriterSnaps: merged }),
                        }
                      })
                      return changed ? { basePrevEntry: ret.basePrevEntry, chain: nextChain } : undefined
                    }
                    if (cur.retirement !== undefined) {
                      const stamped = stampHistory(cur.retirement)
                      if (stamped === undefined) return cur
                      return {
                        ...cur,
                        retirement: stamped,
                      }
                    }
                    if (cur.tentative?.prevRetirement !== undefined) {
                      const stamped = stampHistory(cur.tentative.prevRetirement)
                      if (stamped === undefined) return cur
                      return {
                        ...cur,
                        tentative: {
                          ...cur.tentative,
                          prevRetirement: stamped,
                        },
                      }
                    }
                    return cur
                  })
                  yield* Ref.update(activeWriters, (list) => list.filter((w) => w.id !== registeredWriterId))
                })
              })()
            : Effect.void
        return yield* Effect.gen(function* () {
          if (runBeforeAdmit && Result.isSuccess(result) && beforeAdmit !== undefined) {
            inFlightBeforeAdmitCount += 1
            beforeAdmitGen += 1
            yield* beforeAdmit(result.success).pipe(
              Effect.ensuring(
                Effect.sync(() => {
                  inFlightBeforeAdmitCount -= 1
                  beforeAdmitGen += 1
                }),
              ),
            )
          }
          const at = yield* Clock.currentTimeMillis
          const incoming: IncomingEntry<A, E> = { startSeq, endSeq, at, result }
          let preStored = yield* Ref.get(kept)
          // Evict any stale retirement entry (or upgrade an indeterminate-binding restriction once
          // durable authority becomes readable) before evaluating `checkPermission` / `Ref.modify` so an
          // unverified retired-Vault guard cannot block a concurrent read of an adopted successor Vault
          // and a confirmed restriction enforces its bound floors & recovery barrier.
          for (let revalAttempt = 0; revalAttempt < 3; revalAttempt += 1) {
            if (preStored.retirement === undefined || options?.revalidateRetirement === undefined) break
            const ret = preStored.retirement
            const head = ret.chain[0]
            const retVerBefore = chainTrackerVersion(ret)
            const authGenBefore = options.readAuthorityEpoch?.().gen ?? 0
            const activeSnaps = yield* overlappingPollWriterSnaps(preStored.entry.endSeq)
            const headSnaps = mergeUniqueSnaps(nodePreWriterSnapsOf(head), activeSnaps)
            const status: RetirementValidation<P> =
              head !== undefined
                ? yield* options.revalidateRetirement(
                    head.value,
                    head.permission,
                    headSnaps,
                    () => head.preWriteTracker?.snapshots(),
                  )
                : { _tag: "invalid" }
            if (status._tag === "invalid") {
              if (!evidenceStableForUnwind(ret, retVerBefore, authGenBefore)) {
                preStored = yield* Ref.get(kept)
                continue
              }
              const fallback = yield* resolveValidRetirementFallback(
                ret,
                activeSnaps.length > 0 ? activeSnaps : undefined,
              )
              if (fallback._tag === "resolved") {
                if (!evidenceStableForUnwind(ret, retVerBefore, authGenBefore)) {
                  preStored = yield* Ref.get(kept)
                  continue
                }
                yield* modifyKept((cur): readonly [void, StoredEntry] =>
                  cur.retirement === ret && evidenceStableForUnwind(ret, retVerBefore, authGenBefore)
                    ? [undefined, fallback.stored]
                    : [undefined, cur],
                )
                preStored = yield* Ref.get(kept)
              }
              break
            }
            if (
              status._tag === "valid" &&
              status.upgradedPermission !== undefined &&
              head !== undefined &&
              options.upgradeIndeterminateEntry !== undefined
            ) {
              const upgradeEntry = options.upgradeIndeterminateEntry
              const upgradedPerm = status.upgradedPermission
              yield* modifyKept((cur): readonly [void, StoredEntry] => {
                if (cur.retirement !== ret) return [undefined, cur]
                const upgradedEntry = upgradeEntry(cur.entry, head.value, upgradedPerm)
                const upgradedNode: RetirementNode = {
                  key: options.retirementKey?.(head.value, upgradedPerm),
                  value: head.value,
                  permission: upgradedPerm,
                  entry: upgradedEntry,
                }
                return [
                  undefined,
                  {
                    entry: upgradedEntry,
                    retirement: {
                      basePrevEntry: ret.basePrevEntry,
                      chain: [upgradedNode, ...ret.chain.slice(1)],
                    },
                  },
                ]
              })
              preStored = yield* Ref.get(kept)
            }
            break
          }
          // Transfer any remaining pre-writer evidence to unresolved nodes and unregister this writer.
          yield* unregisterWriter
          const preSnap =
            preStored.tentative !== undefined && !preStored.tentative.isRestricted
              ? preStored.tentative.prevEntry
              : preStored.entry
          let permission =
            Result.isSuccess(result) && options?.checkPermission !== undefined
              ? yield* options.checkPermission(preSnap.meta, result.success)
              : undefined
          if (options?.onAfterPermissionCheck !== undefined) {
            yield* options.onAfterPermissionCheck
          }
          // Re-check durable authority for retirements BEFORE modifying `kept` so a retirement whose
          // authority was verified to have changed while awaiting permission never touches the cache.
          // When revalidation is `"indeterminate"` (transient SQL/decode or corrupt durable identity),
          // do NOT discard the already-permitted fence or fall back to a warm open `latest`; proceed
          // to store the fence observation and recovery barrier in `kept` so it stays fail-closed
          // until durable authority confirms or disproves it.
          if (
            options?.returnAdmittedOnly === true &&
            Result.isSuccess(result) &&
            options.isRetirement?.(permission) === true &&
            options.revalidateRetirement !== undefined
          ) {
            let preCommitStatus: RetirementValidation<P> = { _tag: "indeterminate" }
            for (let preAttempt = 0; preAttempt < 3; preAttempt += 1) {
              const trkVerBefore = preWriteTracker?.version() ?? 0
              const preAuthGenBefore = options.readAuthorityEpoch?.().gen ?? 0
              const pollSnaps = yield* overlappingPollWriterSnaps(endSeq)
              const preCommitSnaps = mergeUniqueSnaps(pollSnaps, preWriteTracker?.snapshots())
              preCommitStatus = yield* options.revalidateRetirement(
                result.success,
                permission,
                preCommitSnaps,
                () => preWriteTracker?.snapshots(),
              )
              if (preCommitStatus._tag === "invalid") {
                const authNow = options.readAuthorityEpoch?.()
                const changed =
                  (preWriteTracker?.version() ?? 0) !== trkVerBefore ||
                  (authNow !== undefined && (authNow.inFlight > 0 || authNow.gen !== preAuthGenBefore))
                if (changed) {
                  preCommitStatus = { _tag: "indeterminate" }
                  continue
                }
              }
              break
            }
            if (preCommitStatus._tag === "invalid") {
              const liveLatest = yield* latest
              return Option.isSome(liveLatest)
                ? liveLatest.value.result
                : options.onRejectedEmpty !== undefined
                  ? options.onRejectedEmpty(result)
                  : result
            }
            if (preCommitStatus._tag === "valid" && preCommitStatus.upgradedPermission !== undefined) {
              permission = preCommitStatus.upgradedPermission
            }
          }
          const isIndeterminateForInsert =
            Result.isSuccess(result) && options?.isIndeterminateRetirement?.(permission) === true
          const activeSnapsForInsert = isIndeterminateForInsert
            ? yield* overlappingPollWriterSnaps(endSeq)
            : undefined
          // Update cached sequence, answer, and revision guard in one atomic Ref transition.
          // Do NOT eagerly close trackers removed from `cur.retirement`: post-validation may
          // roll back and restore `step.prevRetirement`, whose trackers must stay live until
          // `runFresh` exits and `closeDetachedTrackers` confirms they are no longer in `kept`.
          type ModifyStep =
            | {
                readonly accepted: true
                readonly output: Result.Result<A, E>
                readonly insertedAnswer: Option.Option<Answer<A, E>>
                readonly insertedRetirement: StoredEntry["retirement"]
                readonly tentativeToken: TentativeToken | undefined
                readonly removedTrackers: ReadonlyArray<PreWriteTrackerHandle>
                readonly prevEntry: CachedEntry<A, E, M>
                readonly prevRetirement: StoredEntry["retirement"]
              }
            | { readonly accepted: false; readonly withheldDueToTentative?: boolean }
          const step = yield* Ref.modify(kept, (cur): readonly [ModifyStep, StoredEntry] => {
            // Never let a concurrent transport failure overwrite an unvalidated tentative entry,
            // promote its unrestricted metadata, or strip its rollback token & tracker ownership.
            if (Result.isFailure(result) && cur.tentative !== undefined) {
              return [{ accepted: false, withheldDueToTentative: true }, cur]
            }
            const committedPrevEntry = cur.tentative?.prevEntry ?? cur.entry
            const committedPrevRetirement = cur.tentative !== undefined ? cur.tentative.prevRetirement : cur.retirement
            // For tentative open answers, evaluate concurrent updates against the committed baseline
            // so unvalidated open metadata can never leak or strand rollback. For admitted pending
            // identified restrictions (`fenced` / `reset_pending`), evaluate against `cur.entry` so
            // overlapping equal-counter active reads cannot displace the pending restriction before
            // post-validation while newer valid restrictions and verified authority changes still can.
            const evalPrev =
              cur.tentative !== undefined && !cur.tentative.isRestricted ? committedPrevEntry : cur.entry
            const evalRetirement = committedPrevRetirement
            const nextEntry =
              options?.updateEntry !== undefined
                ? options.updateEntry(evalPrev, incoming, permission)
                : Option.isNone(evalPrev.answer) || incoming.startSeq >= evalPrev.startSeq
                  ? { startSeq: incoming.startSeq, endSeq: incoming.endSeq, answer: Option.some({ at, result }), meta: evalPrev.meta }
                  : evalPrev
            if (nextEntry !== evalPrev) {
              const output = Option.isSome(nextEntry.answer) ? nextEntry.answer.value.result : result
              const isSynthesizedRetirement = Result.isSuccess(result) && Result.isFailure(output)
              let insertedRetirement: RetirementHistory | undefined
              if (isSynthesizedRetirement) {
                const key = options?.retirementKey?.(result.success, permission)
                const existingMatching =
                  key !== undefined ? evalRetirement?.chain.find((existing) => existing.key === key) : undefined
                const nodePreWriterSnaps = isIndeterminateForInsert
                  ? mergeUniqueSnaps(nodePreWriterSnapsOf(existingMatching), activeSnapsForInsert)
                  : undefined
                const promoteTracker = isIndeterminateForInsert && preWriteTracker !== undefined
                const node: RetirementNode = {
                  key,
                  value: result.success,
                  permission,
                  entry: nextEntry,
                  ...(nodePreWriterSnaps === undefined ? {} : { preWriterSnaps: nodePreWriterSnaps }),
                  ...(promoteTracker ? { preWriteTracker } : {}),
                }
                if (evalRetirement !== undefined) {
                  // Coalesce equivalent observations by `key` so repeated/alternating fenced polls
                  // keep O(1) bounded history while preserving distinct valid predecessors.
                  const dedupedTail =
                    key !== undefined
                      ? evalRetirement.chain.filter((existing) => existing.key !== key)
                      : evalRetirement.chain
                  insertedRetirement = {
                    basePrevEntry: evalRetirement.basePrevEntry,
                    chain: [node, ...dedupedTail],
                  }
                } else {
                  insertedRetirement = {
                    basePrevEntry: evalPrev,
                    chain: [node],
                  }
                }
              } else if (Result.isFailure(result)) {
                insertedRetirement = evalRetirement
              }
              const needsTentativeGuard =
                options?.returnAdmittedOnly === true &&
                Result.isSuccess(output) &&
                options.revalidateCached !== undefined
              const nextIsRestricted =
                Result.isSuccess(output) && options?.isRestrictedValue?.(output.success) === true
              const nextRollbackPrevEntry =
                cur.tentative !== undefined && cur.tentative.isRestricted && committedPrevRetirement === undefined
                  ? cur.entry
                  : committedPrevEntry
              const tentativeToken: TentativeToken | undefined = needsTentativeGuard
                ? {
                    id: {},
                    isRestricted: nextIsRestricted,
                    prevEntry: nextRollbackPrevEntry,
                    prevRetirement: evalRetirement,
                  }
                : undefined
              const nextStored: StoredEntry = {
                entry: nextEntry,
                ...(insertedRetirement === undefined ? {} : { retirement: insertedRetirement }),
                ...(tentativeToken === undefined ? {} : { tentative: tentativeToken }),
              }
              return [
                {
                  accepted: true,
                  output,
                  insertedAnswer: nextEntry.answer,
                  insertedRetirement: isSynthesizedRetirement ? insertedRetirement : undefined,
                  tentativeToken,
                  removedTrackers: collectRemovedTrackers(cur, nextStored),
                  prevEntry: nextRollbackPrevEntry,
                  prevRetirement: evalRetirement,
                },
                nextStored,
              ]
            }
            return [{ accepted: false }, cur]
          })
          if (step.accepted) {
            activeTentativeToken = step.tentativeToken
            if (step.tentativeToken !== undefined && Result.isSuccess(step.output)) {
              activeTentativeValue = step.output.success
              activeTentativeOutput = step.output
              activeTentativeAt = at
              activeTentativeEndSeq = endSeq
            }
            for (const rt of step.removedTrackers) {
              deferredCloseCandidates.push(rt)
            }
            emitRetirementStats({
              entry: { startSeq, endSeq, answer: step.insertedAnswer, meta: undefined },
              ...(step.insertedRetirement === undefined ? {} : { retirement: step.insertedRetirement }),
            })
            const makeRevalidateEffect = (): Effect.Effect<RetirementValidation<P>> | undefined => {
              if (options?.returnAdmittedOnly !== true) return undefined
              if (Result.isSuccess(step.output)) {
                if (
                  step.tentativeToken?.isRestricted === true &&
                  options.revalidateRestricted !== undefined
                ) {
                  const revalidateRestr = options.revalidateRestricted
                  const val = step.output.success
                  return Effect.gen(function* () {
                    const postSnaps = yield* overlappingPollWriterSnaps(endSeq)
                    const combined = mergeUniqueSnaps(postSnaps, preWriteTracker?.snapshots())
                    return yield* revalidateRestr(val, combined, () => preWriteTracker?.snapshots())
                  })
                }
                if (options.revalidateCached !== undefined) {
                  return Effect.map(options.revalidateCached(step.output.success), (ok): RetirementValidation<P> =>
                    ok ? { _tag: "valid" } : { _tag: "invalid" },
                  )
                }
              }
              if (
                Result.isSuccess(result) &&
                Result.isFailure(step.output) &&
                options.revalidateRetirement !== undefined
              ) {
                const revalidateRet = options.revalidateRetirement
                return Effect.gen(function* () {
                  const postSnaps = yield* overlappingPollWriterSnaps(endSeq)
                  const liveNow = yield* Ref.get(kept)
                  const liveHead =
                    step.insertedRetirement !== undefined && liveNow.retirement === step.insertedRetirement
                      ? liveNow.retirement.chain[0]
                      : undefined
                  const insertedHeadSnaps = mergeUniqueSnaps(
                    mergeUniqueSnaps(
                      nodePreWriterSnapsOf(step.insertedRetirement?.chain[0]),
                      nodePreWriterSnapsOf(liveHead),
                    ),
                    mergeUniqueSnaps(postSnaps, preWriteTracker?.snapshots()),
                  )
                  return yield* revalidateRet(
                    result.success,
                    permission,
                    insertedHeadSnaps,
                    () =>
                      mergeUniqueSnaps(
                        step.insertedRetirement?.chain[0]?.preWriteTracker?.snapshots(),
                        preWriteTracker?.snapshots(),
                      ),
                  )
                })
              }
              return undefined
            }
            const revalidateEffect = makeRevalidateEffect()
            if (revalidateEffect !== undefined) {
              if (options?.onBeforePostRevalidate !== undefined) {
                yield* options.onBeforePostRevalidate
              }
              let genBefore = beforeAdmitGen
              let authGenBefore = options?.readAuthorityEpoch?.().gen ?? 0
              let retVerBefore = chainTrackerVersion(step.insertedRetirement)
              let trkVerBefore = preWriteTracker?.version() ?? 0
              let status = yield* revalidateEffect
              if (options?.onAfterRevalidate !== undefined) {
                yield* options.onAfterRevalidate
              }
              const isPendingRestricted = step.tentativeToken?.isRestricted === true
              const evidenceUnstableForRestriction = (): boolean => {
                if (step.insertedRetirement !== undefined) {
                  return !evidenceStableForUnwind(step.insertedRetirement, retVerBefore, authGenBefore)
                }
                if (isPendingRestricted) {
                  const authNow = options?.readAuthorityEpoch?.()
                  return (
                    (preWriteTracker?.version() ?? 0) !== trkVerBefore ||
                    inFlightBeforeAdmitCount > 0 ||
                    beforeAdmitGen !== genBefore ||
                    (authNow !== undefined && (authNow.inFlight > 0 || authNow.gen !== authGenBefore))
                  )
                }
                return false
              }
              // If a concurrent foreground writer mutated the live tracker or durable authority epoch
              // while post-recheck returned `"invalid"` for a retirement or pending identified
              // restriction, re-validate against the updated evidence before permitting rollback/unwind!
              if (status._tag === "invalid" && evidenceUnstableForRestriction()) {
                for (let postRetry = 0; postRetry < 2; postRetry += 1) {
                  genBefore = beforeAdmitGen
                  authGenBefore = options?.readAuthorityEpoch?.().gen ?? 0
                  retVerBefore = chainTrackerVersion(step.insertedRetirement)
                  trkVerBefore = preWriteTracker?.version() ?? 0
                  status = yield* revalidateEffect
                  if (status._tag !== "invalid" || !evidenceUnstableForRestriction()) {
                    break
                  }
                }
                if (status._tag === "invalid" && evidenceUnstableForRestriction()) {
                  status = { _tag: "indeterminate" }
                }
              }
              if (status._tag === "indeterminate") {
                // Durable authority became transiently unreadable (or writer-unstable): preserve the
                // stored restriction & recovery barrier while withholding open presentation. For a
                // pending identified restriction, promote it into a committed provisional retirement
                // with its live tracker via `restoreTentativeIfUnfinalized`.
                if (isPendingRestricted) {
                  yield* restoreTentativeIfUnfinalized
                }
                return options?.onRejectedEmpty !== undefined ? options.onRejectedEmpty(step.output) : step.output
              }
              if (status._tag === "invalid") {
                const postSnapsForFallback = yield* overlappingPollWriterSnaps(endSeq)
                const retirementFallback =
                  step.insertedRetirement !== undefined
                    ? yield* resolveValidRetirementFallback(
                        step.insertedRetirement,
                        postSnapsForFallback.length > 0 ? postSnapsForFallback : undefined,
                      )
                    : undefined
                if (retirementFallback?._tag === "indeterminate") {
                  return options?.onRejectedEmpty !== undefined ? options.onRejectedEmpty(step.output) : step.output
                }
                if (
                  step.insertedRetirement !== undefined &&
                  !evidenceStableForUnwind(step.insertedRetirement, retVerBefore, authGenBefore)
                ) {
                  return options?.onRejectedEmpty !== undefined ? options.onRejectedEmpty(step.output) : step.output
                }
                const resolvedRetirement =
                  retirementFallback !== undefined && retirementFallback._tag === "resolved"
                    ? retirementFallback.stored
                    : undefined
                const rolledBack = yield* modifyKept((cur): readonly [boolean, StoredEntry] => {
                  // For synthesized retirements, match ONLY on `cur.retirement === step.insertedRetirement`
                  // AND unchanged tracker/authority evidence; for tentative open/identified inserts, match
                  // on `cur.tentative?.id === step.tentativeToken.id` so concurrent callers never strand rollback.
                  const matchesThisInsert =
                    step.insertedRetirement !== undefined
                      ? cur.retirement === step.insertedRetirement &&
                        evidenceStableForUnwind(step.insertedRetirement, retVerBefore, authGenBefore)
                      : step.tentativeToken !== undefined
                        ? cur.tentative?.id === step.tentativeToken.id
                        : Option.isSome(cur.entry.answer) &&
                          Option.isSome(step.insertedAnswer) &&
                          cur.entry.answer.value === step.insertedAnswer.value
                  if (!matchesThisInsert) return [false, cur]
                  if (resolvedRetirement !== undefined) {
                    return [true, resolvedRetirement]
                  }
                  const restoreEntry = cur.tentative?.prevEntry ?? step.prevEntry
                  const restoreRetirement = cur.tentative !== undefined ? cur.tentative.prevRetirement : step.prevRetirement
                  const restored: StoredEntry =
                    restoreRetirement !== undefined
                      ? { entry: { ...restoreEntry, answer: Option.none() }, retirement: restoreRetirement }
                      : { entry: { ...restoreEntry, answer: Option.none() } }
                  return [true, restored]
                })
                tentativeFinalized = true
                if (rolledBack) {
                  if (resolvedRetirement !== undefined && Option.isSome(resolvedRetirement.entry.answer)) {
                    return resolvedRetirement.entry.answer.value.result
                  }
                  return options?.onRejectedEmpty !== undefined ? options.onRejectedEmpty(step.output) : step.output
                }
                const liveLatest = yield* latest
                return Option.isSome(liveLatest)
                  ? liveLatest.value.result
                  : options?.onRejectedEmpty !== undefined
                    ? options.onRejectedEmpty(step.output)
                    : step.output
              }
              if (
                status.upgradedPermission !== undefined &&
                step.insertedRetirement !== undefined &&
                options?.upgradeIndeterminateEntry !== undefined
              ) {
                const upgradeEntry = options.upgradeIndeterminateEntry
                const upgradedPerm = status.upgradedPermission
                const insertedRet = step.insertedRetirement
                const insertedHead = insertedRet.chain[0]
                if (insertedHead !== undefined) {
                  yield* modifyKept((cur): readonly [void, StoredEntry] => {
                    if (cur.retirement !== insertedRet) return [undefined, cur]
                    const upgradedEntry = upgradeEntry(cur.entry, insertedHead.value, upgradedPerm)
                    const upgradedNode: RetirementNode = {
                      key: options.retirementKey?.(insertedHead.value, upgradedPerm),
                      value: insertedHead.value,
                      permission: upgradedPerm,
                      entry: upgradedEntry,
                    }
                    return [
                      undefined,
                      {
                        entry: upgradedEntry,
                        retirement: {
                          basePrevEntry: insertedRet.basePrevEntry,
                          chain: [upgradedNode, ...insertedRet.chain.slice(1)],
                        },
                      },
                    ]
                  })
                }
              }
              // Confirm `kept.entry.answer` is still the exact observation we accepted AND no
              // durable authority writer (background `beforeAdmit` OR foreground
              // `syncStartOverForAuthorize` / `GateFence`) is in flight or ran during revalidation;
              // if a newer accepted observation or authority mutation intervened, delegate to `latest`!
              const live = yield* Ref.get(kept)
              const authAfter = options?.readAuthorityEpoch?.()
              const displacedOrWriterIntervened =
                Option.isNone(live.entry.answer) ||
                Option.isNone(step.insertedAnswer) ||
                live.entry.answer.value !== step.insertedAnswer.value ||
                (Result.isSuccess(step.output) &&
                  (inFlightBeforeAdmitCount > 0 ||
                    beforeAdmitGen !== genBefore ||
                    (authAfter !== undefined && (authAfter.inFlight > 0 || authAfter.gen !== authGenBefore))))
              if (displacedOrWriterIntervened) {
                yield* restoreTentativeIfUnfinalized
                const liveLatest = yield* latest
                return Option.isSome(liveLatest)
                  ? liveLatest.value.result
                  : options?.onRejectedEmpty !== undefined
                    ? options.onRejectedEmpty(step.output)
                    : step.output
              }
              if (step.tentativeToken !== undefined) {
                const tok = step.tentativeToken
                const postSnapsForCommit = tok.isRestricted ? yield* overlappingPollWriterSnaps(endSeq) : []
                const commitOutcome = yield* modifyKept(
                  (cur): readonly ["committed" | "writer_intervened" | "displaced", StoredEntry] => {
                    if (cur.tentative?.id !== tok.id) return ["displaced", cur]
                    const authNow = options?.readAuthorityEpoch?.()
                    const writerRan =
                      inFlightBeforeAdmitCount > 0 ||
                      beforeAdmitGen !== genBefore ||
                      (authNow !== undefined && (authNow.inFlight > 0 || authNow.gen !== authGenBefore))
                    if (writerRan) {
                      if (cur.tentative.isRestricted && Result.isSuccess(step.output)) {
                        return [
                          "writer_intervened",
                          buildPromotedRestrictedStored(
                            cur,
                            cur.tentative,
                            step.output.success,
                            at,
                            step.output,
                            postSnapsForCommit,
                          ),
                        ]
                      }
                      const restoredEntry = cur.tentative.prevEntry
                      const restoredRet = cur.tentative.prevRetirement
                      const restored: StoredEntry =
                        restoredRet !== undefined
                          ? { entry: { ...restoredEntry, answer: Option.none() }, retirement: restoredRet }
                          : { entry: { ...restoredEntry, answer: Option.none() } }
                      return ["writer_intervened", restored]
                    }
                    const finalized: StoredEntry =
                      cur.retirement !== undefined
                        ? { entry: cur.entry, retirement: cur.retirement }
                        : { entry: cur.entry }
                    return ["committed", finalized]
                  },
                )
                tentativeFinalized = true
                if (commitOutcome !== "committed") {
                  const liveLatest = yield* latest
                  return Option.isSome(liveLatest)
                    ? liveLatest.value.result
                    : options?.onRejectedEmpty !== undefined
                      ? options.onRejectedEmpty(step.output)
                      : step.output
                }
              }
            }
            return step.output
          }
          if (options?.returnAdmittedOnly !== true) {
            return result
          }
          if (step.withheldDueToTentative === true) {
            return options.onRejectedEmpty !== undefined ? options.onRejectedEmpty(result) : result
          }
          const liveLatest = yield* latest
          return Option.isSome(liveLatest)
            ? liveLatest.value.result
            : options.onRejectedEmpty !== undefined
              ? options.onRejectedEmpty(result)
              : result
        }).pipe(Effect.ensuring(unregisterWriter))
        }).pipe(
          Effect.ensuring(restoreTentativeIfUnfinalized.pipe(Effect.andThen(closeDetachedTrackers(deferredCloseCandidates)))),
        )
      })
    const fresh: Effect.Effect<Result.Result<A, E>> = runFresh()
    const closeTrackers: Effect.Effect<void> = Ref.get(kept).pipe(
      Effect.tap((cur) =>
        Effect.sync(() => {
          for (const t of collectLiveTrackers(cur)) {
            t.close()
          }
        }),
      ),
      Effect.asVoid,
    )
    return {
      fresh,
      latest,
      poll: runFresh,
      closeTrackers,
    }
  })

export class ProxyReads extends Context.Service<
  ProxyReads,
  {
    readonly vaultState: CachedRead<VaultState, VaultStateUnavailable>
    /**
     * Reads `/v1/vault-state` for durable adoption pollers (`lockAlertPoller`, `syncWhileBlocked`),
     * runs `beforeAdmit` on a successful read so atomic start-over adoption / block projection can
     * commit into SQLite first, and then admits the read into the durable-authority-guarded cache.
     */
    readonly pollVaultState: <R = never, E = never>(
      beforeAdmit: (state: VaultState) => Effect.Effect<void, E, R>,
    ) => Effect.Effect<Result.Result<VaultState, VaultStateUnavailable>, E, R>
    readonly notices: CachedRead<ReadonlyArray<ProxyNotice>, NoticesUnavailable>
    readonly tokens: CachedRead<ReadonlyArray<TokenExpiry>, TokenExpiriesUnavailable>
    /** Since when the lock alerts count the proxy process out of reach, in milliseconds; `None` while they reach it. */
    readonly unreachableSince: Effect.Effect<Option.Option<number>>
    readonly setUnreachableSince: (since: Option.Option<number>) => Effect.Effect<void>
  }
>()("@scro/web/server/proxy-reads/ProxyReads") {
  static readonly makeLayer = (hooks?: {
    readonly onAfterPermissionCheck?: Effect.Effect<void>
    readonly onBeforePostRevalidate?: Effect.Effect<void>
    readonly onAfterRevalidate?: Effect.Effect<void>
    readonly onRetirementStats?: (stats: {
      readonly chainLength: number
      readonly maxNodePreWriterSnaps: number
      readonly totalNodePreWriterSnaps: number
    }) => void
  }) =>
    Layer.effect(
      ProxyReads,
      Effect.gen(function* () {
        const unreachable = yield* Ref.make(Option.none<number>())
        const sqlOpt = yield* Effect.serviceOption(SqlClient.SqlClient)
        const vaultState = yield* cachedRead<
          VaultState,
          VaultStateUnavailable,
          VaultStateRevGuard,
          VaultStateCachePermission,
          DurableAuthoritySnapshot
        >(
          (yield* ProxyVaultState).read,
          {
            tagRead: (state, startSeq, endSeq) =>
              vaultStateReadWindow(state) !== undefined ? state : tagVaultStateRead({ ...state }, startSeq, endSeq),
            readWindow: vaultStateReadWindow,
            checkPermission: (prevMeta, state) => checkDurableVaultStateCacheAdmission(sqlOpt, prevMeta, state),
            isRetirement: (permission) => permission?.retireAsUnavailable === true,
            isIndeterminateRetirement: (permission) => permission?.indeterminateDurableBinding === true,
            isStateAbsentRestriction: isWellFormedOutageRestriction,
            isRestrictedValue: (state) => state.enforcement_mode === "fenced" || state.enforcement_mode === "reset_pending",
            capturePreWriterSnapshot: () => capturePreWriterAuthoritySnapshot(sqlOpt),
            ...(hooks?.onAfterPermissionCheck === undefined ? {} : { onAfterPermissionCheck: hooks.onAfterPermissionCheck }),
            ...(hooks?.onBeforePostRevalidate === undefined ? {} : { onBeforePostRevalidate: hooks.onBeforePostRevalidate }),
            ...(hooks?.onAfterRevalidate === undefined ? {} : { onAfterRevalidate: hooks.onAfterRevalidate }),
            revalidateCached: (state) =>
              Effect.map(checkDurableVaultStateCacheAdmission(sqlOpt, undefined, state), (p) => p.allowed),
            revalidateRestricted: (state, preWriterSnaps, readLiveSnaps) =>
              revalidateVaultStateRetirement(
                sqlOpt,
                state,
                confirmedIdentifiedRestrictionPermission(state),
                preWriterSnaps,
                readLiveSnaps,
              ),
            promotedRestrictionPermissionFor: (prevMeta, state) =>
              confirmedIdentifiedRestrictionPermission(state, observedPrevVaultId(prevMeta)),
            revalidateRetirement: (state, permission, preWriterSnaps, readLiveSnaps) =>
              revalidateVaultStateRetirement(sqlOpt, state, permission, preWriterSnaps, readLiveSnaps),
            findFirstValidRetirement: (items, extraPreWriterSnaps) =>
              findFirstValidVaultStateRetirement(sqlOpt, items, extraPreWriterSnaps),
            upgradeIndeterminateEntry: upgradeIndeterminateVaultStateEntry,
            retirementKey: vaultStateRetirementKey,
            updateEntry: (prev, next, permission) =>
              updateVaultStateEntry(prev, next, permission ?? allowCachePermission),
            readAuthorityEpoch: () =>
              Option.isSome(sqlOpt) ? readDurableAuthorityEpoch(sqlOpt.value) : { inFlight: 0, gen: 0 },
            ...(Option.isSome(sqlOpt)
              ? { openPreWriteTracker: (sSeq: number) => openDurablePreWriteTracker(sqlOpt.value, sSeq) }
              : {}),
            snapAuthorityKey: durableSnapshotAuthorityKey,
            mergeSameAuthoritySnap: mergeLowerDurableAuthoritySnapshot,
            ...(hooks?.onRetirementStats === undefined ? {} : { onRetirementStats: hooks.onRetirementStats }),
            returnAdmittedOnly: true,
            onRejectedEmpty: () =>
              Result.fail(new VaultStateUnavailable({ detail: "vault state rejected by durable authority" })),
          },
        )
        yield* Effect.addFinalizer(() => vaultState.closeTrackers)
        const notices = yield* cachedRead((yield* ProxyNotices).read)
        const tokens = yield* cachedRead((yield* ProxyTokenExpiries).read)
        return ProxyReads.of({
          vaultState: { fresh: vaultState.fresh, latest: vaultState.latest },
          pollVaultState: vaultState.poll,
          notices: { fresh: notices.fresh, latest: notices.latest },
          tokens: { fresh: tokens.fresh, latest: tokens.latest },
          unreachableSince: Ref.get(unreachable),
          setUnreachableSince: (since) => Ref.set(unreachable, since),
        })
      }),
    )

  static readonly layer = ProxyReads.makeLayer()

  /** Over reads a test controls, each as its `layerFixed` takes it; a read left out fails. */
  static readonly layerFixed = (reads: {
    readonly vaultState?: () => Option.Option<VaultState>
    readonly notices?: () => Option.Option<ReadonlyArray<ProxyNotice>> | "locked"
    readonly tokens?: () => Option.Option<ReadonlyArray<TokenExpiry>>
  }) =>
    ProxyReads.layer.pipe(
      Layer.provide(
        Layer.mergeAll(
          ProxyVaultState.layerFixed(reads.vaultState ?? (() => Option.none())),
          ProxyNotices.layerFixed(reads.notices ?? (() => Option.none())),
          ProxyTokenExpiries.layerFixed(reads.tokens ?? (() => Option.none())),
        ),
      ),
    )
}

/** The offers and requests a notice read lists: a locked vault's `503` lists none, since a lock closes every one (seam §10). */
export const listedNotices = (result: Result.Result<ReadonlyArray<ProxyNotice>, NoticesUnavailable>): Option.Option<ReadonlyArray<ProxyNotice>> =>
  Result.isSuccess(result) ? Option.some(result.success) : result.failure.locked ? Option.some([]) : Option.none()

/** Internal pure admission, retirement, key, cache-update, and upgrade functions exposed for the `v2` explicit-state schedule check. */
export const _vaultStateCacheModelInternals = {
  resolveDurableRetirementAuthority,
  checkDurableVaultStateCacheAdmissionFromSnapshot,
  validateVaultStateRetirementForSnapshot,
  updateVaultStateEntry,
  upgradeIndeterminateVaultStateEntry,
  vaultStateRetirementKey,
  observedPrevVaultId,
  isWellFormedStateAbsentRestriction,
  isWellFormedOutageRestriction,
  indeterminateStateAbsentPermission,
  confirmedIdentifiedRestrictionPermission,
  allowCachePermission,
  denyCachePermission,
} as const

