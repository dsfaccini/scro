/**
 * The vault state read (`proxy/docs/seam.md` §7): the vault's state, since
 * when, the window's end and what locked it, read from `GET /v1/vault-state`
 * on the proxy process's fetch listener with the seam secret. The lock alerts
 * poll it (`notify/lock-alerts.ts`).
 */
import { Context, Duration, Effect, Layer, Option, Redacted, Schema, type SchemaAST } from "effect"
import { WebConfig } from "./config"
import { fetchListenerTarget, fetchProxySeam } from "./fetch-listener"
import { countUsage } from "./telemetry/usage"

/** RFC 3339 in UTC, in whole seconds, as the proxy process writes its times. */
export const UtcSeconds = Schema.String.check(
  Schema.isPattern(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/),
  Schema.makeFilter((text: string) => (Number.isFinite(Date.parse(text)) ? undefined : "not a time")),
)

/** What locked a locked vault: an unexpected start, a planned upgrade, `vault.setup`, a passkey, the VM, the window's end, or a failed write. */
export const LockedBy = Schema.Literals(["start", "upgrade", "setup", "passkey", "local", "window", "error"])
export type LockedBy = typeof LockedBy.Type

/** A count that only grows: `state.json`'s `state_seq` or the audit log's records. */
const Count = Schema.optionalKey(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)))

/**
 * The rollback witness (C281): `state_seq` and the audit log's record
 * count, which the lock alerts keep and check never go down.
 */
/**
 * A passkey change that waits the security delay (C289): what it does, the
 * names of the passkey it adds or removes and of the one that started it,
 * and when it can finish.
 */
export const SecurityChange = Schema.Struct({
  id: Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]{22}$/)),
  kind: Schema.Literals(["passkey.add", "passkey.remove", "passkey.recovery_enable", "passkey.recovery_disable"]),
  target_name: Schema.String,
  signer_name: Schema.String,
  started_at: UtcSeconds,
  earliest_finish_at: UtcSeconds,
})
export type SecurityChange = typeof SecurityChange.Type

/** A block in force: of a whole machine or cloud job, or of the run `instance_id` names when it is not empty. */
const VaultBlock = Schema.Struct({
  agent_id: Schema.String.check(Schema.isPattern(/^[a-z0-9][a-z0-9._-]{0,63}$/)),
  instance_id: Schema.String.check(Schema.isMaxLength(256)),
  started_at: UtcSeconds,
  ends_at: UtcSeconds,
})

const MAX_UINT64 = 18446744073709551615n

/** Canonical unsigned 64-bit decimal string (`"0"` or `[1-9][0-9]*` <= `2^64 - 1`). */
export const Uint64Decimal = Schema.String.check(
  Schema.isPattern(/^(0|[1-9][0-9]*)$/),
  Schema.makeFilter((text: string) => {
    try {
      const value = BigInt(text)
      return value >= 0n && value <= MAX_UINT64 ? undefined : "not a uint64"
    } catch {
      return "not a uint64"
    }
  }),
)

/** Parses a canonical uint64 decimal string into a `bigint`, or returns `undefined`. */
export const parseUint64Decimal = (text: string | undefined): bigint | undefined => {
  if (text === undefined || !/^(0|[1-9][0-9]*)$/.test(text)) return undefined
  try {
    const value = BigInt(text)
    return value >= 0n && value <= MAX_UINT64 ? value : undefined
  } catch {
    return undefined
  }
}

const VaultId = Schema.optionalKey(Schema.NullOr(Schema.String.check(Schema.isPattern(/^[0-9a-f]{64}$/))))

const witness = {
  state_seq: Count,
  audit_records: Count,
  vault_id: VaultId,
  security_changes: Schema.optionalKey(Schema.Array(SecurityChange)),
  build: Schema.optionalKey(Schema.String),
  started_at: Schema.optionalKey(UtcSeconds),
  blocks: Schema.optionalKey(Schema.Array(VaultBlock)),
  recent_blocks: Schema.optionalKey(Schema.Array(VaultBlock)),
  blocks_rev: Schema.optionalKey(Uint64Decimal),
  enforcement_mode: Schema.optionalKey(Schema.Literals(["uninitialized", "staged", "enforced", "reset_pending", "fenced"])),
  enforcement_generation: Schema.optionalKey(Schema.String.check(Schema.isPattern(/^(0|[1-9][0-9]*)$/))),
  global_signout_epoch: Schema.optionalKey(Schema.String.check(Schema.isPattern(/^[1-9][0-9]*$/))),
  fence_seq: Schema.optionalKey(Schema.String.check(Schema.isPattern(/^(0|[1-9][0-9]*)$/))),
}

/** The vault's state. A body whose members contradict its state does not decode. */
export const VaultState = Schema.Union([
  Schema.Struct({
    vault: Schema.Literal("uninitialized"),
    since: UtcSeconds,
    window_ends_at: Schema.Null,
    locked_by: Schema.Null,
    ...witness,
  }),
  Schema.Struct({
    vault: Schema.Literal("locked"),
    since: UtcSeconds,
    window_ends_at: Schema.Null,
    locked_by: LockedBy,
    upgrade_version: Schema.optionalKey(Schema.String),
    ...witness,
  }),
  Schema.Struct({ vault: Schema.Literal("unlocked"), since: UtcSeconds, window_ends_at: UtcSeconds, locked_by: Schema.Null, ...witness }),
])
export type VaultState = typeof VaultState.Type

const VaultStateJson = Schema.fromJsonString(VaultState)
const strict: SchemaAST.ParseOptions = { onExcessProperty: "error" }

/** The gate could not read the vault state. `detail` goes to the log only; it never holds the secret. */
export class VaultStateUnavailable extends Schema.TaggedError<VaultStateUnavailable>()("VaultStateUnavailable", {
  detail: Schema.String,
}) {}

/** Bound on one vault state read, from sending the request to the last byte of the answer. */
export const vaultStateReadTimeout = Duration.seconds(5)

/** Process-local request start/completion window for one vault-state read. */
export interface VaultStateReadWindow {
  readonly startSeq: number
  readonly endSeq: number
}

let nextVaultStateReadSeq = 0
const vaultStateReadWindows = new WeakMap<VaultState, VaultStateReadWindow>()

/** Allocates the next monotonic sequence point for a vault-state read start or completion in this process. */
export const allocateVaultStateReadSeq = (): number => ++nextVaultStateReadSeq

/**
 * Tags `state` with its process-local read window (`startSeq`, `endSeq`) without modifying
 * its wire properties. Two reads are strictly non-overlapping (the first completed before
 * the second started) iff `second.startSeq > first.endSeq`.
 */
export const tagVaultStateRead = (
  state: VaultState,
  startSeq: number,
  endSeq: number = startSeq,
): VaultState => {
  vaultStateReadWindows.set(state, { startSeq, endSeq: Math.max(startSeq, endSeq) })
  return state
}

/** Returns the read window tagged on `state`, if any. */
export const vaultStateReadWindow = (state: VaultState): VaultStateReadWindow | undefined =>
  vaultStateReadWindows.get(state)

/** Returns the initiation-order sequence tagged on `state`, if any. */
export const vaultStateReadSeq = (state: VaultState): number | undefined =>
  vaultStateReadWindows.get(state)?.startSeq

const parseSafeNonNegInt = (value: string | undefined): number | undefined => {
  if (value === undefined) return undefined
  const num = Number(value)
  return Number.isSafeInteger(num) && num >= 0 ? num : undefined
}

/**
 * Whether `state` is a valid established `blocks_rev`-versioned R21 VaultState
 * (`staged` at gen `"0"` with epoch >= 1, or `enforced` at gen >= 1 with epoch >= 1
 * and `fence_seq` >= 0), carrying a non-empty `vault_id`, an explicit `blocks` array,
 * and a canonical uint64 decimal `blocks_rev`.
 *
 * Explicitly excludes `uninitialized`, `fenced`, `reset_pending`, omitted `enforcement_mode`,
 * omitted `blocks`, and malformed generation/epoch/fence/revision fields.
 */
export const isValidEstablishedVersionedState = (state: VaultState): boolean => {
  if (state.blocks_rev === undefined || parseUint64Decimal(state.blocks_rev) === undefined) return false
  if (state.vault === "uninitialized") return false
  if (state.vault_id === undefined || state.vault_id === null || state.vault_id.length === 0) return false
  if (state.blocks === undefined) return false
  if (state.enforcement_mode === "staged") {
    const gen = parseSafeNonNegInt(state.enforcement_generation)
    const epoch = parseSafeNonNegInt(state.global_signout_epoch)
    return gen === 0 && epoch !== undefined && epoch >= 1
  }
  if (state.enforcement_mode === "enforced") {
    const gen = parseSafeNonNegInt(state.enforcement_generation)
    const epoch = parseSafeNonNegInt(state.global_signout_epoch)
    const fenceSeq = parseSafeNonNegInt(state.fence_seq)
    return (
      gen !== undefined &&
      gen >= 1 &&
      epoch !== undefined &&
      epoch >= 1 &&
      fenceSeq !== undefined &&
      fenceSeq >= 0
    )
  }
  return false
}

export class ProxyVaultState extends Context.Service<
  ProxyVaultState,
  {
    /** The vault's state now, or why it could not be read. */
    readonly read: Effect.Effect<VaultState, VaultStateUnavailable>
  }
>()("@scro/web/server/proxy-vault-state/ProxyVaultState") {
  /** Reads `SCRO_GATE_PROXY_FETCH_URL` with `SCRO_GATE_SEAM_SECRET`; without both, every read fails. */
  static readonly layer = Layer.effect(
    ProxyVaultState,
    Effect.gen(function* () {
      const config = yield* WebConfig
      if (config.brokerFetch === undefined || config.seamSecret === undefined) {
        return ProxyVaultState.of({
          read: Effect.fail(
            new VaultStateUnavailable({ detail: "SCRO_GATE_PROXY_FETCH_URL and SCRO_GATE_SEAM_SECRET are needed to read the vault state" }),
          ),
        })
      }
      const target = yield* fetchListenerTarget(config.brokerFetch, "/v1/vault-state").pipe(Effect.orDie)
      const secret = config.seamSecret
      const read = Effect.suspend(() => {
        const startSeq = allocateVaultStateReadSeq()
        return Effect.tryPromise({
          try: async (signal) => {
            const response = await fetchProxySeam(target, {
              headers: { authorization: `Bearer ${Redacted.value(secret)}` },
              redirect: "manual",
              signal,
            })
            return { status: response.status, text: await response.text() }
          },
          catch: (cause) =>
            new VaultStateUnavailable({ detail: `proxy process unreachable: ${cause instanceof Error ? cause.message : "unknown error"}` }),
        }).pipe(
          Effect.timeoutOrElse({
            duration: vaultStateReadTimeout,
            orElse: () => Effect.fail(new VaultStateUnavailable({ detail: "no vault state within 5 s" })),
          }),
          Effect.flatMap((reply) =>
            reply.status === 200
              ? Schema.decodeUnknownEffect(VaultStateJson, strict)(reply.text).pipe(
                  Effect.map((decoded) => tagVaultStateRead(decoded, startSeq, allocateVaultStateReadSeq())),
                  Effect.mapError(() => new VaultStateUnavailable({ detail: "the vault state does not decode" })),
                )
              : Effect.fail(new VaultStateUnavailable({ detail: `the vault state read answered ${reply.status}` })),
          ),
          Effect.tapError((error) => Effect.logWarning(`vault state read failed: ${error.detail}`).pipe(Effect.andThen(countUsage("seam_failures", "vault_state")))),
        )
      })
      return ProxyVaultState.of({ read })
    }),
  )

  /** A state a test controls: `current()` returns it, or `None` for a read that fails. */
  static readonly layerFixed = (current: () => Option.Option<VaultState>) =>
    Layer.succeed(
      ProxyVaultState,
      ProxyVaultState.of({
        read: Effect.suspend(() => {
          const startSeq = allocateVaultStateReadSeq()
          return Option.match(current(), {
            onNone: () => Effect.fail(new VaultStateUnavailable({ detail: "the test fails the vault state read" })),
            onSome: (state) => {
              const endSeq = allocateVaultStateReadSeq()
              return Effect.succeed(tagVaultStateRead({ ...state }, startSeq, endSeq))
            },
          })
        }),
      }),
    )
}
