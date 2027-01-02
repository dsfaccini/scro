import { randomInt } from "node:crypto"
import { defaultPrincipalId, effectivePrincipalId } from "@scro/core"
import { Clock, Context, Deferred, Duration, Effect, Layer, Option, Schema, Semaphore } from "effect"
import { SqlClient } from "effect/sql"
import {
  isNewerRelease,
  manifestToNotice,
  parseReleaseManifestText,
  parseStableSemver,
  type ReleaseManifest,
  releaseManifestUrl,
  UpdateDismissRequest,
  type UpdateNotice,
  UpdateSettingsRequest,
  type UpdateStatusResponse,
} from "../lib/update-check-api"
import { serverScroVersion } from "../lib/version"
import { WebConfig } from "./config"
import { ApiError, respond } from "./http"
import { backgroundIngestPaused } from "./notify/ingest-pause"
import { OutboundFetch } from "./notify/notifier"
import { protectedRead, readAuthenticatedJson } from "./sessions"

/** How often the background poller checks for a new stable release. */
export const dailyCheckIntervalMs = 24 * 60 * 60_000
/** Minimum interval between manual `Check now` fetches. */
export const manualCheckCooldownMs = 60_000
/** Maximum random jitter added between scheduled checks. */
export const checkJitterMs = 60 * 60_000
/** Network timeout for the anonymous `latest.json` read. */
const fetchTimeoutMs = 5_000
/** Hard cap on manifest response size so an unexpected body cannot bloat SQLite. */
const maxManifestBytes = 16 * 1024
/** Interval for the background poller loop waking to see if a check is due. */
export const updatePollTick = Duration.minutes(30)

/** Allows tests to pin the running build version without mutating module state. */
export class RunningVersion extends Context.Service<RunningVersion, { readonly value: string }>()(
  "@scro/web/server/update-check/RunningVersion",
) {
  static readonly layer = Layer.sync(RunningVersion, () => RunningVersion.of({ value: serverScroVersion() }))
}

const StateRow = Schema.Struct({
  auto_check: Schema.Literals([0, 1]),
  dismissed_version: Schema.NullOr(Schema.String),
  latest_json: Schema.NullOr(Schema.String),
  checked_at: Schema.NullOr(Schema.Number),
  last_error: Schema.NullOr(Schema.String),
})
type StateRow = typeof StateRow.Type

const EmptyBody = Schema.Struct({})

type FetchOutcome =
  | { readonly ok: true; readonly manifest: ReleaseManifest }
  | { readonly ok: false; readonly error: string }

const readBoundedBody = async (response: Response, limit: number): Promise<string | null> => {
  const declared = Number(response.headers.get("content-length") ?? 0)
  if (Number.isFinite(declared) && declared > limit) {
    await response.body?.cancel().catch(() => undefined)
    return null
  }
  if (response.body === null) {
    const text = await response.text()
    return Buffer.byteLength(text, "utf8") <= limit ? text : null
  }
  const reader = response.body.getReader()
  const chunks: Array<Uint8Array> = []
  let total = 0
  while (true) {
    const step = await reader.read()
    if (step.done) break
    total += step.value.byteLength
    if (total > limit) {
      await reader.cancel().catch(() => undefined)
      return null
    }
    chunks.push(step.value)
  }
  const merged = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    merged.set(chunk, offset)
    offset += chunk.byteLength
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(merged)
}

const parseStoredManifest = (raw: string | null): ReleaseManifest | null =>
  raw === null ? null : parseReleaseManifestText(raw)

const isNoticeVisible = (
  runningVersion: string,
  effectiveAutoCheck: boolean,
  manifest: ReleaseManifest | null,
  dismissedVersion: string | null,
): boolean => {
  if (!effectiveAutoCheck || manifest === null) return false
  if (!isNewerRelease(runningVersion, manifest.version)) return false
  if (manifest.security) return true
  return dismissedVersion !== manifest.version
}

/**
 * Self-hosted update check service. Sends one anonymous, read-only GET to
 * `https://scro.dev/releases/latest.json` per day (jittered) from the Gate
 * server process — zero browser requests, zero vault/instance identifiers,
 * zero cookies, and minimal `User-Agent: scro`.
 */
export class UpdateCheck extends Context.Service<
  UpdateCheck,
  {
    readonly status: Effect.Effect<UpdateStatusResponse>
    readonly waitingNotice: Effect.Effect<UpdateNotice | null>
    setAutoCheck(enabled: boolean): Effect.Effect<UpdateStatusResponse, ApiError>
    readonly checkNow: Effect.Effect<UpdateStatusResponse, ApiError>
    dismiss(version: string): Effect.Effect<UpdateStatusResponse, ApiError>
    readonly tick: Effect.Effect<void>
  }
>()("@scro/web/server/update-check/UpdateCheck") {
  static readonly layer = Layer.effect(
    UpdateCheck,
    Effect.gen(function* () {
      const config = yield* WebConfig
      const sql = yield* SqlClient.SqlClient
      const outbound = yield* OutboundFetch
      const runningVersion = Option.getOrElse(
        yield* Effect.serviceOption(RunningVersion),
        () => RunningVersion.of({ value: serverScroVersion() }),
      ).value
      const lockedByEnv = config.updateCheckDisabled === true
      const stateGate = yield* Semaphore.make(1)
      let inFlight: { readonly done: Deferred.Deferred<void>; readonly epoch: number } | null = null
      let checkEpoch = 0

      const readRow = sql`
        SELECT auto_check, dismissed_version, latest_json, checked_at, last_error
        FROM update_check_state
        WHERE id = 1
      `.pipe(
        Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(StateRow))),
        Effect.map((rows): StateRow => rows[0] ?? { auto_check: 1, dismissed_version: null, latest_json: null, checked_at: null, last_error: null }),
        Effect.orDie,
      )

      const deployment = config.deployment ?? "other"

      const toStatus = (row: StateRow): UpdateStatusResponse => {
        if (lockedByEnv) {
          return {
            runningVersion,
            deployment,
            autoCheck: false,
            lockedByEnv: true,
            checkedAt: null,
            lastError: null,
            dismissedVersion: null,
            latest: null,
            updateAvailable: false,
            noticeVisible: false,
          }
        }
        const autoCheck = row.auto_check === 1
        const manifest = parseStoredManifest(row.latest_json)
        const latest = manifest === null ? null : manifestToNotice(manifest)
        const updateAvailable = manifest !== null && isNewerRelease(runningVersion, manifest.version)
        const noticeVisible = isNoticeVisible(runningVersion, autoCheck, manifest, row.dismissed_version)
        return {
          runningVersion,
          deployment,
          autoCheck,
          lockedByEnv: false,
          checkedAt: row.checked_at,
          lastError: row.last_error,
          dismissedVersion: row.dismissed_version,
          latest,
          updateAvailable,
          noticeVisible,
        }
      }

      const fetchManifest = Effect.promise(
        async (): Promise<FetchOutcome> => {
          try {
            const response = await outbound.fetch(releaseManifestUrl, {
              method: "GET",
              headers: {
                Accept: "application/json",
                "User-Agent": "scro",
              },
              credentials: "omit",
              cache: "no-store",
              redirect: "error",
              signal: AbortSignal.timeout(fetchTimeoutMs),
            })
            if (!response.ok) {
              await response.body?.cancel().catch(() => undefined)
              return { ok: false, error: `HTTP ${response.status}` }
            }
            const text = await readBoundedBody(response, maxManifestBytes)
            if (text === null) {
              return { ok: false, error: "Invalid response" }
            }
            const manifest = parseReleaseManifestText(text)
            if (manifest === null) {
              return { ok: false, error: "Invalid response" }
            }
            return { ok: true, manifest }
          } catch {
            return { ok: false, error: "Request failed" }
          }
        },
      )

      const runClaimedFetch = (claim: { readonly done: Deferred.Deferred<void>; readonly epoch: number }) => {
        const finalize = stateGate.withPermit(
          Effect.gen(function* () {
            if (inFlight?.done === claim.done) inFlight = null
            yield* Deferred.succeed(claim.done, undefined)
          }),
        )
        return Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const result = yield* fetchManifest
          yield* stateGate.withPermit(
            Effect.gen(function* () {
              if (claim.epoch !== checkEpoch) return
              if (result.ok) {
                const encoded = JSON.stringify(result.manifest)
                yield* sql`
                  INSERT INTO update_check_state (id, auto_check, dismissed_version, latest_json, checked_at, last_error)
                  VALUES (1, 1, NULL, ${encoded}, ${now}, NULL)
                  ON CONFLICT (id) DO UPDATE SET
                    latest_json = excluded.latest_json,
                    checked_at = excluded.checked_at,
                    last_error = NULL
                  WHERE update_check_state.auto_check = 1
                `.pipe(Effect.asVoid, Effect.orDie)
              } else {
                yield* sql`
                  INSERT INTO update_check_state (id, auto_check, dismissed_version, latest_json, checked_at, last_error)
                  VALUES (1, 1, NULL, NULL, ${now}, ${result.error})
                  ON CONFLICT (id) DO UPDATE SET
                    checked_at = excluded.checked_at,
                    last_error = excluded.last_error
                  WHERE update_check_state.auto_check = 1
                `.pipe(Effect.asVoid, Effect.orDie)
              }
            }),
          )
        }).pipe(Effect.ensuring(finalize))
      }

      const status = Effect.map(readRow, toStatus)

      const waitingNotice = Effect.map(readRow, (row): UpdateNotice | null => {
        if (lockedByEnv || row.auto_check !== 1) return null
        const manifest = parseStoredManifest(row.latest_json)
        if (!isNoticeVisible(runningVersion, true, manifest, row.dismissed_version) || manifest === null) {
          return null
        }
        return manifestToNotice(manifest)
      })

      const setAutoCheck = (enabled: boolean) =>
        stateGate.withPermit(
          Effect.gen(function* () {
            if (lockedByEnv) {
              return yield* new ApiError({ status: 409, message: "Disabled by SCRO_UPDATE_CHECK=off." })
            }
            if (enabled) {
              yield* sql`
                INSERT INTO update_check_state (id, auto_check)
                VALUES (1, 1)
                ON CONFLICT (id) DO UPDATE SET auto_check = 1
              `.pipe(Effect.asVoid, Effect.orDie)
            } else {
              checkEpoch++
              yield* sql`
                INSERT INTO update_check_state (id, auto_check, latest_json, checked_at, last_error)
                VALUES (1, 0, NULL, NULL, NULL)
                ON CONFLICT (id) DO UPDATE SET
                  auto_check = 0,
                  latest_json = NULL,
                  checked_at = NULL,
                  last_error = NULL
              `.pipe(Effect.asVoid, Effect.orDie)
            }
            return yield* status
          }),
        )

      const checkNow = Effect.gen(function* () {
        const plan = yield* stateGate.withPermit(
          Effect.gen(function* () {
            if (lockedByEnv) {
              return yield* new ApiError({ status: 409, message: "Disabled by SCRO_UPDATE_CHECK=off." })
            }
            const row = yield* readRow
            if (row.auto_check !== 1) {
              return yield* new ApiError({
                status: 409,
                message: "Automatic update checks are turned off. Turn them on to check now.",
              })
            }
            if (inFlight !== null) {
              return { _tag: "Wait" as const, done: inFlight.done }
            }
            const now = yield* Clock.currentTimeMillis
            if (row.checked_at !== null && now - row.checked_at < manualCheckCooldownMs) {
              return yield* new ApiError({
                status: 429,
                message: "Checked recently. Please wait a minute before checking again.",
              })
            }
            const done = yield* Deferred.make<void>()
            const claim = { done, epoch: checkEpoch }
            inFlight = claim
            return { _tag: "Run" as const, claim }
          }),
        )
        if (plan._tag === "Wait") {
          yield* Deferred.await(plan.done)
        } else {
          yield* runClaimedFetch(plan.claim)
        }
        return yield* status
      })

      const dismiss = (version: string) =>
        stateGate.withPermit(
          Effect.gen(function* () {
            if (lockedByEnv) {
              return yield* new ApiError({ status: 409, message: "Disabled by SCRO_UPDATE_CHECK=off." })
            }
            if (parseStableSemver(version) === null) {
              return yield* new ApiError({ status: 400, message: "Version must be a stable X.Y.Z release." })
            }
            const row = yield* readRow
            const manifest = parseStoredManifest(row.latest_json)
            if (manifest === null || manifest.version !== version) {
              return yield* new ApiError({ status: 409, message: "No matching update is available to dismiss." })
            }
            if (manifest.security) {
              return yield* new ApiError({ status: 400, message: "Security updates cannot be dismissed." })
            }
            yield* sql`
              UPDATE update_check_state SET dismissed_version = ${version} WHERE id = 1
            `.pipe(Effect.asVoid, Effect.orDie)
            return yield* status
          }),
        )

      const tick = Effect.gen(function* () {
        if (lockedByEnv) return
        const claim = yield* stateGate.withPermit(
          Effect.gen(function* () {
            const row = yield* readRow
            if (row.auto_check !== 1 || inFlight !== null) return null
            const now = yield* Clock.currentTimeMillis
            if (row.checked_at !== null && now - row.checked_at < dailyCheckIntervalMs) return null
            const done = yield* Deferred.make<void>()
            const next = { done, epoch: checkEpoch }
            inFlight = next
            return next
          }),
        )
        if (claim === null) return
        yield* runClaimedFetch(claim)
      })

      return UpdateCheck.of({
        status,
        waitingNotice,
        setAutoCheck,
        checkNow,
        dismiss,
        tick,
      })
    }),
  )
}

/** Background poller: wakes periodically with jitter and performs at most one anonymous daily check. */
export const updateCheckPoller = Layer.effectDiscard(
  Effect.gen(function* () {
    const config = yield* WebConfig
    if (config.updateCheckDisabled === true) return
    const updates = yield* UpdateCheck
    const initialDelayMs = 30_000 + randomInt(0, 4 * 60_000)
    yield* Effect.forkScoped(
      Effect.gen(function* () {
        yield* Effect.sleep(Duration.millis(initialDelayMs))
        while (true) {
          if (!backgroundIngestPaused()) {
            yield* updates.tick.pipe(
              Effect.catchCause((cause) => Effect.logWarning("update check deferred", cause)),
            )
          }
          const jitter = randomInt(0, checkJitterMs)
          yield* Effect.sleep(Duration.millis(Duration.toMillis(updatePollTick) + jitter))
        }
      }),
    )
  }),
)

/** `GET /api/update`: read self-hosted update check state (protected read). */
export const getUpdateStatus = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const updates = yield* UpdateCheck
        return Response.json(yield* updates.status)
      }),
    ),
  )

/** Update checks belong to the whole vault, so only its owner changes them. */
const requireOwner = (session: { readonly principalId?: string | null | undefined }) =>
  effectivePrincipalId(session.principalId) === defaultPrincipalId
    ? Effect.void
    : Effect.fail(new ApiError({ status: 403, message: "Only the vault owner can change update checks." }))

/** `POST /api/update/settings`: toggle automatic update checks. */
export const postUpdateSettings = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { session, body } = yield* readAuthenticatedJson(UpdateSettingsRequest, request)
      yield* requireOwner(session)
      const updates = yield* UpdateCheck
      return Response.json(yield* updates.setAutoCheck(body.autoCheck))
    }),
  )

/** `POST /api/update/check`: trigger an immediate check (refused when `SCRO_UPDATE_CHECK=off` or paused). */
export const postUpdateCheck = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { session } = yield* readAuthenticatedJson(EmptyBody, request)
      yield* requireOwner(session)
      const updates = yield* UpdateCheck
      return Response.json(yield* updates.checkNow)
    }),
  )

/** `POST /api/update/dismiss`: dismiss a routine update notice across devices. */
export const postUpdateDismiss = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { session, body } = yield* readAuthenticatedJson(UpdateDismissRequest, request)
      yield* requireOwner(session)
      const updates = yield* UpdateCheck
      return Response.json(yield* updates.dismiss(body.version))
    }),
  )
