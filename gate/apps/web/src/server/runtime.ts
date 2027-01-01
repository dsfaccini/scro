import { Duration, Effect, Layer, ManagedRuntime } from "effect"
import { type AppEdges, appLayer } from "./app-layer"
import { actionOutcomeSweep } from "./authorize/action-executions"
import { restartCheckPoller } from "./approvals/restart-check"
import { WebConfig } from "./config"
import { type FenceError, GateFence, type ReconcileUnackedHistoric } from "./fence"
import { WorkflowScan } from "./github/workflow-scan"
import { canaryAlertsPoller } from "./notify/canary-alerts"
import { policyCredentialPoller } from "./notify/credential-notices"
import { keyNoticePoller } from "./notify/key-notices"
import { lapseNoticePoller } from "./notify/lapse-notices"
import { lockAlertPoller } from "./notify/lock-alerts"
import { securityEventsPoller } from "./notify/security-events"
import { startNoticeLayer } from "./notify/start-notices"
import { tokenAlertPoller } from "./notify/token-alerts"
import { passkeySweep } from "./proxy-passkeys"
import { RevocationPoller } from "./revocation-poller"
import { createGateStartupCallbacks } from "./session-routes"
import { telemetryPoller } from "./telemetry/service"
import { updateCheckPoller } from "./update-check"

/** Interval between ongoing `RevocationPoller.pollAndReconcile` cycles in production. */
export const fencePollEvery = Duration.seconds(5)

export interface FencePollerOptions {
  /** Override interval between ongoing `pollAndReconcile` ticks (defaults to `fencePollEvery`). */
  readonly pollEvery?: Duration.Input
  /** Optional hook invoked before the production Class 1 historic redo applier runs. */
  readonly beforeApplyHistoricRedo?: (entry: ReconcileUnackedHistoric) => Effect.Effect<void, FenceError>
}

/**
 * Production R21 fence boot & background poller layer:
 * 1. On boot / restart, atomically pauses any persisted `enforced` DB into `reset_pending`
 *    with its durable floor, syncs `/api/health` (preserving sticky `fenced`, `reset_pending`
 *    floor, or `staged`/`uninitialized`), and runs `GateFence.reconcileBeforeServe` using the
 *    real production `createGateStartupCallbacks` adapter BEFORE opening traffic.
 * 2. Keeps Gate closed (`reset_pending` or `fenced`) if startup reconciliation or required
 *    Proxy acks fail, and schedules ongoing `RevocationPoller.pollAndReconcile` cycles with
 *    the same production callbacks so generation advances, revocations, global sign-outs, and
 *    retried acks converge automatically.
 */
export const makeFenceReconcilePoller = (options?: FencePollerOptions) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const fence = yield* GateFence
      const poller = yield* RevocationPoller
      const callbacks = yield* createGateStartupCallbacks(
        options?.beforeApplyHistoricRedo === undefined
          ? undefined
          : { beforeApplyHistoricRedo: options.beforeApplyHistoricRedo },
      )
      const pollEvery = options?.pollEvery ?? fencePollEvery

      yield* fence.pauseForStartupReconcile
      const initialMeta = yield* fence.meta
      if (initialMeta.enforcementMode !== "fenced") {
        yield* fence.reconcileBeforeServe(callbacks).pipe(
          Effect.catchCause((cause) =>
            Effect.logWarning(`startup fence reconciliation did not complete; staying closed (${String(cause)})`),
          ),
        )
      }

      yield* Effect.forkScoped(
        Effect.forever(
          Effect.sleep(pollEvery).pipe(
            Effect.andThen(
              poller.pollAndReconcile(callbacks).pipe(
                Effect.catchCause((cause) =>
                  Effect.logWarning(`fence revocation/reconcile poll cycle deferred: ${String(cause)}`),
                ),
              ),
            ),
          ),
        ),
      )
    }),
  )

export const fenceReconcilePoller = makeFenceReconcilePoller()

export interface RuntimeLayerOptions extends FencePollerOptions {
  /** When `true`, starts only the fence boot reconcile + ongoing `pollAndReconcile` loop over `appLayer`. */
  readonly fenceOnly?: boolean
}

/**
 * Composes `appLayer` with startup fence reconciliation, ongoing `pollAndReconcile`,
 * and background pollers. Runs `fencePoller` (startup pause + initial `reconcileBeforeServe`)
 * strictly BEFORE `restartCheckPoller` and other background pollers start so startup cleanup
 * never races pending historic redo recovery.
 */
export const buildRuntimeLayer = <E, R>(
  config: Layer.Layer<WebConfig, E, R>,
  edges: AppEdges = {},
  options?: RuntimeLayerOptions,
) => {
  const base = appLayer(config, edges)
  const withFence = makeFenceReconcilePoller(options).pipe(Layer.provideMerge(base))
  if (options?.fenceOnly === true) {
    return withFence
  }
  return Layer.mergeAll(
    WorkflowScan.weekly,
    passkeySweep,
    lockAlertPoller,
    securityEventsPoller,
    canaryAlertsPoller,
    tokenAlertPoller,
    keyNoticePoller,
    policyCredentialPoller,
    startNoticeLayer,
    lapseNoticePoller,
    restartCheckPoller,
    actionOutcomeSweep,
    telemetryPoller,
    updateCheckPoller,
  ).pipe(Layer.provideMerge(withFence))
}

export const runtime = ManagedRuntime.make(buildRuntimeLayer(WebConfig.layer))

export type AppServices = ManagedRuntime.ManagedRuntime.Services<typeof runtime>

/**
 * Marks a response `cache-control: no-store`: these JSON reads are the
 * current word on policies, approvals and credentials, and a browser-cached
 * answer once masked a signed policy version behind a stale `version: null`.
 */
export const withNoStore = (response: Response): Response => {
  const headers = new Headers(response.headers)
  headers.set("cache-control", "no-store")
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers })
}

/** Adapts a handler to a TanStack Start server route method. */
export const route =
  (handler: (request: Request) => Effect.Effect<Response, never, AppServices>) =>
  ({ request }: { request: Request }) =>
    runtime.runPromise(handler(request)).then(withNoStore)
