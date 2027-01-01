import { type Context, Effect, Layer, Option } from "effect"
import { Gates } from "./gate-registry"
import { gatesLayer } from "./gates"
import { AgentRateLimits } from "./agent/rate-limit"
import { AgentSignatures } from "./agent/signature"
import { AgentBlocks } from "./approvals/agent-blocks"
import { GrantStore } from "./approvals/grant-store"
import { RememberedPicks } from "./approvals/remembered-picks"
import { CallerNonces } from "./approvals/caller-nonces"
import { ApprovalSignals } from "./approvals/signals"
import { ApprovalStore } from "./approvals/store"
import { AuditExportSignals } from "./audit-exports/signals"
import { AuditExports } from "./audit-exports/store"
import { GrantBundles } from "./bundles/store"
import { Audit } from "./audit"
import { FrozenBranches } from "./github/frozen-branches"
import { SignCounts } from "./assertion"
import { Ceremonies } from "./ceremonies"
import { WebConfig } from "./config"
import { sqliteLayer } from "./db/sqlite"
import { DeviceAuthority, GateFence } from "./fence"
import { ApprovalNotices } from "./notify/approval-notices"
import { ProposalNotices } from "./notify/proposal-notices"
import {
  Notifier,
  OrdinaryNotifyLocalSeam,
  OrdinaryNotifyPolicy,
  OrdinaryNotifyProxySeam,
  OutboundFetch,
} from "./notify/notifier"
import { PushSubscriptions } from "./notify/push-subscriptions"
import { NoticeFence, SignedNoticeStore } from "./notify/signed-notice-store"
import { SilentSettlementEmitter } from "./notify/silent-settlement"
import { CanaryEventsFeed } from "./notify/canary-alerts"
import { SecurityEventsFeed } from "./notify/security-events"
import { PersonSettings } from "./person-settings"
import { VapidKeys } from "./notify/vapid"
import { ProposalStore } from "./policy/proposal-store"
import { PolicyDrafts } from "./policy/drafts"
import { PolicySource } from "./policy/source"
import { PolicyStore } from "./policy/store"
import { ReadThrough } from "./github/read-through/resolver"
import { ProxyCredentials } from "./proxy-credentials"
import { ProxyPgTargets } from "./proxy-pg-targets"
import { ProxySshTargets } from "./proxy-ssh-targets"
import { ProxyDevices } from "./proxy-devices"
import { ActionExecutions } from "./authorize/action-executions"
import { ProxyNotices } from "./proxy-notices"
import { ProxyPasskeys } from "./proxy-passkeys"
import { ProxyReads } from "./proxy-reads"
import { ProxyRequestRecords } from "./proxy-request-records"
import { ProxyTokenExpiries } from "./proxy-token-expiries"
import { ProxyVaultState } from "./proxy-vault-state"
import { RevocationPoller } from "./revocation-poller"
import { Sessions } from "./sessions"
import { SignIns } from "./signin"
import { ProxyCounters } from "./telemetry/proxy-counters"
import { Telemetry, TelemetryEndpoint } from "./telemetry/service"
import { UsageCounts } from "./telemetry/usage"
import { UpdateCheck } from "./update-check"
import { WorkflowScan } from "./github/workflow-scan"

/** The services that reach outside scro or that tests pin. */
export interface AppEdges {
  /** GitHub lookups. Default: through the proxy process's read-through fetch, or failing every lookup when it is not configured. */
  readonly readThrough?: Layer.Layer<ReadThrough>
  /** The policy the authorizer evaluates. Default: the signed policy in force. */
  readonly policy?: Layer.Layer<PolicySource, never, PolicyStore>
  /** HTTP for Web Push and ntfy. Default: `fetch`. */
  readonly outbound?: Layer.Layer<OutboundFetch>
  /** The proxy process's passkey list. Default: the passkey read on its fetch listener. */
  readonly passkeys?: Layer.Layer<ProxyPasskeys>
  /** The proxy process's credentials with a gate. Default: the credential read on its fetch listener. */
  readonly proxyCredentials?: Layer.Layer<ProxyCredentials>
  /** The proxy process's enrolled pg.target.v1 contracts. */
  readonly proxyPgTargets?: Layer.Layer<ProxyPgTargets>
  /** The proxy process's SSH targets. Default: the SSH target read on its fetch listener. */
  readonly proxySshTargets?: Layer.Layer<ProxySshTargets>
  /** The vault's state. Default: the vault state read on its fetch listener. */
  readonly vaultState?: Layer.Layer<ProxyVaultState>
  /** The tokens with expiry alerts. Default: the token expiry read on its fetch listener. */
  readonly tokenExpiries?: Layer.Layer<ProxyTokenExpiries>
  /** The credential offers and requests. Default: the notice read on its fetch listener. */
  readonly notices?: Layer.Layer<ProxyNotices>
  /** Whether the proxy process holds a request record. Default: the request record read on its fetch listener. */
  readonly requestRecords?: Layer.Layer<ProxyRequestRecords>
  /** The proxy process's R21 device confirmation & commit-linearization seam. Default: the R21 routes on its fetch listener. */
  readonly proxyDevices?: Layer.Layer<ProxyDevices>
  /** Typed `DeviceAuthority` seam consumed by `GateFence`. Default: live adapter over `ProxyDevices`. */
  readonly deviceAuthority?: Layer.Layer<DeviceAuthority>
  /** Local SQLite ordinary-notification eligibility & security-recipient seam. Default: live `OrdinaryNotifyLocalSeam.layer`. */
  readonly ordinaryNotifyLocal?: Layer.Layer<OrdinaryNotifyLocalSeam>
  /** Proxy ordinary-notification dispatch-permit seam. Default: live adapter over `ProxyDevices`. */
  readonly ordinaryNotifyProxy?: Layer.Layer<OrdinaryNotifyProxySeam>
  /** Ordinary-notification fail-closed policy. Default: `OrdinaryNotifyPolicy.failClosed`. */
  readonly ordinaryNotifyPolicy?: Layer.Layer<OrdinaryNotifyPolicy>
  /** Immediate security-events outbox feed (`GET /v1/security-events`). Default: `SecurityEventsFeed.layer`. */
  readonly securityEventsFeed?: Layer.Layer<SecurityEventsFeed>
  /** Isolated coalesced breach-canary events feed (`GET /v1/canary-events`). Default: `CanaryEventsFeed.layer`. */
  readonly canaryEventsFeed?: Layer.Layer<CanaryEventsFeed>
  /** External launch/restore fence for signed iOS notices v1. Default: `NoticeFence.layer`. */
  readonly noticeFence?: Layer.Layer<NoticeFence>
  /** The proxy process's counts for telemetry. Default: the counter read on its fetch listener. */
  readonly proxyCounters?: Layer.Layer<ProxyCounters>
  /** Where telemetry sends its report. Default: nowhere (C-telemetry-dark-default). */
  readonly telemetryEndpoint?: Layer.Layer<TelemetryEndpoint>
  /** The gates the pages serve. Default: every gate `gates.ts` wires. */
  readonly gates?: Layer.Layer<Gates>
}

const preferOuterOrDefault = <I, S, E, R>(
  tag: Context.Service<I, S>,
  fallback: Layer.Layer<I, E, R>,
): Layer.Layer<I, E, R> =>
  Layer.unwrap(
    Effect.serviceOption(tag).pipe(
      Effect.map((outer) => (Option.isSome(outer) ? Layer.succeed(tag, outer.value) : fallback)),
    ),
  )

/**
 * Every service the handlers use, over a migrated database. Building it
 * creates the VAPID keys on first boot and warns when the read-through fetch
 * is not configured. The person sets scro up on the vault page: the gate
 * process has no setup code of its own (C2).
 */
export const appLayer = <E, R>(config: Layer.Layer<WebConfig, E, R>, edges: AppEdges = {}) => {
  const database = Layer.unwrap(
    Effect.gen(function* () {
      const { databasePath } = yield* WebConfig
      return sqliteLayer(databasePath)
    }),
  )
  const policy = (edges.policy ?? PolicySource.layer).pipe(Layer.provideMerge(PolicyStore.layer))
  const stores = Layer.mergeAll(
    Sessions.layer,
    SignIns.layer,
    SignCounts.layer,
    Ceremonies.layer,
    PolicyDrafts.layer,
    policy,
    ProposalStore.layer,
    ApprovalStore.layer,
    GrantStore.layer,
    RememberedPicks.layer,
    AgentBlocks.layer,
    FrozenBranches.layer,
    Audit.layer,
    PushSubscriptions.layer,
    VapidKeys.layer,
    AgentSignatures.layer,
    AgentRateLimits.layer,
    PersonSettings.layer,
    UsageCounts.layer,
  )
  const proxyCredentials = edges.proxyCredentials ?? ProxyCredentials.layer
  const proxyPgTargets = edges.proxyPgTargets ?? ProxyPgTargets.layer
  const outbound = edges.outbound ?? OutboundFetch.layer
  const proxyDevices = edges.proxyDevices ?? ProxyDevices.layer
  const deviceAuthority =
    edges.deviceAuthority ??
    preferOuterOrDefault(DeviceAuthority, Layer.provide(DeviceAuthority.fromProxyDevices, proxyDevices))
  const ordinaryNotifyProxy =
    edges.ordinaryNotifyProxy ??
    preferOuterOrDefault(
      OrdinaryNotifyProxySeam,
      Layer.provide(OrdinaryNotifyProxySeam.fromProxyDevices, proxyDevices),
    )
  const ordinaryNotifyPolicy =
    edges.ordinaryNotifyPolicy ?? preferOuterOrDefault(OrdinaryNotifyPolicy, OrdinaryNotifyPolicy.failClosed)
  const securityEventsFeed =
    edges.securityEventsFeed ??
    preferOuterOrDefault(SecurityEventsFeed, Layer.provide(SecurityEventsFeed.layer, outbound))
  const canaryEventsFeed =
    edges.canaryEventsFeed ??
    preferOuterOrDefault(CanaryEventsFeed, Layer.provide(CanaryEventsFeed.layer, outbound))

  const outside = Layer.mergeAll(
    ApprovalSignals.layer,
    CallerNonces.layer,
    AuditExportSignals.layer,
    Layer.provide(edges.readThrough ?? ReadThrough.layer, proxyCredentials),
    proxyCredentials,
    proxyPgTargets,
    edges.proxySshTargets ?? ProxySshTargets.layer,
    outbound,
    edges.passkeys ?? ProxyPasskeys.layer,
    edges.vaultState ?? ProxyVaultState.layer,
    edges.tokenExpiries ?? ProxyTokenExpiries.layer,
    edges.notices ?? ProxyNotices.layer,
    edges.requestRecords ?? ProxyRequestRecords.layer,
    proxyDevices,
    deviceAuthority,
    ordinaryNotifyProxy,
    ordinaryNotifyPolicy,
    securityEventsFeed,
    canaryEventsFeed,
    edges.gates ?? gatesLayer,
    edges.proxyCounters ?? ProxyCounters.layer,
    edges.telemetryEndpoint ?? TelemetryEndpoint.layer,
  )
  const noticeFence =
    edges.noticeFence ?? preferOuterOrDefault(NoticeFence, NoticeFence.layer)
  const signedNoticeStore = SignedNoticeStore.layer.pipe(Layer.provideMerge(noticeFence))
  const fenceAndNotifySeam = Layer.mergeAll(
    RevocationPoller.layer.pipe(Layer.provideMerge(GateFence.layer)),
    signedNoticeStore,
    edges.ordinaryNotifyLocal ?? preferOuterOrDefault(OrdinaryNotifyLocalSeam, OrdinaryNotifyLocalSeam.layer),
  )
  return Layer.mergeAll(WorkflowScan.layer, Telemetry.layer, UpdateCheck.layer).pipe(
    Layer.provideMerge(SilentSettlementEmitter.layer),
    Layer.provideMerge(Layer.merge(ApprovalNotices.layer, ProposalNotices.layer)),
    Layer.provideMerge(Notifier.layer),
    Layer.provideMerge(Layer.merge(ProxyReads.layer, fenceAndNotifySeam)),
    Layer.provideMerge(AuditExports.layer),
    Layer.provideMerge(ActionExecutions.layer),
    Layer.provideMerge(GrantBundles.layer),
    Layer.provideMerge(Layer.merge(stores, outside)),
    Layer.provideMerge(database),
    Layer.provideMerge(config),
  )
}
