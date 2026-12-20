/**
 * Fixture-only in-memory fake delivery collector for R21 security notices.
 *
 * Strictly disconnected from HTTP transports, SQLite ledgers, Gate/Vault routes,
 * VAPID/HPKE keys, and relay tokens. Used only to exercise candidate copy,
 * channel isolation, Active iOS 1.0 presentation, and synthetic eligibility rules.
 */
import {
  type ApnsActivePreview,
  type DummySecurityEvent,
  type DummySecurityEventKind,
  type NtfyPreviewPayload,
  type RenderedSecurityNoticePreview,
  type WebPushDisplayPreview,
  type WebPushPreviewPayload,
  renderSecurityNoticePreview,
} from "./copy"
import type { SyntheticRecipient } from "./fixtures"

export type FakeDeliveryOutcome = "acked" | "retryable_error" | "lost_ack" | "permanent_gone"

export type SkipReason =
  | "stopped"
  | "subscription_expired"
  | "relay_token_expired"
  | "passkey_window_ended"
  | "already_acked"
  | "permanent_gone"

export interface BypassedOrdinaryControls {
  readonly ignoredOrdinaryMutes: readonly string[]
  readonly ignoredPresence: string | null
  readonly ignoredOrdinaryNtfyMode: string | null
  readonly deliveredImmediately: true
  readonly securityOnlyRecipient: boolean
}

export interface FakeWebPushDelivery {
  readonly channel: "webpush"
  readonly attempt: number
  readonly eventId: string
  readonly kind: DummySecurityEventKind
  readonly recipientId: string
  readonly tag: string
  readonly payload: WebPushPreviewPayload
  readonly browserDisplay: WebPushDisplayPreview
  readonly outcome: FakeDeliveryOutcome
  readonly bypassedOrdinaryControls: BypassedOrdinaryControls
}

export interface FakeApnsDelivery {
  readonly channel: "apns"
  readonly attempt: number
  readonly eventId: string
  readonly kind: DummySecurityEventKind
  readonly recipientId: string
  readonly tag: string
  readonly presentation: ApnsActivePreview
  readonly outcome: FakeDeliveryOutcome
  readonly bypassedOrdinaryControls: BypassedOrdinaryControls
}

export interface FakeNtfyDelivery {
  readonly channel: "ntfy"
  readonly attempt: number
  readonly eventId: string
  readonly kind: DummySecurityEventKind
  readonly recipientId: string
  readonly topicUrl: string
  readonly tag: string
  readonly payload: NtfyPreviewPayload
  readonly outcome: FakeDeliveryOutcome
  readonly bypassedOrdinaryControls: BypassedOrdinaryControls
}

export type FakeDeliveryRecord = FakeWebPushDelivery | FakeApnsDelivery | FakeNtfyDelivery

export interface SkippedRecipientRecord {
  readonly eventId: string
  readonly recipientId: string
  readonly channel: SyntheticRecipient["channel"]
  readonly reason: SkipReason
}

export interface CollectionBatch {
  readonly rendered: RenderedSecurityNoticePreview
  readonly deliveries: readonly FakeDeliveryRecord[]
  readonly skipped: readonly SkippedRecipientRecord[]
}

export interface CollectOptions {
  readonly nowIso: string
  /** Optional scripted outcome per recipientId for exercising channel isolation and retries. */
  readonly scriptedOutcomes?: Readonly<Record<string, FakeDeliveryOutcome>> | undefined
}

const parseIsoMillis = (iso: string): number => {
  const millis = Date.parse(iso)
  if (Number.isNaN(millis)) throw new RangeError(`invalid ISO timestamp: ${iso}`)
  return millis
}

/**
 * Evaluates synthetic preview eligibility for a security notice.
 * Ignores ordinary mutes, presence, routing delays, and ordinary ntfy settings;
 * respects Stop, original subscription/relay expiry, and C272's 24h passkey-removal window.
 */
export const evaluateSyntheticEligibility = (
  recipient: SyntheticRecipient,
  nowMillis: number,
): { readonly eligible: true } | { readonly eligible: false; readonly reason: SkipReason } => {
  if (recipient.channel === "ntfy") return { eligible: true }
  if (recipient.lifecycle === "stopped") return { eligible: false, reason: "stopped" }

  if (recipient.channel === "webpush") {
    if (parseIsoMillis(recipient.expiresAt) <= nowMillis) {
      return { eligible: false, reason: "subscription_expired" }
    }
  } else if (parseIsoMillis(recipient.relayExpiresAt) <= nowMillis) {
    return { eligible: false, reason: "relay_token_expired" }
  }

  if (recipient.lifecycle === "passkey_removed") {
    if (
      recipient.passkeyRemovedWindowEndsAt === null ||
      parseIsoMillis(recipient.passkeyRemovedWindowEndsAt) <= nowMillis
    ) {
      return { eligible: false, reason: "passkey_window_ended" }
    }
  }

  return { eligible: true }
}

const bypassedControlsOf = (recipient: SyntheticRecipient): BypassedOrdinaryControls => {
  if (recipient.channel === "ntfy") {
    return {
      ignoredOrdinaryMutes: [],
      ignoredPresence: null,
      ignoredOrdinaryNtfyMode: recipient.ordinaryNtfyMode,
      deliveredImmediately: true,
      securityOnlyRecipient: recipient.ordinaryNtfyMode === "muted",
    }
  }
  return {
    ignoredOrdinaryMutes: recipient.ordinaryMutedKinds,
    ignoredPresence: recipient.presence,
    ignoredOrdinaryNtfyMode: null,
    deliveredImmediately: true,
    securityOnlyRecipient: !recipient.ordinaryEligible,
  }
}

/**
 * In-memory fake delivery collector for preview fixtures.
 * Tracks per-(eventId, recipientId) synthetic attempt counts and terminal ack/gone states
 * so preview runs can exercise immediate fan-out, channel isolation, and retry deduplication.
 */
export class FakeDeliveryCollector {
  private readonly vaultOrigin: string
  private readonly records: FakeDeliveryRecord[] = []
  private readonly skippedRecords: SkippedRecipientRecord[] = []
  private readonly attempts = new Map<string, number>()
  private readonly terminalState = new Map<string, "already_acked" | "permanent_gone">()

  constructor(vaultOrigin: string) {
    this.vaultOrigin = vaultOrigin
  }

  /** All delivery records collected so far across all batches. */
  get allDeliveries(): readonly FakeDeliveryRecord[] {
    return this.records
  }

  /** All skipped recipient records collected so far across all batches. */
  get allSkipped(): readonly SkippedRecipientRecord[] {
    return this.skippedRecords
  }

  /** Renders and collects synthetic channel deliveries for one dummy event. */
  collect(
    event: DummySecurityEvent,
    recipients: readonly SyntheticRecipient[],
    options: CollectOptions,
  ): CollectionBatch {
    const nowMillis = parseIsoMillis(options.nowIso)
    const rendered = renderSecurityNoticePreview(event, this.vaultOrigin)
    const deliveries: FakeDeliveryRecord[] = []
    const skipped: SkippedRecipientRecord[] = []

    for (const recipient of recipients) {
      const key = `${event.eventId}::${recipient.recipientId}`
      const settled = this.terminalState.get(key)
      if (settled !== undefined) {
        const skip: SkippedRecipientRecord = {
          eventId: event.eventId,
          recipientId: recipient.recipientId,
          channel: recipient.channel,
          reason: settled,
        }
        skipped.push(skip)
        this.skippedRecords.push(skip)
        continue
      }

      const eligibility = evaluateSyntheticEligibility(recipient, nowMillis)
      if (!eligibility.eligible) {
        const skip: SkippedRecipientRecord = {
          eventId: event.eventId,
          recipientId: recipient.recipientId,
          channel: recipient.channel,
          reason: eligibility.reason,
        }
        skipped.push(skip)
        this.skippedRecords.push(skip)
        continue
      }

      const attempt = (this.attempts.get(key) ?? 0) + 1
      this.attempts.set(key, attempt)
      const outcome: FakeDeliveryOutcome = options.scriptedOutcomes?.[recipient.recipientId] ?? "acked"
      const bypassedOrdinaryControls = bypassedControlsOf(recipient)

      if (outcome === "acked") this.terminalState.set(key, "already_acked")
      else if (outcome === "permanent_gone") this.terminalState.set(key, "permanent_gone")

      const record = this.buildRecord(recipient, rendered, attempt, outcome, bypassedOrdinaryControls)
      deliveries.push(record)
      this.records.push(record)
    }

    return { rendered, deliveries, skipped }
  }

  private buildRecord(
    recipient: SyntheticRecipient,
    rendered: RenderedSecurityNoticePreview,
    attempt: number,
    outcome: FakeDeliveryOutcome,
    bypassedOrdinaryControls: BypassedOrdinaryControls,
  ): FakeDeliveryRecord {
    switch (recipient.channel) {
      case "webpush":
        return {
          channel: "webpush",
          attempt,
          eventId: rendered.eventId,
          kind: rendered.kind,
          recipientId: recipient.recipientId,
          tag: rendered.tag,
          payload: rendered.webPush.payload,
          browserDisplay: rendered.webPush.display,
          outcome,
          bypassedOrdinaryControls,
        }
      case "apns":
        return {
          channel: "apns",
          attempt,
          eventId: rendered.eventId,
          kind: rendered.kind,
          recipientId: recipient.recipientId,
          tag: rendered.tag,
          presentation: rendered.apns,
          outcome,
          bypassedOrdinaryControls,
        }
      case "ntfy":
        return {
          channel: "ntfy",
          attempt,
          eventId: rendered.eventId,
          kind: rendered.kind,
          recipientId: recipient.recipientId,
          topicUrl: recipient.topicUrl,
          tag: rendered.tag,
          payload: rendered.ntfy,
          outcome,
          bypassedOrdinaryControls,
        }
    }
  }
}

/** Formats collected preview batches into a concise human-readable display report. */
export const formatDisplayReport = (batches: readonly CollectionBatch[]): string => {
  const lines: string[] = ["R21 Security Notices Preview (synthetic inputs, fixture-only collector)"]
  for (const batch of batches) {
    const { rendered, deliveries, skipped } = batch
    lines.push("")
    lines.push(`[${rendered.kind}] event=${rendered.eventId} tag=${rendered.tag}`)
    lines.push(`  Title: ${rendered.copy.title}`)
    lines.push(`  Body:  ${rendered.copy.body}`)
    lines.push(`  Link:  ${rendered.url}`)
    lines.push(
      `  iOS 1.0 APNs: level=${rendered.apns.relayRequest.level}, outer="${rendered.apns.apnsOuterAlert.aps.alert.title} / ${rendered.apns.apnsOuterAlert.aps.alert.body}", interruption-level=${rendered.apns.apnsOuterAlert.aps["interruption-level"]}, sealed~${rendered.apns.estimatedSealedBytes}B`,
    )
    lines.push(
      `  Delivered (${deliveries.length}): ${deliveries.map((d) => `${d.recipientId}[${d.outcome}]`).join(", ") || "none"}`,
    )
    lines.push(
      `  Skipped (${skipped.length}): ${skipped.map((s) => `${s.recipientId}[${s.reason}]`).join(", ") || "none"}`,
    )
  }
  return lines.join("\n")
}
