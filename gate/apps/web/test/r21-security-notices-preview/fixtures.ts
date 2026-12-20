/**
 * Dummy events and synthetic recipients for R21 security-notice display preview.
 *
 * Uses RFC 2606 `.invalid` origins and synthetic identifiers only. Never holds
 * real credentials, relay tokens, VAPID keys, or live device registrations.
 */
import type { DummySecurityEvent } from "./copy"

export const SYNTHETIC_VAULT_ORIGIN = "https://vault.fixture.invalid"

export const SYNTHETIC_PREVIEW_NOW = "2026-12-14T00:05:00Z"

export interface SyntheticForbiddenContext {
  readonly matchNumber: string
  readonly userAgentLabel: string
  readonly passkeyNames: readonly string[]
  readonly deviceIds: readonly string[]
  readonly waitingIds: readonly string[]
  readonly setupCode: string
}

/**
 * Sensitive values held strictly outside notice inputs so assertions can confirm
 * none of them leak into rendered copy, review links, or collector records.
 */
export const SYNTHETIC_FORBIDDEN_CONTEXT: SyntheticForbiddenContext = {
  matchNumber: "482913",
  userAgentLabel: "Safari on Synthetic MacBook",
  passkeyNames: ["YubiKey 5C Nano", "Office iPhone Passkey"],
  deviceIds: ["dev_synth_known_01", "dev_synth_pending_02"],
  waitingIds: ["approval:apr_synth_0001", "proposal:prp_synth_0002"],
  setupCode: "SYNTH-SETUP-9941",
}

/** All 10 R21 security notice event scenarios, plus no-recovery variants. */
export const DUMMY_SECURITY_EVENTS: readonly DummySecurityEvent[] = [
  {
    eventId: "ZXZ0LW9wZW5lZC0wMDAwMQ",
    kind: "device.enrollment.opened",
    attemptId: "YXR0ZW1wdC1icm93c2VyMQ",
    occurredAt: "2026-12-14T00:00:00Z",
    recoveryEligibleAt: "2026-12-15T00:00:00Z",
    expiresAt: "2026-12-22T00:00:00Z",
  },
  {
    eventId: "ZXZ0LW9wZW5lZC1ub3JlYw",
    kind: "device.enrollment.opened",
    attemptId: "YXR0ZW1wdC1ub3JlYzAwMQ",
    occurredAt: "2026-12-14T00:00:30Z",
    recoveryEligibleAt: null,
    expiresAt: "2026-12-15T00:00:30Z",
  },
  {
    eventId: "ZXZ0LXJlY292LTAwMDAwMg",
    kind: "device.enrollment.recovery_ready",
    attemptId: "YXR0ZW1wdC1yZWNvdjAwMQ",
    occurredAt: "2026-12-15T00:00:00Z",
    recoveryEligibleAt: "2026-12-15T00:00:00Z",
    expiresAt: "2026-12-22T00:00:00Z",
  },
  {
    eventId: "ZXZ0LW1leGhhdXN0MDAwNQ",
    kind: "device.enrollment.match_exhausted",
    attemptId: "YXR0ZW1wdC1icm93c2VyMQ",
    occurredAt: "2026-12-14T00:01:45Z",
    recoveryEligibleAt: "2026-12-15T00:00:00Z",
    expiresAt: "2026-12-22T00:00:00Z",
  },
  {
    eventId: "ZXZ0LW1leGhhdXN0bm9yZQ",
    kind: "device.enrollment.match_exhausted",
    attemptId: "YXR0ZW1wdC1ub3JlYzAwMQ",
    occurredAt: "2026-12-14T00:01:50Z",
    recoveryEligibleAt: null,
    expiresAt: "2026-12-15T00:00:30Z",
  },
  {
    eventId: "ZXZ0LWZpbmlzaC0wMDAwMw",
    kind: "device.enrollment.finished",
    attemptId: "YXR0ZW1wdC1icm93c2VyMQ",
    occurredAt: "2026-12-14T00:01:00Z",
    recoveryEligibleAt: null,
    expiresAt: null,
  },
  {
    eventId: "ZXZ0LWNhbmNlbC0wMDAwNA",
    kind: "device.enrollment.cancelled",
    attemptId: "YXR0ZW1wdC1icm93c2VyMQ",
    occurredAt: "2026-12-14T00:01:30Z",
    recoveryEligibleAt: null,
    expiresAt: null,
  },
  {
    eventId: "ZXZ0LWJsb2NrLTAwMDAwNg",
    kind: "device.enrollment.blocked",
    attemptId: "YXR0ZW1wdC1icm93c2VyMQ",
    occurredAt: "2026-12-14T00:02:00Z",
    recoveryEligibleAt: null,
    expiresAt: null,
  },
  {
    eventId: "ZXZ0LWV4cGlyZS0wMDAwNw",
    kind: "device.enrollment.expired",
    attemptId: "YXR0ZW1wdC1yZWNvdjAwMQ",
    occurredAt: "2026-12-22T00:00:00Z",
    recoveryEligibleAt: null,
    expiresAt: null,
  },
  {
    eventId: "ZXZ0LWZvcmdldC0wMDAwOA",
    kind: "device.forgotten",
    attemptId: null,
    occurredAt: "2026-12-14T00:03:00Z",
    recoveryEligibleAt: null,
    expiresAt: null,
  },
  {
    eventId: "ZXZ0LXBrcmVtLTAwMDAwOQ",
    kind: "device.revoked_passkey_removed",
    attemptId: null,
    occurredAt: "2026-12-14T00:04:00Z",
    recoveryEligibleAt: null,
    expiresAt: null,
  },
  {
    eventId: "ZXZ0LWVuZGFsbC0wMDAxMA",
    kind: "session.end_all",
    attemptId: null,
    occurredAt: "2026-12-14T00:05:00Z",
    recoveryEligibleAt: null,
    expiresAt: null,
  },
]

export type SyntheticLifecycleState =
  | "known"
  | "forgotten"
  | "passkey_removed"
  | "stopped"

export type SyntheticOrdinaryPresence =
  | "active_computer"
  | "idle_computer"
  | "phone_background"
  | "none"

export type SyntheticOrdinaryNtfyMode =
  | "follow_phone_delay"
  | "muted"
  | "immediate"

export interface SyntheticWebPushRecipient {
  readonly channel: "webpush"
  readonly recipientId: string
  readonly lifecycle: SyntheticLifecycleState
  readonly ordinaryEligible: boolean
  readonly ordinaryMutedKinds: readonly string[]
  readonly presence: SyntheticOrdinaryPresence
  readonly expiresAt: string
  readonly passkeyRemovedWindowEndsAt: string | null
}

export interface SyntheticApnsRecipient {
  readonly channel: "apns"
  readonly recipientId: string
  readonly lifecycle: SyntheticLifecycleState
  readonly ordinaryEligible: boolean
  readonly ordinaryMutedKinds: readonly string[]
  readonly presence: SyntheticOrdinaryPresence
  readonly relayExpiresAt: string
  readonly passkeyRemovedWindowEndsAt: string | null
}

export interface SyntheticNtfyRecipient {
  readonly channel: "ntfy"
  readonly recipientId: string
  readonly topicUrl: string
  readonly ordinaryNtfyMode: SyntheticOrdinaryNtfyMode
}

export type SyntheticRecipient =
  | SyntheticWebPushRecipient
  | SyntheticApnsRecipient
  | SyntheticNtfyRecipient

/**
 * Synthetic recipients exercising ordinary-control bypass, existing expiry retention
 * through Forget, C272 24-hour passkey-removal window, Stop retirement, and APNs expiry.
 */
export const SYNTHETIC_RECIPIENTS: readonly SyntheticRecipient[] = [
  {
    channel: "webpush",
    recipientId: "webpush:known-muted-computer",
    lifecycle: "known",
    ordinaryEligible: true,
    ordinaryMutedKinds: ["approval", "proposal", "lock", "key"],
    presence: "active_computer",
    expiresAt: "2027-01-13T00:00:00Z",
    passkeyRemovedWindowEndsAt: null,
  },
  {
    channel: "webpush",
    recipientId: "webpush:forgotten-within-expiry",
    lifecycle: "forgotten",
    ordinaryEligible: false,
    ordinaryMutedKinds: ["approval", "lock"],
    presence: "none",
    expiresAt: "2027-01-01T00:00:00Z",
    passkeyRemovedWindowEndsAt: null,
  },
  {
    channel: "webpush",
    recipientId: "webpush:forgotten-expired",
    lifecycle: "forgotten",
    ordinaryEligible: false,
    ordinaryMutedKinds: [],
    presence: "none",
    expiresAt: "2026-12-13T23:59:59Z",
    passkeyRemovedWindowEndsAt: null,
  },
  {
    channel: "webpush",
    recipientId: "webpush:stopped-device",
    lifecycle: "stopped",
    ordinaryEligible: false,
    ordinaryMutedKinds: [],
    presence: "none",
    expiresAt: "2027-01-13T00:00:00Z",
    passkeyRemovedWindowEndsAt: null,
  },
  {
    channel: "webpush",
    recipientId: "webpush:passkey-removed-within-24h",
    lifecycle: "passkey_removed",
    ordinaryEligible: false,
    ordinaryMutedKinds: ["approval", "lock"],
    presence: "none",
    expiresAt: "2027-01-10T00:00:00Z",
    passkeyRemovedWindowEndsAt: "2026-12-15T00:00:00Z",
  },
  {
    channel: "webpush",
    recipientId: "webpush:passkey-removed-past-24h",
    lifecycle: "passkey_removed",
    ordinaryEligible: false,
    ordinaryMutedKinds: [],
    presence: "none",
    expiresAt: "2027-01-10T00:00:00Z",
    passkeyRemovedWindowEndsAt: "2026-12-13T23:00:00Z",
  },
  {
    channel: "apns",
    recipientId: "apns:ios-known-phone",
    lifecycle: "known",
    ordinaryEligible: true,
    ordinaryMutedKinds: ["approval", "lock"],
    presence: "phone_background",
    relayExpiresAt: "2027-01-13T00:00:00Z",
    passkeyRemovedWindowEndsAt: null,
  },
  {
    channel: "apns",
    recipientId: "apns:ios-forgotten-within-expiry",
    lifecycle: "forgotten",
    ordinaryEligible: false,
    ordinaryMutedKinds: ["approval"],
    presence: "none",
    relayExpiresAt: "2027-01-01T00:00:00Z",
    passkeyRemovedWindowEndsAt: null,
  },
  {
    channel: "apns",
    recipientId: "apns:ios-relay-expired",
    lifecycle: "known",
    ordinaryEligible: true,
    ordinaryMutedKinds: [],
    presence: "phone_background",
    relayExpiresAt: "2026-12-13T12:00:00Z",
    passkeyRemovedWindowEndsAt: null,
  },
  {
    channel: "ntfy",
    recipientId: "ntfy:default",
    topicUrl: "https://ntfy.fixture.invalid/scro-synthetic-topic",
    ordinaryNtfyMode: "muted",
  },
]
