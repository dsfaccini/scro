/**
 * Candidate R21 security-notice copy and channel display models (preview only).
 *
 * Uses synthetic display inputs derived from `docs/design/devices-and-notifications.md`.
 * Not an authoritative wire schema, notification adapter, or delivery module:
 * keep disconnected from shipped Gate/Vault entry points until contract clearance.
 */
import { Buffer } from "node:buffer"

export type DummySecurityEventKind =
  | "device.enrollment.opened"
  | "device.enrollment.recovery_ready"
  | "device.enrollment.match_exhausted"
  | "device.enrollment.finished"
  | "device.enrollment.cancelled"
  | "device.enrollment.blocked"
  | "device.enrollment.expired"
  | "device.forgotten"
  | "device.revoked_passkey_removed"
  | "session.end_all"

/**
 * Synthetic preview event input for rendering candidate notice copy.
 * Deliberately carries zero device IDs, matching numbers, browser/app labels, or passkey names.
 */
export interface DummySecurityEvent {
  readonly eventId: string
  readonly kind: DummySecurityEventKind
  readonly attemptId: string | null
  readonly occurredAt: string
  readonly recoveryEligibleAt: string | null
  readonly expiresAt: string | null
}

/** Minimal channel-neutral candidate copy. */
export interface CandidateNoticeCopy {
  readonly title: string
  readonly body: string
}

/**
 * Web Push preview payload for a security notice.
 * Omits `waiting` (badge and sweep state) so security-only recipients learn zero ordinary state.
 */
export interface WebPushPreviewPayload {
  readonly title: string
  readonly body: string
  readonly url: string
  readonly tag: string
  readonly waits: readonly []
}

/** Browser notification presentation projected from a Web Push security notice. */
export interface WebPushDisplayPreview {
  readonly title: string
  readonly body: string
  readonly tag: string
  readonly actions: readonly []
  readonly data: {
    readonly url: string
    readonly waits: readonly []
  }
  readonly badgeUpdate: null
  readonly sweepTriggered: false
}

/**
 * Cleared iOS 1.0 Active alert presentation.
 * Uses generic outer alert text at `interruption-level: "active"` (never Time Sensitive),
 * with minimal decrypted display content and zero `waiting`/badge fields.
 */
export interface ApnsActivePreview {
  readonly relayRequest: {
    readonly level: "active"
    readonly ttlSeconds: number
  }
  readonly apnsTransportHeaders: {
    readonly "apns-push-type": "alert"
    readonly "apns-priority": 10
  }
  readonly apnsOuterAlert: {
    readonly aps: {
      readonly alert: {
        readonly title: "scro"
        readonly body: "Open scro"
      }
      readonly "mutable-content": 1
      readonly "interruption-level": "active"
      readonly sound: "default"
    }
  }
  readonly entitlementsRequested: readonly []
  readonly decryptedDisplayPayload: WebPushPreviewPayload
  readonly extensionFallbackDisplay: {
    readonly title: "scro"
    readonly body: "Open scro"
    readonly interruptionLevel: "active"
  }
  readonly estimatedSealedBytes: number
}

/** Minimal ntfy preview payload for immediate security delivery. */
export interface NtfyPreviewPayload {
  readonly title: string
  readonly titleHeader: string
  readonly body: string
  readonly click: string
  readonly tags: "lock"
}

export interface RenderedSecurityNoticePreview {
  readonly eventId: string
  readonly kind: DummySecurityEventKind
  readonly tag: string
  readonly url: string
  readonly copy: CandidateNoticeCopy
  readonly webPush: {
    readonly payload: WebPushPreviewPayload
    readonly display: WebPushDisplayPreview
  }
  readonly apns: ApnsActivePreview
  readonly ntfy: NtfyPreviewPayload
}

/** Matches the existing push-relay sealed notice byte ceiling before base64url encoding. */
export const PREVIEW_SEALED_NOTICE_MAX_BYTES = 2_800
/** 65-byte uncompressed P-256 ephemeral key + 16-byte AES-GCM tag overhead. */
const PREVIEW_SEALED_OVERHEAD_BYTES = 65 + 16
/** Default offline delivery TTL matching existing notice TTL (1 hour). */
export const PREVIEW_NOTICE_TTL_SECONDS = 60 * 60

const ATTEMPT_ID_PATTERN = /^[A-Za-z0-9_-]{8,64}$/
const EVENT_ID_PATTERN = /^[A-Za-z0-9_-]{8,64}$/
const PRINTABLE_ASCII_PATTERN = /^[\x20-\x7e]*$/

/** Formats an ISO-8601 UTC timestamp as `YYYY-MM-DD HH:MM UTC`, matching existing lock alerts. */
export const formatUtcMinute = (iso: string): string => {
  const millis = Date.parse(iso)
  if (Number.isNaN(millis)) throw new RangeError(`invalid ISO timestamp: ${iso}`)
  return `${new Date(millis).toISOString().slice(0, 16).replace("T", " ")} UTC`
}

/** Encodes a notice title for ntfy's `Title` header (plain ASCII or RFC 2047 UTF-8). */
export const encodeNtfyTitle = (title: string): string =>
  PRINTABLE_ASCII_PATTERN.test(title) ? title : `=?UTF-8?B?${Buffer.from(title, "utf8").toString("base64")}?=`

/** Validates the pinned synthetic vault origin and builds a review-only link with zero authority. */
export const buildReviewUrl = (vaultOrigin: string, attemptId: string | null): string => {
  const parsed = new URL(vaultOrigin)
  if (parsed.protocol !== "https:") throw new RangeError("vault origin must use https")
  if (parsed.pathname !== "/" || parsed.search !== "" || parsed.hash !== "") {
    throw new RangeError("vault origin must not include path, query, or fragment")
  }
  if (attemptId === null) return `${parsed.origin}/#devices`
  if (!ATTEMPT_ID_PATTERN.test(attemptId)) throw new RangeError(`invalid synthetic attemptId: ${attemptId}`)
  return `${parsed.origin}/#device-review=${attemptId}`
}

/** Builds the stable security notice notification tag for a synthetic event ID. */
export const securityNoticeTag = (eventId: string): string => {
  if (!EVENT_ID_PATTERN.test(eventId)) throw new RangeError(`invalid synthetic eventId: ${eventId}`)
  return `scro-sec:${eventId}`
}

/**
 * Candidate copy for each R21 security event.
 * Keeps every payload to event, UTC time, and next step; never includes matching numbers,
 * browser/app labels, device IDs, passkey names, or waiting counts.
 */
export const renderCandidateCopy = (event: DummySecurityEvent): CandidateNoticeCopy => {
  const occurred = formatUtcMinute(event.occurredAt)
  switch (event.kind) {
    case "device.enrollment.opened": {
      const recovery =
        event.recoveryEligibleAt === null ? "" : ` Recovery eligible ${formatUtcMinute(event.recoveryEligibleAt)}.`
      return {
        title: "New device sign-in waiting",
        body: `Started ${occurred}.${recovery} Open scro to review or stop it.`,
      }
    }
    case "device.enrollment.recovery_ready": {
      const expiry = event.expiresAt === null ? "" : ` Expires ${formatUtcMinute(event.expiresAt)}.`
      return {
        title: "New-device recovery wait ended",
        body: `Recovery eligible since ${occurred}.${expiry} Not you? Open scro to stop it.`,
      }
    }
    case "device.enrollment.match_exhausted": {
      const recovery =
        event.recoveryEligibleAt === null
          ? " Number matching is closed."
          : ` Recovery wait unchanged (${formatUtcMinute(event.recoveryEligibleAt)}).`
      return {
        title: "New-device number matching ended",
        body: `Ended at ${occurred} after five wrong entries.${recovery} Not you? Open scro to stop it.`,
      }
    }
    case "device.enrollment.finished":
      return {
        title: "New device enrolled",
        body: `Finished at ${occurred}. Not you? Open scro to review devices or lock the vault.`,
      }
    case "device.enrollment.cancelled":
      return {
        title: "New-device sign-in cancelled",
        body: `Cancelled at ${occurred}. Open scro to review devices.`,
      }
    case "device.enrollment.blocked":
      return {
        title: "New-device sign-in blocked",
        body: `Stopped at ${occurred}. That device is blocked from enrolling. Open scro to review or lock the vault.`,
      }
    case "device.enrollment.expired":
      return {
        title: "New-device sign-in expired",
        body: `Expired at ${occurred} without finishing. Open scro to review devices.`,
      }
    case "device.forgotten":
      return {
        title: "A known device was forgotten",
        body: `Forgotten at ${occurred}. Its sessions ended. Not you? Open scro to review devices.`,
      }
    case "device.revoked_passkey_removed":
      return {
        title: "Known devices revoked after passkey removal",
        body: `Revoked at ${occurred} when a passkey was removed. Not you? Open scro to check passkeys and devices.`,
      }
    case "session.end_all":
      return {
        title: "Signed out everywhere",
        body: `All sessions ended at ${occurred}. Not you? Open scro to check your vault.`,
      }
  }
}

/** Renders channel-specific preview models for Web Push, iOS 1.0 Active APNs, and ntfy. */
export const renderSecurityNoticePreview = (
  event: DummySecurityEvent,
  vaultOrigin: string,
): RenderedSecurityNoticePreview => {
  const copy = renderCandidateCopy(event)
  const tag = securityNoticeTag(event.eventId)
  const url = buildReviewUrl(vaultOrigin, event.attemptId)
  const payload: WebPushPreviewPayload = {
    title: copy.title,
    body: copy.body,
    url,
    tag,
    waits: [],
  }
  const estimatedSealedBytes = PREVIEW_SEALED_OVERHEAD_BYTES + Buffer.byteLength(JSON.stringify(payload), "utf8")

  return {
    eventId: event.eventId,
    kind: event.kind,
    tag,
    url,
    copy,
    webPush: {
      payload,
      display: {
        title: payload.title,
        body: payload.body,
        tag: payload.tag,
        actions: [],
        data: {
          url: payload.url,
          waits: [],
        },
        badgeUpdate: null,
        sweepTriggered: false,
      },
    },
    apns: {
      relayRequest: {
        level: "active",
        ttlSeconds: PREVIEW_NOTICE_TTL_SECONDS,
      },
      apnsTransportHeaders: {
        "apns-push-type": "alert",
        "apns-priority": 10,
      },
      apnsOuterAlert: {
        aps: {
          alert: {
            title: "scro",
            body: "Open scro",
          },
          "mutable-content": 1,
          "interruption-level": "active",
          sound: "default",
        },
      },
      entitlementsRequested: [],
      decryptedDisplayPayload: payload,
      extensionFallbackDisplay: {
        title: "scro",
        body: "Open scro",
        interruptionLevel: "active",
      },
      estimatedSealedBytes,
    },
    ntfy: {
      title: copy.title,
      titleHeader: encodeNtfyTitle(copy.title),
      body: copy.body,
      click: url,
      tags: "lock",
    },
  }
}
