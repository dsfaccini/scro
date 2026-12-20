/**
 * Shared display and invariant checks for the R21 security notices preview.
 * Uses only `node:assert/strict` so both the standalone single-file runner and
 * Vitest exercise the exact same assertions.
 */
import assert from "node:assert/strict"
import { FakeDeliveryCollector, formatDisplayReport } from "./collector"
import {
  type DummySecurityEventKind,
  PREVIEW_SEALED_NOTICE_MAX_BYTES,
  buildReviewUrl,
  encodeNtfyTitle,
  renderSecurityNoticePreview,
} from "./copy"
import {
  DUMMY_SECURITY_EVENTS,
  SYNTHETIC_FORBIDDEN_CONTEXT,
  SYNTHETIC_PREVIEW_NOW,
  SYNTHETIC_RECIPIENTS,
  SYNTHETIC_VAULT_ORIGIN,
} from "./fixtures"

const ALL_EXPECTED_KINDS: readonly DummySecurityEventKind[] = [
  "device.enrollment.opened",
  "device.enrollment.recovery_ready",
  "device.enrollment.match_exhausted",
  "device.enrollment.finished",
  "device.enrollment.cancelled",
  "device.enrollment.blocked",
  "device.enrollment.expired",
  "device.forgotten",
  "device.revoked_passkey_removed",
  "session.end_all",
]

export interface PreviewCheckCase {
  readonly name: string
  readonly run: () => void
}

const requireDefined = <T>(value: T | undefined, label: string): T => {
  if (value === undefined) throw new Error(`expected ${label} to be defined`)
  return value
}

export const previewCheckCases: readonly PreviewCheckCase[] = [
  {
    name: "renders candidate copy for all 10 R21 security notice kinds with accepted titles and UTC timestamps",
    run: () => {
      const rendered = DUMMY_SECURITY_EVENTS.map((event) =>
        renderSecurityNoticePreview(event, SYNTHETIC_VAULT_ORIGIN),
      )
      const seenKinds = new Set(rendered.map((item) => item.kind))
      for (const kind of ALL_EXPECTED_KINDS) {
        assert.equal(seenKinds.has(kind), true, `missing dummy event for kind ${kind}`)
      }

      const openedWithRecovery = requireDefined(
        rendered.find((item) => item.eventId === "ZXZ0LW9wZW5lZC0wMDAwMQ"),
        "openedWithRecovery",
      )
      assert.equal(openedWithRecovery.copy.title, "New device sign-in waiting")
      assert.equal(
        openedWithRecovery.copy.body,
        "Started 2026-12-14 00:00 UTC. Recovery eligible 2026-12-15 00:00 UTC. Open scro to review or stop it.",
      )
      assert.equal(
        openedWithRecovery.url,
        "https://vault.fixture.invalid/#device-review=YXR0ZW1wdC1icm93c2VyMQ",
      )
      assert.equal(openedWithRecovery.tag, "scro-sec:ZXZ0LW9wZW5lZC0wMDAwMQ")

      const openedWithoutRecovery = requireDefined(
        rendered.find((item) => item.eventId === "ZXZ0LW9wZW5lZC1ub3JlYw"),
        "openedWithoutRecovery",
      )
      assert.equal(
        openedWithoutRecovery.copy.body,
        "Started 2026-12-14 00:00 UTC. Open scro to review or stop it.",
      )

      const recoveryReady = requireDefined(
        rendered.find((item) => item.kind === "device.enrollment.recovery_ready"),
        "recoveryReady",
      )
      assert.equal(recoveryReady.copy.title, "New-device recovery wait ended")
      assert.match(recoveryReady.copy.body, /2026-12-15 00:00 UTC/)
      assert.match(recoveryReady.copy.body, /2026-12-22 00:00 UTC/)

      const exhausted = requireDefined(
        rendered.find((item) => item.eventId === "ZXZ0LW1leGhhdXN0MDAwNQ"),
        "exhausted",
      )
      const blocked = requireDefined(
        rendered.find((item) => item.kind === "device.enrollment.blocked"),
        "blocked",
      )
      assert.notEqual(exhausted.copy.title, blocked.copy.title)
      assert.notEqual(exhausted.copy.body, blocked.copy.body)
      assert.match(exhausted.copy.body, /Recovery wait unchanged \(2026-12-15 00:00 UTC\)/)
      assert.match(blocked.copy.body, /blocked from enrolling/)

      for (const item of rendered) {
        assert.match(item.copy.body, /\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC/)
        assert.equal(item.url.startsWith(`${SYNTHETIC_VAULT_ORIGIN}/#`), true)
      }
    },
  },
  {
    name: "keeps matching numbers, browser labels, passkey names, device IDs, and waiting state out of every channel",
    run: () => {
      const collector = new FakeDeliveryCollector(SYNTHETIC_VAULT_ORIGIN)
      const batches = DUMMY_SECURITY_EVENTS.map((event) =>
        collector.collect(event, SYNTHETIC_RECIPIENTS, { nowIso: SYNTHETIC_PREVIEW_NOW }),
      )

      const forbiddenTokens = [
        SYNTHETIC_FORBIDDEN_CONTEXT.matchNumber,
        SYNTHETIC_FORBIDDEN_CONTEXT.userAgentLabel,
        ...SYNTHETIC_FORBIDDEN_CONTEXT.passkeyNames,
        ...SYNTHETIC_FORBIDDEN_CONTEXT.deviceIds,
        ...SYNTHETIC_FORBIDDEN_CONTEXT.waitingIds,
        SYNTHETIC_FORBIDDEN_CONTEXT.setupCode,
      ]

      for (const batch of batches) {
        const serializedRendered = JSON.stringify(batch.rendered)
        for (const token of forbiddenTokens) {
          assert.equal(
            serializedRendered.includes(token),
            false,
            `forbidden token "${token}" leaked into rendered preview for ${batch.rendered.kind}`,
          )
        }
        assert.deepEqual(Object.keys(batch.rendered.webPush.payload).sort(), [
          "body",
          "tag",
          "title",
          "url",
          "waits",
        ])
        assert.deepEqual(Object.keys(batch.rendered.apns.decryptedDisplayPayload).sort(), [
          "body",
          "tag",
          "title",
          "url",
          "waits",
        ])
        assert.equal("waiting" in batch.rendered.webPush.payload, false)
        assert.equal("waiting" in batch.rendered.apns.decryptedDisplayPayload, false)
        assert.deepEqual(batch.rendered.webPush.payload.waits, [])
        assert.deepEqual(batch.rendered.webPush.display.actions, [])
        assert.equal(batch.rendered.webPush.display.badgeUpdate, null)
        assert.equal(batch.rendered.webPush.display.sweepTriggered, false)
        assert.equal(batch.rendered.ntfy.titleHeader, encodeNtfyTitle(batch.rendered.copy.title))
      }

      const serializedDeliveries = JSON.stringify(collector.allDeliveries)
      for (const token of forbiddenTokens) {
        assert.equal(
          serializedDeliveries.includes(token),
          false,
          `forbidden token "${token}" leaked into collector deliveries`,
        )
      }
    },
  },
  {
    name: "uses the cleared iOS 1.0 Active alert presentation and stays well within the APNs sealed payload ceiling",
    run: () => {
      for (const event of DUMMY_SECURITY_EVENTS) {
        const rendered = renderSecurityNoticePreview(event, SYNTHETIC_VAULT_ORIGIN)
        assert.equal(rendered.apns.relayRequest.level, "active")
        assert.equal(rendered.apns.apnsOuterAlert.aps["interruption-level"], "active")
        assert.equal(rendered.apns.apnsOuterAlert.aps["mutable-content"], 1)
        assert.deepEqual(rendered.apns.apnsOuterAlert.aps.alert, { title: "scro", body: "Open scro" })
        assert.equal(rendered.apns.apnsOuterAlert.aps.sound, "default")
        assert.equal(rendered.apns.apnsTransportHeaders["apns-push-type"], "alert")
        assert.equal(rendered.apns.apnsTransportHeaders["apns-priority"], 10)
        assert.deepEqual(rendered.apns.entitlementsRequested, [])
        assert.deepEqual(rendered.apns.extensionFallbackDisplay, {
          title: "scro",
          body: "Open scro",
          interruptionLevel: "active",
        })
        assert.equal(JSON.stringify(rendered.apns).includes("time-sensitive"), false)
        assert.equal(
          rendered.apns.estimatedSealedBytes <= PREVIEW_SEALED_NOTICE_MAX_BYTES,
          true,
          `sealed size ${rendered.apns.estimatedSealedBytes} exceeds ${PREVIEW_SEALED_NOTICE_MAX_BYTES}`,
        )
      }
    },
  },
  {
    name: "rejects non-HTTPS origins, extra origin segments, and malformed synthetic attempt IDs",
    run: () => {
      assert.throws(() => buildReviewUrl("http://vault.fixture.invalid", null), /https/)
      assert.throws(() => buildReviewUrl("https://vault.fixture.invalid/extra", null), /path, query, or fragment/)
      assert.throws(
        () => buildReviewUrl(SYNTHETIC_VAULT_ORIGIN, "bad/attempt?code=123456"),
        /invalid synthetic attemptId/,
      )
      assert.equal(buildReviewUrl(SYNTHETIC_VAULT_ORIGIN, null), "https://vault.fixture.invalid/#devices")
    },
  },
  {
    name: "delivers immediately across Web Push, APNs, and ntfy while enforcing synthetic lifecycle boundaries",
    run: () => {
      const collector = new FakeDeliveryCollector(SYNTHETIC_VAULT_ORIGIN)
      const firstEvent = requireDefined(DUMMY_SECURITY_EVENTS[0], "firstEvent")

      const batch = collector.collect(firstEvent, SYNTHETIC_RECIPIENTS, {
        nowIso: SYNTHETIC_PREVIEW_NOW,
      })

      const deliveredIds = batch.deliveries.map((entry) => entry.recipientId)
      assert.deepEqual(deliveredIds, [
        "webpush:known-muted-computer",
        "webpush:forgotten-within-expiry",
        "webpush:passkey-removed-within-24h",
        "apns:ios-known-phone",
        "apns:ios-forgotten-within-expiry",
        "ntfy:default",
      ])

      const skippedByRecipient = new Map(batch.skipped.map((entry) => [entry.recipientId, entry.reason]))
      assert.equal(skippedByRecipient.get("webpush:forgotten-expired"), "subscription_expired")
      assert.equal(skippedByRecipient.get("webpush:stopped-device"), "stopped")
      assert.equal(skippedByRecipient.get("webpush:passkey-removed-past-24h"), "passkey_window_ended")
      assert.equal(skippedByRecipient.get("apns:ios-relay-expired"), "relay_token_expired")

      const mutedKnown = requireDefined(
        batch.deliveries.find((entry) => entry.recipientId === "webpush:known-muted-computer"),
        "mutedKnown",
      )
      assert.equal(mutedKnown.bypassedOrdinaryControls.deliveredImmediately, true)
      assert.equal(mutedKnown.bypassedOrdinaryControls.ignoredPresence, "active_computer")
      assert.deepEqual(mutedKnown.bypassedOrdinaryControls.ignoredOrdinaryMutes, [
        "approval",
        "proposal",
        "lock",
        "key",
      ])

      const ntfyDelivery = requireDefined(
        batch.deliveries.find((entry) => entry.channel === "ntfy"),
        "ntfyDelivery",
      )
      assert.equal(ntfyDelivery.bypassedOrdinaryControls.ignoredOrdinaryNtfyMode, "muted")
      assert.equal(ntfyDelivery.payload.tags, "lock")
      assert.equal(ntfyDelivery.payload.click, batch.rendered.url)

      const securityOnlyDeliveries = batch.deliveries.filter(
        (entry) => entry.bypassedOrdinaryControls.securityOnlyRecipient,
      )
      assert.deepEqual(
        securityOnlyDeliveries.map((entry) => entry.recipientId),
        [
          "webpush:forgotten-within-expiry",
          "webpush:passkey-removed-within-24h",
          "apns:ios-forgotten-within-expiry",
          "ntfy:default",
        ],
      )
      assert.equal(encodeNtfyTitle("New-device sign-in blocked"), "New-device sign-in blocked")
      assert.match(encodeNtfyTitle("This wasn\u2019t me"), /^=\?UTF-8\?B\?[A-Za-z0-9+/=]+\?=$/)
    },
  },
  {
    name: "isolates per-channel failures, retries retryable or lost-ack sends, and never re-emits acked or permanent-gone recipients",
    run: () => {
      const collector = new FakeDeliveryCollector(SYNTHETIC_VAULT_ORIGIN)
      const event = requireDefined(DUMMY_SECURITY_EVENTS[0], "event")

      const firstPass = collector.collect(event, SYNTHETIC_RECIPIENTS, {
        nowIso: SYNTHETIC_PREVIEW_NOW,
        scriptedOutcomes: {
          "webpush:known-muted-computer": "retryable_error",
          "webpush:forgotten-within-expiry": "permanent_gone",
          "apns:ios-known-phone": "lost_ack",
          "apns:ios-forgotten-within-expiry": "acked",
          "webpush:passkey-removed-within-24h": "acked",
          "ntfy:default": "acked",
        },
      })

      // Failure in Web Push or lost ack in APNs never blocks ntfy or other eligible recipients.
      const firstOutcomes = new Map(firstPass.deliveries.map((entry) => [entry.recipientId, entry.outcome]))
      assert.equal(firstOutcomes.get("ntfy:default"), "acked")
      assert.equal(firstOutcomes.get("apns:ios-forgotten-within-expiry"), "acked")
      assert.equal(firstOutcomes.get("webpush:known-muted-computer"), "retryable_error")
      assert.equal(firstOutcomes.get("webpush:forgotten-within-expiry"), "permanent_gone")
      assert.equal(firstOutcomes.get("apns:ios-known-phone"), "lost_ack")

      // Retry pass: only retryable_error and lost_ack re-attempt; acked and permanent_gone are skipped.
      const secondPass = collector.collect(event, SYNTHETIC_RECIPIENTS, {
        nowIso: SYNTHETIC_PREVIEW_NOW,
      })
      assert.deepEqual(
        secondPass.deliveries.map((entry) => [entry.recipientId, entry.attempt, entry.outcome]),
        [
          ["webpush:known-muted-computer", 2, "acked"],
          ["apns:ios-known-phone", 2, "acked"],
        ],
      )
      const secondSkipped = new Map(secondPass.skipped.map((entry) => [entry.recipientId, entry.reason]))
      assert.equal(secondSkipped.get("ntfy:default"), "already_acked")
      assert.equal(secondSkipped.get("apns:ios-forgotten-within-expiry"), "already_acked")
      assert.equal(secondSkipped.get("webpush:passkey-removed-within-24h"), "already_acked")
      assert.equal(secondSkipped.get("webpush:forgotten-within-expiry"), "permanent_gone")

      // Third pass: every eligible recipient is now settled, so zero new deliveries emit.
      const thirdPass = collector.collect(event, SYNTHETIC_RECIPIENTS, {
        nowIso: SYNTHETIC_PREVIEW_NOW,
      })
      assert.equal(thirdPass.deliveries.length, 0)
    },
  },
  {
    name: "formats a human-readable display preview report across all dummy events",
    run: () => {
      const collector = new FakeDeliveryCollector(SYNTHETIC_VAULT_ORIGIN)
      const batches = DUMMY_SECURITY_EVENTS.map((event) =>
        collector.collect(event, SYNTHETIC_RECIPIENTS, { nowIso: SYNTHETIC_PREVIEW_NOW }),
      )
      const report = formatDisplayReport(batches)
      assert.match(report, /New device sign-in waiting/)
      assert.match(report, /New-device recovery wait ended/)
      assert.match(report, /New-device number matching ended/)
      assert.match(report, /level=active/)
      assert.match(report, /interruption-level=active/)
      assert.equal(report.includes("time-sensitive"), false)
    },
  },
]
