/**
 * Shared approval communication constants, quarantine engine, turn-state
 * machine, and timeout clamping rules.
 *
 * Strictly generic over gate modules: names no service. All message and note
 * text is plain text only, checked bidirectionally for secrets and blocked
 * links/fragments, excluded from `audit_log` and telemetry, and purged 30 days
 * after the approval or bundle resolves.
 */
import { Schema } from "effect"
import { revealInvisible, stripInvisible } from "./intent-schema"

/** Maximum characters in a person's `Ask agent` question (UTF-16 code units). */
export const maxAskQuestionLength = 500
/** Maximum characters in an agent's solicited reply (UTF-16 code units). */
export const maxAgentReplyLength = 280
/** Maximum `Ask agent` question turns allowed on a single pending item. */
export const maxAskTurnsPerItem = 3
/** Default org/person maximum characters for creation-time `Agent note`. */
export const defaultAgentNoteMaxChars = 500
/** Hard upper ceiling for `agentNoteMaxChars` setting (`0` disables notes). */
export const maxAgentNoteMaxChars = 2000
/** Default `Ask agent` reply timeout in seconds. */
export const defaultReplyTimeoutSeconds = 45
/** Default org ceiling for `Ask agent` reply timeout in seconds (5 min). */
export const defaultOrgMaxReplyTimeoutSeconds = 300
/** Hard ceiling for reply timeout in seconds (15 min). */
export const hardMaxReplyTimeoutSeconds = 900
/** Maximum inline proxy hold ceiling across all gates (90s). */
export const maxHoldMillisCeiling = 90_000
/** Hard lifetime cap from `created_at` when refreshing deadlines during Q&A (24h). */
export const maxConversationLifetimeMs = 24 * 60 * 60_000
/** Lifetime of a staged creation-time note token (`ntk_...`). */
export const stagedNoteTtlMs = 60_000
/** Retention period for approval messages and notes after item resolution (30d). */
export const messageRetentionAfterEndMs = 30 * 24 * 60 * 60_000
/** Maximum ACK timeout request in milliseconds (hard ceiling 15 min). */
export const maxAckTimeoutSeconds = hardMaxReplyTimeoutSeconds
/** Minimum ACK timeout in seconds when extending a working deadline. */
export const minAckTimeoutSeconds = 1

/** Wire format of a staged creation-time note token (`ntk_<...>`). */
export const stagedNoteTokenPattern = /^ntk_[A-Za-z0-9_-]{16,64}$/

/** Orthogonal turn state on a pending approval or bundle. */
export const TurnState = Schema.Literals(["waiting_for_person", "waiting_for_agent", "replied", "timed_out"])
export type TurnState = typeof TurnState.Type

/** Kind of message stored in `approval_messages`. */
export const ApprovalMessageKind = Schema.Literals(["question", "reply", "note"])
export type ApprovalMessageKind = typeof ApprovalMessageKind.Type

/** Machine-readable validation and lifecycle error codes for approval comms. */
export const CommsErrorCode = Schema.Literals([
  "secret_detected",
  "link_blocked",
  "message_empty",
  "message_too_long",
  "agent_notes_disabled",
  "agent_note_too_long",
  "max_turns_reached",
  "non_interactive",
  "not_waiting_for_agent",
  "not_pending",
])
export type CommsErrorCode = typeof CommsErrorCode.Type

/** One stored approval or bundle message returned to Gate Web / agent API. */
export const ApprovalMessage = Schema.Struct({
  id: Schema.String,
  kind: ApprovalMessageKind,
  text: Schema.String,
  createdAt: Schema.Number,
  replyId: Schema.optionalKey(Schema.NullOr(Schema.String)),
})
export type ApprovalMessage = typeof ApprovalMessage.Type

/** Request body for `POST /v1/agent/notes/stage`. */
export const StageAgentNoteBody = Schema.Struct({
  note: Schema.String,
})

/** Request body for `POST /v1/agent/approvals/{id}/note`. */
export const AttachAgentNoteBody = Schema.Struct({
  note: Schema.String,
})

/** Request body for `POST /v1/agent/approvals/{id}/reply` and bundle reply. */
export const AgentReplyBody = Schema.Struct({
  message: Schema.String,
  replyId: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(128)),
})

/** Request body for `POST /v1/agent/approvals/{id}/ack` and bundle ack. */
export const AgentAckBody = Schema.Struct({
  timeoutSeconds: Schema.optionalKey(Schema.Number),
})

/** Request body for `POST /api/approvals/{id}/ask` and bundle ask. */
export const PersonAskBody = Schema.Struct({
  text: Schema.String,
})

/** Checks whether a Unicode code point is an extended invisible/filler/separator char. */
const isExtendedInvisible = (cp: number): boolean =>
  cp === 0x034f ||
  cp === 0x115f ||
  cp === 0x1160 ||
  cp === 0x17b4 ||
  cp === 0x17b5 ||
  (cp >= 0x180b && cp <= 0x180d) ||
  cp === 0x180f ||
  cp === 0x2028 ||
  cp === 0x2029 ||
  cp === 0x2800 ||
  cp === 0x3164 ||
  (cp >= 0xfe00 && cp <= 0xfe0f) ||
  cp === 0xffa0 ||
  (cp >= 0xe0100 && cp <= 0xe01ef)

/** Strips extended invisible/filler characters by code point (avoids combining character-class regexes). */
const stripExtendedInvisible = (text: string): string => {
  let out = ""
  for (const ch of text) {
    const cp = ch.codePointAt(0)
    if (cp !== undefined && !isExtendedInvisible(cp)) out += ch
  }
  return out
}

/** Replaces extended invisible/filler characters with visible `⟨U+XXXX⟩` markers. */
const revealExtendedInvisible = (text: string): string => {
  let out = ""
  for (const ch of text) {
    const cp = ch.codePointAt(0)
    if (cp !== undefined && isExtendedInvisible(cp)) {
      out += `⟨U+${cp.toString(16).toUpperCase().padStart(4, "0")}⟩`
    } else {
      out += ch
    }
  }
  return out
}

/** Strips both base and extended invisible formatting/filler characters. */
const stripAllInvisible = (text: string): string => stripExtendedInvisible(stripInvisible(text))

/** Distinct text forms checked by quarantine detectors (`raw`, stripped, and NFKC). */
const detectionForms = (text: string): readonly string[] => {
  const stripped = stripAllInvisible(text)
  const nfkc = stripped.normalize("NFKC")
  return [text, stripped, nfkc, stripAllInvisible(text.normalize("NFKC"))]
}

/** Known secret token prefixes ported from `gate/apps/cli/src/doctor.ts`. */
const secretPrefixes: ReadonlyArray<readonly [string, string]> = [
  ["github_pat_", "a GitHub token"],
  ["ghp_", "a GitHub token"],
  ["gho_", "a GitHub token"],
  ["ghu_", "a GitHub token"],
  ["ghs_", "a GitHub token"],
  ["ghr_", "a GitHub token"],
  ["glpat-", "a GitLab token"],
  ["sk-ant-", "an Anthropic key"],
  ["sk_live_", "a Stripe secret key"],
  ["sk_test_", "a Stripe test key"],
  ["rk_live_", "a Stripe restricted key"],
  ["sk-", "an API key"],
  ["xoxb-", "a Slack token"],
  ["xoxp-", "a Slack token"],
  ["xoxe", "a Slack token"],
  ["xapp-", "a Slack app-level token"],
  ["AKIA", "an AWS access key"],
  ["ASIA", "a temporary AWS key"],
  ["hf_", "a Hugging Face token"],
  ["npm_", "an npm token"],
  ["pypi-", "a PyPI token"],
  ["AIza", "a Google API key"],
  ["ya29.", "a Google access token"],
  ["polar_oat_", "a Polar token"],
  ["polar_pat_", "a Polar token"],
  ["pscale_tkn_", "a PlanetScale token"],
  ["ss_admin_", "a broker admin token"],
  ["fm2_", "a Fly.io token"],
  ["fo1_", "a Fly.io token"],
  ["scro_", "a scro token"],
  ["scrofw_", "a scro forwarder token"],
  ["scrogw_", "a scro gateway token"],
]

const slackWebhookPattern = /hooks\.slack(?:-gov)?\.com\/(?:services|workflows|triggers)\//i
const flyV1Pattern = /\bFlyV1\s+[A-Za-z0-9+/=_-]{16,}/
const privateKeyPattern = /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----/
const jwtPattern = /(?:^|[^A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/
const bearerSecretPattern = /\b(?:bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{16,}/i
const credentialedUriPattern = /[a-z][a-z0-9+.-]*:\/\/[^/\s:@?#]+:[^/\s@?#]+@[^\s/]+/i
const secretEnvAssignPattern =
  /(?:^|[\s;,{"'])(?:[A-Z][A-Z0-9_]*(?:_TOKEN|_SECRET|_PASSWORD|_PASSWD|_PAT|_API_?KEY|_ACCESS_KEY|_PRIVATE_KEY|_CREDENTIAL|_CREDENTIALS)|PASSWORD|PASSWD|SECRET|API_?KEY|TOKEN)["']?\s*[:=]\s*["']?([^\s"',}]{8,})["']?/i

const prefixMatchers = secretPrefixes.map(([prefix, label]) => ({
  label,
  pattern: new RegExp(`(?:^|[^A-Za-z0-9])${prefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}[A-Za-z0-9_.-]{10,}`),
}))

/**
 * Returns a human-readable description when `text` contains a secret-shaped
 * token, key, webhook, private key, JWT, credentialed URI, or assignment; else `undefined`.
 */
export const secretShape = (text: string): string | undefined => {
  for (const candidate of detectionForms(text)) {
    if (slackWebhookPattern.test(candidate)) return "a Slack webhook URL"
    if (privateKeyPattern.test(candidate)) return "a private key"
    if (credentialedUriPattern.test(candidate)) return "a URL with embedded credentials"
    if (flyV1Pattern.test(candidate)) return "a Fly.io token"
    if (jwtPattern.test(candidate)) return "a signed token"
    for (const { label, pattern } of prefixMatchers) {
      if (pattern.test(candidate)) return label
    }
    const assigned = secretEnvAssignPattern.exec(candidate)
    if (assigned?.[1] !== undefined && !assigned[1].startsWith("$")) {
      return "a value under a secret's name"
    }
    if (bearerSecretPattern.test(candidate)) return "an authorization credential"
  }
  return undefined
}

const anySchemeAuthorityPattern = /[a-z][a-z0-9+.-]*:\/\//i
const blockedSchemePattern =
  /(?:^|[^A-Za-z0-9])(?:https?|scro|javascript|data|vbscript|file|ftp|mailto|tel|itms-services|shortcuts|sms|otpauth|ssh):/i
const blockedFragmentPattern = /#(?:approval|mint|policy|unlock|unfreeze|offer|request|renew|credential|machine|setup|code|bind|signin)=/i
const protocolRelativePattern = /(?:^|[\s(<"'[:])\/\/[A-Za-z0-9.-]+\.[A-Za-z]{2,}/
const domainLinkPattern =
  /(?:^|[\s(<"'[:])(?:www\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.(?:com|org|net|io|dev|app|ai|co|edu|gov|me|sh|uk|de|fr|jp|ly|gg|xyz|cloud|site|info|biz|tv|to|cc|so|is|it|nl|se|no|fi|pl|ru|cn|au|ca|br|xn--[a-z0-9-]+)(?:[:/?#][^\s)]*)?(?=$|[\s)>.,"'!?;:\]])/i
const bareDomainPathPattern = /(?:^|[^A-Za-z0-9.-])[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,24}(?::\d{1,5})?\//i
const ipv4UrlPattern = /(?:^|[\s(<"'[:])\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:\/[^\s)]*)?(?=$|[\s)>.,"'!?;:\]])/
const localhostPortPattern = /(?:^|[\s(<"'[:])localhost:\d{1,5}(?:\/[^\s)]*)?(?=$|[\s)>.,"'!?;:\]])/i
const ipv6UrlPattern = /\[[0-9a-f]*:[0-9a-f:]*:[0-9a-f:]*\](?::\d+)?(?:\/[^\s)]*)?/i

/**
 * Blocks URLs, URI schemes, protocol-relative links, domain links, bare-domain
 * paths/ports, localhost ports, IPv4/IPv6 URLs, punycode links, and Vault hash fragments.
 */
export const hasBlockedLinkOrFragment = (text: string): string | undefined => {
  for (const candidate of detectionForms(text)) {
    if (blockedFragmentPattern.test(candidate)) return "handoff fragments are not allowed"
    if (anySchemeAuthorityPattern.test(candidate) || blockedSchemePattern.test(candidate)) return "links and URI schemes are not allowed"
    if (protocolRelativePattern.test(candidate)) return "links are not allowed"
    if (localhostPortPattern.test(candidate)) return "links are not allowed"
    if (ipv6UrlPattern.test(candidate)) return "IP addresses and URLs are not allowed"
    if (domainLinkPattern.test(candidate) || bareDomainPathPattern.test(candidate)) return "domain links are not allowed"
    if (ipv4UrlPattern.test(candidate)) return "IP addresses and URLs are not allowed"
  }
  return undefined
}

/** Strips invisible/control formatting characters from human-authored text. */
export const sanitizeHumanText = (raw: string): string => stripAllInvisible(raw).trim()

/** Renders agent-authored text with base and extended invisible Unicode characters made visible. */
export const formatAgentText = (raw: string): string => revealExtendedInvisible(revealInvisible(raw))

export type ValidateCommsResult =
  | { readonly ok: true; readonly text: string }
  | { readonly ok: false; readonly code: CommsErrorCode; readonly message: string }

/**
 * Validates and normalizes plain-text approval communication content.
 * Runs bidirectional `secretShape` and link/fragment checks against both raw
 * and invisible-stripped text so invisible characters cannot bypass filtering.
 */
export const validateCommsText = (
  raw: string,
  options: {
    readonly direction: "human" | "agent"
    readonly kind: ApprovalMessageKind
    readonly maxChars: number
  },
): ValidateCommsResult => {
  if (options.kind === "note" && options.maxChars <= 0) {
    return { ok: false, code: "agent_notes_disabled", message: "Agent notes are disabled in settings." }
  }
  const normalized = options.direction === "human" ? sanitizeHumanText(raw) : raw.trim()
  if (normalized.length === 0) {
    return { ok: false, code: "message_empty", message: "Message cannot be empty." }
  }
  if (normalized.length > options.maxChars) {
    return {
      ok: false,
      code: options.kind === "note" ? "agent_note_too_long" : "message_too_long",
      message:
        options.kind === "note"
          ? `Agent note exceeds maximum length of ${options.maxChars} characters.`
          : `Message exceeds maximum length of ${options.maxChars} characters.`,
    }
  }
  const secret = secretShape(raw)
  if (secret !== undefined) {
    return {
      ok: false,
      code: "secret_detected",
      message:
        options.direction === "human"
          ? `Looks like ${secret} — never paste secrets here.`
          : `Message rejected: looks like ${secret}.`,
    }
  }
  const link = hasBlockedLinkOrFragment(raw)
  if (link !== undefined) {
    return {
      ok: false,
      code: "link_blocked",
      message: `Plain text only — ${link}.`,
    }
  }
  return { ok: true, text: normalized }
}

/** Clamps a requested inline proxy hold duration to `[0 .. moduleMaxHoldMillis]`. */
export const clampHoldMillis = (requested: number | undefined, moduleMaxHoldMillis: number): number => {
  const ceiling = Math.max(0, Math.min(maxHoldMillisCeiling, Math.trunc(moduleMaxHoldMillis)))
  if (requested === undefined || !Number.isFinite(requested)) return ceiling
  return Math.max(0, Math.min(ceiling, Math.trunc(requested)))
}

/** Clamps a requested `Ask agent` reply timeout in seconds to `[0 .. orgMaxSeconds]`. */
export const clampReplyTimeoutSeconds = (
  requestedSeconds: number | undefined,
  defaultSeconds: number,
  orgMaxSeconds: number,
): number => {
  const orgCap = Math.max(0, Math.min(hardMaxReplyTimeoutSeconds, Math.trunc(orgMaxSeconds)))
  const base = Math.max(0, Math.min(orgCap, Math.trunc(defaultSeconds)))
  if (requestedSeconds === undefined || !Number.isFinite(requestedSeconds)) return base
  return Math.max(0, Math.min(orgCap, Math.trunc(requestedSeconds)))
}

/** Clamps an agent ACK extension timeout in seconds to `[1 .. orgMaxSeconds]`. */
export const clampAckTimeoutSeconds = (requestedSeconds: number | undefined, fallbackSeconds: number, orgMaxSeconds: number): number => {
  const orgCap = Math.max(minAckTimeoutSeconds, Math.min(hardMaxReplyTimeoutSeconds, Math.trunc(orgMaxSeconds)))
  const raw = requestedSeconds === undefined || !Number.isFinite(requestedSeconds) ? fallbackSeconds : requestedSeconds
  return Math.max(minAckTimeoutSeconds, Math.min(orgCap, Math.trunc(raw)))
}

/** Clamps `agentNoteMaxChars` setting into `[0 .. maxAgentNoteMaxChars]`. */
export const clampAgentNoteMaxChars = (value: number): number => {
  if (!Number.isFinite(value)) return defaultAgentNoteMaxChars
  return Math.max(0, Math.min(maxAgentNoteMaxChars, Math.trunc(value)))
}

/**
 * Computes a conversation-aware deadline refresh:
 * `min(createdAt + 24h, max(currentDeadline, now + pendingTtlMs))`.
 */
export const refreshedConversationDeadline = (
  createdAt: number,
  currentDeadline: number | null,
  now: number,
  ttlMs: number,
): number => {
  const hardCap = createdAt + maxConversationLifetimeMs
  const candidate = Math.max(currentDeadline ?? now, now + ttlMs)
  return Math.min(hardCap, candidate)
}

/** Legal transitions of the orthogonal `turn_state` machine on a pending item. */
export const isLegalTurnTransition = (
  from: TurnState,
  event: "ask" | "reply" | "timeout" | "cancel",
): boolean => {
  switch (event) {
    case "ask":
      return from === "waiting_for_person" || from === "replied" || from === "timed_out"
    case "reply":
      return from === "waiting_for_agent" || from === "timed_out"
    case "timeout":
      return from === "waiting_for_agent"
    case "cancel":
      return from === "waiting_for_agent"
  }
}
