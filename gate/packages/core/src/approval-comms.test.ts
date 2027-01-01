import { describe, expect, it } from "vitest"
import {
  clampAckTimeoutSeconds,
  clampAgentNoteMaxChars,
  clampHoldMillis,
  clampReplyTimeoutSeconds,
  hasBlockedLinkOrFragment,
  isLegalTurnTransition,
  maxAskQuestionLength,
  maxAgentReplyLength,
  maxConversationLifetimeMs,
  refreshedConversationDeadline,
  secretShape,
  validateCommsText,
} from "./approval-comms"

describe("approval-comms quarantine engine", () => {
  it("detects secret-shaped values across providers and assignments", () => {
    expect(secretShape("here is ghp_1234567890abcdef123456")).toBeDefined()
    expect(secretShape("use github_pat_11ABCDEF1234567890")).toBeDefined()
    expect(secretShape("key sk-ant-api03-abcdefghijklmnop")).toBeDefined()
    expect(secretShape("token sk-proj1234567890abcd")).toBeDefined()
    expect(secretShape("AKIAIOSFODNN7EXAMPLE123")).toBeDefined()
    expect(secretShape("xoxb-1234567890-abcdef")).toBeDefined()
    expect(secretShape("AIzaSyA1234567890abcdefg")).toBeDefined()
    expect(secretShape("-----BEGIN RSA PRIVATE KEY-----")).toBeDefined()
    expect(secretShape("-----BEGIN PGP PRIVATE KEY BLOCK-----")).toBeDefined()
    expect(secretShape("OPENAI_API_KEY=supersecretvalue123")).toBeDefined()
    expect(secretShape('{"api_key":"supersecretvalue123"}')).toBeDefined()
    expect(secretShape("postgres://admin:s3cr3tpass@db.internal/prod")).toBeDefined()
    expect(secretShape("sk_live_1234567890abcdef")).toBeDefined()
    expect(secretShape("key_ghp_1234567890abcdef123456")).toBeDefined()
    expect(secretShape("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk")).toBeDefined()
    expect(secretShape("scro_abc1234567890xyz")).toBeDefined()
    expect(secretShape("Is staging-preview-old empty after PR #42?")).toBeUndefined()
    expect(secretShape("task-123456789012 is finished")).toBeUndefined()
  })

  it("blocks URLs, URI schemes, domain links, and handoff fragments without false positives on dotted identifiers", () => {
    expect(hasBlockedLinkOrFragment("see https://evil.example.com/steal")).toBeDefined()
    expect(hasBlockedLinkOrFragment("_https://evil.example.com")).toBeDefined()
    expect(hasBlockedLinkOrFragment("a_scro://approve/123")).toBeDefined()
    expect(hasBlockedLinkOrFragment("x_javascript:alert(1)")).toBeDefined()
    expect(hasBlockedLinkOrFragment("custom+proto://host/path")).toBeDefined()
    expect(hasBlockedLinkOrFragment("open scro://approve/123")).toBeDefined()
    expect(hasBlockedLinkOrFragment("javascript:alert(1)")).toBeDefined()
    expect(hasBlockedLinkOrFragment("visit example.com/auth")).toBeDefined()
    expect(hasBlockedLinkOrFragment("[example.com/auth]")).toBeDefined()
    expect(hasBlockedLinkOrFragment("http://xn--e1afmkfd.xn--p1ai")).toBeDefined()
    expect(hasBlockedLinkOrFragment("evil.xn--p1ai/auth")).toBeDefined()
    expect(hasBlockedLinkOrFragment("localhost:3000/api")).toBeDefined()
    expect(hasBlockedLinkOrFragment("[::1]:8080/admin")).toBeDefined()
    expect(hasBlockedLinkOrFragment("evil.online/login")).toBeDefined()
    expect(hasBlockedLinkOrFragment("evil.tech/login")).toBeDefined()
    expect(hasBlockedLinkOrFragment("evil.link/login")).toBeDefined()
    expect(hasBlockedLinkOrFragment("open_evil.com/x")).toBeDefined()
    expect(hasBlockedLinkOrFragment("itms-services://install")).toBeDefined()
    expect(hasBlockedLinkOrFragment("shortcuts://run-shortcut")).toBeDefined()
    expect(hasBlockedLinkOrFragment("sms:+15551234567")).toBeDefined()
    expect(hasBlockedLinkOrFragment("otpauth://totp/acme")).toBeDefined()
    expect(hasBlockedLinkOrFragment("ssh:git@example")).toBeDefined()
    expect(hasBlockedLinkOrFragment("check #approval=abc")).toBeDefined()
    expect(hasBlockedLinkOrFragment("use #mint=xyz")).toBeDefined()
    expect(hasBlockedLinkOrFragment("open #policy=draft1")).toBeDefined()
    expect(hasBlockedLinkOrFragment("open #unlock=now")).toBeDefined()
    expect(hasBlockedLinkOrFragment("open #signin=code")).toBeDefined()
    expect(hasBlockedLinkOrFragment("//evil.com/path")).toBeDefined()
    // Technical names, versions, and [HH:MM] timestamps must pass cleanly.
    expect(hasBlockedLinkOrFragment("Why does this bundle include secrets.write and kv.write?")).toBeUndefined()
    expect(hasBlockedLinkOrFragment("Did you verify users.sql and backfill.py on staging?")).toBeUndefined()
    expect(hasBlockedLinkOrFragment("PR #42 merged v1.2.3 cleanly at [12:34].")).toBeUndefined()
  })

  it("defeats invisible-char and NFKC obfuscation of secrets and links", () => {
    for (const inv of ["\u200b", "\u034f", "\u180b", "\u180f", "\ufe0f", "\u3164", "\u2800", "\u2028"]) {
      expect(validateCommsText(`ht${inv}tps://evil.com`, { direction: "agent", kind: "reply", maxChars: maxAgentReplyLength }).ok).toBe(false)
      expect(validateCommsText(`gh${inv}p_1234567890abcdef123456`, { direction: "human", kind: "question", maxChars: maxAskQuestionLength }).ok).toBe(false)
    }
    // NFKC fullwidth scheme bypass.
    expect(validateCommsText("ｈｔｔｐｓ://evil.com", { direction: "agent", kind: "reply", maxChars: maxAgentReplyLength }).ok).toBe(false)
  })

  it("strips invisible chars from human questions and enforces lengths", () => {
    const res = validateCommsText("  Why\u200b delete this?  ", {
      direction: "human",
      kind: "question",
      maxChars: maxAskQuestionLength,
    })
    expect(res).toEqual({ ok: true, text: "Why delete this?" })
    expect(validateCommsText("   ", { direction: "human", kind: "question", maxChars: 500 }).ok).toBe(false)
    expect(validateCommsText("a".repeat(281), { direction: "agent", kind: "reply", maxChars: maxAgentReplyLength })).toMatchObject({
      ok: false,
      code: "message_too_long",
    })
    expect(validateCommsText("note", { direction: "agent", kind: "note", maxChars: 0 })).toMatchObject({
      ok: false,
      code: "agent_notes_disabled",
    })
    expect(validateCommsText("a".repeat(11), { direction: "agent", kind: "note", maxChars: 10 })).toMatchObject({
      ok: false,
      code: "agent_note_too_long",
    })
  })

  it("clamps hold, reply, ack timeouts and note max chars safely", () => {
    expect(clampHoldMillis(10_000, 0)).toBe(0)
    expect(clampHoldMillis(120_000, 50_000)).toBe(50_000)
    expect(clampHoldMillis(-5, 90_000)).toBe(0)
    expect(clampHoldMillis(15_000, 90_000)).toBe(15_000)
    expect(clampReplyTimeoutSeconds(9999, 45, 300)).toBe(300)
    expect(clampReplyTimeoutSeconds(0, 45, 300)).toBe(0)
    expect(clampReplyTimeoutSeconds(undefined, 45, 300)).toBe(45)
    expect(clampAckTimeoutSeconds(0, 45, 300)).toBe(1)
    expect(clampAckTimeoutSeconds(999, 45, 300)).toBe(300)
    expect(clampAgentNoteMaxChars(-10)).toBe(0)
    expect(clampAgentNoteMaxChars(5000)).toBe(2000)
  })

  it("caps conversation deadline refreshes at createdAt + 24h", () => {
    const createdAt = 1_000
    const hour = 60 * 60_000
    expect(refreshedConversationDeadline(createdAt, createdAt + hour, createdAt + 30 * 60_000, hour)).toBe(
      createdAt + 90 * 60_000,
    )
    expect(
      refreshedConversationDeadline(createdAt, createdAt + 23 * hour, createdAt + 23.5 * hour, hour),
    ).toBe(createdAt + maxConversationLifetimeMs)
  })

  it("enforces turn state transitions", () => {
    expect(isLegalTurnTransition("waiting_for_person", "ask")).toBe(true)
    expect(isLegalTurnTransition("waiting_for_agent", "reply")).toBe(true)
    expect(isLegalTurnTransition("timed_out", "reply")).toBe(true)
    expect(isLegalTurnTransition("waiting_for_agent", "ask")).toBe(false)
    expect(isLegalTurnTransition("waiting_for_person", "reply")).toBe(false)
    expect(isLegalTurnTransition("replied", "cancel")).toBe(false)
  })
})
