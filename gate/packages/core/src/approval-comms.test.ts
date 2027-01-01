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
    expect(secretShape("OPENAI_API_KEY=supersecretvalue123")).toBeDefined()
    expect(secretShape("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk")).toBeDefined()
    expect(secretShape("scro_abc1234567890xyz")).toBeDefined()
    expect(secretShape("Is staging-preview-old empty after PR #42?")).toBeUndefined()
    expect(secretShape("task-123456789012 is finished")).toBeUndefined()
  })

  it("blocks URLs, URI schemes, domain links, and handoff fragments without false positives on dotted identifiers", () => {
    expect(hasBlockedLinkOrFragment("see https://evil.example.com/steal")).toBeDefined()
    expect(hasBlockedLinkOrFragment("open scro://approve/123")).toBeDefined()
    expect(hasBlockedLinkOrFragment("javascript:alert(1)")).toBeDefined()
    expect(hasBlockedLinkOrFragment("visit example.com/auth")).toBeDefined()
    expect(hasBlockedLinkOrFragment("check #approval=abc")).toBeDefined()
    expect(hasBlockedLinkOrFragment("use #mint=xyz")).toBeDefined()
    expect(hasBlockedLinkOrFragment("//evil.com/path")).toBeDefined()
    // Technical names and actions must pass cleanly.
    expect(hasBlockedLinkOrFragment("Why does this bundle include secrets.write and kv.write?")).toBeUndefined()
    expect(hasBlockedLinkOrFragment("Did you verify users.sql and backfill.py on staging?")).toBeUndefined()
    expect(hasBlockedLinkOrFragment("PR #42 merged v1.2.3 cleanly.")).toBeUndefined()
  })

  it("defeats invisible-char obfuscation of secrets and links", () => {
    const zw = "\u200b"
    expect(validateCommsText(`ht${zw}tps://evil.com`, { direction: "agent", kind: "reply", maxChars: maxAgentReplyLength }).ok).toBe(false)
    expect(validateCommsText(`gh${zw}p_1234567890abcdef123456`, { direction: "human", kind: "question", maxChars: maxAskQuestionLength }).ok).toBe(false)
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
