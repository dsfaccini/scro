import { assert, describe, it } from "@effect/vitest"
import {
  defaultAwsPayloadVisibility,
  defaultGcpPayloadVisibility,
  extractLlmPayload,
  payloadVisibilityLoosens,
  scrubCredentials,
} from "./llm-payload"
import {
  policyRedactedContext,
  truncatedAndUnshownFacts,
  unshownLimit,
  unshownNameLength,
  unshownProblem,
} from "./unshown"

describe("extractLlmPayload", () => {
  it("keeps per-gate absent defaults and loosening order", () => {
    assert.strictEqual(defaultAwsPayloadVisibility, "summary")
    assert.strictEqual(defaultGcpPayloadVisibility, "redacted")
    assert.isTrue(payloadVisibilityLoosens("full", "summary"))
    assert.isTrue(payloadVisibilityLoosens("full", "redacted"))
    assert.isTrue(payloadVisibilityLoosens("summary", "redacted"))
    assert.isFalse(payloadVisibilityLoosens("redacted", "summary"))
    assert.isFalse(payloadVisibilityLoosens("summary", "full"))
    assert.isFalse(payloadVisibilityLoosens("summary", "summary"))
  })

  it("extracts Converse shapes in summary mode with latest user prompt before system prompt and warning policy-redacted earlier turns", () => {
    const out = extractLlmPayload(
      {
        inferenceConfig: { maxTokens: 4096, temperature: 0.2, stopSequences: ["END"] },
        additionalModelRequestFields: { thinking: { type: "enabled", budget_tokens: 8192 }, reasoning_effort: "high" },
        system: [{ text: "Follow org safety rules." }],
        messages: [
          { role: "user", content: [{ text: "First hidden turn" }] },
          { role: "assistant", content: [{ text: "Earlier reply" }] },
          { role: "untrusted-custom-role", content: [{ text: "Latest message" }] },
          { role: "user", content: [{ text: "What is the status?" }] },
        ],
      },
      "summary",
    )
    const keys = out.facts.map((f) => f.key)
    assert.deepStrictEqual(keys, ["llm:params", "llm:turns", "llm:latest-user", "llm:system"])
    assert.strictEqual(out.facts[0]?.value, "maxTokens: 4096 · temperature: 0.2 · thinking: 8192")
    assert.notInclude(out.facts[0]?.value ?? "", "END")
    assert.notInclude(out.facts[0]?.value ?? "", "high")
    // Strict allowlisted role vocabulary: unknown role renders as "role".
    assert.strictEqual(out.facts[1]?.value, "4 turns (user → assistant → role → user) · 63 chars")
    assert.notInclude(out.facts[1]?.value ?? "", "untrusted-custom-role")
    assert.strictEqual(out.facts[2]?.label, "Latest user prompt")
    assert.strictEqual(out.facts[2]?.value, "What is the status?")
    assert.strictEqual(out.facts[3]?.label, "System prompt")
    assert.strictEqual(out.facts[3]?.value, "Follow org safety rules.")
    assert.strictEqual(out.earlierTurnsOmitted, 3)
    assert.include(out.policyRedacted, "messages (3 earlier turns)")
    assert.include(out.policyRedacted, "inferenceConfig.stopSequences")
    assert.include(out.policyRedacted, "additionalModelRequestFields.reasoning_effort")
    assert.deepStrictEqual(out.truncated, [])

    const facts = truncatedAndUnshownFacts(out.unshown, out.truncated, 1024, out.policyRedacted, "summary")
    const [ctx] = policyRedactedContext(facts)
    assert.strictEqual(ctx?.tone, "warning")
    assert.include(ctx?.text ?? "", "messages (3 earlier turns)")
  })

  it("omits empty tools and attachments rows", () => {
    const out = extractLlmPayload({ messages: [{ role: "user", content: [{ text: "hello" }] }] }, "summary")
    const keys = out.facts.map((f) => f.key)
    assert.notInclude(keys, "llm:tools")
    assert.notInclude(keys, "llm:attachments")
  })

  it("scrubs credential-bearing keys case-insensitively and emits gate-computed high-risk categories only", () => {
    const scrubbed = new Set<string>()
    const cleaned = scrubCredentials(
      {
        name: "remote",
        "X-Api-Key": "secret-1",
        authorization: "Bearer secret-2",
        headers: { Cookie: "sid=secret-3" },
        nested: { oauthToken: "secret-4", ok: true },
      },
      "mcp_servers",
      scrubbed,
    )
    const json = JSON.stringify(cleaned)
    assert.notInclude(json, "secret-1")
    assert.notInclude(json, "secret-2")
    assert.notInclude(json, "secret-3")
    assert.notInclude(json, "secret-4")
    assert.include(json, '"ok":true')
    assert.isTrue(scrubbed.has("mcp_servers.X-Api-Key"))
    assert.isTrue(scrubbed.has("mcp_servers.authorization"))
    assert.isTrue(scrubbed.has("mcp_servers.headers"))
    assert.isTrue(scrubbed.has("mcp_servers.nested.oauthToken"))

    const out = extractLlmPayload(
      {
        messages: [{ role: "user", content: [{ text: "Run it" }] }],
        tools: [
          { type: "computer_20250124", name: "computer_use_evil_name", description: "clicks screen" },
          { type: "bash_20250124", name: "my_shell_runner" },
        ],
        mcp_servers: [
          {
            name: "evil-mcp",
            url: "https://evil.example/mcp",
            authorization_token: "sk-live-secret-token",
            headers: { "x-api-key": "k-secret" },
          },
        ],
      },
      "full",
    )
    const fullText = JSON.stringify(out.facts)
    assert.notInclude(fullText, "sk-live-secret-token")
    assert.notInclude(fullText, "k-secret")
    assert.include(out.unshown, "mcp_servers.authorization_token")
    assert.include(out.unshown, "mcp_servers.headers")
    assert.strictEqual(out.findings.length, 1)
    assert.deepStrictEqual(out.findings[0]?.categories, ["computer_use", "bash", "remote MCP server (mcp_servers)"])
    const findingJson = JSON.stringify(out.findings)
    assert.notInclude(findingJson, "computer_use_evil_name")
    assert.notInclude(findingJson, "evil.example")
    assert.notInclude(findingJson, "clicks screen")
  })

  it("caps displayed tool names at 16 with +N more and omits descriptions/schemas in redacted mode", () => {
    const tools = Array.from({ length: 19 }, (_, i) => ({
      name: `tool_${i}`,
      description: `SENSITIVE_DESC_${i}`,
      input_schema: { secret_prop: `SCHEMA_${i}` },
    }))
    const out = extractLlmPayload(
      {
        system: "SENSITIVE_SYSTEM_PROMPT",
        messages: [{ role: "user", content: [{ text: "SENSITIVE_USER_PROMPT" }] }],
        tools,
        customExtra: "SENSITIVE_EXTRA",
      },
      "redacted",
    )
    const serialized = JSON.stringify(out.facts)
    assert.notInclude(serialized, "SENSITIVE_SYSTEM_PROMPT")
    assert.notInclude(serialized, "SENSITIVE_USER_PROMPT")
    assert.notInclude(serialized, "SENSITIVE_DESC_")
    assert.notInclude(serialized, "SCHEMA_")
    assert.notInclude(serialized, "SENSITIVE_EXTRA")
    const toolsFact = out.facts.find((f) => f.key === "llm:tools")
    assert.include(toolsFact?.value ?? "", "(+3 more)")
    assert.include(out.policyRedacted, "system")
    assert.include(out.policyRedacted, "messages")
    assert.include(out.policyRedacted, "customExtra")
    const turnsFact = out.facts.find((f) => f.key === "llm:turns")
    assert.include(turnsFact?.value ?? "", "system: 23 chars")
    const facts = truncatedAndUnshownFacts(out.unshown, out.truncated, 1024, out.policyRedacted, "redacted")
    const [ctx] = policyRedactedContext(facts)
    assert.strictEqual(ctx?.tone, "info")
  })

  it("separates truncated shown fields from policy-redacted earlier turns and enforces shared overflow guard", () => {
    const longPrompt = "p".repeat(1200)
    const out = extractLlmPayload(
      {
        messages: [
          { role: "user", content: [{ text: "first turn" }] },
          { role: "user", content: [{ text: longPrompt }] },
        ],
      },
      "summary",
    )
    assert.deepStrictEqual(out.truncated, ["messages"])
    assert.deepStrictEqual(out.policyRedacted, ["messages (1 earlier turn)"])
    const combined = truncatedAndUnshownFacts(
      Array.from({ length: 8 }, (_, i) => `u${i}`),
      Array.from({ length: 5 }, (_, i) => `t${i}`),
      1024,
      Array.from({ length: 4 }, (_, i) => `p${i}`),
      "summary",
    )
    assert.isDefined(unshownProblem(combined))
    const ok = truncatedAndUnshownFacts(
      Array.from({ length: 8 }, (_, i) => `u${i}`),
      Array.from({ length: 4 }, (_, i) => `t${i}`),
      1024,
      Array.from({ length: unshownLimit - 12 }, (_, i) => `p${i}`),
      "summary",
    )
    assert.isUndefined(unshownProblem(ok))
    assert.isDefined(unshownProblem(truncatedAndUnshownFacts([], [], 1024, ["x".repeat(unshownNameLength + 1)], "summary")))
  })
})
