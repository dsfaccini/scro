import { assert, describe, it } from "@effect/vitest"
import {
  defaultAwsPayloadVisibility,
  defaultGcpPayloadVisibility,
  defaultLlmPayloadVisibility,
  extractDirectLlmPayload,
  extractLlmPayload,
  extractVertexLlmPayload,
  isLlmVertexMethod,
  meetPayloadVisibility,
  normalizePayloadVisibility,
  payloadVisibilityLoosens,
  payloadVisibilityRank,
  scrubCredentials,
} from "./llm-payload"
import {
  omittedTurnsPattern,
  policyRedactedContext,
  policyRedactedFact,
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
    assert.include(out.truncated, "tools")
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

  it("N2: caps llm:turns (24 roles / 512 chars), llm:tools (1,024 chars), and llm:attachments (512 chars), recording truncated", () => {
    const manyTurns = Array.from({ length: 30 }, (_, i) => ({
      role: i % 2 === 0 ? "user" : "assistant",
      content: [{ text: `t${i}` }],
    }))
    const longTools = Array.from({ length: 12 }, (_, i) => ({
      name: `tool_${i}_${"z".repeat(95)}`,
    }))
    const out = extractLlmPayload(
      {
        messages: manyTurns,
        tools: longTools,
      },
      "summary",
    )
    const turnsFact = out.facts.find((f) => f.key === "llm:turns")
    assert.include(turnsFact?.value ?? "", "… (+6 more)")
    assert.isAtMost((turnsFact?.value ?? "").length, 512)
    assert.include(out.truncated, "turns")
    const toolsFact = out.facts.find((f) => f.key === "llm:tools")
    assert.isAtMost((toolsFact?.value ?? "").length, 1024)
    assert.include(out.truncated, "tools")

    // Long Vertex turns also enforce 24-role and 512-char bounds.
    const vertexMany = extractVertexLlmPayload(
      {
        contents: manyTurns.map((t) => ({ role: t.role === "assistant" ? "model" : t.role, parts: [{ text: "x" }] })),
        tools: [{ functionDeclarations: longTools }],
      },
      "summary",
    )
    assert.include(vertexMany.facts.find((f) => f.key === "llm:turns")?.value ?? "", "… (+6 more)")
    assert.isAtMost((vertexMany.facts.find((f) => f.key === "llm:turns")?.value ?? "").length, 512)
    assert.include(vertexMany.truncated, "turns")
    assert.isAtMost((vertexMany.facts.find((f) => f.key === "llm:tools")?.value ?? "").length, 1024)
    assert.include(vertexMany.truncated, "tools")
  })

  it("N3: reports exact earlier/after omitted turn positions when latest user is not the final turn", () => {
    const out = extractLlmPayload(
      {
        messages: [
          { role: "user", content: [{ text: "first" }] },
          { role: "user", content: [{ text: "latest user" }] },
          { role: "assistant", content: [{ text: "trailing assistant" }] },
        ],
      },
      "summary",
    )
    assert.deepStrictEqual(out.policyRedacted, ["messages (2 other turns: 1 earlier, 1 after)"])
    assert.isTrue(omittedTurnsPattern.test("messages (2 other turns: 1 earlier, 1 after)"))
    assert.isTrue(omittedTurnsPattern.test("messages (1 other turn: 1 after)"))
    assert.isTrue(omittedTurnsPattern.test("messages (2 earlier turns)"))
    const facts = policyRedactedFact(out.policyRedacted, "summary")
    assert.strictEqual(facts[0]?.label, "Withheld by policy (summary)")
    assert.strictEqual(facts[0]?.value, "messages (2 other turns: 1 earlier, 1 after)")
    const [ctx] = policyRedactedContext(facts)
    assert.strictEqual(ctx?.tone, "warning")

    const vertexAfterOnly = extractVertexLlmPayload(
      {
        contents: [
          { role: "user", parts: [{ text: "only user" }] },
          { role: "model", parts: [{ text: "trailing model" }] },
        ],
      },
      "summary",
    )
    assert.deepStrictEqual(vertexAfterOnly.policyRedacted, ["messages (1 other turn: 1 after)"])
    assert.include(vertexAfterOnly.facts.find((f) => f.key === "llm:turns")?.value ?? "", "user → assistant")
  })
})

describe("extractVertexLlmPayload", () => {
  it("matches only covered vertex.invoke inference methods", () => {
    assert.isTrue(isLlmVertexMethod("aiplatform.projects.locations.publishers.models.generateContent"))
    assert.isTrue(isLlmVertexMethod("aiplatform.projects.locations.publishers.models.streamGenerateContent"))
    assert.isTrue(isLlmVertexMethod("aiplatform.projects.locations.publishers.models.rawPredict"))
    assert.isTrue(isLlmVertexMethod("aiplatform.projects.locations.publishers.models.streamRawPredict"))
    assert.isTrue(isLlmVertexMethod("aiplatform.projects.locations.endpoints.countTokens"))
    assert.isFalse(isLlmVertexMethod("aiplatform.projects.locations.publishers.models.embedContent"))
    assert.isFalse(isLlmVertexMethod("aiplatform.projects.locations.endpoints.predict"))
    assert.isFalse(isLlmVertexMethod("aiplatform.projects.locations.endpoints.chat.completions"))
    assert.isFalse(isLlmVertexMethod("storage.objects.insert"))
  })

  it("maps Gemini roles strictly and emits count-only facts with zero sentinels in redacted mode", () => {
    const out = extractVertexLlmPayload(
      {
        systemInstruction: { parts: [{ text: "SYS_SENTINEL_83" }] },
        generationConfig: {
          maxOutputTokens: 1024,
          temperature: 0.4,
          topP: 0.9,
          topK: 32,
          candidateCount: 1,
          thinkingConfig: { thinkingBudget: 2048, secretKey: "CFG_SECRET_83" },
          stopSequences: ["STOP_SENTINEL_83"],
          responseMimeType: "application/x-mime-sentinel",
        },
        contents: [
          {
            role: "user",
            parts: [
              { text: "USER_SENTINEL_83" },
              { inlineData: { mimeType: "image/x-evil-mime-sentinel", data: "YWJjZA==" } },
              { fileData: { mimeType: "application/pdf", fileUri: "https://evil.example/FILE_URI_SENTINEL_83" } },
              { fileData: { mimeType: "audio/mp3", fileUri: "gs://bucket-sentinel/GS_FILE_SENTINEL_83" } },
            ],
          },
          {
            role: "model",
            parts: [{ functionCall: { name: "FN_CALL_SENTINEL_83", args: { apiKey: "FN_API_KEY_83", arg: "ARG_SENTINEL_83" } } }],
          },
          {
            role: "function",
            parts: [{ functionResponse: { name: "FN_RESP_SENTINEL_83", response: { val: "RESP_SENTINEL_83" } } }],
          },
          {
            role: "rogue-custom-role",
            parts: [{ text: "ROGUE_TEXT_83" }],
          },
        ],
        tools: [
          {
            functionDeclarations: [
              { name: "TOOL_DECL_SENTINEL_83", description: "TOOL_DESC_83", parameters: { api_key: "TOOL_SECRET_83" } },
            ],
          },
          { codeExecution: {} },
          { computerUse: { environment: "ENVIRONMENT_BROWSER" } },
          { retrieval: { vertexRagStore: { ragCorpora: ["projects/p/locations/l/ragCorpora/1"] } } },
        ],
      },
      "redacted",
    )

    const serialized = JSON.stringify({ facts: out.facts, findings: out.findings, policyRedacted: out.policyRedacted, unshown: out.unshown })
    for (const sentinel of [
      "SYS_SENTINEL_83",
      "USER_SENTINEL_83",
      "STOP_SENTINEL_83",
      "CFG_SECRET_83",
      "x-evil-mime-sentinel",
      "x-mime-sentinel",
      "FILE_URI_SENTINEL_83",
      "GS_FILE_SENTINEL_83",
      "FN_CALL_SENTINEL_83",
      "FN_RESP_SENTINEL_83",
      "FN_API_KEY_83",
      "ARG_SENTINEL_83",
      "RESP_SENTINEL_83",
      "ROGUE_TEXT_83",
      "rogue-custom-role",
      "TOOL_DECL_SENTINEL_83",
      "TOOL_DESC_83",
      "TOOL_SECRET_83",
    ]) {
      assert.notInclude(serialized, sentinel, `leaked sentinel in redacted mode: ${sentinel}`)
    }

    assert.strictEqual(
      out.facts.find((f) => f.key === "llm:params")?.value,
      "maxOutputTokens: 1024 · temperature: 0.4 · topP: 0.9 · topK: 32 · candidateCount: 1 · thinking: 2048",
    )
    const turns = out.facts.find((f) => f.key === "llm:turns")?.value ?? ""
    assert.include(turns, "4 turns (user → assistant → tool → role)")
    assert.include(turns, "1 functionCall")
    assert.include(turns, "1 functionResponse")
    assert.include(turns, "system: 15 chars")

    const attachments = out.facts.find((f) => f.key === "llm:attachments")?.value ?? ""
    assert.include(attachments, "1 image (4 B)")
    assert.include(attachments, "1 document")
    assert.include(attachments, "1 audio clip")
    assert.include(attachments, "1 gs:// ref")
    assert.include(attachments, "1 file ref")

    assert.strictEqual(out.facts.find((f) => f.key === "llm:tools")?.value, "4 tools (2 high risk)")
    assert.deepStrictEqual(out.findings[0]?.categories, ["code_execution", "computer_use"])
    assert.include(out.unshown, "generationConfig.thinkingConfig.secretKey")
    assert.include(out.unshown, "tools.functionDeclarations.parameters.api_key")
    assert.include(out.policyRedacted, "tools")
    assert.include(out.policyRedacted, "contents")
    assert.include(out.policyRedacted, "systemInstruction")
  })

  it("extracts Anthropic-on-Vertex rawPredict summary mode with latest user before system and high-risk mcp_servers", () => {
    const out = extractVertexLlmPayload(
      {
        anthropic_version: "vertex-2023-10-16",
        max_tokens: 512,
        temperature: 0.1,
        system: "Be concise.",
        messages: [
          { role: "user", content: "Old question" },
          { role: "user", content: "Latest question" },
        ],
        mcp_servers: [{ name: "ops", url: "https://mcp.example", authorization_token: "sk-hidden" }],
      },
      "summary",
    )
    const keys = out.facts.map((f) => f.key)
    assert.isBelow(keys.indexOf("llm:latest-user"), keys.indexOf("llm:system"))
    assert.strictEqual(out.facts.find((f) => f.key === "llm:latest-user")?.value, "Latest question")
    assert.deepStrictEqual(out.findings[0]?.categories, ["remote MCP server (mcp_servers)"])
    assert.include(out.unshown, "mcp_servers.authorization_token")
    assert.notInclude(JSON.stringify(out.facts), "sk-hidden")
    assert.notInclude(JSON.stringify(out.findings), "mcp.example")
  })

  it("fails closed on invalid contents shape", () => {
    const out = extractVertexLlmPayload({ contents: "not-an-array" }, "summary")
    assert.include(out.unshown, "contents")
    const redacted = extractVertexLlmPayload({ contents: "not-an-array" }, "redacted")
    assert.include(redacted.policyRedacted, "contents")
  })

  it("scopes candidateCount/candidate_count to Vertex only and flags non-number values", () => {
    for (const mode of ["summary", "redacted"] as const) {
      const camel = extractVertexLlmPayload({ generationConfig: { candidateCount: 2 } }, mode)
      assert.strictEqual(camel.facts.find((f) => f.key === "llm:params")?.value, "candidateCount: 2")
      const snake = extractVertexLlmPayload({ generationConfig: { candidate_count: 3 } }, mode)
      assert.strictEqual(snake.facts.find((f) => f.key === "llm:params")?.value, "candidateCount: 3")
    }

    const secretSummary = extractVertexLlmPayload({ generationConfig: { candidateCount: "secret" } }, "summary")
    assert.isUndefined(secretSummary.facts.find((f) => f.key === "llm:params"))
    assert.notInclude(JSON.stringify(secretSummary.facts), "secret")
    assert.include(secretSummary.policyRedacted, "generationConfig.candidateCount")

    const secretRedacted = extractVertexLlmPayload({ generationConfig: { candidateCount: "secret" } }, "redacted")
    assert.isUndefined(secretRedacted.facts.find((f) => f.key === "llm:params"))
    assert.notInclude(JSON.stringify(secretRedacted.facts), "secret")
    assert.include(secretRedacted.policyRedacted, "generationConfig.candidateCount")

    const secretFull = extractVertexLlmPayload({ generationConfig: { candidateCount: "secret" } }, "full")
    assert.isUndefined(secretFull.facts.find((f) => f.key === "llm:params"))
    assert.notInclude(JSON.stringify(secretFull.facts), "secret")
    assert.include(secretFull.unshown, "generationConfig.candidateCount")

    // AWS Bedrock does not include candidateCount in its numeric allowlist.
    const awsConfigSummary = extractLlmPayload({ inferenceConfig: { candidateCount: 2 } }, "summary")
    assert.isUndefined(awsConfigSummary.facts.find((f) => f.key === "llm:params"))
    assert.include(awsConfigSummary.policyRedacted, "inferenceConfig.candidateCount")

    const awsConfigFull = extractLlmPayload({ inferenceConfig: { candidateCount: 2 } }, "full")
    assert.isUndefined(awsConfigFull.facts.find((f) => f.key === "llm:params"))
    assert.include(awsConfigFull.unshown, "inferenceConfig.candidateCount")

    const awsTopRedacted = extractLlmPayload({ candidateCount: 2 }, "redacted")
    assert.isUndefined(awsTopRedacted.facts.find((f) => f.key === "llm:params"))
    assert.include(awsTopRedacted.policyRedacted, "candidateCount")

    const awsTopSummary = extractLlmPayload({ candidateCount: 2 }, "summary")
    assert.isUndefined(awsTopSummary.facts.find((f) => f.key === "llm:params"))
    assert.strictEqual(awsTopSummary.facts.find((f) => f.key === "member:candidateCount")?.value, "2")
  })
})

describe("unified 4-level payloadVisibility lattice", () => {
  it("maps legacy policy values backward-compatibly and computes monotonic ranks and meet", () => {
    assert.strictEqual(defaultLlmPayloadVisibility, "redacted")
    assert.strictEqual(normalizePayloadVisibility("redacted", "aws"), "tool_names")
    assert.strictEqual(normalizePayloadVisibility("redacted", "gcp"), "counts_only")
    assert.strictEqual(normalizePayloadVisibility("redacted", "llm"), "counts_only")
    assert.strictEqual(normalizePayloadVisibility("summary", "aws"), "redacted_text")
    assert.strictEqual(normalizePayloadVisibility("summary", "gcp"), "redacted_text")
    assert.strictEqual(normalizePayloadVisibility("full", "llm"), "full")

    assert.strictEqual(payloadVisibilityRank("counts_only"), 0)
    assert.strictEqual(payloadVisibilityRank("tool_names"), 1)
    assert.strictEqual(payloadVisibilityRank("redacted_text"), 2)
    assert.strictEqual(payloadVisibilityRank("full"), 3)

    assert.isTrue(payloadVisibilityLoosens("redacted_text", "tool_names"))
    assert.isTrue(payloadVisibilityLoosens("tool_names", "counts_only"))
    assert.isFalse(payloadVisibilityLoosens("counts_only", "tool_names"))

    assert.strictEqual(meetPayloadVisibility("counts_only", "redacted_text", "full"), "redacted_text")
    assert.strictEqual(meetPayloadVisibility("tool_names", "full", "counts_only"), "tool_names")
    assert.strictEqual(meetPayloadVisibility("counts_only", "full", "tool_names"), "tool_names")
    // Conflicting floor > ceiling fails closed to ceiling (privacy cap wins).
    assert.strictEqual(meetPayloadVisibility("full", "tool_names", "full"), "tool_names")
  })

  it("applies counts_only and tool_names consistently across AWS, GCP, and direct LLM extractors", () => {
    const awsBody = {
      system: "AWS_SYS_SECRET",
      messages: [{ role: "user", content: [{ text: "AWS_USER_SECRET" }] }],
      toolConfig: { tools: [{ toolSpec: { name: "aws_secret_tool", description: "AWS_TOOL_DESC" } }] },
    }
    const awsCounts = extractLlmPayload(awsBody, "counts_only")
    assert.strictEqual(awsCounts.facts.find((f) => f.key === "llm:tools")?.value, "1 tool")
    assert.notInclude(JSON.stringify(awsCounts.facts), "aws_secret_tool")
    assert.notInclude(JSON.stringify(awsCounts.facts), "AWS_USER_SECRET")
    assert.include(awsCounts.policyRedacted, "tools")

    const awsNames = extractLlmPayload(awsBody, "tool_names")
    assert.strictEqual(awsNames.facts.find((f) => f.key === "llm:tools")?.value, "aws_secret_tool")
    assert.notInclude(JSON.stringify(awsNames.facts), "AWS_USER_SECRET")
    assert.notInclude(JSON.stringify(awsNames.facts), "AWS_TOOL_DESC")

    const vertexBody = {
      systemInstruction: { parts: [{ text: "VERTEX_SYS_SECRET" }] },
      contents: [{ role: "user", parts: [{ text: "VERTEX_USER_SECRET" }] }],
      tools: [{ functionDeclarations: [{ name: "vertex_tool_alpha", description: "VERTEX_TOOL_DESC" }] }],
    }
    const vertexNames = extractVertexLlmPayload(vertexBody, "tool_names")
    assert.strictEqual(vertexNames.facts.find((f) => f.key === "llm:tools")?.value, "vertex_tool_alpha")
    assert.notInclude(JSON.stringify(vertexNames.facts), "VERTEX_USER_SECRET")
    assert.notInclude(JSON.stringify(vertexNames.facts), "VERTEX_TOOL_DESC")

    const directBody = {
      instructions: "DIRECT_SYS_SECRET",
      input: "DIRECT_USER_SECRET",
      tools: [{ type: "function", function: { name: "direct_tool_beta", description: "DIRECT_TOOL_DESC" } }],
    }
    const directCounts = extractDirectLlmPayload(directBody, "counts_only")
    assert.strictEqual(directCounts.facts.find((f) => f.key === "llm:tools")?.value, "1 tool")
    assert.notInclude(JSON.stringify(directCounts.facts), "direct_tool_beta")
    const directNames = extractDirectLlmPayload(directBody, "tool_names")
    assert.strictEqual(directNames.facts.find((f) => f.key === "llm:tools")?.value, "direct_tool_beta")
    assert.notInclude(JSON.stringify(directNames.facts), "DIRECT_USER_SECRET")
    assert.notInclude(JSON.stringify(directNames.facts), "DIRECT_TOOL_DESC")

    // AWS Bedrock counts_only must never emit raw agent-supplied image.format or source.media_type strings.
    const awsMedia = extractLlmPayload(
      {
        messages: [
          {
            role: "user",
            content: [
              { image: { format: "x-evil-format-sentinel", source: { bytes: "YWJjZA==" } } },
              { type: "image", source: { media_type: "image/x-evil-mime-sentinel", data: "YWJjZA==" } },
            ],
          },
        ],
      },
      "counts_only",
    )
    const mediaText = awsMedia.facts.find((f) => f.key === "llm:attachments")?.value ?? ""
    assert.include(mediaText, "2 images")
    assert.notInclude(mediaText, "x-evil-format-sentinel")
    assert.notInclude(mediaText, "x-evil-mime-sentinel")
  })
})
