/**
 * Fast, Chromium-free unit tests for the fixture-driven UI preview harness
 * (`bun run preview:ui`). Runs under `bun run check`.
 */
import { describe, expect, it } from "vitest"
import { Result } from "effect"
import { canonicalJson } from "@scro/core"
import { parseAwsIntent } from "@scro/core/aws"
import { parseAzureIntent } from "@scro/core/azure"
import { parseCloudflareIntent } from "@scro/core/cloudflare"
import { parseFlyIntent } from "@scro/core/fly"
import { parseGcpIntent } from "@scro/core/gcp"
import { parseIntent as parseGithubIntent } from "@scro/core/github"
import { parseWorkspaceIntent } from "@scro/core/googleworkspace"
import { parseHetznerIntent } from "@scro/core/hetzner"
import { parseLlmIntent } from "@scro/core/llm"
import { parseMcpIntent } from "@scro/core/mcp"
import { parsePgIntent } from "@scro/core/pg"
import { parseRailwayIntent } from "@scro/core/railway"
import { parsePolarIntent } from "@scro/core/polar"
import { RouteIntent } from "@scro/core/route"
import { parseSlackIntent } from "@scro/core/slack"
import { parseSsbrokerIntent } from "@scro/core/ssbroker"
import { parseSshIntent } from "@scro/core/ssh"
import { Schema } from "effect"
import { parsePreviewCliArgs } from "./cli"
import { type PreviewReport, renderHtmlReport } from "./report"
import { ALL_GATE_IDS, decodeFixtureInput, type GateId, parseFixtureJson } from "./schema"
import { ALL_GATES_FIXTURES, SMOKE_FIXTURES } from "./smoke-fixtures"

const gateIntentParser = (gate: GateId, canonical: string): boolean => {
  switch (gate) {
    case "github":
      return Result.isSuccess(parseGithubIntent(canonical))
    case "aws":
      return Result.isSuccess(parseAwsIntent(canonical))
    case "gcp":
      return Result.isSuccess(parseGcpIntent(canonical))
    case "googleworkspace":
      return Result.isSuccess(parseWorkspaceIntent(canonical))
    case "azure":
      return Result.isSuccess(parseAzureIntent(canonical))
    case "cloudflare":
      return Result.isSuccess(parseCloudflareIntent(canonical))
    case "railway":
      return Result.isSuccess(parseRailwayIntent(canonical))
    case "fly":
      return Result.isSuccess(parseFlyIntent(canonical))
    case "hetzner":
      return Result.isSuccess(parseHetznerIntent(canonical))
    case "slack":
      return Result.isSuccess(parseSlackIntent(canonical))
    case "ssbroker":
      return Result.isSuccess(parseSsbrokerIntent(canonical))
    case "polar":
      return Result.isSuccess(parsePolarIntent(canonical))
    case "llm":
      return Result.isSuccess(parseLlmIntent(canonical))
    case "mcp":
      return Result.isSuccess(parseMcpIntent(canonical))
    case "pg":
      return Result.isSuccess(parsePgIntent(canonical))
    case "ssh":
      return Result.isSuccess(parseSshIntent(canonical))
    case "route":
      return Result.isSuccess(Schema.decodeUnknownResult(Schema.fromJsonString(RouteIntent))(canonical))
  }
}

describe("ui-fixture-preview schema and built-in packs", () => {
  it("validates every built-in smoke and all-gates fixture against schema", () => {
    const smoke = decodeFixtureInput(SMOKE_FIXTURES)
    expect(smoke.length).toBeGreaterThanOrEqual(8)
    const all = decodeFixtureInput({ fixtures: ALL_GATES_FIXTURES })
    expect(all.length).toBeGreaterThan(smoke.length)
  })

  it("covers every gate in ALL_GATES_FIXTURES with valid canonical intents", () => {
    const coveredGates = new Set<GateId>()
    for (const fixture of ALL_GATES_FIXTURES) {
      if (fixture.kind !== "approval") continue
      coveredGates.add(fixture.gate)
      expect(fixture.intent).toBeDefined()
      if (fixture.intent !== undefined) {
        const canonical = Result.getOrThrow(canonicalJson(fixture.intent))
        expect(gateIntentParser(fixture.gate, canonical), `${fixture.id} (${fixture.gate}) intent schema`).toBe(true)
      }
    }
    for (const gate of ALL_GATE_IDS) {
      expect(coveredGates.has(gate), `missing gate ${gate} in ALL_GATES_FIXTURES`).toBe(true)
    }
  })

  it("accepts single fixture, array, or wrapped pack and rejects invalid inputs", () => {
    const first = SMOKE_FIXTURES[0]
    expect(first).toBeDefined()
    if (first === undefined) return
    expect(parseFixtureJson(JSON.stringify(first), "single.json")).toHaveLength(1)
    expect(parseFixtureJson(JSON.stringify([first]), "array.json")).toHaveLength(1)
    expect(parseFixtureJson(JSON.stringify({ fixtures: [first] }), "pack.json")).toHaveLength(1)

    // Duplicate ID rejected
    expect(() => decodeFixtureInput([first, first])).toThrow(/duplicate fixture id/)
    // Approval missing both intent and authorize rejected
    expect(() =>
      decodeFixtureInput({ kind: "approval", id: "bad-approval", title: "Missing body", gate: "github" }),
    ).toThrow()
    // Invalid gate rejected
    expect(() =>
      decodeFixtureInput({ kind: "approval", id: "bad-gate", title: "Unknown gate", gate: "not-a-gate", intent: {} }),
    ).toThrow()
    // Invalid JSON rejected
    expect(() => parseFixtureJson("{not json", "broken.json")).toThrow(/invalid JSON/)
  })
})

describe("ui-fixture-preview CLI args", () => {
  it("parses flags and positional fixture paths", () => {
    const parsed = parsePreviewCliArgs([
      "--pack=all-gates",
      "-f",
      "a.json",
      "--fixture=b.json",
      "--out",
      "/tmp/out",
      "--surface=vault",
      "--filter",
      "cloudflare",
      "--skip-build",
      "c.json",
    ])
    expect(parsed).toEqual({
      list: false,
      pack: "all-gates",
      fixtureFiles: ["a.json", "b.json", "c.json"],
      outDir: "/tmp/out",
      surface: "vault",
      filter: "cloudflare",
      skipBuild: true,
    })
  })

  it("rejects invalid pack, surface, missing values, and unknown flags", () => {
    expect(() => parsePreviewCliArgs(["--pack", "nope"])).toThrow(/--pack/)
    expect(() => parsePreviewCliArgs(["--surface", "mobile"])).toThrow(/--surface/)
    expect(() => parsePreviewCliArgs(["--out"])).toThrow(/requires a value/)
    expect(() => parsePreviewCliArgs(["--wat"])).toThrow(/unknown flag/)
  })
})

describe("ui-fixture-preview HTML report", () => {
  it("escapes dynamic text and reflects defect status", () => {
    const report: PreviewReport = {
      schemaVersion: 1,
      generatedAt: "2026-12-26T18:00:00.000Z",
      outDir: "/tmp/preview",
      fixtureCount: 1,
      screenCount: 1,
      defectCount: 1,
      passed: false,
      durationMs: 1234,
      screens: [
        {
          fixtureId: "test-case",
          fixtureTitle: "<script>alert(1)</script>",
          fixtureKind: "approval",
          surface: "gate",
          state: "default",
          viewport: "phone",
          theme: "dark",
          url: "https://gate.test/approvals/apr_123",
          scrollWidth: 420,
          innerWidth: 390,
          scrollHeight: 900,
          primaryActionsChecked: 2,
          axeViolationCount: 0,
          screenshotRelPath: "shots/test-case/gate-default-phone-dark.png",
          defects: [{ category: "horizontal-overflow", message: "scrollWidth 420px > 390px <overflow>" }],
        },
      ],
    }
    const html = renderHtmlReport(report)
    expect(html).toContain("FAIL (1 defect)")
    expect(html).not.toContain("<script>alert(1)</script>")
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;")
    expect(html).toContain("&lt;overflow&gt;")
  })
})
