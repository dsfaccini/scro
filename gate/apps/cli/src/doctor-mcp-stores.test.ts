import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect, Layer } from "effect"
import { afterEach, describe, expect, it } from "vitest"
import { runDoctor } from "./doctor"
import { AgentMachine } from "./intake/source"

const dirs: Array<string> = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})

const doctorAt = (home: string, cwd: string, env: Record<string, string> = {}) =>
  Effect.runPromise(
    runDoctor.pipe(
      Effect.provide(
        Layer.succeed(
          AgentMachine,
          AgentMachine.of({
            home,
            cwd,
            env: { HOME: home, PATH: "/nonexistent", ...env },
            etc: join(home, "etc"),
          }),
        ),
      ),
    ),
  )

describe("scro doctor MCP configs and token stores", () => {
  it("inspects Pax MCP configs and detects non-placeholder OAuth tokens without printing secrets", async () => {
    const home = mkdtempSync(join(tmpdir(), "scro-doc-mcp-"))
    const cwd = mkdtempSync(join(tmpdir(), "scro-doc-repo-"))
    dirs.push(home, cwd)

    const realClaudeTok = "ya29.real_claude_oauth_secret_value"
    const realCodexTok = "rt_real_codex_oauth_secret_value"
    const realAgyTok = "at_real_agy_oauth_secret_value"

    mkdirSync(join(home, ".config", "pydantic-ai-pax"), { recursive: true })
    writeFileSync(
      join(home, ".config", "pydantic-ai-pax", "mcp.json"),
      JSON.stringify({ mcpServers: { docs: { url: "https://docs.mcp.example/mcp" } } }),
    )
    writeFileSync(join(home, ".config", "pydantic-ai-pax", "credentials-mcp-docs.enc"), "ciphertext")

    mkdirSync(join(home, ".claude"), { recursive: true })
    writeFileSync(
      join(home, ".claude", ".credentials.json"),
      JSON.stringify({
        mcpOAuth: {
          linear: { accessToken: realClaudeTok },
          placeholderServer: { accessToken: "scro-mcp-abc123" },
        },
      }),
    )

    mkdirSync(join(home, ".codex"), { recursive: true })
    writeFileSync(
      join(home, ".codex", ".credentials.json"),
      JSON.stringify({
        MCP_OAUTH: {
          search: { refresh_token: realCodexTok },
          safe: { refresh_token: "cram-mcp-xyz" },
        },
      }),
    )

    mkdirSync(join(home, ".gemini", "config"), { recursive: true })
    writeFileSync(
      join(home, ".gemini", "config", "mcp-oauth-tokens-v2.json"),
      JSON.stringify({ tokens: [{ access_token: realAgyTok }] }),
    )

    const findings = await doctorAt(home, cwd)
    const rendered = JSON.stringify(findings)
    expect(rendered).not.toContain(realClaudeTok)
    expect(rendered).not.toContain(realCodexTok)
    expect(rendered).not.toContain(realAgyTok)

    const bypasses = findings.filter((f) => f.note !== true)
    expect(bypasses.some((f) => f.source.includes(".claude/.credentials.json") && f.fix.includes("claude mcp logout"))).toBe(true)
    expect(bypasses.some((f) => f.source.includes(".codex/.credentials.json") && f.fix.includes("codex mcp logout"))).toBe(true)
    expect(bypasses.some((f) => f.source.includes("mcp-oauth-tokens-v2.json"))).toBe(true)
    expect(bypasses.some((f) => f.name?.includes("placeholderServer") || f.name?.includes("safe"))).toBe(false)

    const notes = findings.filter((f) => f.note === true)
    expect(notes.some((f) => f.source.includes("credentials-mcp-docs.enc"))).toBe(true)
    expect(findings.some((f) => f.source.includes("pydantic-ai-pax/mcp.json"))).toBe(true)
  })
})
