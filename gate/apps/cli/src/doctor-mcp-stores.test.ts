import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { DatabaseSync } from "node:sqlite"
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

  const secret = "at_real_mcp_login_secret_value"

  const machine = () => {
    const home = mkdtempSync(join(tmpdir(), "scro-doc-mcp-"))
    dirs.push(home)
    const write = (path: string, text: string, mode = 0o600) => {
      mkdirSync(join(home, path, ".."), { recursive: true })
      writeFileSync(join(home, path), text, { mode })
    }
    const doctor = async (env: Record<string, string> = {}) => {
      const findings = await doctorAt(home, home, env)
      expect(JSON.stringify(findings)).not.toContain(secret)
      return findings
    }
    return { home, write, doctor }
  }

  it("reports a stored login by its server's host: a bypass for a service scro gates, a note for any other", async () => {
    const m = machine()
    m.write(
      ".claude/.credentials.json",
      JSON.stringify({
        claudeAiOauth: { accessToken: secret },
        mcpOAuth: {
          "cloudflare|1a2b": { serverName: "cloudflare", serverUrl: "https://mcp.cloudflare.com/mcp", accessToken: secret, refreshToken: secret },
          "plugin:web:linear|3c4d": { serverName: "plugin:web:linear", serverUrl: "https://mcp.linear.app/mcp", accessToken: secret },
          "docs|5e6f": { serverName: "docs", serverUrl: "https://docs.mcp.cloudflare.com/mcp", accessToken: secret },
          "gone|7a8b": { serverName: "gone", serverUrl: "https://mcp.cloudflare.com/mcp", accessToken: "", clientSecret: secret },
          "gateway|9c0d": { serverName: "gateway", serverUrl: "http://127.0.0.1:47300/mcp", accessToken: secret },
          "bad; name|1e2f": { serverName: "bad; name", serverUrl: "https://mcp.railway.com", refreshToken: secret },
        },
      }),
    )
    m.write(
      ".codex/.credentials.json",
      JSON.stringify({ "gh|1a2b": { server_name: "gh", server_url: "https://api.githubcopilot.com/mcp/", client_id: "c", access_token: secret, refresh_token: secret } }),
    )
    m.write(
      ".local/share/opencode/mcp-auth.json",
      JSON.stringify({
        fly: { tokens: { accessToken: secret }, clientInfo: { clientId: "c" }, serverUrl: "https://mcp.fly.io/mcp" },
        loggedOut: { clientInfo: { clientId: "c", clientSecret: secret }, serverUrl: "https://mcp.fly.io/mcp" },
      }),
    )
    m.write(".gemini/mcp-oauth-tokens-v2.json", JSON.stringify([{ serverName: "notion", mcpServerUrl: "https://mcp.notion.com/mcp", token: { accessToken: secret } }]))

    const claude = "~/.claude/.credentials.json"
    expect(await m.doctor()).toEqual([
      {
        source: claude,
        name: "cloudflare",
        what: "a stored MCP login for mcp.cloudflare.com, which reaches Cloudflare without scro",
        fix: "Run claude mcp logout cloudflare. If the config no longer has the server, first add it back with the same name and URL. Cloudflare's CLI and API reach Cloudflare through scro.",
      },
      {
        source: claude,
        name: "plugin:web:linear",
        what: "a stored MCP login for mcp.linear.app",
        fix: "scro gates none of its requests. Run claude mcp logout plugin:web:linear, then re-connect through scro mcp adopt, if it reaches an account you want scro to gate. If the config no longer has the server, first add it back with the same name and URL.",
        note: true,
      },
      {
        source: claude,
        name: "docs",
        what: "a stored MCP login for docs.mcp.cloudflare.com",
        fix: "scro gates none of its requests. Run claude mcp logout docs, then re-connect through scro mcp adopt, if it reaches an account you want scro to gate. If the config no longer has the server, first add it back with the same name and URL.",
        note: true,
      },
      {
        source: claude,
        name: "(unnamed)",
        what: "a stored MCP login for mcp.railway.com, which reaches Railway without scro",
        fix: "Run claude mcp logout with the server's name. If the config no longer has the server, first add it back with the same name and URL. Railway's CLI and API reach Railway through scro.",
      },
      {
        source: "~/.codex/.credentials.json",
        name: "gh",
        what: "a stored MCP login for api.githubcopilot.com, which reaches GitHub without scro",
        fix: "Run codex mcp logout gh. If the config no longer has the server, first add it back with the same name and URL. GitHub's CLI and API reach GitHub through scro.",
      },
      {
        source: "~/.local/share/opencode/mcp-auth.json",
        name: "fly",
        what: "a stored MCP login for mcp.fly.io, which reaches Fly.io without scro",
        fix: "Run opencode mcp logout fly. If the config no longer has the server, first add it back with the same name and URL. Fly.io's CLI and API reach Fly.io through scro.",
      },
      {
        source: "~/.gemini/mcp-oauth-tokens-v2.json",
        name: "notion",
        what: "a stored MCP login for mcp.notion.com",
        fix: "scro gates none of its requests. Sign out of the MCP server if it reaches an account you want scro to gate.",
        note: true,
      },
    ])
  })

  it("reads opencode's database, its write-ahead log and overflow pages included", async () => {
    const m = machine()
    m.write("data/opencode/.keep", "")
    const db = new DatabaseSync(join(m.home, "data/opencode/opencode.db"))
    try {
      db.exec("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0")
      db.exec("CREATE TABLE session (id TEXT); CREATE TABLE credential (id TEXT PRIMARY KEY, integration_id TEXT, label TEXT NOT NULL, value TEXT NOT NULL, active INTEGER)")
      const add = (id: string, value: unknown) => db.prepare("INSERT INTO credential VALUES (?, ?, 'OAuth', ?, 1)").run(id, `mcp_${id}`, JSON.stringify(value))
      const login = (serverUrl: string, access = secret) => ({ type: "oauth", methodID: "m", refresh: "", access, expires: 0, metadata: { serverUrl } })
      add("small", login("https://mcp.linear.app/mcp"))
      db.exec("PRAGMA wal_checkpoint(TRUNCATE)")
      // Only the log holds these; the first is longer than a page, so its URL sits on an overflow page.
      add("long", login("https://mcp.cloudflare.com/mcp", secret.repeat(600)))
      add("placeholder", login("https://mcp.cloudflare.com/mcp", "scro-mcp-abc123"))
      add("provider", { type: "key", key: secret })

      const found = await m.doctor({ XDG_DATA_HOME: join(m.home, "data"), OPENCODE_DB: "" })
      expect(found).toEqual([
        {
          source: "~/data/opencode/opencode.db",
          what: "a stored MCP login for mcp.linear.app",
          fix: "scro gates none of its requests. Run opencode mcp logout with the server's name if it reaches an account you want scro to gate. If the config no longer has the server, first add it back with the same name and URL.",
          note: true,
        },
        {
          source: "~/data/opencode/opencode.db",
          what: "a stored MCP login for mcp.cloudflare.com, which reaches Cloudflare without scro",
          fix: "Run opencode mcp logout with the server's name. If the config no longer has the server, first add it back with the same name and URL. Cloudflare's CLI and API reach Cloudflare through scro.",
        },
      ])
    } finally {
      db.close()
    }
  })

  it("keeps empty, percent-encoded, malformed or variable server URLs fail-closed as bypasses", async () => {
    const m = machine()
    m.write(
      ".claude/.credentials.json",
      JSON.stringify({
        mcpOAuth: {
          "empty|1": { serverName: "empty", serverUrl: "   ", accessToken: secret },
          "encoded|2": { serverName: "encoded", serverUrl: "https://%6dcp.cloudflare.com/mcp", accessToken: secret },
          "bad|3": { serverName: "bad", serverUrl: "not-a-url", accessToken: secret },
          "var|4": { serverName: "var", serverUrl: "https://${MCP_HOST}/mcp", refreshToken: secret },
        },
      }),
    )
    const found = await m.doctor()
    expect(found).toEqual([
      {
        source: "~/.claude/.credentials.json",
        name: "(unnamed)",
        what: "a non-placeholder MCP OAuth token",
        fix: "Run claude mcp logout for the server, then re-connect through scro mcp adopt.",
      },
      {
        source: "~/.claude/.credentials.json",
        name: "encoded",
        what: "a stored MCP login whose server host could not be identified",
        fix: "Run claude mcp logout encoded. If the config no longer has the server, first add it back with the same name and URL.",
      },
      {
        source: "~/.claude/.credentials.json",
        name: "bad",
        what: "a stored MCP login whose server host could not be identified",
        fix: "Run claude mcp logout bad. If the config no longer has the server, first add it back with the same name and URL.",
      },
      {
        source: "~/.claude/.credentials.json",
        name: "var",
        what: "a stored MCP login whose server host could not be identified",
        fix: "Run claude mcp logout var. If the config no longer has the server, first add it back with the same name and URL.",
      },
    ])
    expect(found.every((f) => f.note !== true)).toBe(true)
  })

  it("says that it cannot inspect the MCP logins in a macOS keychain, and asks for no secret", async () => {
    const m = machine()
    m.write(
      "usr/bin/security",
      [
        "#!/bin/sh",
        `for a in "$@"; do case "$a" in -g|-w) echo '${secret}' ;; esac; done`,
        `case "$1 $2 $3" in`,
        `  "find-generic-password -s Claude Code-credentials"|"find-generic-password -s Codex MCP Credentials")`,
        `    printf '%s\\n' 'keychain: "${m.home}/Library/Keychains/login.keychain-db"' ;;`,
        `  *) exit 44 ;;`,
        `esac`,
        "",
      ].join("\n"),
      0o755,
    )
    expect(await m.doctor()).toEqual([
      {
        source: "~/Library/Keychains/login.keychain-db",
        name: "Claude Code-credentials",
        what: "a keychain item that may hold MCP logins, which scro doctor cannot inspect",
        fix: "Run /mcp in Claude Code to check its MCP logins, and disconnect each one that reaches a service scro gates. If the config no longer has the server, first add it back with the same name and URL.",
        note: true,
      },
      {
        source: "~/Library/Keychains/login.keychain-db",
        name: "Codex MCP Credentials",
        what: "a keychain item that may hold MCP logins, which scro doctor cannot inspect",
        fix: "Run codex mcp list to check them, and codex mcp logout for each one that reaches a service scro gates. If the config no longer has the server, first add it back with the same name and URL.",
        note: true,
      },
    ])
  })
})
