import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { formatGatewayBaseUrl, gatewayFilePath, newGatewaySecret } from "../gateway/config"
import { jwtPlaceholderPrefix, samplePlaceholderDecoy } from "../forwarder/canaries"
import { adoptMcpConfigs, adoptStatePath, scanUnrewrittenMcpHosts } from "./adopt"

const dirs: Array<string> = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})

const setupFixture = () => {
  const home = mkdtempSync(join(tmpdir(), "scro-adopt-home-"))
  const cwd = mkdtempSync(join(tmpdir(), "scro-adopt-repo-"))
  const codexHome = join(home, ".codex")
  dirs.push(home, cwd)
  const secret = newGatewaySecret()
  const port = 49999
  mkdirSync(join(home, ".config", "scro"), { recursive: true })
  writeFileSync(
    gatewayFilePath(home),
    JSON.stringify({ agent: "box1", base_url: formatGatewayBaseUrl(port, secret) }),
  )
  return { home, cwd, codexHome, secret, port }
}

describe("scro mcp adopt", () => {
  it("adopts all four harnesses, seals inline secrets without printing them, skips re-adopt, and restores cleanly with --remove", async () => {
    const { home, cwd, codexHome, secret, port } = setupFixture()
    const rawKey = "sk_live_never_print_this_value_123456"

    // 1. Antigravity
    const agyPath = join(home, ".gemini", "config", "mcp_config.json")
    mkdirSync(join(home, ".gemini", "config"), { recursive: true })
    const agyOrig = {
      mcpServers: {
        linear: {
          serverUrl: "https://mcp.linear.app/mcp",
          headers: { Authorization: `Bearer ${rawKey}` },
        },
        fs: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"] },
      },
    }
    writeFileSync(agyPath, JSON.stringify(agyOrig, null, 2))

    // 2. Claude Code
    const claudePath = join(home, ".claude.json")
    writeFileSync(
      claudePath,
      JSON.stringify({ mcpServers: { docs: { url: "https://docs.mcp.example/mcp" } } }, null, 2),
    )

    // 3. Codex
    mkdirSync(codexHome, { recursive: true })
    const codexPath = join(codexHome, "config.toml")
    writeFileSync(
      codexPath,
      `[mcp_servers.search]\nurl = "https://search.example/mcp"\n\n[mcp_servers.local]\ncommand = "node"\nargs = ["server.js"]\n\n[mcp_servers.local.env]\nTAVILY_API_KEY = "${rawKey}"\n`,
    )

    // 4. Pax
    const paxPath = join(home, ".config", "pydantic-ai-pax", "mcp.json")
    mkdirSync(join(home, ".config", "pydantic-ai-pax"), { recursive: true })
    writeFileSync(paxPath, JSON.stringify({ mcpServers: { paxdocs: { url: "https://pax.mcp.example/mcp" } } }, null, 2))

    const hostsBefore = await scanUnrewrittenMcpHosts(home, cwd, codexHome)
    expect(hostsBefore).toEqual(["docs.mcp.example", "mcp.linear.app", "pax.mcp.example", "search.example"])

    const sealedCalls: Array<string> = []
    const res = await adoptMcpConfigs({
      home,
      cwd,
      codexHome,
      agent: "box1",
      sealSecret: async (input) => {
        sealedCalls.push(`${input.serverName}:${input.fieldName}:${input.authScheme ?? ""}`)
        return { ok: true, value: { placeholder: "scro-mcp-offer123", code: "1234 5678", offerId: "offer123" } }
      },
    })

    expect(sealedCalls.sort()).toEqual(["linear:Authorization:bearer", "local:TAVILY_API_KEY:"])
    expect(res.verificationCodes.map((c) => c.code)).toEqual(["1234 5678", "1234 5678"])
    expect(JSON.stringify(res)).not.toContain(rawKey)
    const sealChanges = res.changes.filter((c) => c.kind === "seal_secret")
    expect(sealChanges.map((c) => ({ harness: c.harness, sourcePath: c.sourcePath, targetPath: c.targetPath }))).toEqual([
      { harness: "antigravity", sourcePath: agyPath, targetPath: agyPath },
      { harness: "codex", sourcePath: codexPath, targetPath: codexPath },
    ])

    const agyAfter = JSON.parse(readFileSync(agyPath, "utf8"))
    expect(agyAfter.mcpServers.linear.serverUrl).toBe(`http://127.0.0.1:${port}/${secret}/mcp/mcp.linear.app/mcp`)
    expect(agyAfter.mcpServers.linear.headers.Authorization).toBe("Bearer scro-mcp-offer123")
    expect(agyAfter.mcpServers.fs.command).toBe("scro")
    expect(agyAfter.mcpServers.fs.args).toEqual(["mcp", "wrap", "--name", "fs", "--agent", "box1", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"])

    const codexAfter = readFileSync(codexPath, "utf8")
    expect(codexAfter).toContain(`http://127.0.0.1:${port}/${secret}/mcp/search.example/mcp`)
    expect(codexAfter).toContain('TAVILY_API_KEY = "scro-mcp-offer123"')
    expect(codexAfter).not.toContain(rawKey)

    // Idempotent second run skips every already-adopted entry.
    const second = await adoptMcpConfigs({ home, cwd, codexHome, agent: "box1" })
    expect(second.changes.every((c) => c.kind === "skip_adopted")).toBe(true)

    // State file never persists sealed plaintext secrets.
    expect(readFileSync(adoptStatePath(home), "utf8")).not.toContain(rawKey)

    // --remove restores original URLs/commands cleanly while keeping sealed placeholders.
    const removed = await adoptMcpConfigs({ home, cwd, codexHome, remove: true })
    expect(removed.changes.every((c) => c.kind === "restore")).toBe(true)
    const agyRestored = JSON.parse(readFileSync(agyPath, "utf8"))
    expect(agyRestored.mcpServers.linear.serverUrl).toBe(agyOrig.mcpServers.linear.serverUrl)
    expect(agyRestored.mcpServers.linear.headers.Authorization).toBe("Bearer scro-mcp-offer123")
    expect(agyRestored.mcpServers.fs).toEqual(agyOrig.mcpServers.fs)
    expect(JSON.parse(readFileSync(claudePath, "utf8")).mcpServers.docs.url).toBe("https://docs.mcp.example/mcp")
    expect(JSON.parse(readFileSync(paxPath, "utf8")).mcpServers.paxdocs.url).toBe("https://pax.mcp.example/mcp")
    const codexRestored = readFileSync(codexPath, "utf8")
    expect(codexRestored).toContain('url = "https://search.example/mcp"')
    expect(codexRestored).toContain('TAVILY_API_KEY = "scro-mcp-offer123"')
    expect(codexRestored).not.toContain(rawKey)
  })

  it("leaves a JWT-shaped placeholder alone and seals every other JWT", async () => {
    const { home, cwd, codexHome } = setupFixture()
    const segment = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url")
    const placeholder = samplePlaceholderDecoy("linear", "jwt")
    const secrets = {
      signed: `${segment({ alg: "HS256", typ: "JWT" })}.${segment({ sub: "scro" })}.scro-signature`,
      unmarked: `${jwtPlaceholderPrefix}real-tail`,
      extraSegment: `${jwtPlaceholderPrefix}scro-linear.tail`,
      emptyTail: jwtPlaceholderPrefix,
    }
    const remote = (token: string, host: string) => ({
      serverUrl: `https://${host}.example/mcp`,
      headers: { Authorization: `Bearer ${token}` },
    })
    const path = join(home, ".gemini", "config", "mcp_config.json")
    mkdirSync(join(home, ".gemini", "config"), { recursive: true })
    writeFileSync(
      path,
      JSON.stringify({
        mcpServers: {
          placeholder: remote(placeholder, "placeholder"),
          ...Object.fromEntries(Object.entries(secrets).map(([name, token]) => [name, remote(token, name.toLowerCase())])),
        },
      }),
    )
    const sealed: Array<string> = []
    await adoptMcpConfigs({
      home,
      cwd,
      codexHome,
      agent: "box1",
      sealSecret: async (input) => {
        sealed.push(input.serverName)
        return { ok: true, value: { placeholder: "scro-mcp-sealed", code: "1234 5678", offerId: "sealed" } }
      },
    })
    expect(sealed.sort()).toEqual(Object.keys(secrets).sort())
    expect(JSON.parse(readFileSync(path, "utf8")).mcpServers.placeholder.headers.Authorization).toBe(`Bearer ${placeholder}`)
  })

  it("never modifies git-tracked repo .mcp.json without --in-place and writes local Claude override instead", async () => {
    const { home, cwd, codexHome, secret, port } = setupFixture()
    const repoMcp = join(cwd, ".mcp.json")
    const originalRepo = JSON.stringify({ mcpServers: { shared: { url: "https://team.mcp.example/mcp" } } }, null, 2)
    writeFileSync(repoMcp, originalRepo)

    await adoptMcpConfigs({
      home,
      cwd,
      codexHome,
      isGitTracked: () => true,
    })

    // Tracked repo file is untouched!
    expect(readFileSync(repoMcp, "utf8")).toBe(originalRepo)

    // Local override lives in ~/.claude.json projects[cwd].mcpServers.
    const claude = JSON.parse(readFileSync(join(home, ".claude.json"), "utf8"))
    expect(claude.projects[cwd].mcpServers.shared.url).toBe(
      `http://127.0.0.1:${port}/${secret}/mcp/team.mcp.example/mcp`,
    )

    // --remove removes the created local override without touching .mcp.json.
    await adoptMcpConfigs({ home, cwd, codexHome, remove: true })
    const claudeRestored = JSON.parse(readFileSync(join(home, ".claude.json"), "utf8"))
    expect(claudeRestored.projects[cwd].mcpServers.shared).toBeUndefined()
    expect(readFileSync(repoMcp, "utf8")).toBe(originalRepo)
  })

  it("skips unknown stdio env secrets with skip_no_host and includes XDG_CONFIG_HOME Pax config", async () => {
    const { home, cwd, codexHome, secret, port } = setupFixture()
    const xdgConfigHome = join(home, "custom-xdg")
    const paxXdgPath = join(xdgConfigHome, "pydantic-ai-pax", "mcp.json")
    mkdirSync(join(xdgConfigHome, "pydantic-ai-pax"), { recursive: true })
    writeFileSync(
      paxXdgPath,
      JSON.stringify({
        mcpServers: {
          remote: { url: "https://xdg.mcp.example/mcp" },
          customStdio: { command: "node", args: ["srv.js"], env: { MY_CUSTOM_API_KEY: "super_secret_unknown" } },
        },
      }),
    )

    const sealedCalls: Array<string> = []
    const res = await adoptMcpConfigs({
      home,
      cwd,
      codexHome,
      xdgConfigHome,
      sealSecret: async (input) => {
        sealedCalls.push(input.fieldName)
        return { ok: true, value: { placeholder: "scro-unused", code: "0000 0000", offerId: "unused" } }
      },
    })

    expect(sealedCalls).toEqual([])
    const skip = res.changes.find((c) => c.kind === "skip_no_host")
    expect(skip?.harness).toBe("pax")
    expect(skip?.sourcePath).toBe(paxXdgPath)
    expect(skip?.detail).toContain("scro key add custom --host <api-host> --env MY_CUSTOM_API_KEY")
    expect(res.unsealedSecrets).toEqual([
      { harness: "pax", serverName: "customStdio", field: "MY_CUSTOM_API_KEY", reason: "no host or matching built-in preset" },
    ])

    const after = JSON.parse(readFileSync(paxXdgPath, "utf8"))
    expect(after.mcpServers.remote.url).toBe(`http://127.0.0.1:${port}/${secret}/mcp/xdg.mcp.example/mcp`)
    expect(after.mcpServers.customStdio.command).toBe("node")
    expect(after.mcpServers.customStdio.env.MY_CUSTOM_API_KEY).toBe("super_secret_unknown")
  })

  it("preserves multiline Codex TOML args, unknown fields, and subtables across adopt and --remove", async () => {
    const { home, cwd, codexHome } = setupFixture()
    mkdirSync(codexHome, { recursive: true })
    const codexPath = join(codexHome, "config.toml")
    const orig = [
      "[mcp_servers.local]",
      'command = "npx"',
      "args = [",
      '  "-y",',
      '  "@modelcontextprotocol/server-filesystem",',
      '  "/tmp", # workspace root',
      "]",
      'cwd = "/work/app"',
      "startup_timeout_sec = 45",
      'enabled_tools = ["read", "search"]',
      "",
      "[mcp_servers.local.env_http_headers]",
      'X-Custom = "MY_HEADER_ENV"',
      "",
    ].join("\n")
    writeFileSync(codexPath, orig)

    const res = await adoptMcpConfigs({ home, cwd, codexHome, agent: "box1" })
    expect(res.unsealedSecrets).toEqual([])
    const adopted = readFileSync(codexPath, "utf8")
    expect(adopted).toContain('command = "scro"')
    expect(adopted).toContain('"@modelcontextprotocol/server-filesystem"')
    expect(adopted).toContain('cwd = "/work/app"')
    expect(adopted).toContain("startup_timeout_sec = 45")
    expect(adopted).toContain('enabled_tools = ["read", "search"]')
    expect(adopted).toContain("[mcp_servers.local.env_http_headers]")
    expect(adopted).toContain('X-Custom = "MY_HEADER_ENV"')

    await adoptMcpConfigs({ home, cwd, codexHome, remove: true })
    expect(readFileSync(codexPath, "utf8")).toBe(orig)
  })

  it("orders gateway check before sealing, leaves unsealed entries untouched, and avoids no-op state writes", async () => {
    const home = mkdtempSync(join(tmpdir(), "scro-adopt-nogw-"))
    const cwd = mkdtempSync(join(tmpdir(), "scro-adopt-nogw-repo-"))
    dirs.push(home, cwd)
    const claudePath = join(home, ".claude.json")
    writeFileSync(
      claudePath,
      JSON.stringify({
        mcpServers: {
          remote: {
            url: "https://nogw.mcp.example/mcp",
            headers: { Authorization: "Bearer secret-should-not-seal" },
          },
        },
      }),
    )

    let sealedCalls = 0
    const noGwRes = await adoptMcpConfigs({
      home,
      cwd,
      sealSecret: async () => {
        sealedCalls++
        return { ok: true, value: { placeholder: "scro-mcp-unused", code: "1111 2222", offerId: "o1" } }
      },
    })
    expect(sealedCalls).toBe(0)
    expect(noGwRes.changes.some((c) => c.kind === "skip_no_gateway")).toBe(true)
    expect(existsSync(adoptStatePath(home))).toBe(false)

    // With gateway present, a failed seal or unparseable Authorization header leaves the entry untouched.
    const secret = newGatewaySecret()
    mkdirSync(join(home, ".config", "scro"), { recursive: true })
    writeFileSync(gatewayFilePath(home), JSON.stringify({ agent: "box1", base_url: formatGatewayBaseUrl(49998, secret) }))
    writeFileSync(
      claudePath,
      JSON.stringify({
        mcpServers: {
          failSeal: {
            url: "https://fail.mcp.example/mcp",
            headers: { Authorization: "Bearer sk_real_fail" },
          },
          weirdAuth: {
            url: "https://weird.mcp.example/mcp",
            headers: { Authorization: "CustomScheme rawsecret" },
          },
        },
      }),
    )
    const failRes = await adoptMcpConfigs({
      home,
      cwd,
      sealSecret: async () => ({ ok: false, reason: "proxy unreachable" }),
    })
    expect(failRes.unsealedSecrets.length).toBe(2)
    expect(failRes.changes.filter((c) => c.kind === "skip_unsealed_secret").length).toBe(2)
    const afterFail = JSON.parse(readFileSync(claudePath, "utf8"))
    expect(afterFail.mcpServers.failSeal.url).toBe("https://fail.mcp.example/mcp")
    expect(afterFail.mcpServers.weirdAuth.url).toBe("https://weird.mcp.example/mcp")
    expect(existsSync(adoptStatePath(home))).toBe(false)
  })

  it("does not seal bare PLANETSCALE_SERVICE_TOKEN without pairing PLANETSCALE_SERVICE_TOKEN_ID", async () => {
    const { home, cwd } = setupFixture()
    const claudePath = join(home, ".claude.json")
    writeFileSync(
      claudePath,
      JSON.stringify({
        mcpServers: {
          pscale: {
            command: "npx",
            args: ["-y", "planetscale-mcp"],
            env: {
              PLANETSCALE_SERVICE_TOKEN_ID: "tokid123",
              PLANETSCALE_SERVICE_TOKEN: "pscale_tkn_baresecret1234567890",
            },
          },
          falServer: {
            command: "npx",
            args: ["-y", "fal-mcp"],
            env: {
              FAL_KEY: "fal_id:fal_secret_1234567890",
            },
          },
        },
      }),
    )
    const sealed: Array<{ readonly fieldName: string; readonly secretValue: string }> = []
    const res = await adoptMcpConfigs({
      home,
      cwd,
      sealSecret: async (input) => {
        sealed.push({ fieldName: input.fieldName, secretValue: input.secretValue })
        return { ok: true, value: { placeholder: "scro-fal-abc12345", code: "1111 2222", offerId: "o-fal" } }
      },
    })
    expect(sealed.map((s) => s.fieldName)).toEqual(["FAL_KEY"])
    expect(res.unsealedSecrets.some((u) => u.field === "PLANETSCALE_SERVICE_TOKEN")).toBe(true)
    const after = JSON.parse(readFileSync(claudePath, "utf8"))
    expect(after.mcpServers.pscale.env.PLANETSCALE_SERVICE_TOKEN).toBe("pscale_tkn_baresecret1234567890")
    expect(after.mcpServers.pscale.env.PLANETSCALE_SERVICE_TOKEN_ID).toBe("tokid123")
    expect(after.mcpServers.falServer.env.FAL_KEY).toBe("scro-fal-abc12345")
  })

  it("adopts FISH_API_KEY, SCW_SECRET_KEY, and META_API_KEY in stdio MCP configs", async () => {
    const { home, cwd } = setupFixture()
    const claudePath = join(home, ".claude.json")
    writeFileSync(
      claudePath,
      JSON.stringify({
        mcpServers: {
          serviceServer: {
            command: "npx",
            args: ["-y", "service-mcp"],
            env: {
              FISH_API_KEY: "fish_live_secret_1234567890",
              SCW_SECRET_KEY: "00000000-1111-2222-3333-444444444444",
              META_API_KEY: "meta_live_secret_1234567890",
            },
          },
        },
      }),
    )
    const sealed: Array<string> = []
    const res = await adoptMcpConfigs({
      home,
      cwd,
      sealSecret: async (input) => {
        sealed.push(input.fieldName)
        return { ok: true, value: { placeholder: `scro-${input.fieldName.toLowerCase()}`, code: "1234 5678", offerId: `o-${input.fieldName}` } }
      },
    })
    expect(res.unsealedSecrets).toEqual([])
    expect(sealed).toEqual(["FISH_API_KEY", "SCW_SECRET_KEY", "META_API_KEY"])
    const after = JSON.parse(readFileSync(claudePath, "utf8"))
    expect(after.mcpServers.serviceServer.env.FISH_API_KEY).toBe("scro-fish_api_key")
    expect(after.mcpServers.serviceServer.env.SCW_SECRET_KEY).toBe("scro-scw_secret_key")
    expect(after.mcpServers.serviceServer.env.META_API_KEY).toBe("scro-meta_api_key")
  })
})
