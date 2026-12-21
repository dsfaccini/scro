/**
 * `scro mcp adopt [--remove] [--in-place] [--dry-run] [--agent <id>]`:
 *
 * Discovers remote HTTPS Streamable HTTP and local `stdio` MCP entries across
 * Antigravity, Claude Code, Codex, and Pax (user-scope and repo-scope),
 * rewrites remote entries to `scro gateway`'s loopback URL, wraps local stdio
 * entries with `scro mcp wrap`, seals inline plaintext API keys to the proxy
 * seal key (printing only the 8-digit verification code, never the secret),
 * and records lossless original entries so `--remove` restores them cleanly.
 *
 * Never modifies git-tracked repository files unless `--in-place` is passed.
 */
import { spawnSync } from "node:child_process"
import { randomBytes } from "node:crypto"
import { existsSync } from "node:fs"
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises"
import { basename, dirname, join, resolve } from "node:path"
import { agentPaths } from "@scro/core/github"
import { Console, Effect, Option, Schema } from "effect"
import { ScroClient } from "../client"
import { AgentMachine, displayPath } from "../intake/source"
import { gatewayFilePath, readGatewayFile } from "../gateway/config"
import { offerCode, sealedSha256, sealOffer } from "../keys/seal"
import { base64Url, fromBase64Url, keyPaths, OfferReply, SealKeyReply } from "../keys/wire"
import { UsageError } from "../operations"
import { escapeTerminal } from "../terminal"
import {
  type CodexMcpServerEntry,
  parseCodexMcpServers,
  removeCodexMcpServer,
  upsertCodexMcpServer,
} from "./toml"

export type HarnessId = "antigravity" | "claude" | "codex" | "pax"

export interface AdoptConfigTarget {
  readonly harness: HarnessId
  readonly scope: "user" | "repo"
  readonly path: string
  readonly format: "json" | "toml"
  /** For Claude Code `~/.claude.json` local overrides under `projects[cwd].mcpServers`. */
  readonly localOverridePath?: string
  readonly projectKey?: string
}

export interface SealedSecretResult {
  readonly placeholder: string
  readonly code: string
  readonly offerId: string
}

export interface SealInlineSecretInput {
  readonly serverName: string
  readonly host?: string | undefined
  readonly fieldName: string
  readonly isHeader: boolean
  readonly authScheme?: "bearer" | "token" | "basic" | undefined
  readonly secretValue: string
}

export interface AdoptOptions {
  readonly home: string
  readonly cwd: string
  readonly codexHome?: string | undefined
  readonly xdgConfigHome?: string | undefined
  readonly agent?: string | undefined
  readonly remove?: boolean | undefined
  readonly inPlace?: boolean | undefined
  readonly dryRun?: boolean | undefined
  readonly userScopeOnly?: boolean | undefined
  readonly isGitTracked?: ((filePath: string, cwd: string) => boolean) | undefined
  readonly sealSecret?: ((input: SealInlineSecretInput) => Promise<SealedSecretResult | undefined>) | undefined
}

export interface AdoptChange {
  readonly harness: HarnessId
  readonly serverName: string
  readonly sourcePath: string
  readonly targetPath: string
  readonly kind: "rewrite_remote" | "wrap_stdio" | "restore" | "seal_secret" | "skip_adopted" | "skip_tracked" | "skip_no_host"
  readonly detail: string
}

export interface AdoptResult {
  readonly changes: ReadonlyArray<AdoptChange>
  readonly verificationCodes: ReadonlyArray<{ readonly serverName: string; readonly field: string; readonly code: string }>
}

const AdoptStateEntrySchema = Schema.Struct({
  harness: Schema.Literals(["antigravity", "claude", "codex", "pax"]),
  serverName: Schema.String,
  targetPath: Schema.String,
  sourcePath: Schema.String,
  projectKey: Schema.optionalKey(Schema.String),
  existedInTarget: Schema.Boolean,
  originalJson: Schema.optionalKey(Schema.String),
  originalToml: Schema.optionalKey(Schema.String),
  adoptedUrl: Schema.optionalKey(Schema.String),
  adoptedCommand: Schema.optionalKey(Schema.String),
  adoptedArgs: Schema.optionalKey(Schema.Array(Schema.String)),
})
type AdoptStateEntry = typeof AdoptStateEntrySchema.Type

const AdoptStateFileSchema = Schema.Struct({
  version: Schema.Literal(1),
  entries: Schema.Array(AdoptStateEntrySchema),
})
type AdoptStateFile = typeof AdoptStateFileSchema.Type

export const adoptStatePath = (home: string): string => join(home, ".config", "scro", "mcp-adopt-state.json")

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v)

const defaultIsGitTracked = (filePath: string, cwd: string): boolean => {
  try {
    const res = spawnSync("git", ["ls-files", "--error-unmatch", "--", filePath], { cwd, stdio: "ignore" })
    return res.status === 0
  } catch {
    return false
  }
}

const isPlaceholderValue = (value: string): boolean => {
  const trimmed = value.trim()
  if (trimmed === "") return true
  if (trimmed.startsWith("scro-") || trimmed.startsWith("cram-")) return true
  if (trimmed.startsWith("$") || trimmed.startsWith("${")) return true
  return false
}

const bearerSecretOf = (
  value: string,
): { readonly scheme: string; readonly authScheme: "bearer" | "token" | "basic"; readonly secret: string } | undefined => {
  const m = /^(Bearer|Token|Basic)\s+(.+)$/i.exec(value.trim())
  if (m === null || m[1] === undefined || m[2] === undefined) return undefined
  const secret = m[2].trim()
  if (isPlaceholderValue(secret)) return undefined
  const lower = m[1].toLowerCase()
  const authScheme = lower === "bearer" ? "bearer" : lower === "token" ? "token" : "basic"
  return { scheme: m[1], authScheme, secret }
}

const stdioEnvPresets: ReadonlyMap<string, string> = new Map([
  ["OPENAI_API_KEY", "openai"],
  ["ANTHROPIC_API_KEY", "anthropic"],
  ["GEMINI_API_KEY", "gemini"],
  ["GOOGLE_API_KEY", "gemini"],
  ["TAVILY_API_KEY", "tavily"],
  ["FIREWORKS_API_KEY", "fireworks"],
  ["GROQ_API_KEY", "groq"],
  ["MISTRAL_API_KEY", "mistral"],
  ["COHERE_API_KEY", "cohere"],
  ["CO_API_KEY", "cohere"],
  ["DEEPSEEK_API_KEY", "deepseek"],
  ["TOGETHER_API_KEY", "together"],
  ["DEEPINFRA_API_KEY", "deepinfra"],
  ["DEEPINFRA_API_TOKEN", "deepinfra"],
  ["HF_TOKEN", "huggingface"],
  ["HUGGING_FACE_HUB_TOKEN", "huggingface"],
  ["ELEVENLABS_API_KEY", "elevenlabs"],
  ["PINECONE_API_KEY", "pinecone"],
  ["E2B_API_KEY", "e2b"],
  ["VULTR_API_KEY", "vultr"],
  ["HCLOUD_TOKEN", "hetzner-cloud"],
  ["CLOUDFLARE_API_TOKEN", "cloudflare"],
  ["CF_API_TOKEN", "cloudflare"],
  ["RAILWAY_API_TOKEN", "railway"],
  ["RAILWAY_TOKEN", "railway-project"],
  ["FLY_API_TOKEN", "fly"],
  ["FLY_ACCESS_TOKEN", "fly"],
  ["GH_TOKEN", "github"],
  ["GITHUB_TOKEN", "github"],
  ["TS_API_KEY", "tailscale"],
])

const remoteHostOfUrl = (rawUrl: string | undefined): string | undefined => {
  if (rawUrl === undefined) return undefined
  const u = URL.parse(rawUrl)
  if (u === null) return undefined
  const host = u.hostname.toLowerCase()
  return u.port === "" || u.port === "443" ? host : `${host}:${u.port}`
}

const looksLikeSecretHeader = (name: string): boolean => {
  const lower = name.toLowerCase()
  return lower === "authorization" || lower === "x-api-key" || lower === "api-key" || lower.includes("token") || lower.includes("secret")
}

const looksLikeSecretEnvKey = (name: string): boolean => /(?:API_KEY|ACCESS_KEY|TOKEN|SECRET|PASSWORD|BEARER|CREDENTIAL)/i.test(name)

/** Discovers all four harnesses' user-scope and repo-scope MCP config targets. */
export const mcpConfigTargets = (
  home: string,
  cwd: string,
  codexHome?: string,
  xdgConfigHome?: string,
): ReadonlyArray<AdoptConfigTarget> => {
  const resolvedCwd = resolve(cwd)
  const resolvedCodexHome = codexHome !== undefined && codexHome !== "" ? codexHome : join(home, ".codex")
  const claudeUser = join(home, ".claude.json")
  const antigravityUser = join(home, ".gemini", "config", "mcp_config.json")
  const codexUser = join(resolvedCodexHome, "config.toml")
  const defaultConfigHome = join(home, ".config")
  const paxUser = join(defaultConfigHome, "pydantic-ai-pax", "mcp.json")
  const paxXdgUser =
    xdgConfigHome !== undefined && xdgConfigHome !== "" && resolve(xdgConfigHome) !== resolve(defaultConfigHome)
      ? join(xdgConfigHome, "pydantic-ai-pax", "mcp.json")
      : undefined
  const extraPax: ReadonlyArray<AdoptConfigTarget> =
    paxXdgUser === undefined ? [] : [{ harness: "pax", scope: "user", path: paxXdgUser, format: "json" }]
  return [
    { harness: "antigravity", scope: "user", path: antigravityUser, format: "json" },
    { harness: "antigravity", scope: "repo", path: join(resolvedCwd, ".agents", "mcp_config.json"), format: "json", localOverridePath: antigravityUser },
    { harness: "claude", scope: "user", path: claudeUser, format: "json" },
    {
      harness: "claude",
      scope: "repo",
      path: join(resolvedCwd, ".mcp.json"),
      format: "json",
      localOverridePath: claudeUser,
      projectKey: resolvedCwd,
    },
    { harness: "codex", scope: "user", path: codexUser, format: "toml" },
    { harness: "codex", scope: "repo", path: join(resolvedCwd, ".codex", "config.toml"), format: "toml", localOverridePath: codexUser },
    { harness: "pax", scope: "user", path: paxUser, format: "json" },
    ...extraPax,
    { harness: "pax", scope: "repo", path: join(resolvedCwd, ".pax", "mcp_servers.json"), format: "json", localOverridePath: paxXdgUser ?? paxUser },
  ]
}

/** Scans readable MCP configs for unrewritten remote `https://` MCP server hostnames (for `scro run` `enroll-intent`). */
export const scanUnrewrittenMcpHosts = async (
  home: string,
  cwd: string,
  codexHome?: string,
  xdgConfigHome?: string,
): Promise<ReadonlyArray<string>> => {
  const hosts = new Set<string>()
  const targets = mcpConfigTargets(home, cwd, codexHome, xdgConfigHome)
  for (const target of targets) {
    if (!existsSync(target.path)) continue
    const raw = await readFile(target.path, "utf8").catch(() => undefined)
    if (raw === undefined) continue
    if (target.format === "toml") {
      for (const entry of parseCodexMcpServers(raw).values()) {
        if (entry.url === undefined) continue
        const u = URL.parse(entry.url)
        if (u !== null && u.protocol === "https:") {
          const port = u.port === "" ? 443 : Number(u.port)
          hosts.add(port === 443 ? u.hostname.toLowerCase() : `${u.hostname.toLowerCase()}:${port}`)
        }
      }
      continue
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(raw)
    } catch {
      continue
    }
    if (!isRecord(parsed)) continue
    const containers: Array<Record<string, unknown>> = []
    if (isRecord(parsed["mcpServers"])) containers.push(parsed["mcpServers"])
    if (isRecord(parsed["projects"])) {
      for (const proj of Object.values(parsed["projects"])) {
        if (isRecord(proj) && isRecord(proj["mcpServers"])) containers.push(proj["mcpServers"])
      }
    }
    for (const servers of containers) {
      for (const srv of Object.values(servers)) {
        if (!isRecord(srv)) continue
        for (const field of ["url", "serverUrl", "httpUrl"]) {
          const val = srv[field]
          if (typeof val !== "string") continue
          const u = URL.parse(val)
          if (u !== null && u.protocol === "https:") {
            const port = u.port === "" ? 443 : Number(u.port)
            hosts.add(port === 443 ? u.hostname.toLowerCase() : `${u.hostname.toLowerCase()}:${port}`)
          }
        }
      }
    }
  }
  return [...hosts].sort()
}

const atomicWrite = async (path: string, content: string, mode = 0o600): Promise<void> => {
  await mkdir(dirname(path), { recursive: true })
  const temp = join(dirname(path), `.${basename(path)}.scro.${process.pid}.${randomBytes(4).toString("hex")}`)
  try {
    await writeFile(temp, content, { mode, flag: "wx" })
    await rename(temp, path)
  } catch (err) {
    await rm(temp, { force: true })
    throw err
  }
}

const readState = async (home: string): Promise<AdoptStateFile> => {
  const path = adoptStatePath(home)
  const raw = await readFile(path, "utf8").catch(() => undefined)
  if (raw === undefined) return { version: 1, entries: [] }
  const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(AdoptStateFileSchema))(raw)
  return Option.isSome(decoded) ? decoded.value : { version: 1, entries: [] }
}

const writeState = async (home: string, state: AdoptStateFile): Promise<void> => {
  await atomicWrite(adoptStatePath(home), `${JSON.stringify(state, null, 2)}\n`, 0o600)
}

const gatewayLoopbackMcpUrl = (port: number, secret: string, rawHttpsUrl: string): string | undefined => {
  const u = URL.parse(rawHttpsUrl)
  if (u === null || u.protocol !== "https:") return undefined
  const host = u.hostname.toLowerCase()
  const portPart = u.port === "" || u.port === "443" ? "" : `:${u.port}`
  const path = u.pathname === "" || u.pathname === "/" ? "/mcp" : u.pathname
  return `http://127.0.0.1:${port}/${secret}/mcp/${host}${portPart}${path}${u.search}`
}

const isAlreadyGatewayUrl = (rawUrl: string): boolean => {
  const u = URL.parse(rawUrl)
  if (u === null || u.protocol !== "http:") return false
  const h = u.hostname.toLowerCase()
  if (h !== "127.0.0.1" && h !== "localhost" && h !== "::1" && h !== "[::1]") return false
  return /^\/scrogw_[A-Za-z0-9_-]{16,128}\/mcp\//.test(u.pathname)
}

const isAlreadyWrappedCommand = (cmd: string | undefined, args: ReadonlyArray<string>): boolean => {
  if (cmd === undefined) return false
  const base = basename(cmd)
  return (base === "scro" || cmd === "scro") && args[0] === "mcp" && args[1] === "wrap"
}

const readJsonObject = async (path: string): Promise<Record<string, unknown>> => {
  const raw = await readFile(path, "utf8").catch(() => undefined)
  if (raw === undefined || raw.trim() === "") return {}
  try {
    const parsed: unknown = JSON.parse(raw)
    return isRecord(parsed) ? parsed : {}
  } catch {
    return {}
  }
}

const getJsonServerMap = (doc: Record<string, unknown>, projectKey?: string): Record<string, unknown> => {
  if (projectKey !== undefined) {
    const projects = isRecord(doc["projects"]) ? doc["projects"] : {}
    const proj = isRecord(projects[projectKey]) ? projects[projectKey] : {}
    return isRecord(proj["mcpServers"]) ? proj["mcpServers"] : {}
  }
  return isRecord(doc["mcpServers"]) ? doc["mcpServers"] : {}
}

const setJsonServerMap = (doc: Record<string, unknown>, map: Record<string, unknown>, projectKey?: string): Record<string, unknown> => {
  if (projectKey !== undefined) {
    const projects = isRecord(doc["projects"]) ? { ...doc["projects"] } : {}
    const proj = isRecord(projects[projectKey]) ? { ...projects[projectKey] } : {}
    proj["mcpServers"] = map
    projects[projectKey] = proj
    return { ...doc, projects }
  }
  return { ...doc, mcpServers: map }
}

const stateKey = (entry: { readonly harness: string; readonly targetPath: string; readonly serverName: string; readonly projectKey?: string }): string =>
  `${entry.harness}|${entry.targetPath}|${entry.projectKey ?? ""}|${entry.serverName}`

/** Restores all previously adopted MCP entries from `mcp-adopt-state.json`. */
const restoreAdopted = async (options: AdoptOptions): Promise<AdoptResult> => {
  const state = await readState(options.home)
  const changes: Array<AdoptChange> = []
  const remaining: Array<AdoptStateEntry> = []
  const jsonCache = new Map<string, Record<string, unknown>>()
  const tomlCache = new Map<string, string>()

  for (const entry of state.entries) {
    if (entry.targetPath.endsWith(".toml")) {
      const current = tomlCache.get(entry.targetPath) ?? (await readFile(entry.targetPath, "utf8").catch(() => ""))
      let next: string
      if (!entry.existedInTarget) {
        next = removeCodexMcpServer(current, entry.serverName)
      } else if (entry.originalToml !== undefined) {
        const parsed = parseCodexMcpServers(entry.originalToml).get(entry.serverName)
        next = parsed === undefined ? removeCodexMcpServer(current, entry.serverName) : upsertCodexMcpServer(current, parsed)
      } else {
        remaining.push(entry)
        continue
      }
      tomlCache.set(entry.targetPath, next)
      changes.push({
        harness: entry.harness,
        serverName: entry.serverName,
        sourcePath: entry.sourcePath,
        targetPath: entry.targetPath,
        kind: "restore",
        detail: entry.existedInTarget ? "restored original TOML entry" : "removed override TOML entry",
      })
      continue
    }

    const doc = jsonCache.get(entry.targetPath) ?? (await readJsonObject(entry.targetPath))
    const servers = { ...getJsonServerMap(doc, entry.projectKey) }
    if (!entry.existedInTarget) {
      delete servers[entry.serverName]
    } else if (entry.originalJson !== undefined) {
      try {
        servers[entry.serverName] = JSON.parse(entry.originalJson)
      } catch {
        remaining.push(entry)
        continue
      }
    } else {
      remaining.push(entry)
      continue
    }
    jsonCache.set(entry.targetPath, setJsonServerMap(doc, servers, entry.projectKey))
    changes.push({
      harness: entry.harness,
      serverName: entry.serverName,
      sourcePath: entry.sourcePath,
      targetPath: entry.targetPath,
      kind: "restore",
      detail: entry.existedInTarget ? "restored original entry" : "removed override entry",
    })
  }

  if (options.dryRun !== true) {
    for (const [path, doc] of jsonCache) {
      await atomicWrite(path, `${JSON.stringify(doc, null, 2)}\n`, 0o600)
    }
    for (const [path, text] of tomlCache) {
      await atomicWrite(path, text, 0o600)
    }
    await writeState(options.home, { version: 1, entries: remaining })
  }

  return { changes, verificationCodes: [] }
}

/** Runs `scro mcp adopt` (or `--remove`) across all four harnesses' MCP configs. */
export const adoptMcpConfigs = async (options: AdoptOptions): Promise<AdoptResult> => {
  if (options.remove === true) return restoreAdopted(options)

  const defaultGw = await Effect.runPromise(readGatewayFile(gatewayFilePath(options.home)))
  const agentGw =
    options.agent === undefined ? undefined : await Effect.runPromise(readGatewayFile(gatewayFilePath(options.home, options.agent)))
  const gw =
    agentGw ??
    (options.agent === undefined
      ? defaultGw
      : defaultGw?.agent === options.agent.toLowerCase()
        ? defaultGw
        : undefined)
  const isTracked = options.isGitTracked ?? defaultIsGitTracked
  const state = await readState(options.home)
  const stateByKey = new Map<string, AdoptStateEntry>(state.entries.map((e) => [stateKey(e), e]))
  const changes: Array<AdoptChange> = []
  const verificationCodes: Array<{ readonly serverName: string; readonly field: string; readonly code: string }> = []

  const jsonDocs = new Map<string, Record<string, unknown>>()
  const dirtyJson = new Set<string>()
  const tomlDocs = new Map<string, string>()
  const dirtyToml = new Set<string>()

  const loadJson = async (path: string) => {
    let doc = jsonDocs.get(path)
    if (doc === undefined) {
      doc = await readJsonObject(path)
      jsonDocs.set(path, doc)
    }
    return doc
  }
  const loadToml = async (path: string) => {
    let text = tomlDocs.get(path)
    if (text === undefined) {
      text = await readFile(path, "utf8").catch(() => "")
      tomlDocs.set(path, text)
    }
    return text
  }

  const sealIfNeeded = async (
    target: AdoptConfigTarget,
    writePath: string,
    serverName: string,
    host: string | undefined,
    fieldName: string,
    rawValue: string,
    isHeader: boolean,
  ): Promise<string> => {
    if (options.dryRun === true || options.sealSecret === undefined) return rawValue
    if (isHeader) {
      const bearer = bearerSecretOf(rawValue)
      if (bearer !== undefined) {
        const buf = Buffer.from(bearer.secret, "utf8")
        try {
          const sealed = await options.sealSecret({
            serverName,
            host,
            fieldName,
            isHeader: true,
            authScheme: bearer.authScheme,
            secretValue: bearer.secret,
          })
          if (sealed !== undefined) {
            verificationCodes.push({ serverName, field: fieldName, code: sealed.code })
            changes.push({
              harness: target.harness,
              serverName,
              sourcePath: target.path,
              targetPath: writePath,
              kind: "seal_secret",
              detail: `sealed inline header ${fieldName} (code ${sealed.code})`,
            })
            return `${bearer.scheme} ${sealed.placeholder}`
          }
          return rawValue
        } finally {
          buf.fill(0)
        }
      }
      if (fieldName.toLowerCase() === "authorization") return rawValue
    }
    if (!looksLikeSecretHeader(fieldName) && !looksLikeSecretEnvKey(fieldName)) return rawValue
    if (isPlaceholderValue(rawValue)) return rawValue
    if (!isHeader && host === undefined && !stdioEnvPresets.has(fieldName)) {
      changes.push({
        harness: target.harness,
        serverName,
        sourcePath: target.path,
        targetPath: writePath,
        kind: "skip_no_host",
        detail: `left ${fieldName} unreplaced (no host or matching preset; run scro key add custom --host <api-host> --env ${fieldName})`,
      })
      return rawValue
    }
    const buf = Buffer.from(rawValue, "utf8")
    try {
      const sealed = await options.sealSecret({ serverName, host, fieldName, isHeader, secretValue: rawValue })
      if (sealed !== undefined) {
        verificationCodes.push({ serverName, field: fieldName, code: sealed.code })
        changes.push({
          harness: target.harness,
          serverName,
          sourcePath: target.path,
          targetPath: writePath,
          kind: "seal_secret",
          detail: `sealed inline ${isHeader ? "header" : "env"} ${fieldName} (code ${sealed.code})`,
        })
        return sealed.placeholder
      }
    } finally {
      buf.fill(0)
    }
    return rawValue
  }

  const targets = mcpConfigTargets(options.home, options.cwd, options.codexHome, options.xdgConfigHome).filter(
    (t) => options.userScopeOnly !== true || t.scope === "user",
  )

  for (const target of targets) {
    if (!existsSync(target.path)) continue
    const trackedRepoFile = target.scope === "repo" && options.inPlace !== true && isTracked(target.path, options.cwd)
    const writePath = trackedRepoFile && target.localOverridePath !== undefined ? target.localOverridePath : target.path
    const projectKey = trackedRepoFile && target.harness === "claude" ? target.projectKey : undefined

    if (target.format === "toml") {
      const raw = await loadToml(target.path)
      const parsedServers = parseCodexMcpServers(raw)
      if (parsedServers.size === 0) continue
      const destText = await loadToml(writePath)
      const destExisting = parseCodexMcpServers(destText)
      let nextDest = destText
      for (const [serverName, srv] of parsedServers) {
        const key = stateKey({ harness: target.harness, targetPath: writePath, serverName })
        if (srv.url !== undefined && isAlreadyGatewayUrl(srv.url)) {
          changes.push({ harness: target.harness, serverName, sourcePath: target.path, targetPath: writePath, kind: "skip_adopted", detail: "already routed via scro gateway" })
          continue
        }
        if (isAlreadyWrappedCommand(srv.command, srv.args ?? [])) {
          changes.push({ harness: target.harness, serverName, sourcePath: target.path, targetPath: writePath, kind: "skip_adopted", detail: "already wrapped with scro mcp wrap" })
          continue
        }
        let nextEntry: CodexMcpServerEntry | undefined
        let kind: AdoptChange["kind"] | undefined
        let detail = ""

        const nextHeaders: Record<string, string> = { ...srv.httpHeaders }
        const nextEnv: Record<string, string> = { ...srv.env }
        const host = remoteHostOfUrl(srv.url)
        const sealedHeaderFields = new Set<string>()
        const sealedEnvFields = new Set<string>()
        let sealedBearer = false
        let nextBearer = srv.bearerToken
        if (nextBearer !== undefined && !isPlaceholderValue(nextBearer)) {
          const sealed = await sealIfNeeded(target, writePath, serverName, host, "bearer_token", nextBearer, false)
          if (sealed !== nextBearer) {
            nextBearer = sealed
            sealedBearer = true
          }
        }
        for (const [k, v] of Object.entries(nextHeaders)) {
          if (looksLikeSecretHeader(k)) {
            const sealed = await sealIfNeeded(target, writePath, serverName, host, k, v, true)
            if (sealed !== v) {
              nextHeaders[k] = sealed
              sealedHeaderFields.add(k)
            }
          }
        }
        for (const [k, v] of Object.entries(nextEnv)) {
          if (looksLikeSecretEnvKey(k)) {
            const sealed = await sealIfNeeded(target, writePath, serverName, host, k, v, false)
            if (sealed !== v) {
              nextEnv[k] = sealed
              sealedEnvFields.add(k)
            }
          }
        }

        if (srv.url !== undefined && gw !== undefined) {
          const rewritten = gatewayLoopbackMcpUrl(gw.port, gw.secret, srv.url)
          if (rewritten !== undefined) {
            nextEntry = {
              ...srv,
              url: rewritten,
              ...(nextBearer === undefined ? {} : { bearerToken: nextBearer }),
              httpHeaders: nextHeaders,
              env: nextEnv,
            }
            kind = "rewrite_remote"
            detail = trackedRepoFile ? "wrote loopback override to user config (git-tracked file untouched)" : "rewrote remote URL to scro gateway"
          }
        } else if (srv.command !== undefined) {
          const wrapArgs = [
            "mcp",
            "wrap",
            "--name",
            serverName,
            ...(options.agent === undefined ? [] : ["--agent", options.agent]),
            "--",
            srv.command,
            ...(srv.args ?? []),
          ]
          nextEntry = {
            ...srv,
            command: "scro",
            args: wrapArgs,
            ...(nextBearer === undefined ? {} : { bearerToken: nextBearer }),
            httpHeaders: nextHeaders,
            env: nextEnv,
          }
          kind = "wrap_stdio"
          detail = trackedRepoFile ? "wrote stdio wrap override to user config (git-tracked file untouched)" : "wrapped stdio server with scro mcp wrap"
        }

        if (nextEntry === undefined || kind === undefined) continue
        if (!stateByKey.has(key)) {
          const prev = destExisting.get(serverName)
          const redactedPrev: CodexMcpServerEntry | undefined =
            prev === undefined
              ? undefined
              : {
                  ...prev,
                  ...(sealedBearer && nextBearer !== undefined ? { bearerToken: nextBearer } : {}),
                  httpHeaders: {
                    ...prev.httpHeaders,
                    ...Object.fromEntries([...sealedHeaderFields].map((k) => [k, nextHeaders[k] ?? ""])),
                  },
                  env: {
                    ...prev.env,
                    ...Object.fromEntries([...sealedEnvFields].map((k) => [k, nextEnv[k] ?? ""])),
                  },
                }
          stateByKey.set(key, {
            harness: target.harness,
            serverName,
            sourcePath: target.path,
            targetPath: writePath,
            existedInTarget: prev !== undefined,
            ...(redactedPrev === undefined ? {} : { originalToml: renderOrigToml(redactedPrev) }),
            ...(nextEntry.url === undefined ? {} : { adoptedUrl: nextEntry.url }),
            ...(nextEntry.command === undefined ? {} : { adoptedCommand: nextEntry.command }),
            ...(nextEntry.args === undefined ? {} : { adoptedArgs: [...nextEntry.args] }),
          })
        }
        nextDest = upsertCodexMcpServer(nextDest, nextEntry)
        tomlDocs.set(writePath, nextDest)
        dirtyToml.add(writePath)
        changes.push({ harness: target.harness, serverName, sourcePath: target.path, targetPath: writePath, kind, detail })
      }
      continue
    }

    // JSON formats (Antigravity, Claude Code, Pax).
    const srcDoc = await loadJson(target.path)
    const serverSections: Array<{ readonly servers: Record<string, unknown>; readonly sectionProjectKey?: string }> = []
    if (isRecord(srcDoc["mcpServers"])) serverSections.push({ servers: srcDoc["mcpServers"] })
    if (target.harness === "claude" && target.scope === "user" && isRecord(srcDoc["projects"])) {
      for (const [pk, proj] of Object.entries(srcDoc["projects"])) {
        if (isRecord(proj) && isRecord(proj["mcpServers"])) {
          serverSections.push({ servers: proj["mcpServers"], sectionProjectKey: pk })
        }
      }
    }
    for (const section of serverSections) {
      const effectiveProjectKey = trackedRepoFile ? projectKey : section.sectionProjectKey
      for (const [serverName, rawSrv] of Object.entries(section.servers)) {
        if (!isRecord(rawSrv)) continue
        const key = stateKey({ harness: target.harness, targetPath: writePath, serverName, ...(effectiveProjectKey === undefined ? {} : { projectKey: effectiveProjectKey }) })
        const urlFields: ReadonlyArray<string> = ["url", "serverUrl", "httpUrl"]
        const urlField = urlFields.find((f) => typeof rawSrv[f] === "string")
        const rawUrl = urlField === undefined ? undefined : String(rawSrv[urlField])
        if (rawUrl !== undefined && isAlreadyGatewayUrl(rawUrl)) {
          changes.push({ harness: target.harness, serverName, sourcePath: target.path, targetPath: writePath, kind: "skip_adopted", detail: "already routed via scro gateway" })
          continue
        }
        const rawCmd = typeof rawSrv["command"] === "string" ? rawSrv["command"] : undefined
        const rawArgs = Array.isArray(rawSrv["args"]) ? rawSrv["args"].filter((a): a is string => typeof a === "string") : []
        if (isAlreadyWrappedCommand(rawCmd, rawArgs)) {
          changes.push({ harness: target.harness, serverName, sourcePath: target.path, targetPath: writePath, kind: "skip_adopted", detail: "already wrapped with scro mcp wrap" })
          continue
        }

        const updated: Record<string, unknown> = { ...rawSrv }
        const host = remoteHostOfUrl(rawUrl)
        const sealedJsonHeaders = new Map<string, Record<string, string>>()
        const sealedJsonEnv = new Map<string, string>()
        const headerMapKeys: ReadonlyArray<string> = ["headers", "httpHeaders"]
        for (const mapKey of headerMapKeys) {
          if (isRecord(rawSrv[mapKey])) {
            const nextMap: Record<string, unknown> = { ...rawSrv[mapKey] }
            for (const [k, v] of Object.entries(rawSrv[mapKey])) {
              if (typeof v === "string" && looksLikeSecretHeader(k)) {
                const sealed = await sealIfNeeded(target, writePath, serverName, host, k, v, true)
                if (sealed !== v) {
                  nextMap[k] = sealed
                  const mapChanges = sealedJsonHeaders.get(mapKey) ?? {}
                  mapChanges[k] = sealed
                  sealedJsonHeaders.set(mapKey, mapChanges)
                }
              }
            }
            updated[mapKey] = nextMap
          }
        }
        if (isRecord(rawSrv["env"])) {
          const nextEnv: Record<string, unknown> = { ...rawSrv["env"] }
          for (const [k, v] of Object.entries(rawSrv["env"])) {
            if (typeof v === "string" && looksLikeSecretEnvKey(k)) {
              const sealed = await sealIfNeeded(target, writePath, serverName, host, k, v, false)
              if (sealed !== v) {
                nextEnv[k] = sealed
                sealedJsonEnv.set(k, sealed)
              }
            }
          }
          updated["env"] = nextEnv
        }

        let kind: AdoptChange["kind"] | undefined
        let detail = ""
        let adoptedUrl: string | undefined
        let adoptedCommand: string | undefined
        let adoptedArgs: Array<string> | undefined

        if (rawUrl !== undefined && urlField !== undefined && gw !== undefined) {
          const rewritten = gatewayLoopbackMcpUrl(gw.port, gw.secret, rawUrl)
          if (rewritten !== undefined) {
            updated[urlField] = rewritten
            adoptedUrl = rewritten
            kind = "rewrite_remote"
            detail = trackedRepoFile
              ? "wrote loopback override to local/user config (git-tracked file untouched)"
              : "rewrote remote URL to scro gateway"
          }
        } else if (rawCmd !== undefined) {
          const wrapArgs = [
            "mcp",
            "wrap",
            "--name",
            serverName,
            ...(options.agent === undefined ? [] : ["--agent", options.agent]),
            "--",
            rawCmd,
            ...rawArgs,
          ]
          updated["command"] = "scro"
          updated["args"] = wrapArgs
          adoptedCommand = "scro"
          adoptedArgs = wrapArgs
          kind = "wrap_stdio"
          detail = trackedRepoFile
            ? "wrote stdio wrap override to local/user config (git-tracked file untouched)"
            : "wrapped stdio server with scro mcp wrap"
        }

        if (kind === undefined) continue
        const destDoc = await loadJson(writePath)
        const destServers = { ...getJsonServerMap(destDoc, effectiveProjectKey) }
        if (!stateByKey.has(key)) {
          const prev = destServers[serverName]
          let redactedPrev = prev
          if (isRecord(prev) && (sealedJsonHeaders.size > 0 || sealedJsonEnv.size > 0)) {
            const copy: Record<string, unknown> = { ...prev }
            for (const [mapKey, mapChanges] of sealedJsonHeaders) {
              if (isRecord(copy[mapKey])) {
                copy[mapKey] = { ...copy[mapKey], ...mapChanges }
              }
            }
            if (sealedJsonEnv.size > 0 && isRecord(copy["env"])) {
              copy["env"] = { ...copy["env"], ...Object.fromEntries(sealedJsonEnv) }
            }
            redactedPrev = copy
          }
          stateByKey.set(key, {
            harness: target.harness,
            serverName,
            sourcePath: target.path,
            targetPath: writePath,
            ...(effectiveProjectKey === undefined ? {} : { projectKey: effectiveProjectKey }),
            existedInTarget: prev !== undefined,
            ...(redactedPrev === undefined ? {} : { originalJson: JSON.stringify(redactedPrev) }),
            ...(adoptedUrl === undefined ? {} : { adoptedUrl }),
            ...(adoptedCommand === undefined ? {} : { adoptedCommand }),
            ...(adoptedArgs === undefined ? {} : { adoptedArgs }),
          })
        }
        destServers[serverName] = updated
        jsonDocs.set(writePath, setJsonServerMap(destDoc, destServers, effectiveProjectKey))
        dirtyJson.add(writePath)
        changes.push({ harness: target.harness, serverName, sourcePath: target.path, targetPath: writePath, kind, detail })
      }
    }
  }

  if (options.dryRun !== true) {
    for (const path of dirtyJson) {
      const doc = jsonDocs.get(path)
      if (doc !== undefined) await atomicWrite(path, `${JSON.stringify(doc, null, 2)}\n`, 0o600)
    }
    for (const path of dirtyToml) {
      const text = tomlDocs.get(path)
      if (text !== undefined) await atomicWrite(path, text, 0o600)
    }
    await writeState(options.home, { version: 1, entries: [...stateByKey.values()] })
  }

  return { changes, verificationCodes }
}

const renderOrigToml = (entry: CodexMcpServerEntry): string => {
  const lines: Array<string> = [`[mcp_servers.${JSON.stringify(entry.name)}]`]
  if (entry.url !== undefined) lines.push(`url = ${JSON.stringify(entry.url)}`)
  if (entry.command !== undefined) lines.push(`command = ${JSON.stringify(entry.command)}`)
  if (entry.args !== undefined) lines.push(`args = [${entry.args.map((a) => JSON.stringify(a)).join(", ")}]`)
  if (entry.bearerToken !== undefined) lines.push(`bearer_token = ${JSON.stringify(entry.bearerToken)}`)
  if (Object.keys(entry.httpHeaders).length > 0) {
    lines.push(`[mcp_servers.${JSON.stringify(entry.name)}.http_headers]`)
    for (const [k, v] of Object.entries(entry.httpHeaders)) lines.push(`${JSON.stringify(k)} = ${JSON.stringify(v)}`)
  }
  if (Object.keys(entry.env).length > 0) {
    lines.push(`[mcp_servers.${JSON.stringify(entry.name)}.env]`)
    for (const [k, v] of Object.entries(entry.env)) lines.push(`${JSON.stringify(k)} = ${JSON.stringify(v)}`)
  }
  return `${lines.join("\n")}\n`
}

/** Seals an inline secret to the proxy's HPKE seal key as a 1-tap `credential offer` without printing the secret. */
export const sealInlineSecretViaProxy = (
  client: ScroClient["Service"],
  agent: string | undefined,
  input: SealInlineSecretInput,
): Promise<SealedSecretResult | undefined> =>
  Effect.runPromise(
    Effect.gen(function* () {
      const matchedPreset = input.host === undefined ? stdioEnvPresets.get(input.fieldName) : undefined
      if (input.host === undefined && matchedPreset === undefined) return undefined
      if (input.isHeader && input.authScheme === undefined && input.fieldName.toLowerCase() === "authorization") return undefined
      const preset = input.host === undefined ? (matchedPreset ?? "") : "mcp"
      const sealKey = yield* client.call("GET", keyPaths.sealKey, SealKeyReply, { noNonce: true })
      const recipient = fromBase64Url(sealKey.seal_key_mlkem768_x25519 ?? sealKey.seal_key)
      const offerIdBytes = new Uint8Array(randomBytes(16))
      const offerId = base64Url(offerIdBytes)
      const secretBytes = new TextEncoder().encode(input.secretValue)
      const sealedAndCode = yield* Effect.tryPromise(async () => {
        try {
          const sealed = await sealOffer({ recipient, offerId, preset, secret: secretBytes })
          const hash = await sealedSha256(sealed)
          const code = await offerCode(offerIdBytes, hash)
          return { sealed, code }
        } finally {
          secretBytes.fill(0)
        }
      })
      const baseBody = {
        offer_id: offerId,
        preset,
        label: input.serverName,
        folder: "",
        for: agent === undefined ? [] : [agent],
        regions: [],
        drop_deny: [],
        enc: base64Url(sealedAndCode.sealed.enc),
        ciphertext: base64Url(sealedAndCode.sealed.ciphertext),
      }
      const offerBody =
        input.host === undefined
          ? {
              ...baseBody,
              allow: [],
              env: [input.fieldName],
            }
          : {
              ...baseBody,
              hosts: [input.host],
              allow: [{ host: input.host, methods: ["*"], path: "/**" }],
              inject: [
                input.authScheme !== undefined
                  ? { host: input.host, scheme: input.authScheme }
                  : input.isHeader
                    ? { host: input.host, scheme: "header", name: input.fieldName }
                    : { host: input.host, scheme: "bearer" },
              ],
            }
      const offerReply = yield* client.call("POST", keyPaths.offers, OfferReply, {
        noNonce: true,
        body: offerBody,
      })
      if (offerReply.code !== sealedAndCode.code) return undefined
      return {
        placeholder: `scro-${preset}-${offerReply.offer_id.slice(0, 12)}`,
        code: sealedAndCode.code,
        offerId: offerReply.offer_id,
      }
    }).pipe(Effect.orElseSucceed(() => undefined)),
  )

/** CLI entry point for `scro mcp adopt`. */
export const mcpAdoptCommandEffect = (input: {
  readonly remove: boolean
  readonly inPlace: boolean
  readonly dryRun: boolean
  readonly agent?: string
}) =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const clientOpt = yield* Effect.serviceOption(ScroClient)
    const sealSecret =
      input.dryRun || input.remove || Option.isNone(clientOpt)
        ? undefined
        : (req: SealInlineSecretInput) => sealInlineSecretViaProxy(clientOpt.value, input.agent, req)
    const result = yield* Effect.tryPromise({
      try: () =>
        adoptMcpConfigs({
          home: machine.home,
          cwd: machine.cwd,
          codexHome: machine.env["CODEX_HOME"],
          xdgConfigHome: machine.env["XDG_CONFIG_HOME"],
          ...(input.agent === undefined ? {} : { agent: input.agent }),
          remove: input.remove,
          inPlace: input.inPlace,
          dryRun: input.dryRun,
          ...(sealSecret === undefined ? {} : { sealSecret }),
        }),
      catch: (err) => new UsageError({ message: err instanceof Error ? err.message : String(err) }),
    })
    if (result.changes.length === 0) {
      yield* Console.log("scro: no MCP server changes needed")
      return 0
    }
    for (const c of result.changes) {
      const target = c.targetPath === "" ? "" : ` (${displayPath(c.targetPath, machine.home)})`
      yield* Console.log(`${c.kind}: ${escapeTerminal(c.harness)}/${escapeTerminal(c.serverName)} — ${escapeTerminal(c.detail)}${escapeTerminal(target)}`)
    }
    for (const vc of result.verificationCodes) {
      yield* Console.log(`offer code for ${escapeTerminal(vc.serverName)} ${escapeTerminal(vc.field)}: ${vc.code}`)
    }
    return 0
  })

// Re-export path helper for tests and callers.
export { agentPaths }
