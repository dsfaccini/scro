/**
 * Minimal section-preserving TOML helper for Codex `config.toml`
 * `[mcp_servers.<name>]` tables, used by `scro mcp adopt` and `scro run`.
 */

export interface CodexMcpServerEntry {
  readonly name: string
  readonly url?: string
  readonly command?: string
  readonly args?: ReadonlyArray<string>
  readonly bearerToken?: string
  readonly httpHeaders: Readonly<Record<string, string>>
  readonly env: Readonly<Record<string, string>>
}

const unescapeTomlString = (raw: string): string => {
  const trimmed = raw.trim()
  if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) {
    return trimmed.slice(1, -1)
  }
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    try {
      const parsed: unknown = JSON.parse(trimmed)
      if (typeof parsed === "string") return parsed
    } catch {
      return trimmed.slice(1, -1)
    }
  }
  return trimmed
}

const stripInlineComment = (line: string): string => {
  let quote: string | undefined
  let escaped = false
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]
    if (escaped) {
      escaped = false
      continue
    }
    if (quote === '"' && ch === "\\") {
      escaped = true
      continue
    }
    if (quote !== undefined) {
      if (ch === quote) quote = undefined
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === "#") return line.slice(0, i)
  }
  return line
}

const parseTomlStringArray = (raw: string): Array<string> => {
  const trimmed = raw.trim()
  if (!trimmed.startsWith("[") || !trimmed.endsWith("]")) return []
  const inner = trimmed.slice(1, -1)
  const items: Array<string> = []
  let current = ""
  let quote: string | undefined
  let escaped = false
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]
    if (escaped) {
      current += ch
      escaped = false
      continue
    }
    if (quote === '"' && ch === "\\") {
      current += ch
      escaped = true
      continue
    }
    if (quote !== undefined) {
      current += ch
      if (ch === quote) quote = undefined
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      current += ch
      continue
    }
    if (ch === ",") {
      if (current.trim() !== "") items.push(unescapeTomlString(current))
      current = ""
      continue
    }
    current += ch
  }
  if (current.trim() !== "") items.push(unescapeTomlString(current))
  return items
}

const parseTomlKey = (raw: string): string => unescapeTomlString(raw.trim())

/** Parses `[mcp_servers.<name>]`, `.env`, and `.http_headers` sections from Codex TOML text. */
export const parseCodexMcpServers = (content: string): ReadonlyMap<string, CodexMcpServerEntry> => {
  const map = new Map<
    string,
    {
      name: string
      url?: string
      command?: string
      args?: Array<string>
      bearerToken?: string
      httpHeaders: Record<string, string>
      env: Record<string, string>
    }
  >()
  const ensure = (name: string) => {
    let entry = map.get(name)
    if (entry === undefined) {
      entry = { name, httpHeaders: {}, env: {} }
      map.set(name, entry)
    }
    return entry
  }

  let section: { readonly server: string; readonly sub?: "env" | "http_headers" } | undefined
  for (const rawLine of content.split(/\r?\n/)) {
    const line = stripInlineComment(rawLine).trim()
    if (line === "") continue
    const headerMatch = /^\[([^[\]]+)\]$/.exec(line)
    if (headerMatch !== null) {
      const header = headerMatch[1] ?? ""
      const subMatch = /^mcp_servers\.((?:"[^"]+"|'[^']+'|[A-Za-z0-9_-]+))(?:\.(env|http_headers|headers))?$/.exec(header.trim())
      if (subMatch !== null) {
        const srv = parseTomlKey(subMatch[1] ?? "")
        const subRaw = subMatch[2]
        const sub = subRaw === "env" ? "env" : subRaw === "http_headers" || subRaw === "headers" ? "http_headers" : undefined
        section = { server: srv, ...(sub === undefined ? {} : { sub }) }
        ensure(srv)
      } else {
        section = undefined
      }
      continue
    }
    if (section === undefined) continue
    const eq = line.indexOf("=")
    if (eq === -1) continue
    const key = parseTomlKey(line.slice(0, eq))
    const val = line.slice(eq + 1).trim()
    const entry = ensure(section.server)
    if (section.sub === "env") {
      entry.env[key] = unescapeTomlString(val)
    } else if (section.sub === "http_headers") {
      entry.httpHeaders[key] = unescapeTomlString(val)
    } else if (key === "url" || key === "http_url" || key === "server_url") {
      entry.url = unescapeTomlString(val)
    } else if (key === "command") {
      entry.command = unescapeTomlString(val)
    } else if (key === "args") {
      entry.args = parseTomlStringArray(val)
    } else if (key === "bearer_token") {
      entry.bearerToken = unescapeTomlString(val)
    }
  }
  return map
}

const formatTomlKey = (key: string): string => (/^[A-Za-z0-9_-]+$/.test(key) ? key : JSON.stringify(key))

const formatTomlHeader = (name: string, sub?: "env" | "http_headers"): string =>
  sub === undefined ? `[mcp_servers.${formatTomlKey(name)}]` : `[mcp_servers.${formatTomlKey(name)}.${sub}]`

/** Renders a single Codex `mcp_servers.<name>` TOML block. */
export const renderCodexMcpServerBlock = (entry: CodexMcpServerEntry): string => {
  const lines: Array<string> = [formatTomlHeader(entry.name)]
  if (entry.url !== undefined) lines.push(`url = ${JSON.stringify(entry.url)}`)
  if (entry.command !== undefined) lines.push(`command = ${JSON.stringify(entry.command)}`)
  if (entry.args !== undefined) lines.push(`args = [${entry.args.map((a) => JSON.stringify(a)).join(", ")}]`)
  if (entry.bearerToken !== undefined) lines.push(`bearer_token = ${JSON.stringify(entry.bearerToken)}`)
  const headerKeys = Object.keys(entry.httpHeaders).sort()
  if (headerKeys.length > 0) {
    lines.push("")
    lines.push(formatTomlHeader(entry.name, "http_headers"))
    for (const k of headerKeys) {
      lines.push(`${formatTomlKey(k)} = ${JSON.stringify(entry.httpHeaders[k] ?? "")}`)
    }
  }
  const envKeys = Object.keys(entry.env).sort()
  if (envKeys.length > 0) {
    lines.push("")
    lines.push(formatTomlHeader(entry.name, "env"))
    for (const k of envKeys) {
      lines.push(`${formatTomlKey(k)} = ${JSON.stringify(entry.env[k] ?? "")}`)
    }
  }
  return `${lines.join("\n")}\n`
}

/** Removes `[mcp_servers.<name>]` and its `.env`/`.http_headers`/`.headers` subsections from TOML text. */
export const removeCodexMcpServer = (content: string, serverName: string): string => {
  const lines = content.split(/\r?\n/)
  const kept: Array<string> = []
  let skipping = false
  for (const rawLine of lines) {
    const line = stripInlineComment(rawLine).trim()
    const headerMatch = /^\[([^[\]]+)\]$/.exec(line)
    if (headerMatch !== null) {
      const header = (headerMatch[1] ?? "").trim()
      const subMatch = /^mcp_servers\.((?:"[^"]+"|'[^']+'|[A-Za-z0-9_-]+))(?:\.(?:env|http_headers|headers))?$/.exec(header)
      skipping = subMatch !== null && parseTomlKey(subMatch[1] ?? "") === serverName
    }
    if (!skipping) kept.push(rawLine)
  }
  return kept.join("\n").replace(/\n{3,}/g, "\n\n").trimEnd() + (kept.length > 0 ? "\n" : "")
}

/** Replaces or appends `[mcp_servers.<name>]` inside Codex TOML text. */
export const upsertCodexMcpServer = (content: string, entry: CodexMcpServerEntry): string => {
  const stripped = removeCodexMcpServer(content, entry.name)
  const block = renderCodexMcpServerBlock(entry)
  if (stripped.trim() === "") return block
  return `${stripped.trimEnd()}\n\n${block}`
}
