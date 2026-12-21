/**
 * Lossless section-preserving TOML helper for Codex `config.toml`
 * `[mcp_servers.<name>]` tables and all `[mcp_servers.<name>.*]` subtables,
 * used by `scro mcp adopt` and `scro run`.
 */

export interface CodexMcpServerEntry {
  readonly name: string
  readonly url?: string
  readonly urlKey?: "url" | "http_url" | "server_url"
  readonly command?: string
  readonly args?: ReadonlyArray<string>
  readonly bearerToken?: string
  readonly httpHeaders: Readonly<Record<string, string>>
  readonly env: Readonly<Record<string, string>>
  /** Exact raw TOML text of `[mcp_servers.<name>]` and all `[mcp_servers.<name>.*]` subtables. */
  readonly rawBlock?: string
}

export interface CodexMcpServerPatch {
  readonly url?: string
  readonly command?: string
  readonly args?: ReadonlyArray<string>
  readonly bearerToken?: string
  readonly httpHeaders?: Readonly<Record<string, string>>
  readonly env?: Readonly<Record<string, string>>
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

/** Tracks bracket depth outside strings/comments to detect multiline TOML arrays. */
const arrayBracketDelta = (text: string): number => {
  let delta = 0
  let quote: string | undefined
  let escaped = false
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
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
    if (ch === "#") break
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === "[") delta++
    else if (ch === "]") delta--
  }
  return delta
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
    if (ch === "#") {
      while (i < inner.length && inner[i] !== "\n") i++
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

const headerPattern = /^\[([^[\]]+)\]$/
const mcpHeaderPattern = /^mcp_servers\.((?:"(?:\\.|[^"\\])*"|'[^']*'|[A-Za-z0-9_-]+))(?:\.(.+))?$/

const parseMcpHeader = (rawLine: string): { readonly server: string; readonly subtable?: string } | undefined => {
  const trimmed = stripInlineComment(rawLine).trim()
  const hm = headerPattern.exec(trimmed)
  if (hm === null) return undefined
  const m = mcpHeaderPattern.exec((hm[1] ?? "").trim())
  if (m === null) return undefined
  const server = parseTomlKey(m[1] ?? "")
  const subRaw = m[2]?.trim()
  return subRaw === undefined || subRaw === "" ? { server } : { server, subtable: subRaw }
}

const isAnyTableHeader = (rawLine: string): boolean => headerPattern.test(stripInlineComment(rawLine).trim())

/**
 * Splits a TOML document into table blocks preserving exact raw lines.
 * Each block belongs either to an `mcp_servers.<name>` server (including all subtables)
 * or to unrelated content.
 */
interface RawTableSection {
  readonly server?: string
  readonly subtable?: string
  readonly lines: Array<string>
}

const splitSections = (content: string): Array<RawTableSection> => {
  const lines = content.split(/\r?\n/)
  const sections: Array<RawTableSection> = []
  let current: RawTableSection = { lines: [] }
  for (const rawLine of lines) {
    if (isAnyTableHeader(rawLine)) {
      if (current.server !== undefined || current.lines.length > 0) sections.push(current)
      const mcp = parseMcpHeader(rawLine)
      current = mcp === undefined ? { lines: [rawLine] } : { server: mcp.server, ...(mcp.subtable === undefined ? {} : { subtable: mcp.subtable }), lines: [rawLine] }
      continue
    }
    current.lines.push(rawLine)
  }
  if (current.server !== undefined || current.lines.length > 0) sections.push(current)
  return sections
}

/** Collects a full TOML assignment value starting at line index `start`, spanning multiline arrays. */
const collectAssignment = (
  lines: ReadonlyArray<string>,
  start: number,
): { readonly key: string; readonly rawValue: string; readonly end: number; readonly rawLine: string } | undefined => {
  const rawLine = lines[start] ?? ""
  const stripped = stripInlineComment(rawLine).trim()
  if (stripped === "" || stripped.startsWith("[")) return undefined
  const eq = stripped.indexOf("=")
  if (eq === -1) return undefined
  const key = parseTomlKey(stripped.slice(0, eq))
  const firstVal = stripped.slice(eq + 1).trim()
  let depth = arrayBracketDelta(firstVal)
  if (depth <= 0) {
    return { key, rawValue: firstVal, end: start, rawLine }
  }
  const parts: Array<string> = [firstVal]
  let i = start
  while (depth > 0 && i + 1 < lines.length) {
    i++
    const nextStripped = stripInlineComment(lines[i] ?? "")
    parts.push(nextStripped)
    depth += arrayBracketDelta(nextStripped)
  }
  return { key, rawValue: parts.join("\n").trim(), end: i, rawLine }
}

const trimTrailingBlankLines = (lines: ReadonlyArray<string>): Array<string> => {
  const out = [...lines]
  while (out.length > 0 && (out[out.length - 1] ?? "").trim() === "") out.pop()
  return out
}

const formatTomlKey = (key: string): string => (/^[A-Za-z0-9_-]+$/.test(key) ? key : JSON.stringify(key))

const formatTomlHeader = (name: string, sub?: string): string =>
  sub === undefined ? `[mcp_servers.${formatTomlKey(name)}]` : `[mcp_servers.${formatTomlKey(name)}.${sub}]`

const normalizeSubtableKey = (sub: string | undefined): string | undefined => {
  if (sub === undefined) return undefined
  const unq = parseTomlKey(sub)
  return unq
}

/** Parses `[mcp_servers.<name>]` and all `[mcp_servers.<name>.*]` subtables from Codex TOML text. */
export const parseCodexMcpServers = (content: string): ReadonlyMap<string, CodexMcpServerEntry> => {
  const map = new Map<
    string,
    {
      name: string
      url?: string
      urlKey?: "url" | "http_url" | "server_url"
      command?: string
      args?: Array<string>
      bearerToken?: string
      httpHeaders: Record<string, string>
      env: Record<string, string>
      rawSections: Array<Array<string>>
    }
  >()
  const ensure = (name: string) => {
    let entry = map.get(name)
    if (entry === undefined) {
      entry = { name, httpHeaders: {}, env: {}, rawSections: [] }
      map.set(name, entry)
    }
    return entry
  }

  for (const section of splitSections(content)) {
    if (section.server === undefined) continue
    const entry = ensure(section.server)
    entry.rawSections.push(trimTrailingBlankLines(section.lines))
    const sub = normalizeSubtableKey(section.subtable)
    for (let i = 1; i < section.lines.length; i++) {
      const assign = collectAssignment(section.lines, i)
      if (assign === undefined) continue
      i = assign.end
      if (sub === "env") {
        entry.env[assign.key] = unescapeTomlString(assign.rawValue)
      } else if (sub === "http_headers" || sub === "headers") {
        entry.httpHeaders[assign.key] = unescapeTomlString(assign.rawValue)
      } else if (sub === undefined) {
        if (assign.key === "url" || assign.key === "http_url" || assign.key === "server_url") {
          entry.url = unescapeTomlString(assign.rawValue)
          entry.urlKey = assign.key
        } else if (assign.key === "command") {
          entry.command = unescapeTomlString(assign.rawValue)
        } else if (assign.key === "args") {
          entry.args = parseTomlStringArray(assign.rawValue)
        } else if (assign.key === "bearer_token") {
          entry.bearerToken = unescapeTomlString(assign.rawValue)
        }
      }
    }
  }

  const out = new Map<string, CodexMcpServerEntry>()
  for (const [name, entry] of map) {
    const rawBlock = `${entry.rawSections.map((s) => s.join("\n")).join("\n\n")}\n`
    out.set(name, {
      name: entry.name,
      ...(entry.url === undefined ? {} : { url: entry.url }),
      ...(entry.urlKey === undefined ? {} : { urlKey: entry.urlKey }),
      ...(entry.command === undefined ? {} : { command: entry.command }),
      ...(entry.args === undefined ? {} : { args: entry.args }),
      ...(entry.bearerToken === undefined ? {} : { bearerToken: entry.bearerToken }),
      httpHeaders: entry.httpHeaders,
      env: entry.env,
      rawBlock,
    })
  }
  return out
}

const trailingInlineComment = (rawLine: string): string => {
  const withoutComment = stripInlineComment(rawLine)
  return withoutComment.length < rawLine.length ? rawLine.slice(withoutComment.length) : ""
}

const leadingIndent = (rawLine: string): string => /^\s*/.exec(rawLine)?.[0] ?? ""

/**
 * Surgically updates only the patched fields inside a server's raw TOML block,
 * preserving every unknown key, multiline array not patched, comment, and subtable
 * (including `.env_http_headers` or custom subtables).
 */
export const patchCodexMcpServerBlock = (rawBlock: string, patch: CodexMcpServerPatch): string => {
  const sections = splitSections(rawBlock)
  const outSections: Array<string> = []
  let urlUpdated = false
  let commandUpdated = false
  let argsUpdated = false
  let bearerUpdated = false
  const updatedHeaders = new Set<string>()
  const updatedEnv = new Set<string>()
  let serverName = ""

  for (const section of sections) {
    if (section.server === undefined) {
      const trimmed = trimTrailingBlankLines(section.lines)
      if (trimmed.length > 0) outSections.push(trimmed.join("\n"))
      continue
    }
    serverName = section.server
    const sub = normalizeSubtableKey(section.subtable)
    const lines = trimTrailingBlankLines(section.lines)
    const nextLines: Array<string> = [lines[0] ?? ""]

    for (let i = 1; i < lines.length; i++) {
      const rawLine = lines[i] ?? ""
      const assign = collectAssignment(lines, i)
      if (assign === undefined) {
        nextLines.push(rawLine)
        continue
      }
      const indent = leadingIndent(rawLine)
      const comment = assign.end === i ? trailingInlineComment(rawLine) : ""
      if (sub === undefined) {
        if ((assign.key === "url" || assign.key === "http_url" || assign.key === "server_url") && patch.url !== undefined) {
          nextLines.push(`${indent}${assign.key} = ${JSON.stringify(patch.url)}${comment}`)
          urlUpdated = true
          i = assign.end
          continue
        }
        if (assign.key === "command" && patch.command !== undefined) {
          nextLines.push(`${indent}command = ${JSON.stringify(patch.command)}${comment}`)
          commandUpdated = true
          i = assign.end
          continue
        }
        if (assign.key === "args" && patch.args !== undefined) {
          nextLines.push(`${indent}args = [${patch.args.map((a) => JSON.stringify(a)).join(", ")}]${comment}`)
          argsUpdated = true
          i = assign.end
          continue
        }
        if (assign.key === "bearer_token" && patch.bearerToken !== undefined) {
          nextLines.push(`${indent}bearer_token = ${JSON.stringify(patch.bearerToken)}${comment}`)
          bearerUpdated = true
          i = assign.end
          continue
        }
      } else if ((sub === "http_headers" || sub === "headers") && patch.httpHeaders !== undefined && Object.hasOwn(patch.httpHeaders, assign.key)) {
        const val = patch.httpHeaders[assign.key]
        if (val !== undefined) {
          nextLines.push(`${indent}${formatTomlKey(assign.key)} = ${JSON.stringify(val)}${comment}`)
          updatedHeaders.add(assign.key)
          i = assign.end
          continue
        }
      } else if (sub === "env" && patch.env !== undefined && Object.hasOwn(patch.env, assign.key)) {
        const val = patch.env[assign.key]
        if (val !== undefined) {
          nextLines.push(`${indent}${formatTomlKey(assign.key)} = ${JSON.stringify(val)}${comment}`)
          updatedEnv.add(assign.key)
          i = assign.end
          continue
        }
      }
      for (let j = i; j <= assign.end; j++) nextLines.push(lines[j] ?? "")
      i = assign.end
    }

    if (sub === undefined) {
      if (patch.url !== undefined && !urlUpdated) {
        nextLines.push(`url = ${JSON.stringify(patch.url)}`)
        urlUpdated = true
      }
      if (patch.command !== undefined && !commandUpdated) {
        nextLines.push(`command = ${JSON.stringify(patch.command)}`)
        commandUpdated = true
      }
      if (patch.args !== undefined && !argsUpdated) {
        nextLines.push(`args = [${patch.args.map((a) => JSON.stringify(a)).join(", ")}]`)
        argsUpdated = true
      }
      if (patch.bearerToken !== undefined && !bearerUpdated) {
        nextLines.push(`bearer_token = ${JSON.stringify(patch.bearerToken)}`)
        bearerUpdated = true
      }
    } else if ((sub === "http_headers" || sub === "headers") && patch.httpHeaders !== undefined) {
      for (const [k, v] of Object.entries(patch.httpHeaders)) {
        if (!updatedHeaders.has(k)) {
          nextLines.push(`${formatTomlKey(k)} = ${JSON.stringify(v)}`)
          updatedHeaders.add(k)
        }
      }
    } else if (sub === "env" && patch.env !== undefined) {
      for (const [k, v] of Object.entries(patch.env)) {
        if (!updatedEnv.has(k)) {
          nextLines.push(`${formatTomlKey(k)} = ${JSON.stringify(v)}`)
          updatedEnv.add(k)
        }
      }
    }

    outSections.push(nextLines.join("\n"))
  }

  if (serverName !== "") {
    if (patch.httpHeaders !== undefined) {
      const missingHeaders = Object.entries(patch.httpHeaders).filter(([k]) => !updatedHeaders.has(k))
      if (missingHeaders.length > 0) {
        outSections.push(
          [formatTomlHeader(serverName, "http_headers"), ...missingHeaders.map(([k, v]) => `${formatTomlKey(k)} = ${JSON.stringify(v)}`)].join("\n"),
        )
      }
    }
    if (patch.env !== undefined) {
      const missingEnv = Object.entries(patch.env).filter(([k]) => !updatedEnv.has(k))
      if (missingEnv.length > 0) {
        outSections.push(
          [formatTomlHeader(serverName, "env"), ...missingEnv.map(([k, v]) => `${formatTomlKey(k)} = ${JSON.stringify(v)}`)].join("\n"),
        )
      }
    }
  }

  return `${outSections.join("\n\n")}\n`
}

/** Renders a single Codex `mcp_servers.<name>` TOML block from scratch (used when no rawBlock exists). */
export const renderCodexMcpServerBlock = (entry: CodexMcpServerEntry): string => {
  if (entry.rawBlock !== undefined) return entry.rawBlock
  const lines: Array<string> = [formatTomlHeader(entry.name)]
  if (entry.url !== undefined) lines.push(`${entry.urlKey ?? "url"} = ${JSON.stringify(entry.url)}`)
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

/** Removes `[mcp_servers.<name>]` and ALL `[mcp_servers.<name>.*]` subtables from TOML text. */
export const removeCodexMcpServer = (content: string, serverName: string): string => {
  const sections = splitSections(content)
  const kept: Array<string> = []
  for (const section of sections) {
    if (section.server === serverName) continue
    const trimmed = trimTrailingBlankLines(section.lines)
    if (trimmed.length > 0) kept.push(trimmed.join("\n"))
  }
  if (kept.length === 0) return ""
  return `${kept.join("\n\n")}\n`
}

/** Replaces or appends `[mcp_servers.<name>]` with the exact verbatim `rawBlock`. */
export const upsertCodexMcpServerRaw = (content: string, serverName: string, rawBlock: string): string => {
  const normalizedBlock = rawBlock.trimEnd()
  const sections = splitSections(content)
  const out: Array<string> = []
  let inserted = false
  for (const section of sections) {
    if (section.server === serverName) {
      if (!inserted) {
        out.push(normalizedBlock)
        inserted = true
      }
      continue
    }
    const trimmed = trimTrailingBlankLines(section.lines)
    if (trimmed.length > 0) out.push(trimmed.join("\n"))
  }
  if (!inserted) out.push(normalizedBlock)
  return `${out.join("\n\n")}\n`
}

/** Replaces or appends `[mcp_servers.<name>]` inside Codex TOML text. */
export const upsertCodexMcpServer = (content: string, entry: CodexMcpServerEntry): string =>
  upsertCodexMcpServerRaw(content, entry.name, renderCodexMcpServerBlock(entry))
