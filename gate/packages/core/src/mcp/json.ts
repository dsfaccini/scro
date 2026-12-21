/**
 * Lossless, strict single-pass JSON parser and canonical serializer for the
 * MCP gate (`mcp`).
 *
 * - Rejects duplicate object keys at any depth (comparing decoded keys).
 * - Rejects trailing bytes/tokens after the root value.
 * - Rejects nesting depth > 64 as a clean parse failure (never RangeError).
 * - Rejects unpaired UTF-16 surrogates (\uD800-\uDFFF) fail-closed.
 * - Preserves exact raw JSON number tokens without converting to JS double.
 */
import { Result } from "effect"

export const maxMcpJsonDepth = 64

export type LosslessJson =
  | { readonly kind: "null" }
  | { readonly kind: "boolean"; readonly value: boolean }
  | { readonly kind: "number"; readonly raw: string }
  | { readonly kind: "string"; readonly value: string }
  | { readonly kind: "array"; readonly items: ReadonlyArray<LosslessJson> }
  | { readonly kind: "object"; readonly entries: ReadonlyArray<readonly [string, LosslessJson]> }

export type LosslessJsonObject = Extract<LosslessJson, { readonly kind: "object" }>

export interface LosslessJsonError {
  readonly code: "bad_json" | "batch_refused" | "duplicate_key"
  readonly message: string
}

const fail = (code: LosslessJsonError["code"], message: string): LosslessJsonError => ({ code, message })

class Parser {
  private pos = 0

  constructor(private readonly text: string) {}

  parseRoot(): Result.Result<LosslessJsonObject, LosslessJsonError> {
    this.skipWs()
    if (this.pos >= this.text.length) {
      return Result.fail(fail("bad_json", "MCP POST body is empty"))
    }
    const ch = this.text[this.pos]
    if (ch === "[") {
      return Result.fail(fail("batch_refused", "JSON-RPC batch arrays are refused"))
    }
    if (ch !== "{") {
      return Result.fail(fail("bad_json", "MCP POST body must be a single JSON-RPC 2.0 object"))
    }
    const parsed = this.parseObject(0)
    if (Result.isFailure(parsed)) return parsed
    this.skipWs()
    if (this.pos !== this.text.length) {
      return Result.fail(fail("bad_json", "MCP POST body has trailing tokens"))
    }
    return parsed
  }

  private skipWs(): void {
    while (this.pos < this.text.length) {
      const code = this.text.charCodeAt(this.pos)
      if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) {
        this.pos++
      } else {
        break
      }
    }
  }

  private parseValue(depth: number): Result.Result<LosslessJson, LosslessJsonError> {
    if (depth > maxMcpJsonDepth) {
      return Result.fail(fail("bad_json", "JSON nesting depth exceeds 64"))
    }
    this.skipWs()
    if (this.pos >= this.text.length) {
      return Result.fail(fail("bad_json", "MCP POST body is not valid JSON"))
    }
    const ch = this.text[this.pos]
    if (ch === "{") return this.parseObject(depth)
    if (ch === "[") return this.parseArray(depth)
    if (ch === '"') return this.parseStringNode()
    if (ch === "t") return this.parseLiteral("true", { kind: "boolean", value: true })
    if (ch === "f") return this.parseLiteral("false", { kind: "boolean", value: false })
    if (ch === "n") return this.parseLiteral("null", { kind: "null" })
    if (ch === "-" || (ch !== undefined && ch >= "0" && ch <= "9")) return this.parseNumber()
    return Result.fail(fail("bad_json", "MCP POST body is not valid JSON"))
  }

  private parseLiteral(lit: string, value: LosslessJson): Result.Result<LosslessJson, LosslessJsonError> {
    if (this.text.startsWith(lit, this.pos)) {
      this.pos += lit.length
      return Result.succeed(value)
    }
    return Result.fail(fail("bad_json", "MCP POST body is not valid JSON"))
  }

  private parseObject(depth: number): Result.Result<LosslessJsonObject, LosslessJsonError> {
    if (depth > maxMcpJsonDepth) {
      return Result.fail(fail("bad_json", "JSON nesting depth exceeds 64"))
    }
    this.pos++ // skip '{'
    this.skipWs()
    const entries: Array<readonly [string, LosslessJson]> = []
    const seen = new Set<string>()
    if (this.text[this.pos] === "}") {
      this.pos++
      return Result.succeed({ kind: "object", entries })
    }
    for (;;) {
      this.skipWs()
      if (this.text[this.pos] !== '"') {
        return Result.fail(fail("bad_json", "MCP POST body is not valid JSON"))
      }
      const keyRes = this.parseRawString()
      if (Result.isFailure(keyRes)) return Result.fail(keyRes.failure)
      const key = keyRes.success
      if (seen.has(key)) {
        return Result.fail(fail("duplicate_key", "JSON-RPC request contains duplicate JSON object keys"))
      }
      seen.add(key)
      this.skipWs()
      if (this.text[this.pos] !== ":") {
        return Result.fail(fail("bad_json", "MCP POST body is not valid JSON"))
      }
      this.pos++
      const valRes = this.parseValue(depth + 1)
      if (Result.isFailure(valRes)) return Result.fail(valRes.failure)
      entries.push([key, valRes.success])
      this.skipWs()
      const sep = this.text[this.pos]
      if (sep === "}") {
        this.pos++
        return Result.succeed({ kind: "object", entries })
      }
      if (sep !== ",") {
        return Result.fail(fail("bad_json", "MCP POST body is not valid JSON"))
      }
      this.pos++
    }
  }

  private parseArray(depth: number): Result.Result<LosslessJson, LosslessJsonError> {
    if (depth > maxMcpJsonDepth) {
      return Result.fail(fail("bad_json", "JSON nesting depth exceeds 64"))
    }
    this.pos++ // skip '['
    this.skipWs()
    const items: Array<LosslessJson> = []
    if (this.text[this.pos] === "]") {
      this.pos++
      return Result.succeed({ kind: "array", items })
    }
    for (;;) {
      const elemRes = this.parseValue(depth + 1)
      if (Result.isFailure(elemRes)) return elemRes
      items.push(elemRes.success)
      this.skipWs()
      const sep = this.text[this.pos]
      if (sep === "]") {
        this.pos++
        return Result.succeed({ kind: "array", items })
      }
      if (sep !== ",") {
        return Result.fail(fail("bad_json", "MCP POST body is not valid JSON"))
      }
      this.pos++
    }
  }

  private parseStringNode(): Result.Result<LosslessJson, LosslessJsonError> {
    const res = this.parseRawString()
    return Result.isFailure(res) ? Result.fail(res.failure) : Result.succeed({ kind: "string", value: res.success })
  }

  private parseHex4(): number | undefined {
    if (this.pos + 4 > this.text.length) return undefined
    let v = 0
    for (let i = 0; i < 4; i++) {
      const code = this.text.charCodeAt(this.pos + i)
      let d: number
      if (code >= 0x30 && code <= 0x39) d = code - 0x30
      else if (code >= 0x61 && code <= 0x66) d = code - 0x61 + 10
      else if (code >= 0x41 && code <= 0x46) d = code - 0x41 + 10
      else return undefined
      v = (v << 4) | d
    }
    this.pos += 4
    return v
  }

  private parseRawString(): Result.Result<string, LosslessJsonError> {
    this.pos++ // skip opening '"'
    let out = ""
    while (this.pos < this.text.length) {
      const code = this.text.charCodeAt(this.pos)
      if (code === 0x22) {
        this.pos++
        return Result.succeed(out)
      }
      if (code < 0x20) {
        return Result.fail(fail("bad_json", "MCP POST body is not valid JSON"))
      }
      if (code >= 0xd800 && code <= 0xdfff) {
        if (code >= 0xd800 && code <= 0xdbff && this.pos + 1 < this.text.length) {
          const low = this.text.charCodeAt(this.pos + 1)
          if (low >= 0xdc00 && low <= 0xdfff) {
            out += this.text.slice(this.pos, this.pos + 2)
            this.pos += 2
            continue
          }
        }
        return Result.fail(fail("bad_json", "JSON-RPC request contains an unpaired UTF-16 surrogate"))
      }
      if (code !== 0x5c) {
        out += this.text[this.pos]
        this.pos++
        continue
      }
      this.pos++ // skip '\\'
      if (this.pos >= this.text.length) {
        return Result.fail(fail("bad_json", "MCP POST body is not valid JSON"))
      }
      const esc = this.text[this.pos]
      this.pos++
      switch (esc) {
        case '"':
          out += '"'
          break
        case "\\":
          out += "\\"
          break
        case "/":
          out += "/"
          break
        case "b":
          out += "\b"
          break
        case "f":
          out += "\f"
          break
        case "n":
          out += "\n"
          break
        case "r":
          out += "\r"
          break
        case "t":
          out += "\t"
          break
        case "u": {
          const hi = this.parseHex4()
          if (hi === undefined) return Result.fail(fail("bad_json", "MCP POST body is not valid JSON"))
          if (hi >= 0xd800 && hi <= 0xdbff) {
            if (this.text[this.pos] !== "\\" || this.text[this.pos + 1] !== "u") {
              return Result.fail(fail("bad_json", "JSON-RPC request contains an unpaired UTF-16 surrogate"))
            }
            this.pos += 2
            const lo = this.parseHex4()
            if (lo === undefined || lo < 0xdc00 || lo > 0xdfff) {
              return Result.fail(fail("bad_json", "JSON-RPC request contains an unpaired UTF-16 surrogate"))
            }
            out += String.fromCodePoint(((hi - 0xd800) << 10) + (lo - 0xdc00) + 0x10000)
          } else if (hi >= 0xdc00 && hi <= 0xdfff) {
            return Result.fail(fail("bad_json", "JSON-RPC request contains an unpaired UTF-16 surrogate"))
          } else {
            out += String.fromCharCode(hi)
          }
          break
        }
        default:
          return Result.fail(fail("bad_json", "MCP POST body is not valid JSON"))
      }
    }
    return Result.fail(fail("bad_json", "MCP POST body is not valid JSON"))
  }

  private parseNumber(): Result.Result<LosslessJson, LosslessJsonError> {
    const start = this.pos
    if (this.text[this.pos] === "-") this.pos++
    if (this.pos >= this.text.length) return Result.fail(fail("bad_json", "MCP POST body is not valid JSON"))
    if (this.text[this.pos] === "0") {
      this.pos++
    } else if (this.isDigit(this.pos)) {
      while (this.isDigit(this.pos)) this.pos++
    } else {
      return Result.fail(fail("bad_json", "MCP POST body is not valid JSON"))
    }
    if (this.text[this.pos] === ".") {
      this.pos++
      if (!this.isDigit(this.pos)) return Result.fail(fail("bad_json", "MCP POST body is not valid JSON"))
      while (this.isDigit(this.pos)) this.pos++
    }
    const exp = this.text[this.pos]
    if (exp === "e" || exp === "E") {
      this.pos++
      const sign = this.text[this.pos]
      if (sign === "+" || sign === "-") this.pos++
      if (!this.isDigit(this.pos)) return Result.fail(fail("bad_json", "MCP POST body is not valid JSON"))
      while (this.isDigit(this.pos)) this.pos++
    }
    return Result.succeed({ kind: "number", raw: this.text.slice(start, this.pos) })
  }

  private isDigit(index: number): boolean {
    if (index >= this.text.length) return false
    const code = this.text.charCodeAt(index)
    return code >= 0x30 && code <= 0x39
  }
}

export const parseLosslessJsonObject = (text: string): Result.Result<LosslessJsonObject, LosslessJsonError> =>
  new Parser(text).parseRoot()

export const losslessObjectField = (obj: LosslessJsonObject, key: string): LosslessJson | undefined => {
  for (const [k, v] of obj.entries) {
    if (k === key) return v
  }
  return undefined
}

export const losslessCanonicalJson = (value: LosslessJson): string => {
  switch (value.kind) {
    case "null":
      return "null"
    case "boolean":
      return value.value ? "true" : "false"
    case "number":
      return value.raw
    case "string":
      return JSON.stringify(value.value)
    case "array":
      return `[${value.items.map(losslessCanonicalJson).join(",")}]`
    case "object": {
      const sorted = [...value.entries].toSorted(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      return `{${sorted.map(([k, v]) => `${JSON.stringify(k)}:${losslessCanonicalJson(v)}`).join(",")}}`
    }
  }
}

export const losslessResolvePointer = (root: LosslessJson, pointer: string): LosslessJson | undefined => {
  if (!pointer.startsWith("/")) return undefined
  const parts = pointer.slice(1).split("/")
  let cur: LosslessJson = root
  for (const rawSeg of parts) {
    const seg = rawSeg.replaceAll("~1", "/").replaceAll("~0", "~")
    if (cur.kind === "array") {
      if (!/^(?:0|[1-9][0-9]*)$/.test(seg)) return undefined
      const idx = Number(seg)
      if (!Number.isSafeInteger(idx) || idx < 0 || idx >= cur.items.length) return undefined
      const next = cur.items[idx]
      if (next === undefined) return undefined
      cur = next
    } else if (cur.kind === "object") {
      const next = losslessObjectField(cur, seg)
      if (next === undefined) return undefined
      cur = next
    } else {
      return undefined
    }
  }
  return cur
}

export const losslessIsScalar = (node: LosslessJson): boolean =>
  node.kind === "string" || node.kind === "number" || node.kind === "boolean" || node.kind === "null"

export const losslessScalarText = (node: LosslessJson): string => {
  switch (node.kind) {
    case "string":
      return node.value
    case "number":
      return node.raw
    case "boolean":
      return node.value ? "true" : "false"
    case "null":
      return "null"
    default:
      return ""
  }
}
