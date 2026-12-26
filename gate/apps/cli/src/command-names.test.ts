import { readdirSync, readFileSync, statSync } from "node:fs"
import { join, relative, resolve } from "node:path"
import { assert, describe, it } from "@effect/vitest"

const gateRoot = resolve(import.meta.dirname, "../../..")

const scanRoots = [
  join(gateRoot, "apps/cli/src"),
  join(gateRoot, "apps/web/src"),
  join(gateRoot, "packages/core/src"),
]

const oldCommand =
  /\bscro (?:mint-request|request-names|request-key|add-key|release-key|request-unfreeze|import|wait|approvals|withdraw|actions|propose|proposals)\b/
const oldCan = /\bscro can (?:--|[a-z]+\.[a-z]+)/
const barePolicy = /\bscro policy\b(?! (?:show|actions|check|propose|proposals|withdraw|page)\b)/

const regexPrevChars = new Set(["(", "[", "{", ",", ";", ":", "=", "!", "?", "&", "|", "^", "~", "+", "-", "*", "%", "<", ">", "\n"])

/** Strips line and block comments, skipping string and regex literals. */
const stripComments = (source: string): string => {
  let out = ""
  let i = 0
  let lastSignificant = "\n"
  while (i < source.length) {
    const ch = source[i] ?? ""
    const next = source[i + 1] ?? ""
    if (ch === "/" && next === "/") {
      i += 2
      while (i < source.length && source[i] !== "\n") i++
      continue
    }
    if (ch === "/" && next === "*") {
      i += 2
      while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) {
        if (source[i] === "\n") out += "\n"
        i++
      }
      i += 2
      continue
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch
      out += ch
      i++
      while (i < source.length && source[i] !== quote) {
        if (source[i] === "\\" && i + 1 < source.length) {
          out += (source[i] ?? "") + (source[i + 1] ?? "")
          i += 2
          continue
        }
        out += source[i] ?? ""
        i++
      }
      if (i < source.length) {
        out += source[i] ?? ""
        i++
      }
      lastSignificant = quote
      continue
    }
    if (ch === "/" && regexPrevChars.has(lastSignificant)) {
      out += ch
      i++
      let inClass = false
      while (i < source.length) {
        const rc = source[i] ?? ""
        if (rc === "\\" && i + 1 < source.length) {
          out += rc + (source[i + 1] ?? "")
          i += 2
          continue
        }
        if (rc === "[") inClass = true
        else if (rc === "]") inClass = false
        else if (rc === "/" && !inClass) {
          out += rc
          i++
          break
        } else if (rc === "\n") {
          break
        }
        out += rc
        i++
      }
      lastSignificant = "/"
      continue
    }
    if (ch !== " " && ch !== "\t" && ch !== "\r") lastSignificant = ch
    out += ch
    i++
  }
  return out
}

const walk = (dir: string): ReadonlyArray<string> => {
  const out: Array<string> = []
  for (const name of readdirSync(dir)) {
    const full = join(dir, name)
    if (statSync(full).isDirectory()) out.push(...walk(full))
    else if (/\.(ts|tsx)$/.test(name) && !name.includes(".test.")) out.push(full)
  }
  return out
}

describe("C505 printed command names", () => {
  it("no non-comment product string in gate/ prints a removed top-level CLI alias", () => {
    const hits: Array<string> = []
    for (const root of scanRoots) {
      for (const file of walk(root)) {
        const rel = relative(gateRoot, file)
        const lines = stripComments(readFileSync(file, "utf8")).split("\n")
        for (const [idx, line] of lines.entries()) {
          // mcp.ts's toolWords regex table intentionally translates both old and new spellings.
          if (rel === "apps/cli/src/mcp.ts" && line.includes("(?:")) continue
          if (oldCommand.test(line) || oldCan.test(line) || barePolicy.test(line)) {
            hits.push(`${rel}:${idx + 1}: ${line.trim()}`)
          }
        }
      }
    }
    assert.deepStrictEqual(hits, [])
  })
})
