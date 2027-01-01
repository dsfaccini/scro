#!/usr/bin/env node
// Static import and runtime-global boundary guard for pure packages.
// Zero external dependencies; uses a lightweight JS/TS lexer that skips
// comments, strings, and regex literals while still scanning template
// literal `${...}` expressions so prose never triggers false positives
// and nested dynamic imports or global calls are still caught.

import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")

const ALLOWED_PACKAGES = new Set(["effect", "graphql", "yaml"])
const ALLOWED_PACKAGE_PREFIXES = ["effect/", "graphql/"]

const BANNED_NODE_BUILTINS = new Set([
  "assert",
  "async_hooks",
  "buffer",
  "child_process",
  "cluster",
  "console",
  "constants",
  "crypto",
  "dgram",
  "diagnostics_channel",
  "dns",
  "domain",
  "events",
  "fs",
  "http",
  "http2",
  "https",
  "inspector",
  "module",
  "net",
  "os",
  "path",
  "perf_hooks",
  "process",
  "punycode",
  "querystring",
  "readline",
  "repl",
  "stream",
  "string_decoder",
  "sys",
  "timers",
  "tls",
  "trace_events",
  "tty",
  "url",
  "util",
  "v8",
  "vm",
  "wasi",
  "worker_threads",
  "zlib",
])

const BANNED_RUNTIME_GLOBALS = new Set(["fetch", "Bun", "Deno", "process", "require", "eval", "Function"])
const GLOBAL_CONTAINER_NAMES = new Set(["globalThis", "window", "self"])

const REGEX_PREV_KEYWORDS = new Set([
  "await",
  "case",
  "delete",
  "do",
  "else",
  "export",
  "extends",
  "in",
  "instanceof",
  "new",
  "of",
  "return",
  "throw",
  "typeof",
  "void",
  "yield",
])

const REGEX_PREV_PUNCT = new Set([
  "(",
  "[",
  "{",
  ",",
  ";",
  ":",
  "=",
  "?",
  "!",
  "&",
  "|",
  "^",
  "~",
  "+",
  "-",
  "*",
  "%",
  "<",
  ">",
  "=>",
  "&&",
  "||",
  "??",
  "==",
  "===",
  "!=",
  "!==",
  "<=",
  ">=",
  "+=",
  "-=",
  "*=",
  "/=",
  "%=",
  "&=",
  "|=",
  "^=",
  "&&=",
  "||=",
  "??=",
  "...",
])

function isIdentStart(ch) {
  return (
    (ch >= "a" && ch <= "z") ||
    (ch >= "A" && ch <= "Z") ||
    ch === "_" ||
    ch === "$"
  )
}

function isIdentPart(ch) {
  return isIdentStart(ch) || (ch >= "0" && ch <= "9")
}

function isDigit(ch) {
  return ch >= "0" && ch <= "9"
}

function canStartRegex(prev) {
  if (!prev) return true
  if (prev.type === "ident") return REGEX_PREV_KEYWORDS.has(prev.value)
  if (prev.type === "punct") return REGEX_PREV_PUNCT.has(prev.value)
  return false
}

/**
 * Tokenize JS/TS source code into `{ type, value, line }` tokens.
 * Token types: `ident`, `string`, `template`, `number`, `regex`, `punct`.
 * Comments are skipped while keeping line numbers exact.
 * Template literal `${...}` interpolations are tokenized normally via a
 * brace-depth stack so code inside them is checked.
 */
export function tokenize(source) {
  const tokens = []
  const templateBraceStack = []
  let i = 0
  let line = 1
  const len = source.length

  const decodeEscape = () => {
    const esc = source[i]
    if (esc === "x") {
      const hex = source.slice(i + 1, i + 3)
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        i += 3
        return String.fromCharCode(parseInt(hex, 16))
      }
    }
    if (esc === "u") {
      if (source[i + 1] === "{") {
        const closeIdx = source.indexOf("}", i + 2)
        if (closeIdx > i + 2) {
          const hex = source.slice(i + 2, closeIdx)
          if (/^[0-9a-fA-F]+$/.test(hex)) {
            const cp = parseInt(hex, 16)
            if (cp >= 0 && cp <= 0x10ffff) {
              i = closeIdx + 1
              return String.fromCodePoint(cp)
            }
          }
        }
      } else {
        const hex = source.slice(i + 1, i + 5)
        if (/^[0-9a-fA-F]{4}$/.test(hex)) {
          i += 5
          return String.fromCharCode(parseInt(hex, 16))
        }
      }
    }
    i++
    if (esc === "n") return "\n"
    if (esc === "r") return "\r"
    if (esc === "t") return "\t"
    if (esc === "b") return "\b"
    if (esc === "f") return "\f"
    if (esc === "v") return "\v"
    if (esc === "0") return "\0"
    return esc
  }

  const readString = (quote) => {
    const startLine = line
    i++ // skip opening quote
    let value = ""
    while (i < len) {
      const ch = source[i]
      if (ch === "\\") {
        i++
        if (i < len) {
          const esc = source[i]
          if (esc === "\n") {
            line++
            i++
          } else if (esc === "\r") {
            if (source[i + 1] === "\n") i++
            line++
            i++
          } else {
            value += decodeEscape()
          }
        }
        continue
      }
      if (ch === quote) {
        i++
        tokens.push({ type: "string", value, line: startLine })
        return
      }
      if (ch === "\n") {
        line++
        // Unterminated single/double quote at newline; stop gracefully.
        tokens.push({ type: "string", value, line: startLine })
        return
      }
      if (ch === "\r") {
        if (source[i + 1] === "\n") i++
        line++
        tokens.push({ type: "string", value, line: startLine })
        return
      }
      value += ch
      i++
    }
    tokens.push({ type: "string", value, line: startLine })
  }

  const readTemplateChunk = (isStart) => {
    const startLine = line
    if (isStart) i++ // skip opening backtick
    let value = ""
    while (i < len) {
      const ch = source[i]
      if (ch === "\\") {
        i++
        if (i < len) {
          const esc = source[i]
          if (esc === "\n") {
            line++
            i++
          } else if (esc === "\r") {
            if (source[i + 1] === "\n") i++
            line++
            i++
          } else {
            value += decodeEscape()
          }
        }
        continue
      }
      if (ch === "`") {
        i++
        tokens.push({ type: "template", value, line: startLine, head: isStart, tail: true })
        return
      }
      if (ch === "$" && source[i + 1] === "{") {
        i += 2
        tokens.push({ type: "template", value, line: startLine, head: isStart, tail: false })
        tokens.push({ type: "punct", value: "${", line })
        templateBraceStack.push(1)
        return
      }
      if (ch === "\n") {
        line++
      } else if (ch === "\r") {
        if (source[i + 1] === "\n") i++
        line++
      }
      value += ch
      i++
    }
    tokens.push({ type: "template", value, line: startLine, head: isStart, tail: true })
  }

  while (i < len) {
    const ch = source[i]

    // Whitespace
    if (ch === " " || ch === "\t" || ch === "\f" || ch === "\v" || ch === "\uFEFF") {
      i++
      continue
    }
    if (ch === "\n") {
      line++
      i++
      continue
    }
    if (ch === "\r") {
      if (source[i + 1] === "\n") i++
      line++
      i++
      continue
    }

    // Comments
    if (ch === "/" && source[i + 1] === "/") {
      i += 2
      while (i < len && source[i] !== "\n" && source[i] !== "\r") i++
      continue
    }
    if (ch === "/" && source[i + 1] === "*") {
      i += 2
      while (i < len) {
        if (source[i] === "*" && source[i + 1] === "/") {
          i += 2
          break
        }
        if (source[i] === "\n") line++
        else if (source[i] === "\r") {
          if (source[i + 1] === "\n") i++
          line++
        }
        i++
      }
      continue
    }

    // Strings & template literals
    if (ch === "'" || ch === '"') {
      readString(ch)
      continue
    }
    if (ch === "`") {
      readTemplateChunk(true)
      continue
    }

    // Template interpolation brace tracking
    if (ch === "{" && templateBraceStack.length > 0) {
      templateBraceStack[templateBraceStack.length - 1]++
      tokens.push({ type: "punct", value: "{", line })
      i++
      continue
    }
    if (ch === "}" && templateBraceStack.length > 0) {
      const nextDepth = templateBraceStack[templateBraceStack.length - 1] - 1
      if (nextDepth === 0) {
        templateBraceStack.pop()
        tokens.push({ type: "punct", value: "}", line })
        i++
        readTemplateChunk(false)
        continue
      }
      templateBraceStack[templateBraceStack.length - 1] = nextDepth
      tokens.push({ type: "punct", value: "}", line })
      i++
      continue
    }

    // Regex literal vs division
    if (ch === "/" && canStartRegex(tokens[tokens.length - 1])) {
      const startLine = line
      i++
      let inClass = false
      while (i < len) {
        const rc = source[i]
        if (rc === "\\") {
          i += 2
          continue
        }
        if (rc === "[") {
          inClass = true
          i++
          continue
        }
        if (rc === "]") {
          inClass = false
          i++
          continue
        }
        if (rc === "/" && !inClass) {
          i++
          while (i < len && isIdentPart(source[i])) i++
          break
        }
        if (rc === "\n" || rc === "\r") break
        i++
      }
      tokens.push({ type: "regex", value: "/", line: startLine })
      continue
    }

    // Identifiers
    if (isIdentStart(ch)) {
      const start = i
      const startLine = line
      i++
      while (i < len && isIdentPart(source[i])) i++
      tokens.push({ type: "ident", value: source.slice(start, i), line: startLine })
      continue
    }

    // Numbers
    if (isDigit(ch)) {
      const start = i
      const startLine = line
      i++
      while (i < len && (isIdentPart(source[i]) || source[i] === ".")) i++
      tokens.push({ type: "number", value: source.slice(start, i), line: startLine })
      continue
    }

    // Multi-character punctuation
    const three = source.slice(i, i + 3)
    if (
      three === "===" ||
      three === "!==" ||
      three === "..." ||
      three === "&&=" ||
      three === "||=" ||
      three === "??="
    ) {
      tokens.push({ type: "punct", value: three, line })
      i += 3
      continue
    }
    const two = source.slice(i, i + 2)
    if (
      two === "?." ||
      two === "=>" ||
      two === "&&" ||
      two === "||" ||
      two === "??" ||
      two === "==" ||
      two === "!=" ||
      two === "<=" ||
      two === ">=" ||
      two === "+=" ||
      two === "-=" ||
      two === "*=" ||
      two === "/=" ||
      two === "%=" ||
      two === "&=" ||
      two === "|=" ||
      two === "^=" ||
      two === "++" ||
      two === "--"
    ) {
      tokens.push({ type: "punct", value: two, line })
      i += 2
      continue
    }

    tokens.push({ type: "punct", value: ch, line })
    i++
  }

  return tokens
}

function isMemberAccess(tokens, idx) {
  const prev = tokens[idx - 1]
  return prev?.type === "punct" && (prev.value === "." || prev.value === "?.")
}

function isBareBannedBuiltin(spec) {
  const root = spec.split("/")[0]
  return BANNED_NODE_BUILTINS.has(root)
}

function isAllowedPackage(spec) {
  if (ALLOWED_PACKAGES.has(spec)) return true
  return ALLOWED_PACKAGE_PREFIXES.some((prefix) => spec.startsWith(prefix))
}

function isInsideDir(dir, target) {
  const rel = path.relative(dir, target)
  return rel === "" || (rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel))
}

function isRelativeTestOrFixtureImport(spec) {
  const clean = spec.replace(/[?#].*$/, "")
  const base = path.posix.basename(clean.replace(/\\/g, "/"))
  return /\.(?:test|fixture)(?:\.(?:[cm]?js|tsx?))?$/.test(base)
}

function validateSpecifier(spec, { filePath, rootDir, line, via }) {
  if (spec === "." || spec === ".." || spec.startsWith("./") || spec.startsWith("../")) {
    if (filePath && rootDir) {
      const resolved = path.resolve(path.dirname(filePath), spec)
      if (!isInsideDir(rootDir, resolved)) {
        return {
          line,
          rule: "relative-escape",
          detail: `${via} "${spec}" escapes pure package boundary ${path.relative(repoRoot, rootDir)}`,
        }
      }
    } else if (spec === "..") {
      return {
        line,
        rule: "relative-escape",
        detail: `${via} "${spec}" escapes pure package boundary`,
      }
    }
    if (isRelativeTestOrFixtureImport(spec)) {
      return {
        line,
        rule: "test-fixture-import",
        detail: `${via} "${spec}" imports a test or fixture module from production pure code`,
      }
    }
    return null
  }

  if (spec.startsWith("node:") || spec === "bun" || spec.startsWith("bun:") || spec === "deno" || spec.startsWith("deno:") || isBareBannedBuiltin(spec)) {
    return {
      line,
      rule: "banned-import",
      detail: `${via} "${spec}" is forbidden in pure packages (no runtime, filesystem, OS, subprocess, or network built-ins)`,
    }
  }

  if (!isAllowedPackage(spec)) {
    return {
      line,
      rule: "disallowed-import",
      detail: `${via} "${spec}" is not in the pure package allowlist (effect, effect/*, graphql, graphql/*, yaml)`,
    }
  }

  return null
}

function extractMatchingParenTokens(tokens, openIdx) {
  let depth = 0
  for (let j = openIdx; j < tokens.length; j++) {
    const tok = tokens[j]
    if (tok.type === "punct" && tok.value === "(") depth++
    else if (tok.type === "punct" && tok.value === ")") {
      depth--
      if (depth === 0) return tokens.slice(openIdx + 1, j)
    }
  }
  return []
}

function singleStaticString(argTokens) {
  if (argTokens.length === 1 && argTokens[0].type === "string") {
    return argTokens[0].value
  }
  if (argTokens.length === 1 && argTokens[0].type === "template" && argTokens[0].head && argTokens[0].tail) {
    return argTokens[0].value
  }
  // Allow trailing comma: import("foo",)
  if (
    argTokens.length === 2 &&
    argTokens[1].type === "punct" &&
    argTokens[1].value === "," &&
    (argTokens[0].type === "string" || (argTokens[0].type === "template" && argTokens[0].head && argTokens[0].tail))
  ) {
    return argTokens[0].value
  }
  return null
}

/**
 * Scan tokens to find the `from "<spec>"` clause of a static `import` or `export`
 * statement, stopping at statement boundaries (`;`, unbalanced `}`).
 */
function findFromSpecifier(tokens, startIdx) {
  let braceDepth = 0
  for (let j = startIdx; j < tokens.length; j++) {
    const tok = tokens[j]
    if (tok.type === "punct") {
      if (tok.value === "{") braceDepth++
      else if (tok.value === "}") {
        if (braceDepth === 0) return null
        braceDepth--
      } else if (tok.value === ";" && braceDepth === 0) {
        return null
      }
      continue
    }
    if (braceDepth === 0 && tok.type === "ident") {
      // Stop if we hit a declaration keyword before `from`.
      if (
        j === startIdx &&
        (tok.value === "const" ||
          tok.value === "let" ||
          tok.value === "var" ||
          tok.value === "function" ||
          tok.value === "async" ||
          tok.value === "class" ||
          tok.value === "interface" ||
          tok.value === "enum" ||
          tok.value === "default" ||
          tok.value === "declare" ||
          tok.value === "abstract")
      ) {
        return null
      }
      if (tok.value === "from" && tokens[j + 1]?.type === "string") {
        return { spec: tokens[j + 1].value, line: tokens[j + 1].line }
      }
      // `export type Foo = ...` has no `from` clause; stop on `=`.
      if (tok.value === "type" && j === startIdx) {
        const next = tokens[j + 1]
        if (next && next.type === "ident" && next.value !== "from") {
          const after = tokens[j + 2]
          if (after?.type === "punct" && (after.value === "=" || after.value === "<")) return null
        }
      }
    }
    // An `=` at depth 0 means a variable/type assignment, not an import/export-from clause.
    if (braceDepth === 0 && tok.type === "punct" && tok.value === "=") return null
  }
  return null
}

/**
 * Check a single JS/TS source file for pure-package import and global-I/O violations.
 * Returns an array of `{ line, rule, detail }`.
 */
export function checkPureSource(source, { filePath = "", rootDir = "" } = {}) {
  const tokens = tokenize(source)
  const issues = []

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]
    if (tok.type !== "ident") continue
    if (isMemberAccess(tokens, i)) continue

    // Static / dynamic import
    if (tok.value === "import") {
      const next = tokens[i + 1]
      if (!next) continue

      // Dynamic import(...)
      if (next.type === "punct" && next.value === "(") {
        const args = extractMatchingParenTokens(tokens, i + 1)
        const spec = singleStaticString(args)
        if (spec === null) {
          issues.push({
            line: tok.line,
            rule: "dynamic-import",
            detail: "non-literal dynamic import() is forbidden in pure packages",
          })
        } else {
          const err = validateSpecifier(spec, { filePath, rootDir, line: tok.line, via: "dynamic import" })
          if (err) issues.push(err)
        }
        continue
      }

      // import.meta
      if (next.type === "punct" && next.value === ".") {
        continue
      }

      // Side-effect import: `import "spec"`
      if (next.type === "string") {
        const err = validateSpecifier(next.value, { filePath, rootDir, line: next.line, via: "import" })
        if (err) issues.push(err)
        continue
      }

      // Static import ... from "spec"
      const found = findFromSpecifier(tokens, i + 1)
      if (found) {
        const err = validateSpecifier(found.spec, { filePath, rootDir, line: found.line, via: "import" })
        if (err) issues.push(err)
      }
      continue
    }

    // Re-export: export ... from "spec"
    if (tok.value === "export") {
      const found = findFromSpecifier(tokens, i + 1)
      if (found) {
        const err = validateSpecifier(found.spec, { filePath, rootDir, line: found.line, via: "export from" })
        if (err) issues.push(err)
      }
      continue
    }

    // require(...) / require?.(...)
    if (tok.value === "require") {
      const next = tokens[i + 1]
      const openIdx =
        next?.type === "punct" && next.value === "("
          ? i + 1
          : next?.type === "punct" && next.value === "?." && tokens[i + 2]?.type === "punct" && tokens[i + 2]?.value === "("
            ? i + 2
            : -1
      if (openIdx >= 0) {
        const args = extractMatchingParenTokens(tokens, openIdx)
        const spec = singleStaticString(args)
        if (spec !== null) {
          issues.push({
            line: tok.line,
            rule: "banned-require",
            detail: `require("${spec}") is forbidden in pure packages`,
          })
        } else {
          issues.push({
            line: tok.line,
            rule: "banned-require",
            detail: "require() is forbidden in pure packages",
          })
        }
      }
      continue
    }

    // Global runtime I/O calls: fetch(...), fetch?.(...)
    if (tok.value === "fetch") {
      const next = tokens[i + 1]
      const prev = tokens[i - 1]
      const isDecl = prev?.type === "ident" && (prev.value === "function" || prev.value === "readonly")
      const isCall =
        (next?.type === "punct" && next.value === "(") ||
        (next?.type === "punct" && next.value === "?." && tokens[i + 2]?.type === "punct" && tokens[i + 2]?.value === "(")
      if (!isDecl && isCall) {
        issues.push({
          line: tok.line,
          rule: "banned-global",
          detail: "global fetch() is forbidden in pure packages; inject a resolver Effect service instead",
        })
      }
      continue
    }

    // Dynamic code execution: eval(...), eval?.(...), new Function(...)
    if (tok.value === "eval") {
      const next = tokens[i + 1]
      const prev = tokens[i - 1]
      const isDecl = prev?.type === "ident" && (prev.value === "function" || prev.value === "readonly")
      const isCall =
        (next?.type === "punct" && next.value === "(") ||
        (next?.type === "punct" && next.value === "?." && tokens[i + 2]?.type === "punct" && tokens[i + 2]?.value === "(")
      if (!isDecl && isCall) {
        issues.push({
          line: tok.line,
          rule: "banned-global",
          detail: "eval() is forbidden in pure packages",
        })
      }
      continue
    }
    if (tok.value === "new" && tokens[i + 1]?.type === "ident" && tokens[i + 1]?.value === "Function") {
      const afterFn = tokens[i + 2]
      if (afterFn?.type === "punct" && afterFn.value === "(") {
        issues.push({
          line: tok.line,
          rule: "banned-global",
          detail: "new Function() is forbidden in pure packages",
        })
      }
      continue
    }

    // Runtime global namespaces: Bun.*, Bun[...], Deno.*, Deno[...], process.*, process[...]
    if (tok.value === "Bun" || tok.value === "Deno" || tok.value === "process") {
      const next = tokens[i + 1]
      const after = tokens[i + 2]
      const isProp = next?.type === "punct" && (next.value === "." || next.value === "?.") && after?.type === "ident"
      const isBracket =
        (next?.type === "punct" && next.value === "[") ||
        (next?.type === "punct" && next.value === "?." && after?.type === "punct" && after.value === "[")
      if (isProp || isBracket) {
        issues.push({
          line: tok.line,
          rule: "banned-global",
          detail: `runtime global ${tok.value} access is forbidden in pure packages`,
        })
      }
      continue
    }

    // Global container aliases: globalThis.fetch / window.process / self["require"] / globalThis?.["fetch"]
    if (GLOBAL_CONTAINER_NAMES.has(tok.value)) {
      const next = tokens[i + 1]
      const after = tokens[i + 2]
      const afterTwo = tokens[i + 3]
      if (next?.type === "punct" && (next.value === "." || next.value === "?.") && after?.type === "ident" && BANNED_RUNTIME_GLOBALS.has(after.value)) {
        issues.push({
          line: tok.line,
          rule: "banned-global",
          detail: `${tok.value}.${after.value} is forbidden in pure packages`,
        })
      } else if (next?.type === "punct" && next.value === "[" && after?.type === "string" && BANNED_RUNTIME_GLOBALS.has(after.value)) {
        issues.push({
          line: tok.line,
          rule: "banned-global",
          detail: `${tok.value}["${after.value}"] is forbidden in pure packages`,
        })
      } else if (
        next?.type === "punct" &&
        next.value === "?." &&
        after?.type === "punct" &&
        after.value === "[" &&
        afterTwo?.type === "string" &&
        BANNED_RUNTIME_GLOBALS.has(afterTwo.value)
      ) {
        issues.push({
          line: tok.line,
          rule: "banned-global",
          detail: `${tok.value}?.["${afterTwo.value}"] is forbidden in pure packages`,
        })
      }
    }
  }

  return issues
}

function isCheckedPureFile(fileName) {
  if (!/\.(?:[cm]?js|tsx?)$/.test(fileName)) return false
  if (/\.d\.[cm]?ts$/.test(fileName)) return false
  if (/\.(?:test|fixture)\.(?:[cm]?js|tsx?)$/.test(fileName)) return false
  return true
}

export function walkPureFiles(dir, { out = [], failures = [] } = {}) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isSymbolicLink()) {
      failures.push(`${path.relative(repoRoot, full)}:1 [symlink-forbidden] symlinks are forbidden inside pure packages`)
      continue
    }
    if (entry.isDirectory()) {
      walkPureFiles(full, { out, failures })
    } else if (entry.isFile() && isCheckedPureFile(entry.name)) {
      out.push(full)
    }
  }
  return { files: out, failures }
}

export function runCheck(surface = "all") {
  if (surface !== "all" && surface !== "gate") {
    throw new Error(`check-pure-imports: unknown --surface ${JSON.stringify(surface)} (expected all or gate)`)
  }

  const coreSrcRoot = path.join(repoRoot, "gate/packages/core/src")
  const { files, failures } = walkPureFiles(coreSrcRoot)
  files.sort()

  for (const filePath of files) {
    const text = fs.readFileSync(filePath, "utf8")
    const issues = checkPureSource(text, { filePath, rootDir: coreSrcRoot })
    for (const issue of issues) {
      failures.push(`${path.relative(repoRoot, filePath)}:${issue.line} [${issue.rule}] ${issue.detail}`)
    }
  }

  return failures
}

const isDirectRun = process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
if (isDirectRun) {
  const args = process.argv.slice(2)
  const surfaceIdx = args.indexOf("--surface")
  const surface = surfaceIdx >= 0 ? args[surfaceIdx + 1] : "all"
  try {
    const failures = runCheck(surface)
    if (failures.length > 0) {
      console.error(`check-pure-imports (${surface}) failed with ${failures.length} issue(s):\n` + failures.join("\n"))
      process.exit(1)
    }
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err))
    process.exit(1)
  }
}
