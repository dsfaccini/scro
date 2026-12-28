#!/usr/bin/env node
// Standing public-repo boundary, leak, decision-log, and TypeScript code-quality guard.
// Zero external dependencies; exits non-zero with exact file:line diagnostics.

import { execFileSync } from "node:child_process"
import { createHash } from "node:crypto"
import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

const defaultRepoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")

const sha256Cache = new Map()
const sha256 = (value) => {
  let digest = sha256Cache.get(value)
  if (digest === undefined) {
    digest = createHash("sha256").update(value).digest("hex")
    if (sha256Cache.size < 20000) sha256Cache.set(value, digest)
  }
  return digest
}

// SHA-256 digests (lowercase) so this guard embeds zero private literals.
const FORBIDDEN_COMPANION_REPO_HASHES = new Set([
  "3779e92de1d7e549e038c45f51e224c465238a3d5ce954769eaa0d07680def86",
  "866316c71f54f3e8fbc09814709ae5231b5b9b7c1ed562f76a5df08bc3a972c8",
])

const FORBIDDEN_REF_TOKEN_HASHES = new Set([
  "30f69150dbf95d834990f0bc5c87b5300b56d3a3d576172dfe5bbe35154afec4",
  "287780ba7a818545640572e53ee36a5fcdc931688f7eb9260c57af295e037fbd",
])

const FORBIDDEN_TOP_DIR_HASHES = new Set([
  "fbae041b02c41ed0fd8a4efb039bc780dd6af4a1f0c420f42561ae705dda43fe",
])

const FORBIDDEN_TWO_SEG_DIR_HASHES = new Set([
  "9c53e43b2b010fab5c33813caf55c9657aa8e472a712845d9c7f281bceed1336",
  "c971fe688b4ac86016b942e2d1e5660dffe4f12d0fb926e7a1f95114dd37d8cd",
  "0c93ae61a4b27b01c661e44457bb9ebdd2bf14f4406731c02b587eb6db0540cd",
])

const FORBIDDEN_BASENAME_HASHES = new Set([
  "567fd072d03d47679c521da2de46fc8b500c4f9946fe115e68ff36d3324e25a1",
  "cf41644d60c88a191e2d62898441e1d7b5ba2b9a5e277826ab361ae951878a29",
  "ab1317e87db5b9a743727f9641155fc393ed4be688d21423b16dbedece575ba9",
])

// Generic placeholder Linux home usernames and macOS service account allowed in tests and docs.
// Non-placeholder usernames (including local agent box accounts and macOS developer homes) are rejected.
const ALLOWED_LINUX_HOME_USERS = new Set([
  "alice",
  "app",
  "bob",
  "dev",
  "example",
  "node",
  "runner",
  "scro",
  "test",
  "ubuntu",
  "user",
])

const ALLOWED_MACOS_HOME_USERS = new Set(["_scro"])

// Explicit zero-growth baselines for audited pre-existing references in origin/main.
// Counts may shrink to zero without failing, but may never grow or spread to new files.
export const DEFAULT_BASELINES = {
  companionRepo: new Map([
    ["AGENTS.md", 1],
    ["gate/apps/cli/packaging/release_manifest.py", 1],
    ["gate/apps/cli/packaging/test_release_manifest.py", 1],
  ]),
  localHomePath: new Map([
    ["gate/apps/cli/src/doctor.test.ts", 2],
    ["gate/apps/cli/src/forwarder/forwarder.test.ts", 4],
    ["gate/apps/cli/src/setup/gcloud-config.test.ts", 1],
  ]),
  tsCodeQuality: new Map(),
  pythonTypingAny: new Map(),
  bareMkdtempSync: new Map([
    ["gate/apps/cli/src/cli.test.ts", 1],
    ["gate/apps/cli/src/intake/fixtures.ts", 1],
    ["gate/apps/cli/src/keys/test-machine.ts", 1],
    ["gate/apps/cli/src/proxy.test.ts", 2],
    ["gate/apps/cli/src/setup-code-qr.test.ts", 2],
    ["gate/apps/cli/src/setup/mint-request.test.ts", 1],
    ["gate/apps/web/browser/failure-artifacts.mjs", 1],
    ["gate/apps/web/src/server/aws/account-checks.test.ts", 1],
    ["gate/apps/web/src/server/notify/notify.test.ts", 1],
    ["gate/apps/web/src/server/security-headers.test.ts", 1],
    ["gate/e2e/src/stack.ts", 1],
  ]),
  duplicateJsonKeysParser: new Map([["gate/packages/core/src/hetzner/classify.ts", 1]]),
}

const BINARY_EXTENSIONS = new Set([
  ".bin",
  ".car",
  ".db",
  ".exe",
  ".gif",
  ".gz",
  ".icns",
  ".ico",
  ".jpeg",
  ".jpg",
  ".mov",
  ".mp4",
  ".otf",
  ".pdf",
  ".png",
  ".sqlite",
  ".tar",
  ".ttf",
  ".wasm",
  ".webp",
  ".woff",
  ".woff2",
  ".zip",
])

// Structural patterns written without private literals.
const COMPANION_REPO_CANDIDATE_RE = /\b[a-z][a-z0-9]{1,15}\x2dprivate\b/gi
const REF_TOKEN_CANDIDATE_RE = /\b([a-z]{3,16})[\x2d_]([a-z]{3,16})\b/gi
const SESSION_TRAILER_RE =
  /(?<=^|[\s(["'`])(?:claude|codex|antigravity|aica|cursor|opencode|agent)\x2dsession(?:\x2did)?\s*:/gi
const UUID_SESSION_TRAILER_RE =
  /(?<=^|[\s(["'`])session\x2did\s*:\s*[0-9a-f]{8}\x2d[0-9a-f]{4}\x2d[0-9a-f]{4}\x2d[0-9a-f]{4}\x2d[0-9a-f]{12}\b/gi
const MACOS_HOME_PATH_RE = /(?<![A-Za-z0-9_.-])\/Users\/([A-Za-z0-9._-]+)(?:\/|$|(?=["'`)\s,;:]))/g
const LINUX_HOME_PATH_RE = /(?<![A-Za-z0-9_.-])\/home\/([A-Za-z0-9._-]+)(?:\/|$|(?=["'`)\s,;:]))/g

export const DEFAULT_HASH_RULES = {
  companionRepoHashes: FORBIDDEN_COMPANION_REPO_HASHES,
  refTokenHashes: FORBIDDEN_REF_TOKEN_HASHES,
  topDirHashes: FORBIDDEN_TOP_DIR_HASHES,
  twoSegDirHashes: FORBIDDEN_TWO_SEG_DIR_HASHES,
  basenameHashes: FORBIDDEN_BASENAME_HASHES,
}

const DECISION_LIMIT = 400
const DECISION_LAST_NUMBER = 568
const DECISION_ENTRY_RE = /^- C(\d+) /
const DECISION_SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+){1,4}$/

function toPosix(relPath) {
  return relPath.split(path.sep).join("/")
}

function isBinaryBuffer(buf) {
  return buf.subarray(0, 8192).includes(0)
}

function listTrackedFiles(root) {
  const gitMarker = path.join(root, ".git")
  if (fs.existsSync(gitMarker)) {
    const out = execFileSync("git", ["ls-files", "-z"], {
      cwd: root,
      maxBuffer: 64 * 1024 * 1024,
    })
    return out
      .toString("utf8")
      .split("\0")
      .filter((rel) => rel.length > 0)
  }

  const results = []
  const skipDirs = new Set([".git", "node_modules", "dist", ".output"])
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name)
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name)) walk(full)
      } else if (entry.isFile()) {
        results.push(toPosix(path.relative(root, full)))
      }
    }
  }
  walk(root)
  results.sort()
  return results
}

function makeLineCounter(text) {
  let cursor = 0
  let line = 1
  return (index) => {
    if (index < cursor) {
      cursor = 0
      line = 1
    }
    for (let i = cursor; i < index; i++) {
      if (text.charCodeAt(i) === 10) line++
    }
    cursor = index
    return line
  }
}

/**
 * Check whether a tracked repository path reintroduces a forbidden non-public
 * directory or non-public root file.
 */
export function checkForbiddenPath(relPath, hashRules = DEFAULT_HASH_RULES) {
  const norm = toPosix(relPath)
  const segments = norm.split("/")
  const lowerSegments = segments.map((s) => s.toLowerCase())

  if (lowerSegments.length > 1 && hashRules.topDirHashes.has(sha256(lowerSegments[0]))) {
    return {
      file: norm,
      line: 1,
      rule: "forbidden-private-path",
      detail: `path sits under a forbidden non-public directory (${segments[0]}/) and must not be committed to this public repository`,
    }
  }

  if (
    lowerSegments.length > 2 &&
    hashRules.twoSegDirHashes.has(sha256(`${lowerSegments[0]}/${lowerSegments[1]}`))
  ) {
    return {
      file: norm,
      line: 1,
      rule: "forbidden-private-path",
      detail: `path sits under a forbidden non-public directory (${segments[0]}/${segments[1]}/) and must not be committed to this public repository`,
    }
  }

  const baseLower = lowerSegments[lowerSegments.length - 1]
  if (hashRules.basenameHashes.has(sha256(baseLower))) {
    return {
      file: norm,
      line: 1,
      rule: "forbidden-private-path",
      detail: `file ${segments[segments.length - 1]} must not be committed to this public repository`,
    }
  }

  return null
}

/**
 * Scan text content of one file for boundary leaks (companion repo names,
 * agent session trailers, local developer home paths, unapproved ref
 * formats). Applies explicit zero-growth baselines where provided.
 */
export function scanBoundaryContent(
  relPath,
  text,
  baselines = DEFAULT_BASELINES,
  hashRules = DEFAULT_HASH_RULES,
) {
  const norm = toPosix(relPath)
  const failures = []
  const lineAt = makeLineCounter(text)

  // 1. Companion private repo references (matched via SHA-256 hash of candidate tokens).
  const companionHits = []
  let m
  if (/\x2dprivate\b/i.test(text)) {
    COMPANION_REPO_CANDIDATE_RE.lastIndex = 0
    while ((m = COMPANION_REPO_CANDIDATE_RE.exec(text)) !== null) {
      if (hashRules.companionRepoHashes.has(sha256(m[0].toLowerCase()))) {
        companionHits.push(lineAt(m.index))
      }
    }
  }
  const allowedCompanion = baselines.companionRepo?.get(norm) ?? 0
  if (companionHits.length > allowedCompanion) {
    for (const line of companionHits.slice(allowedCompanion)) {
      failures.push({
        file: norm,
        line,
        rule: "no-private-repo-ref",
        detail: "reference to a forbidden non-public repository must not be committed here",
      })
    }
  }

  // 2. Agent session trailers.
  if (/session(?:\x2did)?\s*:/i.test(text)) {
    SESSION_TRAILER_RE.lastIndex = 0
    while ((m = SESSION_TRAILER_RE.exec(text)) !== null) {
      failures.push({
        file: norm,
        line: lineAt(m.index),
        rule: "no-session-trailer",
        detail:
          "agent session trailer is forbidden in the public repo; remove session metadata before committing",
      })
    }
    UUID_SESSION_TRAILER_RE.lastIndex = 0
    while ((m = UUID_SESSION_TRAILER_RE.exec(text)) !== null) {
      failures.push({
        file: norm,
        line: lineAt(m.index),
        rule: "no-session-trailer",
        detail:
          "session-id UUID trailer is forbidden in the public repo; remove agent session identifiers before committing",
      })
    }
  }

  // 3. Unapproved internal reference tokens (matched via SHA-256 hash of normalized word pairs).
  if (hashRules.refTokenHashes && hashRules.refTokenHashes.size > 0) {
    REF_TOKEN_CANDIDATE_RE.lastIndex = 0
    while ((m = REF_TOKEN_CANDIDATE_RE.exec(text)) !== null) {
      const normalized = `${m[1].toLowerCase()}-${m[2].toLowerCase()}`
      if (hashRules.refTokenHashes.has(sha256(normalized))) {
        failures.push({
          file: norm,
          line: lineAt(m.index),
          rule: "no-unapproved-ref-format",
          detail: "forbidden internal reference format must not be committed to this public repository",
        })
      }
    }
  }

  // 4. Local developer or agent home paths (/Users/<name>/ and non-placeholder /home/<name>/).
  const homeHits = []
  if (text.includes("/Users/")) {
    MACOS_HOME_PATH_RE.lastIndex = 0
    while ((m = MACOS_HOME_PATH_RE.exec(text)) !== null) {
      const user = m[1].toLowerCase()
      if (!ALLOWED_MACOS_HOME_USERS.has(user)) {
        homeHits.push({ line: lineAt(m.index), match: m[0] })
      }
    }
  }
  if (text.includes("/home/")) {
    LINUX_HOME_PATH_RE.lastIndex = 0
    while ((m = LINUX_HOME_PATH_RE.exec(text)) !== null) {
      const user = m[1].toLowerCase()
      if (!ALLOWED_LINUX_HOME_USERS.has(user)) {
        homeHits.push({ line: lineAt(m.index), match: m[0] })
      }
    }
  }
  homeHits.sort((a, b) => a.line - b.line)
  const allowedHome = baselines.localHomePath?.get(norm) ?? 0
  if (homeHits.length > allowedHome) {
    for (const hit of homeHits.slice(allowedHome)) {
      failures.push({
        file: norm,
        line: hit.line,
        rule: "no-local-home-path",
        detail: `local developer or agent home path \`${hit.match}\` must not be committed; use ~/, $HOME, or a temp directory`,
      })
    }
  }

  return failures
}

/**
 * Verify decision-log invariants (AGENTS.md §Decisions):
 * - DECISIONS.md and DECISIONS-HISTORY.md stay frozen at <= C568 with no `- C-` entries.
 * - Every file under decisions/ matches `decisions/<slug>.md` or `decisions/superseded/<slug>.md`
 *   with header `- C-<slug> [area] <text>`, blank line 2, <= 400 chars when active, and one
 *   decision per file.
 */
export function checkDecisions(root, files, textCache = null) {
  const failures = []
  const fileSet = new Set(files.map(toPosix))

  const readLines = (rel) => {
    const cached = textCache?.get(rel)
    const content = cached !== undefined ? cached : fs.readFileSync(path.join(root, rel), "utf8")
    return content.split(/\r?\n/)
  }

  const parseNumbered = (rel) => {
    if (!fileSet.has(rel)) return []
    const lines = readLines(rel)
    const entries = []
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]
      if (line.startsWith("- C-")) {
        failures.push({
          file: rel,
          line: i + 1,
          rule: "decisions-frozen-log",
          detail:
            "new slugged decisions belong in their own decisions/<slug>.md file, not in the frozen numbered log",
        })
        continue
      }
      const m = DECISION_ENTRY_RE.exec(line)
      if (m) {
        entries.push({ num: Number(m[1]), line: i + 1, text: line })
      }
    }
    return entries
  }

  const active = parseNumbered("DECISIONS.md")
  const history = parseNumbered("DECISIONS-HISTORY.md")

  for (const entry of active) {
    if (entry.text.length > DECISION_LIMIT) {
      failures.push({
        file: "DECISIONS.md",
        line: entry.line,
        rule: "decisions-line-limit",
        detail: `C${entry.num} is ${entry.text.length} characters, over the ${DECISION_LIMIT}-character limit`,
      })
    }
  }

  for (const [rel, entries] of [
    ["DECISIONS.md", active],
    ["DECISIONS-HISTORY.md", history],
  ]) {
    for (let i = 0; i < entries.length; i++) {
      const cur = entries[i]
      if (cur.num > DECISION_LAST_NUMBER) {
        failures.push({
          file: rel,
          line: cur.line,
          rule: "decisions-no-new-number",
          detail: `C${cur.num} exceeds frozen C${DECISION_LAST_NUMBER}; move new decisions to decisions/<slug>.md`,
        })
      }
      if (i > 0 && cur.num <= entries[i - 1].num) {
        failures.push({
          file: rel,
          line: cur.line,
          rule: "decisions-order",
          detail: `C${cur.num} follows C${entries[i - 1].num}; keep numbered entries strictly ascending`,
        })
      }
    }
  }

  if (active.length > 0 || history.length > 0) {
    const both = new Set([...active.map((e) => e.num), ...history.map((e) => e.num)])
    let maxNum = 0
    for (const n of both) if (n > maxNum) maxNum = n
    const missing = []
    for (let n = 1; n <= maxNum; n++) {
      if (!both.has(n)) missing.push(`C${n}`)
    }
    if (missing.length > 0) {
      failures.push({
        file: "DECISIONS.md",
        line: 1,
        rule: "decisions-gap",
        detail: `missing numbered decision(s): ${missing.join(", ")}`,
      })
    }
  }

  const decisionFiles = files
    .map(toPosix)
    .filter((rel) => rel.startsWith("decisions/"))
    .sort()

  for (const rel of decisionFiles) {
    const parts = rel.split("/")
    const isSuperseded = parts.length === 3 && parts[1] === "superseded"
    const isActive = parts.length === 2
    const fileName = parts[parts.length - 1]
    const stem = fileName.endsWith(".md") ? fileName.slice(0, -3) : ""

    if ((!isActive && !isSuperseded) || !fileName.endsWith(".md") || !DECISION_SLUG_RE.test(stem)) {
      failures.push({
        file: rel,
        line: 1,
        rule: "decisions-filename",
        detail:
          "name each decision file decisions/<slug>.md (or decisions/superseded/<slug>.md) using two to five lowercase hyphenated words",
      })
      continue
    }

    const lines = readLines(rel)
    const first = lines[0] ?? ""
    const expectedPrefix = new RegExp(`^- C-${stem} \\[[^\\]]+\\] \\S`)
    if (!expectedPrefix.test(first)) {
      failures.push({
        file: rel,
        line: 1,
        rule: "decisions-header",
        detail: `start line 1 with \`- C-${stem} [area] <decision — why.>\``,
      })
    }

    if (lines.length > 1 && lines[1].trim().length > 0) {
      failures.push({
        file: rel,
        line: 2,
        rule: "decisions-blank-line",
        detail: "put the one-line decision on line 1 alone, followed by a blank line before details",
      })
    }

    for (let i = 1; i < lines.length; i++) {
      if (lines[i].startsWith("- C-")) {
        failures.push({
          file: rel,
          line: i + 1,
          rule: "decisions-one-per-file",
          detail: "put each decision in its own decisions/<slug>.md file",
        })
      }
    }

    if (isSuperseded) {
      if (!first.includes("(superseded by C-")) {
        failures.push({
          file: rel,
          line: 1,
          rule: "decisions-superseded-note",
          detail: "superseded decision must end line 1 with `(superseded by C-<slug>)`",
        })
      }
      if (fileSet.has(`decisions/${fileName}`)) {
        failures.push({
          file: rel,
          line: 1,
          rule: "decisions-duplicate-slug",
          detail: `decisions/${fileName} also exists; rename the newer decision file`,
        })
      }
    } else {
      if (first.includes("(superseded by C-")) {
        failures.push({
          file: rel,
          line: 1,
          rule: "decisions-move-superseded",
          detail: "move fully superseded decision to decisions/superseded/",
        })
      }
      if (first.length > DECISION_LIMIT) {
        failures.push({
          file: rel,
          line: 1,
          rule: "decisions-line-limit",
          detail: `line 1 is ${first.length} characters, over the ${DECISION_LIMIT}-character limit`,
        })
      }
    }
  }

  return failures
}

// ---------------------------------------------------------------------------
// TypeScript / TSX tokenizer & static code-quality check for gate/
// ---------------------------------------------------------------------------

const REGEX_PRECEDING_KEYWORDS = new Set([
  "await",
  "case",
  "delete",
  "do",
  "else",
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

const REGEX_PRECEDING_PUNCT = new Set([
  "(",
  "[",
  "{",
  ",",
  ";",
  ":",
  "?",
  "=",
  "!",
  "&",
  "|",
  "^",
  "~",
  "+",
  "-",
  "*",
  "/",
  "%",
  "<",
  ">",
  "=>",
  "&&",
  "||",
  "??",
  "==",
  "!=",
  "===",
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

function canStartExpr(prev) {
  if (!prev) return true
  if (prev.type === "ident") return REGEX_PRECEDING_KEYWORDS.has(prev.value)
  if (prev.type === "punct") return REGEX_PRECEDING_PUNCT.has(prev.value)
  if (prev.type === "template_head") return true
  return false
}

function isIdentStart(ch) {
  const c = ch.charCodeAt(0)
  return (
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    c === 95 ||
    c === 36 ||
    c > 127
  )
}

function isIdentPart(ch) {
  const c = ch.charCodeAt(0)
  return isIdentStart(ch) || (c >= 48 && c <= 57)
}

/**
 * Lightweight, zero-dependency TypeScript / TSX tokenizer that strips
 * comments, string/template/regex literals, and JSX raw text while preserving
 * exact line numbers and token structure inside template `${...}` and JSX
 * `{...}` expressions.
 */
export function tokenizeTypeScript(src, { isTsx = false } = {}) {
  const tokens = []
  const n = src.length
  let i = 0
  let line = 1

  // Stack of active brace-delimited embedded contexts:
  // { kind: "template", depth: number } | { kind: "jsx_attr", depth: number } | { kind: "jsx_child", depth: number }
  const embedStack = []
  // Nesting depth of open JSX elements (only used when isTsx === true).
  let jsxElementDepth = 0
  let inJsxChildren = false

  const lastToken = () => (tokens.length > 0 ? tokens[tokens.length - 1] : null)

  function skipString(quote) {
    const startLine = line
    i++ // opening quote
    while (i < n && src[i] !== quote) {
      if (src[i] === "\\") {
        if (i + 1 < n && src[i + 1] === "\n") line++
        i += 2
      } else {
        if (src[i] === "\n") line++
        i++
      }
    }
    if (i < n) i++ // closing quote
    return startLine
  }

  function scanTemplateBody() {
    const startLine = line
    while (i < n) {
      const ch = src[i]
      if (ch === "\\") {
        if (i + 1 < n && src[i + 1] === "\n") line++
        i += 2
        continue
      }
      if (ch === "`") {
        i++
        tokens.push({ type: "template", value: "`", line: startLine })
        return
      }
      if (ch === "$" && src[i + 1] === "{") {
        i += 2
        tokens.push({ type: "template_head", value: "${", line })
        embedStack.push({ kind: "template", depth: 0, savedJsxDepth: jsxElementDepth })
        jsxElementDepth = 0
        return
      }
      if (ch === "\n") line++
      i++
    }
    tokens.push({ type: "template", value: "`", line: startLine })
  }

  function lookaheadIsJsxStart(pos) {
    // Fragment `<>`
    if (src[pos + 1] === ">") return true
    // Opening tag `<TagName`
    if (pos + 1 >= n || !isIdentStart(src[pos + 1])) return false
    let j = pos + 1
    while (j < n && (isIdentPart(src[j]) || src[j] === "." || src[j] === "-" || src[j] === ":")) {
      j++
    }
    if (j >= n) return false
    const next = src[j]
    if (next === ">" || (next === "/" && src[j + 1] === ">")) return true
    if (next !== " " && next !== "\t" && next !== "\n" && next !== "\r") return false
    // Skip whitespace to distinguish `<T extends ...>` or `<T = ...>` generic params from `<Tag prop=...>`
    let k = j
    while (k < n && (src[k] === " " || src[k] === "\t" || src[k] === "\n" || src[k] === "\r")) k++
    if (k >= n) return false
    if (src[k] === "=" || src[k] === ",") return false
    if (src.startsWith("extends", k) && (k + 7 >= n || !isIdentPart(src[k + 7]))) return false
    return true
  }

  function scanJsxAttributes(tagLine) {
    while (i < n) {
      const ch = src[i]
      if (ch === "\n") {
        line++
        i++
      } else if (ch === "/" && src[i + 1] === ">") {
        i += 2
        tokens.push({ type: "jsx_close", value: "/>", line: tagLine })
        inJsxChildren = jsxElementDepth > 0
        return
      } else if (ch === ">") {
        i++
        jsxElementDepth++
        inJsxChildren = true
        tokens.push({ type: "jsx_open", value: ">", line: tagLine })
        return
      } else if (ch === '"' || ch === "'") {
        skipString(ch)
      } else if (ch === "{") {
        i++
        tokens.push({ type: "punct", value: "{", line })
        embedStack.push({ kind: "jsx_attr", depth: 0, savedJsxDepth: jsxElementDepth })
        jsxElementDepth = 0
        inJsxChildren = false
        return
      } else if (ch === "/" && src[i + 1] === "/") {
        while (i < n && src[i] !== "\n") i++
      } else if (ch === "/" && src[i + 1] === "*") {
        i += 2
        while (i < n && !(src[i] === "*" && src[i + 1] === "/")) {
          if (src[i] === "\n") line++
          i++
        }
        if (i < n) i += 2
      } else {
        i++
      }
    }
  }

  function scanJsxOpeningTag() {
    const tagLine = line
    i++ // consume `<`
    if (src[i] === ">") {
      // Fragment `<>`
      i++
      jsxElementDepth++
      inJsxChildren = true
      tokens.push({ type: "jsx_open", value: "<>", line: tagLine })
      return
    }
    // Consume tag name
    while (i < n && (isIdentPart(src[i]) || src[i] === "." || src[i] === "-" || src[i] === ":")) {
      i++
    }
    scanJsxAttributes(tagLine)
  }

  function resumeJsxOpeningTag() {
    scanJsxAttributes(line)
  }

  while (i < n) {
    if (isTsx && inJsxChildren) {
      const ch = src[i]
      if (ch === "\n") {
        line++
        i++
        continue
      }
      if (ch === "{") {
        i++
        tokens.push({ type: "punct", value: "{", line })
        embedStack.push({ kind: "jsx_child", depth: 0, savedJsxDepth: jsxElementDepth })
        jsxElementDepth = 0
        inJsxChildren = false
        continue
      }
      if (ch === "<") {
        if (src[i + 1] === "/") {
          // Closing tag `</...>` or `</>`
          const closeLine = line
          i += 2
          while (i < n && src[i] !== ">") {
            if (src[i] === "\n") line++
            i++
          }
          if (i < n) i++
          jsxElementDepth = Math.max(0, jsxElementDepth - 1)
          inJsxChildren = jsxElementDepth > 0
          tokens.push({ type: "jsx_close", value: "</>", line: closeLine })
          continue
        }
        if (lookaheadIsJsxStart(i)) {
          scanJsxOpeningTag()
          continue
        }
      }
      i++
      continue
    }

    const ch = src[i]

    // Whitespace
    if (ch === " " || ch === "\t" || ch === "\r") {
      i++
      continue
    }
    if (ch === "\n") {
      line++
      i++
      continue
    }

    // Comments
    if (ch === "/" && src[i + 1] === "/") {
      i += 2
      while (i < n && src[i] !== "\n") i++
      continue
    }
    if (ch === "/" && src[i + 1] === "*") {
      i += 2
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) {
        if (src[i] === "\n") line++
        i++
      }
      if (i < n) i += 2
      continue
    }

    // Strings
    if (ch === '"' || ch === "'") {
      const strLine = skipString(ch)
      tokens.push({ type: "string", value: ch, line: strLine })
      continue
    }

    // Template literals
    if (ch === "`") {
      i++
      scanTemplateBody()
      continue
    }

    // Regex literals vs division `/`
    if (ch === "/" && canStartExpr(lastToken())) {
      const reLine = line
      i++
      let inClass = false
      while (i < n && src[i] !== "\n") {
        if (src[i] === "\\") {
          if (i + 1 < n && src[i + 1] === "\n") line++
          i += 2
          continue
        }
        if (src[i] === "[") inClass = true
        else if (src[i] === "]") inClass = false
        else if (src[i] === "/" && !inClass) {
          i++
          while (i < n && isIdentPart(src[i])) i++
          break
        }
        i++
      }
      tokens.push({ type: "regex", value: "//", line: reLine })
      continue
    }

    // JSX opening tag in TSX expression position
    if (isTsx && ch === "<" && canStartExpr(lastToken()) && lookaheadIsJsxStart(i)) {
      scanJsxOpeningTag()
      continue
    }

    // Braces (track embedded template / JSX expression scopes)
    if (ch === "{") {
      i++
      tokens.push({ type: "punct", value: "{", line })
      if (embedStack.length > 0) embedStack[embedStack.length - 1].depth++
      continue
    }
    if (ch === "}") {
      i++
      if (embedStack.length > 0) {
        const top = embedStack[embedStack.length - 1]
        if (top.depth === 0) {
          embedStack.pop()
          jsxElementDepth = top.savedJsxDepth
          if (top.kind === "template") {
            tokens.push({ type: "punct", value: "}", line })
            scanTemplateBody()
          } else if (top.kind === "jsx_attr") {
            tokens.push({ type: "punct", value: "}", line })
            resumeJsxOpeningTag()
          } else {
            tokens.push({ type: "punct", value: "}", line })
            inJsxChildren = jsxElementDepth > 0
          }
          continue
        }
        top.depth--
      }
      tokens.push({ type: "punct", value: "}", line })
      continue
    }

    // Identifiers and keywords
    if (isIdentStart(ch)) {
      const start = i
      while (i < n && isIdentPart(src[i])) i++
      tokens.push({ type: "ident", value: src.slice(start, i), line })
      continue
    }

    // Numbers
    if (ch >= "0" && ch <= "9") {
      const start = i
      while (i < n && /[0-9a-fA-FxXoObBn._]/.test(src[i])) i++
      tokens.push({ type: "number", value: src.slice(start, i), line })
      continue
    }

    // Multi-character operators/punctuators
    const three = src.slice(i, i + 3)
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
    const two = src.slice(i, i + 2)
    if (
      two === "=>" ||
      two === "?." ||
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

function isInImportOrExportClause(tokens, asIdx) {
  // Walk backwards to the enclosing `{` of a named import/export clause.
  // Namespace `import * as ns` / `export * as ns` are already excluded by `canEndExpressionBeforeAs`.
  let braceDepth = 0
  for (let j = asIdx - 1; j >= 0; j--) {
    const t = tokens[j]
    if (t.type === "punct" && t.value === ";") return false
    if (t.type === "punct" && t.value === "}") braceDepth++
    else if (t.type === "punct" && t.value === "{") {
      if (braceDepth > 0) braceDepth--
      else {
        // Handles `import { ... }`, `import type { ... }`, `export { ... }`,
        // `export type { ... }`, and `import Default, { ... }`.
        const b1 = tokens[j - 1]
        const b2 = tokens[j - 2]
        const b3 = tokens[j - 3]
        if (b1?.type === "ident" && (b1.value === "import" || b1.value === "export")) return true
        if (
          b1?.type === "ident" &&
          b1.value === "type" &&
          b2?.type === "ident" &&
          (b2.value === "import" || b2.value === "export")
        ) {
          return true
        }
        if (
          b1?.type === "punct" &&
          b1.value === "," &&
          b2?.type === "ident" &&
          b3?.type === "ident" &&
          b3.value === "import"
        ) {
          return true
        }
        return false
      }
    } else if (
      braceDepth === 0 &&
      t.type === "ident" &&
      (t.value === "return" || t.value === "const" || t.value === "let" || t.value === "var")
    ) {
      return false
    }
  }
  return false
}

function isInMappedTypeKeyRemap(tokens, asIdx) {
  // Matches `{ [K in keyof T as NewKey]: V }` — look back to enclosing `[` at depth 0 for `in`.
  let depth = 0
  let sawIn = false
  for (let j = asIdx - 1; j >= 0; j--) {
    const t = tokens[j]
    if (t.type === "punct" && (t.value === "]" || t.value === ")" || t.value === "}")) {
      depth++
    } else if (t.type === "punct" && (t.value === "[" || t.value === "(" || t.value === "{")) {
      if (depth > 0) {
        depth--
      } else {
        return t.value === "[" && sawIn
      }
    } else if (depth === 0 && t.type === "ident" && t.value === "in") {
      sawIn = true
    } else if (depth === 0 && t.type === "punct" && t.value === ";") {
      return false
    }
  }
  return false
}

function isTernaryColon(tokens, colonIdx) {
  // True if a `?` appears at the same bracket depth before this `:` without an intervening statement break.
  let depth = 0
  for (let j = colonIdx - 1; j >= 0; j--) {
    const t = tokens[j]
    if (t.type === "punct" && (t.value === ")" || t.value === "]" || t.value === "}")) {
      depth++
    } else if (t.type === "punct" && (t.value === "(" || t.value === "[" || t.value === "{")) {
      if (depth > 0) depth--
      else return false
    } else if (depth === 0 && t.type === "punct") {
      if (t.value === "?") {
        // Exclude optional parameter/property `foo?: Type` where `?` directly precedes `:`.
        if (j === colonIdx - 1) return false
        return true
      }
      if (t.value === ";" || t.value === "," || t.value === "=>" || t.value === "=") return false
    }
  }
  return false
}

const EXPRESSION_END_KEYWORDS = new Set(["this", "super", "true", "false", "null", "undefined"])
const DECLARATION_KEYWORDS = new Set(["const", "let", "var", "function", "class", "interface", "type"])

function isTypeAliasEquals(tokens, eqIdx) {
  // Recognizes `type Name = ...` and `type Name<T, U extends V> = ...`.
  let j = eqIdx - 1
  if (j >= 0 && tokens[j]?.type === "punct" && tokens[j].value === ">") {
    let angleDepth = 1
    j--
    while (j >= 0 && angleDepth > 0) {
      if (tokens[j].type === "punct" && tokens[j].value === ">") angleDepth++
      else if (tokens[j].type === "punct" && tokens[j].value === "<") angleDepth--
      j--
    }
  }
  return j >= 1 && tokens[j]?.type === "ident" && tokens[j - 1]?.type === "ident" && tokens[j - 1].value === "type"
}

function canEndExpressionBeforeAs(prev) {
  if (!prev) return false
  if (prev.type === "string" || prev.type === "number" || prev.type === "template" || prev.type === "regex") {
    return true
  }
  if (prev.type === "jsx_close") return true
  if (prev.type === "punct") {
    return prev.value === ")" || prev.value === "]" || prev.value === "}" || prev.value === "!"
  }
  if (prev.type === "ident") {
    if (DECLARATION_KEYWORDS.has(prev.value)) return false
    if (REGEX_PRECEDING_KEYWORDS.has(prev.value) && !EXPRESSION_END_KEYWORDS.has(prev.value)) {
      return false
    }
    return true
  }
  return false
}

function isTypeStartAfterAs(next) {
  if (!next) return false
  if (next.type === "ident") return true
  if (next.type === "string" || next.type === "number" || next.type === "template") return true
  if (next.type === "punct") return next.value === "{" || next.value === "(" || next.value === "["
  return false
}

/**
 * Scan one TypeScript / TSX file for disallowed `as any`, explicit `any`, and
 * `as <Type>` casts. Returns raw violations (before baseline gating).
 */
export function scanTsCodeQuality(relPath, text) {
  if (!/\b(?:as|any)\b/.test(text)) return []
  const norm = toPosix(relPath)
  const tokens = tokenizeTypeScript(text, { isTsx: norm.endsWith(".tsx") })
  const violations = []

  for (let idx = 0; idx < tokens.length; idx++) {
    const tok = tokens[idx]
    const prev = idx > 0 ? tokens[idx - 1] : null
    const next = idx + 1 < tokens.length ? tokens[idx + 1] : null

    // 1. `as` type assertions (`as any` and `as <Type>`), excluding `as const`,
    //    import/export aliases, mapped-type key remapping, and property names.
    if (tok.type === "ident" && tok.value === "as") {
      if (prev?.type === "punct" && (prev.value === "." || prev.value === "?.")) continue
      if (next?.type === "punct" && (next.value === ":" || next.value === "?" || next.value === "=")) {
        continue
      }
      if (next?.type === "ident" && next.value === "const") continue
      if (!canEndExpressionBeforeAs(prev)) continue
      if (!isTypeStartAfterAs(next)) continue
      if (isInImportOrExportClause(tokens, idx)) continue
      if (isInMappedTypeKeyRemap(tokens, idx)) continue

      if (next.type === "ident" && next.value === "any") {
        violations.push({
          file: norm,
          line: tok.line,
          rule: "no-ts-as-any",
          detail:
            "avoid `as any`; narrow `unknown` with a type guard or validate with Effect Schema instead",
        })
      } else {
        violations.push({
          file: norm,
          line: tok.line,
          rule: "no-ts-type-assertion",
          detail:
            "avoid `as <Type>` typecasts; narrow `unknown` with a type guard, validate with Effect Schema, or use `satisfies` / an explicit type annotation instead",
        })
      }
      continue
    }

    // 2. Explicit `any` in type annotations (`: any`, `any[]`, `<any>`, `, any>`, `| any`, `& any`).
    if (tok.type === "ident" && tok.value === "any") {
      // Already reported as `as any` above.
      if (prev?.type === "ident" && prev.value === "as") continue
      // Skip property access (`obj.any`) or property key (`{ any: 1 }`).
      if (prev?.type === "punct" && (prev.value === "." || prev.value === "?.")) continue
      if (next?.type === "punct" && (next.value === ":" || next.value === "(")) continue

      const afterColon =
        prev?.type === "punct" && prev.value === ":" && !isTernaryColon(tokens, idx - 1)
      const afterArrowReturnType =
        prev?.type === "punct" &&
        prev.value === "=>" &&
        (!next ||
          next.line > tok.line ||
          (next.type === "punct" &&
            (next.value === ";" ||
              next.value === ")" ||
              next.value === "," ||
              next.value === "}" ||
              next.value === "|" ||
              next.value === "&" ||
              next.value === ">")))
      const inTypeAliasOrDefault =
        prev?.type === "punct" &&
        prev.value === "=" &&
        ((next?.type === "punct" &&
          (next.value === ">" || next.value === "," || next.value === "|" || next.value === "&")) ||
          isTypeAliasEquals(tokens, idx - 1))
      const afterTypeKeyword =
        prev?.type === "ident" &&
        (prev.value === "is" || prev.value === "extends" || prev.value === "keyof")
      const isAnyArray =
        next?.type === "punct" &&
        next.value === "[" &&
        tokens[idx + 2]?.type === "punct" &&
        tokens[idx + 2]?.value === "]"
      const inGenericTypeArg =
        prev?.type === "punct" &&
        (prev.value === "<" || prev.value === ",") &&
        next?.type === "punct" &&
        (next.value === ">" || next.value === "," || next.value === "|" || next.value === "&")
      const inUnionOrIntersection =
        prev?.type === "punct" && (prev.value === "|" || prev.value === "&")

      if (
        afterColon ||
        afterArrowReturnType ||
        inTypeAliasOrDefault ||
        afterTypeKeyword ||
        isAnyArray ||
        inGenericTypeArg ||
        inUnionOrIntersection
      ) {
        violations.push({
          file: norm,
          line: tok.line,
          rule: "no-ts-explicit-any",
          detail:
            "avoid explicit `any`; use `unknown` and narrow with a type guard or Effect Schema, or write the concrete type",
        })
      }
    }
  }

  return violations
}

const PYTHON_TYPING_ANY_IMPORT_RE = /\bfrom\s+(?:typing|typing_extensions)\s+import\b[^#\n]*\bAny\b/
const PYTHON_TYPING_ANY_QUALIFIED_RE = /\b(?:typing|typing_extensions)\.Any\b/
const PYTHON_TYPING_ANY_ANNOT_RE = /(?::|->)\s*Any\b/
const PYTHON_TYPING_IMPORT_START_RE = /\bfrom\s+(?:typing|typing_extensions)\s+import\s*\(/

/**
 * Strip Python comments, single-line strings, and triple-quoted docstrings/strings
 * from one line while updating `state.tripleQuote` for multi-line literals.
 */
function stripPythonNonCode(raw, state) {
  let out = ""
  let i = 0
  while (i < raw.length) {
    if (state.tripleQuote !== null) {
      const end = raw.indexOf(state.tripleQuote, i)
      if (end === -1) return out
      i = end + 3
      state.tripleQuote = null
      continue
    }
    const ch = raw[i]
    if (ch === "#") break
    const three = raw.slice(i, i + 3)
    if (three === '"""' || three === "'''") {
      i += 3
      const end = raw.indexOf(three, i)
      if (end === -1) {
        state.tripleQuote = three
        return out
      }
      i = end + 3
      continue
    }
    if (ch === '"' || ch === "'") {
      i++
      while (i < raw.length && raw[i] !== ch) {
        if (raw[i] === "\\") i += 2
        else i++
      }
      if (i < raw.length) i++
      out += " "
      continue
    }
    out += ch
    i++
  }
  return out
}

/**
 * Scan one Python file for disallowed `typing.Any` / `typing_extensions.Any` imports
 * (including multi-line parenthesized imports) and annotations.
 * Skips comments, single-line strings, and docstrings/triple-quoted strings.
 */
export function scanPythonTypingAny(relPath, text) {
  if (!/\bAny\b/.test(text)) return []
  const norm = toPosix(relPath)
  const violations = []
  const lines = text.split(/\r?\n/)
  const state = { tripleQuote: null }
  let inTypingImport = false
  for (let i = 0; i < lines.length; i++) {
    const code = stripPythonNonCode(lines[i], state)
    const startsMultiLineImport = PYTHON_TYPING_IMPORT_START_RE.test(code) && !code.includes(")")
    if (inTypingImport) {
      if (/\bAny\b/.test(code)) {
        violations.push({
          file: norm,
          line: i + 1,
          rule: "no-python-typing-any",
          detail: "avoid Python `typing.Any`; use `object` or a concrete type annotation instead",
        })
      }
      if (code.includes(")")) inTypingImport = false
      continue
    }
    if (
      PYTHON_TYPING_ANY_IMPORT_RE.test(code) ||
      PYTHON_TYPING_ANY_QUALIFIED_RE.test(code) ||
      PYTHON_TYPING_ANY_ANNOT_RE.test(code)
    ) {
      violations.push({
        file: norm,
        line: i + 1,
        rule: "no-python-typing-any",
        detail: "avoid Python `typing.Any`; use `object` or a concrete type annotation instead",
      })
    }
    if (startsMultiLineImport) inTypingImport = true
  }
  return violations
}

/**
 * Scan one JS/TS file for bare `mkdtempSync(...)` calls without an actual removal
 * call (`rmSync(...)`, `rm(...)`, or `remove(...)`) in the same file.
 */
export function scanBareMkdtempSync(relPath, text) {
  if (!/\bmkdtempSync\b/.test(text)) return []
  const norm = toPosix(relPath)
  const tokens = tokenizeTypeScript(text, { isTsx: /\.[jt]sx$/.test(norm) })
  const calls = []
  let hasCleanup = false
  for (let idx = 0; idx < tokens.length; idx++) {
    const tok = tokens[idx]
    if (tok.type !== "ident") continue
    const nextIsCall = tokens[idx + 1]?.type === "punct" && tokens[idx + 1].value === "("
    if ((tok.value === "rmSync" || tok.value === "rm" || tok.value === "remove") && nextIsCall) {
      hasCleanup = true
    } else if (tok.value === "mkdtempSync" && nextIsCall) {
      calls.push(tok.line)
    }
  }
  if (hasCleanup || calls.length === 0) return []
  return calls.map((line) => ({
    file: norm,
    line,
    rule: "no-bare-mkdtemp-sync",
    detail:
      "avoid bare `mkdtempSync` without cleanup; remove the temp dir via `rmSync` / `rm` / `remove` in `finally`, `afterEach`, or `addFinalizer`",
  }))
}

const CANONICAL_DUPLICATE_JSON_PARSER = "gate/packages/core/src/action-v1.ts"

/**
 * Reject duplicate `hasDuplicateJsonKeys` parser definitions outside the canonical
 * implementation in `gate/packages/core/src/action-v1.ts`.
 */
export function scanDuplicateJsonKeysParser(relPath, text) {
  if (!/\bhasDuplicateJsonKeys\b/.test(text)) return []
  const norm = toPosix(relPath)
  if (norm === CANONICAL_DUPLICATE_JSON_PARSER) return []
  const tokens = tokenizeTypeScript(text, { isTsx: /\.[jt]sx$/.test(norm) })
  const violations = []
  for (let idx = 0; idx < tokens.length - 1; idx++) {
    const tok = tokens[idx]
    const next = tokens[idx + 1]
    if (
      tok.type === "ident" &&
      (tok.value === "function" || tok.value === "const" || tok.value === "let" || tok.value === "var") &&
      next.type === "ident" &&
      next.value === "hasDuplicateJsonKeys"
    ) {
      violations.push({
        file: norm,
        line: next.line,
        rule: "no-duplicate-json-keys-parser",
        detail: `reuse \`hasDuplicateJsonKeys\` from ${CANONICAL_DUPLICATE_JSON_PARSER} instead of defining a duplicate parser`,
      })
    }
  }
  return violations
}

function isCheckedGateTsFile(relPath) {
  const norm = toPosix(relPath)
  if (!norm.startsWith("gate/")) return false
  if (!/\.(?:tsx?|mts|cts)$/.test(norm)) return false
  if (/\.gen\.(?:tsx?|mts|cts)$/.test(norm)) return false
  if (norm.includes("/vendor/") || norm.includes("/node_modules/")) return false
  return true
}

function isCheckedJsTsFile(relPath) {
  const norm = toPosix(relPath)
  if (!/\.(?:[cm]?[jt]sx?)$/.test(norm)) return false
  if (/\.gen\.(?:[cm]?[jt]sx?)$/.test(norm)) return false
  if (norm.includes("/vendor/") || norm.includes("/node_modules/")) return false
  return true
}

/**
 * Run all public hygiene checks against `root` (defaults to repository root).
 * Returns `{ failures, checkedFiles, tsFilesChecked, elapsedMs }`.
 */
export async function runHygieneCheck({
  root = defaultRepoRoot,
  files = null,
  baselines = DEFAULT_BASELINES,
} = {}) {
  const started = performance.now()
  const allFiles = (files ?? listTrackedFiles(root)).map(toPosix)
  const failures = []
  const existingFiles = []
  const decisionTexts = new Map()
  let tsFilesChecked = 0

  const isDecisionText = (rel) =>
    rel === "DECISIONS.md" || rel === "DECISIONS-HISTORY.md" || rel.startsWith("decisions/")

  // Read and scan files with bounded concurrency to hide filesystem latency.
  const CONCURRENCY = 16
  let cursor = 0
  async function worker() {
    while (true) {
      const idx = cursor++
      if (idx >= allFiles.length) return
      const rel = allFiles[idx]
      const ext = path.extname(rel).toLowerCase()
      const full = path.join(root, rel)

      if (BINARY_EXTENSIONS.has(ext)) {
        try {
          await fs.promises.lstat(full)
        } catch (err) {
          if (err && typeof err === "object" && "code" in err && err.code === "ENOENT") continue
          throw err
        }
        existingFiles.push(rel)
        const pathFailure = checkForbiddenPath(rel)
        if (pathFailure) failures.push(pathFailure)
        continue
      }

      let buf
      try {
        const stat = await fs.promises.lstat(full)
        if (!stat.isFile()) {
          existingFiles.push(rel)
          const pathFailure = checkForbiddenPath(rel)
          if (pathFailure) failures.push(pathFailure)
          continue
        }
        buf = await fs.promises.readFile(full)
      } catch (err) {
        if (err && typeof err === "object" && "code" in err && err.code === "ENOENT") continue
        throw err
      }

      existingFiles.push(rel)
      const pathFailure = checkForbiddenPath(rel)
      if (pathFailure) failures.push(pathFailure)
      if (isBinaryBuffer(buf)) continue

      const text = buf.toString("utf8")
      if (isDecisionText(rel)) decisionTexts.set(rel, text)

      failures.push(...scanBoundaryContent(rel, text, baselines))

      if (isCheckedGateTsFile(rel)) {
        tsFilesChecked++
        const tsViolations = scanTsCodeQuality(rel, text)
        const allowedTs = baselines.tsCodeQuality?.get(rel) ?? 0
        if (tsViolations.length > allowedTs) {
          failures.push(...tsViolations.slice(allowedTs))
        }
      }

      if (rel.endsWith(".py")) {
        const pyViolations = scanPythonTypingAny(rel, text)
        const allowedPy = baselines.pythonTypingAny?.get(rel) ?? 0
        if (pyViolations.length > allowedPy) {
          failures.push(...pyViolations.slice(allowedPy))
        }
      }

      if (isCheckedJsTsFile(rel)) {
        const mkdtempViolations = scanBareMkdtempSync(rel, text)
        const allowedMkdtemp = baselines.bareMkdtempSync?.get(rel) ?? 0
        if (mkdtempViolations.length > allowedMkdtemp) {
          failures.push(...mkdtempViolations.slice(allowedMkdtemp))
        }

        const dupParserViolations = scanDuplicateJsonKeysParser(rel, text)
        const allowedDupParser = baselines.duplicateJsonKeysParser?.get(rel) ?? 0
        if (dupParserViolations.length > allowedDupParser) {
          failures.push(...dupParserViolations.slice(allowedDupParser))
        }
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, allFiles.length || 1) }, worker))

  // 2. Decision-log contract checks.
  failures.push(...checkDecisions(root, existingFiles, decisionTexts))

  // Deterministic ordering across concurrent reads.
  failures.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.rule.localeCompare(b.rule))

  return {
    failures,
    checkedFiles: existingFiles.length,
    tsFilesChecked,
    elapsedMs: Math.round(performance.now() - started),
  }
}

async function main() {
  const args = process.argv.slice(2)
  let root = defaultRepoRoot
  let jsonOutput = false
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--root" && args[i + 1]) {
      root = path.resolve(args[++i])
    } else if (args[i] === "--json") {
      jsonOutput = true
    } else {
      console.error(`check-public-hygiene: unknown argument ${JSON.stringify(args[i])}`)
      process.exit(1)
    }
  }

  const result = await runHygieneCheck({ root })
  if (jsonOutput) {
    console.log(JSON.stringify(result, null, 2))
  }
  if (result.failures.length > 0) {
    if (!jsonOutput) {
      const formatted = result.failures
        .map((f) => `${f.file}:${f.line} [${f.rule}] ${f.detail}`)
        .join("\n")
      console.error(
        `check-public-hygiene failed with ${result.failures.length} issue(s) (${result.checkedFiles} files, ${result.tsFilesChecked} gate TS files in ${result.elapsedMs}ms):\n${formatted}`,
      )
    }
    process.exit(1)
  }
  if (!jsonOutput) {
    console.log(
      `check-public-hygiene passed (${result.checkedFiles} files, ${result.tsFilesChecked} gate TS files in ${result.elapsedMs}ms)`,
    )
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err)
    process.exit(1)
  })
}
