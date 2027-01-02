#!/usr/bin/env node
// Standing public-docs hygiene guard:
// - G7: internal-bleed, rename-archaeology, and stale-claim linter
// - G8: relative markdown link and key backtick local-path existence check
// Zero external dependencies; exits non-zero with exact file:line diagnostics.

import { execFileSync } from "node:child_process"
import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

const defaultRepoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")

// Excluded from G7: frozen decision logs, changelog, agent docs, history dirs,
// root/package AGENTS files, and internal design specs (except recovery.md and telemetry.md).
const G7_SKIP_RE =
  /^(?:(?:gate|proxy)\/)?DECISIONS.*\.md$|^decisions\/|^CHANGELOG\.md$|^(?:(?:gate|proxy)\/)?agent_docs\/|^(?:(?:gate|proxy)\/)?docs\/(?:reviews|canary|research)\/|^(?:(?:gate|proxy)\/)?AGENTS\.md$/

const G7_EXPLICIT_DESIGN_FILES = new Set([
  "docs/design/recovery.md",
  "docs/design/telemetry.md",
])

const G7_DESIGN_DIR_RE = /^(?:(?:gate|proxy)\/)?docs\/design\//

const G7_USER_FACING_AGENTS_MD_RE =
  /^(?:README\.md|docs\/why-scro\.md|docs\/guides\/|docs\/security\/|docs\/design\/telemetry\.md$|gate\/docs\/(?!design\/|reviews\/|canary\/|research\/)|proxy\/docs\/(?!design\/|reviews\/|canary\/|research\/)|gate\/skills\/)/

const G7_LINE_RULES = [
  {
    rule: "no-internal-rename-token",
    re: /\b(?:canupls|OneCLI|spar-\d+|persona-\d+|Phase\s+\d+)\b/gi,
    detail: (m) => `forbidden internal or pre-rename token \`${m}\` in public doc`,
  },
]

const G7_MULTILINE_RULES = [
  {
    rule: "no-private-visibility-note",
    re: /visibility\s+must\s+read\s+PRIVATE/gi,
    detail: () => "stale private-visibility instruction in public doc",
  },
  {
    rule: "no-stale-hash-chain-claim",
    re: /no\s+hash\s+chain/gi,
    detail: () => "stale claim that the gate audit log has no hash chain (it uses a SQLite SHA-256 chain)",
  },
  {
    rule: "no-stale-registry-preset-claim",
    re: /no\s+PyPI\s+or\s+npm\s+preset/gi,
    detail: () => "stale claim that scro has no PyPI or npm preset",
  },
]

const G7_AGENTS_MD_RULE = {
  rule: "no-agents-md-in-published-doc",
  re: /(?:(?:gate|proxy)\/)?`?AGENTS\.md`?\b/gi,
  detail: () => "internal AGENTS.md reference in user-facing doc",
}

// Permits guidance about a user's own repository (e.g. "the repository's `AGENTS.md`").
const USER_REPO_AGENTS_MD_PREFIX_RE = /\b(?:the|your)\s+repository['’]s\s+$/i

const G8_FIXED_FILES = new Set([
  "README.md",
  "docs/security/README.md",
  "gate/README.md",
  "proxy/README.md",
  "image/README.md",
])

const G8_DIR_RE = /^(?:gate\/docs|proxy\/docs|docs\/guides)\/.+\.md$/

const G8_BACKTICK_FILES = new Set([
  "gate/docs/ARCHITECTURE.md",
  "docs/security/README.md",
])

const MD_LINK_RE = /(?<!!)\[[^\]]*\]\(([^)]+)\)/g
const INLINE_CODE_RE = /(`+)([^`\n]*?)\1/g
const BACKTICK_LOCAL_PATH_RE =
  /`((?:(?:\.\.\/)+|(?:agent_docs|docs|classify|packages|apps|scripts|proxy|gate)\/)[^`\s*{}<>]+\.(?:md|ts|tsx|go|js|mjs|json|yml|yaml))`/g

function toPosix(relPath) {
  return relPath.split(path.sep).join("/")
}

function listFiles(root) {
  if (fs.existsSync(path.join(root, ".git"))) {
    const out = execFileSync("git", ["ls-files", "-z", "*.md"], {
      cwd: root,
      maxBuffer: 16 * 1024 * 1024,
    })
    return out
      .toString("utf8")
      .split("\0")
      .filter((rel) => rel.length > 0)
      .map(toPosix)
      .filter((rel) => fs.existsSync(path.join(root, rel)))
      .sort()
  }

  const results = []
  const skipDirs = new Set([".git", "node_modules", "dist", ".output"])
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name)
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name)) walk(full)
      } else if (entry.isFile() && entry.name.endsWith(".md")) {
        results.push(toPosix(path.relative(root, full)))
      }
    }
  }
  walk(root)
  results.sort()
  return results
}

function isG7Target(rel) {
  if (G7_EXPLICIT_DESIGN_FILES.has(rel)) return true
  if (G7_SKIP_RE.test(rel)) return false
  if (G7_DESIGN_DIR_RE.test(rel)) return false
  return true
}

function isG8Target(rel) {
  return G8_FIXED_FILES.has(rel) || G8_DIR_RE.test(rel)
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

function stripFencedCodeBlocks(lines) {
  const result = []
  let inFence = false
  let fenceChar = ""
  let fenceLen = 0
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    const m = /^\s*(`{3,}|~{3,})/.exec(line)
    if (m) {
      if (!inFence) {
        inFence = true
        fenceChar = m[1][0]
        fenceLen = m[1].length
        continue
      }
      if (m[1][0] === fenceChar && m[1].length >= fenceLen) {
        inFence = false
        fenceChar = ""
        fenceLen = 0
        continue
      }
    }
    if (!inFence) {
      result.push({ lineNum: i + 1, text: line })
    }
  }
  return result
}

function stripRepoOnlyBlocks(text) {
  return text.replace(/<!--\s*repo-only\s*-->[\s\S]*?<!--\s*\/repo-only\s*-->/g, (block) =>
    block.replace(/[^\r\n]/g, " "),
  )
}

export function scanG7(relPath, text) {
  const norm = toPosix(relPath)
  if (!isG7Target(norm)) return []
  const failures = []
  const scannable = stripRepoOnlyBlocks(text)
  const lines = scannable.split(/\r?\n/)

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    for (const spec of G7_LINE_RULES) {
      spec.re.lastIndex = 0
      let m
      while ((m = spec.re.exec(line)) !== null) {
        failures.push({
          file: norm,
          line: i + 1,
          rule: spec.rule,
          detail: spec.detail(m[0]),
        })
      }
    }
  }

  const lineAt = makeLineCounter(scannable)
  for (const spec of G7_MULTILINE_RULES) {
    spec.re.lastIndex = 0
    let m
    while ((m = spec.re.exec(scannable)) !== null) {
      failures.push({
        file: norm,
        line: lineAt(m.index),
        rule: spec.rule,
        detail: spec.detail(m[0]),
      })
    }
  }

  if (G7_USER_FACING_AGENTS_MD_RE.test(norm)) {
    G7_AGENTS_MD_RULE.re.lastIndex = 0
    let m
    while ((m = G7_AGENTS_MD_RULE.re.exec(scannable)) !== null) {
      const prefix = scannable.slice(Math.max(0, m.index - 40), m.index)
      if (!/^(?:gate|proxy)\//i.test(m[0]) && USER_REPO_AGENTS_MD_PREFIX_RE.test(prefix)) {
        continue
      }
      failures.push({
        file: norm,
        line: lineAt(m.index),
        rule: G7_AGENTS_MD_RULE.rule,
        detail: G7_AGENTS_MD_RULE.detail(m[0]),
      })
    }
  }

  return failures
}

export function scanG8Links(root, relPath, text) {
  const norm = toPosix(relPath)
  if (!isG8Target(norm) && !G8_BACKTICK_FILES.has(norm)) return []
  const failures = []
  const fileDir = path.dirname(path.join(root, norm))
  const lines = stripFencedCodeBlocks(text.split(/\r?\n/))

  if (isG8Target(norm)) {
    for (const { lineNum, text: line } of lines) {
      const proseLine = line.replace(INLINE_CODE_RE, (span) => " ".repeat(span.length))
      MD_LINK_RE.lastIndex = 0
      let m
      while ((m = MD_LINK_RE.exec(proseLine)) !== null) {
        let rawTarget = m[1].trim()
        if (rawTarget.startsWith("<")) {
          const closeIdx = rawTarget.indexOf(">")
          if (closeIdx > 1) {
            rawTarget = rawTarget.slice(1, closeIdx).trim()
          }
        } else {
          // Drop optional markdown link title after whitespace.
          const spaceIdx = rawTarget.search(/\s/)
          if (spaceIdx > 0) rawTarget = rawTarget.slice(0, spaceIdx)
        }
        if (
          rawTarget.length === 0 ||
          rawTarget.startsWith("http://") ||
          rawTarget.startsWith("https://") ||
          rawTarget.startsWith("mailto:") ||
          rawTarget.startsWith("#")
        ) {
          continue
        }
        const relTarget = rawTarget.split("#", 1)[0].split("?", 1)[0]
        if (relTarget.length === 0) continue
        const resolved = path.resolve(fileDir, relTarget)
        if (!fs.existsSync(resolved)) {
          failures.push({
            file: norm,
            line: lineNum,
            rule: "broken-relative-link",
            detail: `relative link target \`${rawTarget}\` does not exist`,
          })
        }
      }
    }
  }

  if (G8_BACKTICK_FILES.has(norm)) {
    const topDir = norm.split("/", 1)[0]
    for (const { lineNum, text: line } of lines) {
      BACKTICK_LOCAL_PATH_RE.lastIndex = 0
      let m
      while ((m = BACKTICK_LOCAL_PATH_RE.exec(line)) !== null) {
        const candidate = m[1]
        const checks = [
          path.resolve(fileDir, candidate),
        ]
        if (!candidate.startsWith("../")) {
          checks.push(path.join(root, candidate))
          if (topDir === "gate" || topDir === "proxy") {
            checks.push(path.join(root, topDir, candidate))
          }
        }
        if (!checks.some((c) => fs.existsSync(c))) {
          failures.push({
            file: norm,
            line: lineNum,
            rule: "broken-backtick-path",
            detail: `referenced local path \`${candidate}\` does not exist`,
          })
        }
      }
    }
  }

  return failures
}

export function runDocsHygieneCheck({ root = defaultRepoRoot } = {}) {
  const start = performance.now()
  const files = listFiles(root)
  const failures = []
  let g7Checked = 0
  let g8Checked = 0

  for (const rel of files) {
    const checkG7 = isG7Target(rel)
    const checkG8 = isG8Target(rel) || G8_BACKTICK_FILES.has(rel)
    if (!checkG7 && !checkG8) continue
    const text = fs.readFileSync(path.join(root, rel), "utf8")
    if (checkG7) {
      g7Checked++
      failures.push(...scanG7(rel, text))
    }
    if (checkG8) {
      g8Checked++
      failures.push(...scanG8Links(root, rel, text))
    }
  }

  failures.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.rule.localeCompare(b.rule))
  return {
    failures,
    g7Checked,
    g8Checked,
    elapsedMs: Math.round(performance.now() - start),
  }
}

function main() {
  const args = process.argv.slice(2)
  let root = defaultRepoRoot
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--root" && args[i + 1]) {
      root = path.resolve(args[++i])
    } else if (args[i] === "--help" || args[i] === "-h") {
      console.log("usage: node scripts/check-docs-hygiene.mjs [--root <dir>]")
      process.exit(0)
    } else {
      console.error(`unknown argument: ${args[i]}`)
      process.exit(2)
    }
  }

  const result = runDocsHygieneCheck({ root })
  if (result.failures.length > 0) {
    for (const f of result.failures) {
      console.error(`${f.file}:${f.line} [${f.rule}] ${f.detail}`)
    }
    console.error(
      `\ncheck-docs-hygiene failed with ${result.failures.length} error(s) (g7=${result.g7Checked} files, g8=${result.g8Checked} files, ${result.elapsedMs}ms)`,
    )
    process.exit(1)
  }

  console.log(
    `check-docs-hygiene passed (g7=${result.g7Checked} files, g8=${result.g8Checked} files, ${result.elapsedMs}ms)`,
  )
}

if (path.resolve(process.argv[1] ?? "") === fileURLToPath(import.meta.url)) {
  main()
}
