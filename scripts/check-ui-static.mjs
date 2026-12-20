#!/usr/bin/env node
// Static UI/CSS guard shared by gate (`bun run check`), proxy (`make check`),
// and site (`bun run build:docs`).
// Zero external dependencies; exits non-zero with exact file:line diagnostics.

import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const args = process.argv.slice(2)
const surfaceIdx = args.indexOf("--surface")
const surface = surfaceIdx >= 0 ? args[surfaceIdx + 1] : "all"

const failures = []
const fail = (file, line, rule, detail) => {
  failures.push(`${path.relative(repoRoot, file)}:${line} [${rule}] ${detail}`)
}

const read = (rel) => {
  const full = path.join(repoRoot, rel)
  return { full, text: fs.readFileSync(full, "utf8") }
}

// 1. Validate docs/design/tokens.json exists and parses cleanly.
const tokensFile = read("docs/design/tokens.json")
const tokens = JSON.parse(tokensFile.text)
for (const group of ["light", "dark", "z"]) {
  if (!tokens[group] || typeof tokens[group] !== "object") {
    fail(tokensFile.full, 1, "tokens-schema", `missing "${group}" object in docs/design/tokens.json`)
  }
}

/**
 * Strip CSS block comments while preserving line numbers (newlines inside
 * multi-line comments remain newlines).
 */
function stripCssComments(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "))
}

/**
 * Extract `--var: value;` declarations from a CSS block body.
 */
function parseVars(block) {
  const map = new Map()
  const re = /(--[a-z0-9-]+)\s*:\s*([^;]+);/gi
  let m
  while ((m = re.exec(block)) !== null) {
    map.set(m[1], m[2].trim())
  }
  return map
}

/**
 * Check shared token parity for an app stylesheet (gate or proxy) that has one
 * un-nested light `:root` block and one `@media (prefers-color-scheme: dark)`
 * `:root` block.
 */
function checkAppTokens(rel, varMap) {
  const { full, text } = read(rel)
  const clean = stripCssComments(text)
  const lines = clean.split("\n")

  // Track brace depth & enclosing @media to locate un-nested :root and dark :root.
  const lightRoots = []
  const darkRoots = []
  let depth = 0
  let inDarkMedia = false
  let darkMediaDepth = -1

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (/@media[^{]*prefers-color-scheme\s*:\s*dark/i.test(line)) {
      inDarkMedia = true
      darkMediaDepth = depth
    }
    if (/^\s*:root\s*\{/.test(line)) {
      if (depth === 0) lightRoots.push(i)
      else if (inDarkMedia && depth === darkMediaDepth + 1) darkRoots.push(i)
    }
    for (const ch of line) {
      if (ch === "{") depth++
      else if (ch === "}") {
        depth--
        if (inDarkMedia && depth <= darkMediaDepth) {
          inDarkMedia = false
          darkMediaDepth = -1
        }
      }
    }
  }

  if (lightRoots.length !== 1) {
    fail(full, (lightRoots[1] ?? 0) + 1, "single-theme-root", `expected exactly 1 top-level light :root block, found ${lightRoots.length}`)
  }
  if (darkRoots.length !== 1) {
    fail(full, (darkRoots[1] ?? 0) + 1, "single-theme-root", `expected exactly 1 prefers-color-scheme: dark :root block, found ${darkRoots.length}`)
  }

  const readBlockFrom = (startLine) => {
    let body = ""
    let bDepth = 0
    for (let i = startLine; i < lines.length; i++) {
      body += lines[i] + "\n"
      for (const ch of lines[i]) {
        if (ch === "{") bDepth++
        else if (ch === "}") bDepth--
      }
      if (bDepth === 0) break
    }
    return body
  }

  if (lightRoots.length === 1) {
    const lightVars = parseVars(readBlockFrom(lightRoots[0]))
    for (const [tokenKey, cssVar] of Object.entries(varMap.light)) {
      const want = String(tokens.light[tokenKey])
      const got = lightVars.get(cssVar)
      if (got !== want) {
        fail(full, lightRoots[0] + 1, "token-parity", `light ${cssVar} is ${got ?? "(missing)"}, want ${want} from docs/design/tokens.json`)
      }
    }
    for (const [tokenKey, cssVar] of Object.entries(varMap.z)) {
      const want = String(tokens.z[tokenKey])
      const got = lightVars.get(cssVar)
      if (got !== want) {
        fail(full, lightRoots[0] + 1, "token-parity", `z-index ${cssVar} is ${got ?? "(missing)"}, want ${want} from docs/design/tokens.json`)
      }
    }
  }

  if (darkRoots.length === 1) {
    const darkVars = parseVars(readBlockFrom(darkRoots[0]))
    for (const [tokenKey, cssVar] of Object.entries(varMap.dark)) {
      const want = String(tokens.dark[tokenKey])
      const got = darkVars.get(cssVar)
      if (got !== want) {
        fail(full, darkRoots[0] + 1, "token-parity", `dark ${cssVar} is ${got ?? "(missing)"}, want ${want} from docs/design/tokens.json`)
      }
    }
  }
}

function checkCss(rel, { checkRawColorsAfterBase = false } = {}) {
  const { full, text } = read(rel)
  const rawLines = text.split("\n")
  const cleanLines = stripCssComments(text).split("\n")
  let pastBase = false

  for (let i = 0; i < cleanLines.length; i++) {
    if (/\/\*\s*2\.\s*Base\b/i.test(rawLines[i])) pastBase = true
    const line = cleanLines[i]

    // No `transition: all`
    if (/\btransition\s*:\s*all\b/i.test(line)) {
      fail(full, i + 1, "no-transition-all", "list animated CSS properties explicitly instead of `transition: all`")
    }

    // No `100vh` (use `100dvh` for mobile Safari/Chrome dynamic toolbars)
    if (/\b100vh\b/i.test(line)) {
      fail(full, i + 1, "no-100vh", "use `100dvh` instead of `100vh`")
    }

    // No `backdrop-filter: blur(...)`
    if (/\bbackdrop-filter\s*:[^;]*\bblur\s*\(/i.test(line)) {
      fail(full, i + 1, "no-backdrop-blur", "avoid `backdrop-filter: blur(...)`; use opaque surface or `--scrim`")
    }

    // Hard ban: one-sided thick colored accent border (`border-{top,left,right,bottom}: [2-9]px solid <color>`)
    // Excludes transparent tab underlines, currentColor CSS chevrons, and neutral `--border` indentation rules.
    const oneSided = line.match(/\bborder-(top|left|right|bottom)\s*:\s*([2-9]|\d{2,})px\s+solid\s+([^;]+)/i)
    if (oneSided) {
      const val = oneSided[3].trim()
      const allowed =
        /^transparent\b/i.test(val) ||
        /^currentColor\b/i.test(val) ||
        /^var\(--border\)$/i.test(val)
      if (!allowed) {
        fail(
          full,
          i + 1,
          "no-colored-card-edge",
          `banned one-sided thick colored accent border (\`${oneSided[0].trim()}\`); use a uniform 1px border, subtle tint, or inline badge`,
        )
      }
    }

    // No raw color literals outside token definitions (after `/* 2. Base */`).
    if (checkRawColorsAfterBase && pastBase) {
      // Ignore HTML/attribute ID selectors like `#foo` by only checking after `:`.
      const colonIdx = line.indexOf(":")
      if (colonIdx >= 0) {
        const decl = line.slice(colonIdx + 1)
        const rawHex = decl.match(/#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})\b/i)
        const rawFn = decl.match(/\b(?:rgba?|hsla?|oklch|oklab)\s*\(/i)
        if (rawHex || rawFn) {
          fail(
            full,
            i + 1,
            "no-raw-color-outside-root",
            `raw color literal \`${(rawHex ?? rawFn)[0]}\` outside :root; define and reference a CSS custom property`,
          )
        }
      }
    }
  }
}

function checkMarkup(rel) {
  const { full, text } = read(rel)
  const lines = text.split("\n")
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (/user-scalable\s*=\s*no|maximum-scale\s*=\s*1(\.0)?\b/i.test(line)) {
      fail(full, i + 1, "no-zoom-lock", "never disable pinch-zoom in viewport meta")
    }
    if (rel.endsWith(".html") && /\sstyle\s*=\s*["']/i.test(line)) {
      fail(full, i + 1, "no-inline-style", "inline style attributes are blocked by CSP; use CSS classes")
    }
    if (rel.endsWith(".tsx") && /\sstyle=\{\{/.test(line)) {
      fail(full, i + 1, "no-inline-style", "inline JSX style objects are blocked by CSP; use CSS classes")
    }
  }
}

function walkTsx(relDir) {
  const root = path.join(repoRoot, relDir)
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const rel = path.join(relDir, entry.name)
    if (entry.isDirectory()) walkTsx(rel)
    else if (entry.name.endsWith(".tsx") && !entry.name.endsWith(".test.tsx")) checkMarkup(rel)
  }
}

const sharedZ = {
  sticky: "--z-sticky",
  popover: "--z-popover",
  topEdge: "--z-top-edge",
  fab: "--z-fab",
  view: "--z-view",
  skip: "--z-skip",
}

if (surface === "all" || surface === "gate") {
  checkCss("gate/apps/web/src/styles.css", { checkRawColorsAfterBase: true })
  checkAppTokens("gate/apps/web/src/styles.css", {
    light: {
      accent: "--accent",
      accentHover: "--accent-hover",
      allowSolid: "--allow-solid",
      allowFg: "--allow-fg",
      allowBorder: "--allow-border",
      askFg: "--ask-fg",
      askBorder: "--ask-border",
      denySolid: "--deny-solid",
      denyFg: "--deny-fg",
      denyBorder: "--deny-border",
      controlBorder: "--control-border",
      scrim: "--scrim",
    },
    dark: {
      accent: "--accent",
      accentHover: "--accent-hover",
      allowSolid: "--allow-solid",
      allowFg: "--allow-fg",
      allowBorder: "--allow-border",
      askFg: "--ask-fg",
      askBorder: "--ask-border",
      denySolid: "--deny-solid",
      denyFg: "--deny-fg",
      denyBorder: "--deny-border",
      controlBorder: "--control-border",
      scrim: "--scrim",
    },
    z: sharedZ,
  })
  walkTsx("gate/apps/web/src")
}

if (surface === "all" || surface === "proxy") {
  checkCss("proxy/internal/admin/assets/style.css", { checkRawColorsAfterBase: true })
  checkAppTokens("proxy/internal/admin/assets/style.css", {
    light: {
      accent: "--accent",
      accentHover: "--accent-hover",
      allowSolid: "--allow-solid",
      allowFg: "--allow-fg",
      allowBorder: "--allow-border",
      askFg: "--warn-fg",
      askBorder: "--warn-border",
      denySolid: "--destructive",
      denyFg: "--destructive-text",
      denyBorder: "--danger-border",
      controlBorder: "--control-border",
      scrim: "--scrim",
    },
    dark: {
      accent: "--accent",
      accentHover: "--accent-hover",
      allowSolid: "--allow-solid",
      allowFg: "--allow-fg",
      allowBorder: "--allow-border",
      askFg: "--warn-fg",
      askBorder: "--warn-border",
      denySolid: "--destructive",
      denyFg: "--destructive-text",
      denyBorder: "--danger-border",
      controlBorder: "--control-border",
      scrim: "--scrim",
    },
    z: sharedZ,
  })
  checkMarkup("proxy/internal/admin/assets/index.html")
}

if (surface === "all" || surface === "site") {
  checkCss("site/src/styles/custom.css")
  const siteCss = read("site/src/styles/custom.css")
  const siteClean = stripCssComments(siteCss.text)
  const siteVars = parseVars(siteClean)
  if (siteVars.get("--sl-color-accent") !== tokens.light.accent) {
    fail(siteCss.full, 1, "token-parity", `--sl-color-accent must match tokens.json light.accent (${tokens.light.accent})`)
  }
  if (!siteClean.includes(tokens.dark.accent)) {
    fail(siteCss.full, 1, "token-parity", `site custom.css must reference tokens.json dark.accent (${tokens.dark.accent})`)
  }
}

if (failures.length > 0) {
  console.error(`check-ui-static (${surface}) failed with ${failures.length} issue(s):\n` + failures.join("\n"))
  process.exit(1)
}
