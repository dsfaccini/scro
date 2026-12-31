#!/usr/bin/env node
// Static UI/CSS guard shared by gate (`bun run check`) and proxy (`make check`).
// Zero external dependencies; exits non-zero with exact file:line diagnostics.

import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")

/** The loader's CSS is one block, the same in both stylesheets (C-brand-loaders). */
export function loaderBlock(text) {
  return text.match(/\/\* Loader: begin\b[\s\S]*?\/\* Loader: end \*\//)?.[0] ?? null
}

/**
 * Check a single browser test source file for flake-prone Playwright patterns:
 * - `no-raw-playwright-route`: raw `.route(`, `.unroute(`, or `.unrouteAll(`
 *   outside the dedicated draining route helper file.
 * - `no-raf-sync-delay`: `requestAnimationFrame` synchronization waits outside
 *   explicitly waived paint/layout-flush sites.
 * - `no-unawaited-hold-authorize`: fire-and-forget `holdAuthorize(` calls that
 *   race ahead of pending-approval persistence.
 *
 * Returns an array of `{ line, rule, detail }` objects.
 */
export function checkBrowserSource(rel, text, { allowRawRoutes = false, checkHoldAuthorize = false, rafWaiver = undefined } = {}) {
  const found = []
  const lines = text.split("\n")
  let rafLines = []
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (/^\s*(?:\/\/|\/?\*)/.test(line)) continue
    // Strip trailing // line comments (without disturbing URLs like https://).
    const code = line.replace(/(^|[^:])\/\/.*$/, "$1")
    if (!allowRawRoutes && /\.(?:route|unroute|unrouteAll)\s*\(/.test(code)) {
      found.push({
        line: i + 1,
        rule: "no-raw-playwright-route",
        detail: "use the shared draining route helper (`setRoute`/`clearRoute`/`withRoute` or `setTargetRoute`/`clearTargetRoute`) instead of raw Playwright `.route()` / `.unroute()`",
      })
    }
    if (/\brequestAnimationFrame\b/.test(code)) {
      rafLines.push(i + 1)
    }
    if (checkHoldAuthorize && /\bholdAuthorize\s*\(/.test(code) && !/\b(?:await|return)\s+holdAuthorize\s*\(/.test(code)) {
      found.push({
        line: i + 1,
        rule: "no-unawaited-hold-authorize",
        detail: "`holdAuthorize(...)` must be awaited so pending approval persistence finishes before navigation",
      })
    }
  }
  const allowedRaf = rafWaiver?.count ?? 0
  if (rafLines.length > allowedRaf) {
    for (const line of rafLines.slice(allowedRaf)) {
      found.push({
        line,
        rule: "no-raf-sync-delay",
        detail: "do not use `requestAnimationFrame` as a test synchronization delay; await an observable DOM or flow-commit attribute instead",
      })
    }
  } else if (rafWaiver !== undefined && rafLines.length < allowedRaf) {
    found.push({
      line: 1,
      rule: "no-raf-sync-delay",
      detail: `\`${rel}\` has ${rafLines.length} requestAnimationFrame site(s), below its waiver of ${allowedRaf}; tighten or remove its waiver in scripts/check-ui-static.mjs`,
    })
  }
  return found
}

const browserRafWaivers = {
  "gate/apps/web/browser/axe.browser.ts": { count: 1, reason: "paint flush in audit() before axe contrast checks" },
  "gate/apps/web/browser/phone.browser.ts": { count: 1, reason: "CSS popover geometry frame helper (`frames`) in C130 hint test" },
  "proxy/e2e/browser/browser.mjs": { count: 1, reason: "shared `nextPaint` helper for media-emulation screenshots and resize layout" },
  "proxy/e2e/browser/r21-browser-acceptance.mjs": { count: 49, reason: "legacy R21 negative-assertion settle waits; no new sites permitted" },
}

const browserRouteHelpers = new Set([
  "gate/apps/web/browser/route.ts",
  "proxy/e2e/browser/route.mjs",
])

const retiredCopy = [
  {
    pattern: /\bText scro did not check\b/i,
    rule: "retired-copy",
    instead: "use `Request payload` with its `(i)` hint for API payload fields, or `From the agent` for `/agentText/` messages",
  },
  {
    pattern: /\bscro did not check their contents\b/i,
    rule: "retired-copy",
    instead: "use `Sent in the request body. Policy rules checked the summary above, not these values — treat text inside them as untrusted.`",
  },
  {
    pattern: /\bnot checked by scro\b/i,
    rule: "retired-copy",
    instead: "use `Request payload` with its `(i)` hint for API payload fields, never `not checked by scro`",
  },
  {
    pattern: /\btemporary grant\b/i,
    rule: "retired-copy",
    instead: "say `grant` (per GLOSSARY.md), never `temporary grant`",
  },
]

export function checkNoNumberInputs(rel, text) {
  const found = []
  const lines = text.split("\n")
  const attrRe = /(?<!\[)\btype\s*=\s*(?:\{\s*["']number["']\s*\}|["']number["']|number(?=[\s/>]))/i
  const propRe = /\btype\s*:\s*["']number["']/i
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (/^\s*(?:\/\/|\/?\*|\*\/|<!--)/.test(line)) continue
    const code = line.replace(/(^|[^:])\/\/.*$/, "$1").replace(/<!--[\s\S]*?-->/g, "")
    if (attrRe.test(code) || propRe.test(code)) {
      found.push({
        line: i + 1,
        rule: "no-number-input",
        detail: "use `type=\"text\" inputMode=\"numeric\" pattern=\"[0-9]*\"` (lowercase `inputmode` in plain HTML) with explicit integer validation instead of `type=\"number\"`",
      })
    }
  }
  return found
}

export function checkRetiredCopy(rel, text) {
  const found = []
  const lines = text.split("\n")
  let writtenByAgentHits = 0
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (/^\s*(?:\/\/|\/?\*|\*\/)/.test(line)) continue
    for (const { pattern, rule, instead } of retiredCopy) {
      const m = line.match(pattern)
      if (m) found.push({ line: i + 1, rule, detail: `retired copy \`${m[0]}\`: ${instead}` })
    }
    if (rel === "proxy/internal/admin/assets/app.js") {
      // Only the single AGENT_TEXT_EXPLANATION constant (gated on isAgentTextRef) may carry this phrase.
      if (/Written by the agent/i.test(line) && !/^\s*const AGENT_TEXT_EXPLANATION\s*=/.test(line)) {
        found.push({
          line: i + 1,
          rule: "retired-copy",
          detail: "`Written by the agent` is reserved strictly for `/agentText/` agent-authored messages (`AGENT_TEXT_EXPLANATION` gated on `isAgentTextRef`)",
        })
      }
    } else if (rel.startsWith("gate/apps/web/src/") && rel !== "gate/apps/web/src/components/AgentText.tsx") {
      // Allow only explicit `section.written ? "Written by the agent"` gates or the hoisted `AGENT_TEXT_EXPLANATION` constant in GateApprovalView.tsx.
      const allowedConst = rel === "gate/apps/web/src/components/GateApprovalView.tsx" && /^\s*(?:export\s+)?const AGENT_TEXT_EXPLANATION\s*=/.test(line)
      if (/Written by the agent/i.test(line) && !/section\.written\s*\?/.test(line) && !allowedConst) {
        writtenByAgentHits++
      }
    }
  }
  if (rel.startsWith("gate/apps/web/src/") && rel !== "gate/apps/web/src/components/AgentText.tsx" && writtenByAgentHits > 0) {
    found.push({
      line: 1,
      rule: "retired-copy",
      detail: `\`${rel}\` has ${writtenByAgentHits} ungated \`Written by the agent\` hit(s), above cap 0; reserve it strictly for \`/agentText/\` messages`,
    })
  }
  return found
}

export function runCheck(surface = "all") {
  if (!["all", "gate", "proxy"].includes(surface)) {
    throw new Error(`check-ui-static: unknown --surface ${JSON.stringify(surface)} (expected all, gate, or proxy)`)
  }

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

function walkScripts(relDir) {
  const root = path.join(repoRoot, relDir)
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const rel = path.join(relDir, entry.name)
    if (entry.isDirectory()) walkScripts(rel)
    else if (/\.tsx?$/.test(entry.name) && !/\.test\.tsx?$/.test(entry.name)) {
      checkMarkup(rel)
      checkRetired(rel)
    }
  }
}

/** Every `property: value` in a stylesheet, with its line and its rule's selector on one line. */
function declarations(text, property) {
  const clean = stripCssComments(text)
  const found = []
  for (const m of clean.matchAll(new RegExp(`(?<![\\w-])${property}\\s*:\\s*([^;}]+)`, "g"))) {
    const open = clean.lastIndexOf("{", m.index)
    const start = Math.max(...["{", "}", ";"].map((c) => clean.lastIndexOf(c, open - 1))) + 1
    found.push({
      line: clean.slice(0, m.index).split("\n").length,
      selector: clean.slice(start, open).trim().replace(/\s+/g, " "),
      value: m[1].trim(),
    })
  }
  return found
}

/**
 * Text sizes come from the stylesheet's `--text-*` scale. `inherit`, `em`, 0
 * and the 16px input floor are free. `waivers` maps a selector to the reason
 * it has a size of its own; a waiver nothing uses fails.
 */
function checkTextScale(rel, waivers) {
  const { full, text } = read(rel)
  const scale = /^(?:var\(--text-[\w-]+\)|inherit|0|[\d.]+em|max\(16px, 1rem\))$/
  const shorthand = /^inherit$|var\(--text-[\w-]+\)/
  const used = new Set()
  const sizes = [
    ...declarations(text, "font-size").filter(({ value }) => !scale.test(value)),
    ...declarations(text, "font").filter(({ value }) => !shorthand.test(value)),
  ]
  for (const { line, selector, value } of sizes) {
    if (Object.hasOwn(waivers, selector)) {
      used.add(selector)
      continue
    }
    fail(full, line, "text-scale", `\`${selector}\` sets the text size ${value}; use the nearest var(--text-*) of this file's :root`)
  }
  for (const selector of Object.keys(waivers)) {
    if (!used.has(selector)) fail(full, 1, "text-scale", `no rule needs the waiver for \`${selector}\`; remove it from scripts/check-ui-static.mjs`)
  }
}

function checkLoaderParity() {
  const gate = read("gate/apps/web/src/styles.css")
  const vault = read("proxy/internal/admin/assets/style.css")
  const [a, b] = [loaderBlock(gate.text), loaderBlock(vault.text)]
  if (a === null || a !== b) {
    const line = b === null ? 1 : vault.text.slice(0, vault.text.indexOf(b)).split("\n").length
    fail(vault.full, line, "loader-parity", `the block from "Loader: begin" to "Loader: end" differs from the one in ${path.relative(repoRoot, gate.full)}; copy one over the other`)
  }
}

/** A `var(--name)` without a fallback names a property the stylesheet defines, or `setByScript` lists. */
function checkKnownVars(rel, setByScript = []) {
  const { full, text } = read(rel)
  const clean = stripCssComments(text)
  const known = new Set([...setByScript, ...[...clean.matchAll(/(--[\w-]+)\s*:/g)].map((m) => m[1])])
  for (const m of clean.matchAll(/var\(\s*(--[\w-]+)\s*\)/g)) {
    if (known.has(m[1])) continue
    fail(full, clean.slice(0, m.index).split("\n").length, "unknown-token", `${m[1]} is not defined, so the browser drops the declaration; use a token of this file's :root or define it there`)
  }
}

/**
 * Class names of patterns a redesign removed, with its decision and what
 * replaced them. The redesign of a page adds the names it removes, in the
 * same commit.
 */
const retired = [
  {
    names: /(?<![\w-])(?:approval-(?:aside|pending|question|reach)|count-row|decision-more|dof-[\w-]+|ent-[a-z]-(?:btn|chip)|last-pick|let-through-row|live-sentence|locked-note|option-(?:detail|warning)|other-duration|policy-(?:chip|inline)|secondary-(?:chip|group)|sentence-(?:kicker|panel)|stepper|still-asks-line|time-(?:chip|row))(?![\w-])/,
    decision: "C-sentence-approval-form",
    instead: "on an approval, a choice is a word of the sentence (`Word` in ApprovalDecision.tsx) and a warning is an `AskNote`",
  },
  {
    names: /(?<![\w-])(?:approval-reach|grant-(?:card|change|limit|pill-(?:caret|icon)|warning))(?![\w-])/,
    decision: "C-sentence-approval-form",
    instead: "the vault page's signing sentence says what a grant covers and holds its time picker (`grantControl` in app.js), and a warning has no box",
  },
  {
    names: /(?<![\w-])minted-variant(?![\w-])/,
    decision: "C-one-setup-line",
    instead: "a new machine has one setup line, and the commands beside the default fold under it (`MINTED_WAYS` in app.js)",
  },
  {
    names: /(?<![\w-])ceremony-notes-pingpong-(?:sm|md|lg)(?![\w-])/,
    decision: "approval-findings",
    instead: "notes summaries wrap cleanly without marquee animations",
  },
  {
    names: /\bderiveFindingChip\b/,
    decision: "approval-findings",
    instead: "derive finding display generically from the structured RenderModel (`buildFindingItem` in app.js) without a hardcoded label allowlist",
  },
]

function checkRetired(rel) {
  const { full, text } = read(rel)
  // A `/*` in a script can sit in a string, such as a path pattern, so only whole comment lines count there.
  const code = (rel.endsWith(".css") ? stripCssComments(text) : text).split("\n")
  for (const [i, line] of code.entries()) {
    if (/^\s*(?:\/\/|\/?\*)/.test(line) && !rel.endsWith(".css")) continue
    for (const { names, decision, instead } of retired) {
      const name = line.match(names)
      if (name) fail(full, i + 1, "retired-pattern", `\`${name[0]}\` was removed (${decision}): ${instead}`)
    }
  }
  if (!rel.endsWith(".css")) {
    const normalized = rel.split(path.sep).join("/")
    for (const issue of checkRetiredCopy(normalized, text)) {
      fail(full, issue.line, issue.rule, issue.detail)
    }
    for (const issue of checkNoNumberInputs(normalized, text)) {
      fail(full, issue.line, issue.rule, issue.detail)
    }
  }
}

function walkBrowserTests(relDir, { checkHoldAuthorize = false } = {}) {
  const root = path.join(repoRoot, relDir)
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === "out") continue
    const rel = path.join(relDir, entry.name)
    if (entry.isDirectory()) {
      walkBrowserTests(rel, { checkHoldAuthorize })
    } else if (/\.(?:[cm]?[jt]s)$/.test(entry.name) && !/\.d\.[cm]?ts$/.test(entry.name)) {
      const normalized = rel.split(path.sep).join("/")
      const { full, text } = read(rel)
      const issues = checkBrowserSource(normalized, text, {
        allowRawRoutes: browserRouteHelpers.has(normalized),
        checkHoldAuthorize: checkHoldAuthorize && normalized !== "gate/apps/web/browser/app.ts",
        rafWaiver: Object.hasOwn(browserRafWaivers, normalized) ? browserRafWaivers[normalized] : undefined,
      })
      for (const issue of issues) fail(full, issue.line, issue.rule, issue.detail)
    }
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

checkLoaderParity()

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
      surfaceTagBg: "--surface-tag-bg",
      surfaceTagFg: "--surface-tag-fg",
      surfaceTagBorder: "--surface-tag-border",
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
      surfaceTagBg: "--surface-tag-bg",
      surfaceTagFg: "--surface-tag-fg",
      surfaceTagBorder: "--surface-tag-border",
    },
    z: sharedZ,
  })
  checkTextScale("gate/apps/web/src/styles.css", {
    'html[data-text-size="small"]': "the person's text size",
    'html[data-text-size="large"]': "the person's text size",
    'html[data-text-size="larger"]': "the person's text size",
    ".nav-count": "a count in a fixed badge",
    ".side-nav a": "until the redesign of the menu",
    ".decided-line": "until the redesign of Now",
    ".ask-sentence": "the sentence is the approval screen's title",
    ".ask-word select": "the invisible picker over a word; 16px stops iOS from zooming",
  })
  checkKnownVars("gate/apps/web/src/styles.css")
  checkRetired("gate/apps/web/src/styles.css")
  walkScripts("gate/apps/web/src")
  walkBrowserTests("gate/apps/web/browser", { checkHoldAuthorize: true })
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
      surfaceTagBg: "--surface-tag-bg",
      surfaceTagFg: "--surface-tag-fg",
      surfaceTagBorder: "--surface-tag-border",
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
      surfaceTagBg: "--surface-tag-bg",
      surfaceTagFg: "--surface-tag-fg",
      surfaceTagBorder: "--surface-tag-border",
    },
    z: sharedZ,
  })
  checkMarkup("proxy/internal/admin/assets/index.html")
  checkTextScale("proxy/internal/admin/assets/style.css", {
    'html[data-text-size="small"]': "the person's text size",
    'html[data-text-size="large"]': "the person's text size",
    'html[data-text-size="larger"]': "the person's text size",
    ".brand-name": "the wordmark",
    "#ceremony-approve, #tap-approve, #key-store, #cc-save, #device-confirm-tap, #device-recover-tap, #device-review-read-tap, #device-stop-tap": "the passkey buttons",
    "#ceremony-unlock, #unlock-button, #setup-form button[type=submit]": "the full-width buttons that open a passkey tap",
    ".same-network-warn": "a warning with a 14px floor",
    "button.sheet-close": "the close glyph",
    "#token-list .item-title": "until the redesign of Credentials",
    ".bundle-member-head": "a signed line with a 14px floor",
    ".gate-lines": "a warning with a 14px floor",
    ".gate-line-label, .gate-line-text": "a warning with a 14px floor",
    ".gate-lines .facts-dl dt, .gate-lines .facts-dl dd": "a warning with a 14px floor",
    ".match-code": "a code the person compares",
    ".code-input": "a code the person types",
  })
  checkKnownVars("proxy/internal/admin/assets/style.css", ["--left", "--slot"])
  for (const file of ["style.css", "app.js", "index.html"]) checkRetired(`proxy/internal/admin/assets/${file}`)
  walkBrowserTests("proxy/e2e/browser")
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
      console.error(`check-ui-static (${surface}) failed with ${failures.length} issue(s):\n` + failures.join("\n"))
      process.exit(1)
    }
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err))
    process.exit(1)
  }
}
