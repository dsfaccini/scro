#!/usr/bin/env node
// Zero-dependency static CSS, HTML, token-parity and detachment checker for
// the detached R21 browser preview (`proxy/e2e/browser/r21-preview/`).
// Safe to run as a single-file check on any machine with Node 24+.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const previewDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(previewDir, "../../../..");

const failures = [];
const fail = (file, line, rule, detail) => {
  failures.push(`${path.relative(repoRoot, file)}:${line} [${rule}] ${detail}`);
};

const read = (absPath) => ({ full: absPath, text: fs.readFileSync(absPath, "utf8") });

function stripCssComments(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
}

function parseVars(block) {
  const map = new Map();
  const re = /(--[a-z0-9-]+)\s*:\s*([^;]+);/gi;
  let m;
  while ((m = re.exec(block)) !== null) {
    map.set(m[1], m[2].trim());
  }
  return map;
}

// 1. Validate token parity against docs/design/tokens.json.
const tokens = JSON.parse(read(path.join(repoRoot, "docs/design/tokens.json")).text);
const cssFile = read(path.join(previewDir, "preview.css"));
const rawCssLines = cssFile.text.split("\n");
const cleanCss = stripCssComments(cssFile.text);
const cleanCssLines = cleanCss.split("\n");

const lightRoots = [];
const darkRoots = [];
let depth = 0;
let inDarkMedia = false;
let darkMediaDepth = -1;

for (let i = 0; i < cleanCssLines.length; i++) {
  const line = cleanCssLines[i];
  if (/@media[^{]*prefers-color-scheme\s*:\s*dark/i.test(line)) {
    inDarkMedia = true;
    darkMediaDepth = depth;
  }
  if (/^\s*:root\s*\{/.test(line)) {
    if (depth === 0) lightRoots.push(i);
    else if (inDarkMedia && depth === darkMediaDepth + 1) darkRoots.push(i);
  }
  for (const ch of line) {
    if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (inDarkMedia && depth <= darkMediaDepth) {
        inDarkMedia = false;
        darkMediaDepth = -1;
      }
    }
  }
}

if (lightRoots.length !== 1) {
  fail(cssFile.full, (lightRoots[1] ?? 0) + 1, "single-theme-root", `expected 1 light :root block, found ${lightRoots.length}`);
}
if (darkRoots.length !== 1) {
  fail(cssFile.full, (darkRoots[1] ?? 0) + 1, "single-theme-root", `expected 1 dark :root block, found ${darkRoots.length}`);
}

const readBlockFrom = (startLine) => {
  let body = "";
  let bDepth = 0;
  for (let i = startLine; i < cleanCssLines.length; i++) {
    body += cleanCssLines[i] + "\n";
    for (const ch of cleanCssLines[i]) {
      if (ch === "{") bDepth++;
      else if (ch === "}") bDepth--;
    }
    if (bDepth === 0) break;
  }
  return body;
};

const tokenMap = {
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
};

const zMap = {
  sticky: "--z-sticky",
  popover: "--z-popover",
  topEdge: "--z-top-edge",
  fab: "--z-fab",
  view: "--z-view",
  skip: "--z-skip",
};

if (lightRoots.length === 1) {
  const lightVars = parseVars(readBlockFrom(lightRoots[0]));
  for (const [k, cssVar] of Object.entries(tokenMap)) {
    const want = String(tokens.light[k]);
    const got = lightVars.get(cssVar);
    if (got !== want) {
      fail(cssFile.full, lightRoots[0] + 1, "token-parity", `light ${cssVar} is ${got ?? "(missing)"}, want ${want}`);
    }
  }
  for (const [k, cssVar] of Object.entries(zMap)) {
    const want = String(tokens.z[k]);
    const got = lightVars.get(cssVar);
    if (got !== want) {
      fail(cssFile.full, lightRoots[0] + 1, "token-parity", `z-index ${cssVar} is ${got ?? "(missing)"}, want ${want}`);
    }
  }
}

if (darkRoots.length === 1) {
  const darkVars = parseVars(readBlockFrom(darkRoots[0]));
  for (const [k, cssVar] of Object.entries(tokenMap)) {
    const want = String(tokens.dark[k]);
    const got = darkVars.get(cssVar);
    if (got !== want) {
      fail(cssFile.full, darkRoots[0] + 1, "token-parity", `dark ${cssVar} is ${got ?? "(missing)"}, want ${want}`);
    }
  }
}

// 2. Enforce design-system CSS rules.
let pastBase = false;
for (let i = 0; i < cleanCssLines.length; i++) {
  if (/\/\*\s*2\.\s*Base\b/i.test(rawCssLines[i])) pastBase = true;
  const line = cleanCssLines[i];
  if (/\btransition\s*:\s*all\b/i.test(line)) {
    fail(cssFile.full, i + 1, "no-transition-all", "list animated CSS properties explicitly");
  }
  if (/\b100vh\b/i.test(line)) {
    fail(cssFile.full, i + 1, "no-100vh", "use 100dvh instead of 100vh");
  }
  if (/\bbackdrop-filter\s*:[^;]*\bblur\s*\(/i.test(line)) {
    fail(cssFile.full, i + 1, "no-backdrop-blur", "use --scrim instead of backdrop-filter: blur(...)");
  }
  const oneSided = line.match(/\bborder-(top|left|right|bottom)\s*:\s*([2-9]|\d{2,})px\s+solid\s+([^;]+)/i);
  if (oneSided) {
    const val = oneSided[3].trim();
    const allowed = /^transparent\b/i.test(val) || /^currentColor\b/i.test(val) || /^var\(--border\)$/i.test(val);
    if (!allowed) {
      fail(cssFile.full, i + 1, "no-colored-card-edge", `banned one-sided thick colored border (${oneSided[0].trim()})`);
    }
  }
  if (pastBase) {
    const colonIdx = line.indexOf(":");
    if (colonIdx >= 0) {
      const decl = line.slice(colonIdx + 1);
      const rawHex = decl.match(/#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})\b/i);
      const rawFn = decl.match(/\b(?:rgba?|hsla?|oklch|oklab)\s*\(/i);
      if (rawHex || rawFn) {
        fail(cssFile.full, i + 1, "no-raw-color-outside-root", `raw color ${(rawHex ?? rawFn)[0]} outside :root`);
      }
    }
  }
}

// 3. Enforce HTML CSP & viewport rules.
const htmlFile = read(path.join(previewDir, "index.html"));
const htmlLines = htmlFile.text.split("\n");
for (let i = 0; i < htmlLines.length; i++) {
  const line = htmlLines[i];
  if (/user-scalable\s*=\s*no|maximum-scale\s*=\s*1(\.0)?\b/i.test(line)) {
    fail(htmlFile.full, i + 1, "no-zoom-lock", "never disable pinch-zoom in viewport meta");
  }
  if (/\sstyle\s*=\s*["']/i.test(line)) {
    fail(htmlFile.full, i + 1, "no-inline-style", "inline style attributes are blocked by CSP");
  }
  if (/<script\b(?![^>]*\bsrc=)/i.test(line)) {
    fail(htmlFile.full, i + 1, "no-inline-script", "inline scripts are blocked by CSP");
  }
}

// 4. Enforce strict detachment on preview runtime modules (zero live routes,
// cookies, WebAuthn, IndexedDB, WebCrypto, storage, real navigation, innerHTML,
// or imports from shipped Vault/Gate assets).
const runtimeFiles = ["flows.mjs", "fixtures.mjs", "views.mjs", "preview-app.mjs", "index.html"];
const forbiddenPatterns = [
  { re: /\bfetch\s*\(/, rule: "no-live-network", msg: "detached preview must not call fetch()" },
  { re: /\b(?:XMLHttpRequest|WebSocket|EventSource)\b/, rule: "no-live-network", msg: "detached preview must not open network transports" },
  { re: /\bnavigator\.credentials\b/, rule: "no-webauthn", msg: "detached preview must not call WebAuthn" },
  { re: /\bdocument\.cookie\b/, rule: "no-cookies", msg: "detached preview must not touch cookies" },
  { re: /\b(?:indexedDB|localStorage|sessionStorage)\b/, rule: "no-browser-storage", msg: "detached preview must not touch persistent storage" },
  { re: /\bcrypto\.subtle\b/, rule: "no-webcrypto", msg: "detached preview must not generate or sign keys" },
  { re: /\blocation\.(?:assign|replace|href\s*=)/, rule: "no-real-navigation", msg: "detached preview must not perform real navigation" },
  { re: /\.(?:innerHTML|outerHTML|insertAdjacentHTML)\b/, rule: "no-raw-html", msg: "use safe DOM APIs (createElement/textContent) only" },
  { re: /internal\/admin\/assets|gate\/apps\/web\/src/, rule: "no-shipped-imports", msg: "keep detached preview decoupled from shipped entry points" },
];

for (const name of runtimeFiles) {
  const f = read(path.join(previewDir, name));
  const lines = f.text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^\s*\/\//.test(line)) continue;
    for (const { re, rule, msg } of forbiddenPatterns) {
      if (re.test(line)) {
        fail(f.full, i + 1, rule, msg);
      }
    }
  }
}

if (failures.length > 0) {
  console.error(`check-preview-static failed with ${failures.length} issue(s):\n` + failures.join("\n"));
  process.exit(1);
}

console.log(`check-preview-static: OK (${runtimeFiles.length} runtime files + preview.css checked against docs/design/tokens.json)`);
