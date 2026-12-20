#!/usr/bin/env node
// Detached Playwright + axe-core responsive & accessibility verification harness
// for the R21 browser preview (`proxy/e2e/browser/r21-preview/`).
//
// Intended to run on a Chromium-capable host where `proxy/e2e/browser/node_modules`
// has `playwright-core` and `axe-core` installed.
//
// Usage:
//   node proxy/e2e/browser/r21-preview/check-preview-browser.mjs [OUT_DIR]

import { createServer } from "node:http";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  checkActiveFocusNotObscured,
  checkInputFontSizes,
  checkNoHorizontalOverflow,
  checkNoNestedInteractive,
  checkThemeColorMatchesTopEdge,
  checkTouchTargets,
} from "../../../../scripts/browser-a11y-checks.mjs";
import { PREVIEW_SCENARIOS, SYNTHETIC_ENV } from "./fixtures.mjs";

const previewDir = path.dirname(fileURLToPath(import.meta.url));

const MIME = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
});

export const STRICT_CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "form-action 'none'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
].join("; ");

// Test-only same-origin script route for axe-core so the strict `script-src 'self'`
// CSP stays untouched and no inline script tag is ever injected.
export const TEST_AXE_PATH = "/__test_axe__.js";

const STATIC_FILES = new Set([
  "/index.html",
  "/preview.css",
  "/preview-app.mjs",
  "/views.mjs",
  "/flows.mjs",
  "/fixtures.mjs",
  "/favicon.svg",
]);

function readDefaultAxeSource() {
  return readFileSync(
    new URL("../node_modules/axe-core/axe.min.js", import.meta.url),
    "utf8",
  );
}

export function closeServer(server) {
  return new Promise((resolve) => {
    if (typeof server.closeAllConnections === "function") {
      server.closeAllConnections();
    }
    server.close(() => resolve());
  });
}

export function startStaticServer({ axeSource } = {}) {
  return new Promise((resolve, reject) => {
    const server = createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const reqPath = url.pathname === "/" ? "/index.html" : url.pathname;
      if (reqPath === TEST_AXE_PATH && typeof axeSource === "string") {
        res.writeHead(200, {
          "content-type": "text/javascript; charset=utf-8",
          "content-security-policy": STRICT_CSP,
          "cache-control": "no-store",
          "x-content-type-options": "nosniff",
        });
        res.end(axeSource);
        return;
      }
      if (!STATIC_FILES.has(reqPath)) {
        res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
        res.end("not found");
        return;
      }
      const ext = path.extname(reqPath);
      const body = readFileSync(path.join(previewDir, reqPath.slice(1)));
      res.writeHead(200, {
        "content-type": MIME[ext] ?? "application/octet-stream",
        "content-security-policy": STRICT_CSP,
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      });
      res.end(body);
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("failed to bind static server"));
        return;
      }
      resolve({ server, origin: `http://127.0.0.1:${addr.port}` });
    });
  });
}

const VIEWPORTS = Object.freeze([
  { name: "phone", width: 390, height: 844, isMobile: true, hasTouch: true },
  { name: "desktop", width: 1280, height: 800, isMobile: false, hasTouch: false },
]);
const THEMES = ["light", "dark"];
const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

async function runAxe(page, origin) {
  await page.addScriptTag({ url: `${origin}${TEST_AXE_PATH}` });
  return page.evaluate(
    (tags) => window.axe.run(document, { runOnly: { type: "tag", values: tags } }),
    WCAG_TAGS,
  );
}

/**
 * Run a browser check callback with a managed static fixture server and
 * browser lifecycle. Guarantees the fixture server closes even when browser
 * launch fails.
 */
export async function withPreviewSession({ axeSource, launchBrowser }, fn) {
  const { server, origin } = await startStaticServer({ axeSource });
  let browser = null;
  try {
    browser = await launchBrowser({ origin, server });
    return await fn({ browser, origin, server });
  } finally {
    if (browser) {
      await browser.close();
    }
    await closeServer(server);
  }
}

async function main() {
  const outDir = path.resolve(process.argv[2] ?? path.join(previewDir, "out"));
  const shotsDir = path.join(outDir, "shots");
  mkdirSync(shotsDir, { recursive: true });

  const axeSource = readDefaultAxeSource();
  const { chromium } = await import("playwright-core");

  const failures = [];
  const report = {
    origin: "synthetic-detached-preview",
    scenarios: [],
    interactiveWalkthrough: null,
  };

  await withPreviewSession(
    { axeSource, launchBrowser: () => chromium.launch() },
    async ({ browser, origin }) => {
      for (const vp of VIEWPORTS) {
        for (const theme of THEMES) {
          const context = await browser.newContext({
            viewport: { width: vp.width, height: vp.height },
            isMobile: vp.isMobile,
            hasTouch: vp.hasTouch,
            colorScheme: theme,
            reducedMotion: "reduce",
          });
          const page = await context.newPage();
          const pageErrors = [];
          page.on("pageerror", (err) => pageErrors.push(err.message));
          page.on("console", (msg) => {
            if (/Content Security Policy|Refused to|ui flow /i.test(msg.text())) {
              pageErrors.push(msg.text());
            }
          });
          await page.addInitScript(() => {
            document.addEventListener("securitypolicyviolation", (e) => {
              console.error(`Refused to: ${e.violatedDirective} ${e.blockedURI}`);
            });
          });

          for (const scenario of PREVIEW_SCENARIOS) {
            const url = `${origin}/?scenario=${encodeURIComponent(scenario.id)}&mode=capture`;
            await page.goto(url, { waitUntil: "load" });
            await page.locator("#view-heading").waitFor();

            const overflow = await checkNoHorizontalOverflow(page);
            const smallInputs = await checkInputFontSizes(page, 16);
            const touchTargets =
              vp.name === "phone"
                ? await checkTouchTargets(page, { minSize: 43.5, waivers: [] })
                : { failures: [], usedWaivers: [] };
            const nested = await checkNoNestedInteractive(page);
            const themeEdge = await checkThemeColorMatchesTopEdge(page, theme);
            const axeResults = await runAxe(page, origin);
            const fullHeight = await page.evaluate(() => document.documentElement.scrollHeight);

            // Verify Small text-size mode still satisfies 44 px targets and 16 px input floor on phone.
            let smallTextIssues = [];
            if (vp.name === "phone" && theme === "light") {
              await page.evaluate(() => {
                document.documentElement.dataset.textSize = "small";
              });
              const stInputs = await checkInputFontSizes(page, 16);
              const stTargets = await checkTouchTargets(page, { minSize: 43.5, waivers: [] });
              const stOverflow = await checkNoHorizontalOverflow(page);
              if (!stOverflow.ok) smallTextIssues.push({ kind: "overflow", stOverflow });
              if (stInputs.length > 0) smallTextIssues.push({ kind: "small-inputs", stInputs });
              if (stTargets.failures.length > 0) smallTextIssues.push({ kind: "small-targets", failures: stTargets.failures });
              await page.evaluate(() => {
                delete document.documentElement.dataset.textSize;
              });
            }

            // Keyboard Tab check: first focusable inside <main> is not obscured.
            await page.keyboard.press("Tab");
            await page.keyboard.press("Tab");
            const focusCheck = await checkActiveFocusNotObscured(page, [".top-edge"]);

            const tag = `${scenario.id} (${vp.name}/${theme})`;
            if (!overflow.ok) failures.push(`${tag}: horizontal overflow ${JSON.stringify(overflow)}`);
            if (smallInputs.length > 0) failures.push(`${tag}: input < 16px ${JSON.stringify(smallInputs)}`);
            if (touchTargets.failures.length > 0) failures.push(`${tag}: touch target < 44px ${JSON.stringify(touchTargets.failures)}`);
            if (nested.length > 0) failures.push(`${tag}: nested interactive ${JSON.stringify(nested)}`);
            if (!themeEdge.ok) failures.push(`${tag}: theme-color mismatch ${JSON.stringify(themeEdge)}`);
            if (!focusCheck.ok) failures.push(`${tag}: focus obscured ${JSON.stringify(focusCheck)}`);
            if (smallTextIssues.length > 0) failures.push(`${tag}: Small text-size failures ${JSON.stringify(smallTextIssues)}`);
            if (axeResults.violations.length > 0) {
              failures.push(`${tag}: axe violations ${JSON.stringify(axeResults.violations.map((v) => ({ id: v.id, help: v.help, nodes: v.nodes.length })))}`);
            }

            let screenshot = null;
            if (scenario.designCapture) {
              screenshot = `${scenario.id}-${vp.name}-${theme}.png`;
              await page.screenshot({ path: path.join(shotsDir, screenshot), fullPage: true });
            }

            report.scenarios.push({
              id: scenario.id,
              surface: scenario.surface,
              viewport: vp.name,
              theme,
              fullHeight,
              screenshot,
              axeViolations: axeResults.violations.length,
            });
          }

          // Interactive keyboard + focus + fifth-mismatch walkthrough on phone light.
          if (vp.name === "phone" && theme === "light") {
            await page.goto(`${origin}/?scenario=vault-known-device-matching&mode=capture`, { waitUntil: "load" });
            for (let attempt = 1; attempt <= 5; attempt++) {
              await page.fill("#match-number-input", "000000");
              await page.click('[data-testid="r21.match.submit"]');
              if (attempt < 5) {
                const activeId = await page.evaluate(() => document.activeElement?.id ?? null);
                if (activeId !== "match-number-input") {
                  failures.push(`interactive mismatch #${attempt}: expected focus on #match-number-input, got ${activeId}`);
                }
              }
            }
            const exhState = await page.locator("section[data-flow]").getAttribute("data-state");
            const inputCount = await page.locator("#match-number-input").count();
            const stopCount = await page.locator('[data-testid="r21.match.stop"]').count();
            if (exhState !== "matchExhausted" || inputCount !== 0 || stopCount !== 1) {
              failures.push(`interactive 5th mismatch: unexpected state=${exhState} inputCount=${inputCount} stopCount=${stopCount}`);
            }
            // Verify "This wasn't me" still works from matchExhausted.
            await page.click('[data-testid="r21.match.stop"]');
            await page.click('[data-testid="r21.stop.confirm"]');
            const stoppedState = await page.locator("section[data-flow]").getAttribute("data-state");
            const headingFocused = await page.evaluate(() => document.activeElement?.id === "view-heading");
            if (stoppedState !== "stopped" || !headingFocused) {
              failures.push(`interactive stop: unexpected state=${stoppedState} headingFocused=${headingFocused}`);
            }
            report.interactiveWalkthrough = {
              exhaustedState: exhState,
              stoppedState,
              headingFocused,
              verifiedComparisonNumberAbsent: !(await page.locator("body").innerText()).includes(SYNTHETIC_ENV.comparisonNumber),
            };
          }

          if (pageErrors.length > 0) {
            failures.push(`${vp.name}/${theme}: page/CSP errors ${JSON.stringify(pageErrors)}`);
          }
          await context.close();
        }
      }
    },
  );

  writeFileSync(path.join(outDir, "report.json"), JSON.stringify({ ...report, failures }, null, 2));
  if (failures.length > 0) {
    console.error(`check-preview-browser failed with ${failures.length} issue(s):\n` + failures.join("\n"));
    process.exit(1);
  }
  console.log(`check-preview-browser: OK (${report.scenarios.length} viewport/theme checks, report at ${path.join(outDir, "report.json")})`);
}

const isCli =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isCli) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
