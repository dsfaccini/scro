/**
 * JSON and self-contained HTML summary report writer for `bun run preview:ui`.
 *
 * All dynamic strings are HTML-escaped; the report uses no external scripts,
 * styles, or network requests.
 */
import { mkdirSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import type { PreviewSurface } from "./schema"

export type PreviewViewportName = "phone" | "desktop"
export type PreviewTheme = "light" | "dark"

export interface LayoutDefect {
  readonly category:
    | "horizontal-overflow"
    | "primary-action-unreachable"
    | "text-overlap"
    | "input-font-size"
    | "touch-target"
    | "nested-interactive"
    | "theme-color"
    | "focus-obscured"
    | "decision-screen"
    | "signing-review"
    | "hint"
    | "axe"
    | "page-error"
    | "csp"
    | "unexpected-origin"
  readonly message: string
}

export interface ScreenCheckRecord {
  readonly fixtureId: string
  readonly fixtureTitle: string
  readonly fixtureKind: string
  readonly surface: PreviewSurface
  readonly state: string
  readonly viewport: PreviewViewportName
  readonly theme: PreviewTheme
  readonly url: string
  readonly scrollWidth: number
  readonly innerWidth: number
  readonly scrollHeight: number
  readonly primaryActionsChecked: number
  readonly axeViolationCount: number
  readonly screenshotRelPath: string
  readonly defects: ReadonlyArray<LayoutDefect>
}

export interface PreviewReport {
  readonly schemaVersion: 1
  readonly generatedAt: string
  readonly outDir: string
  readonly fixtureCount: number
  readonly screenCount: number
  readonly defectCount: number
  readonly passed: boolean
  readonly durationMs: number
  readonly screens: ReadonlyArray<ScreenCheckRecord>
}

const escapeHtml = (text: string): string =>
  text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;")

export const renderHtmlReport = (report: PreviewReport): string => {
  const statusText = report.passed ? "PASS (0 defects)" : `FAIL (${report.defectCount} defect${report.defectCount === 1 ? "" : "s"})`
  const statusClass = report.passed ? "badge pass" : "badge fail"

  const byFixture = new Map<string, Array<ScreenCheckRecord>>()
  for (const s of report.screens) {
    const list = byFixture.get(s.fixtureId) ?? []
    list.push(s)
    byFixture.set(s.fixtureId, list)
  }

  const sectionsHtml = [...byFixture.entries()]
    .map(([fixtureId, items]) => {
      const first = items[0]
      const title = first?.fixtureTitle ?? fixtureId
      const kind = first?.fixtureKind ?? "unknown"
      const fixtureDefects = items.reduce((acc, s) => acc + s.defects.length, 0)
      const badge = fixtureDefects === 0
        ? `<span class="badge pass">0 defects</span>`
        : `<span class="badge fail">${fixtureDefects} defect${fixtureDefects === 1 ? "" : "s"}</span>`

      const cards = items
        .map((s) => {
          const defectHtml =
            s.defects.length === 0
              ? `<p class="ok-line">0 defects · ${s.scrollWidth}×${s.scrollHeight}px · ${s.primaryActionsChecked} primary action${s.primaryActionsChecked === 1 ? "" : "s"}</p>`
              : `<ul class="defect-list">${s.defects
                  .map((d) => `<li><strong>[${escapeHtml(d.category)}]</strong> ${escapeHtml(d.message)}</li>`)
                  .join("")}</ul>`
          return `<article class="card ${s.defects.length > 0 ? "has-defect" : ""}">
  <header class="card-head">
    <span class="pill">${escapeHtml(s.surface)}</span>
    <span class="pill">${escapeHtml(s.viewport)}</span>
    <span class="pill">${escapeHtml(s.theme)}</span>
    ${s.state !== "default" ? `<span class="pill state">${escapeHtml(s.state)}</span>` : ""}
  </header>
  <a href="${escapeHtml(s.screenshotRelPath)}" target="_blank" rel="noopener">
    <img src="${escapeHtml(s.screenshotRelPath)}" alt="${escapeHtml(`${s.fixtureId} ${s.surface} ${s.state} ${s.viewport} ${s.theme}`)}" loading="lazy">
  </a>
  <div class="card-body">
    ${defectHtml}
  </div>
</article>`
        })
        .join("\n")

      return `<section class="fixture" id="fixture-${escapeHtml(fixtureId)}">
  <div class="fixture-head">
    <div>
      <h2>${escapeHtml(fixtureId)}</h2>
      <p class="subtitle">${escapeHtml(title)} <span class="kind">(${escapeHtml(kind)})</span></p>
    </div>
    ${badge}
  </div>
  <div class="grid">
    ${cards}
  </div>
</section>`
    })
    .join("\n")

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>scro UI Fixture Preview Report</title>
<style>
  :root { color-scheme: light dark; --bg: #f4f5f7; --card: #ffffff; --fg: #111827; --muted: #525866; --border: #d0d5dd; --pass: #157f3d; --fail: #b42318; }
  @media (prefers-color-scheme: dark) {
    :root { --bg: #0d1015; --card: #161b22; --fg: #f3f4f6; --muted: #9ca3af; --border: #30363d; --pass: #3fb950; --fail: #f85149; }
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--fg); line-height: 1.45; }
  header.top { padding: 20px 24px; border-bottom: 1px solid var(--border); background: var(--card); display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between; }
  header.top h1 { margin: 0; font-size: 1.25rem; font-weight: 600; }
  .meta { color: var(--muted); font-size: 0.9rem; margin: 4px 0 0; }
  main { max-width: 1440px; margin: 0 auto; padding: 20px 24px 48px; }
  .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-weight: 600; font-size: 0.85rem; border: 1px solid currentColor; }
  .badge.pass { color: var(--pass); }
  .badge.fail { color: var(--fail); }
  .fixture { margin-bottom: 32px; }
  .fixture-head { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; margin-bottom: 12px; }
  .fixture-head h2 { margin: 0; font-size: 1.05rem; font-family: ui-monospace, SFMono-Regular, monospace; }
  .subtitle { margin: 2px 0 0; color: var(--muted); font-size: 0.9rem; }
  .kind { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.82rem; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 16px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 14px; overflow: hidden; display: flex; flex-direction: column; }
  .card.has-defect { border-color: var(--fail); }
  .card-head { padding: 10px 12px; display: flex; flex-wrap: wrap; gap: 6px; border-bottom: 1px solid var(--border); }
  .pill { font-size: 0.78rem; padding: 2px 8px; border-radius: 999px; border: 1px solid var(--border); color: var(--muted); }
  .pill.state { color: var(--fg); }
  .card a { display: block; background: var(--bg); }
  .card img { display: block; width: 100%; height: 280px; object-fit: contain; object-position: top center; }
  .card-body { padding: 10px 12px; font-size: 0.85rem; }
  .ok-line { margin: 0; color: var(--pass); }
  .defect-list { margin: 0; padding-left: 18px; color: var(--fail); }
  .defect-list li { margin: 4px 0; }
</style>
</head>
<body>
<header class="top">
  <div>
    <h1>scro UI Fixture Preview</h1>
    <p class="meta">${report.fixtureCount} fixtures · ${report.screenCount} screens · ${report.durationMs} ms · ${escapeHtml(report.generatedAt)}</p>
  </div>
  <span class="${statusClass}">${escapeHtml(statusText)}</span>
</header>
<main>
${sectionsHtml}
</main>
</body>
</html>
`
}

export const writePreviewReport = (
  report: PreviewReport,
): { readonly jsonPath: string; readonly htmlPath: string } => {
  mkdirSync(report.outDir, { recursive: true })
  const jsonPath = join(report.outDir, "report.json")
  const htmlPath = join(report.outDir, "index.html")
  writeFileSync(jsonPath, JSON.stringify(report, null, 2) + "\n", "utf8")
  writeFileSync(htmlPath, renderHtmlReport(report), "utf8")
  return { jsonPath, htmlPath }
}
