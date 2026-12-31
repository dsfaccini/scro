import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { checkBrowserSource, checkNoNumberInputs, checkRetiredCopy, loaderBlock, runCheck } from "./check-ui-static.mjs"

describe("check-ui-static browser guardrails", () => {
  it("rejects raw Playwright .route(), .unroute(), and .unrouteAll() calls outside the route helper", () => {
    const sample = [
      'await page.route("/api/approval", (r) => r.fulfill({ json: {} }))',
      'await context.unroute("/api/approval")',
      'await page.unrouteAll({ behavior: "wait" })',
    ].join("\n")
    const issues = checkBrowserSource("gate/apps/web/browser/sample.browser.ts", sample)
    assert.deepStrictEqual(
      issues.map((x) => [x.line, x.rule]),
      [
        [1, "no-raw-playwright-route"],
        [2, "no-raw-playwright-route"],
        [3, "no-raw-playwright-route"],
      ],
    )
    assert.deepStrictEqual(
      checkBrowserSource("gate/apps/web/browser/route.ts", sample, { allowRawRoutes: true }),
      [],
    )
  })

  it("ignores commented references and accepts setRoute/clearRoute/withRoute", () => {
    const sample = [
      "// Never call page.route() or page.unroute() directly.",
      'await setRoute(page, "/api/approval", (route) => route.fulfill({ json: {} }))',
      'await clearRoute(page, "/api/approval")',
      'await withRoute(page, "/api/waiting", (route) => route.continue(), async () => {})',
    ].join("\n")
    assert.deepStrictEqual(checkBrowserSource("gate/apps/web/browser/sample.browser.ts", sample), [])
  })

  it("rejects unwaived requestAnimationFrame delays and flags stale waivers", () => {
    const oneRaf = 'await page.evaluate(() => new Promise((r) => requestAnimationFrame(r)))'
    assert.deepStrictEqual(
      checkBrowserSource("gate/apps/web/browser/sample.browser.ts", oneRaf).map((x) => [x.line, x.rule]),
      [[1, "no-raf-sync-delay"]],
    )
    assert.deepStrictEqual(
      checkBrowserSource("gate/apps/web/browser/sample.browser.ts", oneRaf, { rafWaiver: { count: 1, reason: "paint" } }),
      [],
    )
    const twoRaf = `${oneRaf}\n${oneRaf}`
    assert.deepStrictEqual(
      checkBrowserSource("gate/apps/web/browser/sample.browser.ts", twoRaf, { rafWaiver: { count: 1, reason: "paint" } }).map((x) => [x.line, x.rule]),
      [[2, "no-raf-sync-delay"]],
    )
    const stale = checkBrowserSource("gate/apps/web/browser/sample.browser.ts", "// none", { rafWaiver: { count: 1, reason: "paint" } })
    assert.strictEqual(stale.length, 1)
    assert.strictEqual(stale[0].rule, "no-raf-sync-delay")
    assert.match(stale[0].detail, /tighten or remove its waiver/)
  })

  it("rejects fire-and-forget holdAuthorize calls while allowing awaited or returned calls", () => {
    const sample = [
      'import { holdAuthorize } from "./app"',
      "holdAuthorize(origin, call, signal)",
      "await holdAuthorize(origin, call, signal)",
      "const id = await holdAuthorize(origin, call, signal)",
      "const open = () => returnFn()",
      "function start() { return holdAuthorize(origin, call, signal) }",
    ].join("\n")
    const issues = checkBrowserSource("gate/apps/web/browser/sample.browser.ts", sample, { checkHoldAuthorize: true })
    assert.deepStrictEqual(
      issues.map((x) => [x.line, x.rule]),
      [[2, "no-unawaited-hold-authorize"]],
    )
  })

  it("finds the loader's block to compare, and none where a marker is missing", () => {
    const block = "/* Loader: begin. */\n.loader { width: 20px; }\n/* Loader: end */"
    assert.strictEqual(loaderBlock(`a {}\n${block}\nb {}`), block)
    assert.strictEqual(loaderBlock(".loader { width: 20px; }"), null)
  })

  it("rejects retired approval copy and ungated Written by the agent on API payload sections", () => {
    const bad = [
      'const a = "Text scro did not check"',
      'const b = "scro did not check their contents"',
      'const c = "not checked by scro"',
      'const d = "Approve a temporary grant"',
      'const e = "Written by the agent. scro verified the action and targets."',
    ].join("\n")
    const issues = checkRetiredCopy("proxy/internal/admin/assets/app.js", bad)
    assert.deepStrictEqual(
      issues.map((x) => [x.line, x.rule]),
      [
        [1, "retired-copy"],
        [2, "retired-copy"],
        [3, "retired-copy"],
        [4, "retired-copy"],
        [5, "retired-copy"],
      ],
    )
    const ok = [
      "// Text scro did not check (comment only)",
      'const AGENT_TEXT_EXPLANATION = "Written by the agent. scro verified the action and targets, not this content — it can say anything.";',
    ].join("\n")
    assert.deepStrictEqual(checkRetiredCopy("proxy/internal/admin/assets/app.js", ok), [])

    // GateApprovalView.tsx allows only explicit section.written gates or the hoisted AGENT_TEXT_EXPLANATION constant.
    const gatePath = "gate/apps/web/src/components/GateApprovalView.tsx"
    assert.deepStrictEqual(checkRetiredCopy(gatePath, 'const a = section.written ? "Written by the agent" : "Request payload"'), [])
    assert.deepStrictEqual(checkRetiredCopy(gatePath, 'const AGENT_TEXT_EXPLANATION = "Written by the agent."'), [])
    assert.strictEqual(checkRetiredCopy(gatePath, '<p>Written by the agent.</p>').length, 1)

    // Any other non-AgentText.tsx file under gate/apps/web/src/ has a hard cap of 0.
    const otherGatePath = "gate/apps/web/src/components/OtherView.tsx"
    assert.strictEqual(checkRetiredCopy(otherGatePath, '<p>Written by the agent.</p>').length, 1)
    assert.deepStrictEqual(checkRetiredCopy("gate/apps/web/src/components/AgentText.tsx", '<p>Written by the agent.</p>'), [])
  })

  it("rejects native number inputs in UI markup and element builders", () => {
    const bad = [
      '<input type="number" min="1">',
      "<input type='number' min='1'>",
      '<input type=number required>',
      '<input type={"number"} />',
      'h("input", { type: "number", name: "ttl_s" })',
    ].join("\n")
    assert.deepStrictEqual(
      checkNoNumberInputs("proxy/internal/admin/assets/index.html", bad).map((x) => [x.line, x.rule]),
      [
        [1, "no-number-input"],
        [2, "no-number-input"],
        [3, "no-number-input"],
        [4, "no-number-input"],
        [5, "no-number-input"],
      ],
    )
    const ok = [
      '// Avoid type="number" in forms',
      '<!-- type="number" -->',
      '<input type="text" inputmode="numeric" pattern="[0-9]*" required>',
      '<input type="text" inputMode="numeric" pattern="[0-9]*" />',
      'h("input", { type: "text", inputmode: "numeric", pattern: "[0-9]*" })',
      'const sel = "input[type=\\"number\\"]"',
    ].join("\n")
    assert.deepStrictEqual(checkNoNumberInputs("gate/apps/web/src/components/PolicyView.tsx", ok), [])
  })

  it("passes cleanly across all surfaces on the current repository", () => {
    assert.deepStrictEqual(runCheck("all"), [])
  })
})
