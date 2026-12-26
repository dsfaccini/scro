/**
 * Negative-control headless Chromium tests for the shared layout-defect
 * assertions in `scripts/browser-a11y-checks.mjs` (`checkNoHorizontalOverflow`,
 * `checkPrimaryActionsReachable`, `checkNoTextOverlap`).
 */
import { type Browser, chromium, type Page } from "playwright-core"
import { afterAll, assert, beforeAll, describe, it } from "vitest"
import {
  checkNoHorizontalOverflow,
  checkNoTextOverlap,
  checkPrimaryActionsReachable,
} from "../../../../scripts/browser-a11y-checks.mjs"

describe("shared layout-defect checks (negative controls)", () => {
  let browser: Browser | undefined
  let page: Page

  beforeAll(async () => {
    browser = await chromium.launch()
    const context = await browser.newContext({ viewport: { width: 390, height: 844 } })
    page = await context.newPage()
  })

  afterAll(async () => {
    await browser?.close()
  })

  it("detects horizontal overflow, unreachable/clipped/obscured primary actions, and text overlap", async () => {
    await page.setContent(`<!doctype html><html><body style="margin:0"><div style="width:600px;height:40px">wide</div></body></html>`)
    const overflow = await checkNoHorizontalOverflow(page)
    assert.isFalse(overflow.ok)
    assert.isAbove(overflow.scrollWidth, overflow.innerWidth)

    await page.setContent(`<!doctype html><html><body style="margin:0;height:844px">
      <button id="clipped-x" style="position:fixed;left:350px;top:20px;width:120px;height:44px">ClippedX</button>
      <button id="offscreen" style="position:fixed;left:20px;top:1200px;width:120px;height:44px">Offscreen</button>
      <div style="width:60px;height:44px;overflow:hidden"><button id="anc-clip" style="width:200px;height:44px">AncClip</button></div>
      <button id="covered" style="position:fixed;left:20px;top:200px;width:160px;height:44px;z-index:1">Covered</button>
      <div id="blocker" style="position:fixed;left:0;top:190px;width:390px;height:80px;background:#fff;z-index:10">Sticky</div>
    </body></html>`)
    const actions = await checkPrimaryActionsReachable(page, {
      selectors: ["#clipped-x", "#offscreen", "#anc-clip", "#covered"],
      requireAnyOf: ["#missing-primary"],
    })
    assert.isFalse(actions.ok)
    const reasons = new Set(actions.failures.map((f) => f.reason))
    assert.isTrue(reasons.has("missing-primary-action"))
    assert.isTrue(reasons.has("clipped-horizontally"))
    assert.isTrue(reasons.has("unreachable-offscreen"))
    assert.isTrue(reasons.has("clipped-by-ancestor"))
    assert.isTrue(reasons.has("obscured-by-overlay"))

    // Direct text-to-text overlap
    await page.setContent(`<!doctype html><html><body style="margin:0;background:#fff;font:16px sans-serif">
      <p style="position:absolute;top:20px;left:20px;margin:0">First colliding line</p>
      <p style="position:absolute;top:22px;left:24px;margin:0">Second colliding line</p>
    </body></html>`)
    const overlap = await checkNoTextOverlap(page)
    assert.isFalse(overlap.ok)
    assert.isAbove(overlap.failures.length, 0)
  })

  it("flags transparent sticky chrome over text and sticky-on-sticky collisions while allowing opaque sticky bars", async () => {
    // Transparent fixed bar over normal-flow text (even with opaque body background!) must fail.
    await page.setContent(`<!doctype html><html><body style="margin:0;background:#ffffff;font:16px sans-serif">
      <p style="margin:20px 16px">Underlying body text behind transparent bar</p>
      <div style="position:fixed;top:18px;left:16px;background:transparent">Transparent sticky text</div>
    </body></html>`)
    const transparentSticky = await checkNoTextOverlap(page)
    assert.isFalse(transparentSticky.ok, "transparent sticky bar colliding with body text must fail")

    // Two distinct sticky/fixed bars overlapping each other must fail even when opaque.
    await page.setContent(`<!doctype html><html><body style="margin:0;background:#ffffff;font:16px sans-serif">
      <div style="position:fixed;top:20px;left:16px;background:#ffffff">Sticky bar alpha</div>
      <div style="position:fixed;top:22px;left:20px;background:#ffffff">Sticky bar beta</div>
    </body></html>`)
    const stickyOnSticky = await checkNoTextOverlap(page)
    assert.isFalse(stickyOnSticky.ok, "overlapping sticky bars must fail")

    // Opaque sticky bar floating over normal-flow body text is allowed, and clean layout passes all checks.
    await page.setContent(`<!doctype html><html><body style="margin:16px;background:#ffffff;font:16px sans-serif">
      <p style="margin:20px 0">Scrolled text behind opaque footer</p>
      <div style="position:fixed;top:20px;left:16px;background:#ffffff;padding:8px">Opaque sticky footer</div>
      <div style="margin-top:120px"><button id="ok-btn" style="min-height:44px;padding:8px 16px">Approve</button></div>
    </body></html>`)
    assert.isTrue((await checkNoTextOverlap(page)).ok, "opaque sticky bar over normal flow should pass")
    assert.isTrue((await checkNoHorizontalOverflow(page)).ok)
    assert.isTrue((await checkPrimaryActionsReachable(page, { selectors: ["#ok-btn"], requireAnyOf: ["#ok-btn"] })).ok)
  })
})
