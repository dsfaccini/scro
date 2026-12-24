// Shared zero-dependency Playwright UI/a11y assertions imported by both
// gate (`gate/apps/web/browser/`) and proxy (`proxy/e2e/browser/browser.mjs`)
// so a regression guard added on one surface automatically runs on the other.

/** Assert zero horizontal overflow at the current viewport width. */
export async function checkNoHorizontalOverflow(page) {
  return page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
    ok: document.documentElement.scrollWidth <= window.innerWidth,
  }))
}

/** Assert every visible text input, select, and textarea has font-size >= 16px (prevents iOS auto-zoom). */
export async function checkInputFontSizes(page, minPx = 16) {
  return page.evaluate((floor) => {
    const bad = []
    const els = document.querySelectorAll("input, select, textarea")
    for (const el of els) {
      if (el instanceof HTMLInputElement && ["hidden", "checkbox", "radio", "range", "file"].includes(el.type)) continue
      const cs = getComputedStyle(el)
      if (cs.display === "none" || cs.visibility === "hidden" || cs.opacity === "0") continue
      const rect = el.getBoundingClientRect()
      if (rect.width <= 1 || rect.height <= 1) continue
      const px = parseFloat(cs.fontSize)
      if (px < floor - 0.1) {
        bad.push({
          tag: el.tagName.toLowerCase(),
          id: el.id || null,
          name: el.getAttribute("name"),
          cls: el.className || null,
          fontSize: Number(px.toFixed(2)),
        })
      }
    }
    return bad
  }, minPx)
}

/**
 * Scan visible interactive controls for 2D touch-target floor (width & height >= minSize)
 * and detect `display: contents` stripping boxes off `<button>`/`<a>`.
 * Returns `{ failures, usedWaiverSelectors }`.
 */
export async function checkTouchTargets(page, { minSize = 43.5, waivers = [] } = {}) {
  const waiverSelectors = waivers.map((w) => w.selector)
  return page.evaluate(
    ({ floor, selectors }) => {
      const interactive =
        'button, a[href], summary, select, textarea, input:not([type="hidden"]), [role="button"], [role="tab"], [role="radio"], label.check, label.chip, .segmented label'
      const failures = []
      const used = new Set()

      for (const el of document.querySelectorAll(interactive)) {
        const cs = getComputedStyle(el)
        if (cs.display === "none" || cs.visibility === "hidden") continue
        if (el.closest("[hidden], .sr-only, .visually-hidden")) continue
        if (el.classList.contains("sr-only") || el.classList.contains("visually-hidden") || el.classList.contains("skip-link")) continue
        if (el.tagName === "INPUT" && (el.type === "checkbox" || el.type === "radio") && el.closest("label")) continue

        const matchedWaiver = selectors.find((sel) => {
          try {
            return el.matches(sel)
          } catch {
            return false
          }
        })

        // Detect `display: contents` erasing a button/link hit box and focus ring.
        if (cs.display === "contents" && (el.tagName === "BUTTON" || el.tagName === "A")) {
          if (matchedWaiver) {
            used.add(matchedWaiver)
            continue
          }
          failures.push({
            reason: "display-contents",
            tag: el.tagName.toLowerCase(),
            id: el.id || null,
            cls: el.className || null,
            text: (el.textContent || "").trim().slice(0, 40),
          })
          continue
        }

        const r = el.getBoundingClientRect()
        if (r.width === 0 && r.height === 0) continue
        // Account for expanded ::after pseudo-element hit areas when present.
        let w = r.width
        let h = r.height
        const after = getComputedStyle(el, "::after")
        if (after && after.content && after.content !== "none" && after.position === "absolute") {
          const aw = parseFloat(after.width)
          const ah = parseFloat(after.height)
          if (!Number.isNaN(aw) && aw > w) w = aw
          if (!Number.isNaN(ah) && ah > h) h = ah
        }

        if (w < floor || h < floor) {
          if (matchedWaiver) {
            used.add(matchedWaiver)
            continue
          }
          failures.push({
            reason: "small-target",
            tag: el.tagName.toLowerCase(),
            id: el.id || null,
            cls: el.className || null,
            text: (el.textContent || "").trim().slice(0, 40),
            width: Number(w.toFixed(1)),
            height: Number(h.toFixed(1)),
          })
        }
      }
      return { failures, usedWaivers: [...used] }
    },
    { floor: minSize, selectors: waiverSelectors },
  )
}

/** Assert zero interactive controls nested inside `<button>` or `<a href>` (WCAG 4.1.2). */
export async function checkNoNestedInteractive(page) {
  return page.evaluate(() => {
    const bad = []
    for (const parent of document.querySelectorAll("button, a[href]")) {
      const nested = parent.querySelector('button, a[href], input, select, textarea, summary, [role="button"]')
      if (nested) {
        bad.push({
          parent: `${parent.tagName.toLowerCase()}${parent.className ? "." + String(parent.className).trim().replace(/\s+/g, ".") : ""}`,
          nested: `${nested.tagName.toLowerCase()}${nested.className ? "." + String(nested.className).trim().replace(/\s+/g, ".") : ""}`,
          text: (nested.textContent || "").trim().slice(0, 40),
        })
      }
    }
    return bad
  })
}

/** Verify `<meta name="theme-color">` matches computed `.top-edge` background color for current scheme. */
export async function checkThemeColorMatchesTopEdge(page, scheme) {
  return page.evaluate((colorScheme) => {
    const edge = document.querySelector(".top-edge")
    if (!edge) return { ok: true, skipped: "no .top-edge" }
    const metas = [...document.querySelectorAll('meta[name="theme-color"]')]
    const meta =
      metas.find((m) => (m.getAttribute("media") || "").includes(colorScheme)) ||
      metas.find((m) => !m.getAttribute("media"))
    if (!meta) return { ok: false, reason: `missing theme-color meta for ${colorScheme}` }
    const probe = document.createElement("div")
    probe.style.color = meta.content
    document.body.appendChild(probe)
    const metaRgb = getComputedStyle(probe).color
    probe.remove()
    const edgeRgb = getComputedStyle(edge).backgroundColor
    return { ok: metaRgb === edgeRgb, meta: meta.content, metaRgb, edgeRgb }
  }, scheme)
}

/** Check WCAG 2.4.11: active focused element is not completely covered by sticky/fixed chrome. */
export async function checkActiveFocusNotObscured(page, stickySelectors = [".top-edge", ".draft-bar", ".fab", ".g-fab"]) {
  return page.evaluate((selectors) => {
    const el = document.activeElement
    if (!el || el === document.body || el === document.documentElement) return { ok: true, skipped: "no activeElement" }
    const r = el.getBoundingClientRect()
    if (r.width === 0 || r.height === 0) return { ok: true, skipped: "zero-rect" }
    for (const sel of selectors) {
      for (const bar of document.querySelectorAll(sel)) {
        if (bar === el || bar.contains(el)) continue
        const cs = getComputedStyle(bar)
        if (cs.display === "none" || cs.visibility === "hidden") continue
        const br = bar.getBoundingClientRect()
        if (br.width === 0 || br.height === 0) continue
        const overlapX = Math.max(0, Math.min(r.right, br.right) - Math.max(r.left, br.left))
        const overlapY = Math.max(0, Math.min(r.bottom, br.bottom) - Math.max(r.top, br.top))
        if (overlapX >= r.width * 0.8 && overlapY >= r.height * 0.8) {
          return { ok: false, obscuredBy: sel, active: el.tagName.toLowerCase() + (el.id ? "#" + el.id : "") }
        }
      }
    }
    return { ok: true }
  }, stickySelectors)
}

/**
 * Opens every info hint the page shows (`Hint` in ui.tsx), one at a time, and
 * returns what is wrong with its explanation, each with the hint's name: too
 * narrow or too low to read, past an edge of the screen, text wider than its
 * box, or covered or cut off by another part of the page. It leaves every
 * hint closed, one open before included. With a modal dialog open, it checks
 * the dialog's hints alone: the page behind takes no tap.
 */
export async function checkHints(page) {
  return page.evaluate(async () => {
    const wrong = []
    const frame = () => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))
    const [x, y, focused] = [window.scrollX, window.scrollY, document.activeElement]
    const close = async () => {
      if (document.querySelector('.hint-button[aria-expanded="true"]') === null) return
      document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }))
      await frame()
    }
    await close()
    for (const button of (document.querySelector("dialog:modal") ?? document).querySelectorAll(".hint-button")) {
      if (!button.checkVisibility({ visibilityProperty: true })) continue
      button.scrollIntoView({ block: "center" })
      // As a tap does: the policy page hides its hint while the search has focus.
      button.focus({ preventScroll: true })
      button.click()
      await frame()
      const body = document.getElementById(button.getAttribute("aria-controls"))
      const said = []
      if (!body?.checkVisibility()) said.push("does not open")
      else {
        const { left, right, top, bottom, width } = body.getBoundingClientRect()
        const edge = document.documentElement.clientWidth
        const text = document.createRange()
        text.selectNodeContents(body)
        const wraps = text.getBoundingClientRect().height > 1.9 * parseFloat(getComputedStyle(body).lineHeight)
        if (wraps && width < 240) said.push(`is ${Math.round(width)}px wide`)
        if (body.clientHeight < Math.min(body.scrollHeight, 120)) said.push(`shows ${body.clientHeight}px of its ${body.scrollHeight}px of text`)
        if (left < 0 || right > edge) said.push(`spans ${Math.round(left)} to ${Math.round(right)}px of a ${edge}px screen`)
        if (top < 0 || bottom > window.innerHeight) said.push(`spans ${Math.round(top)} to ${Math.round(bottom)}px of a ${window.innerHeight}px high screen`)
        if (body.scrollWidth > body.clientWidth) said.push(`holds text ${body.scrollWidth}px wide in ${body.clientWidth}px`)
        const seen = [[left + 4, top + 4], [right - 4, top + 4], [left + 4, bottom - 4], [right - 4, bottom - 4]]
          .filter(([px, py]) => px >= 0 && px < edge && py >= 0 && py < window.innerHeight)
          .every(([px, py]) => body.contains(document.elementFromPoint(px, py)))
        if (!seen) said.push("is covered or cut off")
      }
      if (said.length > 0) wrong.push(`the hint "${button.getAttribute("aria-label")}" ${said.join(", ")}`)
      await close()
    }
    if (focused instanceof HTMLElement) focused.focus({ preventScroll: true })
    await close()
    window.scrollTo(x, y)
    return wrong
  })
}
