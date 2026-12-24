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

/**
 * The approval screen and its Deny screen (C-sentence-approval-form): the
 * buttons at the screen's end, one of them filled, and no choice, box or
 * folded warning outside the sentence's pattern. Returns what is wrong, each
 * with what to do; empty on any other page.
 */
export async function checkDecisionScreen(page) {
  // A button under the pointer has its hover fill.
  await page.mouse.move(0, 0)
  return page.evaluate(async () => {
    const view = document.querySelector(".ask")
    if (!view) return []
    const wrong = []
    // A color read mid-transition matches no token.
    await Promise.all(document.getAnimations().filter((a) => a instanceof CSSTransition).map((a) => a.finished.catch(() => undefined)))
    const shown = (el) => el.checkVisibility({ visibilityProperty: true }) && el.getBoundingClientRect().width > 1
    const name = (el) => `"${(el.textContent || el.getAttribute("aria-label") || el.className).trim().slice(0, 40)}"`

    const probe = document.createElement("div")
    document.body.appendChild(probe)
    const [accent, allow, deny] = ["--accent-solid", "--allow-solid", "--deny-solid"].map((token) => {
      probe.style.color = `var(${token})`
      return getComputedStyle(probe).color
    })
    const solid = [accent, allow, deny]
    probe.remove()
    const filled = [...view.querySelectorAll("button, a, summary")].filter((el) => shown(el) && solid.includes(getComputedStyle(el).backgroundColor))

    const bar = view.querySelector(".ask-foot")
    const row = bar?.querySelector(".ask-buttons")
    if (!bar || !row) return ["the approval screen has no .ask-foot with .ask-buttons; put its buttons there"]
    const buttons = [...row.children].filter(shown)
    const [quiet, main] = buttons
    if (filled.length !== 1 || filled[0] !== main) {
      wrong.push(`the filled buttons are ${filled.map(name).join(", ") || "none"}; fill only the last button of .ask-buttons, and make any other a .ask-grey or an .ask-link`)
    }
    const denying = view.classList.contains("ask-no")
    if (main && filled[0] === main && getComputedStyle(main).backgroundColor !== (denying ? deny : accent)) {
      wrong.push(`${name(main)} has the wrong fill; the Deny screen's main button is --deny-solid (.ask-red), the approval's --accent-solid`)
    }
    if (buttons.length !== 2) {
      wrong.push(`.ask-buttons holds ${buttons.length} buttons; keep two, the way back or Deny then the main one, and put another choice in the sentence or on the Deny screen`)
    } else {
      const [a, b] = [quiet.getBoundingClientRect(), main.getBoundingClientRect()]
      if (Math.abs(a.top - b.top) > 1 || Math.abs(a.bottom - b.bottom) > 1 || a.right > b.left) {
        wrong.push(`${name(quiet)} and ${name(main)} do not stand side by side at one height; keep .ask-buttons a row of two equal cells`)
      }
    }
    const gap = window.innerHeight - bar.getBoundingClientRect().bottom
    if (window.matchMedia("(width < 45rem)").matches && Math.abs(gap) > 1) {
      wrong.push(`the buttons end ${Math.round(gap)}px above the screen's end; keep .ask-foot sticky at bottom: 0, the last child of .ask, with nothing after .ask on the page`)
    }

    for (const el of view.querySelectorAll('select:not(.ask-word *), fieldset, [aria-pressed], [role="combobox"], [role="listbox"], [role="switch"], [role="radio"], [role="spinbutton"], input:is([type="radio"], [type="checkbox"], [type="range"], [type="number"]), .ask-body .btn')) {
      if (shown(el)) wrong.push(`${name(el)} is a choice outside the sentence; make it a word with a picker (Word in ApprovalDecision.tsx), or an .ask-link when it picks nothing`)
    }
    for (const el of view.querySelectorAll(".ask-word")) {
      if (!shown(el)) continue
      const { backgroundColor, paddingLeft, paddingRight } = getComputedStyle(el)
      const plain = backgroundColor === "rgba(0, 0, 0, 0)" && parseFloat(paddingLeft) + parseFloat(paddingRight) > 0
      if (plain || el.querySelectorAll("option").length < 2) {
        wrong.push(`${name(el)} looks like plain text or has nothing else to pick, but keeps a picker's padding; show it as a <b>, as Word in ApprovalDecision.tsx does`)
      }
    }
    // The calm strip for text a policy redacted keeps its box: it warns of nothing.
    for (const el of view.querySelectorAll(".ask-anchor > *, .ask-notes > :not(.is-calm), .ask-body > p, :is(.ask-note, .banner, .same-address-strip):not(.is-calm)")) {
      if (!shown(el)) continue
      const { borderTopWidth, borderRightWidth, borderBottomWidth, borderLeftWidth, backgroundColor } = getComputedStyle(el)
      if ([borderTopWidth, borderRightWidth, borderBottomWidth, borderLeftWidth].some((width) => parseFloat(width) > 0) || backgroundColor !== "rgba(0, 0, 0, 0)") {
        wrong.push(`${name(el)} has a box; a line under the sentence is an icon and text (AskNote in ApprovalDecision.tsx)`)
      }
    }
    for (const el of view.querySelectorAll(".ask-more :is(.ask-note, .banner-warning, .banner-danger)")) {
      wrong.push(`the warning ${name(el)} is inside Request details; pass it as ApprovalDecision's \`warnings\`, which always show`)
    }
    return wrong
  })
}

/**
 * The vault page's review of an approval or an approval group
 * (C-sentence-approval-form): the signing sentence opens it, and the passkey
 * button is the only button beside the quiet link to Deny. Returns what is
 * wrong, each with what to do; null on any other view.
 */
export async function checkSigningReview(page) {
  return page.evaluate(() => {
    const tap = document.getElementById("ceremony-approve")
    if (!/^#approvals?=/.test(location.hash) || !tap?.checkVisibility()) return null
    const wrong = []
    const sentences = [...document.querySelectorAll("#ceremony-main .sign-sentence")]
    const [sentence] = sentences
    if (sentences.length !== 1) {
      wrong.push(`the review holds ${sentences.length} signing sentences; open it with one, built by sentenceOf in app.js from the signed values`)
    } else if (!sentence.checkVisibility() || !/^Let \S/.test(sentence.textContent)) {
      wrong.push(`the signing sentence is hidden or does not start with "Let": "${sentence.textContent.slice(0, 60)}"; build it with sentenceOf in app.js from the signed values`)
    } else if (sentence.parentElement.firstElementChild !== sentence) {
      wrong.push("something stands above the signing sentence in its section; put it under the sentence")
    }
    const row = tap.parentElement
    if (row.firstElementChild !== tap || row.querySelectorAll("button").length !== 1) {
      wrong.push("the passkey button is not the first and only button of its row; make any other action a link, as tapFoot in app.js does")
    }
    return wrong
  })
}
