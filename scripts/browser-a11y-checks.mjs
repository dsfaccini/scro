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
 *
 * @param {import("playwright-core").Page} page
 * @param {{ minSize?: number, waivers?: ReadonlyArray<{ selector: string, reason?: string }> }} [options]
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
export async function checkActiveFocusNotObscured(
  page,
  stickySelectors = [".top-edge", ".topbar", ".draft-bar", ".fab", ".g-fab", ".ask-foot", ".key-foot", ".tap-foot"],
) {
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
    const barPos = getComputedStyle(bar).position
    const isPinned = barPos === "sticky" || barPos === "fixed"
    const barRect = bar.getBoundingClientRect()
    const top = view.querySelector(".ask-top")
    if (top && shown(top)) {
      const topOverflowY = getComputedStyle(top).overflowY
      if (topOverflowY === "hidden" || topOverflowY === "clip" || topOverflowY === "auto" || topOverflowY === "scroll") {
        wrong.push(`.ask-top must not clip warnings or decision content (overflow-y: ${topOverflowY})`)
      }
    }
    const notes = view.querySelector(".ask-notes")
    const more = view.querySelector(".ask-more")
    if (notes && shown(notes)) {
      const notesStyle = getComputedStyle(notes)
      if (notesStyle.maskImage !== "none" || notesStyle.webkitMaskImage !== "none") {
        wrong.push(".ask-notes must not fade out warnings with a mask; switch .ask-foot to normal flow instead")
      }
      if (notesStyle.overflowY === "auto" || notesStyle.overflowY === "scroll" || notesStyle.overflowY === "hidden" || notesStyle.overflowY === "clip") {
        wrong.push(".ask-notes must not clip or scroll warnings independently; let them show in full above .ask-foot")
      }
      const notesRect = notes.getBoundingClientRect()
      if (notesRect.bottom > barRect.top + 1) {
        wrong.push(`.ask-notes ends ${Math.round(notesRect.bottom - barRect.top)}px below .ask-foot.top; never clip a warning behind .ask-foot`)
      }
      const seenNotes = new Set()
      for (const note of notes.querySelectorAll(".ask-note")) {
        if (!shown(note)) continue
        const key = (note.textContent || "").replace(/\s+/g, " ").trim()
        if (key !== "" && seenNotes.has(key)) {
          wrong.push(`duplicate warning in .ask-notes: "${key.slice(0, 60)}"`)
        }
        seenNotes.add(key)
      }
    }
    const gap = window.innerHeight - barRect.bottom
    if (window.matchMedia("(width < 45rem)").matches) {
      if (isPinned && Math.abs(gap) > 1) {
        wrong.push(`the pinned buttons end ${Math.round(gap)}px above the screen's end; keep .ask-foot.is-sticky pinned at bottom: 0`)
      }
      if (!isPinned && !denying && more && shown(more)) {
        const moreRect = more.getBoundingClientRect()
        if (barRect.bottom > moreRect.top + 1) {
          wrong.push(".ask-foot in normal flow must sit before Request details (.ask-more)")
        }
      }
    }

    for (const el of view.querySelectorAll('select:not(.ask-word *), fieldset, [aria-pressed], [role="combobox"], [role="listbox"], [role="switch"], [role="radio"], [role="spinbutton"], input:is([type="radio"], [type="checkbox"], [type="range"], [type="number"]), :is(.ask-body, .ask-top, .ask-after) .btn')) {
      if (shown(el)) wrong.push(`${name(el)} is a choice outside the sentence; make it a word with a picker (Word in ApprovalDecision.tsx), or an .ask-link when it picks nothing`)
    }
    for (const el of view.querySelectorAll(".ask-word")) {
      if (!shown(el)) continue
      const { backgroundColor, paddingLeft, paddingRight } = getComputedStyle(el)
      const plain = backgroundColor === "rgba(0, 0, 0, 0)" && parseFloat(paddingLeft) + parseFloat(paddingRight) > 0
      // A word that may stand for several values opens a sheet of checkboxes (SeveralWord.tsx) instead of the device's picker.
      const sheet = el.getAttribute("aria-haspopup") === "dialog" ? document.getElementById(el.getAttribute("aria-controls") ?? "") : null
      const choices = sheet === null ? el.querySelectorAll("option") : sheet.querySelectorAll('input[type="checkbox"]')
      if (plain || choices.length < 2) {
        wrong.push(`${name(el)} looks like plain text or has nothing else to pick, but keeps a picker's padding; show it as a <b>, as Word in ApprovalDecision.tsx does`)
      }
    }
    // The calm strip for text a policy redacted keeps its box: it warns of nothing.
    for (const el of view.querySelectorAll(".ask-anchor > *, .ask-notes > :not(.is-calm), :is(.ask-body, .ask-top, .ask-after) > p, :is(.ask-note, .banner, .same-address-strip):not(.is-calm)")) {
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

/**
 * Verifies primary action controls are visible, not clipped horizontally or by
 * an overflow-hiding ancestor, reachable via scrolling into the viewport, and
 * not covered by a sticky bar or overlay.
 *
 * `requireAnyOf` optionally asserts at least one matching visible primary
 * action exists on the screen.
 *
 * @param {import("playwright-core").Page} page
 * @param {{ selectors?: ReadonlyArray<string>, requireAnyOf?: ReadonlyArray<string> }} [options]
 */
export async function checkPrimaryActionsReachable(
  page,
  {
    selectors = [
      ".ask-foot .ask-buttons button",
      "#ceremony-approve",
      "#key-store",
      "#tap-approve",
      "#key-paste-use",
      "#key-read",
      "#key-failed button",
    ],
    requireAnyOf = [],
  } = {},
) {
  return page.evaluate(
    async ({ sels, reqSels }) => {
      const frame = () => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))
      const [savedX, savedY] = [window.scrollX, window.scrollY]
      const modal = document.querySelector("dialog:modal")
      const scope = modal ?? document

      const isVisible = (el) => {
        if (!(el instanceof HTMLElement)) return false
        if (el.closest("[hidden], .sr-only, .visually-hidden")) return false
        if (typeof el.checkVisibility === "function" && !el.checkVisibility({ visibilityProperty: true, opacityProperty: true })) {
          return false
        }
        const cs = getComputedStyle(el)
        if (cs.display === "none" || cs.visibility === "hidden" || parseFloat(cs.opacity) === 0) return false
        const r = el.getBoundingClientRect()
        return r.width > 1 && r.height > 1
      }

      const describe = (el) => {
        const tag = el.tagName.toLowerCase()
        const id = el.id ? `#${el.id}` : ""
        const cls = typeof el.className === "string" && el.className.trim() ? `.${el.className.trim().split(/\s+/).slice(0, 2).join(".")}` : ""
        const text = (el.textContent || el.getAttribute("aria-label") || "").replace(/\s+/g, " ").trim().slice(0, 40)
        return `${tag}${id}${cls}${text ? ` "${text}"` : ""}`
      }

      const seen = new Set()
      const targets = []
      for (const sel of sels) {
        for (const el of scope.querySelectorAll(sel)) {
          if (seen.has(el) || !isVisible(el)) continue
          seen.add(el)
          targets.push(el)
        }
      }

      const failures = []
      if (reqSels.length > 0) {
        const hasRequired = reqSels.some((sel) => [...scope.querySelectorAll(sel)].some(isVisible))
        if (!hasRequired) {
          failures.push({
            reason: "missing-primary-action",
            expected: reqSels,
          })
        }
      }

      for (const el of targets) {
        el.scrollIntoView({ block: "center", inline: "nearest" })
        await frame()
        const r = el.getBoundingClientRect()
        const vw = window.innerWidth
        const vh = window.innerHeight
        const label = describe(el)

        if (r.left < -1 || r.right > vw + 1) {
          failures.push({
            reason: "clipped-horizontally",
            element: label,
            rect: { left: Math.round(r.left), right: Math.round(r.right), top: Math.round(r.top), bottom: Math.round(r.bottom) },
            viewport: { width: vw, height: vh },
          })
          continue
        }

        if (r.top < -1 || r.bottom > vh + 1) {
          failures.push({
            reason: "unreachable-offscreen",
            element: label,
            rect: { left: Math.round(r.left), right: Math.round(r.right), top: Math.round(r.top), bottom: Math.round(r.bottom) },
            viewport: { width: vw, height: vh },
          })
          continue
        }

        // Verify no overflow:hidden/clip ancestor clips the button.
        let clippedBy = null
        let parent = el.parentElement
        while (parent && parent !== document.body && parent !== document.documentElement) {
          const pcs = getComputedStyle(parent)
          const ox = pcs.overflowX
          const oy = pcs.overflowY
          if (ox === "hidden" || ox === "clip" || oy === "hidden" || oy === "clip") {
            const pr = parent.getBoundingClientRect()
            const cutX = (ox === "hidden" || ox === "clip") && (r.left < pr.left - 2 || r.right > pr.right + 2)
            const cutY = (oy === "hidden" || oy === "clip") && (r.top < pr.top - 2 || r.bottom > pr.bottom + 2)
            if (cutX || cutY) {
              clippedBy = describe(parent)
              break
            }
          }
          parent = parent.parentElement
        }
        if (clippedBy !== null) {
          failures.push({
            reason: "clipped-by-ancestor",
            element: label,
            ancestor: clippedBy,
          })
          continue
        }

        // Verify the button center is not covered by an unrelated overlay or sticky bar.
        const cx = Math.min(vw - 1, Math.max(0, r.left + r.width / 2))
        const cy = Math.min(vh - 1, Math.max(0, r.top + r.height / 2))
        const hit = document.elementFromPoint(cx, cy)
        const covered = hit !== null && hit !== el && !el.contains(hit) && !hit.contains(el)
        if (covered) {
          failures.push({
            reason: "obscured-by-overlay",
            element: label,
            coveredBy: describe(hit),
            point: { x: Math.round(cx), y: Math.round(cy) },
          })
        }
      }

      window.scrollTo(savedX, savedY)
      return { ok: failures.length === 0, checked: targets.length, failures }
    },
    { sels: selectors, reqSels: requireAnyOf },
  )
}

/**
 * Detects visible text overlapping unrelated visible text on screen using
 * Range line-box geometry, ignoring visually hidden helpers, `<select>` /
 * `<option>` elements (such as `.ask-word select` / `.time-word select`),
 * closed `<details>` bodies, clipped scroll regions, and opaque sticky/fixed
 * chrome floating over normal-flow scrolled content.
 */
export async function checkNoTextOverlap(page) {
  return page.evaluate(() => {
    const modal = document.querySelector("dialog:modal")
    const root = modal ?? document.body
    if (!root) return { ok: true, failures: [] }

    const skipTags = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "SVG", "OPTION", "SELECT", "TITLE"])
    const blockDisplays = new Set(["block", "flex", "grid", "list-item", "table", "table-cell", "table-row", "flow-root", "inline-block", "inline-flex", "inline-grid"])

    const isHiddenAncestor = (el) => {
      if (skipTags.has(el.tagName)) return true
      if (el.closest('[hidden], .sr-only, .visually-hidden, .skip-link, .skip, [aria-hidden="true"], dialog:not([open])')) {
        return true
      }
      // Text inside a closed <details> (outside its <summary>) is hidden.
      const details = el.closest("details:not([open])")
      if (details) {
        const summary = details.querySelector(":scope > summary")
        if (!summary || !summary.contains(el)) return true
      }
      if (typeof el.checkVisibility === "function" && !el.checkVisibility({ visibilityProperty: true, opacityProperty: true })) {
        return true
      }
      const cs = getComputedStyle(el)
      if (cs.display === "none" || cs.visibility === "hidden" || parseFloat(cs.opacity) < 0.05 || parseFloat(cs.fontSize) < 1) {
        return true
      }
      if (cs.clipPath === "inset(50%)" || cs.clip === "rect(0px, 0px, 0px, 0px)") {
        return true
      }
      const selfRect = el.getBoundingClientRect()
      if (selfRect.width <= 2 && selfRect.height <= 2 && (cs.overflowX !== "visible" || cs.overflowY !== "visible")) {
        return true
      }
      return false
    }

    const stickyLayerOf = (el) => {
      let cur = el
      while (cur && cur !== document.body && cur !== document.documentElement) {
        const cs = getComputedStyle(cur)
        if (cs.position === "fixed" || cs.position === "sticky") return cur
        cur = cur.parentElement
      }
      return null
    }

    const parseAlpha = (bg) => {
      if (!bg || bg === "transparent") return 0
      const m = bg.match(/^rgba?\(\s*[\d.]+\s*,\s*[\d.]+\s*,\s*[\d.]+\s*(?:,\s*([\d.]+)\s*)?\)$/)
      if (m) return m[1] === undefined ? 1 : parseFloat(m[1])
      const slash = bg.match(/\/\s*([\d.]+)(%?)\s*\)$/)
      if (slash) return slash[2] === "%" ? parseFloat(slash[1]) / 100 : parseFloat(slash[1])
      return 1
    }

    const hasOpaqueBackgroundWithinLayer = (el, layer) => {
      let cur = el
      while (cur) {
        if (parseAlpha(getComputedStyle(cur).backgroundColor) >= 0.9) return true
        if (cur === layer) break
        cur = cur.parentElement
      }
      return false
    }

    const closestBlock = (el) => {
      let cur = el
      while (cur && cur !== document.body) {
        if (blockDisplays.has(getComputedStyle(cur).display)) return cur
        cur = cur.parentElement
      }
      return document.body
    }

    const clipToAncestors = (el, r) => {
      let left = r.left
      let top = r.top
      let right = r.right
      let bottom = r.bottom
      let cur = el
      while (cur && cur !== document.body && cur !== document.documentElement) {
        const cs = getComputedStyle(cur)
        if (cs.overflowX !== "visible" || cs.overflowY !== "visible") {
          const cr = cur.getBoundingClientRect()
          if (cs.overflowX !== "visible") {
            left = Math.max(left, cr.left)
            right = Math.min(right, cr.right)
          }
          if (cs.overflowY !== "visible") {
            top = Math.max(top, cr.top)
            bottom = Math.min(bottom, cr.bottom)
          }
        }
        cur = cur.parentElement
      }
      if (right - left <= 2 || bottom - top <= 2) return null
      return { left, top, right, bottom, width: right - left, height: bottom - top }
    }

    const items = []
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT)
    let node
    while ((node = walker.nextNode()) !== null) {
      const raw = node.nodeValue || ""
      if (!raw.trim()) continue
      const el = node.parentElement
      if (!el || isHiddenAncestor(el)) continue
      const range = document.createRange()
      range.selectNodeContents(node)
      const layer = stickyLayerOf(el)
      const block = closestBlock(el)
      const snippet = raw.replace(/\s+/g, " ").trim().slice(0, 48)
      for (const rect of range.getClientRects()) {
        if (rect.width <= 2 || rect.height <= 2) continue
        const clipped = clipToAncestors(el, rect)
        if (!clipped) continue
        items.push({ el, block, layer, snippet, rect: clipped })
      }
    }

    const failures = []
    for (let i = 0; i < items.length && failures.length < 20; i++) {
      const a = items[i]
      for (let j = i + 1; j < items.length && failures.length < 20; j++) {
        const b = items[j]
        if (a.el === b.el || a.el.contains(b.el) || b.el.contains(a.el)) continue
        const ox = Math.min(a.rect.right, b.rect.right) - Math.max(a.rect.left, b.rect.left)
        if (ox <= 4) continue
        const oy = Math.min(a.rect.bottom, b.rect.bottom) - Math.max(a.rect.top, b.rect.top)
        if (oy <= 4) continue

        // Opaque sticky/fixed chrome naturally sits over normal-flow scrolled body text,
        // but transparent sticky chrome, sticky-on-sticky collisions, and .ask-foot covering
        // .ask-notes at scroll top (scrollY === 0) are real overlap defects.
        const exactlyOneSticky = (a.layer === null) !== (b.layer === null)
        if (exactlyOneSticky) {
          const stickyItem = a.layer !== null ? a : b
          const normalItem = a.layer !== null ? b : a
          const noteBehindFoot =
            window.scrollY === 0 &&
            stickyItem.layer.classList.contains("ask-foot") &&
            normalItem.el.closest(".ask-notes") !== null
          if (!noteBehindFoot && hasOpaqueBackgroundWithinLayer(stickyItem.el, stickyItem.layer)) continue
        }

        const minH = Math.min(a.rect.height, b.rect.height)
        const minArea = Math.min(a.rect.width * a.rect.height, b.rect.width * b.rect.height)
        const overlapArea = ox * oy
        const verticalRatio = oy / minH
        const areaRatio = overlapArea / minArea

        // Same block inline neighbors can slightly touch ascenders/descenders across wrapped lines;
        // require deeper vertical overlap (>50%) for same-block text vs >35% across distinct blocks.
        const threshold = a.block === b.block ? 0.5 : 0.35
        if (verticalRatio > threshold && areaRatio > 0.25) {
          failures.push({
            first: a.snippet,
            second: b.snippet,
            overlapPx: { width: Math.round(ox), height: Math.round(oy) },
          })
        }
      }
    }
    return { ok: failures.length === 0, failures }
  })
}
