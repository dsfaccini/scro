/** The approval page's sentence and its Deny screen, as a person works them (C-sentence-approval-form). */
import type { Page } from "playwright-core"
import { assert } from "vitest"
import { checkDecisionScreen } from "../../../../scripts/browser-a11y-checks.mjs"

/** The picker behind a word of the sentence, by its accessible name, such as "How long". */
export const word = (page: Page, name: string) => page.getByRole("combobox", { name, exact: true })

/** The choices of a picker, `!` after one not offered. */
export const choices = (page: Page, name: string): Promise<ReadonlyArray<string>> =>
  word(page, name)
    .locator("option")
    .evaluateAll((options) => options.map((o) => `${o.textContent}${o instanceof HTMLOptionElement && o.disabled ? "!" : ""}`))

/** Picks the choice whose text `text` matches. No pick moves the buttons from the screen's end. */
export const pickWord = async (page: Page, name: string, text: RegExp) => {
  const select = word(page, name)
  await select.waitFor()
  const value = await select.locator("option").filter({ hasText: text }).first().getAttribute("value")
  assert.isNotNull(value, `${name} has no choice ${String(text)}`)
  await select.selectOption(value)
  assert.strictEqual(await page.locator(".ask .ask-foot").count(), 1, "the approval screen keeps the .ask its check reads")
  assert.strictEqual((await checkDecisionScreen(page)).join("\n"), "", `after ${name} became ${String(text)}`)
}

/** What the sentence says, without the choices behind its words. */
export const says = (page: Page): Promise<string> =>
  page.locator(".ask-sentence").evaluate((heading) => {
    const copy = heading.cloneNode(true)
    if (!(copy instanceof HTMLElement)) return ""
    for (const select of copy.querySelectorAll("select")) select.remove()
    return (copy.textContent ?? "").replace(/\s+/g, " ").trim()
  })

/** Denies the open approval on the Deny screen: this request, or for an hour. */
export const denyOpen = async (page: Page, reach: "once" | "hour" = "once") => {
  await page.getByRole("button", { name: "Deny", exact: true }).click()
  const far = word(page, "How far this goes")
  await far.waitFor()
  if (reach === "hour") await far.selectOption("hour")
  await page.locator(".ask-no").getByRole("button", { name: /^Deny/ }).click()
}
