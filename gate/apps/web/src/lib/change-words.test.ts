import { assert, describe, it } from "vitest"
import { changeText, mergeSameChanges, sharedPath } from "./change-words"

const advisories = "https://api.github.com/repos/pydantic/pydantic-ai/security-advisories/"

describe("change words", () => {
  it("merges changes from the same value to the same value, keeping each label", () => {
    const before = `${advisories}GHSA-ab1e-0bad-1dea`
    const after = `${advisories}GHSA-0dab-be1e-10ad`
    assert.deepStrictEqual(
      mergeSameChanges([
        { label: "URL", before, after },
        { label: "URL as sent", before, after },
        { label: "Head", before: "abc", after: "def" },
      ]),
      [
        { label: "URL and URL as sent", before, after },
        { label: "Head", before: "abc", after: "def" },
      ],
    )
  })

  it("says the shared start of two URLs once, cut at a slash", () => {
    assert.strictEqual(
      changeText({ label: "URL", before: `${advisories}GHSA-ab1e-0bad-1dea`, after: `${advisories}GHSA-0dab-be1e-10ad` }),
      `GHSA-ab1e-0bad-1dea → GHSA-0dab-be1e-10ad, under ${advisories}`,
    )
    // The shared start stops at the last slash before the values differ, so an id is never cut in two.
    assert.strictEqual(sharedPath(`${advisories}GHSA-aaaa`, `${advisories}GHSA-bbbb`), advisories)
  })

  it("leaves out a value the earlier intent did not have", () => {
    assert.deepStrictEqual(
      mergeSameChanges([
        { label: "git.push forced", before: null, after: "false" },
        { label: "Check", before: "success", after: null },
      ]),
      [{ label: "Check", before: "success", after: null }],
    )
  })

  it("shows short and missing values whole", () => {
    assert.strictEqual(changeText({ label: "Base", before: "main", after: "dev" }), "main → dev")
    assert.strictEqual(changeText({ label: "Check", before: null, after: "success" }), "none → success")
    assert.strictEqual(sharedPath("a/b/c", "a/b/d"), "")
  })
})
