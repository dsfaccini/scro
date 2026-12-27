import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import { distinguishingGlobValue, Glob, globMatches, globSampleChars, sampleGlobCells } from "./pattern"

const matchesWithCase = (pattern: string, value: string, caseFold: boolean): boolean =>
  caseFold ? globMatches(pattern.toLowerCase(), value.toLowerCase()) : globMatches(pattern, value)

describe("glob pattern sampling", () => {
  it("picks a non-Glob unmatched sentinel that avoids prefix patterns such as _*", () => {
    const patterns = ["_*", "a*", "0*", "-*", "!*", "/prod/*"]
    for (const p of patterns) {
      assert.isTrue(Schema.is(Glob)(p), `expected valid Glob: ${p}`)
    }
    const cells = sampleGlobCells(patterns)
    assert.isDefined(cells)
    if (cells === undefined) return

    const other = cells.find((c) => c.isOther === true)
    assert.isDefined(other)
    if (other === undefined) return
    assert.strictEqual(other.label, "(other)")
    assert.isFalse(Schema.is(Glob)(other.value))
    assert.isFalse(other.value.startsWith("_"))
    for (const p of patterns) {
      assert.isFalse(globMatches(p, other.value), `sentinel ${other.value} should not match ${p}`)
    }
  })

  it("still distinguishes when an explicit ~* pattern is supplied directly", () => {
    const cells = sampleGlobCells(["~*", "_*"])
    assert.isDefined(cells)
    if (cells === undefined) return
    const other = cells.find((c) => c.isOther === true)
    assert.isDefined(other)
    if (other === undefined) return
    assert.isFalse(globMatches("~*", other.value))
    assert.isFalse(globMatches("_*", other.value))
  })

  it("distinguishes overlapping and nested prefixes from every narrower pattern", () => {
    const patterns = ["ci-*", "ci-a*", "ci-ab*", "ci-a", "ci-sample*", "ci-~*"]
    const cells = sampleGlobCells(patterns)
    assert.isDefined(cells)
    if (cells === undefined) return

    for (const cell of cells) {
      if (cell.isOther === true) {
        for (const p of patterns) {
          assert.isFalse(globMatches(p, cell.value), `other sample ${cell.value} matched ${p}`)
        }
        continue
      }
      if (!cell.label.endsWith("*")) {
        assert.strictEqual(cell.value, cell.label)
        continue
      }
      const prefix = cell.label.slice(0, -1)
      assert.isTrue(globMatches(cell.label, cell.value))
      for (const p of patterns) {
        if (p === cell.label) continue
        if (!p.endsWith("*")) {
          assert.isFalse(globMatches(p, cell.value), `prefix sample ${cell.label} -> ${cell.value} matched exact ${p}`)
        } else {
          const q = p.slice(0, -1)
          const isBroader = prefix.startsWith(q)
          assert.strictEqual(
            globMatches(p, cell.value),
            isBroader,
            `prefix sample ${cell.label} -> ${cell.value} against ${p}`,
          )
        }
      }
    }
  })

  it("folds case during sampling when caseFold is enabled", () => {
    const patterns = ["CI-*", "ci-a*", "Ci-B", "ci-~*", "ci-*"]
    const cells = sampleGlobCells(patterns, { caseFold: true })
    assert.isDefined(cells)
    if (cells === undefined) return

    // Case-equivalent duplicates ("CI-*" and "ci-*") collapse to a single cell.
    assert.strictEqual(cells.filter((c) => c.label === "ci-*").length, 1)

    const ciCell = cells.find((c) => c.label === "ci-*")
    assert.isDefined(ciCell)
    if (ciCell === undefined) return
    assert.isTrue(matchesWithCase("CI-*", ciCell.value, true))
    assert.isFalse(matchesWithCase("ci-a*", ciCell.value, true))
    assert.isFalse(matchesWithCase("Ci-B", ciCell.value, true))
    assert.isFalse(matchesWithCase("ci-~*", ciCell.value, true))

    const other = cells.find((c) => c.isOther === true)
    assert.isDefined(other)
    if (other === undefined) return
    for (const p of patterns) {
      assert.isFalse(matchesWithCase(p, other.value, true))
    }
  })

  it("returns undefined when patterns exhaust the distinguishing alphabet", () => {
    const allNext = globSampleChars.map((c) => `ci-${c}*`)
    assert.isUndefined(distinguishingGlobValue("ci-", allNext))
    assert.isUndefined(sampleGlobCells(["ci-*", ...allNext]))

    // Case-folded exhaustion via uppercase patterns also returns undefined.
    const upperExhaust = globSampleChars.map((c) => `CI-${c.toUpperCase()}*`)
    assert.isUndefined(distinguishingGlobValue("ci-", upperExhaust, { caseFold: true }))
    assert.isUndefined(sampleGlobCells(["CI-*", ...upperExhaust], { caseFold: true }))
  })
})
