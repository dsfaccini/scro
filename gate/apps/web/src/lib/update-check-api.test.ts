import { assert, describe, it } from "@effect/vitest"
import {
  changelogUrlPrefix,
  compareSemver,
  isNewerRelease,
  parseReleaseManifestText,
  parseRunningSemver,
  parseStableSemver,
  rollbackCommand,
  upgradeCommandFor,
  validateReleaseManifest,
} from "./update-check-api"

const validManifest = {
  v: 1,
  version: "0.14.1",
  publishedAt: "2026-12-31T20:00:00Z",
  changelogUrl: `${changelogUrlPrefix}v0141--2026-12-31`,
  summary: "Fix update notice timing.",
  security: false,
  estimatedDuration: "~2–3 min",
  noRollback: false,
}

describe("update-check manifest validation", () => {
  it("accepts a valid v: 1 manifest", () => {
    const parsed = validateReleaseManifest(validManifest)
    assert.deepStrictEqual(parsed, validManifest)
    const fromText = parseReleaseManifestText(JSON.stringify(validManifest))
    assert.deepStrictEqual(fromText, validManifest)
  })

  it("rejects prereleases, v prefixes, and leading zeros", () => {
    for (const version of ["v0.14.1", "0.14.1-rc.1", "0.14.1+build.1", "01.2.3", "0.14", "dev", ""]) {
      assert.isNull(parseStableSemver(version), version)
      assert.isNull(validateReleaseManifest({ ...validManifest, version }), version)
    }
  })

  it("rejects unexpected keys, missing keys, wrong schema version, and duplicate JSON keys", () => {
    assert.isNull(validateReleaseManifest({ ...validManifest, extra: true }))
    const { summary: _omit, ...missing } = validManifest
    assert.isNull(validateReleaseManifest(missing))
    assert.isNull(validateReleaseManifest({ ...validManifest, v: 2 }))
    assert.isNull(validateReleaseManifest({ ...validManifest, v: "1" }))
    const dupText =
      '{"v":1,"version":"0.14.1","version":"0.14.2","publishedAt":"2026-12-31T20:00:00Z","changelogUrl":"https://scro.dev/docs/reference/changelog/#v0141--2026-12-31","summary":"Ok","security":false,"estimatedDuration":"~2–3 min","noRollback":false}'
    assert.isNull(parseReleaseManifestText(dupText))
  })

  it("rejects bad changelogUrl, timestamps, strings, and non-booleans", () => {
    assert.isNull(validateReleaseManifest({ ...validManifest, changelogUrl: "https://example.com/#v0141" }))
    assert.isNull(validateReleaseManifest({ ...validManifest, changelogUrl: `${changelogUrlPrefix}` }))
    assert.isNull(validateReleaseManifest({ ...validManifest, changelogUrl: `${changelogUrlPrefix}bad!slug` }))
    assert.isNull(validateReleaseManifest({ ...validManifest, publishedAt: "2026-12-31T20:00:00+00:00" }))
    assert.isNull(validateReleaseManifest({ ...validManifest, publishedAt: "2026-02-30T20:00:00Z" }))
    assert.isNull(validateReleaseManifest({ ...validManifest, summary: "" }))
    assert.isNull(validateReleaseManifest({ ...validManifest, summary: " leading" }))
    assert.isNull(validateReleaseManifest({ ...validManifest, summary: "line1\nline2" }))
    assert.isNull(validateReleaseManifest({ ...validManifest, summary: "x".repeat(201) }))
    assert.isNull(validateReleaseManifest({ ...validManifest, estimatedDuration: "x".repeat(65) }))
    assert.isNull(validateReleaseManifest({ ...validManifest, security: "false" }))
    assert.isNull(validateReleaseManifest({ ...validManifest, noRollback: 0 }))
  })

  it("rejects malformed JSON text cleanly", () => {
    assert.isNull(parseReleaseManifestText("{not json"))
    assert.isNull(parseReleaseManifestText("[]"))
    assert.isNull(parseReleaseManifestText("null"))
  })
})

describe("semver comparison", () => {
  it("compares running versions against stable releases", () => {
    assert.isBelow(compareSemver([0, 14, 0], [0, 14, 1]), 0)
    assert.strictEqual(compareSemver([0, 14, 0], [0, 14, 0]), 0)
    assert.isAbove(compareSemver([0, 15, 0], [0, 14, 9]), 0)

    assert.isTrue(isNewerRelease("0.14.0", "0.14.1"))
    assert.isTrue(isNewerRelease("v0.14.0", "0.15.0"))
    assert.isFalse(isNewerRelease("v0.14.0", "0.14.0"))
    assert.isFalse(isNewerRelease("v0.14.1", "0.14.0"))
    assert.isFalse(isNewerRelease("v0.14.0-4-g92077e7", "0.14.0"))
    assert.isTrue(isNewerRelease("v0.14.0-4-g92077e7", "0.14.1"))
    assert.isFalse(isNewerRelease("dev", "0.14.1"))
    assert.isFalse(isNewerRelease("v0.14.0", "0.14.1-rc.1"))
    assert.isNull(parseRunningSemver("0.14.0-rc.1"))
  })
})

describe("upgrade commands", () => {
  it("matches vm.md scro-host upgrade and rollback commands", () => {
    const cmd = upgradeCommandFor("0.14.1")
    assert.include(cmd, "SCRO_VERSION=v0.14.1")
    assert.include(cmd, "scro-host upgrade")
    assert.include(cmd, "scro-host upgrade --apply")
    assert.include(rollbackCommand, "scro-host upgrade --rollback")
  })
})
