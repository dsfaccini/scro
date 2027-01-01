import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import {
  changelogUrlPrefix,
  compareSemver,
  isNewerRelease,
  parseReleaseManifestText,
  parseRunningSemver,
  parseStableSemver,
  rollbackCommand,
  rollbackCommandFor,
  UpdateNotice,
  UpdateStatusResponse,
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

  it("rejects prereleases, v prefixes, leading zeros, and unsafe integers", () => {
    for (const version of [
      "v0.14.1",
      "0.14.1-rc.1",
      "0.14.1+build.1",
      "01.2.3",
      "0.14",
      "dev",
      "",
      "9007199254740993.0.0",
    ]) {
      assert.isNull(parseStableSemver(version), version)
      assert.isNull(validateReleaseManifest({ ...validManifest, version }), version)
    }
    assert.isNull(parseRunningSemver("v9007199254740993.0.0"))
  })

  it("rejects unexpected keys, missing keys, wrong schema version, and duplicate JSON keys including Unicode escapes", () => {
    assert.isNull(validateReleaseManifest({ ...validManifest, extra: true }))
    const { summary: _omit, ...missing } = validManifest
    assert.isNull(validateReleaseManifest(missing))
    assert.isNull(validateReleaseManifest({ ...validManifest, v: 2 }))
    assert.isNull(validateReleaseManifest({ ...validManifest, v: "1" }))

    const dupText =
      '{"v":1,"version":"0.14.1","version":"0.14.2","publishedAt":"2026-12-31T20:00:00Z","changelogUrl":"https://scro.dev/docs/reference/changelog/#v0141--2026-12-31","summary":"Ok","security":false,"estimatedDuration":"~2–3 min","noRollback":false}'
    assert.isNull(parseReleaseManifestText(dupText))

    const escapedDupText =
      '{"v":1,"version":"0.14.1","publishedAt":"2026-12-31T20:00:00Z","changelogUrl":"https://scro.dev/docs/reference/changelog/#v0141--2026-12-31","summary":"Ok","security":true,"\\u0073ecurity":false,"estimatedDuration":"~2–3 min","noRollback":false}'
    assert.isNull(parseReleaseManifestText(escapedDupText))
  })

  it("rejects bidi controls, C1 controls, line/paragraph separators, and lone surrogates", () => {
    for (const bad of ["ok\u202ehidden", "ok\u0085next", "ok\u2028line", "ok\u2029para", "ok\ud800lone"]) {
      assert.isNull(validateReleaseManifest({ ...validManifest, summary: bad }), JSON.stringify(bad))
      assert.isNull(validateReleaseManifest({ ...validManifest, estimatedDuration: bad }), JSON.stringify(bad))
    }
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

  it("constrains UpdateNotice Effect Schema version and changelogUrl", () => {
    const decodeNotice = Schema.decodeUnknownOption(UpdateNotice)
    const notice = {
      version: "0.14.1",
      publishedAt: validManifest.publishedAt,
      changelogUrl: validManifest.changelogUrl,
      summary: validManifest.summary,
      security: false,
      estimatedDuration: validManifest.estimatedDuration,
      noRollback: false,
    }
    assert.strictEqual(decodeNotice(notice)._tag, "Some")
    assert.strictEqual(decodeNotice({ ...notice, version: "v0.14.1" })._tag, "None")
    assert.strictEqual(decodeNotice({ ...notice, version: "0.14.1; id" })._tag, "None")
    assert.strictEqual(decodeNotice({ ...notice, changelogUrl: "javascript:alert(1)" })._tag, "None")
    assert.strictEqual(decodeNotice({ ...notice, changelogUrl: "https://example.com/#v0141" })._tag, "None")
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
  it("matches vm.md scro-host upgrade and rollback commands and rejects invalid versions", () => {
    const cmd = upgradeCommandFor("0.14.1")
    assert.include(cmd, "SCRO_VERSION=v0.14.1")
    assert.include(cmd, "scro-host upgrade")
    assert.include(cmd, "scro-host upgrade --apply")
    assert.include(rollbackCommand, "scro-host upgrade --rollback")
    assert.strictEqual(rollbackCommandFor("other"), rollbackCommand)

    for (const bad of ["v0.14.1", "0.14.1-rc.1", "0.14.1; rm -rf /", ""]) {
      assert.throws(() => upgradeCommandFor(bad))
      assert.throws(() => upgradeCommandFor(bad, "laptop"))
    }
  })

  it("returns laptop bundle staging and sudo scro setup laptop --upgrade commands when deployment is laptop", () => {
    const cmd = upgradeCommandFor("0.14.1", "laptop")
    assert.include(cmd, "SCRO_VERSION=v0.14.1")
    assert.include(cmd, "scro-laptop-$SCRO_VERSION-$PLATFORM.tar.gz")
    assert.include(cmd, "sudo scro setup laptop --upgrade --bundle")
    assert.notInclude(cmd, "scro-host")
    assert.notInclude(cmd, "ssh ")

    const rb = rollbackCommandFor("laptop")
    assert.include(rb, "sudo scro setup laptop --upgrade --bundle")
    assert.notInclude(rb, "scro-host")

    const decoded = Schema.decodeUnknownSync(UpdateStatusResponse)({
      runningVersion: "v0.14.0",
      deployment: "laptop",
      autoCheck: true,
      lockedByEnv: false,
      checkedAt: 1000,
      lastError: null,
      dismissedVersion: null,
      latest: null,
      updateAvailable: false,
      noticeVisible: false,
    })
    assert.strictEqual(decoded.deployment, "laptop")
  })
})
