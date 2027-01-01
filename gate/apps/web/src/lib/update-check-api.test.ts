import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import { chmodSync, mkdirSync, mkdtempDisposableSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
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

  it("executes the laptop upgrade snippet fail-closed on checksum mismatch and tar extraction failure without invoking sudo scro setup laptop", () => {
    using root = mkdtempDisposableSync(join(tmpdir(), "scro-upgrade-snippet-"))
    const binDir = join(root.path, "bin")
    const fixturesDir = join(root.path, "fixtures")
    const sudoLog = join(root.path, "sudo.log")
    mkdirSync(binDir, { mode: 0o755 })
    mkdirSync(fixturesDir, { mode: 0o755 })

    const bundleName = "scro-laptop-v0.14.1-linux-x64.tar.gz"
    const payload = Buffer.from("synthetic-laptop-bundle-archive\n", "utf8")
    const validSha = createHash("sha256").update(payload).digest("hex")
    const badSha = "0".repeat(64)

    writeFileSync(join(fixturesDir, bundleName), payload)
    writeFileSync(join(fixturesDir, "SHA256SUMS.good"), `${validSha}  ${bundleName}\n`)
    writeFileSync(join(fixturesDir, "SHA256SUMS.bad"), `${badSha}  ${bundleName}\n`)

    const writeStub = (name: string, body: string) => {
      const p = join(binDir, name)
      writeFileSync(p, `#!/bin/sh\n${body}\n`, { mode: 0o755 })
      chmodSync(p, 0o755)
    }

    // Stub curl reads fixture files into `-o <dest>`.
    writeStub(
      "curl",
      [
        'out=""',
        'url=""',
        'while [ $# -gt 0 ]; do',
        '  case "$1" in',
        '    -o) out="$2"; shift 2 ;;',
        '    -*) shift ;;',
        '    *) url="$1"; shift ;;',
        '  esac',
        'done',
        'case "$url" in',
        `  */SHA256SUMS) cp "${fixturesDir}/$TEST_SUMS_FILE" "$out" ;;`,
        `  */${bundleName}) cp "${fixturesDir}/${bundleName}" "$out" ;;`,
        '  *) echo "unexpected curl url: $url" >&2; exit 22 ;;',
        'esac',
      ].join("\n"),
    )
    writeStub("install", "exit 0")
    writeStub("tar", 'if [ "${TEST_TAR_FAIL:-0}" = "1" ]; then echo "corrupt archive" >&2; exit 2; fi\nexit 0')
    writeStub(
      "sudo",
      [
        `printf '%s\\n' "$*" >> "${sudoLog}"`,
        'cmd="$1"; shift',
        'case "$cmd" in',
        `  install) "${binDir}/install" "$@" ;;`,
        `  tar) "${binDir}/tar" "$@" ;;`,
        '  scro) exit 0 ;;',
        '  *) echo "unexpected sudo cmd: $cmd" >&2; exit 99 ;;',
        'esac',
      ].join("\n"),
    )

    const snippet = upgradeCommandFor("0.14.1", "laptop").replace(
      'PLATFORM="<darwin-arm64|darwin-x64|linux-x64|linux-arm64>"',
      'PLATFORM="linux-x64"',
    )
    const testPath = `${binDir}:/usr/bin:/bin`

    for (const shell of ["bash", "sh"] as const) {
      // 1. Checksum mismatch: exits nonzero and NEVER invokes sudo at all.
      writeFileSync(sudoLog, "")
      const badSumRun = spawnSync(shell, ["-c", snippet], {
        env: { PATH: testPath, HOME: root.path, TMPDIR: root.path, TEST_SUMS_FILE: "SHA256SUMS.bad", TEST_TAR_FAIL: "0" },
        encoding: "utf8",
      })
      assert.notStrictEqual(badSumRun.status, 0, `${shell} checksum mismatch must fail`)
      const badSumLog = readFileSync(sudoLog, "utf8")
      assert.strictEqual(badSumLog.trim(), "", `${shell} checksum mismatch must not run sudo`)

      // 2. Archive extraction failure: exits nonzero and NEVER invokes `sudo scro setup laptop`.
      writeFileSync(sudoLog, "")
      const badTarRun = spawnSync(shell, ["-c", snippet], {
        env: { PATH: testPath, HOME: root.path, TMPDIR: root.path, TEST_SUMS_FILE: "SHA256SUMS.good", TEST_TAR_FAIL: "1" },
        encoding: "utf8",
      })
      assert.notStrictEqual(badTarRun.status, 0, `${shell} tar extraction failure must fail`)
      const badTarLog = readFileSync(sudoLog, "utf8")
      assert.notInclude(badTarLog, "scro setup laptop", `${shell} tar failure must not run sudo scro setup laptop`)

      // 3. Valid checksum + extraction: exits 0 and runs `sudo scro setup laptop --upgrade --bundle ...`.
      writeFileSync(sudoLog, "")
      const okRun = spawnSync(shell, ["-c", snippet], {
        env: { PATH: testPath, HOME: root.path, TMPDIR: root.path, TEST_SUMS_FILE: "SHA256SUMS.good", TEST_TAR_FAIL: "0" },
        encoding: "utf8",
      })
      assert.strictEqual(okRun.status, 0, `${shell} happy path failed: ${okRun.stderr}`)
      const okLog = readFileSync(sudoLog, "utf8")
      assert.include(okLog, "scro setup laptop --upgrade --bundle /usr/local/lib/scro-releases/v0.14.1")
    }
  })
})
