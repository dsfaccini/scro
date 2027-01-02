import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, mkdtempDisposableSync, readdirSync, readFileSync, writeFileSync } from "node:fs"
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
  it("matches vm.md scro-host self-upgrade and rollback commands and rejects invalid versions", () => {
    assert.strictEqual(
      upgradeCommandFor("0.14.1"),
      [
        'H="scroadmin@<your-vm-ip>"',
        'ssh -t "$H" sudo scro-host self-upgrade',
        'ssh -t "$H" sudo scro-host self-upgrade --apply',
      ].join("\n"),
    )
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

  it("executes the laptop upgrade snippet fail-closed under POSIX /bin/sh and dash with fresh per-attempt staging and clean retry", () => {
    using root = mkdtempDisposableSync(join(tmpdir(), "scro-upgrade-snippet-"))
    const binDir = join(root.path, "bin")
    const fixturesDir = join(root.path, "fixtures")
    const releasesDir = join(root.path, "scro-releases")
    const sudoLog = join(root.path, "sudo.log")
    const seenFilesLog = join(root.path, "seen-files.log")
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
    // Stub install creates directories without chowning to uid 0 in unprivileged tests.
    writeStub(
      "install",
      [
        'dest=""',
        'while [ $# -gt 0 ]; do',
        '  case "$1" in',
        '    -o|-g|-m) shift 2 ;;',
        '    -d) shift ;;',
        '    *) dest="$1"; shift ;;',
        '  esac',
        'done',
        'mkdir -p "$dest"',
      ].join("\n"),
    )
    // Stub tar writes a stray file on partial failure or clean files on success into `-C <dir>`.
    writeStub(
      "tar",
      [
        'dest=""',
        'while [ $# -gt 0 ]; do',
        '  case "$1" in',
        '    -C) dest="$2"; shift 2 ;;',
        '    *) shift ;;',
        '  esac',
        'done',
        'if [ "${TEST_TAR_FAIL:-0}" = "1" ]; then',
        '  printf "partial-corrupt" > "$dest/stray-partial.bin"',
        '  echo "corrupt archive" >&2',
        '  exit 2',
        'fi',
        'printf "proxy-bin" > "$dest/scro-proxy"',
        'exit 0',
      ].join("\n"),
    )
    // Stub scro records every filename present in `--bundle <dir>` so the test verifies zero stray files.
    writeStub(
      "scro",
      [
        'bundle=""',
        'while [ $# -gt 0 ]; do',
        '  case "$1" in',
        '    --bundle) bundle="$2"; shift 2 ;;',
        '    *) shift ;;',
        '  esac',
        'done',
        `ls -A "$bundle" | sort > "${seenFilesLog}"`,
        'exit 0',
      ].join("\n"),
    )
    writeStub(
      "sudo",
      [
        `printf '%s\\n' "$*" >> "${sudoLog}"`,
        'cmd="$1"; shift',
        'case "$cmd" in',
        `  install) "${binDir}/install" "$@" ;;`,
        `  tar) "${binDir}/tar" "$@" ;;`,
        `  scro) "${binDir}/scro" "$@" ;;`,
        '  mktemp|chmod|rm|mv) "$cmd" "$@" ;;',
        '  *) echo "unexpected sudo cmd: $cmd" >&2; exit 99 ;;',
        'esac',
      ].join("\n"),
    )

    const rawSnippet = upgradeCommandFor("0.14.1", "laptop")
    assert.notInclude(rawSnippet, "pipefail", "laptop upgrade snippet must stay POSIX-portable without pipefail")

    const snippet = rawSnippet
      .replace('PLATFORM="<darwin-arm64|darwin-x64|linux-x64|linux-arm64>"', 'PLATFORM="linux-x64"')
      .replace('RELEASES="/usr/local/lib/scro-releases"', `RELEASES="${releasesDir}"`)
    const testPath = `${binDir}:/usr/bin:/bin`

    const shells: Array<string> = ["bash", "/bin/sh"]
    if (existsSync("/bin/dash")) shells.push("/bin/dash")

    for (const shell of shells) {
      // 1. Checksum mismatch: exits nonzero and NEVER invokes sudo at all.
      writeFileSync(sudoLog, "")
      const badSumRun = spawnSync(shell, ["-c", snippet], {
        env: { PATH: testPath, HOME: root.path, TMPDIR: root.path, TEST_SUMS_FILE: "SHA256SUMS.bad", TEST_TAR_FAIL: "0" },
        encoding: "utf8",
      })
      assert.notStrictEqual(badSumRun.status, 0, `${shell} checksum mismatch must fail`)
      const badSumLog = readFileSync(sudoLog, "utf8")
      assert.strictEqual(badSumLog.trim(), "", `${shell} checksum mismatch must not run sudo`)

      // 2. Partial tar extraction failure writes a stray file, fails closed without invoking
      //    `sudo scro setup laptop`, and cleans up the partial staging directory.
      writeFileSync(sudoLog, "")
      const badTarRun = spawnSync(shell, ["-c", snippet], {
        env: { PATH: testPath, HOME: root.path, TMPDIR: root.path, TEST_SUMS_FILE: "SHA256SUMS.good", TEST_TAR_FAIL: "1" },
        encoding: "utf8",
      })
      assert.notStrictEqual(badTarRun.status, 0, `${shell} tar extraction failure must fail`)
      const badTarLog = readFileSync(sudoLog, "utf8")
      assert.notInclude(badTarLog, "scro setup laptop", `${shell} tar failure must not run sudo scro setup laptop`)
      const leftoverStages = existsSync(releasesDir)
        ? readdirSync(releasesDir).filter((name) => name.startsWith("v0.14.1."))
        : []
      assert.deepStrictEqual(leftoverStages, [], `${shell} failed staging dir must be removed on exit`)

      // 3. Successful retry of the same version sees zero stray partial files from the failed attempt.
      writeFileSync(sudoLog, "")
      writeFileSync(seenFilesLog, "")
      const okRun = spawnSync(shell, ["-c", snippet], {
        env: { PATH: testPath, HOME: root.path, TMPDIR: root.path, TEST_SUMS_FILE: "SHA256SUMS.good", TEST_TAR_FAIL: "0" },
        encoding: "utf8",
      })
      assert.strictEqual(okRun.status, 0, `${shell} retry happy path failed: ${okRun.stderr}`)
      const okLog = readFileSync(sudoLog, "utf8")
      assert.include(okLog, `scro setup laptop --upgrade --bundle ${releasesDir}/v0.14.1`)
      const seenFiles = readFileSync(seenFilesLog, "utf8").trim().split("\n").filter(Boolean)
      assert.deepStrictEqual(seenFiles, ["scro-proxy"], `${shell} retry must see zero stray partial files`)
    }
  })
})
