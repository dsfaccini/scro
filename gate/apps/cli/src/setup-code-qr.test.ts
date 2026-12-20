/**
 * The host kit's `scro-host setup-code [--qr]` (`gate/deploy/host/scro-host`), offline: the kit is
 * sourced, and stubs answer for docker and curl as a VM whose vault needs setup would. The QR code
 * is read back as `scro mint-request`'s is. The round trip needs qrencode on PATH, which CI installs.
 */
import { spawnSync } from "node:child_process"
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { assert, describe, it } from "@effect/vitest"
import { readTerminalQr } from "./read-terminal-qr"

const kit = fileURLToPath(new URL("../../../deploy/host/scro-host", import.meta.url))
const code = "7WHQISYB6TIIA2B3C4D5E6F7GH"
const qrencode = spawnSync("sh", ["-c", "command -v qrencode"], { encoding: "utf8" }).stdout.trim() || undefined

const executable = (path: string, body: string) => {
  writeFileSync(path, `#!/bin/sh\n${body}\n`)
  chmodSync(path, 0o755)
}

/** A deploy directory and stub commands for a VM whose proxy process logged `code`, valid 10 more minutes. */
const vm = () => {
  const dir = mkdtempSync(join(tmpdir(), "scro-host-"))
  const bin = join(dir, "bin")
  mkdirSync(bin)
  writeFileSync(join(dir, ".env"), "SCRO_HOST_NETWORK=public\nSCRO_VAULT_HOST=vault.example.com\n")
  const until = new Date(Date.now() + 10 * 60_000).toISOString()
  writeFileSync(join(dir, "proxy.log"), `{"level":"INFO","msg":"vault setup code","setup_code":"${code}","valid_until":"${until}"}\n`)
  executable(
    join(bin, "docker"),
    `case "$*" in
  *" ps -q proxy") echo c0ffee ;;
  "inspect "*) echo 172.30.0.5 ;;
  *" logs proxy") cat "${join(dir, "proxy.log")}" ;;
  *) echo "docker stub: $*" >&2; exit 1 ;;
esac`,
  )
  executable(join(bin, "curl"), `echo '{"vault":"uninitialized","setup_needed":true}'`)
  if (qrencode !== undefined) {
    executable(join(bin, "qrencode"), `printf '%s\\n' "$@" > "${join(dir, "qrencode.argv")}"\nexec "${qrencode}" "$@"`)
  }
  return { dir, bin }
}

const setupCode = (deploy: string, path: string, ...args: Array<string>) => {
  const r = spawnSync("/bin/bash", ["-c", 'source "$1"; DEPLOY=$2; shift 2; cmd_setup_code "$@"', "scro-host", kit, deploy, ...args], {
    env: { PATH: path, TZ: "UTC", HOME: deploy },
    encoding: "utf8",
  })
  return { status: r.status, out: r.stdout.split("\n").filter((l) => l !== ""), err: r.stderr }
}

const validLine = /^Valid until \d\d:\d\d UTC, (9|10) min \d+ s from now\. Enter it on the vault page before then\.$/

describe("scro-host setup-code", () => {
  it("prints the code and its minutes left, and no QR code without --qr", () => {
    const { dir, bin } = vm()
    const r = setupCode(dir, `${bin}:/usr/bin:/bin`)
    assert.strictEqual(r.status, 0, r.err)
    assert.strictEqual(r.out[0], code)
    assert.match(r.out[1] ?? "", validLine)
    assert.strictEqual(r.out.length, 2)
  })

  it.skipIf(qrencode === undefined && process.env["CI"] === undefined)(
    "--qr draws the vault page's link with the code, fed to qrencode on stdin, then the code and its minutes left",
    () => {
      const { dir, bin } = vm()
      const r = setupCode(dir, `${bin}:/usr/bin:/bin`, "--qr")
      assert.strictEqual(r.status, 0, r.err)
      const read = readTerminalQr(r.out)
      assert.strictEqual(read.text, `https://vault.example.com/#setup=${code}`)
      assert.deepStrictEqual(read.rest.slice(0, 2), [
        "Scan it on the approver device: https://vault.example.com opens with Setup code filled in. The setup still takes your passkey taps.",
        code,
      ])
      assert.match(read.rest[2] ?? "", validLine)
      assert.strictEqual(read.rest.length, 3)
      assert.deepStrictEqual(readFileSync(join(dir, "qrencode.argv"), "utf8").split("\n"), ["-t", "ANSI256UTF8", ""])
    },
  )

  it("--qr without qrencode says how to get it, and asks nothing", () => {
    const { dir } = vm()
    // Only what the kit runs as it loads: no qrencode, docker or curl.
    const bare = mkdtempSync(join(tmpdir(), "scro-host-path-"))
    for (const tool of ["readlink", "dirname"]) {
      symlinkSync(spawnSync("sh", ["-c", `command -v ${tool}`], { encoding: "utf8" }).stdout.trim(), join(bare, tool))
    }
    const r = setupCode(dir, bare, "--qr")
    assert.strictEqual(r.status, 1)
    assert.strictEqual(r.err, "scro-host: --qr needs qrencode: sudo apt-get install qrencode\n")
    assert.deepStrictEqual(r.out, [])
  })

  it("refuses another argument", () => {
    const { dir, bin } = vm()
    const r = setupCode(dir, `${bin}:/usr/bin:/bin`, "--png")
    assert.strictEqual(r.status, 1)
    assert.strictEqual(r.err, "scro-host: usage: sudo scro-host setup-code [--qr]\n")
  })
})
