/**
 * The host kit's Tailscale subnet SNAT check (`check_tailscale_snat` and `cmd_check` in
 * `gate/deploy/host/scro-host`), offline: the kit is sourced, and stubs answer for tailscale and
 * the host tools `cmd_check` calls.
 */
import { spawnSync } from "node:child_process"
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { afterEach, assert, describe, it } from "@effect/vitest"

const kit = fileURLToPath(new URL("../../../deploy/host/scro-host", import.meta.url))
const dirs: Array<string> = []

afterEach(() => {
  for (const dir of dirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true })
  }
})

const executable = (path: string, body: string) => {
  writeFileSync(path, `#!/bin/sh\n${body}\n`)
  chmodSync(path, 0o755)
}

const makeDir = () => {
  const dir = mkdtempSync(join(tmpdir(), "scro-host-check-"))
  dirs.push(dir)
  return dir
}

const runSnat = (tailscaleBody: string) => {
  const dir = makeDir()
  const bin = join(dir, "bin")
  mkdirSync(bin)
  executable(join(bin, "tailscale"), tailscaleBody)
  const r = spawnSync("/bin/bash", ["-c", 'source "$1"; check_tailscale_snat', "scro-host", kit], {
    env: { PATH: `${bin}:/usr/bin:/bin`, HOME: dir },
    encoding: "utf8",
  })
  return { status: r.status, out: r.stdout, err: r.stderr }
}

const runCmdCheck = (network: "tailnet" | "public", tailscaleBody: string) => {
  const dir = makeDir()
  const bin = join(dir, "bin")
  mkdirSync(bin)
  const envLines =
    network === "tailnet"
      ? "SCRO_HOST_NETWORK=tailnet\nSCRO_TAILNET_IP=100.64.0.7\n"
      : "SCRO_HOST_NETWORK=public\n"
  writeFileSync(join(dir, ".env"), envLines)
  for (const cmd of ["ss", "ls", "ssh-keygen", "sudo", "loginctl", "ufw", "swapon", "sysctl", "aa-status", "dpkg", "apt", "cloud-init"]) {
    executable(join(bin, cmd), "exit 0")
  }
  executable(join(bin, "sshd"), 'echo "hostkey /etc/ssh/ssh_host_ed25519_key"')
  executable(join(bin, "apt-config"), 'echo \'APT::Periodic::Unattended-Upgrade "1";\'')
  executable(join(bin, "iptables"), 'echo "-A DOCKER-USER ! -i tailscale0 -m conntrack --ctstate NEW --ctorigdst 100.64.0.7 -j DROP"')
  executable(
    join(bin, "docker"),
    `case "$*" in
  *" config --format json") echo '{"services":{}}' ;;
  *) exit 0 ;;
esac`,
  )
  executable(join(bin, "tailscale"), tailscaleBody)
  const r = spawnSync("/bin/bash", ["-c", 'source "$1"; DEPLOY=$2; cmd_check', "scro-host", kit, dir], {
    env: { PATH: `${bin}:/usr/bin:/bin`, HOME: dir },
    encoding: "utf8",
  })
  return { status: r.status, out: r.stdout, err: r.stderr }
}

describe("scro-host check tailscale subnet SNAT", () => {
  it("passes when tailscale debug prefs reports NoSNAT true", () => {
    const r = runSnat('case "$1 $2" in "debug prefs") echo \'{"NoSNAT":true}\' ;; *) exit 1 ;; esac')
    assert.strictEqual(r.status, 0, r.err)
    assert.include(r.out, "== tailscale subnet SNAT.")
    assert.include(r.out, "NoSNAT: true\n")
    assert.strictEqual(r.err, "")
  })

  it("fails with the fix command when NoSNAT is false", () => {
    const r = runSnat('case "$1 $2" in "debug prefs") echo \'{"NoSNAT":false}\' ;; *) exit 1 ;; esac')
    assert.strictEqual(r.status, 1)
    assert.strictEqual(
      r.err,
      "scro-host: tailscale subnet SNAT is on (NoSNAT is false): run sudo tailscale set --snat-subnet-routes=false\n",
    )
  })

  it("fails closed when NoSNAT is missing or not a boolean", () => {
    for (const payload of ["{}", '{"NoSNAT":"true"}']) {
      const r = runSnat(`echo '${payload}'`)
      assert.strictEqual(r.status, 1)
      assert.include(r.err, "sudo tailscale set --snat-subnet-routes=false")
    }
  })

  it("fails when tailscale debug prefs fails or returns invalid JSON", () => {
    const failed = runSnat('echo "tailscaled not running" >&2; exit 1')
    assert.strictEqual(failed.status, 1)
    assert.include(failed.err, "could not read tailscale debug prefs: tailscaled not running")

    const badJson = runSnat('echo "not json"')
    assert.strictEqual(badJson.status, 1)
    assert.include(badJson.err, "could not parse tailscale debug prefs:")

    const nonObject = runSnat('echo "[]"')
    assert.strictEqual(nonObject.status, 1)
    assert.include(nonObject.err, "expected a JSON object")
  })

  // Three runs of the whole cmd_check, each a bash process: past 5 s on a loaded machine.
  it("runs inside cmd_check in the tailnet model and skips tailscale in the public model", { timeout: 30_000 }, () => {
    const tailnetStub = (noSnat: boolean) => `case "$1 $2" in
  "ip -4") echo 100.64.0.7 ;;
  "debug prefs") echo '{"NoSNAT":${noSnat}}' ;;
  *) exit 0 ;;
esac`
    const ok = runCmdCheck("tailnet", tailnetStub(true))
    assert.strictEqual(ok.status, 0, ok.err)
    assert.include(ok.out, "== tailscale subnet SNAT.")
    assert.include(ok.out, "NoSNAT: true\n")

    const bad = runCmdCheck("tailnet", tailnetStub(false))
    assert.strictEqual(bad.status, 1)
    assert.include(bad.out, "== containers\n")
    assert.include(bad.out, "== tailscale subnet SNAT.")
    assert.include(bad.err, "NoSNAT is false")
    assert.include(bad.err, "sudo tailscale set --snat-subnet-routes=false")

    const pub = runCmdCheck("public", 'echo "tailscale should not run" >&2; exit 99')
    assert.strictEqual(pub.status, 0, pub.err)
    assert.notInclude(pub.out, "tailscale subnet SNAT")
  })
})
