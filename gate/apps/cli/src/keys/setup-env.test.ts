/**
 * `scro setup env`: the setup line check against every line of
 * `proxy/docs/testdata/setup_lines.json`, and the rewrite of the env file
 * from `GET /v1/setup-lines`.
 */
import { execFileSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { runCli } from "../run-cli"
import { caBundleLine, envFileText, gitCredentialLines, isSetupLine } from "./env-file"
import { serveFakeKeyHost } from "./fake-key-host"
import { aclOnlyDenies, isDirectoryWritableByOthers, prepareSetupDirectory } from "./setup-trust"
import { githubLines, keyMachine, legacyCABundleLine, proxyLine } from "./test-machine"

const vectors = Schema.decodeUnknownSync(Schema.Struct({ cases: Schema.Array(Schema.Struct({ name: Schema.String, lines: Schema.Array(Schema.String) })) }))(
  JSON.parse(readFileSync(new URL("../../../../../proxy/docs/testdata/setup_lines.json", import.meta.url), "utf8")),
)

const typesafe = "export TYPESAFE_API_KEY=scro-typesafe-k3n9x2ab"

const gitVector = Schema.decodeUnknownSync(Schema.Struct({ lines: Schema.Array(Schema.String) }))(
  JSON.parse(readFileSync(new URL("../../../../../proxy/docs/testdata/git_credential_lines.json", import.meta.url), "utf8")),
)

describe("the git credential lines", () => {
  it("are the lines the vault page's setup command writes", () => {
    assert.deepStrictEqual([...gitCredentialLines], [...gitVector.lines])
  })

  it("keeps the proxy reset last and preserves the other Git config pairs", () => {
    const reset = "'credential.https://proxy.example.com:8080.helper='"
    const inherited = `${reset} 'credential.helper=store'`
    const script = [
      "HTTPS_PROXY=https://laptop:fixture@proxy.example.com:8080",
      ...gitCredentialLines,
      ...gitCredentialLines,
      'printf "%s" "$GIT_CONFIG_PARAMETERS"',
    ].join("\n")
    const result = execFileSync("/bin/sh", ["-c", script], { env: { GIT_CONFIG_PARAMETERS: inherited }, encoding: "utf8" })
    assert.strictEqual(result, `${inherited} ${reset}`)
  })
})

describe("the setup line check", () => {
  it("passes every line the proxy process and the vault page print", () => {
    assert.isAbove(vectors.cases.length, 0)
    for (const c of vectors.cases) assert.deepStrictEqual(c.lines.filter((l) => !isSetupLine(l)), [], c.name)
  })

  it("refuses a line a shell would run more of", () => {
    for (const line of [
      "export GH_TOKEN=scro;rm -rf ~",
      "export GH_TOKEN=`id`",
      "export GH_TOKEN=$(id)",
      'export GH_TOKEN="$(id)"',
      "export GH_TOKEN=scro\nid",
      "export GH_TOKEN=scro id",
      "export GH TOKEN=scro",
      "export  GH_TOKEN=scro",
      "export GH_TOKEN=scro ",
      "export NO_PROXY=localhost;id",
      "export NO_PROXY=-evil",
      "export NO_PROXY=localhost,-evil",
      "export HTTPS_PROXY=https://evil.example:8080",
      "#no space",
      "# a comment\u001b[2J",
      "id",
      "",
    ]) {
      assert.isFalse(isSetupLine(line), JSON.stringify(line))
    }
  })

  it("passes a placeholder name in lower case and hyphenated NO_PROXY hostnames", () => {
    assert.isTrue(isSetupLine("export openai_api_key=scro-openai-k3n9x2ab"))
    assert.isTrue(isSetupLine("export NO_PROXY=localhost,::1,127.0.0.1,10.0.0.0/8,release-assets.githubusercontent.com"))
  })
})

describe("scro setup env", () => {
  it("accepts deny-only macOS ACLs and rejects grants and unreadable ACL listings", () => {
    assert.isTrue(aclOnlyDenies("drwx------  1 1000  1000  0 Dec 12 09:00 /config\n"))
    assert.isTrue(aclOnlyDenies("drwx------+ 1 1000  1000  0 Dec 12 09:00 /config\n 0: group:everyone deny delete\n"))
    assert.isFalse(aclOnlyDenies("drwx------@ 1 1000  1000  0 Dec 12 09:00 /config\n 0: group:everyone inherited allow delete_child\n"))
    assert.isFalse(aclOnlyDenies("drwx------+ 1 1000  1000  0 Dec 12 09:00 /config\n"))
  })

  it.skipIf(process.platform !== "darwin")("rejects a macOS ancestor granting delete_child through an ACL", async () => {
    const parent = mkdtempSync(join(tmpdir(), "scro-acl-"))
    try {
      const home = join(parent, "home")
      mkdirSync(join(home, ".config", "scro"), { recursive: true, mode: 0o700 })
      execFileSync("/bin/chmod", ["+a", "group:everyone allow delete_child", parent])
      const reason = await prepareSetupDirectory(home).then(
        () => "",
        (error: unknown) => error instanceof Error ? error.message : "",
      )
      assert.match(reason, /scro-acl-.*must have no granting access control entries/)
    } finally {
      rmSync(parent, { recursive: true, force: true })
    }
  })

  it.effect("replaces the bundle line from an older proxy and secures the directory even when the env file is up to date", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      yield* Effect.addFinalizer(() => Effect.sync(() => rmSync(m.home, { recursive: true, force: true })))
      const dir = dirname(m.envFile)
      const current = readFileSync(m.envFile, "utf8")
      writeFileSync(m.envFile, current.replace(caBundleLine, () => legacyCABundleLine))
      const host = yield* serveFakeKeyHost({ setupLines: githubLines.map((line) => line === caBundleLine ? legacyCABundleLine : line) })
      chmodSync(dir, 0o755)
      const updated = yield* runCli({ url: host.url, machine: m.layer }, "setup", "env")
      assert.deepStrictEqual([updated.code, updated.out, updated.err], [0, ["~/.config/scro/env: updated; it sets the same names."], []])
      assert.strictEqual(host.world.setupLinesHeaders?.["x-scro-no-proxy-hosts"], "1")
      assert.strictEqual(readFileSync(m.envFile, "utf8"), current)
      assert.strictEqual(statSync(dir).mode & 0o777, 0o700)

      chmodSync(dir, 0o755)
      const unchanged = yield* runCli({ url: host.url, machine: m.layer }, "setup", "env")
      assert.deepStrictEqual([unchanged.code, unchanged.out, unchanged.err], [0, ["~/.config/scro/env is up to date."], []])
      assert.strictEqual(statSync(dir).mode & 0o777, 0o700)

      const config = dirname(dir)
      chmodSync(config, 0o775)
      chmodSync(dir, 0o775)
      const uid = process.geteuid?.()
      const upgAllowed =
        !(yield* Effect.promise(() => isDirectoryWritableByOthers(statSync(config), uid, config))) &&
        !(yield* Effect.promise(() => isDirectoryWritableByOthers(statSync(dir), uid, dir)))
      if (upgAllowed) {
        const upg = yield* runCli({ url: host.url, machine: m.layer }, "setup", "env")
        assert.deepStrictEqual([upg.code, upg.out, upg.err], [0, ["~/.config/scro/env is up to date."], []])
        assert.strictEqual(statSync(config).mode & 0o777, 0o775)
        assert.strictEqual(statSync(dir).mode & 0o777, 0o700)
      } else {
        chmodSync(config, 0o700)
        chmodSync(dir, 0o700)
      }
    }).pipe(Effect.scoped),
  )

  it.effect("refuses to source setup files from a writable or symlinked directory", () =>
    Effect.gen(function* () {
      const m = keyMachine({ loaded: false })
      yield* Effect.addFinalizer(() => Effect.sync(() => rmSync(m.home, { recursive: true, force: true })))
      const dir = dirname(m.envFile)
      const marker = join(m.home, "sourced")
      writeFileSync(m.envFile, 'touch "$HOME/sourced"\n')
      chmodSync(dir, 0o777)
      const writable = yield* runCli({ url: "http://127.0.0.1:1", machine: m.layer }, "setup", "env")
      assert.strictEqual(writable.code, 1)
      assert.match(writable.err.join("\n"), /grants write permission.*move .* aside.*setup env --connect/)
      assert.isFalse(existsSync(marker))
      assert.strictEqual(statSync(dir).mode & 0o777, 0o777)

      const target = `${dir}-real`
      renameSync(dir, target)
      chmodSync(target, 0o755)
      symlinkSync(target, dir)
      const linked = yield* runCli({ url: "http://127.0.0.1:1", machine: m.layer }, "setup", "env")
      assert.strictEqual(linked.code, 1)
      assert.match(linked.err.join("\n"), /without a symlink/)
      assert.isFalse(existsSync(marker))
      assert.strictEqual(statSync(target).mode & 0o777, 0o755)
    }).pipe(Effect.scoped),
  )

  it.effect("rejects a setup directory owned by another user", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      yield* Effect.addFinalizer(() => Effect.sync(() => rmSync(m.home, { recursive: true, force: true })))
      const owner = statSync(m.home).uid
      assert.isDefined(yield* Effect.promise(() => prepareSetupDirectory(m.home, false, owner)))
      const reason = yield* Effect.promise(() => prepareSetupDirectory(m.home, false, owner + 1).then(
        () => "",
        (error: unknown) => error instanceof Error ? error.message : "",
      ))
      assert.match(reason, /must be owned by (?:root or )?the current user/)
    }).pipe(Effect.scoped),
  )

  it.effect("rewrites the env file after its HTTPS_PROXY line, mode 600, and names what it added and removed", () =>
    Effect.gen(function* () {
      const m = keyMachine({ lines: [...githubLines, "export OLD_API_KEY=scro-old"] })
      const lines = [...githubLines, typesafe]
      const host = yield* serveFakeKeyHost({ setupLines: lines })
      const r = yield* runCli({ url: host.url, machine: m.layer }, "setup", "env")
      assert.deepStrictEqual([r.code, r.out, r.err], [0, ["~/.config/scro/env: added TYPESAFE_API_KEY; removed OLD_API_KEY."], []])
      assert.strictEqual(readFileSync(m.envFile, "utf8"), envFileText(proxyLine("laptop"), [...lines]))
      assert.strictEqual(statSync(m.envFile).mode & 0o777, 0o600)
      assert.deepStrictEqual(host.world.calls, ["GET /v1/setup-lines"])

      const again = yield* runCli({ url: host.url, machine: m.layer }, "setup", "env")
      assert.deepStrictEqual([again.code, again.out], [0, ["~/.config/scro/env is up to date."]])
    }).pipe(Effect.scoped),
  )

  it.effect("under the proxy of an agent whose token is in env.<machine name>, rewrites that file and keeps its proxy line (C426)", () =>
    Effect.gen(function* () {
      const m = keyMachine({ env: { HTTPS_PROXY: proxyLine("provision").replace("export HTTPS_PROXY=", "") } })
      const provision = join(m.home, ".config", "scro", "env.provision")
      writeFileSync(provision, `${proxyLine("provision")}\nexport HCLOUD_TOKEN=scro-hcloud-main\n`, { mode: 0o600 })
      const before = readFileSync(m.envFile, "utf8")
      const host = yield* serveFakeKeyHost({ setupLines: [...githubLines, typesafe] })
      const r = yield* runCli({ url: host.url, machine: m.layer }, "setup", "env")
      assert.deepStrictEqual([r.code, r.err], [0, []])
      assert.deepStrictEqual(r.out, ["~/.config/scro/env.provision: added SSL_CERT_FILE, REQUESTS_CA_BUNDLE, NO_PROXY, no_proxy, GH_TOKEN, TYPESAFE_API_KEY; removed HCLOUD_TOKEN."])
      assert.strictEqual(readFileSync(provision, "utf8"), envFileText(proxyLine("provision"), [...githubLines, typesafe]))
      assert.strictEqual(readFileSync(m.envFile, "utf8"), before)
    }).pipe(Effect.scoped),
  )

  it.effect("changes nothing when one line is outside the shapes", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const before = readFileSync(m.envFile, "utf8")
      const host = yield* serveFakeKeyHost({ setupLines: [...githubLines, typesafe, "export X=$(id)"] })
      const r = yield* runCli({ url: host.url, machine: m.layer }, "setup", "env")
      assert.strictEqual(r.code, 1)
      assert.match(r.err.join("\n"), /^scro: ~\/\.config\/scro\/env: the proxy process sent a line outside the setup line shapes, so scro changed nothing: "export X=\$\(id\)"$/)
      assert.strictEqual(readFileSync(m.envFile, "utf8"), before)
    }).pipe(Effect.scoped),
  )

  it.effect("passes on the proxy process's refusal and changes nothing", () =>
    Effect.gen(function* () {
      const m = keyMachine()
      const before = readFileSync(m.envFile, "utf8")
      const host = yield* serveFakeKeyHost({
        setupLines: { status: 503, body: { error: "vault_locked", message: "scro: vault locked; ask the person to open an unlock window on the vault page" } },
      })
      const r = yield* runCli({ url: host.url, machine: m.layer }, "setup", "env")
      assert.deepStrictEqual([r.code, r.err], [1, ["scro: vault locked; ask the person to open an unlock window on the vault page"]])
      assert.strictEqual(readFileSync(m.envFile, "utf8"), before)
    }).pipe(Effect.scoped),
  )

  it.effect("needs an env file with an HTTPS_PROXY line", () =>
    Effect.gen(function* () {
      const host = yield* serveFakeKeyHost({ setupLines: githubLines })
      const none = yield* runCli({ url: host.url, machine: keyMachine({ envFile: false, loaded: false }).layer }, "setup", "env")
      assert.strictEqual(none.code, 1)
      assert.match(none.err.join("\n"), /^scro: no env file at ~\/\.config\/scro\/env\. Run scro setup env --connect/)
      const noProxy = keyMachine({ lines: [] })
      writeFileSync(noProxy.envFile, `${githubLines.join("\n")}\n`)
      const r = yield* runCli({ url: host.url, machine: noProxy.layer }, "setup", "env")
      assert.strictEqual(r.code, 1)
      assert.match(r.err.join("\n"), /no export HTTPS_PROXY= line/)
      assert.deepStrictEqual(host.world.calls, ["GET /v1/setup-lines"])
    }).pipe(Effect.scoped),
  )
})
