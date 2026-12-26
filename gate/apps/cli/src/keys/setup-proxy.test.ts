/**
 * `scro setup env --connect`: reads the vault page's setup line at a hidden
 * prompt (or from stdin), never as an argument. The proxy CA comes from the
 * proxy listener and is kept only when its SHA-256 is the line's.
 */
import { X509Certificate } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, assert, beforeEach, describe, it } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { vi } from "vitest"
import { AttestationTransport, makeLiveAttestationTransport } from "../attestation/live"
import { createSyntheticAuthority, serveHttpsEndpoint } from "../attestation/test-fixtures"
import { AgentMachine } from "../intake/source"
import { fakeClipboard, runCli, scriptedKeys } from "../run-cli"
import { envFileLoaded } from "../run"
import { envFileText } from "./env-file"
import { subjectHash } from "./cert-dir"
import { serveFakeKeyHost } from "./fake-key-host"
import { loadEnvLine } from "./setup-proxy"
import { token } from "./test-machine"
import { serveProxyTLS, testProxyCA } from "./test-proxy-listener"

/** The lines `GET /v1/setup-lines` serves for one GitHub credential, with the CA hash. */
const served = [
  'roots=/etc/ssl/certs/ca-certificates.crt; [ -f "$roots" ] || roots=/etc/ssl/cert.pem',
  '(scro_bundle="$HOME/.config/scro/ca-bundle.pem"; scro_ca="$HOME/.config/scro/ca.pem"; scro_t=$(mktemp "$scro_bundle.XXXXXX") && { { { [ ! -r "$roots" ] || cat "$roots"; } && [ -s "$scro_ca" ] && cat "$scro_ca"; } >| "$scro_t" && chmod 644 "$scro_t" && [ ! -d "$scro_bundle" ] && mv -f "$scro_t" "$scro_bundle" || rm -f "$scro_t"; }) || :',
  'export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"',
  'export SSL_CERT_DIR="$HOME/.config/scro/certs"',
  'export REQUESTS_CA_BUNDLE="$SSL_CERT_FILE"',
  'export NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"',
  'export NODE_USE_ENV_PROXY="${NODE_USE_ENV_PROXY:-1}"',
  "export NO_PROXY=localhost,::1,10.0.0.0/8",
  'export no_proxy="$NO_PROXY"',
  "export GH_TOKEN=scro-github-main",
]

/** A home with nothing of scro in it; this CLI runs its follow-up `scro setup env` in this process. */
const freshMachine = () => {
  const home = mkdtempSync(join(tmpdir(), "scro-setup-"))
  const env = { HOME: home, PATH: process.env["PATH"] ?? "/usr/bin:/bin", SHELL: "/bin/zsh", [envFileLoaded]: "1" }
  return { home, dir: join(home, ".config", "scro"), layer: Layer.succeed(AgentMachine, AgentMachine.of({ cwd: home, home, etc: "/etc", env })) }
}

describe("scro setup env --connect", () => {
  it.effect("requires fresh pinned setup after a writable config directory is moved aside", () =>
    Effect.gen(function* () {
      const ca = testProxyCA(["IP:127.0.0.1"])
      const [leaf] = ca.leaves
      if (leaf === undefined) return assert.fail("no leaf")
      const listener = yield* serveProxyTLS(leaf, ca.pem)
      const host = yield* serveFakeKeyHost({ setupLines: served })
      const m = freshMachine()
      yield* Effect.addFinalizer(() => Effect.sync(() => rmSync(m.home, { recursive: true, force: true })))
      mkdirSync(m.dir, { recursive: true, mode: 0o700 })
      const oldCA = "old fixture CA"
      writeFileSync(join(m.dir, "ca.pem"), oldCA, { mode: 0o644 })
      chmodSync(m.dir, 0o775)
      const line = `https://laptop:${token}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}`
      const connect = () => runCli({ url: host.url, machine: m.layer, keys: scriptedKeys({ stdin: line }).layer }, "setup", "env", "--connect", "--stdin")
      const refused = yield* connect()
      assert.strictEqual(refused.code, 1)
      assert.match(refused.err.join("\n"), /move .* aside.*fresh setup line/)
      assert.deepStrictEqual(host.world.calls, [])
      assert.strictEqual(readFileSync(join(m.dir, "ca.pem"), "utf8"), oldCA)
      assert.strictEqual(statSync(m.dir).mode & 0o777, 0o775)

      const saved = `${m.dir}.old`
      renameSync(m.dir, saved)
      assert.strictEqual((yield* connect()).code, 0)
      assert.strictEqual(statSync(m.dir).mode & 0o777, 0o700)
      assert.strictEqual(readFileSync(join(saved, "ca.pem"), "utf8"), oldCA)
      assert.isTrue(new X509Certificate(readFileSync(join(m.dir, "ca.pem"))).raw.equals(new X509Certificate(ca.pem).raw))
    }).pipe(Effect.scoped),
  )

  it.effect("reads the setup line at a hidden prompt, pins the proxy CA, writes the env file and clears the clipboard", () =>
    Effect.gen(function* () {
      const ca = testProxyCA(["IP:127.0.0.1"])
      const [leaf] = ca.leaves
      if (leaf === undefined) return assert.fail("no leaf")
      const listener = yield* serveProxyTLS(leaf, ca.pem)
      const host = yield* serveFakeKeyHost({ setupLines: served })
      const m = freshMachine()
      const proxy = `https://laptop:${token}@127.0.0.1:${listener.port}`
      const line = `${proxy} ca-sha256=${ca.sha256}`
      const keys = scriptedKeys({ typed: [line] })
      const clipboard = fakeClipboard(line)
      const r = yield* runCli({ url: host.url, machine: m.layer, keys: keys.layer, clipboard: clipboard.layer }, "setup", "env", "--connect")
      assert.deepStrictEqual([r.code, r.err], [0, []])
      assert.deepStrictEqual(keys.asked, ["Setup line (hidden, then Enter)"])
      assert.isTrue(clipboard.state.cleared)
      assert.deepStrictEqual(r.out.slice(0, 3), [
        "Emptied the clipboard.",
        "~/.config/scro/env: added NO_PROXY, no_proxy, GH_TOKEN.",
        "scro: wrote ~/.config/scro/env. Load it in one shell:",
      ])
      assert.strictEqual(readFileSync(join(m.dir, "env"), "utf8"), envFileText(`export HTTPS_PROXY=${proxy}`, served))
      assert.strictEqual(statSync(join(m.dir, "env")).mode & 0o777, 0o600)
      assert.strictEqual(statSync(m.dir).mode & 0o777, 0o700)
      const written = readFileSync(join(m.dir, "ca.pem"), "utf8")
      assert.isTrue(new X509Certificate(written).raw.equals(new X509Certificate(ca.pem).raw))
      const hash = subjectHash(written)
      assert.strictEqual(readlinkSync(join(m.dir, "certs")), `certs.${hash}`)
      assert.isTrue(existsSync(join(m.dir, `certs.${hash}`, `${hash}.0`)))
      assert.deepStrictEqual(host.world.calls, ["GET /v1/setup-lines"])
    }).pipe(Effect.scoped),
  )

  it.effect("reads the setup line from stdin with --stdin or when there is no terminal, and accepts a legacy vault line at the prompt", () =>
    Effect.gen(function* () {
      const ca = testProxyCA(["IP:127.0.0.1"])
      const [leaf] = ca.leaves
      if (leaf === undefined) return assert.fail("no leaf")
      const listener = yield* serveProxyTLS(leaf, ca.pem)
      const host = yield* serveFakeKeyHost({ setupLines: served })
      const proxy = `https://laptop:${token}@127.0.0.1:${listener.port}`

      const piped = freshMachine()
      const rPiped = yield* runCli(
        { url: host.url, machine: piped.layer, keys: scriptedKeys({ stdin: `${proxy} ca-sha256=${ca.sha256}` }).layer },
        "setup",
        "env",
        "--connect",
      )
      assert.deepStrictEqual([rPiped.code, rPiped.err], [0, []])
      assert.strictEqual(readFileSync(join(piped.dir, "env"), "utf8"), envFileText(`export HTTPS_PROXY=${proxy}`, served))

      const legacy = freshMachine()
      const rLegacy = yield* runCli(
        {
          url: host.url,
          machine: legacy.layer,
          keys: scriptedKeys({ stdin: `scro setup env --proxy '${proxy}' --ca-sha256 ${ca.sha256}` }).layer,
        },
        "setup",
        "env",
        "--connect",
        "--stdin",
      )
      assert.deepStrictEqual([rLegacy.code, rLegacy.err], [0, []])
      assert.strictEqual(readFileSync(join(legacy.dir, "env"), "utf8"), envFileText(`export HTTPS_PROXY=${proxy}`, served))
    }).pipe(Effect.scoped),
  )

  it.effect("refuses a CA whose SHA-256 is not the line's, says both, and writes nothing", () =>
    Effect.gen(function* () {
      const ca = testProxyCA(["IP:127.0.0.1"])
      const other = testProxyCA([])
      const [leaf] = ca.leaves
      if (leaf === undefined) return assert.fail("no leaf")
      const listener = yield* serveProxyTLS(leaf, ca.pem)
      const host = yield* serveFakeKeyHost({ setupLines: served })
      const m = freshMachine()
      const line = `https://laptop:${token}@127.0.0.1:${listener.port} ca-sha256=${other.sha256}`
      const r = yield* runCli({ url: host.url, machine: m.layer, keys: scriptedKeys({ typed: [line] }).layer }, "setup", "env", "--connect")
      assert.strictEqual(r.code, 1)
      assert.include(r.err.join("\n"), `sent a CA whose SHA-256 is ${ca.sha256}, not the ${other.sha256} in the setup line. Nothing was written.`)
      assert.notInclude(r.err.join("\n"), token)
      assert.isFalse(existsSync(m.dir))
      assert.deepStrictEqual(host.world.calls, [])
    }).pipe(Effect.scoped),
  )

  it.effect("refuses a listener whose certificate the CA did not issue for the line's host", () =>
    Effect.gen(function* () {
      const ca = testProxyCA(["DNS:other.example"])
      const [leaf] = ca.leaves
      if (leaf === undefined) return assert.fail("no leaf")
      const listener = yield* serveProxyTLS(leaf, ca.pem)
      const m = freshMachine()
      const line = `https://laptop:${token}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}`
      const r = yield* runCli({ url: "https://scro.agent", machine: m.layer, keys: scriptedKeys({ typed: [line] }).layer }, "setup", "env", "--connect")
      assert.strictEqual(r.code, 1)
      assert.include(r.err.join("\n"), "sent a certificate that this CA did not issue for 127.0.0.1")
      assert.isFalse(existsSync(m.dir))
    }).pipe(Effect.scoped),
  )

  it.effect("--every-shell adds the line that loads the env file to the shell's rc file, once", () =>
    Effect.gen(function* () {
      const ca = testProxyCA(["IP:127.0.0.1"])
      const [leaf] = ca.leaves
      if (leaf === undefined) return assert.fail("no leaf")
      const listener = yield* serveProxyTLS(leaf, ca.pem)
      const host = yield* serveFakeKeyHost({ setupLines: served })
      const m = freshMachine()
      const line = `https://laptop:${token}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}`
      const first = yield* runCli({ url: host.url, machine: m.layer, keys: scriptedKeys({ typed: [line] }).layer }, "setup", "env", "--connect", "--every-shell")
      const again = yield* runCli({ url: host.url, machine: m.layer, keys: scriptedKeys({ typed: [line] }).layer }, "setup", "env", "--every-shell")
      assert.deepStrictEqual([first.code, again.code], [0, 0])
      assert.strictEqual(first.out.at(-1), "scro: wrote ~/.config/scro/env, and ~/.zshrc loads it in every new shell. Restart any agent already running.")
      assert.strictEqual(readFileSync(join(m.home, ".zshrc"), "utf8"), `${loadEnvLine}\n`)
    }).pipe(Effect.scoped),
  )

  it.effect("writes a second token's env file beside ~/.config/scro/env, as env.<machine name>, and leaves the first token's as it is (C426)", () =>
    Effect.gen(function* () {
      const ca = testProxyCA(["IP:127.0.0.1"])
      const [leaf] = ca.leaves
      if (leaf === undefined) return assert.fail("no leaf")
      const listener = yield* serveProxyTLS(leaf, ca.pem)
      const host = yield* serveFakeKeyHost({ setupLines: served })
      const m = freshMachine()
      mkdirSync(m.dir, { recursive: true, mode: 0o700 })
      const first = `${[`export HTTPS_PROXY=https://laptop:${token}@127.0.0.1:${listener.port}`, ...served].join("\n")}\n`
      writeFileSync(join(m.dir, "env"), first, { mode: 0o600 })
      const proxy = `https://provision:${token}@127.0.0.1:${listener.port}`
      const line = `${proxy} ca-sha256=${ca.sha256}`
      const r = yield* runCli({ url: host.url, machine: m.layer, keys: scriptedKeys({ typed: [line] }).layer }, "setup", "env", "--connect")
      assert.deepStrictEqual([r.code, r.err], [0, []])
      assert.deepStrictEqual(r.out, [
        "~/.config/scro/env.provision: added NO_PROXY, no_proxy, GH_TOKEN.",
        "scro: wrote ~/.config/scro/env.provision, since ~/.config/scro/env holds another machine token. Load it in one shell:",
        "  . ~/.config/scro/env.provision",
        "or start one agent with it:",
        "  scro run --agent provision -- claude",
        "  scro run --agent provision -- codex",
        "  scro run --agent provision -- opencode",
        "and an MCP server, as the command its harness starts:",
        "  scro run --agent provision -- scro mcp",
      ])
      assert.strictEqual(readFileSync(join(m.dir, "env"), "utf8"), first)
      assert.strictEqual(readFileSync(join(m.dir, "env.provision"), "utf8"), envFileText(`export HTTPS_PROXY=${proxy}`, served))
      assert.strictEqual(statSync(join(m.dir, "env.provision")).mode & 0o777, 0o600)

      // Every shell keeps the first token: no rc line for env.<agent id>.
      const every = yield* runCli({ url: host.url, machine: m.layer, keys: scriptedKeys({ typed: [line] }).layer }, "setup", "env", "--connect", "--every-shell")
      assert.strictEqual(every.code, 0)
      assert.strictEqual(every.out[1], "scro: wrote ~/.config/scro/env.provision, since ~/.config/scro/env holds another machine token; no rc file loads it. Load it in one shell:")
      assert.isFalse(existsSync(join(m.home, ".zshrc")))

      // A new token for the first agent replaces its own file.
      const againLine = `https://laptop:${token}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}`
      const again = yield* runCli({ url: host.url, machine: m.layer, keys: scriptedKeys({ typed: [againLine] }).layer }, "setup", "env", "--connect")
      assert.deepStrictEqual([again.code, again.out[1]], [0, "scro: wrote ~/.config/scro/env. Load it in one shell:"])
      assert.strictEqual(readFileSync(join(m.dir, "env.provision"), "utf8"), envFileText(`export HTTPS_PROXY=${proxy}`, served))
    }).pipe(Effect.scoped),
  )

  it.effect("refuses --proxy and --ca-sha256 in argv without printing the token, and checks setup line shape at the prompt", () =>
    Effect.gen(function* () {
      const m = freshMachine()
      const sha = "a".repeat(64)
      const argvRefused = yield* runCli(
        { url: "https://scro.agent", machine: m.layer },
        "setup",
        "env",
        "--proxy",
        `https://laptop:${token}@vault.example.com:8080`,
        "--ca-sha256",
        sha,
      )
      assert.strictEqual(argvRefused.code, 1)
      assert.match(argvRefused.err.join("\n"), /process list and shell history.*scro setup env --connect/)
      assert.notInclude(argvRefused.err.join("\n"), token)

      const help = yield* runCli({ url: "https://scro.agent", machine: m.layer }, "setup", "env", "--help")
      assert.notInclude(help.out.join("\n"), "--proxy")
      assert.notInclude(help.out.join("\n"), "--ca-sha256")
      assert.include(help.out.join("\n"), "--connect")

      const badUrl = yield* runCli(
        { url: "https://scro.agent", machine: m.layer, keys: scriptedKeys({ typed: [`https://laptop:${token}@vault.example.com:8080;id ca-sha256=${sha}`] }).layer },
        "setup",
        "env",
        "--connect",
      )
      assert.match(badUrl.err.join("\n"), /Setup line proxy URL must be/)
      assert.notInclude(badUrl.err.join("\n"), token)

      const badSha = yield* runCli(
        { url: "https://scro.agent", machine: m.layer, keys: scriptedKeys({ typed: [`https://laptop:${token}@vault.example.com:8080 ca-sha256=ABC`] }).layer },
        "setup",
        "env",
        "--connect",
      )
      assert.match(badSha.err.join("\n"), /CA SHA-256 must be 64 lowercase hex digits/)
      assert.notInclude(badSha.err.join("\n"), token)

      const empty = yield* runCli({ url: "https://scro.agent", machine: m.layer, keys: scriptedKeys({ stdin: "" }).layer }, "setup", "env", "--connect")
      assert.match(empty.err.join("\n"), /No setup line read/)

      const stopped = yield* runCli({ url: "https://scro.agent", machine: m.layer, keys: scriptedKeys({ typed: [] }).layer }, "setup", "env", "--connect")
      assert.match(stopped.err.join("\n"), /stopped: nothing was written/)

      assert.deepStrictEqual([badUrl.code, badSha.code, empty.code, stopped.code], [1, 1, 1, 1])
      assert.isFalse(existsSync(m.dir))
    }),
  )
})

describe("scro setup env --connect --attest-manifest", () => {
  const pinName = "SCRO_ATTEST_MANIFEST_KEY_SHA256"
  const authority = createSyntheticAuthority()

  beforeEach(() => {
    vi.stubEnv(pinName, authority.manifestKeySha256)
    vi.useFakeTimers({ toFake: ["Date"] })
    vi.setSystemTime(new Date("2026-12-01T00:00:00Z"))
  })

  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllEnvs()
  })

  it.effect("derives proxy_ca_sha256 from the setup line, verifies live attestation before writing, and fails closed on mismatch", () =>
    Effect.gen(function* () {
      const tlsCa = testProxyCA(["IP:127.0.0.1", "IP:127.0.0.1"])
      const [vaultLeaf, uiLeaf] = tlsCa.leaves
      if (vaultLeaf === undefined || uiLeaf === undefined) return assert.fail("missing TLS leaves")
      const proxyCa = testProxyCA(["IP:127.0.0.1"])
      const [proxyLeaf] = proxyCa.leaves
      if (proxyLeaf === undefined) return assert.fail("missing proxy leaf")

      const listener = yield* serveProxyTLS(proxyLeaf, proxyCa.pem)
      const host = yield* serveFakeKeyHost({ setupLines: served })
      const uiServer = yield* serveHttpsEndpoint(uiLeaf, tlsCa.pem)
      const settingsSha256 = "22".repeat(32)

      let mode: "match" | "wrong-ca" | "stale-nonce" = "match"
      let vaultSpki = ""
      const vaultServer = yield* serveHttpsEndpoint(vaultLeaf, tlsCa.pem, (req, res) => {
        const nonce = new URL(req.url ?? "/", "https://127.0.0.1").searchParams.get("nonce") ?? ""
        res.writeHead(200, { "content-type": "application/json" })
        res.end(
          authority.buildAwsBundle({
            nonce: mode === "stale-nonce" ? "stale-nonce" : nonce,
            proxyCaSha256: mode === "wrong-ca" ? "ee".repeat(32) : proxyCa.sha256,
            settingsSha256,
            vaultTlsSpkiSha256: vaultSpki,
            uiTlsSpkiSha256: uiServer.spkiSha256,
          }),
        )
      })
      vaultSpki = vaultServer.spkiSha256

      const attestationTransport = Layer.succeed(AttestationTransport, makeLiveAttestationTransport({ ca: [tlsCa.pem] }))
      const work = mkdtempSync(join(tmpdir(), "scro-setup-attest-"))
      yield* Effect.addFinalizer(() => Effect.sync(() => rmSync(work, { recursive: true, force: true })))
      const manifestPath = join(work, "manifest.json")
      writeFileSync(manifestPath, authority.manifestJson, "utf8")

      const line = `https://laptop:${token}@127.0.0.1:${listener.port} ca-sha256=${proxyCa.sha256}`

      // Mismatched setup-derived proxy_ca_sha256 fails closed and writes nothing.
      mode = "wrong-ca"
      const mBadCa = freshMachine()
      yield* Effect.addFinalizer(() => Effect.sync(() => rmSync(mBadCa.home, { recursive: true, force: true })))
      const rBadCa = yield* runCli(
        { url: host.url, machine: mBadCa.layer, keys: scriptedKeys({ stdin: line }).layer, attestationTransport },
        "setup",
        "env",
        "--connect",
        "--stdin",
        "--attest-manifest",
        manifestPath,
        "--attest-vault",
        vaultServer.url,
        "--attest-ui",
        uiServer.url,
        "--attest-settings-sha256",
        settingsSha256,
      )
      assert.strictEqual(rBadCa.code, 1)
      assert.match(rBadCa.err.join("\n"), /proxy_ca_sha256.*Nothing was written/i)
      assert.isFalse(existsSync(mBadCa.dir))
      assert.deepStrictEqual(host.world.calls, [])

      // Stale challenge fails closed and writes nothing.
      mode = "stale-nonce"
      const mStale = freshMachine()
      yield* Effect.addFinalizer(() => Effect.sync(() => rmSync(mStale.home, { recursive: true, force: true })))
      const rStale = yield* runCli(
        { url: host.url, machine: mStale.layer, keys: scriptedKeys({ stdin: line }).layer, attestationTransport },
        "setup",
        "env",
        "--connect",
        "--stdin",
        "--attest-manifest",
        manifestPath,
        "--attest-vault",
        vaultServer.url,
        "--attest-ui",
        uiServer.url,
        "--attest-settings-sha256",
        settingsSha256,
      )
      assert.strictEqual(rStale.code, 1)
      assert.match(rStale.err.join("\n"), /expected challenge.*Nothing was written/i)
      assert.isFalse(existsSync(mStale.dir))

      // Matching live attestation succeeds and writes ca.pem + env.
      mode = "match"
      const mOk = freshMachine()
      yield* Effect.addFinalizer(() => Effect.sync(() => rmSync(mOk.home, { recursive: true, force: true })))
      const rOk = yield* runCli(
        { url: host.url, machine: mOk.layer, keys: scriptedKeys({ stdin: line }).layer, attestationTransport },
        "setup",
        "env",
        "--connect",
        "--stdin",
        "--attest-manifest",
        manifestPath,
        "--attest-vault",
        vaultServer.url,
        "--attest-ui",
        uiServer.url,
        "--attest-settings-sha256",
        settingsSha256,
      )
      assert.strictEqual(rOk.code, 0, rOk.err.join("\n"))
      assert.isTrue(existsSync(join(mOk.dir, "ca.pem")))
      assert.isTrue(existsSync(join(mOk.dir, "env")))

      // Partial --attest-* flags fail closed.
      const noConnect = yield* runCli(
        { url: host.url, machine: mOk.layer, attestationTransport },
        "setup",
        "env",
        "--attest-manifest",
        manifestPath,
        "--attest-vault",
        vaultServer.url,
      )
      assert.strictEqual(noConnect.code, 1)
      assert.match(noConnect.err.join("\n"), /require --connect/i)

      const noManifest = yield* runCli(
        { url: host.url, machine: mOk.layer, attestationTransport },
        "setup",
        "env",
        "--connect",
        "--attest-settings-sha256",
        settingsSha256,
      )
      assert.strictEqual(noManifest.code, 1)
      assert.match(noManifest.err.join("\n"), /require --attest-manifest/i)
    }).pipe(Effect.scoped),
  )
})
