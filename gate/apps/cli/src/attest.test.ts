import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { afterEach, assert, beforeEach, describe, it } from "@effect/vitest"
import { Effect, Layer, Schema } from "effect"
import { vi } from "vitest"
import { AttestationTransport, makeLiveAttestationTransport } from "./attestation/live"
import { createSyntheticAuthority, serveHttpsEndpoint } from "./attestation/test-fixtures"
import { serveProxyTLS, testProxyCA } from "./keys/test-proxy-listener"
import { runCli } from "./run-cli"

const fixture = (name: string) => fileURLToPath(new URL(`../test/fixtures/attestation/${name}`, import.meta.url))
const pinName = "SCRO_ATTEST_MANIFEST_KEY_SHA256"
const useFixtureKey = () => vi.stubEnv(pinName, readFileSync(fixture("manifest-key.sha256"), "utf8").trim())
const run = (...args: Array<string>) => runCli({ url: "http://127.0.0.1:1" }, "attest", ...args)
const verify = (bundle: string, ...args: Array<string>) =>
  run("--bundle", fixture(bundle), "--manifest", fixture("manifest.json"), ...args)

const awsFixtureFlags = [
  "--proxy-ca-sha256",
  "11".repeat(32),
  "--settings-sha256",
  "22".repeat(32),
  "--vault-tls-spki-sha256",
  "33".repeat(32),
  "--ui-tls-spki-sha256",
  "44".repeat(32),
]

const decodeResult = Schema.decodeUnknownSync(
  Schema.fromJsonString(
    Schema.Struct({
      status: Schema.Literals(["pass", "warn", "fail"]),
      tier: Schema.optional(Schema.Literals(["Endorsed", "Attested"])),
      message: Schema.String,
      warnings: Schema.Array(Schema.String),
    }),
  ),
)

describe("scro attest", () => {
  beforeEach(() => {
    vi.unstubAllEnvs()
  })

  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllEnvs()
  })

  it.effect("documents live and offline inputs, expected bindings, and the manifest key pin", () =>
    Effect.gen(function* () {
      const { code, out } = yield* run("--help")
      assert.strictEqual(code, 0)
      const help = out.join(" ").replace(/\s+/gu, " ")
      for (const term of ["--bundle", "--vault", "--ui", "--proxy", "--challenge", "--manifest", "--json", pinName, "GET /v1/attestation"]) {
        assert.include(help, term)
      }
    }),
  )

  it.effect("names a verified Azure bundle's Endorsed tier in text when all expected bindings match", () =>
    Effect.gen(function* () {
      useFixtureKey()
      const { code, out, err } = yield* verify("azure.json", ...awsFixtureFlags)
      assert.strictEqual(code, 0, out.join("\n"))
      assert.strictEqual(out[0], "PASS (Endorsed)")
      assert.match(out.join("\n"), /Microsoft/)
      assert.deepStrictEqual(err, [])
    }),
  )

  it.effect("names a verified AWS bundle's Attested tier in JSON when all expected bindings match", () =>
    Effect.gen(function* () {
      useFixtureKey()
      const { code, out, err } = yield* verify("aws.json", ...awsFixtureFlags, "--challenge", "synthetic-challenge", "--json")
      assert.strictEqual(code, 0, out.join("\n"))
      const result = decodeResult(out.join("\n"))
      assert.strictEqual(result.status, "pass")
      assert.strictEqual(result.tier, "Attested")
      assert.include(result.message, "signed provider ID matches the AWS identity in the release manifest")
      assert.deepStrictEqual(result.warnings, [])
      assert.deepStrictEqual(err, [])
    }),
  )

  it.effect("fails closed on offline AWS bundle when expected bindings are omitted", () =>
    Effect.gen(function* () {
      useFixtureKey()
      const { code, out, err } = yield* verify("aws.json", "--json")
      assert.strictEqual(code, 1)
      const result = decodeResult(out.join("\n"))
      assert.strictEqual(result.status, "fail")
      assert.match(result.message, /requires an expected proxy_ca_sha256/i)
      assert.deepStrictEqual(err, [])
    }),
  )

  it.effect("fails when an expected runtime digest or challenge flag mismatches", () =>
    Effect.gen(function* () {
      useFixtureKey()
      const badSettings = yield* verify("aws.json", ...awsFixtureFlags.slice(0, 2), "--settings-sha256", "ff".repeat(32), ...awsFixtureFlags.slice(4), "--json")
      assert.strictEqual(badSettings.code, 1)
      assert.include(decodeResult(badSettings.out.join("\n")).message, "settings_sha256")

      const badChallenge = yield* verify("aws.json", ...awsFixtureFlags, "--challenge", "wrong-challenge", "--json")
      assert.strictEqual(badChallenge.code, 1)
      assert.match(decodeResult(badChallenge.out.join("\n")).message, /expected challenge/i)
    }),
  )

  it.effect("verifies live AWS VLEK and Azure evidence over HTTPS via --vault", () =>
    Effect.gen(function* () {
      const authority = createSyntheticAuthority()
      vi.stubEnv(pinName, authority.manifestKeySha256)
      const dir = mkdtempSync(join(tmpdir(), "scro-attest-cli-"))
      yield* Effect.addFinalizer(() => Effect.sync(() => rmSync(dir, { recursive: true, force: true })))
      const manifestPath = join(dir, "manifest.json")
      writeFileSync(manifestPath, authority.manifestJson, "utf8")

      const tlsCa = testProxyCA(["IP:127.0.0.1", "IP:127.0.0.1"])
      const [vaultLeaf, uiLeaf] = tlsCa.leaves
      if (vaultLeaf === undefined || uiLeaf === undefined) return assert.fail("missing TLS leaves")
      const proxyCa = testProxyCA(["IP:127.0.0.1"])
      const [proxyLeaf] = proxyCa.leaves
      if (proxyLeaf === undefined) return assert.fail("missing proxy leaf")

      const proxyListener = yield* serveProxyTLS(proxyLeaf, proxyCa.pem)
      const uiServer = yield* serveHttpsEndpoint(uiLeaf, tlsCa.pem)
      const settingsSha256 = "22".repeat(32)
      let mode: "aws" | "azure" | "azure-unbound" | "stale" = "aws"
      let vaultSpki = ""
      const vaultServer = yield* serveHttpsEndpoint(vaultLeaf, tlsCa.pem, (req, res) => {
        const nonce = new URL(req.url ?? "/", "https://127.0.0.1").searchParams.get("nonce") ?? ""
        res.writeHead(200, { "content-type": "application/json" })
        if (mode === "azure") {
          res.end(
            authority.buildAzureBundle({
              nonce,
              proxyCaSha256: proxyCa.sha256,
              settingsSha256,
              vaultTlsSpkiSha256: vaultSpki,
              uiTlsSpkiSha256: uiServer.spkiSha256,
            }),
          )
        } else if (mode === "azure-unbound") {
          res.end(
            authority.buildAzureBundle({
              nonce,
              proxyCaSha256: proxyCa.sha256,
              settingsSha256,
              uiTlsSpkiSha256: uiServer.spkiSha256,
            }),
          )
        } else {
          res.end(
            authority.buildAwsBundle({
              nonce: mode === "stale" ? "stale-nonce" : nonce,
              proxyCaSha256: proxyCa.sha256,
              settingsSha256,
              vaultTlsSpkiSha256: vaultSpki,
              uiTlsSpkiSha256: uiServer.spkiSha256,
            }),
          )
        }
      })
      vaultSpki = vaultServer.spkiSha256

      const attestationTransport = Layer.succeed(AttestationTransport, makeLiveAttestationTransport({ ca: [tlsCa.pem] }))

      mode = "aws"
      const liveAws = yield* runCli(
        { url: "http://127.0.0.1:1", attestationTransport },
        "attest",
        "--vault",
        vaultServer.url,
        "--ui",
        uiServer.url,
        "--proxy",
        `127.0.0.1:${proxyListener.port}`,
        "--settings-sha256",
        settingsSha256,
        "--manifest",
        manifestPath,
        "--json",
      )
      assert.strictEqual(liveAws.code, 0, liveAws.out.join("\n"))
      const awsResult = decodeResult(liveAws.out.join("\n"))
      assert.strictEqual(awsResult.status, "pass")
      assert.strictEqual(awsResult.tier, "Attested")
      assert.include(awsResult.message, "live challenge")

      mode = "azure"
      const liveAzure = yield* runCli(
        { url: "http://127.0.0.1:1", attestationTransport },
        "attest",
        "--vault",
        vaultServer.url,
        "--ui",
        uiServer.url,
        "--proxy",
        `127.0.0.1:${proxyListener.port}`,
        "--settings-sha256",
        settingsSha256,
        "--manifest",
        manifestPath,
        "--json",
      )
      assert.strictEqual(liveAzure.code, 0, liveAzure.out.join("\n"))
      assert.strictEqual(decodeResult(liveAzure.out.join("\n")).tier, "Endorsed")

      mode = "azure-unbound"
      const unboundAzure = yield* runCli(
        { url: "http://127.0.0.1:1", attestationTransport },
        "attest",
        "--vault",
        vaultServer.url,
        "--ui",
        uiServer.url,
        "--proxy",
        `127.0.0.1:${proxyListener.port}`,
        "--settings-sha256",
        settingsSha256,
        "--manifest",
        manifestPath,
        "--json",
      )
      assert.strictEqual(unboundAzure.code, 1)
      assert.match(decodeResult(unboundAzure.out.join("\n")).message, /vault_tls_spki_sha256/i)

      mode = "stale"
      const stale = yield* runCli(
        { url: "http://127.0.0.1:1", attestationTransport },
        "attest",
        "--vault",
        vaultServer.url,
        "--ui",
        uiServer.url,
        "--proxy",
        `127.0.0.1:${proxyListener.port}`,
        "--settings-sha256",
        settingsSha256,
        "--manifest",
        manifestPath,
        "--json",
      )
      assert.strictEqual(stale.code, 1)
      assert.match(decodeResult(stale.out.join("\n")).message, /expected challenge/i)
    }).pipe(Effect.scoped),
  )

  it.effect("refuses invalid combinations of --bundle, --vault, --challenge, --ui, and --proxy", () =>
    Effect.gen(function* () {
      const neither = yield* run("--manifest", fixture("manifest.json"))
      assert.strictEqual(neither.code, 1)
      assert.match(neither.err.join("\n"), /exactly one of --bundle.*or --vault/i)

      const both = yield* run("--bundle", fixture("azure.json"), "--vault", "https://vault.example", "--manifest", fixture("manifest.json"))
      assert.strictEqual(both.code, 1)
      assert.match(both.err.join("\n"), /exactly one of --bundle.*or --vault/i)

      const challengeLive = yield* run("--vault", "https://vault.example", "--challenge", "abc", "--manifest", fixture("manifest.json"))
      assert.strictEqual(challengeLive.code, 1)
      assert.match(challengeLive.err.join("\n"), /--challenge cannot be combined with --vault/i)

      const uiOffline = yield* run("--bundle", fixture("azure.json"), "--ui", "https://ui.example", "--manifest", fixture("manifest.json"))
      assert.strictEqual(uiOffline.code, 1)
      assert.match(uiOffline.err.join("\n"), /--ui and --proxy require --vault/i)
    }),
  )

  it.effect("reports verified Azure evidence with low Genoa firmware as a warning", () =>
    Effect.gen(function* () {
      useFixtureKey()
      const { code, out, err } = yield* verify("low-firmware.json", ...awsFixtureFlags, "--json")
      assert.strictEqual(code, 2, out.join("\n"))
      const result = decodeResult(out.join("\n"))
      assert.strictEqual(result.status, "warn")
      assert.strictEqual(result.tier, "Endorsed")
      assert.isNotEmpty(result.warnings)
      assert.deepStrictEqual(err, [])
    }),
  )

  it.effect("fails through the JSON result when the manifest signing key has no independent pin", () =>
    Effect.gen(function* () {
      vi.stubEnv(pinName, undefined)
      const { code, out, err } = yield* verify("aws.json", ...awsFixtureFlags, "--json")
      assert.strictEqual(code, 1)
      const result = decodeResult(out.join("\n"))
      assert.strictEqual(result.status, "fail")
      assert.isUndefined(result.tier)
      assert.include(result.message, pinName)
      assert.deepStrictEqual(err, [])
    }),
  )

  it.effect("reports a missing local file on stderr", () =>
    Effect.gen(function* () {
      const { code, out, err } = yield* verify("missing.json", "--json")
      assert.strictEqual(code, 1)
      assert.deepStrictEqual(out, [])
      assert.include(err.join("\n"), "Cannot read attestation bundle")
    }),
  )
})
