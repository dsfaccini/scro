import { afterEach, assert, beforeEach, describe, it } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { vi } from "vitest"
import { serveProxyTLS, testProxyCA } from "../keys/test-proxy-listener"
import {
  AttestationTransport,
  makeLiveAttestationTransport,
  parseAttestationHttpsOrigin,
  parseAttestationProxyHostPort,
  verifyLiveAttestation,
} from "./live"
import { createSyntheticAuthority, serveHttpsEndpoint } from "./test-fixtures"

const pinName = "SCRO_ATTEST_MANIFEST_KEY_SHA256"
const authority = createSyntheticAuthority()
const settingsSha256 = "22".repeat(32)

const nonceFromUrl = (rawUrl: string | undefined): string => {
  const parsed = new URL(rawUrl ?? "/", "https://127.0.0.1")
  return parsed.searchParams.get("nonce") ?? ""
}

describe("live attestation verification via GET /v1/attestation", () => {
  beforeEach(() => {
    vi.stubEnv(pinName, authority.manifestKeySha256)
  })

  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllEnvs()
  })

  it.effect("verifies a live AWS VLEK exchange against observed Vault/UI TLS SPKIs, proxy CA SHA-256, and pinned settings_sha256", () =>
    Effect.gen(function* () {
      const tlsCa = testProxyCA(["IP:127.0.0.1", "IP:127.0.0.1", "IP:127.0.0.1"])
      const [vaultLeaf, uiLeaf, rogueLeaf] = tlsCa.leaves
      if (vaultLeaf === undefined || uiLeaf === undefined || rogueLeaf === undefined) return assert.fail("missing TLS leaves")
      const proxyCa = testProxyCA(["IP:127.0.0.1"])
      const [proxyLeaf] = proxyCa.leaves
      if (proxyLeaf === undefined) return assert.fail("missing proxy leaf")

      const proxyListener = yield* serveProxyTLS(proxyLeaf, proxyCa.pem)
      const uiServer = yield* serveHttpsEndpoint(uiLeaf, tlsCa.pem)
      const rogueUiServer = yield* serveHttpsEndpoint(rogueLeaf, tlsCa.pem)

      let seenNonce = ""
      let vaultSpki = ""
      const vaultServer = yield* serveHttpsEndpoint(vaultLeaf, tlsCa.pem, (req, res) => {
        if (!req.url?.startsWith("/v1/attestation?")) {
          res.writeHead(404)
          res.end()
          return
        }
        seenNonce = nonceFromUrl(req.url)
        res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" })
        res.end(
          authority.buildAwsBundle({
            nonce: seenNonce,
            proxyCaSha256: proxyCa.sha256,
            settingsSha256,
            vaultTlsSpkiSha256: vaultSpki,
            uiTlsSpkiSha256: uiServer.spkiSha256,
          }),
        )
      })
      vaultSpki = vaultServer.spkiSha256

      const transport = Layer.succeed(AttestationTransport, makeLiveAttestationTransport({ ca: [tlsCa.pem] }))

      // Bypasses unreachable HTTP_PROXY / HTTPS_PROXY environment variables.
      vi.stubEnv("HTTPS_PROXY", "http://127.0.0.1:1")
      vi.stubEnv("HTTP_PROXY", "http://127.0.0.1:1")

      const pass = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        uiUrl: uiServer.url,
        proxyEndpoint: { host: "127.0.0.1", port: proxyListener.port },
        settingsSha256,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))

      assert.strictEqual(pass.status, "pass", pass.message)
      assert.strictEqual(pass.tier, "Attested")
      assert.deepStrictEqual(pass.warnings, [])
      assert.isNotEmpty(seenNonce)
      assert.include(pass.message, "live challenge")

      // Explicit matching pins also pass.
      const passExplicit = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        uiUrl: uiServer.url,
        proxyEndpoint: { host: "127.0.0.1", port: proxyListener.port },
        proxyCaSha256: proxyCa.sha256,
        settingsSha256,
        vaultTlsSpkiSha256: vaultServer.spkiSha256,
        uiTlsSpkiSha256: uiServer.spkiSha256,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(passExplicit.status, "pass", passExplicit.message)

      // Omitting settings_sha256, ui, or proxy fails closed (never presence-only).
      const missingSettings = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        uiUrl: uiServer.url,
        proxyEndpoint: { host: "127.0.0.1", port: proxyListener.port },
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(missingSettings.status, "fail")
      assert.match(missingSettings.message, /expected settings_sha256/i)

      const missingUi = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        proxyEndpoint: { host: "127.0.0.1", port: proxyListener.port },
        settingsSha256,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(missingUi.status, "fail")
      assert.match(missingUi.message, /expected ui_tls_spki_sha256/i)

      // Wrong live UI TLS leaf SPKI fails closed.
      const wrongUi = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        uiUrl: rogueUiServer.url,
        proxyEndpoint: { host: "127.0.0.1", port: proxyListener.port },
        settingsSha256,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(wrongUi.status, "fail")
      assert.match(wrongUi.message, /ui_tls_spki_sha256/i)

      // Wrong explicit pins vs live peers fail closed.
      const wrongVaultPin = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        uiUrl: uiServer.url,
        proxyEndpoint: { host: "127.0.0.1", port: proxyListener.port },
        vaultTlsSpkiSha256: "ff".repeat(32),
        settingsSha256,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(wrongVaultPin.status, "fail")
      assert.match(wrongVaultPin.message, /vault_tls_spki_sha256/i)

      const wrongProxyPin = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        uiUrl: uiServer.url,
        proxyEndpoint: { host: "127.0.0.1", port: proxyListener.port },
        proxyCaSha256: "ee".repeat(32),
        settingsSha256,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(wrongProxyPin.status, "fail")
      assert.match(wrongProxyPin.message, /proxy_ca_sha256/i)

      const wrongSettings = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        uiUrl: uiServer.url,
        proxyEndpoint: { host: "127.0.0.1", port: proxyListener.port },
        settingsSha256: "dd".repeat(32),
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(wrongSettings.status, "fail")
      assert.match(wrongSettings.message, /settings_sha256/i)

      // Expired proxy CA chain fails closed.
      vi.useFakeTimers({ toFake: ["Date"] })
      vi.setSystemTime(new Date("2030-01-01T00:00:00Z"))
      const expiredProxy = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        uiUrl: uiServer.url,
        proxyEndpoint: { host: "127.0.0.1", port: proxyListener.port },
        settingsSha256,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(expiredProxy.status, "fail")
      assert.match(expiredProxy.message, /expired or not-yet-valid/i)
    }).pipe(Effect.scoped),
  )

  it.effect("rejects a rogue Vault TLS peer serving a valid AWS bundle bound to a different vault_tls_spki_sha256", () =>
    Effect.gen(function* () {
      const tlsCa = testProxyCA(["IP:127.0.0.1", "IP:127.0.0.1"])
      const [vaultLeaf, uiLeaf] = tlsCa.leaves
      if (vaultLeaf === undefined || uiLeaf === undefined) return assert.fail("missing TLS leaves")
      const proxyCa = testProxyCA(["IP:127.0.0.1"])
      const uiServer = yield* serveHttpsEndpoint(uiLeaf, tlsCa.pem)
      const vaultServer = yield* serveHttpsEndpoint(vaultLeaf, tlsCa.pem, (req, res) => {
        const nonce = nonceFromUrl(req.url)
        res.writeHead(200, { "content-type": "application/json" })
        res.end(
          authority.buildAwsBundle({
            nonce,
            proxyCaSha256: proxyCa.sha256,
            settingsSha256,
            // Bound to a different TLS leaf SPKI than vaultServer actually presents.
            vaultTlsSpkiSha256: "aa".repeat(32),
            uiTlsSpkiSha256: uiServer.spkiSha256,
          }),
        )
      })
      const transport = Layer.succeed(AttestationTransport, makeLiveAttestationTransport({ ca: [tlsCa.pem] }))
      const result = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        uiUrl: uiServer.url,
        proxyCaSha256: proxyCa.sha256,
        settingsSha256,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(result.status, "fail")
      assert.match(result.message, /vault_tls_spki_sha256/i)
    }).pipe(Effect.scoped),
  )

  it.effect("rejects a proxy listener whose CA disagrees with the AWS REPORT_DATA proxy_ca_sha256", () =>
    Effect.gen(function* () {
      const tlsCa = testProxyCA(["IP:127.0.0.1", "IP:127.0.0.1"])
      const [vaultLeaf, uiLeaf] = tlsCa.leaves
      if (vaultLeaf === undefined || uiLeaf === undefined) return assert.fail("missing TLS leaves")
      const attestedProxyCa = testProxyCA(["IP:127.0.0.1"])
      const rogueProxyCa = testProxyCA(["IP:127.0.0.1"])
      const [rogueProxyLeaf] = rogueProxyCa.leaves
      if (rogueProxyLeaf === undefined) return assert.fail("missing rogue proxy leaf")
      const rogueProxy = yield* serveProxyTLS(rogueProxyLeaf, rogueProxyCa.pem)
      const uiServer = yield* serveHttpsEndpoint(uiLeaf, tlsCa.pem)
      let vaultSpki = ""
      const vaultServer = yield* serveHttpsEndpoint(vaultLeaf, tlsCa.pem, (req, res) => {
        const nonce = nonceFromUrl(req.url)
        res.writeHead(200, { "content-type": "application/json" })
        res.end(
          authority.buildAwsBundle({
            nonce,
            proxyCaSha256: attestedProxyCa.sha256,
            settingsSha256,
            vaultTlsSpkiSha256: vaultSpki,
            uiTlsSpkiSha256: uiServer.spkiSha256,
          }),
        )
      })
      vaultSpki = vaultServer.spkiSha256
      const transport = Layer.succeed(AttestationTransport, makeLiveAttestationTransport({ ca: [tlsCa.pem] }))
      const result = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        uiUrl: uiServer.url,
        proxyEndpoint: { host: "127.0.0.1", port: rogueProxy.port },
        settingsSha256,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(result.status, "fail")
      assert.match(result.message, /proxy_ca_sha256/i)
    }).pipe(Effect.scoped),
  )

  it.effect("enforces all four runtime bindings and challenge binding on Azure Endorsed bundles (and rejects unbound or mismatched MAA)", () =>
    Effect.gen(function* () {
      const tlsCa = testProxyCA(["IP:127.0.0.1", "IP:127.0.0.1"])
      const [vaultLeaf, uiLeaf] = tlsCa.leaves
      if (vaultLeaf === undefined || uiLeaf === undefined) return assert.fail("missing TLS leaves")
      const proxyCa = testProxyCA(["IP:127.0.0.1"])
      const [proxyLeaf] = proxyCa.leaves
      if (proxyLeaf === undefined) return assert.fail("missing proxy leaf")

      const proxyListener = yield* serveProxyTLS(proxyLeaf, proxyCa.pem)
      const uiServer = yield* serveHttpsEndpoint(uiLeaf, tlsCa.pem)

      let mode: "azure-ok" | "azure-unbound" | "azure-stale" | "azure-wrong-maa" | "azure-wrong-spki" = "azure-ok"
      let vaultSpki = ""
      const vaultServer = yield* serveHttpsEndpoint(vaultLeaf, tlsCa.pem, (req, res) => {
        const nonce = nonceFromUrl(req.url)
        res.writeHead(200, { "content-type": "application/json" })
        if (mode === "azure-unbound") {
          res.end(
            authority.buildAzureBundle({
              nonce,
              proxyCaSha256: proxyCa.sha256,
              settingsSha256,
              uiTlsSpkiSha256: uiServer.spkiSha256,
            }),
          )
        } else if (mode === "azure-stale") {
          res.end(
            authority.buildAzureBundle({
              nonce: "stale-replayed-challenge",
              proxyCaSha256: proxyCa.sha256,
              settingsSha256,
              vaultTlsSpkiSha256: vaultSpki,
              uiTlsSpkiSha256: uiServer.spkiSha256,
            }),
          )
        } else if (mode === "azure-wrong-maa") {
          res.end(
            authority.buildAzureBundle({
              nonce,
              proxyCaSha256: proxyCa.sha256,
              settingsSha256,
              vaultTlsSpkiSha256: vaultSpki,
              uiTlsSpkiSha256: uiServer.spkiSha256,
              maaForDifferentReport: true,
            }),
          )
        } else if (mode === "azure-wrong-spki") {
          res.end(
            authority.buildAzureBundle({
              nonce,
              proxyCaSha256: proxyCa.sha256,
              settingsSha256,
              vaultTlsSpkiSha256: "cc".repeat(32),
              uiTlsSpkiSha256: uiServer.spkiSha256,
            }),
          )
        } else {
          res.end(
            authority.buildAzureBundle({
              nonce,
              proxyCaSha256: proxyCa.sha256,
              settingsSha256,
              vaultTlsSpkiSha256: vaultSpki,
              uiTlsSpkiSha256: uiServer.spkiSha256,
            }),
          )
        }
      })
      vaultSpki = vaultServer.spkiSha256

      const transport = Layer.succeed(AttestationTransport, makeLiveAttestationTransport({ ca: [tlsCa.pem] }))
      const fullInput = {
        vaultUrl: vaultServer.url,
        uiUrl: uiServer.url,
        proxyEndpoint: { host: "127.0.0.1", port: proxyListener.port },
        settingsSha256,
        manifestJson: authority.manifestJson,
      }

      mode = "azure-ok"
      const ok = yield* verifyLiveAttestation(fullInput).pipe(Effect.provide(transport))
      assert.strictEqual(ok.status, "pass", ok.message)
      assert.strictEqual(ok.tier, "Endorsed")

      // Omitting expected bindings on Azure fails closed just like AWS.
      const missingSettings = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        uiUrl: uiServer.url,
        proxyEndpoint: { host: "127.0.0.1", port: proxyListener.port },
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(missingSettings.status, "fail")
      assert.match(missingSettings.message, /expected settings_sha256/i)

      // Live Azure bundle omitting vault_tls_spki_sha256 fails closed (prevents MITM / downgrade).
      mode = "azure-unbound"
      const unbound = yield* verifyLiveAttestation(fullInput).pipe(Effect.provide(transport))
      assert.strictEqual(unbound.status, "fail")
      assert.match(unbound.message, /vault_tls_spki_sha256/i)

      mode = "azure-stale"
      const stale = yield* verifyLiveAttestation(fullInput).pipe(Effect.provide(transport))
      assert.strictEqual(stale.status, "fail")
      assert.match(stale.message, /expected challenge/i)

      mode = "azure-wrong-maa"
      const wrongMaa = yield* verifyLiveAttestation(fullInput).pipe(Effect.provide(transport))
      assert.strictEqual(wrongMaa.status, "fail")
      assert.match(wrongMaa.message, /MAA claims.*SNP report/i)

      mode = "azure-wrong-spki"
      const wrongSpki = yield* verifyLiveAttestation(fullInput).pipe(Effect.provide(transport))
      assert.strictEqual(wrongSpki.status, "fail")
      assert.match(wrongSpki.message, /vault_tls_spki_sha256/i)
    }).pipe(Effect.scoped),
  )

  it.effect("fails closed on HTTP 429, 503, 302, oversized bodies, untrusted TLS certs, and non-https vault origins", () =>
    Effect.gen(function* () {
      const tlsCa = testProxyCA(["IP:127.0.0.1", "IP:127.0.0.1"])
      const untrustedCa = testProxyCA(["IP:127.0.0.1"])
      const [vaultLeaf, uiLeaf] = tlsCa.leaves
      const [untrustedLeaf] = untrustedCa.leaves
      if (vaultLeaf === undefined || uiLeaf === undefined || untrustedLeaf === undefined) return assert.fail("missing TLS leaves")

      let mode: "429" | "503" | "302" | "oversized" | "ok-aws" = "429"
      let vaultSpki = ""
      const untrustedServer = yield* serveHttpsEndpoint(untrustedLeaf, untrustedCa.pem)
      const vaultServer = yield* serveHttpsEndpoint(vaultLeaf, tlsCa.pem, (req, res) => {
        if (mode === "429") {
          res.writeHead(429, { "content-type": "application/json", "retry-after": "3" })
          res.end(JSON.stringify({ error: "rate_limited", message: "too many attestation requests; try again later" }))
        } else if (mode === "503") {
          res.writeHead(503, { "content-type": "application/json" })
          res.end(JSON.stringify({ error: "attestation_busy", message: "another attestation request is in progress" }))
        } else if (mode === "302") {
          res.writeHead(302, { location: "https://other.example/v1/attestation" })
          res.end()
        } else if (mode === "oversized") {
          res.writeHead(200, { "content-type": "application/json" })
          res.end("x".repeat(256 * 1024 + 64))
        } else {
          const nonce = nonceFromUrl(req.url)
          res.writeHead(200, { "content-type": "application/json" })
          res.end(
            authority.buildAwsBundle({
              nonce,
              proxyCaSha256: "11".repeat(32),
              settingsSha256,
              vaultTlsSpkiSha256: vaultSpki,
              uiTlsSpkiSha256: "44".repeat(32),
            }),
          )
        }
      })
      vaultSpki = vaultServer.spkiSha256

      const transport = Layer.succeed(AttestationTransport, makeLiveAttestationTransport({ ca: [tlsCa.pem] }))

      mode = "429"
      const r429 = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(r429.status, "fail")
      assert.match(r429.message, /HTTP 429.*Retry after 3s/i)

      mode = "503"
      const r503 = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(r503.status, "fail")
      assert.match(r503.message, /HTTP 503.*in progress/i)

      mode = "302"
      const r302 = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(r302.status, "fail")
      assert.match(r302.message, /redirect/i)

      mode = "oversized"
      const rBig = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(rBig.status, "fail")
      assert.match(rBig.message, /maximum allowed size/i)

      // Untrusted TLS certificate on vault origin fails closed.
      const rUntrustedVault = yield* verifyLiveAttestation({
        vaultUrl: untrustedServer.url,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(rUntrustedVault.status, "fail")
      assert.match(rUntrustedVault.message, /Could not reach/i)

      // Untrusted TLS certificate on UI origin fails closed.
      mode = "ok-aws"
      const rUntrustedUi = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        uiUrl: untrustedServer.url,
        proxyCaSha256: "11".repeat(32),
        settingsSha256,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(rUntrustedUi.status, "fail")
      assert.match(rUntrustedUi.message, /Could not verify TLS peer for UI origin/i)

      const rHttp = yield* verifyLiveAttestation({
        vaultUrl: "http://127.0.0.1:8081",
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(rHttp.status, "fail")
      assert.match(rHttp.message, /must use https:\/\//i)
    }).pipe(Effect.scoped),
  )

  it("validates strict https origins and proxy HOST:PORT edge cases", () => {
    assert.strictEqual(parseAttestationHttpsOrigin("https://vault.example", "Vault").origin, "https://vault.example")
    assert.strictEqual(parseAttestationHttpsOrigin("https://[::1]:8443/", "Vault").origin, "https://[::1]:8443")
    for (const badOrigin of [
      "http://127.0.0.1:8081",
      "https://user:pass@vault.example",
      "https://vault.example/v1",
      "https://vault.example?a=1",
      "https://vault.example#frag",
      "not-a-url",
    ]) {
      assert.throws(() => parseAttestationHttpsOrigin(badOrigin, "Vault"))
    }

    assert.deepStrictEqual(parseAttestationProxyHostPort("proxy.example:8080"), { host: "proxy.example", port: 8080 })
    assert.deepStrictEqual(parseAttestationProxyHostPort("[::1]:8080"), { host: "::1", port: 8080 })
    for (const badProxy of [
      "",
      "https://proxy.example:8080",
      "user:tok@proxy.example:8080",
      "proxy.example:8080/path",
      "proxy.example:0",
      "proxy.example:65536",
      "proxy.example",
      "[not-ipv6]:8080",
    ]) {
      assert.throws(() => parseAttestationProxyHostPort(badProxy))
    }
  })
})
