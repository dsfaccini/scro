import { afterEach, assert, beforeEach, describe, it } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { vi } from "vitest"
import { serveProxyTLS, testProxyCA } from "../keys/test-proxy-listener"
import { AttestationTransport, makeLiveAttestationTransport, verifyLiveAttestation } from "./live"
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
    vi.useFakeTimers({ toFake: ["Date"] })
    vi.setSystemTime(new Date("2026-12-01T00:00:00Z"))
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

  it.effect("rejects stale/replayed challenges and verifies live Azure Endorsed bundles (and rejects mismatched MAA reports)", () =>
    Effect.gen(function* () {
      const tlsCa = testProxyCA(["IP:127.0.0.1"])
      const [vaultLeaf] = tlsCa.leaves
      if (vaultLeaf === undefined) return assert.fail("missing TLS leaf")

      let mode: "azure-ok" | "azure-stale" | "azure-wrong-maa" | "azure-wrong-spki" = "azure-ok"
      const vaultServer = yield* serveHttpsEndpoint(vaultLeaf, tlsCa.pem, (req, res) => {
        const nonce = nonceFromUrl(req.url)
        res.writeHead(200, { "content-type": "application/json" })
        if (mode === "azure-stale") {
          res.end(authority.buildAzureBundle({ nonce: "stale-replayed-challenge" }))
        } else if (mode === "azure-wrong-maa") {
          res.end(authority.buildAzureBundle({ nonce, maaForDifferentReport: true }))
        } else if (mode === "azure-wrong-spki") {
          res.end(authority.buildAzureBundle({ nonce, vaultTlsSpkiSha256: "cc".repeat(32) }))
        } else {
          res.end(authority.buildAzureBundle({ nonce }))
        }
      })

      const transport = Layer.succeed(AttestationTransport, makeLiveAttestationTransport({ ca: [tlsCa.pem] }))

      mode = "azure-ok"
      const ok = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(ok.status, "pass", ok.message)
      assert.strictEqual(ok.tier, "Endorsed")

      mode = "azure-stale"
      const stale = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(stale.status, "fail")
      assert.match(stale.message, /expected challenge/i)

      mode = "azure-wrong-maa"
      const wrongMaa = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(wrongMaa.status, "fail")
      assert.match(wrongMaa.message, /MAA claims.*SNP report/i)

      mode = "azure-wrong-spki"
      const wrongSpki = yield* verifyLiveAttestation({
        vaultUrl: vaultServer.url,
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(wrongSpki.status, "fail")
      assert.match(wrongSpki.message, /vault_tls_spki_sha256/i)
    }).pipe(Effect.scoped),
  )

  it.effect("fails closed on HTTP 429 rate-limit, 503 busy, 302 redirect, and non-https vault origins", () =>
    Effect.gen(function* () {
      const tlsCa = testProxyCA(["IP:127.0.0.1"])
      const [vaultLeaf] = tlsCa.leaves
      if (vaultLeaf === undefined) return assert.fail("missing TLS leaf")

      let mode: "429" | "503" | "302" = "429"
      const vaultServer = yield* serveHttpsEndpoint(vaultLeaf, tlsCa.pem, (_req, res) => {
        if (mode === "429") {
          res.writeHead(429, { "content-type": "application/json", "retry-after": "3" })
          res.end(JSON.stringify({ error: "rate_limited", message: "too many attestation requests; try again later" }))
        } else if (mode === "503") {
          res.writeHead(503, { "content-type": "application/json" })
          res.end(JSON.stringify({ error: "attestation_busy", message: "another attestation request is in progress" }))
        } else {
          res.writeHead(302, { location: "https://other.example/v1/attestation" })
          res.end()
        }
      })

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

      const rHttp = yield* verifyLiveAttestation({
        vaultUrl: "http://127.0.0.1:8081",
        manifestJson: authority.manifestJson,
      }).pipe(Effect.provide(transport))
      assert.strictEqual(rHttp.status, "fail")
      assert.match(rHttp.message, /must use https:\/\//i)
    }).pipe(Effect.scoped),
  )
})
