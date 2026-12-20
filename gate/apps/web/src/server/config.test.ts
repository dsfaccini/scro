import { assert, describe, it } from "@effect/vitest"
import { ConfigProvider, Effect, Layer, Redacted } from "effect"
import { vi } from "vitest"
import { WebConfig } from "./config"
import { retryKey } from "./crypto"

const fromEnv = (env: Record<string, string>) =>
  WebConfig.useSync((config) => config).pipe(
    Effect.provide(WebConfig.layer.pipe(Layer.provide(ConfigProvider.layer(ConfigProvider.fromEnv({ env }))))),
  )

describe("WebConfig", () => {
  it.effect("refuses a set-but-empty Gate admission key path at startup", () =>
    Effect.gen(function* () {
      vi.stubEnv("SCRO_GATE_ADMISSION_KEY_FILE", "")
      try {
        const error = yield* Effect.flip(fromEnv({}))
        assert.include(String(error), "SCRO_GATE_ADMISSION_KEY_FILE must not be empty")
      } finally {
        vi.unstubAllEnvs()
      }
    }),
  )

  it.effect("takes SCRO_GATE_PUSH_RELAY_URL as an https URL with no query and no trailing slash; unset or empty is the publisher's relay, off is none", () =>
    Effect.gen(function* () {
      assert.strictEqual((yield* fromEnv({ SCRO_GATE_PUSH_RELAY_URL: "https://relay.example.com/" })).pushRelayUrl, "https://relay.example.com")
      assert.strictEqual((yield* fromEnv({ SCRO_GATE_PUSH_RELAY_URL: "https://relay.example.com/scro/" })).pushRelayUrl, "https://relay.example.com/scro")
      assert.isUndefined((yield* fromEnv({ SCRO_GATE_PUSH_RELAY_URL: "off" })).pushRelayUrl)
      assert.strictEqual((yield* fromEnv({ SCRO_GATE_PUSH_RELAY_URL: "" })).pushRelayUrl, "https://push.scro.dev")
      assert.strictEqual((yield* fromEnv({})).pushRelayUrl, "https://push.scro.dev")
      for (const url of ["http://relay.example.com", "https://relay.example.com/?k=1", "https://relay.example.com/#x", "relay.example.com"]) {
        const error = yield* Effect.flip(fromEnv({ SCRO_GATE_PUSH_RELAY_URL: url }))
        assert.include(String(error), "SCRO_GATE_PUSH_RELAY_URL must be an https URL", url)
      }
    }),
  )

  // C147: an old name fails closed and names its new one, under any CRAM_ prefix.
  it.effect("refuses every CRAM_ variable and names its new name", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(
        fromEnv({ CRAM_GATE_SEAM_SECRET: "s3cr3t-0123456789abcdef0123456789abcdef", CRAM_PROXY_SELF_ADDRS: "203.0.113.7", CRAM: "x" }),
      )
      assert.include(String(error), "CRAM_GATE_SEAM_SECRET: an old name, refused since cram became scro; set SCRO_GATE_SEAM_SECRET instead")
      assert.include(String(error), "set SCRO_PROXY_SELF_ADDRS instead")
      assert.notInclude(String(error), "s3cr3t")
      assert.notInclude(String(error), "CRAM:")
      const config = yield* fromEnv({ CRAM: "x", CRAMP_X: "y" })
      assert.strictEqual(config.origin, "http://localhost:3000")
    }),
  )

  it.effect("defaults to localhost over http, without Secure cookies", () =>
    Effect.gen(function* () {
      const config = yield* fromEnv({})
      assert.deepStrictEqual(
        { origin: config.origin, secureCookies: config.secureCookies, vault: config.vault },
        { origin: "http://localhost:3000", secureCookies: false, vault: undefined },
      )
    }),
  )

  it.effect("takes the UI origin from the environment", () =>
    Effect.gen(function* () {
      const config = yield* fromEnv({ SCRO_GATE_ORIGIN: "https://scro.example.com/" })
      assert.deepStrictEqual(
        { origin: config.origin, secureCookies: config.secureCookies },
        { origin: "https://scro.example.com", secureCookies: true },
      )
    }),
  )

  it.effect("takes an http or https ntfy topic and refuses any other SCRO_GATE_NTFY_URL", () =>
    Effect.gen(function* () {
      assert.strictEqual((yield* fromEnv({ SCRO_GATE_NTFY_URL: "https://ntfy.sh/scro-alerts" })).ntfyUrl, "https://ntfy.sh/scro-alerts")
      for (const url of ["ntfy.sh/scro-alerts", "ftp://ntfy.example/scro", "not a url"]) {
        const error = yield* Effect.flip(fromEnv({ SCRO_GATE_NTFY_URL: url }))
        assert.include(String(error), "SCRO_GATE_NTFY_URL must be an http or https URL", url)
      }
    }),
  )

  it.effect("takes an ntfy access token with an https topic, empty as unset, and refuses one without", () =>
    Effect.gen(function* () {
      const topic = { SCRO_GATE_NTFY_URL: "https://ntfy.example/scro-alerts" }
      const token = "tk_AgQdq7mVBoFD37zQVN29RhuMzNIz2"
      const config = yield* fromEnv({ ...topic, SCRO_GATE_NTFY_TOKEN: token })
      assert.strictEqual(config.ntfyToken === undefined ? undefined : Redacted.value(config.ntfyToken), token)
      assert.strictEqual((yield* fromEnv({ ...topic, SCRO_GATE_NTFY_TOKEN: "" })).ntfyToken, undefined)
      for (const env of [{ SCRO_GATE_NTFY_TOKEN: token }, { SCRO_GATE_NTFY_URL: "http://ntfy.example/scro", SCRO_GATE_NTFY_TOKEN: token }]) {
        const error = yield* Effect.flip(fromEnv(env))
        assert.include(String(error), "SCRO_GATE_NTFY_TOKEN needs an https SCRO_GATE_NTFY_URL")
        assert.notInclude(String(error), token)
      }
      const error = yield* Effect.flip(fromEnv({ ...topic, SCRO_GATE_NTFY_TOKEN: "tk_a b" }))
      assert.include(String(error), "SCRO_GATE_NTFY_TOKEN must be an ntfy access token")
      assert.notInclude(String(error), "tk_a b")
    }),
  )

  it.effect("takes the vault page from the environment", () =>
    Effect.gen(function* () {
      assert.strictEqual((yield* fromEnv({})).vaultUrl, undefined)
      const config = yield* fromEnv({ SCRO_GATE_VAULT_URL: "https://vault.example.com/" })
      assert.strictEqual(config.vaultUrl, "https://vault.example.com/")
      // Its origin is what /v1/vault/* accepts and every assertion carries; its host is the RP ID.
      assert.deepStrictEqual(config.vault, { origin: "https://vault.example.com", host: "vault.example.com" })
      const loopback = yield* fromEnv({ SCRO_GATE_VAULT_URL: "http://127.0.0.1:8081" })
      assert.deepStrictEqual(loopback.vault, { origin: "http://127.0.0.1:8081", host: "127.0.0.1" })
    }),
  )

  it.effect("takes the session's idle time from SCRO_GATE_SESSION_IDLE, 24 h unless set (F3)", () =>
    Effect.gen(function* () {
      assert.strictEqual((yield* fromEnv({})).sessionIdleMillis, 24 * 60 * 60 * 1000)
      assert.strictEqual((yield* fromEnv({ SCRO_GATE_SESSION_IDLE: "168h" })).sessionIdleMillis, 7 * 24 * 60 * 60 * 1000)
      assert.strictEqual((yield* fromEnv({ SCRO_GATE_SESSION_IDLE: "1h30m" })).sessionIdleMillis, 90 * 60 * 1000)
      // Empty is unset.
      assert.strictEqual((yield* fromEnv({ SCRO_GATE_SESSION_IDLE: "" })).sessionIdleMillis, 24 * 60 * 60 * 1000)
    }),
  )

  const invalid: ReadonlyArray<{ readonly reason: string; readonly env: Record<string, string> }> = [
    { reason: "http outside localhost", env: { SCRO_GATE_ORIGIN: "http://example.com" } },
    { reason: "an origin that is not a URL", env: { SCRO_GATE_ORIGIN: "localhost:3000" } },
    { reason: "a vault page that is not http", env: { SCRO_GATE_VAULT_URL: "javascript:alert(1)" } },
    { reason: "a vault page over http off loopback", env: { SCRO_GATE_VAULT_URL: "http://vault.example.com" } },
    { reason: "a session idle time past the 7-day end", env: { SCRO_GATE_SESSION_IDLE: "169h" } },
    { reason: "a session idle time under a minute", env: { SCRO_GATE_SESSION_IDLE: "59s" } },
    { reason: "a session idle time that is not a duration", env: { SCRO_GATE_SESSION_IDLE: "1 day" } },
    {
      reason: "a UI origin on the vault host, which could claim its RP ID",
      env: { SCRO_GATE_ORIGIN: "https://vault.example.com", SCRO_GATE_VAULT_URL: "https://vault.example.com" },
    },
    {
      reason: "a UI origin below the vault host",
      env: { SCRO_GATE_ORIGIN: "https://ui.vault.example.com", SCRO_GATE_VAULT_URL: "https://vault.example.com" },
    },
  ]

  it.effect.each(invalid)("refuses $reason", ({ env }) =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(fromEnv(env))
      assert.strictEqual(error._tag, "InvalidWebConfig")
    }),
  )
})

describe("the retry key (spar-13 §4)", () => {
  const secret = "test-authorizer-secret-0123456789abcdef"
  const keyAfterBoot = (env: Record<string, string>) =>
    Effect.map(fromEnv(env), (config) => (config.seamSecret === undefined ? "" : Buffer.from(retryKey(Redacted.value(config.seamSecret))).toString("hex")))

  it.effect("comes from the seam secret alone, so a restart with the same environment matches a retry to its approval", () =>
    Effect.gen(function* () {
      const first = yield* keyAfterBoot({ SCRO_GATE_SEAM_SECRET: secret })
      assert.strictEqual(first, "9d3a591890d74e2287490a50a374c6cc73db31513ec1386991961098695ab260")
      assert.strictEqual(yield* keyAfterBoot({ SCRO_GATE_SEAM_SECRET: secret }), first)
      assert.notStrictEqual(yield* keyAfterBoot({ SCRO_GATE_SEAM_SECRET: `${secret}0` }), first)
    }),
  )
})
