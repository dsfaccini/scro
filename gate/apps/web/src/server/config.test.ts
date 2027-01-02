import { execFile } from "node:child_process"
import { chmodSync, mkdirSync, mkdtempDisposableSync, renameSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { promisify } from "node:util"
import { assert, describe, it } from "@effect/vitest"
import { ConfigProvider, Effect, Layer, Redacted } from "effect"
import { vi } from "vitest"
import { isCookieFreeOriginUrl } from "../lib/cookie-free"
import { loadTlsKeyPair, readAdmissionKeyFile, setConfiguredAdmissionKeyFile, WebConfig } from "./config"
import { retryKey } from "./crypto"

const fromEnv = (env: Record<string, string>) =>
  WebConfig.useSync((config) => config).pipe(
    Effect.provide(WebConfig.layer.pipe(Layer.provide(ConfigProvider.layer(ConfigProvider.fromEnv({ env }))))),
  )

describe("WebConfig", () => {
  it.effect("refuses a set-but-empty Gate admission key path at startup and routes valid path through WebConfig", () =>
    Effect.gen(function* () {
      vi.stubEnv("SCRO_GATE_ADMISSION_KEY_FILE", "")
      try {
        const error = yield* Effect.flip(fromEnv({}))
        assert.include(String(error), "SCRO_GATE_ADMISSION_KEY_FILE must not be empty")
      } finally {
        vi.unstubAllEnvs()
        setConfiguredAdmissionKeyFile(undefined)
      }
      try {
        const inside = yield* WebConfig.useSync((config) => ({
          admissionKeyFile: config.admissionKeyFile,
          resolved: readAdmissionKeyFile(),
        })).pipe(
          Effect.provide(
            WebConfig.layer.pipe(
              Layer.provide(ConfigProvider.layer(ConfigProvider.fromEnv({ env: { SCRO_GATE_ADMISSION_KEY_FILE: "/etc/scro-fence/admission.key" } }))),
            ),
          ),
        )
        assert.strictEqual(inside.admissionKeyFile, "/etc/scro-fence/admission.key")
        assert.strictEqual(inside.resolved, "/etc/scro-fence/admission.key")
        // Layer scope finalizer restores prior state automatically.
        assert.isUndefined(readAdmissionKeyFile())

        const unsetCfg = yield* fromEnv({})
        assert.isUndefined(unsetCfg.admissionKeyFile)
        assert.isUndefined(readAdmissionKeyFile())
      } finally {
        setConfiguredAdmissionKeyFile(undefined)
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

describe("SCRO_GATE_SEAM_SECRET_FILE", () => {
  const secret = "test-seam-secret-0123456789abcdef"

  it.effect("loads the same redacted seam secret with no line ending, LF, or CRLF", () =>
    Effect.gen(function* () {
      using dir = mkdtempDisposableSync(join(tmpdir(), "scro-seam-secret-"))
      const path = join(dir.path, "seam")
      for (const ending of ["", "\n", "\r\n"]) {
        writeFileSync(path, secret + ending, { mode: 0o600 })
        const config = yield* fromEnv({ SCRO_GATE_SEAM_SECRET_FILE: path })
        assert.strictEqual(config.seamSecret === undefined ? undefined : Redacted.value(config.seamSecret), secret)
        assert.notInclude(String(config.seamSecret), secret)
      }
    }),
  )

  it.effect("refuses an unsafe or unreadable file and masks the configured path", () =>
    Effect.gen(function* () {
      using dir = mkdtempDisposableSync(join(tmpdir(), "scro-seam-secret-"))
      const file = join(dir.path, secret)
      const link = join(dir.path, "link")
      writeFileSync(file, secret, { mode: 0o600 })
      symlinkSync(file, link)
      const refused = [link, dir.path, join(dir.path, "missing")]
      if (process.platform !== "win32") {
        const fifo = join(dir.path, "fifo")
        yield* Effect.promise(() => promisify(execFile)("mkfifo", ["-m", "600", fifo]))
        refused.push(fifo)
      }
      for (const path of refused) {
        const error = yield* Effect.flip(fromEnv({ SCRO_GATE_SEAM_SECRET_FILE: path }))
        assert.include(String(error), "SCRO_GATE_SEAM_SECRET_FILE must name a readable regular mode-0600 file")
        assert.notInclude(String(error), path)
      }
      for (const mode of [0o400, 0o640, 0o1600]) {
        chmodSync(file, mode)
        const error = yield* Effect.flip(fromEnv({ SCRO_GATE_SEAM_SECRET_FILE: file }))
        assert.include(String(error), "SCRO_GATE_SEAM_SECRET_FILE must name a readable regular mode-0600 file")
        assert.notInclude(String(error), secret)
      }
    }),
  )

  it.effect("refuses malformed contents and caps the size without printing the secret", () =>
    Effect.gen(function* () {
      using dir = mkdtempDisposableSync(join(tmpdir(), "scro-seam-secret-"))
      const path = join(dir.path, "seam")
      const env = { SCRO_GATE_SEAM_SECRET_FILE: path }
      for (const value of ["", "short", ` ${secret}`, `${secret}\n\n`, `${secret}\nextra`, `${secret}\0`, `${secret}é`]) {
        writeFileSync(path, value, { mode: 0o600 })
        const error = yield* Effect.flip(fromEnv(env))
        assert.include(String(error), "printable ASCII characters without surrounding whitespace")
        assert.notInclude(String(error), secret)
      }
      writeFileSync(path, secret.padEnd(4096, "x"))
      yield* fromEnv(env)
      writeFileSync(path, secret.padEnd(4096, "x") + "\n")
      const error = yield* Effect.flip(fromEnv(env))
      assert.include(String(error), "at most 4096 bytes")
      assert.notInclude(String(error), secret)
    }),
  )

  it.effect("refuses a relative or empty path and keeps the two settings exclusive", () =>
    Effect.gen(function* () {
      const relative = yield* Effect.flip(fromEnv({ SCRO_GATE_SEAM_SECRET_FILE: "seam" }))
      assert.include(String(relative), "SCRO_GATE_SEAM_SECRET_FILE must be an absolute path")
      vi.stubEnv("SCRO_GATE_SEAM_SECRET_FILE", "")
      try {
        const emptyFile = yield* Effect.flip(fromEnv({}))
        assert.include(String(emptyFile), "SCRO_GATE_SEAM_SECRET_FILE must be an absolute path")
      } finally {
        vi.unstubAllEnvs()
      }
      for (const value of [secret, ""]) {
        vi.stubEnv("SCRO_GATE_SEAM_SECRET", value)
        try {
          const error = yield* Effect.flip(fromEnv({ SCRO_GATE_SEAM_SECRET_FILE: "/seam", SCRO_GATE_SEAM_SECRET: value }))
          assert.include(String(error), "Set only one of SCRO_GATE_SEAM_SECRET_FILE and SCRO_GATE_SEAM_SECRET")
          assert.notInclude(String(error), secret)
        } finally {
          vi.unstubAllEnvs()
        }
      }
    }),
  )
  it.effect("defaults SCRO_UPDATE_CHECK to on and disables it on off, 0, or false", () =>
    Effect.gen(function* () {
      assert.strictEqual((yield* fromEnv({})).updateCheckDisabled, false)
      assert.strictEqual((yield* fromEnv({ SCRO_UPDATE_CHECK: "on" })).updateCheckDisabled, false)
      assert.strictEqual((yield* fromEnv({ SCRO_UPDATE_CHECK: "1" })).updateCheckDisabled, false)
      assert.strictEqual((yield* fromEnv({ SCRO_UPDATE_CHECK: "true" })).updateCheckDisabled, false)
      for (const value of ["off", "OFF", "0", "false", "False"]) {
        assert.strictEqual((yield* fromEnv({ SCRO_UPDATE_CHECK: value })).updateCheckDisabled, true, value)
      }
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

describe("UDS seam, uiOnly, trustProxy and native TLS config", () => {
  const secret = "test-seam-secret-0123456789abcdef"

  it.effect("sets brokerFetch as a discriminated union and refuses both URL and socket", () =>
    Effect.gen(function* () {
      const tcp = yield* fromEnv({ SCRO_GATE_PROXY_FETCH_URL: "http://127.0.0.1:8082", SCRO_GATE_SEAM_SECRET: secret })
      assert.deepStrictEqual(tcp.brokerFetch, { _tag: "Tcp", url: "http://127.0.0.1:8082" })
      assert.strictEqual(tcp.brokerFetchUrl, "http://127.0.0.1:8082")

      const uds = yield* fromEnv({ SCRO_GATE_PROXY_FETCH_SOCKET: "/tmp/scro-test/proxy.sock", SCRO_GATE_SEAM_SECRET: secret })
      assert.deepStrictEqual(uds.brokerFetch, { _tag: "Unix", socketPath: "/tmp/scro-test/proxy.sock" })
      assert.isUndefined(uds.brokerFetchUrl)

      const both = yield* Effect.flip(
        fromEnv({
          SCRO_GATE_PROXY_FETCH_URL: "http://127.0.0.1:8082",
          SCRO_GATE_PROXY_FETCH_SOCKET: "/tmp/scro-test/proxy.sock",
          SCRO_GATE_SEAM_SECRET: secret,
        }),
      )
      assert.strictEqual(both._tag, "InvalidWebConfig")
      assert.include(both.message, "Set only one of SCRO_GATE_PROXY_FETCH_URL and SCRO_GATE_PROXY_FETCH_SOCKET")

      for (const env of [
        { SCRO_GATE_PROXY_FETCH_URL: "http://127.0.0.1:8082" },
        { SCRO_GATE_PROXY_FETCH_SOCKET: "/tmp/scro-test/proxy.sock" },
      ]) {
        const missingSecret = yield* Effect.flip(fromEnv(env))
        assert.strictEqual(missingSecret._tag, "InvalidWebConfig")
        assert.include(missingSecret.message, "SCRO_GATE_SEAM_SECRET")
      }
    }),
  )

  it.effect("validates Unix socket paths for both SCRO_GATE_PROXY_FETCH_SOCKET and SCRO_GATE_SEAM_SOCKET", () =>
    Effect.gen(function* () {
      const badPaths = [
        "relative.sock",
        "/",
        "/tmp/dir/",
        "/tmp/a/../b.sock",
        "/tmp/./b.sock",
        "/tmp//b.sock",
        `/${"a".repeat(104)}`,
      ]
      for (const path of badPaths) {
        const errFetch = yield* Effect.flip(fromEnv({ SCRO_GATE_PROXY_FETCH_SOCKET: path, SCRO_GATE_SEAM_SECRET: secret }))
        assert.strictEqual(errFetch._tag, "InvalidWebConfig", path)
        const errSeam = yield* Effect.flip(fromEnv({ SCRO_GATE_SEAM_SOCKET: path }))
        assert.strictEqual(errSeam._tag, "InvalidWebConfig", path)
      }
      const exact103 = `/${"a".repeat(102)}`
      assert.strictEqual(Buffer.byteLength(exact103, "utf8"), 103)
      const ok = yield* fromEnv({ SCRO_GATE_SEAM_SOCKET: exact103 })
      assert.strictEqual(ok.seamSocket, exact103)
    }),
  )

  it.effect("defaults uiOnly and trustProxy based on SCRO_GATE_SEAM_SOCKET and rejects invalid booleans", () =>
    Effect.gen(function* () {
      const legacy = yield* fromEnv({})
      assert.strictEqual(legacy.uiOnly, false)
      assert.strictEqual(legacy.trustProxy, true)

      const split = yield* fromEnv({ SCRO_GATE_SEAM_SOCKET: "/tmp/scro-test/gate.sock" })
      assert.strictEqual(split.uiOnly, true)
      assert.strictEqual(split.trustProxy, false)

      const overridden = yield* fromEnv({
        SCRO_GATE_SEAM_SOCKET: "/tmp/scro-test/gate.sock",
        SCRO_GATE_UI_ONLY: "false",
        SCRO_GATE_TRUST_PROXY: "true",
      })
      assert.strictEqual(overridden.uiOnly, false)
      assert.strictEqual(overridden.trustProxy, true)

      for (const bad of ["1", "yes", "TRUE"]) {
        assert.strictEqual((yield* Effect.flip(fromEnv({ SCRO_GATE_UI_ONLY: bad })))._tag, "InvalidWebConfig")
        assert.strictEqual((yield* Effect.flip(fromEnv({ SCRO_GATE_TRUST_PROXY: bad })))._tag, "InvalidWebConfig")
      }
    }),
  )

  it.effect("requires SCRO_GATE_TLS_CERT and SCRO_GATE_TLS_KEY together and enforces mode-0600 non-symlink key files", () =>
    Effect.gen(function* () {
      using dir = mkdtempDisposableSync(join(tmpdir(), "scro-tls-cfg-"))
      const certPath = join(dir.path, "cert.pem")
      const keyPath = join(dir.path, "key.pem")
      const keyLink = join(dir.path, "key-link.pem")
      const certPem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
      const keyPem = "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"
      writeFileSync(certPath, certPem, { mode: 0o644 })
      writeFileSync(keyPath, keyPem, { mode: 0o600 })
      symlinkSync(keyPath, keyLink)

      const loaded = yield* fromEnv({ SCRO_GATE_TLS_CERT: certPath, SCRO_GATE_TLS_KEY: keyPath })
      assert.strictEqual(loaded.tls?.cert, certPem)
      assert.strictEqual(loaded.tls === undefined ? undefined : Redacted.value(loaded.tls.key), keyPem)

      assert.strictEqual((yield* Effect.flip(fromEnv({ SCRO_GATE_TLS_CERT: certPath })))._tag, "InvalidWebConfig")
      assert.strictEqual((yield* Effect.flip(fromEnv({ SCRO_GATE_TLS_KEY: keyPath })))._tag, "InvalidWebConfig")
      assert.strictEqual((yield* Effect.flip(fromEnv({ SCRO_GATE_TLS_CERT: certPath, SCRO_GATE_TLS_KEY: keyLink })))._tag, "InvalidWebConfig")
      assert.strictEqual((yield* Effect.flip(fromEnv({ SCRO_GATE_TLS_CERT: "cert.pem", SCRO_GATE_TLS_KEY: keyPath })))._tag, "InvalidWebConfig")

      chmodSync(keyPath, 0o644)
      assert.strictEqual((yield* Effect.flip(fromEnv({ SCRO_GATE_TLS_CERT: certPath, SCRO_GATE_TLS_KEY: keyPath })))._tag, "InvalidWebConfig")
    }),
  )

  it("resolves shared TLS parent directory once so concurrent symlink rotation never mixes cert and key generations", () => {
    using dir = mkdtempDisposableSync(join(tmpdir(), "scro-tls-atomic-"))
    const v1Dir = join(dir.path, "ui-v1")
    const v2Dir = join(dir.path, "ui-v2")
    mkdirSync(v1Dir, { mode: 0o700 })
    mkdirSync(v2Dir, { mode: 0o700 })
    const certV1 = "-----BEGIN CERTIFICATE-----\nCERT-V1\n-----END CERTIFICATE-----\n"
    const keyV1 = "-----BEGIN PRIVATE KEY-----\nKEY-V1\n-----END PRIVATE KEY-----\n"
    const certV2 = "-----BEGIN CERTIFICATE-----\nCERT-V2\n-----END CERTIFICATE-----\n"
    const keyV2 = "-----BEGIN PRIVATE KEY-----\nKEY-V2\n-----END PRIVATE KEY-----\n"
    writeFileSync(join(v1Dir, "cert.pem"), certV1, { mode: 0o644 })
    writeFileSync(join(v1Dir, "key.pem"), keyV1, { mode: 0o600 })
    writeFileSync(join(v2Dir, "cert.pem"), certV2, { mode: 0o644 })
    writeFileSync(join(v2Dir, "key.pem"), keyV2, { mode: 0o600 })

    const currentLink = join(dir.path, "ui-current")
    const flipTo = (target: string) => {
      const tmpLink = join(dir.path, ".ui-current.tmp")
      symlinkSync(target, tmpLink)
      renameSync(tmpLink, currentLink)
    }

    // Flip interleaved right after resolving parent dir -> both cert and key still read from v1.
    symlinkSync("ui-v1", currentLink)
    const afterResolvePair = loadTlsKeyPair(join(currentLink, "cert.pem"), join(currentLink, "key.pem"), {
      onAfterResolveDir: () => flipTo("ui-v2"),
    })
    assert.strictEqual(afterResolvePair.cert, certV1)
    assert.strictEqual(afterResolvePair.key, keyV1)

    // Flip interleaved between opening cert and opening key -> both still read from v1 (never cert v1 + key v2 or cert v2 + key v1).
    flipTo("ui-v1")
    const afterCertPair = loadTlsKeyPair(join(currentLink, "cert.pem"), join(currentLink, "key.pem"), {
      onAfterReadCert: () => flipTo("ui-v2"),
    })
    assert.strictEqual(afterCertPair.cert, certV1)
    assert.strictEqual(afterCertPair.key, keyV1)

    // Subsequent read observes coherent v2 pair.
    const nextPair = loadTlsKeyPair(join(currentLink, "cert.pem"), join(currentLink, "key.pem"))
    assert.strictEqual(nextPair.cert, certV2)
    assert.strictEqual(nextPair.key, keyV2)
  })

  it("preserves uncleaned parent symlink + '..' traversal before realpath when loading TLS pairs", () => {
    using dir = mkdtempDisposableSync(join(tmpdir(), "scro-tls-dotdot-"))
    const decoyDir = join(dir.path, "entry")
    const realV1Parent = join(dir.path, "real-v1")
    const realV1Nested = join(realV1Parent, "nested")
    const realV2Parent = join(dir.path, "real-v2")
    const realV2Nested = join(realV2Parent, "nested")
    mkdirSync(decoyDir, { mode: 0o700 })
    mkdirSync(realV1Nested, { recursive: true, mode: 0o700 })
    mkdirSync(realV2Nested, { recursive: true, mode: 0o700 })

    const certV1 = "-----BEGIN CERTIFICATE-----\nDOTDOT-V1\n-----END CERTIFICATE-----\n"
    const keyV1 = "-----BEGIN PRIVATE KEY-----\nDOTDOT-KEY-V1\n-----END PRIVATE KEY-----\n"
    const certV2 = "-----BEGIN CERTIFICATE-----\nDOTDOT-V2\n-----END CERTIFICATE-----\n"
    const keyV2 = "-----BEGIN PRIVATE KEY-----\nDOTDOT-KEY-V2\n-----END PRIVATE KEY-----\n"
    const certDecoy = "-----BEGIN CERTIFICATE-----\nDECOY\n-----END CERTIFICATE-----\n"
    const keyDecoy = "-----BEGIN PRIVATE KEY-----\nDECOY-KEY\n-----END PRIVATE KEY-----\n"
    writeFileSync(join(realV1Parent, "cert.pem"), certV1, { mode: 0o644 })
    writeFileSync(join(realV1Parent, "key.pem"), keyV1, { mode: 0o600 })
    writeFileSync(join(realV2Parent, "cert.pem"), certV2, { mode: 0o644 })
    writeFileSync(join(realV2Parent, "key.pem"), keyV2, { mode: 0o600 })
    // Decoy pair in lexical parent `entry/` must NOT be selected when resolving `entry/symlink/../cert.pem`.
    writeFileSync(join(decoyDir, "cert.pem"), certDecoy, { mode: 0o644 })
    writeFileSync(join(decoyDir, "key.pem"), keyDecoy, { mode: 0o600 })

    const symLink = join(decoyDir, "symlink")
    const flipTo = (target: string) => {
      const tmpLink = join(decoyDir, ".symlink.tmp")
      symlinkSync(target, tmpLink)
      renameSync(tmpLink, symLink)
    }
    symlinkSync(realV1Nested, symLink)

    const certPath = `${symLink}/../cert.pem`
    const keyPath = `${symLink}/../key.pem`
    const loaded = loadTlsKeyPair(certPath, keyPath, {
      onAfterReadCert: () => flipTo(realV2Nested),
    })
    assert.strictEqual(loaded.cert, certV1)
    assert.strictEqual(loaded.key, keyV1)

    const next = loadTlsKeyPair(certPath, keyPath)
    assert.strictEqual(next.cert, certV2)
    assert.strictEqual(next.key, keyV2)
  })

  it.effect("accepts http://scro-gate.localhost with cookieFreeSession defaulted to true and rejects invalid combinations", () =>
    Effect.gen(function* () {
      const magic = yield* fromEnv({ SCRO_GATE_ORIGIN: "http://scro-gate.localhost:8444" })
      assert.deepStrictEqual(
        {
          origin: magic.origin,
          secureCookies: magic.secureCookies,
          cookieFreeSession: magic.cookieFreeSession,
        },
        {
          origin: "http://scro-gate.localhost:8444",
          secureCookies: false,
          cookieFreeSession: true,
        },
      )

      const upper = yield* fromEnv({ SCRO_GATE_ORIGIN: "http://SCRO-GATE.LOCALHOST:8444" })
      assert.strictEqual(upper.cookieFreeSession, true)

      const legacyLocal = yield* fromEnv({ SCRO_GATE_ORIGIN: "http://localhost:3000" })
      assert.strictEqual(legacyLocal.cookieFreeSession, false)

      const httpsRemote = yield* fromEnv({ SCRO_GATE_ORIGIN: "https://gate.example.com" })
      assert.strictEqual(httpsRemote.cookieFreeSession, false)

      for (const origin of [
        "http://scro-gate.localhost:8444",
        "http://SCRO-GATE.LOCALHOST:8444",
        "http://scro-gate.localhost",
        "http://localhost:3000",
        "http://localhost:8444",
        "https://localhost:8444",
        "https://scro-gate.localhost:8444",
        "https://gate.example.com",
      ]) {
        const cfg = yield* fromEnv({ SCRO_GATE_ORIGIN: origin })
        assert.strictEqual(cfg.cookieFreeSession, isCookieFreeOriginUrl(origin), origin)
      }

      for (const badEnv of [
        { SCRO_GATE_ORIGIN: "http://other.localhost:8444" },
        { SCRO_GATE_ORIGIN: "http://sub.scro-gate.localhost:8444" },
        { SCRO_GATE_ORIGIN: "http://127.0.0.1:8444" },
        { SCRO_GATE_ORIGIN: "http://scro-gate.localhost:8444", SCRO_GATE_COOKIE_FREE_SESSION: "false" },
        { SCRO_GATE_ORIGIN: "http://localhost:8444", SCRO_GATE_COOKIE_FREE_SESSION: "true" },
        { SCRO_GATE_ORIGIN: "https://localhost:8444", SCRO_GATE_COOKIE_FREE_SESSION: "true" },
        { SCRO_GATE_ORIGIN: "https://scro-gate.localhost:8444", SCRO_GATE_COOKIE_FREE_SESSION: "true" },
        { SCRO_GATE_ORIGIN: "https://gate.example.com", SCRO_GATE_COOKIE_FREE_SESSION: "true" },
        { SCRO_GATE_ORIGIN: "http://scro-gate.localhost:8444", SCRO_GATE_COOKIE_FREE_SESSION: "yes" },
      ]) {
        assert.strictEqual((yield* Effect.flip(fromEnv(badEnv)))._tag, "InvalidWebConfig", JSON.stringify(badEnv))
      }
    }),
  )
})
