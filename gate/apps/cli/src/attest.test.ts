import { readFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { afterEach, assert, beforeEach, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { vi } from "vitest"
import { runCli } from "./run-cli"

const fixture = (name: string) => fileURLToPath(new URL(`../test/fixtures/attestation/${name}`, import.meta.url))
const pinName = "SCRO_ATTEST_MANIFEST_KEY_SHA256"
const useFixtureKey = () => vi.stubEnv(pinName, readFileSync(fixture("manifest-key.sha256"), "utf8").trim())
const run = (...args: Array<string>) => runCli({ url: "http://127.0.0.1:1" }, "attest", ...args)
const verify = (bundle: string, ...args: Array<string>) =>
  run("--bundle", fixture(bundle), "--manifest", fixture("manifest.json"), ...args)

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
    vi.useFakeTimers({ toFake: ["Date"] })
    vi.setSystemTime(new Date("2026-12-01T00:00:00Z"))
  })

  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllEnvs()
  })

  it.effect("documents the required inputs, manifest key pin and planned endpoint", () =>
    Effect.gen(function* () {
      const { code, out } = yield* run("--help")
      assert.strictEqual(code, 0)
      const help = out.join(" ").replace(/\s+/gu, " ")
      for (const term of ["--bundle", "--manifest", "--json", pinName, "/v1/attestation is planned"]) {
        assert.include(help, term)
      }
    }),
  )

  it.effect("names a verified Azure bundle's Endorsed tier in text", () =>
    Effect.gen(function* () {
      useFixtureKey()
      const { code, out, err } = yield* verify("azure.json")
      assert.strictEqual(code, 0, out.join("\n"))
      assert.strictEqual(out[0], "PASS (Endorsed)")
      assert.match(out.join("\n"), /Microsoft/)
      assert.deepStrictEqual(err, [])
    }),
  )

  it.effect("names a verified AWS bundle's Attested tier in JSON", () =>
    Effect.gen(function* () {
      useFixtureKey()
      const { code, out, err } = yield* verify(
        "aws.json",
        "--proxy-ca-sha256",
        "11".repeat(32),
        "--settings-sha256",
        "22".repeat(32),
        "--vault-tls-spki-sha256",
        "33".repeat(32),
        "--ui-tls-spki-sha256",
        "44".repeat(32),
        "--json",
      )
      assert.strictEqual(code, 0, out.join("\n"))
      const result = decodeResult(out.join("\n"))
      assert.strictEqual(result.status, "pass")
      assert.strictEqual(result.tier, "Attested")
      assert.include(result.message, "signed provider ID matches the AWS identity in the release manifest")
      assert.deepStrictEqual(result.warnings, [])
      assert.deepStrictEqual(err, [])
    }),
  )

  it.effect("fails when an expected runtime digest flag mismatches", () =>
    Effect.gen(function* () {
      useFixtureKey()
      const { code, out, err } = yield* verify("aws.json", "--settings-sha256", "ff".repeat(32), "--json")
      assert.strictEqual(code, 1)
      const result = decodeResult(out.join("\n"))
      assert.strictEqual(result.status, "fail")
      assert.include(result.message, "settings_sha256")
      assert.deepStrictEqual(err, [])
    }),
  )

  it.effect("reports verified Azure evidence with low Genoa firmware as a warning", () =>
    Effect.gen(function* () {
      useFixtureKey()
      const { code, out, err } = yield* verify("low-firmware.json", "--json")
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
      const { code, out, err } = yield* verify("aws.json", "--json")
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
