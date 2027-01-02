import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { ClientError, ScroClient } from "../client"
import { samplePlaceholderDecoy, jwtPlaceholderHeader, jwtPlaceholderPayload, jwtPlaceholderPrefix } from "../forwarder/canaries"
import { isPlaceholder, placeholderPattern } from "../intake/wire"
import { validatePlaceholderFormat } from "./add-key"
import { isSetupLine } from "./env-file"
import { requestCustom } from "./request-custom"
import { requestKey } from "./request-key"
import { keyMachine } from "./test-machine"

describe("JWT-shaped placeholders", () => {
  it("validates --placeholder-format against incompatible presets", () => {
    assert.isUndefined(validatePlaceholderFormat("openai", undefined))
    assert.isUndefined(validatePlaceholderFormat("openai", "default"))
    assert.isUndefined(validatePlaceholderFormat("openai", "jwt"))
    assert.isUndefined(validatePlaceholderFormat("github", "jwt"))
    assert.isUndefined(validatePlaceholderFormat("custom", "jwt"))
    for (const preset of ["aws", "cloudflare-r2", "slack", "slack-user", "mcp", "mcp-oauth", "pydantic-ai-gateway"]) {
      assert.isDefined(validatePlaceholderFormat(preset, "jwt"), preset)
    }
    assert.isDefined(validatePlaceholderFormat("openai", "jws"))
  })

  it("samples valid 3-segment JWT placeholder decoys matching the Go header/payload", () => {
    const header = JSON.parse(Buffer.from(jwtPlaceholderHeader, "base64url").toString("utf8"))
    const payload = JSON.parse(Buffer.from(jwtPlaceholderPayload, "base64url").toString("utf8"))
    assert.deepStrictEqual(header, { alg: "none", typ: "JWT" })
    assert.deepStrictEqual(payload, { sub: "0", iat: 0, exp: 4102444800 })

    for (const preset of ["api", "openai", "a", "ab", "abc", "abcd", "deepseek", "anthropic", "custom-abcde"]) {
      const decoy = samplePlaceholderDecoy(preset, "jwt")
      assert.isTrue(decoy.startsWith(jwtPlaceholderPrefix))
      const segs = decoy.split(".")
      assert.strictEqual(segs.length, 3)
      assert.strictEqual((segs[2] ?? "").length % 4, 0, `${decoy} segment 3 length must be multiple of 4`)
      for (let i = 0; i < segs.length; i++) {
        const seg = segs[i] ?? ""
        assert.notStrictEqual(seg.length % 4, 1, `${decoy} segment ${seg}`)
        assert.strictEqual(Buffer.from(seg, "base64url").toString("base64url"), seg, `${decoy} segment ${i} must be canonical base64url`)
        const std = seg.replace(/-/g, "+").replace(/_/g, "/")
        const padded = std + "=".repeat((4 - (std.length % 4)) % 4)
        assert.strictEqual(btoa(atob(padded)).replace(/=+$/, ""), std, `${decoy} segment ${i} atob/btoa round-trip`)
        if (i === 2) {
          assert.strictEqual(btoa(atob(std)), std, `${decoy} segment 3 unpadded atob/btoa round-trip`)
        }
      }
      assert.isTrue(placeholderPattern.test(decoy))
      assert.isTrue(isPlaceholder(decoy))
    }
  })

  it("env-file assignmentLine accepts 128 and 256 char values and rejects 257", () => {
    const val = (n: number) => `scro-${"a".repeat(n - 5)}`
    assert.isTrue(isSetupLine(`export API_KEY=${val(128)}`))
    assert.isTrue(isSetupLine(`export API_KEY=${val(256)}`))
    assert.isFalse(isSetupLine(`export API_KEY=${val(257)}`))
  })

  it.effect("requestCustom exits 1 cleanly with --placeholder-format guidance on older proxy", () =>
    Effect.gen(function* () {
      const olderProxyLayer = Layer.succeed(ScroClient, {
        url: "http://127.0.0.1:1",
        call: () =>
          Effect.fail(
            new ClientError({
              status: 400,
              error: "bad_request",
              message: "the body must be strict JSON with exactly this route's members (docs/design/key-onboarding.md §4)",
            }),
          ),
      })
      const machine = keyMachine()
      const code = yield* requestCustom(
        {
          hosts: ["api.example.com"],
          allow: [{ host: "api.example.com", methods: ["GET"], path: "/**" }],
          ask: [],
          deny: [],
          inject: [{ host: "api.example.com", scheme: "bearer" }],
          env: ["EXAMPLE_API_KEY"],
          label: "Example",
          placeholderFormat: "jwt",
        },
        1000,
      ).pipe(Effect.provide(Layer.mergeAll(olderProxyLayer, machine.layer)))
      assert.strictEqual(code, 1)
    }),
  )

  it.effect("returns exit 1 cleanly when an older proxy rejects placeholder_format or returns bad_request", () =>
    Effect.gen(function* () {
      const olderProxyLayer = Layer.succeed(ScroClient, {
        url: "http://127.0.0.1:1",
        call: () =>
          Effect.fail(
            new ClientError({
              status: 400,
              error: "bad_request",
              message: "the body must be strict JSON with exactly this route's members (docs/design/key-onboarding.md §4)",
            }),
          ),
      })
      const machine = keyMachine()
      const code = yield* requestKey("openai", 1000, {
        permissions: [],
        env: [],
        flags: ["--placeholder-format", "jwt"],
        placeholderFormat: "jwt",
      }).pipe(Effect.provide(Layer.mergeAll(olderProxyLayer, machine.layer)))
      assert.strictEqual(code, 1)

      const badReqLayer = Layer.succeed(ScroClient, {
        url: "http://127.0.0.1:1",
        call: () =>
          Effect.fail(
            new ClientError({
              status: 400,
              error: "bad_request",
              message: "scro: placeholder_format jwt is not supported for preset aws",
            }),
          ),
      })
      const code2 = yield* requestKey("aws", 1000, {
        permissions: [],
        env: [],
        flags: ["--placeholder-format", "jwt"],
        placeholderFormat: "jwt",
      }).pipe(Effect.provide(Layer.mergeAll(badReqLayer, machine.layer)))
      assert.strictEqual(code2, 1)
    }),
  )
})
