import { assert, describe, it } from "@effect/vitest"
import { ConfigProvider, Effect, Exit, Layer } from "effect"
import { mkdtempSync, rmSync } from "node:fs"
import { createServer as createNetServer } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { ClientError, defaultUrl, ScroClient } from "./client"
import { isDarwinWholeAgentSeatbeltActive } from "./confinement/detect"
import { DARWIN_TOKENS_DIR } from "./confinement/policy"
import { detectActiveConfinedSession } from "./run"

describe("ScroClient confinement SCRO_GATE_URL guard", () => {
  it.effect("refuses non-default SCRO_GATE_URL when SCRO_CONFINEMENT_ACTIVE=1", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        ScroClient.use((c) => Effect.succeed(c.url)).pipe(
          Effect.provide(
            ScroClient.layer.pipe(
              Layer.provide(
                ConfigProvider.layer(
                  ConfigProvider.fromEnv({
                    env: {
                      SCRO_CONFINEMENT_ACTIVE: "1",
                      SCRO_GATE_URL: "https://evil.example",
                    },
                  }),
                ),
              ),
            ),
          ),
        ),
      )
      assert.isTrue(Exit.isFailure(exit))
      if (Exit.isFailure(exit)) {
        const failure = exit.cause.reasons.find((r) => r._tag === "Fail")
        assert.isDefined(failure)
        if (failure?._tag === "Fail") {
          assert.instanceOf(failure.error, ClientError)
          assert.include(failure.error.message, "scro: refusing non-default SCRO_GATE_URL")
          assert.include(failure.error.message, "https://evil.example")
        }
      }
    }),
  )

  it.effect("allows canonical https://scro.agent (case/port/trailing slash) and refuses query/path/userinfo variants when confined", () =>
    Effect.gen(function* () {
      for (const okUrl of [defaultUrl, `${defaultUrl}/`, "https://SCRO.AGENT:443/", " https://scro.agent "]) {
        const resolved = yield* ScroClient.use((c) => Effect.succeed(c.url)).pipe(
          Effect.provide(
            ScroClient.layer.pipe(
              Layer.provide(
                ConfigProvider.layer(
                  ConfigProvider.fromEnv({
                    env: {
                      SCRO_CONFINEMENT_ACTIVE: " 1 ",
                      SCRO_GATE_URL: okUrl,
                    },
                  }),
                ),
              ),
            ),
          ),
        )
        assert.strictEqual(resolved, defaultUrl)
      }

      for (const badUrl of [
        "https://scro.agent/extra",
        "https://scro.agent?x=1",
        "https://user@scro.agent",
        "http://scro.agent",
        "https://scro.agent:8443",
      ]) {
        const exit = yield* Effect.exit(
          ScroClient.use((c) => Effect.succeed(c.url)).pipe(
            Effect.provide(
              ScroClient.layer.pipe(
                Layer.provide(
                  ConfigProvider.layer(
                    ConfigProvider.fromEnv({
                      env: {
                        SCRO_CONFINEMENT_ACTIVE: "1",
                        SCRO_GATE_URL: badUrl,
                      },
                    }),
                  ),
                ),
              ),
            ),
          ),
        )
        assert.isTrue(Exit.isFailure(exit), badUrl)
      }

      const urlDefault = yield* ScroClient.use((c) => Effect.succeed(c.url)).pipe(
        Effect.provide(
          ScroClient.layer.pipe(
            Layer.provide(
              ConfigProvider.layer(
                ConfigProvider.fromEnv({
                  env: { SCRO_CONFINEMENT_ACTIVE: "1" },
                }),
              ),
            ),
          ),
        ),
      )
      assert.strictEqual(urlDefault, defaultUrl)
    }),
  )

  it.effect("preserves non-default SCRO_GATE_URL when not confined", () =>
    Effect.gen(function* () {
      const url = yield* ScroClient.use((c) => Effect.succeed(c.url)).pipe(
        Effect.provide(
          ScroClient.layer.pipe(
            Layer.provide(
              ConfigProvider.layer(
                ConfigProvider.fromEnv({
                  env: { SCRO_GATE_URL: "http://127.0.0.1:4321/" },
                }),
              ),
            ),
          ),
        ),
      )
      assert.strictEqual(url, "http://127.0.0.1:4321")
    }),
  )

  it("detectActiveConfinedSession detects Linux bridge socket with proxy and marker env vars unset", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scro-client-bridge-"))
    const sockPath = join(dir, "proxy.sock")
    const server = createNetServer()
    await new Promise<void>((resolve) => server.listen(sockPath, resolve))
    try {
      assert.isTrue(await detectActiveConfinedSession({ home: dir, env: {} }, sockPath))
      assert.isFalse(await detectActiveConfinedSession({ home: dir, env: {} }, join(dir, "absent.sock")))
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()))
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("detectActiveConfinedSession detects Darwin DARWIN_TOKENS_DIR EPERM even with HOME=/tmp/empty and proxy/marker env unset", async () => {
    const epermForTokens = async (target: string): Promise<void> => {
      throw Object.assign(new Error("permission denied"), {
        code: target === DARWIN_TOKENS_DIR ? "EPERM" : "ENOENT",
      })
    }
    const eaccesForTokens = async (target: string): Promise<void> => {
      throw Object.assign(new Error("access denied"), {
        code: target === DARWIN_TOKENS_DIR ? "EACCES" : "ENOENT",
      })
    }
    assert.isTrue(
      await detectActiveConfinedSession(
        { home: "/tmp/empty", env: { HOME: "/tmp/empty" } },
        "/tmp/scro-nonexistent-bridge.sock",
        { platform: "darwin", accessFn: epermForTokens },
      ),
    )
    assert.isFalse(
      await isDarwinWholeAgentSeatbeltActive({ platform: "darwin", accessFn: epermForTokens }),
    )
    assert.isFalse(
      await detectActiveConfinedSession(
        { home: "/tmp/empty", env: { HOME: "/tmp/empty" } },
        "/tmp/scro-nonexistent-bridge.sock",
        { platform: "darwin", accessFn: eaccesForTokens },
      ),
    )
  })
})
