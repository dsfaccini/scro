import { createServer } from "node:http"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Option, Redacted, Schema } from "effect"
import { WebConfig } from "./config"
import { ProxyVaultState, VaultState } from "./proxy-vault-state"

const seamSecret = "seam-secret-0123456789abcdef0123456789"
const seamExample = `{"vault":"unlocked","since":"2026-11-24T09:30:00Z","window_ends_at":"2026-11-24T21:30:00Z","locked_by":null,"state_seq":12,"audit_records":40}`

/** A fetch listener on 127.0.0.1 that answers every request with `reply`, and records each request's method, path and bearer. */
const fakeListener = (reply: { status: number; body: string }) =>
  Effect.acquireRelease(
    Effect.promise(
      () =>
        new Promise<{ readonly url: string; readonly requests: Array<string>; readonly close: () => void }>((resolve) => {
          const requests: Array<string> = []
          const server = createServer((request, response) => {
            requests.push(`${request.method} ${request.url} ${request.headers.authorization ?? ""}`)
            response.writeHead(reply.status, { "content-type": "application/json" }).end(reply.body)
          })
          server.listen(0, "127.0.0.1", () => {
            const address = server.address()
            const port = address !== null && typeof address === "object" ? address.port : 0
            resolve({
              url: `http://127.0.0.1:${port}`,
              requests,
              close: () => {
                server.closeAllConnections()
                server.close()
              },
            })
          })
        }),
    ),
    ({ close }) => Effect.sync(close),
  )

const read = (brokerFetchUrl: string | null) =>
  Effect.gen(function* () {
    return yield* (yield* ProxyVaultState).read
  }).pipe(
    Effect.provide(
      ProxyVaultState.layer.pipe(
        Layer.provide(
          Layer.effect(
            WebConfig,
            WebConfig.make({
              origin: "https://scro.example.com",
              databasePath: ":memory:",
              seamSecret: Redacted.make(seamSecret),
              ...(brokerFetchUrl === null ? {} : { brokerFetchUrl }),
            }),
          ),
        ),
      ),
    ),
  )

describe("the vault state read", () => {
  it.live("sends the seam secret to GET /v1/vault-state and decodes the answer", () =>
    Effect.gen(function* () {
      const listener = yield* fakeListener({ status: 200, body: seamExample })
      const state = yield* read(listener.url)
      assert.deepStrictEqual(state, {
        vault: "unlocked",
        since: "2026-11-24T09:30:00Z",
        window_ends_at: "2026-11-24T21:30:00Z",
        locked_by: null,
        state_seq: 12,
        audit_records: 40,
      })
      assert.deepStrictEqual(listener.requests, [`GET /v1/vault-state Bearer ${seamSecret}`])
    }).pipe(Effect.scoped),
  )

  it.live("fails on any status but 200, a body it cannot decode, or no fetch listener", () =>
    Effect.gen(function* () {
      for (const reply of [
        { status: 401, body: `{"error":"unauthorized"}` },
        { status: 503, body: seamExample },
        { status: 200, body: `{"vault":"locked"}` },
        { status: 200, body: "not json" },
      ]) {
        const listener = yield* fakeListener(reply)
        const failure = yield* Effect.flip(read(listener.url))
        assert.strictEqual(failure._tag, "VaultStateUnavailable", JSON.stringify(reply))
      }
      assert.strictEqual((yield* Effect.flip(read(null)))._tag, "VaultStateUnavailable")
    }).pipe(Effect.scoped),
  )
})

describe("the vault state read's body", () => {
  const decode = Schema.decodeUnknownOption(Schema.fromJsonString(VaultState), { onExcessProperty: "error" })

  it("decodes the seam's examples", () => {
    for (const body of [
      seamExample,
      `{"vault":"locked","since":"2026-11-24T21:30:00Z","window_ends_at":null,"locked_by":"window","state_seq":12,"audit_records":41,"vault_id":"${"ab".repeat(32)}","blocks_rev":"0"}`,
      `{"vault":"locked","since":"2026-11-24T21:30:00Z","window_ends_at":null,"locked_by":"window","state_seq":12,"audit_records":41,"vault_id":"${"ab".repeat(32)}","blocks_rev":"18446744073709551615"}`,
      `{"vault":"locked","since":"2026-11-24T22:24:00Z","window_ends_at":null,"locked_by":"upgrade","upgrade_version":"v0.3.2","build":"3f2a9c12ab34","started_at":"2026-11-24T22:24:00Z"}`,
      `{"vault":"uninitialized","since":"2026-11-24T09:30:00Z","window_ends_at":null,"locked_by":null,"vault_id":null,"build":"3f2a9c12ab34","started_at":"2026-11-24T09:30:00Z"}`,
    ]) {
      assert.isTrue(Option.isSome(decode(body)), body)
    }
  })

  it("accepts both delayed recovery role changes in a vault state read", () => {
    for (const kind of ["passkey.recovery_enable", "passkey.recovery_disable"]) {
      const security_changes = [{
        id: "AAAAAAAAAAAAAAAAAAAAAA", kind, target_name: "Security key", signer_name: "Daily passkey",
        started_at: "2026-11-24T09:30:00Z", earliest_finish_at: "2026-11-25T09:30:00Z",
      }]
      const body = JSON.stringify({
        vault: "locked", since: "2026-11-24T09:30:00Z", window_ends_at: null, locked_by: "passkey", security_changes,
      })
      assert.isTrue(Option.isSome(decode(body)), kind)
    }
  })

  it("refuses members that contradict the state, unknown reasons, other members and other time forms", () => {
    for (const body of [
      `{"vault":"locked","since":"2026-11-24T21:30:00Z","window_ends_at":null,"locked_by":null}`,
      `{"vault":"locked","since":"2026-11-24T21:30:00Z","window_ends_at":null,"locked_by":"restart"}`,
      `{"vault":"unlocked","since":"2026-11-24T09:30:00Z","window_ends_at":null,"locked_by":null}`,
      `{"vault":"unlocked","since":"2026-11-24T09:30:00Z","window_ends_at":"2026-11-24T21:30:00Z","locked_by":"window"}`,
      `{"vault":"uninitialized","since":"2026-11-24T09:30:00Z","window_ends_at":null,"locked_by":null,"extra":"nope"}`,
      `{"vault":"unlocked","since":"2026-11-24T09:30:00Z","window_ends_at":"2026-11-24T21:30:00Z","locked_by":null,"upgrade_version":"v0.3.2"}`,
      `{"vault":"locked","since":"2026-11-24T21:30:00Z","window_ends_at":null,"locked_by":"window","state_seq":-1,"audit_records":41}`,
      `{"vault":"locked","since":"2026-11-24T21:30:00Z","window_ends_at":null,"locked_by":"window","state_seq":12,"audit_records":4.5}`,
      `{"vault":"locked","since":"2026-11-24T21:30:00Z","window_ends_at":null,"locked_by":"window","vault_id":"not-hex"}`,
      `{"vault":"locked","since":"2026-11-24T21:30:00.5Z","window_ends_at":null,"locked_by":"window"}`,
      `{"vault":"locked","since":"2026-11-24T22:30:00+01:00","window_ends_at":null,"locked_by":"window"}`,
      `{"vault":"locked","since":"2026-13-24T21:30:00Z","window_ends_at":null,"locked_by":"window"}`,
      `{"vault":"sealed","since":"2026-11-24T21:30:00Z","window_ends_at":null,"locked_by":null}`,
      `{"vault":"locked","since":"2026-11-24T21:30:00Z","window_ends_at":null,"locked_by":"window","blocks_rev":"01"}`,
      `{"vault":"locked","since":"2026-11-24T21:30:00Z","window_ends_at":null,"locked_by":"window","blocks_rev":"-1"}`,
      `{"vault":"locked","since":"2026-11-24T21:30:00Z","window_ends_at":null,"locked_by":"window","blocks_rev":"18446744073709551616"}`,
      `{"vault":"locked","since":"2026-11-24T21:30:00Z","window_ends_at":null,"locked_by":"window","blocks_rev":1}`,
    ]) {
      assert.isTrue(Option.isNone(decode(body)), body)
    }
  })
})
