/** `scro release-key` and `scro request-key` by ids (`docs/design/credential-prompts.md` §4, §5). */
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { driven } from "../driven-clock"
import { runCli } from "../run-cli"
import { expiresAt, type FakeKeyHostOptions, serveFakeKeyHost } from "./fake-key-host"
import { githubLines, keyMachine } from "./test-machine"
import { clockTime } from "./wire"

const runWith = (host: FakeKeyHostOptions, ...args: Array<string>) =>
  Effect.gen(function* () {
    const fake = yield* serveFakeKeyHost(host)
    const machine = keyMachine()
    const r = yield* driven(runCli({ url: fake.url, machine: machine.layer }, ...args))
    return { r, world: fake.world, machine }
  })

describe("scro release-key (docs/design/credential-prompts.md §4)", () => {
  it.effect("releases credentials, rewrites the env file, and prints how to get them back", () =>
    Effect.gen(function* () {
      const { r, world } = yield* runWith(
        {
          release: {
            status: 200,
            body: {
              agent_id: "zeppelin-claude",
              released: ["hetzner-cloud-k3n9x2ab", "tailscale-p4m7c2xd"],
              not_used: [],
              credentials: ["github-main"],
              removed_env: ["HCLOUD_TOKEN", "TS_API_KEY"],
            },
          },
          setupLines: githubLines,
        },
        "release-key",
        "hetzner-cloud-k3n9x2ab",
        "tailscale-p4m7c2xd",
      )
      assert.strictEqual(r.code, 0)
      assert.deepStrictEqual(world.release, { credentials: ["hetzner-cloud-k3n9x2ab", "tailscale-p4m7c2xd"] })
      assert.strictEqual(r.out[0], "Released hetzner-cloud-k3n9x2ab, tailscale-p4m7c2xd from zeppelin-claude.")
      assert.strictEqual(r.out[1], "Every agent that uses this token lost them.")
      assert.include(r.out[2] ?? "", "removed HCLOUD_TOKEN, TS_API_KEY.")
      assert.strictEqual(r.out[3], "To get them back: scro key request hetzner-cloud-k3n9x2ab tailscale-p4m7c2xd")
    }).pipe(Effect.scoped),
  )

  it.effect("exits 0 when none are on the token, 1 when locked or unknown", () =>
    Effect.gen(function* () {
      const none = yield* runWith(
        {
          release: {
            status: 200,
            body: { agent_id: "zeppelin-claude", released: [], not_used: ["tailscale-p4m7c2xd"], credentials: ["github-main"], removed_env: [] },
          },
        },
        "release-key",
        "tailscale-p4m7c2xd",
      )
      assert.deepStrictEqual([none.r.code, none.r.out], [0, ["zeppelin-claude does not use tailscale-p4m7c2xd. Nothing changed."]])

      const locked = yield* runWith(
        { release: { status: 409, body: { error: "vault_locked", message: "scro: locked" } } },
        "release-key",
        "tailscale-p4m7c2xd",
      )
      assert.strictEqual(locked.r.code, 1)
      assert.include(locked.r.out[0] ?? "", "vault is locked")

      const unknown = yield* runWith(
        { release: { status: 400, body: { error: "unknown_credential", message: "scro: no stored credential or preset is named tailscal" } } },
        "release-key",
        "tailscal",
      )
      assert.deepStrictEqual([unknown.r.code, unknown.r.err], [1, ["No stored credential or preset is named tailscal."]])

      const older = yield* runWith(
        {
          release: {
            status: 403,
            body: { message: "scro: the agent host serves only /v1/agent/ and /v1/intake/ paths; use one of them" },
          },
        },
        "release-key",
        "tailscale-p4m7c2xd",
      )
      assert.deepStrictEqual(
        [older.r.code, older.r.err],
        [1, ["scro key release: this proxy process is older than the CLI; upgrade scro on the scro VM."]],
      )

      const expired = yield* runWith(
        {
          release: {
            status: 403,
            body: { message: "scro: machine token expired at 2026-12-01T00:00:00Z; ask the person to renew it on the vault page" },
          },
        },
        "release-key",
        "tailscale-p4m7c2xd",
      )
      assert.strictEqual(expired.r.code, 1)
      assert.include(expired.r.err.join("\n"), "machine token expired")
    }).pipe(Effect.scoped),
  )
})

describe("scro request-key by ids (docs/design/credential-prompts.md §5)", () => {
  it.effect("asks with --release, exits 0 when matched, 3 when decided otherwise, and 2 on timeout", () =>
    Effect.gen(function* () {
      const matched = yield* runWith(
        {
          request: {
            status: 201,
            body: {
              request_id: "AAECAwQFBgcICQoLDA0ODw",
              expires_at: expiresAt,
              credentials: ["hetzner-cloud-k3n9x2ab"],
              release: ["hetzner-cloud"],
            },
          },
          requestResult: () => ({
            status: 200,
            body: {
              state: "decided",
              credential_id: "",
              env: [],
              expires_at: expiresAt,
              agent_id: "zeppelin-claude",
              credentials: ["hetzner-cloud-k3n9x2ab"],
              matched: true,
            },
          }),
          setupLines: githubLines,
        },
        "request-key",
        "hetzner-cloud-k3n9x2ab",
        "--release",
        "hetzner-cloud",
      )
      assert.strictEqual(matched.r.code, 0)
      assert.deepStrictEqual(matched.world.request, { credentials: ["hetzner-cloud-k3n9x2ab"], release: ["hetzner-cloud"] })
      assert.strictEqual(matched.r.out[0], "Asked the person to add 1 credential and remove 1. Waiting up to 100 s.")
      assert.strictEqual(matched.r.out[1], "zeppelin-claude now uses hetzner-cloud-k3n9x2ab, and no longer hetzner-cloud.")

      const otherwise = yield* runWith(
        {
          request: {
            status: 201,
            body: {
              request_id: "AAECAwQFBgcICQoLDA0ODw",
              expires_at: expiresAt,
              credentials: ["hetzner-cloud-k3n9x2ab", "tailscale-p4m7c2xd"],
              release: [],
            },
          },
          requestResult: () => ({
            status: 200,
            body: {
              state: "decided",
              credential_id: "",
              env: [],
              expires_at: expiresAt,
              agent_id: "zeppelin-claude",
              credentials: ["hetzner-cloud-k3n9x2ab"],
              matched: false,
            },
          }),
          setupLines: githubLines,
        },
        "request-key",
        "hetzner-cloud-k3n9x2ab",
        "tailscale-p4m7c2xd",
      )
      assert.strictEqual(otherwise.r.code, 3)
      assert.include(otherwise.r.out[1] ?? "", "The person changed it otherwise: zeppelin-claude does not use tailscale-p4m7c2xd.")

      const timedOut = yield* runWith(
        {
          request: { status: 201, body: { request_id: "AAECAwQFBgcICQoLDA0ODw", expires_at: expiresAt, credentials: ["hetzner-cloud-k3n9x2ab"] } },
        },
        "request-key",
        "hetzner-cloud-k3n9x2ab",
        "--timeout",
        "4s",
      )
      assert.strictEqual(timedOut.r.code, 2)
      assert.strictEqual(
        timedOut.r.out[1],
        `Not decided yet. The request stays open until ${clockTime(expiresAt)}. Run the same command again to keep waiting.`,
      )
    }).pipe(Effect.scoped),
  )
})
