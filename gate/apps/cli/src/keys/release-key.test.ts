/** `scro key release`, `scro key delete`, `scro key request custom` and `scro key request` by ids (`docs/design/credential-prompts.md` §4, §5). */
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { driven } from "../driven-clock"
import { runCli } from "../run-cli"
import { expiresAt, type FakeKeyHostOptions, serveFakeKeyHost } from "./fake-key-host"
import { githubLines, keyMachine } from "./test-machine"
import { clockTime } from "./wire"

const reviewUrl = "https://vault.example.com/#request=AAECAwQFBgcICQoLDA0ODw"

const runWith = (host: FakeKeyHostOptions, ...args: Array<string>) =>
  Effect.gen(function* () {
    const fake = yield* serveFakeKeyHost(host)
    const machine = keyMachine()
    const r = yield* driven(runCli({ url: fake.url, machine: machine.layer }, ...args))
    return { r, world: fake.world, machine }
  })

/** The answer that opens a request, with the link the person gets. */
const opened = (members: Record<string, unknown> = {}) => ({
  status: 201,
  body: { request_id: "AAECAwQFBgcICQoLDA0ODw", expires_at: expiresAt, url: reviewUrl, ...members },
})

const decided = (members: Record<string, unknown>) => () => ({
  status: 200,
  body: { state: "decided", credential_id: "", env: [], expires_at: expiresAt, agent_id: "zeppelin-claude", ...members },
})

const refusal = (status: number, error: string, message: string): FakeKeyHostOptions => ({
  request: { status, body: { error, message: `scro: ${message}` } },
})

describe("scro key release (docs/design/credential-prompts.md §4)", () => {
  it.effect("asks the person, waits, rewrites the env file, and prints how to get them back", () =>
    Effect.gen(function* () {
      const { r, world } = yield* runWith(
        {
          request: opened({ release: ["hetzner-cloud-k3n9x2ab", "tailscale-p4m7c2xd"], not_used: ["fly"] }),
          requestResult: decided({ credentials: ["github-main"], matched: true }),
          setupLines: githubLines,
        },
        "key",
        "release",
        "hetzner-cloud-k3n9x2ab",
        "tailscale-p4m7c2xd",
        "fly",
      )
      assert.deepStrictEqual(world.request, { release: ["hetzner-cloud-k3n9x2ab", "tailscale-p4m7c2xd", "fly"] })
      assert.deepStrictEqual(r.out.slice(0, 4), [
        "This token does not use fly.",
        `Asked the person to take hetzner-cloud-k3n9x2ab and tailscale-p4m7c2xd off this machine's token. Give them this link: ${reviewUrl}`,
        "Every agent that uses this token loses them. Waiting up to 100 s.",
        "Released hetzner-cloud-k3n9x2ab, tailscale-p4m7c2xd from zeppelin-claude.",
      ])
      assert.include(r.out[4] ?? "", "placeholders updated.")
      assert.strictEqual(r.out[5], "To get them back: scro key request hetzner-cloud-k3n9x2ab tailscale-p4m7c2xd")
      assert.strictEqual(r.code, 0)
    }).pipe(Effect.scoped),
  )

  it.effect("exits 3 when the person rejects or keeps one, and 2 while they have not decided", () =>
    Effect.gen(function* () {
      const request = opened({ release: ["tailscale-p4m7c2xd"] })
      const run = (host: FakeKeyHostOptions, ...args: Array<string>) => runWith({ request, setupLines: githubLines, ...host }, "release-key", "tailscale-p4m7c2xd", ...args)
      const rejected = yield* run({ requestResult: decided({ credentials: ["tailscale-p4m7c2xd"], matched: false, rejected: true }) })
      assert.deepStrictEqual([rejected.r.code, rejected.r.out[2]], [3, "The person rejected the release. Nothing changed."])

      const kept = yield* run({ requestResult: decided({ credentials: ["tailscale-p4m7c2xd"], matched: false }) })
      assert.deepStrictEqual([kept.r.code, kept.r.out[2]], [3, "The person kept tailscale-p4m7c2xd."])

      const pending = yield* run({}, "--timeout", "4s")
      assert.deepStrictEqual(
        [pending.r.code, pending.r.out[2]],
        [2, `Not released yet: the token still uses it. The request stays open until ${clockTime(expiresAt)}. Run the same command again to keep waiting.`],
      )
    }).pipe(Effect.scoped),
  )

  it.effect("exits 0 when the token uses none of them, and 1 when locked, unknown, switched off or the proxy process is older", () =>
    Effect.gen(function* () {
      const run = (host: FakeKeyHostOptions) => runWith(host, "key", "release", "tailscale")
      const none = yield* run(refusal(409, "not_used", "zeppelin-claude does not use tailscale. Nothing changed"))
      assert.deepStrictEqual([none.r.code, none.r.out], [0, ["Zeppelin-claude does not use tailscale. Nothing changed."]])
      const locked = yield* run(refusal(503, "vault_locked", "vault locked"))
      assert.strictEqual(locked.r.code, 1)
      assert.include(locked.r.out[0] ?? "", "vault is locked")
      const unknown = yield* run(refusal(400, "unknown_credential", "no stored credential or preset is named tailscal"))
      assert.deepStrictEqual([unknown.r.code, unknown.r.err], [1, ["No stored credential or preset is named tailscal."]])
      const off = yield* run(refusal(403, "action_off", "token.set_credentials is disabled on this proxy process"))
      assert.strictEqual(off.r.code, 1)
      const older = yield* run(refusal(400, "bad_request", "a release alone needs no tap: run scro key release"))
      assert.deepStrictEqual([older.r.code, older.r.err], [1, ["scro key release: this proxy process is older than the CLI; upgrade scro on the scro VM."]])
    }).pipe(Effect.scoped),
  )
})

describe("scro key delete (docs/design/credential-prompts.md §5.7)", () => {
  const result = (state: string) => () => ({ status: 200, body: { state, credential_id: "openai-k3n9x2ab", env: [], expires_at: expiresAt } })
  const run = (host: FakeKeyHostOptions, ...args: Array<string>) =>
    runWith({ request: opened(), setupLines: githubLines, ...host }, "key", "delete", "openai-k3n9x2ab", ...args)

  it.effect("sends the reason, and exits 0 once deleted, 3 when rejected and 2 while undecided", () =>
    Effect.gen(function* () {
      const deleted = yield* run({ requestResult: result("answered") }, "--reason", " replaced by openai-p4m7c2xd ")
      assert.deepStrictEqual(deleted.world.request, { delete: "openai-k3n9x2ab", reason: "replaced by openai-p4m7c2xd" })
      assert.deepStrictEqual(deleted.r.out, [
        `Asked the person to delete openai-k3n9x2ab. Give them this link: ${reviewUrl}`,
        "Waiting up to 100 s.",
        "Deleted openai-k3n9x2ab.",
      ])
      assert.strictEqual(deleted.r.code, 0)
      const rejected = yield* run({ requestResult: result("rejected") }, "--reason", "unused")
      assert.deepStrictEqual([rejected.r.code, rejected.r.out[2]], [3, "The person kept openai-k3n9x2ab. Do not ask again unless something changed."])
      const pending = yield* run({}, "--reason", "unused", "--timeout", "4s")
      assert.strictEqual(pending.r.code, 2)
      assert.include(pending.r.out[2] ?? "", "Not deleted yet.")
    }).pipe(Effect.scoped),
  )

  it.effect("refuses a missing, empty or multi-line reason before it asks", () =>
    Effect.gen(function* () {
      for (const args of [[], ["--reason", " "], ["--reason", "a\nb"], ["--reason", "x".repeat(201)]]) {
        const refused = yield* run({}, ...args)
        assert.notStrictEqual(refused.r.code, 0)
        assert.strictEqual(refused.world.request, undefined)
      }
    }).pipe(Effect.scoped),
  )
})

describe("scro key request custom (docs/design/credential-prompts.md §5.6)", () => {
  const flags = ["--host", "API.example.com", "--allow", "GET api.example.com/v1/**", "--inject", "header x-api-key", "--env", "EXAMPLE_API_KEY"]
  const run = (host: FakeKeyHostOptions, ...args: Array<string>) => runWith({ request: opened(), setupLines: githubLines, ...host }, "key", "request", "custom", ...args)
  const result = (members: Record<string, unknown>) => () => ({ status: 200, body: { credential_id: "", env: [], expires_at: expiresAt, ...members } })

  it.effect("proposes hosts, rules, injections, names and a label, and prints what the stored key is read from", () =>
    Effect.gen(function* () {
      const { r, world } = yield* run(
        { requestResult: result({ state: "answered", credential_id: "custom-k3n9x2ab", env: ["EXAMPLE_API_KEY"] }) },
        ...flags,
        "--deny",
        "GET api.example.com/v1/secrets/**",
        "--label",
        "Example",
      )
      assert.deepStrictEqual(world.request, {
        custom: {
          hosts: ["api.example.com"],
          allow: [{ host: "api.example.com", methods: ["GET"], path: "/v1/**" }],
          deny: [{ host: "api.example.com", methods: ["GET"], path: "/v1/secrets/**" }],
          inject: [{ host: "api.example.com", scheme: "header", name: "x-api-key" }],
          label: "Example",
        },
        env: ["EXAMPLE_API_KEY"],
      })
      assert.strictEqual(r.out[0], `Asked the person for a key for api.example.com under EXAMPLE_API_KEY. Give them this link: ${reviewUrl}`)
      assert.strictEqual(r.out[2], "Stored as custom-k3n9x2ab. The env file now sets EXAMPLE_API_KEY.")
      assert.strictEqual(r.code, 0)
    }).pipe(Effect.scoped),
  )

  it.effect("exits 3 when rejected or stored for other machines, and 2 while undecided", () =>
    Effect.gen(function* () {
      const rejected = yield* run({ requestResult: result({ state: "rejected", rejected: true }) }, ...flags)
      assert.deepStrictEqual([rejected.r.code, rejected.r.out[2]], [3, "The person rejected the request. Nothing was stored."])
      const other = yield* run({ requestResult: result({ state: "decided", matched: false }) }, ...flags)
      assert.deepStrictEqual([other.r.code, other.r.out[2]], [3, "The person stored the key without adding it to this machine's token."])
      const pending = yield* run({}, ...flags, "--timeout", "4s")
      assert.strictEqual(pending.r.code, 2)
    }).pipe(Effect.scoped),
  )

  it.effect("accepts canonical :443 host forms and intra-segment path globs", () =>
    Effect.gen(function* () {
      const { r, world } = yield* run(
        { requestResult: result({ state: "answered", credential_id: "custom-k3n9x2ab", env: ["EXAMPLE_API_KEY"] }) },
        "--host",
        "api.example.com:443",
        "--allow",
        "GET api.example.com/v1/app-*",
        "--inject",
        "api.example.com bearer",
        "--env",
        "EXAMPLE_API_KEY",
      )
      assert.strictEqual(r.code, 0)
      assert.deepStrictEqual(world.request, {
        custom: {
          hosts: ["api.example.com:443"],
          allow: [{ host: "api.example.com", methods: ["GET"], path: "/v1/app-*" }],
          inject: [{ host: "api.example.com", scheme: "bearer" }],
          label: "api.example.com:443",
        },
        env: ["EXAMPLE_API_KEY"],
      })
    }).pipe(Effect.scoped),
  )

  it.effect("refuses a bad proposal before it asks", () =>
    Effect.gen(function* () {
      const bad: ReadonlyArray<readonly [string, ReadonlyArray<string>]> = [
        ["needs --host", ["--host", "api.example.com"]],
        ["not a method", [...flags, "--allow", "FETCH api.example.com/x"]],
        ["other.example.com is in a rule", [...flags, "--allow", "GET other.example.com/x"]],
        ["needs at least one --allow", [...flags, "--host", "b.example.com"]],
        ["--env takes", [...flags, "--env", "not-a-name"]],
        ["no --release", [...flags, "--release", "tailscale"]],
        ["several values", [...flags.slice(0, 4), "--inject", "header X-App-Key <- app_key", "--env", "EXAMPLE_API_KEY"]],
      ]
      for (const [message, args] of bad) {
        const refused = yield* run({}, ...args)
        assert.strictEqual(refused.r.code, 1)
        assert.include(refused.r.err.join("\n"), message)
        assert.strictEqual(refused.world.request, undefined)
      }
      const preset = yield* runWith({}, "key", "request", "openai", "--host", "api.example.com")
      assert.include(preset.r.err.join("\n"), "go with scro key request custom")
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
