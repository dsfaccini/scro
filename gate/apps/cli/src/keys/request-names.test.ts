/** `scro request-names` against the fake key routes. */
import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { driven } from "../driven-clock"
import { type Run, runCli } from "../run-cli"
import { type Answer, expiresAt, type FakeKeyHostOptions, serveFakeKeyHost } from "./fake-key-host"
import { githubLines, keyMachine } from "./test-machine"
import { clockTime } from "./wire"

const id = "AAECAwQFBgcICQoLDA0ODw"
const url = `https://vault.example.com/#request=${id}`
const asked: Answer = { status: 200, body: { state: "asked", credential_id: "", env: [], expires_at: expiresAt } }
const renamed: Answer = {
  status: 200,
  body: { state: "answered", credential_id: "cloudflare-ypaaqvqu", env: ["CLOUDFLARE_WORKERS_AI_API_TOKEN"], expires_at: expiresAt },
}
const line = "export CLOUDFLARE_WORKERS_AI_API_TOKEN=scro-cloudflare-ypaaqvqu"

const printed = (r: Run) => [...r.out, ...r.err].join("\n")

const requestNames = (host: FakeKeyHostOptions, ...args: Array<string>) =>
  Effect.gen(function* () {
    const fake = yield* serveFakeKeyHost(host)
    const machine = keyMachine()
    const r = yield* driven(runCli({ url: fake.url, machine: machine.layer }, "request-names", ...args))
    return { r, world: fake.world, machine }
  })

describe("scro request-names", () => {
  it.effect("asks for the names, prints the vault page's link, waits until the credential has them, then rewrites the env file", () =>
    Effect.gen(function* () {
      const { r, world, machine } = yield* requestNames(
        {
          request: { status: 201, body: { request_id: id, expires_at: expiresAt, url } },
          requestResult: (n) => (n < 1 ? asked : renamed),
          setupLines: [...githubLines, line],
        },
        "cloudflare-ypaaqvqu",
        "--env",
        "CLOUDFLARE_WORKERS_AI_API_TOKEN",
      )
      assert.strictEqual(r.code, 0, printed(r))
      assert.deepStrictEqual(world.request, { credential: "cloudflare-ypaaqvqu", env: ["CLOUDFLARE_WORKERS_AI_API_TOKEN"] })
      assert.deepStrictEqual(r.out, [
        `Asked the person to give cloudflare-ypaaqvqu the placeholder names CLOUDFLARE_WORKERS_AI_API_TOKEN. Give them this link: ${url}`,
        "Waiting up to 100 s.",
        "cloudflare-ypaaqvqu now has CLOUDFLARE_WORKERS_AI_API_TOKEN. The env file now sets them.",
        "Run commands that need them as scro run -- <command>.",
      ])
      assert.include(readFileSync(machine.envFile, "utf8"), `${line}\n`)
    }).pipe(Effect.scoped),
  )

  it.effect("exits 2 when --timeout passes, and says how to keep waiting", () =>
    Effect.gen(function* () {
      const { r } = yield* requestNames({ request: { status: 201, body: { request_id: id, expires_at: expiresAt, url: "" } } }, "cloudflare-ypaaqvqu", "--env", "B_KEY", "--env", "A_KEY", "--timeout", "4s")
      assert.strictEqual(r.code, 2, printed(r))
      assert.deepStrictEqual(r.out, [
        "Asked the person to give cloudflare-ypaaqvqu the placeholder names A_KEY, B_KEY. They review it under Waiting on the vault page.",
        "Waiting up to 4 s.",
        `Not renamed yet. The request stays open until ${clockTime(expiresAt)}. Run scro key names cloudflare-ypaaqvqu --env A_KEY --env B_KEY again to keep waiting.`,
      ])
    }).pipe(Effect.scoped),
  )

  it.effect("says when the credential has the names, when another key holds one, and when the proxy process is too old", () =>
    Effect.gen(function* () {
      const has = yield* requestNames(
        { request: { status: 409, body: { error: "has_names", message: "scro: the credential cloudflare-ypaaqvqu already has these placeholder names. If the env file lacks them, run scro setup env" } } },
        "cloudflare-ypaaqvqu",
        "--env",
        "CF_API_TOKEN",
      )
      assert.deepStrictEqual([has.r.code, has.r.out], [0, ["The credential cloudflare-ypaaqvqu already has these placeholder names. If the env file lacks them, run scro setup env."]])
      const taken = yield* requestNames(
        { request: { status: 409, body: { error: "name_taken", message: "scro: TYPESAFE_API_KEY is a placeholder name of typesafe-k3n9x2ab, which this token uses; ask for a name of its own" } } },
        "cloudflare-ypaaqvqu",
        "--env",
        "TYPESAFE_API_KEY",
      )
      assert.deepStrictEqual([taken.r.code, taken.r.err], [1, ["TYPESAFE_API_KEY is a placeholder name of typesafe-k3n9x2ab, which this token uses; ask for a name of its own."]])
      const old = yield* requestNames(
        { request: { status: 400, body: { error: "bad_request", message: "scro: the body must be strict JSON with exactly this route's members (docs/design/key-onboarding.md §4)" } } },
        "cloudflare-ypaaqvqu",
        "--env",
        "X_KEY",
      )
      assert.strictEqual(old.r.code, 1)
      assert.match(old.r.err.join("\n"), /takes no names requests yet/)
    }).pipe(Effect.scoped),
  )
})
