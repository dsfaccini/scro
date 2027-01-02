/** `scro request-key` against the fake key routes: the run of §6.2 and the states of §5.4. */
import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { driven } from "../driven-clock"
import { type Run, runCli } from "../run-cli"
import { type Answer, expiresAt, type FakeKeyHostOptions, locked, serveFakeKeyHost } from "./fake-key-host"
import { ipFilterStep } from "./request-key"
import { githubLines, keyMachine } from "./test-machine"
import { clockTime } from "./wire"

const asked: Answer = { status: 200, body: { state: "asked", credential_id: "", env: [], expires_at: expiresAt } }
const answered: Answer = {
  status: 200,
  body: { state: "answered", credential_id: "typesafe-k3n9x2ab", env: ["TYPESAFE_API_KEY"], expires_at: expiresAt },
}
const typesafe = "export TYPESAFE_API_KEY=scro-typesafe-k3n9x2ab"

const printed = (r: Run) => [...r.out, ...r.err].join("\n")

const requestKey = (host: FakeKeyHostOptions, ...args: Array<string>) =>
  Effect.gen(function* () {
    const fake = yield* serveFakeKeyHost(host)
    const machine = keyMachine()
    const r = yield* driven(runCli({ url: fake.url, machine: machine.layer }, "request-key", ...args))
    return { r, world: fake.world, machine }
  })

describe("scro request-key", () => {
  it.effect("asks, waits until this token uses a key of the preset, then rewrites the env file", () =>
    Effect.gen(function* () {
      const { r, world, machine } = yield* requestKey(
        { requestResult: (n) => (n < 2 ? asked : answered), setupLines: [...githubLines, typesafe] },
        "typesafe",
      )
      assert.strictEqual(r.code, 0, printed(r))
      assert.deepStrictEqual(r.out, [
        "Asked the person for a typesafe key. Waiting up to 100 s.",
        ipFilterStep,
        "Stored as typesafe-k3n9x2ab. The env file now sets TYPESAFE_API_KEY.",
        "Run commands that need it as scro run -- <command>.",
      ])
      assert.include(readFileSync(machine.envFile, "utf8"), `${typesafe}\n`)
      assert.deepStrictEqual(world.calls, [
        "POST /v1/credential-requests",
        "POST /v1/credential-requests/result",
        "POST /v1/credential-requests/result",
        "POST /v1/credential-requests/result",
        "GET /v1/setup-lines",
      ])
    }).pipe(Effect.scoped),
  )

  it.effect("names the key by the preset's title when the proxy process sends it", () =>
    Effect.gen(function* () {
      const request = { status: 201, body: { request_id: "AAECAwQFBgcICQoLDA0ODw", expires_at: expiresAt, title: "TypeSafe" } }
      const { r } = yield* requestKey({ request }, "typesafe", "--timeout", "10s")
      assert.strictEqual(r.out[0], "Asked the person for a TypeSafe key. Waiting up to 10 s.")
    }).pipe(Effect.scoped),
  )

  it.effect("exits 2 when --timeout passes, and the request stays open", () =>
    Effect.gen(function* () {
      const { r, world } = yield* requestKey({}, "typesafe", "--timeout", "10s")
      assert.strictEqual(r.code, 2)
      assert.deepStrictEqual(r.out, [
        "Asked the person for a typesafe key. Waiting up to 10 s.",
        ipFilterStep,
        `Not stored yet. The request stays open until ${clockTime(expiresAt)}. Run scro key request typesafe again to keep waiting.`,
      ])
      assert.strictEqual(world.calls.filter((c) => c === "POST /v1/credential-requests/result").length, 5)
    }).pipe(Effect.scoped),
  )

  it.effect("exits 0 and names the credential when this token uses one of the preset already", () =>
    Effect.gen(function* () {
      const { r, world } = yield* requestKey(
        {
          request: {
            status: 409,
            body: {
              error: "has_credential",
              message: "scro: this token already uses typesafe-k3n9x2ab (TYPESAFE_API_KEY). If the env file lacks it, run scro setup env",
            },
          },
        },
        "typesafe",
      )
      assert.deepStrictEqual(
        [r.code, r.out, r.err],
        [0, ["This token already uses typesafe-k3n9x2ab (TYPESAFE_API_KEY). If the env file lacks it, run scro setup env."], []],
      )
      assert.deepStrictEqual(world.calls, ["POST /v1/credential-requests"])
    }).pipe(Effect.scoped),
  )

  it.effect("against an older proxy process, refuses a Railway key while this token holds the other Railway preset's, and exits 0 when it holds the same", () =>
    Effect.gen(function* () {
      const holds = (credential: string, name: string, preset: string): FakeKeyHostOptions => ({
        request: {
          status: 409,
          body: {
            error: "has_credential",
            message: `scro: this token already uses ${credential} (${name}). If the env file lacks it, run scro setup env; a machine token holds one Railway credential, so to swap it for another, run scro key release ${preset}, then ask again`,
          },
        },
        setupLines: [...githubLines, "export RAILWAY_NO_TELEMETRY=1", "export RAILWAY_HTTP_TIMEOUT=300", `export ${name}=scro-${credential}`],
      })
      const other = yield* requestKey(holds("railway-k3n9x2ab", "RAILWAY_API_TOKEN", "railway-project"), "railway-project")
      assert.deepStrictEqual(
        [other.r.code, other.r.out, other.r.err],
        [
          1,
          [],
          [
            "scro: this token already holds the other kind of Railway credential, and the proxy process, older than this CLI, gives a machine token one Railway credential; upgrade scro on the scro VM, or ask the person to add another token for a railway-project key",
          ],
        ],
      )
      assert.deepStrictEqual(other.world.calls, ["POST /v1/credential-requests", "GET /v1/setup-lines"])
      const project = yield* requestKey(holds("railway-project-p4q8", "RAILWAY_TOKEN", "railway"), "railway")
      assert.deepStrictEqual([project.r.code, project.r.err.length], [1, 1])
      const same = yield* requestKey(holds("railway-project-p4q8", "RAILWAY_TOKEN", "railway-project"), "railway-project")
      assert.deepStrictEqual([same.r.code, same.r.err], [0, []])
    }).pipe(Effect.scoped),
  )

  it.effect("exits 1 when 16 requests wait, or the request closes", () =>
    Effect.gen(function* () {
      const full = yield* requestKey(
        { request: { status: 409, body: { error: "requests_full", message: "scro: 16 requests already wait for the person. Ask again later" } } },
        "typesafe",
      )
      assert.deepStrictEqual([full.r.code, full.r.err], [1, ["scro: 16 requests already wait for the person. Ask again later"]])
      const lockedAfter = yield* requestKey({ requestResult: () => locked }, "typesafe")
      assert.deepStrictEqual([lockedAfter.r.code, lockedAfter.r.out.at(-1)], [1, "The request closed: the vault locked. Ask again once it is unlocked."])
      const gone = yield* requestKey(
        { requestResult: () => ({ status: 404, body: { error: "not_found", message: "scro: the request is closed: it was not answered within an hour" } }) },
        "typesafe",
      )
      assert.deepStrictEqual([gone.r.code, gone.r.err], [1, ["scro: the request is closed: it was not answered within an hour"]])
    }).pipe(Effect.scoped),
  )

  it.effect("sends Cloudflare's permission groups for the person's token page, warns about an undocumented key, and repeats them to keep waiting", () =>
    Effect.gen(function* () {
      const id = "82e64a83756745bbbb1c9c2701bf816b"
      const { r, world } = yield* requestKey(
        {},
        "cloudflare",
        "--permission",
        "dns:edit",
        "--permission",
        id,
        "--permission",
        "dns_records:read",
        "--timeout",
        "10s",
      )
      assert.strictEqual(r.code, 2, printed(r))
      assert.deepStrictEqual(world.request, {
        preset: "cloudflare",
        secret_page: { permissions: [{ key: "dns", type: "edit" }, { key: id, type: "read" }, { key: "dns_records", type: "read" }] },
      })
      assert.strictEqual(r.err.length, 1)
      assert.match(r.err[0] ?? "", /^warning: dns_records is not a short key Cloudflare documents \(https:\/\/developers\.cloudflare\.com\/.*names it in a notice\. A permission group id is exact\.$/)
      assert.strictEqual(
        r.out.at(-1),
        `Not stored yet. The request stays open until ${clockTime(expiresAt)}. Run scro key request cloudflare --permission dns:edit --permission ${id} --permission dns_records:read again to keep waiting.`,
      )
    }).pipe(Effect.scoped),
  )

  it.effect("sends no secret page without --permission, and refuses a bad one before it asks", () =>
    Effect.gen(function* () {
      const plain = yield* requestKey({}, "cloudflare", "--timeout", "0s")
      assert.deepStrictEqual(plain.world.request, { preset: "cloudflare" })
      for (const [args, message] of [
        [["cloudflare", "--permission", "dns:write"], 'scro: --permission "dns:write": the type is one of read, edit, revoke, run, purge'],
        [["cloudflare", "--permission", "dns"], 'scro: --permission "dns" is not KEY:TYPE, such as dns:edit, or a 32-hex permission group id'],
        [["cloudflare", "--permission", "DNS:edit"], 'scro: --permission "DNS:edit" is not KEY:TYPE, such as dns:edit, or a 32-hex permission group id'],
        [["cloudflare", "--permission", "dns:edit:x"], 'scro: --permission "dns:edit:x" is not KEY:TYPE, such as dns:edit, or a 32-hex permission group id'],
        [["typesafe", "--permission", "dns:edit"], "scro: --permission is for the preset cloudflare only"],
        [["cloudflare", ...Array.from({ length: 33 }, () => ["--permission", "dns:edit"]).flat()], "scro: name at most 32 permissions"],
      ] as const) {
        const { r, world } = yield* requestKey({}, ...args)
        assert.deepStrictEqual([r.code, r.err, world.calls], [1, [message], []], args.join(" "))
      }
    }).pipe(Effect.scoped),
  )

  it.effect("asks for a second key of a preset under names of its own, and says when another key holds a name", () =>
    Effect.gen(function* () {
      const named: Answer = {
        status: 200,
        body: { state: "answered", credential_id: "cloudflare-w8h3n6ka", env: ["CLOUDFLARE_WORKERS_AI_API_TOKEN"], expires_at: expiresAt },
      }
      const line = "export CLOUDFLARE_WORKERS_AI_API_TOKEN=scro-cloudflare-w8h3n6ka"
      const { r, world } = yield* requestKey(
        { requestResult: (n) => (n < 1 ? asked : named), setupLines: [...githubLines, line] },
        "cloudflare",
        "--env",
        "CLOUDFLARE_WORKERS_AI_API_TOKEN",
      )
      assert.strictEqual(r.code, 0, printed(r))
      assert.deepStrictEqual(world.request, { preset: "cloudflare", env: ["CLOUDFLARE_WORKERS_AI_API_TOKEN"] })
      assert.deepStrictEqual(r.out, [
        "Asked the person for a cloudflare key under CLOUDFLARE_WORKERS_AI_API_TOKEN. Waiting up to 100 s.",
        ipFilterStep,
        "Stored as cloudflare-w8h3n6ka. The env file now sets CLOUDFLARE_WORKERS_AI_API_TOKEN.",
        "Run commands that need it as scro run -- <command>.",
      ])
      const taken: Answer = {
        status: 409,
        body: { error: "name_taken", message: "scro: TYPESAFE_API_KEY is a placeholder name of typesafe-k3n9x2ab, which this token uses; ask under a name of its own" },
      }
      const refused = yield* requestKey({ request: taken }, "cloudflare", "--env", "TYPESAFE_API_KEY")
      assert.deepStrictEqual([refused.r.code, refused.r.err], [1, ["TYPESAFE_API_KEY is a placeholder name of typesafe-k3n9x2ab, which this token uses; ask under a name of its own."]])
    }).pipe(Effect.scoped),
  )

  it.effect("waits at most 1h", () =>
    Effect.gen(function* () {
      const { r, world } = yield* requestKey({}, "typesafe", "--timeout", "2h")
      assert.deepStrictEqual([r.code, r.err, world.calls], [1, ["scro: --timeout is at most 1h: a request stays open 1 h"], []])
    }).pipe(Effect.scoped),
  )
})
