/** `scro key rules propose` local validation and end-to-end flow against the fake key routes. */
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { driven } from "../driven-clock"
import { type Run, runCli } from "../run-cli"
import { type Answer, expiresAt, type FakeKeyHostOptions, serveFakeKeyHost } from "./fake-key-host"
import { keyMachine } from "./test-machine"
import { clockTime } from "./wire"

const id = "AAECAwQFBgcICQoLDA0ODw"
const url = `https://vault.example.com/#request=${id}`
const asked: Answer = { status: 200, body: { state: "asked", credential_id: "", env: [], expires_at: expiresAt } }
const applied: Answer = {
  status: 200,
  body: { state: "answered", credential_id: "custom-abc12345", env: ["EXAMPLE_API_KEY"], expires_at: expiresAt, matched: true },
}
const adjusted: Answer = {
  status: 200,
  body: { state: "answered", credential_id: "custom-abc12345", env: ["EXAMPLE_API_KEY"], expires_at: expiresAt, matched: false },
}

const printed = (r: Run) => [...r.out, ...r.err].join("\n")

const runPropose = (host: FakeKeyHostOptions, ...args: Array<string>) =>
  Effect.gen(function* () {
    const fake = yield* serveFakeKeyHost(host)
    const machine = keyMachine()
    const r = yield* driven(runCli({ url: fake.url, machine: machine.layer }, "key", "rules", "propose", ...args))
    return { r, world: fake.world }
  })

describe("scro key rules propose", () => {
  it.effect("sends * within a segment in allow, ask, deny and remove rules as written", () =>
    Effect.gen(function* () {
      const host = "registry.npmjs.org"
      const { r, world } = yield* runPropose(
        { request: { status: 201, body: { request_id: id, expires_at: expiresAt, url } }, requestResult: () => applied },
        "custom-abc12345",
        ...["PUT /wait-for-git*", "POST /-/package/wait-for-git*/trust", "GET /@scope/*", "GET /a*b*c/**"].flatMap((rule) => ["--allow", rule.replace(" ", ` ${host}`)]),
        "--ask",
        `DELETE ${host}/*.tgz`,
        "--deny",
        `* ${host}/pre*post`,
        "--remove-deny",
        `* ${host}/old*`,
      )
      assert.strictEqual(r.code, 0, printed(r))
      assert.deepStrictEqual(world.request, {
        credential: "custom-abc12345",
        rules: {
          allow: [
            { host, methods: ["PUT"], path: "/wait-for-git*" },
            { host, methods: ["POST"], path: "/-/package/wait-for-git*/trust" },
            { host, methods: ["GET"], path: "/@scope/*" },
            { host, methods: ["GET"], path: "/a*b*c/**" },
          ],
          ask: [{ host, methods: ["DELETE"], path: "/*.tgz" }],
          deny: [{ host, methods: ["*"], path: "/pre*post" }],
          remove_deny: [{ host, methods: ["*"], path: "/old*" }],
        },
      })
    }).pipe(Effect.scoped),
  )

  it.effect("proposes additive rules and custom host widening, prints Vault link, and waits until applied", () =>
    Effect.gen(function* () {
      const { r, world } = yield* runPropose(
        {
          request: { status: 201, body: { request_id: id, expires_at: expiresAt, url } },
          requestResult: (n) => (n < 1 ? asked : applied),
        },
        "custom-abc12345",
        "--host",
        "api2.example.com",
        "--allow",
        "GET,POST api2.example.com/v2/**",
        "--ask",
        "DELETE api.example.com/v1/items/*",
        "--deny",
        "* api2.example.com/v2/tokens/**",
        "--remove-deny",
        "* api.example.com/v1/old/**",
        "--inject",
        "api2.example.com header x-api-key",
      )
      assert.strictEqual(r.code, 0, printed(r))
      assert.deepStrictEqual(world.request, {
        credential: "custom-abc12345",
        rules: {
          allow: [{ host: "api2.example.com", methods: ["GET", "POST"], path: "/v2/**" }],
          ask: [{ host: "api.example.com", methods: ["DELETE"], path: "/v1/items/*" }],
          deny: [{ host: "api2.example.com", methods: ["*"], path: "/v2/tokens/**" }],
          remove_deny: [{ host: "api.example.com", methods: ["*"], path: "/v1/old/**" }],
          hosts: ["api2.example.com"],
          inject: [{ host: "api2.example.com", scheme: "header", name: "x-api-key" }],
        },
      })
      assert.deepStrictEqual(r.out, [
        `Asked the person to update the rules of custom-abc12345. Give them this link: ${url}`,
        "Waiting up to 100 s.",
        "Rules of custom-abc12345 were updated.",
      ])
    }).pipe(Effect.scoped),
  )

  it.effect("proposes a host's placements for a credential with fields as one injection", () =>
    Effect.gen(function* () {
      const { r, world } = yield* runPropose(
        { request: { status: 201, body: { request_id: id, expires_at: expiresAt, url } }, requestResult: () => applied },
        "custom-abc12345",
        "--host",
        "api2.example.com",
        "--allow",
        "GET api2.example.com/**",
        "--inject",
        "header X-Api-Key <- api_key",
        "--inject",
        "api2.example.com query app <- app_key",
      )
      assert.strictEqual(r.code, 0, printed(r))
      assert.deepNestedInclude(world.request, {
        "rules.inject": [
          { host: "api2.example.com", scheme: "fields", place: [{ in: "header", name: "X-Api-Key", value: "{api_key}" }, { in: "query", name: "app", value: "{app_key}" }] },
        ],
      })
    }).pipe(Effect.scoped),
  )

  it.effect("counts merged per-host field injections against the 16-host limit instead of raw --inject lines", () =>
    Effect.gen(function* () {
      const args = ["custom-abc12345"]
      for (let h = 1; h <= 3; h++) {
        args.push("--host", `h${h}.example.com`, "--allow", `GET h${h}.example.com/**`)
        for (let p = 1; p <= 6; p++) {
          args.push("--inject", `h${h}.example.com header X-K-${p} <- k${p}`)
        }
      }
      const { r, world } = yield* runPropose(
        { request: { status: 201, body: { request_id: id, expires_at: expiresAt, url } }, requestResult: () => applied },
        ...args,
      )
      assert.strictEqual(r.code, 0, printed(r))
      assert.strictEqual(Array.isArray(world.request?.["rules"] && typeof world.request["rules"] === "object" && "inject" in world.request["rules"] ? world.request["rules"].inject : undefined), true)
    }).pipe(Effect.scoped),
  )

  it.effect("supports --replace and notes when the person adjusted the rules before signing", () =>
    Effect.gen(function* () {
      const { r, world } = yield* runPropose(
        {
          request: { status: 201, body: { request_id: id, expires_at: expiresAt, url } },
          requestResult: () => adjusted,
        },
        "custom-abc12345",
        "--replace",
        "--allow",
        "GET api.example.com/v1/**",
      )
      assert.strictEqual(r.code, 0, printed(r))
      assert.deepStrictEqual(world.request, {
        credential: "custom-abc12345",
        rules: {
          replace: true,
          allow: [{ host: "api.example.com", methods: ["GET"], path: "/v1/**" }],
        },
      })
      assert.deepStrictEqual(r.out, [
        `Asked the person to replace the rules of custom-abc12345. Give them this link: ${url}`,
        "Waiting up to 100 s.",
        "Rules of custom-abc12345 were updated (adjusted by the person).",
      ])
    }).pipe(Effect.scoped),
  )

  it.effect("exits 2 on timeout and prints the re-run command", () =>
    Effect.gen(function* () {
      const { r } = yield* runPropose(
        { request: { status: 201, body: { request_id: id, expires_at: expiresAt, url: "" } } },
        "custom-abc12345",
        "--allow",
        "GET api.example.com/v1/items",
        "--timeout",
        "4s",
      )
      assert.strictEqual(r.code, 2, printed(r))
      assert.deepStrictEqual(r.out, [
        "Asked the person to update the rules of custom-abc12345. They review it under Waiting on the vault page.",
        "Waiting up to 4 s.",
        `Not updated yet. The request stays open until ${clockTime(expiresAt)}. Run scro key rules propose custom-abc12345 --allow 'GET api.example.com/v1/items' again to keep waiting.`,
      ])
    }).pipe(Effect.scoped),
  )

  it.effect("validates rule syntax, host forms, and flag combinations locally without calling the proxy", () =>
    Effect.gen(function* () {
      const cases: ReadonlyArray<readonly [string, ReadonlyArray<string>, RegExp]> = [
        ["no rule changes", ["custom-abc12345"], /name at least one rule change/],
        ["uppercase credential id", ["Custom-ABC", "--allow", "GET api.example.com/v1/**"], /credential-id must be 1 to 64 lowercase/],
        ["replace with remove", ["custom-abc12345", "--replace", "--allow", "GET api.example.com/v1/**", "--remove-deny", "* api.example.com/v1/x"], /cannot be combined/],
        ["replace without allow/ask", ["custom-abc12345", "--replace", "--deny", "* api.example.com/v1/x"], /needs at least one --allow or --ask/],
        ["bad rule syntax", ["custom-abc12345", "--allow", "api.example.com/v1/**"], /takes METHODS host\/path/],
        ["unknown method", ["custom-abc12345", "--allow", "BREW api.example.com/v1/**"], /is not a method/],
        ["star mixed with method", ["custom-abc12345", "--allow", "GET,* api.example.com/v1/**"], /"\*" must be the only method/],
        ["double-star mid-path", ["custom-abc12345", "--allow", "GET api.example.com/**/items"], /only as the final segment/],
        ...["a**", "**b", "a**b", "***", "a*b**"].map(
          (seg) => [`double star in ${seg}`, ["custom-abc12345", "--allow", `GET api.example.com/v1/${seg}`], /"\*\*" must be a whole segment/] as const,
        ),
        ...["a*%2fb", "a*%2Fb", "a*%5cb", "a*%5Cb", "a*%252fb", "a*\\b", "a*\0"].map(
          (seg) => [`forbidden character in ${seg}`, ["custom-abc12345", "--deny", `GET api.example.com/v1/${seg}`], /forbidden character/] as const,
        ),
        ["dotdot after a glob", ["custom-abc12345", "--allow", "GET api.example.com/a*/../b"], /dot segments/],
        ["dot segment", ["custom-abc12345", "--allow", "GET api.example.com/v1/../admin"], /dot segments/],
        ["bad host wildcard", ["custom-abc12345", "--host", "*.example.com", "--allow", "GET api.example.com/v1/**"], /not a valid host name/],
        ["bad port", ["custom-abc12345", "--host", "api.example.com:99999", "--allow", "GET api.example.com/v1/**"], /port must be a number/],
        ["host without rule", ["custom-abc12345", "--host", "api2.example.com", "--allow", "GET api.example.com/v1/**"], /needs at least one --allow or --ask rule/],
        ["inject shorthand without host", ["custom-abc12345", "--allow", "GET api.example.com/v1/**", "--inject", "bearer"], /without a host requires --host/],
        ["inject bearer with name", ["custom-abc12345", "--allow", "GET api.example.com/v1/**", "--inject", "api.example.com bearer extra"], /takes no name/],
      ]
      for (const [name, args, pattern] of cases) {
        const { r, world } = yield* runPropose({}, ...args)
        assert.strictEqual(r.code, 1, `${name}: expected exit 1, got ${r.code}: ${printed(r)}`)
        assert.match(r.err.join("\n"), pattern, `${name}: stderr did not match`)
        assert.deepStrictEqual(world.calls, [], `${name}: should fail locally before contacting proxy`)
      }
    }).pipe(Effect.scoped),
  )

  it.effect("handles has_rules, unknown_credential, and older proxy refusals cleanly", () =>
    Effect.gen(function* () {
      const has = yield* runPropose(
        { request: { status: 409, body: { error: "has_rules", message: "scro: the credential custom-abc12345 already has these rules" } } },
        "custom-abc12345",
        "--allow",
        "GET api.example.com/v1/**",
      )
      assert.deepStrictEqual([has.r.code, has.r.out], [0, ["The credential custom-abc12345 already has these rules."]])

      const unknown = yield* runPropose(
        { request: { status: 404, body: { error: "unknown_credential", message: "scro: this token uses no credential with this id" } } },
        "custom-abc12345",
        "--allow",
        "GET api.example.com/v1/**",
      )
      assert.deepStrictEqual([unknown.r.code, unknown.r.err], [1, ["This token uses no credential with this id."]])

      const old = yield* runPropose(
        { request: { status: 400, body: { error: "bad_request", message: "scro: the body must be strict JSON with exactly this route's members (docs/design/key-onboarding.md §4)" } } },
        "custom-abc12345",
        "--allow",
        "GET api.example.com/v1/**",
      )
      assert.strictEqual(old.r.code, 1)
      assert.match(old.r.err.join("\n"), /takes no rules proposals yet/)
    }).pipe(Effect.scoped),
  )
})
