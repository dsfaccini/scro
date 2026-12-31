/**
 * `scro key add-batch` against the fake key routes, which open each key of
 * the batch as the vault page would.
 */
import { writeFileSync } from "node:fs"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { driven } from "../driven-clock"
import { fakeClipboard, type Run, runCli, scriptedKeys } from "../run-cli"
import { type Answer, expiresAt, type FakeKeyHostOptions, locked, serveFakeKeyHost } from "./fake-key-host"
import { keyMachine } from "./test-machine"
import { clockTime } from "./wire"

const shared = "ts_live_0123456789abcdefghijklmnopqrstuv"
const second = "sk-0123456789abcdefghijklmnopqrstuv"
const until = clockTime(expiresAt)

/** Two TypeSafe credentials that share one key, and an OpenAI one with its own. */
const threeCredentials = [
  { preset: "typesafe", label: "read", key_name: "team", for: ["buildbox"], env: ["READ_API_KEY"] },
  { preset: "openai", label: "ci", for: ["Laptop"], allow: ["GET,POST api.openai.com/v1/batches/**"] },
  { preset: "typesafe", label: "write", key_name: "team", env: ["WRITE_API_KEY"], folder: "team" },
]

const result = (state: string, more: Record<string, unknown> = {}): Answer => ({
  status: 200,
  body: { state, credential_id: "", agents: [], env: [], ...more },
})
const storedAll = result("stored", {
  credentials: [
    { credential_id: "typesafe-aaaaaaaa", agents: ["buildbox"], env: ["READ_API_KEY"] },
    { credential_id: "openai-bbbbbbbb", agents: ["laptop"], env: ["OPENAI_API_KEY"] },
    { credential_id: "typesafe-cccccccc", agents: [], env: ["WRITE_API_KEY"] },
  ],
})
const closed: Answer = { status: 404, body: { error: "not_found", message: "scro: this key no longer waits" } }

const printed = (r: Run) => [...r.out, ...r.err].join("\n")

const addBatch = (
  host: FakeKeyHostOptions,
  options: { readonly typed?: ReadonlyArray<string>; readonly stdin?: string; readonly clipboard?: string; readonly text?: string; readonly agent?: string },
  credentials: ReadonlyArray<unknown> = threeCredentials,
) =>
  Effect.gen(function* () {
    const fake = yield* serveFakeKeyHost(host)
    const keys = scriptedKeys({
      ...(options.typed === undefined ? {} : { typed: options.typed }),
      ...(options.stdin === undefined ? {} : { stdin: options.stdin }),
    })
    const clipboard = fakeClipboard(options.clipboard)
    const machine = keyMachine({ agent: options.agent ?? "provision" })
    writeFileSync(join(machine.home, "keys.json"), options.text ?? JSON.stringify({ credentials }))
    const r = yield* driven(
      runCli(
        { url: fake.url, machine: machine.layer, keys: keys.layer, clipboard: clipboard.layer },
        "key",
        "add-batch",
        "keys.json",
        ...(options.stdin === undefined ? [] : ["--stdin"]),
      ),
    )
    return { r, world: fake.world, asked: keys.asked, clipboard: clipboard.state }
  })

describe("scro key add-batch", () => {
  it.effect("asks for a shared key once, seals each key for its place, and prints what each credential became", () =>
    Effect.gen(function* () {
      const { r, world, asked, clipboard } = yield* addBatch(
        { offerResult: (n) => (n === 0 ? result("waiting") : storedAll) },
        { typed: [shared, second], clipboard: second },
      )
      assert.strictEqual(r.code, 0, printed(r))
      assert.deepStrictEqual(asked, ["Key 1 of 2: typesafe for read and write (hidden, then Enter)", "Key 2 of 2: openai for ci (hidden, then Enter)"])
      assert.isTrue(clipboard.cleared)
      assert.deepStrictEqual(world.openedValues, [shared, second])
      assert.deepStrictEqual(world.batch?.["credentials"], [
        { value: 0, preset: "typesafe", label: "read", folder: "", for: ["buildbox"], regions: [], allow: [], drop_deny: [], env: ["READ_API_KEY"] },
        {
          value: 1,
          preset: "openai",
          label: "ci",
          folder: "",
          for: ["laptop"],
          regions: [],
          allow: [{ host: "api.openai.com", methods: ["GET", "POST"], path: "/v1/batches/**" }],
          drop_deny: [],
        },
        { value: 0, preset: "typesafe", label: "write", folder: "team", for: [], regions: [], allow: [], drop_deny: [], env: ["WRITE_API_KEY"] },
      ])
      assert.deepStrictEqual(world.check, { credentials: world.batch?.["credentials"] })
      const code = r.out.find((l) => l.startsWith("Code "))?.slice(5, 14) ?? ""
      assert.deepStrictEqual(r.out, [
        "Checking the credentials with scro. Wait for the key prompt.",
        "Emptied the clipboard.",
        "Sealed 2 keys for 3 credentials and sent them.",
        `Code ${code}. Store them on your phone only if the phone shows the same.`,
        `Waiting for you until ${until}. Ctrl-C stops waiting; the batch still waits.`,
        "Stored 3 credentials:",
        "  typesafe-aaaaaaaa (read). buildbox gets READ_API_KEY at the next scro run.",
        "  openai-bbbbbbbb (ci). laptop gets OPENAI_API_KEY at the next scro run.",
        "  typesafe-cccccccc (write). No machine uses it yet.",
      ])
      assert.deepStrictEqual(world.calls, [
        "GET /v1/agents",
        "POST /v1/credential-offers/batch/check",
        "GET /v1/seal-key",
        "POST /v1/credential-offers/batch",
        "POST /v1/credential-offers/result",
        "POST /v1/credential-offers/result",
      ])
      for (const secret of [shared, second]) assert.notInclude(printed(r), secret)
    }).pipe(Effect.scoped),
  )

  it.effect("reads one line per key with --stdin, and refuses another number of lines", () =>
    Effect.gen(function* () {
      const good = yield* addBatch({ offerResult: () => storedAll }, { stdin: `${shared}\r\n${second}\n` })
      assert.strictEqual(good.r.code, 0, printed(good.r))
      assert.deepStrictEqual(good.world.openedValues, [shared, second])
      for (const stdin of [shared, `${shared}\n\n${second}\n`, `${shared}\n${second}\n${shared}\n`]) {
        const bad = yield* addBatch({}, { stdin })
        assert.strictEqual(bad.r.code, 1)
        assert.match(printed(bad.r), /--stdin takes 2 lines, one for each key/)
        assert.notInclude(printed(bad.r), shared)
        assert.isUndefined(bad.world.batch)
      }
    }).pipe(Effect.scoped),
  )

  it.effect("asks aws's two parts, drops fly's scheme word, and writes this machine's env file once", () =>
    Effect.gen(function* () {
      const { r, world, asked } = yield* addBatch(
        {
          offerResult: () =>
            result("stored", {
              credentials: [
                { credential_id: "aws-aaaaaaaa", agents: ["laptop"], env: ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"] },
                { credential_id: "fly-bbbbbbbb", agents: ["laptop"], env: ["FLY_API_TOKEN"] },
              ],
            }),
          setupLines: ["export FLY_API_TOKEN=scro-fly-bbbbbbbb"],
        },
        { typed: ["AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "FlyV1 fm2_abc"], agent: "laptop" },
        [
          { preset: "aws", label: "prod", region: ["us-east-1"], for: ["laptop"] },
          { preset: "fly", label: "deploy", for: ["laptop"] },
        ],
      )
      assert.strictEqual(r.code, 0, printed(r))
      assert.strictEqual(asked.length, 3)
      assert.deepStrictEqual(world.openedValues, ["AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "fm2_abc"])
      assert.strictEqual(world.calls.filter((c) => c === "GET /v1/setup-lines").length, 1)
      assert.match(r.out.at(-1) ?? "", /AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, FLY_API_TOKEN/)
    }).pipe(Effect.scoped),
  )

  it.effect("sends a custom credential's hosts, rules and injections", () =>
    Effect.gen(function* () {
      const custom = {
        preset: "custom",
        label: "team",
        host: ["API.example.com"],
        allow: ["GET api.example.com/v1/**"],
        ask: ["POST api.example.com/v1/**"],
        deny: ["* api.example.com/v1/keys"],
        inject: ["header x-api-key"],
      }
      const { r, world } = yield* addBatch({ offerResult: () => storedAll }, { typed: [shared, second] }, [custom, { preset: "openai", label: "ci" }])
      assert.strictEqual(r.code, 0, printed(r))
      const sent = world.batch?.["credentials"]
      assert.deepStrictEqual(Array.isArray(sent) ? sent[0] : undefined, {
        value: 0,
        preset: "custom",
        label: "team",
        folder: "",
        for: [],
        regions: [],
        allow: [{ host: "api.example.com", methods: ["GET"], path: "/v1/**" }],
        drop_deny: [],
        hosts: ["api.example.com"],
        ask: [{ host: "api.example.com", methods: ["POST"], path: "/v1/**" }],
        deny: [{ host: "api.example.com", methods: ["*"], path: "/v1/keys" }],
        inject: [{ host: "api.example.com", scheme: "header", name: "x-api-key" }],
      })
    }).pipe(Effect.scoped),
  )

  it.effect("asks cloudflare-r2's two parts and sends its account as its region", () =>
    Effect.gen(function* () {
      const accountId = "0a".repeat(16)
      const { r, world, asked } = yield* addBatch(
        {
          offerResult: () =>
            result("stored", {
              credentials: [
                { credential_id: "cloudflare-r2-aaaaaaaa", agents: ["buildbox"], env: ["R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY"] },
                { credential_id: "openai-bbbbbbbb", agents: [], env: [] },
              ],
            }),
        },
        { typed: ["1b".repeat(16), "2c".repeat(32), second] },
        [
          { preset: "cloudflare-r2", label: "uploads", account: accountId, for: ["buildbox"] },
          { preset: "openai", label: "ci" },
        ],
      )
      assert.strictEqual(r.code, 0, printed(r))
      assert.strictEqual(asked.length, 3)
      assert.deepStrictEqual(world.openedValues, ["1b".repeat(16) + ":" + "2c".repeat(32), second])
      const sent = world.batch?.["credentials"]
      assert.deepStrictEqual(Array.isArray(sent) ? sent[0] : undefined, {
        value: 0,
        preset: "cloudflare-r2",
        label: "uploads",
        folder: "",
        for: ["buildbox"],
        regions: [accountId],
        allow: [],
        drop_deny: [],
      })
    }).pipe(Effect.scoped),
  )

  it.effect("refuses a bad file before it calls scro, and never repeats a key written as key_name", () =>
    Effect.gen(function* () {
      const other = { preset: "openai", label: "ci" }
      const accountId = "0a".repeat(16)
      for (const [credentials, says] of [
        [[other], /a batch holds 2 to 32 credentials/],
        [[{ ...other, secret: shared }, other], /the file must be JSON of the form/],
        [[{ ...other, label: " " }, other], /credentials\[0\] has an empty label/],
        [[{ ...other, key_name: "sk-LIVE0123456789" }, other], /never the key itself/],
        [[{ ...other, key_name: "sk-live0123456789" }, other], /no other credential has its key_name/],
        [[other, { ...other, host: ["a.example.com"] }], /credentials\[1\]: host goes with the preset custom/],
        [[other, { preset: "custom", label: "x", host: ["a.example.com"], allow: ["GET a.example.com/**"], inject: ["header X-Key <- api_key"] }], /credentials\[1\]: a batch takes no credential with fields/],
        [[other, { ...other, allow: ["api.openai.com"] }], /credentials\[1\]: allow takes a rule/],
        [[other, { ...other, gate: "github" }], /credentials\[1\]: --gate accepts "llm" only/],
        [[other, { preset: "cloudflare-r2", label: "uploads" }], /credentials\[1\]: cloudflare-r2 needs one account/],
        [[other, { preset: "cloudflare-r2", label: "uploads", account: accountId.toUpperCase() }], /credentials\[1\]: cloudflare-r2 needs one account/],
        [[other, { preset: "cloudflare-r2", label: "uploads", account: [accountId] }], /the file must be JSON of the form/],
        [[other, { preset: "cloudflare-r2", label: "uploads", region: [accountId] }], /credentials\[1\]: cloudflare-r2 needs one account/],
        [[other, { preset: "cloudflare-r2", label: "uploads", account: accountId, region: ["auto"] }], /credentials\[1\]: cloudflare-r2 takes account, not region/],
        [[other, { preset: "cloudflare", label: "api", account: accountId }], /credentials\[1\]: account goes with cloudflare-r2/],
      ] satisfies ReadonlyArray<readonly [ReadonlyArray<unknown>, RegExp]>) {
        const { r, world, asked } = yield* addBatch({}, { typed: [shared] }, credentials)
        assert.strictEqual(r.code, 1)
        assert.match(printed(r), says)
        assert.notMatch(printed(r), /0123456789/)
        assert.deepStrictEqual([world.calls, asked], [[], []])
      }
      const { r } = yield* addBatch({}, { text: "not json" })
      assert.match(printed(r), /the file must be JSON of the form/)
    }).pipe(Effect.scoped),
  )

  it.effect("asks for no key when a machine is unknown, scro refuses a credential, or the proxy process is older", () =>
    Effect.gen(function* () {
      for (const [host, says] of [
        [{ agents: ["laptop"] }, /no machine is named buildbox\. Known machines: laptop\. Nothing was read or sent\./],
        [{ batchCheck: { status: 400, body: { error: "bad_request", message: "scro: this batch is refused: credentials[1]: label is empty" } } }, /credentials\[1\]: label is empty\. Nothing was read or sent\./],
        [{ batchCheck: { status: 409, body: { error: "name_taken", message: "scro: READ_API_KEY is a placeholder name of both a and b" } } }, /READ_API_KEY is a placeholder name of both a and b\. Nothing was read/],
        [{ batchCheck: { status: 404, body: { error: "not_found", message: "scro: no such route" } } }, /this proxy process is older than the CLI/],
      ] satisfies ReadonlyArray<readonly [FakeKeyHostOptions, RegExp]>) {
        const { r, world, asked } = yield* addBatch(host, { typed: [shared, second] })
        assert.strictEqual(r.code, 1)
        assert.match(printed(r), says)
        assert.deepStrictEqual([asked, world.batch], [[], undefined])
      }
    }).pipe(Effect.scoped),
  )

  it.effect("exits 1 and says nothing was stored when the person rejects the batch, it closes, or the codes differ", () =>
    Effect.gen(function* () {
      for (const [host, says] of [
        [{ offerResult: () => result("rejected") }, "Nothing was stored: the person rejected the batch."],
        [{ offerResult: () => closed }, "Nothing was stored: the batch no longer waits on the vault page. Run scro key add-batch again."],
        [{ offerResult: () => locked }, "Nothing was stored: the vault locked. Unlock it, then run scro key add-batch again."],
      ] satisfies ReadonlyArray<readonly [FakeKeyHostOptions, string]>) {
        const { r } = yield* addBatch(host, { typed: [shared, second] })
        assert.deepStrictEqual([r.code, r.out.at(-1)], [1, says])
      }
      const swapped = yield* addBatch({ code: "0000 0000" }, { typed: [shared, second] })
      assert.strictEqual(swapped.r.code, 1)
      assert.match(printed(swapped.r), /Do not store it: reject it on the vault page/)
      assert.notInclude(swapped.world.calls, "POST /v1/credential-offers/result")
    }).pipe(Effect.scoped),
  )
})
