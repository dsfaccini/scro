/**
 * `scro add-key` against the fake key routes, which open each offer as the
 * vault page would: the run of §6.1, its refusals, and the states of §5.2.
 */
import { generateKeyPairSync } from "node:crypto"
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Layer } from "effect"
import { TestConsole } from "effect/testing"
import { driven } from "../driven-clock"
import { readTerminalQr } from "../read-terminal-qr"
import { SelfCommand } from "../run"
import { fakeClipboard, offlineNetwork, type Run, runCli, scriptedKeys } from "../run-cli"
import { mlkem768X25519EncLength, publicKeyLength } from "../intake/hpke"
import { newAgentChoice, noTokenText } from "./add-key"
import { envFileText } from "./env-file"
import { type Answer, expiresAt, type FakeKeyHostOptions, locked, serveFakeKeyHost } from "./fake-key-host"
import { githubLines, keyMachine, proxyLine, token } from "./test-machine"
import { serveProxyTLS, testProxyCA } from "./test-proxy-listener"
import { clockTime, fromBase64Url } from "./wire"

const key = "ts_live_0123456789abcdefghijklmnopqrstuv"
const askedAt = "2026-11-26T12:03:00Z"
const until = clockTime(expiresAt)

const storedFor = (agents: ReadonlyArray<string>, env: ReadonlyArray<string> = ["TYPESAFE_API_KEY"]): Answer => ({
  status: 200,
  body: { state: "stored", credential_id: "typesafe-k3n9x2ab", agents, env },
})
const waiting: Answer = { status: 200, body: { state: "waiting", credential_id: "", agents: [], env: [] } }
const closed: Answer = { status: 404, body: { error: "not_found", message: "scro: this key no longer waits" } }

/** Stored at the second read. */
const storedSecond = (agents: ReadonlyArray<string>) => (n: number) => (n === 0 ? waiting : storedFor(agents))

const printed = (r: Run) => [...r.out, ...r.err].join("\n")

const addKey = (
  host: FakeKeyHostOptions,
  options: {
    readonly isTTY?: boolean
    readonly text?: ReadonlyArray<string>
    readonly typed?: ReadonlyArray<string>
    readonly picked?: ReadonlyArray<string>
    readonly confirmed?: ReadonlyArray<boolean>
    readonly stdin?: string
    readonly typedWhileMuted?: boolean
    readonly clipboard?: string
    readonly machine?: ReturnType<typeof keyMachine>
    readonly network?: Parameters<typeof offlineNetwork>[0]
    readonly self?: Layer.Layer<SelfCommand>
    /** Leaves out the `--label work` every other run passes, since add-key needs a label. */
    readonly noLabel?: boolean
  },
  ...named: Array<string>
) =>
  Effect.gen(function* () {
    const args = options.noLabel === true || named.includes("--label") ? named : [...named, "--label", "work"]
    const fake = yield* serveFakeKeyHost(host)
    const keys = scriptedKeys({
      ...(options.isTTY === undefined ? {} : { isTTY: options.isTTY }),
      ...(options.text === undefined ? {} : { text: options.text }),
      ...(options.typed === undefined ? {} : { typed: options.typed }),
      ...(options.picked === undefined ? {} : { picked: options.picked }),
      ...(options.confirmed === undefined ? {} : { confirmed: options.confirmed }),
      ...(options.stdin === undefined ? {} : { stdin: options.stdin }),
      ...(options.typedWhileMuted === undefined ? {} : { typedWhileMuted: options.typedWhileMuted }),
    })
    const clipboard = fakeClipboard(options.clipboard)
    const machine = options.machine ?? keyMachine()
    const r = yield* driven(
      runCli(
        {
          url: fake.url,
          machine: machine.layer,
          keys: keys.layer,
          clipboard: clipboard.layer,
          ...(options.network === undefined ? {} : { network: offlineNetwork(options.network) }),
          ...(options.self === undefined ? {} : { self: options.self }),
        },
        "add-key",
        ...args,
      ),
    )
    return { r, world: fake.world, asked: keys.asked, clipboard: clipboard.state, machine }
  })

describe("scro add-key", () => {
  it.effect("seals the key, sends it, prints the code and waits until the person stores it", () =>
    Effect.gen(function* () {
      const { r, world, asked, clipboard } = yield* addKey(
        { answers: { request_id: "AAECAwQFBgcICQoLDA0ODw", agent_id: "buildbox", asked_at: askedAt }, offerResult: storedSecond(["buildbox"]) },
        { typed: [key], clipboard: `${key}\n` },
        "typesafe",
        "--for",
        "buildbox",
        "--allow",
        "GET,POST api.typesafe.ai/v1/batch/**",
      )
      assert.strictEqual(r.code, 0, printed(r))
      assert.deepStrictEqual(asked, ["typesafe key (hidden, then Enter)"])
      assert.isTrue(clipboard.cleared)
      assert.strictEqual(world.opened, key)
      const offer = world.offer ?? {}
      const code = r.out.find((l) => l.startsWith("Code "))?.slice(5, 14)
      assert.deepStrictEqual(r.out, [
        "Emptied the clipboard.",
        `Sealed for the vault and sent. It answers buildbox's request from ${clockTime(askedAt)}.`,
        `Code ${code ?? ""}. Store it on your phone only if the phone shows the same.`,
        `Waiting for you until ${until}. Ctrl-C stops waiting; the key still waits.`,
        "Stored as typesafe-k3n9x2ab. buildbox gets TYPESAFE_API_KEY at its next scro run.",
      ])
      assert.deepStrictEqual(
        [offer["preset"], offer["label"], offer["folder"], offer["for"], offer["regions"], offer["allow"], offer["drop_deny"]],
        ["typesafe", "work", "", ["buildbox"], [], [{ host: "api.typesafe.ai", methods: ["GET", "POST"], path: "/v1/batch/**" }], []],
      )
      assert.deepStrictEqual(Object.keys(offer).toSorted(), ["allow", "ciphertext", "drop_deny", "enc", "folder", "for", "label", "offer_id", "preset", "regions"])
      assert.strictEqual(fromBase64Url(String(offer["enc"] ?? "")).length, mlkem768X25519EncLength)
      assert.deepStrictEqual(world.calls, [
        "GET /v1/agents",
        "POST /v1/credential-offers/check",
        "GET /v1/seal-key",
        "POST /v1/credential-offers",
        "POST /v1/credential-offers/result",
        "POST /v1/credential-offers/result",
      ])
      assert.notInclude(printed(r), key)
    }).pipe(Effect.scoped),
  )

  it.effect("sends ss-broker's one --host as its region, lowercase, and refuses any other shape before it reads the key", () =>
    Effect.gen(function* () {
      const { r, world } = yield* addKey({ offerResult: storedSecond(["buildbox"]) }, { typed: ["ss_admin_0123456789"] }, "ss-broker", "--host", "Broker-Admin.example.com", "--for", "buildbox")
      assert.strictEqual(r.code, 0, printed(r))
      assert.deepStrictEqual([world.offer?.["preset"], world.offer?.["regions"], world.offer?.["hosts"]], ["ss-broker", ["broker-admin.example.com"], undefined])
      for (const [args, says] of [
        [[], /needs one --host/],
        [["--host", "a.example.com", "--host", "b.example.com"], /needs one --host/],
        [["--host", "https://a.example.com"], /needs one --host/],
        [["--host", "a.example.com:8443"], /needs one --host/],
        [["--host", "192.0.2.1"], /needs one --host/],
        [["--host", "*.example.com"], /needs one --host/],
        [["--host", `${"a".repeat(60)}.`.repeat(4) + "example.com"], /needs one --host/],
        [["--host", "a.example.com", "--region", "us-east-1"], /takes --host, not --region/],
        [["--host", "a.example.com", "--ask", "GET a.example.com/**"], /--ask and --deny go with scro key add custom/],
      ] as const) {
        const bad = yield* addKey({}, { typed: ["k"] }, "ss-broker", ...args)
        assert.strictEqual(bad.r.code, 1, args.join(" "))
        assert.match(bad.r.err.join("\n"), says)
        assert.deepStrictEqual([bad.asked, bad.world.calls], [[], []])
      }
    }).pipe(Effect.scoped),
  )

  it.effect("asks cloudflare-r2's two parts, joins them and sends its one --account as its region; refuses any other shape before it reads the key", () =>
    Effect.gen(function* () {
      const accountId = "0a".repeat(16)
      const { r, world, asked } = yield* addKey({ offerResult: storedSecond(["buildbox"]) }, { typed: ["1b".repeat(16), "2c".repeat(32)] }, "cloudflare-r2", "--account", accountId, "--for", "buildbox")
      assert.strictEqual(r.code, 0, printed(r))
      assert.deepStrictEqual(asked, ["R2 access key ID (hidden, then Enter)", "R2 secret access key (hidden, then Enter)"])
      assert.strictEqual(world.opened, `${"1b".repeat(16)}:${"2c".repeat(32)}`)
      assert.deepStrictEqual([world.offer?.["preset"], world.offer?.["regions"]], ["cloudflare-r2", [accountId]])
      for (const [args, says] of [
        [["cloudflare-r2"], /needs one --account/],
        [["cloudflare-r2", "--account", accountId, "--account", "1b".repeat(16)], /needs one --account/],
        [["cloudflare-r2", "--account", accountId.toUpperCase()], /needs one --account/],
        [["cloudflare-r2", "--account", accountId, "--region", "auto"], /takes --account, not --region/],
        [["cloudflare", "--account", accountId], /--account goes with scro key add cloudflare-r2/],
      ] as const) {
        const bad = yield* addKey({}, { typed: ["k"] }, ...args)
        assert.strictEqual(bad.r.code, 1, args.join(" "))
        assert.match(bad.r.err.join("\n"), says)
        assert.deepStrictEqual([bad.asked, bad.world.calls], [[], []])
      }
    }).pipe(Effect.scoped),
  )

  it.effect("asks aws's two parts and joins them; with this machine among the agents, it rewrites its env file", () =>
    Effect.gen(function* () {
      const lines = [...githubLines, "export AWS_ACCESS_KEY_ID=scro-aws-k3n9x2ab", "export AWS_SECRET_ACCESS_KEY=scro-aws-k3n9x2ab"]
      const machine = keyMachine({ agent: "laptop" })
      const { r, world, asked, clipboard } = yield* addKey(
        { offerResult: () => storedFor(["buildbox", "laptop"], ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"]), setupLines: lines },
        { typed: ["AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"], clipboard: "something else", machine },
        "aws",
        "--for",
        "buildbox",
        "--for",
        "laptop",
        "--region",
        "us-east-1",
      )
      assert.strictEqual(r.code, 0, printed(r))
      assert.deepStrictEqual(asked, ["AWS access key ID (hidden, then Enter)", "AWS secret access key (hidden, then Enter)"])
      assert.isFalse(clipboard.cleared)
      assert.strictEqual(world.opened, "AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
      assert.deepStrictEqual(world.offer?.["regions"], ["us-east-1"])
      assert.strictEqual(
        r.out.at(-1),
        "Stored as typesafe-k3n9x2ab. buildbox and laptop get AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY at their next scro run. This machine's env file now sets AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY.",
      )
      assert.include(readFileSync(machine.envFile, "utf8"), "export AWS_SECRET_ACCESS_KEY=scro-aws-k3n9x2ab\n")
    }).pipe(Effect.scoped),
  )

  it.effect("under the proxy of an agent whose token is in env.<machine name>, checks and rewrites that file, never ~/.config/scro/env (C426)", () =>
    Effect.gen(function* () {
      const machine = keyMachine({ agent: "laptop", env: { HTTPS_PROXY: proxyLine("provision").replace("export HTTPS_PROXY=", "") } })
      const provision = join(machine.home, ".config", "scro", "env.provision")
      writeFileSync(provision, `${proxyLine("provision")}\n`, { mode: 0o600 })
      const before = readFileSync(machine.envFile, "utf8")
      const lines = [...githubLines, "export TYPESAFE_API_KEY=scro-typesafe-k3n9x2ab"]
      const { r } = yield* addKey({ offerResult: () => storedFor(["provision"]), setupLines: lines }, { typed: [key], machine }, "typesafe", "--for", "provision")
      assert.strictEqual(r.code, 0, printed(r))
      assert.strictEqual(r.out.at(-1), "Stored as typesafe-k3n9x2ab. provision gets TYPESAFE_API_KEY at its next scro run. This machine's env file now sets TYPESAFE_API_KEY.")
      assert.strictEqual(readFileSync(provision, "utf8"), envFileText(proxyLine("provision"), [...lines]))
      assert.strictEqual(readFileSync(machine.envFile, "utf8"), before)
    }).pipe(Effect.scoped),
  )

  it.effect("reads one line with --stdin; with no agent, says so", () =>
    Effect.gen(function* () {
      const { r, world } = yield* addKey({ offerResult: () => storedFor([], []) }, { stdin: `${key}  ` }, "typesafe", "--stdin")
      assert.strictEqual(r.code, 0, printed(r))
      assert.strictEqual(world.opened, key)
      assert.strictEqual(r.out.at(-1), "Stored as typesafe-k3n9x2ab. No machine uses it yet.")
    }).pipe(Effect.scoped),
  )

  it.effect("sends a Fly.io token as its macaroons, without the FlyV1 scheme word fly tokens create prints", () =>
    Effect.gen(function* () {
      const macaroons = "fm2_lJPECAAAAAAAAMeHxBA,fm2_lJPETnDoqH2bEfZ"
      const { r, world } = yield* addKey({ offerResult: () => storedFor([], []) }, { stdin: `FlyV1 ${macaroons}` }, "fly", "--stdin")
      assert.strictEqual(r.code, 0, printed(r))
      assert.strictEqual(world.opened, macaroons)
    }).pipe(Effect.scoped),
  )

  it.effect("waits while the vault is locked and sends once it is unlocked", () =>
    Effect.gen(function* () {
      const { r, world } = yield* addKey({ send: (n) => (n < 2 ? locked : undefined), offerResult: () => storedFor(["buildbox"]) }, { typed: [key] }, "typesafe")
      assert.strictEqual(r.code, 0, printed(r))
      assert.strictEqual(r.out[0], `The vault is locked. Unlock it on your phone by ${clockTime(10 * 60_000)}; scro key add goes on then.`)
      assert.deepStrictEqual(world.calls.slice(0, 4), ["GET /v1/seal-key", "GET /v1/seal-key", "GET /v1/seal-key", "POST /v1/credential-offers"])
    }).pipe(Effect.scoped),
  )

  it.effect("sends nothing when the vault stays locked for 10 min", () =>
    Effect.gen(function* () {
      const { r, world } = yield* addKey({ send: () => locked }, { typed: [key] }, "typesafe")
      assert.strictEqual(r.code, 1)
      assert.strictEqual(r.out.at(-1), "Not sent: the vault stayed locked. Unlock it, then run scro key add typesafe again.")
      assert.strictEqual(world.offer, undefined)
      assert.isAtMost(world.calls.length, 301)
    }).pipe(Effect.scoped),
  )

  it.effect("says when the offer closed: dismissed, locked, or 10 min passed", () =>
    Effect.gen(function* () {
      const gone = yield* addKey({ offerResult: () => closed }, { typed: [key] }, "typesafe")
      assert.deepStrictEqual([gone.r.code, gone.r.out.at(-1)], [1, "Not stored: the key no longer waits on the vault page. Run scro key add typesafe again."])
      const lockedAfter = yield* addKey({ offerResult: () => locked }, { typed: [key] }, "typesafe")
      assert.deepStrictEqual([lockedAfter.r.code, lockedAfter.r.out.at(-1)], [1, "Not stored: the vault locked. Unlock it, then run scro key add typesafe again."])
      const late = yield* addKey({ offerResult: (n) => (n < 299 ? waiting : closed) }, { typed: [key] }, "typesafe")
      assert.deepStrictEqual([late.r.code, late.r.out.at(-1)], [1, `Not stored by ${until}. Run scro key add typesafe again.`])
    }).pipe(Effect.scoped),
  )

  it.effect("prints one line when Ctrl-C stops the wait", () =>
    Effect.gen(function* () {
      const fake = yield* serveFakeKeyHost({})
      const keys = scriptedKeys({ typed: [key] })
      const fiber = yield* Effect.forkChild(driven(runCli({ url: fake.url, machine: keyMachine().layer, keys: keys.layer }, "add-key", "typesafe", "--label", "work")))
      while (fake.world.calls.filter((c) => c === "POST /v1/credential-offers/result").length < 2) {
        yield* Effect.promise(() => new Promise((resolve) => setTimeout(resolve, 5)))
      }
      yield* Fiber.interrupt(fiber)
      const out = (yield* TestConsole.logLines).map(String)
      assert.strictEqual(out.at(-1), `Stopped waiting. The key still waits on the vault page until ${until}.`)
      assert.deepStrictEqual(yield* TestConsole.errorLines, [])
    }).pipe(Effect.scoped),
  )

  it.effect("refuses an offer whose code is not the seal's", () =>
    Effect.gen(function* () {
      const { r, world } = yield* addKey({ code: "0000 0000" }, { typed: [key] }, "typesafe")
      assert.strictEqual(r.code, 1)
      assert.match(r.err.join("\n"), /^scro key add: the proxy process gives this key the code 0000 0000, but the key it sealed gives \d{4} \d{4}\. Do not store it/)
      assert.notInclude(r.out.join("\n"), "Store it on your phone")
      assert.notInclude(world.calls, "POST /v1/credential-offers/result")
    }).pipe(Effect.scoped),
  )

  it.effect("refuses a preset it does not know before it reads a key", () =>
    Effect.gen(function* () {
      const { r, world, asked } = yield* addKey({}, { typed: [key] }, "typesafee")
      assert.notStrictEqual(r.code, 0)
      assert.match(r.err.join("\n"), /Invalid value for argument <preset>: "typesafee"\. Expected: "agent37" \| "anthropic" \|.* \| "custom"/)
      assert.deepStrictEqual([asked, world.calls], [[], []])
    }).pipe(Effect.scoped),
  )

  it.effect("needs an env file, a terminal or --stdin, and rules it can read; and sends nothing without them", () =>
    Effect.gen(function* () {
      const noToken = yield* addKey({}, { typed: [key], machine: keyMachine({ envFile: false, loaded: false }) }, "typesafe")
      assert.deepStrictEqual([noToken.r.code, noToken.r.err, noToken.world.calls], [1, [noTokenText], []])
      const noTerminal = yield* addKey({}, {}, "typesafe")
      assert.deepStrictEqual([noTerminal.r.code, noTerminal.r.err, noTerminal.world.calls], [1, ["scro key add reads the key at a terminal. Run it there, or pass --stdin."], []])
      const quit = yield* addKey({}, { typed: [] }, "typesafe")
      assert.deepStrictEqual([quit.r.code, quit.r.err, quit.world.calls], [1, ["scro key add stopped: nothing was sent."], []])
      const empty = yield* addKey({}, { stdin: "" }, "typesafe", "--stdin")
      assert.deepStrictEqual([empty.r.code, empty.r.err, empty.world.calls], [1, ["scro key add read no key, so it sent nothing."], []])
      const badRule = yield* addKey({}, { typed: [key] }, "typesafe", "--allow", "api.typesafe.ai/v1")
      assert.strictEqual(badRule.r.code, 1)
      assert.match(badRule.r.err.join("\n"), /^scro: --allow takes a rule as the vault page writes one, METHODS host\/path/)
      assert.deepStrictEqual(badRule.world.calls, [])
    }).pipe(Effect.scoped),
  )

  it.effect("needs a label, and sends nothing without one", () =>
    Effect.gen(function* () {
      const none = yield* addKey({}, { typed: [key], noLabel: true }, "typesafe")
      assert.strictEqual(none.r.code, 1)
      assert.match(printed(none.r), /--label/)
      assert.deepStrictEqual([none.asked, none.world.calls], [[], []])
      const blank = yield* addKey({}, { typed: [key] }, "typesafe", "--label", "  ")
      assert.deepStrictEqual([blank.r.code, blank.r.err, blank.world.calls], [
        1,
        ["scro: --label is empty: name the key, such as --label work, so the vault page tells it apart from other keys of its service"],
        [],
      ])
    }).pipe(Effect.scoped),
  )

  describe("a preset's key under its own placeholder names", () => {
    it.effect("checks the names with the agent host before it reads the key, then sends them with it", () =>
      Effect.gen(function* () {
        const stored: Answer = { status: 200, body: { state: "stored", credential_id: "gemini-k3n9x2ab", agents: ["buildbox"], env: ["EAP_GOOGLE_API_KEY"] } }
        const { r, world, asked } = yield* addKey({ offerResult: () => stored }, { typed: ["AIza_0123456789"] }, "gemini", "--env", "EAP_GOOGLE_API_KEY", "--for", "buildbox")
        assert.strictEqual(r.code, 0, printed(r))
        assert.strictEqual(r.out[0], "Checking the names with scro. Wait for the key prompt.")
        assert.deepStrictEqual(asked, ["gemini key (hidden, then Enter)"])
        assert.deepStrictEqual(world.check, { preset: "gemini", allow: [], env: ["EAP_GOOGLE_API_KEY"], for: ["buildbox"] })
        assert.deepStrictEqual([world.offer?.["preset"], world.offer?.["env"], world.offer?.["hosts"]], ["gemini", ["EAP_GOOGLE_API_KEY"], undefined])
        assert.deepStrictEqual(world.calls.slice(0, 4), ["GET /v1/agents", "POST /v1/credential-offers/check", "GET /v1/seal-key", "POST /v1/credential-offers"])
        assert.include(r.out, "Stored as gemini-k3n9x2ab. buildbox gets EAP_GOOGLE_API_KEY at its next scro run.")
      }).pipe(Effect.scoped),
    )

    it.effect("says why the agent host refuses the names, or that it is too old for them, and reads no key", () =>
      Effect.gen(function* () {
        const refused: Answer = { status: 400, body: { error: "bad_request", message: "scro: these placeholder names are refused: env: no placeholder takes PATH: with any value it can turn a TLS check off" } }
        const bad = yield* addKey({ check: refused }, { typed: ["AIza_0123456789"] }, "gemini", "--env", "PATH")
        assert.deepStrictEqual([bad.r.code, bad.asked, bad.world.calls], [1, [], ["POST /v1/credential-offers/check"]])
        assert.match(bad.r.err.join("\n"), /^scro key add: these placeholder names are refused: env: no placeholder takes PATH/)
        const older: Answer = { status: 400, body: { error: "bad_request", message: "scro: the body must be strict JSON with exactly this route's members (docs/design/key-onboarding.md §4)" } }
        const old = yield* addKey({ check: older }, { typed: ["AIza_0123456789"] }, "gemini", "--env", "EAP_GOOGLE_API_KEY")
        assert.deepStrictEqual([old.r.code, old.asked], [1, []])
        assert.match(old.r.err.join("\n"), /takes no --env on a preset's key yet/)
      }).pipe(Effect.scoped),
    )
  })

  describe("custom: a key for a service with no preset (C297)", () => {
    const custom = [
      "custom",
      "--host",
      "team.example.com",
      "--allow",
      "GET team.example.com/api/**",
      "--inject",
      "bearer",
      "--env",
      "TEAM_API_KEY",
      "--for",
      "buildbox",
    ]
    const members = {
      allow: [{ host: "team.example.com", methods: ["GET"], path: "/api/**" }],
      hosts: ["team.example.com"],
      inject: [{ host: "team.example.com", scheme: "bearer" }],
      env: ["TEAM_API_KEY"],
    }

    it.effect("checks its hosts, rules, injection and names with the agent host before it reads the key, then sends them with it", () =>
      Effect.gen(function* () {
        const stored: Answer = { status: 200, body: { state: "stored", credential_id: "custom-k3n9x2ab", agents: ["buildbox"], env: ["TEAM_API_KEY"] } }
        const { r, world, asked } = yield* addKey({ offerResult: () => stored }, { typed: ["pw_0123456789"] }, ...custom)
        assert.strictEqual(r.code, 0, printed(r))
        assert.deepStrictEqual(asked, ["Key for team.example.com (hidden, then Enter)"])
        assert.deepStrictEqual(world.check, { ...members, for: ["buildbox"] })
        const offer = world.offer ?? {}
        assert.deepStrictEqual(
          [offer["preset"], offer["hosts"], offer["allow"], offer["inject"], offer["env"], offer["deny"], offer["regions"], offer["drop_deny"]],
          ["custom", members.hosts, members.allow, members.inject, members.env, undefined, [], []],
        )
        assert.strictEqual(world.opened, "pw_0123456789")
        assert.deepStrictEqual(world.calls.slice(0, 4), ["GET /v1/agents", "POST /v1/credential-offers/check", "GET /v1/seal-key", "POST /v1/credential-offers"])
        assert.include(r.out, "Stored as custom-k3n9x2ab. buildbox gets TEAM_API_KEY at its next scro run.")
        assert.strictEqual(r.out[0], "Checking the hosts and rules with scro. Wait for the key prompt.")
        assert.notInclude(printed(r), "Dropped what you typed")
      }).pipe(Effect.scoped),
    )

    it.effect("says it dropped what the person typed while it checked, before the key prompt", () =>
      Effect.gen(function* () {
        const stored: Answer = { status: 200, body: { state: "stored", credential_id: "custom-k3n9x2ab", agents: ["buildbox"], env: ["TEAM_API_KEY"] } }
        const { r } = yield* addKey({ offerResult: () => stored }, { typed: ["pw_0123456789"], typedWhileMuted: true }, ...custom)
        assert.strictEqual(r.code, 0, printed(r))
        assert.deepStrictEqual(r.out.slice(0, 2), [
          "Checking the hosts and rules with scro. Wait for the key prompt.",
          "Dropped what you typed while scro checked. Paste the key at the prompt.",
        ])
      }).pipe(Effect.scoped),
    )

    it.effect("says why the agent host refuses it, and reads no key", () =>
      Effect.gen(function* () {
        const refused: Answer = {
          status: 400,
          body: { error: "bad_request", message: "scro: this custom key is refused: host api.github.com is a host of a preset with gate github: store its key from that preset" },
        }
        const { r, world, asked } = yield* addKey({ check: refused }, { typed: ["pw_0123456789"] }, ...custom)
        assert.deepStrictEqual([r.code, r.err, asked, world.calls], [
          1,
          ["scro key add: this custom key is refused: host api.github.com is a host of a preset with gate github: store its key from that preset. Nothing was read or sent."],
          [],
          ["GET /v1/agents", "POST /v1/credential-offers/check"],
        ])
        const old = yield* addKey({ check: { status: 404, body: { error: "not_found", message: "scro: no such route" } } }, { typed: ["pw_0123456789"] }, ...custom)
        assert.deepStrictEqual([old.r.code, old.asked], [1, []])
        assert.match(old.r.err.join("\n"), /takes no custom keys yet/)
      }).pipe(Effect.scoped),
    )

    it.effect("reads --inject as the vault page writes injections, and refuses flags that do not go with it", () =>
      Effect.gen(function* () {
        const named = yield* addKey({}, { typed: [] }, "custom", "--host", "a.example.com", "--host", "b.example.com", "--host", "c.example.com", "--allow", "GET a.example.com/**",
          "--allow", "GET b.example.com/**", "--allow", "POST c.example.com/**", "--inject", "a.example.com header x-api-key", "--inject", "b.example.com: bearer", "--inject", "c.example.com key")
        assert.deepStrictEqual(named.world.check?.["inject"], [
          { host: "a.example.com", scheme: "header", name: "x-api-key" },
          { host: "b.example.com", scheme: "bearer" },
          { host: "c.example.com", scheme: "key" },
        ])
        for (const [args, says] of [
          [["custom", "--host", "a.example.com", "--allow", "GET a.example.com/**"], /needs --host, --allow or --ask, and --inject/],
          [["custom", "--host", "a.example.com", "--allow", "GET a.example.com/**", "--inject", "sigv4"], /--inject takes host scheme \[name\]/],
          [["custom", "--host", "a.example.com", "--allow", "GET a.example.com/**", "--inject", "bearer", "--region", "us-east-1"], /takes no --region or --drop-deny/],
          [["typesafe", "--host", "api.typesafe.ai"], /--host, --inject, --field, --ask and --deny go with scro key add custom/],
          [["typesafe", "--ask", "DELETE api.typesafe.ai/v1/**"], /--host, --inject, --field, --ask and --deny go with scro key add custom/],
          [["custom", "--host", "a.example.com", "--allow", "GET a.example.com/**", "--ask", "not-a-rule", "--inject", "bearer"], /--ask takes a rule/],
          [["custom", "--host", "a.example.com", "--allow", "GET a.example.com/v1/a**", "--inject", "bearer"], /--allow: "\*\*" must be a whole segment/],
          [["custom", "--host", "a.example.com", "--allow", "GET a.example.com/**", "--deny", "GET a.example.com/a*%2fb", "--inject", "bearer"], /--deny: path contains a forbidden character/],
          [["custom", "--host", "a.example.com", "--allow", "GET a.example.com/**", "--ask", "* GET a.example.com/v1/**", "--inject", "bearer"], /--ask takes a rule/],
          [["custom", "--host", "a.example.com", "--allow", "GET a.example.com/**", "--ask", "123 a.example.com/v1/**", "--inject", "bearer"], /--ask takes a rule/],
        ] as const) {
          const bad = yield* addKey({}, { typed: ["k"] }, ...args)
          assert.strictEqual(bad.r.code, 1)
          assert.match(bad.r.err.join("\n"), says)
          assert.deepStrictEqual(bad.world.calls, [])
        }
      }).pipe(Effect.scoped),
    )

    const withFields = [
      "custom", "--host", "api.example.com", "--host", "b.example.com", "--allow", "GET api.example.com/**", "--allow", "GET b.example.com/**",
      "--field", "client_id identifier acct-1 env=EXAMPLE_CLIENT_ID", "--field", "api_key secret env=EXAMPLE_API_KEY", "--field", "app_key secret",
      "--inject", "api.example.com header X-Client-Id <- client_id", "--inject", "api.example.com header Authorization <- Key {api_key}",
      "--inject", "api.example.com query appkey <- app_key", "--inject", "b.example.com basic client_id:api_key",
    ]

    it.effect("asks for each secret field at its own prompt and seals them as one secret, with a host's placements together", () =>
      Effect.gen(function* () {
        const stored: Answer = { status: 200, body: { state: "stored", credential_id: "custom-k3n9x2ab", agents: [], env: [] } }
        const { r, world, asked, clipboard } = yield* addKey({ offerResult: () => stored }, { typed: ["first-value", "second-value"], clipboard: "second-value" }, ...withFields)
        assert.strictEqual(r.code, 0, printed(r))
        assert.deepStrictEqual(asked, ["api_key (hidden, then Enter)", "app_key (hidden, then Enter)"])
        assert.strictEqual(world.opened, '{"api_key":"first-value","app_key":"second-value"}')
        assert.isTrue(clipboard.cleared)
        const members = {
          fields: [
            { name: "client_id", kind: "identifier", value: "acct-1", env: "EXAMPLE_CLIENT_ID" },
            { name: "api_key", kind: "secret", env: "EXAMPLE_API_KEY" },
            { name: "app_key", kind: "secret" },
          ],
          env: ["EXAMPLE_API_KEY", "EXAMPLE_CLIENT_ID"],
          inject: [
            {
              host: "api.example.com",
              scheme: "fields",
              place: [
                { in: "header", name: "X-Client-Id", value: "{client_id}" },
                { in: "header", name: "Authorization", value: "Key {api_key}" },
                { in: "query", name: "appkey", value: "{app_key}" },
              ],
            },
            { host: "b.example.com", scheme: "fields", place: [{ in: "basic", value: "{client_id}:{api_key}" }] },
          ],
        }
        for (const sent of [world.check, world.offer]) {
          assert.deepStrictEqual({ fields: sent?.["fields"], env: sent?.["env"], inject: sent?.["inject"] }, members)
        }
        assert.notInclude(printed(r), "first-value")
        assert.notInclude(JSON.stringify(world.offer), "first-value")
      }).pipe(Effect.scoped),
    )

    it.effect("reads one line of --stdin for each secret field, and never repeats a secret written into --field", () =>
      Effect.gen(function* () {
        const stored: Answer = { status: 200, body: { state: "stored", credential_id: "custom-k3n9x2ab", agents: [], env: [] } }
        const piped = yield* addKey({ offerResult: () => stored }, { stdin: "first-value\nsecond-value\n" }, ...withFields, "--stdin")
        assert.deepStrictEqual([piped.r.code, piped.world.opened], [0, '{"api_key":"first-value","app_key":"second-value"}'])
        const base = ["custom", "--host", "a.example.com", "--allow", "GET a.example.com/**", "--inject", "header X-Key <- api_key"]
        for (const [args, says] of [
          [["--field", "api_key secret pw_0123456789"], /leave its value out/],
          [["--field", "api_key pw_0123456789"], /--field takes "app_key secret"/],
          [["--field", "pw-0123456789"], /--field starts with a name/],
          [["--field", "api_key secret", "--env", "EXAMPLE_API_KEY"], /--env does not go with --field/],
        ] as const) {
          const bad = yield* addKey({}, { typed: ["k"] }, ...base, ...args)
          assert.deepStrictEqual([bad.r.code, bad.world.calls], [1, []])
          assert.match(bad.r.err.join("\n"), says)
          assert.notMatch(printed(bad.r), /0123456789/)
        }
      }).pipe(Effect.scoped),
    )

    it.effect("forwards repeatable --ask rules with allow and deny into checkOffer and the sealed offer payload (#167)", () =>
      Effect.gen(function* () {
        const stored: Answer = { status: 200, body: { state: "stored", credential_id: "custom-ask12345", agents: ["buildbox"], env: ["TEAM_API_KEY"] } }
        const { r, world } = yield* addKey(
          { offerResult: () => stored },
          { typed: ["pw_0123456789"] },
          "custom",
          "--host",
          "team.example.com",
          "--allow",
          "GET team.example.com/api/**",
          "--ask",
          "POST,PUT team.example.com/api/devices/*",
          "--ask",
          "DELETE team.example.com/api/devices/*",
          "--deny",
          "* team.example.com/api/admin/**",
          "--inject",
          "bearer",
          "--env",
          "TEAM_API_KEY",
          "--for",
          "buildbox",
        )
        assert.strictEqual(r.code, 0, printed(r))
        const expectedAsk = [
          { host: "team.example.com", methods: ["POST", "PUT"], path: "/api/devices/*" },
          { host: "team.example.com", methods: ["DELETE"], path: "/api/devices/*" },
        ]
        const expectedDeny = [{ host: "team.example.com", methods: ["*"], path: "/api/admin/**" }]
        assert.deepStrictEqual(world.check?.["ask"], expectedAsk)
        assert.deepStrictEqual(world.check?.["deny"], expectedDeny)
        assert.deepStrictEqual(world.offer?.["ask"], expectedAsk)
        assert.deepStrictEqual(world.offer?.["deny"], expectedDeny)

        // Ask-only custom credential (no --allow) is also accepted locally and sent with allow: [] and ask: [...].
        const askOnly = yield* addKey(
          { offerResult: () => stored },
          { typed: ["pw_9876543210"] },
          "custom",
          "--host",
          "team.example.com",
          "--ask",
          "DELETE team.example.com/api/**",
          "--inject",
          "bearer",
          "--for",
          "buildbox",
        )
        assert.strictEqual(askOnly.r.code, 0, printed(askOnly.r))
        assert.deepStrictEqual(askOnly.world.check?.["allow"], [])
        assert.deepStrictEqual(askOnly.world.check?.["ask"], [{ host: "team.example.com", methods: ["DELETE"], path: "/api/**" }])
        assert.deepStrictEqual(askOnly.world.offer?.["ask"], [{ host: "team.example.com", methods: ["DELETE"], path: "/api/**" }])

        // Older proxy that rejects strict body with --ask gives a clear upgrade message before reading any key.
        const older: Answer = { status: 400, body: { error: "bad_request", message: "scro: the body must be strict JSON with exactly this route's members (docs/design/key-onboarding.md §4)" } }
        const old = yield* addKey(
          { check: older },
          { typed: ["pw_0123456789"] },
          "custom",
          "--host",
          "team.example.com",
          "--allow",
          "GET team.example.com/api/**",
          "--ask",
          "DELETE team.example.com/api/**",
          "--inject",
          "bearer",
        )
        assert.deepStrictEqual([old.r.code, old.asked], [1, []])
        assert.match(old.r.err.join("\n"), /takes no --ask on custom keys yet/)
      }).pipe(Effect.scoped),
    )
  })

  describe("gcp: a Google root from FILE", () => {
    const user = {
      client_id: "764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com",
      client_secret: "d-FL95Q19q7MQmFpd7hHD0Ty",
      refresh_token: "1//0realRefreshTokenAAAAAAAAAAAAAAAAAAAAAAAA",
      type: "authorized_user",
      universe_domain: "googleapis.com",
    }
    const userFile = `${JSON.stringify(user, null, 2)}\n`
    const serviceAccount = () => ({
      type: "service_account",
      project_id: "cassettes",
      private_key_id: "0123456789abcdef",
      private_key: generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      client_email: "recorder@cassettes.iam.gserviceaccount.com",
      client_id: "1234567890",
      token_uri: "https://oauth2.googleapis.com/token",
    })
    const storedGcp: Answer = { status: 200, body: { state: "stored", credential_id: "gcp-k3n9x2ab", agents: ["buildbox"], env: ["GOOGLE_OAUTH_ACCESS_TOKEN"] } }

    it.effect("reads the file, shows its kind and client id, and sends it with its locations as regions", () =>
      Effect.gen(function* () {
        const machine = keyMachine()
        writeFileSync(join(machine.home, "adc.json"), userFile)
        const { r, world, asked } = yield* addKey(
          { offerResult: () => storedGcp },
          { clipboard: userFile, machine },
          "gcp",
          "adc.json",
          "--for",
          "buildbox",
          "--location",
          "us-central1",
          "--location",
          "eu",
        )
        assert.strictEqual(r.code, 0, printed(r))
        assert.deepStrictEqual(asked, [])
        assert.strictEqual(r.out[0], `Google root: authorized_user, client id ${user.client_id}.`)
        assert.strictEqual(r.out[1], "Emptied the clipboard.")
        assert.strictEqual(world.opened, userFile)
        const offer = world.offer ?? {}
        assert.deepStrictEqual([offer["preset"], offer["regions"], offer["google_root"]], ["gcp", ["us-central1", "eu"], { type: "authorized_user", client_id: user.client_id }])
        assert.deepStrictEqual(r.out.slice(-2), [
          "Stored as gcp-k3n9x2ab. buildbox gets GOOGLE_OAUTH_ACCESS_TOKEN at its next scro run.",
          "Remove ~/adc.json on any machine (rm ~/adc.json), then run scro setup gcloud once on each machine.",
        ])
        assert.isTrue(existsSync(join(machine.home, "adc.json")))
        const all = printed(r)
        for (const secret of [user.client_secret, user.refresh_token]) assert.notInclude(all, secret)
      }).pipe(Effect.scoped),
    )

    it.effect("offers to remove the local ADC file after storing", () =>
      Effect.gen(function* () {
        const machine = keyMachine()
        const adc = join(machine.home, "adc.json")
        writeFileSync(adc, userFile)
        const removed = yield* addKey({ offerResult: () => storedGcp }, { confirmed: [true], machine }, "gcp", "adc.json", "--for", "buildbox")
        assert.strictEqual(removed.r.code, 0, printed(removed.r))
        assert.deepStrictEqual(removed.asked, ["Remove ~/adc.json from this machine now?"])
        assert.isFalse(existsSync(adc))
        assert.deepStrictEqual(removed.r.out.slice(-2), [
          "Removed ~/adc.json.",
          "Then run scro setup gcloud once on each machine.",
        ])

        writeFileSync(adc, userFile)
        const kept = yield* addKey({ offerResult: () => storedGcp }, { confirmed: [false], machine }, "gcp", "adc.json", "--for", "buildbox")
        assert.strictEqual(kept.r.code, 0, printed(kept.r))
        assert.isTrue(existsSync(adc))
        assert.strictEqual(
          kept.r.out.at(-1),
          "Remove ~/adc.json on any machine (rm ~/adc.json), then run scro setup gcloud once on each machine.",
        )
      }).pipe(Effect.scoped),
    )

    it.effect("reads a service account key from stdin with -", () =>
      Effect.gen(function* () {
        const key = serviceAccount()
        const text = JSON.stringify(key)
        const { r, world } = yield* addKey({ offerResult: () => storedGcp }, { stdin: text }, "gcp", "-", "--for", "buildbox")
        assert.strictEqual(r.code, 0, printed(r))
        assert.strictEqual(r.out[0], `Google root: service_account, client email ${key.client_email}.`)
        assert.strictEqual(world.opened, text)
        assert.deepStrictEqual([world.offer?.["regions"], world.offer?.["google_root"]], [[], { type: "service_account", client_email: key.client_email }])
        assert.notInclude(printed(r), "PRIVATE KEY")
      }).pipe(Effect.scoped),
    )

    it.effect("reads a google-search-console service account key without suggesting scro setup gcloud", () =>
      Effect.gen(function* () {
        const key = serviceAccount()
        const text = JSON.stringify(key)
        const storedGsc = {
          status: 200,
          body: { state: "stored", credential_id: "google-search-console-k3n9x2ab", agents: ["buildbox"], env: ["GOOGLE_SEARCH_CONSOLE_ACCESS_TOKEN"] },
        }
        const { r, world } = yield* addKey({ offerResult: () => storedGsc }, { stdin: text }, "google-search-console", "-", "--for", "buildbox")
        assert.strictEqual(r.code, 0, printed(r))
        assert.strictEqual(world.opened, text)
        assert.deepStrictEqual(
          [world.offer?.["preset"], world.offer?.["regions"], world.offer?.["google_root"]],
          ["google-search-console", [], { type: "service_account", client_email: key.client_email }],
        )
        assert.notInclude(printed(r), "scro setup gcloud")
        const badLoc = yield* addKey({}, { stdin: text }, "google-search-console", "-", "--location", "us-central1")
        assert.strictEqual(badLoc.r.code, 1)
        assert.include(badLoc.r.err.join("\n"), "not --location")
      }).pipe(Effect.scoped),
    )

    it.effect("refuses a file that is no Google root scro takes, naming the member, and sends nothing", () =>
      Effect.gen(function* () {
        const { private_key: _key, ...noKey } = serviceAccount()
        for (const [file, says] of [
          [{ type: "external_account", audience: "x" }, `type "external_account"; scro takes authorized_user or service_account`],
          [{ ...user, client_secret: undefined }, "no client_secret"],
          [{ ...user, refresh_token: 7 }, "refresh_token is not a string"],
          [{ ...user, token_uri: "https://evil.example.com/token" }, "token_uri is not https://oauth2.googleapis.com/token"],
          [{ ...user, universe_domain: "example.com" }, "universe_domain is not googleapis.com"],
          [noKey, "no private_key"],
          [{ ...serviceAccount(), private_key: "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n" }, "private_key is not one PKCS #8 PEM block"],
        ] as const) {
          const bad = yield* addKey({}, { stdin: JSON.stringify(file) }, "gcp", "-")
          assert.deepStrictEqual([bad.r.code, bad.r.err, bad.world.calls], [1, [`scro key add: stdin is not a Google root scro takes: ${says}. Nothing was sent.`], []])
        }
        const big = yield* addKey({}, { stdin: JSON.stringify({ ...user, pad: "x".repeat(9000) }) }, "gcp", "-")
        assert.deepStrictEqual([big.r.code, big.r.err], [1, ["scro key add: stdin is not a Google root scro takes: a root is 1 to 8192 bytes. Nothing was sent."]])
        const missing = yield* addKey({}, {}, "gcp", "nowhere.json")
        assert.deepStrictEqual([missing.r.code, missing.r.err, missing.world.calls], [1, ["scro key add: nowhere.json is no file it can read. Nothing was sent."], []])
      }).pipe(Effect.scoped),
    )

    it.effect("needs FILE for gcp, takes --location only for gcp, and checks each location", () =>
      Effect.gen(function* () {
        for (const [args, says] of [
          [["gcp"], /scro key add gcp needs FILE/],
          [["gcp", "-", "--region", "us-east-1"], /takes --location, not --region/],
          [["gcp", "-", "--stdin"], /takes --location, not --region, and FILE -, not --stdin/],
          [["gcp", "-", "--location", "global"], /--location takes a Vertex AI location/],
          [["typesafe", "key.json"], /FILE goes with scro key add gcp, google-search-console or azure, and --location with gcp/],
          [["aws", "--region", "us-east-1", "--location", "us-central1"], /FILE goes with scro key add gcp, google-search-console or azure, and --location with gcp/],
        ] as const) {
          const bad = yield* addKey({}, { stdin: userFile }, ...args)
          assert.strictEqual(bad.r.code, 1)
          assert.match(bad.r.err.join("\n"), says)
          assert.deepStrictEqual(bad.world.calls, [])
        }
      }).pipe(Effect.scoped),
    )
  })

  describe("unknown --for machine name", () => {
    it.effect("prompts with a pick list at a terminal before reading the key and sends the picked agent", () =>
      Effect.gen(function* () {
        const { r, world, asked } = yield* addKey(
          { agents: ["buildbox", "laptop"], offerResult: () => storedFor(["buildbox"]) },
          { picked: ["buildbox"], typed: [key] },
          "typesafe",
          "--for",
          "buildbx",
        )
        assert.strictEqual(r.code, 0, printed(r))
        assert.deepStrictEqual(asked, [
          "Unknown machine name buildbx. Pick a known machine (type to narrow)",
          "typesafe key (hidden, then Enter)",
        ])
        assert.deepStrictEqual(world.offer?.["for"], ["buildbox"])
      }).pipe(Effect.scoped),
    )

    it.effect("drops an unknown --for id when the person chooses Skip", () =>
      Effect.gen(function* () {
        const { r, world } = yield* addKey(
          { agents: ["buildbox", "laptop"], offerResult: () => storedFor([], []) },
          { picked: [""], typed: [key] },
          "typesafe",
          "--for",
          "typo-agent",
        )
        assert.strictEqual(r.code, 0, printed(r))
        assert.deepStrictEqual(world.offer?.["for"], [])
      }).pipe(Effect.scoped),
    )

    it.effect("refuses an unknown --for id on --stdin or without a terminal, listing known agents before reading the key", () =>
      Effect.gen(function* () {
        const piped = yield* addKey(
          { agents: ["buildbox", "laptop"] },
          { stdin: key },
          "typesafe",
          "--stdin",
          "--for",
          "buildbx",
        )
        assert.deepStrictEqual([piped.r.code, piped.world.offer], [1, undefined])
        assert.strictEqual(
          piped.r.err.join("\n"),
          "scro key add: unknown machine name buildbx. Known machines: buildbox, laptop. Nothing was read or sent.",
        )

        const noTty = yield* addKey(
          { agents: ["buildbox", "laptop"] },
          {},
          "typesafe",
          "--for",
          "buildbx",
        )
        assert.deepStrictEqual([noTty.r.code, noTty.world.offer], [1, undefined])
        assert.strictEqual(
          noTty.r.err.join("\n"),
          "scro key add: unknown machine name buildbx. Known machines: buildbox, laptop. Nothing was read or sent.",
        )

        const empty = yield* addKey({ agents: [] }, {}, "typesafe", "--for", "buildbx")
        assert.deepStrictEqual([empty.r.code, empty.asked, empty.world.offer], [1, [], undefined])
        assert.include(empty.r.err.join("\n"), "no token is stored yet")
        assert.include(empty.r.err.join("\n"), "--new-agent")
      }).pipe(Effect.scoped),
    )

    it.effect("refuses an invalid --for machine name by C102 with a valid suggestion before prompting or reading a key", () =>
      Effect.gen(function* () {
        for (const [bad, suggestion] of [
          ["David", "Try david."],
          ["my agent", "Try my-agent."],
          ["-david", "Try david."],
          [".david", "Try david."],
          ["!!!", undefined],
        ] as const) {
          const rWithEnv = yield* addKey({ agents: ["buildbox"] }, { typed: [key] }, "typesafe", `--for=${bad}`)
          assert.deepStrictEqual([rWithEnv.r.code, rWithEnv.asked, rWithEnv.world.offer], [1, [], undefined], bad)
          assert.include(rWithEnv.r.err.join("\n"), "invalid machine name", bad)
          if (suggestion === undefined) assert.notInclude(rWithEnv.r.err.join("\n"), "Try ", bad)
          else assert.include(rWithEnv.r.err.join("\n"), suggestion, bad)

          const rNoEnv = yield* addKey(
            {},
            { typed: [key], machine: keyMachine({ envFile: false, loaded: false }) },
            "typesafe",
            `--for=${bad}`,
          )
          assert.deepStrictEqual([rNoEnv.r.code, rNoEnv.asked, rNoEnv.world.offer], [1, [], undefined], bad)
          assert.include(rNoEnv.r.err.join("\n"), "invalid machine name", bad)
          if (suggestion !== undefined) assert.include(rNoEnv.r.err.join("\n"), suggestion, bad)
        }
      }).pipe(Effect.scoped),
    )

    it.effect("adds a new --for agent via mint-request, connects its C426 env file, stores the key typed once, and refreshes the beside env file", () =>
      Effect.gen(function* () {
        const ca = testProxyCA(["IP:127.0.0.1"])
        const [leaf] = ca.leaves
        if (leaf === undefined) return assert.fail("no leaf")
        const listener = yield* serveProxyTLS(leaf, ca.pem)
        const machine = keyMachine({ agent: "laptop" })
        const setupLine = `https://david:${token}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}`
        const seenRefresh = join(machine.home, "refreshed.txt")
        const refreshSelf = Layer.succeed(
          SelfCommand,
          SelfCommand.of({
            argv: ["/bin/sh", "-c", `printf '%s|%s\n' "$HTTPS_PROXY" "$*" > '${seenRefresh}'`, "self"],
          }),
        )
        const { r, world, asked, clipboard } = yield* addKey(
          { agents: ["buildbox", "laptop"], vaultOrigin: "https://vault.example.com", offerResult: () => storedFor(["david"]) },
          {
            picked: [newAgentChoice],
            typed: [setupLine, key],
            clipboard: setupLine,
            machine,
            network: { tailnetIPv4: "100.101.102.103", resolves: { "vault.example.com": ["100.80.0.7"] } },
            self: refreshSelf,
          },
          "typesafe",
          "--for",
          "david",
        )
        assert.strictEqual(r.code, 0, printed(r))
        assert.deepStrictEqual(asked, [
          "Unknown machine name david. Pick a known machine (type to narrow)",
          "Setup line for david (hidden, then Enter)",
          "typesafe key (hidden, then Enter)",
        ])
        assert.deepStrictEqual(world.offer?.["for"], ["david"])
        assert.strictEqual(world.opened, key)
        assert.isTrue(clipboard.cleared)
        const qr = readTerminalQr(r.out)
        assert.strictEqual(qr.text, "https://vault.example.com/#mint=david&cidr=100.101.102.103/32&host=vault.example.com")
        // C426: laptop already occupies ~/.config/scro/env, so david lands at ~/.config/scro/env.david.
        const beside = join(machine.home, ".config", "scro", "env.david")
        assert.isTrue(existsSync(beside))
        assert.strictEqual(statSync(beside).mode & 0o777, 0o600)
        assert.include(readFileSync(beside, "utf8"), `export HTTPS_PROXY=https://david:${token}@127.0.0.1:${listener.port}`)
        assert.include(readFileSync(machine.envFile, "utf8"), "https://laptop:")
        assert.strictEqual(
          readFileSync(seenRefresh, "utf8").trim(),
          `https://david:${token}@127.0.0.1:${listener.port}|setup env`,
        )
        assert.include(r.out.join("\n"), "~/.config/scro/env.david now sets TYPESAFE_API_KEY. Run with: scro run --agent david -- <command>")
      }).pipe(Effect.scoped),
    )

    it.effect("supports adding a new agent when no token is stored yet (empty agents list) and when skipping it", () =>
      Effect.gen(function* () {
        const ca = testProxyCA(["IP:127.0.0.1"])
        const [leaf] = ca.leaves
        if (leaf === undefined) return assert.fail("no leaf")
        const listener = yield* serveProxyTLS(leaf, ca.pem)
        const setupLine = `https://david:${token}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}`

        const added = yield* addKey(
          { agents: [], vaultOrigin: "https://vault.example.com:23456", offerResult: () => storedFor(["david"]) },
          { picked: [newAgentChoice], typed: [setupLine, key] },
          "typesafe",
          "--for",
          "david",
        )
        assert.strictEqual(added.r.code, 0, printed(added.r))
        assert.strictEqual(added.asked[0], "Unknown machine name david (no token is stored yet)")
        assert.strictEqual(readTerminalQr(added.r.out).text, "https://vault.example.com:23456/#mint=david&host=vault.example.com")
        assert.deepStrictEqual(added.world.offer?.["for"], ["david"])

        const skipped = yield* addKey(
          { agents: [], offerResult: () => storedFor([], []) },
          { picked: [""], typed: [key] },
          "typesafe",
          "--for",
          "david",
        )
        assert.strictEqual(skipped.r.code, 0, printed(skipped.r))
        assert.deepStrictEqual(skipped.world.offer?.["for"], [])
      }).pipe(Effect.scoped),
    )

    it.effect("falls back to --vault-host or a terminal prompt when GET /v1/agents omits vault_origin, and refuses mismatched setup line agent", () =>
      Effect.gen(function* () {
        const ca = testProxyCA(["IP:127.0.0.1"])
        const [leaf] = ca.leaves
        if (leaf === undefined) return assert.fail("no leaf")
        const listener = yield* serveProxyTLS(leaf, ca.pem)
        const setupLine = `https://david:${token}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}`

        // --new-agent at a terminal skips the pick list and prompts for vault host when vault_origin is absent.
        const prompted = yield* addKey(
          { agents: ["laptop"], offerResult: () => storedFor(["david"]) },
          { text: ["vault.fly.example.com"], typed: [setupLine, key] },
          "typesafe",
          "--for",
          "david",
          "--new-agent",
        )
        assert.strictEqual(prompted.r.code, 0, printed(prompted.r))
        assert.deepStrictEqual(prompted.asked, [
          "Vault host (Enter for vault.example.com)",
          "Setup line for david (hidden, then Enter)",
          "typesafe key (hidden, then Enter)",
        ])
        assert.strictEqual(readTerminalQr(prompted.r.out).text, "https://vault.fly.example.com/#mint=david&host=vault.example.com")

        // Mismatched setup line agent refuses before writing or reading a key.
        const wrongLine = `https://other:${token}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}`
        const wrong = yield* addKey(
          { agents: ["laptop"], vaultOrigin: "https://vault.example.com" },
          { typed: [wrongLine, key] },
          "typesafe",
          "--for",
          "david",
          "--new-agent",
        )
        assert.deepStrictEqual([wrong.r.code, wrong.world.offer], [1, undefined])
        assert.include(wrong.r.err.join("\n"), "Setup line is for machine other, not david")
      }).pipe(Effect.scoped),
    )

    it.effect("covers a computer with no scro env file yet: writes ~/.config/scro/env for the first agent and re-runs with it loaded", () =>
      Effect.gen(function* () {
        const ca = testProxyCA(["IP:127.0.0.1"])
        const [leaf] = ca.leaves
        if (leaf === undefined) return assert.fail("no leaf")
        const listener = yield* serveProxyTLS(leaf, ca.pem)
        const machine = keyMachine({ envFile: false, loaded: false })
        const setupLine = `https://david:${token}@127.0.0.1:${listener.port} ca-sha256=${ca.sha256}`
        const childLog = join(machine.home, "child.txt")
        const captureSelf = Layer.succeed(
          SelfCommand,
          SelfCommand.of({
            argv: ["/bin/sh", "-c", `printf '%s|%s\n' "$HTTPS_PROXY" "$*" > '${childLog}'`, "self"],
          }),
        )
        const { r, asked } = yield* addKey(
          {},
          {
            picked: [newAgentChoice],
            text: ["vault.example.com"],
            typed: [setupLine],
            machine,
            self: captureSelf,
          },
          "typesafe",
          "--for",
          "david",
        )
        assert.strictEqual(r.code, 0, printed(r))
        assert.deepStrictEqual(asked, [
          "Unknown machine name david (no token is stored yet)",
          "Vault host (such as vault.example.com)",
          "Setup line for david (hidden, then Enter)",
        ])
        assert.strictEqual(readTerminalQr(r.out).text, "https://vault.example.com/#mint=david&host=vault.example.com")
        // C426: first token on the machine lands at ~/.config/scro/env.
        assert.isTrue(existsSync(machine.envFile))
        assert.include(readFileSync(machine.envFile, "utf8"), `export HTTPS_PROXY=https://david:${token}@127.0.0.1:${listener.port}`)
        assert.strictEqual(
          readFileSync(childLog, "utf8").trim(),
          `https://david:${token}@127.0.0.1:${listener.port}|key add typesafe --for david --label work`,
        )

        // Skipping david on a computer with no env file prints noTokenText and exits 1.
        const skipped = yield* addKey(
          {},
          { picked: [""], machine: keyMachine({ envFile: false, loaded: false }) },
          "typesafe",
          "--for",
          "david",
        )
        assert.deepStrictEqual([skipped.r.code, skipped.r.err], [1, [noTokenText]])
      }).pipe(Effect.scoped),
    )

    it.effect("in non-terminal mode with --new-agent, prints the mint request (QR and URL) and exact re-run command without reading or sending a key", () =>
      Effect.gen(function* () {
        const piped = yield* addKey(
          { agents: ["buildbox"], vaultOrigin: "https://vault.example.com" },
          { stdin: key },
          "typesafe",
          "--stdin",
          "--for",
          "david",
          "--new-agent",
        )
        assert.deepStrictEqual([piped.r.code, piped.world.offer], [1, undefined])
        assert.strictEqual(readTerminalQr(piped.r.out).text, "https://vault.example.com/#mint=david&host=vault.example.com")
        assert.include(piped.r.out.join("\n"), "scro setup env --connect")
        assert.include(piped.r.out.join("\n"), "scro key add typesafe --for david --label work --stdin")

        const noEnv = yield* addKey(
          {},
          { machine: keyMachine({ envFile: false, loaded: false }), stdin: key },
          "typesafe",
          "--stdin",
          "--for",
          "david",
          "--new-agent",
          "--vault-host",
          "vault.example.com",
        )
        assert.deepStrictEqual([noEnv.r.code, noEnv.world.offer], [1, undefined])
        assert.strictEqual(readTerminalQr(noEnv.r.out).text, "https://vault.example.com/#mint=david&host=vault.example.com")
        assert.include(noEnv.r.out.join("\n"), "scro key add typesafe --for david --label work --stdin")

        // Without vault_origin and without --vault-host, refuses clearly.
        const missingHost = yield* addKey(
          { agents: ["buildbox"] },
          { stdin: key },
          "typesafe",
          "--stdin",
          "--for",
          "david",
          "--new-agent",
        )
        assert.deepStrictEqual([missingHost.r.code, missingHost.world.offer], [1, undefined])
        assert.include(missingHost.r.err.join("\n"), "Pass --vault-host HOST")
      }).pipe(Effect.scoped),
    )

    it.effect("falls through on 403 and 404 from an older proxy process that does not serve GET /v1/agents (#10)", () =>
      Effect.gen(function* () {
        const refAgentPath: Answer = {
          status: 403,
          body: { message: "scro: the agent host serves only /v1/agent/ and /v1/intake/ paths; use one of them" },
        }
        const from403 = yield* addKey(
          { agents: refAgentPath, check: refAgentPath, offerResult: () => storedFor(["buildbox"]) },
          { typed: [key] },
          "typesafe",
          "--for",
          "buildbox",
        )
        assert.strictEqual(from403.r.code, 0, printed(from403.r))
        assert.deepStrictEqual(from403.world.offer?.["for"], ["buildbox"])

        const older: Answer = { status: 404, body: { error: "not_found", message: "scro: no such route" } }
        const { r, world } = yield* addKey(
          { agents: older, offerResult: () => storedFor(["buildbox"]) },
          { typed: [key] },
          "typesafe",
          "--for",
          "buildbox",
        )
        assert.strictEqual(r.code, 0, printed(r))
        assert.deepStrictEqual(world.offer?.["for"], ["buildbox"])
      }).pipe(Effect.scoped),
    )

    it.effect("checks --for placeholder overlap before reading the key and points at scro key replace", () =>
      Effect.gen(function* () {
        const overlap: Answer = {
          status: 409,
          body: {
            error: "name_taken",
            message: "scro: GH_TOKEN is already a placeholder name of github-xtcccupz on the machine token buildbox",
            credential_id: "github-xtcccupz",
          },
        }
        const { r, asked, world } = yield* addKey(
          { check: overlap },
          { typed: [key] },
          "github",
          "--for",
          "buildbox",
        )
        assert.deepStrictEqual([r.code, asked, world.offer], [1, [], undefined])
        const err = r.err.join("\n")
        assert.include(err, "github-xtcccupz")
        assert.include(err, "scro key replace github-xtcccupz")
        assert.include(err, "--env NAME")
      }).pipe(Effect.scoped),
    )
  })

  describe("scro key replace", () => {
    const twoCredentials = {
      token: { id: "tok-1", agent_id: "laptop", label: "laptop", expires_at: "2027-01-01T00:00:00Z", bound_at: "2026-12-06T00:00:00Z" },
      credentials: [
        { id: "github-xtcccupz", status: "stored", preset: "github", label: "work" },
        { id: "aws-a1b2c3d4", status: "stored", preset: "aws", label: "prod" },
      ],
    }

    const runReplace = (
      options: FakeKeyHostOptions,
      io: {
        readonly typed?: ReadonlyArray<string>
        readonly stdin?: string
        readonly clipboard?: string
        readonly picked?: ReadonlyArray<string>
      },
      ...args: Array<string>
    ) =>
      Effect.gen(function* () {
        const host = yield* serveFakeKeyHost(options)
        const keys = scriptedKeys({
          ...(io.typed === undefined ? {} : { typed: io.typed }),
          ...(io.stdin === undefined ? {} : { stdin: io.stdin }),
          ...(io.picked === undefined ? {} : { picked: io.picked }),
        })
        const clipboard = fakeClipboard(io.clipboard)
        const r = yield* driven(
          runCli(
            { url: host.url, machine: keyMachine().layer, keys: keys.layer, clipboard: clipboard.layer },
            "key",
            "replace",
            ...args,
          ),
        )
        return { r, world: host.world, asked: keys.asked, clipboard: clipboard.state }
      })

    it.effect("without a credential id and no terminal, fails listing this token's credential ids", () =>
      Effect.gen(function* () {
        const { r, world } = yield* runReplace({ token: { status: 200, body: twoCredentials } }, {})
        assert.strictEqual(r.code, 1)
        assert.include(printed(r), "scro key replace needs a credential id")
        assert.include(printed(r), "github-xtcccupz")
        assert.include(printed(r), "aws-a1b2c3d4")
        assert.strictEqual(world.check, undefined)
      }).pipe(Effect.scoped),
    )

    it.effect("without a credential id at a terminal, picks one from this token's credentials and rotates it", () =>
      Effect.gen(function* () {
        const rotated = "[REDACTED]"
        const { r, world, asked } = yield* runReplace(
          {
            token: { status: 200, body: twoCredentials },
            check: { status: 200, body: { id: "github-xtcccupz", preset: "github", label: "work", secret_kind: "secret" } },
            offerResult: () => ({
              status: 200,
              body: { state: "stored", credential_id: "github-xtcccupz", agents: ["buildbox", "laptop"], env: ["GH_TOKEN"] },
            }),
          },
          { picked: ["github-xtcccupz"], typed: [rotated], clipboard: rotated },
        )
        assert.deepStrictEqual([r.code, r.err], [0, []])
        assert.deepStrictEqual(world.check, { replace: "github-xtcccupz" })
        assert.include(asked.join("\n"), "Credential to replace (type to narrow)")
        assert.include(r.out.join("\n"), "Replaced github-xtcccupz.")
      }).pipe(Effect.scoped),
    )

    it.effect("rotates a stored credential in place with hidden prompt, clipboard clear and one-tap result", () =>
      Effect.gen(function* () {
        const rotated = "ghp_rotated_secret_value_0000"
        const { r, world, asked, clipboard } = yield* runReplace(
          {
            check: { status: 200, body: { id: "github-xtcccupz", preset: "github", label: "work", secret_kind: "secret" } },
            offerResult: () => ({
              status: 200,
              body: { state: "stored", credential_id: "github-xtcccupz", agents: ["buildbox", "laptop"], env: ["GH_TOKEN"] },
            }),
          },
          { typed: [rotated], clipboard: rotated },
          "github-xtcccupz",
        )
        assert.deepStrictEqual([r.code, r.err], [0, []])
        assert.deepStrictEqual(asked, ["New key for github-xtcccupz (hidden, then Enter)"])
        assert.isTrue(clipboard.cleared)
        assert.strictEqual(world.opened, rotated)
        assert.deepStrictEqual(world.check, { replace: "github-xtcccupz" })
        assert.deepStrictEqual(Object.keys(world.offer ?? {}).toSorted(), ["ciphertext", "enc", "offer_id", "preset", "replaces"])
        assert.strictEqual(world.offer?.["replaces"], "github-xtcccupz")
        assert.strictEqual(world.offer?.["preset"], "github")
        assert.include(r.out.join("\n"), "Replacing github-xtcccupz (work).")
        assert.include(r.out.join("\n"), "Replaced github-xtcccupz. Used by buildbox and laptop.")
        assert.notInclude(printed(r), rotated)
      }).pipe(Effect.scoped),
    )

    it.effect("asks for each secret field of a stored credential with fields", () =>
      Effect.gen(function* () {
        const check = { status: 200, body: { id: "custom-a1b2c3d4", preset: "custom", label: "work", secret_kind: "fields", secret_fields: ["api_key", "app_key"] } }
        const offerResult = () => ({ status: 200, body: { state: "stored", credential_id: "custom-a1b2c3d4", agents: [], env: [] } })
        const typed = yield* runReplace({ check, offerResult }, { typed: ["first-value", "second-value"] }, "custom-a1b2c3d4")
        assert.deepStrictEqual([typed.r.code, typed.world.opened], [0, '{"api_key":"first-value","app_key":"second-value"}'])
        assert.deepStrictEqual(typed.asked, ["api_key (hidden, then Enter)", "app_key (hidden, then Enter)"])
        const short = yield* runReplace({ check, offerResult }, { stdin: "first-value\n" }, "custom-a1b2c3d4", "--stdin")
        assert.deepStrictEqual([short.r.code, short.world.offer], [1, undefined])
        assert.include(printed(short.r), "in this order: api_key, app_key")
        assert.notInclude(printed(short.r), "first-value")
      }).pipe(Effect.scoped),
    )

    it.effect("handles aws two-part prompt, fly prefix strip and gcp Google root on --stdin", () =>
      Effect.gen(function* () {
        const aws = yield* runReplace(
          {
            check: { status: 200, body: { id: "aws-a1b2c3d4", preset: "aws", label: "prod", secret_kind: "aws" } },
            offerResult: () => ({ status: 200, body: { state: "stored", credential_id: "aws-a1b2c3d4", agents: ["buildbox"], env: ["AWS_ACCESS_KEY_ID"] } }),
          },
          { typed: ["AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"] },
          "aws-a1b2c3d4",
        )
        assert.deepStrictEqual([aws.r.code, aws.world.opened], [0, "AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"])

        const fly = yield* runReplace(
          {
            check: { status: 200, body: { id: "fly-a1b2c3d4", preset: "fly", label: "prod", secret_kind: "fly" } },
            offerResult: () => ({ status: 200, body: { state: "stored", credential_id: "fly-a1b2c3d4", agents: [], env: ["FLY_API_TOKEN"] } }),
          },
          { stdin: "FlyV1 fm2_rotated_macaroon" },
          "fly-a1b2c3d4",
          "--stdin",
        )
        assert.deepStrictEqual([fly.r.code, fly.world.opened], [0, "fm2_rotated_macaroon"])

        const adc = JSON.stringify({
          type: "authorized_user",
          client_id: "12345.apps.googleusercontent.com",
          client_secret: "secret",
          refresh_token: "1//rotated",
        })
        const gcp = yield* runReplace(
          {
            check: { status: 200, body: { id: "gcp-a1b2c3d4", preset: "gcp", label: "personal", secret_kind: "gcp" } },
            offerResult: () => ({ status: 200, body: { state: "stored", credential_id: "gcp-a1b2c3d4", agents: ["buildbox"], env: [] } }),
          },
          { stdin: adc },
          "gcp-a1b2c3d4",
          "--stdin",
        )
        assert.deepStrictEqual([gcp.r.code, gcp.world.opened], [0, adc])
        assert.deepStrictEqual(gcp.world.offer?.["google_root"], { type: "authorized_user", client_id: "12345.apps.googleusercontent.com" })
      }).pipe(Effect.scoped),
    )

    it.effect("falls back to P-256 when an older proxy serves only seal_key", () =>
      Effect.gen(function* () {
        const { r, world } = yield* addKey(
          { legacySealKey: true, offerResult: () => storedFor(["buildbox"]) },
          { stdin: key },
          "typesafe",
          "--stdin",
        )
        assert.strictEqual(r.code, 0, printed(r))
        assert.strictEqual(world.opened, key)
        assert.strictEqual(fromBase64Url(String(world.offer?.["enc"] ?? "")).length, publicKeyLength)
      }).pipe(Effect.scoped),
    )

    it.effect("refuses unknown credential id before reading a key, refuses older proxy, and refuses add flags", () =>
      Effect.gen(function* () {
        const missing = yield* runReplace(
          { check: { status: 404, body: { error: "not_found", message: "scro: no stored credential with id github-missing" } } },
          { typed: ["secret"] },
          "github-missing",
        )
        assert.deepStrictEqual([missing.r.code, missing.asked, missing.world.offer], [1, [], undefined])
        assert.include(missing.r.err.join("\n"), "no stored credential with id github-missing")

        const olderCheck = yield* runReplace(
          { check: { status: 400, body: { error: "bad_request", message: "scro: the body must be strict JSON with exactly this route's members" } } },
          { typed: ["secret"] },
          "github-xtcccupz",
        )
        assert.deepStrictEqual([olderCheck.r.code, olderCheck.asked, olderCheck.world.offer], [1, [], undefined])
        assert.deepStrictEqual(olderCheck.r.err, [
          "scro key replace: this proxy process is older than the CLI; upgrade scro on the scro VM.",
        ])

        const olderOffer = yield* runReplace(
          {
            check: { status: 200, body: { id: "github-xtcccupz", preset: "github", label: "work", secret_kind: "secret" } },
            send: (n) =>
              n === 1
                ? { status: 400, body: { error: "bad_request", message: "scro: the body must be strict JSON with exactly this route's members" } }
                : undefined,
          },
          { typed: ["secret"] },
          "github-xtcccupz",
        )
        assert.strictEqual(olderOffer.r.code, 1)
        assert.deepStrictEqual(olderOffer.r.err, [
          "scro key replace: this proxy process is older than the CLI; upgrade scro on the scro VM.",
        ])

        const badFlag = yield* runReplace({}, {}, "github-xtcccupz", "--label", "new")
        assert.strictEqual(badFlag.r.code, 1)
      }).pipe(Effect.scoped),
    )
  })

  describe("--gate llm opt-in parity", () => {
    it.effect("sends gate: llm in offer check and offer body for Tier-1 presets", () =>
      Effect.gen(function* () {
        for (const preset of ["openai", "anthropic", "gemini", "openrouter"] as const) {
          const { r, world } = yield* addKey(
            { offerResult: () => storedFor(["buildbox"]) },
            { typed: ["sk-test-key"] },
            preset,
            "--gate",
            "llm",
          )
          assert.strictEqual(r.code, 0, `${preset}: ${printed(r)}`)
          assert.strictEqual(world.check?.["gate"], "llm", `${preset} check should include gate: llm`)
          assert.strictEqual(world.offer?.["gate"], "llm", `${preset} offer should include gate: llm`)
        }
      }).pipe(Effect.scoped),
    )

    it.effect("rejects --gate llm on non-Tier-1 presets and unknown --gate values before any network call", () =>
      Effect.gen(function* () {
        const nonTier1 = yield* addKey({}, { typed: ["gsk-test"] }, "groq", "--gate", "llm")
        assert.deepStrictEqual([nonTier1.r.code, nonTier1.world.calls, nonTier1.asked], [1, [], []])
        const msg = nonTier1.r.err.join("\n")
        for (const p of ["openai", "anthropic", "gemini", "openrouter"]) {
          assert.include(msg, p)
        }

        const unknownGate = yield* addKey({}, { typed: ["sk-test"] }, "openai", "--gate", "strict")
        assert.deepStrictEqual([unknownGate.r.code, unknownGate.world.calls, unknownGate.asked], [1, [], []])
        assert.include(unknownGate.r.err.join("\n"), "--gate accepts \"llm\" only")
      }).pipe(Effect.scoped),
    )

    it.effect("refuses silently dropping --gate llm on an older proxy process", () =>
      Effect.gen(function* () {
        const olderCheck: Answer = {
          status: 400,
          body: { error: "bad_request", message: "scro: the body must be strict JSON with exactly this route's members" },
        }
        const { r, asked, world } = yield* addKey(
          { check: olderCheck },
          { typed: ["sk-test"] },
          "openai",
          "--gate",
          "llm",
        )
        assert.deepStrictEqual([r.code, asked, world.offer], [1, [], undefined])
        assert.include(r.err.join("\n"), "takes no --gate on credential offers yet")
      }).pipe(Effect.scoped),
    )
  })
})
