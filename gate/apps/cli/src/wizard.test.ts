/** `scro --wizard`: what it asks, the command line it makes, and that it runs it. */
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { BunServices } from "@effect/platform-bun"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Result } from "effect"
import { TestConsole } from "effect/testing"
import { Command, Flag, TerminalCapabilities } from "effect/cli"
import { ClientError, ScroClient } from "./client"
import { driven } from "./driven-clock"
import { type Answer, type FakeKeyHostOptions, locked, serveFakeKeyHost } from "./keys/fake-key-host"
import { askAgents } from "./keys/add-key"
import { addKeyPresets } from "./keys/preset-names"
import { keyMachine, proxyLine } from "./keys/test-machine"
import { SelfCommand } from "./run"
import { runCli, scriptedKeys } from "./run-cli"
import { scriptedTerminal } from "./scripted-terminal"
import { terminalJson } from "./terminal"
import { askCommand } from "./wizard"

const key = "ts_live_0123456789abcdefghijklmnopqrstuv"

/** Runs `scro ...args` with `keys` typed at its prompts, against the fake key host. */
const run = (
  keys: string,
  options: FakeKeyHostOptions & { readonly machine?: ReturnType<typeof keyMachine>; readonly self?: Layer.Layer<SelfCommand> },
  ...args: ReadonlyArray<string>
) =>
  Effect.gen(function* () {
    const host = yield* serveFakeKeyHost(options)
    const terminal = scriptedTerminal(keys)
    const r = yield* driven(
      runCli(
        {
          url: host.url,
          machine: (options.machine ?? keyMachine()).layer,
          keys: scriptedKeys({ typed: [key] }).layer,
          terminal: terminal.layer,
          ...(options.self === undefined ? {} : { self: options.self }),
        },
        ...args,
      ),
    )
    return { r, shown: terminal.shown.join(""), line: r.out.map((l) => /^\n {2}\$ (.*)\n$/.exec(l)?.[1]).find((l) => l !== undefined), world: host.world }
  })

/** `run` at a terminal, where scro may ask. */
const wizard = (...args: Parameters<typeof run>) =>
  run(...args).pipe(Effect.provideService(TerminalCapabilities.TerminalCapabilities, { canColor: false, canAnimate: false, canPrompt: true }))

const keyAdd = (keys: string, options: Parameters<typeof run>[1] = {}) => wizard(keys, options, "key", "add", "--wizard")

const older: Answer = { status: 404, body: { message: "scro: no such route" } }

describe("scro --wizard", () => {
  it.effect("scro key add: the preset from a list that narrows, the vault's agents from a list, then the label, and it runs", () =>
    Effect.gen(function* () {
      const stored: Answer = { status: 200, body: { state: "stored", credential_id: "typesafe-k3n9x2ab", agents: ["buildbox", "provision"], env: ["TYPESAFE_API_KEY"] } }
      const { r, shown, line, world } = yield* keyAdd("typesa\n ↓↓ \nwork\n\n", { offerResult: () => stored })
      assert.strictEqual(r.code, 0, r.err.join("\n"))
      assert.strictEqual(line, "scro key add typesafe --for buildbox --for provision --label work")
      assert.deepStrictEqual([world.offer?.["preset"], world.offer?.["label"], world.offer?.["for"]], ["typesafe", "work", ["buildbox", "provision"]])
      assert.strictEqual(world.opened, key)
      // Nothing typesafe does not need, and no count.
      for (const other of ["count", "Region", "Location", "Host", "Inject", "Allow", "Deny", "Folder", "Stdin", "Vault host"]) assert.notInclude(shown, other)
    }).pipe(Effect.scoped),
  )

  it.effect("scro key add: no agent, and a new agent through --new-agent, its id checked", () =>
    Effect.gen(function* () {
      const none = yield* keyAdd("typesa\n\nwork\n")
      assert.strictEqual(none.line, "scro key add typesafe --label work")
      assert.include(none.r.out, "No machine picked: pick one on your phone when you store the key, or later.")
      const unpicked = yield* keyAdd("typesa\n  ↓ \nwork\n")
      assert.strictEqual(unpicked.line, "scro key add typesafe --for laptop --label work")
      const refused = yield* keyAdd("typesa\n↑ \n!!!\n")
      assert.include(refused.shown, "A machine name is 1 to 64 of a-z")
      const named = yield* keyAdd("typesa\n ↑ \nmini\nwork\n")
      assert.strictEqual(named.line, "scro key add typesafe --for buildbox --for mini --label work --new-agent")
    }).pipe(Effect.scoped),
  )

  it.effect("scro key add: makes a new agent's id of what the person typed, and says why in one line", () =>
    Effect.gen(function* () {
      const only = "machine names take only a-z, 0-9, '.', '_' and '-'"
      const cases = [
        ["Mini", "--for mini --new-agent", "Using mini: machine names are lowercase."],
        ["CI runner 2!", "--for ci-runner-2 --new-agent", `Using ci-runner-2: ${only}.`],
        ["-mini", "--for mini --new-agent", "Using mini: machine names start with a letter or a digit."],
        ["m".repeat(70), `--for ${"m".repeat(64)} --new-agent`, `Using ${"m".repeat(64)}: machine names have at most 64 characters.`],
        ["Buildbox", "--for buildbox", "Using buildbox, a machine you already have: machine names are lowercase."],
        ["laptop", "--for laptop", "Using laptop, a machine you already have."],
      ] as const
      for (const [typed, words, why] of cases) {
        const { r, line } = yield* keyAdd(`typesa\n↑ \n${typed}\nwork\n`)
        assert.include(r.out, why)
        assert.strictEqual(line, words.replace(/^(.*?)( --new-agent)?$/, "scro key add typesafe $1 --label work$2"))
      }
      const locked_ = yield* keyAdd("typesa\nMini\n!!!\n", { agents: locked })
      assert.include(locked_.r.out, "Using mini: machine names are lowercase.")
      assert.include(locked_.shown, "A machine name is 1 to 64 of a-z")
    }).pipe(Effect.scoped),
  )

  it.effect("scro key add: says in one line why it cannot list the agents, and takes ids until an empty one", () =>
    Effect.gen(function* () {
      const cases: ReadonlyArray<readonly [Parameters<typeof run>[1], string]> = [
        [{ agents: locked }, "The vault is locked, so scro cannot list its machines. Type their names."],
        [{ agents: older }, "This proxy process is older than the CLI and cannot list its machines. Type their names."],
        [{ agents: { status: 500, body: {} } }, "scro cannot list the vault's machines. Type their names. scro answered 500: {}"],
        [
          { machine: keyMachine({ envFile: false, loaded: false }) },
          "This computer has no machine token yet, so scro cannot list the vault's machines. Type their names.",
        ],
      ]
      for (const [options, why] of cases) {
        const { r, line } = yield* keyAdd("typesa\nbuildbox\nlaptop\n\nwork\n", options)
        assert.include(r.out, why)
        assert.strictEqual(line, "scro key add typesafe --for buildbox --for laptop --label work")
      }
    }).pipe(Effect.scoped),
  )

  it.effect("scro key add: ends at the agents when the proxy process refuses its token, and says what to do", () =>
    Effect.gen(function* () {
      const renew =
        "Renew this computer's machine token on the vault page, or mint a new one and paste its setup line at scro setup env --connect. Then run the wizard again."
      const cases = [
        ["scro: machine token expired at 2026-12-01 10:00 UTC; ask the person to renew it on the vault page", renew],
        ["scro: machine token missing, unknown or expired", renew],
        [
          "scro: machine token waits for its first use, which binds it to this address while the vault is unlocked; ask the person to unlock the vault",
          "Then run the wizard again.",
        ],
      ] as const
      for (const [message, next] of cases) {
        const { r, shown, line, world } = yield* keyAdd("typesa\n\nwork\n", { agents: { status: 403, body: { message } } })
        assert.deepStrictEqual([r.code, r.err, line], [1, [message, next], undefined])
        assert.deepStrictEqual(world.calls, ["GET /v1/agents"])
        for (const later of ["Machine name", "Label"]) assert.notInclude(shown, later)
      }
    }).pipe(Effect.scoped),
  )

  it.effect("scro key add: at the agents, another proxy's 407 ends it in the client's words, and a hint that names the token still asks for ids", () =>
    Effect.gen(function* () {
      const hint = "Set HTTPS_PROXY to the proxy process (with your machine token)."
      const agentsAfter = (error: ClientError) =>
        Effect.result(askAgents).pipe(
          Effect.provide(
            Layer.mergeAll(
              Layer.succeed(ScroClient, ScroClient.of({ url: "https://scro.agent", call: () => Effect.fail(error) })),
              keyMachine().layer,
              Layer.merge(BunServices.layer, scriptedTerminal("\n").layer),
            ),
          ),
        )
      const unreached = "Could not reach scro at https://scro.agent: 407 Proxy Authentication Required"
      const scros = yield* agentsAfter(new ClientError({ message: `scro: machine token missing, unknown or expired\n${unreached}\n${hint}`, status: 407 }))
      const others = yield* agentsAfter(new ClientError({ message: `${unreached}\n${hint}`, status: 407 }))
      assert.isTrue(Result.isFailure(scros) && scros.failure.message.startsWith("scro: machine token missing, unknown or expired\nRenew "))
      assert.isTrue(Result.isFailure(others) && others.failure.message === `${unreached}\n${hint}`)
      for (const [error, why] of [
        [new ClientError({ message: `Could not reach scro at https://scro.agent: refused\n${hint}`, unanswered: true }), "Could not reach scro at https://scro.agent: refused"],
        [new ClientError({ message: "scro answered 403: no\nCheck that your machine token is valid.", status: 403 }), "scro answered 403: no"],
      ] as const) {
        assert.deepStrictEqual(yield* agentsAfter(error), Result.succeed({ for: [] }))
        assert.strictEqual((yield* TestConsole.logLines).at(-1), `scro cannot list the vault's machines. Type their names. ${why}`)
      }
    }),
  )

  it.effect("scro key add: asks what its preset needs, and a required value until there is one", () =>
    Effect.gen(function* () {
      const aws = yield* keyAdd("aws\n\nwork\n\nus-east-1\nus-west-2\n\n")
      assert.include(aws.shown, "Type a value")
      assert.strictEqual(aws.line, "scro key add aws --label work --region us-east-1 --region us-west-2")
      const gcp = yield* keyAdd("gcp\n~/adc.json\n\nwork\n\n")
      assert.match(gcp.line ?? "", /^scro key add gcp \/\S+\/adc\.json --label work$/, "~ is the home directory, as in a shell")
      const long = yield* keyAdd("typesa\n↑ ", { agents: Array.from({ length: 12 }, (_, n) => `box-${n}`) })
      assert.match(long.shown, /↑ ☐ box-3\n(.*\n){8}❯ ☒ A new machine/, "a long list shows ten at once, and the row the cursor is on")
      const custom = yield* keyAdd("custom\n\nteam\na.example.com\n\nGET a.example.com/**\n\nbearer\n\nTEAM_KEY\n\n\n\n")
      assert.include(custom.r.out.join(" ").replaceAll("\n", " "), "What agents may call with the key, as METHODS host/path")
      assert.notInclude(custom.r.out.join(" "), "preset's")
      assert.strictEqual(
        custom.line,
        "scro key add custom --label team --host a.example.com --allow 'GET a.example.com/**' --inject bearer --env TEAM_KEY",
      )
      const customAsk = yield* keyAdd("custom\n\nteam\na.example.com\n\nGET a.example.com/**\n\nbearer\n\nTEAM_KEY\n\nDELETE a.example.com/**\n\n\n")
      assert.strictEqual(
        customAsk.line,
        "scro key add custom --label team --host a.example.com --allow 'GET a.example.com/**' --inject bearer --env TEAM_KEY --ask 'DELETE a.example.com/**'",
      )
    }).pipe(Effect.scoped),
  )

  it.effect("picks a command from lists, then runs it", () =>
    Effect.gen(function* () {
      const { r, line } = yield* wizard("↓\n↓\n\n", {}, "--json", "--wizard")
      assert.strictEqual(line, "scro key presets --json")
      assert.deepStrictEqual([r.code, r.out.at(-1)], [0, terminalJson({ presets: addKeyPresets })])
    }).pipe(Effect.scoped),
  )

  it.effect("from a shell with no proxy, runs the picked command's wizard again with the env file loaded", () =>
    Effect.gen(function* () {
      const machine = keyMachine({ loaded: false })
      const self = Layer.succeed(SelfCommand, SelfCommand.of({ argv: ["sh", "-c", 'printf "%s|%s" "$HTTPS_PROXY" "$*" > "$HOME/out"', "sh"] }))
      const { r } = yield* wizard("↓\n↓↓\n", { machine, self }, "--wizard")
      assert.strictEqual(r.code, 0)
      assert.strictEqual(`export HTTPS_PROXY=${readFileSync(join(machine.home, "out"), "utf8")}`, `${proxyLine("laptop")}|key add --wizard`)
    }).pipe(Effect.scoped),
  )

  it.effect("never asks for a secret, and says so", () =>
    Effect.gen(function* () {
      const token = Flag.Redacted("token")
      const ask = (tool: Command.Command.Any) =>
        askCommand(tool, ["tool"], []).pipe(
          Effect.provide(Layer.mergeAll(Layer.merge(BunServices.layer, scriptedTerminal("mini\n\n").layer), keyMachine().layer, ScroClient.layer)),
        )
      const name = Flag.String("name")
      assert.deepStrictEqual(yield* ask(Command.make("tool", { token: token.pipe(Flag.optional), name })), ["--name", "mini"])
      assert.include((yield* TestConsole.logLines).join("\n"), "The wizard does not ask for --token: it is a secret.")
      const required = yield* Effect.flip(ask(Command.make("tool", { token, name })))
      assert.include(required.message, "The wizard does not ask for --token: it is a secret. Run the command without --wizard.")
    }),
  )

  it.effect("runs nothing when the person says no or quits", () =>
    Effect.gen(function* () {
      const no = yield* keyAdd("typesa\n\nwork\nn")
      const quit = yield* keyAdd("typesa\n")
      assert.deepStrictEqual([no.r.code, no.world.offer], [0, undefined])
      assert.deepStrictEqual([quit.r.code, quit.r.out.at(-1), quit.world.offer], [0, "\nWizard cancelled.", undefined])
    }).pipe(Effect.scoped),
  )

  it.effect("asks a list parameter as a list and a switch as a yes or no, and leaves hidden flags out", () =>
    Effect.gen(function* () {
      const imported = yield* wizard("a/.env\nb/.env\n\n\ny ↓ \n5m\n", {}, "key", "import", "--wizard")
      assert.strictEqual(imported.line, "scro key import a/.env b/.env --yes --source env --source aws --timeout 5m")
      const setupEnv = yield* wizard("nnn", {}, "setup", "env", "--wizard")
      assert.strictEqual(setupEnv.line, "scro setup env")
    }).pipe(Effect.scoped),
  )

  it.effect("keeps a value like an option a value", () =>
    Effect.gen(function* () {
      const ran = yield* wizard("gh\n--version\n\n\n-x\nnn\nn\n", {}, "run", "--wizard")
      assert.strictEqual(ran.line, "scro run '--label=-x' -- gh --version")
      assert.include(ran.r.out.join("\n"), "one word at a time")
    }).pipe(Effect.scoped),
  )

  it.effect("asks nothing without a terminal, and says why", () =>
    Effect.gen(function* () {
      for (const args of [["--wizard"], ["key", "add", "--wizard"]]) {
        const { r, shown, world } = yield* run(`${key}\n`, {}, ...args)
        assert.deepStrictEqual([r.code, r.out, shown, world.calls], [1, [], "", []])
        assert.include(r.err.join("\n"), "--wizard needs a terminal")
      }
    }).pipe(Effect.scoped),
  )
})

describe("scro key add and scro key presets without --wizard", () => {
  it.effect("scro key add asks for the preset and the label at a terminal, and never without one", () =>
    Effect.gen(function* () {
      const stored: Answer = { status: 200, body: { state: "stored", credential_id: "typesafe-k3n9x2ab", agents: [], env: [] } }
      const asked = yield* wizard("typesa\n\nwork\n", { offerResult: () => stored }, "key", "add")
      assert.strictEqual(asked.r.code, 0, asked.r.err.join("\n"))
      assert.include(asked.shown, "Type a label")
      assert.deepStrictEqual([asked.world.offer?.["preset"], asked.world.offer?.["label"]], ["typesafe", "work"])
      const script = yield* run("work\n", {}, "key", "add", "typesafe")
      assert.deepStrictEqual([script.r.code, script.shown, script.world.calls], [1, "", []])
      assert.include(script.r.err.join("\n"), "Missing required flag: --label")
    }).pipe(Effect.scoped),
  )

  it.effect("scro key add ends at Ctrl-C with nothing more printed", () =>
    Effect.gen(function* () {
      for (const [keys, asked] of [["", "Preset"], ["typesa\n", "Label"]] as const) {
        const { r, shown, world } = yield* wizard(keys, {}, "key", "add")
        assert.include(shown, asked)
        assert.notStrictEqual(r.code, 0)
        assert.deepStrictEqual([r.out, r.err, world.calls], [[], [], []])
      }
    }).pipe(Effect.scoped),
  )

  it.effect("scro key presets prints what scro key add takes, one per line or as JSON", () =>
    Effect.gen(function* () {
      const plain = yield* wizard("", {}, "key", "presets")
      assert.deepStrictEqual(plain.r.out, [...addKeyPresets])
      const asJson = yield* wizard("", {}, "key", "presets", "--json")
      assert.deepStrictEqual(asJson.r.out, [terminalJson({ presets: addKeyPresets })])
    }).pipe(Effect.scoped),
  )
})
