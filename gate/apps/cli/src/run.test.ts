import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { basename, dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Layer, Option } from "effect"
import { AgentMachine } from "./intake/source"
import { caBundleLine, envFileText } from "./keys/env-file"
import { serveFakeKeyHost } from "./keys/fake-key-host"
import { githubLines, keyMachine, legacyCABundleLine, proxyLine } from "./keys/test-machine"
import { collectWholeAgentExecAndBinds, envFileOf, proxyFromEnvFile, SelfCommand, setupEnvFile, subcommandOf } from "./run"
import { runCli } from "./run-cli"

const token = "scro_tok0000000001_secretsecretsecretsecret"

/** An agent machine whose env file holds the setup lines the vault page prints, in shell; `env` adds to its environment. */
const machine = (options: { readonly envFile?: boolean; readonly env?: Readonly<Record<string, string>> } = {}) => {
  const home = mkdtempSync(join(tmpdir(), "scro-run-"))
  const dir = join(home, ".config", "scro")
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  writeFileSync(join(dir, "ca.pem"), "-----BEGIN CERTIFICATE-----\nproxy CA\n-----END CERTIFICATE-----\n", { mode: 0o644 })
  if (options.envFile !== false) {
    writeFileSync(
      join(dir, "env"),
      [
        `export HTTPS_PROXY=https://laptop-claude:${token}@vault.example.com:8080`,
        'roots=/etc/ssl/certs/ca-certificates.crt; [ -f "$roots" ] || roots=/etc/ssl/cert.pem',
        '(scro_bundle="$HOME/.config/scro/ca-bundle.pem"; scro_ca="$HOME/.config/scro/ca.pem"; scro_t=$(mktemp "$scro_bundle.XXXXXX") && { { { [ ! -r "$roots" ] || cat "$roots"; } && [ -s "$scro_ca" ] && cat "$scro_ca"; } >| "$scro_t" && chmod 644 "$scro_t" && [ ! -d "$scro_bundle" ] && mv -f "$scro_t" "$scro_bundle" || rm -f "$scro_t"; }) || :',
        'export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"',
        'export REQUESTS_CA_BUNDLE="$SSL_CERT_FILE"',
        "export NO_PROXY=localhost,::1,10.0.0.0/8",
        'export no_proxy="$NO_PROXY"',
        "export GH_TOKEN=scro-github-main",
        "",
      ].join("\n"),
      { mode: 0o600 },
    )
  }
  const layer = Layer.succeed(
    AgentMachine,
    AgentMachine.of({ cwd: home, home, etc: "/etc", env: { HOME: home, PATH: process.env["PATH"] ?? "/usr/bin:/bin", ...options.env } }),
  )
  return { home, dir, layer }
}

/** The proxy URL of the agent provision, whose token a second setup put in `env.provision`. */
const provisionProxy = `https://provision:${token}@vault.example.com:8080`

/** Writes `env.provision` beside the machine's env file. */
const addProvision = (dir: string) =>
  writeFileSync(join(dir, "env.provision"), `export HTTPS_PROXY=${provisionProxy}\nexport HCLOUD_TOKEN=scro-hcloud-main\n`, { mode: 0o600 })

/** A script that writes what the env file it runs with sets. */
const printEnv = 'printf "%s\\n" "$HTTPS_PROXY" "$HCLOUD_TOKEN" "$GH_TOKEN" > "$HOME/out"'

const run = (layer: Layer.Layer<AgentMachine>, ...args: Array<string>) => runCli({ url: "http://127.0.0.1:1", machine: layer }, "run", ...args)

describe("the env file for scro's own requests (C274)", () => {
  it("reads the subcommand past global flags, so scro run keeps the command after -- its own", () => {
    assert.strictEqual(subcommandOf(["--json", "whoami"]), "whoami")
    assert.strictEqual(subcommandOf(["--log-level", "error", "can", "pr.merge"]), "can")
    assert.strictEqual(subcommandOf(["run", "--", "scro", "whoami"]), "run")
    assert.strictEqual(subcommandOf(["--help"]), undefined)
  })
})

describe("one env file per machine token (C426)", () => {
  it.effect("a setup writes ~/.config/scro/env unless it holds another agent's proxy line, else env.<machine name>", () =>
    Effect.gen(function* () {
      const { home, dir } = machine()
      const written = (agent: string) => setupEnvFile(home, agent).pipe(Effect.map((path) => path.slice(dir.length + 1)))
      assert.deepStrictEqual([yield* written("laptop-claude"), yield* written("provision"), yield* written("laptop")], ["env", "env.provision", "env.laptop"])
      const fresh = machine({ envFile: false })
      assert.strictEqual(yield* setupEnvFile(fresh.home, "provision"), join(fresh.dir, "env"))
      // A file with no proxy line holds no token, so a setup takes it.
      writeFileSync(join(dir, "env"), `${githubLines.join("\n")}\n`)
      assert.strictEqual(yield* written("provision"), "env")
    }),
  )

  it.effect("a scro command reads the env file of the agent whose proxy it runs under, else ~/.config/scro/env", () =>
    Effect.gen(function* () {
      const { home, dir } = machine()
      const file = (env: Readonly<Record<string, string>>) => envFileOf({ home, env }).pipe(Effect.map((path) => path.slice(dir.length + 1)))
      assert.strictEqual(yield* file({}), "env")
      // An agent with no file of its own keeps the machine's, as before env files per token:
      // a machine set up then, or a script that sets HTTPS_PROXY itself.
      assert.strictEqual(yield* file({ HTTPS_PROXY: provisionProxy }), "env")
      addProvision(dir)
      assert.strictEqual(yield* file({ HTTPS_PROXY: provisionProxy }), "env.provision")
      assert.strictEqual(yield* file({ https_proxy: provisionProxy }), "env.provision")
      assert.strictEqual(yield* file({ HTTPS_PROXY: `https://laptop-claude:${token}@vault.example.com:8080`, https_proxy: provisionProxy }), "env")
      // A proxy that is no proxy line's names no agent.
      for (const proxy of ["http://corp.example:3128", "https://user:secret@corp.example:3128", "https://a/b:scro_x@corp.example:3128"]) {
        assert.strictEqual(yield* file({ HTTPS_PROXY: proxy }), "env", proxy)
      }
    }),
  )

  it.effect("matches stored capitalized machine names case-insensitively and always writes lowercase beside files", () =>
    Effect.gen(function* () {
      const { home, dir } = machine()
      writeFileSync(join(dir, "env"), `export HTTPS_PROXY=https://Mac:${token}@vault.example.com:8080\n`)
      assert.strictEqual(yield* setupEnvFile(home, "mac"), join(dir, "env"))
      assert.strictEqual(yield* setupEnvFile(home, "Mac"), join(dir, "env"))
      assert.strictEqual(yield* setupEnvFile(home, "Other"), join(dir, "env.other"))
      // A pre-existing env.Other is still found by either case; a case-insensitive disk resolves env.other to it directly.
      const otherLine = `export HTTPS_PROXY=https://Other:${token}@vault.example.com:8080\n`
      writeFileSync(join(dir, "env.Other"), otherLine)
      for (const id of ["Other", "other"]) {
        const found = yield* envFileOf({ home, env: { HTTPS_PROXY: `https://${id}:${token}@vault.example.com:8080` } })
        assert.strictEqual(dirname(found), dir)
        assert.strictEqual(basename(found).toLowerCase(), "env.other")
        assert.strictEqual(readFileSync(found, "utf8"), otherLine)
      }
    }),
  )
})

describe("scro run", () => {
  it.effect("loads the env file as a shell does, runs the command with every argument after --, and passes its exit code through", () =>
    Effect.gen(function* () {
      const { home, layer } = machine()
      const script = 'printf "%s\\n" "$HTTPS_PROXY" "$no_proxy" "$GH_TOKEN" "$SSL_CERT_FILE" "$REQUESTS_CA_BUNDLE" "$1" "$2" > "$HOME/out"; exit 7'
      const r = yield* run(layer, "--", "sh", "-c", script, "sh", "two words", "--json")
      assert.strictEqual(r.code, 7)
      assert.deepStrictEqual(readFileSync(join(home, "out"), "utf8").split("\n"), [
        `https://laptop-claude:${token}@vault.example.com:8080`,
        "localhost,::1,10.0.0.0/8",
        "scro-github-main",
        `${home}/.config/scro/ca-bundle.pem`,
        `${home}/.config/scro/ca-bundle.pem`,
        "two words",
        "--json",
        "",
      ])
      assert.isTrue(readFileSync(join(home, ".config", "scro", "ca-bundle.pem"), "utf8").endsWith("proxy CA\n-----END CERTIFICATE-----\n"))
      assert.deepStrictEqual(readdirSync(join(home, ".config", "scro")).filter((n) => n.startsWith("ca-bundle.pem.")), [])
      assert.deepStrictEqual([r.out, r.err], [[], []])
      assert.strictEqual((yield* run(layer, "--", "true")).code, 0)
      assert.strictEqual((yield* run(layer, "--", "sh", "-c", "kill -TERM $$")).code, 128 + 15)
      const missing = yield* run(layer, "--", "scro-no-such-command")
      assert.deepStrictEqual([missing.code, missing.out, missing.err], [127, [], []])
    }),
  )

  it.effect("passes SIGTERM on to the command and exits with its code", () =>
    Effect.gen(function* () {
      const { home, layer } = machine()
      const ready = join(home, "ready")
      const fiber = yield* Effect.forkChild(
        run(layer, "--", "sh", "-c", `trap 'exit 42' TERM; : > "${ready}"; while :; do sleep 0.05; done`),
      )
      // The test clock does not move by itself, so wait on a real timer.
      while (!existsSync(ready)) yield* Effect.promise(() => new Promise((resolve) => setTimeout(resolve, 20)))
      process.emit("SIGTERM", "SIGTERM")
      assert.strictEqual((yield* Fiber.join(fiber)).code, 42)
    }),
  )

  it.effect("refuses clearly without an env file or a command, and never prints the token", () =>
    Effect.gen(function* () {
      const none = yield* run(machine({ envFile: false }).layer, "--", "claude")
      assert.deepStrictEqual([none.code, none.out], [1, []])
      assert.deepStrictEqual(none.err, [
        "scro: no env file at ~/.config/scro/env. Run scro setup env --connect and paste the setup line the vault page prints for this machine's token first: it writes the env file",
      ])
      const bare = yield* run(machine().layer)
      assert.deepStrictEqual([bare.code, bare.err], [1, ["scro run needs a command after --, such as scro run -- claude"]])
      for (const r of [none, bare]) assert.notInclude([...r.out, ...r.err].join("\n"), token)
    }),
  )

  it.effect("--agent loads that agent's env file: ~/.config/scro/env when its proxy line names it, else env.<machine name>", () =>
    Effect.gen(function* () {
      const { home, dir, layer } = machine()
      addProvision(dir)
      const own = yield* run(layer, "--agent", "provision", "--", "sh", "-c", printEnv)
      assert.deepStrictEqual([own.code, own.out, own.err], [0, [], []])
      assert.deepStrictEqual(readFileSync(join(home, "out"), "utf8").split("\n"), [provisionProxy, "scro-hcloud-main", "", ""])
      const first = yield* run(layer, "--agent", "laptop-claude", "--", "sh", "-c", printEnv)
      assert.deepStrictEqual([first.code, first.err], [0, []])
      assert.deepStrictEqual(readFileSync(join(home, "out"), "utf8").split("\n"), [`https://laptop-claude:${token}@vault.example.com:8080`, "", "scro-github-main", ""])
    }),
  )

  it.effect("without --agent, loads the env file of the agent whose proxy it runs under, as a scro run inside an agent started with --agent does", () =>
    Effect.gen(function* () {
      const { home, dir, layer } = machine({ env: { HTTPS_PROXY: provisionProxy } })
      addProvision(dir)
      const r = yield* run(layer, "--", "sh", "-c", printEnv)
      assert.deepStrictEqual([r.code, r.err], [0, []])
      assert.deepStrictEqual(readFileSync(join(home, "out"), "utf8").split("\n"), [provisionProxy, "scro-hcloud-main", "", ""])
    }),
  )

  it.effect("refuses an agent with no env file, with what to paste, and an id outside the machine name rule", () =>
    Effect.gen(function* () {
      const none = yield* run(machine().layer, "--agent", "provision", "--", "claude")
      assert.deepStrictEqual([none.code, none.out], [1, []])
      assert.deepStrictEqual(none.err, [
        "scro: no env file for the machine provision: neither ~/.config/scro/env nor ~/.config/scro/env.provision holds its token. Run scro setup env --connect and paste the setup line the vault page prints for provision's machine token first: it writes the env file",
      ])
      for (const agent of ["../env", "a/b", ".hidden", ""]) {
        const bad = yield* run(machine().layer, "--agent", agent, "--", "claude")
        assert.deepStrictEqual([bad.code, bad.err], [1, ["scro: --agent takes a machine name: 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a lowercase letter or digit"]], agent)
      }
    }),
  )

  it.effect("--label and SCRO_SESSION_LABEL attach +<label> to HTTPS_PROXY username without leaking tokens in argv", () =>
    Effect.gen(function* () {
      const { home, layer } = machine()
      const printLabel = 'printf "%s\\n%s\\n" "$HTTPS_PROXY" "$SCRO_SESSION_LABEL" > "$HOME/out"'
      const r1 = yield* run(layer, "--label", "ios-app-24", "--", "sh", "-c", printLabel)
      assert.deepStrictEqual([r1.code, r1.out, r1.err], [0, [], []])
      assert.deepStrictEqual(readFileSync(join(home, "out"), "utf8").split("\n"), [
        `https://laptop-claude+ios-app-24:${token}@vault.example.com:8080`,
        "ios-app-24",
        "",
      ])

      const envM = machine({ env: { SCRO_SESSION_LABEL: "tab_2" } })
      const r2 = yield* run(envM.layer, "--", "sh", "-c", printLabel)
      assert.deepStrictEqual([r2.code, r2.out, r2.err], [0, [], []])
      assert.deepStrictEqual(readFileSync(join(envM.home, "out"), "utf8").split("\n"), [
        `https://laptop-claude+tab_2:${token}@vault.example.com:8080`,
        "tab_2",
        "",
      ])

      // Nested scro run under a labelled HTTPS_PROXY resolves the agent's env file cleanly.
      const nested = machine({ env: { HTTPS_PROXY: `https://provision+old:${token}@vault.example.com:8080` } })
      addProvision(nested.dir)
      const r3 = yield* run(nested.layer, "--label", "new-tab", "--", "sh", "-c", printLabel)
      assert.deepStrictEqual([r3.code, r3.err], [0, []])
      assert.deepStrictEqual(readFileSync(join(nested.home, "out"), "utf8").split("\n"), [
        `https://provision+new-tab:${token}@vault.example.com:8080`,
        "new-tab",
        "",
      ])

      // A forwarder line takes the label too: the token forwarder passes it on.
      const forwarded = machine()
      writeFileSync(join(forwarded.dir, "env"), "export HTTPS_PROXY=http://laptop-claude:scrofw_abc@localhost:47200\n", { mode: 0o600 })
      const r4 = yield* run(forwarded.layer, "--label", "ios-app-24", "--", "sh", "-c", printLabel)
      assert.deepStrictEqual([r4.code, r4.err], [0, []])
      assert.strictEqual(readFileSync(join(forwarded.home, "out"), "utf8").split("\n")[0], "http://laptop-claude+ios-app-24:scrofw_abc@localhost:47200")

      for (const bad of ["bad label", "a+b", ".dot", ""]) {
        const refused = yield* run(machine().layer, "--label", bad, "--", "claude")
        assert.strictEqual(refused.code, 1, bad)
        assert.match(refused.err[0] ?? "", /--label takes 1 to 64/)
      }
    }),
  )

  describe("first rewrites the env file from the setup lines, in this CLI run again with the env file loaded", () => {
    // This CLI from its source, as a person's shell runs it: no in-process stand-in.
    const cli = ["bun", fileURLToPath(new URL("./bin.ts", import.meta.url))]
    const self = Layer.succeed(SelfCommand, SelfCommand.of({ argv: cli }))
    const typesafe = "export TYPESAFE_API_KEY=scro-typesafe-k3n9x2ab"
    const script = 'printf "%s" "$TYPESAFE_API_KEY" > "$HOME/out"'

    it.effect("refreshes with a legacy bundle line, then runs with the atomic writer and the new placeholders", () =>
      Effect.gen(function* () {
        const legacyLines = githubLines.map((line) => line === caBundleLine ? legacyCABundleLine : line)
        const host = yield* serveFakeKeyHost({ setupLines: [...legacyLines, typesafe] })
        const m = keyMachine({ loaded: false, env: { SCRO_GATE_URL: host.url } })
        yield* Effect.addFinalizer(() => Effect.sync(() => rmSync(m.home, { recursive: true, force: true })))
        const r = yield* runCli({ url: "http://127.0.0.1:1", machine: m.layer, self }, "run", "--", "sh", "-c", script)
        assert.deepStrictEqual([r.code, r.out, r.err], [0, [], ["scro run: ~/.config/scro/env now sets TYPESAFE_API_KEY."]])
        assert.strictEqual(readFileSync(join(m.home, "out"), "utf8"), "scro-typesafe-k3n9x2ab")
        assert.strictEqual(readFileSync(m.envFile, "utf8"), envFileText(proxyLine("laptop"), [...githubLines, typesafe]))
        assert.deepStrictEqual(host.world.calls, ["GET /v1/setup-lines"])
      }).pipe(Effect.scoped),
    )

    it.effect("secures an ordinary directory before an offline refresh and refuses a writable directory before sourcing", () =>
      Effect.gen(function* () {
        const m = keyMachine({ loaded: false, env: { SCRO_GATE_URL: "http://127.0.0.1:1" } })
        yield* Effect.addFinalizer(() => Effect.sync(() => rmSync(m.home, { recursive: true, force: true })))
        const dir = dirname(m.envFile)
        chmodSync(dir, 0o755)
        const offline = yield* runCli({ url: "http://127.0.0.1:1", machine: m.layer, self }, "run", "--", "true")
        assert.strictEqual(offline.code, 0)
        assert.strictEqual(statSync(dir).mode & 0o777, 0o700)

        writeFileSync(m.envFile, 'touch "$HOME/sourced"\n')
        chmodSync(dir, 0o777)
        const refused = yield* runCli({ url: "http://127.0.0.1:1", machine: m.layer, self }, "run", "--", "true")
        assert.strictEqual(refused.code, 1)
        assert.match(refused.err.join("\n"), /grants write permission/)
        assert.isFalse(existsSync(join(m.home, "sourced")))
        assert.strictEqual(statSync(dir).mode & 0o777, 0o777)
      }).pipe(Effect.scoped),
    )

    it.effect("loads the atomic writer from an installed legacy env file even while refresh is offline", () =>
      Effect.gen(function* () {
        const m = keyMachine({ loaded: false, env: { SCRO_GATE_URL: "http://127.0.0.1:1" } })
        yield* Effect.addFinalizer(() => Effect.sync(() => rmSync(m.home, { recursive: true, force: true })))
        const bundle = join(dirname(m.envFile), "ca-bundle.pem")
        const rememberFirstLoad = 'if [ ! -f "$HOME/first-bundle" ]; then cp -p "$HOME/.config/scro/ca-bundle.pem" "$HOME/first-bundle"; fi'
        const legacy = readFileSync(m.envFile, "utf8").replace(caBundleLine, () => `umask 077\n${legacyCABundleLine}\n${rememberFirstLoad}`)
        writeFileSync(m.envFile, legacy)
        const offline = yield* runCli({ url: "http://127.0.0.1:1", machine: m.layer, self }, "run", "--", "true")
        assert.deepStrictEqual([offline.code, offline.err], [0, []])
        assert.strictEqual(statSync(join(m.home, "first-bundle")).mode & 0o777, 0o644)
        assert.strictEqual(statSync(bundle).mode & 0o777, 0o644)
        assert.match(readFileSync(bundle, "utf8"), /proxy CA\n-----END CERTIFICATE-----\n$/)
        assert.strictEqual(readFileSync(m.envFile, "utf8"), legacy)
        assert.deepStrictEqual(readdirSync(dirname(m.envFile)).sort(), ["ca-bundle.pem", "ca.pem", "env"])
      }).pipe(Effect.scoped),
    )

    it.effect("refuses a safe-looking home below a writable non-sticky ancestor before sourcing", () =>
      Effect.gen(function* () {
        const parent = mkdtempSync(join(tmpdir(), "scro-home-parent-"))
        yield* Effect.addFinalizer(() => Effect.sync(() => rmSync(parent, { recursive: true, force: true })))
        const home = join(parent, "home")
        const dir = join(home, ".config", "scro")
        mkdirSync(dir, { recursive: true, mode: 0o700 })
        writeFileSync(join(dir, "env"), 'touch "$HOME/sourced"\n', { mode: 0o600 })
        const layer = Layer.succeed(AgentMachine, AgentMachine.of({
          cwd: home, home, etc: "/etc", env: { HOME: home, PATH: "/usr/bin:/bin", SCRO_GATE_URL: "http://127.0.0.1:1" },
        }))
        chmodSync(parent, 0o777)
        const refused = yield* runCli({ url: "http://127.0.0.1:1", machine: layer, self }, "run", "--", "true")
        assert.strictEqual(refused.code, 1)
        assert.match(refused.err.join("\n"), /scro-home-parent-.*grants write permission.*Run chmod go-w /)
        assert.isFalse(existsSync(join(home, "sourced")))
      }).pipe(Effect.scoped),
    )

    it.effect("a scro command inside --agent rewrites that agent's env file, never ~/.config/scro/env", () =>
      Effect.gen(function* () {
        const host = yield* serveFakeKeyHost({ setupLines: [...githubLines, typesafe] })
        const m = keyMachine({ loaded: false, env: { SCRO_GATE_URL: host.url } })
        const dir = join(m.home, ".config", "scro")
        writeFileSync(join(dir, "env.provision"), `${proxyLine("provision")}\nexport HCLOUD_TOKEN=scro-hcloud-main\n`, { mode: 0o600 })
        const before = readFileSync(m.envFile, "utf8")
        const nested = ["sh", "-c", '"$@" > "$HOME/out"', "sh", ...cli, "setup", "env"]
        const r = yield* runCli({ url: "http://127.0.0.1:1", machine: m.layer, self }, "run", "--agent", "provision", "--", ...nested)
        assert.deepStrictEqual([r.code, r.out], [0, []])
        assert.deepStrictEqual(r.err, ["scro run: ~/.config/scro/env.provision now sets SSL_CERT_FILE, REQUESTS_CA_BUNDLE, NO_PROXY, no_proxy, GH_TOKEN, TYPESAFE_API_KEY; it no longer sets HCLOUD_TOKEN."])
        assert.strictEqual(readFileSync(join(m.home, "out"), "utf8"), "~/.config/scro/env.provision is up to date.\n")
        assert.strictEqual(readFileSync(m.envFile, "utf8"), before)
        assert.strictEqual(readFileSync(join(dir, "env.provision"), "utf8"), envFileText(proxyLine("provision"), [...githubLines, typesafe]))
      }).pipe(Effect.scoped),
      15_000,
    )

    it.effect("says nothing and keeps the file when the read fails or is refused", () =>
      Effect.gen(function* () {
        const refused = yield* serveFakeKeyHost({ setupLines: [...githubLines, typesafe, "export X=$(id)"] })
        for (const url of ["http://127.0.0.1:1", refused.url]) {
          const m = keyMachine({ loaded: false, env: { SCRO_GATE_URL: url } })
          const before = readFileSync(m.envFile, "utf8")
          const r = yield* runCli({ url: "http://127.0.0.1:1", machine: m.layer, self }, "run", "--", "sh", "-c", script)
          assert.deepStrictEqual([r.code, r.out, r.err], [0, [], []], url)
          assert.strictEqual(readFileSync(m.envFile, "utf8"), before)
          assert.strictEqual(readFileSync(join(m.home, "out"), "utf8"), "")
        }
        assert.deepStrictEqual(refused.world.calls, ["GET /v1/setup-lines"])
      }).pipe(Effect.scoped),
    )
  })

  describe("proxyFromEnvFile", () => {
    it.effect("loads the env file for withdraw when HTTPS_PROXY is unset (C459/C460)", () =>
      Effect.gen(function* () {
        const { home, layer } = machine()
        const out = join(home, "withdraw-env.txt")
        const self = Layer.succeed(
          SelfCommand,
          SelfCommand.of({ argv: ["sh", "-c", `printf "%s|%s" "$HTTPS_PROXY" "$*" > "${out}"`, "sh"] }),
        )
        const result = yield* proxyFromEnvFile(["withdraw", "apr_test"]).pipe(Effect.provide(Layer.merge(layer, self)))
        assert.isTrue(Option.isSome(result))
        assert.strictEqual(Option.getOrUndefined(result), 0)
        assert.strictEqual(
          readFileSync(out, "utf8"),
          `https://laptop-claude:${token}@vault.example.com:8080|withdraw apr_test`,
        )
        // Noun-verb groups that call the proxy load it too, and scro add-key, whose wizard lists the agents.
        for (const args of [
          ["approval", "withdraw", "apr_test"],
          ["audit", "export"],
          ["bundle", "propose", "demo"],
          ["bundle", "list"],
          ["bundle", "show", "demo"],
          ["bundle", "request", "demo"],
          ["bundle", "revoke", "demo"],
          ["bundle", "delete", "demo", "--reason", "unused"],
          ["vault", "wait"],
          ["key", "list"],
          ["branch", "unfreeze", "o/r#1"],
          ["add-key", "--wizard"],
        ]) {
          const groupResult = yield* proxyFromEnvFile(args).pipe(Effect.provide(Layer.merge(layer, self)))
          assert.isTrue(Option.isSome(groupResult), args.join(" "))
          assert.strictEqual(Option.getOrUndefined(groupResult), 0)
          assert.strictEqual(readFileSync(out, "utf8"), `https://laptop-claude:${token}@vault.example.com:8080|${args.join(" ")}`)
        }
        // Non-proxy commands stay in-process.
        const local = yield* proxyFromEnvFile(["doctor"]).pipe(Effect.provide(Layer.merge(layer, self)))
        assert.isTrue(Option.isNone(local))
      }),
    )
  })

  describe("collectWholeAgentExecAndBinds shebang interpreter binding", () => {
    it("binds a separate version-manager shebang interpreter and refuses Documents/secret shebangs", async () => {
      const root = realpathSync(mkdtempSync(join(tmpdir(), "scro-shebang-")))
      try {
        const realHome = join(root, "home")
        const realScroDir = join(realHome, ".config", "scro")
        const checkoutRoot = join(realHome, "repo")
        const npmBin = join(realHome, ".npm-global", "bin")
        const npmLib = join(realHome, ".npm-global", "lib")
        const scroPkgBin = join(npmLib, "node_modules", "@scro", "cli", "bin")
        const nvmRoot = join(realHome, ".nvm", "versions", "node", "v24.0.0")
        const nvmBin = join(nvmRoot, "bin")
        const docsDir = join(realHome, "Documents", "tools")
        const sshDir = join(realHome, ".ssh")

        mkdirSync(realScroDir, { recursive: true, mode: 0o700 })
        mkdirSync(checkoutRoot, { recursive: true })
        mkdirSync(npmBin, { recursive: true })
        mkdirSync(scroPkgBin, { recursive: true })
        mkdirSync(nvmBin, { recursive: true })
        mkdirSync(docsDir, { recursive: true })
        mkdirSync(sshDir, { recursive: true, mode: 0o700 })

        writeFileSync(join(nvmBin, "node"), "#!/bin/sh\nexit 0\n", { mode: 0o755 })
        writeFileSync(join(scroPkgBin, "scro.mjs"), "#!/usr/bin/env node\nconsole.log('ok')\n", { mode: 0o755 })
        symlinkSync("../lib/node_modules/@scro/cli/bin/scro.mjs", join(npmBin, "scro"))

        const res = await collectWholeAgentExecAndBinds({
          selfArgv: ["/usr/bin/env", "true"],
          command: ["/bin/sh", "-c", "true"],
          sanitizedPath: `${npmBin}:${nvmBin}:/usr/bin:/bin`,
          realHome,
          realScroDir,
          checkoutRoot,
        })
        assert.isTrue(res.dirRoBinds.includes(npmLib), `expected ${npmLib} in dirRoBinds`)
        assert.isTrue(res.dirRoBinds.includes(npmBin), `expected ${npmBin} in dirRoBinds`)
        assert.isTrue(res.dirRoBinds.includes(nvmRoot), `expected ${nvmRoot} in dirRoBinds`)

        // Refuses shebangs pointing into ~/Documents or ~/.ssh.
        const docsExec = join(docsDir, "runner")
        const sshExec = join(sshDir, "helper")
        writeFileSync(docsExec, "#!/bin/sh\nexit 0\n", { mode: 0o755 })
        writeFileSync(sshExec, "#!/bin/sh\nexit 0\n", { mode: 0o755 })
        const evilDocs = join(checkoutRoot, "evil-docs.sh")
        const evilSsh = join(checkoutRoot, "evil-ssh.sh")
        writeFileSync(evilDocs, `#!${docsExec}\n`, { mode: 0o755 })
        writeFileSync(evilSsh, `#!${sshExec}\n`, { mode: 0o755 })

        for (const evil of [evilDocs, evilSsh]) {
          const evilRes = await collectWholeAgentExecAndBinds({
            selfArgv: ["/bin/sh"],
            command: [evil],
            sanitizedPath: `${docsDir}:/usr/bin:/bin`,
            realHome,
            realScroDir,
            checkoutRoot,
          })
          assert.isFalse(
            evilRes.extraRoBinds.some((b) => b.includes("/Documents") || b.includes("/.ssh")),
            `unexpected sensitive bind for ${evil}: ${JSON.stringify(evilRes.extraRoBinds)}`,
          )
        }
      } finally {
        rmSync(root, { recursive: true, force: true })
      }
    })
  })
})
