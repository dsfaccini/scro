/** Test helper: runs the `scro` command tree in process and returns its exit code and what it printed. */
import { BunServices } from "@effect/platform-bun"
import { Cause, ConfigProvider, Effect, Exit, Layer, Redacted, Runtime, type Terminal } from "effect"
import { TestConsole } from "effect/testing"
import { AttestationTransport } from "./attestation/live"
import { runScro } from "./cli"
import { ScroClient } from "./client"
import { ForwarderSystem } from "./forwarder/setup"
import { ServiceSystem } from "./gateway/setup"
import { LaptopSystem } from "./laptop/setup"
import { Ask, AskError } from "./intake/ask"
import { AgentMachine } from "./intake/source"
import { Clipboard, KeyInput, KeyInputError } from "./keys/key-input"
import { SelfCommand } from "./run"
import { MachineNetwork } from "./setup/mint-request"

export interface Run {
  readonly code: number
  readonly out: ReadonlyArray<string>
  readonly err: ReadonlyArray<string>
}

/** An `Ask` that answers from a script: each `confirm` takes the next answer, `code` the given code. */
export const scriptedAsk = (answers: { readonly confirm?: ReadonlyArray<boolean>; readonly code?: string }) => {
  const confirms = [...(answers.confirm ?? [])]
  const asked: Array<string> = []
  const layer = Layer.succeed(
    Ask,
    Ask.of({
      confirm: (message) =>
        Effect.suspend(() => {
          asked.push(message)
          const next = confirms.shift()
          return next === undefined ? Effect.fail(new AskError({ message: "no scripted answer" })) : Effect.succeed(next)
        }),
      code: Effect.suspend(() => {
        asked.push("code")
        return answers.code === undefined
          ? Effect.fail(new AskError({ message: "no scripted code" }))
          : Effect.succeed(answers.code)
      }),
    }),
  )
  return { layer, asked }
}

/**
 * A `KeyInput` that answers from a script: each hidden prompt takes the next
 * typed value, and quits once none is left. Without `typed`, there is no
 * terminal.
 */
export const scriptedKeys = (
  answers: {
    readonly isTTY?: boolean
    readonly text?: ReadonlyArray<string>
    readonly typed?: ReadonlyArray<string>
    readonly picked?: ReadonlyArray<string>
    readonly confirmed?: ReadonlyArray<boolean>
    readonly stdin?: string
    readonly typedWhileMuted?: boolean
  } = {},
) => {
  const texts = answers.text === undefined ? undefined : [...answers.text]
  const typed = answers.typed === undefined ? undefined : [...answers.typed]
  const picked = answers.picked === undefined ? undefined : [...answers.picked]
  const confirmed = answers.confirmed === undefined ? undefined : [...answers.confirmed]
  const isTTY = answers.isTTY ?? (answers.typed !== undefined || answers.picked !== undefined || answers.text !== undefined)
  const asked: Array<string> = []
  const layer = Layer.succeed(
    KeyInput,
    KeyInput.of({
      isTTY,
      text: (message, defaultValue) =>
        Effect.suspend(() => {
          asked.push(message)
          if (!isTTY) return Effect.fail(new KeyInputError({ reason: "no_terminal" }))
          const next = texts?.shift()
          if (next === undefined) {
            return defaultValue !== undefined && texts === undefined
              ? Effect.succeed(defaultValue)
              : Effect.fail(new KeyInputError({ reason: "stopped" }))
          }
          return Effect.succeed(next)
        }),
      hidden: (message) =>
        Effect.suspend(() => {
          asked.push(message)
          const next = typed?.shift()
          return next === undefined
            ? Effect.fail(new KeyInputError({ reason: typed === undefined ? "no_terminal" : "stopped" }))
            : Effect.succeed(Redacted.make(next))
        }),
      chooseAgent: (message) =>
        Effect.suspend(() => {
          asked.push(message)
          const next = picked?.shift()
          return next === undefined
            ? Effect.fail(new KeyInputError({ reason: picked === undefined && typed === undefined ? "no_terminal" : "stopped" }))
            : Effect.succeed(next)
        }),
      confirm: (message) =>
        Effect.suspend(() => {
          if (confirmed === undefined) return Effect.fail(new KeyInputError({ reason: "no_terminal" }))
          asked.push(message)
          const next = confirmed.shift()
          return next === undefined
            ? Effect.fail(new KeyInputError({ reason: "stopped" }))
            : Effect.succeed(next)
        }),
      line: Effect.sync(() => Redacted.make(answers.stdin ?? "")),
      all: (limit) => Effect.sync(() => new Uint8Array(new TextEncoder().encode(answers.stdin ?? "").subarray(0, limit + 1))),
      muted: (effect) => Effect.map(effect, (value) => ({ value, typed: answers.typedWhileMuted === true })),
    }),
  )
  return { layer, asked }
}

/** A clipboard that holds `text`; `state.cleared` says whether scro emptied it. */
export const fakeClipboard = (text?: string) => {
  const state: { text: string | undefined; cleared: boolean } = { text, cleared: false }
  const layer = Layer.succeed(
    Clipboard,
    Clipboard.of({
      read: Effect.sync(() => state.text),
      clear: Effect.sync(() => {
        state.text = ""
        state.cleared = true
        return true
      }),
    }),
  )
  return { layer, state }
}

/** A scro that exits 1 at once: no test reaches a proxy process through `scro run`'s refresh or a re-run unless it passes its own. */
export const failingSelf = Layer.succeed(SelfCommand, SelfCommand.of({ argv: ["false"] }))

/** A machine network with the given answers; by default no Tailscale and no name resolution, so no test reads the real network. */
export const offlineNetwork = (
  answers: { readonly tailnetIPv4?: string; readonly resolves?: Readonly<Record<string, ReadonlyArray<string>>> } = {},
) =>
  Layer.succeed(
    MachineNetwork,
    MachineNetwork.of({
      tailnetIPv4: Effect.succeed(answers.tailnetIPv4),
      resolveIPv4: (host) => Effect.succeed(answers.resolves?.[host] ?? []),
    }),
  )

/** Default test ServiceSystem: never touches the host's launchd or systemd. Its launchd has no job loaded, so `launchctl print` fails. */
export const inertServiceSystem = Layer.succeed(
  ServiceSystem,
  ServiceSystem.of({
    platform: "darwin",
    uid: () => 501,
    run: (argv) => Effect.succeed({ code: argv[1] === "print" ? 113 : 0, stdout: "", stderr: "" }),
    waitForStart: () => Effect.succeed({ started: true }),
  }),
)

/** Default test ForwarderSystem: points at a nonexistent path so tests never inspect the real host. */
export const inertForwarderSystem = Layer.succeed(
  ForwarderSystem,
  ForwarderSystem.of({
    platform: "darwin",
    paths: {
      user: "_scro",
      baseDir: "/nonexistent-scro-test-forwarder",
      storeDir: "/nonexistent-scro-test-forwarder/tokens",
      binaryPath: "/nonexistent-scro-test-forwarder/scro",
      statusPath: "/nonexistent-scro-test-forwarder/status.json",
      servicePath: "/nonexistent-scro-test-forwarder/dev.scro.forwarder.plist",
    },
    uid: () => 501,
    execPath: () => "/nonexistent-scro-test-forwarder/scro",
    isCompiledBinary: () => true,
    run: () => Effect.succeed({ code: 1, stdout: "", stderr: "not mocked" }),
    lookupUser: () => Effect.succeed(undefined),
    checkRootPath: () => Effect.succeed("not mocked"),
    checkProtectedStore: () => Effect.succeed("not mocked"),
    listPrivateRecords: () => Effect.fail("not mocked"),
    checkSourceBinary: () => Effect.succeed("not mocked"),
    ensureRootDir: () => Effect.fail("not mocked"),
    copyBinary: () => Effect.fail("not mocked"),
    writeStoreJson: () => Effect.fail("not mocked"),
    writeRootFile: () => Effect.fail("not mocked"),
    runUserHome: () => Effect.fail({ outcome: "unconfirmed", message: "not mocked" }),
    chown: () => Effect.succeed(undefined),
    chmod: () => Effect.succeed(undefined),
    isServiceRunning: () => Effect.succeed(false),
    waitForStart: () => Effect.succeed({ started: true }),
    fetchSetupLines: () => Effect.succeed(undefined),
    sudoUser: () => undefined,
    readSystemFile: () => Effect.succeed(undefined),
    tokenStatus: () => Effect.succeed("unknown"),
  }),
)

/** Default test LaptopSystem: points at a nonexistent path so tests never inspect the real host. */
export const inertLaptopSystem = Layer.succeed(
  LaptopSystem,
  LaptopSystem.of({
    platform: "darwin",
    paths: {
      user: "_scro",
      baseDir: "/nonexistent-scro-test-laptop",
      installDir: "/nonexistent-scro-test-laptop/laptop",
      proxyBinaryPath: "/nonexistent-scro-test-laptop/laptop/scro-proxy",
      gateBinaryPath: "/nonexistent-scro-test-laptop/laptop/scro-gate",
      proxyDataDir: "/nonexistent-scro-test-laptop/proxy",
      gateDataDir: "/nonexistent-scro-test-laptop/gate",
      runDir: "/nonexistent-scro-test-laptop/run",
      gateSeamSocketPath: "/nonexistent-scro-test-laptop/run/gate.sock",
      proxyFetchSocketPath: "/nonexistent-scro-test-laptop/run/fetch.sock",
      configPath: "/nonexistent-scro-test-laptop/laptop.json",
      launchConfigPath: "/nonexistent-scro-test-laptop/laptop-launch.json",
      seamSecretPath: "/nonexistent-scro-test-laptop/laptop-seam.secret",
      tlsDir: "/nonexistent-scro-test-laptop/tls",
      vaultTlsCertPath: "/nonexistent-scro-test-laptop/tls/vault-current/cert.pem",
      vaultTlsKeyPath: "/nonexistent-scro-test-laptop/tls/vault-current/key.pem",
      uiTlsCertPath: "/nonexistent-scro-test-laptop/tls/ui-current/cert.pem",
      uiTlsKeyPath: "/nonexistent-scro-test-laptop/tls/ui-current/key.pem",
      proxyServicePath: "/nonexistent-scro-test-laptop/dev.scro.proxy.plist",
      gateServicePath: "/nonexistent-scro-test-laptop/dev.scro.gate.plist",
    },
    forwarderPaths: {
      user: "_scro",
      baseDir: "/nonexistent-scro-test-forwarder",
      storeDir: "/nonexistent-scro-test-forwarder/tokens",
      binaryPath: "/nonexistent-scro-test-forwarder/scro",
      statusPath: "/nonexistent-scro-test-forwarder/status.json",
      servicePath: "/nonexistent-scro-test-forwarder/dev.scro.forwarder.plist",
    },
    euid: () => 501,
    env: () => ({}),
    execPath: () => "/nonexistent-scro-test-laptop/scro",
    run: () => Effect.succeed({ code: 1, stdout: "", stderr: "not mocked" }),
    lookupUser: () => Effect.succeed(undefined),
    checkSourceBinary: () => Effect.succeed("not mocked"),
    readRegularNoFollow: () => Effect.fail("not mocked"),
    inspectPrivateFile: () => Effect.succeed(undefined),
    ensureRootDir: () => Effect.fail("not mocked"),
    copyBinary: () => Effect.fail("not mocked"),
    copyAsset: () => Effect.fail("not mocked"),
    writeOwnedFile: () => Effect.fail("not mocked"),
    writeOwnedBytes: () => Effect.fail("not mocked"),
    writeOwnedJson: () => Effect.fail("not mocked"),
    writeTlsPair: () => Effect.fail("not mocked"),
    writeRootFile: () => Effect.fail("not mocked"),
    readTextFile: () => Effect.succeed(undefined),
    fileSha256: () => Effect.succeed(undefined),
    chown: () => Effect.succeed(undefined),
    chmod: () => Effect.succeed(undefined),
    mkdirOwned: () => Effect.fail("not mocked"),
    canBindIPv6: () => Effect.succeed(true),
    issueTailscaleCert: () => Effect.fail("not mocked"),
    awaitServicesReady: () => Effect.succeed({ ok: false, reason: "not mocked" }),
    resolvesLoopback: () => Effect.succeed(true),
    nowIso: () => "2026-01-01T00:00:00.000Z",
  }),
)

/** Runs `scro ...args` against `url`; `machine`, `network`, `ask` and `terminal` stand in for the agent machine and the person. */
export const runCli = (
  options: {
    readonly url: string
    readonly machine?: Layer.Layer<AgentMachine>
    readonly network?: Layer.Layer<MachineNetwork>
    readonly ask?: Layer.Layer<Ask>
    readonly keys?: Layer.Layer<KeyInput>
    readonly clipboard?: Layer.Layer<Clipboard>
    readonly self?: Layer.Layer<SelfCommand>
    readonly serviceSystem?: Layer.Layer<ServiceSystem>
    readonly forwarderSystem?: Layer.Layer<ForwarderSystem>
    readonly laptopSystem?: Layer.Layer<LaptopSystem>
    readonly attestationTransport?: Layer.Layer<AttestationTransport>
    readonly terminal?: Layer.Layer<Terminal.Terminal>
  },
  ...args: Array<string>
) =>
  Effect.gen(function* () {
    const outBefore = (yield* TestConsole.logLines).length
    const errBefore = (yield* TestConsole.errorLines).length
    const exit = yield* Effect.exit(runScro(args))
    const code = Exit.isSuccess(exit) ? 0 : Runtime.getErrorExitCode(Cause.squash(exit.cause))
    const out = (yield* TestConsole.logLines).slice(outBefore).map(String)
    const err = (yield* TestConsole.errorLines).slice(errBefore).map(String)
    return { code, out, err } satisfies Run
  }).pipe(
    Effect.provide(
      ScroClient.layer.pipe(
        Layer.provide(ConfigProvider.layer(ConfigProvider.fromEnv({ env: { SCRO_GATE_URL: options.url } }))),
      ),
    ),
    Effect.provide(options.machine ?? AgentMachine.layer),
    Effect.provide(options.network ?? offlineNetwork()),
    Effect.provide(options.ask ?? scriptedAsk({}).layer),
    Effect.provide(options.keys ?? scriptedKeys().layer),
    Effect.provide(options.clipboard ?? fakeClipboard().layer),
    Effect.provide(options.self ?? failingSelf),
    Effect.provide(options.serviceSystem ?? inertServiceSystem),
    Effect.provide(options.forwarderSystem ?? inertForwarderSystem),
    Effect.provide(options.laptopSystem ?? inertLaptopSystem),
    Effect.provide(options.attestationTransport ?? AttestationTransport.layer),
    Effect.provide(options.terminal === undefined ? BunServices.layer : Layer.merge(BunServices.layer, options.terminal)),
  )
