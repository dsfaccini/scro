/**
 * `scro setup env` (`docs/design/key-onboarding.md` §4.6, §6.3): rewrites
 * the env file this process uses (`envFileOf`) from `GET /v1/setup-lines`,
 * the setup lines of the credentials its capability token may use, and
 * keeps its `HTTPS_PROXY` line. When the file sets `SSL_CERT_DIR`, it also
 * makes the directory that line names (C248). `scro run` runs it first,
 * quietly.
 */
import { dirname } from "node:path"
import { Console, Effect, Result } from "effect"
import { type ClientError, ScroClient } from "../client"
import { AgentMachine, displayPath } from "../intake/source"
import { UsageError } from "../operations"
import { envFileOf, envFilePath, prepareEnvFile } from "../run"
import { escapeTerminal } from "../terminal"
import { type CertDir, certDirLine, ensureCertDir } from "./cert-dir"
import { readEnvFile, type Rewrite, rewritten, withEnvPublicationLock, writeEnvFile } from "./env-file"
import { trustEnvFile, trustSetup } from "./setup-trust"
import { keyPaths, setupLinesHeaders, SetupLinesReply } from "./wire"

/** How long the read before `scro run` may take: it must not hold up the command when the proxy process is away. */
export const runRefreshMillis = 3_000

/** `certs`: what became of the directory `SSL_CERT_DIR` names, when the env file sets it. */
export type SetupEnv = { readonly shown: string; readonly rewrite: Rewrite; readonly certs?: CertDir }

/** Rewrites the env file at `path`, by default this process's, or says why not; `shown` is its path as the person writes it. */
export const setupEnv = (
  options: { readonly timeoutMillis?: number; readonly path?: string } = {},
): Effect.Effect<SetupEnv, ClientError, ScroClient | AgentMachine> =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const setup = yield* Effect.result(prepareEnvFile(machine.home, options.path === undefined ? envFileOf(machine) : Effect.succeed(options.path)))
    if (Result.isFailure(setup)) {
      return { shown: displayPath(options.path ?? envFilePath(machine.home), machine.home), rewrite: { _tag: "Refused", reason: setup.failure } }
    }
    const { path } = setup.success
    const shown = displayPath(path, machine.home)
    const text = setup.success.exists ? yield* readEnvFile(path) : undefined
    if (text === undefined) {
      return { shown, rewrite: { _tag: "Refused", reason: `no env file at ${shown}. Run scro setup env --connect and paste the setup line the vault page prints for this machine's token first: it writes the env file` } }
    }
    const reply = yield* ScroClient.use((c) =>
      c.call("GET", keyPaths.setupLines, SetupLinesReply, {
        noNonce: true,
        headers: setupLinesHeaders,
        ...(options.timeoutMillis === undefined ? {} : { timeoutMillis: options.timeoutMillis }),
      }),
    )
    const next = rewritten(text, reply.lines)
    if (next._tag === "Refused") return { shown, rewrite: { _tag: "Refused", reason: `${shown}: ${next.reason}` } }
    const dir = dirname(path)
    if (next.rewrite._tag === "Changed") {
      const wrote = yield* Effect.result(Effect.gen(function* () {
        const verifiedDir = yield* trustSetup(machine.home)
        if (verifiedDir === undefined) return yield* Effect.fail("the scro config directory no longer exists")
        return yield* withEnvPublicationLock(verifiedDir, Effect.gen(function* () {
          const exists = yield* trustEnvFile(machine.home, path)
          if (!exists || (yield* readEnvFile(path)) !== text) {
            return yield* Effect.fail("the env file changed during refresh. Run scro setup env again")
          }
          yield* writeEnvFile(path, next.text)
        }))
      }))
      if (Result.isFailure(wrote)) return { shown, rewrite: { _tag: "Refused", reason: `${shown} could not be written: ${wrote.failure}` } }
    }
    if (!next.text.split("\n").includes(certDirLine)) return { shown, rewrite: next.rewrite }
    return { shown, rewrite: next.rewrite, certs: yield* ensureCertDir(dir) }
  })

const names = (list: ReadonlyArray<string>) => list.map(escapeTerminal).join(", ")

/** What `scro setup env` prints. */
export const setupEnvLine = ({ shown, rewrite }: SetupEnv): string => {
  switch (rewrite._tag) {
    case "Unchanged":
      return `${shown} is up to date.`
    case "Refused":
      return rewrite.reason
    case "Changed": {
      const parts = [
        ...(rewrite.added.length > 0 ? [`added ${names(rewrite.added)}`] : []),
        ...(rewrite.removed.length > 0 ? [`removed ${names(rewrite.removed)}`] : []),
      ]
      return parts.length === 0 ? `${shown}: updated; it sets the same names.` : `${shown}: ${parts.join("; ")}.`
    }
  }
}

/** What `scro setup env` prints on the directory `SSL_CERT_DIR` names, when it made it or could not. */
export const certDirMessage = (certs: CertDir | undefined): string | undefined => {
  switch (certs?._tag) {
    case undefined:
    case "InPlace":
      return undefined
    case "Written":
      return `Wrote ~/.config/scro/certs.${certs.hash}/${certs.hash}.0, a copy of the proxy CA, and pointed ~/.config/scro/certs, which SSL_CERT_DIR names, at it.`
    case "Failed":
      return `~/.config/scro/certs, which SSL_CERT_DIR names, is not set up: ${certs.reason}. Run the CA-only command from Show setup lines on the vault page.`
  }
}

/** What `scro run` prints on stderr when the file changed, else nothing. */
export const runRefreshLine = ({ shown, rewrite }: SetupEnv): string | undefined => {
  if (rewrite._tag !== "Changed") return undefined
  const sets = rewrite.added.length > 0 ? [`now sets ${names(rewrite.added)}`] : []
  const unsets = rewrite.removed.length > 0 ? [`${sets.length > 0 ? "it " : ""}no longer sets ${names(rewrite.removed)}`] : []
  return sets.length + unsets.length === 0
    ? `scro run: updated ${shown}; it sets the same names.`
    : `scro run: ${shown} ${[...sets, ...unsets].join("; ")}.`
}

/**
 * `scro setup env` in this process: its line on stdout. With `fromRun`, as
 * `scro run` runs it: a short read, `scro run`'s line on stderr when the file
 * changed, and nothing else, a failure included. `path` is the env file, by
 * default this process's.
 */
export const setupEnvInProcess = (fromRun: boolean, path?: string) =>
  Effect.gen(function* () {
    if (fromRun) {
      const done = yield* Effect.result(setupEnv({ timeoutMillis: runRefreshMillis }))
      const line = Result.isSuccess(done) ? runRefreshLine(done.success) : undefined
      if (line !== undefined) yield* Console.error(line)
      const certs = Result.isSuccess(done) ? certDirMessage(done.success.certs) : undefined
      if (certs !== undefined) yield* Console.error(`scro run: ${certs}`)
      return 0
    }
    const done = yield* setupEnv(path === undefined ? {} : { path })
    if (done.rewrite._tag === "Refused") return yield* new UsageError({ message: done.rewrite.reason })
    yield* Console.log(setupEnvLine(done))
    const certs = certDirMessage(done.certs)
    if (done.certs?._tag === "Failed" && certs !== undefined) return yield* new UsageError({ message: certs })
    if (certs !== undefined) yield* Console.log(certs)
    return 0
  })
