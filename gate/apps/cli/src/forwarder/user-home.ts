/**
 * Dropped-privilege helper for every filesystem operation `sudo scro setup forwarder`
 * performs inside `targetUser.home` (`~/.config/scro/ca.pem`, `certs`, and env files).
 *
 * When invoked by root via `bin.ts` (`__forwarder-user-home <uid> <gid>`), the child
 * immediately clears supplementary groups (`setgroups([gid])`) and drops to
 * `targetUser.uid`/`targetUser.gid` before reading stdin or touching any path, so the
 * kernel enforces `targetUser`'s own permissions on every path component and symlink.
 * No `chown` runs as root inside `targetUser.home`.
 */
import { spawn } from "node:child_process"
import { createHash } from "node:crypto"
import { constants } from "node:fs"
import { access, lstat, mkdir, open, readdir, readFile, readlink, unlink } from "node:fs/promises"
import { basename, dirname, join, relative, resolve, sep } from "node:path"
import { Effect, Option, Result, Schema } from "effect"
import { ConfinementModeSchema, writeConfinementConfig, writeConfinementConfigUnlocked } from "../confinement/config"
import { materializeCaBundle } from "../confinement/env-extract"
import { writeAtomically } from "../intake/rewrite"
import { isDisqualifiedCanaryPath } from "./canary-paths"
import { displayPath } from "../intake/source"
import { ensureCertDir } from "../keys/cert-dir"
import { envFileText, envLockOwnerPrefix, gitCredentialLines, isForwarderUrl, isSetupLine, proxyAgentId, proxyUrlOf, withEnvPublicationLock, writeEnvFile } from "../keys/env-file"
import { caLines } from "../keys/setup-proxy"
import { hasGroupWritableBundle, openTrustedEnvFile, prepareSetupDirectory, setupTrustMessage, verifySetupFile } from "../keys/setup-trust"
import { agentEnvFile, envFilePath, setupEnvFile } from "../run"

export const userHomeHelperArg = "__forwarder-user-home"

export const HomeDirectEndpointSchema = Schema.Struct({
  file: Schema.String,
  agent: Schema.optional(Schema.String),
  host: Schema.String,
  port: Schema.Int,
})
export type HomeDirectEndpoint = typeof HomeDirectEndpointSchema.Type

export const UserHomeRequestSchema = Schema.Union([
  Schema.Struct({
    op: Schema.Literal("read-setup-env"),
    home: Schema.String,
    agent: Schema.String,
  }),
  Schema.Struct({
    op: Schema.Literal("inspect-home-endpoints"),
    home: Schema.String,
  }),
  Schema.Struct({
    op: Schema.Literal("write-ca-certs"),
    home: Schema.String,
    caPem: Schema.String,
    expectedEndpoint: Schema.optional(Schema.Struct({ host: Schema.String, port: Schema.Int })),
    lockOwner: Schema.optional(Schema.String),
  }),
  Schema.Struct({
    op: Schema.Literal("release-env-lock"),
    home: Schema.String,
    lockOwner: Schema.String,
  }),
  Schema.Struct({
    op: Schema.Literal("write-setup-home"),
    home: Schema.String,
    agent: Schema.String,
    caPem: Schema.String,
    envPath: Schema.String,
    envBody: Schema.String,
    expectedEnvDigest: Schema.NullOr(Schema.String),
    expectedEndpoint: Schema.optional(Schema.Struct({ host: Schema.String, port: Schema.Int })),
    lockOwner: Schema.optional(Schema.String),
    confinement: Schema.optional(ConfinementModeSchema),
  }),
  Schema.Struct({
    op: Schema.Literal("write-confinement"),
    home: Schema.String,
    mode: ConfinementModeSchema,
    lockOwner: Schema.optional(Schema.String),
  }),
  Schema.Struct({
    op: Schema.Literal("write-env"),
    home: Schema.String,
    envPath: Schema.String,
    envBody: Schema.String,
    lockOwner: Schema.optional(Schema.String),
  }),
  Schema.Struct({
    op: Schema.Literal("preflight-rotation-env"),
    home: Schema.String,
    agent: Schema.String,
    expectedForwarderUrl: Schema.optional(Schema.String),
  }),
  Schema.Struct({
    op: Schema.Literal("rotate-env"),
    home: Schema.String,
    agent: Schema.String,
    envPath: Schema.optional(Schema.String),
    forwarderLine: Schema.String,
    lockOwner: Schema.optional(Schema.String),
  }),
  Schema.Struct({
    op: Schema.Literal("write-canary-file"),
    home: Schema.String,
    path: Schema.String,
    body: Schema.String,
    xdgConfigHome: Schema.optional(Schema.String),
  }),
  Schema.Struct({
    op: Schema.Literal("verify-canary-file"),
    home: Schema.String,
    path: Schema.String,
    xdgConfigHome: Schema.optional(Schema.String),
  }),
  Schema.Struct({
    op: Schema.Literal("remove-canary-file"),
    home: Schema.String,
    path: Schema.String,
    dev: Schema.Number,
    ino: Schema.Number,
    sha256: Schema.String,
    xdgConfigHome: Schema.optional(Schema.String),
  }),
])
export type UserHomeRequest = typeof UserHomeRequestSchema.Type

export const UserHomeResponseSchema = Schema.Union([
  Schema.Struct({
    ok: Schema.Literal(true),
    envPath: Schema.optional(Schema.String),
    existingText: Schema.optional(Schema.NullOr(Schema.String)),
    envDigest: Schema.optional(Schema.NullOr(Schema.String)),
    forwarderUrlDigest: Schema.optional(Schema.String),
    matchesForwarderUrl: Schema.optional(Schema.Boolean),
    directEndpoints: Schema.optional(Schema.Array(HomeDirectEndpointSchema)),
    canaryReceipt: Schema.optional(
      Schema.Struct({
        dev: Schema.Number,
        ino: Schema.Number,
        sha256: Schema.String,
      }),
    ),
    removed: Schema.optional(Schema.Boolean),
  }),
  Schema.Struct({
    ok: Schema.Literal(false),
    error: Schema.String,
    code: Schema.optional(
      Schema.Union([
        Schema.Literal("endpoint-conflict"),
        Schema.Literal("env-lock"),
        Schema.Literal("partial-write"),
        Schema.Literal("unconfirmed"),
      ]),
    ),
  }),
])
export type UserHomeResponse = typeof UserHomeResponseSchema.Type
export type UserHomeSuccess = Extract<UserHomeResponse, { readonly ok: true }>
export interface UserHomeFailure {
  readonly outcome: "refused" | "unconfirmed"
  readonly message: string
  readonly code?: "endpoint-conflict" | "env-lock" | "partial-write" | "unconfirmed"
  readonly lockCleanup?: "released" | "foreign" | "unconfirmed"
}

/** Keeps only valid `isSetupLine` lines from `envText` (never arbitrary file contents) and prepends `forwarderLine`. */
export const buildRotatedEnvBody = (envText: string | undefined, forwarderLine: string): string => {
  const kept = (envText ?? "")
    .split("\n")
    .filter((line) => line !== "" && isSetupLine(line) && !gitCredentialLines.includes(line))
  const tail = kept.length > 0 ? kept : caLines
  return envFileText(forwarderLine, tail)
}

/** For ops that never read `ca-bundle.pem`: one its group can write waits for `write-setup-home` to rebuild it. */
const prepareForwarderSetup = (home: string, create = false) =>
  prepareSetupDirectory(home, create, undefined, { replacesBundle: true })

const rotationEnv = async (home: string, agent: string, dir: string) => {
  await verifySetupFile(home, envFilePath(home))
  const path = await Effect.runPromise(agentEnvFile(home, agent))
  if (dirname(path) !== dir) throw new Error(`${path} is outside ${dir}`)
  const exists = await verifySetupFile(home, path)
  await access(dir, constants.W_OK | constants.X_OK)
  return { envPath: path, contents: exists ? await readFile(path) : null }
}

const simpleProxyAssign = /^(?:export\s+)?(HTTPS_PROXY|https_proxy)=(.*)$/
const anyProxyAssign = /(?:^|[\s;|&(])(?:HTTPS_PROXY|https_proxy)=/
const singleQuotedValue = /^'([^']*)'$/
const doubleQuotedValue = /^"([^"\\$`]*)"$/
const bareWordValue = /^([^\s"'\\$`;&|()<>#]+)$/
const upperProxyAlias = /^(?:"\$(?:HTTPS_PROXY|\{HTTPS_PROXY\})"|\$(?:HTTPS_PROXY|\{HTTPS_PROXY\}))$/
const lowerProxyAlias = /^(?:"\$(?:https_proxy|\{https_proxy\})"|\$(?:https_proxy|\{https_proxy\}))$/

type InspectHomeResult =
  | { readonly ok: true; readonly directEndpoints: ReadonlyArray<HomeDirectEndpoint> }
  | { readonly ok: false; readonly error: string }

/**
 * Inspects every trusted `env` and `env.*` file in `dir` for direct proxy endpoints,
 * recognizing both `HTTPS_PROXY` and `https_proxy` assignments and failing closed on
 * any profile whose effective endpoint cannot be determined. Returns endpoint metadata
 * only, never credentials, tokens, or raw file lines.
 */
const inspectHomeDirectEndpoints = async (home: string, dir: string): Promise<InspectHomeResult> => {
  const entries = await readdir(dir)
  const envNames = entries.filter((n) => n === "env" || n.startsWith("env.")).sort()
  const directEndpoints: Array<HomeDirectEndpoint> = []
  for (const name of envNames) {
    const path = join(dir, name)
    const unknownEndpoint = `could not determine proxy endpoint in ${displayPath(path, home)}`
    const handle = await openTrustedEnvFile(home, path)
    let text: string
    try {
      text = await handle.readFile("utf8")
    } finally {
      await handle.close()
    }
    let hasNonCommentLine = false
    let sawAnyProxy = false
    let hasUpper = false
    let hasLower = false
    const seenInFile = new Set<string>()
    for (const line of text.split("\n")) {
      const trimmed = line.trim()
      if (trimmed === "" || trimmed.startsWith("#")) continue
      hasNonCommentLine = true
      const match = simpleProxyAssign.exec(trimmed)
      if (match === null) {
        if (anyProxyAssign.test(trimmed)) return { ok: false, error: unknownEndpoint }
        continue
      }
      const varName = match[1]
      const rhs = (match[2] ?? "").trim()
      if (rhs === "" || rhs === '""' || rhs === "''") continue
      if (varName === "https_proxy" && upperProxyAlias.test(rhs)) {
        if (!hasUpper) return { ok: false, error: unknownEndpoint }
        hasLower = true
        sawAnyProxy = true
        continue
      }
      if (varName === "HTTPS_PROXY" && lowerProxyAlias.test(rhs)) {
        if (!hasLower) return { ok: false, error: unknownEndpoint }
        hasUpper = true
        sawAnyProxy = true
        continue
      }
      const literal = singleQuotedValue.exec(rhs)?.[1] ?? doubleQuotedValue.exec(rhs)?.[1] ?? bareWordValue.exec(rhs)?.[1]
      if (literal === undefined) return { ok: false, error: unknownEndpoint }
      if (literal === "") continue
      sawAnyProxy = true
      if (varName === "HTTPS_PROXY") hasUpper = true
      else hasLower = true
      if (isForwarderUrl(literal)) continue
      let parsed: URL
      try {
        parsed = new URL(literal)
      } catch {
        return { ok: false, error: unknownEndpoint }
      }
      if (parsed.protocol !== "https:") return { ok: false, error: unknownEndpoint }
      const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase()
      const port = parsed.port === "" ? 443 : Number(parsed.port)
      if (host === "" || !Number.isInteger(port) || port < 1 || port > 65535) {
        return { ok: false, error: unknownEndpoint }
      }
      const agent = proxyAgentId(literal)
      const dedupeKey = `${agent ?? ""}\0${host}\0${port}`
      if (seenInFile.has(dedupeKey)) continue
      seenInFile.add(dedupeKey)
      directEndpoints.push({ file: name, ...(agent === undefined ? {} : { agent }), host, port })
    }
    if (hasNonCommentLine && !sawAnyProxy) {
      return { ok: false, error: unknownEndpoint }
    }
  }
  return { ok: true, directEndpoints }
}

/**
 * Walks every ancestor directory from `home` down to `dirname(targetPath)`,
 * rejecting any symlink or non-directory component before creating, reading,
 * or unlinking a canary file. When `createMissing` is true, creates missing
 * segments one at a time with mode `0o700` and re-verifies each with `lstat`.
 */
const verifyNoSymlinkAncestors = async (
  home: string,
  targetPath: string,
  createMissing: boolean,
): Promise<string> => {
  const absHome = resolve(home)
  const absTarget = resolve(targetPath)
  const rel = relative(absHome, absTarget)
  if (rel === "" || rel.startsWith("..") || rel.startsWith(sep)) {
    throw new Error(`canary path ${targetPath} is outside home directory`)
  }
  const homeInfo = await lstat(absHome)
  if (homeInfo.isSymbolicLink() || !homeInfo.isDirectory()) {
    throw new Error("home directory is a symlink or not a directory")
  }
  const segments = rel.split(sep).slice(0, -1)
  let current = absHome
  for (const segment of segments) {
    current = join(current, segment)
    try {
      const info = await lstat(current)
      if (info.isSymbolicLink() || !info.isDirectory()) {
        throw new Error(`refused symlink or non-directory ancestor: ${current}`)
      }
    } catch (err) {
      if (err instanceof Error && "code" in err && err.code === "ENOENT") {
        if (!createMissing) {
          throw err
        }
        await mkdir(current, { mode: 0o700 })
        const created = await lstat(current)
        if (created.isSymbolicLink() || !created.isDirectory()) {
          throw new Error(`refused symlink or non-directory ancestor: ${current}`)
        }
      } else {
        throw err
      }
    }
  }
  return absTarget
}

const lockOwnerShape = /^[0-9a-f]{32}$/

/**
 * Releases `~/.config/scro/.env-lock` only when it is a user-owned symbolic link whose
 * atomic target strictly equals `owner:<lockOwner>`. Never touches directory locks
 * (`mkdir` from CLI or vault shell commands), regular files, or another helper's lock.
 */
const releaseOwnedEnvLock = async (_home: string, dir: string, lockOwner: string): Promise<UserHomeResponse> => {
  if (!lockOwnerShape.test(lockOwner)) {
    return { ok: false, error: "invalid env lock owner token" }
  }
  const lockPath = join(dir, ".env-lock")
  let info: Awaited<ReturnType<typeof lstat>>
  try {
    info = await lstat(lockPath)
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") return { ok: true }
    return { ok: false, error: error instanceof Error ? error.message : String(error) }
  }
  const uid = process.geteuid?.()
  if (!info.isSymbolicLink() || (uid !== undefined && info.uid !== uid)) {
    return { ok: false, error: "env lock belongs to another process" }
  }
  let target: string
  try {
    target = await readlink(lockPath)
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") return { ok: true }
    return { ok: false, error: error instanceof Error ? error.message : String(error) }
  }
  if (target !== `${envLockOwnerPrefix}${lockOwner}`) {
    return { ok: false, error: "env lock belongs to another process" }
  }
  await unlink(lockPath).catch((error: unknown) => {
    if (!(error instanceof Error && "code" in error && error.code === "ENOENT")) throw error
  })
  return { ok: true }
}

/** Executes one user-home operation directly in the current (already-unprivileged) process. */
export const executeUserHomeOp = async (
  req: UserHomeRequest,
  writeEnv = writeEnvFile,
  hooks?: { readonly afterEnvLock?: () => Promise<void>; readonly writeCa?: typeof writeAtomically },
): Promise<UserHomeResponse> => {
  try {
    if (req.op === "read-setup-env") {
      const dir = await prepareForwarderSetup(req.home)
      // write-setup-home refuses an env file it cannot trust or read an endpoint from: refuse it here, before setup changes anything.
      const inspected = dir === undefined ? undefined : await inspectHomeDirectEndpoints(req.home, dir)
      if (inspected?.ok === false) return inspected
      await verifySetupFile(req.home, envFilePath(req.home))
      const envPath = await Effect.runPromise(setupEnvFile(req.home, req.agent))
      const exists = await verifySetupFile(req.home, envPath)
      const contents = exists ? await readFile(envPath) : null
      const envDigest = contents === null ? null : createHash("sha256").update(contents).digest("hex")
      return { ok: true, envPath, existingText: contents === null ? null : contents.toString("utf8"), envDigest }
    }
    if (req.op === "inspect-home-endpoints") {
      const dir = await prepareSetupDirectory(req.home)
      if (dir === undefined) return { ok: true, directEndpoints: [] }
      return await inspectHomeDirectEndpoints(req.home, dir)
    }
    if (req.op === "release-env-lock") {
      const dir = await prepareForwarderSetup(req.home)
      if (dir === undefined) return { ok: true }
      return await releaseOwnedEnvLock(req.home, dir, req.lockOwner)
    }
    const prepare = req.op === "write-setup-home" ? prepareForwarderSetup : prepareSetupDirectory
    const dir = await prepare(req.home, true)
    if (dir === undefined) throw new Error("Could not create ~/.config/scro")
    switch (req.op) {
      case "write-ca-certs": {
        const expectedEndpoint = req.expectedEndpoint
        const lockOwner = req.lockOwner
        if (lockOwner !== undefined && !lockOwnerShape.test(lockOwner)) {
          return { ok: false, error: "invalid env lock owner token" }
        }
        const publication = withEnvPublicationLock(
          dir,
          Effect.tryPromise({
            try: async (): Promise<UserHomeResponse> => {
              await hooks?.afterEnvLock?.()
              const verifiedDir = await prepareSetupDirectory(req.home, true)
              if (verifiedDir === undefined) {
                return { ok: false, error: "Could not create ~/.config/scro" }
              }
              if (expectedEndpoint !== undefined) {
                const inspected = await inspectHomeDirectEndpoints(req.home, verifiedDir)
                if (!inspected.ok) return inspected
                const target = `${expectedEndpoint.host.toLowerCase()}:${expectedEndpoint.port}`
                const conflicting = inspected.directEndpoints.filter(
                  (d) => `${d.host.toLowerCase()}:${d.port}` !== target,
                )
                if (conflicting.length > 0) {
                  const others = conflicting
                    .map((d) => `${d.agent ?? d.file} (${d.host}:${d.port}, direct ${d.file})`)
                    .join(", ")
                  return {
                    ok: false,
                    code: "endpoint-conflict",
                    error: `~/.config/scro/ca.pem also serves another configured proxy endpoint (${others})`,
                  }
                }
              }
              const caPath = join(verifiedDir, "ca.pem")
              await writeAtomically(caPath, new TextEncoder().encode(req.caPem), 0o644, "ca")
              const certs = await Effect.runPromise(ensureCertDir(verifiedDir))
              if (certs._tag === "Failed") {
                return { ok: false, error: `could not set up ${join(verifiedDir, "certs")}: ${certs.reason}` }
              }
              return { ok: true }
            },
            catch: (error): UserHomeResponse => ({
              ok: false,
              error: error instanceof Error ? error.message : String(error),
            }),
          }),
          lockOwner,
        )
        const result = await Effect.runPromise(Effect.result(publication))
        if (Result.isFailure(result)) {
          if (typeof result.failure === "string") {
            return result.failure.includes(".env-lock")
              ? { ok: false, code: "env-lock", error: result.failure }
              : { ok: false, error: result.failure }
          }
          return result.failure
        }
        return result.success
      }
      case "write-setup-home": {
        if (req.lockOwner !== undefined && !lockOwnerShape.test(req.lockOwner)) {
          return { ok: false, error: "invalid env lock owner token" }
        }
        let caWriteAttempted = false
        let wroteCa = false
        let wroteCerts = false
        const caDisplay = displayPath(join(dir, "ca.pem"), req.home)
        const certsDisplay = displayPath(join(dir, "certs"), req.home)
        const envDisplay = displayPath(req.envPath, req.home)
        const publication = withEnvPublicationLock(
          dir,
          Effect.tryPromise({
            try: async (): Promise<UserHomeResponse> => {
              await hooks?.afterEnvLock?.()
              const verifiedDir = await prepareForwarderSetup(req.home, true)
              if (verifiedDir === undefined) {
                return { ok: false, error: "Could not create ~/.config/scro" }
              }
              await verifySetupFile(req.home, envFilePath(req.home))
              const selectedPath = await Effect.runPromise(setupEnvFile(req.home, req.agent))
              if (dirname(selectedPath) !== verifiedDir) {
                return { ok: false, error: `${selectedPath} is outside ${verifiedDir}` }
              }
              if (selectedPath !== req.envPath) {
                return { ok: false, error: "The env file selected for setup changed during setup. Retry setup" }
              }
              const exists = await verifySetupFile(req.home, selectedPath)
              const currentDigest = exists
                ? createHash("sha256").update(await readFile(selectedPath)).digest("hex")
                : null
              if (currentDigest !== req.expectedEnvDigest) {
                return { ok: false, error: "The selected env file changed during setup. Retry setup" }
              }
              if (req.expectedEndpoint !== undefined) {
                const inspected = await inspectHomeDirectEndpoints(req.home, verifiedDir)
                if (!inspected.ok) return inspected
                const replacingFile = basename(selectedPath)
                const target = `${req.expectedEndpoint.host.toLowerCase()}:${req.expectedEndpoint.port}`
                const conflicting = inspected.directEndpoints.filter(
                  (d) => d.file !== replacingFile && `${d.host.toLowerCase()}:${d.port}` !== target,
                )
                if (conflicting.length > 0) {
                  const others = conflicting
                    .map((d) => `${d.agent ?? d.file} (${d.host}:${d.port}, direct ${d.file})`)
                    .join(", ")
                  return {
                    ok: false,
                    code: "endpoint-conflict",
                    error: `~/.config/scro/ca.pem also serves another configured proxy endpoint (${others})`,
                  }
                }
              }
              const caPath = join(verifiedDir, "ca.pem")
              const writeCa = hooks?.writeCa ?? writeAtomically
              caWriteAttempted = true
              await writeCa(caPath, new TextEncoder().encode(req.caPem), 0o644, "ca", {
                onRenamed: () => {
                  wroteCa = true
                },
              })
              wroteCa = true
              const certs = await Effect.runPromise(ensureCertDir(verifiedDir))
              if (certs._tag === "Failed") {
                return {
                  ok: false,
                  code: "partial-write",
                  error: `wrote ${caDisplay}, but could not set up ${certsDisplay}: ${certs.reason}`,
                }
              }
              wroteCerts = true
              // Built from the system roots and the CA just written: nothing the group wrote carries over.
              if (await hasGroupWritableBundle(verifiedDir)) {
                try {
                  await materializeCaBundle(req.home)
                } catch (error) {
                  return {
                    ok: false,
                    code: "partial-write",
                    error: `wrote ${caDisplay} and ${certsDisplay}, but could not rebuild ca-bundle.pem: ${error instanceof Error ? error.message : String(error)}`,
                  }
                }
              }
              await Effect.runPromise(
                writeEnv(selectedPath, req.envBody).pipe(Effect.mapError((m) => new Error(m))),
              )
              if (req.confinement !== undefined) {
                await writeConfinementConfigUnlocked(verifiedDir, req.confinement)
              }
              return { ok: true, envPath: selectedPath }
            },
            catch: (error): UserHomeResponse => {
              const reason = error instanceof Error ? error.message : String(error)
              if (wroteCerts) {
                return {
                  ok: false,
                  code: "partial-write",
                  error: `wrote ${caDisplay} and ${certsDisplay}, but could not write ${envDisplay}: ${reason}`,
                }
              }
              if (wroteCa) {
                return {
                  ok: false,
                  code: "partial-write",
                  error: `wrote ${caDisplay}, but could not finish setup: ${reason}`,
                }
              }
              if (caWriteAttempted) {
                return {
                  ok: false,
                  code: "unconfirmed",
                  error: `could not confirm whether ${caDisplay} was updated: ${reason}`,
                }
              }
              return { ok: false, error: setupTrustMessage(error) }
            },
          }),
          req.lockOwner,
        )
        const result = await Effect.runPromise(Effect.result(publication))
        if (Result.isFailure(result)) {
          if (typeof result.failure === "string") {
            return result.failure.includes(".env-lock")
              ? { ok: false, code: "env-lock", error: result.failure }
              : { ok: false, error: result.failure }
          }
          return result.failure
        }
        return result.success
      }
      case "write-confinement": {
        if (req.lockOwner !== undefined && !lockOwnerShape.test(req.lockOwner)) {
          return { ok: false, error: "invalid env lock owner token" }
        }
        try {
          await writeConfinementConfig(
            req.home,
            req.mode,
            req.lockOwner === undefined ? undefined : { lockOwner: req.lockOwner },
          )
          return { ok: true }
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error)
          return message.includes(".env-lock")
            ? { ok: false, code: "env-lock", error: message }
            : { ok: false, error: message }
        }
      }
      case "write-env": {
        if (dirname(req.envPath) !== dir) {
          return { ok: false, error: `${req.envPath} is outside ${dir}` }
        }
        if (req.lockOwner !== undefined && !lockOwnerShape.test(req.lockOwner)) {
          return { ok: false, error: "invalid env lock owner token" }
        }
        const publication = withEnvPublicationLock(
          dir,
          Effect.gen(function* () {
            yield* Effect.tryPromise({
              try: () => verifySetupFile(req.home, req.envPath),
              catch: setupTrustMessage,
            })
            yield* writeEnv(req.envPath, req.envBody).pipe(Effect.mapError((message) => setupTrustMessage(new Error(message))))
            return req.envPath
          }),
          req.lockOwner,
        )
        const result = await Effect.runPromise(Effect.result(publication))
        return Result.isSuccess(result)
          ? { ok: true, envPath: result.success }
          : result.failure.includes(".env-lock")
            ? { ok: false, code: "env-lock", error: result.failure }
            : { ok: false, error: result.failure }
      }
      case "preflight-rotation-env": {
        const { envPath, contents } = await rotationEnv(req.home, req.agent, dir)
        const envDigest = contents === null ? null : createHash("sha256").update(contents).digest("hex")
        const url = contents === null ? undefined : proxyUrlOf(contents.toString("utf8"))
        const forwarderUrlDigest = url !== undefined && isForwarderUrl(url) ? createHash("sha256").update(url).digest("hex") : undefined
        const matchesForwarderUrl = req.expectedForwarderUrl !== undefined && url === req.expectedForwarderUrl
        return { ok: true, envPath, envDigest, ...(forwarderUrlDigest === undefined ? {} : { forwarderUrlDigest }), matchesForwarderUrl }
      }
      case "rotate-env": {
        if (req.lockOwner !== undefined && !lockOwnerShape.test(req.lockOwner)) {
          return { ok: false, error: "invalid env lock owner token" }
        }
        const publication = withEnvPublicationLock(
          dir,
          Effect.gen(function* () {
            const selected = yield* Effect.tryPromise({
              try: () => rotationEnv(req.home, req.agent, dir),
              catch: setupTrustMessage,
            })
            if (req.envPath !== undefined && selected.envPath !== req.envPath) {
              return yield* Effect.fail("The env file selected for rotation changed after verification. Retry rotation")
            }
            const body = buildRotatedEnvBody(selected.contents?.toString("utf8"), req.forwarderLine)
            yield* writeEnv(selected.envPath, body).pipe(Effect.mapError((message) => setupTrustMessage(new Error(message))))
            return selected.envPath
          }),
          req.lockOwner,
        )
        const result = await Effect.runPromise(Effect.result(publication))
        return Result.isSuccess(result)
          ? { ok: true, envPath: result.success }
          : result.failure.includes(".env-lock")
            ? { ok: false, code: "env-lock", error: result.failure }
            : { ok: false, error: result.failure }
      }
      case "write-canary-file": {
        const xdg = req.xdgConfigHome ?? process.env["XDG_CONFIG_HOME"]
        if (isDisqualifiedCanaryPath(req.path, req.home, xdg)) {
          return { ok: false, error: `refused disqualified canary path: ${req.path}` }
        }
        const safePath = await verifyNoSymlinkAncestors(req.home, req.path, true)
        const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW
        const handle = await open(safePath, flags, 0o600)
        try {
          const buf = Buffer.from(req.body, "utf8")
          await handle.writeFile(buf)
          await handle.sync()
          const st = await handle.stat()
          const sha256 = createHash("sha256").update(buf).digest("hex")
          return { ok: true, canaryReceipt: { dev: st.dev, ino: st.ino, sha256 } }
        } finally {
          await handle.close()
        }
      }
      case "verify-canary-file": {
        const xdg = req.xdgConfigHome ?? process.env["XDG_CONFIG_HOME"]
        if (isDisqualifiedCanaryPath(req.path, req.home, xdg)) {
          return { ok: false, error: `refused disqualified canary path: ${req.path}` }
        }
        const safePath = await verifyNoSymlinkAncestors(req.home, req.path, false)
        const handle = await open(safePath, constants.O_RDONLY | constants.O_NOFOLLOW)
        try {
          const st = await handle.stat()
          if (!st.isFile()) return { ok: false, error: "canary path is not a regular file" }
          const data = await handle.readFile()
          const sha256 = createHash("sha256").update(data).digest("hex")
          return { ok: true, canaryReceipt: { dev: st.dev, ino: st.ino, sha256 } }
        } finally {
          await handle.close()
        }
      }
      case "remove-canary-file": {
        const xdg = req.xdgConfigHome ?? process.env["XDG_CONFIG_HOME"]
        if (isDisqualifiedCanaryPath(req.path, req.home, xdg)) {
          return { ok: false, error: `refused disqualified canary path: ${req.path}` }
        }
        try {
          const safePath = await verifyNoSymlinkAncestors(req.home, req.path, false)
          const handle = await open(safePath, constants.O_RDONLY | constants.O_NOFOLLOW)
          let matches = false
          try {
            const st = await handle.stat()
            if (st.isFile() && st.dev === req.dev && st.ino === req.ino) {
              const data = await handle.readFile()
              const sha256 = createHash("sha256").update(data).digest("hex")
              matches = sha256 === req.sha256
            }
          } finally {
            await handle.close()
          }
          if (!matches) {
            // Never delete a user-edited or replaced file.
            return { ok: true, removed: false }
          }
          await unlink(safePath)
          return { ok: true, removed: true }
        } catch (err) {
          if (err instanceof Error && "code" in err && err.code === "ENOENT") {
            return { ok: true, removed: false }
          }
          throw err
        }
      }
    }
  } catch (error) {
    if (req.op === "write-ca-certs" || req.op === "inspect-home-endpoints" || req.op === "release-env-lock") {
      return { ok: false, error: error instanceof Error ? error.message : String(error) }
    }
    return { ok: false, error: setupTrustMessage(error) }
  }
}

const parseId = (raw: string | undefined, allowZero: boolean): number | undefined => {
  if (raw === undefined || !/^\d+$/.test(raw)) return undefined
  const n = Number(raw)
  if (!Number.isSafeInteger(n)) return undefined
  return allowZero ? n >= 0 ? n : undefined : n > 0 ? n : undefined
}

const readStdinUtf8 = (): Promise<string> =>
  new Promise((resolveStdin, rejectStdin) => {
    const chunks: Array<Buffer> = []
    let total = 0
    process.stdin.on("data", (chunk: Buffer) => {
      total += chunk.length
      if (total > 512 * 1024) {
        rejectStdin(new Error("user-home helper stdin exceeded 512 KB"))
        return
      }
      chunks.push(chunk)
    })
    process.stdin.once("end", () => resolveStdin(Buffer.concat(chunks).toString("utf8")))
    process.stdin.once("error", rejectStdin)
    process.stdin.resume()
  })

/**
 * Entrypoint invoked by `bin.ts` when `process.argv[2] === "__forwarder-user-home"`.
 * Irreversibly drops supplementary groups, GID, and UID before reading stdin,
 * failing closed if any privilege-drop or verification API is missing.
 */
export const runUserHomeHelperCli = async (args: ReadonlyArray<string>): Promise<number> => {
  const uid = parseId(args[0], false)
  const gid = parseId(args[1], true)
  if (uid === undefined || gid === undefined) {
    process.stdout.write(`${JSON.stringify({ ok: false, error: "invalid uid/gid arguments" })}\n`)
    return 1
  }
  const needsDrop =
    (typeof process.getuid === "function" && process.getuid() === 0) ||
    (typeof process.geteuid === "function" && process.geteuid() === 0)
  if (needsDrop) {
    if (
      typeof process.setgroups !== "function" ||
      typeof process.setgid !== "function" ||
      typeof process.setuid !== "function" ||
      typeof process.getgroups !== "function" ||
      typeof process.getuid !== "function" ||
      typeof process.geteuid !== "function" ||
      typeof process.getgid !== "function" ||
      typeof process.getegid !== "function"
    ) {
      process.stdout.write(`${JSON.stringify({ ok: false, error: "runtime lacks required POSIX privilege-drop APIs" })}\n`)
      return 1
    }
    try {
      process.setgroups([gid])
      process.setgid(gid)
      process.setuid(uid)
      const groups = process.getgroups()
      if (
        process.getuid() !== uid ||
        process.geteuid() !== uid ||
        process.getgid() !== gid ||
        process.getegid() !== gid ||
        groups.length !== 1 ||
        groups[0] !== gid
      ) {
        process.stdout.write(`${JSON.stringify({ ok: false, error: "failed to verify dropped privileges to target user" })}\n`)
        return 1
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      process.stdout.write(`${JSON.stringify({ ok: false, error: `privilege drop failed: ${message}` })}\n`)
      return 1
    }
  }
  let raw: string
  try {
    raw = await readStdinUtf8()
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    process.stdout.write(`${JSON.stringify({ ok: false, error: message })}\n`)
    return 1
  }
  const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(UserHomeRequestSchema))(raw)
  if (Option.isNone(decoded)) {
    process.stdout.write(`${JSON.stringify({ ok: false, error: "invalid user-home request payload" })}\n`)
    return 1
  }
  const deferTerm =
    decoded.value.op === "write-ca-certs" ||
    decoded.value.op === "write-setup-home" ||
    decoded.value.op === "write-confinement" ||
    decoded.value.op === "write-env" ||
    decoded.value.op === "rotate-env"
  const onSigterm = () => undefined
  if (deferTerm) process.on("SIGTERM", onSigterm)
  let res: UserHomeResponse
  try {
    res = await executeUserHomeOp(decoded.value)
  } finally {
    if (deferTerm) process.off("SIGTERM", onSigterm)
  }
  process.stdout.write(`${JSON.stringify(res)}\n`)
  return res.ok ? 0 : 1
}

const maxHelperBytes = 512 * 1024

/**
 * Spawns the root-owned `binaryPath` helper to run `req` irreversibly as `user.uid:user.gid`,
 * passing the JSON payload over stdin (never argv or environment).
 * Enforces an explicit deadline (`timeoutMs`, escalating `SIGTERM` -> `SIGKILL` after
 * `killGraceMs` and awaiting `close`) so a stalled helper that ignores `SIGTERM` cannot
 * outlive its bound even inside an uninterruptible caller wait. On interruption, stops
 * and reaps the child before returning so outer setup locks cannot release while the
 * helper could still publish a late home write.
 */
export const runUserHomeHelperProcess = (
  binaryPath: string,
  user: { readonly uid: number; readonly gid: number; readonly home: string },
  req: UserHomeRequest,
  options?: { readonly timeoutMs?: number; readonly killGraceMs?: number },
): Effect.Effect<UserHomeSuccess, UserHomeFailure> =>
  Effect.callback((resume) => {
    const timeoutMs = options?.timeoutMs ?? 15_000
    const killGraceMs = options?.killGraceMs ?? 200
    const child = spawn(binaryPath, [userHomeHelperArg, String(user.uid), String(user.gid)], {
      cwd: "/",
      detached: true,
      stdio: ["pipe", "pipe", "pipe"],
      env: { HOME: user.home, PATH: "/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL: "C", LANG: "C" },
    })
    const killTree = (signal: NodeJS.Signals) => {
      const pid = child.pid
      if (pid !== undefined) {
        try {
          process.kill(-pid, signal)
          return
        } catch {
          // Fall back to direct child kill if the process group already exited.
        }
      }
      try {
        child.kill(signal)
      } catch {
        // Child may have already exited.
      }
    }
    const out: Array<Buffer> = []
    let outBytes = 0
    const err: Array<Buffer> = []
    let errBytes = 0
    let settled = false
    let closed = false
    let timedOut = false
    let deadlineKillTimer: ReturnType<typeof setTimeout> | undefined
    let markClosed: (() => void) | undefined
    const closePromise = new Promise<void>((resolve) => {
      markClosed = resolve
    })
    const finishClosed = () => {
      if (closed) return
      closed = true
      clearTimeout(deadlineTimer)
      if (deadlineKillTimer !== undefined) clearTimeout(deadlineKillTimer)
      markClosed?.()
    }
    const settle = (outcome: Effect.Effect<UserHomeSuccess, UserHomeFailure>) => {
      if (settled) return
      settled = true
      resume(outcome)
    }
    const deadlineTimer = setTimeout(() => {
      if (closed) return
      timedOut = true
      killTree("SIGTERM")
      deadlineKillTimer = setTimeout(() => {
        if (!closed) killTree("SIGKILL")
      }, killGraceMs)
      deadlineKillTimer.unref()
    }, timeoutMs)
    deadlineTimer.unref()
    child.stdin.on("error", () => undefined)
    child.stdout.on("data", (c: Buffer) => {
      outBytes += c.length
      if (outBytes > maxHelperBytes) {
        killTree("SIGKILL")
        settle(Effect.fail({ outcome: "unconfirmed", message: "user-home helper stdout exceeded 512 KB" }))
        return
      }
      out.push(c)
    })
    child.stderr.on("data", (c: Buffer) => {
      if (errBytes < 16 * 1024) {
        errBytes += c.length
        err.push(c)
      }
    })
    child.on("error", (e: Error) => {
      finishClosed()
      settle(Effect.fail({ outcome: "unconfirmed", message: `user-home helper: ${e.message}` }))
    })
    child.on("close", (code) => {
      finishClosed()
      const stdout = Buffer.concat(out).toString("utf8").trim()
      const parsed = Schema.decodeUnknownOption(Schema.fromJsonString(UserHomeResponseSchema))(stdout)
      if (Option.isSome(parsed)) {
        if (parsed.value.ok) return settle(Effect.succeed(parsed.value))
        return settle(
          Effect.fail({
            outcome: "refused",
            message: parsed.value.error,
            ...(parsed.value.code === undefined ? {} : { code: parsed.value.code }),
          }),
        )
      }
      if (timedOut) {
        return settle(Effect.fail({ outcome: "unconfirmed", message: `user-home helper timed out after ${timeoutMs}ms` }))
      }
      const stderr = Buffer.concat(err).toString("utf8").trim()
      settle(Effect.fail({ outcome: "unconfirmed", message: stderr || `user-home helper exited ${code ?? 1}` }))
    })
    child.stdin.end(`${JSON.stringify(req)}\n`)
    return Effect.promise(async () => {
      if (closed) return
      settled = true
      killTree("SIGTERM")
      const killer = setTimeout(() => {
        if (!closed) killTree("SIGKILL")
      }, killGraceMs)
      killer.unref()
      await closePromise
      clearTimeout(killer)
    })
  })
