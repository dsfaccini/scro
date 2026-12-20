/**
 * gh's login, read with `gh auth token`, which also reads the keyring
 * (`proxy/docs/intake.md` §2). scro never stores gh's own login token (C321),
 * so the intake uploads none: it lists the login as left behind, named by
 * the gh it ran, with the logout that clears it here and leaves the token
 * working at GitHub (C452).
 */
import { execFile } from "node:child_process"
import { access, constants, stat } from "node:fs/promises"
import { isAbsolute, join } from "node:path"
import { Effect } from "effect"
import { AgentMachine, type CredentialSource, displayPath } from "../source"
import { isManagedShimCandidate, shellArg } from "../../shims/managed-shim"
import { isPlaceholder } from "../wire"

export const ghSourceLabel = "gh auth token"

/** Variables that make `gh auth token` print themselves instead of the stored token. */
const tokenVariables = ["GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"]

const host = "github.com"

const unsetTokenVars = tokenVariables.map((v) => `-u ${v}`).join(" ")

const ghLogoutSuffix = `--no-revoke --hostname ${host}, with --user NAME when gh holds several accounts. Without --no-revoke, gh also revokes the token at GitHub, a copy in the vault included; gh before 2.106.0 revokes nothing and has no --no-revoke, so drop the flag there`

/**
 * Builds the local-only logout command bound to the resolved absolute `gh`
 * executable, unsetting all gh token variables so running the printed guidance
 * bypasses both any managed `gh` shim and any relative `PATH` entries without
 * reloading `GH_TOKEN` (C452, cli/cli v2.106.0 `pkg/cmd/auth/logout/logout.go`).
 */
export const ghLogoutForResolved = (resolvedGh: string): string =>
  `env ${unsetTokenVars} ${shellArg(resolvedGh)} auth logout ${ghLogoutSuffix}`

export const ghHostsLogoutFixForResolved = (resolvedGh: string): string =>
  `Run env ${unsetTokenVars} ${shellArg(resolvedGh)} auth logout --no-revoke, or remove the token line — the whole refreshable_oauth_token block for a refreshable login.`

/** Fallback when no absolute `gh` binary is found on `PATH`: avoids bare `gh` shell `PATH` lookup. */
export const ghHostsLogoutUnresolvedFix =
  `Delete the token line in hosts.yml — the whole refreshable_oauth_token block for a refreshable login — or run env ${unsetTokenVars} /path/to/gh auth logout --no-revoke using the absolute path to your gh binary.`

export const ghLogoutUnresolved =
  `env ${unsetTokenVars} /path/to/gh auth logout ${ghLogoutSuffix} (replace /path/to/gh with the absolute path to your gh binary)`

const runnable = (path: string) =>
  Effect.tryPromise(async () => {
    await access(path, constants.X_OK)
    return (await stat(path)).isFile()
  }).pipe(Effect.orElseSucceed(() => false))

/**
 * Resolves the first non-managed `gh` executable on `PATH`, strictly excluding
 * relative `PATH` entries and scro-managed `gh` shims. Also reports whether a
 * managed `gh` shim was skipped ahead of it.
 */
export const resolveRealGhOnPath = (env: Readonly<Record<string, string>>) =>
  Effect.gen(function* () {
    let shimmed = false
    for (const dir of (env["PATH"] ?? "").split(":")) {
      if (!isAbsolute(dir)) continue
      const candidate = join(dir, "gh")
      if (!(yield* runnable(candidate))) continue
      if (yield* Effect.promise(() => isManagedShimCandidate(candidate, "gh"))) {
        shimmed = true
        continue
      }
      return { path: candidate, shimmed }
    }
    return undefined
  })

/** Returns local-only logout guidance bound to the resolved absolute `gh` executable, or an unresolved fallback without bare `gh`. */
export const ghLogoutForEnv = (env: Readonly<Record<string, string>>) =>
  Effect.map(resolveRealGhOnPath(env), (found) => (found !== undefined ? ghLogoutForResolved(found.path) : ghLogoutUnresolved))

export const ghHostsLogoutFixForEnv = (env: Readonly<Record<string, string>>) =>
  Effect.map(resolveRealGhOnPath(env), (found) => (found !== undefined ? ghHostsLogoutFixForResolved(found.path) : ghHostsLogoutUnresolvedFix))

type Ran = { readonly _tag: "Ran"; readonly code: number; readonly stdout: Buffer; readonly stderr: string } | { readonly _tag: "Missing" }

const run = (gh: string, env: Readonly<Record<string, string>>, noRefresh: boolean) =>
  Effect.callback<Ran>((resume) => {
    const child = execFile(
      gh,
      ["auth", "token", "--hostname", host, ...(noRefresh ? ["--no-refresh"] : [])],
      { env, timeout: 10_000, encoding: "buffer", maxBuffer: 64 * 1024 },
      (error, stdout, stderr) => {
        if (error !== null && "code" in error && error.code === "ENOENT") resume(Effect.succeed({ _tag: "Missing" }))
        else resume(Effect.succeed({ _tag: "Ran", code: error === null ? 0 : typeof error.code === "number" ? error.code : 1, stdout, stderr: stderr.toString("utf8") }))
      },
    )
    child.stdin?.end()
  })

/** Runs the first `gh` on the agent machine's `PATH`, with the token variables unset. */
export const ghSource: CredentialSource = {
  id: "gh",
  discover: () =>
    Effect.gen(function* () {
      const machine = yield* AgentMachine
      const env = Object.fromEntries(Object.entries(machine.env).filter(([k]) => !tokenVariables.includes(k)))
      const resolved = yield* resolveRealGhOnPath(env)
      if (resolved === undefined) return { candidates: [], skipped: [] }
      const gh = resolved.path
      // --no-refresh so discovery never rotates the person's refresh token
      // (gh 2.103.0+); an older gh does not know the flag and holds no
      // refreshable login to rotate, so falling back cannot rotate either.
      let ran = yield* run(gh, env, true)
      if (ran._tag === "Ran" && ran.code !== 0 && ran.stderr.includes("unknown flag: --no-refresh")) {
        ran = yield* run(gh, env, false)
      }
      if (ran._tag === "Missing") return { candidates: [], skipped: [] }
      const name = displayPath(gh, machine.home)
      const token = ran.stdout.toString("utf8").replace(/\r?\n$/, "")
      ran.stdout.fill(0)
      if (ran.code !== 0 || token === "") {
        return { candidates: [], skipped: [{ source: ghSourceLabel, name, reason: `gh holds no token for ${host}` }] }
      }
      // On a scro agent machine, gh's shim sets GH_TOKEN to the scro placeholder again, so gh answers with it.
      if (isPlaceholder(token)) {
        return { candidates: [], skipped: [{ source: ghSourceLabel, name, reason: `gh answers with a scro placeholder for ${host}; scro holds the token` }] }
      }
      const logout = ghLogoutForResolved(gh)
      return {
        candidates: [],
        skipped: [],
        leftBehind: [
          {
            source: ghSourceLabel,
            name,
            reason: `gh's own login for ${host}, which scro never stores: store a new fine-grained token in the vault, then run ${logout}`,
          },
        ],
      }
    }),
}
