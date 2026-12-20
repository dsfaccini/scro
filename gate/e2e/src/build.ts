/**
 * The e2e's global setup: builds the `scro` CLI and, with `deploy/run-local.sh
 * build`, the gate process and the proxy process test build once per run.
 * Every `Stack.start` then starts from these binaries instead of building again.
 */
import { accessSync, constants, existsSync, mkdtempSync, rmSync, statSync } from "node:fs"
import { tmpdir } from "node:os"
import { isAbsolute, join, resolve } from "node:path"
import type { TestProject } from "vitest/node"
import { releaseCli, releaseCliVersion, releaseSmoke, repoRoot } from "./paths"
import { run } from "./processes"

declare module "vitest" {
  export interface ProvidedContext {
    /** The bin dir `run-local.sh build` wrote: the proxy process test build and `scro-proxy-testkit`. */
    builtBin: string
  }
}

export const runLocal = join(repoRoot, "deploy", "run-local.sh")

/** The proxy process checkout: `SCRO_PROXY_DIR`, else `../proxy` next to this folder. */
export const brokerDir = () => {
  const dir = resolve(process.env["SCRO_PROXY_DIR"] ?? join(repoRoot, "..", "proxy"))
  if (!existsSync(join(dir, "cmd", "scro-proxy-testkit"))) {
    throw new Error(
      `${dir} is not a proxy process source with scro-proxy-testkit. ` +
        "Set SCRO_PROXY_DIR to one; see agent_docs/e2e.md.",
    )
  }
  return dir
}

/** The variables the build tools need from the caller's environment, and nothing else. */
export const toolEnv = (): Record<string, string> => {
  const env: Record<string, string> = {}
  for (const name of ["PATH", "HOME", "GOPATH", "GOCACHE", "GOMODCACHE", "GOFLAGS", "GOPROXY", "TMPDIR", "UV_CACHE_DIR"]) {
    const value = process.env[name]
    if (value !== undefined) env[name] = value
  }
  return env
}

export default async function setup(project: TestProject) {
  if (releaseSmoke) {
    if (!releaseCli || !isAbsolute(releaseCli) || !releaseCliVersion) {
      throw new Error("The release smoke requires an absolute SCRO_E2E_CLI path and SCRO_E2E_CLI_VERSION.")
    }
    try {
      accessSync(releaseCli, constants.X_OK)
      if (!statSync(releaseCli).isFile()) throw new Error("Expected a file")
    } catch (cause) {
      throw new Error(`SCRO_E2E_CLI is not an executable file: ${releaseCli}`, { cause })
    }
    const result = await run(releaseCli, ["--version"], { env: {}, cwd: repoRoot, timeoutMs: 10_000 })
    if (result.stdout.trim() !== `scro v${releaseCliVersion}`) {
      throw new Error(`SCRO_E2E_CLI must report scro v${releaseCliVersion}, got ${JSON.stringify(result.stdout.trim())}.`)
    }
    console.log(`Release smoke executable: ${releaseCli} (${result.stdout.trim()})`)
  } else {
    await run("bun", ["run", "--filter", "@scro/cli", "build"], { env: toolEnv(), cwd: repoRoot, timeoutMs: 600_000 })
  }
  const dir = mkdtempSync(join(tmpdir(), "scro-e2e-build-"))
  const bin = join(dir, "bin")
  const cleanup = () => rmSync(dir, { recursive: true, force: true })
  try {
    await run("bash", [runLocal, "build", bin], {
      env: { ...toolEnv(), SCRO_PROXY_DIR: brokerDir(), PROXY_BUILD: "test" },
      cwd: repoRoot,
      timeoutMs: 600_000,
    })
    project.provide("builtBin", bin)
    return cleanup
  } catch (error) {
    cleanup()
    throw error
  }
}
