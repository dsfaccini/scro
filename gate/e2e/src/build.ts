/**
 * The e2e's global setup: builds the `scro` CLI and, with `deploy/run-local.sh
 * build`, the gate process and the proxy process test build once per run.
 * Every `Stack.start` then starts from these binaries instead of building again.
 */
import { accessSync, constants, mkdtempSync, rmSync, statSync } from "node:fs"
import { tmpdir } from "node:os"
import { isAbsolute, join } from "node:path"
import type { TestProject } from "vitest/node"
import { releaseCli, releaseCliVersion, releaseSmoke, repoRoot } from "./paths"
import { run } from "./processes"
import { brokerDir, buildArtifacts, runLocal, toolEnv } from "./topology"

declare module "vitest" {
  export interface ProvidedContext {
    /** The bin dir `run-local.sh build` wrote: the proxy process test build and `scro-proxy-testkit`. */
    builtBin: string
  }
}

export { brokerDir, runLocal, toolEnv }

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
  const built = await buildArtifacts({ reuseBuild: false })
  project.provide("builtBin", built.binDir)
  return () => built.cleanup()
}
