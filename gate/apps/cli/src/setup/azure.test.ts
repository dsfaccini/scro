import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect } from "effect"
import { afterEach, describe, expect, it } from "vitest"
import { AgentMachine } from "../intake/source"
import { setupAzureLogin } from "./azure"

const dirs: Array<string> = []
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })))
})

/** A directory on PATH with an `az` that records its arguments and exits with `code`. */
const fakeAz = async (code: number) => {
  const dir = await mkdtemp(join(tmpdir(), "scro-az-"))
  dirs.push(dir)
  await writeFile(join(dir, "az"), `#!/bin/sh\nprintf '%s\\n' "$@" > "${dir}/args"\nexit ${code}\n`)
  await chmod(join(dir, "az"), 0o755)
  return dir
}

const azure = (path: string) => ({ PATH: path, AZURE_TENANT_ID: "tenant", AZURE_CLIENT_ID: "client", AZURE_CLIENT_SECRET: "scro-azure-abc" })

const run = (variables: Readonly<Record<string, string>>) =>
  Effect.runPromise(setupAzureLogin.pipe(Effect.provideService(AgentMachine, { home: "/nowhere", cwd: "/", etc: "/nowhere", env: variables })))

describe("scro setup azure", () => {
  it("logs az in with the placeholder", async () => {
    const dir = await fakeAz(0)
    expect(await run(azure(dir))).toEqual({})
    expect((await readFile(join(dir, "args"), "utf8")).split("\n")).toContain("scro-azure-abc")
  })

  it("never passes a real secret to az", async () => {
    const dir = await fakeAz(0)
    const outcome = await run({ ...azure(dir), AZURE_CLIENT_SECRET: "real~secret" })
    expect(outcome.refused).toContain("holds no scro placeholder")
    await expect(readFile(join(dir, "args"), "utf8")).rejects.toThrow()
  })

  it("says why when az fails or is missing", async () => {
    expect((await run(azure(await fakeAz(1)))).refused).toContain("az login failed")
    expect((await run(azure("/nonexistent"))).refused).toContain("az is not on PATH")
  })
})
