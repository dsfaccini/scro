/**
 * The compiled binary reads no config from the directory it runs in (C451). `bun build --compile`
 * otherwise loads the `.env` files there into the process, and so into what `scro run` starts,
 * and runs a `bunfig.toml` preload inside the process, which holds a plaintext key during
 * `scro add-key --stdin` and `scro import`. This builds the binary with the `build` script's
 * flags and runs it in a directory holding both. Needs `bun` on PATH.
 */
import { spawnSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"

const cli = fileURLToPath(new URL("..", import.meta.url))
const autoloadOff = ["--no-compile-autoload-dotenv", "--no-compile-autoload-bunfig"]

const PackageJson = Schema.Struct({ scripts: Schema.Struct({ build: Schema.String }) })
const buildScript = Schema.decodeUnknownSync(PackageJson)(JSON.parse(readFileSync(join(cli, "package.json"), "utf8"))).scripts.build

/** The `build` script's command, writing the binary to `outfile`. */
const buildArgv = (outfile: string): Array<string> => {
  const words = buildScript.split(" ")
  return words.map((word, i) => (words[i - 1] === "--outfile" ? outfile : word))
}

describe("the compiled binary", () => {
  it("is built without autoloading by the build script and the release build", () => {
    for (const flag of autoloadOff) assert.include(buildArgv("x"), flag)
    // packaging/build.py builds each release binary.
    const release = readFileSync(join(cli, "packaging", "build.py"), "utf8")
    assert.include(release, `"--compile", ${autoloadOff.map((f) => JSON.stringify(f)).join(", ")},`)
    assert.strictEqual(release.split('"--compile"').length, 2, "build.py has one compile line")
  })

  it("loads no .env file and runs no bunfig.toml preload from its working directory", { timeout: 120_000 }, () => {
    // The binary is about 90 MB, so the test removes it.
    const out = mkdtempSync(join(tmpdir(), "scro-compiled-"))
    try {
      const binary = join(out, "scro")
      const [command = "bun", ...args] = buildArgv(binary)
      const built = spawnSync(command, args, { cwd: cli, encoding: "utf8" })
      assert.strictEqual(built.status, 0, built.stderr)

      const repo = join(out, "repo")
      const home = join(out, "home")
      const marker = join(out, "preloaded")
      mkdirSync(repo)
      mkdirSync(join(home, ".config", "scro"), { recursive: true })
      writeFileSync(join(repo, ".env"), "SCRO_DOTENV_PROBE=leaked\n")
      writeFileSync(join(repo, ".env.local"), "SCRO_DOTENV_PROBE=leaked\n")
      writeFileSync(join(repo, "bunfig.toml"), 'preload = ["./preload.ts"]\n')
      writeFileSync(join(repo, "preload.ts"), `require("node:fs").appendFileSync(${JSON.stringify(marker)}, "ran\\n")\n`)
      writeFileSync(join(home, ".config", "scro", "env"), "")
      const scro = (...argv: Array<string>) =>
        spawnSync(binary, argv, { cwd: repo, env: { PATH: "/usr/bin:/bin", HOME: home }, encoding: "utf8", timeout: 30_000 })

      const version = scro("--version")
      assert.strictEqual(version.status, 0, version.stderr)
      assert.match(version.stdout, /^scro v\d+\.\d+\.\d+\n$/)
      const run = scro("run", "--", "printenv", "SCRO_DOTENV_PROBE")
      assert.deepStrictEqual([run.status, run.stdout], [1, ""])
      assert.isFalse(existsSync(marker), "the bunfig.toml preload ran")
    } finally {
      rmSync(out, { recursive: true, force: true })
    }
  })
})
