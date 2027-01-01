import { spawnSync } from "node:child_process"
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { AgentMachine } from "../intake/source"
import { scriptedKeys } from "../run-cli"
import { awsShimScript, awsShimScriptV1, awsShimVersion, setupAwsShim } from "./aws"
import { setupCloudflareShim, wranglerShimScript, wranglerShimScriptV1, wranglerShimVersion } from "./cloudflare"
import { e2bShimScript, e2bShimScriptV1, e2bShimVersion, setupE2bShim } from "./e2b"
import { flyctlShimScript, flyctlShimScriptV1, flyShimScript, flyShimScriptV1, flyShimVersion, setupFlyShim } from "./fly"
import { gcloudShimScript, gcloudShimScriptV1, gcloudShimVersion, setupGcloudShim } from "./gcloud"
import { ghShimScript, ghShimScriptV1, ghShimVersion, setupGhShim } from "./gh"
import { hcloudShimScript, hcloudShimScriptV1, hcloudShimVersion, setupHcloudShim } from "./hcloud"
import { railwayShimScript, railwayShimScriptV1, railwayShimVersion, setupRailwayShim } from "./railway"

const withTempDir = <A>(fn: (dir: string) => A): A => {
  const dir = mkdtempSync(join(tmpdir(), "scro-shim-v2-test-"))
  try {
    return fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const withTempDirAsync = async <A>(fn: (dir: string) => Promise<A>): Promise<A> => {
  const dir = mkdtempSync(join(tmpdir(), "scro-shim-v2-test-"))
  try {
    return await fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const writeExec = (path: string, content: string) => {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content, { mode: 0o755 })
  chmodSync(path, 0o755)
}

/** Creates a fake `scro` that captures SCRO_* env vars and forwarded argv into JSON on stdout. */
const writeCaptureScro = (dir: string) => {
  const path = join(dir, "scro")
  writeExec(
    path,
    [
      "#!/bin/sh",
      'if [ "${1:-}" != "run" ] || [ "${2:-}" != "--" ]; then',
      '  printf "bad scro args: %s\\n" "$*" >&2',
      "  exit 91",
      "fi",
      "shift 2",
      `exec ${JSON.stringify(process.execPath)} -e 'console.log(JSON.stringify({ argv: process.argv.slice(1), note: process.env.SCRO_NOTE, hold: process.env.SCRO_HOLD_TIMEOUT, reply: process.env.SCRO_REPLY_TIMEOUT, label: process.env.SCRO_SESSION_LABEL }))' "$@"`,
    ].join("\n") + "\n",
  )
}

const machineLayer = (home: string, pathEnv: string) =>
  Layer.succeed(AgentMachine, AgentMachine.of({ cwd: home, home, etc: "/etc", env: { HOME: home, PATH: pathEnv } }))

const allV2Shims: ReadonlyArray<{
  readonly name: string
  readonly version: string
  readonly v1: string
  readonly v2: string
}> = [
  { name: "gh", version: ghShimVersion, v1: ghShimScriptV1, v2: ghShimScript },
  { name: "aws", version: awsShimVersion, v1: awsShimScriptV1, v2: awsShimScript },
  { name: "gcloud", version: gcloudShimVersion, v1: gcloudShimScriptV1, v2: gcloudShimScript },
  { name: "wrangler", version: wranglerShimVersion, v1: wranglerShimScriptV1, v2: wranglerShimScript },
  { name: "hcloud", version: hcloudShimVersion, v1: hcloudShimScriptV1, v2: hcloudShimScript },
  { name: "railway", version: railwayShimVersion, v1: railwayShimScriptV1, v2: railwayShimScript },
  { name: "fly", version: flyShimVersion, v1: flyShimScriptV1, v2: flyShimScript },
  { name: "flyctl", version: flyShimVersion, v1: flyctlShimScriptV1, v2: flyctlShimScript },
  { name: "e2b", version: e2bShimVersion, v1: e2bShimScriptV1, v2: e2bShimScript },
]

describe("v2 managed shims leading --scro-* parsing", () => {
  it("ships v2 for all 9 managed shims and passes /bin/sh -n syntax checks", () => {
    for (const s of allV2Shims) {
      assert.strictEqual(s.version, "v2", `${s.name} should be v2`)
      assert.include(s.v1, `# scro-managed-shim: ${s.name} v1`)
      assert.include(s.v2, `# scro-managed-shim: ${s.name} v2`)
      withTempDir((dir) => {
        const p = join(dir, s.name)
        writeExec(p, s.v2)
        const check = spawnSync("/bin/sh", ["-n", p], { encoding: "utf8" })
        assert.strictEqual(check.status, 0, `${s.name}: ${check.stderr}`)
      })
    }
  })

  it("handles quoting, spaces, newlines, Unicode, leading-only boundary, --scro--, unknown exit 2, --scro-help vs --help, and nesting", () => {
    withTempDir((dir) => {
      const shimDir = join(dir, "shims")
      const realDir = join(dir, "real")
      const scroDir = join(dir, "scro-bin")
      const shimPath = join(shimDir, "gh")
      const realPath = join(realDir, "gh")
      writeExec(shimPath, ghShimScript)
      writeExec(realPath, "#!/bin/sh\nexit 0\n")
      writeCaptureScro(scroDir)
      const env = { HOME: dir, PATH: `${shimDir}:${scroDir}:${realDir}:/usr/bin:/bin` }

      // 1. Tricky note quoting: spaces, single/double quotes, newline, $(), backticks, Unicode.
      const trickyNote = "line 1 'q' \"dq\" $(echo nope) `nope` 🚀\nline 2"
      const r1 = spawnSync(
        "/bin/sh",
        [
          shimPath,
          "--scro-note",
          trickyNote,
          "--scro-hold-timeout=0s",
          "--scro-reply-timeout",
          "45s",
          "--scro-label=ios-app",
          "pr",
          "view",
        ],
        { env, encoding: "utf8" },
      )
      assert.strictEqual(r1.status, 0, r1.stderr)
      const parsed1 = JSON.parse(r1.stdout)
      assert.deepStrictEqual(Reflect.get(parsed1, "argv"), [realPath, "pr", "view"])
      assert.strictEqual(Reflect.get(parsed1, "note"), trickyNote)
      assert.strictEqual(Reflect.get(parsed1, "hold"), "0s")
      assert.strictEqual(Reflect.get(parsed1, "reply"), "45s")
      assert.strictEqual(Reflect.get(parsed1, "label"), "ios-app")

      // 2. Leading-only boundary: downstream --scro-note is NEVER touched.
      const r2 = spawnSync(
        "/bin/sh",
        [shimPath, "issue", "create", "--title", "Fix", "--body", "--scro-note foo"],
        { env: { ...env, SCRO_NOTE: "outer", SCRO_HOLD_TIMEOUT: "10s" }, encoding: "utf8" },
      )
      assert.strictEqual(r2.status, 0, r2.stderr)
      const parsed2 = JSON.parse(r2.stdout)
      assert.deepStrictEqual(Reflect.get(parsed2, "argv"), [realPath, "issue", "create", "--title", "Fix", "--body", "--scro-note foo"])
      assert.strictEqual(Reflect.get(parsed2, "note"), "outer")
      assert.strictEqual(Reflect.get(parsed2, "hold"), "10s")

      // 3. Nested override: inner --scro-hold-timeout 0s overrides outer 10s for child only.
      const r3 = spawnSync(
        "/bin/sh",
        [shimPath, "--scro-hold-timeout", "0s", "release", "create", "v1"],
        { env: { ...env, SCRO_HOLD_TIMEOUT: "10s", SCRO_NOTE: "outer" }, encoding: "utf8" },
      )
      assert.strictEqual(r3.status, 0, r3.stderr)
      const parsed3 = JSON.parse(r3.stdout)
      assert.strictEqual(Reflect.get(parsed3, "hold"), "0s")
      assert.strictEqual(Reflect.get(parsed3, "note"), "outer")

      // 4. --scro-- stops parsing and forwards literal --scro-note to real CLI.
      const r4 = spawnSync("/bin/sh", [shimPath, "--scro--", "--scro-note", "literal"], { env, encoding: "utf8" })
      assert.strictEqual(r4.status, 0, r4.stderr)
      const parsed4 = JSON.parse(r4.stdout)
      assert.deepStrictEqual(Reflect.get(parsed4, "argv"), [realPath, "--scro-note", "literal"])
      assert.isUndefined(Reflect.get(parsed4, "note"))

      // 5. Unknown leading --scro-* fails fast with exit 2 naming valid flags.
      const r5 = spawnSync("/bin/sh", [shimPath, "--scro-bogus", "pr", "list"], { env, encoding: "utf8" })
      assert.strictEqual(r5.status, 2)
      assert.include(r5.stderr, "--scro-note")
      assert.include(r5.stderr, "--scro-hold-timeout")

      // 6. Missing value fails fast with exit 2.
      const r6 = spawnSync("/bin/sh", [shimPath, "--scro-note"], { env, encoding: "utf8" })
      assert.strictEqual(r6.status, 2)

      // 7. --scro-help prints 6 lines and exits 0; --help passes through untouched to real CLI.
      const rHelp = spawnSync("/bin/sh", [shimPath, "--scro-help"], { env: { HOME: dir, PATH: "/usr/bin:/bin" }, encoding: "utf8" })
      assert.strictEqual(rHelp.status, 0, rHelp.stderr)
      assert.strictEqual(rHelp.stdout.trimEnd().split("\n").length, 6)
      assert.include(rHelp.stdout, "--scro-note")
      const rToolHelp = spawnSync("/bin/sh", [shimPath, "--help"], { env, encoding: "utf8" })
      assert.strictEqual(rToolHelp.status, 0, rToolHelp.stderr)
      const parsedHelp = JSON.parse(rToolHelp.stdout)
      assert.deepStrictEqual(Reflect.get(parsedHelp, "argv"), [realPath, "--help"])
    })
  })

  it("upgrades unmodified v1 shims to v2 across all 9 shims", async () => {
    await withTempDirAsync(async (dir) => {
      const binDir = join(dir, ".local", "bin")
      mkdirSync(binDir, { recursive: true })
      const machine = machineLayer(dir, `${binDir}:/usr/bin:/bin`)
      const keys = scriptedKeys({ isTTY: false }).layer

      const upgraders: ReadonlyArray<{
        readonly name: string
        readonly v1: string
        readonly v2: string
        readonly run: () => Effect.Effect<{ readonly action: string }, never, AgentMachine>
      }> = [
        { name: "gh", v1: ghShimScriptV1, v2: ghShimScript, run: () => setupGhShim({ dir: binDir, remove: false, choice: "install" }).pipe(Effect.provide(keys)) },
        { name: "aws", v1: awsShimScriptV1, v2: awsShimScript, run: () => setupAwsShim({ dir: binDir, remove: false, choice: "install" }).pipe(Effect.provide(keys)) },
        { name: "gcloud", v1: gcloudShimScriptV1, v2: gcloudShimScript, run: () => setupGcloudShim({ dir: binDir, remove: false, choice: "install" }).pipe(Effect.provide(keys)) },
        { name: "wrangler", v1: wranglerShimScriptV1, v2: wranglerShimScript, run: () => setupCloudflareShim({ dir: binDir, remove: false, choice: "install" }).pipe(Effect.provide(keys)) },
        { name: "hcloud", v1: hcloudShimScriptV1, v2: hcloudShimScript, run: () => setupHcloudShim({ dir: binDir, remove: false, choice: "install" }).pipe(Effect.provide(keys)) },
        { name: "railway", v1: railwayShimScriptV1, v2: railwayShimScript, run: () => setupRailwayShim({ dir: binDir, remove: false, choice: "install" }).pipe(Effect.provide(keys)) },
        { name: "e2b", v1: e2bShimScriptV1, v2: e2bShimScript, run: () => setupE2bShim({ dir: binDir, remove: false, choice: "install" }).pipe(Effect.provide(keys)) },
      ]

      for (const u of upgraders) {
        writeExec(join(binDir, u.name), u.v1)
        const outcome = await Effect.runPromise(u.run().pipe(Effect.provide(machine)))
        assert.strictEqual(outcome.action, "replaced", `${u.name} should upgrade v1 -> v2`)
        assert.strictEqual(readFileSync(join(binDir, u.name), "utf8"), u.v2)
      }

      // Paired fly + flyctl upgrade.
      writeExec(join(binDir, "fly"), flyShimScriptV1)
      writeExec(join(binDir, "flyctl"), flyctlShimScriptV1)
      const flyOutcome = await Effect.runPromise(
        setupFlyShim({ dir: binDir, remove: false, choice: "install" }).pipe(Effect.provide(machine), Effect.provide(keys)),
      )
      assert.strictEqual(flyOutcome.action, "replaced")
      assert.strictEqual(readFileSync(join(binDir, "fly"), "utf8"), flyShimScript)
      assert.strictEqual(readFileSync(join(binDir, "flyctl"), "utf8"), flyctlShimScript)
    })
  })
})
