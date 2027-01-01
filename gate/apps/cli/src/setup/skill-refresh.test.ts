import { createHash } from "node:crypto"
import { chmodSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync } from "node:fs"
import { join } from "node:path"
import { afterEach, assert, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { version } from "../cli"
import { type Fixture, fixture } from "../intake/fixtures"
import { runCli } from "../run-cli"
import { referenceFiles, skillText } from "./skill-files"
import { type BuiltSkill, isNewerVersion, mergeWrittenAfterFailure, refreshSkillDirs, skillInstallsPath } from "./skill-refresh"

const fixtures: Array<Fixture> = []
const machine = () => {
  const f = fixture()
  fixtures.push(f)
  return f
}
afterEach(() => {
  for (const f of fixtures.splice(0)) rmSync(f.root, { recursive: true, force: true })
})

const digest = (text: string) => createHash("sha256").update(text).digest("hex")
const digests = (files: Readonly<Record<string, string>>) => Object.fromEntries(Object.entries(files).map(([path, text]) => [path, digest(text)]))

const oldFiles = { "SKILL.md": "old skill\n", "references/aws.md": "old aws\n", "references/gone.md": "gone\n" }
const newFiles = { "SKILL.md": "new skill\n", "references/aws.md": "new aws\n", "references/fly.md": "new fly\n" }
const older: BuiltSkill = { version: "0.14.0", files: oldFiles, unrecorded: new Set() }
const newer: BuiltSkill = { version: "0.15.0", files: newFiles, unrecorded: new Set([digest("released before the record\n")]) }

const skillDir = (f: Fixture, harness = ".agents") => join(f.home, harness, "skills", "scro")

const install = (f: Fixture, files: Readonly<Record<string, string>>, harness = ".agents") => {
  for (const [path, text] of Object.entries(files)) f.write(`home/${harness}/skills/scro/${path}`, text, 0o644)
  return skillDir(f, harness)
}

/** Records `files` at `dir` as what scro `cli` wrote. */
const record = (f: Fixture, dir: string, cli: string, files: Readonly<Record<string, string>>) =>
  f.write("home/.config/scro/skill-installs.json", JSON.stringify({ [dir]: { cli, files: digests(files) } }))

const read = (dir: string) => {
  const references = existsSync(join(dir, "references")) ? readdirSync(join(dir, "references")).map((name) => `references/${name}`) : []
  return Object.fromEntries(["SKILL.md", ...references].map((path) => [path, readFileSync(join(dir, path), "utf8")]))
}

describe("the refresh of installed skills after a CLI upgrade (C-skill-auto-refresh)", () => {
  it("replaces an unedited copy of an older CLI, says so once, and then does nothing", async () => {
    const f = machine()
    const dir = install(f, oldFiles)
    record(f, dir, older.version, oldFiles)
    assert.deepStrictEqual(await refreshSkillDirs(f.home, [dir], newer), [
      "scro: updated the agent skill ~/.agents/skills/scro/SKILL.md to scro v0.15.0. Read it again.",
    ])
    assert.deepStrictEqual(read(dir), newFiles)
    assert.deepStrictEqual(await refreshSkillDirs(f.home, [dir], newer), [])
    assert.strictEqual(lstatSync(skillInstallsPath(f.home)).mode & 0o777, 0o600)
  })

  it("replaces the single file of a release that kept no record", async () => {
    const f = machine()
    const dir = install(f, { "SKILL.md": "released before the record\n" })
    assert.lengthOf(await refreshSkillDirs(f.home, [dir], newer), 1)
    assert.deepStrictEqual(read(dir), newFiles)
  })

  const edits: ReadonlyArray<readonly [string, Readonly<Record<string, string>>]> = [
    ["an edited SKILL.md", { ...oldFiles, "SKILL.md": "old skill\nmy own rule\n" }],
    ["an edited reference", { ...oldFiles, "references/aws.md": "my aws notes\n" }],
    ["a reference scro never wrote", { ...oldFiles, "references/mine.md": "mine\n" }],
  ]
  for (const [what, files] of edits) {
    it(`leaves a copy with ${what} as it is, and says so once per CLI version`, async () => {
      const f = machine()
      const dir = install(f, files)
      record(f, dir, older.version, oldFiles)
      const lines = await refreshSkillDirs(f.home, [dir], newer)
      assert.lengthOf(lines, 1)
      assert.include(lines[0], "~/.agents/skills/scro/SKILL.md is not the one of scro v0.15.0")
      assert.include(lines[0], "scro setup skill replaces an edited copy")
      assert.deepStrictEqual(read(dir), files)
      assert.deepStrictEqual(await refreshSkillDirs(f.home, [dir], newer), [])
      assert.lengthOf(await refreshSkillDirs(f.home, [dir], { ...newer, version: "0.16.0" }), 1)
      assert.deepStrictEqual(read(dir), files)
    })
  }

  it("leaves a copy that neither a record nor a past release identifies", async () => {
    const f = machine()
    const dir = install(f, { "SKILL.md": "someone's own skill\n" })
    assert.lengthOf(await refreshSkillDirs(f.home, [dir], newer), 1)
    assert.deepStrictEqual(read(dir), { "SKILL.md": "someone's own skill\n" })
  })

  it("finishes a refresh that stopped halfway", async () => {
    const f = machine()
    const dir = install(f, { ...oldFiles, "references/aws.md": newFiles["references/aws.md"], "references/fly.md": newFiles["references/fly.md"] })
    record(f, dir, older.version, oldFiles)
    assert.lengthOf(await refreshSkillDirs(f.home, [dir], newer), 1)
    assert.deepStrictEqual(read(dir), newFiles)
  })

  it("tries again after a write failed, in the same version and in a later one, and says so once", async () => {
    for (const next of [newer, { ...newer, version: "0.16.0", files: { ...newFiles, "SKILL.md": "newest\n", "references/aws.md": "newest aws\n" } }]) {
      const f = machine()
      const dir = install(f, oldFiles)
      record(f, dir, older.version, oldFiles)
      // The references take writes and the directory of SKILL.md does not, so the refresh stops halfway.
      chmodSync(dir, 0o500)
      try {
        const lines = await refreshSkillDirs(f.home, [dir], newer)
        assert.lengthOf(lines, 1)
        assert.include(lines[0], "could not update the agent skill")
        assert.deepStrictEqual(await refreshSkillDirs(f.home, [dir], newer), [])
        assert.strictEqual(read(dir)["SKILL.md"], oldFiles["SKILL.md"])
        assert.strictEqual(read(dir)["references/aws.md"], newFiles["references/aws.md"])
      } finally {
        chmodSync(dir, 0o755)
      }
      assert.lengthOf(await refreshSkillDirs(f.home, [dir], next), 1)
      assert.deepStrictEqual(read(dir), next.files)
    }
  })

  it("counts a reference it cannot read, or a dangling link, as edited", async () => {
    const f = machine()
    const dir = install(f, oldFiles)
    record(f, dir, older.version, oldFiles)
    const locked = join(dir, "references", "aws.md")
    chmodSync(locked, 0o000)
    try {
      assert.include((await refreshSkillDirs(f.home, [dir], newer))[0], "scro left it")
    } finally {
      chmodSync(locked, 0o644)
    }
    assert.deepStrictEqual(read(dir), oldFiles)

    const g = machine()
    const linkedDir = install(g, { "SKILL.md": oldFiles["SKILL.md"], "references/aws.md": oldFiles["references/aws.md"] })
    record(g, linkedDir, older.version, oldFiles)
    const link = join(linkedDir, "references", "fly.md")
    symlinkSync(join(g.root, "nowhere"), link)
    assert.include((await refreshSkillDirs(g.home, [linkedDir], newer))[0], "scro left it")
    assert.isTrue(lstatSync(link).isSymbolicLink())
  })

  it("leaves the copy of a newer CLI, and installs no skill where none is", async () => {
    const f = machine()
    const dir = install(f, newFiles)
    record(f, dir, newer.version, newFiles)
    assert.deepStrictEqual(await refreshSkillDirs(f.home, [dir, skillDir(f, ".claude")], older), [])
    assert.deepStrictEqual(read(dir), newFiles)
    assert.isFalse(existsSync(join(f.home, ".claude")))
  })

  it("follows a link between two copies, and writes through no link to another place", async () => {
    const f = machine()
    const dir = install(f, oldFiles)
    record(f, dir, older.version, oldFiles)
    mkdirSync(join(f.home, ".claude", "skills"), { recursive: true })
    symlinkSync("../../.agents/skills/scro", skillDir(f, ".claude"))
    assert.lengthOf(await refreshSkillDirs(f.home, [skillDir(f, ".claude"), dir], newer), 1)
    assert.deepStrictEqual(read(dir), newFiles)

    const f2 = machine()
    const dir2 = install(f2, oldFiles)
    record(f2, dir2, older.version, oldFiles)
    mkdirSync(join(f2.home, ".claude", "skills"), { recursive: true })
    symlinkSync("../../.agents/skills/scro", skillDir(f2, ".claude"))
    assert.lengthOf(await refreshSkillDirs(f2.home, [dir2, skillDir(f2, ".claude")], newer), 1)
    assert.deepStrictEqual(read(dir2), newFiles)

    const f3 = machine()
    const dir3 = install(f3, newFiles)
    record(f3, dir3, newer.version, newFiles)
    mkdirSync(join(f3.home, ".claude", "skills"), { recursive: true })
    symlinkSync("../../.agents/skills/scro", skillDir(f3, ".claude"))
    assert.deepStrictEqual(await refreshSkillDirs(f3.home, [skillDir(f3, ".claude"), dir3], older), [])

    const g = machine()
    const outside = join(g.root, "checkout")
    g.write("checkout/SKILL.md", "released before the record\n", 0o644)
    mkdirSync(join(g.home, ".agents", "skills"), { recursive: true })
    symlinkSync(outside, skillDir(g))
    assert.lengthOf(await refreshSkillDirs(g.home, [skillDir(g)], newer), 1)
    assert.deepStrictEqual(read(outside), { "SKILL.md": "released before the record\n" })

    const h = machine()
    const shared = join(h.root, "shared-skill")
    h.write("shared-skill/SKILL.md", "released before the record\n", 0o644)
    mkdirSync(join(h.home, ".agents", "skills"), { recursive: true })
    mkdirSync(join(h.home, ".claude", "skills"), { recursive: true })
    symlinkSync(shared, skillDir(h, ".agents"))
    symlinkSync(shared, skillDir(h, ".claude"))
    const dualLines = await refreshSkillDirs(h.home, [skillDir(h, ".claude"), skillDir(h, ".agents")], newer)
    assert.lengthOf(dualLines, 1)
    assert.include(dualLines[0], "~/.claude/skills/scro/SKILL.md is not the one of scro v0.15.0")
    assert.deepStrictEqual(read(shared), { "SKILL.md": "released before the record\n" })
    assert.deepStrictEqual(await refreshSkillDirs(h.home, [skillDir(h, ".claude"), skillDir(h, ".agents")], newer), [])
  })

  it("stays silent where it can record nothing, so no command repeats the line", async () => {
    const f = machine()
    const dir = install(f, { "SKILL.md": "someone's own skill\n" })
    const config = join(f.home, ".config")
    mkdirSync(config)
    chmodSync(config, 0o500)
    try {
      assert.deepStrictEqual(await refreshSkillDirs(f.home, [dir], newer), [])
    } finally {
      chmodSync(config, 0o700)
    }
  })

  it("reads a broken record as none", async () => {
    const f = machine()
    const dir = install(f, { "SKILL.md": "released before the record\n" })
    f.write("home/.config/scro/skill-installs.json", "{ not json")
    assert.lengthOf(await refreshSkillDirs(f.home, [dir], newer), 1)
    assert.deepStrictEqual(read(dir), newFiles)
  })

  it("never records user-added files, user edits, or unreadable sentinels after a partial write failure", () => {
    const written = digests(oldFiles)
    const currentFiles = digests(newFiles)
    const now = new Map<string, string>([
      ["SKILL.md", digest(oldFiles["SKILL.md"])],
      ["references/aws.md", digest(newFiles["references/aws.md"])],
      ["references/mine.md", digest("user notes\n")],
      ["references/gone.md", digest("user edited gone\n")],
      ["references", "unreadable"],
    ])
    const merged = mergeWrittenAfterFailure(written, currentFiles, now)
    assert.deepStrictEqual(merged, {
      ...written,
      "references/aws.md": digest(newFiles["references/aws.md"]),
    })
    assert.isUndefined(merged["references/mine.md"])
    assert.isUndefined(merged["references"])
  })

  it("orders versions, a prerelease before its release, ignoring build metadata", () => {
    const ordered = ["0.9.0", "0.13.3-rc.1", "0.13.3-rc.2", "0.13.3-rc.10", "0.13.3", "0.14.0"]
    ordered.forEach((a, i) => ordered.forEach((b, j) => assert.strictEqual(isNewerVersion(a, b), i > j, `${a} after ${b}`)))
    assert.isFalse(isNewerVersion("0.14.0+build.1", "0.14.0"))
    assert.isFalse(isNewerVersion("0.14.0", "0.14.0+build.1"))
    assert.isFalse(isNewerVersion("v0.15.0", "0.14.0"))
    assert.isFalse(isNewerVersion("latest", "0.14.0"))
    assert.isFalse(isNewerVersion("01.2.3", "0.14.0"))
  })

  it.effect("scro run refreshes what scro setup skill wrote, before the command, and a confined run does not", () =>
    Effect.gen(function* () {
      const f = machine()
      const run = (env: Readonly<Record<string, string>>, ...args: Array<string>) => runCli({ url: "http://127.0.0.1:9", machine: f.layer(env) }, ...args)
      assert.strictEqual((yield* run({}, "setup", "skill")).code, 0)
      const dir = skillDir(f)
      const Installs = Schema.fromJsonString(Schema.Record(Schema.String, Schema.Struct({ cli: Schema.String, files: Schema.Record(Schema.String, Schema.String) })))
      const installs = yield* Schema.decodeUnknownEffect(Installs)(readFileSync(skillInstallsPath(f.home), "utf8"))
      assert.deepStrictEqual(installs, { [dir]: { cli: version, files: digests({ ...referenceFiles, "SKILL.md": skillText }) } })

      // The same machine, had the CLI before this one written the skill.
      rmSync(dir, { recursive: true })
      install(f, oldFiles)
      record(f, dir, `${version}-rc.1`, oldFiles)
      const line = `scro: updated the agent skill ~/.agents/skills/scro/SKILL.md to scro v${version}. Read it again.`
      assert.notInclude((yield* run({ SCRO_CONFINEMENT_ACTIVE: "1" }, "run", "--", "true")).err, line)
      assert.deepStrictEqual(read(dir), oldFiles)
      // Confined child that unset SCRO_CONFINEMENT_ACTIVE (hidden env + readable ca.pem + forwarder session URL) still skips refresh.
      f.write("home/.config/scro/ca.pem", "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n", 0o644)
      assert.notInclude(
        (yield* run({ HTTPS_PROXY: "http://laptop:scrofw_s_confined123@127.0.0.1:18080" }, "run", "--", "true")).err,
        line,
      )
      assert.deepStrictEqual(read(dir), oldFiles)
      assert.strictEqual((yield* run({}, "run", "--", "true")).err[0], line)
      assert.deepStrictEqual(read(dir), { ...referenceFiles, "SKILL.md": skillText })
      assert.notInclude((yield* run({}, "run", "--", "true")).err, line)
    }),
  )
})
