import { chmodSync, cpSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, readlinkSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { version } from "../cli"
import { fixture } from "../intake/fixtures"
import { runCli } from "../run-cli"
import { referenceFiles, skillReferences, skillText } from "./skill-files"

const skillDir = new URL("../../../../skills/scro/", import.meta.url)
const source = readFileSync(new URL("SKILL.md", skillDir), "utf8")
const references = readdirSync(new URL("references/", skillDir)).sort()
const shared = "Codex, opencode, Gemini CLI and pi"

const run = (f: ReturnType<typeof fixture>, env: Readonly<Record<string, string>>, ...args: Array<string>) =>
  runCli({ url: "http://127.0.0.1:9", machine: f.layer(env) }, ...args)

/** Asserts that `dir` holds every file of the skill in the repo and no other. */
const assertWholeSkill = (dir: string) => {
  assert.deepStrictEqual(readdirSync(dir).sort(), ["SKILL.md", "references"])
  assert.strictEqual(readFileSync(join(dir, "SKILL.md"), "utf8"), source)
  assert.deepStrictEqual(readdirSync(join(dir, "references")).sort(), references)
  for (const name of references) {
    assert.strictEqual(readFileSync(join(dir, "references", name), "utf8"), readFileSync(new URL(`references/${name}`, skillDir), "utf8"), name)
  }
}

describe("scro setup skill (C244)", () => {
  it("embeds every file of gate/skills/scro (C-skill-references)", () => {
    assert.deepStrictEqual(readdirSync(skillDir).sort(), ["SKILL.md", "references"])
    assert.strictEqual(skillText, source)
    assert.deepStrictEqual(Object.keys(referenceFiles).sort(), references.map((name) => `references/${name}`))
    for (const [path, text] of Object.entries(referenceFiles)) {
      assert.strictEqual(text, readFileSync(new URL(path, skillDir), "utf8"), path)
    }
  })

  it.effect("upgrades a single-file install, and removes only the stale .md files of references/", () =>
    Effect.gen(function* () {
      const f = fixture()
      const dir = join(f.home, ".agents", "skills", "scro")
      f.write("home/.agents/skills/scro/SKILL.md", "an older skill\n", 0o644)
      const upgraded = yield* run(f, {}, "setup", "skill")
      assert.strictEqual(upgraded.code, 0)
      assert.strictEqual(upgraded.out[0], `Replaced ~/.agents/skills/scro/SKILL.md with the skill of scro v${version}, for ${shared}.`)
      assertWholeSkill(dir)

      f.write("home/.agents/skills/scro/references/retired.md", "a reference of an older version\n", 0o644)
      f.write("home/.agents/skills/scro/references/notes.txt", "not the skill's\n", 0o644)
      f.write("home/.agents/skills/scro/references/aws.md", "an older reference\n", 0o644)
      rmSync(join(dir, "references", "slack.md"))
      const doctor = yield* run(f, {}, "doctor")
      assert.include(doctor.out.join("\n"), `differs from the skill of scro v${version}. Run scro setup skill.`)
      assert.strictEqual((yield* run(f, {}, "setup", "skill")).code, 0)
      assert.strictEqual(readFileSync(join(dir, "references", "notes.txt"), "utf8"), "not the skill's\n")
      rmSync(join(dir, "references", "notes.txt"))
      assertWholeSkill(dir)
      assert.include((yield* run(f, {}, "setup", "skill")).out[0], "Nothing changed.")
    }),
  )

  it.effect("writes and deletes nothing through a symlinked references directory", () =>
    Effect.gen(function* () {
      const f = fixture()
      const mine = f.write("notes/mine.md", "my own notes\n", 0o644)
      mkdirSync(join(f.home, ".agents", "skills", "scro"), { recursive: true })
      symlinkSync(join(mine, ".."), join(f.home, ".agents", "skills", "scro", "references"))
      const result = yield* run(f, {}, "setup", "skill")
      assert.strictEqual(result.code, 1)
      assert.include(result.err.join("\n"), "~/.agents/skills/scro/references is a symlink, and a write or a delete in it would change files outside the skill directory: nothing written there. Remove it, then run scro setup skill again.")
      assert.deepStrictEqual(readdirSync(join(mine, "..")), ["mine.md"])
      assert.isFalse(existsSync(join(f.home, ".agents", "skills", "scro", "SKILL.md")))
    }),
  )

  it.effect("accepts a canonical sibling symlink without writing through it, and reports it healthy in doctor", () =>
    Effect.gen(function* () {
      const f = fixture()
      f.gh(undefined)
      const claudeSkills = join(f.home, ".claude", "skills")
      const claudeLink = join(claudeSkills, "scro")
      const agentsDir = join(f.home, ".agents", "skills", "scro")
      mkdirSync(claudeSkills, { recursive: true })
      mkdirSync(join(f.home, ".agents", "skills"), { recursive: true })
      symlinkSync("../../.agents/skills/scro", claudeLink)

      // Initial install when canonical target is missing.
      const first = yield* run(f, {}, "setup", "skill")
      assert.strictEqual(first.code, 0, first.err.join("\n"))
      assert.deepStrictEqual(first.out, [
        `~/.claude/skills/scro/SKILL.md, for Claude Code, holds the skill of scro v${version} already. Nothing changed.`,
        `Wrote ~/.agents/skills/scro/SKILL.md, the skill of scro v${version}, for ${shared}.`,
      ])
      assert.isTrue(lstatSync(claudeLink).isSymbolicLink())
      assert.strictEqual(readlinkSync(claudeLink), "../../.agents/skills/scro")
      assertWholeSkill(agentsDir)

      // Upgrade when canonical target holds an older skill; sibling symlink stays untouched.
      writeFileSync(join(agentsDir, "SKILL.md"), "an older skill\n", { mode: 0o644 })
      const upgraded = yield* run(f, {}, "setup", "skill")
      assert.strictEqual(upgraded.code, 0, upgraded.err.join("\n"))
      assert.deepStrictEqual(upgraded.out, [
        `~/.claude/skills/scro/SKILL.md, for Claude Code, holds the skill of scro v${version} already. Nothing changed.`,
        `Replaced ~/.agents/skills/scro/SKILL.md with the skill of scro v${version}, for ${shared}.`,
      ])
      assert.isTrue(lstatSync(claudeLink).isSymbolicLink())
      assert.strictEqual(readlinkSync(claudeLink), "../../.agents/skills/scro")
      assertWholeSkill(agentsDir)

      // Doctor sees both Claude Code (via sibling symlink) and ~/.agents/skills as matching.
      const doctor = yield* run(f, {}, "doctor", "--json")
      assert.strictEqual(doctor.code, 0)
      assert.deepStrictEqual(JSON.parse(doctor.out.join("\n")).skills, [
        { path: "~/.claude/skills/scro/SKILL.md", readBy: "Claude Code", state: "matches" },
        { path: "~/.agents/skills/scro/SKILL.md", readBy: shared, state: "matches" },
      ])
    }),
  )

  it.effect("refuses a dangling symlinked skill directory and a sibling symlink whose canonical target failed", () =>
    Effect.gen(function* () {
      const f = fixture()
      const claudeSkills = join(f.home, ".claude", "skills")
      const claudeLink = join(claudeSkills, "scro")
      mkdirSync(claudeSkills, { recursive: true })
      symlinkSync(join(f.root, "does-not-exist"), claudeLink)
      const dangling = yield* run(f, {}, "setup", "skill")
      assert.strictEqual(dangling.code, 1)
      assert.include(dangling.err.join("\n"), "~/.claude/skills/scro is a symlink, and a write or a delete in it would change files outside the skill directory: nothing written there. Remove it, then run scro setup skill again.")
      assert.isTrue(lstatSync(claudeLink).isSymbolicLink())

      // Canonical target has a symlinked references/ so it fails; sibling symlink must also be refused.
      const f2 = fixture()
      const claudeSkills2 = join(f2.home, ".claude", "skills")
      const claudeLink2 = join(claudeSkills2, "scro")
      const agentsDir = join(f2.home, ".agents", "skills", "scro")
      const outside = f2.write("outside/note.md", "keep\n", 0o644)
      mkdirSync(claudeSkills2, { recursive: true })
      mkdirSync(agentsDir, { recursive: true })
      symlinkSync(join(outside, ".."), join(agentsDir, "references"))
      symlinkSync("../../.agents/skills/scro", claudeLink2)
      const targetFailed = yield* run(f2, {}, "setup", "skill")
      assert.strictEqual(targetFailed.code, 1)
      assert.include(targetFailed.err.join("\n"), "~/.claude/skills/scro is a symlink, and a write or a delete in it would change files outside the skill directory: nothing written there.")
      assert.include(targetFailed.err.join("\n"), "~/.agents/skills/scro/references is a symlink")
      assert.deepStrictEqual(readdirSync(join(outside, "..")), ["note.md"])
    }),
  )

  it.effect("refuses an external parent skills/ symlink and accepts a canonical sibling parent symlink with a stale reference", () =>
    Effect.gen(function* () {
      // (a) External parent symlink ~/.claude/skills -> <outside> must be refused with zero writes/unlinks.
      const fExt = fixture()
      const outside = join(fExt.root, "outside-skills")
      fExt.write("outside-skills/scro/SKILL.md", "my own skill\n", 0o644)
      fExt.write("outside-skills/scro/references/stale.md", "keep me\n", 0o644)
      mkdirSync(join(fExt.home, ".claude"), { recursive: true })
      symlinkSync(outside, join(fExt.home, ".claude", "skills"))
      const refused = yield* run(fExt, {}, "setup", "skill")
      assert.strictEqual(refused.code, 1)
      assert.include(refused.err.join("\n"), "~/.claude/skills is a symlink, and a write or a delete in it would change files outside the skill directory: nothing written there.")
      assert.strictEqual(readFileSync(join(outside, "scro", "SKILL.md"), "utf8"), "my own skill\n")
      assert.strictEqual(readFileSync(join(outside, "scro", "references", "stale.md"), "utf8"), "keep me\n")
      assert.isTrue(lstatSync(join(fExt.home, ".claude", "skills")).isSymbolicLink())

      // (b) Canonical sibling parent symlink ~/.claude/skills -> ../.agents/skills with a stale reference succeeds.
      const fSib = fixture()
      const agentsDir = join(fSib.home, ".agents", "skills", "scro")
      fSib.write("home/.agents/skills/scro/references/stale.md", "old ref\n", 0o644)
      mkdirSync(join(fSib.home, ".claude"), { recursive: true })
      symlinkSync("../.agents/skills", join(fSib.home, ".claude", "skills"))
      const ok = yield* run(fSib, {}, "setup", "skill")
      assert.strictEqual(ok.code, 0, ok.err.join("\n"))
      assert.deepStrictEqual(ok.out, [
        `~/.claude/skills/scro/SKILL.md, for Claude Code, holds the skill of scro v${version} already. Nothing changed.`,
        `Wrote ~/.agents/skills/scro/SKILL.md, the skill of scro v${version}, for ${shared}.`,
      ])
      assert.isTrue(lstatSync(join(fSib.home, ".claude", "skills")).isSymbolicLink())
      assert.strictEqual(readlinkSync(join(fSib.home, ".claude", "skills")), "../.agents/skills")
      assertWholeSkill(agentsDir)
    }),
  )

  it.effect("deduplicates writes and stale unlinks when CLAUDE_CONFIG_DIR points at ~/.agents", () =>
    Effect.gen(function* () {
      const f = fixture()
      const agentsDir = join(f.home, ".agents")
      const skillPath = join(agentsDir, "skills", "scro")
      f.write("home/.agents/skills/scro/SKILL.md", "an older skill\n", 0o644)
      f.write("home/.agents/skills/scro/references/stale.md", "old ref\n", 0o644)
      const result = yield* run(f, { CLAUDE_CONFIG_DIR: agentsDir }, "setup", "skill", "--json")
      assert.strictEqual(result.code, 0, result.err.join("\n"))
      assert.deepStrictEqual(JSON.parse(result.out.join("\n")), {
        skills: [
          { path: "~/.agents/skills/scro/SKILL.md", readBy: "Claude Code", outcome: "replaced" },
          { path: "~/.agents/skills/scro/SKILL.md", readBy: shared, outcome: "unchanged" },
        ],
      })
      assertWholeSkill(skillPath)
    }),
  )

  it.effect("writes and deletes nothing through a symlinked skill directory unless it already matches", () =>
    Effect.gen(function* () {
      const f = fixture()
      const external = join(f.root, "external-skill")
      f.write("external-skill/SKILL.md", "my own skill\n", 0o644)
      f.write("external-skill/references/mine.md", "my own notes\n", 0o644)
      mkdirSync(join(f.home, ".agents", "skills"), { recursive: true })
      symlinkSync(external, join(f.home, ".agents", "skills", "scro"))
      const refused = yield* run(f, {}, "setup", "skill")
      assert.strictEqual(refused.code, 1)
      assert.include(refused.err.join("\n"), "~/.agents/skills/scro is a symlink, and a write or a delete in it would change files outside the skill directory: nothing written there. Remove it, then run scro setup skill again.")
      assert.strictEqual(readFileSync(join(external, "SKILL.md"), "utf8"), "my own skill\n")
      assert.deepStrictEqual(readdirSync(join(external, "references")), ["mine.md"])
      // A symlinked directory that already holds the exact current skill stays unchanged.
      rmSync(external, { recursive: true })
      cpSync(skillDir, external, { recursive: true })
      const ok = yield* run(f, {}, "setup", "skill")
      assert.strictEqual(ok.code, 0)
      assert.strictEqual(ok.out[0], `~/.agents/skills/scro/SKILL.md, for ${shared}, holds the skill of scro v${version} already. Nothing changed.`)
      assert.isTrue(lstatSync(join(f.home, ".agents", "skills", "scro")).isSymbolicLink())
    }),
  )

  it.effect("reports unreadable references/ in doctor and fails setup skill instead of claiming success", () =>
    Effect.gen(function* () {
      const f = fixture()
      const dir = join(f.home, ".agents", "skills", "scro")
      const refsDir = join(dir, "references")
      assert.strictEqual((yield* run(f, {}, "setup", "skill")).code, 0)
      // Execute-only (0o111) lets readFile read known references while readdir fails with EACCES.
      chmodSync(refsDir, 0o111)
      try {
        const doctor = yield* run(f, {}, "doctor", "--json")
        assert.deepStrictEqual(JSON.parse(doctor.out.join("\n")).skills, [
          { path: "~/.agents/skills/scro/SKILL.md", readBy: shared, state: "unreadable", fix: "Run scro setup skill." },
        ])
        const setup = yield* run(f, {}, "setup", "skill")
        assert.strictEqual(setup.code, 1)
        assert.include(setup.err.join("\n"), "~/.agents/skills/scro/references could not be written.")
      } finally {
        chmodSync(refsDir, 0o755)
      }
    }),
  )

  it.effect("writes the skill for Claude Code and ~/.agents/skills, prints each file, and a second run changes nothing", () =>
    Effect.gen(function* () {
      const f = fixture()
      mkdirSync(join(f.home, ".claude"))
      const first = yield* run(f, {}, "setup", "skill")
      assert.strictEqual(first.code, 0)
      assert.deepStrictEqual(first.out, [
        `Wrote ~/.claude/skills/scro/SKILL.md, the skill of scro v${version}, for Claude Code.`,
        `Wrote ~/.agents/skills/scro/SKILL.md, the skill of scro v${version}, for ${shared}.`,
      ])
      for (const dir of [".claude", ".agents"]) {
        const path = join(f.home, dir, "skills", "scro", "SKILL.md")
        assert.strictEqual(readFileSync(path, "utf8"), source)
        assert.strictEqual(statSync(path).mode & 0o777, 0o644)
      }
      const again = yield* run(f, {}, "setup", "skill")
      assert.strictEqual(again.code, 0)
      assert.deepStrictEqual(again.out, [
        `~/.claude/skills/scro/SKILL.md, for Claude Code, holds the skill of scro v${version} already. Nothing changed.`,
        `~/.agents/skills/scro/SKILL.md, for ${shared}, holds the skill of scro v${version} already. Nothing changed.`,
      ])
    }),
  )

  it.effect("writes no Claude Code skill where Claude Code has no directory, and says so", () =>
    Effect.gen(function* () {
      const f = fixture()
      const result = yield* run(f, {}, "setup", "skill")
      assert.strictEqual(result.code, 0)
      assert.deepStrictEqual(result.out, [
        `Wrote ~/.agents/skills/scro/SKILL.md, the skill of scro v${version}, for ${shared}.`,
        "~/.claude does not exist, so Claude Code got no skill. Run scro setup skill again once Claude Code is installed.",
      ])
      assert.isFalse(existsSync(join(f.home, ".claude")))
    }),
  )

  it.effect("writes Claude Code's skill under CLAUDE_CONFIG_DIR, and reports JSON", () =>
    Effect.gen(function* () {
      const f = fixture()
      const config = join(f.root, "claude-config")
      mkdirSync(config)
      const result = yield* run(f, { CLAUDE_CONFIG_DIR: config }, "setup", "skill", "--json")
      assert.strictEqual(result.code, 0)
      assert.deepStrictEqual(JSON.parse(result.out.join("\n")), {
        skills: [
          { path: join(config, "skills", "scro", "SKILL.md"), readBy: "Claude Code", outcome: "wrote" },
          { path: "~/.agents/skills/scro/SKILL.md", readBy: shared, outcome: "wrote" },
        ],
      })
      assert.strictEqual(readFileSync(join(config, "skills", "scro", "SKILL.md"), "utf8"), source)
      assert.isFalse(existsSync(join(f.home, ".claude")))
    }),
  )

  it.effect("replaces another skill, and refuses a symlinked SKILL.md but writes the other file", () =>
    Effect.gen(function* () {
      const f = fixture()
      const linked = f.write("checkout/SKILL.md", "my own skill\n", 0o644)
      mkdirSync(join(f.home, ".claude", "skills", "scro"), { recursive: true })
      symlinkSync(linked, join(f.home, ".claude", "skills", "scro", "SKILL.md"))
      f.write("home/.agents/skills/scro/SKILL.md", "an older skill\n", 0o644)
      const result = yield* run(f, {}, "setup", "skill")
      assert.strictEqual(result.code, 1)
      assert.deepStrictEqual(result.out, [`Replaced ~/.agents/skills/scro/SKILL.md with the skill of scro v${version}, for ${shared}.`])
      assert.deepStrictEqual(result.err, [
        "scro: ~/.claude/skills/scro/SKILL.md is a symlink to another skill, and the rename would replace the link: nothing written there. Remove it, then run scro setup skill again.",
      ])
      assert.isTrue(lstatSync(join(f.home, ".claude", "skills", "scro", "SKILL.md")).isSymbolicLink())
      assert.strictEqual(readFileSync(linked, "utf8"), "my own skill\n")
      assert.strictEqual(readFileSync(join(f.home, ".agents", "skills", "scro", "SKILL.md"), "utf8"), source)
      // A symlink to this SKILL.md stays, and the references are written beside it.
      writeFileSync(linked, source)
      assert.strictEqual((yield* run(f, {}, "setup", "skill")).code, 0)
      assertWholeSkill(join(f.home, ".claude", "skills", "scro"))
      const linkedToThis = yield* run(f, {}, "setup", "skill")
      assert.strictEqual(linkedToThis.code, 0)
      assert.strictEqual(linkedToThis.out[0], `~/.claude/skills/scro/SKILL.md, for Claude Code, holds the skill of scro v${version} already. Nothing changed.`)
      assert.isTrue(lstatSync(join(f.home, ".claude", "skills", "scro", "SKILL.md")).isSymbolicLink())
    }),
  )
})

describe("scro skill (C252)", () => {
  it.effect("prints the skill without its front matter, and scro --help points to it", () =>
    Effect.gen(function* () {
      const printed = yield* run(fixture(), {}, "skill")
      assert.strictEqual(printed.code, 0)
      const body = printed.out.join("\n")
      assert.strictEqual(`${body}\n`, source.slice(source.indexOf("\n---\n", 4) + 5).trimStart())
      assert.match(body, /^# Working under scro\n/)
      assert.notInclude(body, "description: Load before")
      for (const [name, text] of Object.entries(skillReferences)) {
        const reference = yield* run(fixture(), {}, "skill", name)
        assert.strictEqual(reference.code, 0)
        assert.strictEqual(`${reference.out.join("\n")}\n`, text)
      }
      const unknown = yield* run(fixture(), {}, "skill", "nope")
      assert.strictEqual(unknown.code, 1)
      assert.include(unknown.err.join("\n"), "The skill has no reference nope. Its references: aws,")
      const help = yield* run(fixture(), {}, "--help")
      assert.include(help.out.join("\n"), "scro skill prints what to do about scro's messages and which reference to read for each service, and scro skill REFERENCE prints one")
    }),
  )
})

describe("scro doctor on the agent skill (C244)", () => {
  it.effect("says which skill file is missing or differs and names scro setup skill, writes none, and exits on tokens alone", () =>
    Effect.gen(function* () {
      const f = fixture()
      f.gh(undefined)
      mkdirSync(join(f.home, ".claude"))
      f.write("home/.agents/skills/scro/SKILL.md", "an older skill\n", 0o644)
      f.write("home/.codex/skills/scro/SKILL.md", "an older skill\n", 0o644)
      const result = yield* run(f, {}, "doctor")
      assert.strictEqual(result.code, 0)
      assert.deepStrictEqual(result.out.slice(2), [
        "Agent skill: ~/.claude/skills/scro/SKILL.md, for Claude Code, is missing. Run scro setup skill to install it; until then, scro skill prints it.",
        `Agent skill: ~/.agents/skills/scro/SKILL.md, for ${shared}, differs from the skill of scro v${version}. Run scro setup skill.`,
        `Agent skill: ~/.codex/skills/scro/SKILL.md, for Codex, which still reads this older place, differs from the skill of scro v${version}. Delete ~/.codex/skills/scro: Codex also reads ~/.agents/skills/scro/SKILL.md, which scro setup skill writes.`,
      ])
      assert.isFalse(existsSync(join(f.home, ".claude", "skills")))
      assert.strictEqual(readFileSync(join(f.home, ".agents", "skills", "scro", "SKILL.md"), "utf8"), "an older skill\n")
      assert.strictEqual((yield* run(f, {}, "setup", "skill")).code, 0)
      cpSync(skillDir, join(f.home, ".codex", "skills", "scro"), { recursive: true })
      const after = yield* run(f, {}, "doctor", "--json")
      assert.strictEqual(after.code, 0)
      assert.deepStrictEqual(JSON.parse(after.out.join("\n")).skills, [
        { path: "~/.claude/skills/scro/SKILL.md", readBy: "Claude Code", state: "matches" },
        { path: "~/.agents/skills/scro/SKILL.md", readBy: shared, state: "matches" },
      ])
    }),
  )
})
