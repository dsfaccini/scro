import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { version } from "../cli"
import { fixture } from "../intake/fixtures"
import { runCli } from "../run-cli"
import { skillText } from "./skill"

const skillDir = new URL("../../../../skills/scro/", import.meta.url)
const source = readFileSync(new URL("SKILL.md", skillDir), "utf8")
const shared = "Codex, opencode, Gemini CLI and pi"

const run = (f: ReturnType<typeof fixture>, env: Readonly<Record<string, string>>, ...args: Array<string>) =>
  runCli({ url: "http://127.0.0.1:9", machine: f.layer(env) }, ...args)

describe("scro setup skill (C244)", () => {
  it("embeds gate/skills/scro, which holds SKILL.md alone", () => {
    assert.deepStrictEqual(readdirSync(skillDir), ["SKILL.md"])
    assert.strictEqual(skillText, source)
  })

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
      // A symlink to this skill holds it already.
      writeFileSync(linked, source)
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
      const help = yield* run(fixture(), {}, "--help")
      assert.include(help.out.join("\n"), "scro skill prints what each scro message means")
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
      writeFileSync(join(f.home, ".codex", "skills", "scro", "SKILL.md"), source)
      const after = yield* run(f, {}, "doctor", "--json")
      assert.strictEqual(after.code, 0)
      assert.deepStrictEqual(JSON.parse(after.out.join("\n")).skills, [
        { path: "~/.claude/skills/scro/SKILL.md", readBy: "Claude Code", state: "matches" },
        { path: "~/.agents/skills/scro/SKILL.md", readBy: shared, state: "matches" },
      ])
    }),
  )
})
