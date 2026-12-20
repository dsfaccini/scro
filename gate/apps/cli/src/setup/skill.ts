/**
 * The agent skill this CLI was built with, `gate/skills/scro/SKILL.md`, and
 * the skill files harnesses read it from (C244). `scro setup skill` writes
 * it and `scro doctor` compares each file with it; no other command touches
 * a skill.
 */
import { lstat, mkdir, readFile, stat } from "node:fs/promises"
import { dirname, join } from "node:path"
import { Effect } from "effect"
import packageJson from "../../package.json" with { type: "json" }
import skill from "../../../../skills/scro/SKILL.md" with { type: "text" }
import { writeAtomically } from "../intake/rewrite"
import { AgentMachine, displayPath } from "../intake/source"

/** The skill's text, which bun build embeds in the binary. */
export const skillText: string = skill

/** The skill without its front matter, which `scro skill` prints (C252). */
export const skillBody: string = skill.replace(/^---\n[\s\S]*?\n---\n+/, "")

const builtWith = `scro v${packageJson.version}`

const errorCode = (error: unknown) => (error instanceof Error && "code" in error ? error.code : undefined)

/** A skill file and the harnesses that read it. */
interface Place {
  readonly path: string
  readonly readBy: string
}

/**
 * The skill files of the harnesses on this machine: Claude Code's
 * (`$CLAUDE_CONFIG_DIR` or `~/.claude`, then `skills/`) where its directory
 * exists, and the shared `~/.agents/skills`, which Codex, opencode, Gemini
 * CLI and pi read, always. `noClaude` is Claude Code's directory when it
 * does not exist.
 */
const skillPlaces = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const configured = machine.env["CLAUDE_CONFIG_DIR"]
  const claude = configured !== undefined && configured !== "" ? configured : join(machine.home, ".claude")
  const hasClaude = yield* Effect.promise(() => stat(claude).then((s) => s.isDirectory(), () => false))
  const places: ReadonlyArray<Place> = [
    ...(hasClaude ? [{ path: join(claude, "skills", "scro", "SKILL.md"), readBy: "Claude Code" }] : []),
    { path: join(machine.home, ".agents", "skills", "scro", "SKILL.md"), readBy: "Codex, opencode, Gemini CLI and pi" },
  ]
  return { machine, places, noClaude: hasClaude ? undefined : claude }
})

type Held = "matches" | "differs" | "missing" | "unreadable"

/** What a skill file holds against this CLI's skill, and whether its path is a symlink. */
const inspect = (path: string) =>
  Effect.promise(async () => {
    const link = await lstat(path).then((s) => s.isSymbolicLink(), () => false)
    const text = await readFile(path, "utf8").catch((error: unknown): Held => (errorCode(error) === "ENOENT" ? "missing" : "unreadable"))
    const held: Held = text === "missing" || text === "unreadable" ? text : text === skill ? "matches" : "differs"
    return { held, link }
  })

export interface SkillWrite {
  /** With `~` for the home directory. */
  readonly path: string
  readonly readBy: string
  readonly outcome: "wrote" | "replaced" | "unchanged" | "symlink" | "failed"
}

const writeLine = (w: SkillWrite) => {
  switch (w.outcome) {
    case "wrote":
      return `Wrote ${w.path}, the skill of ${builtWith}, for ${w.readBy}.`
    case "replaced":
      return `Replaced ${w.path} with the skill of ${builtWith}, for ${w.readBy}.`
    case "unchanged":
      return `${w.path}, for ${w.readBy}, holds the skill of ${builtWith} already. Nothing changed.`
    case "symlink":
      return `${w.path} is a symlink to another skill, and the rename would replace the link: nothing written there. Remove it, then run scro setup skill again.`
    case "failed":
      return `${w.path} could not be written.`
  }
}

/** `scro setup skill`: writes this CLI's skill to each skill file of the harnesses on this machine. */
export const setupSkill = Effect.gen(function* () {
  const { machine, places, noClaude } = yield* skillPlaces
  const writes = yield* Effect.forEach(places, (place) =>
    Effect.gen(function* () {
      const { held, link } = yield* inspect(place.path)
      const shown = { path: displayPath(place.path, machine.home), readBy: place.readBy }
      if (held === "matches") return { ...shown, outcome: "unchanged" } satisfies SkillWrite
      if (link) return { ...shown, outcome: "symlink" } satisfies SkillWrite
      const written = yield* Effect.promise(() =>
        mkdir(dirname(place.path), { recursive: true })
          .then(() => writeAtomically(place.path, new TextEncoder().encode(skill), 0o644, "skill"))
          .then(() => true, () => false),
      )
      return { ...shown, outcome: !written ? "failed" : held === "missing" ? "wrote" : "replaced" } satisfies SkillWrite
    }),
  )
  const failed = writes.filter((w) => w.outcome === "symlink" || w.outcome === "failed")
  const lines = [
    ...writes.filter((w) => !failed.includes(w)).map(writeLine),
    ...(noClaude === undefined
      ? []
      : [`${displayPath(noClaude, machine.home)} does not exist, so Claude Code got no skill. Run scro setup skill again once Claude Code is installed.`]),
  ]
  return { writes, lines, refused: failed.length === 0 ? undefined : failed.map(writeLine).join("\n") }
})

export interface SkillCheck {
  /** With `~` for the home directory. */
  readonly path: string
  readonly readBy: string
  readonly state: Held
  /** What to do, when the file is not this CLI's skill. */
  readonly fix?: string
}

/**
 * What `scro doctor` reports on the skill: each skill file `scro setup
 * skill` writes, and `$CODEX_HOME/skills` (`~/.codex/skills`), which Codex
 * still reads beside `~/.agents/skills`, when it holds another skill.
 */
export const checkSkills = Effect.gen(function* () {
  const { machine, places } = yield* skillPlaces
  const checks: Array<SkillCheck> = []
  for (const place of places) {
    const { held } = yield* inspect(place.path)
    checks.push({
      path: displayPath(place.path, machine.home),
      readBy: place.readBy,
      state: held,
      ...(held === "matches"
        ? {}
        : { fix: held === "missing" ? "Run scro setup skill to install it; until then, scro skill prints it." : "Run scro setup skill." }),
    })
  }
  const codexHome = machine.env["CODEX_HOME"]
  const codex = join(codexHome !== undefined && codexHome !== "" ? codexHome : join(machine.home, ".codex"), "skills", "scro")
  const { held } = yield* inspect(join(codex, "SKILL.md"))
  if (held === "differs" || held === "unreadable") {
    const shared = places.at(-1)?.path ?? ""
    checks.push({
      path: displayPath(join(codex, "SKILL.md"), machine.home),
      readBy: "Codex, which still reads this older place",
      state: held,
      fix: `Delete ${displayPath(codex, machine.home)}: Codex also reads ${displayPath(shared, machine.home)}, which scro setup skill writes.`,
    })
  }
  return checks
})

const states: Record<Held, string> = {
  matches: `matches ${builtWith}`,
  differs: `differs from the skill of ${builtWith}`,
  missing: "is missing",
  unreadable: "could not be read",
}

/** What `scro doctor` prints on the skill, one line per file. */
export const skillLines = (checks: ReadonlyArray<SkillCheck>): ReadonlyArray<string> =>
  checks.map((c) => `Agent skill: ${c.path}, for ${c.readBy}, ${states[c.state]}.${c.fix === undefined ? "" : ` ${c.fix}`}`)
