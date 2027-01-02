/**
 * The agent skill this CLI was built with, `gate/skills/scro/`, and the
 * skill directories harnesses read it from (C244, C-skill-references).
 * `scro setup skill` writes it and `scro doctor` compares each copy with it;
 * `scro run` refreshes a copy an
 * older CLI wrote (`skill-refresh.ts`).
 */
import { lstat, mkdir, readdir, readFile, realpath, stat, unlink } from "node:fs/promises"
import { dirname, join } from "node:path"
import { Effect } from "effect"
import packageJson from "../../package.json" with { type: "json" }
import { writeAtomically } from "../intake/rewrite"
import { AgentMachine, displayPath } from "../intake/source"
import { referenceFiles, skillText } from "./skill-files"
import { recordSkillInstalls, refreshSkills } from "./skill-refresh"

/** `SKILL.md` without its front matter, which `scro skill` prints (C252). */
export const skillBody: string = skillText.replace(/^---\n[\s\S]*?\n---\n+/, "")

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

/** What one file of a skill holds against `text`, and whether its path is a symlink. */
const inspectFile = async (path: string, text: string) => {
  const link = await lstat(path).then((s) => s.isSymbolicLink(), () => false)
  const held = await readFile(path, "utf8").then(
    (found): Held => (found === text ? "matches" : "differs"),
    (error: unknown): Held => (errorCode(error) === "ENOENT" ? "missing" : "unreadable"),
  )
  return { path, text, held, link }
}

/**
 * A skill directory against this CLI's skill: `SKILL.md`, each reference,
 * and the stale `.md` files that an earlier version left in `references/`.
 * `dirLinked` and `linked` say that the skill directory or `references/` is a
 * symlink, so a write or a delete in it would change files outside the skill
 * directory.
 */
const inspect = (skillFile: string) =>
  Effect.promise(async () => {
    const dir = dirname(skillFile)
    const skillsDir = dirname(dir)
    const skillDirLinked = await lstat(dir).then((s) => s.isSymbolicLink(), () => false)
    const skillsDirLinked = await lstat(skillsDir).then((s) => s.isSymbolicLink(), () => false)
    const dirLinked = skillDirLinked || skillsDirLinked
    const linkedDir = skillsDirLinked ? skillsDir : dir
    const references = join(dir, "references")
    const linked = await lstat(references).then((s) => s.isSymbolicLink(), () => false)
    const main = await inspectFile(skillFile, skillText)
    const files = await Promise.all(Object.entries(referenceFiles).map(([path, text]) => inspectFile(join(dir, path), text)))
    const entries = await readdir(references).then(
      (names): ReadonlyArray<string> | "missing" | "unreadable" => names,
      (error: unknown): "missing" | "unreadable" => (errorCode(error) === "ENOENT" ? "missing" : "unreadable"),
    )
    const referencesUnreadable = entries === "unreadable"
    const stale =
      entries === "missing" || entries === "unreadable"
        ? []
        : entries
            .filter((name) => name.endsWith(".md") && referenceFiles[`references/${name}`] === undefined)
            .map((name) => join(references, name))
    const held: Held =
      main.held !== "matches"
        ? main.held
        : referencesUnreadable || files.some((file) => file.held === "unreadable")
          ? "unreadable"
          : stale.length > 0 || files.some((file) => file.held !== "matches")
            ? "differs"
            : "matches"
    return { held, main, files, stale, dir, dirLinked, linkedDir, references, linked, referencesUnreadable }
  })

export interface SkillWrite {
  /** With `~` for the home directory. */
  readonly path: string
  readonly readBy: string
  readonly outcome: "wrote" | "replaced" | "unchanged" | "symlink" | "linked directory" | "failed" | "not removed"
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
    case "linked directory":
      return `${w.path} is a symlink, and a write or a delete in it would change files outside the skill directory: nothing written there. Remove it, then run scro setup skill again.`
    case "failed":
      return `${w.path} could not be written.`
    case "not removed":
      return `${w.path}, from an earlier version of the skill, could not be removed. Delete it, then run scro setup skill again.`
  }
}

/** Refreshes the installed copies an older CLI wrote, and returns the lines to print (C-skill-auto-refresh). */
export const refreshInstalledSkills = Effect.flatMap(skillPlaces, ({ places }) => refreshSkills(places.map((place) => dirname(place.path))))

/**
 * Writes the bundled `scro` skill files (`SKILL.md` and `references/*.md`)
 * into an isolated sandbox home directory under `.agents/skills/scro/` and
 * `.claude/skills/scro/` with mode `0444`, copying zero host dotfiles, auth,
 * or history.
 */
export const seedSandboxSkills = async (sandboxHome: string): Promise<ReadonlyArray<string>> => {
  const roots = [
    join(sandboxHome, ".agents", "skills", "scro"),
    join(sandboxHome, ".claude", "skills", "scro"),
  ]
  const encoder = new TextEncoder()
  for (const root of roots) {
    await mkdir(join(root, "references"), { recursive: true, mode: 0o755 })
    await writeAtomically(join(root, "SKILL.md"), encoder.encode(skillText), 0o444, "skill")
    for (const [rel, text] of Object.entries(referenceFiles)) {
      await writeAtomically(join(root, rel), encoder.encode(text), 0o444, "skill")
    }
  }
  return roots
}

/** Writes one file of the skill, and says whether it did. */
const writeFile = (path: string, text: string) =>
  mkdir(dirname(path), { recursive: true })
    .then(() => writeAtomically(path, new TextEncoder().encode(text), 0o644, "skill"))
    .then(() => true, () => false)

/** `scro setup skill`: writes this CLI's skill to each skill directory of the harnesses on this machine. */
export const setupSkill = Effect.gen(function* () {
  const { machine, places, noClaude } = yield* skillPlaces
  const inspectedPlaces = yield* Effect.forEach(places, (place, index) =>
    Effect.map(inspect(place.path), (inspected) => ({ index, place, inspected })),
  )
  const results = new Map<number, SkillWrite>()
  const canonicalRealDirs = new Set<string>()
  const record = (index: number, place: Place, path: string, outcome: SkillWrite["outcome"]) => {
    results.set(index, { path: displayPath(path, machine.home), readBy: place.readBy, outcome })
  }
  const resolveReal = (path: string) => Effect.promise(() => realpath(path).then((p) => p, () => undefined))

  // Process non-symlink skill directories first so canonical targets exist before checking sibling symlinks.
  for (const { index, place, inspected } of inspectedPlaces) {
    if (inspected.dirLinked) continue
    const { held, main, files, stale, dir, references, linked, referencesUnreadable } = inspected
    const existingReal = yield* resolveReal(dir)
    if (existingReal !== undefined && canonicalRealDirs.has(existingReal)) {
      record(index, place, place.path, "unchanged")
      continue
    }
    if (held === "matches") {
      record(index, place, place.path, "unchanged")
      if (existingReal !== undefined) canonicalRealDirs.add(existingReal)
      continue
    }
    // The references first, so no SKILL.md names a file that is not there yet.
    const outdated = [...files, main].filter((file) => file.held !== "matches")
    const referencesChange = referencesUnreadable || stale.length > 0 || outdated.some((file) => file !== main)
    if (linked && referencesChange) {
      record(index, place, references, "linked directory")
      continue
    }
    if (referencesUnreadable) {
      record(index, place, references, "failed")
      continue
    }
    const symlink = outdated.find((file) => file.link)
    if (symlink !== undefined) {
      record(index, place, symlink.path, "symlink")
      continue
    }
    let writeFailed = false
    for (const file of outdated) {
      if (!(yield* Effect.promise(() => writeFile(file.path, file.text)))) {
        record(index, place, file.path, "failed")
        writeFailed = true
        break
      }
    }
    if (writeFailed) continue
    let removeFailed = false
    for (const path of stale) {
      if (!(yield* Effect.promise(() => unlink(path).then(() => true, () => false)))) {
        record(index, place, path, "not removed")
        removeFailed = true
        break
      }
    }
    if (removeFailed) continue
    record(index, place, place.path, main.held === "missing" ? "wrote" : "replaced")
    const real = yield* resolveReal(dir)
    if (real !== undefined) canonicalRealDirs.add(real)
  }

  // Never write or unlink through any symlink. Accept a symlinked skill directory or parent skills/ directory
  // only when it resolves to a canonical non-symlink place that succeeded above (or already holds the exact current skill).
  for (const { index, place, inspected } of inspectedPlaces) {
    if (!inspected.dirLinked) continue
    const { held, dir, linkedDir } = inspected
    const linkedReal = yield* resolveReal(dir)
    if (linkedReal !== undefined && canonicalRealDirs.has(linkedReal)) {
      record(index, place, place.path, "unchanged")
      continue
    }
    if (held === "matches") {
      record(index, place, place.path, "unchanged")
      continue
    }
    record(index, place, linkedDir, "linked directory")
  }

  const writes = places.map((place, index) => {
    const entry = results.get(index)
    if (entry === undefined) throw new Error(`missing skill write outcome for ${place.path}`)
    return entry
  })
  const holds = places.filter((_, index) => {
    const outcome = results.get(index)?.outcome
    return outcome === "wrote" || outcome === "replaced" || outcome === "unchanged"
  })
  yield* recordSkillInstalls(machine.home, holds.map((place) => dirname(place.path)))
  const failed = writes.filter((w) => w.outcome !== "wrote" && w.outcome !== "replaced" && w.outcome !== "unchanged")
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
