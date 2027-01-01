/**
 * Keeps installed copies of the agent skill current after an upgrade of the
 * CLI (C-skill-auto-refresh). `scro setup skill` records the digest of each
 * file it wrote in `~/.config/scro/skill-installs.json`. `scro run` replaces
 * a copy that an older CLI wrote while every file still has its recorded
 * digest, and names any other stale copy once per CLI version. The record is
 * outside the skill directory, so that directory holds the skill alone.
 */
import { createHash } from "node:crypto"
import { lstat, mkdir, readdir, readFile, realpath, unlink } from "node:fs/promises"
import { dirname, join } from "node:path"
import { Effect, Result, Schema } from "effect"
import packageJson from "../../package.json" with { type: "json" }
import { CONFINEMENT_ACTIVE_ENV } from "../confinement"
import { writeAtomically } from "../intake/rewrite"
import { AgentMachine, displayPath } from "../intake/source"
import { detectActiveConfinedSession } from "../run"
import { referenceFiles, skillText } from "./skill-files"

/** A CLI's version, its skill's files by path from the skill directory, and the `SKILL.md` digests of releases that kept no record. */
export interface BuiltSkill {
  readonly version: string
  readonly files: Readonly<Record<string, string>>
  readonly unrecorded: ReadonlySet<string>
}

const sha256 = (data: string | Uint8Array) => createHash("sha256").update(data).digest("hex")

/** The SHA-256 of `SKILL.md` in v0.7.0 to v0.13.3, which wrote that one file and no record. Later releases record what they write, so this set never grows. */
const unrecordedReleases: ReadonlySet<string> = new Set([
  "933fc0b2bba741506e176903adf3a1e483ff14996211248dae1e26320081f1d4",
  "0eeb1f42add0850248c53d2362b09ab58d5e3702d3bfdc26ec0c73ab116d966f",
  "1c6b324d65fee17d69a882c040f028ef975e234ce05fa6e1d88a095c32c9943a",
  "a4a7d362430e7592c06c5211e0bc89ed67fa4f979f5b823ef875a03e089c99ed",
  "f604ec70ba2b8424746630c95ca1566d41b7c41ce9361802abc1126eda72d247",
  "0391087a4b2507f664b9b26b7ded1c35b4c5509e4b30d4113710cfd8be7c86d6",
])

const builtSkill: BuiltSkill = {
  version: packageJson.version,
  files: { ...referenceFiles, "SKILL.md": skillText },
  unrecorded: unrecordedReleases,
}

const Install = Schema.Struct({
  /** The CLI version that last wrote the copy, or found it current; absent when none did. */
  cli: Schema.optionalKey(Schema.String),
  /** The SHA-256 of each file that CLI wrote, by path from the skill directory. */
  files: Schema.Record(Schema.String, Schema.String),
  /** The CLI version that last said it did not update this copy, so it says so once. */
  notified: Schema.optionalKey(Schema.String),
})
type Install = typeof Install.Type

/** The record: each skill directory's install, by absolute path. */
const Installs = Schema.Record(Schema.String, Install)
type Installs = typeof Installs.Type

export const skillInstallsPath = (home: string) => join(home, ".config", "scro", "skill-installs.json")

const readInstalls = async (home: string): Promise<Installs> => {
  const text = await readFile(skillInstallsPath(home), "utf8").catch(() => "{}")
  return Result.getOrElse(Schema.decodeUnknownResult(Schema.fromJsonString(Installs))(text), () => ({}))
}

/** Merges `changes` into the record. False when the record cannot be written. */
const recordInstalls = async (home: string, changes: Installs): Promise<boolean> => {
  const path = skillInstallsPath(home)
  try {
    await mkdir(dirname(path), { recursive: true, mode: 0o700 })
    const installs = { ...(await readInstalls(home)), ...changes }
    await writeAtomically(path, new TextEncoder().encode(`${JSON.stringify(installs, null, 2)}\n`), 0o600, "skill")
    return true
  } catch {
    return false
  }
}

const installOf = (built: BuiltSkill) => ({
  cli: built.version,
  files: Object.fromEntries(Object.entries(built.files).map(([path, text]) => [path, sha256(text)])),
})

/** Records that each of `dirs` holds this CLI's skill. */
export const recordSkillInstalls = (home: string, dirs: ReadonlyArray<string>) =>
  dirs.length === 0
    ? Effect.succeed(true)
    : Effect.promise(() => recordInstalls(home, Object.fromEntries(dirs.map((dir) => [dir, installOf(builtSkill)]))))

const strictSemverRe =
  /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/

interface ParsedSemver {
  readonly major: bigint
  readonly minor: bigint
  readonly patch: bigint
  readonly pre: ReadonlyArray<string>
}

export const parseSemver = (version: string): ParsedSemver | undefined => {
  const match = strictSemverRe.exec(version)
  if (match === null) return undefined
  const major = match[1]
  const minor = match[2]
  const patch = match[3]
  if (major === undefined || minor === undefined || patch === undefined) return undefined
  const preRaw = match[4]
  return {
    major: BigInt(major),
    minor: BigInt(minor),
    patch: BigInt(patch),
    pre: preRaw === undefined ? [] : preRaw.split("."),
  }
}

const comparePreId = (a: string, b: string): number => {
  const aNum = /^(?:0|[1-9][0-9]*)$/.test(a)
  const bNum = /^(?:0|[1-9][0-9]*)$/.test(b)
  if (aNum && bNum) {
    const x = BigInt(a)
    const y = BigInt(b)
    return x < y ? -1 : x > y ? 1 : 0
  }
  if (aNum !== bNum) return aNum ? -1 : 1
  return a < b ? -1 : a > b ? 1 : 0
}

/** Compares two strict SemVer strings (`-1` if `a < b`, `0` if equal, `1` if `a > b`), or `undefined` if either is not valid SemVer. */
export const compareSemver = (a: string, b: string): -1 | 0 | 1 | undefined => {
  const x = parseSemver(a)
  const y = parseSemver(b)
  if (x === undefined || y === undefined) return undefined
  for (const [xa, ya] of [
    [x.major, y.major],
    [x.minor, y.minor],
    [x.patch, y.patch],
  ] as const) {
    if (xa !== ya) return xa < ya ? -1 : 1
  }
  if (x.pre.length === 0 && y.pre.length === 0) return 0
  if (x.pre.length === 0) return 1
  if (y.pre.length === 0) return -1
  const len = Math.min(x.pre.length, y.pre.length)
  for (let i = 0; i < len; i++) {
    const cmp = comparePreId(x.pre[i] ?? "", y.pre[i] ?? "")
    if (cmp !== 0) return cmp < 0 ? -1 : 1
  }
  if (x.pre.length === y.pre.length) return 0
  return x.pre.length < y.pre.length ? -1 : 1
}

/** Whether strict SemVer `a` comes after `b`; a prerelease comes before its release. Returns `false` for non-semver inputs. */
export const isNewerVersion = (a: string, b: string): boolean => compareSemver(a, b) === 1

const isLink = (path: string) => lstat(path).then((s) => s.isSymbolicLink(), () => false)

/** Whether the skill directory or its parent `skills/` is a symlink. */
const isLinkedDir = async (dir: string) => (await isLink(dir)) || (await isLink(dirname(dir)))

/** What `readCopy` holds for a file or directory it cannot read, a dangling symlink included: no digest, so it counts as edited. */
const unreadable = "unreadable"

const isMissing = (error: unknown) => error instanceof Error && "code" in error && error.code === "ENOENT"

/** The digest of `SKILL.md` and of each `.md` file in `references/`, by path from `dir`; empty where no skill is installed. */
const readCopy = async (dir: string): Promise<ReadonlyMap<string, string>> => {
  const found = new Map<string, string>()
  const main = await readFile(join(dir, "SKILL.md")).then(sha256, (error: unknown) => (isMissing(error) ? undefined : unreadable))
  if (main === undefined) return found
  found.set("SKILL.md", main)
  const names = await readdir(join(dir, "references")).catch((error: unknown) => (isMissing(error) ? [] : undefined))
  if (names === undefined) return found.set("references", unreadable)
  for (const name of names.filter((n) => n.endsWith(".md"))) {
    found.set(`references/${name}`, await readFile(join(dir, "references", name)).then(sha256, () => unreadable))
  }
  return found
}

/** Writes the files that differ, `SKILL.md` last so it never names a missing reference, then removes the references this version lacks. */
const replaceCopy = async (dir: string, built: BuiltSkill, digests: Install["files"], found: ReadonlyMap<string, string>) => {
  await mkdir(join(dir, "references"), { recursive: true })
  const files = Object.entries(built.files).toSorted(([a], [b]) => Number(a === "SKILL.md") - Number(b === "SKILL.md"))
  for (const [path, text] of files) {
    if (found.get(path) !== digests[path]) await writeAtomically(join(dir, path), new TextEncoder().encode(text), 0o644, "skill")
  }
  for (const path of found.keys()) {
    if (digests[path] === undefined) await unlink(join(dir, path))
  }
}

/**
 * Computes the recorded scro-written digests after a partial write failure:
 * preserves previously written digests and adopts any file that now holds
 * `currentFiles`'s exact digest, while never recording unknown user files,
 * user edits, or `unreadable` sentinels.
 */
export const mergeWrittenAfterFailure = (
  written: Readonly<Record<string, string>>,
  currentFiles: Readonly<Record<string, string>>,
  now: ReadonlyMap<string, string>,
): Readonly<Record<string, string>> => {
  const files: Record<string, string> = { ...written }
  for (const [path, digest] of now) {
    if (digest === currentFiles[path]) files[path] = digest
  }
  return files
}

/** Brings one copy up to `built`, and returns the line to print, if any. */
const refreshCopy = async (home: string, dir: string, install: Install | undefined, built: BuiltSkill): Promise<string | undefined> => {
  const found = await readCopy(dir)
  const main = found.get("SKILL.md")
  if (main === undefined) return undefined
  const current = installOf(built)
  const paths = new Set([...found.keys(), ...Object.keys(current.files)])
  if ([...paths].every((path) => found.get(path) === current.files[path])) {
    await recordInstalls(home, { [dir]: current })
    return undefined
  }
  const written = install?.files ?? (built.unrecorded.has(main) ? { "SKILL.md": main } : {})
  // A file with this version's text is one an interrupted refresh wrote.
  const unmodified = [...found].every(([path, digest]) => digest === written[path] || digest === current.files[path])
  const links = await Promise.all([join(dir, "references"), ...[...found.keys()].map((path) => join(dir, path))].map(isLink))
  const linked = links.includes(true) || (await isLinkedDir(dir))
  const name = displayPath(join(dir, "SKILL.md"), home)
  const say = install?.notified !== built.version
  if (unmodified && !linked) {
    if (await replaceCopy(dir, built, current.files, found).then(() => true, () => false)) {
      await recordInstalls(home, { [dir]: current })
      return `scro: updated the agent skill ${name} to scro v${built.version}. Read it again.`
    }
    // The files it did write are scro's too, so the next run, of this version or a later one, tries again.
    const now = await readCopy(dir)
    const files = mergeWrittenAfterFailure(written, current.files, now)
    const noted = await recordInstalls(home, { [dir]: { ...install, files, notified: built.version } })
    return say && noted ? `scro: could not update the agent skill ${name} to scro v${built.version}. scro skill prints the current one; scro setup skill says what failed.` : undefined
  }
  // Recorded before it is said: a home that takes no writes would repeat the line on every command.
  if (!say || !(await recordInstalls(home, { [dir]: { ...install, files: written, notified: built.version } }))) return undefined
  return `scro: the agent skill ${name} is not the one of scro v${built.version}. scro left it, because it was edited or is a symlink. scro skill prints the current one; scro setup skill replaces an edited copy.`
}

/**
 * Brings the copies in `dirs` up to `built`, and returns the lines to print.
 * It installs no skill where none is, writes through no symlink, and leaves
 * a copy a newer CLI wrote.
 */
export const refreshSkillDirs = async (home: string, dirs: ReadonlyArray<string>, built: BuiltSkill = builtSkill): Promise<ReadonlyArray<string>> => {
  const installs = await readInstalls(home)
  const uniqueDirs = [...new Set(dirs)]
  const linkedFlags = await Promise.all(uniqueDirs.map((dir) => isLinkedDir(dir)))
  const isLinked = new Map(uniqueDirs.map((dir, i) => [dir, linkedFlags[i] ?? false]))
  const seenRealDirs = new Set<string>()
  const isDue = (dir: string) => {
    const install = installs[dir]
    return install?.cli === undefined || isNewerVersion(built.version, install.cli)
  }
  const lines: Array<string> = []
  // Check non-symlink directories first so a link to another of `dirs` follows the real copy,
  // then deduplicate symlinked directories by canonical target so dual links do not cancel each other out.
  for (const pass of [false, true]) {
    for (const dir of uniqueDirs) {
      if ((isLinked.get(dir) ?? false) !== pass) continue
      const target = await realpath(dir).catch(() => undefined)
      if (target !== undefined && seenRealDirs.has(target)) continue
      if (target !== undefined) seenRealDirs.add(target)
      if (!isDue(dir)) continue
      const line = await refreshCopy(home, dir, installs[dir], built)
      if (line !== undefined) lines.push(line)
    }
  }
  return lines
}

/** Refreshes the copies in `dirs`. An error never stops the command that asked, and a confined run writes nothing. */
export const refreshSkills = (dirs: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    if ((machine.env[CONFINEMENT_ACTIVE_ENV] ?? "") !== "") return []
    if (yield* Effect.promise(() => detectActiveConfinedSession(machine).catch(() => true))) return []
    return yield* Effect.promise(() => refreshSkillDirs(machine.home, dirs).catch((): ReadonlyArray<string> => []))
  })
