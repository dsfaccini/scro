/**
 * `scro setup aws` for the preset `aws`: S3 path-style addressing in the AWS
 * config file (`proxy/docs/design/aws-proxy.md` §7). botocore reads
 * `addressing_style` only from that file or from code; no environment
 * variable maps to it (`botocore/configprovider.py` `DEFAULT_S3_CONFIG_VARS`).
 * Path style sends every bucket of a region to `s3.{r}.amazonaws.com`, a host
 * the credential names, where virtual-hosted style needs each bucket's own.
 */
import { lstat, mkdir, readFile } from "node:fs/promises"
import { dirname } from "node:path"
import { Effect, Result } from "effect"
import { writeAtomically } from "../intake/rewrite"
import { AgentMachine, displayPath } from "../intake/source"
import { resolveSharedFile } from "../intake/sources/aws"
import { assemble, leading, scan, splitLines } from "./ini"

/**
 * The profile a config file section names, by `configloader.build_profile_map`:
 * `[default]`, or `[profile NAME]` split by `shlex.split` into two words.
 * `Unclear` is a header that quoting or escapes make hard to read, which
 * scro setup aws does not guess at.
 */
const profileOf = (header: string): { readonly _tag: "Profile"; readonly name: string } | { readonly _tag: "None" } | { readonly _tag: "Unclear" } => {
  if (header === "default") return { _tag: "Profile", name: header }
  if (!header.startsWith("profile") || !/^\s/.test(header.slice(7))) return { _tag: "None" }
  const rest = header.slice(7).trim()
  const word = /^[^\s"'\\]+$/.exec(rest)?.[0] ?? /^"([^"\\]+)"$/.exec(rest)?.[1] ?? /^'([^']+)'$/.exec(rest)?.[1]
  return word === undefined ? { _tag: "Unclear" } : { _tag: "Profile", name: word }
}

/** A profile name scro setup aws writes a section for: one word that `shlex.split` keeps as written. */
export const plainProfile = /^[^\s"'\\[\]]+$/

const label = (profile: string) => (profile === "default" ? "[default]" : `[profile ${profile}]`)

export type PathStyleEdit =
  | { readonly _tag: "Edited"; readonly text: string; readonly written: ReadonlyArray<string>; readonly already: ReadonlyArray<string> }
  | { readonly _tag: "Refused"; readonly reason: string }

const nestedKey = (text: string) => {
  const stripped = text.trim()
  const eq = stripped.indexOf("=")
  return eq < 0 ? undefined : { key: stripped.slice(0, eq).trim(), value: stripped.slice(eq + 1).trim() }
}

/**
 * Sets `addressing_style = path` in the nested `s3` setting of each profile's
 * section of an AWS config file, adding the setting or the section where it
 * is missing. Every other line stays byte for byte. It refuses what botocore
 * would read another way than the edit means: a section or key set twice, an
 * `s3` with a value on its own line, a header it cannot read.
 */
export const setPathStyle = (text: string, profiles: ReadonlyArray<string>): PathStyleEdit => {
  const lines = splitLines(text)
  const sections = scan(lines)
  const written: Array<string> = []
  const already: Array<string> = []
  /** Lines to insert after a line index, -1 for the end of the file. */
  const inserts = new Map<number, Array<string>>()
  const insert = (after: number, ...added: ReadonlyArray<string>) => inserts.set(after, [...(inserts.get(after) ?? []), ...added])
  for (const profile of profiles) {
    const name = label(profile)
    const parsed = sections.map((s) => ({ section: s, profile: profileOf(s.header) }))
    const unclear = parsed.find((p) => p.profile._tag === "Unclear")
    if (profile !== "default" && unclear !== undefined) {
      return { _tag: "Refused", reason: `cannot tell which profile [${unclear.section.header}] names; add s3 = then addressing_style = path under ${name} by hand` }
    }
    const matching = parsed.filter((p) => p.profile._tag === "Profile" && p.profile.name === profile).map((p) => p.section)
    const [section, ...more] = matching
    if (more.length > 0) return { _tag: "Refused", reason: `more than one section sets ${name}; merge them, then run scro setup aws again` }
    if (section === undefined) {
      insert(-1, `[${profile === "default" ? "default" : `profile ${profile}`}]`, "s3 =", "    addressing_style = path")
      written.push(name)
      continue
    }
    const s3 = section.keys.filter((k) => k.name === "s3")
    const [key, ...again] = s3
    if (again.length > 0) return { _tag: "Refused", reason: `s3 is set more than once in ${name}; fix the file, then run scro setup aws again` }
    if (key === undefined) {
      const last = section.keys.at(-1)
      const after = last === undefined ? section.line : (last.continued.at(-1) ?? last.line)
      const indent = last === undefined ? "" : leading(lines[last.line]?.text ?? "")
      insert(after, `${indent}s3 =`, `${indent}    addressing_style = path`)
      written.push(name)
      continue
    }
    if (key.inline !== "") {
      return { _tag: "Refused", reason: `s3 in ${name} has a value on its own line, which botocore does not read as settings; make it s3 = followed by indented lines, then run scro setup aws again` }
    }
    const styles = key.continued.filter((i) => nestedKey(lines[i]?.text ?? "")?.key === "addressing_style")
    const [style, ...twice] = styles
    if (twice.length > 0) return { _tag: "Refused", reason: `addressing_style is set more than once under s3 in ${name}; fix the file, then run scro setup aws again` }
    if (style !== undefined) {
      const line = lines[style]
      if (line === undefined || nestedKey(line.text)?.value === "path") {
        already.push(name)
        continue
      }
      line.text = `${leading(line.text)}addressing_style = path`
      written.push(name)
      continue
    }
    const first = key.continued[0]
    const indent = first === undefined ? `${leading(lines[key.line]?.text ?? "")}    ` : leading(lines[first]?.text ?? "")
    insert(key.continued.at(-1) ?? key.line, `${indent}addressing_style = path`)
    written.push(name)
  }
  return { _tag: "Edited", text: assemble(lines, inserts), written, already }
}

/** The profiles botocore may scope the config to: `[default]`, and the ones `AWS_DEFAULT_PROFILE` and `AWS_PROFILE` name (`botocore/configprovider.py`, session variable `profile`). */
const profilesFor = (env: Readonly<Record<string, string>>) => [
  ...new Set(["default", ...["AWS_DEFAULT_PROFILE", "AWS_PROFILE"].flatMap((v) => {
    const name = env[v]
    return name === undefined || name === "" ? [] : [name]
  })]),
]

const strictUtf8 = new TextDecoder("utf-8", { fatal: true })

const errorCode = (error: unknown) => (error instanceof Error && "code" in error ? error.code : undefined)

/** The config file's text and mode, `undefined` for a missing file, or why scro setup aws does not edit it. */
const readConfig = (path: string, variable: string | undefined) =>
  Effect.promise(async (): Promise<{ readonly text: string; readonly mode: number } | undefined | string> => {
    const stat = await lstat(path).catch((error: unknown) => (errorCode(error) === "ENOENT" ? undefined : "could not be read"))
    if (stat === undefined || typeof stat === "string") return stat
    if (stat.isSymbolicLink()) {
      return variable === undefined
        ? "a symlink; the rename would replace the link. Replace it with the file it points to, or set AWS_CONFIG_FILE to that file"
        : "a symlink; the rename would replace the link. Set AWS_CONFIG_FILE to the file it points to"
    }
    if (!stat.isFile()) return "not a file"
    const bytes = await readFile(path).catch(() => undefined)
    if (bytes === undefined) return "could not be read"
    const text = Result.try(() => strictUtf8.decode(bytes))
    if (Result.isFailure(text)) return "not UTF-8 text"
    return { text: text.success, mode: stat.mode & 0o7777 }
  })

export interface SetupOutcome {
  readonly lines: ReadonlyArray<string>
  /** True when the AWS config file was created or modified on this run. */
  readonly changed?: boolean
  /** Why nothing was written, when scro setup aws refused. */
  readonly refused?: string
}

/** Writes path style into the AWS config file botocore reads on this machine, resolved as `scro import` resolves it (C60). */
export const setupAwsConfig: Effect.Effect<SetupOutcome, never, AgentMachine> = Effect.gen(function* () {
  const machine = yield* AgentMachine
  const variable = machine.env["AWS_CONFIG_FILE"] === undefined ? undefined : "AWS_CONFIG_FILE"
  const at = resolveSharedFile(machine, "config", "AWS_CONFIG_FILE")
  if (at._tag === "NoFile") return { lines: [], refused: "AWS_CONFIG_FILE is empty, so botocore reads no config file. Unset it or point it at a file, then run scro setup aws again." }
  if (at._tag === "Unresolved") return { lines: [], refused: `AWS_CONFIG_FILE ${at.reason}. Set it to an absolute path, then run scro setup aws again.` }
  const shown = displayPath(at.path, machine.home)
  const profiles = profilesFor(machine.env)
  const odd = profiles.find((p) => !plainProfile.test(p))
  if (odd !== undefined) return { lines: [], refused: `The profile name ${JSON.stringify(odd)} needs quoting in the config file; add s3 = then addressing_style = path under its section by hand.` }
  const read = yield* readConfig(at.path, variable)
  if (typeof read === "string") return { lines: [], refused: `${shown}: ${read}. Nothing written.` }
  const edit = setPathStyle(read?.text ?? "", profiles)
  if (edit._tag === "Refused") return { lines: [], refused: `${shown}: ${edit.reason}. Nothing written.` }
  const notes = at.relative
    ? [`AWS_CONFIG_FILE is a relative path: botocore reads it from each process's own directory, and scro setup aws wrote only ${shown}.`]
    : []
  const sections = (names: ReadonlyArray<string>) => names.join(" and ")
  if (edit.written.length === 0) {
    return {
      changed: false,
      lines: [`${shown} already sets S3 path-style addressing (addressing_style = path under s3) in ${sections(edit.already)}. Nothing changed.`, ...notes],
    }
  }
  const failed = yield* Effect.promise(async () => {
    if (read === undefined) await mkdir(dirname(at.path), { recursive: true, mode: 0o700 }).catch(() => undefined)
    const now = await readFile(at.path, "utf8").catch(() => undefined)
    if (now !== read?.text) return `${shown} changed while scro setup aws ran. Nothing written; run scro setup aws again.`
    return writeAtomically(at.path, new TextEncoder().encode(edit.text), read?.mode ?? 0o600, "setup").then(
      () => undefined,
      () => `${shown} could not be written. Nothing written.`,
    )
  })
  if (failed !== undefined) return { lines: [], refused: failed }
  return {
    changed: true,
    lines: [
      `Wrote S3 path-style addressing (addressing_style = path under s3) to ${shown} in ${sections(edit.written)}.`,
      ...(edit.already.length > 0 ? [`${sections(edit.already)} already had it.`] : []),
      "botocore reads it only from this file or from code, so S3 calls reach each region's S3 host, which the credential names, for every bucket.",
      ...notes,
    ],
  }
})
