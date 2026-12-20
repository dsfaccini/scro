/**
 * AWS profiles in the shared credentials and config files, by default
 * `~/.aws/credentials` and `~/.aws/config`, by
 * `proxy/docs/intake.md` §2: one entry per key, named `[name] key`; config's
 * `[profile name]` and credentials' `[name]` both become `[name]`; a profile
 * whose keys are in both files takes them from the credentials file, as the
 * AWS SDKs do; a profile with temporary or external credentials is skipped.
 * Every other place botocore takes credentials from is listed as a
 * left-behind source (`gate/docs/design/aws-gate.md` §10 step 11).
 */
import { lstat, readdir, stat } from "node:fs/promises"
import { join, resolve } from "node:path"
import { Effect } from "effect"
import {
  AgentMachine,
  type Candidate,
  type CredentialSource,
  displayPath,
  fileValue,
  type LeftBehind,
  type LineRange,
  lineRanges,
  readBytes,
  type Skipped,
} from "../source"
import { isPlaceholder } from "../wire"

/** The keys the CLI uploads for sealing. A profile's region goes up as a setting entry; output and the like stay local. */
export const awsKeys = ["aws_access_key_id", "aws_secret_access_key"] as const

/** A key that makes a profile's credentials temporary or come from elsewhere. */
const isSkipKey = (key: string) => key === "aws_session_token" || key === "credential_process" || key.startsWith("sso_")

interface Key {
  readonly key: string
  readonly value: Uint8Array
  readonly line: LineRange
  readonly valueStart: number
  readonly valueEnd: number
}

interface Section {
  /** The text between the brackets, verbatim. */
  readonly header: string
  readonly line: number
  readonly keys: Array<Key>
  /** Keys whose value continues on indented lines. */
  readonly continued: Set<string>
}

const isSpace = (c: number | undefined) => c === 0x20 || c === 0x09

/**
 * The sections of an AWS ini file as botocore's parser reads them: `[header]`
 * lines, `key = value` or `key: value` with the key lower-cased, full-line
 * `#` and `;` comments, no inline comments, and an indented line continuing
 * the key above it.
 */
export const parseIni = (b: Uint8Array): ReadonlyArray<Section> => {
  const decoder = new TextDecoder()
  const sections: Array<Section> = []
  let current: Section | undefined
  let lastKey: string | undefined
  for (const line of lineRanges(b)) {
    let start = line.start
    while (start < line.end && isSpace(b[start])) start++
    let end = line.end
    while (end > start && isSpace(b[end - 1])) end--
    if (start === end || b[start] === 0x23 || b[start] === 0x3b) continue
    if (start > line.start && lastKey !== undefined && current !== undefined) {
      current.continued.add(lastKey)
      continue
    }
    lastKey = undefined
    if (b[start] === 0x5b && b[end - 1] === 0x5d && end - start > 2) {
      current = { header: decoder.decode(b.subarray(start + 1, end - 1)), line: line.number, keys: [], continued: new Set() }
      sections.push(current)
      continue
    }
    if (current === undefined) continue
    let delimiter = start
    while (delimiter < end && b[delimiter] !== 0x3d && b[delimiter] !== 0x3a) delimiter++
    if (delimiter === end) continue
    let keyEnd = delimiter
    while (keyEnd > start && isSpace(b[keyEnd - 1])) keyEnd--
    let valueStart = delimiter + 1
    while (valueStart < end && isSpace(b[valueStart])) valueStart++
    const key = decoder.decode(b.subarray(start, keyEnd)).toLowerCase()
    current.keys.push({ key, value: b.slice(valueStart, end), line, valueStart, valueEnd: end })
    lastKey = key
  }
  return sections
}

/** The profile name a section header names in `file`, or `undefined` for a section that is no profile. */
const profileName = (header: string, file: "credentials" | "config"): string | undefined => {
  if (file === "credentials") return header
  if (header === "default") return header
  const match = /^profile[ \t]+(.+?)[ \t]*$/.exec(header)
  return match?.[1]
}

interface FileProfile {
  readonly path: string
  readonly source: string
  readonly bytes: Uint8Array
  readonly sections: ReadonlyArray<Section>
}

const keyNames = (sections: ReadonlyArray<Section>) => sections.flatMap((s) => s.keys.map((k) => k.key))

const holdsKeys = (sections: ReadonlyArray<Section>) =>
  keyNames(sections).some((key) => awsKeys.some((k) => k === key))

const inEnvironment = "set in the environment scro key import runs in, which botocore reads before any file"
const loginCache = "the login token cache, which botocore reads for a login_session profile"

/** Variables of the import's own environment that give botocore credentials, and why each counts. */
const environment: ReadonlyArray<readonly [string, string]> = [
  ["AWS_ACCESS_KEY_ID", inEnvironment],
  ["AWS_SECRET_ACCESS_KEY", inEnvironment],
  ["AWS_SESSION_TOKEN", inEnvironment],
  ["AWS_SECURITY_TOKEN", inEnvironment],
  ["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "points botocore at a container credentials endpoint"],
  ["AWS_CONTAINER_CREDENTIALS_FULL_URI", "points botocore at a container credentials endpoint"],
  ["AWS_WEB_IDENTITY_TOKEN_FILE", "names a token file botocore trades for role credentials"],
  ["AWS_LOGIN_CACHE_DIRECTORY", `names ${loginCache}`],
  ["AWS_CREDENTIAL_FILE", "names a legacy EC2 credentials file botocore reads"],
  ["BOTO_CONFIG", "names a boto config file botocore reads in place of ~/.boto and /etc/boto.cfg"],
]

/** The two files botocore reads profiles from, each with the variable that names it (`botocore/configprovider.py` `BOTOCORE_DEFAUT_SESSION_VARIABLES`). */
const sharedFiles = [
  ["credentials", "AWS_SHARED_CREDENTIALS_FILE"],
  ["config", "AWS_CONFIG_FILE"],
] as const

export type SharedFile = (typeof sharedFiles)[number][0]

/**
 * Where botocore reads one shared file. Unset, the variable means the file
 * under `~/.aws`. Set, botocore takes its value as given, so an empty value
 * names no file (`EnvironmentProvider.provide`, `ChainProvider.provide`);
 * `configloader.raw_config_parse` expands `$VAR` and `${VAR}`, then `~`, and
 * opens the result, a relative path against the current directory.
 */
export type Resolution =
  | { readonly _tag: "Path"; readonly path: string; readonly relative: boolean }
  | { readonly _tag: "NoFile" }
  | { readonly _tag: "Unresolved"; readonly reason: string }

/** `os.path.expandvars` on POSIX: `$name` and `${name}` from the environment; an unknown name stays as written. */
const expandVars = (path: string, env: Readonly<Record<string, string>>) =>
  path.replace(/\$(\w+|\{[^}]*\}?)/g, (match: string, name: string) => {
    if (name.startsWith("{") && !name.endsWith("}")) return match
    return env[name.startsWith("{") ? name.slice(1, -1) : name] ?? match
  })

export const resolveSharedFile = (
  machine: { readonly cwd: string; readonly home: string; readonly env: Readonly<Record<string, string>> },
  file: SharedFile,
  variable: string,
): Resolution => {
  const value = machine.env[variable]
  if (value === undefined) return { _tag: "Path", path: join(machine.home, ".aws", file), relative: false }
  if (value === "") return { _tag: "NoFile" }
  let path = expandVars(value, machine.env)
  // `os.path.expanduser`: `~` is HOME; botocore looks up `~user` and an unset HOME in the password database, which scro import does not.
  if (path.startsWith("~")) {
    const slash = path.indexOf("/")
    const end = slash < 0 ? path.length : slash
    const home = machine.env["HOME"]
    if (end > 1) return { _tag: "Unresolved", reason: `starts with ${path.slice(0, end)}, another user's home, which scro key import does not look up` }
    if (home === undefined) return { _tag: "Unresolved", reason: "starts with ~ while HOME is unset, so scro key import cannot expand it" }
    path = home.replace(/\/+$/, "") + path.slice(end) || "/"
  }
  return path.startsWith("/") ? { _tag: "Path", path: resolve(path), relative: false } : { _tag: "Path", path: resolve(machine.cwd, path), relative: true }
}

/** A regular file's bytes and identity. A symlink is refused: the rewrite renames over the path, which would replace the link and leave the value in the file it points to. */
const readRegular = (path: string, variable: string) =>
  Effect.gen(function* () {
    const st = yield* Effect.tryPromise({
      try: () => lstat(path),
      catch: (error) => (error instanceof Error && "code" in error && error.code === "ENOENT" ? "no such file" : "could not be read"),
    })
    if (st.isSymbolicLink()) return { reason: `a symlink; set ${variable} to the file it points to` }
    if (!st.isFile()) return { reason: "not a file" }
    const bytes = yield* readBytes(path)
    return { bytes, id: `${st.dev}:${st.ino}` }
  }).pipe(Effect.catch((reason: string) => Effect.succeed({ reason })))

const wipeSections = (sections: ReadonlyArray<Section>, keep?: ReadonlySet<Uint8Array>) => {
  for (const s of sections) {
    for (const k of s.keys) {
      if (keep === undefined || !keep.has(k.value)) k.value.fill(0)
    }
  }
}

/** A profile key that makes botocore take the profile's credentials from somewhere other than its key pair, and why. */
const profileKeys: ReadonlyArray<readonly [string, string]> = [
  ["aws_session_token", "temporary keys, which the vault does not take"],
  ["login_session", "botocore reads its credentials from the login token cache"],
  ["credential_process", "a command that prints credentials"],
]

/**
 * The directories under `~/.aws` where a cached token or role credentials sit, and what each holds.
 * Each is a botocore `JSONFileCache`, which names every entry `<key>.json`; the AWS CLI's
 * (`awscli/customizations/assumerole.py`) holds assume-role and web identity credentials.
 */
const caches: ReadonlyArray<readonly [ReadonlyArray<string>, string]> = [
  [["sso", "cache"], "the SSO token cache, which botocore trades for role credentials"],
  [["login", "cache"], loginCache],
  [["boto", "cache"], "botocore's cache of role credentials"],
  [["cli", "cache"], "the AWS CLI's cache of role credentials"],
]

const ssoReason = "botocore trades the token in ~/.aws/sso/cache for role credentials"

const utf8 = new TextDecoder()

/** A profile of both files, credentials file first, as botocore merges them. */
type Merged = ReadonlyArray<FileProfile>

const keysOf = (profile: Merged) => new Set(profile.flatMap((p) => keyNames(p.sections)))

const valueOf = (profile: Merged, key: string) =>
  profile.flatMap((p) => p.sections.flatMap((s) => s.keys)).find((k) => k.key === key)

/** Where `profile` sets one of `keys`, as the person would write it. */
const sourceOf = (profile: Merged, keys: ReadonlyArray<string>) =>
  profile
    .filter((p) => keyNames(p.sections).some((k) => keys.includes(k)))
    .map((p) => p.source)
    .join(" and ")

/**
 * Whether the source profile chain of an assume-role profile ends at a pair
 * scro import seals, by botocore's `AssumeRoleProvider`: a profile with a key
 * of the pair, or with no `role_arn`, gives its own credentials; any other
 * follows its `source_profile`. A `credential_source`, a missing profile or a
 * loop ends unsealed.
 */
const chainSealed = (profiles: ReadonlyMap<string, Merged>, sealed: ReadonlySet<string>, start: string) => {
  const visited = new Set<string>()
  let name = start
  while (true) {
    const profile = profiles.get(name)
    if (profile === undefined || visited.has(name)) return false
    const keys = keysOf(profile)
    if (awsKeys.some((k) => keys.has(k)) || !keys.has("role_arn") || keys.has("web_identity_token_file")) return sealed.has(name)
    visited.add(name)
    const next = valueOf(profile, "source_profile")
    if (keys.has("credential_source") || next === undefined) return false
    name = utf8.decode(next.value)
  }
}

/** What in one profile gives botocore credentials that scro import does not seal, in `ProfileProviderBuilder`'s order. */
const leftInProfile = (
  name: string,
  profiles: ReadonlyMap<string, Merged>,
  sealed: ReadonlySet<string>,
): ReadonlyArray<LeftBehind> => {
  const profile = profiles.get(name) ?? []
  const keys = keysOf(profile)
  const label = `[${name}]`
  const out: Array<LeftBehind> = []
  const add = (found: ReadonlyArray<string>, reason: string) =>
    out.push({ source: sourceOf(profile, found), name: label, reason: `has ${found.join(", ")}: ${reason}` })
  if (keys.has("web_identity_token_file")) {
    add(["web_identity_token_file"], "botocore trades the token in that file for role credentials")
  } else if (keys.has("role_arn") && keys.has("credential_source")) {
    add(["role_arn", "credential_source"], "it assumes the role with credentials from the environment, the instance or the container")
  } else if (keys.has("role_arn")) {
    const source = valueOf(profile, "source_profile")
    if (source !== undefined && !chainSealed(profiles, sealed, utf8.decode(source.value))) {
      add(["role_arn", "source_profile"], `it assumes the role with [${utf8.decode(source.value)}], whose credentials scro key import does not seal`)
    }
  }
  const sso = [...keys].filter((k) => k.startsWith("sso_")).sort()
  if (sso.length > 0) add(sso, `an SSO profile: ${ssoReason}`)
  for (const [key, reason] of profileKeys) if (keys.has(key)) add([key], reason)
  return out
}

/**
 * Whether a cache directory holds a cache entry, a `.json` file: the AWS CLI keeps its telemetry
 * session, `session.db` and its `-shm` and `-wal` files, beside its credentials, and they hold
 * none. One that cannot be read counts, so a doubt is listed.
 */
const holdsEntries = (path: string) =>
  Effect.tryPromise({
    try: () => readdir(path),
    catch: (error) => error instanceof Error && "code" in error && error.code === "ENOENT",
  }).pipe(
    Effect.map((names) => names.some((name) => name.endsWith(".json"))),
    Effect.catch((absent) => Effect.succeed(!absent)),
  )

/** A key that gives a profile credentials of some kind. */
const isCredentialKey = (key: string) =>
  awsKeys.some((k) => k === key) || isSkipKey(key) || ["role_arn", "web_identity_token_file", "login_session"].includes(key)

/** Whether a shared file under `~/.aws` gives credentials, unless it is the file scro import read, `readId`, through a link. One that cannot be read counts. */
const defaultFileGives = (path: string, readId: string | undefined) =>
  Effect.gen(function* () {
    const same = yield* Effect.tryPromise(() => stat(path)).pipe(
      Effect.map((s) => `${s.dev}:${s.ino}` === readId),
      Effect.orElseSucceed(() => false),
    )
    if (same) return false
    const read = yield* Effect.result(readBytes(path))
    if (read._tag === "Failure") return read.failure !== "no such file"
    const sections = parseIni(read.success)
    read.success.fill(0)
    const gives = sections.some((s) => s.keys.some((k) => isCredentialKey(k.key)))
    wipeSections(sections)
    return gives
  })

/**
 * The left-behind sources a variable naming a shared file leaves: the file
 * under `~/.aws`, which botocore reads in every process where the variable
 * is unset, and a value scro import cannot follow everywhere botocore does.
 */
const leftByVariable = (file: SharedFile, variable: string, at: Resolution, readId: string | undefined) =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const fallback = join(machine.home, ".aws", file)
    const out: Array<LeftBehind> = []
    if (at._tag === "Path" && at.relative) {
      out.push({ source: variable, reason: `a relative path: botocore reads it from each process's current directory, and scro key import read only ${displayPath(at.path, machine.home)}` })
    }
    if (at._tag === "Unresolved") out.push({ source: variable, reason: `${at.reason}; it read no ${file} file for it` })
    if ((at._tag !== "Path" || at.path !== fallback) && (yield* defaultFileGives(fallback, readId))) {
      const read = at._tag === "Path" ? `read ${displayPath(at.path, machine.home)} in its place` : at._tag === "NoFile" ? `read no ${file} file, since ${variable} is empty` : "did not read it"
      out.push({ source: displayPath(fallback, machine.home), reason: `botocore reads it in a process where ${variable} is unset; scro key import ${read}` })
    }
    return out
  })

/** Whether a boto config file holds a key in its `[Credentials]` section, as `BotoProvider` reads it. One that cannot be read counts. */
const botoHoldsKeys = (path: string) =>
  Effect.result(readBytes(path)).pipe(
    Effect.map((read) => {
      if (read._tag === "Failure") return read.failure !== "no such file"
      const sections = parseIni(read.success)
      read.success.fill(0)
      const holds = sections.some((s) => s.header === "Credentials" && s.keys.some((k) => k.key === "aws_access_key_id"))
      wipeSections(sections)
      return holds
    }),
  )

/** Every left-behind AWS source: the environment, the profiles, the SSO sessions, the caches and the legacy files, in botocore's resolver order. */
const leftBehindAws = (input: {
  readonly profiles: ReadonlyMap<string, Merged>
  readonly sealed: ReadonlySet<string>
  readonly ssoSessions: ReadonlyArray<LeftBehind>
  readonly byVariable: ReadonlyArray<LeftBehind>
}) =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const set = (name: string) => {
      const value = machine.env[name]
      return value !== undefined && value !== "" && !isPlaceholder(value)
    }
    const out: Array<LeftBehind> = environment.flatMap(([name, reason]) => (set(name) ? [{ source: name, reason }] : []))
    out.push(...input.byVariable)
    for (const name of input.profiles.keys()) out.push(...leftInProfile(name, input.profiles, input.sealed))
    out.push(...input.ssoSessions)
    for (const [dir, reason] of caches) {
      const path = join(machine.home, ".aws", ...dir)
      if (yield* holdsEntries(path)) out.push({ source: displayPath(path, machine.home), reason })
    }
    for (const path of [join(machine.etc, "boto.cfg"), join(machine.home, ".boto")]) {
      if (yield* botoHoldsKeys(path)) {
        out.push({ source: displayPath(path, machine.home), reason: "a boto config file; botocore reads the keys in its [Credentials] section" })
      }
    }
    return out
  })

/**
 * A profile's `region` as a setting entry `[name] region`, from the first
 * file of `profile` that sets it: botocore's `Session.full_config` lays the
 * credentials file's keys over the config file's. Uploaded so the vault page
 * can prefill the credential's region; never sealed and never rewritten. A
 * region set twice in that file, continued on the next line, or empty is
 * left out.
 */
const regionEntry = (name: string, profile: Merged): Candidate | undefined => {
  for (const file of profile) {
    const keys = file.sections.flatMap((s) => s.keys.map((k) => ({ ...k, section: s }))).filter((k) => k.key === "region")
    const [key, ...again] = keys
    if (key === undefined) continue
    if (again.length > 0 || key.section.continued.has("region") || key.value.length === 0) return undefined
    return { source: file.source, name: `[${name}] region`, value: key.value, place: { _tag: "Setting", line: key.line.number } }
  }
  return undefined
}

export const awsSource: CredentialSource = {
  id: "aws",
  discover: () =>
    Effect.gen(function* () {
      const machine = yield* AgentMachine
      const skipped: Array<Skipped> = []
      const ssoSessions: Array<LeftBehind> = []
      const files: Array<{ readonly file: SharedFile; readonly profiles: Map<string, FileProfile> }> = []
      const byVariable: Array<LeftBehind> = []
      const ids = new Map<string, string>()
      const readBuffers: Array<Uint8Array> = []
      const parsedSections: Array<Section> = []
      for (const [file, variable] of sharedFiles) {
        const at = resolveSharedFile(machine, file, variable)
        const profiles = new Map<string, FileProfile>()
        files.push({ file, profiles })
        const read = at._tag === "Path" ? yield* readRegular(at.path, variable) : undefined
        if (read !== undefined && "bytes" in read) readBuffers.push(read.bytes)
        byVariable.push(...(yield* leftByVariable(file, variable, at, read !== undefined && "id" in read ? read.id : undefined)))
        if (at._tag !== "Path" || read === undefined) continue
        const { path } = at
        const source = displayPath(path, machine.home)
        if ("reason" in read) {
          // A missing file under `~/.aws` is a home without AWS profiles; a missing file a variable names is worth a line.
          if (read.reason !== "no such file" || machine.env[variable] !== undefined) skipped.push({ source, reason: read.reason })
          continue
        }
        const other = ids.get(read.id)
        if (other !== undefined) {
          skipped.push({ source, reason: `both the ${other} file and the ${file} file; botocore reads it as both, which scro key import does not, so it reads it as neither. Point ${variable} at a file of its own, then import again` })
          files.forEach((f) => f.profiles.clear())
          continue
        }
        ids.set(read.id, file)
        const { bytes } = read
        const sections = parseIni(bytes)
        parsedSections.push(...sections)
        for (const section of sections) {
          const name = profileName(section.header, file)
          const ssoSession = file === "config" ? /^sso-session[ \t]+(.+?)[ \t]*$/.exec(section.header)?.[1] : undefined
          if (ssoSession !== undefined) {
            ssoSessions.push({
              source,
              name: `[sso-session ${ssoSession}]`,
              reason: `an SSO session: ${ssoReason}`,
            })
          }
          if (name === undefined) {
            if (holdsKeys([section])) {
              skipped.push({ source, line: section.line, reason: `[${section.header}] is not a profile section; its keys stay on disk` })
            }
            continue
          }
          const profile = profiles.get(name)
          profiles.set(name, { path, source, bytes, sections: [...(profile?.sections ?? []), section] })
        }
      }
      const [credentials, config] = files
      const names = [...new Set([...(credentials?.profiles.keys() ?? []), ...(config?.profiles.keys() ?? [])])]
      const candidates: Array<Candidate> = []
      const profiles = new Map<string, Merged>()
      const sealed = new Set<string>()
      for (const name of names) {
        const inFiles = [credentials?.profiles.get(name), config?.profiles.get(name)].flatMap((p) => (p === undefined ? [] : [p]))
        profiles.set(name, inFiles)
        const label = `[${name}]`
        // A profile with a skip key is listed as left behind.
        if (inFiles.flatMap((p) => keyNames(p.sections)).some(isSkipKey)) continue
        const [winner, ...shadowed] = inFiles.filter((p) => holdsKeys(p.sections))
        if (winner === undefined) continue
        for (const other of shadowed) {
          skipped.push({ source: other.source, name: label, reason: `shadowed by ${winner.source}, as the AWS SDKs read it; its keys stay on disk` })
        }
        const keys = winner.sections.flatMap((s) => s.keys.map((k) => ({ ...k, section: s })))
        const before = candidates.length
        for (const awsKey of awsKeys) {
          const found = keys.filter((k) => k.key === awsKey)
          const entryName = `${label} ${awsKey}`
          const [key, ...again] = found
          if (key === undefined) continue
          if (again.length > 0) {
            skipped.push({ source: winner.source, name: entryName, line: key.line.number, reason: "set more than once in the profile; fix the file, then import again" })
            continue
          }
          if (key.section.continued.has(awsKey)) {
            skipped.push({ source: winner.source, name: entryName, line: key.line.number, reason: "its value continues on the next line" })
            continue
          }
          if (key.value.length === 0) {
            skipped.push({ source: winner.source, name: entryName, line: key.line.number, reason: "empty value" })
            continue
          }
          candidates.push({
            source: winner.source,
            name: entryName,
            value: key.value,
            place: fileValue(winner.path, winner.bytes, key.line, key.valueStart, key.valueEnd),
          })
        }
        if (candidates.length - before === awsKeys.length) sealed.add(name)
      }
      for (const [name, inFiles] of profiles) {
        const region = regionEntry(name, inFiles)
        if (region !== undefined) candidates.push(region)
      }
      const leftBehind = yield* leftBehindAws({ profiles, sealed, ssoSessions, byVariable })
      const kept = new Set(candidates.map((c) => c.value))
      wipeSections(parsedSections, kept)
      for (const b of readBuffers) b.fill(0)
      return { candidates, skipped, leftBehind }
    }),
}
