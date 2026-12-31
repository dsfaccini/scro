/**
 * The logins of package registries' clients, by `proxy/docs/intake.md` §2:
 * npm's token in `~/.npmrc`, the PyPI and TestPyPI tokens in `~/.pypirc`, and
 * Cargo's crates.io token in `~/.cargo/credentials.toml`. An entry is named
 * as `REGISTRY_ENTRIES` of the vault page's `dotenv.js` knows it. A login for
 * any other registry stays on disk and is listed with the reason.
 */
import { lstat } from "node:fs/promises"
import { join } from "node:path"
import { Effect } from "effect"
import {
  AgentMachine,
  type Candidate,
  type CredentialSource,
  type Discovery,
  displayPath,
  emptyDiscovery,
  fileValue,
  lineRanges,
  mergeDiscoveries,
  readBytes,
  type Skipped,
} from "../source"
import { parseIni } from "./aws"

/** One character per byte, so an index into the text is an index into the bytes. */
const byteText = new TextDecoder("latin1")

const setAgain = (line: number) => `set again on line ${line}; the last one wins, and this line stays on disk`

/** What `parse` finds in the file at `path`. A symlink is refused: the rewrite would replace the link and leave the token in the file it points to. */
const inFile = (path: string, parse: (bytes: Uint8Array, source: string) => Discovery) =>
  Effect.gen(function* () {
    const { home } = yield* AgentMachine
    const source = displayPath(path, home)
    const left = (reason: string): Discovery => ({ candidates: [], skipped: [{ source, reason }] })
    const stat = yield* Effect.tryPromise(() => lstat(path)).pipe(Effect.orElseSucceed(() => undefined))
    if (stat === undefined) return emptyDiscovery
    if (stat.isSymbolicLink()) return left("a symlink, which scro key import does not rewrite")
    if (!stat.isFile()) return left("not a file")
    const read = yield* Effect.result(readBytes(path))
    if (read._tag === "Failure") return left(read.failure)
    const found = parse(read.success, source)
    read.success.fill(0)
    return found
  })

/** Keeps the last candidate of each name, as the clients read the files, and lists the others. */
const lastWins = (candidates: ReadonlyArray<Candidate>, skipped: ReadonlyArray<Skipped>): Discovery => {
  const last = new Map(candidates.map((c) => [c.name, c]))
  const shadowed = candidates.flatMap((c) => {
    const winner = last.get(c.name)
    if (winner === undefined || winner === c) return []
    c.value.fill(0)
    return [{ source: c.source, name: c.name, line: c.place.line, reason: setAgain(winner.place.line) }]
  })
  return { candidates: [...last.values()], skipped: [...skipped, ...shadowed] }
}

/** The `.npmrc` key that holds the public registry's token, and the name its entry gets. */
const npmTokenKey = "//registry.npmjs.org/:_authToken"
const npmTokenName = "[registry.npmjs.org] _authToken"

/** npm's token for the public registry. A value that names a variable, `${NPM_TOKEN}`, holds no token. */
export const npmSource: CredentialSource = {
  id: "npm",
  discover: () =>
    Effect.gen(function* () {
      const { home } = yield* AgentMachine
      const path = join(home, ".npmrc")
      return yield* inFile(path, (bytes, source) => {
        const candidates: Array<Candidate> = []
        const skipped: Array<Skipped> = []
        for (const line of lineRanges(bytes)) {
          const text = byteText.decode(bytes.subarray(line.start, line.end))
          const m = /^(\s*([^#;=\s][^=]*?(?:_authToken|_auth|_password))\s*=\s*)(.*?)\s*$/.exec(text)
          const [, before = "", key = "", value = ""] = m ?? []
          if (m === null || value === "" || value.includes("${")) continue
          const skip = (reason: string) => skipped.push({ source, name: key, line: line.number, reason })
          if (key !== npmTokenKey) {
            skip(key.startsWith("//registry.npmjs.org/") ? "a password login; make a granular access token on npmjs.com" : "a login for a registry scro key import does not know")
            continue
          }
          const plain = /^(["']?)([^\s"'\\;#]+)\1(?:\s*[;#].*)?$/.exec(value)
          if (plain === null) {
            skip("not one plain or quoted value")
            continue
          }
          const start = line.start + before.length + (plain[1] ?? "").length
          const end = start + (plain[2] ?? "").length
          candidates.push({ source, name: npmTokenName, value: bytes.slice(start, end), place: fileValue(path, bytes, line, start, end) })
        }
        return lastWins(candidates, skipped)
      })
    }),
}

/** The `.pypirc` sections with a preset, and the host twine uploads each to unless `repository` names another. */
const pypiHosts: ReadonlyMap<string, string> = new Map([
  ["pypi", "upload.pypi.org"],
  ["testpypi", "test.pypi.org"],
])

/** The API tokens twine and flit read from `~/.pypirc`: `password`, for the user `__token__`. */
export const pypiSource: CredentialSource = {
  id: "pypi",
  discover: () =>
    Effect.gen(function* () {
      const { home } = yield* AgentMachine
      const path = join(home, ".pypirc")
      return yield* inFile(path, (bytes, source) => {
        const candidates: Array<Candidate> = []
        const skipped: Array<Skipped> = []
        for (const section of parseIni(bytes)) {
          const valueOf = (key: string) => {
            const found = section.keys.findLast((k) => k.key === key)
            return found === undefined ? undefined : byteText.decode(found.value)
          }
          const username = valueOf("username")
          const repository = valueOf("repository")
          const host = pypiHosts.get(section.header)
          const reason = (() => {
            if (host === undefined) return "a section scro key import does not know; it reads [pypi] and [testpypi]"
            if (repository !== undefined && URL.parse(repository)?.host !== host) return `its repository is not on ${host}`
            if (username !== undefined && username !== "__token__") return "a password login; make an API token, whose username is __token__"
            if (section.continued.has("password")) return "its value continues on the next line"
            return undefined
          })()
          const name = `[${section.header}] password`
          for (const key of section.keys) {
            if (key.key === "password" && key.value.length > 0) {
              if (reason === undefined) {
                candidates.push({ source, name, value: key.value.slice(), place: fileValue(path, bytes, key.line, key.valueStart, key.valueEnd) })
              } else skipped.push({ source, name, line: key.line.number, reason })
            }
            key.value.fill(0)
          }
        }
        return lastWins(candidates, skipped)
      })
    }),
}

/** Cargo's crates.io token, `token` under `[registry]`, in its credentials file and that file's older name. */
export const cargoSource: CredentialSource = {
  id: "cargo",
  discover: () =>
    Effect.gen(function* () {
      const { home } = yield* AgentMachine
      const files = ["credentials.toml", "credentials"].map((file) => {
        const path = join(home, ".cargo", file)
        return inFile(path, (bytes, source) => {
          const candidates: Array<Candidate> = []
          const skipped: Array<Skipped> = []
          let section = ""
          for (const line of lineRanges(bytes)) {
            const text = byteText.decode(bytes.subarray(line.start, line.end))
            const header = /^\s*\[\s*([^\]]+?)\s*\]/.exec(text)
            if (header !== null) section = header[1] ?? ""
            const m = /^(\s*token\s*=\s*)(.*?)\s*$/.exec(text)
            if (m === null) continue
            const name = `[${section}] token`
            const skip = (reason: string) => skipped.push({ source, name, line: line.number, reason })
            if (section !== "registry") {
              skip("scro key import reads only the token of [registry], for crates.io")
              continue
            }
            const plain = /^(["'])([^\s"'\\]+)\1(?:\s*#.*)?$/.exec(m[2] ?? "")
            if (plain === null) {
              skip("not one quoted value")
              continue
            }
            const start = line.start + (m[1] ?? "").length + 1
            const end = start + (plain[2] ?? "").length
            candidates.push({ source, name, value: bytes.slice(start, end), place: fileValue(path, bytes, line, start, end) })
          }
          return lastWins(candidates, skipped)
        })
      })
      return mergeDiscoveries(yield* Effect.all(files))
    }),
}
