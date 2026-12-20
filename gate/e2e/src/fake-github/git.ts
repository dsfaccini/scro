/**
 * git smart HTTP for the fake `github.com`, served by the real
 * `git http-backend` over bare repositories under `root`, so clone, fetch and
 * push behave as git expects.
 */
import { spawn } from "node:child_process"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { run } from "../processes"

export interface GitResponse {
  readonly status: number
  readonly headers: Record<string, string>
  readonly body: Buffer
}

/** An environment for git that reads no user or system config. */
export const isolatedGitEnv = (home: string): Record<string, string> => ({
  PATH: "/usr/bin:/bin",
  HOME: home,
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_AUTHOR_NAME: "e2e",
  GIT_AUTHOR_EMAIL: "e2e@example.invalid",
  GIT_COMMITTER_NAME: "e2e",
  GIT_COMMITTER_EMAIL: "e2e@example.invalid",
})

/**
 * Creates the bare repository `root/{repo}.git` with one commit on
 * `defaultBranch`. Pushes need `http.receivepack`, which GitHub grants every
 * authenticated writer.
 */
export const seedRepository = async (root: string, repo: string, defaultBranch: string) => {
  const env = isolatedGitEnv(root)
  const bare = join(root, `${repo}.git`)
  mkdirSync(bare, { recursive: true })
  await run("git", ["init", "--quiet", "--bare", `--initial-branch=${defaultBranch}`, bare], { env })
  await run("git", ["-C", bare, "config", "http.receivepack", "true"], { env })
  const seed = mkdtempSync(join(root, "seed-"))
  await run("git", ["init", "--quiet", `--initial-branch=${defaultBranch}`, seed], { env })
  writeFileSync(join(seed, "README.md"), "# widgets\n")
  await run("git", ["-C", seed, "add", "README.md"], { env })
  await run("git", ["-C", seed, "commit", "--quiet", "-m", "Initial commit"], { env })
  await run("git", ["-C", seed, "push", "--quiet", bare, `HEAD:refs/heads/${defaultBranch}`], { env })
  rmSync(seed, { recursive: true, force: true })
  return bare
}

/** The commit `ref` points at in the bare repository. */
export const revParse = async (bare: string, ref: string) =>
  (await run("git", ["-C", bare, "rev-parse", ref], { env: isolatedGitEnv(bare) })).stdout.trim()

/** Points `ref` at `sha` in the bare repository, as a push from outside scro would. */
export const updateRef = async (bare: string, ref: string, sha: string) => {
  await run("git", ["-C", bare, "update-ref", ref, sha], { env: isolatedGitEnv(bare) })
}

export interface TreeEntry {
  readonly name: string
  /** `blob`, `tree` or `commit` (a submodule), as GitHub's `TreeEntry.type`. */
  readonly type: string
  readonly oid: string
}

const objectId = /^[0-9a-f]{40}$/

/** Read-only queries on one bare repository, for the GraphQL fixtures. Each answers `undefined` for an unknown object. */
export const gitObjects = (bare: string) => {
  const git = async (args: ReadonlyArray<string>) => {
    const result = await run("git", ["-C", bare, ...args], { env: isolatedGitEnv(bare), allowFailure: true })
    return result.code === 0 ? result.stdout : undefined
  }
  return {
    /** The commit a full object id or a `refs/heads/…` name points at. */
    commitOf: async (rev: string): Promise<string | undefined> => {
      if (!objectId.test(rev) && !/^refs\/heads\/[\w./-]+$/.test(rev)) return undefined
      return (await git(["rev-parse", "--verify", "--quiet", `${rev}^{commit}`]))?.trim()
    },
    commit: async (oid: string): Promise<{ readonly tree: string; readonly headline: string } | undefined> => {
      if (!objectId.test(oid)) return undefined
      const out = await git(["show", "-s", "--format=%T%x00%s", oid])
      const [tree = "", headline = ""] = (out ?? "").trim().split("\0")
      return objectId.test(tree) ? { tree, headline } : undefined
    },
    /** Commits reachable from `head` and not from `base`, oldest first. */
    between: async (base: string, head: string): Promise<ReadonlyArray<string>> =>
      ((await git(["rev-list", "--reverse", `${base}..${head}`])) ?? "").split("\n").filter((line) => line !== ""),
    tree: async (oid: string): Promise<ReadonlyArray<TreeEntry> | undefined> => {
      if (!objectId.test(oid)) return undefined
      const out = await git(["ls-tree", "-z", oid])
      if (out === undefined) return undefined
      return out
        .split("\0")
        .filter((line) => line !== "")
        .map((line) => {
          const [meta = "", name = ""] = line.split("\t")
          const [, type = "", entryOid = ""] = meta.split(" ")
          return { name, type, oid: entryOid }
        })
    },
  }
}

export type GitObjects = ReturnType<typeof gitObjects>

/** Runs one request through `git http-backend` as a CGI script. */
export const gitHttpBackend = (
  root: string,
  request: {
    readonly method: string
    readonly path: string
    readonly query: string
    readonly headers: Readonly<Record<string, string>>
    readonly body: Buffer
  },
): Promise<GitResponse> =>
  new Promise((resolve, reject) => {
    const header = (name: string) => request.headers[name] ?? ""
    const child = spawn("git", ["http-backend"], {
      env: {
        ...isolatedGitEnv(root),
        GIT_PROJECT_ROOT: root,
        GIT_HTTP_EXPORT_ALL: "1",
        REQUEST_METHOD: request.method,
        PATH_INFO: request.path,
        QUERY_STRING: request.query,
        CONTENT_TYPE: header("content-type"),
        CONTENT_LENGTH: String(request.body.length),
        HTTP_CONTENT_ENCODING: header("content-encoding"),
        HTTP_GIT_PROTOCOL: header("git-protocol"),
        REMOTE_USER: "x-access-token",
        REMOTE_ADDR: "127.0.0.1",
      },
      stdio: ["pipe", "pipe", "pipe"],
    })
    const out: Array<Buffer> = []
    const err: Array<Buffer> = []
    child.stdout.on("data", (chunk: Buffer) => out.push(chunk))
    child.stderr.on("data", (chunk: Buffer) => err.push(chunk))
    child.on("error", reject)
    child.on("close", (code) => {
      const output = Buffer.concat(out)
      const split = output.indexOf("\r\n\r\n")
      if (code !== 0 || split < 0) {
        resolve({
          status: 500,
          headers: { "content-type": "text/plain" },
          body: Buffer.from(`git http-backend failed (${code}): ${Buffer.concat(err).toString()}`),
        })
        return
      }
      const headers: Record<string, string> = {}
      let status = 200
      for (const line of output.subarray(0, split).toString().split("\r\n")) {
        const colon = line.indexOf(":")
        if (colon < 0) continue
        const name = line.slice(0, colon).trim().toLowerCase()
        const value = line.slice(colon + 1).trim()
        if (name === "status") status = Number.parseInt(value, 10)
        else headers[name] = value
      }
      resolve({ status, headers, body: output.subarray(split + 4) })
    })
    // http-backend may exit before it reads the whole body (EPIPE); the exit code and output say how it went.
    child.stdin.on("error", () => undefined)
    child.stdin.end(request.body)
  })
