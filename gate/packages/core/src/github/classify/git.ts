/**
 * git smart HTTP on github.com.
 *
 * - `GET /{owner}/{repo}/info/refs` and `POST …/git-upload-pack` are reads,
 *   and so is git's probe, a receive-pack body of the flush packet alone
 *   (`isProbe`).
 * - `POST …/git-receive-pack` starts with pkt-line ref updates,
 *   `old-oid SP new-oid SP refname`, the first carrying capabilities after a
 *   NUL, ended by a flush packet; the pack follows. scro reads only the
 *   updates: each one is a `git.push`, `branch.delete`, `tag.push` or
 *   `tag.delete` on its ref. `shallow` lines may precede them.
 *
 * - Git LFS (`…/info/lfs/`): a batch request (`objects/batch`) is `read` for a
 *   download and `git.create_object` for an upload, which stores objects and
 *   moves no ref; the push that names them in a ref is a receive-pack.
 *   Listing and verifying locks (`GET locks`, `POST locks/verify`) are reads;
 *   `git lfs push` verifies locks first. Creating or releasing a lock is denied.
 *
 * A tag push points the tag at its commit (`sha`). For an annotated tag the
 * ref names a tag object, which GitHub does not have before the push; when the
 * pack holds just that object, as `git push` sends for a new annotated tag on
 * a commit GitHub has, scro reads the commit from it (`annotatedTagCommit`).
 *
 * Denied: zero updates, a `push-cert` block (its updates sit inside the
 * certificate), push options, an unknown pkt-line, a ref outside
 * `refs/heads/` and `refs/tags/`, an update that neither creates, moves nor
 * deletes, the same ref twice, a prefix that ends before the flush packet, and
 * any other github.com path.
 */
import { Effect, Result, Schema } from "effect"
import { Hex } from "effect/encoding"
import { type AuthorizeRequest, authorizeRequestBody } from "../../authorize-request"
import type { RetryRequest } from "../../gate-module"
import { canonicalJson } from "../../intent"
import { RepoName } from "../classified-action"
import { sha1, utf8 } from "../../digest"
import { act, type Classification, withDefaultBranch } from "./act"
import { type CanonicalRequest, inflatePrefix } from "./canonical"
import { ClassifyError, denied } from "./error"
import { objectBody, optionalString } from "./act"
import { inflateZlib } from "./inflate"
import { decodeUtf8, parseStrictJson } from "./json"
import { parseQualifiedRef, type RefTarget } from "./refs"

const isRepoName = Schema.is(RepoName)

/** Most bytes of a gzip body scro decompresses looking for the ref updates. */
export const maxDecompressedPrefix = 1024 * 1024

const zeroId = "0".repeat(40)

export interface RefUpdate {
  readonly oldId: string
  readonly newId: string
  readonly ref: RefTarget
}

const bad = (message: string): ClassifyError => denied("bad-receive-pack", message)

/** A receive-pack request: its ref updates, the capabilities after the first, and the bytes after the flush packet, the pack. */
export interface ReceivePack {
  readonly updates: ReadonlyArray<RefUpdate>
  readonly capabilities: ReadonlyArray<string>
  readonly pack: Uint8Array
}

/**
 * Parses the ref updates at the start of a receive-pack request body. Stops at
 * the first flush packet; what follows is the pack, since push options are
 * denied.
 */
export const parseReceivePack = (body: Uint8Array): Result.Result<ReceivePack, ClassifyError> => {
  const updates: Array<RefUpdate> = []
  const seen = new Set<string>()
  let capabilities: ReadonlyArray<string> = []
  let offset = 0
  let first = true
  for (;;) {
    if (offset + 4 > body.length) return Result.fail(bad("the ref updates end before the flush packet"))
    const header = String.fromCharCode(...body.subarray(offset, offset + 4))
    if (!/^[0-9a-f]{4}$/.test(header)) return Result.fail(bad("invalid pkt-line length"))
    const length = Number.parseInt(header, 16)
    if (length === 0) break
    if (length < 5) return Result.fail(bad("unexpected special packet"))
    if (offset + length > body.length) return Result.fail(bad("the ref updates end before the flush packet"))
    const text = decodeUtf8(body.subarray(offset + 4, offset + length))
    offset += length
    if (text === undefined) return Result.fail(bad("a pkt-line is not valid UTF-8"))
    const line = text.endsWith("\n") ? text.slice(0, -1) : text

    if (updates.length === 0 && /^shallow [0-9a-f]{40}$/.test(line)) continue
    if (line.startsWith("push-cert")) return Result.fail(bad("signed pushes (push-cert) are not supported"))

    const nul = line.indexOf("\0")
    if (nul >= 0 && !first) return Result.fail(bad("capabilities after the first ref update"))
    const command = nul >= 0 ? line.slice(0, nul) : line
    if (nul >= 0) {
      capabilities = line
        .slice(nul + 1)
        .split(" ")
        .filter((c) => c !== "")
      if (capabilities.includes("push-options")) {
        return Result.fail(bad("push options are not supported"))
      }
      if (capabilities.some((c) => c.startsWith("object-format=") && c !== "object-format=sha1")) {
        return Result.fail(bad("only SHA-1 repositories are supported"))
      }
    }
    first = false

    const match = /^([0-9a-f]{40}) ([0-9a-f]{40}) (.+)$/.exec(command)
    if (match === null) return Result.fail(bad("unknown pkt-line"))
    const [, oldId = "", newId = "", refName = ""] = match
    if (oldId === newId) return Result.fail(bad("a ref update that changes nothing"))
    if (seen.has(refName)) return Result.fail(bad("the same ref is updated twice"))
    seen.add(refName)
    const ref = parseQualifiedRef(refName)
    if (Result.isFailure(ref)) return Result.fail(ref.failure)
    updates.push({ oldId, newId, ref: ref.success })
  }
  if (updates.length === 0) return Result.fail(bad("the push updates no ref"))
  return Result.succeed({ updates, capabilities, pack: body.subarray(offset + 4) })
}

/** Capabilities that change how git reports or names itself, never what a push does. */
const reportingCapabilities: ReadonlySet<string> = new Set(["quiet", "report-status", "report-status-v2", "side-band-64k", "ofs-delta"])
const reporting = (capability: string): boolean =>
  reportingCapabilities.has(capability) || capability.startsWith("agent=") || capability.startsWith("session-id=")

const receivePackUrl = /^https:\/\/github\.com\/[^/?#]+\/[^/?#]+\/git-receive-pack$/

/**
 * The GitHub `retryRequest` (C199): for a `git push`, `POST
 * …/git-receive-pack`, its ref updates in place of the body. git builds the
 * pack again on each push with a multi-threaded delta search, so its bytes
 * differ, and sends `quiet` only when it shows no progress. The ids fix what
 * the push does: GitHub checks the pack against the new ids and moves a ref
 * only from the old id its update names, so which commits a branch move
 * drops, and the commit an annotated tag names, follow from them. The
 * re-check still classifies the retry's own pack.
 *
 * The body is the canonical JSON of each update in order (old id, new id,
 * the ref), the capabilities but those in `reportingCapabilities`, `agent=…`
 * and `session-id=…`, so `atomic` and any capability scro does not know stay,
 * and whether the body was cut at 64 KiB, which the intent records and a
 * join keeps. `user-agent` leaves the headers: it names git's version, as
 * `agent=` does.
 *
 * `undefined`, so `request_hash` stands, for every other request, a
 * compressed body, and ref updates the parser refuses, which the classifier
 * denies.
 */
export const githubRetryRequest = (call: AuthorizeRequest): RetryRequest | undefined => {
  if (call.method !== "POST" || !receivePackUrl.test(call.url)) return undefined
  const encoding = call.headers["content-encoding"]
  if (encoding !== undefined && encoding.trim().toLowerCase() !== "identity") return undefined
  const parsed = parseReceivePack(authorizeRequestBody(call))
  if (Result.isFailure(parsed)) return undefined
  const { updates, capabilities } = parsed.success
  const text = canonicalJson({
    updates: updates.map(({ oldId, newId, ref }) => [oldId, newId, ref.kind, ref.name]),
    capabilities: capabilities.filter((c) => !reporting(c)).sort(),
    bodyTruncated: call.body_truncated,
  })
  if (Result.isFailure(text)) return undefined
  const headers = Object.fromEntries(Object.entries(call.headers).filter(([name]) => name !== "user-agent"))
  return { headers, body: utf8(text.success) }
}

/** The pack object type of an annotated tag (`OBJ_TAG`). */
const tagObjectType = 4
/** Largest tag object scro inflates: a message and a signature fit. */
const maxTagObject = 64 * 1024
const packHeader = 12
const packTrailer = 20

/**
 * The commit an annotated tag object points to, when `pack` holds exactly that
 * one object, undeltified. scro inflates it, checks that its SHA-1 is
 * `tagId`, so the object GitHub stores under that id is the one read here, and
 * takes the `object` line of a tag whose `type` is `commit`. Anything else is
 * `undefined`.
 */
export const annotatedTagCommit = (pack: Uint8Array, tagId: string): Effect.Effect<string | undefined> =>
  Effect.gen(function* () {
    if (pack.length < packHeader + 2 + packTrailer) return undefined
    if (String.fromCharCode(...pack.subarray(0, 4)) !== "PACK") return undefined
    const count = ((pack[8] ?? 0) << 24) | ((pack[9] ?? 0) << 16) | ((pack[10] ?? 0) << 8) | (pack[11] ?? 0)
    if (count !== 1) return undefined
    let at = packHeader
    let byte = pack[at++] ?? 0
    const type = (byte >> 4) & 7
    let size = byte & 15
    for (let shift = 4; byte & 0x80; shift += 7) {
      if (shift > 25) return undefined
      byte = pack[at++] ?? 0
      size += (byte & 0x7f) * 2 ** shift
    }
    if (type !== tagObjectType || size > maxTagObject) return undefined
    const content = yield* inflatePrefix("deflate", pack.subarray(at, pack.length - packTrailer), size + 1)
    if (content.length !== size) return undefined
    const header = utf8(`tag ${size}\0`)
    const object = new Uint8Array(header.length + size)
    object.set(header)
    object.set(content, header.length)
    if (Hex.encode(yield* sha1(object)) !== tagId) return undefined
    return /^object ([0-9a-f]{40})\ntype commit\n/.exec(decodeUtf8(content) ?? "")?.[1]
  })

/** The pack object type of a commit (`OBJ_COMMIT`). */
const commitObjectType = 1
/** Largest commit object scro inflates: a long message and a signature fit. */
const maxCommitObject = 64 * 1024
/** Most commits scro reads from the front of a pack. */
const maxPackCommits = 256

/**
 * The commits at the front of `pack`, by id, with their parents: git writes a
 * pack's commits first (`compute_write_order`), newest first. scro reads
 * undeltified commit objects until the first object of another type, a
 * delta, or the end of what it has of the pack, and keeps each whose SHA-1
 * over its header and content is the id it reads as, so a parent line read
 * here is the one GitHub stores.
 */
export const packCommits = (pack: Uint8Array): Effect.Effect<ReadonlyMap<string, ReadonlyArray<string>>> =>
  Effect.gen(function* () {
    const commits = new Map<string, ReadonlyArray<string>>()
    if (pack.length < packHeader || String.fromCharCode(...pack.subarray(0, 4)) !== "PACK") return commits
    const count = ((pack[8] ?? 0) << 24) | ((pack[9] ?? 0) << 16) | ((pack[10] ?? 0) << 8) | (pack[11] ?? 0)
    let at = packHeader
    for (let i = 0; i < Math.min(count, maxPackCommits); i++) {
      let byte = pack[at++] ?? 0
      const type = (byte >> 4) & 7
      let size = byte & 15
      for (let shift = 4; byte & 0x80; shift += 7) {
        if (shift > 25) return commits
        byte = pack[at++] ?? 0
        size += (byte & 0x7f) * 2 ** shift
      }
      if (type !== commitObjectType || size > maxCommitObject) return commits
      const inflated = inflateZlib(pack, at, size)
      if (inflated === undefined || inflated.data.length !== size) return commits
      at = inflated.end
      const header = utf8(`commit ${size}\0`)
      const object = new Uint8Array(header.length + size)
      object.set(header)
      object.set(inflated.data, header.length)
      const id = Hex.encode(yield* sha1(object))
      const head = (decodeUtf8(inflated.data) ?? "").split("\n\n", 1)[0] ?? ""
      const parents = [...head.matchAll(/^parent ([0-9a-f]{40})$/gm)].map((m) => m[1] ?? "")
      commits.set(id, parents)
    }
    return commits
  })

/**
 * Whether the pack shows `newId` descends from `oldId`, so moving the branch
 * from one to the other drops no commit: a path of parents from `newId`
 * through the pack's commits reaches `oldId`. `false` means only that the
 * pack does not show it.
 */
export const packFastForward = (commits: ReadonlyMap<string, ReadonlyArray<string>>, oldId: string, newId: string): boolean => {
  const seen = new Set<string>()
  const queue = [newId]
  while (queue.length > 0) {
    const id = queue.shift() ?? ""
    if (id === oldId) return true
    if (seen.has(id)) continue
    seen.add(id)
    queue.push(...(commits.get(id) ?? []))
  }
  return false
}

/** The Git LFS API media type, optionally with `charset=utf-8`. */
const isLfsJson = (request: CanonicalRequest): boolean =>
  request.mediaType === "application/vnd.git-lfs+json" &&
  [...request.mediaTypeParams].every(([k, v]) => k === "charset" && v === "utf-8")

const classifyLfs = (
  request: CanonicalRequest,
  repo: RepoName,
  path: ReadonlyArray<string>,
): Classification =>
  Effect.gen(function* () {
    const at = path.join("/")
    if (at === "locks" && request.method === "GET") {
      if (request.body.length > 0) return yield* denied("read-with-body", "a read must not carry a body")
      return [act("read", { repo })]
    }
    if (request.method !== "POST" || (at !== "locks/verify" && at !== "objects/batch")) {
      return yield* denied("unknown-route", "only Git LFS batch requests and lock listings are allowed")
    }
    if (request.query.length > 0) return yield* denied("undeclared-query", "a Git LFS request carries no query")
    if (!isLfsJson(request)) return yield* denied("content-type", "a Git LFS request must be application/vnd.git-lfs+json")
    const parsed = parseStrictJson(request.body)
    if (Result.isFailure(parsed)) {
      return yield* denied("strict-json", `the body is not strict JSON: ${parsed.failure.reason}`)
    }
    if (at === "locks/verify") return [act("read", { repo })]
    const body = yield* Effect.fromResult(objectBody(parsed.success, ["operation"]))
    const operation = yield* Effect.fromResult(optionalString(body, "operation"))
    if (operation === "download") return [act("read", { repo })]
    if (operation === "upload") return [act("git.create_object", { repo })]
    return yield* denied("bad-field", "a Git LFS batch operation must be download or upload")
  })

/**
 * git's probe (`remote-curl.c`, `probe_rpc`): before a request larger than
 * `http.postBuffer`, 1 MiB by default, git POSTs the flush packet alone,
 * uncompressed, then sends the request in chunks. A probe updates no ref, so
 * GitHub's receive-pack moves nothing; the push after it is classified on its
 * own.
 */
const isProbe = (request: CanonicalRequest): boolean =>
  request.encoding === "identity" && !request.bodyTruncated && decodeUtf8(request.body) === "0000"

const gitMediaTypes = {
  "git-upload-pack": "application/x-git-upload-pack-request",
  "git-receive-pack": "application/x-git-receive-pack-request",
} as const

export const classifyGit = (request: CanonicalRequest): Classification =>
  Effect.gen(function* () {
    const [owner, rawRepo, ...rest] = request.segments
    const repoName = rawRepo?.endsWith(".git") ? rawRepo.slice(0, -".git".length) : rawRepo
    const repo = `${owner ?? ""}/${repoName ?? ""}`.toLowerCase()
    if (owner === undefined || repoName === undefined || !isRepoName(repo)) {
      return yield* denied("unknown-route", "github.com only takes git smart HTTP requests")
    }
    if (rest.length === 2 && rest[0] === "info" && rest[1] === "refs") {
      if (request.method !== "GET") return yield* denied("unknown-route", "info/refs is read with GET")
      const okQuery = request.query.every(
        (q) => q.key === "service" && (q.value === "git-upload-pack" || q.value === "git-receive-pack"),
      )
      if (!okQuery || request.query.length > 1 || request.body.length > 0) {
        return yield* denied("bad-git-request", "unexpected query or body on info/refs")
      }
      return [act("read", { repo })]
    }
    if (rest[0] === "info" && rest[1] === "lfs") return yield* classifyLfs(request, repo, rest.slice(2))

    const [endpoint, ...extra] = rest
    if (extra.length > 0 || (endpoint !== "git-upload-pack" && endpoint !== "git-receive-pack")) {
      return yield* denied("unknown-route", "github.com only takes git smart HTTP requests")
    }
    if (request.method !== "POST" || request.query.length > 0) {
      return yield* denied("bad-git-request", "git RPCs are POSTs without a query")
    }
    if (request.mediaType !== gitMediaTypes[endpoint] || request.mediaTypeParams.size > 0) {
      return yield* denied("content-type", "unexpected content type for a git RPC")
    }
    if (endpoint === "git-upload-pack" || isProbe(request)) return [act("read", { repo })]

    const body =
      request.encoding === "gzip" ? yield* inflatePrefix("gzip", request.body, maxDecompressedPrefix) : request.body
    const { updates, pack } = yield* Effect.fromResult(parseReceivePack(body))
    // A pack cut at the preview cannot be checked.
    const whole = !request.bodyTruncated && body.length < maxDecompressedPrefix
    const commits = updates.some((u) => u.ref.kind === "branch" && u.oldId !== zeroId && u.newId !== zeroId)
      ? yield* packCommits(pack)
      : new Map<string, ReadonlyArray<string>>()
    return yield* Effect.forEach(updates, ({ oldId, newId, ref }) =>
      Effect.gen(function* () {
        const deleting = newId === zeroId
        if (ref.kind === "tag") {
          if (deleting) return act("tag.delete", { repo, tag: ref.name })
          const commit = whole ? yield* annotatedTagCommit(pack, newId) : undefined
          return act("tag.push", { repo, tag: ref.name, sha: commit ?? newId, forced: oldId !== zeroId })
        }
        if (deleting) return yield* withDefaultBranch("branch.delete", { repo, branch: ref.name })
        // A new branch drops nothing; a move drops nothing when the pack shows it descends from the old tip, else a lookup tells.
        const forced = oldId === zeroId || packFastForward(commits, oldId, newId) ? { forced: false } : {}
        return yield* withDefaultBranch("git.push", { repo, branch: ref.name, sha: newId, ...forced })
      }),
    )
  })
