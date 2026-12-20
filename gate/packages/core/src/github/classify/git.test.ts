import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { Hex } from "effect/encoding"
import { authorizeRequestFingerprint, callFingerprint } from "../../approval"
import type { AuthorizeRequest } from "../../authorize-request"
import { sha1, utf8 } from "../../digest"
import { githubRetryRequest, packCommits, packFastForward, parseReceivePack } from "./git"
import type { ActionName } from "../actions"
import type { ClassifiedAction } from "../classified-action"
import { type ClassifyError, classify } from "./index"
import { headSha, newSha, request, resolverLayer, zeroSha } from "./test-request"

const pkt = (line: string): string => {
  const length = utf8(line).length + 4
  return `${length.toString(16).padStart(4, "0")}${line}`
}

const caps = "\0 report-status side-band-64k quiet object-format=sha1 agent=git/2.47.0\n"
const pack = "PACK\u0000\u0000\u0000\u0002"

const receivePack = (...lines: ReadonlyArray<string>): string => `${lines.map(pkt).join("")}0000${pack}`

const gitHeaders = { "content-type": "application/x-git-receive-pack-request" }
const pushUrl = "https://github.com/acme/web.git/git-receive-pack"

const compress = (format: "gzip" | "deflate", bytes: Uint8Array): Effect.Effect<Uint8Array> =>
  Effect.promise(async () => {
    const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream(format))
    return new Uint8Array(await new Response(stream).arrayBuffer())
  })

const gzip = (text: string): Effect.Effect<Uint8Array> => compress("gzip", utf8(text))

const concat = (...parts: ReadonlyArray<Uint8Array>): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const part of parts) {
    out.set(part, at)
    at += part.length
  }
  return out
}

/**
 * A pack holding one annotated tag object on `commit`, as `git push` sends for
 * a new annotated tag, and the tag object's id. `claimedId` overrides the id.
 */
const annotatedTagPack = (commit: string, message = "Release v1") =>
  Effect.gen(function* () {
    const content = utf8(`object ${commit}\ntype commit\ntag v1\ntagger Ada <ada@example.com> 1760000000 +0000\n\n${message}\n`)
    const id = Hex.encode(yield* sha1(concat(utf8(`tag ${content.length}\0`), content)))
    // Object header: type 4 (tag) in bits 4-6, the size in 4 + 7n bits.
    const header: Array<number> = []
    let size = content.length
    header.push(0x80 | (4 << 4) | (size & 15))
    size = Math.floor(size / 16)
    while (size >= 128) {
      header.push(0x80 | (size & 127))
      size = Math.floor(size / 128)
    }
    header.push(size)
    const pack = concat(
      utf8("PACK"),
      new Uint8Array([0, 0, 0, 2, 0, 0, 0, 1]),
      new Uint8Array(header),
      yield* compress("deflate", content),
      new Uint8Array(20),
    )
    return { id, pack }
  })

/** A pack object header: the type in bits 4-6, the size in 4 + 7n bits. */
const objectHeader = (type: number, length: number): Uint8Array => {
  const header: Array<number> = []
  let size = length
  header.push((size > 15 ? 0x80 : 0) | (type << 4) | (size & 15))
  size = Math.floor(size / 16)
  while (size > 0) {
    header.push((size >= 128 ? 0x80 : 0) | (size & 127))
    size = Math.floor(size / 128)
  }
  return new Uint8Array(header)
}

/** A commit object on `parents` and its id. */
const commitObject = (parents: ReadonlyArray<string>, message: string) =>
  Effect.gen(function* () {
    const content = utf8(
      `tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n${parents.map((p) => `parent ${p}\n`).join("")}author Ada <ada@example.com> 1760000000 +0000\ncommitter Ada <ada@example.com> 1760000000 +0000\n\n${message}\n`,
    )
    return { id: Hex.encode(yield* sha1(concat(utf8(`commit ${content.length}\0`), content))), content }
  })

/** A pack of these objects, as `git push` writes it: each undeltified, each one zlib stream. */
const packOf = (...objects: ReadonlyArray<{ readonly type: number; readonly content: Uint8Array }>) =>
  Effect.gen(function* () {
    const parts = [utf8("PACK"), new Uint8Array([0, 0, 0, 2, 0, 0, 0, objects.length])]
    for (const { type, content } of objects) parts.push(objectHeader(type, content.length), yield* compress("deflate", content))
    return concat(...parts, new Uint8Array(20))
  })

declare const Blob: new (parts: ReadonlyArray<Uint8Array>) => {
  stream(): { pipeThrough(t: unknown): unknown }
}
declare const CompressionStream: new (format: "gzip" | "deflate") => unknown
declare const Response: new (body: unknown) => { arrayBuffer(): Promise<ArrayBuffer> }

const push = (body: string | Uint8Array, headers: Record<string, string> = gitHeaders, truncated = false) =>
  Effect.gen(function* () {
    const req = yield* request("POST", pushUrl, {
      body: typeof body === "string" ? utf8(body) : body,
      headers,
      truncated,
    })
    return yield* classify(req)
  }).pipe(Effect.provide(resolverLayer))

describe("git smart HTTP", () => {
  it.effect("info/refs and upload-pack are reads", () =>
    Effect.gen(function* () {
      for (const req of [
        yield* request("GET", "https://github.com/acme/web.git/info/refs?service=git-receive-pack"),
        yield* request("GET", "https://github.com/Acme/Web/info/refs?service=git-upload-pack"),
        yield* request("POST", "https://github.com/acme/web.git/git-upload-pack", {
          body: utf8(`${pkt("command=fetch\n")}0000`),
          headers: { "content-type": "application/x-git-upload-pack-request", "git-protocol": "version=2" },
        }),
      ]) {
        assert.deepStrictEqual(yield* classify(req), [
          { action: "read", targets: { repo: "acme/web" }, unresolved: [] },
        ])
      }
    }).pipe(Effect.provide(resolverLayer)),
  )

  it.effect("git's probe before a body over http.postBuffer, the flush packet alone, is a read on either RPC", () =>
    Effect.gen(function* () {
      const read: ReadonlyArray<ClassifiedAction> = [{ action: "read", targets: { repo: "acme/web" }, unresolved: [] }]
      assert.deepStrictEqual(yield* push("0000"), read)
      const uploadProbe = yield* request("POST", "https://github.com/acme/web.git/git-upload-pack", {
        body: utf8("0000"),
        headers: { "content-type": "application/x-git-upload-pack-request" },
      })
      assert.deepStrictEqual(yield* classify(uploadProbe).pipe(Effect.provide(resolverLayer)), read)
      // git sends its probe uncompressed and whole; anything else is parsed as a push and has no update.
      for (const error of [
        yield* Effect.flip(push(yield* gzip("0000"), { ...gitHeaders, "content-encoding": "gzip" })),
        yield* Effect.flip(push("0000", gitHeaders, true)),
        yield* Effect.flip(push("00000000")),
      ]) {
        assert.strictEqual(error.code, "bad-receive-pack")
      }
    }),
  )

  it.effect("each ref update is one action on its ref", () =>
    Effect.gen(function* () {
      const actions = yield* push(
        receivePack(
          `${headSha} ${newSha} refs/heads/main${caps}`,
          `${zeroSha} ${newSha} refs/heads/feature/x\n`,
          `${headSha} ${zeroSha} refs/heads/old\n`,
          `${zeroSha} ${newSha} refs/tags/v2.0.0\n`,
          `${headSha} ${zeroSha} refs/tags/v0.1\n`,
        ),
      )
      assert.deepStrictEqual(actions, [
        { action: "git.push", targets: { repo: "acme/web", branch: "main", sha: newSha, defaultBranch: "main" }, unresolved: [] },
        // A new branch drops nothing; the pack shows nothing about the move of main.
        { action: "git.push", targets: { repo: "acme/web", branch: "feature/x", sha: newSha, forced: false, defaultBranch: "main" }, unresolved: [] },
        { action: "branch.delete", targets: { repo: "acme/web", branch: "old", defaultBranch: "main" }, unresolved: [] },
        { action: "tag.push", targets: { repo: "acme/web", tag: "v2.0.0", sha: newSha, forced: false }, unresolved: [] },
        { action: "tag.delete", targets: { repo: "acme/web", tag: "v0.1" }, unresolved: [] },
      ])
      // Moving an existing tag marks forced: true.
      const moveTag = yield* push(receivePack(`${headSha} ${newSha} refs/tags/v1${caps}`))
      assert.deepStrictEqual(moveTag, [
        { action: "tag.push", targets: { repo: "acme/web", tag: "v1", sha: newSha, forced: true }, unresolved: [] },
      ])
    }),
  )

  it.effect("a move is not forced when the pack's commits descend from the old tip; otherwise the pack does not tell", () =>
    Effect.gen(function* () {
      const one = yield* commitObject([headSha], "first")
      const two = yield* commitObject([one.id], "second")
      const merge = yield* commitObject([two.id, "c".repeat(40)], "merge main")
      const rebased = yield* commitObject(["d".repeat(40)], "rebased")
      const commits = yield* packCommits(yield* packOf(...[merge, two, one].map((c) => ({ type: 1, content: c.content }))))
      assert.deepStrictEqual([...commits.keys()], [merge.id, two.id, one.id])
      assert.isTrue(packFastForward(commits, headSha, merge.id))
      assert.isFalse(packFastForward(commits, headSha, rebased.id))
      assert.isFalse(packFastForward(commits, "e".repeat(40), merge.id))

      const pushed = (id: string, objects: ReadonlyArray<{ readonly type: number; readonly content: Uint8Array }>) =>
        Effect.gen(function* () {
          const body = concat(utf8(`${pkt(`${headSha} ${id} refs/heads/feature${caps}`)}0000`), yield* packOf(...objects))
          const [action] = yield* push(body)
          return action?.targets.forced
        })
      assert.isFalse(yield* pushed(two.id, [two, one].map((c) => ({ type: 1, content: c.content }))))
      assert.isUndefined(yield* pushed(rebased.id, [{ type: 1, content: rebased.content }]))
      // A commit whose bytes are not the id the push names connects nothing.
      const forged = yield* commitObject([one.id], "forged")
      assert.isUndefined(yield* pushed(two.id, [forged, one].map((c) => ({ type: 1, content: c.content }))))
      // A blob first: scro reads no further.
      assert.isUndefined(yield* pushed(two.id, [{ type: 3, content: utf8("blob") }, ...[two, one].map((c) => ({ type: 1, content: c.content }))]))
    }),
  )

  it.effect("reads ref updates from a truncated body, before the pack", () =>
    Effect.gen(function* () {
      const actions = yield* push(receivePack(`${headSha} ${newSha} refs/heads/main${caps}`), gitHeaders, true)
      assert.strictEqual(actions[0]?.action, "git.push")
    }),
  )

  it.effect("reads ref updates from the prefix of a gzip body", () =>
    Effect.gen(function* () {
      const body = yield* gzip(receivePack(`${headSha} ${newSha} refs/heads/main${caps}`) + "x".repeat(200_000))
      const truncated = body.subarray(0, Math.floor(body.length / 2))
      const actions = yield* push(truncated, { ...gitHeaders, "content-encoding": "gzip" }, true)
      assert.strictEqual(actions[0]?.action, "git.push")
    }),
  )

  it.effect("accepts shallow lines before the updates", () =>
    Effect.gen(function* () {
      const actions = yield* push(receivePack(`shallow ${headSha}\n`, `${headSha} ${newSha} refs/heads/f${caps}`))
      assert.strictEqual(actions[0]?.action, "git.push")
    }),
  )

  const hostile: ReadonlyArray<readonly [string, string]> = [
    ["zero updates", `0000${pack}`],
    ["push-cert block", receivePack(`push-cert${caps}`, "certificate version 0.1\n", `${headSha} ${newSha} refs/heads/main\n`)],
    ["push options", receivePack(`${headSha} ${newSha} refs/heads/f\0 report-status push-options\n`)],
    ["SHA-256 object format", receivePack(`${headSha} ${newSha} refs/heads/f\0 object-format=sha256\n`)],
    ["unknown pkt-line", receivePack(`${headSha} ${newSha} refs/heads/f${caps}`, "unknown line\n")],
    ["unknown ref namespace", receivePack(`${headSha} ${newSha} refs/pull/1/head${caps}`)],
    ["HEAD", receivePack(`${headSha} ${newSha} HEAD${caps}`)],
    ["invalid ref name", receivePack(`${headSha} ${newSha} refs/heads/a..b${caps}`)],
    ["the same ref twice", receivePack(`${headSha} ${newSha} refs/heads/f${caps}`, `${newSha} ${headSha} refs/heads/f\n`)],
    ["an update that changes nothing", receivePack(`${headSha} ${headSha} refs/heads/f${caps}`)],
    ["capabilities after the first update", receivePack(`${headSha} ${newSha} refs/heads/f${caps}`, `${zeroSha} ${newSha} refs/heads/g${caps}`)],
    ["ends before the flush packet", pkt(`${headSha} ${newSha} refs/heads/f${caps}`)],
    ["delim packet", `0001${pack}`],
  ]
  for (const [name, body] of hostile) {
    it.effect(`denies ${name}`, () =>
      Effect.gen(function* () {
        const error = yield* Effect.flip(push(body))
        assert.strictEqual(error._tag, "ClassifyError")
      }),
    )
  }

  for (const ref of ["refs/heads/HEAD", "refs/heads/@", "refs/heads/-x", "refs/tags/HEAD", "refs/heads/refs/heads/main"]) {
    it.effect(`spar-03 §3: denies a receive-pack update of ${ref}`, () =>
      Effect.gen(function* () {
        const error = yield* Effect.flip(push(receivePack(`${headSha} ${newSha} ${ref}${caps}`)))
        assert.strictEqual(error.code, "bad-ref")
      }),
    )
  }

  describe("Git LFS", () => {
    const lfs = "https://github.com/acme/web.git/info/lfs"
    const lfsJson = { "content-type": "application/vnd.git-lfs+json", accept: "application/vnd.git-lfs+json" }
    const batch = (operation: string, url = `${lfs}/objects/batch`, headers: Record<string, string> = lfsJson) =>
      Effect.gen(function* () {
        const body = JSON.stringify({
          operation,
          transfers: ["basic"],
          ref: { name: "refs/heads/main" },
          objects: [{ oid: "1".repeat(64), size: 12 }],
          hash_algo: "sha256",
        })
        return yield* classify(yield* request("POST", url, { body: utf8(body), headers }))
      }).pipe(Effect.provide(resolverLayer))

    const on = (action: ActionName): ReadonlyArray<ClassifiedAction> => [
      { action, targets: { repo: "acme/web" }, unresolved: [] },
    ]

    it.effect("a batch download is a read", () =>
      Effect.gen(function* () {
        assert.deepStrictEqual(yield* batch("download"), on("read"))
      }),
    )

    it.effect("a batch upload stores objects and moves no ref", () =>
      Effect.gen(function* () {
        const expected = on("git.create_object")
        assert.deepStrictEqual(yield* batch("upload"), expected)
        assert.deepStrictEqual(yield* batch("upload", "https://github.com/acme/web/info/lfs/objects/batch"), expected)
      }),
    )

    it.effect("listing and verifying locks are reads; taking a lock is denied", () =>
      Effect.gen(function* () {
        const read = on("read")
        assert.deepStrictEqual(yield* classify(yield* request("GET", `${lfs}/locks?path=a.bin`)), read)
        const verify = yield* request("POST", `${lfs}/locks/verify`, { body: utf8('{"ref":{"name":"refs/heads/main"}}'), headers: lfsJson })
        assert.deepStrictEqual(yield* classify(verify), read)
        const lock = yield* request("POST", `${lfs}/locks`, { body: utf8('{"path":"a.bin"}'), headers: lfsJson })
        assert.strictEqual((yield* Effect.flip(classify(lock))).code, "unknown-route")
      }).pipe(Effect.provide(resolverLayer)),
    )

    it.effect("denies a batch it cannot read confidently", () =>
      Effect.gen(function* () {
        const code = <A, R>(effect: Effect.Effect<A, ClassifyError, R>) => Effect.map(Effect.flip(effect), (e) => e.code)
        assert.strictEqual(yield* code(batch("verify")), "bad-field")
        assert.strictEqual(yield* code(batch("upload", `${lfs}/objects/batch?x=1`)), "undeclared-query")
        assert.strictEqual(yield* code(batch("upload", `${lfs}/objects/batch`, { "content-type": "application/json" })), "content-type")
        const twice = yield* request("POST", `${lfs}/objects/batch`, {
          body: utf8('{"operation":"download","Operation":"upload"}'),
          headers: lfsJson,
        })
        assert.strictEqual(yield* code(classify(twice)), "strict-json")
      }).pipe(Effect.provide(resolverLayer)),
    )
  })

  it.effect("denies a receive-pack with the wrong content type", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(
        push(receivePack(`${headSha} ${newSha} refs/heads/f${caps}`), { "content-type": "application/octet-stream" }),
      )
      assert.strictEqual(error.code, "content-type")
    }),
  )

  it.effect("points an annotated tag push at the commit its one-object pack names", () =>
    Effect.gen(function* () {
      const { id, pack } = yield* annotatedTagPack(headSha)
      const body = concat(utf8(`${pkt(`${zeroSha} ${id} refs/tags/v1${caps}`)}0000`), pack)
      assert.deepStrictEqual(yield* push(body), [
        { action: "tag.push", targets: { repo: "acme/web", tag: "v1", sha: headSha, forced: false }, unresolved: [] },
      ])
      const gzipped = yield* compress("gzip", body)
      assert.deepStrictEqual(yield* push(gzipped, { ...gitHeaders, "content-encoding": "gzip" }), [
        { action: "tag.push", targets: { repo: "acme/web", tag: "v1", sha: headSha, forced: false }, unresolved: [] },
      ])
    }),
  )

  it.effect("keeps the tag object's id when the pack's object is not the one the ref names", () =>
    Effect.gen(function* () {
      const { id } = yield* annotatedTagPack(headSha)
      const { pack: other } = yield* annotatedTagPack(newSha, "Another message")
      const body = concat(utf8(`${pkt(`${zeroSha} ${id} refs/tags/v1${caps}`)}0000`), other)
      assert.deepStrictEqual(yield* push(body), [
        { action: "tag.push", targets: { repo: "acme/web", tag: "v1", sha: id, forced: false }, unresolved: [] },
      ])
      const truncated = concat(utf8(`${pkt(`${zeroSha} ${id} refs/tags/v1${caps}`)}0000`), (yield* annotatedTagPack(headSha)).pack)
      assert.deepStrictEqual(yield* push(truncated, gitHeaders, true), [
        { action: "tag.push", targets: { repo: "acme/web", tag: "v1", sha: id, forced: false }, unresolved: [] },
      ])
    }),
  )

  it("parses the ref updates and their capabilities and stops at the flush packet", () => {
    const parsed = Result.getOrThrow(parseReceivePack(utf8(receivePack(`${zeroSha} ${newSha} refs/tags/v1${caps}`))))
    assert.deepStrictEqual(parsed.updates, [{ oldId: zeroSha, newId: newSha, ref: { kind: "tag", name: "v1" } }])
    assert.deepStrictEqual(parsed.capabilities, ["report-status", "side-band-64k", "quiet", "object-format=sha1", "agent=git/2.47.0"])
  })
})

describe("the retry digest of a git push (C199)", () => {
  const key = utf8("retry key")
  const fingerprint = (call: AuthorizeRequest) => callFingerprint(call, "github-main", githubRetryRequest(call), key)
  const quietCaps = "\0report-status side-band-64k quiet object-format=sha1 agent=git/2.47.0\n"
  const update = `${headSha} ${newSha} refs/heads/main`
  const pushCall = (lines: ReadonlyArray<string>, pack: Uint8Array, headers: Record<string, string> = {}, truncated = false) =>
    request("POST", pushUrl, {
      body: concat(utf8(`${lines.map(pkt).join("")}0000`), pack),
      headers: { ...gitHeaders, "user-agent": "git/2.47.0", ...headers },
      truncated,
    })

  it.effect("is one for the same ref updates whatever the pack, quiet, git's name and its session", () =>
    Effect.gen(function* () {
      const one = yield* commitObject([headSha], "first")
      const first = yield* pushCall([`${update}${quietCaps}`], yield* packOf({ type: 1, content: one.content }))
      const rebuilt = yield* pushCall(
        [`${update}\0report-status-v2 side-band-64k ofs-delta object-format=sha1 agent=git/2.50.1 session-id=abc123\n`],
        yield* packOf({ type: 1, content: one.content }, { type: 3, content: utf8("blob") }),
        { "user-agent": "git/2.50.1" },
      )
      assert.notStrictEqual(first.body_sha256, rebuilt.body_sha256)
      assert.notStrictEqual(yield* authorizeRequestFingerprint(first, "github-main", key), yield* authorizeRequestFingerprint(rebuilt, "github-main", key))
      assert.strictEqual(yield* fingerprint(rebuilt), yield* fingerprint(first))
    }),
  )

  it.effect("differs for another old id, new id, ref, order of updates, atomic, or a body cut at 64 KiB", () =>
    Effect.gen(function* () {
      const packBytes = utf8(pack)
      const tag = `${zeroSha} ${newSha} refs/tags/v1`
      const base = yield* fingerprint(yield* pushCall([`${update}${quietCaps}`, tag], packBytes))
      for (const other of [
        yield* pushCall([`${"d".repeat(40)} ${newSha} refs/heads/main${quietCaps}`, tag], packBytes),
        yield* pushCall([`${headSha} ${"d".repeat(40)} refs/heads/main${quietCaps}`, tag], packBytes),
        yield* pushCall([`${headSha} ${newSha} refs/heads/trunk${quietCaps}`, tag], packBytes),
        yield* pushCall([`${headSha} ${newSha} refs/tags/main${quietCaps}`, tag], packBytes),
        yield* pushCall([`${tag}${quietCaps}`, update], packBytes),
        yield* pushCall([`${update}\0report-status side-band-64k quiet atomic object-format=sha1 agent=git/2.47.0\n`, tag], packBytes),
        yield* pushCall([`${update}${quietCaps}`, tag], packBytes, {}, true),
      ]) {
        assert.notStrictEqual(yield* fingerprint(other), base)
      }
    }),
  )

  it.effect("keeps request_hash for every other request: a fetch, an API call, a gzip body, updates scro refuses", () =>
    Effect.gen(function* () {
      const body = utf8(receivePack(`${update}${quietCaps}`))
      for (const call of [
        yield* request("POST", "https://github.com/acme/web.git/git-upload-pack", { body, headers: gitHeaders }),
        yield* request("POST", "https://api.github.com/acme/web.git/git-receive-pack", { body, headers: gitHeaders }),
        yield* request("PUT", pushUrl, { body, headers: gitHeaders }),
        yield* request("POST", `${pushUrl}?x=1`, { body, headers: gitHeaders }),
        yield* request("POST", pushUrl, { body: yield* compress("gzip", body), headers: { ...gitHeaders, "content-encoding": "gzip" } }),
        yield* request("POST", pushUrl, { body: utf8(receivePack(`${update}\0report-status push-options\n`)), headers: gitHeaders }),
        yield* request("POST", pushUrl, { body: utf8("0000PACK"), headers: gitHeaders }),
      ]) {
        assert.isUndefined(githubRetryRequest(call))
      }
    }),
  )
})
