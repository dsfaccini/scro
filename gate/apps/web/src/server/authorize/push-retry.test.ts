// C199: a git push's retry matches its approval by its ref updates, not its body. git builds
// the pack again on each push and sends `quiet` only without progress, so a retry's bytes differ. The
// re-check still classifies the retry's own pack.
import { createHash } from "node:crypto"
import { deflateSync } from "node:zlib"
import { assert, describe, it } from "@effect/vitest"
import { AgentApproval, agentPaths, parseIntent } from "@scro/core/github"
import { Effect, Fiber, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestAgent } from "../../../test/agent"
import {
  type AgentRequest,
  type Answer,
  approvalDetail,
  approve,
  brokerCall,
  denyReason,
  newAuthenticator,
  pendingApprovals,
  runOutHold,
  setUp,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../../test/harness"

const main = "a".repeat(40)
const zero = "0".repeat(40)
const ada = "Ada <ada@example.com> 1760000000 +0000"

const pkt = (line: string) => Buffer.from(`${(Buffer.byteLength(line) + 4).toString(16).padStart(4, "0")}${line}`)

const typeCodes = { commit: 1, blob: 3, tag: 4 } as const

/** A git object: its id and what a pack stores of it. */
const gitObject = (type: keyof typeof typeCodes, text: string) => {
  const content = Buffer.from(text)
  const id = createHash("sha1").update(Buffer.concat([Buffer.from(`${type} ${content.length}\0`), content])).digest("hex")
  return { id, type, content }
}

/** A pack of these objects, each undeltified, one zlib stream each. */
const packOf = (...objects: ReadonlyArray<ReturnType<typeof gitObject>>) => {
  const parts = [Buffer.from("PACK"), Buffer.from([0, 0, 0, 2, 0, 0, 0, objects.length])]
  for (const { type, content } of objects) {
    const header: Array<number> = []
    let size = content.length
    header.push((size > 15 ? 0x80 : 0) | (typeCodes[type] << 4) | (size & 15))
    size = Math.floor(size / 16)
    while (size > 0) {
      header.push((size >= 128 ? 0x80 : 0) | (size & 127))
      size = Math.floor(size / 128)
    }
    parts.push(Buffer.from(header), deflateSync(content))
  }
  return Buffer.concat([...parts, Buffer.alloc(20)])
}

const quiet = "report-status side-band-64k quiet object-format=sha1 agent=git/2.47.0"
const progress = "report-status-v2 side-band-64k object-format=sha1 agent=git/2.47.0"

/** `git push` of one ref update to `octo/hello`, as git sends it through the proxy process. */
const push = (update: string, capabilities: string, pack: Buffer): AgentRequest => ({
  method: "POST",
  url: "https://github.com/octo/hello.git/git-receive-pack",
  headers: { "content-type": "application/x-git-receive-pack-request", "user-agent": "git/2.47.0" },
  body: Buffer.concat([pkt(`${update}\0${capabilities}\n`), Buffer.from("0000"), pack]),
})

/** A commit on `main`'s tip, which GitHub has, so a push of it to `main` asks. */
const commit = gitObject("commit", `tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nparent ${main}\nauthor ${ada}\ncommitter ${ada}\n\nDocument sizes\n`)
const blob = gitObject("blob", "small, large\n")
const toMain = `${main} ${commit.id} refs/heads/main`

const annotatedTag = (target: string, message: string) =>
  gitObject("tag", `object ${target}\ntype commit\ntag v1\ntagger ${ada}\n\n${message}\n`)

const world = () => {
  const w = new TestWorld()
  w.github = { ...w.github, defaultBranches: [{ repo: "octo/hello", branch: "main" }], commits: [{ repo: "octo/hello", sha: commit.id }] }
  return w
}

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

const denied = (answer: Answer) => {
  if (answer.decision !== "deny") return assert.fail(`expected deny, got ${answer.decision}`)
  return answer
}

/** Holds `request` until the hold runs out, so its approval stays pending with no call on it. */
const waitedOut = (request: AgentRequest) =>
  Effect.gen(function* () {
    const held = yield* Effect.forkChild(brokerCall(request))
    yield* runOutHold()
    assert.isTrue(denied(yield* Fiber.join(held)).pending_approval)
  })

const ExpireRows = Schema.Array(Schema.Struct({ data: Schema.fromJsonString(Schema.Struct({ reason: Schema.String })) }))

describe("C199: an approved git push and its retry", () => {
  it.effect("a retry whose pack and quiet differ joins the pending approval, and once approved rides it", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* waitedOut(push(toMain, quiet, packOf(commit)))
      const [id = ""] = yield* pendingApprovals(browser)
      // From another shell: progress shown, so no `quiet`, and the pack built again.
      yield* waitedOut(push(toMain, progress, packOf(commit, blob)))
      assert.deepStrictEqual(yield* pendingApprovals(browser), [id])
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      const retry = yield* brokerCall(push(toMain, progress, packOf(blob, commit)))
      assert.strictEqual(retry.decision, "allow")
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "consumed")
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("a retry whose pack no longer shows the fast-forward rides it: the ids fix that the push drops no commits", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      yield* waitedOut(push(toMain, quiet, packOf(commit)))
      const [id = ""] = yield* pendingApprovals(browser)
      const intent = Result.getOrThrow(parseIntent((yield* approvalDetail(browser, id)).intent))
      assert.strictEqual(intent.actions[0]?.targets.forced, false)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)
      // A blob first: scro reads no commit of this pack.
      assert.strictEqual((yield* brokerCall(push(toMain, progress, packOf(blob, commit)))).decision, "allow")
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "consumed")
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("a retry whose pack names another commit for the annotated tag fails the re-check, and the approval expires", () =>
    Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const tag = annotatedTag(commit.id, "Release v1")
      const toTag = `${zero} ${tag.id} refs/tags/v1`
      yield* waitedOut(push(toTag, quiet, packOf(tag)))
      const [id = ""] = yield* pendingApprovals(browser)
      const intent = Result.getOrThrow(parseIntent((yield* approvalDetail(browser, id)).intent))
      assert.strictEqual(intent.actions[0]?.targets.sha, commit.id)
      assert.strictEqual((yield* approve(browser, phone, id)).status, 200)

      const retry = denied(yield* brokerCall(push(toTag, progress, packOf(annotatedTag(main, "Release v1")))))
      assert.strictEqual(
        denyReason(retry),
        "scro: denied the request: it no longer does what was approved. Ask again: the approval covered the request as it was.",
      )
      const sql = yield* SqlClient.SqlClient
      const rows = yield* sql`SELECT data FROM audit WHERE kind = 'approval.expire' AND approval_id = ${id}`
      assert.deepStrictEqual(Schema.decodeUnknownSync(ExpireRows)(rows).map((r) => r.data.reason), ["changed"])
      assert.strictEqual((yield* approvalDetail(browser, id)).status, "expired")
      const read = yield* new TestAgent("laptop").get(`${agentPaths.approvals}/${id}`)
      const seen = Schema.decodeUnknownSync(AgentApproval)(read.body)
      assert.strictEqual(
        seen.message,
        "expired: the person approved tag.push octo/hello tag v1, but no retry matched it before it expired. Send the request again to ask again.",
      )
    }).pipe(Effect.provide(worldLayer(world()))),
  )
})
