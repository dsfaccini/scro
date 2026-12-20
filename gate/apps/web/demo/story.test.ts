/**
 * The demo's story, played through the real gate: every request the agent
 * sends goes through the authorizer, every decision through the approval
 * API and the vault relay, as `site/demo/` shows them. It checks each beat
 * (what asks, what a grant lets through, what the policy denies) in `bun run
 * check`. With `SCRO_DEMO_FIXTURE` set to a path, it also writes there what
 * the gate app's pages and the vault page read at each step of every run,
 * which the demo's fake backend serves (`site/scripts/build-demo.ts`).
 *
 * A run is one set of the person's decisions. While the fixture is written,
 * `node:crypto`'s random bytes are seeded and every run starts over from the
 * same seed, so runs draw the same ids and share their frames until their
 * decisions part.
 */
import { createHash } from "node:crypto"
import { writeFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { RenderModel } from "@scro/core"
import { vi } from "vitest"
import { defaultPolicy, parseIntent, secretPayloadFactKey, withArticle } from "@scro/core/github"
import { Clock, Effect, Fiber, Option, Result, Schema } from "effect"
import { TestClock } from "effect/testing"
import { getActivity, listAudit } from "../src/server/activity"
import { getWorkflowScan } from "../src/server/github/workflow-scan"
import { listPushDevices, pushKey } from "../src/server/notify/handlers"
import { chooseRoute, denyApprovalRoute, getApproval, listApprovals } from "../src/server/approvals/handlers"
import { getNow } from "../src/server/now"
import { getSettings } from "../src/server/person-settings"
import { getPolicy } from "../src/server/policy/handlers"
import { listProposals } from "../src/server/policy/proposals"
import { keyNoticeText } from "../src/server/notify/key-notices"
import { listPasskeys, sessionStatus } from "../src/server/session-routes"
import { getWaiting } from "../src/server/waiting-handlers"
import {
  type AgentRequest,
  type Answer,
  approve,
  brokerCall,
  denyReason,
  newAuthenticator,
  ntfyUrl,
  pendingApprovals,
  type Reply,
  setUp,
  signPolicy,
  TestBrowser,
  TestVault,
  TestWorld,
  vaultCall,
  worldLayer,
} from "../test/harness"
import { reseed } from "./seeded"

const fixturePath = process.env.SCRO_DEMO_FIXTURE

vi.mock("node:crypto", async (importOriginal) => {
  const original = await importOriginal<typeof import("node:crypto")>()
  if (process.env.SCRO_DEMO_FIXTURE === undefined) return original
  const { seededBytes } = await import("./seeded")
  return { ...original, randomBytes: seededBytes, default: { ...original, randomBytes: seededBytes } }
})

/** When the story starts, on the generator's clock; the demo shifts every time by its own start. */
export const storyStart = Date.parse("2026-12-01T10:00:00Z")
const second = 1000
const repo = "acme/web"
/** The commits of the story: main before it, the feature, the changelog. */
export const commits = {
  mainBefore: "4e1d2c9a7b3f80e6d5c0a1b9c3d4e5f6a7b8c9d0",
  feature: "8b41d07e2f9a6c3b5d1e0f4a7c2b9e6d3f8a1c5b",
  changelog: "c52a9e41b7d3f6a08e2c5b9d1f4a7e3c6b0d8f2a",
}
const { mainBefore, feature, changelog } = commits
const zero = "0".repeat(40)

const pkt = (line: string) => `${(Buffer.byteLength(line) + 4).toString(16).padStart(4, "0")}${line}`
/** `git push` of one ref update, as git sends it through the proxy process. */
const push = (ref: string, from: string, to: string): AgentRequest => ({
  method: "POST",
  url: `https://github.com/${repo}.git/git-receive-pack`,
  headers: { "content-type": "application/x-git-receive-pack-request", "user-agent": "git/2.47.0" },
  body: `${pkt(`${from} ${to} ${ref}\0 report-status side-band-64k object-format=sha1\n`)}0000PACK`,
})
const api = (method: string, path: string, body?: unknown): AgentRequest => ({
  method,
  url: `https://api.github.com/${path}`,
  ...(body === undefined ? {} : { body: JSON.stringify(body) }),
})

/** The agent's GitHub requests, by beat. */
export const requests = {
  secretKey: api("GET", `repos/${repo}/actions/secrets/public-key`),
  secret: api("PUT", `repos/${repo}/actions/secrets/OPENAI_API_KEY`, {
    encrypted_value: Buffer.alloc(64).toString("base64"),
    key_id: "3380204578043523366",
  }),
  push: push("refs/heads/main", mainBefore, feature),
  changelog: push("refs/heads/main", feature, changelog),
  tag: push("refs/tags/v1.4.0", zero, changelog),
  notes: api("POST", `repos/${repo}/releases/generate-notes`, { tag_name: "v1.4.0" }),
  release: api("POST", `repos/${repo}/releases`, {
    tag_name: "v1.4.0",
    name: "v1.4.0",
    body: "## What's Changed\n* Add AI summaries to release notes by @acme-bot\n\n**Full Changelog**: https://github.com/acme/web/compare/v1.3.2...v1.4.0",
    draft: false,
    prerelease: false,
  }),
  environment: api("PUT", `repos/${repo}/environments/production`, { reviewers: [] }),
}

/** The proxy process's open credential request of the key beat (`proxy/docs/seam.md` §10). */
export const keyRequest = {
  kind: "credential_request" as const,
  id: "q7Hk2mVb9XcT4pLs8RwNzA",
  preset: "openai",
  title: "OpenAI",
  agent_id: "laptop",
  token_label: "",
  expires_at: new Date(storyStart + 3600 * second).toISOString().replace(/\.\d{3}Z$/, "Z"),
}

type Decision = string
/** One run: the person's decision at each approval, in story order; a deny ends the story. */
type Decisions = Readonly<Record<string, Decision>>

const grantWidths = ["anyCommit", "anyCommitAndSensitive"]
const grantMinutes = [15, 60, 240, 480, 1440]
const pushGrants = grantWidths.flatMap((w) => grantMinutes.map((m) => `${w}:${m}`))

/**
 * Every run the demo can reach: each grant of the push, approve once, and at
 * each approval a deny.
 */
const allRuns = (): ReadonlyArray<Decisions> => {
  const runs: Array<Decisions> = [{ secret: "deny" }, { secret: "approve", push: "deny" }]
  const toTheEnd = (before: Decisions) => {
    runs.push({ ...before, tag: "deny" }, { ...before, tag: "approve", release: "deny" }, { ...before, tag: "approve", release: "approve" })
  }
  for (const grant of pushGrants) toTheEnd({ secret: "approve", push: grant })
  // Approved once, the changelog push asks too.
  runs.push({ secret: "approve", push: "once", changelog: "deny" })
  toTheEnd({ secret: "approve", push: "once", changelog: "approve" })
  return runs
}

/** The run of the scripted story: a 1 h grant on pushes to main, then every approval approved. */
export const mainRun: Decisions = { secret: "approve", push: "anyCommit:60", tag: "approve", release: "approve" }

/** What the pages read: each path with the handler that serves it. */
const pageReads: ReadonlyArray<readonly [string, Parameters<TestBrowser["get"]>[0]]> = [
  ["/api/session", sessionStatus],
  ["/api/settings", getSettings],
  ["/api/waiting", getWaiting],
  ["/api/now", getNow],
  ["/api/approvals", listApprovals],
  ["/api/activity", getActivity],
  ["/api/passkeys", listPasskeys],
  ["/api/policy", getPolicy],
  ["/api/proposals", listProposals],
  ["/api/workflow-scan", getWorkflowScan],
  ["/api/push/key", pushKey],
  ["/api/push/devices", listPushDevices],
  ["/api/audit?show=all", listAudit],
]

type Stored = readonly [status: number, hash: string]
interface Frame {
  readonly name: string
  readonly at: number
  readonly get: Record<string, Stored>
  readonly post: Record<string, Stored>
  readonly relay: Record<string, Stored>
}
interface AgentAnswer {
  readonly decision: "allow" | "deny"
  readonly status?: number
  readonly message?: string
}
interface Run {
  readonly decisions: Decisions
  readonly frames: Array<Frame>
  readonly agent: Record<string, AgentAnswer>
  readonly approvals: Record<string, string>
  readonly notices: Record<string, { readonly title: string; readonly body: string }>
}

const bodies: Record<string, unknown> = {}
const store = (reply: Reply): Stored => {
  const text = JSON.stringify(reply.body)
  const hash = createHash("sha256").update(text).digest("base64url").slice(0, 16)
  bodies[hash] = reply.body
  return [reply.status, hash]
}

const answerOf = (answer: Answer): AgentAnswer =>
  answer.decision === "allow" ? { decision: "allow" } : { decision: "deny", status: answer.status, message: denyReason(answer) }

const Ntfy = Schema.Struct({ title: Schema.String })

/** Plays one run; returns what the pages and the agent saw. */
const play = (decisions: Decisions) => {
  const world = new TestWorld("signed")
  world.github.defaultBranches.push({ repo, branch: "main" })
  return Effect.gen(function* () {
    yield* TestClock.setTime(storyStart)
    const vault = yield* TestVault
    vault.state = Option.some({ vault: "unlocked", since: new Date(storyStart - 2 * 3600 * second).toISOString(), window_ends_at: new Date(storyStart + 10 * 3600 * second).toISOString(), locked_by: null })
    const browser = new TestBrowser()
    const phone = newAuthenticator()
    yield* setUp(browser, phone)
    const signed = yield* signPolicy(browser, phone, { base: null, policy: defaultPolicy(["acme"]), confirmLoosening: true })
    assert.strictEqual(signed.status, 200)
    world.sent.length = 0

    const run: Run = { decisions, frames: [], agent: {}, approvals: {}, notices: {} }
    let relay: Record<string, Stored> = {}
    let post: Record<string, Stored> = {}
    const frame = (name: string) =>
      Effect.gen(function* () {
        const get: Record<string, Stored> = {}
        for (const [path, handler] of pageReads) get[path] = store(yield* browser.get(handler, path))
        for (const id of Object.values(run.approvals)) {
          const path = `/api/approval?id=${encodeURIComponent(id)}`
          get[path] = store(yield* browser.get(getApproval, path))
        }
        run.frames.push({ name, at: yield* Clock.currentTimeMillis, get, post, relay })
        relay = {}
        post = {}
      })
    const lastNotice = () => {
      const sent = world.sent.filter((r) => r.url === ntfyUrl).at(-1)
      if (sent === undefined) return undefined
      return { title: Schema.decodeUnknownSync(Ntfy)(sent.headers).title, body: sent.body }
    }

    /**
     * One request of the agent's: answered at once, or held while it asks.
     * A held one records the vault page's begin for every option of the
     * approval page, then decides as the run says.
     */
    const beat = (name: string, request: AgentRequest) =>
      Effect.gen(function* () {
        // Past the notice window of the agent's last ask, so this ask notifies at once with its own text.
        yield* TestClock.adjust(65 * second)
        const held = yield* Effect.forkChild(brokerCall(request))
        const first = yield* Effect.raceFirst(
          Fiber.join(held).pipe(Effect.map((answer) => ({ _tag: "answered" as const, answer }))),
          pendingApprovals(browser).pipe(Effect.map((ids) => ({ _tag: "asked" as const, ids }))),
        )
        if (first._tag === "answered") {
          run.agent[name] = answerOf(first.answer)
          yield* frame(`${name}:answered`)
          return true
        }
        const id = first.ids.find((x) => !Object.values(run.approvals).includes(x)) ?? ""
        run.approvals[name] = id
        const notice = lastNotice()
        if (notice !== undefined) run.notices[name] = notice
        yield* frame(`${name}:asked`)
        const detail = yield* browser.get(getApproval, `/api/approval?id=${id}`)
        const options = Schema.decodeUnknownSync(DetailOptions)(detail.body).options
        const choices = [null, ...(options?.forAWhile?.widths ?? []).flatMap((w) => [w.key, ...(w.letThrough === null ? [] : [w.letThrough.key])].flatMap((key) => (options?.forAWhile?.durations ?? []).map((minutes) => ({ width: key, minutes }))))]
        for (const chosen of choices) {
          post[`/api/approvals/choose ${chosen === null ? "once" : `${chosen.width}:${chosen.minutes}`}`] = store(yield* browser.post(chooseRoute, "/api/approvals/choose", { approvalId: id, chosen }))
          relay[`approval.begin ${chosen === null ? "once" : `${chosen.width}:${chosen.minutes}`}`] = store(yield* vaultCall("approval.begin", { approval_id: id }))
        }
        yield* TestClock.adjust(25 * second)
        const decision = decisions[name] ?? "approve"
        const no = decision === "deny"
        if (decision === "deny") {
          post["/api/approvals/deny"] = store(yield* browser.post(denyApprovalRoute, "/api/approvals/deny", { approvalId: id }))
        } else {
          const [width, minutes] = decision.split(":")
          const grant = width === undefined || minutes === undefined || decision === "approve" || decision === "once" ? undefined : { width, minutes: Number(minutes), uses: options?.forAWhile?.uses ?? 1 }
          relay["approval.finish"] = store(yield* approve(browser, phone, id, grant))
        }
        run.agent[name] = answerOf(yield* Fiber.join(held))
        yield* frame(`${name}:${no ? "denied" : "approved"}`)
        return !no
      })

    yield* frame("start")
    // The key: the agent's scro request-key, then the person stores it on the vault page.
    yield* TestClock.adjust(30 * second)
    vault.notices = Option.some([keyRequest])
    run.notices.key = keyNoticeText(keyRequest)
    yield* frame("key:asked")
    yield* TestClock.adjust(40 * second)
    vault.notices = Option.some([])
    yield* frame("key:stored")

    yield* TestClock.adjust(45 * second)
    run.agent.secretKey = answerOf(yield* brokerCall(requests.secretKey))
    if (!(yield* beat("secret", requests.secret))) return run
    world.github = {
      ...world.github,
      commits: [{ repo, sha: feature }],
      comparisons: [{ repo, branch: "main", sha: feature, baseSha: mainBefore, status: "ahead", aheadBy: 1, behindBy: 0, commits: [{ sha: feature, headline: "Add AI summaries to release notes" }], paths: ["src/notes/summary.ts", "src/notes/summary.test.ts", "src/routes/releases.tsx"], submodules: [], complete: true }],
      checks: [{ repo, sha: feature, state: "success", counts: [{ state: "success", count: 4 }] }],
    }
    yield* TestClock.adjust(20 * second)
    if (!(yield* beat("push", requests.push))) return run

    // Release v1.4.0: the changelog, the tag, the release, then the production environment.
    yield* TestClock.adjust(90 * second)
    world.github = {
      ...world.github,
      commits: [{ repo, sha: feature }, { repo, sha: changelog }],
      refs: [{ repo, ref: "refs/heads/main", sha: feature }],
      comparisons: [{ repo, branch: "main", sha: changelog, baseSha: feature, status: "ahead", aheadBy: 1, behindBy: 0, commits: [{ sha: changelog, headline: "Changelog for v1.4.0" }], paths: ["CHANGELOG.md"], submodules: [], complete: true }],
      checks: [{ repo, sha: changelog, state: "success", counts: [{ state: "success", count: 4 }] }],
    }
    if (!(yield* beat("changelog", requests.changelog))) return run
    yield* TestClock.adjust(15 * second)
    world.github = {
      ...world.github,
      refs: [{ repo, ref: "refs/heads/main", sha: changelog }],
      comparisons: [{ repo, branch: "main", sha: changelog, baseSha: changelog, status: "identical", aheadBy: 0, behindBy: 0, commits: [], paths: [], submodules: [], complete: true }],
    }
    if (!(yield* beat("tag", requests.tag))) return run
    world.github = { ...world.github, refs: [...(world.github.refs ?? []), { repo, ref: "refs/tags/v1.4.0", sha: changelog }] }
    yield* TestClock.adjust(15 * second)
    run.agent.notes = answerOf(yield* brokerCall(requests.notes))
    if (!(yield* beat("release", requests.release))) return run
    yield* TestClock.adjust(60 * second)
    yield* beat("environment", requests.environment)
    return run
  }).pipe(Effect.provide(worldLayer(world)))
}

const DetailOptions = Schema.Struct({
  options: Schema.NullOr(
    Schema.Struct({
      forAWhile: Schema.NullOr(
        Schema.Struct({
          widths: Schema.Array(Schema.Struct({ key: Schema.String, letThrough: Schema.NullOr(Schema.Struct({ key: Schema.String })) })),
          durations: Schema.Array(Schema.Number),
          uses: Schema.Number,
        }),
      ),
    }),
  ),
})

const asked = (run: Run, name: string) => run.frames.some((f) => f.name === `${name}:asked`)

describe("the demo's story", () => {
  it.effect("asks for the secret, the push to main, the tag and the release; the grant lets the changelog through; the policy denies the production environment", () =>
    Effect.gen(function* () {
      reseed()
      const run = yield* play(mainRun)
      for (const name of ["secret", "push", "tag", "release"]) assert.isTrue(asked(run, name), `${name} asks`)
      const secretBegin = run.frames.find((f) => f.name === "secret:approved")?.relay["approval.begin once"]
      const { model } = Schema.decodeUnknownSync(Schema.Struct({ model: RenderModel }))(bodies[secretBegin?.[1] ?? ""])
      const intent = Result.getOrThrow(parseIntent(model.signed.change))
      const opaque = intent.facts.findIndex((fact) => fact.key === secretPayloadFactKey)
      assert.strictEqual(intent.facts[opaque]?.value, "Approving sends an encrypted value to GitHub. Its contents aren’t shown.")
      assert.isTrue(model.view[0]?.items.some((item) => item.ref === `/facts/${opaque}/value`))
      assert.isFalse(model.context.some((line) => line.label === "Not shown here"))
      assert.isFalse(asked(run, "changelog"), "the grant lets the changelog push through")
      assert.deepStrictEqual(run.agent.changelog, { decision: "allow" })
      assert.deepStrictEqual(run.agent.secretKey, { decision: "allow" })
      assert.deepStrictEqual(run.agent.notes, { decision: "allow" })
      assert.isFalse(asked(run, "environment"), "the policy denies it without asking")
      assert.deepStrictEqual(run.agent.environment, {
        decision: "deny",
        status: 403,
        message: "scro: denied repo.admin on acme/web environment production: the policy denies it",
      })
      assert.strictEqual(run.notices.key?.title, `laptop asks for ${withArticle("OpenAI")} key`)
    }),
  )

  it.effect("asks again for a push after an approval of that push only, and a deny reaches the agent", () =>
    Effect.gen(function* () {
      reseed()
      const once = yield* play({ secret: "approve", push: "once", changelog: "deny" })
      assert.isTrue(asked(once, "changelog"))
      assert.match(once.agent.changelog?.message ?? "", /^scro: the person denied/)
    }),
  )

  it.effect.skipIf(fixturePath === undefined)("writes the fixture of every run", () =>
    Effect.gen(function* () {
      const runs: Array<Run> = []
      for (const decisions of allRuns()) {
        reseed()
        runs.push(yield* play(decisions))
      }
      // Runs part only at a decision: an approval has one id in every run with the same decisions before it.
      const order = ["secret", "push", "changelog", "tag", "release"]
      const before = (run: Run, name: string) => JSON.stringify(order.slice(0, order.indexOf(name)).map((b) => run.decisions[b] ?? null))
      for (const run of runs) {
        for (const other of runs) {
          for (const [name, id] of Object.entries(run.approvals)) {
            const theirs = other.approvals[name]
            if (theirs !== undefined && before(run, name) === before(other, name)) assert.strictEqual(id, theirs, `${name} has one id in every run that reaches it the same way`)
          }
        }
      }
      if (fixturePath !== undefined) writeFileSync(fixturePath, `${JSON.stringify({ storyStart, keyRequest, mainRun, commits, runs, bodies })}\n`)
      assert.strictEqual(runs.length, allRuns().length)
    }),
    // Every run of the story, each through the real gate: longer than one test's default.
    60_000,
  )
})
