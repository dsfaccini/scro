// spar-07 H9 (docs/reviews/spar-07-system.md): the weekly read of the listed owners' workflow files.
import { assert, describe, it } from "@effect/vitest"
import { defaultPolicy, type SecretFinding } from "@scro/core/github"
import { Duration, Effect } from "effect"
import { TestClock } from "effect/testing"
import { decode, newAuthenticator, ntfyUrl, setUp, TestBrowser, TestWorld, worldLayer } from "../../../test/harness"
import { WorkflowScanReply, WorkflowScanStarted } from "../../lib/activity-api"
import { fetchSpacingMillis, getWorkflowScan, scanIntervalMillis, startWorkflowScan, WorkflowScan } from "./workflow-scan"

const ci = `on: [push, pull_request]
jobs:
  test:
    steps:
      - run: npm publish
        env:
          NPM_TOKEN: \${{ secrets.NPM_TOKEN }}
  deploy:
    environment: production
    steps:
      - run: ./deploy \${{ secrets.DEPLOY_KEY }}
`

/** `octo` lists two repos the token can push to; `acme`'s repos cannot be listed. */
const world = () => {
  const w = new TestWorld(defaultPolicy(["octo", "acme"]))
  w.github = {
    ...w.github,
    defaultBranches: [
      { repo: "octo/hello", branch: "main" },
      { repo: "octo/web", branch: "main" },
    ],
    ownerRepos: [{ owner: "octo", repos: ["octo/hello", "octo/web"] }],
    workflowFiles: [
      { repo: "octo/hello", path: ".github/workflows/ci.yml", text: ci },
      { repo: "octo/hello", path: ".github/workflows/lint.yml", text: "on: push\njobs:\n  lint:\n    steps:\n      - run: lint\n" },
      { repo: "octo/web", path: ".github/workflows/ci.yml", text: ci },
    ],
  }
  return w
}

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  assert.strictEqual((yield* setUp(browser, newAuthenticator())).status, 200)
  return browser
})

const report = (browser: TestBrowser) =>
  browser.get(getWorkflowScan, "/api/workflow-scan").pipe(Effect.flatMap(decode(WorkflowScanReply)))

const unguarded: SecretFinding = { _tag: "Unguarded", workflow: ".github/workflows/ci.yml", job: "test", events: ["push", "pull_request"], secrets: ["NPM_TOKEN"] }

describe("spar-07 H9: the workflow scan", () => {
  it.effect("needs a session", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      assert.strictEqual((yield* browser.get(getWorkflowScan, "/api/workflow-scan")).status, 401)
      assert.strictEqual((yield* browser.post(startWorkflowScan, "/api/workflow-scan", {})).status, 401)
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("lists each repo's unguarded secrets and the owner it could not list, spacing its fetches", () =>
    Effect.gen(function* () {
      const browser = yield* signedIn
      assert.deepStrictEqual(yield* report(browser), { scannedAt: null, running: false, subjects: [] })
      const started = yield* browser.post(startWorkflowScan, "/api/workflow-scan", {}).pipe(Effect.flatMap(decode(WorkflowScanStarted)))
      assert.isTrue(started.started)
      yield* TestClock.adjust(Duration.millis(1))
      // octo/hello took three fetches: the directory and two files. octo/web waits for them.
      const first = yield* report(browser)
      assert.isTrue(first.running)
      assert.deepStrictEqual(first.subjects.map((s) => s.subject), ["octo/hello"])
      const again = yield* browser.post(startWorkflowScan, "/api/workflow-scan", {}).pipe(Effect.flatMap(decode(WorkflowScanStarted)))
      assert.isFalse(again.started)
      yield* TestClock.adjust(Duration.millis(3 * fetchSpacingMillis))
      yield* TestClock.adjust(Duration.millis(2 * fetchSpacingMillis))
      const done = yield* report(browser)
      assert.isFalse(done.running)
      assert.deepStrictEqual(
        [...done.subjects].sort((a, b) => a.subject.localeCompare(b.subject)).map((s) => [s.subject, s.findings, s.failure]),
        [
          ["acme", [], "scro could not list the owner's repos through the proxy process"],
          ["octo/hello", [unguarded], null],
          ["octo/web", [unguarded], null],
        ],
      )
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("is due before the first scan and a week after it, and drops repos the owners no longer list", () => {
    const w = world()
    return Effect.gen(function* () {
      const scans = yield* WorkflowScan
      assert.isTrue(yield* scans.due)
      yield* Effect.forkChild(scans.run)
      yield* TestClock.adjust(Duration.minutes(1))
      assert.isFalse(yield* scans.due)
      yield* TestClock.adjust(Duration.millis(scanIntervalMillis))
      assert.isTrue(yield* scans.due)
      w.github = { ...w.github, ownerRepos: [{ owner: "octo", repos: ["octo/web"] }] }
      yield* Effect.forkChild(scans.run)
      yield* TestClock.adjust(Duration.minutes(1))
      assert.deepStrictEqual(
        (yield* scans.report).subjects.map((s) => s.subject).sort(),
        ["acme", "octo/web"],
      )
    }).pipe(Effect.provide(worldLayer(w)))
  })

  it.effect("C232: a scan that finds a job the repo's last scan did not notifies once, with the first and how many more", () => {
    const w = world()
    const scanned = (notices: number) =>
      Effect.gen(function* () {
        yield* Effect.forkChild((yield* WorkflowScan).run)
        yield* TestClock.adjust(Duration.minutes(1))
        return w.sent.filter((r) => r.url === ntfyUrl).slice(notices)
      })
    return Effect.gen(function* () {
      const first = yield* scanned(0)
      assert.deepStrictEqual(
        first.map((r) => [r.headers["title"], r.headers["click"], r.body]),
        [["scro: workflows hand secrets to any branch push", "http://localhost:3000/history?section=scan", "octo/hello: job test in .github/workflows/ci.yml, and 1 more"]],
      )
      // Nothing new: no notice.
      yield* TestClock.adjust(Duration.millis(scanIntervalMillis))
      assert.deepStrictEqual(yield* scanned(1), [])
      // A new job in one repo: a notice for it alone.
      w.github = {
        ...w.github,
        workflowFiles: [
          ...(w.github.workflowFiles ?? []),
          { repo: "octo/web", path: ".github/workflows/ship.yml", text: "on: push\njobs:\n  ship:\n    steps:\n      - run: ship ${{ secrets.SHIP_KEY }}\n" },
        ],
      }
      yield* TestClock.adjust(Duration.millis(scanIntervalMillis))
      assert.deepStrictEqual(
        (yield* scanned(1)).map((r) => [r.headers["title"], r.body]),
        [["scro: a workflow hands secrets to any branch push", "octo/web: job ship in .github/workflows/ship.yml"]],
      )
    }).pipe(Effect.provide(worldLayer(w)))
  })
})
