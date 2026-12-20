// Chatops discovery (spar-07 H5) through the read-through fetch: a fake GitHub
// serves a workflow file, the person adds what scro found to the policy and
// signs it, and the comment that starts the workflow then asks.
import { applyEdits, defaultPolicy, type Policy } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Result } from "effect"
import { type FakeReply, fakeBroker, type GithubCall } from "../../../test/fake-broker"
import {
  type AgentRequest,
  brokerCall,
  decode,
  denyReason,
  pendingApprovals,
  runOutHold,
  setUpPhone,
  signPolicy,
  TestWorld,
  worldLayer,
} from "../../../test/harness"
import { ChatopsDiscovery } from "../../lib/api"
import { discoverChatopsHandler } from "./discover"

const directory = "/repos/octo/app/contents/.github/workflows"
const preview = `
on:
  issue_comment:
    types: [created]
jobs:
  deploy:
    if: contains(github.event.comment.body, '/preview-deploy')
    runs-on: ubuntu-latest
    steps:
      - run: ./deploy.sh
        env: { TOKEN: "\${{ secrets.DEPLOY_TOKEN }}" }
`

/** GitHub's contents answer for one file: base64 in 60-character lines, as GitHub sends it. */
const contents = (path: string, text: string) => ({
  path,
  type: "file",
  encoding: "base64",
  content: (Buffer.from(text).toString("base64").match(/.{1,60}/g) ?? []).join("\n"),
})

const github =
  (files: Readonly<Record<string, FakeReply>>) =>
  (call: GithubCall): FakeReply =>
    files[call.operation.replace(/^GET /, "")] ?? { json: { message: "Not Found" }, status: 404 }

const comment = (body: string): AgentRequest => ({
  method: "POST",
  url: "https://api.github.com/repos/octo/app/issues/3/comments",
  body: JSON.stringify({ body }),
})

const discover = (browser: Parameters<typeof signPolicy>[0], repo: string) =>
  browser.post(discoverChatopsHandler, "/api/policy/discover", { repo })

describe("chatops discovery from workflow files", () => {
  it.effect("the discovered command makes the matching comment ask once the person signs it", () =>
    Effect.gen(function* () {
      const { broker, url } = yield* fakeBroker(
        github({
          [directory]: {
            json: [
              { name: "preview.yml", path: ".github/workflows/preview.yml", type: "file", size: preview.length },
              { name: "README.md", path: ".github/workflows/README.md", type: "file", size: 10 },
              { name: "old", path: ".github/workflows/old", type: "dir", size: 0 },
            ],
          },
          [`${directory}/preview.yml`]: { json: contents(".github/workflows/preview.yml", preview) },
        }),
      )
      yield* Effect.gen(function* () {
        const { browser, phone } = yield* setUpPhone
        const first: Policy = defaultPolicy(["octo"])
        assert.strictEqual((yield* signPolicy(browser, phone, { base: null, policy: first, confirmLoosening: true })).status, 200)
        assert.strictEqual((yield* brokerCall(comment("/preview-deploy please"))).decision, "allow")

        const found = yield* discover(browser, "Octo/App").pipe(Effect.flatMap(decode(ChatopsDiscovery)))
        assert.deepStrictEqual(found.findings, [
          {
            _tag: "Commands",
            workflow: ".github/workflows/preview.yml",
            event: "issue_comment",
            commands: ["/preview-deploy"],
            edits: [{ _tag: "AddChatopsCommand", chatops: { command: "/preview-deploy", action: "bot.invoke" } }],
          },
        ])
        assert.deepStrictEqual(
          broker.forwarded.map((c) => c.operation),
          [`GET ${directory}`, `GET ${directory}/preview.yml`],
        )
        assert.deepStrictEqual(broker.refused, [])

        const accepted = Result.getOrThrow(applyEdits(first, found.findings.flatMap((f) => f.edits)))
        assert.strictEqual((yield* signPolicy(browser, phone, { base: 1, policy: accepted })).status, 200)

        assert.strictEqual((yield* brokerCall(comment("Looks good to me"))).decision, "allow")
        const held = yield* Effect.forkChild(brokerCall(comment("/preview-deploy please")))
        assert.lengthOf(yield* pendingApprovals(browser), 1)
        yield* runOutHold()
        assert.match(denyReason(yield* Fiber.join(held)), /approv/i)
      }).pipe(Effect.provide(worldLayer(new TestWorld("signed"), url)))
    }),
  )

  it.effect("a repo without workflows has no findings; a file it cannot read fails closed", () =>
    Effect.gen(function* () {
      const { url } = yield* fakeBroker(
        github({
          "/repos/octo/many/contents/.github/workflows": {
            json: [
              { name: "a.yml", path: ".github/workflows/a.yml", type: "file", size: 20 },
              { name: "b.yaml", path: ".github/workflows/b.yaml", type: "file", size: 20 },
            ],
          },
          "/repos/octo/many/contents/.github/workflows/a.yml": { brokerStatus: 429, error: "fetch GET budget exhausted" },
          "/repos/octo/many/contents/.github/workflows/b.yaml": {
            json: { path: ".github/workflows/b.yaml", type: "file", encoding: "base64", content: Buffer.from([0xff, 0xfe]).toString("base64") },
          },
        }),
      )
      yield* Effect.gen(function* () {
        const { browser } = yield* setUpPhone
        const none = yield* discover(browser, "octo/empty").pipe(Effect.flatMap(decode(ChatopsDiscovery)))
        assert.deepStrictEqual(none.findings, [])
        const many = yield* discover(browser, "octo/many").pipe(Effect.flatMap(decode(ChatopsDiscovery)))
        assert.deepStrictEqual(
          many.findings.map((f) => [f._tag, f.workflow, f.event]),
          [
            ["AnyText", ".github/workflows/a.yml", "*"],
            ["AnyText", ".github/workflows/b.yaml", "*"],
          ],
        )
        assert.strictEqual((yield* discover(browser, "not a repo")).status, 400)
      }).pipe(Effect.provide(worldLayer(new TestWorld("signed"), url)))
    }),
  )
})
