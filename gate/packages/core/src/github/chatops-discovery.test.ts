import { assert, describe, it } from "@effect/vitest"
import { canScopeChatopsWord, type ChatopsFinding, discoverChatops } from "./chatops-discovery"

const repo = "octo/app"
const find = (text: string) => discoverChatops(repo, [{ path: ".github/workflows/w.yml", text }])
const summary = (findings: ReadonlyArray<ChatopsFinding>) =>
  findings.map((f) =>
    f._tag === "Commands"
      ? `${f.event} commands ${f.commands.join(" ")}`
      : f._tag === "Labels"
        ? `${f.event} labels ${f.labels.join(" ")}`
        : `${f.event} any ${f.actions.join(" ")}`,
  )

describe("chatops discovery", () => {
  it("finds the command a comment-triggered job tests, as a bot.invoke chatops command", () => {
    const findings = find(`
on:
  issue_comment:
    types: [created]
jobs:
  preview:
    if: \${{ contains(github.event.comment.body, '/preview') }}
    runs-on: ubuntu-latest
    steps: [{ run: ./deploy-preview.sh }]
`)
    assert.deepStrictEqual(summary(findings), ["issue_comment commands /preview"])
    assert.deepStrictEqual(findings[0]?.edits, [
      { _tag: "AddChatopsCommand", chatops: { command: "/preview", action: "bot.invoke" } },
    ])
  })

  it("reads claude-code-action's example workflow per trigger, and fails closed on its title test", () => {
    const findings = find(`
on:
  issue_comment: { types: [created] }
  pull_request_review_comment: { types: [created] }
  issues: { types: [opened, assigned] }
  pull_request_review: { types: [submitted] }
jobs:
  claude:
    if: |
      (github.event_name == 'issue_comment' && contains(github.event.comment.body, '@claude')) ||
      (github.event_name == 'pull_request_review_comment' && contains(github.event.comment.body, '@claude')) ||
      (github.event_name == 'pull_request_review' && contains(github.event.review.body, '@claude')) ||
      (github.event_name == 'issues' && (contains(github.event.issue.body, '@claude') || contains(github.event.issue.title, '@claude')))
    runs-on: ubuntu-latest
`)
    assert.deepStrictEqual(summary(findings), [
      "issue_comment commands @claude",
      "pull_request_review_comment commands @claude",
      "issues any issue.create issue.edit",
      "pull_request_review commands @claude",
    ])
  })

  it("finds the label a labeled trigger tests, as a gate label", () => {
    const findings = find(`
on:
  pull_request_target:
    types: [labeled]
jobs:
  deploy:
    if: github.event.label.name == 'deploy-preview' || github.event.label.name == 'Run CI'
`)
    assert.deepStrictEqual(summary(findings), ["pull_request_target labels deploy-preview Run CI"])
    assert.deepStrictEqual(findings[0]?.edits, [
      { _tag: "AddGateLabel", label: "deploy-preview" },
      { _tag: "AddGateLabel", label: "Run CI" },
    ])
  })

  it("fails closed on an if: that does not test the text, with ask rules on the repo", () => {
    const findings = find(`
on: { issue_comment: { types: [created, edited] } }
jobs:
  bot:
    if: github.actor == 'ada' && github.event.issue.pull_request
`)
    assert.deepStrictEqual(summary(findings), ["issue_comment any comment.create comment.edit"])
    assert.deepStrictEqual(findings[0]?.edits, [
      { _tag: "AddRule", rule: { action: "comment.create", repo, mode: "ask" } },
      { _tag: "AddRule", rule: { action: "comment.edit", repo, mode: "ask" } },
    ])
  })

  it("fails closed on a job with no if:, a negated test and an if: that does not parse", () => {
    const on = "on: { issue_comment: { types: [created] } }"
    for (const job of ["{ runs-on: x }", "{ if: \"!contains(github.event.comment.body, '/skip')\" }", "{ if: \"contains(github.event.comment.body, '/x'\" }"]) {
      assert.deepStrictEqual(summary(find(`${on}\njobs: { a: ${job} }`)), ["issue_comment any comment.create"], job)
    }
  })

  it("fails closed on a file it cannot parse, and on one it could not fetch", () => {
    const findings = discoverChatops(repo, [{ path: ".github/workflows/bad.yml", text: "on: [issue_comment\njobs: {" }], [
      ".github/workflows/big.yml",
    ])
    assert.deepStrictEqual(
      findings.map((f) => [f._tag, f.workflow, f.event]),
      [
        ["AnyText", ".github/workflows/bad.yml", "*"],
        ["AnyText", ".github/workflows/big.yml", "*"],
      ],
    )
    const [first] = findings
    assert.isTrue(first?._tag === "AnyText" && first.actions.includes("comment.create") && first.actions.includes("label.add"))
  })

  it("follows needs: a job behind a gated job runs only when that one does, unless always() says otherwise", () => {
    const gated = (deployIf: string) =>
      summary(
        find(`
on: { issue_comment: { types: [created] } }
jobs:
  gate: { if: "startsWith(github.event.comment.body, '/ship ')" }
  deploy: { needs: gate${deployIf} }
`),
      )
    assert.deepStrictEqual(gated(""), ["issue_comment commands /ship"])
    assert.deepStrictEqual(gated(", if: always()"), ["issue_comment any comment.create"])
  })

  it("reads fromJSON lists, the string form of on: and an equality test", () => {
    assert.deepStrictEqual(
      summary(
        find(`
on: issue_comment
jobs:
  a: { if: "contains(fromJSON('[\\"/retest\\", \\"/rebuild\\"]'), github.event.comment.body)" }
  b: { if: "github.event.action == 'created' && github.event.comment.body == '/merge'" }
`),
      ),
      ["issue_comment commands /retest /rebuild /merge", "issue_comment any comment.delete"],
    )
  })

  it("finds nothing in ordinary CI", () => {
    assert.deepStrictEqual(
      find(`
on:
  push: { branches: [main] }
  pull_request:
jobs:
  test: { runs-on: ubuntu-latest }
`),
      [],
    )
  })

  it("C-chatops-word-repos: canScopeChatopsWord allows scoping only when no default-branch workflow tests /deploy or fails closed on text", () => {
    assert.isTrue(canScopeChatopsWord([]))
    assert.isTrue(
      canScopeChatopsWord(
        find(`
on: issue_comment
jobs:
  bot: { if: "contains(github.event.comment.body, '@claude')" }
`),
      ),
    )
    assert.isTrue(
      canScopeChatopsWord(
        find(`
on:
  pull_request:
    types: [labeled]
jobs:
  gate: { if: "github.event.label.name == 'safe-to-test'" }
`),
      ),
    )
    assert.isFalse(
      canScopeChatopsWord(
        find(`
on: { issue_comment: { types: [created] } }
jobs:
  ship: { if: "contains(github.event.comment.body, '/deploy')" }
`),
      ),
    )
    assert.isFalse(
      canScopeChatopsWord(
        find(`
on: { issue_comment: { types: [created] } }
jobs:
  ship: { if: "contains(github.event.comment.body, 'deploy')" }
`),
      ),
    )
    assert.isFalse(
      canScopeChatopsWord(
        find(`
on: { issue_comment: { types: [created] } }
jobs:
  ship: { if: "contains(github.event.comment.body, '/deploy-prod')" }
`),
      ),
    )
    assert.isFalse(
      canScopeChatopsWord(
        find(`
on: { issue_comment: { types: [created] } }
jobs:
  ship: { if: "startsWith(github.event.comment.body, '/deploy staging')" }
`),
      ),
    )
    assert.isFalse(
      canScopeChatopsWord(
        find(`
on: { issue_comment: { types: [created] } }
jobs:
  any: { runs-on: ubuntu-latest }
`),
      ),
    )
    assert.isFalse(canScopeChatopsWord(discoverChatops(repo, [], [".github/workflows/unfetched.yml"])))
  })
})
