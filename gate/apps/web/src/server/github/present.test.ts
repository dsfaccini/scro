import { assert, describe, it } from "@effect/vitest"
import { canonicalJson, decodeRenderModel, renderBounds } from "@scro/core"
import { buildIntent, type ClassifiedAction, operationFact } from "@scro/core/github"
import { Result } from "effect"
import { githubPresenter } from "./present"

const repo = "https://api.github.com/repos/octo/hello"

const intentOf = (method: string, url: string, action: ClassifiedAction, operations: ReadonlyArray<string>) =>
  buildIntent({
    agentId: "laptop-claude",
    request: { method, url, sentUrl: url, bodyHmac: "1".repeat(64), bodyTruncated: false },
    decision: { mode: "ask", actions: [{ action, mode: "ask", because: { _tag: "NoRule" } }] },
    facts: operationFact(operations),
    agentText: [],
    credential: { id: "github-main" },
  })

const secret: ClassifiedAction = { action: "secret.write", targets: { repo: "octo/hello", secret: "API_KEY" }, unresolved: [] }

describe("the GitHub approval's first section", () => {
  it("says whether a secret.write deletes or sets the secret, beside the method and the GitHub operation", () => {
    const [deleted] = githubPresenter.approval(intentOf("DELETE", `${repo}/actions/secrets/API_KEY`, secret, ["actions/delete-repo-secret"]))
    const [set] = githubPresenter.approval(intentOf("PUT", `${repo}/actions/secrets/API_KEY`, secret, ["actions/create-or-update-repo-secret"]))
    assert.strictEqual(deleted?.title, "Delete an Actions repository secret")
    assert.strictEqual(set?.title, "Create or update an Actions repository secret")
    assert.deepStrictEqual(
      deleted?.items.map((i) => [i.label, i.ref]),
      [
        ["Action", "/actions/0/action"],
        ["Method", "/request/method"],
        ["GitHub operation", "/facts/0/value"],
        ["Mode", "/actions/0/mode"],
        ["Repository", "/actions/0/targets/repo"],
        ["Secret", "/actions/0/targets/secret"],
      ],
    )
  })

  it("keeps the operation fact out of what scro looked up, and a git push titled by its action", () => {
    const sections = githubPresenter.approval(intentOf("DELETE", `${repo}/actions/secrets/API_KEY`, secret, ["actions/delete-repo-secret"]))
    assert.isFalse(sections.some((s) => s.title === "GitHub lookups" || s.title === "From the request"))
    const push: ClassifiedAction = { action: "git.push", targets: { repo: "octo/hello", branch: "fix" }, unresolved: [] }
    const [pushed] = githubPresenter.approval(intentOf("POST", "https://github.com/octo/hello.git/git-receive-pack", push, []))
    assert.strictEqual(pushed?.title, "Create or move a branch")
  })

  it("produces a strict RenderModel with zero loophole facts on a single-request approval", () => {
    const intent = intentOf("DELETE", `${repo}/actions/secrets/API_KEY`, secret, ["actions/delete-repo-secret"])
    const view = githubPresenter.approval(intent)
    const canonical = Result.getOrThrow(canonicalJson(intent))
    const decoded = Result.getOrThrow(decodeRenderModel({
      v: 1,
      gate: "github",
      ceremony: "approval",
      request_id: "req_AbCdEfGhIjKlMnOpQrStUv",
      signed: { change: canonical, nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
      view,
      context: [],
      grant: null,
    }))
    assert.isFalse(intent.facts.some((f) => f.key.startsWith("loophole:")))
    for (const line of decoded.context) {
      assert.include(["info", "warning", "danger"], line.tone)
      assert.isAtMost(line.text.length, renderBounds.text)
    }
  })

  it("labels request facts separately from facts checked on GitHub", () => {
    const intent = intentOf("PUT", `${repo}/pulls/12/merge`, { action: "pr.merge", targets: { repo: "octo/hello", pr: 12 }, unresolved: [] }, ["pulls/merge"])
    const sections = githubPresenter.approval({
      ...intent,
      facts: [
        ...intent.facts,
        { key: "pr:octo/hello#12:head", label: "Head commit", value: "a".repeat(40), code: true },
        { key: "deployment:ref", label: "Requested ref", value: "main", code: true },
      ],
    })
    assert.deepStrictEqual(sections.find((section) => section.title === "GitHub lookups")?.items.map((item) => item.ref), ["/facts/1/value"])
    assert.deepStrictEqual(sections.find((section) => section.title === "From the request")?.items.map((item) => item.ref), ["/facts/2/value"])
  })

  it("attributes a release's assets to GitHub only when GitHub returned them", () => {
    const publish: ClassifiedAction = { action: "release.publish", targets: { repo: "octo/hello", tag: "v1" }, unresolved: [] }
    const intent = intentOf("PATCH", `${repo}/releases/5`, publish, ["repos/update-release"])
    const sections = githubPresenter.approval({
      ...intent,
      facts: [
        ...intent.facts,
        { key: "release:octo/hello:v1:assets-now", label: "Release v1: assets", value: "app.tar.gz: 3 bytes", code: true },
        { key: "release:octo/hello:v2:assets", label: "Release v2: assets", value: "none: a new release", code: false },
      ],
    })
    assert.deepStrictEqual(sections.find((section) => section.title === "GitHub lookups")?.items.map((item) => item.label), ["Release v1: assets"])
    assert.deepStrictEqual(sections.find((section) => section.title === "Other facts")?.items.map((item) => item.label), ["Release v2: assets"])
  })

  it("attributes signed text by its key and leaves older release notes with an ambiguous source", () => {
    const intent = intentOf("POST", `${repo}/deployments`, { action: "deployment.create", targets: { repo: "octo/hello" }, unresolved: [] }, ["repos/create-deployment"])
    const sections = githubPresenter.approval({
      ...intent,
      agentText: [
        { key: "deployment:2:description", label: "Deployment description", text: "Supplied text" },
        { key: "pr:octo/hello#12:title", label: "PR #12 title", text: "Fetched text" },
        { key: "release:octo/hello:v1:notes", label: "Release notes", text: "Stored text" },
      ],
    })
    assert.deepStrictEqual(sections.slice(1, 4).map((section) => [section.title, section.items.map((item) => [item.ref, item.style])]), [
      ["GitHub lookups", [["/agentText/1/text", "agent"]]],
      ["From the request", [["/agentText/0/text", "agent"]]],
      ["Other facts", [["/agentText/2/text", "agent"]]],
    ])
  })

  it("shows comment.delete kind, author and vaulted account on the approval view and separates looked-up author from request facts", () => {
    const intent = intentOf(
      "POST",
      "https://api.github.com/graphql",
      {
        action: "comment.delete",
        targets: { repo: "octo/hello", pr: 12, kind: "minimize", author: "alice", viewer: "octocat" },
        unresolved: [],
      },
      ["minimizeComment"],
    )
    const sections = githubPresenter.approval({
      ...intent,
      facts: [
        ...intent.facts,
        { key: "comment-delete:kind", label: "Comment action", value: "minimize (reversible)", code: false },
        { key: "comment-delete:author", label: "Comment author", value: "alice", code: true },
        { key: "comment-delete:classifier", label: "Minimize reason", value: "outdated", code: true },
      ],
    })
    assert.deepStrictEqual(
      sections[0]?.items.map((i) => [i.label, i.ref]),
      [
        ["Action", "/actions/0/action"],
        ["Method", "/request/method"],
        ["GitHub operation", "/facts/0/value"],
        ["Mode", "/actions/0/mode"],
        ["Repository", "/actions/0/targets/repo"],
        ["Pull request", "/actions/0/targets/pr"],
        ["Author", "/actions/0/targets/author"],
        ["Vaulted account", "/actions/0/targets/viewer"],
        ["Delete or minimize", "/actions/0/targets/kind"],
      ],
    )
    assert.deepStrictEqual(
      sections.find((s) => s.title === "GitHub lookups")?.items.map((i) => [i.label, i.ref]),
      [["Comment author", "/facts/2/value"]],
    )
    assert.deepStrictEqual(
      sections.find((s) => s.title === "From the request")?.items.map((i) => [i.label, i.ref]),
      [
        ["Comment action", "/facts/1/value"],
        ["Minimize reason", "/facts/3/value"],
      ],
    )
  })
})
