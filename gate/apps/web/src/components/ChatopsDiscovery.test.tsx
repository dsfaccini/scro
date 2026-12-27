import { defaultPolicy, discoverChatops } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { renderToStaticMarkup } from "react-dom/server"
import { ChatopsFindings } from "./ChatopsDiscovery"

describe("chatops discovery findings", () => {
  it("offers what the policy lacks, marks what it has, and says when it fails closed", () => {
    const findings = discoverChatops(
      "acme/web",
      [
        { path: ".github/workflows/a.yml", text: "on: { issue_comment: { types: [created] } }\njobs: { a: { if: \"contains(github.event.comment.body, '/deploy')\" } }" },
        { path: ".github/workflows/b.yml", text: "on: { issue_comment: { types: [created] } }\njobs: { b: { if: \"contains(github.event.comment.body, '/stage')\" } }" },
        { path: ".github/workflows/c.yml", text: "on: { issue_comment: { types: [created] } }\njobs: { c: { runs-on: x } }" },
      ],
    )
    const html = renderToStaticMarkup(<ChatopsFindings policy={defaultPolicy(["acme"])} findings={findings} onAdd={() => undefined} />)
    const items = html.split("<li").slice(1)
    assert.lengthOf(items, 3)
    assert.include(items[0], "Already in the policy.")
    assert.include(items[1], "<code>/stage</code>")
    assert.include(items[1], "Add to the draft")
    assert.include(items[2], "fails closed")
    assert.include(items[2], "job c runs on issue_comment created whatever the text")
    assert.include(items[2], "<code>comment.create</code>")
  })

  it("C187: offers a workflow's command again where the policy matches it only as a whole word", () => {
    const workflow = (command: string) => ({
      path: ".github/workflows/a.yml",
      text: `on: { issue_comment: { types: [created] } }\njobs: { a: { if: "contains(github.event.comment.body, '${command}')" } }`,
    })
    const acme = defaultPolicy(["acme"])
    const wordDeploy = { ...acme, chatops: acme.chatops.map((c) => (c.command === "/deploy" ? { ...c, match: "word" as const } : c)) }
    for (const [policy, command] of [[acme, "/gemini"], [wordDeploy, "/deploy"]] as const) {
      const html = renderToStaticMarkup(
        <ChatopsFindings policy={policy} findings={discoverChatops("acme/web", [workflow(command)])} onAdd={() => undefined} />,
      )
      assert.include(html, "Add to the draft", command)
      assert.notInclude(html, "Already in the policy.", command)
    }
  })

  it("C-chatops-word-repos: offers whole-word /deploy scope with default-branch warning when no workflow tests /deploy", () => {
    const acme = defaultPolicy(["acme"])
    const html = renderToStaticMarkup(
      <ChatopsFindings
        policy={acme}
        findings={[]}
        repo="acme/docs"
        onAdd={() => undefined}
        onScopeDeployWord={() => undefined}
      />,
    )
    assert.include(html, "No workflow on the default branch tests <code>/deploy</code>")
    assert.include(html, "Discovery reads the default branch only")
    assert.include(html, "PR branch workflow or an external GitHub App")
    assert.include(html, "Match /deploy as whole word")

    // Once scoped in policy, reports already scoped rather than offering again.
    const scoped = {
      ...acme,
      chatops: acme.chatops.map((c) => (c.command === "/deploy" ? { ...c, wordRepos: ["acme/docs"] } : c)),
    }
    const alreadyHtml = renderToStaticMarkup(
      <ChatopsFindings
        policy={scoped}
        findings={[]}
        repo="acme/docs"
        onAdd={() => undefined}
        onScopeDeployWord={() => undefined}
      />,
    )
    assert.include(alreadyHtml, "already matches as a whole word only in <code>acme/docs</code>")
    assert.notInclude(alreadyHtml, "Match /deploy as whole word")

    // When a workflow tests /deploy in a scoped repo, hides the scope offer and offers tightening back.
    const deployWorkflow = discoverChatops("acme/docs", [
      {
        path: ".github/workflows/deploy.yml",
        text: "on: { issue_comment: { types: [created] } }\njobs: { a: { if: \"contains(github.event.comment.body, '/deploy')\" } }",
      },
    ])
    const tightenHtml = renderToStaticMarkup(
      <ChatopsFindings
        policy={scoped}
        findings={deployWorkflow}
        repo="acme/docs"
        onAdd={() => undefined}
        onScopeDeployWord={() => undefined}
      />,
    )
    assert.notInclude(tightenHtml, "Match /deploy as whole word")
    assert.include(tightenHtml, "Add to the draft")
    assert.notInclude(tightenHtml, "Already in the policy.")

    // When a workflow fails closed on comment text, does not offer scoping /deploy.
    const anyTextWorkflow = discoverChatops("acme/docs", [
      {
        path: ".github/workflows/any.yml",
        text: "on: { issue_comment: { types: [created] } }\njobs: { a: { runs-on: ubuntu-latest } }",
      },
    ])
    const blockedHtml = renderToStaticMarkup(
      <ChatopsFindings
        policy={acme}
        findings={anyTextWorkflow}
        repo="acme/docs"
        onAdd={() => undefined}
        onScopeDeployWord={() => undefined}
      />,
    )
    assert.notInclude(blockedHtml, "Match /deploy as whole word")
  })
})
