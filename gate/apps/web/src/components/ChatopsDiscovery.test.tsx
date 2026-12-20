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
})
