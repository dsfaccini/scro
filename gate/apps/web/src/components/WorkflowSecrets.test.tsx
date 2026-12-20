import { assert, describe, it } from "@effect/vitest"
import { renderToStaticMarkup } from "react-dom/server"
import { WorkflowSecrets } from "./WorkflowSecrets"

const html = (subjects: Parameters<typeof WorkflowSecrets>[0]["scan"]["subjects"]) =>
  renderToStaticMarkup(
    <WorkflowSecrets scan={{ scannedAt: subjects.length === 0 ? null : 1, running: false, subjects }} busy={false} onScan={() => {}} />,
  )

describe("spar-07 H9: the activity page's workflow secrets", () => {
  it("lists each unguarded job with its secrets and the fix, and what scro could not read", () => {
    const page = html([
      {
        subject: "octo/hello",
        scannedAt: 1,
        failure: null,
        findings: [
          { _tag: "Unguarded", workflow: ".github/workflows/ci.yml", job: "test", events: ["push"], secrets: ["NPM_TOKEN", "inherit"] },
          { _tag: "Unread", workflow: ".github/workflows/big.yml", reason: "scro could not fetch the file" },
        ],
      },
      { subject: "acme", scannedAt: 1, failure: "scro could not list the owner's repos through the proxy process", findings: [] },
    ])
    assert.include(page, "1 job hands secrets to any branch push")
    assert.include(page, "job <code>test</code>")
    assert.include(page, "<code>NPM_TOKEN</code>")
    assert.include(page, "every secret (<code>secrets: inherit</code>)")
    assert.include(page, "move each secret into an environment with required reviewers")
    assert.include(page, "<code>octo/hello .github/workflows/big.yml</code>: scro could not fetch the file")
    assert.include(page, "<code>acme</code>: scro could not list the owner")
  })

  it("says when no scan has run", () => {
    assert.include(html([]), "No scan has run yet.")
  })
})
