import { buildIntent, defaultPolicy, evaluate, type Intent, type IntentAction } from "@scro/core/github"
import { readFileSync } from "node:fs"
import { ViewSection } from "@scro/core"
import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createMemoryHistory, createRouter, RouterContextProvider } from "@tanstack/react-router"
import { renderToStaticMarkup } from "react-dom/server"
import { routeTree } from "../routeTree.gen"
import type { ApprovalDetail, ApprovalOptions } from "../lib/approval-api"
import { reads } from "../lib/reads"
import { AfterDecisionSetting } from "./AfterDecisionSetting"
import { AgentText } from "./AgentText"
import { AgentBlockNotice, BlockMachineLink, StopEveryAgent } from "./AgentBlock"
import { ApprovalDecision, endsAbout, typedMinutes, widthWords } from "./ApprovalDecision"
import { durationsUnder } from "../server/approvals/gate-options"
import { ApprovalDecided, ApprovalDeciding, askContextLine } from "./ApprovalView"
import { DecidedLine } from "./DecidedLine"
import { AGENT_SECTION_HINT, GateApprovalDeciding } from "./GateApprovalView"
import { approvalFacts, FirstTime, IntentActions, IntentAgentText, IntentChanges, IntentFactDetails, IntentFacts, IntentTitles, SameAddressNotice, UnshownNotice } from "./IntentView"
import { pickOnce } from "../ui-flows/approval"

const sha = "a".repeat(40)

const intent = buildIntent({
  agentId: "laptop",
  request: {
    method: "PUT",
    url: "https://api.github.com/repos/octo/hello/pulls/12/merge",
    sentUrl: "https://api.github.com/repos/octo/hello/pulls/12/merge",
    bodyHmac: "0".repeat(64),
    bodyTruncated: false,
  },
  decision: evaluate(defaultPolicy(["octo"]), {
    agentId: "laptop",
    actions: [
      { action: "pr.merge", targets: { repo: "octo/hello", pr: 12, base: "main‮", headSha: sha }, unresolved: [] },
    ],
  }),
  facts: [{ key: "pr:octo/hello#12:head", label: "PR #12 head commit", value: sha, code: true }],
  agentText: [{ key: "pr:octo/hello#12:title", label: "PR #12 title", text: "Fix​ typo" }],
  credential: { id: "github-octo", owner: "octo" },
})

const noop = () => undefined
const testRouter = createRouter({ routeTree, history: createMemoryHistory({ initialEntries: ["/"] }) })

describe("approval page components", () => {
  it("show the classified action and its targets, revealing invisible characters", () => {
    const html = renderToStaticMarkup(<IntentActions intent={intent} />)
    assert.match(html, /<span class="badge badge-mode badge-ask"><svg[^]*?<\/svg>ask<\/span> <strong class="mono">pr\.merge<\/strong>/)
    assert.include(html, "<code>octo/hello</code>")
    assert.include(html, "<code>main⟨U+202E⟩</code>")
    assert.notInclude(html, "typo")
  })

  it("show the GitHub token the request goes out with", () => {
    const html = renderToStaticMarkup(<IntentActions intent={intent} />)
    assert.include(
      html,
      `<p class="intent-credential">Goes out with the GitHub token <code>github-octo</code>, which covers <code>octo</code>.</p>`,
    )
    const unmapped = renderToStaticMarkup(<IntentActions intent={{ ...intent, credential: { id: "github-main" } }} />)
    assert.include(unmapped, "<code>github-main</code>, which the policy maps to no owner.")
    const { credential: _, ...rest } = intent
    const request = { method: intent.request.method, url: intent.request.url, bodySha256: "0".repeat(64), bodyTruncated: false }
    assert.notInclude(renderToStaticMarkup(<IntentActions intent={{ ...rest, request, version: 1 }} />), "GitHub token")
  })

  it("persona-02 §3: warn in amber with role=alert only on strong evidence of the agent's own machine, else say so quietly", () => {
    const notice = (match: "no" | "network" | "host", desktop: boolean) =>
      renderToStaticMarkup(<SameAddressNotice match={match} desktop={desktop} />)
    for (const html of [notice("host", false), notice("host", true)]) {
      assert.include(html, "Approving from agent&#x27;s machine — only if this is your own machine.")
      assert.include(html, `role="alert"`)
      assert.include(html, "not an agent factory")
      assert.notInclude(html, "Approve from another device")
    }
    const desktopNet = notice("network", true)
    assert.include(desktopNet, "Same network as agent — only if you started this prompt.")
    assert.include(desktopNet, `role="alert"`)
    assert.include(desktopNet, "not an agent factory")
    assert.notInclude(desktopNet, "Approve from another device")
    const quiet = notice("network", false)
    assert.include(quiet, "Same public network as agent — only if you started this prompt.")
    assert.notInclude(quiet, "role=")
    assert.include(quiet, "as it does when this phone and the agent&#x27;s machine share a home network")
    assert.include(quiet, "not an agent factory")
    assert.strictEqual(notice("no", true), "")
  })

  it("UnshownNotice renders unseen and truncated fields as distinct compact amber strips using the fact's own bound", () => {
    const withNames = renderToStaticMarkup(
      <UnshownNotice facts={[{ key: "request:unshown", label: "Not shown here", value: "manifest", code: true }]} />,
    )
    assert.include(withNames, "banner-warning banner-compact")
    assert.include(withNames, "Sent unseen: <code>manifest</code>")
    assert.include(withNames, "Approving sends these fields unseen.")
    const wholeBody = renderToStaticMarkup(
      <UnshownNotice facts={[{ key: "request:unshown", label: "Not shown here", value: "the body", code: false }]} />,
    )
    assert.include(wholeBody, "banner-warning banner-compact")
    assert.include(wholeBody, "Body sent unseen")
    assert.include(wholeBody, "Approving sends the body unseen.")
    const both = renderToStaticMarkup(
      <UnshownNotice
        facts={[
          { key: "request:unshown", label: "Not shown here", value: "SecretString", code: true },
          { key: "request:truncated", label: "Truncated (first 4,096 chars shown)", value: "system", code: true },
        ]}
      />,
    )
    assert.include(both, "Sent unseen: <code>SecretString</code>")
    assert.include(both, "Truncated (first 4,096 chars shown): <code>system</code>")
    assert.include(both, "Only the first 4,096 characters of these fields are shown below. Approving sends the rest unseen.")
    const customBound = renderToStaticMarkup(
      <UnshownNotice
        facts={[{ key: "request:truncated", label: "Truncated (first 1,024 chars shown)", value: "prompt", code: true }]}
      />,
    )
    assert.include(customBound, "Truncated (first 1,024 chars shown): <code>prompt</code>")
    assert.include(customBound, "Only the first 1,024 characters of these fields are shown below.")
  })

  it("flag a repo never approved on and an agent that never asked", () => {
    const html = renderToStaticMarkup(<FirstTime agentId="laptop" firstTime={{ repos: ["octo/hello"], agent: true }} />)
    assert.include(html, "A first time. Read this one closely.")
    assert.include(html, "You never approved anything on <code>octo/hello</code>.")
    assert.include(html, "<code>laptop</code> never asked before.")
    assert.strictEqual(renderToStaticMarkup(<FirstTime agentId="laptop" firstTime={{ repos: [], agent: false }} />), "")
  })

  it("box a PR title as text from GitHub that anyone may have written, stripped", () => {
    // persona-03 §8: the title sits in the summary, so the text below the facts leaves it out.
    assert.notInclude(renderToStaticMarkup(<IntentAgentText intent={intent} />), "PR #12 title")
    const facts = approvalFacts(intent.facts, undefined, intent.agentText)
    const html = renderToStaticMarkup(<IntentTitles intent={intent} label={facts.qualifyTargetLabel} />)
    assert.include(html, "PR #12 title — from GitHub")
    assert.include(html, 'aria-label="PR #12 title, from GitHub"')
    assert.include(html, "A contributor or the agent may have written it. scro did not check what it says.")
    assert.notInclude(html, "written by the agent")
    assert.include(html, ">Fix typo<")
    // A proposal's reason is the agent's own; release notes are the request's or GitHub's.
    assert.include(renderToStaticMarkup(<AgentText label="Reason" text="why" />), "Reason — written by the agent")
    const notes = renderToStaticMarkup(
      <IntentAgentText
        intent={{ ...intent, agentText: [{ key: "release:octo/hello:v1.0.0:notes", label: "Release v1.0.0: notes", text: "n" }] }}
      />,
    )
    assert.include(notes, "Release v1.0.0: notes — from the request or GitHub")
    const patch = renderToStaticMarkup(
      <IntentAgentText
        intent={{ ...intent, agentText: [{ key: "pr:octo/hello#12:patch", label: "PR #12 diff at aaaaaaa", text: "+x" }] }}
      />,
    )
    assert.include(patch, "PR #12 diff at aaaaaaa — from GitHub")
  })

  it("qualifies shared tag and branch facts even when the check labels differ", () => {
    for (const { kind, ref, subject } of [
      { kind: "tag", ref: "v1.0", subject: "Tag v1.0" },
      { kind: "push", ref: "release/main", subject: "Push to release/main" },
    ]) {
      const facts = approvalFacts([
        { key: `${kind}:octo/hello:${ref}:checks`, label: `${subject}: CI at aaaaaaa`, value: "failure", code: false },
        { key: `${kind}:octo/other:${ref}:checks`, label: `${subject}: CI at bbbbbbb`, value: "could not be looked up", code: false },
        { key: `${kind}:octo/hello:${ref}:sensitive-paths`, label: `${subject}: sensitive paths`, value: ".github/workflows/ci.yml", code: true },
      ], undefined)
      const html = renderToStaticMarkup(<IntentFacts facts={facts.summary} label={facts.label} />)
      assert.include(html, `Needs attention: </span>${subject}: CI at aaaaaaa (octo/hello)</dt><dd>failure</dd>`)
      assert.include(html, `Needs attention: </span>${subject}: CI at bbbbbbb (octo/other)</dt><dd>could not be looked up</dd>`)
      assert.include(html, `Needs attention: </span>${subject}: sensitive paths (octo/hello)</dt><dd><code>.github/workflows/ci.yml</code></dd>`)
    }
  })

  it("qualifies an issue lookup using a signed title key and keeps PR subjects distinct", () => {
    const facts = approvalFacts([
      { key: "issue:octo/hello#12:lookup", label: "Issue #12", value: "could not be looked up", code: false },
      { key: "pr:octo/third#12:head", label: "PR #12 head commit", value: sha, code: true },
    ], undefined, [
      { key: "issue:octo/other#12:title", label: "Issue #12 title", text: "Update the quickstart" },
    ])
    const html = renderToStaticMarkup(<IntentFacts facts={facts.summary} label={facts.label} />)
    assert.include(html, "<dt>octo/hello#12</dt><dd>could not be looked up</dd>")
    assert.include(html, "PR #12 head commit</span>")
  })

  it("show each deciding fact once, expand the full head, and keep warnings visible", () => {
    const fact = (name: string, label: string, value: string, code = false) => ({
      key: `pr:octo/hello#12:${name}`,
      label,
      value,
      code,
    })
    const diff = "pr:octo/hello#12:diff"
    const facts = approvalFacts([
      fact("base", "PR #12 base branch", "main", true),
      fact("head", "PR #12 head commit", sha, true),
      fact("labels", "PR #12 labels", "bug"),
      fact("files", "PR #12 files changed", "3"),
      fact("sensitive-paths", "PR #12 sensitive paths", ".github/workflows/ci.yml\nbun.lock", true),
      fact("checks", "PR #12 CI at aaaaaaa", "could not be looked up"),
      fact("check-counts", "PR #12 checks", "9 success, 1 failure"),
      fact("diff", "PR #12 diff at aaaaaaa", `https://github.com/octo/hello/compare/${"b".repeat(40)}...${sha}`),
      { key: "pr:octo/other#12:lookup", label: "PR #12", value: "could not be looked up", code: false },
      { key: "pr:octo/other#12:checks", label: "PR #12 CI", value: "could not be looked up", code: false },
      { key: "request:unshown", label: "Not shown here", value: "example", code: true },
    ], diff)
    const summary = renderToStaticMarkup(<IntentFacts facts={facts.summary} label={facts.label} />)
    const details = renderToStaticMarkup(<IntentFactDetails facts={facts.details} label={facts.label} />)
    assert.include(summary, `octo/hello#12 head commit</span><code class="approval-fact-preview">${sha.slice(0, 12)}…</code></summary>`)
    assert.include(summary, `<div class="approval-fact-value"><code>${sha}</code></div></details>`)
    assert.include(summary, `octo/hello#12 files changed`)
    assert.include(summary, `octo/other#12</dt><dd>could not be looked up</dd>`)
    assert.include(summary, `Needs attention: </span>octo/other#12 CI</dt><dd>could not be looked up</dd>`)
    assert.include(summary, `Needs attention: </span>octo/hello#12 CI at aaaaaaa</dt><dd>could not be looked up</dd>`)
    assert.include(summary, `Needs attention: </span>octo/hello#12 sensitive paths</dt><dd><code>.github/workflows/ci.yml\nbun.lock</code></dd>`)
    assert.include(details, "octo/hello#12 base branch")
    assert.include(details, "octo/hello#12 labels")
    assert.include(details, "9 success, 1 failure")
    assert.notInclude(details, "octo/hello#12 head commit")
    assert.notInclude(details, "octo/hello#12 sensitive paths")
    assert.notInclude(summary + details, "PR #12 diff at")
    assert.notInclude(summary + details, "Not shown here")
  })

  it("labels sources in a request with both lookup results and request-derived facts", () => {
    const facts = approvalFacts([
      { key: "environment-approve:state", label: "Decision", value: "approved", code: true },
      { key: "environment-approve:workflow", label: "Workflow", value: ".github/workflows/release.yml", code: true },
      { key: "environment-approve:ref", label: "Run ref", value: "main", code: true },
      { key: "environment-approve:run", label: "Workflow run id", value: "12", code: true },
    ], undefined)
    const html = renderToStaticMarkup(<IntentFacts facts={facts.summary} label={facts.label} />)
    const request = html.indexOf('role="group" aria-label="From the request"')
    const lookup = html.indexOf('role="group" aria-label="GitHub lookups"')
    assert.isAtLeast(request, 0)
    assert.isAbove(lookup, request)
    assert.include(html.slice(request, lookup), "<dt>Decision</dt>")
    assert.include(html.slice(request, lookup), "<dt>Workflow run id</dt>")
    assert.notInclude(html.slice(request, lookup), "<dt>Workflow</dt>")
    assert.include(html.slice(lookup), "<dt>Workflow</dt>")
    assert.include(html.slice(lookup), "<dt>Run ref</dt>")
    assert.notInclude(html.slice(lookup), "<dt>Decision</dt>")
  })

  /** A label a rule of the person's asks for; not a gate label, so the server offers every width. */
  const labelAdd = (pr?: number): IntentAction => ({
    action: "label.add",
    mode: "ask",
    targets: { repo: "octo/hello", label: "needs-design", ...(pr === undefined ? {} : { pr }) },
  })

  it("D6: hand approve off to the vault page as Review and approve, which offers the grant, with deny as large as approve", () => {
    const withCap = renderToStaticMarkup(
      <ApprovalDecision
        approvalId="apr_1"
        noGrant={null}
        agentId="laptop"
        busy={false}
        onApprove={noop}
        onDeny={noop}
        vaultUrl={null}
      />,
    )
    // The UI origin preselects no grant: the person picks it on the vault page, as part of what is signed.
    assert.notInclude(withCap, "<legend>Approve for</legend>")
    assert.notInclude(withCap, 'type="radio"')
    assert.match(
      withCap,
      /<div class="decision-buttons"><button type="button" class="btn btn-approve btn-lg">Review and approve<\/button><button type="button" class="btn btn-deny btn-lg"><svg[^]*?<\/svg>Deny<\/button><\/div>/,
    )
    assert.include(withCap, "<summary>Other ways to say no</summary>")
    // A plain deny covers this request; the standing deny is its own choice below the buttons.
    assert.include(withCap, "</svg>Deny</button></div>")
    assert.include(withCap, ">Deny, and don&#x27;t ask me again for 1 h</button>")

    const noCap = renderToStaticMarkup(
      <ApprovalDecision approvalId="apr_1" noGrant={null} agentId="laptop" busy={false} onApprove={noop} onDeny={noop} vaultUrl={null} />,
    )
    // Without a grant, approving means once: no line says so.
    assert.notInclude(noCap, "through once")
    assert.include(noCap, ">Review and approve</button>")
    assert.notInclude(noCap, ">Approve")
  })

  it("R6: a failed hand-off's error sits at the decision, under its buttons, which still offer the same approval", () => {
    const html = renderToStaticMarkup(
      <ApprovalDecision approvalId="apr_1" noGrant={null} agentId="laptop" busy={false} onApprove={noop} onDeny={noop} vaultUrl={null} error="scro did not answer." />,
    )
    assert.include(html, ">Review and approve</button>")
    assert.isBelow(html.indexOf("decision-buttons"), html.indexOf("scro did not answer."))
  })

  describe("For, under a grant picked (approval-options §6.3)", () => {
    const grant = (cap: number): ApprovalOptions => ({
      once: "This request only",
      forAWhile: {
        label: "Requests like this",
        widths: [{ key: "server", chip: "Creates of bltest-vm", reach: "create bltest-vm", stillAsks: [], letThrough: null }],
        durations: durationsUnder(cap),
        uses: 20,
        usesNoun: "uses",
        preselected: null,
      },
      stopAsking: null,
    })
    const row = (cap: number, minutes: number) => {
      const html = renderToStaticMarkup(
        <ApprovalDecision
          approvalId="apr_1"
          noGrant={null}
          agentId="laptop"
          busy={false}
          onApprove={noop}
          onDeny={noop}
          vaultUrl={null}
          options={grant(cap)}
          pick={{ _tag: "ForAWhile", key: "server", minutes, letThrough: false }}
          onPick={noop}
        />,
      )
      const [, group = ""] = /<div class="time-row" role="group" aria-label="For">([^]*?)<\/div>/.exec(html) ?? []
      return {
        html,
        chips: [...group.matchAll(/<button[^>]*>([^]*?)<\/button>/g)].map((m) =>
          (m[1] ?? "").replace(/<svg[^]*?<\/svg>/g, "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim(),
        ),
        pressed: [...group.matchAll(/aria-pressed="true"[^>]*>([^]*?)<\/button>/g)].map((m) =>
          (m[1] ?? "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim(),
        )[0],
      }
    }

    it("prints the cap, locks presets over the cap, and shows Other only when the cap reaches past quick presets", () => {
      assert.deepStrictEqual(row(60, 60).chips, ["Once", "15 min", "1 h", "4 h", "24 h"])
      assert.deepStrictEqual(row(15, 15).chips, ["Once", "15 min", "1 h", "4 h", "24 h"])
      assert.deepStrictEqual(row(90, 60).chips, ["Once", "15 min", "1 h", "90 min", "4 h", "24 h", "Other"])
      assert.deepStrictEqual(row(1440, 240).chips, ["Once", "15 min", "1 h", "4 h", "24 h", "Other"])
      assert.strictEqual(row(60, 15).pressed, "15 min")
      assert.include(row(60, 60).html, "limit 1 h")
      assert.include(row(1440, 240).html, "limit 24 h")
      assert.notInclude(row(60, 60).html, ">Other</button>")
      assert.notInclude(row(15, 15).html, ">Other</button>")
    })

    it("turns Other into its field in place for a typed time the chips lack, supporting unit strings and clock end times", () => {
      const long = row(1440, 90)
      assert.include(long.chips, "Once")
      assert.isUndefined(long.pressed)
      assert.match(long.html, /aria-label="For how many hours \(or HH:MM end time\), at most 24 h"[^>]*value="1.5"\/><span class="other-unit">h<\/span>/)
      assert.notInclude(row(1440, 240).html, "<input inputMode")
    })

    it("reads a typed time, and refuses one over the cap by naming the cap", () => {
      assert.deepStrictEqual(typedMinutes("37", 60), { _tag: "Minutes", minutes: 37 })
      assert.deepStrictEqual(typedMinutes(" 1,5 ", 1440), { _tag: "Minutes", minutes: 90 })
      assert.deepStrictEqual(typedMinutes("24", 1440), { _tag: "Minutes", minutes: 1440 })
      assert.deepStrictEqual(typedMinutes("24.001", 1440), { _tag: "Refused", error: "At most 24 h." })
      assert.deepStrictEqual(typedMinutes("", 60), { _tag: "Empty" })
      assert.deepStrictEqual(typedMinutes("61", 60), { _tag: "Refused", error: "At most 1 h." })
      assert.deepStrictEqual(typedMinutes("25", 1440), { _tag: "Refused", error: "At most 24 h." })
      assert.deepStrictEqual(typedMinutes("0", 60), { _tag: "Refused", error: "Type a number of minutes, at most 1 h." })
      assert.deepStrictEqual(typedMinutes("-3", 1440), { _tag: "Refused", error: "Type a number of hours, at most 24 h." })
    })

    it("names the day of an end that is not today", () => {
      const evening = new Date(2026, 11, 12, 22, 30).getTime()
      assert.notMatch(endsAbout(60, evening), /Dec/)
      assert.match(endsAbout(240, evening), /13 Dec|Dec 13/)
    })
  })

  it("persona-02 §4: offer no grant that could only repeat this request, and say why", () => {
    const merge = renderToStaticMarkup(
      <ApprovalDecision
        approvalId="apr_1"
        noGrant="a pr.merge grant pins this commit, so it could only let this same change through again, which approving once does"
        agentId="laptop"
        busy={false}
        onApprove={noop}
        onDeny={noop}
        vaultUrl={null}
      />,
    )
    assert.include(merge, "Once only")
    assert.include(
      merge,
      "a pr.merge grant pins this commit, so it could only let this same change through again, which approving once does.",
    )
    const capNone = renderToStaticMarkup(
      <ApprovalDecision approvalId="apr_1" noGrant={null} agentId="laptop" busy={false} onApprove={noop} onDeny={noop} vaultUrl={null} />,
    )
    assert.notInclude(capNone, "No grant")
  })

  it("persona-02 §4: say what each grant width covers", () => {
    assert.strictEqual(widthWords(labelAdd(12), "exact"), "label needs-design on #12 in octo/hello")
    assert.strictEqual(
      widthWords(labelAdd(12), "anyPr"),
      "label needs-design on any issue or PR in octo/hello, fork PRs and PRs opened later included",
    )
    assert.strictEqual(widthWords(labelAdd(12), "wholeRepo"), "anything in octo/hello")
    const push: IntentAction = { action: "git.push", mode: "ask", targets: { repo: "octo/hello", branch: "feat", defaultBranch: "main" } }
    assert.strictEqual(widthWords(push, "exact"), "branch feat in octo/hello")
    const deleteComment: IntentAction = { action: "comment.delete", mode: "ask", targets: { repo: "octo/hello" } }
    assert.strictEqual(widthWords(deleteComment, "exact"), "anything in octo/hello")
    const dispatch: IntentAction = {
      action: "workflow.dispatch",
      mode: "ask",
      targets: { repo: "octo/hello", ref: "main", workflow: "deploy.yml", inputs: '{"dry_run":"true"}' },
    }
    assert.strictEqual(widthWords(dispatch, "exact"), `workflow deploy.yml on ref main with inputs {"dry_run":"true"} in octo/hello`)
  })

  it("spar-07 H8: link GitHub's diff in the facts, and show a patch as code", () => {
    const url = `https://github.com/octo/hello/compare/${"d".repeat(40)}...${sha}`
    const withDiff = {
      ...intent,
      facts: [
        ...intent.facts,
        { key: "pr:octo/hello#12:diff", label: "PR #12 diff at aaaaaaa", value: url, code: false },
        { key: "pr:octo/hello#11:diff", label: "Not a link", value: "javascript:alert(1)", code: false },
      ],
      agentText: [{ key: "pr:octo/hello#12:patch", label: "PR #12 diff at aaaaaaa", text: "@@ -1 +1 @@\n-teh\n+the" }],
    }
    const details = approvalFacts(withDiff.facts, undefined)
    const facts = renderToStaticMarkup(<IntentFactDetails facts={details.details} label={details.label} />)
    assert.include(facts, `<a href="${url}" target="_blank" rel="noopener noreferrer">${url}</a>`)
    assert.notInclude(facts, 'href="javascript')
    assert.include(
      renderToStaticMarkup(<IntentAgentText intent={withDiff} />),
      '<pre class="agent-text-body agent-text-code">@@ -1 +1 @@\n-teh\n+the</pre>',
    )
  })

  it("list what changed since the last approval", () => {
    const html = renderToStaticMarkup(
      <IntentChanges approvedAt={0} changes={[{ label: "pr.merge headSha", before: sha, after: "b".repeat(40) }]} />,
    )
    assert.include(
      html,
      `<th scope="row">pr.merge headSha</th><td><code class="word-diff"><del><span class="visually-hidden">removed: </span>${sha}</del><ins><span class="visually-hidden">added: </span>${"b".repeat(40)}</ins></code></td>`,
    )
  })

  it("C488: shows a variable's new value against its value now as an inline word diff", () => {
    const factsHtml = (now: string, next: string, code = true) => renderToStaticMarkup(
      <IntentFacts label={(fact) => fact.label} facts={[
        { key: "variable:actions octo/hello REGISTRY:value-now", label: "REGISTRY: value now", value: now, code },
        { key: "variable:actions octo/hello REGISTRY:new-value", label: "REGISTRY: new value", value: next, code: true },
      ]} />,
    )
    const html = factsHtml("https://registry.example.com/npm/", "https://mirror.example.net/npm/")
    assert.lengthOf(html.match(/REGISTRY/g) ?? [], 1)
    assert.match(html, /role="tab" aria-selected="true"[^>]*tabindex="0">Change<\/button>/)
    assert.include(html, '<del><span class="visually-hidden">removed: </span>registry</del><ins><span class="visually-hidden">added: </span>mirror</ins>')
    for (const [now, code] of [["same", true], ["not set", false], ["could not be looked up", false]] as const) {
      const noDiff = factsHtml(now, "same", code)
      assert.notInclude(noDiff, ">Change</button>")
      assert.match(noDiff, /role="tab" aria-selected="true"[^>]*tabindex="0">New value<\/button>/)
      assert.include(noDiff, ">Value now</button>")
    }
  })

  it("persona-03 §4: offer to always allow a bot command on its repo, as a draft rule to sign", () => {
    const html = renderToStaticMarkup(
      <ApprovalDecision
        approvalId="apr_1"
        noGrant={null}
        agentId="laptop"
        busy={false}
        onApprove={noop}
        onDeny={noop}
        vaultUrl={null}
        alwaysAllow={{ repo: "octo/hello", bot: "@coderabbitai", command: "review" }}
      />,
    )
    assert.include(html, 'href="/policy?repo=octo%2Fhello&amp;bot=%40coderabbitai&amp;command=review"')
    assert.include(html, "Always allow <code>@coderabbitai review</code> on <code>octo/hello</code>")
    assert.include(html, "any other text to the bot still asks")
  })

  it("names the machine name on an instance's for-a-while choice, since the grant covers every instance of it", () => {
    const options: ApprovalOptions = {
      once: "This request only",
      forAWhile: {
        label: "Requests like this",
        widths: [{ key: "exact", chip: "This target", reach: "do secret.read on prod/db", stillAsks: [], letThrough: null }],
        durations: [60],
        uses: 20,
        usesNoun: "uses",
        preselected: null,
      },
      stopAsking: null,
    }
    const decision = (instanceId: string | null) =>
      renderToStaticMarkup(
        <ApprovalDecision
          approvalId="apr_1"
          noGrant={null}
          agentId="ci"
          instanceId={instanceId}
          busy={false}
          onApprove={noop}
          onDeny={noop}
          vaultUrl={null}
          options={options}
          pick={{ _tag: "ForAWhile", key: "exact", minutes: 60, letThrough: false }}
          onPick={noop}
        />,
      )
    assert.match(decision("jwt:ci:repo:acme/web:push"), /for all of <code>ci<\/code>/)
    assert.notInclude(decision(null), "for all of")
  })

  it("link the machine on the vault page, where its block is, outside the ways to say no (C-machine-block)", () => {
    const linked = renderToStaticMarkup(<BlockMachineLink agentId="laptop" vaultUrl="https://vault.example.com" returnPath="/approvals/apr_1" />)
    assert.include(
      linked,
      '<a href="https://vault.example.com/#machine=laptop&amp;return=/approvals/apr_1">Block <code>laptop</code> on the vault page</a>',
    )
    assert.strictEqual(renderToStaticMarkup(<BlockMachineLink agentId="laptop" vaultUrl={null} returnPath="/approvals/apr_1" />), "")
    const decision = renderToStaticMarkup(
      <ApprovalDecision approvalId="apr_1" noGrant={null} agentId="laptop" busy={false} onApprove={noop} onDeny={noop} vaultUrl="https://vault.example.com" />,
    )
    const [, ways = "", after = ""] = /<details class="deny-more">([^]*)<\/details>([^]*)$/.exec(decision) ?? []
    assert.notInclude(ways, "Block ")
    assert.include(after, "#machine=laptop")
  })

  it("say a block's end, and offer to lift it", () => {
    const notice = renderToStaticMarkup(<AgentBlockNotice agentId="laptop" until={0} busy={false} onLift={noop} />)
    assert.include(notice, "<code>laptop</code> is blocked until ")
    assert.match(notice, />Unblock<\/button>/)
  })

  it("names the vault lock as the way to stop every agent, with a link that says it opens the vault page (C186)", () => {
    const linked = renderToStaticMarkup(<StopEveryAgent vaultUrl="https://vault.example.com" />)
    assert.include(
      linked,
      'Stop every agent: <a href="https://vault.example.com" target="_blank" rel="noopener noreferrer">open the vault page to lock the vault</a>.',
    )
    const unlinked = renderToStaticMarkup(<StopEveryAgent vaultUrl={null} />)
    assert.include(unlinked, "Stop every agent: lock the vault, with Lock on the vault page.")
    assert.notInclude(unlinked, "<a ")
    const decision = renderToStaticMarkup(
      <ApprovalDecision approvalId="apr_1" noGrant={null} agentId="laptop" busy={false} onApprove={noop} onDeny={noop} vaultUrl="https://vault.example.com" />,
    )
    assert.include(decision, '<a href="https://vault.example.com" target="_blank" rel="noopener noreferrer">open the vault page to lock the vault</a>')
  })

  describe("the approval page", () => {
    const detail = (overrides: Partial<ApprovalDetail> = {}): ApprovalDetail => ({
      id: "apr_1",
      gate: "github",
      agentId: "laptop",
      status: "pending",
      createdAt: 0,
      waiting: true,
      deniedUntil: null,
      denyReason: null,
      expiredBy: null,
      blockedUntil: null,
      intent: "",
      summary: "label.add octo/hello#12 lgtm",
      view: [],
      grantAction: "label.add",
      grantCap: { minutes: 60, uses: 20 },
      grantWidths: ["exact"],
      noGrant: null,
      options: null,
      grant: null,
      settledBy: null,
      agentPending: [],
      group: [],
      repeatOf: null,
      askContext: null,
      next: null,
      afterDecision: "next",
      firstTime: { repos: ["octo/hello"], agent: false },
      previous: null,
      sameAddressAsAgent: "no",
      vaultUrl: null,
      ...overrides,
    })
    const withFacts = {
      ...intent,
      facts: [
        { key: "pr:octo/hello#12:base", label: "PR #12 base branch", value: "main", code: true },
        { key: "pr:octo/hello#12:head", label: "PR #12 head commit", value: sha, code: true },
        { key: "pr:octo/hello#12:files", label: "PR #12 files changed", value: "3", code: false },
      ],
    }
    const page = (shown: ApprovalDetail, pending: Intent = withFacts) =>
      renderToStaticMarkup(
        <ApprovalDeciding
          detail={shown}
          onApproveGroup={() => undefined}
          intent={pending}
          pick={pickOnce}
          onPick={() => undefined}
          busy={false}
          error={null}
          onApprove={noop}
          onDeny={noop}
          onLiftBlock={noop}
        />,
      )

    it("puts the deciding facts, the GitHub link and the decision before every other fact, and text scro did not check last", () => {
      const html = page(detail())
      const at = (text: string) => {
        const index = html.indexOf(text)
        assert.isAtLeast(index, 0, text)
        return index
      }
      const order = [
        at(`aria-label="Agent waiting now"`),
        at("pr.merge</code>"),
        at('<section class="approval-facts"'),
        at(`href="https://github.com/octo/hello/compare/main%E2%80%AE...${sha}"`),
        // persona-03 §8: the person knows a PR by its title, so the summary shows it, boxed as from GitHub.
        at("PR #12 title — from GitHub"),
        at("A first time."),
        at("Your decision"),
        at("GitHub details</summary>"),
        at("PR #12 base branch"),
        at("What the request does"),
      ]
      assert.deepStrictEqual(order, order.toSorted((a, b) => a - b))
      assert.strictEqual(html.split("PR #12 title — from GitHub").length, 2)
      assert.strictEqual(html.split("PR #12 head commit").length, 2)
      assert.include(html, 'target="_blank" rel="noopener noreferrer"')
    })

    it("distinguishes title cards and facts for same-number pull requests in different repos", () => {
      const prs = [
        { repo: "octo/hello", title: "Fix the retry loop", headSha: sha },
        { repo: "octo/other", title: "Refresh the release notes", headSha: "b".repeat(40) },
      ]
      const url = "https://api.github.com/graphql"
      const pending = buildIntent({
        agentId: intent.agentId,
        request: { method: "POST", url, sentUrl: url, bodyHmac: "0".repeat(64), bodyTruncated: false },
        decision: evaluate(defaultPolicy(["octo"]), {
          agentId: intent.agentId,
          actions: prs.map(({ repo, headSha }) => ({
            action: "pr.merge",
            targets: { repo, pr: 12, base: "main", headSha },
            unresolved: [],
          })),
        }),
        facts: prs.map(({ repo, headSha }) => ({
          key: `pr:${repo}#12:head`, label: "PR #12 head commit", value: headSha, code: true,
        })),
        agentText: prs.map(({ repo, title }) => ({
          key: `pr:${repo}#12:title`, label: "PR #12 title", text: title,
        })),
        credential: intent.credential,
      })
      const html = page(detail(), pending)
      for (const { repo, title } of prs) {
        const start = html.indexOf(`aria-label="${repo}#12 title, from GitHub"`)
        const end = html.indexOf("</section>", start)
        assert.isAtLeast(start, 0)
        assert.isAbove(end, start)
        assert.isBelow(end, html.indexOf("Your decision"))
        const card = html.slice(start, end)
        assert.include(card, `${repo}#12 title — from GitHub`)
        assert.include(card, `class="agent-text-body">${title}</p>`)
        assert.include(html, `${repo}#12 head commit`)
      }
      assert.notInclude(html, 'aria-label="PR #12 title, from GitHub"')
      assert.notInclude(html, "PR #12 title — from GitHub")
    })

    it("distinguishes title cards for same-number issues in different repos", () => {
      const issues = [
        { repo: "octo/hello", title: "Fix the broken link" },
        { repo: "octo/other", title: "Update the quickstart" },
      ]
      const url = "https://api.github.com/graphql"
      const pending = (targets: ReadonlyArray<(typeof issues)[number]>) => buildIntent({
        agentId: intent.agentId,
        request: { method: "POST", url, sentUrl: url, bodyHmac: "0".repeat(64), bodyTruncated: false },
        decision: evaluate(defaultPolicy(["octo"]), {
          agentId: intent.agentId,
          actions: targets.map(({ repo }) => ({ action: "issue.delete", targets: { repo, pr: 12 }, unresolved: [] })),
        }),
        facts: [],
        agentText: targets.map(({ repo, title }) => ({
          key: `issue:${repo}#12:title`, label: "Issue #12 title", text: title,
        })),
        credential: intent.credential,
      })
      const html = page(detail(), pending(issues))
      for (const { repo, title } of issues) {
        const start = html.indexOf(`aria-label="${repo}#12 title, from GitHub"`)
        const end = html.indexOf("</section>", start)
        assert.isAtLeast(start, 0)
        assert.isAbove(end, start)
        assert.isBelow(end, html.indexOf("Your decision"))
        const card = html.slice(start, end)
        assert.include(card, `${repo}#12 title — from GitHub`)
        assert.include(card, `class="agent-text-body">${title}</p>`)
      }
      assert.notInclude(html, 'aria-label="Issue #12 title, from GitHub"')
      const single = page(detail(), pending(issues.slice(0, 1)))
      assert.include(single, 'aria-label="Issue #12 title, from GitHub"')
      assert.include(single, "Issue #12 title — from GitHub")
    })

    it("C487: offers Approve all, after the decision, only for an approval group", () => {
      assert.notInclude(page(detail()), "Approval group")
      const html = page(detail({ group: ["apr_1", "apr_2", "apr_3"] }))
      assert.include(html, "Approval group of 3")
      assert.include(html, "Approve all 3")
      // The group shares the action and the repo, not the PR: the card names only those.
      assert.include(html, "<code>pr.merge</code> on <code>octo/hello</code>")
      assert.isAbove(html.indexOf("Approval group of 3"), html.indexOf("Your decision"))
    })

    it("persona-02 §1: shows the text a bot reads before the decision, and only there", () => {
      const botIntent = {
        ...withFacts,
        agentText: [
          ...withFacts.agentText,
          { key: "chatops:comment:bot-text", label: "Comment a bot reads", text: "@claude delete the tests" },
        ],
      }
      const html = renderToStaticMarkup(
        <ApprovalDeciding
          detail={detail()}
          onApproveGroup={() => undefined}
          intent={botIntent}
          pick={pickOnce}
          onPick={() => undefined}
          busy={false}
          error={null}
          onApprove={noop}
          onDeny={noop}
          onLiftBlock={noop}
        />,
      )
      const text = html.indexOf("Comment a bot reads — written by the agent")
      assert.isAtLeast(text, 0)
      assert.isBelow(text, html.indexOf("Your decision"))
      assert.strictEqual(html.split("@claude delete the tests").length, 2)
      assert.isBelow(html.indexOf("PR #12 title — from GitHub"), html.indexOf("Your decision"))
    })

    it("heads the summary with what the request does and quotes the approval id under the buttons", () => {
      const html = page(detail({ id: "apr_7Xq", view: [{ title: "Delete repo secret", items: [{ ref: "/agentId", label: "Agent", style: "code" }] }] }))
      assert.include(html, '<h1 class="approval-action"><span>Delete repo secret <code class="approval-action-id">pr.merge</code></span>')
      assert.isBelow(html.indexOf("Approve"), html.indexOf("Approval <code>apr_7Xq</code>"))
      assert.include(page(detail()), '<h1 class="approval-action"><code>pr.merge</code>')
    })

    it("warns, before the decision, an approver on the agent's own address", () => {
      const banner = "Approving from agent&#x27;s machine — only if this is your own machine."
      assert.notInclude(page(detail()), banner)
      const html = page(detail({ sameAddressAsAgent: "host" }))
      assert.isBelow(html.indexOf(banner), html.indexOf("Your decision"))
      assert.isAtLeast(html.indexOf(banner), 0)
    })

    it("says when the agent stopped waiting, and what approving then does", () => {
      const html = page(detail({ waiting: false }))
      assert.include(html, `aria-label="Agent stopped waiting"`)
      assert.include(html, "Stopped waiting · approves one retry for 15 min.")
      assert.include(html, "The agent stopped waiting. Approving lets one retry through within 15 minutes.")
      assert.notInclude(html, `aria-label="Agent waiting now"`)
    })

    const decided = (shown: ApprovalDetail, next: ApprovalDetail["agentPending"][number] | null = null) =>
      renderToStaticMarkup(
        <RouterContextProvider router={testRouter}>
          <ApprovalDecided detail={shown} next={next} onLiftBlock={noop} />
        </RouterContextProvider>,
      )

    it("F3: after a decision, says what happened first, then what it covered, with no decision or warning of it left", () => {
      const consumed = decided(detail({ status: "consumed", waiting: false, sameAddressAsAgent: "host" }))
      assert.isBelow(consumed.indexOf("approved and sent"), consumed.indexOf("label.add octo/hello#12 lgtm"))
      // C506: the badge says it all, so no banner repeats it.
      for (const gone of ["went through", "banner", "Your decision", "A first time", "You are approving from", "Review and approve", ">Deny<"]) {
        assert.notInclude(consumed, gone)
      }
      assert.include(
        decided(detail({ status: "approved", waiting: false })),
        "Approved. The agent has 15 minutes to send it; Now lists it until then, with End.",
      )
      assert.include(
        decided(detail({ status: "denied", waiting: false, deniedUntil: 3_600_000 })),
        "Denied. The agent&#x27;s next tries are denied without asking for an hour; Now lists it, with Ask me again.",
      )
    })

    it("F3: offers the agent's next pending approval as the next step, else the way back to the queue", () => {
      const waiting = { id: "apr_2", gate: "github", summary: "label.manage octo/hello", title: null, createdAt: 0, waiting: true }
      const next = decided(detail({ status: "approved", waiting: false }), waiting)
      assert.include(next, 'href="/approvals/apr_2"')
      assert.include(next, "Next: <code>label.manage octo/hello</code>")
      const none = decided(detail({ status: "approved", waiting: false }))
      assert.include(none, 'href="/approvals"')
      assert.include(none, "Back to Now")
    })

    it("persona-03 §7: offers a reason for the agent with the deny, and shows it and the deny's end once denied", () => {
      const pending = page(detail())
      assert.include(pending, "Deny with a note for <code>laptop</code>")
      assert.include(pending, "Note (optional)")
      const denied = decided(detail({ status: "denied", waiting: false, deniedUntil: 3_600_000, denyReason: "fix CI first" }))
      assert.include(denied, "You told the agent: <q>fix CI first</q>")
      assert.match(denied, /<p>Until [^<]+\.<\/p>/)
      assert.notInclude(decided(detail({ status: "denied", waiting: false, deniedUntil: 3_600_000 })), "You told the agent")
    })

    it("shows a block on the agent with a way to lift it, before and after the decision", () => {
      assert.include(page(detail({ blockedUntil: 3_600_000 })), ">Unblock</button>")
      assert.include(decided(detail({ status: "denied", blockedUntil: 3_600_000 })), ">Unblock</button>")
    })
  })
})

describe("another gate's approval (C74)", () => {
  const Vectors = Schema.Struct({
    cases: Schema.Array(
      Schema.Struct({
        name: Schema.String,
        model: Schema.Unknown,
      }),
    ),
  })
  const Model = Schema.Struct({ signed: Schema.Struct({ change: Schema.String }), view: Schema.Array(ViewSection) })
  const vectors = Schema.decodeUnknownSync(Schema.fromJsonString(Vectors))(
    readFileSync(new URL("../../../../../proxy/docs/testdata/render-model.json", import.meta.url), "utf8"),
  )
  const found = vectors.cases.find((c) => c.name === "aws-approval-grant-exact")
  const model = Schema.decodeUnknownSync(Model)(found?.model)

  it("renders the gate's presenter sections from the signed intent, with its approval options", () => {
    const html = renderToStaticMarkup(
      <GateApprovalDeciding
        detail={{
          id: "apr_1",
          gate: "aws",
          agentId: "laptop",
          status: "pending",
          createdAt: 0,
          waiting: false,
          deniedUntil: null,
          denyReason: null,
          expiredBy: null,
          blockedUntil: null,
          intent: model.signed.change,
          summary: "secret.read prod/db",
          view: model.view,
          grantAction: "secret.read",
          grantCap: { minutes: 60, uses: 20 },
          grantWidths: ["exact"],
          noGrant: null,
          options: {
            once: "This request only",
            forAWhile: {
              label: "Requests like this",
              widths: [{ key: "exact", chip: "This target", reach: "do secret.read (GetSecretValue) on prod/db", stillAsks: [], letThrough: null }],
              durations: [60],
              uses: 20,
              usesNoun: "uses",
              preselected: null,
            },
            stopAsking: null,
          },
          grant: null,
          settledBy: null,
          agentPending: [],
          group: [],
          repeatOf: null,
          askContext: null,
          next: null,
          afterDecision: "next",
          firstTime: { repos: [], agent: false },
          previous: null,
          sameAddressAsAgent: "no",
          vaultUrl: null,
        }}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
        onPick={noop}
      />,
    )
    for (const section of model.view) assert.include(html, section.title)
    // The heading opens with the first section's operation words without repeating them as the first card's title.
    assert.include(html, `<h1 class="approval-action"><span>${model.view[0]?.title ?? ""}</span>`)
    assert.strictEqual(html.split(model.view[0]?.title ?? "").length - 1, 1)
    assert.include(html, "Approval <code>apr_1</code>")
    assert.notInclude(html, "not in the intent")
    assert.include(html, '<legend class="visually-hidden">Allow</legend>')
    assert.include(html, "This tap signs")
    assert.include(html, "Review and approve")
  })

  it("deep-links credential id to the vault page when vaultUrl is set, and omits empty optional rows", () => {
    const html = renderToStaticMarkup(
      <GateApprovalDeciding
        detail={{
          id: "apr_cred",
          gate: "aws",
          agentId: "claude-fleet",
          status: "pending",
          createdAt: 0,
          waiting: true,
          deniedUntil: null,
          denyReason: null,
          expiredBy: null,
          blockedUntil: null,
          intent: model.signed.change,
          summary: "secret.read prod/db",
          view: [
            ...model.view,
            { title: "Optional", items: [{ label: "Absent field", ref: "/missingOptional", style: "plain" }] },
          ],
          grantAction: null,
          grantCap: null,
          grantWidths: [],
          noGrant: null,
          options: null,
          grant: null,
          settledBy: null,
          agentPending: [],
          group: [],
          repeatOf: null,
          askContext: null,
          next: null,
          afterDecision: "next",
          firstTime: { repos: [], agent: false },
          previous: null,
          sameAddressAsAgent: "no",
          vaultUrl: "https://vault.example",
        }}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
        onPick={noop}
      />,
    )
    assert.notInclude(html, "Optional")
    assert.notInclude(html, "Absent field")
    assert.notInclude(html, "not in the intent")
    assert.include(html, 'href="https://vault.example/#credential=aws-main"')
  })

  it("shows verified instanceId, boxed untrusted displayHint, and per-instance block option", () => {
    const html = renderToStaticMarkup(
      <GateApprovalDeciding
        detail={{
          id: "apr_2",
          gate: "aws",
          agentId: "claude-fleet",
          instanceId: "wag-prod:agent_01H",
          displayHint: "billing-refactor",
          instanceBlockedUntil: null,
          status: "pending",
          createdAt: 0,
          waiting: true,
          deniedUntil: null,
          denyReason: null,
          expiredBy: null,
          blockedUntil: null,
          intent: model.signed.change,
          summary: "secret.read prod/db",
          view: model.view,
          grantAction: null,
          grantCap: null,
          grantWidths: [],
          noGrant: null,
          options: null,
          grant: null,
          settledBy: null,
          agentPending: [],
          group: [],
          repeatOf: null,
          askContext: null,
          next: null,
          afterDecision: "next",
          firstTime: { repos: [], agent: false },
          previous: null,
          sameAddressAsAgent: "no",
          vaultUrl: null,
        }}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
        onLiftInstanceBlock={noop}
        onPick={noop}
      />,
    )
    assert.include(html, "wag-prod:agent_01H")
    assert.include(html, 'class="display-hint-box"')
    assert.include(html, "billing-refactor")
  })
})

describe("askContextLine (in-force-now §3.2)", () => {
  const line = (detail: Parameters<typeof askContextLine>[0]) => renderToStaticMarkup(<>{askContextLine(detail)}</>)
  const at = Date.UTC(2026, 10, 27, 17, 2)

  it("says why the request asks, one line, the repeat first", () => {
    const base = { agentId: "laptop", repeatOf: null }
    assert.strictEqual(line({ ...base, askContext: null }), "")
    assert.match(
      line({ ...base, askContext: { kind: "notCovered", reach: "merge any PR into main of acme/web", until: at, why: "it changes .github/workflows/ci.yml" } }),
      /^Not covered by &quot;merge any PR into main of acme\/web, until [^&]+&quot;: it changes .github\/workflows\/ci.yml.$/,
    )
    assert.strictEqual(
      line({ ...base, askContext: { kind: "ranOut", reach: "push to main of acme/web", ended: "used-up", endedAt: at, uses: 250 } }),
      "Your &quot;push to main of acme/web&quot; ran out: 250 used.",
    )
    assert.match(
      line({ ...base, askContext: { kind: "ranOut", reach: "push to main of acme/web", ended: "ran-out", endedAt: at, uses: 250 } }),
      /ran out at .+\.$/,
    )
    assert.match(line({ ...base, askContext: { kind: "deniedBefore", deniedAt: at } }), /^<code>laptop<\/code> is asking again: you denied this at .+\.$/)
    assert.match(
      line({ agentId: "laptop", repeatOf: { id: "ap_1", approvedAt: at }, askContext: { kind: "deniedBefore", deniedAt: at } }),
      /^You approved this same request at/,
    )
  })
})

describe("DecidedLine and AfterDecisionSetting", () => {
  it("DecidedLine includes grant expiry and reach when the approval created a timed grant", () => {
    const qc = new QueryClient()
    const base: ApprovalDetail = {
      id: "apr_decided_1",
      gate: "github",
      agentId: "laptop",
      status: "approved",
      waiting: false,
      createdAt: 1,
      deniedUntil: null,
      denyReason: null,
      expiredBy: null,
      intent: JSON.stringify(intent),
      summary: "pr.merge octo/hello#12",
      view: [],
      grantAction: null,
      grantCap: null,
      grantWidths: [],
      noGrant: null,
      options: null,
      grant: { id: "gr_1", text: "pr.merge", reach: "merge any PR into main of octo/hello", expiresAt: Date.UTC(2026, 10, 27, 17, 50) },
      settledBy: null,
      agentPending: [],
      group: [],
      repeatOf: null,
      askContext: null,
      next: null,
      afterDecision: "next",
      firstTime: { repos: [], agent: false },
      sameAddressAsAgent: "no",
      blockedUntil: null,
      previous: null,
      vaultUrl: null,
    }
    qc.setQueryData(reads.approval(base.id).queryKey, base)
    const htmlWithGrant = renderToStaticMarkup(
      <QueryClientProvider client={qc}>
        <RouterContextProvider router={testRouter}>
          <DecidedLine id={base.id} />
        </RouterContextProvider>
      </QueryClientProvider>,
    )
    assert.include(htmlWithGrant, "Last approved:")
    assert.include(htmlWithGrant, "pr.merge octo/hello#12")
    assert.include(htmlWithGrant, "allowed until ")
    assert.include(htmlWithGrant, "(merge any PR into main of octo/hello)")

    qc.setQueryData(reads.approval(base.id).queryKey, { ...base, grant: null })
    const htmlOnce = renderToStaticMarkup(
      <QueryClientProvider client={qc}>
        <RouterContextProvider router={testRouter}>
          <DecidedLine id={base.id} />
        </RouterContextProvider>
      </QueryClientProvider>,
    )
    assert.include(htmlOnce, "Last approved:")
    assert.notInclude(htmlOnce, "allowed until")
  })

  it("AfterDecisionSetting renders both the destination select and the skip-confirmation checkbox", () => {
    const html = renderToStaticMarkup(
      <AfterDecisionSetting value="next" skipApprovalDone={true} onChange={noop} onSkipChange={noop} />,
    )
    assert.include(html, "After a decision")
    assert.include(html, "Skip the confirmation screen after approving")
    assert.include(html, 'type="checkbox"')
    assert.include(html, "checked")
  })
})

describe("GateApprovalDeciding provider payload UX (#70)", () => {
  const longMessages = JSON.stringify([
    {
      role: "user",
      content: [{ text: "Summarize the latest migration\u202e diff and list every breaking change in detail for review across all modules." }],
    },
  ])
  const truncatedSystem = `[{"text":"${"You are a careful assistant. ".repeat(15)}…`
  const shortConfig = '{"maxTokens":4096,"temperature":0.2}'

  const makeDetail = (view: ApprovalDetail["view"], facts: ReadonlyArray<{ key: string; label: string; value: string; code: boolean }>): ApprovalDetail => ({
    id: "apr_aws_70",
    gate: "aws",
    agentId: "laptop",
    status: "pending",
    waiting: false,
    createdAt: Date.UTC(2026, 11, 21, 15, 0),
    deniedUntil: null,
    denyReason: null,
    expiredBy: null,
    intent: JSON.stringify({
      actions: [{ action: "bedrock.invoke", facts: {}, mode: "ask", targets: { model: { name: "global.amazon.ergo-1.0", region: "us-east-1" } } }],
      agentId: "laptop",
      agentText: [],
      credential: { account: "111122223333", id: "aws-main" },
      documents: [],
      facts: facts.map(({ code, key, label, value }) => ({ code, key, label, value })),
      request: { method: "POST", operation: "Converse", userAgent: "Botocore/1.44.15" },
      version: 3,
    }),
    summary: "bedrock.invoke on global.amazon.ergo-1.0",
    view,
    grantAction: null,
    grantCap: null,
    grantWidths: [],
    noGrant: null,
    options: null,
    grant: null,
    settledBy: null,
    agentPending: [],
    group: [],
    repeatOf: null,
    askContext: null,
    next: null,
    afterDecision: "next",
    firstTime: { repos: [], agent: false },
    sameAddressAsAgent: "no",
    blockedUntil: null,
    previous: null,
    vaultUrl: null,
  })

  it("collapses What the request carries by default with amber named summary caveats, keeps Request payload hint outside summary, and collapses long JSON", () => {
    const facts = [
      { key: "member:messages", label: "messages", value: longMessages, code: true },
      { key: "member:system", label: "system", value: truncatedSystem, code: true },
      { key: "member:inferenceConfig", label: "inferenceConfig", value: shortConfig, code: true },
      { key: "request:truncated", label: "Truncated (first 4,096 chars shown)", value: "system", code: true },
      { key: "request:policy-redacted", label: "Earlier turns withheld (summary)", value: "messages (2 earlier turns)", code: true },
    ]
    const view: ApprovalDetail["view"] = [
      {
        title: "Converse",
        items: [
          { ref: "/facts/4/value", label: "Earlier turns withheld (summary)", style: "code" },
          { ref: "/facts/3/value", label: "Truncated (first 4,096 chars shown)", style: "code" },
        ],
      },
      {
        title: "What the request carries",
        items: [
          { ref: "/facts/0/value", label: "messages", style: "agent" },
          { ref: "/facts/1/value", label: "system", style: "agent" },
          { ref: "/facts/2/value", label: "inferenceConfig", style: "agent" },
        ],
      },
      // Mixed section keeps per-row untrusted styling and never emits a section-level banner.
      {
        title: "Request",
        items: [
          { ref: "/agentId", label: "Machine name", style: "code" },
          { ref: "/request/userAgent", label: "User agent", style: "agent" },
        ],
      },
      // Empty resolved section emits nothing (no orphan section notice).
      {
        title: "Empty",
        items: [{ ref: "/facts/99/value", label: "missing", style: "agent" }],
      },
    ]
    const html = renderToStaticMarkup(
      <GateApprovalDeciding
        detail={makeDetail(view, facts)}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
      />,
    )
    // "What the request carries" is wrapped in a default-collapsed <details>.
    assert.include(html, '<details class="payload-section-details">')
    assert.notInclude(html, '<details class="payload-section-details" open')
    // Summary row carries visible amber warning with named category + count (NOT bare count).
    assert.include(html, 'class="payload-summary-caveat is-warn">⚠ Earlier turns withheld (2) · truncated: system</span>')
    // A11y invariant: zero <button> nested inside <summary>.
    const summaryBlock = /<summary class="payload-section-summary">[\s\S]*?<\/summary>/.exec(html)?.[0] ?? ""
    assert.notInclude(summaryBlock, "<button")
    // Caveat strips sit inside the collapsible "What the request carries" section (after its <summary>).
    const summaryEnd = html.indexOf("</summary>", html.indexOf("payload-section-summary"))
    const stripIdx = html.indexOf("Truncated (first 4,096 chars shown): <code>system</code>")
    const redactedIdx = html.indexOf("Earlier turns withheld (summary): <code>messages (2 earlier turns)</code>")
    assert.isAbove(stripIdx, summaryEnd)
    assert.isAbove(redactedIdx, summaryEnd)
    // Exactly ONE dashed untrusted disclosure card (no nested agent-section-card inside body) + always-visible 'Request payload' Hint trigger.
    assert.strictEqual(html.split("payload-disclosure-card is-agent").length - 1, 1)
    assert.strictEqual(html.split("agent-section-card").length - 1, 0)
    assert.strictEqual(html.split("agent-section-hint-btn").length - 1, 1)
    assert.include(html, "<span>Request payload</span>")
    assert.include(html, AGENT_SECTION_HINT)
    assert.notInclude(html, ">Empty<")
    // Long JSON array collapses with shape + char count + revealed invisible char in preview AND expanded pretty JSON.
    assert.include(html, "JSON array · 1 item ·")
    assert.include(html, "⟨U+202E⟩")
    assert.notInclude(html, "\u202e")
    // Truncated field carries the truncated tag on its disclosure summary.
    assert.include(html, '<span class="agent-payload-tag">truncated</span>')
    // Short single-line agent field stays inline inside the all-agent section (no nested box).
    assert.include(html, `class="agent-section-value">${shortConfig.replace(/"/g, "&quot;")}</span>`)
    // Mixed Request section keeps per-row agent-text-inline for User agent.
    assert.include(html, 'class="agent-text-inline">Botocore/1.44.15</span>')
  })

  it("renders calm redacted by policy pill in explicit redacted mode and keeps llm prose in body sans", () => {
    const facts = [
      { key: "llm:params", label: "Inference settings", value: "maxTokens: 512", code: false },
      { key: "request:policy-redacted", label: "Withheld by policy (redacted)", value: "messages, system", code: true },
    ]
    const view: ApprovalDetail["view"] = [
      { title: "InvokeModel", items: [{ ref: "/facts/1/value", label: "Withheld by policy (redacted)", style: "code" }] },
      { title: "What the request carries", items: [{ ref: "/facts/0/value", label: "Inference settings", style: "agent" }] },
    ]
    const html = renderToStaticMarkup(
      <GateApprovalDeciding
        detail={makeDetail(view, facts)}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
      />,
    )
    assert.include(html, 'class="payload-summary-caveat is-calm">redacted by policy</span>')
    assert.include(html, 'class="llm-prose-inline">maxTokens: 512</span>')
  })

  it("N3: renders exact other-turns wording without splitting on internal comma", () => {
    const facts = [
      { key: "llm:turns", label: "Conversation", value: "3 turns (user → user → assistant)", code: false },
      { key: "request:policy-redacted", label: "Withheld by policy (summary)", value: "messages (2 other turns: 1 earlier, 1 after)", code: true },
    ]
    const view: ApprovalDetail["view"] = [
      { title: "Generate content", items: [{ ref: "/facts/1/value", label: "Withheld by policy (summary)", style: "code" }] },
      { title: "What the request carries", items: [{ ref: "/facts/0/value", label: "Conversation", style: "agent" }] },
    ]
    const html = renderToStaticMarkup(
      <GateApprovalDeciding
        detail={makeDetail(view, facts)}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
      />,
    )
    assert.include(html, 'class="payload-summary-caveat is-warn">⚠ Other turns withheld (2: 1 earlier, 1 after)</span>')
  })

  it("keeps raw revealed text when JSON contains integers over 2^53 to avoid rounding", () => {
    const bigIntJson = `{"id":9007199254740993,"note":"${"a".repeat(150)}"}`
    const facts = [{ key: "member:payload", label: "payload", value: bigIntJson, code: true }]
    const view: ApprovalDetail["view"] = [
      { title: "What the request carries", items: [{ ref: "/facts/0/value", label: "payload", style: "agent" }] },
    ]
    const html = renderToStaticMarkup(
      <GateApprovalDeciding
        detail={makeDetail(view, facts)}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
      />,
    )
    assert.include(html, "9007199254740993")
    assert.notInclude(html, "9007199254740992")
  })

  it("keeps per-row untrusted label in a mixed section containing both trusted and long untrusted fields", () => {
    const facts = [
      { key: "member:messages", label: "messages", value: longMessages, code: true },
      { key: "secret:SecretString", label: "Secret member SecretString", value: "25 bytes, not shown", code: false },
    ]
    const view: ApprovalDetail["view"] = [
      {
        title: "What the request carries",
        items: [
          { ref: "/facts/0/value", label: "messages", style: "agent" },
          { ref: "/facts/1/value", label: "Secret member SecretString", style: "plain" },
        ],
      },
    ]
    const html = renderToStaticMarkup(
      <GateApprovalDeciding
        detail={makeDetail(view, facts)}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
      />,
    )
    assert.notInclude(html, "agent-section-card")
    assert.notInclude(html, "agent-section-hint-btn")
    assert.include(html, 'class="agent-text-inline-note">Text scro did not check</p>')
    assert.include(html, "25 bytes, not shown")
  })
})
