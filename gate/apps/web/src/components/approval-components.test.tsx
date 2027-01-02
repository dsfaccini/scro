import { buildIntent, defaultPolicy, evaluate, type Intent } from "@scro/core/github"
import { readFileSync } from "node:fs"
import { titleWords, ViewSection } from "@scro/core"
import { afterEach, assert, beforeEach, describe, it, vi } from "@effect/vitest"
import { Effect, Fiber, Schema } from "effect"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createMemoryHistory, createRouter, RouterContextProvider } from "@tanstack/react-router"
import { renderToStaticMarkup } from "react-dom/server"
import { approvalDetail, newAuthenticator, setUp, TestBrowser } from "../../test/harness"
import { held as heldSshLogin, world as sshWorld } from "../../test/ssh-login"
import { routeTree } from "../routeTree.gen"
import type { ApprovalDetail, ApprovalOptions } from "../lib/approval-api"
import { endsAbout } from "../lib/duration"
import { reads } from "../lib/reads"
import { AfterDecisionSetting } from "./AfterDecisionSetting"
import { AgentText } from "./AgentText"
import { AgentBlockNotice } from "./AgentBlock"
import { ApprovalDecision, DenyForm } from "./ApprovalDecision"
import { DefaultCommsSheetTab } from "./ApprovalCommsSheet"
const renderWithPayload = (el: Parameters<typeof renderToStaticMarkup>[0]) => renderToStaticMarkup(<DefaultCommsSheetTab value="payload">{el}</DefaultCommsSheetTab>)
import { ApprovalDecided, ApprovalDeciding, askContextLine } from "./ApprovalView"
import { DecidedLine } from "./DecidedLine"
import { AGENT_SECTION_HINT, GateApprovalDeciding } from "./GateApprovalView"
import { approvalFacts, FirstTime, IntentActions, IntentAgentText, IntentChanges, IntentFactDetails, IntentFacts, IntentTitles, SameAddressNotice, UnshownNotice } from "./IntentView"
import { type ApprovalPick, pickOnce } from "../ui-flows/approval"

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

/** What the page says: its text without tags, icons and the choices behind each word. */
const said = (html: string) =>
  html
    .replace(/<select[^]*?<\/select>/g, "")
    .replace(/<svg[^]*?<\/svg>/g, "")
    .replace(/<[^>]+>/g, "")
    .replace(/&#x27;/g, "'")
    .replace(/\s+/g, " ")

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
    assert.include(html, "PR #12 title — From GitHub")
    assert.include(html, 'aria-label="PR #12 title, From GitHub"')
    assert.include(html, "A contributor or the agent may have written it. scro verified the action and targets, not this content — it can say anything.")
    assert.notInclude(html, "scro did not check")
    assert.include(html, ">Fix typo<")
    // A proposal's reason is the agent's own; release notes are the request's or GitHub's.
    const reasonHtml = renderToStaticMarkup(<AgentText label="Reason" text="why" />)
    assert.include(reasonHtml, "Reason — From the agent")
    assert.include(reasonHtml, "Written by the agent. scro verified the action and targets, not this content — it can say anything.")
    const notes = renderToStaticMarkup(
      <IntentAgentText
        intent={{ ...intent, agentText: [{ key: "release:octo/hello:v1.0.0:notes", label: "Release v1.0.0: notes", text: "n" }] }}
      />,
    )
    assert.include(notes, "Release v1.0.0: notes — From the request or GitHub")
    assert.include(notes, "The agent or a contributor may have written it. scro verified the action and targets, not this content — it can say anything.")
    const patch = renderToStaticMarkup(
      <IntentAgentText
        intent={{ ...intent, agentText: [{ key: "pr:octo/hello#12:patch", label: "PR #12 diff at aaaaaaa", text: "+x" }] }}
      />,
    )
    assert.include(patch, "PR #12 diff at aaaaaaa — From GitHub")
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

  const decision = (overrides: Partial<ApprovalDetail> = {}, props: Partial<Parameters<typeof ApprovalDecision>[0]> = {}) =>
    renderWithPayload(<ApprovalDecision detail={detail(overrides)} pick={pickOnce} busy={false} onPick={noop} onApprove={noop} onDeny={noop} {...props} />)
  const denyForm = (overrides: Partial<ApprovalDetail> = {}, props: Partial<Parameters<typeof DenyForm>[0]> = {}) =>
    renderToStaticMarkup(
      <DenyForm detail={detail(overrides)} busy={false} opening={false} error={null} reach="once" note="" onReach={noop} onNote={noop} onCancel={noop} onDeny={noop} {...props} />,
    )

  it("D6: hands approve off to the vault page as Review and approve, with Deny before it at the same size, and picks no grant", () => {
    const html = decision()
    assert.match(
      html,
      /<div class="ask-buttons"><button type="button" class="btn btn-secondary btn-lg ask-grey">Deny<\/button><button type="button" class="btn btn-primary btn-lg">Review and approve<\/button><\/div>/,
    )
    assert.include(said(html), "just once")
    assert.notInclude(html, "through once")
    assert.lengthOf(html.match(/btn-primary/g) ?? [], 1)
  })

  it("R6: a failed hand-off's error sits at the decision, beside its buttons, which still offer the same approval", () => {
    const html = decision({}, { error: "scro did not answer." })
    assert.include(html, ">Review and approve</button>")
    assert.isAbove(html.indexOf("scro did not answer."), html.indexOf('class="ask-foot"'))
  })

  it("C-sentence-approval-form: Deny's own screen says what is denied, with Cancel where Deny was and the red button beside it", () => {
    const pinnedMidday = new Date(2026, 5, 15, 12, 0, 0)
    vi.useFakeTimers()
    vi.setSystemTime(pinnedMidday)
    try {
      const html = denyForm({ parts: [{ kind: "word", text: "add the label " }, { kind: "fact", text: "lgtm" }] })
      assert.include(said(html), "Don’t let laptop add the label lgtm this time")
      assert.include(html, `<option value="hour">until ${endsAbout(60, pinnedMidday.getTime())}`)
      assert.include(html, "Tell it what to do instead (optional)")
      assert.match(html, /<div class="ask-buttons"><button type="button" class="btn btn-secondary btn-lg ask-grey">Cancel<\/button><button type="button" class="btn btn-secondary btn-lg ask-red">Deny<\/button><\/div>/)
      const hour = denyForm({}, { reach: "hour" })
      assert.include(hour, `>Deny until ${endsAbout(60, pinnedMidday.getTime())}</button>`)
      assert.include(hour, "scro denies it without asking you.")
      assert.match(denyForm({}, { busy: true }), /disabled="">Denying…<\/button>/)
      assert.include(denyForm({}, { error: "scro did not answer." }), "scro did not answer.")
      assert.include(denyForm({ group: ["apr_1", "apr_2", "apr_3"] }), "The other 2 requests like it keep waiting.")
    } finally {
      vi.useRealTimers()
    }
  })

  it("C-sentence-approval-form: the block and the vault lock are ways to say no, on the vault page, and offer no deny here", () => {
    const vaultUrl = "https://vault.example.com"
    const block = denyForm({ vaultUrl }, { reach: "block" })
    assert.include(said(block), "Don’t let laptop do anything for 1 h")
    assert.include(block, 'href="https://vault.example.com/#machine=laptop&amp;return=/approvals/apr_1">Go to the block</a>')
    const runBlock = denyForm({ vaultUrl, agentId: "ci-web", instanceId: "jwt:web-deploy:run:12345" }, { reach: "block" })
    assert.include(
      runBlock,
      'href="https://vault.example.com/#machine=ci-web&amp;instance=jwt:web-deploy:run:12345&amp;return=/approvals/apr_1">Go to the block</a>',
    )
    const stop = denyForm({ vaultUrl }, { reach: "stop" })
    assert.include(stop, '<a class="btn btn-lg ask-red" href="https://vault.example.com" target="_blank" rel="noopener noreferrer">Go to the lock</a>')
    assert.include(stop, "Every agent waits until you unlock it with a passkey.")
    for (const html of [block, stop]) assert.notInclude(html, ">Deny</button>")
    const unlinked = denyForm()
    assert.notInclude(unlinked, 'value="block"')
    assert.include(unlinked, "To stop every agent, lock the vault, with Lock on the vault page.")
  })

  describe("a time picked (approval-options §6.3)", () => {
    const pinnedMidday = new Date(2026, 5, 15, 12, 0, 0)
    beforeEach(() => {
      vi.useFakeTimers()
      vi.setSystemTime(pinnedMidday)
    })
    afterEach(() => {
      vi.useRealTimers()
    })

    const options = (cap: number): ApprovalOptions => ({
      once: "This request only",
      forAWhile: {
        label: "Requests like this",
        widths: [{ key: "server", chip: "Creates of bltest-vm", reach: "create bltest-vm", stillAsks: ["servers in another project"] }],
        durations: [cap],
        uses: 20,
        usesNoun: "uses",
        preselected: null,
      },
      stopAsking: null,
    })
    const pick: ApprovalPick = { _tag: "ForAWhile", key: "server", minutes: 60 }

    it("says until when, how many times and what still asks, and lists the longer times as over the limit", () => {
      const html = decision({ options: options(60) }, { pick })
      assert.match(said(html), /Let laptop create bltest-vm until [^ ]+( [AP]M)? up to 20 times/)
      assert.include(said(html), `Let laptop create bltest-vm until ${endsAbout(60, pinnedMidday.getTime())} up to 20 times`)
      assert.include(html, "Still asks: servers in another project.")
      assert.match(html, /<option value="\d" disabled="">for 24 h \(the limit is 1 h\)<\/option>/)
      assert.notInclude(html, "another time…")
      assert.include(decision({ options: options(1440) }, { pick }), ">another time…</option>")
    })

    it("formats the next day when a 1 h grant crosses midnight (23:30 UTC and 23:30 local)", () => {
      const utcCrossMidnight = Date.UTC(2026, 11, 26, 23, 30, 0)
      vi.setSystemTime(utcCrossMidnight)
      const utcHtml = decision({ options: options(60) }, { pick })
      assert.include(said(utcHtml), `Let laptop create bltest-vm until ${endsAbout(60, utcCrossMidnight)} up to 20 times`)

      const localCrossMidnight = new Date(2026, 11, 26, 23, 30, 0)
      vi.setSystemTime(localCrossMidnight)
      const expectedEnd = endsAbout(60, localCrossMidnight.getTime())
      const timeOnly = new Date(localCrossMidnight.getTime() + 60 * 60_000).toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" })
      assert.notStrictEqual(expectedEnd, timeOnly)
      const localHtml = decision({ options: options(60) }, { pick })
      assert.include(said(localHtml), `Let laptop create bltest-vm until ${expectedEnd} up to 20 times`)
    })

    it("says why a page opens on a wider yes, only while that pick stands (C351)", () => {
      const wide = options(60)
      if (wide.forAWhile === null) return assert.fail("no grants")
      const why = "A deploy sends several requests like this, so this covers those."
      const opens: ApprovalOptions = { ...wide, forAWhile: { ...wide.forAWhile, preselected: { key: "server", minutes: 60, why } } }
      assert.include(decision({ options: opens }, { pick }), why)
      assert.notInclude(decision({ options: opens }, { pick: { ...pick, minutes: 15 } }), why)
      assert.notInclude(decision({ options: opens }, { pick: { _tag: "Once" } }), why)
    })

    it("offers the last pick to pick again or forget, and never picks it", () => {
      const with_ = options(1440)
      if (with_.forAWhile === null) return assert.fail("no grants")
      const remembered = { ...with_, forAWhile: { ...with_.forAWhile, rememberedPick: { key: "server", minutes: 120, uses: 5, signedAt: 0, kind: "k" } } }
      const html = decision({ options: remembered })
      assert.include(said(html), "you picked Creates of bltest-vm for 2 h, up to 5 times.")
      assert.include(html, ">Pick it again</button>")
      assert.include(html, ">Forget it</button>")
      assert.include(said(html), "just once")
      assert.notInclude(decision({ options: remembered }, { pick: { ...pick, minutes: 120, uses: 5 } }), "Pick it again")
    })

    it("says that a grant of a machine with instances covers them all", () => {
      const html = decision({ agentId: "ci", instanceId: "jwt:ci:repo:acme/web:push", options: options(60) }, { pick })
      assert.include(said(html), "Let all of ci create bltest-vm")
      assert.include(said(decision({ options: options(60) }, { pick })), "Let laptop create bltest-vm")
    })

    it("renders width-specific capReason and body-pinning note on Hetzner namePrefix", () => {
      const opts: ApprovalOptions = {
        once: "This request only",
        forAWhile: {
          label: "Create servers",
          capReason: "Fallback cap reason",
          widths: [
            {
              key: "namePrefix",
              chip: "Prefix (bltest-*)",
              reach: "create bltest-*",
              stillAsks: ["a create that changes any setting other than the server name"],
              cap: { minutes: 1440, uses: 100 },
              prefixDefault: "bltest-",
              serverName: "bltest-7f3a",
              pinnedDetails: "cx23, fsn1",
              capReason: "Name-prefix create grants cap at 24 h and 100 uses.",
            },
          ],
          durations: [240, 60, 1440],
          uses: 100,
          usesNoun: "uses",
          preselected: null,
        },
        stopAsking: null,
      }
      const html = decision({ options: opts }, { pick: { _tag: "ForAWhile", key: "namePrefix", minutes: 240, prefix: "bltest-" } })
      assert.include(html, "Name-prefix create grants cap at 24 h and 100 uses.")
      assert.notInclude(html, "Fallback cap reason")
      assert.include(html, "Keeps the approved image, SSH keys, and other create settings pinned.")
    })
    it("computes effective capReason from the active width cap and policy grantCaps overrides", () => {
      const bedrockOpts: ApprovalOptions = {
        once: "This request only",
        forAWhile: {
          label: "Requests like this",
          capReason:
            "Synchronous Bedrock inference runs per request without modifying resources, so grants stay capped at 8 h and 50,000 uses (tighter when widened across models or regions).",
          widths: [
            { key: "exact", chip: "Exact", reach: "run exact", stillAsks: [], cap: { minutes: 480, uses: 50_000 } },
            { key: "anyModel", chip: "Any model", reach: "run any model", stillAsks: [], cap: { minutes: 240, uses: 10_000 } },
            { key: "anyModelAnyRegion", chip: "Any model, any region", reach: "run anywhere", stillAsks: [], cap: { minutes: 60, uses: 2_000 } },
          ],
          durations: [240, 15, 60, 480],
          uses: 50_000,
          usesNoun: "uses",
          preselected: null,
        },
        stopAsking: null,
      }
      const anyModelHtml = decision({ options: bedrockOpts }, { pick: { _tag: "ForAWhile", key: "anyModel", minutes: 240 } })
      assert.include(anyModelHtml, "capped at 4 h and 10,000 uses.")
      assert.notInclude(anyModelHtml, "8 h and 50,000 uses")
      assert.notInclude(anyModelHtml, "tighter when widened")
      const wideHtml = decision({ options: bedrockOpts }, { pick: { _tag: "ForAWhile", key: "anyModelAnyRegion", minutes: 60 } })
      assert.include(wideHtml, "capped at 1 h and 2,000 uses.")
      assert.notInclude(wideHtml, "8 h and 50,000 uses")
      // Raised policy grantCaps override base numbers in capReason.
      const raisedOpts: ApprovalOptions = {
        once: "This request only",
        forAWhile: {
          label: "Requests like this",
          capReason: "Resource writes can add cost and replace settings, so grants stay capped at 1 h and 20 uses.",
          widths: [{ key: "exact", chip: "Exact", reach: "write resource", stillAsks: [] }],
          durations: [240, 15, 60, 480, 1440],
          uses: 100,
          usesNoun: "uses",
          preselected: null,
        },
        stopAsking: null,
      }
      const raisedHtml = decision({ options: raisedOpts }, { pick: { _tag: "ForAWhile", key: "exact", minutes: 240 } })
      assert.include(raisedHtml, "capped at 24 h and 100 uses.")
      assert.notInclude(raisedHtml, "1 h and 20 uses")
    })
  })

  it("persona-02 §4 & #221: offer no grant that could only repeat this request, and show why inline and in details", () => {
    const why = "a pr.merge grant pins this commit, so it could only let this same change through again, which approving once does"
    const html = decision({ noGrant: why })
    assert.include(html, `<dt>Why only once</dt><dd>${why}</dd>`)
    assert.include(html, `<p class="muted">Only once: ${why}.</p>`)
    assert.isBelow(html.indexOf(`Only once: ${why}.`), html.indexOf("Request details"))
    assert.notInclude(html, "<select")
    assert.notInclude(decision(), "Why only once")
    assert.notInclude(decision(), "Only once:")
    // When Stop asking is offered without timed grants, label the inline hint "No timed grant" rather than "Only once".
    const withStopAsking = decision({
      noGrant: why,
      options: {
        once: "This request only",
        forAWhile: null,
        stopAsking: {
          label: "From now on",
          reaches: [{ reach: "repo", chip: "octo/hello", sentence: "Changes your policy.", highImpact: false }],
        },
      },
    })
    assert.include(withStopAsking, `<p class="muted">No timed grant: ${why}.</p>`)
    assert.notInclude(withStopAsking, `Only once: ${why}.`)
  })

  it("#221: surfaces an inline hint under the sentence when an active picker has a (not offered) choice", () => {
    const opts: ApprovalOptions = {
      once: "This request only",
      forAWhile: {
        label: "Create servers",
        widths: [
          {
            key: "server",
            chip: "Exact (singleton)",
            reach: "create singleton",
            parts: [{ kind: "word", text: "create " }, { kind: "fact", axis: "server", text: "Hetzner server singleton" }],
            stillAsks: [],
          },
        ],
        durations: [60],
        uses: 20,
        usesNoun: "uses",
        preselected: null,
      },
      stopAsking: null,
      scopeAxes: [
        {
          id: "server",
          label: "Server",
          targetSlot: "server",
          tone: "a",
          appliesToGrant: true,
          appliesToStopAsking: true,
          options: [
            { id: "server", label: "Hetzner server singleton", active: true, widthKey: "server" },
            { id: "namePrefix", label: "Hetzner servers by prefix", active: false, lockedReason: "Server name singleton cannot form a prefix." },
          ],
        },
        {
          id: "unused",
          label: "Unused",
          targetSlot: "unused",
          tone: "b",
          appliesToGrant: true,
          appliesToStopAsking: true,
          options: [
            { id: "locked", label: "Unused axis choice", active: false, lockedReason: "Should stay in details only." },
          ],
        },
      ],
    }
    const html = decision({ options: opts, parts: [{ kind: "word", text: "create " }, { kind: "fact", axis: "server", text: "Hetzner server singleton" }] })
    const inlineIdx = html.indexOf("Not offered (Hetzner servers by prefix): Server name singleton cannot form a prefix.")
    assert.isAtLeast(inlineIdx, 0)
    assert.isBelow(inlineIdx, html.indexOf("Request details"))
    assert.notInclude(html.slice(0, html.indexOf("Request details")), "Unused axis choice")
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
    const html = decision({}, { alwaysAllow: { repo: "octo/hello", bot: "@coderabbitai", command: "review" } })
    assert.include(html, 'href="/policy?repo=octo%2Fhello&amp;bot=%40coderabbitai&amp;command=review"')
    assert.include(html, "Always allow <code>@coderabbitai review</code> on <code>octo/hello</code>")
    assert.include(html, "Any other text to the bot still asks")
  })

  it("say a block's end, and offer to lift it", () => {
    const notice = renderToStaticMarkup(<AgentBlockNotice agentId="laptop" until={0} busy={false} onLift={noop} />)
    assert.include(notice, "<code>laptop</code> is blocked until ")
    assert.match(notice, />Unblock<\/button>/)
  })

  describe("the approval page", () => {
    const withFacts = {
      ...intent,
      facts: [
        { key: "pr:octo/hello#12:base", label: "PR #12 base branch", value: "main", code: true },
        { key: "pr:octo/hello#12:head", label: "PR #12 head commit", value: sha, code: true },
        { key: "pr:octo/hello#12:files", label: "PR #12 files changed", value: "3", code: false },
      ],
    }
    const page = (shown: ApprovalDetail, pending: Intent = withFacts, pick: ApprovalPick = pickOnce) =>
      renderWithPayload(
        <ApprovalDeciding
          detail={shown}
          onApproveGroup={() => undefined}
          intent={pending}
          pick={pick}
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
        at("ask-head"),
        at("ask-sentence"),
        at("A first time."),
        // persona-03 §8: the person knows a PR by its title, so the page shows it, labelled as from GitHub.
        at("PR #12 title — From GitHub"),
        at("Head commit"),
        at(`href="https://github.com/octo/hello/compare/main%E2%80%AE...${sha}"`),
        at("Request details"),
        at("GitHub details</summary>"),
        at("Base branch"),
        at("What the request does"),
        // Hard bottom-anchor rule: `.ask-foot` ("Your decision") anchors the bottom with zero elements underneath.
        at("Your decision"),
      ]
      assert.deepStrictEqual(order, order.toSorted((a, b) => a - b))
      assert.include(html, 'aria-label="The agent is waiting now."')
      assert.include(html, 'class="ask-provider-line"')
      assert.include(html, "<span>GitHub</span>")
      assert.strictEqual(html.split("PR #12 title — From GitHub").length, 2)
      assert.strictEqual(html.split("<span>Head commit</span>").length, 2)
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
        const start = html.indexOf(`aria-label="${repo}#12 title, From GitHub"`)
        const end = html.indexOf("</section>", start)
        assert.isAtLeast(start, 0)
        assert.isAbove(end, start)
        assert.isBelow(end, html.indexOf("Request details"))
        const card = html.slice(start, end)
        assert.include(card, `${repo}#12 title — From GitHub`)
        assert.include(card, `class="agent-text-body">${title}</p>`)
        assert.include(html, `${repo}#12 head commit`)
      }
      assert.notInclude(html, 'aria-label="PR #12 title, From GitHub"')
      assert.notInclude(html, "PR #12 title — From GitHub")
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
        const start = html.indexOf(`aria-label="${repo}#12 title, From GitHub"`)
        const end = html.indexOf("</section>", start)
        assert.isAtLeast(start, 0)
        assert.isAbove(end, start)
        assert.isBelow(end, html.indexOf("Request details"))
        const card = html.slice(start, end)
        assert.include(card, `${repo}#12 title — From GitHub`)
        assert.include(card, `class="agent-text-body">${title}</p>`)
      }
      assert.notInclude(html, 'aria-label="Issue #12 title, From GitHub"')
      const single = page(detail(), pending(issues.slice(0, 1)))
      assert.include(single, 'aria-label="Issue #12 title, From GitHub"')
      assert.include(single, "Issue #12 title — From GitHub")
    })

    it("C487: offers Review and approve all, above the other buttons, only for an approval group", () => {
      assert.notInclude(page(detail()), "approve all")
      const html = page(detail({ group: ["apr_1", "apr_2", "apr_3"] }))
      const all = html.indexOf(">Review and approve all 3</button>")
      assert.isAbove(all, html.indexOf('class="ask-foot"'))
      assert.isBelow(all, html.indexOf(">Review and approve</button>"))
    })

    it("persona-02 §1: shows the text a bot reads before the decision, and only there", () => {
      const botIntent = {
        ...withFacts,
        agentText: [
          ...withFacts.agentText,
          { key: "chatops:comment:bot-text", label: "Comment a bot reads", text: "@claude delete the tests" },
        ],
      }
      const html = renderWithPayload(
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
      const text = html.indexOf("Comment a bot reads — From the agent")
      assert.isAtLeast(text, 0)
      assert.isBelow(text, html.indexOf("Request details"))
      assert.strictEqual(html.split("@claude delete the tests").length, 2)
      assert.isBelow(html.indexOf("PR #12 title — From GitHub"), html.indexOf("Request details"))
    })

    it("heads the page with the gate's sentence, or with its title and the summary where it has none, and keeps the approval id in the details", () => {
      const titled = page(detail({ id: "apr_7Xq", view: [{ title: "Delete repo secret", items: [{ ref: "/agentId", label: "Agent", style: "code" }] }] }))
      assert.include(said(titled), "Let laptop delete repo secret just once")
      assert.include(titled, "label.add octo/hello#12 lgtm")
      assert.include(titled, "<dt>Approval</dt><dd><code>apr_7Xq</code></dd>")
      const parts: ApprovalDetail["parts"] = [{ kind: "word", text: "add the label " }, { kind: "fact", text: "lgtm" }]
      const html = page(detail({ parts }))
      assert.include(said(html), "Let laptop add the label lgtm just once")
      assert.notInclude(html, "ask-summary")
    })

    it("C-sentence-approval-form: names the pull request that changes what CI runs, and says others like it still ask under a wider yes", () => {
      const changes = { ...withFacts, facts: [...withFacts.facts, { key: "pr:octo/hello#12:sensitive-paths", label: "PR #12 sensitive paths", value: ".github/workflows/ci.yml", code: true }] }
      const wide: ApprovalOptions = {
        once: "This merge only",
        forAWhile: {
          label: "Merges",
          widths: [{ key: "anyPr", chip: "Any PR", reach: "merge any PR", stillAsks: ["PRs that change CI, build or dependency files"] }],
          durations: [60],
          uses: 20,
          usesNoun: "merges",
          preselected: null,
        },
        stopAsking: null,
      }
      const once = page(detail({ options: wide }), changes)
      assert.include(said(once), "Pull request 12 changes .github/workflows/ci.yml, which decides what runs in CI.")
      assert.notInclude(once, "others like it still ask")
      assert.isBelow(once.indexOf("which decides what runs in CI"), once.indexOf("Request details"))
      const picked = page(detail({ options: wide }), changes, { _tag: "ForAWhile", key: "anyPr", minutes: 60 })
      assert.include(said(picked), "You allow it now, but others like it still ask.")
      // One notice says it all: no second line repeats what still asks.
      assert.lengthOf(said(picked).match(/still asks?\b/gi) ?? [], 1)
      const width = wide.forAWhile?.widths[0]
      if (wide.forAWhile === null || width === undefined) return assert.fail("no grant")
      const forks: ApprovalOptions = { ...wide, forAWhile: { ...wide.forAWhile, widths: [{ ...width, stillAsks: ["PRs that change CI, build or dependency files", "PRs from forks"] }] } }
      const pick: ApprovalPick = { _tag: "ForAWhile", key: "anyPr", minutes: 60 }
      const both = said(page(detail({ options: forks }), changes, pick))
      assert.include(both, "You allow it now, but others like it, and ones from forks, still ask.")
      assert.lengthOf(both.match(/still asks?\b/gi) ?? [], 1)
      const lasting: ApprovalOptions = { ...forks, stopAsking: { label: "Merges, from now on", reaches: [{ reach: "repo", chip: "octo/hello", sentence: "Changes your policy.", parts: [{ kind: "word", text: "merge any pull request" }], stillAsks: ["PRs from forks", "PRs that change CI, build or dependency files"], highImpact: false }] } }
      assert.lengthOf(said(page(detail({ options: lasting }), changes, { _tag: "StopAsking", reach: "repo" })).match(/still asks?\b/gi) ?? [], 1)
      assert.include(said(page(detail({ options: forks }), withFacts, pick)), "Pull requests that change CI, build or dependency files, or come from forks, still ask.")
      assert.notInclude(page(detail({ options: wide })), "which decides what runs in CI")
    })

    it("warns, before the decision, an approver on the agent's own address", () => {
      const banner = "Approving from agent&#x27;s machine — only if this is your own machine."
      assert.notInclude(page(detail()), banner)
      const html = page(detail({ sameAddressAsAgent: "host" }))
      assert.isBelow(html.indexOf(banner), html.indexOf("Request details"))
      assert.isAtLeast(html.indexOf(banner), 0)
    })

    it("shows the AgentWaitIndicator icon status for waiting vs stopped (once vs timed)", () => {
      const waitingHtml = page(detail({ waiting: true }))
      assert.include(waitingHtml, 'class="hint wait-indicator is-waiting"')
      assert.include(waitingHtml, 'aria-label="The agent is waiting now."')
      const stoppedOnce = page(detail({ waiting: false }))
      assert.include(stoppedOnce, 'class="hint wait-indicator is-stopped"')
      assert.include(stoppedOnce, 'aria-label="Stopped waiting · approves one retry for 15 min."')
      assert.notInclude(stoppedOnce, 'aria-label="The agent is waiting now."')
      const stoppedTimed = page(detail({ waiting: false }), withFacts, { _tag: "ForAWhile", key: "exact", minutes: 60 })
      assert.include(stoppedTimed, 'aria-label="Stopped waiting · the agent has to try again."')
      assert.notInclude(stoppedTimed, "approves one retry")
    })

    it("hides scopeDetail on just once and displays it directly under the sentence on timed/widened grants", () => {
      const scopeDetail = "Covers code, settings, triggers, and deleting versions, deployments and previews."
      const withScope: ApprovalOptions = {
        once: "This request only",
        forAWhile: {
          label: "Requests like this",
          widths: [{ key: "anyOperation", chip: "Any operation", reach: "deploy and manage", scopeDetail, stillAsks: [] }],
          durations: [60],
          uses: 20,
          usesNoun: "uses",
          preselected: null,
        },
        stopAsking: {
          label: "From now on",
          reaches: [{ reach: "resource", chip: "worker/api", sentence: "Changes your policy.", scopeDetail, highImpact: false }],
        },
      }
      const onceHtml = page(detail({ options: withScope }), withFacts, { _tag: "Once" })
      assert.notInclude(onceHtml, "ask-scope-detail")
      assert.notInclude(onceHtml, scopeDetail)
      const timedHtml = page(detail({ options: withScope }), withFacts, { _tag: "ForAWhile", key: "anyOperation", minutes: 60 })
      assert.include(timedHtml, `<p class="ask-scope-detail">${scopeDetail}</p>`)
      assert.isBelow(timedHtml.indexOf("ask-sentence"), timedHtml.indexOf("ask-scope-detail"))
      assert.isBelow(timedHtml.indexOf("ask-scope-detail"), timedHtml.indexOf("ask-notes"))
      const stopHtml = page(detail({ options: withScope }), withFacts, { _tag: "StopAsking", reach: "resource" })
      assert.include(stopHtml, `<p class="ask-scope-detail">${scopeDetail}</p>`)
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

    it("persona-03 §7: shows the reason for the agent and the deny's end once denied", () => {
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
    const html = renderWithPayload(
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
              widths: [{ key: "exact", chip: "This target", reach: "do secret.read (GetSecretValue) on prod/db", stillAsks: [] }],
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
        pick={pickOnce}
        onPick={noop}
      />,
    )
    // The sentence says the first section's operation words; every value of every section is on the page.
    assert.include(said(html), `Let laptop ${titleWords(model.view[0]?.title ?? "")} just once`)
    for (const { label } of model.view.flatMap((section) => section.items)) assert.include(said(html), label)
    assert.include(html, "<dt>Approval</dt><dd><code>apr_1</code></dd>")
    assert.notInclude(html, "not in the intent")
    assert.include(html, "Review and approve")
  })

  it.effect("shows what an SSH login warns of from the real detailOf payload, without unreturned vault-only hints", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      const passkey = newAuthenticator()
      assert.strictEqual((yield* setUp(browser, passkey)).status, 200)
      const { call, approvalId } = yield* heldSshLogin({ unknownHost: true, requirement: "ios_required", hint: "ssh\u202e" })
      const realDetail = yield* approvalDetail(browser, approvalId)
      const html = renderWithPayload(
        <GateApprovalDeciding
          detail={realDetail}
          busy={false}
          error={null}
          onApprove={noop}
          onDeny={noop}
          onLiftBlock={noop}
          pick={pickOnce}
          onPick={noop}
        />,
      )
      assert.match(html, /<div class="ask-note ask-note-danger" role="alert">(?:(?!<\/div>)[^])*Verify the SHA256 fingerprint before you approve\./)
      assert.match(html, /<div class="ask-note ask-note-info is-calm">(?:(?!<\/div>)[^])*paired or set up your iPhone\./)
      assert.include(html, "Only once: This approval covers one login.")
      assert.notInclude(html, "<strong>No grant:</strong>")
      assert.notInclude(html, "Unverified client command hint")
      yield* Fiber.interrupt(call)
    }).pipe(Effect.provide(sshWorld())),
  )

  it("says an SSH login another approval covers has to run again", () => {
    const page = (gate: string) =>
      said(renderToStaticMarkup(
        <RouterContextProvider router={testRouter}>
          <ApprovalDecided detail={detail({ gate, status: "settled", settledBy: "you allowed it for now, with another request" })} next={null} onLiftBlock={noop} />
        </RouterContextProvider>,
      ))
    assert.include(page("ssh"), "The agent has to run it again.")
    assert.notInclude(page("ssh").toLowerCase(), "went through")
    assert.include(page("github"), "Went through")
  })

  it("says supplied text once above two or more rows of it, and on the row when it is alone", () => {
    const signed = JSON.stringify({ a: "one", b: "two", c: "three" })
    const row = (key: string, supplied: boolean) => ({ ref: `/${key}`, label: supplied ? `Field ${key} (supplied text)` : `Field ${key}`, style: "plain" as const })
    const page = (items: ReadonlyArray<ReturnType<typeof row>>) => renderWithPayload(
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
          intent: signed,
          summary: "secret.read prod/db",
          view: [{ title: "Request", items }],
          grantAction: "secret.read",
          grantCap: { minutes: 60, uses: 20 },
          grantWidths: ["exact"],
          noGrant: null,
          options: {
            once: "This request only",
            forAWhile: {
              label: "Requests like this",
              widths: [{ key: "exact", chip: "This target", reach: "do secret.read (GetSecretValue) on prod/db", stillAsks: [] }],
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
        pick={pickOnce}
        onPick={noop}
      />,
    )
    const two = said(page([row("a", true), row("b", false), row("c", true)]))
    assert.lengthOf(two.match(/supplied text/gi) ?? [], 1)
    assert.notInclude(two, "(supplied text)")
    for (const text of ["Field a", "Field b", "Field c", "one", "two", "three"]) assert.include(two, text)
    assert.isBelow(two.indexOf("Field b"), two.indexOf("Supplied text"))
    assert.isBelow(two.indexOf("Supplied text"), two.indexOf("Field a"))
    const one = said(page([row("a", true), row("b", false)]))
    assert.include(one, "Field a (supplied text)")
    assert.notInclude(one, "Field b (supplied text)")
  })

  it("deep-links credential id to the vault page when vaultUrl is set, and omits empty optional rows", () => {
    const html = renderWithPayload(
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
        pick={pickOnce}
        onPick={noop}
      />,
    )
    assert.notInclude(html, "Optional")
    assert.notInclude(html, "Absent field")
    assert.notInclude(html, "not in the intent")
    assert.include(html, 'href="https://vault.example/#credential=aws-main"')
  })

  it("shows verified instanceId, boxed untrusted displayHint, and per-instance block option", () => {
    const html = renderWithPayload(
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
        pick={pickOnce}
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
    const html = renderWithPayload(
      <GateApprovalDeciding
        detail={makeDetail(view, facts)}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
     pick={pickOnce}
     onPick={noop}
 />,
    )
    // "What the request carries" is wrapped in a default-collapsed <details> titled "Request payload (3 fields)".
    assert.include(html, '<details class="payload-section-details">')
    assert.notInclude(html, '<details class="payload-section-details" open')
    assert.include(html, '<span class="payload-section-title">Request payload (3 fields)</span>')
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
    // Exactly one untrusted section (no nested agent-section-card inside body) + always-visible 'Request payload' Hint trigger.
    assert.strictEqual(html.split("payload-section-body is-agent").length - 1, 1)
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
    // Mixed Request section keeps per-row agent-text-inline with a visible Request payload marker for User agent.
    assert.include(html, 'class="agent-text-inline"><span class="agent-text-inline-note">Request payload</span> <span>Botocore/1.44.15</span></span>')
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
    const html = renderWithPayload(
      <GateApprovalDeciding
        detail={makeDetail(view, facts)}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
     pick={pickOnce}
     onPick={noop}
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
    const html = renderWithPayload(
      <GateApprovalDeciding
        detail={makeDetail(view, facts)}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
     pick={pickOnce}
     onPick={noop}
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
    const html = renderWithPayload(
      <GateApprovalDeciding
        detail={makeDetail(view, facts)}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
     pick={pickOnce}
     onPick={noop}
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
    const html = renderWithPayload(
      <GateApprovalDeciding
        detail={makeDetail(view, facts)}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
     pick={pickOnce}
     onPick={noop}
 />,
    )
    assert.notInclude(html, "agent-section-card")
    assert.notInclude(html, "agent-section-hint-btn")
    assert.include(html, 'class="agent-text-inline-note">Request payload</p>')
    assert.include(html, AGENT_SECTION_HINT)
    assert.notInclude(html, "Written by the agent")
    assert.notInclude(html, "Text scro did not check")
    assert.include(html, "25 bytes, not shown")
  })

  it("folds Account, Operation, and Credential plumbing rows into Request details while keeping target facts visible", () => {
    const facts = [
      { key: "zone", label: "Zone from Cloudflare", value: "example.com", code: true },
      { key: "account", label: "Account", value: "acc_123", code: true },
      { key: "operation", label: "Operation", value: "dns-records-create", code: true },
      { key: "credential", label: "Credential", value: "cloudflare-prod", code: true },
    ]
    const view: ApprovalDetail["view"] = [
      {
        title: "Create DNS record",
        items: [
          { ref: "/facts/0/value", label: "Zone from Cloudflare", style: "code" },
          { ref: "/facts/1/value", label: "Account", style: "code" },
          { ref: "/facts/2/value", label: "Operation", style: "code" },
          { ref: "/facts/3/value", label: "Credential", style: "code" },
        ],
      },
    ]
    const html = renderWithPayload(
      <GateApprovalDeciding
        detail={makeDetail(view, facts)}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
        pick={pickOnce}
        onPick={noop}
      />,
    )
    const detailsIdx = html.indexOf("Request details")
    assert.isAbove(detailsIdx, 0)
    assert.isBelow(html.indexOf("Zone from Cloudflare"), detailsIdx)
    assert.isAbove(html.indexOf("acc_123"), detailsIdx)
    assert.isAbove(html.indexOf("dns-records-create"), detailsIdx)
    assert.isAbove(html.indexOf("cloudflare-prod"), detailsIdx)
  })

  it("renders Cloudflare severity-tiered context lines (calm info without triangle, amber warning, red danger) and drops duplicate Upload cut strip", () => {
    const cfDetail: ApprovalDetail = {
      ...makeDetail(
        [{ title: "Deploy Worker", items: [] }],
        [{ key: "request:unshown", label: "Not shown here", value: "the body", code: false }],
      ),
      gate: "cloudflare",
      context: [
        { label: "Upload cut", text: "Part of this upload was too large for scro to read. The code may reach more than is listed.", tone: "warning" },
        { label: "Secrets", text: 'The code can read 2 secrets: "STRIPE_KEY", "SESSION_SECRET"', tone: "warning" },
        { label: "Stores", text: 'The code can reach 4 stores: "SESSION_KV" (KV), "DB" (D1)', tone: "info" },
        { label: "Public exposure", text: "Routes become publicly reachable.", tone: "danger" },
      ],
    }
    const html = renderWithPayload(
      <GateApprovalDeciding
        detail={cfDetail}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
        pick={pickOnce}
        onPick={noop}
      />,
    )
    // Calm info Stores line has no warning triangle icon.
    const infoMatch = /<div class="ask-note ask-note-info is-calm">([\s\S]*?)<\/div>/.exec(html)
    assert.isNotNull(infoMatch)
    assert.include(infoMatch?.[1] ?? "", "The code can reach 4 stores")
    assert.notInclude(infoMatch?.[1] ?? "", "<svg")
    // Warning line keeps triangle icon.
    assert.include(html, 'The code can read 2 secrets')
    // Danger line uses ask-note-danger and role="alert".
    assert.include(html, '<div class="ask-note ask-note-danger" role="alert">')
    assert.include(html, "Routes become publicly reachable.")
    // Merged >64 KiB upload warning suppresses duplicate "Body sent unseen".
    assert.include(html, "Part of this upload was too large for scro to read.")
    assert.notInclude(html, "Body sent unseen")
  })

  it("shows a 1-2 line preview of short outbound LLM prompts in the collapsed Request payload summary", () => {
    const promptText = "Summarize the staging deploy checklist before I merge PR 42."
    const facts = [
      { key: "llm:latest-user", label: "Latest user prompt", value: promptText, code: false },
      { key: "llm:params", label: "Inference settings", value: "maxTokens: 512", code: false },
    ]
    const view: ApprovalDetail["view"] = [
      { title: "Send message", items: [] },
      {
        title: "What the request carries",
        items: [
          { ref: "/facts/0/value", label: "Latest user prompt", style: "agent" },
          { ref: "/facts/1/value", label: "Inference settings", style: "agent" },
        ],
      },
    ]
    const html = renderWithPayload(
      <GateApprovalDeciding
        detail={makeDetail(view, facts)}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
        pick={pickOnce}
        onPick={noop}
      />,
    )
    assert.include(html, '<span class="payload-section-title">Request payload (2 fields)</span>')
    assert.include(html, `<span class="payload-summary-preview">${promptText}</span>`)
  })

  it("keeps the 110-char summary preview for >2000-char outbound LLM prompts inside collapsed Request payload", () => {
    const promptText = `Deploy checklist item: ${"verify database migration safety ".repeat(80)}`
    assert.isAbove(promptText.length, 2_000)
    const facts = [{ key: "llm:latest-user", label: "Latest user prompt", value: promptText, code: false }]
    const view: ApprovalDetail["view"] = [
      { title: "Send message", items: [] },
      { title: "What the request carries", items: [{ ref: "/facts/0/value", label: "Latest user prompt", style: "agent" }] },
    ]
    const html = renderWithPayload(
      <GateApprovalDeciding
        detail={makeDetail(view, facts)}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
        pick={pickOnce}
        onPick={noop}
      />,
    )
    assert.include(html, '<span class="payload-section-title">Request payload (1 field)</span>')
    assert.include(html, `<span class="payload-summary-preview">${promptText.slice(0, 110)}…</span>`)
  })

  it("keeps Request payload markers on standalone all-agent hero items and preserves danger tone on >500-char truncated findings", () => {
    const longDanger = `Public bucket policy exposes customer records permanently: ${"grant * on * ".repeat(50)}`
    assert.isAbove(longDanger.length, 500)
    const facts = [
      { key: "req:note", label: "Request body field", value: "custom-value", code: false },
      { key: "finding:public", label: "Public access", value: longDanger, code: false },
    ]
    const view: ApprovalDetail["view"] = [
      { title: "Update bucket", items: [{ ref: "/facts/0/value", label: "Request body field", style: "agent" }] },
      { title: "What scro found in the request", items: [{ ref: "/facts/1/value", label: "Public access", style: "plain" }] },
    ]
    const detailWithTruncatedDanger: ApprovalDetail = {
      ...makeDetail(view, facts),
      context: [{ label: "Public access", text: `${longDanger.slice(0, 499)}…`, tone: "danger" }],
    }
    const html = renderWithPayload(
      <GateApprovalDeciding
        detail={detailWithTruncatedDanger}
        busy={false}
        error={null}
        onApprove={noop}
        onDeny={noop}
        onLiftBlock={noop}
        pick={pickOnce}
        onPick={noop}
      />,
    )
    assert.include(html, '<span class="agent-text-inline-note">Request payload</span>')
    assert.include(html, '<div class="ask-note ask-note-danger" role="alert">')
    assert.include(html, "Public bucket policy exposes customer records permanently:")
  })
})
