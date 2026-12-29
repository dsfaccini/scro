import { defaultPolicy, type Policy, type PolicyEdit, type Rule } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { renderToStaticMarkup } from "react-dom/server"
import { awsActionNames, awsActions, awsDefaultPolicy, awsPolicyChange, awsPolicyRules, type AwsRule, awsRuleWarnings } from "@scro/core/aws"
import type { GateReview } from "../lib/api"
import { awsRuleLoopholes } from "../lib/aws-policy-view"
import { actionLoophole, actionLoopholeWith, gateChangeLines, gateRuleWarnings, ruleLoopholesWith } from "../lib/policy-view"
import { AgentText } from "./AgentText"
import { Loading, pickLoader } from "./Loader"
import { LoopholeWarnings } from "./LoopholeWarnings"
import { NotificationKinds } from "./Notifications"
import { BackupPasskey, backupPasskeyDue, unlocksAllSync } from "./BackupPasskey"
import { Adoption, CredentialRows, prefilledId } from "./Onboarding"
import { AddRule, PolicyView } from "./PolicyView"
import { ProposalEdits } from "./ProposalEdits"
import { ProposalStatus } from "./ProposalStatus"
import { RejectProposal } from "./RejectProposal"
import { ChangesAndSign, ReviewAndSign } from "./ReviewAndSign"
import { EndedList, HistoryList } from "./Activity"
import { ProviderLabel } from "./ProviderIcon"
import { gateName } from "../lib/gate-name"
import { Hint, type HintEvent, type HintState, nextHint } from "./ui"
import { VaultLockNotice } from "./VaultLock"

const acme = defaultPolicy(["acme"])

describe("components", () => {
  it("C-brand-loaders: a wait says its words, keeps the loader's box from the first paint and hides it from a screen reader", () => {
    for (const html of [renderToStaticMarkup(<Loading />), renderToStaticMarkup(<Loading page />)]) {
      assert.include(html, 'role="status"')
      assert.include(html, '<span class="loader" aria-hidden="true"></span><span>Loading…</span>')
      // The server cannot know the browser's pick, so it draws none.
      assert.notInclude(html, "data-kind")
    }
    assert.deepStrictEqual([0, 0.32, 0.34, 0.66, 0.67, 0.999].map(pickLoader), ["turn", "turn", "trace", "trace", "relay", "relay"])
  })

  it("the notifications dialog lists the kinds before they are on, and offers a switch per kind once they are", () => {
    const off = renderToStaticMarkup(<NotificationKinds on={false} muted={[]} busy={false} onChange={() => undefined} />)
    assert.notInclude(off, "checkbox")
    for (const name of ["Approvals", "Proposals", "Lock alerts", "Expiry alerts", "Keys", "Passkey offers", "Unfreeze requests", "Workflow scan"]) assert.include(off, `<strong>${name}</strong>`)
    const on = renderToStaticMarkup(<NotificationKinds on muted={["proposal"]} busy={false} onChange={() => undefined} />)
    assert.strictEqual(on.match(/type="checkbox"/g)?.length, 8)
    assert.strictEqual(on.match(/checked=""/g)?.length, 7)
    assert.match(on, /<input type="checkbox"\/><span><strong>Proposals<\/strong>/)
  })

  it("a locked vault's banner says what the lock stops and offers the one unlock on the vault page", () => {
    const sinceStart = renderToStaticMarkup(<VaultLockNotice lock="lockedSinceStart" busy={false} error={null} onUnlock={() => undefined} />)
    assert.include(sinceStart, "The vault is locked.")
    assert.include(sinceStart, "The proxy process restarted.")
    assert.include(sinceStart, "requests and approvals fail.")
    assert.include(sinceStart, "Unlock on the vault page")
    assert.strictEqual(sinceStart.match(/<button/g)?.length, 1)
    const locked = renderToStaticMarkup(<VaultLockNotice lock="locked" busy error="scro did not answer." onUnlock={() => undefined} />)
    assert.include(locked, "Agents&#x27; requests fail until you unlock it.")
    assert.notInclude(locked, "restarted")
    // C218: the tapped unlock keeps its place and its words until the page leaves.
    assert.match(locked, /<button type="button" class="btn btn-primary" disabled="" aria-busy="true">Unlock on the vault page<\/button>/)
    assert.include(locked, "scro did not answer.")
  })

  it("persona-03 §2: the backup passkey prompt asks for a second passkey that unlocks, on the vault page, and says what losing every one costs", () => {
    const linked = renderToStaticMarkup(<BackupPasskey vaultUrl="https://vault.example.com/" />)
    assert.include(linked, "there is no recovery code")
    assert.include(linked, "on another device or a security key")
    assert.include(linked, 'href="https://vault.example.com/#passkeys"')
    const unlinked = renderToStaticMarkup(<BackupPasskey vaultUrl={null} />)
    assert.include(unlinked, "Set SCRO_GATE_VAULT_URL")
  })

  it("renders unified caller surface labels across ProviderLabel and renames route to API key", () => {
    assert.strictEqual(gateName("route"), "API key")
    const routeHeader = renderToStaticMarkup(<ProviderLabel gate="route" />)
    assert.include(routeHeader, "<span>API key</span>")
    assert.notInclude(routeHeader, ">Route<")
    const llmHeader = renderToStaticMarkup(<ProviderLabel gate="llm" providerHint={[{ label: "Provider", text: "openai" }]} />)
    assert.include(llmHeader, "<span>OpenAI · API key</span>")
    const llmFallback = renderToStaticMarkup(<ProviderLabel gate="llm" />)
    assert.include(llmFallback, "<span>Direct LLM · API key</span>")
    const mcpHeader = renderToStaticMarkup(<ProviderLabel gate="mcp" />)
    assert.include(mcpHeader, 'class="surface-tag" aria-hidden="true">MCP</span>')
    assert.include(mcpHeader, "<span>MCP server</span>")
    const pgHeader = renderToStaticMarkup(<ProviderLabel gate="pg" />)
    assert.include(pgHeader, "<span>PostgreSQL · MCP</span>")
    const routeCompact = renderToStaticMarkup(<ProviderLabel gate="route" compact />)
    assert.include(routeCompact, 'class="surface-tag" data-tip="API key"')
    assert.include(routeCompact, '>KEY</span>')
    const mcpCompact = renderToStaticMarkup(<ProviderLabel gate="mcp" compact />)
    assert.include(mcpCompact, 'class="surface-tag" data-tip="MCP server"')
    assert.include(mcpCompact, '>MCP</span>')
    assert.isFunction(HistoryList)
    assert.isFunction(EndedList)
  })

  it("F2: the backup passkey prompt waits for the first approval, and stops at two passkeys that unlock", () => {
    const passkey = (kind: "unlocks" | "approves only", id: string) => ({ id, name: `${kind} ${id}`, kind, createdAt: "2026-11-25T09:00:00Z", current: false })
    const one = { available: true, passkeys: [passkey("unlocks", "a"), passkey("approves only", "b")] }
    assert.isFalse(backupPasskeyDue(false, one))
    assert.isTrue(backupPasskeyDue(true, one))
    assert.isFalse(backupPasskeyDue(true, { available: true, passkeys: [passkey("unlocks", "a"), passkey("unlocks", "c")] }))
    // Before the first unlock since the proxy process started, the gate cannot read the list, and asks nothing.
    assert.isFalse(backupPasskeyDue(true, { available: false, passkeys: [] }))
  })

  it("G7: the backup passkey prompt stays while every passkey that unlocks can sync, and says so", () => {
    const passkey = (id: string, canSync?: boolean) => ({ id, name: id, kind: "unlocks" as const, createdAt: "2026-11-25T09:00:00Z", current: false, ...(canSync === undefined ? {} : { canSync }) })
    const synced = { available: true, passkeys: [passkey("a", true), passkey("b", true)] }
    assert.isTrue(unlocksAllSync(synced))
    assert.isTrue(backupPasskeyDue(true, synced))
    assert.isFalse(backupPasskeyDue(true, { available: true, passkeys: [passkey("a", true), passkey("key", false)] }))
    // A flag the proxy process never recorded is not taken for a sync.
    assert.isFalse(backupPasskeyDue(true, { available: true, passkeys: [passkey("a", true), passkey("old")] }))
    const warned = renderToStaticMarkup(<BackupPasskey vaultUrl="https://vault.example.com/" allSync />)
    assert.include(warned, "Add one on a security key.")
    assert.notInclude(warned, "Add a second passkey")
  })

  it("persona-02 §5: list a proposal's edits with a box each, the ones that no longer apply disabled", () => {
    const labels: PolicyEdit = { _tag: "AddRule", rule: { action: "label.manage", repo: "acme/*", mode: "allow" } }
    const edits: ReadonlyArray<PolicyEdit> = [
      labels,
      { _tag: "AddGateLabel", label: "deploy-*" },
      { _tag: "RemoveGateLabel", label: "lgtm" },
    ]
    const html = renderToStaticMarkup(
      <ProposalEdits
        edits={edits}
        chosen={[0, 1]}
        conflicts={[{ edit: 2, message: "gate label lgtm is not in the policy" }]}
        noEffect={[0]}
        busy={false}
        onToggle={() => undefined}
      />,
    )
    assert.strictEqual(html.split(`<input type="checkbox" checked=""/>`).length - 1, 2)
    assert.include(html, `<input type="checkbox" disabled=""/>`)
    assert.include(html, "<strong>Add rule</strong>")
    assert.include(html, "<strong>Add ask label</strong>")
    assert.include(html, "<strong>Remove ask label</strong>")
    assert.include(html, "No longer applies to the policy in force: gate label lgtm is not in the policy.")
    assert.include(html, "Changes nothing: the policy decides every request the same without it.")
  })

  it("ask what to tell the agent before rejecting a proposal", () => {
    const closed = renderToStaticMarkup(<RejectProposal busy={false} onReject={() => undefined} />)
    assert.include(closed, ">Reject</button>")
    assert.notInclude(closed, "textarea")
    const open = renderToStaticMarkup(<RejectProposal busy={false} onReject={() => undefined} open />)
    assert.include(open, "Tell the agent why (optional)")
    assert.include(open, "The agent reads this with scro policy proposals.")
    assert.match(open, /<textarea[^>]*maxLength="500"/)
    assert.include(open, ">Cancel</button>")
  })

  it("renders Withdrawn distinctly from Rejected in ProposalStatus", () => {
    const withdrawn = renderToStaticMarkup(
      <ProposalStatus
        proposal={{
          id: "p1",
          gate: "github",
          agentId: "laptop",
          reason: "superseded",
          state: { _tag: "Withdrawn", createdAt: 10, withdrawnAt: 20 },
          stale: false,
        }}
      />,
    )
    const rejected = renderToStaticMarkup(
      <ProposalStatus
        proposal={{
          id: "p2",
          gate: "github",
          agentId: "laptop",
          reason: "too wide",
          state: { _tag: "Rejected", createdAt: 10, rejectedAt: 20 },
          stale: false,
        }}
      />,
    )
    assert.include(withdrawn, "withdrawn")
    assert.notInclude(withdrawn, "rejected")
    assert.include(rejected, "rejected")
    assert.notInclude(rejected, "withdrawn")
  })

  it("render the policy matrix, read-only and editing", () => {
    const view = renderToStaticMarkup(<PolicyView policy={acme} />)
    assert.include(view, "pr.<wbr/>merge")
    assert.include(view, "locked deny")
    assert.notInclude(view, "Add rule to draft")
    const editing = renderToStaticMarkup(<PolicyView policy={acme} edit={() => undefined} />)
    assert.include(editing, "Add rule to draft")
  })

  it("C36: warn of the loophole beside a rule that allows a marked action, and only there", () => {
    const only = (rule: Rule): Policy => ({ ...acme, rules: [rule], chatops: [] })
    const dispatch: Rule = { action: "workflow.dispatch", repo: "acme/web", when: { workflow: "ci.yml", ref: "main" }, mode: "allow" }
    const marked = renderToStaticMarkup(<PolicyView policy={only(dispatch)} />)
    assert.include(marked, `<div class="loophole stack stack-sm">`)
    assert.include(marked, "Loophole warning, workflow.dispatch:</strong> The run gets the repo&#x27;s secrets and a workflow token")
    assert.include(marked, "Narrower: Name the repo, the workflow and the ref in the rule")
    const editing = renderToStaticMarkup(<PolicyView policy={only(dispatch)} edit={() => undefined} />)
    assert.include(editing, "Loophole warning, workflow.dispatch:")
    // An unmarked action, and a marked one the rule only asks for, get none.
    assert.notInclude(renderToStaticMarkup(<PolicyView policy={only({ action: "pr.create", repo: "*", mode: "allow" })} />), "Loophole warning")
    assert.notInclude(renderToStaticMarkup(<PolicyView policy={only({ ...dispatch, mode: "ask" })} />), "Loophole warning")
    // A rule for several actions names each marked one it allows.
    const wide = renderToStaticMarkup(<PolicyView policy={only({ action: "workflow.*", repo: "acme/web", mode: "allow" })} />)
    for (const action of ["workflow.dispatch", "workflow.rerun", "workflow.approve"]) assert.include(wide, `Loophole warning, ${action}:`)
    assert.notInclude(wide, "Loophole warning, workflow.cancel")
  })

  it("C36: warn of the loophole beside an agent's proposed allow rule and a grant", () => {
    const edits: ReadonlyArray<PolicyEdit> = [
      { _tag: "AddRule", rule: { action: "bot.invoke", repo: "acme/web", when: { bot: "@coderabbitai" }, mode: "allow" } },
      { _tag: "AddRule", rule: { action: "label.manage", repo: "acme/*", mode: "allow" } },
    ]
    const proposed = renderToStaticMarkup(
      <ProposalEdits edits={edits} chosen={[0, 1]} conflicts={[]} noEffect={[]} busy={false} onToggle={() => undefined} />,
    )
    assert.strictEqual(proposed.split("Loophole warning").length - 1, 1)
    assert.include(proposed, "Loophole warning, bot.invoke:")
    // `GrantList` puts the same warning under each grant of a marked action.
    assert.deepStrictEqual(actionLoophole("pr.merge"), [])
    const grant = renderToStaticMarkup(<LoopholeWarnings loopholes={actionLoophole("git.push")} />)
    assert.include(grant, "Loophole warning, git.push:</strong> A pushed branch can change a workflow that runs on push")
    // A grant that already does what the narrower rule asks shows the risk alone (C278).
    const riskOnly = renderToStaticMarkup(<LoopholeWarnings loopholes={[{ action: "workflow.rerun", loophole: { risk: "It can redeploy." } }]} />)
    assert.include(riskOnly, "Loophole warning, workflow.rerun:</strong> It can redeploy.")
    assert.notInclude(riskOnly, "Narrower")
  })

  it("5b step 6: the AWS gate's warnings reach the same warning beside a rule, a loosening and a grant, through the generic helpers", () => {
    const warned = awsActionNames.filter((name) => awsActions[name].loophole !== undefined)
    assert.include(warned, "ssm.run")
    for (const action of warned) {
      const loophole = awsActions[action].loophole
      const rule = renderToStaticMarkup(<LoopholeWarnings loopholes={ruleLoopholesWith(awsPolicyRules, { action, mode: "allow" })} />)
      assert.include(rule, `Loophole warning, ${action}:</strong>`)
      assert.deepStrictEqual(ruleLoopholesWith(awsPolicyRules, { action, mode: "deny" }), [])
      const grant = renderToStaticMarkup(<LoopholeWarnings loopholes={actionLoopholeWith(awsPolicyRules, action)} />)
      assert.include(grant, `Loophole warning, ${action}:</strong>`)
      const next = { ...awsDefaultPolicy, rules: [...awsDefaultPolicy.rules, { action, account: "*", mode: "allow" as const }] }
      assert.deepStrictEqual(awsPolicyChange(awsDefaultPolicy, next).loopholes.map((l) => l.loophole), [loophole])
    }
    assert.deepStrictEqual(actionLoopholeWith(awsPolicyRules, "object.put"), [])
  })

  it("spar-16 §3: an ask or deny on a secret that ends in six characters after a hyphen warns that it misses the bare name", () => {
    const arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db"
    const warned = (rule: AwsRule) => renderToStaticMarkup(<LoopholeWarnings loopholes={awsRuleLoopholes(rule)} />)
    const byName = warned({ action: "secret.read", when: { secret: "prod/db-AbCdEf" }, mode: "deny" })
    assert.include(byName, "Loophole warning, secret.read:</strong>")
    assert.include(byName, "If the last six characters of prod/db-AbCdEf are the suffix AWS adds")
    assert.include(byName, "this deny misses calls that name the secret without them.")
    assert.include(byName, "Write the bare name, prod/db, to catch both.")
    const byResource = warned({ action: "secret.*", resource: `${arn}-backup`, mode: "ask" })
    assert.include(byResource, "this ask misses")
    assert.include(byResource, `Write the bare name, ${arn}, to catch both.`)
    const unwarned: ReadonlyArray<AwsRule> = [
      { action: "secret.read", when: { secret: "prod/db-AbCdEf" }, mode: "allow" },
      { action: "secret.read", when: { secret: "prod/db" }, mode: "deny" },
      { action: "secret.read", when: { secret: "prod/db-AbCdE" }, mode: "deny" },
      { action: "parameter.read", resource: "arn:aws:ssm:us-east-1:123456789012:parameter/app-AbCdEf", mode: "deny" },
      { action: "secret.read", resource: arn, mode: "deny" },
    ]
    for (const rule of unwarned) {
      assert.deepStrictEqual(awsRuleLoopholes(rule).filter((l) => l.loophole.risk.includes("suffix")), [], JSON.stringify(rule))
    }
  })

  it("spar-17 §3: the Reviewing step and the proposal page show a warning for a deny the draft adds with a secret suffix", () => {
    const anySecret: AwsRule = { action: "secret.read", account: "*", when: { secret: "*" }, mode: "allow" }
    const before = { ...awsDefaultPolicy, rules: [...awsDefaultPolicy.rules, anySecret] }
    const after = { ...before, rules: [...before.rules, { action: "secret.read", when: { secret: "prod/db-AbCdEf" }, mode: "deny" as const }] }
    const review: GateReview = { loosens: false, tooLarge: false, lines: [], ruleWarnings: awsRuleWarnings(before, after) }
    const shown = renderToStaticMarkup(
      <ChangesAndSign lines={gateChangeLines(review)} loosens={false} ruleWarnings={gateRuleWarnings(review)} busy={false} signLabel="Sign" onSign={() => undefined} />,
    )
    assert.include(shown, "Loophole warning, deny secret.read:</strong> If the last six characters of prod/db-AbCdEf are the suffix AWS adds")
  })

  it("C284: what only the person may allow shows in red, and the sign button waits for the second confirmation", () => {
    const html = renderToStaticMarkup(
      <ChangesAndSign lines={[]} loosens inRed={["allow pr.merge acme/web"]} busy={false} signLabel="Sign" onSign={() => undefined} />,
    )
    assert.match(html, /<div class="diff diff-loosening stack stack-sm">.*Only you can make this change.*<code>allow pr\.merge acme\/web<\/code>/)
    assert.include(html, "I reviewed the changes in red and want them")
    assert.match(html, /<button type="button" class="btn btn-primary" disabled="">Sign<\/button>/)
    const plain = renderToStaticMarkup(<ChangesAndSign lines={[]} loosens busy={false} signLabel="Sign" onSign={() => undefined} />)
    assert.notInclude(plain, "Only you can make this change")
  })

  it("spar-10 §1b: list the built-in merge labels and the policy's, which the person adds and removes", () => {
    const marked: Policy = { ...acme, gateLabels: [...acme.gateLabels, "ship-it"], mergeLabels: ["ship-it"] }
    const view = renderToStaticMarkup(<PolicyView policy={marked} edit={() => undefined} />)
    assert.include(view, "<h3>Merge labels</h3>")
    assert.include(view, `<li class="chip"><code>automerge</code></li><li class="chip"><code>auto-merge</code></li>`)
    assert.include(view, `aria-label="Remove merge label ship-it"`)
    assert.include(view, `aria-label="New merge label"`)
  })

  it("C187: show each chatops command's match in words, and let the person change it while editing", () => {
    const view = renderToStaticMarkup(<PolicyView policy={acme} />)
    assert.include(view, `<th scope="col">Matches</th>`)
    assert.match(view, /<code>\/gemini<\/code>.*<span class="badge">word<\/span>/)
    assert.match(view, /<code>\/deploy<\/code>.*<span class="badge">anywhere<\/span>/)
    assert.include(view, "except for a command marked as a whole word, which asks only where no letter, digit, -, _ or / touches it")
    const editing = renderToStaticMarkup(<PolicyView policy={acme} edit={() => undefined} />)
    assert.match(editing, /<select aria-label="How \/gemini matches"><option value="anywhere">Anywhere<\/option><option value="word" selected="">As a whole word<\/option><\/select>/)
    assert.include(editing, `aria-label="How the new command matches"`)
  })

  it("persona-02 §5: fold the editor on a phone, filter it, and say when a new rule does not decide", () => {
    const editing = renderToStaticMarkup(<PolicyView policy={acme} edit={() => undefined} base={acme} />)
    assert.match(editing, /<details class="card category"><summary class="category-summary"><span class="category-meta"><h3 class="category-heading">Pull requests<\/h3>/)
    assert.include(editing, `aria-label="Add a rule for pr.merge"`)
    assert.notInclude(editing, `<details class="card category" open=""`)
    // F15 + C530: reading the policy folds each category into its own hairline card with a calm summary badge.
    const reading = renderToStaticMarkup(<PolicyView policy={acme} />)
    assert.match(reading, /<details class="card category"><summary class="category-summary"><span class="category-meta"><h3 class="category-heading">Pull requests<\/h3><span class="muted small">\d+ actions/)
    assert.notInclude(reading, `<details class="card category" open=""`)
    assert.notInclude(reading, `mode-strip`)

    const found = renderToStaticMarkup(<PolicyView policy={acme} edit={() => undefined} base={acme} filter="dispatch" />)
    assert.include(found, "workflow.<wbr/>dispatch")
    assert.notInclude(found, "pr.<wbr/>merge")
    assert.notInclude(found, `id="owners"`)
    assert.match(found, /<details class="card category" open=""><summary class="category-summary"><span class="category-meta"><h3 class="category-heading">Workflows and checks<\/h3>/)

    const docs: Rule = { action: "workflow.dispatch", repo: "acme/web", when: { workflow: "docs.yml" }, mode: "allow" }
    const draft: Policy = { ...acme, rules: [...acme.rules, docs] }
    const noted = renderToStaticMarkup(<PolicyView policy={draft} edit={() => undefined} base={acme} filter="docs.yml" />)
    assert.include(noted, "This rule does not decide on its own.")
    assert.include(noted, "<code>deny workflow.dispatch on repo any, ref any</code> is narrower in ref")
    assert.include(noted, "Use those 2 rules</button>")
    assert.include(noted, "<strong>A dispatch that names no workflow is denied.</strong>")
  })

  it("persona-03 §10: offer a condition's token with a tap, so a phone need not type it", () => {
    const merge = renderToStaticMarkup(<AddRule policy={acme} edit={() => undefined} action="pr.merge" />)
    assert.include(merge, "Use the repo&#x27;s default branch</button>")
    const label = renderToStaticMarkup(<AddRule policy={acme} edit={() => undefined} action="label.manage" />)
    assert.include(label, "Use any of the policy&#x27;s gate labels</button>")
    assert.notInclude(label, "Use the repo&#x27;s default branch")
  })

  it("list the GitHub token for each owner and the read credential", () => {
    const mapped = { ...acme, credentials: [{ credential: "github-acme", owner: "acme" }], readCredential: "github-acme" }
    const view = renderToStaticMarkup(<PolicyView policy={mapped} />)
    assert.include(view, `<li><code>acme</code><span aria-hidden="true">→</span><span class="visually-hidden">goes out with</span><code>github-acme</code></li>`)
    assert.include(view, "<p><code>github-acme</code></p>")
    assert.include(renderToStaticMarkup(<PolicyView policy={acme} />), "None. When the proxy process offers one credential")
    const editing = renderToStaticMarkup(<PolicyView policy={mapped} edit={() => undefined} />)
    assert.include(editing, `aria-label="Remove credential github-acme"`)
    const withVault = renderToStaticMarkup(
      <PolicyView
        policy={mapped}
        credentials={{ known: ["github-live"], labels: { "github-live": "main token" }, held: ["github-live"] }}
      />,
    )
    assert.include(withVault, `<span class="danger-text">Not in the vault</span>`)
    const editingWithVault = renderToStaticMarkup(
      <PolicyView
        policy={mapped}
        edit={() => undefined}
        credentials={{ known: ["github-live"], labels: { "github-live": "main token" }, held: ["github-live"] }}
        onCheck={() => undefined}
      />,
    )
    assert.include(editingWithVault, `<datalist id="policy-known-credentials"><option value="github-live">github-live (main token)</option></datalist>`)
    assert.include(editingWithVault, `>Check</button>`)
  })

  it("show loosening changes first and leave the confirm to the vault page", () => {
    const html = renderToStaticMarkup(
      <ReviewAndSign
        review={{
          loosens: true,
          standingDenies: [],
          diff: {
            tooLargeToCompare: false,
            modes: [
              { action: "pr.create", repo: "acme/prod", when: {}, before: "allow", after: "ask", loosens: false },
              { action: "pr.merge", repo: "acme/web", when: {}, before: "ask", after: "allow", loosens: true },
              { action: "environment.approve", repo: "acme/web", when: {}, before: "ask", after: "allow", loosens: true },
              { action: "deployment.create", repo: "acme/web", when: {}, before: "deny", after: "ask", loosens: true },
            ],
            grantCaps: [],
            chatops: [],
            mergeLabels: [],
            credentials: [],
          },
        }}
        busy={false}
        signLabel="Sign"
        onSign={() => undefined}
      />,
    )
    assert.isBelow(html.indexOf("more access"), html.indexOf("less access"))
    assert.match(html, /<div class="diff diff-loosening">.*pr\.merge on acme\/web: ask → allow/)
    // C36: a loosening that makes a marked action allow carries its loophole warning; one that only asks does not.
    assert.match(html, /environment\.approve on acme\/web: ask → allow<div class="loophole stack stack-sm">.*Loophole warning, environment\.approve:/)
    assert.notInclude(html, "Loophole warning, deployment.create")
    // C15: the vault page asks for the loosening confirm and the gate checks it at policy.finish.
    assert.include(html, "The vault page asks you to confirm that the changes in red give agents more access.")
    assert.notInclude(html, 'type="checkbox"')
    assert.match(html, /<button type="button" class="btn btn-primary">Sign<\/button>/)
  })

  it("persona-02 §7: summarize the defaults a first version adopts, with its tokens", () => {
    const html = renderToStaticMarkup(
      <Adoption
        policy={{ ...defaultPolicy(["acme"]), credentials: [{ credential: "github-acme", owner: "acme" }], readCredential: "github-acme" }}
      />,
    )
    assert.include(html, "On repos of acme, the defaults you adopt")
    for (const words of ["Allowed without asking", "Asks you first", "Denied in every policy"]) assert.include(html, words)
    assert.include(html, "GitHub tokens: github-acme for acme; reads that name no owner use github-acme.")
  })

  it("persona-02 §7: offer a credential id per owner, the ids scro has seen, and each check's result", () => {
    const rows = (owners: ReadonlyArray<string>) =>
      renderToStaticMarkup(
        <CredentialRows
          owners={owners}
          idFor={(owner) => `github-${owner}`}
          known={["github-main"]}
          labels={{}}
          checks={{ "github-acme": { status: "ok", login: "ada" }, "github-web": { status: "unknown" } }}
          oneToken={false}
          twice={false}
          onId={() => undefined}
          onOneToken={() => undefined}
          onCheck={() => undefined}
        />,
      )
    const html = rows(["acme", "web"])
    assert.match(html, /<input [^>]*list="known-credentials"[^>]*value="github-acme"/)
    assert.include(html, '<option value="github-main">github-main</option>')
    assert.include(html, "Works: the token belongs to GitHub user ada. Make sure it is the token you made for acme.")
    // spar-10 §4: why a working token says nothing about the owner it covers, behind a hint.
    assert.match(
      html,
      /<span id="[^"]+" class="hint-body" popover="manual" hidden="">The proxy process sent a read with this token\. The user it names is who made the token, not the owner it covers: a token for an org shows the user who made it too, so this check cannot tell whether it covers acme\.<\/span>/,
    )
    assert.match(html, /class="field-hint danger-text"[^>]*>The proxy process sent nothing with this id/)
    assert.notInclude(html, "the proxy process holds one token")
    assert.include(rows(["acme"]), "the proxy process holds one token")
  })

  it("B6: prefill the vaulted credential id, or leave it empty with the known ids as choices", () => {
    // One owner and one id scro has seen: that id, whatever it is called.
    assert.strictEqual(prefilledId("dsfaccini", ["dsfaccini"], ["github-main"]), "github-main")
    // Otherwise the one id that names the owner.
    assert.strictEqual(prefilledId("acme", ["acme"], ["github-acme", "github-main"]), "github-acme")
    assert.strictEqual(prefilledId("acme", ["octo", "acme"], ["github-main", "github-octo", "acme"]), "acme")
    assert.strictEqual(prefilledId("octo", ["octo", "acme"], ["github-main", "gh_octo", "github-acme"]), "gh_octo")
    // None names it, two do, or a name only ends in the owner's: empty.
    assert.strictEqual(prefilledId("acme", ["octo", "acme"], ["github-main"]), "")
    assert.strictEqual(prefilledId("acme", ["acme"], []), "")
    assert.strictEqual(prefilledId("acme", ["acme"], ["github-acme", "gh-acme"]), "")
    assert.strictEqual(prefilledId("acme", ["octo", "acme"], ["github-notacme"]), "")

    const html = renderToStaticMarkup(
      <CredentialRows
        owners={["octo", "acme"]}
        idFor={(owner) => prefilledId(owner, ["octo", "acme"], ["github-main"])}
        known={["github-main"]}
        labels={{}}
        checks={{}}
        oneToken={false}
        twice={false}
        onId={() => undefined}
        onOneToken={() => undefined}
        onCheck={() => undefined}
      />,
    )
    assert.match(html, /<input [^>]*list="known-credentials"[^>]*value=""/)
    assert.include(html, "Ids scro knows: github-main.")
    assert.include(html, '<option value="github-main">')
  })

  it("C149: a vault-assigned id is prefilled for one owner, and a label shows beside its id but never prefills one", () => {
    const known = ["github-k3n9x2ab", "github-p7q4m1zz"]
    const labels = { "github-k3n9x2ab": "acme org", "github-p7q4m1zz": "octo" }
    // One owner and one id the proxy process holds: that id, however the page named it.
    assert.strictEqual(prefilledId("acme", ["acme"], ["github-k3n9x2ab"]), "github-k3n9x2ab")
    // Two owners and two random ids: none names an owner, and a label does not count.
    assert.strictEqual(prefilledId("octo", ["octo", "acme"], known), "")
    const rows = (idFor: (owner: string) => string) =>
      renderToStaticMarkup(
        <CredentialRows
          owners={["octo", "acme"]}
          idFor={idFor}
          known={known}
          labels={labels}
          checks={{}}
          oneToken={false}
          twice={false}
          onId={() => undefined}
          onOneToken={() => undefined}
          onCheck={() => undefined}
        />,
      )
    const empty = rows(() => "")
    assert.include(empty, "Ids scro knows: github-k3n9x2ab (acme org), github-p7q4m1zz (octo).")
    assert.include(empty, '<option value="github-k3n9x2ab">github-k3n9x2ab (acme org)</option>')
    assert.include(rows((owner) => (owner === "acme" ? "github-k3n9x2ab" : "")), "Labelled acme org on the vault page.")
  })

  it("C130: a hint opens on hover and focus, a tap pins it, and leaving closes only a shown one", () => {
    const after = (...events: ReadonlyArray<HintEvent>) => events.reduce<HintState>(nextHint, "closed")
    // A mouse: hover shows it, leaving closes it; a click pins it, and leaving keeps it.
    assert.strictEqual(after("hover"), "shown")
    assert.strictEqual(after("hover", "leave"), "closed")
    assert.strictEqual(after("hover", "focus", "tap", "leave"), "pinned")
    // A touch screen has no hover: a tap opens it, the next tap or a tap outside closes it.
    assert.strictEqual(after("tap"), "pinned")
    assert.strictEqual(after("tap", "tap"), "closed")
    assert.strictEqual(after("tap", "dismiss"), "closed")
    // A keyboard: focus shows it, Enter pins it, Escape or Tab to another control closes it.
    assert.strictEqual(after("focus", "blur"), "closed")
    assert.strictEqual(after("focus", "tap", "blur"), "pinned")
    assert.strictEqual(after("focus", "tap", "dismiss"), "closed")
    assert.strictEqual(after("focus", "tap", "tap", "hover"), "shown")

    const html = renderToStaticMarkup(
      <p>
        One line.<Hint label="Why">The rest.</Hint>
      </p>,
    )
    const button = /<button type="button" class="hint-button" aria-label="Why" aria-expanded="false" aria-controls="([^"]+)">/.exec(html)
    assert.isNotNull(button)
    assert.include(html, `<span id="${button?.[1] ?? ""}" class="hint-body" popover="manual" hidden="">The rest.</span>`)
  })

  it("label agent-written text", () => {
    const html = renderToStaticMarkup(<AgentText label="Reason" text="hi" />)
    assert.include(html, "Reason — From the agent")
    assert.include(html, "Written by the agent. scro verified the action and targets, not this content — it can say anything.")
  })
})
