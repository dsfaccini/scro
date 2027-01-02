/**
 * The AWS effective diff (`gate/docs/design/aws-gate.md` §6), the loophole
 * warnings it carries to the policy page and the vault page's policy
 * ceremony, the agent proposal check, and the re-check and standing deny key.
 */
import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import { evaluateActionWorkWith, loopholesOf } from "../policy"
import { grantLoopholeContext, loopholeContext, policyWarningContext, renderBounds, ruleWarningContext } from "../render-model"
import { awsActionNames, awsActions } from "./actions"
import { classifyAwsCall } from "./classify"
import {
  type AwsCallAction,
  awsCallActions,
  awsDefaultPolicy,
  awsFactsRules,
  type AwsPolicy,
  type AwsRule,
  awsPolicyRules,
  evaluateAws,
} from "./policy"
import { awsAgentProposalIssue, awsChangeLines, awsPolicyChange, awsPolicyDiff, awsRuleWarnings, diffAwsModes } from "./policy-diff"
import { awsPayloadVisibilityOf } from "./policy"
import type { ReadableCall } from "./read"
import { captured, withBody } from "./read/test-call"
import { awsRecheckDifference, awsSignedAction, awsStandingDenyKey } from "./recheck"

const account = "123456789012"
const other = "210987654321"

const withRules = (...rules: ReadonlyArray<AwsRule>): AwsPolicy => ({ ...awsDefaultPolicy, rules: [...awsDefaultPolicy.rules, ...rules] })

const actionsOf = (c: ReadableCall, credentialAccount = account): ReadonlyArray<AwsCallAction> =>
  Result.match(classifyAwsCall(c, { credentialAccount }), {
    onFailure: (u) => {
      throw new Error(`Unclassified ${u.code}`)
    },
    onSuccess: (r) => awsCallActions(r, credentialAccount),
  })

/** The actions that carry a loophole warning (§6, "The AWS warnings"). */
const warned = awsActionNames.filter((name) => awsActions[name].loophole !== undefined)

describe("the AWS loophole warnings", () => {
  it("sit on the actions of section 6's table, never on a locked one", () => {
    assert.deepStrictEqual([...warned].sort(), [
      "bucket.acl_write",
      "bucket.policy_write",
      "bucket.public_access_write",
      "ec2.data_read",
      "ec2.key_pair_mint",
      "ec2.network_write",
      "ec2.policy_write",
      "parameter.read",
      "secret.policy_write",
      "secret.read",
      "ssm.node_write",
      "ssm.policy_write",
      "ssm.run",
      "ssm.session",
      "ssm.snapshot_url",
    ])
    for (const name of warned) assert.isFalse(awsActions[name].locked, name)
  })

  it("reach every rule that allows one through the generic path, as the policy page's editor and proposals read them", () => {
    for (const name of warned) assert.deepStrictEqual(loopholesOf(awsPolicyRules, name).map((l) => l.action), [name])
    assert.deepStrictEqual(loopholesOf(awsPolicyRules, "ssm.*").map((l) => l.action), ["ssm.policy_write", "ssm.node_write", "ssm.session", "ssm.run", "ssm.snapshot_url"])
    assert.deepStrictEqual(loopholesOf(awsPolicyRules, "sts.*"), [])
  })

  it("show in the effective diff and as one danger line each in the vault page's policy ceremony", () => {
    for (const name of warned) {
      const change = awsPolicyChange(awsDefaultPolicy, withRules({ action: name, account: "*", mode: "allow" }))
      assert.isTrue(change.summary.loosens, name)
      assert.lengthOf(change.loopholes, 1, name)
      assert.strictEqual(change.loopholes[0]?.loophole, awsActions[name].loophole)
      const [line] = loopholeContext(change.loopholes, renderBounds.context)
      assert.strictEqual(line?.tone, "danger")
      assert.include(line?.label ?? "", `Loophole warning: ${name}`)
    }
  })

  it("show as a danger context line beside a grant choice of one, and only of one", () => {
    for (const name of ["secret.read", "parameter.read"] as const) {
      const [line] = grantLoopholeContext(name, awsActions[name].loophole)
      assert.deepInclude(line ?? {}, { label: `Loophole warning: a grant of ${name}`, tone: "danger" })
    }
    assert.deepStrictEqual(grantLoopholeContext("object.put", awsActions["object.put"].loophole), [])
  })

  it("stay off a loosening that only asks", () => {
    const change = awsPolicyChange(awsDefaultPolicy, withRules({ action: "ssm.run", account: "*", mode: "ask" }))
    assert.isTrue(change.summary.loosens)
    assert.deepStrictEqual(change.loopholes, [])
  })
})

describe("the effective diff", () => {
  it("names the cell a rule by document and instance opens, and only it", () => {
    const after = withRules({ action: "ssm.run", when: { document: "MyDoc", instance: "i-1" }, mode: "allow" })
    const diff = awsPolicyDiff(awsDefaultPolicy, after)
    assert.deepStrictEqual(diff.modes, [
      { action: "ssm.run", where: { document: "MyDoc", instance: "i-1" }, before: "deny", after: "allow", loosens: true },
    ])
    const change = awsPolicyChange(awsDefaultPolicy, after)
    assert.deepStrictEqual(change.summary.loosening, ["ssm.run (document MyDoc, instance i-1): deny → allow"])
    assert.include(change.loopholes[0]?.loophole.narrower ?? "", "AWS-RunShellScript")
  })

  it("agrees with the evaluator on the calls it covers", () => {
    const after = withRules({ action: "ssm.run", when: { document: "AWS-RunShellScript", instance: "i-0abc" }, mode: "allow" })
    const runs = awsPolicyDiff(awsDefaultPolicy, after).modes.filter((c) => c.action === "ssm.run")
    assert.deepStrictEqual(
      runs.map((c) => [c.where.document, c.where.instance, c.before, c.after]),
      [["AWS-RunShellScript", "i-0abc", "deny", "allow"]],
    )
    // Each ssm.run of a real call: the evaluator's modes before and after are the diff's cell when
    // the call falls in it, and unchanged when it falls in none.
    const runModes = (policy: AwsPolicy, c: ReadableCall) =>
      evaluateAws(policy, { agentId: "laptop", actions: actionsOf(c) }).actions.flatMap((d) =>
        d.action.action === "ssm.run" ? [[d.action.targets.instance?.name, d.mode] as const] : [],
      )
    for (const c of [captured("ssm SendCommand"), captured("ssm SendCommand to two instances"), captured("ssm SendCommand by tag")]) {
      const before = runModes(awsDefaultPolicy, c)
      const now = runModes(after, c)
      before.forEach(([instance, mode], i) => {
        const cell = runs.find((r) => r.where.instance === instance)
        assert.deepStrictEqual([mode, now[i]?.[1]], cell === undefined ? [mode, mode] : [cell.before, cell.after], `${instance}`)
      })
    }
  })

  it("splits an allow that names a bucket at the S3 owner rule", () => {
    const after = withRules({ action: "object.put", account: "*", when: { bucket: "logs" }, mode: "allow" })
    const loosening = awsPolicyDiff(awsDefaultPolicy, after).modes.filter((c) => c.after === "allow")
    assert.isNotEmpty(loosening)
    for (const c of loosening) assert.deepInclude(c.where, { bucket: "logs", bucketOwner: "the credential's account" })
  })

  it("counts a tightening, and nothing for the same rules in another order", () => {
    const tighter = withRules({ action: "read", account: "*", when: { secret: "prod/*" }, mode: "ask" })
    const change = awsPolicyChange(awsDefaultPolicy, tighter)
    assert.isFalse(change.summary.loosens)
    assert.isAbove(change.summary.tightening_count, 0)
    const reversed: AwsPolicy = { ...awsDefaultPolicy, rules: [...awsDefaultPolicy.rules].reverse() }
    assert.deepStrictEqual(awsPolicyDiff(awsDefaultPolicy, reversed).modes, [])
  })

  it("compares a doubt cell: an allow by account does not reach an unknown account", () => {
    const after = withRules({ action: "secret.read", account, mode: "allow" })
    const cells = awsPolicyDiff(awsDefaultPolicy, after).modes
    assert.deepStrictEqual(
      cells.map((c) => c.where.account),
      [account],
    )
  })

  it("names one operation of write.other", () => {
    const diff = awsPolicyDiff(awsDefaultPolicy, withRules({ action: "write.other:PutBucketTagging", mode: "allow" }))
    assert.deepStrictEqual(diff.modes.map((c) => [c.action, c.after]), [["write.other:PutBucketTagging", "allow"]])
  })

  it("loosens on a wider grant cap and on a credential mapped to an account", () => {
    const capped: AwsPolicy = { ...awsDefaultPolicy, grantCaps: [{ action: "object.put", cap: { minutes: 10, uses: 5 } }] }
    assert.isTrue(awsPolicyChange(capped, awsDefaultPolicy).summary.loosens)
    assert.isFalse(awsPolicyChange(awsDefaultPolicy, capped).summary.loosens)
    const mapped: AwsPolicy = { ...awsDefaultPolicy, credentials: [{ credential: "aws-main", account }] }
    assert.deepStrictEqual(awsPolicyChange(awsDefaultPolicy, mapped).summary.loosening, [`AWS credential aws-main: account none → ${account}`])
    assert.isFalse(awsPolicyChange(mapped, awsDefaultPolicy).summary.loosens)
  })

  it("past its budget, counts as loosening and warns for each allow rule the version adds", () => {
    const after = withRules({ action: "ssm.run", when: { document: "MyDoc" }, mode: "allow" })
    assert.isUndefined(diffAwsModes(awsDefaultPolicy, after, 1))
    const diff = awsPolicyDiff(awsDefaultPolicy, after, 1)
    assert.isTrue(diff.tooLargeToCompare)
  })
})

describe("a rule's own warning in the review and the ceremony (spar-17 §3)", () => {
  const anySecret: AwsRule = { action: "secret.read", account: "*", when: { secret: "*" }, mode: "allow" }
  const suffixed: AwsRule = { action: "secret.read", when: { secret: "prod/db-AbCdEf" }, mode: "deny" }

  it("shows for an ask or deny the version adds or changes that ends in a secret suffix, as a warning line apart from the loopholes", () => {
    const change = awsPolicyChange(withRules(anySecret), withRules(anySecret, suffixed))
    assert.deepStrictEqual(change.loopholes, [])
    assert.deepStrictEqual(change.ruleWarnings.map((w) => w.change), ["deny secret.read"])
    const [line] = ruleWarningContext(change.ruleWarnings, renderBounds.context)
    assert.deepInclude(line ?? {}, { label: "Loophole warning: deny secret.read", tone: "warning" })
    assert.include(line?.text ?? "", "Write the bare name, prod/db, to catch both.")
    // A rule whose mode changes to ask is a changed rule.
    const asked = awsRuleWarnings(withRules({ ...suffixed, mode: "allow" }), withRules({ ...suffixed, mode: "ask" }))
    assert.deepStrictEqual(asked.map((w) => w.change), ["ask secret.read"])
  })

  it("stays off a rule already in force, an allow and a bare name", () => {
    assert.deepStrictEqual(awsRuleWarnings(withRules(suffixed), withRules(suffixed, anySecret)), [])
    assert.deepStrictEqual(awsRuleWarnings(awsDefaultPolicy, withRules({ ...suffixed, mode: "allow" })), [])
    assert.deepStrictEqual(awsRuleWarnings(awsDefaultPolicy, withRules({ ...suffixed, when: { secret: "prod/db" } })), [])
  })

  it("counts what does not fit in the last line", () => {
    const many = Array.from({ length: 5 }, (_, i) => ({ change: `deny secret.read ${i}`, loophole: { risk: "r", narrower: "n" } }))
    const lines = ruleWarningContext(many, 3)
    assert.lengthOf(lines, 3)
    assert.deepInclude(lines[2] ?? {}, { label: "Loophole warnings", tone: "warning" })
    assert.include(lines[2]?.text ?? "", "3 more rules have a loophole warning.")
    assert.deepStrictEqual(ruleWarningContext(many, 0), [])
  })

  it("keeps a line to count them when the loophole lines would fill the ceremony", () => {
    const warnings = (n: number, change: string) => Array.from({ length: n }, (_, i) => ({ change: `${change} ${i}`, loophole: { risk: "r", narrower: "n" } }))
    const room = renderBounds.context
    const lines = policyWarningContext(warnings(room, "allow ssm.run"), warnings(2, "deny secret.read"), room)
    assert.lengthOf(lines, room)
    assert.deepInclude(lines[room - 2] ?? {}, { label: "Loophole warnings", tone: "danger" })
    assert.include(lines[room - 2]?.text ?? "", "2 more changes allow actions with a loophole warning.")
    assert.deepInclude(lines[room - 1] ?? {}, { label: "Loophole warnings", tone: "warning" })
    assert.include(lines[room - 1]?.text ?? "", "2 more rules have a loophole warning.")
    // A single rule warning that fits shows as itself, after every loophole line that fits.
    const few = policyWarningContext(warnings(3, "allow ssm.run"), warnings(1, "deny secret.read"), room)
    assert.deepStrictEqual(few.map((l) => l.tone), ["danger", "danger", "danger", "warning"])
    assert.deepStrictEqual(policyWarningContext(warnings(3, "allow ssm.run"), [], 3).map((l) => l.label), ["Loophole warning: allow ssm.run 0", "Loophole warning: allow ssm.run 1", "Loophole warning: allow ssm.run 2"])
    // With one line, the loopholes keep it.
    assert.deepStrictEqual(policyWarningContext(warnings(2, "allow ssm.run"), warnings(1, "deny secret.read"), 1).map((l) => l.tone), ["danger"])
  })
})

describe("a rule that matches by a second reading (spar-17 §2)", () => {
  const arnOf = (name: string) => `arn:aws:secretsmanager:us-east-1:${account}:secret:${name}`
  const fullArn = arnOf("prod/db-AbCdEf")
  const getSecret = (id: string) => withBody(captured("secretsmanager GetSecretValue"), JSON.stringify({ SecretId: id }))
  const mode = (p: AwsPolicy, c: ReadableCall) => evaluateAws(p, { agentId: "laptop", actions: actionsOf(c) }).mode
  const allowed = (before: AwsPolicy, after: AwsPolicy) => (diffAwsModes(before, after) ?? []).filter((c) => c.after === "allow")
  const anySecret: AwsRule = { action: "secret.read", account: "*", when: { secret: "*" }, mode: "allow" }

  it("removing a deny on a secret beside an allow on its name and suffixes shows full-ARN reads becoming allow, and refuses an agent's proposal of it", () => {
    const prefixAllow: AwsRule = { action: "secret.read", account: "*", when: { secret: "prod/db-*" }, mode: "allow" }
    const before = withRules(prefixAllow, { action: "secret.read", when: { secret: "prod/db" }, mode: "deny" })
    const after = withRules(prefixAllow)
    assert.deepStrictEqual([mode(before, getSecret(fullArn)), mode(after, getSecret(fullArn))], ["deny", "allow"])
    assert.deepInclude(allowed(before, after), {
      action: "secret.read",
      where: { secret: "prod/db (by full ARN matching prod/db-*)" },
      before: "deny",
      after: "allow",
      loosens: true,
    })
    assert.strictEqual(awsAgentProposalIssue(before, after)?._tag, "HighImpact")
  })

  it("the same by resource ARN", () => {
    const prefixAllow: AwsRule = { action: "secret.read", account: "*", resource: `${arnOf("prod/db")}-*`, mode: "allow" }
    const before = withRules(prefixAllow, { action: "secret.read", resource: arnOf("prod/db"), mode: "deny" })
    const after = withRules(prefixAllow)
    assert.deepStrictEqual([mode(before, getSecret(fullArn)), mode(after, getSecret(fullArn))], ["deny", "allow"])
    assert.isNotEmpty(allowed(before, after))
    assert.strictEqual(awsAgentProposalIssue(before, after)?._tag, "HighImpact")
  })

  it("adding an exact allow on a full name beside a deny on its bare name shows full-ARN reads becoming allow", () => {
    const before = withRules(anySecret, { action: "secret.read", when: { secret: "prod/db" }, mode: "deny" })
    const after = withRules(anySecret, { action: "secret.read", when: { secret: "prod/db" }, mode: "deny" }, { action: "secret.read", account: "*", when: { secret: "prod/db-AbCdEf" }, mode: "allow" })
    assert.deepStrictEqual([mode(before, getSecret(fullArn)), mode(after, getSecret(fullArn))], ["deny", "allow"])
    assert.isNotEmpty(allowed(before, after))
    assert.strictEqual(awsAgentProposalIssue(before, after)?._tag, "HighImpact")
  })

  it("removing an ask a partial ARN matches, beside a deny whose resource only the full ARN matches, shows the full-ARN read becoming allow", () => {
    // The bare ARN `…prod/db` sits outside `…prod/db-*` while the full ARN sits inside it, so the
    // deny matches neither reading; a sample that reads its full ARN as bare would let the deny hide the change.
    const ask: AwsRule = { action: "secret.read", account: "*", resource: `${arnOf("prod/db")}*`, when: { secret: "prod/db" }, mode: "ask" }
    const kept: ReadonlyArray<AwsRule> = [
      { action: "secret.read", account: "*", resource: `${arnOf("prod/db-")}*`, mode: "allow" },
      { action: "secret.read", account: "*", resource: `${arnOf("prod/db-")}*`, when: { secret: "prod/db" }, mode: "deny" },
    ]
    const before = withRules(...kept, ask)
    const after = withRules(...kept)
    assert.deepStrictEqual([mode(before, getSecret(fullArn)), mode(after, getSecret(fullArn))], ["ask", "allow"])
    assert.isNotEmpty(allowed(before, after))
    assert.strictEqual(awsAgentProposalIssue(before, after)?._tag, "HighImpact")
  })

  it("an IAM ARN that matches a rule only ignoring case: removing a deny on a prefix shows the names under it becoming allow", () => {
    const role = (name: string) => `arn:aws:iam::${account}:role/${name}`
    const facts = (resource: string) => ({
      action: "iam.principal_write" as const,
      unresolved: [],
      facts: { account, region: "us-east-1", resource, names: {}, unknownNames: [], bucketOwner: "none" as const },
    })
    // A deny matches `A~` ignoring case, so it also catches the sample a prefix `a*` would pick by case alone.
    const exactDeny: AwsRule = { action: "iam.principal_write", resource: role("A~"), mode: "deny" }
    const before = withRules({ action: "iam.principal_write", resource: role("a*"), mode: "deny" }, exactDeny)
    const after = withRules({ action: "iam.principal_write", account: "*", resource: role("a*"), mode: "allow" }, exactDeny)
    const real = (p: AwsPolicy) => evaluateActionWorkWith(awsFactsRules, p, "agent", facts(role("ab"))).decision.mode
    assert.deepStrictEqual([real(before), real(after)], ["deny", "allow"])
    assert.isNotEmpty(allowed(before, after))
    assert.strictEqual(awsAgentProposalIssue(before, after)?._tag, "HighImpact")
  })
})

describe("an agent's proposal", () => {
  it("may not make a high-impact action or a deny row allow, nor move the credential map", () => {
    for (const action of ["secret.read", "ssm.run", "iam.pass_role", "write.other:PutBucketTagging"] as const) {
      assert.strictEqual(awsAgentProposalIssue(awsDefaultPolicy, withRules({ action, account: "*", mode: "allow" }))?._tag, "HighImpact", action)
    }
    assert.isUndefined(awsAgentProposalIssue(awsDefaultPolicy, withRules({ action: "object.put", account: "*", when: { bucket: "logs" }, mode: "allow" })))
    assert.isUndefined(awsAgentProposalIssue(awsDefaultPolicy, withRules({ action: "read", account: other, mode: "ask" })))
    const mapped: AwsPolicy = { ...awsDefaultPolicy, credentials: [{ credential: "aws-main", account }] }
    assert.strictEqual(awsAgentProposalIssue(awsDefaultPolicy, mapped)?._tag, "HighImpact")
  })
})

describe("the AWS re-check and standing deny key", () => {
  it("finds no difference in the same call, and names a target that moved to another account", () => {
    const actions = actionsOf(captured("secretsmanager GetSecretValue"))
    assert.isUndefined(awsRecheckDifference(actions.map(awsSignedAction), actions))
    const moved = actionsOf(captured("secretsmanager GetSecretValue"), other)
    assert.match(awsRecheckDifference(actions.map(awsSignedAction), moved) ?? "", /^scro: denied secret\.read secret prod\/db .*: its secret was prod\/db \(account 123456789012/)
  })

  it("keys a standing deny by the actions and targets, in any order", () => {
    const two = actionsOf(captured("ssm SendCommand to two instances")).map(awsSignedAction)
    assert.strictEqual(awsStandingDenyKey("laptop", two), awsStandingDenyKey("laptop", [...two].reverse()))
    assert.notStrictEqual(awsStandingDenyKey("laptop", two), awsStandingDenyKey("laptop", two.slice(0, 1)))
    assert.notStrictEqual(awsStandingDenyKey("laptop", two), awsStandingDenyKey("desktop", two))
  })
})

describe("AWS payloadVisibility absent default and policy diff", () => {
  it("defaults absent payloadVisibility to summary, marks reduced visibility loosening, and reports increased visibility prominently", () => {
    assert.strictEqual(awsPayloadVisibilityOf(awsDefaultPolicy), "summary")
    const full: AwsPolicy = { ...awsDefaultPolicy, payloadVisibility: "full" }
    const summary: AwsPolicy = { ...awsDefaultPolicy, payloadVisibility: "summary" }
    const redacted: AwsPolicy = { ...awsDefaultPolicy, payloadVisibility: "redacted" }

    for (const [before, after] of [
      [full, summary],
      [full, redacted],
      [summary, redacted],
    ] as const) {
      const diff = awsPolicyDiff(before, after)
      assert.strictEqual(diff.payloadVisibility?.loosens, true)
      assert.isTrue(awsPolicyChange(before, after).summary.loosens)
    }

    const raised = awsPolicyDiff(redacted, summary)
    assert.strictEqual(raised.payloadVisibility?.loosens, false)
    assert.isFalse(awsPolicyChange(redacted, summary).summary.loosens)
    assert.include(
      awsChangeLines(raised)[0]?.text ?? "",
      "Approval payload visibility: redacted → summary — prompt text previews will appear on approvals and in History",
    )

    // AWS legacy "redacted" maps to "tool_names" (rank 1), so downgrading to "counts_only" (rank 0) loosens,
    // and switching between "redacted" and "tool_names" is a semantic no-op.
    const countsOnly: AwsPolicy = { ...awsDefaultPolicy, payloadVisibility: "counts_only" }
    const toolNames: AwsPolicy = { ...awsDefaultPolicy, payloadVisibility: "tool_names" }
    const downgraded = awsPolicyDiff(redacted, countsOnly)
    assert.strictEqual(downgraded.payloadVisibility?.loosens, true)
    assert.isTrue(awsPolicyChange(redacted, countsOnly).summary.loosens)
    assert.isUndefined(awsPolicyDiff(redacted, toolNames).payloadVisibility)
    assert.isUndefined(awsPolicyDiff(toolNames, redacted).payloadVisibility)

    // Raising counts_only -> tool_names describes tool names only (no prompt previews).
    const toToolNames = awsPolicyDiff(countsOnly, toolNames)
    assert.strictEqual(toToolNames.payloadVisibility?.loosens, false)
    assert.include(
      awsChangeLines(toToolNames)[0]?.text ?? "",
      "declared tool names will appear on approvals and in History (no prompt previews)",
    )
  })
})
