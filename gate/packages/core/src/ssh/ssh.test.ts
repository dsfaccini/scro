import { assert, describe, it } from "@effect/vitest"
import { Result, Schema } from "effect"
import { type ActionV1 } from "../action-v1"
import { canonicalJson } from "../intent"
import {
  applySshEdits,
  buildSshIntent,
  classifySshActionV1,
  coveringSshGrants,
  evaluateSsh,
  parseSshIntent,
  shownPeerHint,
  sshActionNames,
  sshAgentProposalIssue,
  sshApprovalContext,
  sshApproverIssue,
  sshApproverRequirements,
  type SshCallAction,
  sshDefaultPolicy,
  sshDiffLoosens,
  type SshGrant,
  sshGrantOffer,
  sshGrantReach,
  sshGrantScopeFor,
  sshIntentApprover,
  sshLetsThrough,
  SshPolicy,
  sshPolicyDiff,
  sshPolicyEnds,
  sshPresenter,
  sshRecheckDifference,
  type SshRule,
  sshStandingDenyKey,
  stricterApprover,
} from "./index"
import { sha, sshDisplayArgs, sshLogin } from "./requests.fixture"

const classify = (over: Parameters<typeof sshLogin>[0] = {}): SshCallAction => {
  const result = classifySshActionV1(sshLogin(over))
  if (Result.isFailure(result)) return assert.fail(result.failure)
  return result.success
}
const unknownHost = () => classify({ operation: "ssh.connect_unknown_host", target: "unknown", mode: "single_use_only", args: { target_label: "unenrolled host" } })
const forwarded = () => classify({ operation: "ssh.forward_auth", mode: "single_use_only" })

const withRules = (...rules: ReadonlyArray<SshRule>): SshPolicy => ({ ...sshDefaultPolicy, rules: [...sshDefaultPolicy.rules, ...rules] })
const modeOf = (policy: SshPolicy, action: SshCallAction) => evaluateSsh(policy, { agentId: "laptop", action }).mode
const intentOf = (action: SshCallAction, instanceId?: string) => buildSshIntent({ agentId: "laptop", instanceId, bodyHmac: sha("7"), action })
const isPolicy = Schema.is(SshPolicy)

describe("the SSH classifier", () => {
  it("reads each login, which the default policy asks about or denies", () => {
    const logins = [classify(), unknownHost(), forwarded()]
    assert.deepStrictEqual(logins.map((a) => a.action), [...sshActionNames])
    assert.deepStrictEqual(logins.map((a) => modeOf(sshDefaultPolicy, a)), ["ask", "ask", "deny"])
  })

  it("refuses what it cannot trust", () => {
    const refused: ReadonlyArray<readonly [string, ActionV1]> = [
      ["another operation", sshLogin({ operation: "ssh.exec" })],
      ["a login to no target as an enrolled one", sshLogin({ target: "unknown" })],
      ["an enrolled target as an unknown host", sshLogin({ operation: "ssh.connect_unknown_host", mode: "single_use_only" })],
      ["a grant for an unknown host", sshLogin({ operation: "ssh.connect_unknown_host", target: "unknown" })],
      ["a grant for a forwarded login", sshLogin({ operation: "ssh.forward_auth" })],
      ["a display argument it does not know", sshLogin({ args: { note: "trust me" } })],
      ["an approver requirement it does not know", sshLogin({ args: { approver_requirement: "nobody" } })],
      ["no facts", sshLogin({ args: { facts: [] } })],
    ]
    for (const [what, action] of refused) assert.isTrue(Result.isFailure(classifySshActionV1(action)), what)
    const { gate: _gate, ...noGate } = sshLogin()
    assert.isTrue(Result.isFailure(classifySshActionV1(noGate)), "no gate")
  })
})

describe("the SSH policy", () => {
  it("has no rule that allows a login", () => {
    for (const action of ["ssh.connect", "ssh.connect_unknown_host", "ssh.forward_auth", "ssh.*", "*"]) {
      assert.isFalse(isPolicy({ ...sshDefaultPolicy, rules: [{ action, mode: "allow" }] }), action)
      assert.isTrue(isPolicy({ ...sshDefaultPolicy, rules: [{ action, mode: "ask" }] }), action)
    }
    assert.isFalse(isPolicy({ ...sshDefaultPolicy, rules: [{ action: "ssh.connect_unknown_host:x", mode: "deny" }] }))
  })

  it("lets the most specific target, user and machine rule win", () => {
    const policy = withRules(
      { action: "ssh.connect", target: "*", mode: "deny" },
      { action: "ssh.connect", target: "build-*", mode: "ask" },
      { action: "ssh.connect", target: "build-*", user: "root", mode: "deny" },
    )
    assert.strictEqual(modeOf(policy, classify()), "ask")
    assert.strictEqual(modeOf(policy, classify({ args: { remote_user: "root" } })), "deny")
    assert.strictEqual(modeOf(policy, classify({ target: "db" })), "deny")
    assert.strictEqual(modeOf(withRules({ action: "ssh.connect", when: { agent: "ci-*" }, mode: "deny" }), classify()), "ask")
  })

  it("keeps grants at 8 hours and 200 uses of ssh.connect alone", () => {
    const capped = (action: string, cap: unknown) => isPolicy({ ...sshDefaultPolicy, grantCaps: [{ action, cap }] })
    assert.isTrue(capped("ssh.connect", { minutes: 480, uses: 200 }))
    assert.isFalse(capped("ssh.connect", { minutes: 481, uses: 200 }))
    assert.isFalse(capped("ssh.connect", { minutes: 480, uses: 201 }))
    assert.isFalse(capped("ssh.connect_unknown_host", { minutes: 1, uses: 1 }))
    assert.isFalse(capped("ssh.forward_auth", { minutes: 1, uses: 1 }))
  })

  it("marks each change that loosens", () => {
    const loosens = (next: SshPolicy, base = sshDefaultPolicy) => sshDiffLoosens(sshPolicyDiff(base, next))
    const strict: SshPolicy = { ...sshDefaultPolicy, approverRequirement: "ios_required", peerHintVisibility: "hidden" }
    assert.isFalse(loosens(strict))
    assert.isTrue(loosens(sshDefaultPolicy, strict))
    assert.isTrue(loosens({ ...sshDefaultPolicy, approverRequirement: "any_passkey" }))
    assert.isTrue(loosens({ ...sshDefaultPolicy, peerHintVisibility: "redacted_argv" }))
    assert.isTrue(loosens(withRules({ action: "ssh.forward_auth", target: "build-box", mode: "ask" })))
    assert.isFalse(loosens(withRules({ action: "ssh.connect", target: "build-box", mode: "deny" })))
    assert.isTrue(loosens(sshDefaultPolicy, { ...sshDefaultPolicy, grantCaps: [{ action: "ssh.connect", cap: "none" }] }))
    assert.isTrue(sshDiffLoosens(sshPolicyDiff(sshDefaultPolicy, sshDefaultPolicy, 1)), "a comparison past its budget counts as loosening")
  })

  it("asks the person to confirm a proposal that lets forwarded logins ask", () => {
    const edited = applySshEdits(sshDefaultPolicy, [{ _tag: "AddRule", rule: { action: "ssh.forward_auth", target: "build-box", mode: "ask" } }])
    if (Result.isFailure(edited)) return assert.fail(edited.failure.message)
    assert.strictEqual(sshAgentProposalIssue(sshDefaultPolicy, edited.success)?._tag, "HighImpact")
    assert.isUndefined(sshAgentProposalIssue(sshDefaultPolicy, withRules({ action: "ssh.connect", target: "db", mode: "deny" })))
  })
})

describe("who may approve", () => {
  it("takes the stricter of the policy and the target", () => {
    assert.strictEqual(stricterApprover("any_passkey", "ios_required"), "ios_required")
    assert.strictEqual(stricterApprover("ios_if_paired", "any_passkey"), "ios_if_paired")
  })

  it("takes the strictest of the policy, the target and the proxy process's floor, and says so before the tap", () => {
    for (const [p, approverRequirement] of sshApproverRequirements.entries())
      for (const [t, target] of sshApproverRequirements.entries())
        for (const [f, floor] of [undefined, ...sshApproverRequirements].entries()) {
          const label = `policy ${approverRequirement}, target ${target}, floor ${floor}`
          const policy: SshPolicy = { ...sshDefaultPolicy, approverRequirement }
          const intent = intentOf(classify({ args: { approver_requirement: target, ...(floor === undefined ? {} : { approver_floor: floor }) } }))
          const strictest = sshApproverRequirements[Math.max(p, t, f - 1)]
          assert.strictEqual(sshIntentApprover(policy, intent), strictest, label)
          const shown = sshApprovalContext(policy, intent, null).some((line) => line.label === "Approve on your iPhone")
          assert.strictEqual(shown, strictest !== "any_passkey", label)
        }
  })

  it("needs the iPhone once one is paired, or always when required", () => {
    const refused = (requirement: SshCallAction["approverRequirement"], phone: boolean, phonePaired: boolean) =>
      sshApproverIssue(requirement, { phone, phonePaired }) !== undefined
    assert.isFalse(refused("any_passkey", false, true))
    assert.isFalse(refused("ios_if_paired", false, false))
    assert.isTrue(refused("ios_if_paired", false, true))
    assert.isFalse(refused("ios_if_paired", true, true))
    assert.isTrue(refused("ios_required", false, false))
    assert.isFalse(refused("ios_required", true, true))
    assert.include(sshApproverIssue("ios_required", { phone: false, phonePaired: true }) ?? "", "paired or set up your iPhone")
    const phoneLine = sshApprovalContext(sshDefaultPolicy, intentOf(classify()), null).find((line) => line.label === "Approve on your iPhone")
    assert.include(phoneLine?.text ?? "", "paired or set up your iPhone")
  })
})

describe("the command hint", () => {
  it("shows only what the policy lets it", () => {
    const hint = "/usr/bin/rsync --password=hunter2 --token abc123 -e ssh dist/ deploy@build:/srv"
    assert.isUndefined(shownPeerHint("hidden", hint))
    assert.strictEqual(shownPeerHint("command_only", hint), "rsync")
    const redacted = shownPeerHint("redacted_argv", hint)
    assert.strictEqual(redacted, "rsync --password=••• --token ••• -e ssh dist/ deploy@build:/srv")
    assert.strictEqual(shownPeerHint("redacted_argv", `git push ${"k".repeat(40)}`), "git push •••")
    assert.isUndefined(shownPeerHint("command_only", "API_KEY=hunter2 ssh box"), "a leading assignment is no program name")
    assert.isUndefined(shownPeerHint("command_only", "  "))
    assert.isUndefined(shownPeerHint("command_only", undefined))
  })
})

describe("the SSH intent and its grants", () => {
  const limit = { minutes: 60, uses: 20 }
  const scopeOf = (action: SshCallAction, instanceId?: string, groupId?: string) =>
    sshGrantScopeFor(sshDefaultPolicy, { agentId: "laptop", instanceId, groupId, action, limit })
  const grantOf = (action: SshCallAction): SshGrant => {
    const scope = scopeOf(action)
    if (Result.isFailure(scope)) return assert.fail(scope.failure.message)
    return { id: "gr_1", scope: scope.success, createdAt: 1000, used: 0 }
  }

  it("round-trips as canonical JSON and keeps the proxy process's facts as they are", () => {
    const intent = intentOf(classify(), "fw:aaaaaaaaaaa:g_abcd1234/s_1")
    const text = Result.getOrThrow(canonicalJson(intent))
    assert.deepStrictEqual(Result.getOrThrow(parseSshIntent(text)), intent)
    assert.deepStrictEqual(intent.facts, sshDisplayArgs.facts)
  })

  it("covers the same user, server and key, and nothing else", () => {
    const covered = (action: SshCallAction, now = 2000, agentId = "laptop") =>
      coveringSshGrants(sshDefaultPolicy, evaluateSsh(sshDefaultPolicy, { agentId, action }), [grantOf(classify())], { agentId, now }) !== undefined
    assert.isTrue(covered(classify()))
    assert.isFalse(covered(classify({ args: { remote_user: "root" } })))
    assert.isFalse(covered(classify({ target: "db" })))
    assert.isFalse(covered({ ...classify(), credentialId: "other-key" }))
    assert.isFalse(covered(classify(), 2000, "desktop"))
    assert.isFalse(covered(classify(), 1000 + 61 * 60_000))
    assert.isFalse(covered(unknownHost()))
    const lowered: SshPolicy = { ...sshDefaultPolicy, grantCaps: [{ action: "ssh.connect", cap: { minutes: 10, uses: 5 } }] }
    assert.strictEqual(sshPolicyEnds(lowered, intentOf(classify()), grantOf(classify()), 2000), "forbidden")
    assert.isTrue(sshLetsThrough(sshDefaultPolicy, intentOf(classify()), [grantOf(classify())], 2000))
    assert.isFalse(sshLetsThrough(sshDefaultPolicy, intentOf(unknownHost()), [grantOf(classify())], 2000))
  })

  it("offers a grant for an enrolled target only", () => {
    assert.strictEqual(sshGrantOffer(sshDefaultPolicy, intentOf(classify()))?.cap.uses, 200)
    assert.isNull(sshGrantOffer(sshDefaultPolicy, intentOf(unknownHost())))
    assert.isNull(sshGrantOffer(sshDefaultPolicy, intentOf(forwarded())))
    assert.isTrue(Result.isFailure(scopeOf(classify(), undefined, "fw:aaaaaaaaaaa:g_abcd1234")), "a group of another session")
    assert.isTrue(Result.isFailure(scopeOf(unknownHost())))
  })

  it("includes the group or run audience in sshGrantReach when scoped narrower than the whole machine", () => {
    const machineScope = Result.getOrThrow(scopeOf(classify()))
    const groupScope = Result.getOrThrow(scopeOf(classify(), "fw:aaaaaaaaaaa:g_build1/m_1", "fw:aaaaaaaaaaa:g_build1"))
    const runScope = Result.getOrThrow(scopeOf(classify(), "jwt:ci:run_42", "jwt:ci:run_42"))
    assert.strictEqual(sshGrantReach(machineScope), "log in to build-box as deploy with deploy-key")
    assert.strictEqual(sshGrantReach(groupScope), "log in to build-box as deploy with deploy-key in session group g_build1")
    assert.strictEqual(sshGrantReach(runScope), "log in to build-box as deploy with deploy-key in run jwt:ci:run_42")
  })

  it("titles the card with the login and warns where the person must look", () => {
    const title = (action: SshCallAction) => sshPresenter.approval(intentOf(action))[0]?.title
    assert.strictEqual(title(classify()), "SSH login · deploy@“Build box”")
    assert.strictEqual(title(unknownHost()), "SSH login to unenrolled host · deploy")
    const tones = (action: SshCallAction) => sshApprovalContext(sshDefaultPolicy, intentOf(action), null).map((l) => l.tone)
    assert.include(tones(unknownHost()), "danger")
    assert.include(tones(forwarded()), "danger")
    assert.notInclude(tones(classify()), "danger")
    assert.include(tones(classify({ args: { phone_paired: false } })), "warning")
  })

  it("reads a login signed for other data as another login", () => {
    const signed = intentOf(classify()).actions
    assert.isUndefined(sshRecheckDifference(signed, [classify()]))
    assert.isDefined(sshRecheckDifference(signed, [{ ...classify(), dataSha256: sha("9") }]))
    assert.isDefined(sshRecheckDifference(signed, [{ ...classify(), requestCommitment: sha("9") }]))
  })

  it("keeps a standing deny to one user on one server, unknown ones told apart by host key", () => {
    const key = (a: SshCallAction) => sshStandingDenyKey("laptop", [a])
    assert.strictEqual(key(classify()), key({ ...classify(), dataSha256: sha("9") }))
    assert.notStrictEqual(key(unknownHost()), key({ ...unknownHost(), hostKeyFingerprint: "SHA256:other" }))
    assert.notStrictEqual(key(classify()), key(classify({ args: { remote_user: "root" } })))
  })
})
