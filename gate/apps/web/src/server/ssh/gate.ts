/** The SSH gate as the gate process serves it. Its logins arrive on `POST /v1/authorize-action` (`../authorize/authorize-ssh.ts`). */
import type { GateModule } from "@scro/core"
import {
  buildSshIntent,
  classifySshHttp,
  coveringSshGrants,
  gatherSshIntent,
  sshDefaultPolicy,
  sshGateId,
  type SshGateTypes,
  sshHosts,
  sshIntentSubject,
  sshIntentSummary,
  sshPolicyRules,
  sshPresenter,
  sshRecheckDifference,
  sshStandingDenyKey,
  sshTargetKinds,
} from "@scro/core/ssh"
import { Effect, Result } from "effect"
import { expireApprovalIn, expireOverdueIn } from "../approvals/approvals"
import type { ServedGate } from "../authorize/served-gate"
import type { GateServices } from "../gate-registry"
import { ApprovalNotices } from "../notify/approval-notices"
import { sshActionText, sshDenyAnswer, sshPolicyDenyMessage } from "./answers"
import { sshApprovalPages, sshPolicyPages, sshStores } from "./pages"

export const sshModule: GateModule<SshGateTypes> = {
  id: sshGateId,
  hosts: sshHosts,
  targetKeys: sshTargetKinds,
  rules: sshPolicyRules,
  defaultPolicy: sshDefaultPolicy,
  /** Shorter than the proxy process's own hold of 92 s, so the gate's answer reaches the SSH client. */
  holdMillis: 88_000,
  retryRequest: () => undefined,
  classify: classifySshHttp,
  unclassified: (_call, failure) => ({ status: 400, message: `scro: ${failure.message}` }),
  policyDenied: (decision) => {
    const denied = decision.actions[0]?.action
    return Effect.succeed(denied === undefined ? "scro: denied the SSH login by policy" : sshPolicyDenyMessage(denied))
  },
  describe: sshActionText,
  denyAnswer: sshDenyAnswer,
  chooseCredential: (call) => {
    const [id] = call.credential_ids
    return id === undefined ? { _tag: "Refused", message: "scro: no SSH key fits this login" } : { _tag: "Chosen", credential: { id } }
  },
  coveringGrants: coveringSshGrants,
  gatherIntent: gatherSshIntent,
  buildIntent: (input) => {
    const first = input.decision.actions[0]?.action
    if (first === undefined) throw new Error("an SSH intent needs its login")
    return buildSshIntent({ agentId: input.call.agent_id, instanceId: input.call.instance_id, bodyHmac: input.bodyHmac, action: first })
  },
  intentSubject: sshIntentSubject,
  intentSummary: sshIntentSummary,
  intentMatchesCredential: (intent, credential) => intent.credential.id === credential.id,
  signedActions: (intent) => intent.actions,
  recheck: sshRecheckDifference,
  standingDenyKey: sshStandingDenyKey,
  present: sshPresenter,
}

export const sshGate: ServedGate<SshGateTypes, GateServices> = {
  module: sshModule,
  withLookups: (effect) => effect,
  ...sshStores,
  policy: Effect.gen(function* () {
    return (yield* (yield* sshStores.policies).current).policy
  }),
  signed: Effect.gen(function* () {
    return (yield* (yield* sshStores.policies).current).version !== null
  }),
  expireOverdue: Effect.gen(function* () {
    yield* expireOverdueIn(yield* sshStores.approvals, { gate: sshGateId })
  }),
  expireApproval: (record, reason) =>
    Effect.gen(function* () {
      yield* expireApprovalIn(yield* sshStores.approvals, record, reason, sshGateId)
    }),
  opened: (record) =>
    Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id: record.id,
        agentId: record.agentId,
        holdMillis: sshModule.holdMillis,
        summary: sshIntentSummary(record.intent),
        view: sshPresenter.approval(record.intent),
      })
    }),
  holdBack: () => Effect.succeed(Result.succeed(Effect.void)),
  pages: sshApprovalPages,
  policyPages: sshPolicyPages,
}
