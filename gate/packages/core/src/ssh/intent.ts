/**
 * The signed intent of an SSH login. The proxy process reads this text again
 * before it signs: `facts` must be the lines it wrote, and the action must
 * name its own login (`proxy/internal/sshbroker/proof.go`).
 */
import { Effect, Schema } from "effect"
import type { GatheredIntent } from "../gate-module"
import { IntentFact, IntentRequestV3, intentVersion, parseIntentWith } from "../intent-schema"
import { Mode } from "../mode"
import { boundText, renderBounds } from "../render-model"
import { shownName } from "../sentence"
import { sshSignUrl } from "./actions"
import { SshApproverRequirement } from "./approver"
import type { SshCallAction } from "./classify"
import { SshActionNameSchema, SshCredential } from "./policy"

export const SshIntentAction = Schema.Struct({
  action: SshActionNameSchema,
  mode: Mode,
  targetId: Schema.NonEmptyString,
  targetLabel: Schema.NonEmptyString,
  environment: Schema.NonEmptyString,
  remoteUser: Schema.NonEmptyString,
  hostKeyFingerprint: Schema.String,
  keyAlgorithm: Schema.NonEmptyString,
  approverRequirement: SshApproverRequirement,
  approverFloor: Schema.optionalKey(SshApproverRequirement),
  phonePaired: Schema.Boolean,
  dataSha256: Schema.NonEmptyString,
  requestCommitment: Schema.NonEmptyString,
})
export type SshIntentAction = typeof SshIntentAction.Type

export const SshIntent = Schema.Struct({
  version: Schema.Literal(intentVersion),
  gate: Schema.Literal("ssh"),
  agentId: Schema.NonEmptyString,
  instanceId: Schema.optionalKey(Schema.NonEmptyString),
  credential: SshCredential,
  request: IntentRequestV3,
  actions: Schema.Tuple([SshIntentAction]),
  facts: Schema.Array(IntentFact),
  agentText: Schema.Tuple([]),
})
export type SshIntent = typeof SshIntent.Type

export const parseSshIntent = parseIntentWith(SshIntent)

export const buildSshIntent = (input: {
  readonly agentId: string
  readonly instanceId: string | undefined
  readonly bodyHmac: string
  readonly action: SshCallAction
}): SshIntent => {
  const { action: a } = input
  return {
    version: intentVersion,
    gate: "ssh",
    agentId: input.agentId,
    ...(input.instanceId === undefined ? {} : { instanceId: input.instanceId }),
    credential: { id: a.credentialId },
    request: { method: "POST", url: sshSignUrl, sentUrl: sshSignUrl, bodyHmac: input.bodyHmac, bodyTruncated: false },
    actions: [
      {
        action: a.action,
        mode: "ask",
        targetId: a.targetId,
        targetLabel: a.targetLabel,
        environment: a.environment,
        remoteUser: a.remoteUser,
        hostKeyFingerprint: a.hostKeyFingerprint,
        keyAlgorithm: a.keyAlgorithm,
        approverRequirement: a.approverRequirement,
        ...(a.approverFloor === undefined ? {} : { approverFloor: a.approverFloor }),
        phonePaired: a.phonePaired,
        dataSha256: a.dataSha256,
        requestCommitment: a.requestCommitment,
      },
    ],
    facts: a.facts,
    agentText: [],
  }
}

/** The login a stored intent asks about, as the classifier read it. */
export const sshIntentCallAction = (intent: SshIntent): SshCallAction => {
  const { mode: _mode, ...action } = intent.actions[0]
  return { ...action, unresolved: [], credentialId: intent.credential.id, facts: intent.facts }
}

/** The title of the approval card. */
export const sshLoginTitle = (a: Pick<SshCallAction, "action" | "remoteUser" | "targetLabel">): string => {
  const user = shownName(a.remoteUser)
  switch (a.action) {
    case "ssh.connect":
      return boundText(`SSH login · ${user}@${shownName(a.targetLabel)}`, renderBounds.title)
    case "ssh.connect_unknown_host":
      return boundText(`SSH login to unenrolled host · ${user}`, renderBounds.title)
    case "ssh.forward_auth":
      return boundText(`SSH login through a forwarded agent · ${user}`, renderBounds.title)
  }
}

export const sshIntentSummary = (intent: SshIntent): string => sshLoginTitle(intent.actions[0])

export const sshIntentSubject = (intent: SshIntent): string => {
  const a = intent.actions[0]
  return `${a.action}\n${intent.agentId}\n${a.targetId === "unknown" ? a.hostKeyFingerprint : a.targetId}\n${a.remoteUser}`
}

export const gatherSshIntent = (): Effect.Effect<GatheredIntent> => Effect.succeed({ facts: [], agentText: [], unreviewable: [] })

/** Why the login classified now is not the one signed, or `undefined`. */
export const sshRecheckDifference = (
  signed: ReadonlyArray<SshIntentAction | SshCallAction>,
  fresh: ReadonlyArray<SshCallAction>,
): string | undefined => {
  const [s] = signed
  const [f] = fresh
  return s !== undefined &&
    f !== undefined &&
    s.action === f.action &&
    s.targetId === f.targetId &&
    s.remoteUser === f.remoteUser &&
    s.hostKeyFingerprint === f.hostKeyFingerprint &&
    s.dataSha256 === f.dataSha256 &&
    s.requestCommitment === f.requestCommitment
    ? undefined
    : "the SSH login changed"
}

/** What a standing deny of this login matches: the same user on the same server, with any key. */
export const sshStandingDenyKey = (agentId: string, actions: ReadonlyArray<SshCallAction>): string =>
  ["ssh", agentId, ...actions.flatMap((a) => [a.action, a.targetId, a.targetId === "unknown" ? a.hostKeyFingerprint : "", a.remoteUser])].join("\n")
