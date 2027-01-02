/** Reads an SSH login from the `action.v1` call the proxy process's SSH broker sends. */
import { Effect, Result, Schema } from "effect"
import type { ActionV1 } from "../action-v1"
import type { AuthorizeRequest } from "../authorize-request"
import type { ClassifiedCall, Unclassified } from "../gate-module"
import { IntentFact } from "../intent-schema"
import type { ClassifiedShape } from "../policy"
import { type SshActionName, sshActionNames } from "./actions"
import { SshApproverRequirement } from "./approver"

export const sshTargetKinds = ["target", "user"] as const
export type SshTargetKind = (typeof sshTargetKinds)[number]

/** The target id of a server no SSH target names. */
export const unenrolledTargetId = "unknown"

export interface SshCallAction extends ClassifiedShape<SshTargetKind> {
  readonly action: SshActionName
  readonly targetId: string
  readonly targetLabel: string
  readonly environment: string
  readonly remoteUser: string
  /** `SHA256:…`, or empty when the server proved no host key. */
  readonly hostKeyFingerprint: string
  readonly keyAlgorithm: string
  readonly credentialId: string
  /** What the SSH target asks of the approver; the policy can only ask for more. */
  readonly approverRequirement: SshApproverRequirement
  /** The least the proxy process takes from any approver, when it sets a floor. */
  readonly approverFloor?: SshApproverRequirement
  readonly phonePaired: boolean
  readonly dataSha256: string
  readonly requestCommitment: string
  /** The lines the proxy process wrote and compares with what the person signed. */
  readonly facts: ReadonlyArray<IntentFact>
}

const SshDisplayArgs = Schema.Struct({
  facts: Schema.Array(IntentFact).check(Schema.isMinLength(1), Schema.isMaxLength(20)),
  target_label: Schema.NonEmptyString,
  remote_user: Schema.NonEmptyString,
  key_algorithm: Schema.NonEmptyString,
  host_key_fingerprint: Schema.String,
  approver_requirement: SshApproverRequirement,
  approver_floor: Schema.optionalKey(SshApproverRequirement),
  phone_paired: Schema.Boolean,
})

const isActionName = Schema.is(Schema.Literals(sshActionNames))

export const classifySshActionV1 = (action: ActionV1): Result.Result<SshCallAction, string> => {
  const { identity, operation, state, authority } = action
  const name = operation.operation_id
  if (action.gate !== "ssh" || identity.protocol !== "ssh" || operation.kind !== "mutation" || !isActionName(name)) {
    return Result.fail("the action is not an SSH login")
  }
  const args = Schema.decodeUnknownResult(SshDisplayArgs, { onExcessProperty: "error" })(operation.display_args)
  if (Result.isFailure(args)) return Result.fail("the SSH login does not decode")
  const enrolled = identity.target_id !== unenrolledTargetId
  if (name === "ssh.connect" ? !enrolled : name === "ssh.connect_unknown_host" && enrolled) {
    return Result.fail("the SSH login names the wrong target")
  }
  if (name !== "ssh.connect" && authority.grant_mode !== "single_use_only") {
    return Result.fail("the SSH login may not use a grant")
  }
  const a = args.success
  return Result.succeed({
    action: name,
    unresolved: [],
    targetId: identity.target_id,
    targetLabel: a.target_label,
    environment: identity.environment,
    remoteUser: a.remote_user,
    hostKeyFingerprint: a.host_key_fingerprint,
    keyAlgorithm: a.key_algorithm,
    credentialId: operation.credential_id,
    approverRequirement: a.approver_requirement,
    ...(a.approver_floor === undefined ? {} : { approverFloor: a.approver_floor }),
    phonePaired: a.phone_paired,
    dataSha256: state.op_sha256,
    requestCommitment: state.request_commitment,
    facts: a.facts,
  })
}

/** `POST /v1/authorize` refuses every SSH call: a login arrives on `POST /v1/authorize-action`. */
export const classifySshHttp = (_call: AuthorizeRequest): Effect.Effect<ClassifiedCall<SshCallAction>, Unclassified> =>
  Effect.fail({ code: "ssh_non_http", message: "the SSH gate decides logins through the SSH agent only" })
