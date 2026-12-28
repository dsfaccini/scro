/**
 * The server side of a `MapCredential` proposal
 * (`decisions/aws-initial-map-proposal.md`): which key pair the credential
 * is, which machines hold it (`proxy/docs/seam.md` §8), the account AWS STS
 * gives that very key pair, and how the mapping changes each machine's
 * reach. Fail closed: whatever cannot be read or does not match refuses the
 * proposal.
 */
import {
  accountCheckEvent,
  awsCallerAccount,
  type AwsCredentialKey,
  AwsLookupFailed,
  AwsMappingEvidence,
  awsMappingReach,
  type AwsPolicy,
  type AwsPolicyEdit,
  awsReachLines,
} from "@scro/core/aws"
import { Clock, Duration, Effect, Option, Result, Schema } from "effect"
import { EvidenceRefused } from "../policy/evidence"
import type { ProposalEvidence } from "../policy/drafts"
import { type ProxyCredential, ProxyCredentials } from "../proxy-credentials"
import { accountCheckTimeout, makeAccountCheckStore } from "./account-checks"

type MapCredential = Extract<AwsPolicyEdit, { readonly _tag: "MapCredential" }>

const refuse = (message: string) => new EvidenceRefused({ message })

const mappingIn = (edits: ReadonlyArray<AwsPolicyEdit>): MapCredential | undefined =>
  edits.find((edit): edit is MapCredential => edit._tag === "MapCredential")

const heldAws = Effect.gen(function* () {
  return (yield* (yield* ProxyCredentials).list).filter((c) => c.gate === "aws")
})

const holds = (credential: ProxyCredential, agentId: string): boolean => credential.agents?.includes(agentId.toLowerCase()) === true

/** The evidence a proposal by `agentId` needs: none without a `MapCredential` edit. */
export const awsProposalEvidence = (input: {
  readonly agentId: string
  readonly inForce: AwsPolicy
  readonly edits: ReadonlyArray<AwsPolicyEdit>
}) =>
  Effect.gen(function* () {
    const edit = mappingIn(input.edits)
    if (edit === undefined) return undefined
    const list = yield* heldAws.pipe(
      Effect.mapError(() => refuse("scro could not read which machines hold which credentials. Try again once the vault is unlocked")),
    )
    const credential = list.find((c) => c.id === edit.credential && holds(c, input.agentId))
    if (credential?.agents === undefined || credential.stamp === undefined) {
      return yield* refuse(`this machine holds no AWS credential ${edit.credential}. An agent may map only a credential it holds`)
    }
    const { agents, stamp } = credential
    const [region] = credential.sts_regions ?? []
    if (region === undefined) {
      return yield* refuse(`the rules of ${edit.credential} allow no regional STS endpoint, so scro cannot check its account`)
    }
    const read = yield* awsCallerAccount(edit.credential, region).pipe(
      Effect.timeoutOrElse({
        duration: accountCheckTimeout,
        orElse: () => Effect.fail(new AwsLookupFailed({ detail: `sts:GetCallerIdentity: no answer within ${Duration.format(accountCheckTimeout)}` })),
      }),
      Effect.result,
    )
    const event = accountCheckEvent(stamp, region, yield* Clock.currentTimeMillis, read)
    const recorded = yield* (yield* makeAccountCheckStore).apply(edit.credential, event)
    if (Result.isFailure(read)) {
      yield* Effect.logWarning(`credential mapping: ${edit.credential}: ${read.failure.detail}`)
      return yield* refuse(`scro could not check on AWS which account ${edit.credential} is in. Try again`)
    }
    if (event._tag === "Fail" || Option.isNone(recorded)) {
      return yield* refuse(`the key pair of ${edit.credential} changed while scro checked it. Try again`)
    }
    if (event.account !== edit.account) {
      return yield* refuse(`AWS says ${edit.credential} is not in account ${edit.account}. Read its account with aws sts get-caller-identity`)
    }
    const reach = yield* Effect.fromResult(awsMappingReach(input.inForce, edit.account, agents)).pipe(Effect.mapError(refuse))
    const evidence: AwsMappingEvidence = { credential: edit.credential, stamp, account: edit.account, region, agents, reach }
    const signed = yield* Schema.encodeEffect(AwsMappingEvidence)(evidence).pipe(Effect.orDie)
    return { signed: { ...signed }, lines: mappingLines(agents, awsReachLines(reach)) } satisfies ProposalEvidence
  })

const mappingLines = (agents: ReadonlyArray<string>, lines: ReadonlyArray<string>): ReadonlyArray<string> =>
  lines.length === 0 ? [`No change of access for ${agents.join(", ")}.`] : lines

/** The reach lines of a `MapCredential` edit for the proposal page, before STS is asked. */
export const awsProposalReach = (input: { readonly inForce: AwsPolicy; readonly edits: ReadonlyArray<AwsPolicyEdit> }) =>
  Effect.gen(function* () {
    const edit = mappingIn(input.edits)
    if (edit === undefined) return []
    const list = yield* Effect.option(heldAws)
    const agents = Option.getOrUndefined(list)?.find((c) => c.id === edit.credential)?.agents ?? []
    if (agents.length === 0) return ["scro cannot tell which machines this changes. It checks again before you sign."]
    const reach = awsMappingReach(input.inForce, edit.account, agents)
    return Result.isFailure(reach) ? [`scro refuses this mapping: ${reach.failure}.`] : mappingLines(agents, awsReachLines(reach.success))
  })

/**
 * A grant bundle member's AWS scope with the key pair its grant keeps: the
 * one mapped credential of the scope's account that `agentId` holds.
 */
export const awsBindBundleScope = (input: {
  readonly policy: AwsPolicy
  readonly agentId: string
  readonly scope: Readonly<Record<string, unknown>>
}): Effect.Effect<Result.Result<Record<string, unknown>, string>, never, ProxyCredentials> =>
  Effect.gen(function* () {
    const { account } = input.scope
    const list = yield* Effect.option(heldAws)
    if (Option.isNone(list)) return Result.fail("scro could not read which machines hold which credentials. Unlock the vault and try again.")
    const mapped = new Set((input.policy.credentials ?? []).filter((c) => c.account === account).map((c) => c.credential))
    const keys = list.value.flatMap((c): ReadonlyArray<AwsCredentialKey> =>
      mapped.has(c.id) && c.stamp !== undefined && holds(c, input.agentId) ? [{ id: c.id, stamp: c.stamp }] : [],
    )
    const [key, ...others] = keys
    if (key === undefined) return Result.fail(`${input.agentId} holds no such mapped AWS credential of account ${String(account)}.`)
    if (others.length > 0) {
      return Result.fail(`${input.agentId} holds several mapped AWS credentials of account ${String(account)}, and a grant covers one. Ask for a grant on a request instead.`)
    }
    return Result.succeed({ ...input.scope, credential: { id: key.id, stamp: key.stamp } })
  })
