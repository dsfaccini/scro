/**
 * The test AWS gate: the AWS gate of `src/server/aws/gate.ts` whose lookups
 * (§8, step 9) and account checks, the policy page's and an authorize
 * call's (C85), go to `testAws`, a fake
 * AWS a test sets the answers of. `withAwsGate` serves it in place of the
 * AWS gate to the pages, the vault page and the agent API.
 */
import { AuthorizeRequest, authorizeRequestBody, sha256 } from "@scro/core"
import {
  type AwsGateTypes,
  type AwsLookupAnswer,
  AwsLookupFailed,
  type AwsLookupRequest,
  type AwsPolicy,
  AwsResolver,
  awsDefaultPolicy,
} from "@scro/core/aws"
import { Effect, Layer, Schema } from "effect"
import { Hex } from "effect/encoding"
import type { ReadableCall } from "../../../packages/core/src/aws/read"
import { captured } from "../../../packages/core/src/aws/read/test-call"
import type { ServedGate } from "../src/server/authorize/served-gate"
import { awsCheckDraft } from "../src/server/aws/account-checks"
import { awsProposalEvidence } from "../src/server/aws/credential-mapping"
import { awsGate } from "../src/server/aws/gate"
import { awsGateId } from "../src/server/aws/pages"
import { anyGate, Gates, type GateServices } from "../src/server/gate-registry"
import { servedGates } from "../src/server/gates"

/** The account the test policy's credential map gives `aws-main`. */
export const awsAccount = "123456789012"

/** The credential stamp of `aws-main` as the test's proxy process holds it: `awsCall` sends it, the fake AWS signs with it. */
export const awsStamp = "5a".repeat(16)

/** STS's answer naming `account`, signed with the key pair sealed as `stamp`, as `GetCallerIdentity` gives it. */
export const callerIdentity = (account: string, stamp: string = awsStamp): AwsLookupAnswer => ({
  status: 200,
  stamp,
  body: new TextEncoder().encode(
    `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::${account}:user/ada</Arn><UserId>AIDAEXAMPLE</UserId><Account>${account}</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></GetCallerIdentityResponse>`,
  ),
})

/**
 * The fake AWS behind the test gate's lookups: `answer` gives AWS's answer to
 * each lookup, `undefined` failing it as a proxy process refusal would, and
 * `seen` lists every lookup sent. An answer without a stamp is signed with
 * `awsStamp`. By default STS names `awsAccount` and every other lookup
 * fails; `reset` restores that.
 */
export const testAws = {
  answer: (_credentialId: string, request: AwsLookupRequest): AwsLookupAnswer | undefined =>
    request.operation === "sts:GetCallerIdentity" ? callerIdentity(awsAccount) : undefined,
  seen: new Array<AwsLookupRequest>(),
  reset(): void {
    this.answer = (_credentialId, request) => (request.operation === "sts:GetCallerIdentity" ? callerIdentity(awsAccount) : undefined)
    this.seen.length = 0
  },
}

const testAwsResolver = AwsResolver.of({
  fetch: (credentialId, request) =>
    Effect.suspend(() => {
      testAws.seen.push(request)
      const answer = testAws.answer(credentialId, request)
      return answer === undefined
        ? Effect.fail(new AwsLookupFailed({ detail: `${request.operation}: the fake AWS has no answer` }))
        : Effect.succeed({ stamp: awsStamp, ...answer })
    }),
})

/** The AWS gate with its lookups and the policy page's account check on `testAws`. */
export const testAwsGate: ServedGate<AwsGateTypes, GateServices> = {
  ...awsGate,
  withLookups: (effect) => Effect.provideService(effect, AwsResolver, testAwsResolver),
  policyPages: {
    ...awsGate.policyPages,
    checkDraft: (inForce, next, regions) => Effect.provideService(awsCheckDraft(inForce, next, regions), AwsResolver, testAwsResolver),
    proposalEvidence: (input) => Effect.provideService(awsProposalEvidence(input), AwsResolver, testAwsResolver),
  },
}

/** The served gates with the test AWS gate in place of the AWS gate. */
export const withAwsGate = Layer.succeed(
  Gates,
  servedGates.map((gate) => (gate.id === awsGate.module.id ? anyGate(testAwsGate) : gate)),
)

/** An AWS policy that maps `aws-main` to `awsAccount`. */
export const awsPolicy: AwsPolicy = { ...awsDefaultPolicy, credentials: [{ credential: "aws-main", account: awsAccount }] }

/** The proxy process's authorize call for the botocore capture `name`, from agent `laptop` with `aws-main`. */
export const awsCall = (name: string, change?: (c: ReadableCall) => ReadableCall) =>
  Effect.gen(function* () {
    const c = captured(name, change)
    const hash = yield* sha256(authorizeRequestBody(c))
    return Schema.decodeUnknownSync(AuthorizeRequest)({
      ...c,
      request_id: `req_${"a".repeat(18)}${name.length.toString().padStart(4, "0")}`,
      gate: awsGateId,
      agent_id: "laptop",
      agent_addr: "192.0.2.10",
      credential_ids: ["aws-main"],
      credential_stamps: { "aws-main": awsStamp },
      body_sha256: Hex.encode(hash),
    })
  })
