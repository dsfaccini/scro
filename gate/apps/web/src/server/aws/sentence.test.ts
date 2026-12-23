// What the approval page's sentence says of an AWS request (C-sentence-approval-form).
import { assert, describe, it } from "@effect/vitest"
import { AuthorizeRequest, authorizeRequestBody, sentenceText, sha256 } from "@scro/core"
import { awsCallActions, buildAwsIntent, callAccount, classifyAwsCall, evaluateAws, gatherAwsIntent } from "@scro/core/aws"
import { Effect, Result, Schema } from "effect"
import { Hex } from "effect/encoding"
import { captured } from "../../../../../packages/core/src/aws/read/test-call"
import { awsAccount, awsPolicy } from "../../../test/aws-gate"
import { awsApprovalPages } from "./pages"

const said = (name: string) =>
  Effect.gen(function* () {
    const raw = captured(name)
    const call = Schema.decodeUnknownSync(AuthorizeRequest)({
      ...raw,
      request_id: "req_1",
      gate: "aws",
      agent_id: "laptop",
      agent_addr: "192.0.2.10",
      credential_ids: ["aws-main"],
      credential_stamps: { "aws-main": "5a".repeat(16) },
      body_sha256: Hex.encode(yield* sha256(authorizeRequestBody(raw))),
    })
    const credentialAccount = callAccount(awsPolicy, call.credential_ids) ?? awsAccount
    const classified = Result.getOrThrow(classifyAwsCall(call, { credentialAccount }))
    const decision = evaluateAws(awsPolicy, { agentId: call.agent_id, actions: awsCallActions(classified, credentialAccount) })
    const intent = buildAwsIntent({
      call,
      url: classified.url,
      decision,
      gathered: yield* gatherAwsIntent(call, decision, awsPolicy),
      credential: { id: "aws-main", account: credentialAccount },
      bodyHmac: "0".repeat(64),
    })
    const parts = awsApprovalPages.requestSentence?.(intent)
    return parts === undefined ? undefined : sentenceText(parts)
  })

describe("the sentence of an AWS approval", () => {
  it.effect("names the credential's account, and on its own the account of a target in another", () =>
    Effect.gen(function* () {
      const own = yield* said("secretsmanager GetSecretValue")
      assert.include(own, `prod/db in account ${awsAccount}`)
      const other = yield* said("secretsmanager GetSecretValue by ARN of another account")
      assert.match(other ?? "", new RegExp(`of account (?!${awsAccount})\\d{12} with the credential of account ${awsAccount}`))
      const object = yield* said("s3 PutObject public-read with owner and KMS key")
      assert.notInclude(object ?? "", "account unknown")
    }),
  )
})
