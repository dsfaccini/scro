/**
 * The two files the gate shares with the proxy process, derived from the
 * models and the hand-kept lists (`gate/docs/design/aws-gate.md` §3 and §9,
 * `proxy/docs/design/aws-proxy.md` §8 to §10 and §13). The model script writes
 * them to `proxy/docs/testdata/`; `decisions.test.ts` checks the committed
 * copies equal what this module derives.
 */
import { awsActions, neverFetchRows } from "./actions"
import type { AwsServiceModel, ServiceModelName } from "./model"
import { inputMembers } from "./model"
import { operationActions } from "./operation-actions"
import { secretMembers, secretOutputReads } from "./secret-members"

/** The forwarded header set of every gate (`proxy/docs/seam.md` §1). */
export const forwardedHeaders: ReadonlyArray<string> = [
  "accept",
  "content-type",
  "content-encoding",
  "user-agent",
  "x-github-api-version",
  "graphql-features",
  "git-protocol",
  "if-match",
  "if-none-match",
  "if-modified-since",
  "range",
]

/** S3 Object Lambda's headers; its hosts are outside the sigv4 host table. */
const objectLambdaPrefix = "x-amz-fwd-"
const objectLambdaHeaders: ReadonlyArray<string> = ["x-amz-request-route", "x-amz-request-token"]

const operation = (model: AwsServiceModel, name: string) => model.operations.find((o) => o.name === name)

/** The header names of the input members on the secret-member list. */
export const secretHeaders = (models: ReadonlyArray<AwsServiceModel>): ReadonlySet<string> => {
  const out = new Set<string>()
  for (const model of models) {
    for (const [name, sides] of Object.entries(secretMembers[model.serviceModel])) {
      const input = operation(model, name)?.input
      if (input === undefined) continue
      const members = model.shapes[input.shape]?.members ?? {}
      for (const path of sides.input ?? []) {
        const ref = members[path]
        if (ref?.location === "header" && ref.locationName !== undefined) out.add(ref.locationName.toLowerCase())
      }
    }
  }
  return out
}

export interface DeclaredHeadersFile {
  readonly description: string
  readonly botocore: string
  readonly names: ReadonlyArray<string>
  readonly prefixes: ReadonlyArray<string>
}

/**
 * P§10's rule: `x-amz-target`, then every input member whose `location` is
 * `header` or `headers`, less the forwarded set, `content-length`, the S3
 * Object Lambda headers and the header members on the secret-member list.
 */
export const declaredHeaders = (botocore: string, models: ReadonlyArray<AwsServiceModel>): DeclaredHeadersFile => {
  const secret = secretHeaders(models)
  const names = new Set<string>(["x-amz-target"])
  const prefixes = new Set<string>()
  for (const model of models) {
    for (const op of model.operations) {
      if (op.input === undefined) continue
      for (const { ref } of inputMembers(model, op.input.shape)) {
        if (ref.locationName === undefined) continue
        const name = ref.locationName.toLowerCase()
        if (ref.location === "headers") prefixes.add(name)
        if (ref.location !== "header") continue
        if (forwardedHeaders.includes(name) || name === "content-length") continue
        if (name.startsWith(objectLambdaPrefix) || objectLambdaHeaders.includes(name)) continue
        if (secret.has(name)) continue
        names.add(name)
      }
    }
  }
  return {
    description:
      "The AWS gate's declared headers (proxy/docs/design/aws-proxy.md section 10, gate/docs/design/aws-gate.md section 9 item 4): x-amz-target and every header member of the service models at the pinned botocore, less the forwarded set, content-length, the S3 Object Lambda headers and the header members on the gate's secret-member list. A prefix covers every header name that starts with it. Written by gate/packages/core/scripts/generate-aws-models.ts; do not edit.",
    botocore,
    names: [...names].sort(),
    prefixes: [...prefixes].sort(),
  }
}

export interface FloorFile {
  readonly description: string
  readonly botocore: string
  readonly mint_guard: { readonly service_models: ReadonlyArray<string>; readonly markers: ReadonlyArray<string> }
  readonly never_fetch: ReadonlyArray<string>
}

/** The IAM, STS and SSM hosts, whose locked rows return minted credentials (P§8). */
const mintGuardModels: ReadonlyArray<ServiceModelName> = ["iam", "sts", "ssm"]

const lastMember = (path: string): string => path.split(".").at(-1)?.replace(/(\[\]|\{\})+$/, "") ?? path

/**
 * The mint guard markers, the output secret members of the locked rows on the
 * IAM, STS and SSM hosts, and the never-fetch operations: every operation of
 * the data-read and minting rows, plus the reads whose output holds a secret.
 */
export const floor = (botocore: string, models: ReadonlyArray<AwsServiceModel>): FloorFile => {
  const markers = new Set<string>()
  const neverFetch = new Set<string>()
  for (const model of models) {
    const decisions = operationActions[model.serviceModel]
    for (const op of model.operations) {
      const decision = decisions[op.name]
      if (decision === undefined) continue
      const [action] = decision
      if (neverFetchRows.includes(action)) neverFetch.add(`${model.serviceModel}:${op.name}`)
      if (!mintGuardModels.includes(model.serviceModel) || !awsActions[action].locked) continue
      for (const path of secretMembers[model.serviceModel][op.name]?.output ?? []) markers.add(lastMember(path))
    }
    for (const name of secretOutputReads[model.serviceModel] ?? []) neverFetch.add(`${model.serviceModel}:${name}`)
  }
  return {
    description:
      "The proxy process's floor behind the AWS gate (proxy/docs/design/aws-proxy.md sections 8 and 9, gate/docs/design/aws-gate.md section 3 \"Secret members\"). mint_guard.markers: the output secret members of the locked rows on the IAM, STS and SSM hosts, each matched as an XML element and a JSON key. never_fetch: every operation of secret.read, parameter.read, ssm.data_read, sts.credential_mint, ssm.credential_mint and ssm.snapshot_url, plus the reads whose output holds a secret member, as service_model:Operation. Written by gate/packages/core/scripts/generate-aws-models.ts; do not edit.",
    botocore,
    mint_guard: { service_models: [...mintGuardModels].sort(), markers: [...markers].sort() },
    never_fetch: [...neverFetch].sort(),
  }
}
