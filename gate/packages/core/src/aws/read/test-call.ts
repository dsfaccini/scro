/**
 * Authorize calls for the readers' tests: built by hand, or from the botocore
 * captures in `aws-requests.fixture.json` with their headers cut to the set
 * the proxy process forwards and declares (`proxy/docs/seam.md` §1).
 */
import { Result } from "effect"
import { Base64Url } from "effect/encoding"
import { utf8 } from "../../digest"
import { decodeUtf8 } from "../../github/classify/json"
import type { ServiceModelName } from "../model"
import { awsModels, botocoreVersion } from "../models.gen"
import fixture from "../aws-requests.fixture.json"
import { declaredHeaders, forwardedHeaders } from "../shared-files"
import { type AwsReadCall, type ReadableCall, readAwsCall } from "./index"

const declared = declaredHeaders(botocoreVersion, awsModels)

/** The headers the proxy process sends the gate: the forwarded set and the declared names and prefix. */
export const proxied = (headers: Readonly<Record<string, string>>): Record<string, string> =>
  Object.fromEntries(
    Object.entries(headers).filter(
      ([name]) => forwardedHeaders.includes(name) || declared.names.includes(name) || declared.prefixes.some((p) => name.startsWith(p)),
    ),
  )

export interface CallOptions {
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string | Uint8Array
  readonly truncated?: boolean
  readonly region?: string
}

export const call = (serviceModel: ServiceModelName, method: string, url: string, options: CallOptions = {}): ReadableCall => {
  const model = awsModels.find((m) => m.serviceModel === serviceModel)
  const body = options.body ?? ""
  return {
    method,
    url,
    headers: options.headers ?? {},
    body_b64: Base64Url.encode(typeof body === "string" ? utf8(body) : body),
    body_truncated: options.truncated ?? false,
    signing: { service: model?.signingName ?? serviceModel, region: options.region ?? "us-east-1", service_model: serviceModel },
  }
}

export interface Captured {
  readonly name: string
  readonly operation: string
  /** The `Unclassified` code the readers give it, for a capture they must refuse. */
  readonly refused?: string
  readonly service_model: string
  readonly method: string
  readonly url: string
  readonly headers: Readonly<Record<string, string>>
  readonly body_b64: string
}

export const capturedRequests: ReadonlyArray<Captured> = fixture.requests

const isServiceModel = (name: string): name is ServiceModelName => awsModels.some((m) => m.serviceModel === name)

/** The capture named `name` as the proxy would send it, with `change` applied. */
export const captured = (name: string, change: (c: ReadableCall) => ReadableCall = (c) => c): ReadableCall => {
  const c = capturedRequests.find((r) => r.name === name)
  if (c === undefined || !isServiceModel(c.service_model)) throw new Error(`no capture ${name}`)
  const region = /\.(us-[a-z]+-[0-9])\./.exec(c.url)?.[1] ?? "us-east-1"
  const model = awsModels.find((m) => m.serviceModel === c.service_model)
  return change({
    method: c.method,
    url: c.url,
    headers: proxied(c.headers),
    body_b64: c.body_b64,
    body_truncated: false,
    signing: { service: model?.signingName ?? c.service_model, region, service_model: c.service_model },
  })
}

export const bodyText = (c: ReadableCall): string =>
  decodeUtf8(Result.getOrElse(Base64Url.decode(c.body_b64), () => new Uint8Array())) ?? ""

export const withBody = (c: ReadableCall, body: string): ReadableCall => ({ ...c, body_b64: Base64Url.encode(utf8(body)) })

/** The read, or a thrown failure naming its code. */
export const readOk = (c: ReadableCall): AwsReadCall =>
  Result.match(readAwsCall(c), {
    onFailure: (u) => {
      throw new Error(`Unclassified ${u.code}: ${u.message}`)
    },
    onSuccess: (r) => r,
  })

/** The `Unclassified` code, or `ok:{Operation}`. */
export const outcome = (c: ReadableCall): string =>
  Result.match(readAwsCall(c), { onFailure: (u) => u.code, onSuccess: (r) => `ok:${r.operation.name}` })
