/**
 * Deny answers in the error template of the call's AWS protocol
 * (`gate/docs/design/aws-gate.md` §5), so botocore raises a `ClientError`
 * with the code and message and never retries it. The proxy process accepts
 * them byte for byte (`proxy/docs/formats.md` "Deny shapes", `internal/gate`
 * `checkAWSDeny`); `answers.test.ts` runs its vectors,
 * `proxy/docs/testdata/aws_denies.json`. The message's first line names the
 * action and target, the next lines say what to do.
 */
import { type DeniedRequest, type DenyReason, type DenyShape, revealInvisible, type Unclassified } from "@scro/core"
import { acceptedAwsProtocol, type AwsCallAction, type AwsDecision, type AwsLookedUp, awsModels, awsTargetKinds } from "@scro/core/aws"

/** What one protocol's error template needs of the service model. */
export type ErrorTemplate =
  | { readonly protocol: "query"; readonly xmlNamespace: string }
  | { readonly protocol: "ec2" }
  | { readonly protocol: "json"; readonly jsonVersion: string }
  | { readonly protocol: "rest-json" }
  | { readonly protocol: "rest-xml" }

/** The error template of a service model, as the sigv4 host table's `service_model` names it; `undefined` for any other. */
export const errorTemplateOf = (serviceModel: string): ErrorTemplate | undefined => {
  const model = awsModels.find((m) => m.serviceModel === serviceModel)
  const protocol = model === undefined ? undefined : acceptedAwsProtocol(model.protocols)
  if (model === undefined || protocol === undefined) return undefined
  switch (protocol) {
    case "query":
      return model.xmlNamespace === undefined ? undefined : { protocol: "query", xmlNamespace: model.xmlNamespace }
    case "ec2":
      return { protocol: "ec2" }
    case "json":
      return model.jsonVersion === undefined ? undefined : { protocol: "json", jsonVersion: model.jsonVersion }
    case "rest-json":
      return { protocol: "rest-json" }
    case "rest-xml":
      return { protocol: "rest-xml" }
    default:
      return undefined
  }
}

/** The ask refusal's code, the same on every protocol. */
export const approvalPendingCode = "ScroApprovalPending"

/** A deny's code: the XML protocols' and the JSON protocols' own. */
const denyCode = (template: ErrorTemplate): string =>
  template.protocol === "query" || template.protocol === "ec2" || template.protocol === "rest-xml"
    ? "AccessDenied"
    : "AccessDeniedException"

/**
 * The status the agent sees: 400 to 499 as the flow answers it, but 429 and
 * anything else become 403, since botocore retries 429 and the 5xx statuses.
 */
export const awsStatus = (status: number): number => (status >= 400 && status <= 499 && status !== 429 ? status : 403)

/** The proxy process's bound on a message, in code points. */
export const maxMessageLength = 4096

const fallbackMessage = "scro: denied the request"

/**
 * The message as the template carries it: lone surrogates replaced, every
 * Unicode control character but LF dropped, cut to `maxMessageLength` code
 * points, and never empty.
 */
export const awsMessage = (message: string): string => {
  const kept = [...message.toWellFormed().replace(/[^\P{Cc}\n]/gu, "")].slice(0, maxMessageLength).join("")
  return kept === "" ? fallbackMessage : kept
}

/** XML text with exactly `&`, `<` and `>` escaped; quotes stay raw. */
const xmlText = (text: string): string =>
  text.replace(/[&<>]/g, (c) => (c === "&" ? "&amp;" : c === "<" ? "&lt;" : "&gt;"))

/** The deny for a call on `template`'s protocol: the ask refusal when `pendingApproval`, else a deny. */
export const templateDeny = (input: {
  readonly template: ErrorTemplate
  readonly requestId: string
  readonly status: number
  readonly message: string
  readonly pendingApproval: boolean
}): DenyShape => {
  const { template, requestId } = input
  const code = input.pendingApproval ? approvalPendingCode : denyCode(template)
  const message = awsMessage(input.message)
  const status = awsStatus(input.status)
  switch (template.protocol) {
    case "query":
      return {
        decision: "deny",
        status,
        content_type: "text/xml",
        body: `<ErrorResponse xmlns="${template.xmlNamespace}"><Error><Type>Sender</Type><Code>${code}</Code><Message>${xmlText(message)}</Message></Error><RequestId>${requestId}</RequestId></ErrorResponse>`,
      }
    case "ec2":
      return {
        decision: "deny",
        status,
        content_type: "text/xml",
        body: `<Response><Errors><Error><Code>${code}</Code><Message>${xmlText(message)}</Message></Error></Errors><RequestID>${requestId}</RequestID></Response>`,
      }
    case "rest-xml":
      return {
        decision: "deny",
        status,
        content_type: "application/xml",
        body: `<Error><Code>${code}</Code><Message>${xmlText(message)}</Message><RequestId>${requestId}</RequestId></Error>`,
      }
    case "json":
      return {
        decision: "deny",
        status,
        content_type: `application/x-amz-json-${template.jsonVersion}`,
        body: JSON.stringify({ __type: code, message }),
      }
    case "rest-json":
      return { decision: "deny", status, content_type: "application/json", body: JSON.stringify({ __type: code, message }) }
  }
}

/**
 * The AWS gate module's `denyAnswer`. A call whose `signing` names no known
 * service model gets a plain-text deny, which the proxy process answers with
 * a 503 when the call is on the sigv4 host table: fail closed.
 */
export const denyAnswer = (
  request: DeniedRequest,
  deny: DenyReason & { readonly pendingApproval: boolean },
): DenyShape => {
  const template = request.signing === null ? undefined : errorTemplateOf(request.signing.service_model)
  if (template === undefined) {
    return { decision: "deny", status: 403, content_type: "text/plain; charset=utf-8", body: `${awsMessage(deny.message)}\n` }
  }
  const { status, message, pendingApproval } = deny
  return templateDeny({ template, requestId: request.requestId, status, message, pendingApproval })
}

/** One action with its operation and targets: `iam.policy_revoke (iam:DetachRolePolicy) on role ci, policy arn:…`. */
export const awsActionText = (action: AwsCallAction): string => {
  const targets = awsTargetKinds.flatMap((kind) => {
    const target = action.targets[kind]
    return target === undefined ? [] : [`${kind} ${revealInvisible(target.name)}`]
  })
  const what = `${action.action} (${action.call.serviceModel}:${action.call.operation})`
  return targets.length === 0 ? what : `${what} on ${targets.join(", ")}`
}

/** Why scro could not classify an AWS call: the request line, then the readers' or the classifier's reason. */
export const awsUnclassifiedMessage = (call: { readonly method: string; readonly url: string }, failure: Unclassified): string => {
  const url = URL.parse(call.url)
  return `scro: denied ${call.method} ${revealInvisible(url === null ? call.url : `${url.host}${url.pathname}`)}: ${failure.message}`
}

/**
 * The deny for a revoke the lookups made `iam.policy_grant` (§8, C75): the
 * removed document holds more than `Allow` statements, or scro could not
 * read it, so removing it may grant more permissions.
 */
const revokeLocked = (what: string, lookup: AwsLookedUp): string =>
  lookup._tag === "Found"
    ? `scro: denied ${what}: the policy document it removes holds a Deny or a statement scro cannot read as Allow only, so removing it can grant more permissions, and the action is locked and no policy can allow it\nHand the step to the person.`
    : `scro: denied ${what}: scro could not read the policy document it removes, so it counts the request as granting more permissions, and the action is locked and no policy can allow it\n${lookup.message}`

/** Why the AWS policy denied a call, for the deny message. */
export const awsPolicyDenyMessage = (decision: AwsDecision): string => {
  const denied = decision.actions.find((d) => d.mode === "deny")
  if (denied === undefined) return "scro: denied the AWS call: no action found in it"
  const what = awsActionText(denied.action)
  switch (denied.because._tag) {
    case "Locked":
      return denied.action.lookup === undefined
        ? `scro: denied ${what}: the action is locked and no policy can allow it`
        : revokeLocked(what, denied.action.lookup)
    case "Unresolved":
      return `scro: denied ${what}: scro could not tell its ${denied.because.keys.join(", ")}`
    case "Indeterminate":
      return `scro: denied ${what}: rule ${denied.because.rule + 1} of the AWS policy conditions on its ${denied.because.key}, and the request names none`
    case "NoRule":
    case "Rules":
      return `scro: denied ${what}: the policy denies it`
  }
}
