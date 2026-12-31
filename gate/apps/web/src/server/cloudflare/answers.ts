/**
 * Deny answers in Cloudflare's v4 error envelope (`docs/design/cloudflare.md`
 * §7.4), as the proxy process's `cloudflare.ErrorBody` writes them, so `cf`
 * and Wrangler print each `[code] message` and no client hint fires: the
 * codes are ones Cloudflare does not use. The proxy process accepts a deny of
 * the gate `cloudflare` only in that shape (`proxy/docs/formats.md` "Deny
 * shapes").
 *
 * - `errors` holds one entry: the deny message's first line, code `9403`;
 *   for a deny that names the pending approval this call opened or joined,
 *   code `9428` with `meta.approval`, and the line names the approval and
 *   the `scro wait` step, since Wrangler shows the error first.
 * - `messages` holds the message's other lines, each of the error's code and
 *   starting `scro: `.
 * - The flow's `409`, `429` and `5xx` answer `403`: Wrangler retries `5xx`,
 *   `429` and timeouts, and a retry would open a second approval.
 *
 * On an R2 S3 host the client is an S3 SDK, so the same lines go out in S3's
 * XML error (§7.8), as the AWS gate writes it.
 */
import { type DeniedRequest, type DenyReason, type DenyShape, revealInvisible, type Unclassified } from "@scro/core"
import { type CloudflareCallAction, cloudflareActionWhere, type CloudflareDecision, isR2S3Url } from "@scro/core/cloudflare"
import { templateDeny } from "../aws/answers"

/** The error code of every scro deny on `api.cloudflare.com` but an ask refusal. */
export const cloudflareDeniedCode = 9403
/** The error code of an ask refusal, whose error names the approval in `meta`. */
export const cloudflareApprovalPendingCode = 9428

/** The status the agent sees: 400 to 499 as the flow answers it, but 409, 429 and anything else become 403. */
export const cloudflareStatus = (status: number): number => (status >= 400 && status <= 499 && status !== 409 && status !== 429 ? status : 403)

/** The proxy process's bound on a message, in code points. */
export const maxMessageLength = 4096

const fallbackMessage = "scro: denied the request"

/**
 * One message as the envelope carries it: lone surrogates replaced, every
 * Unicode control character dropped, starting `scro: `, cut to
 * `maxMessageLength` code points.
 */
export const cloudflareMessage = (message: string): string => {
  const kept = message.toWellFormed().replace(/\p{Cc}/gu, "").trim()
  const prefixed = kept.startsWith("scro: ") ? kept : kept === "" ? fallbackMessage : `scro: ${kept}`
  return [...prefixed].slice(0, maxMessageLength).join("")
}

/**
 * Cloudflare's v4 error envelope, as Go's `encoding/json` writes
 * `ErrorBody` with HTML escaping off: key order as the struct, `meta` only
 * on an ask refusal's error, U+2028 and U+2029 escaped, no trailing newline.
 */
export const cloudflareErrorBody = (input: {
  readonly code: number
  readonly message: string
  readonly approval?: string
  readonly notes: ReadonlyArray<string>
}): string =>
  JSON.stringify({
    success: false,
    errors: [{ code: input.code, message: input.message, ...(input.approval === undefined ? {} : { meta: { approval: input.approval } }) }],
    messages: input.notes.map((message) => ({ code: input.code, message })),
    result: null,
  }).replace(/[\u2028\u2029]/g, (c) => (c === "\u2028" ? "\\u2028" : "\\u2029"))

/** An approval id as the proxy accepts it in `meta.approval`. */
const approvalId = /^apr_[A-Za-z0-9_-]{16}$/

/** The approval a pending deny's documentation URL names, `{origin}/approvals/{id}`; `undefined` for any other. */
const pendingApproval = (documentationUrl: string): string | undefined => {
  const id = documentationUrl.slice(documentationUrl.lastIndexOf("/") + 1)
  return approvalId.test(id) ? id : undefined
}

/** The gate module's `denyAnswer`. */
export const cloudflareDenyAnswer = (
  request: DeniedRequest,
  deny: DenyReason & { readonly documentationUrl: string; readonly origin: string; readonly pendingApproval: boolean },
): DenyShape => {
  const approval = deny.pendingApproval ? pendingApproval(deny.documentationUrl) : undefined
  const [first = "", ...rest] = deny.message.split("\n").filter((line) => line.trim() !== "")
  const message = approval === undefined ? first : `${first} (approval ${approval}); run scro approval wait ${approval}, then send the request again`
  if (isR2S3Url(request.url)) {
    return templateDeny({
      template: { protocol: "rest-xml" },
      requestId: request.requestId,
      status: cloudflareStatus(deny.status),
      message: [message, ...rest].join("\n"),
      pendingApproval: approval !== undefined,
    })
  }
  return {
    decision: "deny",
    status: cloudflareStatus(deny.status),
    content_type: "application/json",
    body: cloudflareErrorBody({
      code: approval === undefined ? cloudflareDeniedCode : cloudflareApprovalPendingCode,
      message: cloudflareMessage(message),
      ...(approval === undefined ? {} : { approval }),
      notes: rest.map(cloudflareMessage),
    }),
  }
}

/** One action, its operation and where it acts: `dns.record_delete (dns-records-…) on record/api.example.com (example.com)`. */
export const cloudflareActionText = (action: CloudflareCallAction): string => {
  const where = cloudflareActionWhere(action)
  if (action.operation !== undefined) return where
  const at = where.indexOf(" on ")
  return at < 0 ? `${where} (${action.operationId})` : `${where.slice(0, at)} (${action.operationId})${where.slice(at)}`
}

/** Why scro could not classify a Cloudflare call: the request line, then the reader's reason. */
export const cloudflareUnclassifiedMessage = (call: { readonly method: string; readonly url: string }, failure: Unclassified): string => {
  const url = URL.parse(call.url)
  return failure.code === "several-credentials"
    ? failure.message
    : `scro: denied ${call.method} ${revealInvisible(url === null ? call.url : `${url.host}${url.pathname}`)}: ${failure.message}`
}

/** Why the Cloudflare policy denied a call, for the deny message. */
export const cloudflarePolicyDenyMessage = (decision: CloudflareDecision): string => {
  const denied = decision.actions.find((d) => d.mode === "deny")
  if (denied === undefined) return "scro: denied the Cloudflare call: no action found in it"
  const what = cloudflareActionText(denied.action)
  switch (denied.because._tag) {
    case "Locked":
      // A delete whose Worker settings scro could not read counts as destroying its Durable Objects.
      return denied.action.lookupFailed === undefined
        ? `scro: denied ${what}: the action is locked and no policy can allow it`
        : `scro: denied ${what}: scro could not tell whether it destroys a Durable Object, so it counts as one, and the action is locked and no policy can allow it\n${denied.action.lookupFailed}`
    case "Unresolved":
      return `scro: denied ${what}: scro could not tell its ${denied.because.keys.join(", ")}`
    case "Indeterminate":
      return `scro: denied ${what}: rule ${denied.because.rule + 1} of the Cloudflare policy conditions on its ${denied.because.key}, and the request names none`
    case "NoRule":
    case "Rules":
      return `scro: denied ${what}: the policy denies it`
  }
}
