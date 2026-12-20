/**
 * Deny answers in Google's error shape (`docs/design/google-cloud.md` §3
 * item 7), as `proxy/internal/gcp/check.go` `ErrorBody` writes them, so
 * google-genai, google-auth and gcloud raise a 4xx with the message and
 * never retry it. The proxy process accepts them only in that shape
 * (`proxy/internal/gate/gcpdeny.go` `checkGoogleDeny`); `answers.test.ts`
 * rebuilds its vectors, `proxy/docs/testdata/gcp_denies.json`, byte for byte.
 *
 * The reason is `SCRO_APPROVAL_PENDING` for a deny that names the pending
 * approval this call opened or joined, with `metadata.approval`;
 * `SCRO_LOCKED` for a locked action; `SCRO_DENIED` for every other deny.
 * gcloud prints only the message, so an ask's names the approval and the
 * next step.
 */
import { type DeniedRequest, type DenyReason, type DenyShape, revealInvisible, type Unclassified } from "@scro/core"
import { type GcpAction, gcpActionWhere, type GcpDecision } from "@scro/core/gcp"

export type GoogleReason = "SCRO_DENIED" | "SCRO_LOCKED" | "SCRO_APPROVAL_PENDING"

/** The google.rpc code name of an HTTP status, as `check.go` `StatusName` gives it. */
export const googleStatusName = (code: number): string => {
  switch (code) {
    case 400:
      return "INVALID_ARGUMENT"
    case 401:
      return "UNAUTHENTICATED"
    case 403:
      return "PERMISSION_DENIED"
    case 404:
      return "NOT_FOUND"
    case 413:
      return "OUT_OF_RANGE"
    case 429:
      return "RESOURCE_EXHAUSTED"
    case 503:
      return "UNAVAILABLE"
    case 504:
      return "DEADLINE_EXCEEDED"
  }
  return code >= 500 ? "INTERNAL" : "FAILED_PRECONDITION"
}

/**
 * The status the agent sees: 400 to 499 as the flow answers it, but 409, 429
 * and anything else become 403. Google's clients retry 429 and the 5xx
 * statuses, and some 409 (ABORTED), which would send the request again
 * before the person decides.
 */
export const gcpStatus = (status: number): number => (status >= 400 && status <= 499 && status !== 409 && status !== 429 ? status : 403)

/** The proxy process's bound on a message, in code points. */
export const maxMessageLength = 4096

const fallbackMessage = "scro: denied the request"

/**
 * The message as the body carries it: lone surrogates replaced, every
 * Unicode control character but LF dropped, starting `scro: `, cut to
 * `maxMessageLength` code points.
 */
export const gcpMessage = (message: string): string => {
  const kept = message.toWellFormed().replace(/[^\P{Cc}\n]/gu, "")
  const prefixed = kept.startsWith("scro: ") ? kept : kept === "" ? fallbackMessage : `scro: ${kept}`
  return [...prefixed].slice(0, maxMessageLength).join("")
}

/** An approval id as the proxy accepts it in `metadata.approval`. */
const approvalId = /^apr_[A-Za-z0-9_-]{16}$/

/**
 * Google's error body, as Go's `encoding/json` writes `ErrorBody` with HTML
 * escaping off: key order as the struct, `metadata` only when given, U+2028
 * and U+2029 escaped, no trailing newline.
 */
export const googleErrorBody = (input: {
  readonly code: number
  readonly reason: GoogleReason
  readonly message: string
  readonly approval?: string
}): string =>
  JSON.stringify({
    error: {
      code: input.code,
      message: input.message,
      status: googleStatusName(input.code),
      details: [
        {
          "@type": "type.googleapis.com/google.rpc.ErrorInfo",
          reason: input.reason,
          domain: "scro.dev",
          ...(input.approval === undefined ? {} : { metadata: { approval: input.approval } }),
        },
      ],
    },
  }).replace(/[\u2028\u2029]/g, (c) => (c === "\u2028" ? "\\u2028" : "\\u2029"))

/** The text a locked action's deny holds, which `gcpDenyAnswer` answers as `SCRO_LOCKED`. */
export const lockedText = ": the action is locked and no policy can allow it"

/** The approval a pending deny's documentation URL names, `{origin}/approvals/{id}`; `undefined` for any other. */
const pendingApproval = (documentationUrl: string): string | undefined => {
  const id = documentationUrl.slice(documentationUrl.lastIndexOf("/") + 1)
  return approvalId.test(id) ? id : undefined
}

/** The gate module's `denyAnswer`. */
export const gcpDenyAnswer = (
  _request: DeniedRequest,
  deny: DenyReason & { readonly documentationUrl: string; readonly origin: string; readonly pendingApproval: boolean },
): DenyShape => {
  const approval = deny.pendingApproval ? pendingApproval(deny.documentationUrl) : undefined
  const code = gcpStatus(deny.status)
  const next = approval === undefined ? "" : `\nRun scro approval wait ${approval}, then send the same request again.`
  const message = gcpMessage(`${deny.message}${next}`)
  const reason: GoogleReason = approval !== undefined ? "SCRO_APPROVAL_PENDING" : message.includes(lockedText) ? "SCRO_LOCKED" : "SCRO_DENIED"
  return {
    decision: "deny",
    status: code,
    content_type: "application/json",
    body: googleErrorBody({ code, reason, message, ...(approval === undefined ? {} : { approval }) }),
  }
}

/** One action, its method and where it acts: `object.read (storage.objects.get) on gs://bkt/a`; `write.other` names its method already. */
export const gcpActionText = (action: GcpAction): string => {
  const where = gcpActionWhere(action)
  if (action.operation !== undefined) return where
  const space = where.indexOf(" on ")
  return space < 0 ? `${where} (${action.method})` : `${where.slice(0, space)} (${action.method})${where.slice(space)}`
}

/** Why scro could not classify a Google Cloud call: the request line, then the reader's reason. */
export const gcpUnclassifiedMessage = (call: { readonly method: string; readonly url: string }, failure: Unclassified): string => {
  const url = URL.parse(call.url)
  return `scro: denied ${call.method} ${revealInvisible(url === null ? call.url : `${url.host}${url.pathname}`)}: ${failure.message}`
}

/** Why the Google Cloud policy denied a call, for the deny message. */
export const gcpPolicyDenyMessage = (decision: GcpDecision): string => {
  const denied = decision.actions.find((d) => d.mode === "deny")
  if (denied === undefined) return "scro: denied the Google Cloud call: no action found in it"
  const what = gcpActionText(denied.action)
  switch (denied.because._tag) {
    case "Locked":
      return `scro: denied ${what}${lockedText}`
    case "Unresolved":
      return `scro: denied ${what}: scro could not tell its ${denied.because.keys.join(", ")}`
    case "Indeterminate":
      return `scro: denied ${what}: rule ${denied.because.rule + 1} of the Google Cloud policy conditions on its ${denied.because.key}, and the request names none`
    case "NoRule":
    case "Rules":
      return `scro: denied ${what}: the policy denies it`
  }
}
