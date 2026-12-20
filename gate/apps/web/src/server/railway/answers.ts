/**
 * Deny answers in the shapes the Railway CLI prints
 * (`docs/design/railway.md` §7.2), as the proxy process's `railway.ErrorBody`
 * and `railway.UpErrorBody` write them. The proxy process accepts a deny of
 * the gate `railway` only in those shapes (`proxy/internal/gate/railwaydeny.go`
 * `checkRailwayDeny`); `answers.test.ts` rebuilds its vectors,
 * `proxy/docs/testdata/railway_denies.json`, byte for byte.
 *
 * - **GraphQL route:** GraphQL's error envelope, one error. The CLI prints
 *   `errors[0].message` only, so the message holds every line and, for an
 *   ask refusal, the approval, the `scro wait` step and the approval's URL;
 *   `extensions.code` is `SCRO_APPROVAL_PENDING` with the approval for an
 *   ask refusal, `SCRO_DENIED` for every other deny. The flow's `409`,
 *   `429` and `5xx` answer `403`: the CLI reads a `429` as Railway's rate
 *   limit.
 * - **The upload route:** `400` with `{"message"}`, the one refusal there
 *   whose message the CLI prints; an ask refusal names the approval and
 *   `scro wait`.
 * - **Never a phrase the CLI misreads:** `not authorized` turns into a login
 *   prompt and `project token not found` into a bad `RAILWAY_TOKEN`, in any
 *   case. A name from Railway can hold either, so the message breaks each
 *   with a no-break space (R§18).
 */
import { type DeniedRequest, type DenyReason, type DenyShape, revealInvisible, type Unclassified } from "@scro/core"
import { type RailwayCallAction, railwayActionWhere, type RailwayDecision } from "@scro/core/railway"

/** The `extensions.code` of every scro deny on Railway's GraphQL route but an ask refusal. */
export const railwayDeniedCode = "SCRO_DENIED"
/** The `extensions.code` of an ask refusal, whose extensions name the approval. */
export const railwayApprovalPendingCode = "SCRO_APPROVAL_PENDING"

/** The status the agent sees on the GraphQL route: 400 to 499 as the flow answers it, but 409, 429 and anything else become 403. */
export const railwayStatus = (status: number): number => (status >= 400 && status <= 499 && status !== 409 && status !== 429 ? status : 403)

/** The proxy process's bound on a message, in code points. */
export const maxMessageLength = 4096

const fallbackMessage = "scro: denied the request"

/** What the Railway CLI looks for, lowercased, in an error's message (`proxy/internal/railway` `Phrases`). */
const phrases = ["not authorized", "project token not found"]

/**
 * One code point as Go's `strings.ToLower` maps it, where that is one code
 * point: the CLI lowercases with Unicode's full mapping, which takes fewer
 * code points to ASCII letters, so matching Go's covers both.
 */
const lower = (c: string): string => {
  if (c === "\u0130") return "i"
  if (c === "\u212a") return "k"
  const l = c.toLowerCase()
  return [...l].length === 1 ? l : c
}

/** `message` with the space of each phrase the CLI misreads replaced by a no-break space, until none is left. */
export const breakPhrases = (message: string): string => {
  const chars = [...message]
  for (;;) {
    const folded = chars.map(lower).join("")
    const hits = phrases.flatMap((p) => {
      const at = folded.indexOf(p)
      return at < 0 ? [] : [{ at, phrase: p }]
    })
    const [hit] = hits
    if (hit === undefined) return chars.join("")
    // `folded` keeps one code unit per code point of the phrase's ASCII, so its index maps back by code points.
    const before = Array.from(folded.slice(0, hit.at)).length
    const space = before + hit.phrase.indexOf(" ")
    chars[space] = "\u00a0"
  }
}

/**
 * The message as a body carries it: lone surrogates replaced, every Unicode
 * control character but LF dropped, starting `scro: `, no phrase the CLI
 * misreads, cut to `maxMessageLength` code points.
 */
export const railwayMessage = (message: string): string => {
  const kept = message.toWellFormed().replace(/[^\P{Cc}\n]/gu, "").trim()
  const prefixed = kept.startsWith("scro: ") ? kept : kept === "" ? fallbackMessage : `scro: ${kept}`
  return [...breakPhrases(prefixed)].slice(0, maxMessageLength).join("")
}

const goEscapes = (json: string): string => json.replace(/[\u2028\u2029]/g, (c) => (c === "\u2028" ? "\\u2028" : "\\u2029"))

/**
 * GraphQL's error envelope, as Go's `encoding/json` writes `railway.ErrorBody`
 * with HTML escaping off: `data` null, one error of `message` and
 * `extensions`, `approval` only on an ask refusal, U+2028 and U+2029
 * escaped, no trailing newline.
 */
export const railwayErrorBody = (input: { readonly code: string; readonly message: string; readonly approval?: string }): string =>
  goEscapes(
    JSON.stringify({
      data: null,
      errors: [{ message: input.message, extensions: { code: input.code, ...(input.approval === undefined ? {} : { approval: input.approval }) } }],
    }),
  )

/** The upload route's refusal, `{"message"}`, as `railway.UpErrorBody` writes it. */
export const railwayUpErrorBody = (message: string): string => goEscapes(JSON.stringify({ message }))

/** Whether the request is `railway up`'s upload, `POST /project/{id}/environment/{id}/up` (`railway.UpRoute`). */
export const railwayUpRoute = (method: string, url: string): boolean => {
  const path = URL.parse(url)?.pathname
  return method === "POST" && path !== undefined && /^\/project\/[^/]+\/environment\/[^/]+\/up$/.test(path)
}

/** An approval id as the proxy accepts it in `extensions.approval`. */
const approvalId = /^apr_[A-Za-z0-9_-]{16}$/

/** The approval a pending deny's documentation URL names, `{origin}/approvals/{id}`; `undefined` for any other. */
const pendingApproval = (documentationUrl: string): string | undefined => {
  const id = documentationUrl.slice(documentationUrl.lastIndexOf("/") + 1)
  return approvalId.test(id) ? id : undefined
}

/** The gate module's `denyAnswer`. */
export const railwayDenyAnswer = (
  request: DeniedRequest,
  deny: DenyReason & { readonly documentationUrl: string; readonly origin: string; readonly pendingApproval: boolean },
): DenyShape => {
  const approval = deny.pendingApproval ? pendingApproval(deny.documentationUrl) : undefined
  const up = railwayUpRoute(request.method, request.url)
  const [first = "", ...rest] = deny.message.split("\n").filter((line) => line.trim() !== "")
  // The flow's "Approve it at …" line says what this one does: the message names the approval, the next step and the URL.
  const notes = approval === undefined ? rest : rest.filter((line) => !line.startsWith("Approve it at "))
  const head =
    approval === undefined
      ? first
      : up
        ? `${first} (approval ${approval}); run scro approval wait ${approval}, then run railway up again`
        : `${first} (approval ${approval}); run scro approval wait ${approval}, then send the request again. Approve at ${deny.documentationUrl}`
  const message = railwayMessage([head, ...notes].join("\n"))
  return up
    ? { decision: "deny", status: 400, content_type: "application/json", body: railwayUpErrorBody(message) }
    : {
        decision: "deny",
        status: railwayStatus(deny.status),
        content_type: "application/json",
        body: railwayErrorBody({ code: approval === undefined ? railwayDeniedCode : railwayApprovalPendingCode, message, ...(approval === undefined ? {} : { approval }) }),
      }
}

/** One action, its field and where it acts: `service.deploy (up) on "api" ("production") in "shop"`. */
export const railwayActionText = (action: RailwayCallAction): string => {
  const where = railwayActionWhere(action)
  const at = where.indexOf(" ")
  return at < 0 ? `${where} (${action.field})` : `${where.slice(0, at)} (${action.field})${where.slice(at)}`
}

/** Why scro could not classify a Railway call: the request line, then the reader's reason; a refusal that names its action stands alone. */
export const railwayUnclassifiedMessage = (call: { readonly method: string; readonly url: string }, failure: Unclassified): string => {
  if (failure.message.startsWith("scro: ")) return failure.message
  const url = URL.parse(call.url)
  return `scro: denied ${call.method} ${revealInvisible(url === null ? call.url : `${url.host}${url.pathname}`)}: ${failure.message}`
}

/** Why the Railway policy denied a call, for the deny message. */
export const railwayPolicyDenyMessage = (decision: RailwayDecision): string => {
  const denied = decision.actions.find((d) => d.mode === "deny")
  if (denied === undefined) return "scro: denied the Railway call: no action found in it"
  const what = railwayActionText(denied.action)
  const failed = denied.action.lookupFailed === undefined ? "" : `\n${denied.action.lookupFailed}`
  switch (denied.because._tag) {
    case "Locked":
      return `scro: denied ${what}: the action is locked and no policy can allow it${failed}`
    case "Unresolved":
      return `scro: denied ${what}: scro could not tell its ${denied.because.keys.join(", ")}${failed}`
    case "Indeterminate":
      return `scro: denied ${what}: rule ${denied.because.rule + 1} of the Railway policy conditions on its ${denied.because.key}, and the request names none`
    case "NoRule":
    case "Rules":
      return `scro: denied ${what}: the policy denies it`
  }
}
