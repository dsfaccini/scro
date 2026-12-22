/**
 * Deny answers in Azure Resource Manager's error shape, as
 * `proxy/internal/azure` `ErrorBody` writes them. The status is always 403,
 * which the Azure SDKs never retry. The proxy process accepts them only in
 * that shape (`proxy/internal/gate/azuredeny.go`); `answers.test.ts`
 * rebuilds its vectors, `proxy/docs/testdata/azure_denies.json`, byte for byte.
 *
 * `az` prints the code and the message only, so an ask's message names the
 * approval and the next step.
 */
import { type DeniedRequest, type DenyReason, type DenyShape, revealInvisible, type Unclassified } from "@scro/core"
import { type AzureAction, azureActionWhere, type AzureDecision } from "@scro/core/azure"

export type AzureErrorCode = "ScroDenied" | "ScroLocked" | "ScroApprovalPending"

/** The proxy process's bound on a message, in code points. */
export const maxMessageLength = 4096

const fallbackMessage = "scro: denied the request"

/**
 * The message as the body carries it: lone surrogates replaced, every
 * Unicode control character but LF dropped, starting `scro: `, cut to
 * `maxMessageLength` code points.
 */
export const azureMessage = (message: string): string => {
  const kept = message.toWellFormed().replace(/[^\P{Cc}\n]/gu, "")
  const prefixed = kept.startsWith("scro: ") ? kept : kept === "" ? fallbackMessage : `scro: ${kept}`
  return [...prefixed].slice(0, maxMessageLength).join("")
}

/**
 * Azure's error body, as Go's `encoding/json` writes it with HTML escaping
 * off: U+2028 and U+2029 escaped, no trailing newline.
 */
export const azureErrorBody = (code: AzureErrorCode, message: string): string =>
  JSON.stringify({ error: { code, message } }).replace(/[\u2028\u2029]/g, (c) => (c === "\u2028" ? "\\u2028" : "\\u2029"))

/** The text a locked action's deny holds, which `azureDenyAnswer` answers as `ScroLocked`. */
export const lockedText = ": the action is locked and no policy can allow it"

const approvalId = /^apr_[A-Za-z0-9_-]{16}$/

/** The gate module's `denyAnswer`. */
export const azureDenyAnswer = (
  _request: DeniedRequest,
  deny: DenyReason & { readonly documentationUrl: string; readonly origin: string; readonly pendingApproval: boolean },
): DenyShape => {
  const id = deny.documentationUrl.slice(deny.documentationUrl.lastIndexOf("/") + 1)
  const pending = deny.pendingApproval && approvalId.test(id)
  const message = azureMessage(pending ? `${deny.message}\nRun scro approval wait ${id}, then send the same request again.` : deny.message)
  const code: AzureErrorCode = pending ? "ScroApprovalPending" : message.includes(lockedText) ? "ScroLocked" : "ScroDenied"
  return { decision: "deny", status: 403, content_type: "application/json", body: azureErrorBody(code, message) }
}

/** One action, its operation and where it acts; `write.other` names its operation already. */
export const azureActionText = (action: AzureAction): string => {
  const where = azureActionWhere(action)
  if (action.operation !== undefined) return where
  const space = where.indexOf(" on ")
  const operation = revealInvisible(action.rbacOperation)
  return space < 0 ? `${where} (${operation})` : `${where.slice(0, space)} (${operation})${where.slice(space)}`
}

/** Why scro could not classify an Azure call: the request line, then the reader's reason. */
export const azureUnclassifiedMessage = (call: { readonly method: string; readonly url: string }, failure: Unclassified): string => {
  const url = URL.parse(call.url)
  return `scro: denied ${call.method} ${revealInvisible(url === null ? call.url : `${url.host}${url.pathname}`)}: ${failure.message}`
}

const kindNames = { subscription: "subscription", resourceGroup: "resource group", vault: "vault", role: "role", principal: "principal" } as const

const askForPolicy = "\nAsk the person whether to change the Azure policy."

/** Why the Azure policy denied a call, and the next step, for the deny message. */
export const azurePolicyDenyMessage = (decision: AzureDecision): string => {
  const denied = decision.actions.find((d) => d.mode === "deny")
  if (denied === undefined) return "scro: denied the Azure call: no action found in it"
  const { action, because } = denied
  const what = azureActionText(action)
  switch (because._tag) {
    case "Locked":
      return `scro: denied ${what}${lockedText}${action.refusal === undefined ? "" : `: ${action.refusal}`}`
    case "Unresolved":
      return `scro: denied ${what}: ${action.refusal ?? `scro could not tell its ${because.keys.map((k) => kindNames[k]).join(", ")}`}`
    case "Indeterminate":
    case "NoRule":
    case "Rules":
      return action.refusal === undefined ? `scro: denied ${what}: the policy denies it${askForPolicy}` : `scro: denied ${what}: the policy denies it: ${action.refusal}`
  }
}
