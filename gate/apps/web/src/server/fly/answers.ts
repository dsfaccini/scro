/**
 * Deny answers in the shape flyctl prints on each Fly.io route
 * (`docs/design/fly.md` §5.3), byte for byte as the proxy process's
 * `fly.GraphQLErrorBody`, `fly.RESTErrorBody` and `fly.RegistryErrorBody`
 * write them; the proxy process accepts a deny of the gate `fly` only in
 * those shapes (`proxy/docs/formats.md` "Deny shapes", Fly).
 *
 * - GraphQL (`POST https://api.fly.io/graphql`): status `200`, the one status
 *   whose body flyctl's GraphQL client reads; `data` null and one error with
 *   the message and `extensions.code` `SCRO_DENIED`, or
 *   `SCRO_APPROVAL_PENDING` and the approval.
 * - The Machines API and `api.fly.io`'s REST routes: `403`, flaps'
 *   `{"error", "status"}`, `scro_denied` or `scro_approval_pending` with the
 *   approval beside.
 * - `registry.fly.io`: `403`, the registry API's `{"errors": [{"code":
 *   "DENIED", "message"}]}`, with `detail.approval` on an ask refusal.
 *
 * The message is the deny's lines joined with LF, starting `scro: `, with
 * no other control character, cut to 4,096 code points. An ask refusal's
 * first line names the approval and the `scro wait` step. flyctl retries
 * `502` and `503`, which no answer uses.
 */
import { type DeniedRequest, type DenyReason, type DenyShape, revealInvisible, type Unclassified } from "@scro/core"
import { type FlyCallAction, flyActionWhere, type FlyDecision } from "@scro/core/fly"

/** The proxy process's bound on a message, in code points. */
export const maxMessageLength = 4096

const fallbackMessage = "scro: denied the request"

/** One message as the shapes carry it: lone surrogates replaced, every control character but LF dropped, starting `scro: `, cut. */
export const flyMessage = (message: string): string => {
  const kept = message
    .toWellFormed()
    .replace(/\p{Cc}/gu, (c) => (c === "\n" ? c : ""))
    .trim()
  const prefixed = kept.startsWith("scro: ") ? kept : kept === "" ? fallbackMessage : `scro: ${kept}`
  return [...prefixed].slice(0, maxMessageLength).join("")
}

/** JSON as Go's `encoding/json` writes it with HTML escaping off: U+2028 and U+2029 escaped. */
const goJson = (value: object): string => JSON.stringify(value).replace(/[\u2028\u2029]/g, (c) => (c === "\u2028" ? "\\u2028" : "\\u2029"))

export const flyGraphqlErrorBody = (message: string, approval?: string): string =>
  goJson({
    data: null,
    errors: [{ message, extensions: approval === undefined ? { code: "SCRO_DENIED" } : { code: "SCRO_APPROVAL_PENDING", approval } }],
  })

export const flyRestErrorBody = (message: string, approval?: string): string =>
  goJson(approval === undefined ? { error: message, status: "scro_denied" } : { error: message, status: "scro_approval_pending", approval })

export const flyRegistryErrorBody = (message: string, approval?: string): string =>
  goJson({ errors: [{ code: "DENIED", message, ...(approval === undefined ? {} : { detail: { approval } }) }] })

/** Which shape a route takes, as the proxy's `fly.SurfaceOf` picks it. */
export const flySurface = (url: string): "graphql" | "rest" | "registry" => {
  const u = URL.parse(url)
  if (u === null) return "rest"
  if (u.hostname === "registry.fly.io") return "registry"
  return u.hostname === "api.fly.io" && u.pathname.replace(/\/$/, "") === "/graphql" ? "graphql" : "rest"
}

/** An approval id as the proxy accepts it. */
const approvalId = /^apr_[A-Za-z0-9_-]{16}$/

/** The approval a pending deny's documentation URL names, `{origin}/approvals/{id}`; `undefined` for any other. */
const pendingApproval = (documentationUrl: string): string | undefined => {
  const id = documentationUrl.slice(documentationUrl.lastIndexOf("/") + 1)
  return approvalId.test(id) ? id : undefined
}

/** The gate module's `denyAnswer`. */
export const flyDenyAnswer = (
  request: DeniedRequest,
  deny: DenyReason & { readonly documentationUrl: string; readonly origin: string; readonly pendingApproval: boolean },
): DenyShape => {
  const approval = deny.pendingApproval ? pendingApproval(deny.documentationUrl) : undefined
  const [first = "", ...rest] = deny.message.split("\n").filter((line) => line.trim() !== "")
  const head = approval === undefined ? first : `${first} (approval ${approval}); run scro approval wait ${approval}, then send the request again`
  const message = flyMessage([head, ...rest].join("\n"))
  const surface = flySurface(request.url)
  return surface === "graphql"
    ? { decision: "deny", status: 200, content_type: "application/json", body: flyGraphqlErrorBody(message, approval) }
    : {
        decision: "deny",
        status: 403,
        content_type: "application/json",
        body: surface === "registry" ? flyRegistryErrorBody(message, approval) : flyRestErrorBody(message, approval),
      }
}

/** One action, its operation and where it acts: `machine.write (Machines_update) on machine/e784… (you-proxy)`. */
export const flyActionText = (action: FlyCallAction): string => {
  const where = flyActionWhere(action)
  if (action.operation !== undefined) return where
  const at = where.indexOf(" on ")
  return at < 0 ? `${where} (${action.operationId})` : `${where.slice(0, at)} (${action.operationId})${where.slice(at)}`
}

/** What scro tells the agent instead of a remote build (§7). */
const remoteBuildHelp =
  "scro: remote builders push with the token the agent holds, which is scro's placeholder\nBuild with fly deploy --local-only through a Docker daemon that uses scro, or with --buildkit-addr, or deploy a built image with --image"

/** What scro tells the agent instead of opening 6PN (§2.3). */
const wireguardHelp = "scro: WireGuard peers and SSH certificates work without scro, so scro never mints them\nRun a command on a Machine with fly machine exec, and read logs with fly logs"

/** Why scro could not classify a Fly call: the request line, then the reader's reason. */
export const flyUnclassifiedMessage = (call: { readonly method: string; readonly url: string }, failure: Unclassified): string => {
  const url = URL.parse(call.url)
  return failure.code === "several-credentials"
    ? failure.message
    : `scro: denied ${call.method} ${revealInvisible(url === null ? call.url : `${url.host}${url.pathname}`)}: ${failure.message}`
}

/** Why an app delete is locked: the volume the app holds and the ways past it, or the lookup that failed. */
const appDeleteDenyMessage = (what: string, action: FlyCallAction): string =>
  action.holdsVolume === true
    ? [
        `scro: denied ${what}: the app still holds a volume, and deleting the app destroys its volumes and their snapshots, which no policy can allow`,
        "Delete the app's volumes first with fly volumes destroy, which asks when a volume's snapshots are on, then send the request again. Fly.io keeps a deleted volume for 24 hours, or a week when it moved the volume to another host, and it counts until then.",
        `Or ask the person to delete the app in the Fly.io dashboard: https://fly.io/apps/${action.app ?? ""}/settings`,
      ].join("\n")
    : `scro: denied ${what}: scro could not read the app and its volumes, so it counts as destroying a volume, and the action is locked and no policy can allow it\n${action.lookupFailed ?? ""}`

/** Why the Fly policy denied a call, for the deny message. */
export const flyPolicyDenyMessage = (decision: FlyDecision): string => {
  const denied = decision.actions.find((d) => d.mode === "deny")
  if (denied === undefined) return "scro: denied the Fly.io call: no action found in it"
  const what = flyActionText(denied.action)
  switch (denied.because._tag) {
    case "Locked": {
      if (denied.action.lookups.some((l) => l.kind === "app-volumes")) return appDeleteDenyMessage(what, denied.action)
      const help = denied.action.action === "wireguard.connect" ? `\n${wireguardHelp}` : ""
      return denied.action.lookupFailed === undefined
        ? `scro: denied ${what}: the action is locked and no policy can allow it${help}`
        : `scro: denied ${what}: scro could not tell whether a snapshot restores the volume, so it counts as destroying it, and the action is locked and no policy can allow it\n${denied.action.lookupFailed}`
    }
    case "Unresolved":
      return `scro: denied ${what}: scro could not tell its ${denied.because.keys.join(", ")}`
    case "Indeterminate":
      return `scro: denied ${what}: rule ${denied.because.rule + 1} of the Fly.io policy conditions on its ${denied.because.key}, and the request names none`
    case "NoRule":
    case "Rules":
      return denied.action.action === "build.remote" ? `scro: denied ${what}\n${remoteBuildHelp}` : `scro: denied ${what}: the policy denies it`
  }
}
