/**
 * Internal seam read for the vault page's Cloudflare store choice
 * (`GET /v1/internal/cloudflare/store-choice?account=<id>`, `proxy/docs/seam.md`).
 *
 * Returns only whether the active Cloudflare policy already allows every
 * store-choice action on the named account and the active policy version
 * (or `null` while defaults are in force).
 */
import { cloudflareAccountId, cloudflareStoreChoiceAllowed } from "@scro/core/cloudflare"
import { Effect } from "effect"
import { bearerMatches } from "../authorize/authorize"
import { WebConfig } from "../config"
import { cloudflareStores } from "./pages"

type StoreChoiceResponse =
  | { readonly error: string }
  | { readonly account: string; readonly allows: boolean; readonly policy_version: number | null }

const internalJson = (status: number, body: StoreChoiceResponse): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      pragma: "no-cache",
    },
  })

/**
 * `GET /v1/internal/cloudflare/store-choice?account=<32-hex>`:
 * Seam-secret-authenticated read reporting whether the active Cloudflare policy
 * already allows the store choice on `account`.
 */
export const cloudflareStoreChoiceState = (request: Request) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    if (config.seamSecret === undefined) {
      return internalJson(503, { error: "seam_unconfigured" })
    }
    if (!bearerMatches(request.headers.get("authorization"), config.seamSecret)) {
      return internalJson(401, { error: "unauthorized" })
    }
    const accounts = new URL(request.url).searchParams.getAll("account")
    const account = accounts.length === 1 ? accounts[0] : undefined
    if (account === undefined || !cloudflareAccountId.test(account)) {
      return internalJson(400, { error: "bad_request" })
    }
    const policies = yield* cloudflareStores.policies
    const inForce = yield* policies.current.pipe(Effect.option)
    if (inForce._tag === "None") {
      return internalJson(500, { error: "internal" })
    }
    const allows = cloudflareStoreChoiceAllowed(inForce.value.policy, account)
    return internalJson(200, {
      account,
      allows,
      policy_version: inForce.value.version,
    })
  })
