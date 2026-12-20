/**
 * The accounts a Cloudflare key's token reaches, for the store choice "Let
 * agents do what this token allows" (C365, `docs/design/service-onboarding.md`
 * P9): its rules name the account, and scro never sees the token page where
 * the person picked it. The gate reads `GET /accounts` with the key through
 * the read-through fetch. Only reads.
 */
import { CredentialId } from "@scro/core"
import { readCloudflareAccounts } from "@scro/core/cloudflare"
import { Effect, Option, Schema } from "effect"
import { ApiError, respond } from "../http"
import { ProxyCredentials } from "../proxy-credentials"
import { requireSession } from "../sessions"
import { cloudflareGateId } from "./pages"
import { withCloudflareLookups } from "./read-through"

/** GET /api/cloudflare/accounts?credential=: the key, by the credential read, and its token's accounts. */
export const cloudflareAccounts = (request: Request) =>
  respond(
    Effect.gen(function* () {
      yield* requireSession(request)
      const id = Schema.decodeUnknownOption(CredentialId)(new URL(request.url).searchParams.get("credential"))
      if (Option.isNone(id)) return yield* new ApiError({ status: 400, message: "Name a credential id." })
      const held = yield* (yield* ProxyCredentials).list.pipe(
        Effect.mapError(() => new ApiError({ status: 503, message: "scro cannot read the vault's keys. Unlock the vault, then try again." })),
      )
      const key = held.find((c) => c.id === id.value && c.gate === cloudflareGateId)
      if (key === undefined) return yield* new ApiError({ status: 404, message: `The vault holds no Cloudflare key ${id.value} with the gate cloudflare.` })
      const accounts = yield* withCloudflareLookups(readCloudflareAccounts(key.id)).pipe(
        Effect.mapError((failed) => new ApiError({ status: 502, message: `scro could not read the token's accounts: ${failed.detail}` })),
      )
      return Response.json({ credential: { id: key.id, label: key.label }, accounts })
    }),
  )
