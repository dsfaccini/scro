/**
 * Credential ids for onboarding and the policy page (persona-02 §7). scro
 * offers what it knows: the GitHub credentials the proxy process holds, by
 * the credential read, with their display labels (C149); the read-through
 * credential it is configured with; and every credential an `allow` named.
 * It checks an id the person picks by reading the token's GitHub user through
 * the proxy process with it. All of it only reads.
 */
import { Effect, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { CredentialCheckRequest } from "../lib/api"
import { WebConfig } from "./config"
import { respond } from "./http"
import { ReadThrough } from "./github/read-through/resolver"
import { ProxyCredentials } from "./proxy-credentials"
import { protectedRead, readAuthenticatedJson } from "./sessions"

/**
 * GET /api/credentials: the credential ids scro knows, and the display label
 * of each the proxy process names one for. A label is the person's note and
 * decides nothing; the page shows it beside its id.
 */
export const knownCredentials = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
      const rows = yield* sql`
        SELECT DISTINCT json_extract(data, '$.credential') AS id FROM audit
        WHERE kind = 'decision' AND json_extract(data, '$.credential') IS NOT NULL
        LIMIT 100`.pipe(
        Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.String })))),
        Effect.orDie,
      )
      const configured = (yield* WebConfig).brokerCredentialId
      const list = yield* Effect.result((yield* ProxyCredentials).list)
      const held = Result.isSuccess(list) ? list.success.filter((c) => c.gate === "github") : null
      const known = [
        ...new Set([
          ...(configured === undefined ? [] : [configured]),
          ...(held ?? []).map((c) => c.id),
          ...rows.map((row) => row.id),
        ]),
      ].sort()
      const labels = Object.fromEntries((held ?? []).filter((c) => c.label !== "").map((c) => [c.id, c.label]))
      return Response.json({ known, labels, held: held === null ? null : held.map((c) => c.id).sort() })
    }),
    ),
  )

/**
 * POST /api/credentials/check: whether the proxy process holds this credential for
 * scro and its token works, by asking GitHub who the token's user is
 * through the read-through fetch. `unknown` covers a wrong id, a credential
 * that does not name scro as its authorizer, and a locked vault alike:
 * the proxy process says which only in its own log.
 */
export const checkCredential = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(CredentialCheckRequest, request)
      if ((yield* WebConfig).brokerFetchUrl === undefined) return Response.json({ status: "no-broker" })
      const resolver = yield* (yield* ReadThrough).resolver({ readCredential: body.credential })
      const login = yield* Effect.option(resolver.viewer())
      return Response.json(Option.match(login, { onNone: () => ({ status: "unknown" }), onSome: (l) => ({ status: "ok", login: l }) }))
    }),
  )
