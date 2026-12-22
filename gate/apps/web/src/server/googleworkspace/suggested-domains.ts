/**
 * The domains the policy page suggests as internal: those of the Google
 * accounts named in the gate's approvals. A consumer mail address, such as
 * one at gmail.com or outlook.com, says nothing of an organization, so its
 * domain is never suggested. A suggestion changes nothing: the person
 * reviews and signs the policy that lists it.
 */
import { workspaceConsumerDomain, workspaceSuggestedDomain } from "@scro/core/googleworkspace"
import { Effect, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"

/** How many accounts the suggestion reads. */
const maxAccounts = 20

export const workspaceSuggestedDomains = (gate: string) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const accounts = SqlSchema.findAll({
      Request: Schema.String,
      Result: Schema.Struct({ account: Schema.String }),
      execute: (id) =>
        sql`SELECT DISTINCT json_extract(intent, '$.request.account') AS account FROM approvals
            WHERE gate = ${id} AND json_extract(intent, '$.request.account') IS NOT NULL ORDER BY account LIMIT ${maxAccounts}`,
    })
    const domains = (yield* accounts(gate).pipe(Effect.orDie)).flatMap(({ account }) => workspaceSuggestedDomain(account) ?? [])
    return [...new Set(domains)].filter((domain) => !workspaceConsumerDomain(domain))
  })
