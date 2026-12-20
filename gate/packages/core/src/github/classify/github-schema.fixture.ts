/**
 * GitHub's public GraphQL schema, for tests only: it is loaded through Vite's
 * `?raw` import, so production code never bundles it.
 *
 * `vendor/github/schema.docs.graphql` is `src/graphql/data/fpt/schema.docs.graphql`
 * from github/docs at commit 84e5873ca02ab2b097154aa7815eb4454d11535b
 * (2026-10-19, "GraphQL schema update (#64268)"), byte for byte. To update it,
 * replace the file, update `vendoredSchemaSha256`, and give every new `Mutation`
 * field a rule or a `write.other` reason.
 */
import { buildSchema, type GraphQLObjectType, parse, validate } from "graphql"
import schemaSdl from "../../../vendor/github/schema.docs.graphql?raw"

export { schemaSdl }

export const vendoredSchemaSha256 = "ee690896ae7d9126765c6a660174b40c9d1974b70db36af8559117b9c4a7b7a6"

/** `assumeValid`: GitHub's schema deprecates some interface fields only on implementations, which graphql-js 17 rejects. */
export const githubSchema = buildSchema(schemaSdl, { assumeValidSDL: true, assumeValid: true })

const mutation = githubSchema.getMutationType()
if (mutation === null || mutation === undefined) throw new Error("GitHub schema has no Mutation type")
export const mutationType: GraphQLObjectType = mutation

/** Messages from validating `query` against GitHub's schema; empty when GitHub would accept it. */
export const schemaErrors = (query: string): ReadonlyArray<string> =>
  validate(githubSchema, parse(query)).map((e) => e.message)
