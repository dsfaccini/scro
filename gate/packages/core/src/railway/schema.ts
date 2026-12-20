/**
 * Railway's public GraphQL schema as graphql-js builds it from the vendored
 * SDL (`models.gen.ts`, §8.1). `decisions.test.ts` checks that
 * `validateSchema` finds nothing in it.
 */
import { buildSchema, type GraphQLObjectType, type GraphQLSchema } from "graphql"
import { railwayModel } from "./models.gen"

export const railwaySchema: GraphQLSchema = buildSchema(railwayModel.sdl)

const root = (type: GraphQLObjectType | null | undefined, name: string): GraphQLObjectType => {
  if (type === null || type === undefined) throw new Error(`Railway's schema has no ${name} type`)
  return type
}

export const railwayQueryType: GraphQLObjectType = root(railwaySchema.getQueryType(), "Query")
export const railwayMutationType: GraphQLObjectType = root(railwaySchema.getMutationType(), "Mutation")
