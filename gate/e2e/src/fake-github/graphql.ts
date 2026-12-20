/**
 * The fake `POST api.github.com/graphql`: GitHub's public schema (vendored in
 * core) executed over a few fixtures. graphql-js validates every document
 * against the real schema, so a query GitHub would reject fails here too.
 *
 * Commits, refs, compares and trees come from the bare repository the fake
 * github.com serves. A field resolves from its fixture when there is one.
 * Otherwise a nullable field is `null` and a non-null field gets a plain value
 * of its type, so a client that asks for more than the fixtures hold still
 * gets a well-typed answer. Every mutation succeeds with an empty payload; the
 * server records it.
 */
import { readFileSync } from "node:fs"
import {
  buildSchema,
  type GraphQLFieldResolver,
  type GraphQLOutputType,
  type GraphQLTypeResolver,
  graphql,
  isEnumType,
  isListType,
  isNonNullType,
  isScalarType,
  Kind,
  parse,
} from "graphql"
import { Option, Schema } from "effect"
import type { GitObjects } from "./git"
import {
  allPullRequests,
  defaultBranch,
  draftRelease,
  owner,
  type PullRequestFixture,
  repo,
  repoName,
  viewerLogin,
} from "./world"

type Args = Readonly<Record<string, unknown>>

export type FixtureValue =
  | string
  | number
  | boolean
  | null
  | Fixture
  | ReadonlyArray<FixtureValue>
  | ((args: Args) => FixtureValue | Promise<FixtureValue>)

export interface Fixture {
  readonly [field: string]: FixtureValue
}

const isFixture = (value: unknown): value is Fixture =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const schemaPath = new URL("../../../packages/core/vendor/github/schema.docs.graphql", import.meta.url)

const ownerFixture: Fixture = { __typename: "User", id: "U_e2eowner", login: owner }

/** CI in one state: two check runs in it. */
const checksIn = (state: "SUCCESS" | "FAILURE" | "PENDING"): Fixture => ({
  state,
  contexts: { checkRunCountsByState: [{ state, count: 2 }], statusContextCountsByState: [] },
})

/**
 * The fixtures over `objects`, the bare repository the fake github.com
 * serves: commits, refs, compares and trees come from git, so a pushed commit
 * is one GitHub has. A pull request's head is a fixed commit that exists only
 * here.
 *
 * Each kind of commit has its own CI state, so a checks fact shows which
 * commit scro read: a PR head has its fixture's state (green but for one
 * PR), the commit `main` starts at fails, and every commit pushed later is
 * pending.
 */
const fixtures = (objects: GitObjects) => {
  const seed = objects.commitOf(`refs/heads/${defaultBranch}`)
  const treeFixture = (oid: string): Fixture => ({
    __typename: "Tree",
    id: `T_${oid}`,
    oid,
    entries: async () =>
      (await objects.tree(oid))?.map((entry) => ({
        __typename: "TreeEntry",
        name: entry.name,
        type: entry.type,
        oid: entry.oid,
        object:
          entry.type === "tree"
            ? treeFixture(entry.oid)
            : entry.type === "blob"
              ? { __typename: "Blob", id: `B_${entry.oid}`, oid: entry.oid }
              : null,
      })) ?? null,
  })

  const pullRequestHeads = new Map(
    allPullRequests.map((pr): [string, Fixture] => [
      pr.headRefOid,
      { __typename: "Commit", id: `C_${pr.headRefOid}`, oid: pr.headRefOid, statusCheckRollup: checksIn(pr.headChecks) },
    ]),
  )

  const commitFixture = async (oid: string): Promise<Fixture | null> => {
    const head = pullRequestHeads.get(oid)
    if (head !== undefined) return head
    const commit = await objects.commit(oid)
    if (commit === undefined) return null
    return {
      __typename: "Commit",
      id: `C_${oid}`,
      oid,
      messageHeadline: commit.headline,
      tree: treeFixture(commit.tree),
      statusCheckRollup: checksIn(oid === (await seed) ? "FAILURE" : "PENDING"),
    }
  }

  const refFixture = async (qualifiedName: string): Promise<Fixture | null> => {
    const base = await objects.commitOf(qualifiedName)
    if (base === undefined) return null
    return {
      __typename: "Ref",
      name: qualifiedName.replace(/^refs\/heads\//, ""),
      prefix: "refs/heads/",
      target: () => commitFixture(base),
      compare: async (args) => {
        const head = await objects.commitOf(String(args["headRef"]))
        if (head === undefined) return null
        const ahead = await objects.between(base, head)
        const behind = await objects.between(head, base)
        const commits = await Promise.all(ahead.slice(0, 100).map(commitFixture))
        return {
          __typename: "Comparison",
          status:
            ahead.length > 0 && behind.length > 0
              ? "DIVERGED"
              : ahead.length > 0
                ? "AHEAD"
                : behind.length > 0
                  ? "BEHIND"
                  : "IDENTICAL",
          aheadBy: ahead.length,
          behindBy: behind.length,
          baseTarget: await commitFixture(base),
          headTarget: await commitFixture(head),
          commits: { totalCount: ahead.length, nodes: commits },
        }
      },
    }
  }

  const pullRequestFixture = (pr: PullRequestFixture): Fixture => ({
    __typename: "PullRequest",
    id: pr.id,
    number: pr.number,
    title: pr.title,
    url: `https://github.com/${repo}/pull/${pr.number}`,
    state: "OPEN",
    isDraft: false,
    baseRefName: pr.baseRefName,
    baseRefOid: pr.baseRefOid,
    headRefName: pr.headRefName,
    headRefOid: pr.headRefOid,
    isCrossRepository: false,
    mergeable: "MERGEABLE",
    mergeStateStatus: pr.mergeStateStatus,
    autoMergeRequest: pr.autoMerge ? { __typename: "AutoMergeRequest", enabledAt: "2026-10-01T00:00:00Z", mergeMethod: "SQUASH" } : null,
    isInMergeQueue: false,
    isMergeQueueEnabled: false,
    repository: () => repository,
    baseRepository: () => repository,
    headRepository: () => repository,
    headRepositoryOwner: ownerFixture,
    author: { __typename: "User", login: viewerLogin },
    labels: { totalCount: 0, nodes: [] },
    commits: { totalCount: 1, nodes: [{ commit: { oid: pr.headRefOid } }] },
    changedFiles: 1,
    additions: 3,
    deletions: 1,
    files: {
      totalCount: 1,
      pageInfo: { hasNextPage: false, endCursor: null },
      nodes: [{ path: "src/widgets.ts", changeType: "MODIFIED", additions: 3, deletions: 1 }],
    },
  })

  const pullRequestNodes = new Map(allPullRequests.map((pr) => [pr.id, pullRequestFixture(pr)]))
  const pullRequestNumbers = new Map(allPullRequests.map((pr) => [pr.number, pullRequestFixture(pr)]))

  const byNumber = ({ number }: Args): FixtureValue =>
    typeof number === "number" ? (pullRequestNumbers.get(number) ?? null) : null

  const repository: Fixture = {
    __typename: "Repository",
    id: "R_e2ewidgets",
    databaseId: 1,
    name: repoName,
    nameWithOwner: repo,
    url: `https://github.com/${repo}`,
    owner: ownerFixture,
    isPrivate: true,
    visibility: "PRIVATE",
    viewerPermission: "ADMIN",
    defaultBranchRef: () => refFixture(`refs/heads/${defaultBranch}`),
    mergeCommitAllowed: true,
    rebaseMergeAllowed: true,
    squashMergeAllowed: true,
    pullRequest: byNumber,
    issueOrPullRequest: byNumber,
    releases: { totalCount: 0, nodes: [] },
    // gh finds a draft release by its tag only through GraphQL.
    release: (args) =>
      args["tagName"] === draftRelease.tagName
        ? { __typename: "Release", id: `RE_e2e${draftRelease.id}`, databaseId: draftRelease.id, isDraft: true, tagName: draftRelease.tagName }
        : null,
    object: (args) => commitFixture(String(args["oid"])),
    ref: (args) => refFixture(String(args["qualifiedName"])),
  }

  const node = (id: unknown): FixtureValue | Promise<FixtureValue> => {
    const key = String(id)
    if (key === repository["id"]) return repository
    if (key.startsWith("T_")) return objects.tree(key.slice(2)).then((tree) => (tree === undefined ? null : treeFixture(key.slice(2))))
    return pullRequestNodes.get(key) ?? null
  }

  const root: Fixture = {
    repository: (args) =>
      String(args["owner"]).toLowerCase() === owner && String(args["name"]).toLowerCase() === repoName
        ? repository
        : null,
    node: (args) => node(args["id"]),
    nodes: (args) => (Array.isArray(args["ids"]) ? Promise.all(args["ids"].map(node)) : []),
    viewer: { __typename: "User", id: "U_e2ebot", login: viewerLogin },
  }
  return root
}

const scalarFillers: Readonly<Record<string, string | number | boolean>> = {
  Int: 0,
  Float: 0,
  Boolean: false,
  DateTime: "2026-10-01T00:00:00Z",
  GitTimestamp: "2026-10-01T00:00:00Z",
  PreciseDateTime: "2026-10-01T00:00:00.000Z",
  URI: `https://github.com/${repo}`,
  GitObjectID: "0".repeat(40),
}

/** A plain value for a field the fixtures leave out: `null` when allowed, else the type's zero. */
const filler = (type: GraphQLOutputType): unknown => {
  if (!isNonNullType(type)) return null
  const inner = type.ofType
  if (isListType(inner)) return []
  if (isEnumType(inner)) return inner.getValues()[0]?.value
  if (isScalarType(inner)) return scalarFillers[inner.name] ?? ""
  return {}
}

const fieldResolver: GraphQLFieldResolver<unknown, unknown> = (source, args, _context, info) => {
  const value = isFixture(source) ? source[info.fieldName] : undefined
  if (typeof value === "function") return value(args)
  if (value !== undefined) return value
  if (info.parentType === info.schema.getMutationType()) return {}
  return filler(info.returnType)
}

const typeResolver: GraphQLTypeResolver<unknown, unknown> = (value, _context, info, abstractType) =>
  isFixture(value) && typeof value["__typename"] === "string"
    ? value["__typename"]
    : info.schema.getPossibleTypes(abstractType)[0]?.name

const GraphqlBody = Schema.Struct({
  query: Schema.String,
  variables: Schema.optionalKey(Schema.NullOr(Schema.Record(Schema.String, Schema.Unknown))),
  operationName: Schema.optionalKey(Schema.NullOr(Schema.String)),
})
const decodeBody = Schema.decodeUnknownOption(Schema.fromJsonString(GraphqlBody))

/** What a GraphQL request asked for: the operation type and its top-level fields. */
export interface GraphqlCall {
  readonly operationName: string | null
  readonly operation: "query" | "mutation" | "subscription" | "unreadable"
  readonly fields: ReadonlyArray<string>
  readonly variables: Readonly<Record<string, unknown>>
}

const unreadable: GraphqlCall = { operationName: null, operation: "unreadable", fields: [], variables: {} }

export const describeGraphql = (body: string): GraphqlCall => {
  const decoded = decodeBody(body)
  if (Option.isNone(decoded)) return unreadable
  const { query, variables, operationName } = decoded.value
  try {
    const operations = parse(query).definitions.filter((d) => d.kind === Kind.OPERATION_DEFINITION)
    const operation =
      operationName == null ? operations[0] : operations.find((d) => d.name?.value === operationName)
    if (operation === undefined) return unreadable
    return {
      operationName: operation.name?.value ?? null,
      operation: operation.operation,
      fields: operation.selectionSet.selections.flatMap((s) => (s.kind === Kind.FIELD ? [s.name.value] : [])),
      variables: variables ?? {},
    }
  } catch {
    return unreadable
  }
}

export const graphqlEndpoint = (objects: GitObjects) => {
  const schema = buildSchema(readFileSync(schemaPath, "utf8"), { assumeValidSDL: true, assumeValid: true })
  const root = fixtures(objects)
  return async (body: string): Promise<unknown> => {
    const decoded = decodeBody(body)
    if (Option.isNone(decoded)) return { message: "Problems parsing JSON" }
    const { query, variables, operationName } = decoded.value
    return graphql({
      schema,
      source: query,
      rootValue: root,
      variableValues: variables ?? {},
      operationName: operationName ?? undefined,
      fieldResolver,
      typeResolver,
    })
  }
}
