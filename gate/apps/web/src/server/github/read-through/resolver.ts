/**
 * The live `Resolver`: each lookup is a persisted GraphQL query or a REST
 * `GET` sent through the proxy process's read-through fetch, its answer
 * decoded with a schema and mapped as `packages/core/src/github/read-through.ts`
 * describes. The `GET`s are the paths `broker-env.ts` lists.
 *
 * Every failure, whether the network, a timeout, a non-200 from the proxy process or
 * GitHub, GraphQL errors or an answer that does not decode, becomes a
 * `ResolverError`, so the target stays unresolved and the evaluator denies.
 * Its `detail` and `retryAt` say what failed, for a deny to name.
 */
import {
  type BranchComparison,
  type CheckState,
  type CommitDiff,
  CommitSha,
  type CredentialMap,
  gitmodulesPaths,
  type LookupAttempt,
  type LookupCredentials,
  lookupCredentials,
  missingCredentialDetail,
  type NodeInfo,
  Owner,
  type PullRequestAutoMerge,
  type PullRequestFiles,
  type ReadThroughQuery,
  RepoName,
  Resolver,
  ResolverError,
  type RestCommentKind,
  type VariableRef,
  variableKey,
  maxOwnerRepos,
  reviewAuthorLogin,
  maxWorkflowFileBytes,
  type WorkflowFile,
} from "@scro/core/github"
import { Context, Effect, Layer, Result, Schema, SchemaTransformation } from "effect"
import { InvalidWebConfig, WebConfig } from "../../config"
import { PolicySource } from "../../policy/source"
import { ProxyCredentials } from "../../proxy-credentials"
import { githubLookupFallback } from "./fallback"
import {
  brokerGraphql,
  brokerRest,
  type CredentialGraphql,
  type CredentialRest,
  FetchFailed,
  type GraphqlVariables,
  type ReadThroughGraphql,
} from "./broker-fetch"
import { makeBrokerFetchConfig } from "./config"

const LowerRepoName = Schema.String.pipe(Schema.decodeTo(RepoName, SchemaTransformation.toLowerCase()))
const LowerOwner = Schema.String.pipe(Schema.decodeTo(Owner, SchemaTransformation.toLowerCase()))
const PositiveInt = Schema.Int.check(Schema.isGreaterThanOrEqualTo(1))
const InRepo = Schema.Struct({ nameWithOwner: LowerRepoName })
const Numbered = Schema.Struct({ number: PositiveInt })

const NodeAnswer = Schema.Struct({
  node: Schema.NullOr(
    Schema.Struct({
      __typename: Schema.String,
      nameWithOwner: Schema.optionalKey(LowerRepoName),
      repository: Schema.optionalKey(InRepo),
      protectedRepository: Schema.optionalKey(Schema.NullOr(InRepo)),
      number: Schema.optionalKey(PositiveInt),
      pullRequest: Schema.optionalKey(Numbered),
      issue: Schema.optionalKey(Numbered),
      discussion: Schema.optionalKey(Schema.NullOr(Schema.Struct({ number: PositiveInt, repository: InRepo }))),
      checkSuite: Schema.optionalKey(Schema.Struct({ repository: InRepo })),
      source: Schema.optionalKey(
        Schema.Struct({
          __typename: Schema.String,
          nameWithOwner: Schema.optionalKey(LowerRepoName),
          login: Schema.optionalKey(LowerOwner),
        }),
      ),
      login: Schema.optionalKey(LowerOwner),
      prefix: Schema.optionalKey(Schema.String),
      name: Schema.optionalKey(Schema.String),
      author: Schema.optionalKey(Schema.NullOr(Schema.Struct({ __typename: Schema.String, login: Schema.String }))),
    }),
  ),
})

const Labels = Schema.Struct({
  totalCount: Schema.Int,
  nodes: Schema.Array(Schema.Struct({ name: Schema.String })),
})

/** `repository` is null when the repo does not exist or the token cannot see it. */
const InRepository = <S extends Schema.Top>(fields: S) => Schema.Struct({ repository: Schema.NullOr(fields) })

const PullRequestAnswer = InRepository(
  Schema.Struct({
    pullRequest: Schema.NullOr(
      Schema.Struct({
        title: Schema.String,
        baseRefName: Schema.String,
        baseRefOid: Schema.optionalKey(CommitSha),
        headRefOid: CommitSha,
        labels: Labels,
      }),
    ),
  }),
)

const IssueLabelsAnswer = InRepository(
  Schema.Struct({ issueOrPullRequest: Schema.NullOr(Schema.Struct({ labels: Labels })) }),
)

const IssueTextAnswer = InRepository(
  Schema.Struct({ issueOrPullRequest: Schema.NullOr(Schema.Struct({ title: Schema.String, body: Schema.String })) }),
)

/** `GET /repos/{owner}/{repo}`, the fields scro reads. */
const RepoAnswer = Schema.Struct({ full_name: LowerRepoName, default_branch: Schema.String })

const LabelNamesAnswer = Schema.Struct({
  nodes: Schema.Array(
    Schema.NullOr(Schema.Struct({ id: Schema.optionalKey(Schema.String), name: Schema.optionalKey(Schema.String) })),
  ),
})

/** `GET /repos/{owner}/{repo}/releases/{id}`, the fields scro reads. */
const ReleaseAnswer = Schema.Struct({
  id: Schema.Int,
  tag_name: Schema.String,
  target_commitish: Schema.String,
  draft: Schema.Boolean,
  body: Schema.optionalKey(Schema.NullOr(Schema.String)),
  assets: Schema.Array(
    Schema.Struct({
      id: Schema.Int,
      name: Schema.String,
      size: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
      state: Schema.String,
      updated_at: Schema.String,
      digest: Schema.optionalKey(Schema.NullOr(Schema.String)),
    }),
  ),
})

const GitObject = Schema.Struct({ __typename: Schema.String, oid: Schema.String })

const RefCommitAnswer = InRepository(
  Schema.Struct({
    ref: Schema.NullOr(
      Schema.Struct({
        prefix: Schema.String,
        name: Schema.String,
        target: Schema.NullOr(Schema.Struct({ ...GitObject.fields, target: Schema.optionalKey(GitObject) })),
      }),
    ),
  }),
)

const CommitExistsAnswer = InRepository(
  Schema.Struct({ object: Schema.NullOr(Schema.Struct({ __typename: Schema.String })) }),
)

const ViewerAnswer = Schema.Struct({ viewer: Schema.Struct({ login: LowerOwner }) })

const WorkflowRunAnswer = Schema.Struct({
  resource: Schema.NullOr(
    Schema.Struct({
      __typename: Schema.String,
      databaseId: Schema.optionalKey(Schema.NullOr(Schema.Int)),
      event: Schema.optionalKey(Schema.String),
      file: Schema.optionalKey(Schema.NullOr(Schema.Struct({ path: Schema.String }))),
      workflow: Schema.optionalKey(Schema.Struct({ name: Schema.optionalKey(Schema.String), resourcePath: Schema.String })),
      checkSuite: Schema.optionalKey(
        Schema.Struct({
          branch: Schema.NullOr(Schema.Struct({ name: Schema.String, prefix: Schema.String })),
          repository: InRepo,
          matchingPullRequests: Schema.optionalKey(
            Schema.NullOr(
              Schema.Struct({
                nodes: Schema.Array(
                  Schema.NullOr(
                    Schema.Struct({
                      number: PositiveInt,
                      headRepository: Schema.optionalKey(Schema.NullOr(InRepo)),
                    }),
                  ),
                ),
              }),
            ),
          ),
        }),
      ),
    }),
  ),
})

/** `GET /repos/{owner}/{repo}/pulls/{number}`, the fields scro reads: metadata and labels, never the diff. */
const PullRequestRestAnswer = Schema.Struct({
  number: PositiveInt,
  state: Schema.Literals(["open", "closed"]),
  merged: Schema.Boolean,
  head: Schema.Struct({ ref: Schema.String, repo: Schema.NullOr(Schema.Struct({ full_name: LowerRepoName })) }),
  base: Schema.Struct({ repo: Schema.Struct({ full_name: LowerRepoName }) }),
  auto_merge: Schema.NullOr(Schema.Struct({})),
  labels: Schema.Array(Schema.Struct({ name: Schema.String })),
})

const PullRequestInMergeQueueAnswer = InRepository(
  Schema.Struct({ pullRequest: Schema.NullOr(Schema.Struct({ isInMergeQueue: Schema.Boolean })) }),
)

const VariableAnswer = Schema.Struct({ value: Schema.String })

/** GitHub's REST answer for one workflow: its id and file path. */
const WorkflowAnswer = Schema.Struct({ id: Schema.Int, path: Schema.String })

/** A PR review's or comment's id and author; `user` is null for a deleted account. */
const ReviewAnswer = Schema.Struct({ id: Schema.Int, user: Schema.NullOr(Schema.Struct({ login: Schema.String, type: Schema.String })) })

const commentRestPath = (repo: RepoName, kind: RestCommentKind, commentId: number): string => {
  switch (kind) {
    case "issue":
      return `/repos/${repo}/issues/comments/${commentId}`
    case "review":
      return `/repos/${repo}/pulls/comments/${commentId}`
    case "commit":
      return `/repos/${repo}/comments/${commentId}`
  }
}

/** The directory GitHub runs workflows from: its files only, not subdirectories. */
export const workflowsDirectory = ".github/workflows"

/** The most workflow files one discovery reads: each is a budgeted fetch `GET` (proxy D117). */
export const maxWorkflowFiles = 30

/** `GET /repos/{owner}/{repo}/contents/.github/workflows`: the directory's entries, without contents. */
const WorkflowDirectoryAnswer = Schema.Array(
  Schema.Struct({ name: Schema.String, path: Schema.String, type: Schema.String, size: Schema.Int }),
)

/** `GET /repos/{owner}/{repo}/contents/.github/workflows/{name}`: one file, base64 up to 1 MB. */
const WorkflowFileAnswer = Schema.Struct({
  path: Schema.String,
  type: Schema.String,
  encoding: Schema.optionalKey(Schema.String),
  content: Schema.optionalKey(Schema.String),
})

/** UTF-8 text of base64 `content`, or `undefined` when it is not UTF-8. */
const utf8 = (content: string): string | undefined => {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.from(content.replace(/\s/g, ""), "base64"))
  } catch {
    return undefined
  }
}

/** GitHub's REST compare lists at most this many files. */
export const maxCompareFiles = 300

const CompareRestAnswer = Schema.Struct({
  files: Schema.optionalKey(
    Schema.Array(
      Schema.Struct({
        filename: Schema.String,
        previous_filename: Schema.optionalKey(Schema.String),
        status: Schema.String,
        additions: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
        deletions: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
        patch: Schema.optionalKey(Schema.String),
      }),
    ),
  ),
})

/** The REST path of one variable, which a `readThroughPaths` glob matches (D197). */
export const variablePath = (ref: VariableRef): string => {
  const name = encodeURIComponent(ref.name)
  if (ref.repo === undefined) return `/orgs/${ref.org ?? ""}/${ref.store}/variables/${name}`
  return ref.environment === undefined
    ? `/repos/${ref.repo}/${ref.store}/variables/${name}`
    : `/repos/${ref.repo}/environments/${encodeURIComponent(ref.environment)}/variables/${name}`
}

const Count = Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))

const PullRequestFilesAnswer = InRepository(
  Schema.Struct({
    pullRequest: Schema.NullOr(
      Schema.Struct({
        headRefOid: CommitSha,
        changedFiles: Count,
        additions: Count,
        deletions: Count,
        files: Schema.NullOr(
          Schema.Struct({
            pageInfo: Schema.Struct({ hasNextPage: Schema.Boolean, endCursor: Schema.NullOr(Schema.String) }),
            nodes: Schema.Array(Schema.Struct({ path: Schema.String, changeType: Schema.String })),
          }),
        ),
      }),
    ),
  }),
)

const GitmodulesAnswer = InRepository(
  Schema.Struct({
    object: Schema.NullOr(
      Schema.Struct({
        __typename: Schema.String,
        file: Schema.optionalKey(
          Schema.NullOr(
            Schema.Struct({
              object: Schema.NullOr(
                Schema.Struct({
                  __typename: Schema.String,
                  text: Schema.optionalKey(Schema.NullOr(Schema.String)),
                  isTruncated: Schema.optionalKey(Schema.Boolean),
                }),
              ),
            }),
          ),
        ),
      }),
    ),
  }),
)

const OwnerReposAnswer = Schema.Struct({
  repositoryOwner: Schema.NullOr(
    Schema.Struct({
      repositories: Schema.Struct({
        pageInfo: Schema.Struct({ hasNextPage: Schema.Boolean, endCursor: Schema.NullOr(Schema.String) }),
        nodes: Schema.Array(Schema.NullOr(Schema.Struct({ nameWithOwner: LowerRepoName, viewerPermission: Schema.NullOr(Schema.String) }))),
      }),
    }),
  ),
})

/** Pages of 100 repos `ownerRepos` reads at most. */
export const maxOwnerRepoPages = 5

const pushPermissions: ReadonlySet<string> = new Set(["ADMIN", "MAINTAIN", "WRITE"])

const rollupStates = {
  SUCCESS: "success",
  FAILURE: "failure",
  ERROR: "error",
  PENDING: "pending",
  EXPECTED: "expected",
} as const satisfies Record<string, CheckState>

const StateCounts = Schema.NullOr(Schema.Array(Schema.Struct({ state: Schema.String, count: Count })))

const CommitChecksAnswer = InRepository(
  Schema.Struct({
    object: Schema.NullOr(
      Schema.Struct({
        __typename: Schema.String,
        statusCheckRollup: Schema.optionalKey(
          Schema.NullOr(
            Schema.Struct({
              state: Schema.Literals(["SUCCESS", "FAILURE", "ERROR", "PENDING", "EXPECTED"]),
              contexts: Schema.Struct({
                checkRunCountsByState: StateCounts,
                statusContextCountsByState: StateCounts,
              }),
            }),
          ),
        ),
      }),
    ),
  }),
)

const comparisonStates = {
  AHEAD: "ahead",
  BEHIND: "behind",
  DIVERGED: "diverged",
  IDENTICAL: "identical",
} as const satisfies Record<string, BranchComparison["status"]>

const CommitTree = Schema.Struct({ oid: CommitSha, tree: Schema.optionalKey(Schema.Struct({ id: Schema.String })) })

const CompareAnswer = InRepository(
  Schema.Struct({
    ref: Schema.NullOr(
      Schema.Struct({
        compare: Schema.NullOr(
          Schema.Struct({
            status: Schema.Literals(["AHEAD", "BEHIND", "DIVERGED", "IDENTICAL"]),
            aheadBy: Count,
            behindBy: Count,
            baseTarget: CommitTree,
            headTarget: CommitTree,
            commits: Schema.Struct({ nodes: Schema.Array(Schema.Struct({ oid: CommitSha, messageHeadline: Schema.String })) }),
          }),
        ),
      }),
    ),
  }),
)

const TreeEntry = Schema.Struct({
  name: Schema.String,
  type: Schema.String,
  oid: Schema.String,
  object: Schema.NullOr(Schema.Struct({ id: Schema.optionalKey(Schema.String) })),
})
type TreeEntry = typeof TreeEntry.Type

const TreesAnswer = Schema.Struct({
  nodes: Schema.Array(
    Schema.NullOr(
      Schema.Struct({ id: Schema.optionalKey(Schema.String), entries: Schema.optionalKey(Schema.NullOr(Schema.Array(TreeEntry))) }),
    ),
  ),
})

/** Pages of 100 files `pullRequestFiles` reads at most. */
export const maxPullRequestFilePages = 10
/** Fetches of 100 trees a comparison's walk makes at most. */
export const maxTreeFetches = 20
/** Changed paths a comparison lists at most. */
export const maxChangedPaths = 3000

const notFound = (detail: string) => new FetchFailed({ reason: "not-found", detail })
const unavailable = (detail: string) => new FetchFailed({ reason: "unavailable", detail })

const present = <A>(value: A | null, detail: string): Effect.Effect<A, FetchFailed> =>
  value === null ? Effect.fail(notFound(detail)) : Effect.succeed(value)

const labelNames = (labels: typeof Labels.Type): Effect.Effect<ReadonlyArray<string>, FetchFailed> =>
  labels.totalCount > labels.nodes.length
    ? Effect.fail(unavailable(`${labels.totalCount} labels, more than one page`))
    : Effect.succeed(labels.nodes.map((l) => l.name))

const nodeInfo = (node: NonNullable<typeof NodeAnswer.Type.node>): Effect.Effect<NodeInfo, FetchFailed> => {
  const repo =
    node.nameWithOwner ??
    node.repository?.nameWithOwner ??
    node.protectedRepository?.nameWithOwner ??
    node.discussion?.repository.nameWithOwner ??
    node.checkSuite?.repository.nameWithOwner ??
    node.source?.nameWithOwner
  const login = node.login ?? node.source?.login
  const number = node.number ?? node.pullRequest?.number ?? node.issue?.number ?? node.discussion?.number
  if (node.__typename === "Ref" && (node.prefix === undefined || node.name === undefined)) {
    return Effect.fail(unavailable("Ref without prefix and name"))
  }
  const name = node.__typename === "Ref" ? `${node.prefix ?? ""}${node.name ?? ""}` : node.name
  const author = node.author === undefined || node.author === null ? undefined : reviewAuthorLogin(node.author.__typename, node.author.login)
  return Effect.succeed({
    type: node.__typename,
    ...(repo === undefined ? {} : { repo }),
    ...(login === undefined ? {} : { login }),
    ...(number === undefined ? {} : { number }),
    ...(name === undefined ? {} : { name }),
    ...(author === undefined ? {} : { author }),
  })
}

const repoVariables = (repo: RepoName) => {
  const [owner = "", name = ""] = repo.split("/")
  return { owner, name }
}

/**
 * `graphql` with a memo of its own: each query with the same variables and
 * credential is fetched at most once, failures included, and concurrent
 * callers share the one fetch.
 */
export const memoize = (graphql: CredentialGraphql): CredentialGraphql => {
  const answers = new Map<string, Effect.Effect<unknown, FetchFailed>>()
  return (credential) => (query, variables) =>
    Effect.suspend(() => {
      const key = JSON.stringify([credential, query, variables])
      const known = answers.get(key)
      if (known !== undefined) return known
      const once = Effect.runSync(Effect.cached(graphql(credential)(query, variables)))
      answers.set(key, once)
      return once
    })
}

/** `rest` with a memo of its own, like `memoize`. */
export const memoizeRest = (rest: CredentialRest): CredentialRest => {
  const answers = new Map<string, Effect.Effect<unknown, FetchFailed>>()
  return (credential) => (path) =>
    Effect.suspend(() => {
      const key = JSON.stringify([credential, path])
      const known = answers.get(key)
      if (known !== undefined) return known
      const once = Effect.runSync(Effect.cached(rest(credential)(path)))
      answers.set(key, once)
      return once
    })
}

/**
 * A `Resolver` over `graphql` and `rest`, reading each lookup with the
 * credentials `credentials` names for it (D185). Pass memoized ones to fetch
 * each answer once.
 */
export const brokerResolver = (
  graphql: CredentialGraphql,
  rest: CredentialRest,
  credentials: LookupCredentials,
  candidates?: ReadonlyArray<string>,
): Resolver["Service"] => {
  /** One persisted query's answer through `as`, decoded. */
  const answer = <S extends Schema.Decoder<unknown>>(
    as: ReadThroughGraphql,
    query: ReadThroughQuery,
    variables: GraphqlVariables,
    schema: S,
  ): Effect.Effect<S["Type"], FetchFailed> =>
    as(query, variables).pipe(
      Effect.flatMap((data) =>
        Schema.decodeUnknownEffect(schema)(data).pipe(
          Effect.mapError(() => unavailable(`${query} answer does not match its schema`)),
        ),
      ),
    )

  /** Runs one lookup: a defect or a failed fetch becomes a logged `ResolverError`. */
  const lookup = <A>(name: string, key: string, effect: Effect.Effect<A, FetchFailed>): Effect.Effect<A, ResolverError> =>
    effect.pipe(
      Effect.catchDefect(() => Effect.fail(unavailable("defect while reading the answer"))),
      Effect.tapError((failure) => Effect.logWarning(`read-through ${name} ${key} failed: ${failure.detail}`)),
      Effect.mapError(
        (failure) =>
          new ResolverError({
            lookup: name,
            key,
            reason: failure.reason,
            detail: failure.detail,
            ...(failure.retryAt === undefined ? {} : { retryAt: failure.retryAt }),
            ...(failure.retryable === undefined ? {} : { retryable: failure.retryable }),
            ...(failure.credential === undefined ? {} : { credential: failure.credential }),
            ...(failure.from === undefined ? {} : { from: failure.from }),
            ...(failure.method === undefined ? {} : { method: failure.method }),
            ...(failure.path === undefined ? {} : { path: failure.path }),
            ...(failure.proxyStatus === undefined ? {} : { proxyStatus: failure.proxyStatus }),
            ...(failure.proxyCode === undefined ? {} : { proxyCode: failure.proxyCode }),
            ...(failure.attempts === undefined ? {} : { attempts: failure.attempts }),
          }),
      ),
    )

  /**
   * `read` with each credential of `via` in turn: the first answer wins. When
   * all fail, the lookup is `not-found` only if each said so, and `attempts`
   * keeps one entry per credential tried.
   */
  const eachCredential = <A>(
    via: ReadonlyArray<string>,
    read: (credential: string) => Effect.Effect<A, FetchFailed>,
    owner?: Owner,
  ): Effect.Effect<A, FetchFailed> =>
    Effect.gen(function* () {
      const eligible = candidates === undefined ? via : via.filter((id) => candidates.includes(id))
      if (candidates !== undefined && eligible.length === 0) {
        return yield* new FetchFailed({
          reason: "unavailable",
          detail: "no offered GitHub credential covers this lookup",
          retryable: false,
        })
      }
      const failures: Array<FetchFailed> = []
      const attempts: Array<LookupAttempt> = []
      for (const credential of eligible) {
        const result = yield* Effect.result(read(credential))
        if (Result.isSuccess(result)) return result.success
        const failure = result.failure
        const from = failure.from ?? credentials.source?.(credential, owner)
        const enriched = new FetchFailed({
          reason: failure.reason,
          detail: failure.detail,
          ...(failure.retryAt === undefined ? {} : { retryAt: failure.retryAt }),
          ...(failure.retryable === undefined ? {} : { retryable: failure.retryable }),
          credential: failure.credential ?? credential,
          ...(from === undefined ? {} : { from }),
          ...(failure.method === undefined ? {} : { method: failure.method }),
          ...(failure.path === undefined ? {} : { path: failure.path }),
          ...(failure.proxyStatus === undefined ? {} : { proxyStatus: failure.proxyStatus }),
          ...(failure.proxyCode === undefined ? {} : { proxyCode: failure.proxyCode }),
        })
        failures.push(enriched)
        attempts.push({
          credential: enriched.credential ?? credential,
          ...(from === undefined ? {} : { from }),
          ...(enriched.method === undefined ? {} : { method: enriched.method }),
          ...(enriched.path === undefined ? {} : { path: enriched.path }),
          ...(enriched.proxyStatus === undefined ? {} : { proxyStatus: enriched.proxyStatus }),
          ...(enriched.proxyCode === undefined ? {} : { proxyCode: enriched.proxyCode }),
          reason: enriched.reason,
          detail: enriched.detail,
          ...(enriched.retryable === undefined ? {} : { retryable: enriched.retryable }),
        })
      }
      const [only] = failures
      if (only === undefined) return yield* unavailable("no credential covers this lookup")
      if (failures.length === 1) {
        return yield* new FetchFailed({
          reason: only.reason,
          detail: only.detail,
          ...(only.retryAt === undefined ? {} : { retryAt: only.retryAt }),
          ...(only.retryable === undefined ? {} : { retryable: only.retryable }),
          ...(only.credential === undefined ? {} : { credential: only.credential }),
          ...(only.from === undefined ? {} : { from: only.from }),
          ...(only.method === undefined ? {} : { method: only.method }),
          ...(only.path === undefined ? {} : { path: only.path }),
          ...(only.proxyStatus === undefined ? {} : { proxyStatus: only.proxyStatus }),
          ...(only.proxyCode === undefined ? {} : { proxyCode: only.proxyCode }),
          attempts,
        })
      }
      return yield* new FetchFailed({
        reason: failures.every((failure) => failure.reason === "not-found") ? "not-found" : "unavailable",
        detail: failures.map((failure, i) => `${eligible[i] ?? ""}: ${failure.detail}`).join("; "),
        ...(failures.every((failure) => failure.retryable === false) ? { retryable: false } : {}),
        ...(only.credential === undefined ? {} : { credential: only.credential }),
        ...(only.from === undefined ? {} : { from: only.from }),
        ...(only.method === undefined ? {} : { method: only.method }),
        ...(only.path === undefined ? {} : { path: only.path }),
        ...(only.proxyStatus === undefined ? {} : { proxyStatus: only.proxyStatus }),
        ...(only.proxyCode === undefined ? {} : { proxyCode: only.proxyCode }),
        attempts,
      })
    })

  /** `read` through each credential's GraphQL of `via` in turn, as `eachCredential`. */
  const firstAnswer = <A>(
    via: ReadonlyArray<string>,
    read: (as: ReadThroughGraphql) => Effect.Effect<A, FetchFailed>,
    owner?: Owner,
  ): Effect.Effect<A, FetchFailed> => eachCredential(via, (credential) => read(graphql(credential)), owner)

  /** The credentials a lookup in `repo` reads with. */
  const inRepo = (repo: RepoName) => credentials.forOwner(repoVariables(repo).owner)
  const ownerOfRepo = (repo: RepoName) => repoVariables(repo).owner

  const ask = <S extends Schema.Decoder<unknown>, A>(
    name: string,
    key: string,
    via: ReadonlyArray<string>,
    query: ReadThroughQuery,
    variables: GraphqlVariables,
    schema: S,
    read: (answer: S["Type"]) => Effect.Effect<A, FetchFailed>,
    owner?: Owner,
  ): Effect.Effect<A, ResolverError> =>
    lookup(name, key, firstAnswer(via, (as) => answer(as, query, variables, schema).pipe(Effect.flatMap(read)), owner))

  /**
   * The paths whose content differs between two root trees: breadth first,
   * 100 trees per fetch, descending only where an entry's object id differs.
   */
  const changedPaths = (as: ReadThroughGraphql, baseTree: string, headTree: string) =>
    Effect.gen(function* () {
      const paths: Array<string> = []
      const submodules: Array<string> = []
      let fetches = 0
      let level: ReadonlyArray<{ readonly prefix: string; readonly base?: string; readonly head?: string }> = [
        { prefix: "", base: baseTree, head: headTree },
      ]
      while (level.length > 0) {
        const ids = [...new Set(level.flatMap((dir) => [dir.base, dir.head].filter((id) => id !== undefined)))]
        const trees = new Map<string, ReadonlyArray<TreeEntry>>()
        for (let at = 0; at < ids.length; at += 100) {
          if (fetches === maxTreeFetches) return { paths, submodules, complete: false }
          fetches++
          const page = yield* answer(as, "trees", { ids: ids.slice(at, at + 100) }, TreesAnswer)
          for (const node of page.nodes) {
            if (node?.id !== undefined && node.entries !== undefined && node.entries !== null) trees.set(node.id, node.entries)
          }
        }
        const entries = (id: string | undefined) =>
          Effect.gen(function* () {
            if (id === undefined) return new Map<string, TreeEntry>()
            const list = trees.get(id)
            if (list === undefined) return yield* unavailable("a tree did not come back")
            return new Map(list.map((entry) => [entry.name, entry]))
          })
        const subtree = (entry: TreeEntry | undefined) =>
          entry?.type !== "tree"
            ? Effect.succeed(undefined)
            : entry.object?.id === undefined
              ? Effect.fail(unavailable("a tree entry without a tree id"))
              : Effect.succeed(entry.object.id)
        const next: Array<{ readonly prefix: string; readonly base?: string; readonly head?: string }> = []
        for (const dir of level) {
          const before = yield* entries(dir.base)
          const after = yield* entries(dir.head)
          for (const name of [...new Set([...before.keys(), ...after.keys()])].sort()) {
            const was = before.get(name)
            const is = after.get(name)
            if (was !== undefined && is !== undefined && was.oid === is.oid && was.type === is.type) continue
            const path = `${dir.prefix}${name}`
            if ((was !== undefined && was.type !== "tree") || (is !== undefined && is.type !== "tree")) paths.push(path)
            if (was?.type === "commit" || is?.type === "commit") submodules.push(path)
            const base = yield* subtree(was)
            const head = yield* subtree(is)
            if (base !== undefined || head !== undefined) {
              next.push({ prefix: `${path}/`, ...(base === undefined ? {} : { base }), ...(head === undefined ? {} : { head }) })
            }
          }
        }
        if (paths.length > maxChangedPaths) {
          const listed = new Set(paths.slice(0, maxChangedPaths))
          return { paths: [...listed], submodules: submodules.filter((path) => listed.has(path)), complete: false }
        }
        level = next
      }
      return { paths, submodules, complete: true }
    })

  /** The paths `.gitmodules` lists at `sha`; none when it has no such file (spar-08 §6). */
  const gitmodules = (as: ReadThroughGraphql, repo: RepoName, sha: CommitSha) =>
    answer(as, "gitmodules", { ...repoVariables(repo), oid: sha }, GitmodulesAnswer).pipe(
      Effect.flatMap((a) => present(a.repository, "no such repo")),
      Effect.flatMap((r) => present(r.object, "no such commit")),
      Effect.flatMap((commit) => {
        if (commit.__typename !== "Commit") return Effect.fail(notFound("not a commit"))
        const blob = commit.file?.object
        if (blob === undefined || blob === null) return Effect.succeed([])
        if (blob.__typename !== "Blob" || blob.isTruncated !== false || typeof blob.text !== "string") {
          return Effect.fail(unavailable(".gitmodules is not a text scro can read whole"))
        }
        return Effect.succeed(gitmodulesPaths(blob.text))
      }),
    )

  return Resolver.of({
    node: (nodeId) =>
      ask("node", nodeId, credentials.unrouted, "node", { id: nodeId }, NodeAnswer, (a) =>
        present(a.node, "no such node").pipe(Effect.flatMap(nodeInfo)),
      ),
    pullRequest: (repo, number) =>
      ask("pullRequest", `${repo}#${number}`, inRepo(repo), "pullRequest", { ...repoVariables(repo), number }, PullRequestAnswer, (a) =>
        present(a.repository, "no such repo").pipe(
          Effect.flatMap((r) => present(r.pullRequest, "no such pull request")),
          Effect.flatMap((pr) =>
            labelNames(pr.labels).pipe(
              Effect.map((labels) => ({
                base: pr.baseRefName,
                ...(pr.baseRefOid === undefined ? {} : { baseSha: pr.baseRefOid }),
                headSha: pr.headRefOid,
                title: pr.title,
                labels,
              })),
            ),
          ),
        ),
        ownerOfRepo(repo),
      ),
    issueLabels: (repo, number) =>
      ask("issueLabels", `${repo}#${number}`, inRepo(repo), "issueLabels", { ...repoVariables(repo), number }, IssueLabelsAnswer, (a) =>
        present(a.repository, "no such repo").pipe(
          Effect.flatMap((r) => present(r.issueOrPullRequest, "no such issue or pull request")),
          Effect.flatMap((issue) => labelNames(issue.labels)),
        ),
        ownerOfRepo(repo),
      ),
    issueText: (repo, number) =>
      ask("issueText", `${repo}#${number}`, inRepo(repo), "issueText", { ...repoVariables(repo), number }, IssueTextAnswer, (a) =>
        present(a.repository, "no such repo").pipe(
          Effect.flatMap((r) => present(r.issueOrPullRequest, "no such issue or pull request")),
          Effect.map(({ title, body }) => ({ title, body })),
        ),
        ownerOfRepo(repo),
      ),
    // REST, not GraphQL: a push to any branch needs it, and the vaulted token's GraphQL quota runs out apart from its REST one.
    defaultBranch: (repo) =>
      lookup(
        "defaultBranch",
        repo,
        eachCredential(inRepo(repo), (credential) => rest(credential)(`/repos/${repo}`), ownerOfRepo(repo)).pipe(
          Effect.flatMap((data) =>
            Schema.decodeUnknownEffect(RepoAnswer)(data).pipe(
              Effect.mapError(() => unavailable("repo answer does not match its schema")),
            ),
          ),
          Effect.flatMap((answer) =>
            answer.full_name === repo
              ? Effect.succeed(answer.default_branch)
              : Effect.fail(unavailable(`asked for ${repo}, GitHub answered ${answer.full_name}`)),
          ),
        ),
      ),
    labelNames: (labelIds) =>
      labelIds.length === 0
        ? Effect.succeed([])
        : ask("labelNames", labelIds.join(","), credentials.unrouted, "labelNames", { ids: labelIds }, LabelNamesAnswer, (a) =>
            a.nodes.length !== labelIds.length
              ? Effect.fail(unavailable(`${a.nodes.length} nodes for ${labelIds.length} ids`))
              : Effect.forEach(labelIds, (id, i) => {
                  const node = a.nodes[i]
                  return node?.name === undefined || node.id !== id
                    ? Effect.fail(notFound(`no label ${id}`))
                    : Effect.succeed(node.name)
                }),
          ),
    release: (repo, releaseId) =>
      lookup(
        "release",
        `${repo}/${releaseId}`,
        eachCredential(inRepo(repo), (credential) => rest(credential)(`/repos/${repo}/releases/${releaseId}`), ownerOfRepo(repo)).pipe(
          Effect.flatMap((data) =>
            Schema.decodeUnknownEffect(ReleaseAnswer)(data).pipe(
              Effect.mapError(() => unavailable("release answer does not match its schema")),
            ),
          ),
          Effect.flatMap((release) =>
            release.id === releaseId
              ? Effect.succeed({
                  draft: release.draft,
                  tag: release.tag_name,
                  targetCommitish: release.target_commitish,
                  ...(release.body === undefined || release.body === null || release.body === "" ? {} : { notes: release.body }),
                  assets: release.assets.map((asset) => ({
                    id: asset.id,
                    name: asset.name,
                    size: asset.size,
                    ...(asset.digest === undefined || asset.digest === null ? {} : { digest: asset.digest }),
                    state: asset.state,
                    updatedAt: asset.updated_at,
                  })),
                })
              : Effect.fail(unavailable(`asked for release ${releaseId}, got ${release.id}`)),
          ),
        ),
      ),
    diff: (repo, base, head) =>
      lookup(
        "diff",
        `${repo}:${base}...${head}`,
        Effect.gen(function* () {
          const data = yield* eachCredential(inRepo(repo), (credential) =>
            rest(credential)(`/repos/${repo}/compare/${base}...${head}`),
            ownerOfRepo(repo),
          )
          const answer = yield* Schema.decodeUnknownEffect(CompareRestAnswer)(data).pipe(
            Effect.mapError(() => unavailable("compare answer does not match its schema")),
          )
          const files = answer.files ?? []
          const diff: CommitDiff = {
            files: files.map((file) => ({
              path: file.filename,
              ...(file.previous_filename === undefined ? {} : { previousPath: file.previous_filename }),
              status: file.status,
              additions: file.additions,
              deletions: file.deletions,
              ...(file.patch === undefined ? {} : { patch: file.patch }),
            })),
            complete: files.length < maxCompareFiles,
          }
          return diff
        }),
      ),
    workflowFile: (repo, workflowId) =>
      lookup(
        "workflowFile",
        `${repo}/${workflowId}`,
        Effect.gen(function* () {
          const data = yield* eachCredential(inRepo(repo), (credential) =>
            rest(credential)(`/repos/${repo}/actions/workflows/${workflowId}`),
            ownerOfRepo(repo),
          )
          const answer = yield* Schema.decodeUnknownEffect(WorkflowAnswer)(data).pipe(
            Effect.mapError(() => unavailable("workflow answer does not match its schema")),
          )
          if (answer.id !== workflowId) return yield* unavailable(`GitHub answered workflow ${answer.id}`)
          return answer.path
        }),
      ),
    reviewAuthor: (repo, number, reviewId) =>
      lookup(
        "reviewAuthor",
        `${repo}#${number}/${reviewId}`,
        Effect.gen(function* () {
          const data = yield* eachCredential(inRepo(repo), (credential) =>
            rest(credential)(`/repos/${repo}/pulls/${number}/reviews/${reviewId}`),
            ownerOfRepo(repo),
          )
          const answer = yield* Schema.decodeUnknownEffect(ReviewAnswer)(data).pipe(
            Effect.mapError(() => unavailable("review answer does not match its schema")),
          )
          if (answer.id !== reviewId) return yield* unavailable(`GitHub answered review ${answer.id}`)
          if (answer.user === null) return yield* unavailable("a review without an author")
          return reviewAuthorLogin(answer.user.type, answer.user.login)
        }),
      ),
    commentAuthor: (repo, kind, commentId) =>
      lookup(
        "commentAuthor",
        `${repo}/${kind}/${commentId}`,
        Effect.gen(function* () {
          const data = yield* eachCredential(inRepo(repo), (credential) =>
            rest(credential)(commentRestPath(repo, kind, commentId)),
            ownerOfRepo(repo),
          )
          const answer = yield* Schema.decodeUnknownEffect(ReviewAnswer)(data).pipe(
            Effect.mapError(() => unavailable("comment answer does not match its schema")),
          )
          if (answer.id !== commentId) return yield* unavailable(`GitHub answered comment ${answer.id}`)
          if (answer.user === null) return yield* unavailable("a comment without an author")
          return reviewAuthorLogin(answer.user.type, answer.user.login)
        }),
      ),
    ownerRepos: (owner) =>
      lookup(
        "ownerRepos",
        owner,
        firstAnswer(credentials.forOwner(owner), (as) =>
          Effect.gen(function* () {
            const repos: Array<RepoName> = []
            let after: string | undefined
            for (let read = 0; read < maxOwnerRepoPages && repos.length < maxOwnerRepos; read++) {
              const a = yield* answer(as, "ownerRepos", { login: owner, ...(after === undefined ? {} : { after }) }, OwnerReposAnswer)
              const { pageInfo, nodes } = (yield* present(a.repositoryOwner, "no such owner")).repositories
              for (const node of nodes) {
                if (node !== null && node.viewerPermission !== null && pushPermissions.has(node.viewerPermission)) {
                  repos.push(node.nameWithOwner)
                }
              }
              if (!pageInfo.hasNextPage || pageInfo.endCursor === null) break
              after = pageInfo.endCursor
            }
            return repos.slice(0, maxOwnerRepos)
          }),
          owner,
        ),
      ),
    workflowFiles: (repo) =>
      lookup(
        "workflowFiles",
        repo,
        Effect.gen(function* () {
          const directory = `/repos/${repo}/contents/${workflowsDirectory}`
          const listed = yield* eachCredential(inRepo(repo), (credential) => rest(credential)(directory), ownerOfRepo(repo)).pipe(
            Effect.map((data): unknown => data),
            Effect.catchIf(
              (failure) => failure.reason === "not-found",
              () => Effect.succeed([]),
            ),
          )
          const entries = yield* Schema.decodeUnknownEffect(WorkflowDirectoryAnswer)(listed).pipe(
            Effect.mapError(() => unavailable("workflow directory answer does not match its schema")),
          )
          const workflows = entries.filter(
            (entry) => entry.type === "file" && /\.ya?ml$/i.test(entry.name) && entry.path === `${workflowsDirectory}/${entry.name}`,
          )
          const files: Array<WorkflowFile> = []
          const unread: Array<string> = workflows.slice(maxWorkflowFiles).map((entry) => entry.path)
          for (const entry of workflows.slice(0, maxWorkflowFiles)) {
            if (entry.size > maxWorkflowFileBytes) {
              unread.push(entry.path)
              continue
            }
            const read = yield* Effect.result(
              eachCredential(inRepo(repo), (credential) =>
                rest(credential)(`${directory}/${encodeURIComponent(entry.name)}`),
                ownerOfRepo(repo),
              ).pipe(
                Effect.flatMap((data) =>
                  Schema.decodeUnknownEffect(WorkflowFileAnswer)(data).pipe(
                    Effect.mapError(() => unavailable("workflow file answer does not match its schema")),
                  ),
                ),
              ),
            )
            const answer = Result.isSuccess(read) ? read.success : undefined
            const text =
              answer?.type === "file" && answer.path === entry.path && answer.encoding === "base64" && answer.content !== undefined
                ? utf8(answer.content)
                : undefined
            if (text === undefined) unread.push(entry.path)
            else files.push({ path: entry.path, text })
          }
          return { files, unread }
        }),
      ),
    variable: (ref) =>
      lookup(
        "variable",
        variableKey(ref),
        Effect.gen(function* () {
          const owner = ref.repo === undefined ? ref.org : repoVariables(ref.repo).owner
          if (owner === undefined) return yield* unavailable("a variable with no repo or org")
          const data = yield* eachCredential(credentials.forOwner(owner), (credential) => rest(credential)(variablePath(ref)), owner)
          const answer = yield* Schema.decodeUnknownEffect(VariableAnswer)(data).pipe(
            Effect.mapError(() => unavailable("variable answer does not match its schema")),
          )
          return answer.value
        }),
      ),
    refCommit: (repo, ref) =>
      ask("refCommit", `${repo}:${ref}`, inRepo(repo), "refCommit", { ...repoVariables(repo), ref }, RefCommitAnswer, (a) =>
        present(a.repository, "no such repo").pipe(
          Effect.flatMap((r) => present(r.ref, "no such ref")),
          Effect.flatMap((found) => {
            // GitHub falls back to a short-name match when the qualified name is missing.
            if (`${found.prefix}${found.name}` !== ref) return Effect.fail(notFound(`no ref ${ref}`))
            const target = found.target
            const commit =
              target?.__typename === "Commit"
                ? target.oid
                : target?.__typename === "Tag" && target.target?.__typename === "Commit"
                  ? target.target.oid
                  : undefined
            return commit !== undefined && Schema.is(CommitSha)(commit)
              ? Effect.succeed(commit)
              : Effect.fail(unavailable(`${ref} points to no commit`))
          }),
        ),
        ownerOfRepo(repo),
      ),
    commitExists: (repo, sha) =>
      ask("commitExists", `${repo}@${sha}`, inRepo(repo), "commitExists", { ...repoVariables(repo), oid: sha }, CommitExistsAnswer, (a) =>
        present(a.repository, "no such repo").pipe(Effect.map((r) => r.object?.__typename === "Commit")),
        ownerOfRepo(repo),
      ),
    viewer: (repo) =>
      ask(
        "viewer",
        repo ?? "viewer",
        repo === undefined ? credentials.unrouted : inRepo(repo),
        "viewer",
        {},
        ViewerAnswer,
        (a) => Effect.succeed(a.viewer.login),
        repo === undefined ? undefined : ownerOfRepo(repo),
      ),
    pullRequestFiles: (repo, number) =>
      lookup(
        "pullRequestFiles",
        `${repo}#${number}`,
        firstAnswer(inRepo(repo), (as) => Effect.gen(function* () {
          const page = (after: string | undefined) =>
            answer(
              as,
              "pullRequestFiles",
              { ...repoVariables(repo), number, ...(after === undefined ? {} : { after }) },
              PullRequestFilesAnswer,
            ).pipe(
              Effect.flatMap((a) => present(a.repository, "no such repo")),
              Effect.flatMap((r) => present(r.pullRequest, "no such pull request")),
              Effect.flatMap((pr) =>
                pr.files === null ? Effect.fail(unavailable("no file list")) : Effect.succeed({ ...pr, files: pr.files }),
              ),
            )
          const first = yield* page(undefined)
          const paths: Array<string> = []
          let renamed = 0
          let current = first
          for (let read = 1; ; read++) {
            if (current.headRefOid !== first.headRefOid) return yield* unavailable("the PR head moved between pages")
            for (const file of current.files.nodes) {
              paths.push(file.path)
              if (file.changeType === "RENAMED") renamed++
            }
            const { hasNextPage, endCursor } = current.files.pageInfo
            if (!hasNextPage || read === maxPullRequestFilePages) {
              const linked = new Set(yield* gitmodules(as, repo, first.headRefOid))
              const files: PullRequestFiles = {
                headSha: first.headRefOid,
                changedFiles: first.changedFiles,
                additions: first.additions,
                deletions: first.deletions,
                paths,
                renamed,
                submodules: paths.filter((path) => linked.has(path)),
                complete: !hasNextPage && paths.length >= first.changedFiles,
              }
              return files
            }
            if (endCursor === null) return yield* unavailable("a next page without a cursor")
            current = yield* page(endCursor)
          }
        }), ownerOfRepo(repo)),
      ),
    commitChecks: (repo, sha) =>
      ask("commitChecks", `${repo}@${sha}`, inRepo(repo), "commitChecks", { ...repoVariables(repo), oid: sha }, CommitChecksAnswer, (a) =>
        present(a.repository, "no such repo").pipe(
          Effect.flatMap((r) => present(r.object, "no such object")),
          Effect.flatMap((object) =>
            object.__typename === "Commit" ? Effect.succeed(object.statusCheckRollup ?? null) : Effect.fail(notFound("not a commit")),
          ),
          Effect.map((rollup) => {
            if (rollup === null) return { state: "none" as const, counts: [] }
            const counts = new Map<string, number>()
            for (const { state, count } of [
              ...(rollup.contexts.checkRunCountsByState ?? []),
              ...(rollup.contexts.statusContextCountsByState ?? []),
            ]) {
              if (count > 0) counts.set(state.toLowerCase(), (counts.get(state.toLowerCase()) ?? 0) + count)
            }
            return {
              state: rollupStates[rollup.state],
              counts: [...counts].map(([state, count]) => ({ state, count })),
            }
          }),
        ),
        ownerOfRepo(repo),
      ),
    compareBranch: (repo, branch, sha) =>
      lookup(
        "compareBranch",
        `${repo}:${branch}...${sha}`,
        firstAnswer(inRepo(repo), (as) => Effect.gen(function* () {
          const a = yield* answer(
            as,
            "compare",
            { ...repoVariables(repo), branch: `refs/heads/${branch}`, head: sha },
            CompareAnswer,
          )
          const repository = yield* present(a.repository, "no such repo")
          const ref = yield* present(repository.ref, "no such branch")
          const compare = yield* present(ref.compare, "no comparison")
          if (compare.headTarget.oid !== sha) return yield* unavailable("the comparison is not with the pushed commit")
          const baseTree = compare.baseTarget.tree?.id
          const headTree = compare.headTarget.tree?.id
          if (baseTree === undefined || headTree === undefined) return yield* unavailable("a side is not a commit")
          const changed = yield* changedPaths(as, baseTree, headTree)
          const comparison: BranchComparison = {
            baseSha: compare.baseTarget.oid,
            status: comparisonStates[compare.status],
            aheadBy: compare.aheadBy,
            behindBy: compare.behindBy,
            commits: compare.commits.nodes.map((c) => ({ sha: c.oid, headline: c.messageHeadline })),
            ...changed,
          }
          return comparison
        }), ownerOfRepo(repo)),
      ),
    workflowRun: (repo, runId) =>
      ask(
        "workflowRun",
        `${repo}/${runId}`,
        inRepo(repo),
        "workflowRun",
        { url: `https://github.com/${repo}/actions/runs/${runId}` },
        WorkflowRunAnswer,
        (a) => {
          const run = a.resource
          // Only the run asked for: a renamed repo's URL may resolve to another repo's page.
          if (
            run?.__typename !== "WorkflowRun" ||
            run.databaseId !== runId ||
            run.checkSuite?.repository.nameWithOwner !== repo ||
            run.event === undefined
          ) {
            return Effect.fail(notFound("no such workflow run"))
          }
          // A run without a file, as CodeQL default setup's, names its workflow by path.
          const workflows = `/${repo}/actions/workflows/`
          const resourcePath = run.workflow?.resourcePath
          const path =
            run.file?.path ??
            (resourcePath !== undefined && resourcePath.toLowerCase().startsWith(workflows) && resourcePath.length > workflows.length
              ? resourcePath.slice(workflows.length)
              : undefined)
          if (path === undefined) return Effect.fail(notFound("a workflow run whose workflow names no path"))
          // A ref under anything but refs/heads/ counts as a tag: a branch is what a rule may let through.
          const branch = run.checkSuite.branch
          const ref = branch === null ? undefined : { name: branch.name, tag: branch.prefix !== "refs/heads/" }
          const workflowName = run.workflow?.name !== undefined && run.workflow.name !== "" ? run.workflow.name : undefined
          const sameRepoPrs = (run.checkSuite.matchingPullRequests?.nodes ?? []).flatMap((node) =>
            node !== null && node.headRepository?.nameWithOwner === repo ? [node.number] : [],
          )
          const pr = sameRepoPrs.length === 1 ? sameRepoPrs[0] : undefined
          return Effect.succeed({
            event: run.event,
            path,
            ...(workflowName === undefined ? {} : { workflowName }),
            ...(ref === undefined ? {} : { ref }),
            ...(pr === undefined ? {} : { pr }),
          })
        },
        ownerOfRepo(repo),
      ),
    // REST, not GraphQL: every push to a frozen branch checks its freeze, and the vaulted token's GraphQL quota runs out apart from its REST one.
    pullRequestAutoMerge: (repo, number) =>
      lookup(
        "pullRequestAutoMerge",
        `${repo}#${number}`,
        eachCredential(inRepo(repo), (credential) => rest(credential)(`/repos/${repo}/pulls/${number}`), ownerOfRepo(repo)).pipe(
          Effect.flatMap((data) =>
            Schema.decodeUnknownEffect(PullRequestRestAnswer)(data).pipe(
              Effect.mapError(() => unavailable("pull request answer does not match its schema")),
            ),
          ),
          Effect.flatMap((pr) =>
            pr.base.repo.full_name !== repo || pr.number !== number
              ? Effect.fail(unavailable(`asked for ${repo}#${number}, GitHub answered ${pr.base.repo.full_name}#${pr.number}`))
              : Effect.succeed<PullRequestAutoMerge>({
                  state: pr.merged ? "merged" : pr.state,
                  autoMerge: pr.auto_merge !== null,
                  ...(pr.head.repo === null ? {} : { headRepo: pr.head.repo.full_name }),
                  headBranch: pr.head.ref,
                  labels: pr.labels.map((label) => label.name),
                }),
          ),
        ),
      ),
    pullRequestInMergeQueue: (repo, number) =>
      ask(
        "pullRequestInMergeQueue",
        `${repo}#${number}`,
        inRepo(repo),
        "pullRequestInMergeQueue",
        { ...repoVariables(repo), number },
        PullRequestInMergeQueueAnswer,
        (a) =>
          present(a.repository, "no such repo").pipe(
            Effect.flatMap((r) => present(r.pullRequest, "no such pull request")),
            Effect.map((pr) => pr.isInMergeQueue),
          ),
        ownerOfRepo(repo),
      ),
  })
}

const unconfigured = (lookup: string, key: string) =>
  Effect.fail(new ResolverError({ lookup, key, reason: "unavailable" }))

/** The resolver without a broker: every lookup fails, so every target that needs one stays unresolved. */
export const unavailableResolver: Resolver["Service"] = Resolver.of({
  node: (nodeId) => unconfigured("node", nodeId),
  pullRequest: (repo, number) => unconfigured("pullRequest", `${repo}#${number}`),
  issueLabels: (repo, number) => unconfigured("issueLabels", `${repo}#${number}`),
  issueText: (repo, number) => unconfigured("issueText", `${repo}#${number}`),
  defaultBranch: (repo) => unconfigured("defaultBranch", repo),
  labelNames: (labelIds) => unconfigured("labelNames", labelIds.join(",")),
  release: (repo, releaseId) => unconfigured("release", `${repo}/${releaseId}`),
  refCommit: (repo, ref) => unconfigured("refCommit", `${repo}:${ref}`),
  diff: (repo, base, head) => unconfigured("diff", `${repo}:${base}...${head}`),
  variable: (ref) => unconfigured("variable", variableKey(ref)),
  commitExists: (repo, sha) => unconfigured("commitExists", `${repo}@${sha}`),
  viewer: (repo) => unconfigured("viewer", repo ?? "viewer"),
  pullRequestFiles: (repo, number) => unconfigured("pullRequestFiles", `${repo}#${number}`),
  commitChecks: (repo, sha) => unconfigured("commitChecks", `${repo}@${sha}`),
  compareBranch: (repo, branch, sha) => unconfigured("compareBranch", `${repo}:${branch}...${sha}`),
  workflowRun: (repo, runId) => unconfigured("workflowRun", `${repo}/${runId}`),
  workflowFile: (repo, workflowId) => unconfigured("workflowFile", `${repo}/${workflowId}`),
  reviewAuthor: (repo, number, reviewId) => unconfigured("reviewAuthor", `${repo}#${number}/${reviewId}`),
  commentAuthor: (repo, kind, commentId) => unconfigured("commentAuthor", `${repo}/${kind}/${commentId}`),
  workflowFiles: (repo) => unconfigured("workflowFiles", repo),
  ownerRepos: (owner) => unconfigured("ownerRepos", owner),
  pullRequestAutoMerge: (repo, number) => unconfigured("pullRequestAutoMerge", `${repo}#${number}`),
  pullRequestInMergeQueue: (repo, number) => unconfigured("pullRequestInMergeQueue", `${repo}#${number}`),
})

/**
 * Makes resolvers. With `SCRO_GATE_PROXY_FETCH_URL` set, each one reads GitHub
 * through the proxy process; unset, each one fails every lookup, and building the
 * layer logs one warning. While the policy maps no credential, each one reads
 * with `githubLookupFallback` (`fallback.ts`), found as it is made.
 */
export class ReadThrough extends Context.Service<
  ReadThrough,
  {
    /**
     * A new resolver with a memo of its own: inside it, each lookup is fetched
     * at most once, using `routes` if the caller already resolved the credential map.
     * For an authorize call, each routed credential must also be a candidate.
     */
    readonly resolver: (
      map: CredentialMap,
      options?: { readonly routes?: LookupCredentials; readonly candidates?: ReadonlyArray<string> },
    ) => Effect.Effect<Resolver["Service"]>
  }
>()("@scro/web/server/github/read-through/resolver/ReadThrough") {
  static readonly layer = Layer.effect(
    ReadThrough,
    Effect.gen(function* () {
      const web = yield* WebConfig
      const { brokerFetchUrl, seamSecret, brokerCredentialId } = web
      if (brokerFetchUrl === undefined) {
        yield* Effect.logWarning(
          "SCRO_GATE_PROXY_FETCH_URL is not set: every GitHub lookup fails, so scro denies each action that needs one.",
        )
        return ReadThrough.of({ resolver: () => Effect.succeed(unavailableResolver) })
      }
      if (seamSecret === undefined) {
        return yield* new InvalidWebConfig({ message: "SCRO_GATE_PROXY_FETCH_URL needs SCRO_GATE_SEAM_SECRET" })
      }
      const config = yield* makeBrokerFetchConfig({
        url: brokerFetchUrl,
        secret: seamSecret,
        ...(brokerCredentialId === undefined ? {} : { credentialId: brokerCredentialId }),
      })
      const graphql = brokerGraphql(config)
      const rest = brokerRest(config)
      const proxyCredentials = yield* ProxyCredentials
      // The fallback serves only a map that names no credential, so only then is it read (C149).
      const fallback = githubLookupFallback.pipe(
        Effect.provideService(WebConfig, web),
        Effect.provideService(ProxyCredentials, proxyCredentials),
      )
      return ReadThrough.of({
        resolver: (map, { routes, candidates } = {}) =>
          Effect.gen(function* () {
            const mapsNone = (map.credentials ?? []).length === 0 && map.readCredential === undefined
            const lookups = routes ?? lookupCredentials(map, mapsNone ? yield* fallback : undefined)
            // On a proxy 403 refusal, check once per resolver whether the credential is in the vault.
            const held = yield* Effect.cached(
              Effect.result(proxyCredentials.list).pipe(
                Effect.map(Result.map((list) => new Set(list.filter((c) => c.gate === "github").map((c) => c.id)))),
              ),
            )
            const checkMissing = (credentialId: string, effect: Effect.Effect<unknown, FetchFailed>): Effect.Effect<unknown, FetchFailed> =>
              effect.pipe(
                Effect.catchIf(
                  (failure) => failure.retryable === false && failure.proxyCode !== "vault_locked",
                  (failure) => {
                    const missing = new FetchFailed({
                      reason: "unavailable",
                      detail: missingCredentialDetail(map, credentialId),
                      retryable: false,
                      credential: failure.credential ?? credentialId,
                      ...(failure.from === undefined ? {} : { from: failure.from }),
                      ...(failure.method === undefined ? {} : { method: failure.method }),
                      ...(failure.path === undefined ? {} : { path: failure.path }),
                      ...(failure.proxyStatus === undefined ? {} : { proxyStatus: failure.proxyStatus }),
                      ...(failure.proxyCode === undefined ? {} : { proxyCode: failure.proxyCode }),
                    })
                    if (failure.proxyCode === "credential_retired" || failure.proxyCode === "credential_unknown") {
                      return Effect.fail(missing)
                    }
                    return Effect.flatMap(held, (listed) =>
                      Result.isSuccess(listed) && !listed.success.has(credentialId) ? Effect.fail(missing) : Effect.fail(failure),
                    )
                  },
                ),
              )
            const checkedGraphql: CredentialGraphql = (id) => (query, variables) => checkMissing(id, graphql(id)(query, variables))
            const checkedRest: CredentialRest = (id) => (path) => checkMissing(id, rest(id)(path))
            return brokerResolver(memoize(checkedGraphql), memoizeRest(checkedRest), lookups, candidates)
          }),
      })
    }),
  )

  /** Every resolver is `resolver`, without a memo: for tests that change GitHub between lookups. */
  static readonly layerFixed = (resolver: Resolver["Service"]) =>
    Layer.succeed(ReadThrough, ReadThrough.of({ resolver: () => Effect.succeed(resolver) }))
}

/**
 * Runs `effect` with the current policy's lookup credentials and a fresh memo.
 */
export const withFreshResolver = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.provideServiceEffect(
    effect,
    Resolver,
    Effect.gen(function* () {
      const policy = yield* (yield* PolicySource).current
      return yield* (yield* ReadThrough).resolver(policy)
    }),
  )
