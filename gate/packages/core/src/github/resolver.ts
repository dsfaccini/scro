/**
 * Read-through lookups: the classifier fills in targets a request names only
 * indirectly (a GraphQL node id, a PR number, a label id, a release id), and
 * `intent-facts.ts` looks up what the approval page shows (a PR's files, CI at
 * a commit, what a push changes). The live implementation calls the proxy process's read-through fetch
 * (`proxy/docs/seam.md` section 2) with the documents in
 * `read-through.ts`, and lives in `apps/web/src/server/github/read-through/`; core
 * holds the interface and an in-memory fake for tests.
 *
 * Every lookup fails with `ResolverError`. Callers fail closed on it: the
 * target stays unresolved and the evaluator denies the action.
 */
import { Context, Effect, Layer, Schema } from "effect"
import type { CommitSha, Owner, RepoName } from "./classified-action"

/** Where a read-through lookup credential came from. */
export const LookupCredentialSource = Schema.Literals(["map", "read", "fallback"])
export type LookupCredentialSource = typeof LookupCredentialSource.Type

/** One credential attempt made for a read-through lookup. */
export const LookupAttempt = Schema.Struct({
  credential: Schema.optionalKey(Schema.String),
  from: Schema.optionalKey(LookupCredentialSource),
  method: Schema.optionalKey(Schema.String),
  /** REST path, or the persisted query name for GraphQL; never the document or variables. */
  path: Schema.optionalKey(Schema.String),
  proxyStatus: Schema.optionalKey(Schema.Int),
  proxyCode: Schema.optionalKey(Schema.String),
  reason: Schema.Literals(["not-found", "unavailable"]),
  detail: Schema.optionalKey(Schema.String),
  retryable: Schema.optionalKey(Schema.Boolean),
})
export type LookupAttempt = typeof LookupAttempt.Type

export class ResolverError extends Schema.TaggedError<ResolverError>()("ResolverError", {
  lookup: Schema.String,
  key: Schema.String,
  reason: Schema.Literals(["not-found", "unavailable"]),
  /** What failed, for a deny to name: never a body or a secret. Absent when the resolver cannot say. */
  detail: Schema.optionalKey(Schema.String),
  /** When the limit `detail` names frees up, epoch ms: GitHub's rate limit or the fetch budget. */
  retryAt: Schema.optionalKey(Schema.Number),
  /** `false` when sending the same request again cannot help, such as a proxy 403 refusal or a missing vaulted credential. */
  retryable: Schema.optionalKey(Schema.Boolean),
  /** Structured fields for the primary failed attempt. */
  credential: Schema.optionalKey(Schema.String),
  from: Schema.optionalKey(LookupCredentialSource),
  method: Schema.optionalKey(Schema.String),
  path: Schema.optionalKey(Schema.String),
  proxyStatus: Schema.optionalKey(Schema.Int),
  proxyCode: Schema.optionalKey(Schema.String),
  /** Every credential attempt tried when a lookup failed across one or more credentials. */
  attempts: Schema.optionalKey(Schema.Array(LookupAttempt)),
}) {}

export interface NodeInfo {
  /** GraphQL `__typename`, e.g. `PullRequest`, `Issue`, `Label`, `Ref`, `User`. */
  readonly type: string
  /** The repo the node belongs to. Absent for nodes outside a repo: users, organizations, environments. */
  readonly repo?: RepoName
  /** Login of a `User` or `Organization` node, lower-cased. */
  readonly login?: Owner
  /**
   * PR, issue or discussion number: the node's own, or that of the PR, issue or
   * discussion it belongs to (review, review comment, review thread, comment).
   */
  readonly number?: number
  /** A `Ref`'s fully qualified name (`refs/heads/main`), or a `Label`'s or `Environment`'s name. */
  readonly name?: string
  /** A `PullRequestReview` or comment node's author: the login lower-cased, a GitHub App's account as `name[bot]`. */
  readonly author?: string
}

/** Which REST comment endpoint `commentAuthor` reads. */
export type RestCommentKind = "issue" | "review" | "commit"

/** A review author's login as rules match it: lower-cased, a GitHub App's account (`Bot`) as `name[bot]`. */
export const reviewAuthorLogin = (type: string, login: string): string => {
  const lower = login.toLowerCase()
  return type === "Bot" && !lower.endsWith("[bot]") ? `${lower}[bot]` : lower
}

export interface PullRequestInfo {
  readonly base: string
  /** The base branch's head now; absent where a lookup does not give it. */
  readonly baseSha?: CommitSha
  readonly headSha: CommitSha
  readonly title: string
  readonly labels: ReadonlyArray<string>
}

/** One asset of a release, as GitHub's REST release lists it. */
export interface ReleaseAsset {
  readonly id: number
  readonly name: string
  /** Bytes. */
  readonly size: number
  /** `sha256:<hex>` of the content; absent for assets GitHub has no digest for. */
  readonly digest?: string
  /** `uploaded`, or `open` while an upload is unfinished. */
  readonly state: string
  /** ISO 8601 time of the last change to the asset. */
  readonly updatedAt: string
}

export interface ReleaseInfo {
  readonly draft: boolean
  readonly tag: string
  /**
   * The branch or commit SHA GitHub creates the tag from when the release is
   * published and the tag does not exist yet.
   */
  readonly targetCommitish: string
  readonly assets: ReadonlyArray<ReleaseAsset>
  /** The release notes (agent-written); absent when it has none. */
  readonly notes?: string
}

/** What a PR changes, as GitHub lists it for the PR's current head. */
export interface PullRequestFiles {
  /** The head GitHub listed the files for. */
  readonly headSha: CommitSha
  readonly changedFiles: number
  readonly additions: number
  readonly deletions: number
  /** Changed paths in GitHub's order; a rename lists only its new path. */
  readonly paths: ReadonlyArray<string>
  /** How many of `paths` are renames: GitHub does not give their old paths. */
  readonly renamed: number
  /**
   * The paths among `paths` that the head's `.gitmodules` lists: submodules
   * (spar-08 §6), whose bump GitHub shows as a one-line patch.
   */
  readonly submodules: ReadonlyArray<string>
  /** `paths` lists every changed file. */
  readonly complete: boolean
}

/**
 * Whether GitHub merges a PR on its own, and the branch it would merge (D176).
 * GitHub merges whatever head the branch has when the PR's requirements pass.
 * Whether the PR is in a merge queue is `pullRequestInMergeQueue`: REST does
 * not show it.
 */
export interface PullRequestAutoMerge {
  readonly state: "open" | "closed" | "merged"
  /** GitHub's auto-merge is on. */
  readonly autoMerge: boolean
  /** The repo the head branch lives in; absent when GitHub no longer has it (a deleted fork). */
  readonly headRepo?: RepoName
  readonly headBranch: string
  /** The PR's labels, as GitHub names them. */
  readonly labels: ReadonlyArray<string>
}

/** One file of a diff between two commits. */
export interface DiffFile {
  readonly path: string
  /** A rename's old path. */
  readonly previousPath?: string
  /** GitHub's word: `added`, `modified`, `removed`, `renamed`, … */
  readonly status: string
  readonly additions: number
  readonly deletions: number
  /** The unified diff hunks; absent for a binary file or one GitHub finds too large. */
  readonly patch?: string
}

/** What changes from the merge base of two commits to the second one (`compare base...head`). */
export interface CommitDiff {
  readonly files: ReadonlyArray<DiffFile>
  /** `files` lists every changed file: GitHub lists at most 300. */
  readonly complete: boolean
}

/**
 * Where a variable lives (D178): a repo, a repo's environment, or an org, and
 * whose variables: GitHub Actions' or the Copilot coding agent's.
 */
export interface VariableRef {
  readonly store: "actions" | "agents"
  readonly repo?: RepoName
  readonly environment?: string
  readonly org?: Owner
  /** Upper-case, as GitHub stores it. */
  readonly name: string
}

/** One line naming a variable: `actions octo/hello env prod DEPLOY_HOST`. */
export const variableKey = (ref: VariableRef): string =>
  [ref.store, ref.repo ?? `org ${ref.org ?? ""}`, ...(ref.environment === undefined ? [] : [`env ${ref.environment}`]), ref.name].join(" ")

/** An issue's or PR's title and body: what a bot assigned to it or asked for its review reads. */
export interface IssueText {
  readonly title: string
  /** Empty when the issue or PR has no body. */
  readonly body: string
}

/** One workflow file as the repo's default branch has it. */
export interface WorkflowFile {
  /** e.g. `.github/workflows/deploy.yml`. */
  readonly path: string
  readonly text: string
}

/** A repo's workflow files on its default branch, for chatops discovery (spar-07 H5). */
export interface WorkflowFiles {
  readonly files: ReadonlyArray<WorkflowFile>
  /** Paths of workflow files scro did not read: too large, not UTF-8 text, or past the most it reads. */
  readonly unread: ReadonlyArray<string>
}

/** A workflow run: what triggered it, its workflow file, and the branch or tag it ran on. */
export interface WorkflowRunInfo {
  /** The triggering event, e.g. `pull_request`, `push`, `workflow_dispatch`. */
  readonly event: string
  /**
   * The workflow file's path, e.g. `.github/workflows/ci.yml`. A run without
   * a file, as CodeQL default setup's (`event: dynamic`), has the workflow's
   * path GitHub gives it instead, e.g. `github-code-scanning/codeql`.
   */
  readonly path: string
  /** The workflow's display name on GitHub, e.g. `CI Review`. Absent when unavailable. */
  readonly workflowName?: string
  /**
   * The branch or tag the run ran on, as its check suite names it: `tag`
   * when the ref is under `refs/tags/`. Absent when GitHub names none.
   */
  readonly ref?: { readonly name: string; readonly tag: boolean }
  /**
   * The open same-repo pull request whose head matches the run's check suite
   * (`CheckSuite.matchingPullRequests`), when uniquely matched.
   */
  readonly pr?: number
}

/** GitHub's combined state of a commit's check runs and commit statuses; `none` when it has neither. */
export type CheckState = "success" | "failure" | "error" | "pending" | "expected" | "none"

/** CI at one commit. */
export interface CommitChecks {
  readonly state: CheckState
  /** Check runs and commit statuses per GitHub state, lower-cased, e.g. `success`, `in_progress`. No zero counts. */
  readonly counts: ReadonlyArray<{ readonly state: string; readonly count: number }>
}

/** What moving a branch to a commit changes: `compare <branch>...<sha>` and the paths whose content differs. */
export interface BranchComparison {
  /** The branch head now. */
  readonly baseSha: CommitSha
  readonly status: "ahead" | "behind" | "diverged" | "identical"
  /** Commits the new commit has that the branch does not. */
  readonly aheadBy: number
  /** Commits on the branch the new commit does not have: moving the branch drops them. */
  readonly behindBy: number
  /** The first commits ahead, oldest first, with their message headline (agent-written). */
  readonly commits: ReadonlyArray<{ readonly sha: CommitSha; readonly headline: string }>
  /** Paths whose content differs between the branch head and the new commit. */
  readonly paths: ReadonlyArray<string>
  /** The paths among `paths` that are a submodule (a gitlink) on either side (spar-08 §6). */
  readonly submodules: ReadonlyArray<string>
  /** `paths` lists every changed path. */
  readonly complete: boolean
}

/** The most repos `ownerRepos` lists for one owner. */
export const maxOwnerRepos = 100

export class Resolver extends Context.Service<
  Resolver,
  {
    node(nodeId: string): Effect.Effect<NodeInfo, ResolverError>
    pullRequest(repo: RepoName, number: number): Effect.Effect<PullRequestInfo, ResolverError>
    /** Labels on an issue or PR. A PR is an issue, so this covers both. */
    issueLabels(repo: RepoName, number: number): Effect.Effect<ReadonlyArray<string>, ResolverError>
    /** An issue's or PR's title and body as GitHub has them now (persona-02 §1). */
    issueText(repo: RepoName, number: number): Effect.Effect<IssueText, ResolverError>
    defaultBranch(repo: RepoName): Effect.Effect<string, ResolverError>
    /** Names for label node ids, in the order given. Fails if any id is unknown. */
    labelNames(labelIds: ReadonlyArray<string>): Effect.Effect<ReadonlyArray<string>, ResolverError>
    release(repo: RepoName, releaseId: number): Effect.Effect<ReleaseInfo, ResolverError>
    /**
     * The commit a branch or tag points to, by its qualified name
     * (`refs/heads/main`, `refs/tags/v1`); an annotated tag gives its commit.
     * Fails with `not-found` when there is no such ref.
     */
    refCommit(repo: RepoName, ref: string): Effect.Effect<CommitSha, ResolverError>
    commitExists(repo: RepoName, sha: CommitSha): Effect.Effect<boolean, ResolverError>
    /** Login of the user the vaulted token belongs to (for `repo`'s owner when named). */
    viewer(repo?: RepoName): Effect.Effect<Owner, ResolverError>
    /** The PR's changed files and line counts at its current head. */
    pullRequestFiles(repo: RepoName, number: number): Effect.Effect<PullRequestFiles, ResolverError>
    /** CI at a commit. Fails with `not-found` when the repo has no such commit. */
    commitChecks(repo: RepoName, sha: CommitSha): Effect.Effect<CommitChecks, ResolverError>
    /** What moving `branch` to `sha` changes. Fails when either is unknown to GitHub. */
    compareBranch(repo: RepoName, branch: string, sha: CommitSha): Effect.Effect<BranchComparison, ResolverError>
    /** A workflow run by its REST id (D123). */
    workflowRun(repo: RepoName, runId: number): Effect.Effect<WorkflowRunInfo, ResolverError>
    /** A workflow's file path by its REST id, e.g. `.github/workflows/deploy.yml`. */
    workflowFile(repo: RepoName, workflowId: number): Effect.Effect<string, ResolverError>
    /** A PR review's author by its REST id: the login lower-cased, a GitHub App's account as `name[bot]`. */
    reviewAuthor(repo: RepoName, number: number, reviewId: number): Effect.Effect<string, ResolverError>
    /** A comment's author by its REST id: the login lower-cased, a GitHub App's account as `name[bot]`. */
    commentAuthor(repo: RepoName, kind: RestCommentKind, commentId: number): Effect.Effect<string, ResolverError>
    /**
     * The `.yml` and `.yaml` files in `.github/workflows/` on the default
     * branch, the ones GitHub runs (spar-07 H5). None when the repo has no
     * such directory.
     */
    workflowFiles(repo: RepoName): Effect.Effect<WorkflowFiles, ResolverError>
    /**
     * The owner's repos the token can push to, not archived, the most
     * recently pushed first, at most `maxOwnerRepos` (spar-07 H9's workflow
     * scan).
     */
    ownerRepos(owner: Owner): Effect.Effect<ReadonlyArray<RepoName>, ResolverError>
    /** The patch from the merge base of `base` and `head` to `head` (spar-07 H8). */
    diff(repo: RepoName, base: CommitSha, head: CommitSha): Effect.Effect<CommitDiff, ResolverError>
    /** A variable's value now (D178). Fails `not-found` when it is not set. */
    variable(ref: VariableRef): Effect.Effect<string, ResolverError>
    /** The PR's state, whether GitHub's auto-merge is on, its head branch and its labels (D176). */
    pullRequestAutoMerge(repo: RepoName, number: number): Effect.Effect<PullRequestAutoMerge, ResolverError>
    /** Whether the PR is in GitHub's merge queue now. */
    pullRequestInMergeQueue(repo: RepoName, number: number): Effect.Effect<boolean, ResolverError>
  }
>()("@scro/core/Resolver") {
  /** An in-memory resolver over fixed data. Missing entries fail with `not-found`. */
  static readonly layerInMemory = (data: InMemoryResolverData) =>
    Layer.succeed(Resolver, inMemoryResolver(data))
}

export interface InMemoryResolverData {
  readonly nodes?: ReadonlyArray<NodeInfo & { readonly id: string }>
  readonly pullRequests?: ReadonlyArray<
    PullRequestInfo & { readonly repo: RepoName; readonly number: number }
  >
  readonly issues?: ReadonlyArray<{
    readonly repo: RepoName
    readonly number: number
    readonly labels: ReadonlyArray<string>
  }>
  readonly issueTexts?: ReadonlyArray<IssueText & { readonly repo: RepoName; readonly number: number }>
  readonly defaultBranches?: ReadonlyArray<{ readonly repo: RepoName; readonly branch: string }>
  readonly labels?: ReadonlyArray<{ readonly id: string; readonly name: string }>
  readonly releases?: ReadonlyArray<
    ReleaseInfo & { readonly repo: RepoName; readonly id: number }
  >
  readonly commits?: ReadonlyArray<{ readonly repo: RepoName; readonly sha: CommitSha }>
  /** Branches and tags by qualified name, e.g. `refs/tags/v1`, with the commit each points to. */
  readonly refs?: ReadonlyArray<{ readonly repo: RepoName; readonly ref: string; readonly sha: CommitSha }>
  readonly viewer?: Owner
  /** Per-owner viewer logins for multi-credential tests; falls back to `viewer`. */
  readonly viewers?: ReadonlyArray<{ readonly owner: Owner; readonly login: Owner }>
  /** A missing `submodules` is none. */
  readonly pullRequestFiles?: ReadonlyArray<
    Omit<PullRequestFiles, "submodules"> & {
      readonly repo: RepoName
      readonly number: number
      readonly submodules?: ReadonlyArray<string>
    }
  >
  readonly checks?: ReadonlyArray<CommitChecks & { readonly repo: RepoName; readonly sha: CommitSha }>
  /** A missing `submodules` is none. */
  readonly comparisons?: ReadonlyArray<
    Omit<BranchComparison, "submodules"> & {
      readonly repo: RepoName
      readonly branch: string
      readonly sha: CommitSha
      readonly submodules?: ReadonlyArray<string>
    }
  >
  readonly workflowRuns?: ReadonlyArray<WorkflowRunInfo & { readonly repo: RepoName; readonly id: number }>
  readonly workflows?: ReadonlyArray<{ readonly repo: RepoName; readonly id: number; readonly path: string }>
  readonly reviews?: ReadonlyArray<{ readonly repo: RepoName; readonly number: number; readonly id: number; readonly author: string }>
  readonly comments?: ReadonlyArray<{ readonly repo: RepoName; readonly kind: RestCommentKind; readonly id: number; readonly author: string }>
  readonly workflowFiles?: ReadonlyArray<WorkflowFile & { readonly repo: RepoName }>
  /** Each owner's repos, as `ownerRepos` lists them. */
  readonly ownerRepos?: ReadonlyArray<{ readonly owner: Owner; readonly repos: ReadonlyArray<RepoName> }>
  /** A missing `labels` is the PR's in `pullRequests`, else none. */
  readonly autoMerges?: ReadonlyArray<
    Omit<PullRequestAutoMerge, "labels"> & { readonly repo: RepoName; readonly number: number; readonly labels?: ReadonlyArray<string> }
  >
  /** The PRs in a merge queue. */
  readonly mergeQueue?: ReadonlyArray<{ readonly repo: RepoName; readonly number: number }>
  readonly variables?: ReadonlyArray<VariableRef & { readonly value: string }>
  readonly diffs?: ReadonlyArray<
    CommitDiff & { readonly repo: RepoName; readonly base: CommitSha; readonly head: CommitSha }
  >
}

const found = <A>(lookup: string, key: string, value: A | undefined) =>
  value === undefined
    ? Effect.fail(new ResolverError({ lookup, key, reason: "not-found" }))
    : Effect.succeed(value)

/** The resolver `Resolver.layerInMemory` provides. Missing entries fail with `not-found`. */
export const inMemoryResolver = (data: InMemoryResolverData): Resolver["Service"] => ({
  node: (nodeId) => {
    const node = data.nodes?.find((n) => n.id === nodeId)
    return found(
      "node",
      nodeId,
      node === undefined
        ? undefined
        : {
            type: node.type,
            ...(node.repo === undefined ? {} : { repo: node.repo }),
            ...(node.login === undefined ? {} : { login: node.login }),
            ...(node.number === undefined ? {} : { number: node.number }),
            ...(node.name === undefined ? {} : { name: node.name }),
            ...(node.author === undefined ? {} : { author: node.author }),
          },
    )
  },
  pullRequest: (repo, number) => {
    const pr = data.pullRequests?.find((p) => p.repo === repo && p.number === number)
    return found(
      "pullRequest",
      `${repo}#${number}`,
      pr === undefined
        ? undefined
        : {
            base: pr.base,
            ...(pr.baseSha === undefined ? {} : { baseSha: pr.baseSha }),
            headSha: pr.headSha,
            title: pr.title,
            labels: pr.labels,
          },
    )
  },
  issueLabels: (repo, number) => {
    const issue =
      data.issues?.find((i) => i.repo === repo && i.number === number) ??
      data.pullRequests?.find((p) => p.repo === repo && p.number === number)
    return found("issueLabels", `${repo}#${number}`, issue?.labels)
  },
  issueText: (repo, number) => {
    const issue = data.issueTexts?.find((i) => i.repo === repo && i.number === number)
    return found("issueText", `${repo}#${number}`, issue === undefined ? undefined : { title: issue.title, body: issue.body })
  },
  defaultBranch: (repo) =>
    found("defaultBranch", repo, data.defaultBranches?.find((d) => d.repo === repo)?.branch),
  labelNames: (labelIds) =>
    Effect.forEach(labelIds, (id) =>
      found("labelNames", id, data.labels?.find((l) => l.id === id)?.name),
    ),
  release: (repo, releaseId) => {
    const release = data.releases?.find((r) => r.repo === repo && r.id === releaseId)
    return found(
      "release",
      `${repo}/${releaseId}`,
      release === undefined
        ? undefined
        : {
            draft: release.draft,
            tag: release.tag,
            targetCommitish: release.targetCommitish,
            assets: release.assets,
            ...(release.notes === undefined ? {} : { notes: release.notes }),
          },
    )
  },
  refCommit: (repo, ref) =>
    found("refCommit", `${repo}:${ref}`, data.refs?.find((r) => r.repo === repo && r.ref === ref)?.sha),
  commitExists: (repo, sha) =>
    Effect.succeed(data.commits?.some((c) => c.repo === repo && c.sha === sha) ?? false),
  viewer: (repo) => {
    const owner = repo === undefined ? undefined : repo.slice(0, repo.indexOf("/"))
    const scoped = owner === undefined ? undefined : data.viewers?.find((v) => v.owner === owner)?.login
    return found("viewer", repo ?? "viewer", scoped ?? data.viewer)
  },
  pullRequestFiles: (repo, number) => {
    const files = data.pullRequestFiles?.find((f) => f.repo === repo && f.number === number)
    return found(
      "pullRequestFiles",
      `${repo}#${number}`,
      files === undefined
        ? undefined
        : {
            headSha: files.headSha,
            changedFiles: files.changedFiles,
            additions: files.additions,
            deletions: files.deletions,
            paths: files.paths,
            renamed: files.renamed,
            submodules: files.submodules ?? [],
            complete: files.complete,
          },
    )
  },
  commitChecks: (repo, sha) => {
    const checks = data.checks?.find((c) => c.repo === repo && c.sha === sha)
    return found(
      "commitChecks",
      `${repo}@${sha}`,
      checks === undefined ? undefined : { state: checks.state, counts: checks.counts },
    )
  },
  compareBranch: (repo, branch, sha) => {
    const comparison = data.comparisons?.find((c) => c.repo === repo && c.branch === branch && c.sha === sha)
    return found(
      "compareBranch",
      `${repo}:${branch}...${sha}`,
      comparison === undefined
        ? undefined
        : {
            baseSha: comparison.baseSha,
            status: comparison.status,
            aheadBy: comparison.aheadBy,
            behindBy: comparison.behindBy,
            commits: comparison.commits,
            paths: comparison.paths,
            submodules: comparison.submodules ?? [],
            complete: comparison.complete,
          },
    )
  },
  workflowRun: (repo, runId) => {
    const run = data.workflowRuns?.find((r) => r.repo === repo && r.id === runId)
    return found(
      "workflowRun",
      `${repo}/${runId}`,
      run === undefined
        ? undefined
        : {
            event: run.event,
            path: run.path,
            ...(run.workflowName === undefined ? {} : { workflowName: run.workflowName }),
            ...(run.ref === undefined ? {} : { ref: run.ref }),
            ...(run.pr === undefined ? {} : { pr: run.pr }),
          },
    )
  },
  workflowFile: (repo, workflowId) =>
    found(
      "workflowFile",
      `${repo}/${workflowId}`,
      data.workflows?.find((w) => w.repo === repo && w.id === workflowId)?.path,
    ),
  reviewAuthor: (repo, number, reviewId) =>
    found(
      "reviewAuthor",
      `${repo}#${number}/${reviewId}`,
      data.reviews?.find((r) => r.repo === repo && r.number === number && r.id === reviewId)?.author,
    ),
  commentAuthor: (repo, kind, commentId) =>
    found(
      "commentAuthor",
      `${repo}/${kind}/${commentId}`,
      data.comments?.find((c) => c.repo === repo && c.kind === kind && c.id === commentId)?.author,
    ),
  workflowFiles: (repo) =>
    Effect.succeed({
      files: (data.workflowFiles ?? []).filter((f) => f.repo === repo).map((f) => ({ path: f.path, text: f.text })),
      unread: [],
    }),
  ownerRepos: (owner) => found("ownerRepos", owner, data.ownerRepos?.find((o) => o.owner === owner)?.repos),
  diff: (repo, base, head) => {
    const diff = data.diffs?.find((d) => d.repo === repo && d.base === base && d.head === head)
    return found(
      "diff",
      `${repo}:${base}...${head}`,
      diff === undefined ? undefined : { files: diff.files, complete: diff.complete },
    )
  },
  variable: (ref) =>
    found("variable", variableKey(ref), data.variables?.find((v) => variableKey(v) === variableKey(ref))?.value),
  pullRequestAutoMerge: (repo, number) => {
    const pr = data.autoMerges?.find((p) => p.repo === repo && p.number === number)
    return found(
      "pullRequestAutoMerge",
      `${repo}#${number}`,
      pr === undefined
        ? undefined
        : {
            state: pr.state,
            autoMerge: pr.autoMerge,
            ...(pr.headRepo === undefined ? {} : { headRepo: pr.headRepo }),
            headBranch: pr.headBranch,
            labels: pr.labels ?? data.pullRequests?.find((p) => p.repo === repo && p.number === number)?.labels ?? [],
          },
    )
  },
  pullRequestInMergeQueue: (repo, number) => {
    const pr = data.autoMerges?.find((p) => p.repo === repo && p.number === number)
    return found(
      "pullRequestInMergeQueue",
      `${repo}#${number}`,
      pr === undefined ? undefined : (data.mergeQueue?.some((q) => q.repo === repo && q.number === number) ?? false),
    )
  },
})
