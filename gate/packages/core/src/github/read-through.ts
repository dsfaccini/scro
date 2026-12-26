/**
 * The GraphQL documents the live `Resolver` sends through the proxy process's
 * read-through fetch (`proxy/docs/seam.md` section 2).
 *
 * The proxy process allows a read-through `POST` only when the SHA-256 of the request's
 * `query` string is in its fixed set (D44); variables are free. The proxy process's set
 * is `readThroughHashes`, and the resolver sends each document byte for byte.
 * Editing a document changes its hash, so the proxy process's set must change with it:
 * regenerate `deploy/proxy-gate.env.example` with
 * `bun apps/web/scripts/proxy-gate-env.ts`.
 *
 * The lookups that are not persisted queries are REST `GET`s through the
 * fetch, allowed by the proxy process's `FETCH_PATHS`
 * (`apps/web/src/server/github/read-through/broker-env.ts`): among them
 * `release`, since GraphQL has no `target_commitish`, and `defaultBranch`,
 * `GET /repos/{owner}/{repo}`'s `default_branch`, since a push to any branch
 * needs it and the vaulted token's GraphQL quota runs out apart from its
 * REST one; and `pullRequestAutoMerge`, `GET /repos/{owner}/{repo}/pulls/{number}`'s
 * `state`, `merged`, `auto_merge`, `head` and `labels`, since every push to a
 * frozen branch checks its freeze.
 *
 * How each answer maps to the `Resolver` result:
 *
 * - `node` → `NodeInfo`. `type` is `__typename`. `repo` is the first
 *   `nameWithOwner` found at `nameWithOwner`, `repository`, `protectedRepository`,
 *   `discussion.repository`, `checkSuite.repository` or `source` (a ruleset on a
 *   repo), lower-cased. `login` is `login` or `source.login`, lower-cased.
 *   `number` is `number`, `pullRequest.number`, `issue.number` or
 *   `discussion.number`. `name` is `prefix + name` for a `Ref`, else `name`.
 *   `author` is a `PullRequestReview` or comment node's `author.login`,
 *   lower-cased, with `[bot]` after a `Bot`'s.
 * - `pullRequest` → `PullRequestInfo`: `baseRefName`, `headRefOid`, `title`,
 *   label names. Fails when `labels.totalCount` exceeds the names returned.
 * - `issueLabels` → label names of the issue or PR, with the same truncation check.
 * - `issueText` → `IssueText`: the issue's or PR's `title` and `body`.
 * - `labelNames` → `name` per id, in the order asked; a `null` node fails.
 * - `refCommit` → the commit `ref(qualifiedName:)` points to: its target when
 *   that is a `Commit`, the target of a `Tag` that points to a `Commit`. A
 *   missing ref fails `not-found`; a ref whose `prefix` and `name` are not the
 *   qualified name asked for (GitHub falls back to short names), or that points
 *   to anything else, fails too.
 * - `commitExists` → whether `object` is a `Commit`.
 * - `viewer` → `viewer.login`, lower-cased.
 * - `pullRequestFiles` → `PullRequestFiles`: `headRefOid`, `changedFiles`,
 *   `additions`, `deletions`, and each file's `path`, 100 per page through
 *   `$after`, at most 10 pages. A page with another `headRefOid` fails: the
 *   head moved while scro read. `changeType: RENAMED` counts as `renamed`. Then
 *   `gitmodules` at `headRefOid`; the changed paths its `path` keys list are
 *   `submodules` (spar-08 §6).
 * - `gitmodules` → the text of `.gitmodules` at a commit, the one file whose
 *   contents a query reads; none when the commit has no such file. A
 *   truncated text or an object that is not a commit fails.
 * - `commitChecks` → `CommitChecks`: `statusCheckRollup.state` lower-cased
 *   (`none` when the rollup is null), and the non-zero check run and commit
 *   status counts by state. An object that is not a commit fails.
 * - `compare` → `BranchComparison`, with `trees`: `ref(refs/heads/<branch>)`
 *   compared with the commit gives status, ahead and behind counts, the first
 *   100 commits ahead (`oid`, `messageHeadline`) and the root tree of each
 *   side. `trees` then walks both trees breadth first, 100 trees per fetch,
 *   descending only into entries whose `oid` differs; a differing blob or
 *   submodule is a changed path, and a submodule on either side is one of
 *   `submodules`. After 20 fetches or 3000 paths it stops and
 *   the comparison is not `complete`. Only names, types and object ids are
 *   read, never file contents.
 * - `workflowRun` → `WorkflowRunInfo` for `resource(url:)` of the run's page
 *   (`https://github.com/{owner}/{repo}/actions/runs/{id}`, the only way
 *   GraphQL finds a run by its REST id): `event`, `file.path`, the check
 *   suite's `branch`, a branch's or a tag's ref by its `prefix` (a tag's
 *   run names `refs/tags/`). A run without a file, such as CodeQL default
 *   setup's (`event: dynamic`), takes its path from the workflow's
 *   `resourcePath` after the repo's `/actions/workflows/`
 *   (`github-code-scanning/codeql`). Anything but a `WorkflowRun` of that
 *   repo with that `databaseId`, or a run whose workflow is in no such path,
 *   fails `not-found`.
 * - `ownerRepos` → the owner's repos that are not archived, the most recently
 *   pushed first, 100 per page, kept when `viewerPermission` is `ADMIN`,
 *   `MAINTAIN` or `WRITE`, `nameWithOwner` lower-cased, until `maxOwnerRepos`.
 *   A missing owner fails `not-found`. Names only, no contents.
 * - `pullRequestInMergeQueue` → `isInMergeQueue`, which REST does not show.
 */
import { Effect } from "effect"
import { sha256, utf8 } from "../digest"

export const readThroughQueries = {
  node: `query ScroNode($id: ID!) {
  node(id: $id) {
    __typename
    ... on Repository { nameWithOwner }
    ... on RepositoryNode { repository { nameWithOwner } }
    ... on PullRequest { number }
    ... on Issue { number }
    ... on Discussion { number }
    ... on PullRequestReview { pullRequest { number } author { __typename login } }
    ... on PullRequestReviewComment { pullRequest { number } author { __typename login } }
    ... on PullRequestReviewThread { repository { nameWithOwner } pullRequest { number } }
    ... on IssueComment { issue { number } author { __typename login } }
    ... on DiscussionComment { discussion { number repository { nameWithOwner } } author { __typename login } }
    ... on CommitComment { author { __typename login } }
    ... on GistComment { author { __typename login } }
    ... on Label { name repository { nameWithOwner } }
    ... on Ref { prefix name repository { nameWithOwner } }
    ... on Release { repository { nameWithOwner } }
    ... on Deployment { repository { nameWithOwner } }
    ... on Environment { name }
    ... on WorkflowRun { checkSuite { repository { nameWithOwner } } }
    ... on BranchProtectionRule { protectedRepository: repository { nameWithOwner } }
    ... on RepositoryRuleset { source { __typename ... on Repository { nameWithOwner } ... on Organization { login } } }
    ... on RepositoryOwner { login }
  }
}`,
  pullRequest: `query ScroPullRequest($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      title
      baseRefName
      baseRefOid
      headRefName
      headRefOid
      labels(first: 100) { totalCount nodes { name } }
    }
  }
}`,
  issueLabels: `query ScroIssueLabels($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    issueOrPullRequest(number: $number) {
      ... on Issue { labels(first: 100) { totalCount nodes { name } } }
      ... on PullRequest { labels(first: 100) { totalCount nodes { name } } }
    }
  }
}`,
  issueText: `query ScroIssueText($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    issueOrPullRequest(number: $number) {
      ... on Issue { title body }
      ... on PullRequest { title body }
    }
  }
}`,
  labelNames: `query ScroLabelNames($ids: [ID!]!) {
  nodes(ids: $ids) {
    ... on Label { id name }
  }
}`,
  refCommit: `query ScroRefCommit($owner: String!, $name: String!, $ref: String!) {
  repository(owner: $owner, name: $name) {
    ref(qualifiedName: $ref) {
      prefix
      name
      target {
        __typename
        oid
        ... on Tag { target { __typename oid } }
      }
    }
  }
}`,
  commitExists: `query ScroCommitExists($owner: String!, $name: String!, $oid: GitObjectID!) {
  repository(owner: $owner, name: $name) {
    object(oid: $oid) { __typename }
  }
}`,
  viewer: `query ScroViewer {
  viewer { login }
}`,
  pullRequestFiles: `query ScroPullRequestFiles($owner: String!, $name: String!, $number: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      headRefOid
      changedFiles
      additions
      deletions
      files(first: 100, after: $after) {
        pageInfo { hasNextPage endCursor }
        nodes { path changeType }
      }
    }
  }
}`,
  gitmodules: `query ScroGitmodules($owner: String!, $name: String!, $oid: GitObjectID!) {
  repository(owner: $owner, name: $name) {
    object(oid: $oid) {
      __typename
      ... on Commit {
        file(path: ".gitmodules") {
          object { __typename ... on Blob { text isTruncated } }
        }
      }
    }
  }
}`,
  commitChecks: `query ScroCommitChecks($owner: String!, $name: String!, $oid: GitObjectID!) {
  repository(owner: $owner, name: $name) {
    object(oid: $oid) {
      __typename
      ... on Commit {
        statusCheckRollup {
          state
          contexts {
            checkRunCountsByState { state count }
            statusContextCountsByState { state count }
          }
        }
      }
    }
  }
}`,
  compare: `query ScroCompare($owner: String!, $name: String!, $branch: String!, $head: String!) {
  repository(owner: $owner, name: $name) {
    ref(qualifiedName: $branch) {
      compare(headRef: $head) {
        status
        aheadBy
        behindBy
        baseTarget { oid ... on Commit { tree { id } } }
        headTarget { oid ... on Commit { tree { id } } }
        commits(first: 100) { nodes { oid messageHeadline } }
      }
    }
  }
}`,
  trees: `query ScroTrees($ids: [ID!]!) {
  nodes(ids: $ids) {
    ... on Tree {
      id
      entries { name type oid object { ... on Tree { id } } }
    }
  }
}`,
  workflowRun: `query ScroWorkflowRun($url: URI!) {
  resource(url: $url) {
    __typename
    ... on WorkflowRun {
      databaseId
      event
      file { path }
      workflow { name resourcePath }
      checkSuite {
        branch { name prefix }
        repository { nameWithOwner }
        matchingPullRequests(first: 10) {
          nodes {
            number
            headRepository { nameWithOwner }
          }
        }
      }
    }
  }
}`,
  ownerRepos: `query ScroOwnerRepos($login: String!, $after: String) {
  repositoryOwner(login: $login) {
    repositories(first: 100, after: $after, isArchived: false, orderBy: { field: PUSHED_AT, direction: DESC }) {
      pageInfo { hasNextPage endCursor }
      nodes { nameWithOwner viewerPermission }
    }
  }
}`,
  pullRequestInMergeQueue: `query ScroPullRequestInMergeQueue($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      isInMergeQueue
    }
  }
}`,
} as const

export type ReadThroughQuery = keyof typeof readThroughQueries

/** Lower-case hex SHA-256 of each document's UTF-8 bytes: the proxy process's allowlist. */
export const readThroughHashes: { readonly [Q in ReadThroughQuery]: string } = {
  node: "1950a4d2a8b71e4b05087776c8d340d6116049ae60cafbcbf4d6a0b9a4154703",
  pullRequest: "894a689b57f501dcbb40b99dae12be2debd78dbef0d0f60da2c4b958e6e57569",
  issueLabels: "c254e05a6847622afe293e804539ee0ef1887fc2e112cb02ee7c1efd72d7ab97",
  issueText: "116e647f75d89c3b9e7c6d049bdad66c5b574027140fa9660390bdb243e5d123",
  labelNames: "7a789377f4c407e7695912b40dc35d119bd711231c5a6d0571638e6a8317961d",
  refCommit: "70c8f36ca9aaba8ea5310cd74d3494f2a315a5b80cd54566b736530059aa35d2",
  commitExists: "70ed43f0c4305311c39d3372af98671df4071638337549a9d570e45ce49da996",
  viewer: "6da98525ba2bf96dab4995775eab1c78afa3dafa8af75b66a286e7b744913719",
  pullRequestFiles: "2932840b4a2d0e115501aa1e1fa8e84159b6ff37acc5d2f917e133a7013c40c1",
  gitmodules: "4d72752dfaa0b8b1d2fcd6880de2197ae5d4cb9950d2d75fee604f35cfd87fda",
  commitChecks: "e1637f85a0bd8f4fd97933c0afd4a7f048750241db409019a97c60ba940bdd58",
  compare: "824af1f0d2e5674179dab51c264cee7a2de535920ad03cf0539dfb602654295c",
  trees: "9afeae7f62bc5258e347415459e41dff440ff2189b2a0d0606a457f03e168675",
  workflowRun: "d8ddc667279345cca5cb52f686c2a9e953df6fa81977ff5653b11a408c885890",
  ownerRepos: "21f09e07b905b904c8e2b19e86002509a3feb2cff62e3296e79e6c9aad35a275",
  pullRequestInMergeQueue: "aba2c2da7b68130715767a2876ea575d9df224cb19ee5090aebd733b49cdf94c",
}

/** Lower-case hex SHA-256 of a document, as the proxy process computes it. */
export const readThroughHash = (document: string): Effect.Effect<string> =>
  sha256(utf8(document)).pipe(
    Effect.map((digest) => Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("")),
  )
