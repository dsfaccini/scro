/**
 * What the fake GitHub knows: one repository with a default branch, the pull
 * requests the scenarios act on, one draft release, and a second owner's
 * repository. Nothing here changes when a request arrives; the fake records
 * requests instead of applying them, except git pushes, release asset
 * uploads, and closing an issue or PR a test opened (`Issues` in `server.ts`).
 */

/** `SCRO_E2E_OWNER` renames the owner, as the iOS app's store screenshots need a neutral name. */
export const owner = process.env["SCRO_E2E_OWNER"] ?? "e2e-owner"
export const repoName = "widgets"
export const repo = `${owner}/${repoName}`
/** A second owner, for the credential group run: one more repository, answered by `GET` only. */
export const otherOwner = "e2e-org"
export const otherRepo = `${otherOwner}/gadgets`
export const defaultBranch = "main"
/** The login the vaulted token belongs to. */
export const viewerLogin = "e2e-bot"

export interface PullRequestFixture {
  readonly number: number
  readonly id: string
  readonly title: string
  readonly headRefName: string
  readonly headRefOid: string
  readonly baseRefName: string
  readonly baseRefOid: string
  /** GitHub's merge state; anything but `CLEAN` makes `gh pr merge --auto` enable auto-merge. */
  readonly mergeStateStatus: string
  /** Auto-merge is on. Mutations change nothing, so a PR that gets auto-merge has it from the start. */
  readonly autoMerge: boolean
  /** CI at the head commit. Every other commit has another state, so a checks fact shows which commit scro read. */
  readonly headChecks: "SUCCESS" | "FAILURE"
}

const pullRequest = (
  number: number,
  title: string,
  state: {
    readonly mergeStateStatus?: string
    readonly autoMerge?: boolean
    readonly headChecks?: PullRequestFixture["headChecks"]
  } = {},
): PullRequestFixture => ({
  number,
  id: `PR_e2e${String(number).padStart(6, "0")}`,
  title,
  headRefName: `feature-${number}`,
  headRefOid: `${String(number).padStart(2, "0")}`.repeat(20),
  baseRefName: defaultBranch,
  baseRefOid: "ba5e".repeat(10),
  mergeStateStatus: state.mergeStateStatus ?? "CLEAN",
  autoMerge: state.autoMerge ?? false,
  headChecks: state.headChecks ?? "SUCCESS",
})

/** One pull request per scenario that names one, so no scenario sees another's approvals. */
export const pullRequests = {
  comment: pullRequest(2, "Fix the widget count"),
  unpinnedMerge: pullRequest(3, "Rename the widget factory"),
  heldMerge: pullRequest(4, "Add widget sizes"),
  lateMerge: pullRequest(5, "Drop the legacy widget API"),
  listedMerge: pullRequest(6, "Document widget sizes"),
  autoMerge: pullRequest(7, "Cache widget lookups", { mergeStateStatus: "BLOCKED", autoMerge: true }),
  failingChecks: pullRequest(8, "Sort widgets by size", { headChecks: "FAILURE" }),
  killedMention: pullRequest(9, "Fix the flaky widget test"),
  restartMerge: pullRequest(10, "Retry widget uploads"),
  lockedMerge: pullRequest(11, "Log widget uploads"),
} as const satisfies Record<string, PullRequestFixture>

/** The workflow the dispatch scenario runs; a dispatch of it answers 204 like GitHub. */
export const dispatchWorkflow = "deploy.yml"

/** The issue whose `GET` echoes the request headers, as an API that reflects them would. */
export const echoIssue = 1

export const allPullRequests: ReadonlyArray<PullRequestFixture> = Object.values(pullRequests)

/** The draft release the release scenario publishes. Its tag does not exist, so GitHub would create it on `main`. */
export const draftRelease = { id: 11, tagName: "v1.0.0", targetCommitish: defaultBranch } as const
