import type { Intent, IntentAction } from "@scro/core/github"

// Where the person can read on GitHub what an approval lets through. The link
// is built only from targets and facts scro looked up, never from agent
// text, and names the commit the person approves wherever there is one.

export interface GithubLink {
  readonly url: string
  readonly label: string
  readonly factKey?: string
}

const repoName = /^[a-z0-9_.-]+\/[a-z0-9_.-]+$/
const commit = /^[0-9a-f]{40}$/

/** A branch name in a URL path: every character encoded but `/`. */
const pathOf = (branch: string) => encodeURIComponent(branch).replaceAll("%2F", "/")

const factValue = (intent: Intent, key: string): string | undefined => intent.facts.find((f) => f.key === key)?.value

const linkFor = (intent: Intent, action: IntentAction): GithubLink | undefined => {
  const { repo, pr, base, headSha, branch, sha } = action.targets
  if (repo === undefined || !repoName.test(repo)) return undefined
  const site = `https://github.com/${repo}`
  if (pr !== undefined) {
    // A gate label's page looked the PR up (persona-03 §5): link its changes as for a merge.
    const pullRequest =
      action.action.startsWith("pr.") ||
      action.action.startsWith("review.") ||
      factValue(intent, `pr:${repo}#${pr}:head`) !== undefined
    if (!pullRequest) return { url: `${site}/issues/${pr}`, label: `Open #${pr} on GitHub` }
    const head = headSha ?? factValue(intent, `pr:${repo}#${pr}:head`)
    // The compare scro read the PR's patch from, pinned to the base branch head too (spar-07 H8).
    const factKey = `pr:${repo}#${pr}:diff`
    const diff = factValue(intent, factKey)
    if (head !== undefined && commit.test(head) && diff?.startsWith(`${site}/compare/`) && diff.endsWith(`...${head}`)) {
      return { url: diff, label: `Open pull request ${pr} at ${head.slice(0, 7)} on GitHub`, factKey }
    }
    const into = base ?? factValue(intent, `pr:${repo}#${pr}:base`)
    if (head === undefined || !commit.test(head) || into === undefined) {
      return { url: `${site}/pull/${pr}`, label: `Open pull request ${pr} on GitHub` }
    }
    return {
      url: `${site}/compare/${pathOf(into)}...${head}`,
      label: `Open pull request ${pr} at ${head.slice(0, 7)} on GitHub`,
    }
  }
  const { workflow, ref } = action.targets
  if (action.action === "workflow.dispatch" && workflow !== undefined && ref !== undefined) {
    // The workflow file the run uses: at the ref's head scro looked up, else at the ref.
    const head = factValue(intent, `dispatch:${repo}:${ref}:head`)
    const at = head !== undefined && commit.test(head) ? head : pathOf(ref.replace(/^refs\/(heads|tags)\//, ""))
    return {
      url: `${site}/blob/${at}/.github/workflows/${encodeURIComponent(workflow)}`,
      label: head !== undefined && commit.test(head) ? `Workflow file at ${head.slice(0, 7)} on GitHub` : "Workflow file on GitHub",
    }
  }
  if (sha === undefined || !commit.test(sha)) return undefined
  const before = branch === undefined ? undefined : factValue(intent, `push:${repo}:${branch}:base`)
  if (action.action === "git.push" && before !== undefined && commit.test(before)) {
    return { url: `${site}/compare/${before}...${sha}`, label: `Changes up to ${sha.slice(0, 7)} on GitHub` }
  }
  return { url: `${site}/commit/${sha}`, label: `Commit ${sha.slice(0, 7)} on GitHub` }
}

/**
 * A link to what the person approves on GitHub: a PR's changes at the head
 * commit it pins (a compare from its base), a default-branch push's compare
 * from the branch head scro looked up, a dispatched workflow's file at the
 * ref, or the commit itself. Taken from the
 * first action that needs the person; none when scro cannot pin it.
 */
export const githubLink = (intent: Intent): GithubLink | undefined => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  for (const action of asked.length > 0 ? asked : intent.actions) {
    const link = linkFor(intent, action)
    if (link !== undefined) return link
  }
  return undefined
}
