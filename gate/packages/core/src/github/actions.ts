/**
 * The action taxonomy: every action the classifier can emit, with the metadata
 * the policy evaluator and grants need. `docs/actions.md` is the source of truth
 * for names, default modes and grant caps; this table mirrors it.
 *
 * - `defaultMode` is the mode a fresh policy gives the action. Some actions are
 *   raised to `ask` in context (default branch, `release/*`, gate labels,
 *   unlisted owners); those rules live in the default policy, not here.
 * - `grantCap` is the largest grant an approval may create. `"none"` means every
 *   request needs its own approval. Actions whose `docs/actions.md` grant column
 *   is `—` have cap `"none"`.
 * - `locked` actions are `deny` in every policy (D24: credential or access grant,
 *   plus `repo.delete`). Removals of keys, tokens and access are not: they
 *   hand out nothing, so `credential.remove` and `access.remove` ask (C34).
 * - `loophole` is the loophole warning a rule or grant that allows the action
 *   shows: each of these can hand the repo's secrets or a workflow token to a
 *   run or a bot, which then act outside scro (`gate/docs/design/aws-gate.md` §6).
 * - `conditions` are the target keys a rule condition can match on for this
 *   action. `repo` and `owner` are matched by the rule's repo pattern.
 */
import { Schema } from "effect"
import type { GrantCap, GrantLimit } from "../grant"
import type { ActionMeta as GenericActionMeta } from "../policy"

export const actionNames = [
  "read",
  "pr.create",
  "pr.edit",
  "pr.retarget",
  "pr.close",
  "pr.reopen",
  "pr.update_branch",
  "pr.merge",
  "pr.auto_merge",
  "review.comment",
  "review.request_changes",
  "review.approve",
  "review.dismiss",
  "review.resolve_thread",
  "comment.create",
  "comment.edit",
  "comment.delete",
  "reaction",
  "issue.create",
  "issue.edit",
  "issue.close",
  "issue.delete",
  "label.add",
  "label.remove",
  "label.manage",
  "git.push",
  "git.create_object",
  "branch.delete",
  "tag.push",
  "tag.delete",
  "release.draft",
  "release.publish",
  "release.delete",
  "advisory.write",
  "advisory.publish",
  "advisory.collaborators",
  "advisory.report",
  "workflow.dispatch",
  "workflow.rerun",
  "workflow.cancel",
  "workflow.approve",
  "workflow.manage",
  "workflow.token_permissions",
  "status.set",
  "bot.invoke",
  "deployment.create",
  "environment.approve",
  "secret.write",
  "variable.write",
  "repo.create",
  "repo.fork",
  "gist.write",
  "repo.settings",
  "repo.protection",
  "repo.admin",
  "org.admin",
  "account.activity",
  "account.write",
  "credential.write",
  "credential.remove",
  "access.invite",
  "access.remove",
  "webhook.write",
  "codespace.access",
  "repo.make_public",
  "repo.transfer",
  "repo.delete",
  "write.other",
] as const

export const ActionName = Schema.Literals(actionNames)
export type ActionName = typeof ActionName.Type

/** Target keys a rule condition can name. */
export const conditionKeys = [
  "repo",
  "owner",
  "base",
  "branch",
  "tag",
  "ref",
  "label",
  "environment",
  "workflow",
  "event",
  "context",
  "secret",
  "variable",
  "bot",
  "command",
  "author",
  "kind",
  "forced",
  "sensitive",
  "fork",
  "tagRun",
] as const

/**
 * Conditions on a fact the gate reads about what a request changes
 * (approval-options §6.5): whether a branch move drops commits, whether a
 * push or a PR changes a sensitive path, whether a PR's head branch is in a
 * fork, whether the run a rerun repeats ran on a tag. A grant or rule names
 * one as `false` to keep out the unusual case, an exclusion. A fact the gate
 * could not read makes such a rule ask.
 */
export const exclusionKeys = ["forced", "sensitive", "fork", "tagRun"] as const satisfies ReadonlyArray<string>
export type ExclusionKey = (typeof exclusionKeys)[number]

export const ConditionKey = Schema.Literals(conditionKeys)
export type ConditionKey = typeof ConditionKey.Type

export { GrantCap, GrantLimit } from "../grant"

/** GitHub's action metadata: the generic `ActionMeta` over its condition keys. */
export type ActionMeta = GenericActionMeta<ConditionKey>

const min15Uses5: GrantLimit = { minutes: 15, uses: 5 }
const hour20: GrantLimit = { minutes: 60, uses: 20 }
const hour50: GrantLimit = { minutes: 60, uses: 50 }
/**
 * The cap of the actions a person does all day (approval-options §6.5, Q4):
 * a day, and five times the hour's uses, an estimate of a day's work with room.
 */
const day20: GrantLimit = { minutes: 24 * 60, uses: 20 }
const day100: GrantLimit = { minutes: 24 * 60, uses: 100 }
const day250: GrantLimit = { minutes: 24 * 60, uses: 250 }

const withCapReason = (meta: ActionMeta, capReason: string): ActionMeta => ({ ...meta, capReason })

const allow = (
  description: string,
  conditions: ReadonlyArray<ConditionKey>,
  grantCap: GrantCap,
  capReason?: string,
): ActionMeta => ({
  description,
  defaultMode: "allow",
  grantCap,
  locked: false,
  conditions,
  ...(capReason === undefined ? {} : { capReason }),
})

const ask = (
  description: string,
  grantCap: GrantCap,
  conditions: ReadonlyArray<ConditionKey>,
): ActionMeta => ({ description, defaultMode: "ask", grantCap, locked: false, conditions })

const deny = (description: string, conditions: ReadonlyArray<ConditionKey>): ActionMeta => ({
  description,
  defaultMode: "deny",
  grantCap: "none",
  locked: false,
  conditions,
})

const loophole = (meta: ActionMeta, risk: string, narrower: string): ActionMeta => ({ ...meta, loophole: { risk, narrower } })

const locked = (description: string, conditions: ReadonlyArray<ConditionKey>): ActionMeta => ({
  description,
  defaultMode: "deny",
  grantCap: "none",
  locked: true,
  conditions,
})

export const actions: { readonly [A in ActionName]: ActionMeta } = {
  read: allow(
    "Any GET or HEAD outside the locked category, any GraphQL query",
    ["repo"],
    day100,
    "Repository reads do not change state, so grants allow up to 24 h and 100 uses.",
  ),
  "pr.create": allow(
    "Open a pull request",
    ["repo", "base"],
    day100,
    "Opening pull requests is routine workday workflow, capped at 24 h and 100 uses.",
  ),
  "pr.edit": allow(
    "Edit title, body, draft state or requested reviewers",
    ["repo", "base"],
    day100,
    "Editing pull request metadata is routine workday workflow, capped at 24 h and 100 uses.",
  ),
  "pr.retarget": allow(
    "Change a PR's base branch",
    ["repo", "base"],
    day100,
    "Routine PR retargets stay usable across a workday, capped at 24 h and 100 uses.",
  ),
  "pr.close": allow(
    "Close a PR",
    ["repo"],
    day100,
    "Closing a pull request is reversible, so grants allow up to 24 h and 100 uses.",
  ),
  "pr.reopen": allow(
    "Reopen a PR",
    ["repo"],
    day100,
    "Reopening a pull request is reversible, so grants allow up to 24 h and 100 uses.",
  ),
  "pr.update_branch": allow(
    "Merge the base into the PR head",
    ["repo"],
    day100,
    "Updating a pull request branch is routine workday workflow, capped at 24 h and 100 uses.",
  ),
  "pr.merge": withCapReason(
    ask("Merge a PR, pinned to its head SHA", day100, ["repo", "base", "sensitive", "fork"]),
    "Merges into a single base branch exclude forks and sensitive paths, so a workday grant allows up to 24 h and 100 uses.",
  ),
  "pr.auto_merge": withCapReason(
    ask("Enable auto-merge or add to the merge queue", day100, ["repo", "base", "sensitive", "fork"]),
    "Auto-merges exclude forks and sensitive paths, so a workday grant allows up to 24 h and 100 uses.",
  ),
  "review.comment": allow(
    "Submit a COMMENT review, review comments, replies",
    ["repo"],
    day100,
    "Non-approving review comments are routine workday workflow, capped at 24 h and 100 uses.",
  ),
  "review.request_changes": allow(
    "Submit a REQUEST_CHANGES review",
    ["repo"],
    day100,
    "Requesting changes does not approve a merge, so grants allow up to 24 h and 100 uses.",
  ),
  "review.approve": withCapReason(
    ask("Submit an APPROVE review", hour20, ["repo", "base"]),
    "Approving reviews satisfy branch protection like the owner's own approval, so grants stay capped at 1 h and 20 uses.",
  ),
  "review.dismiss": withCapReason(
    ask("Dismiss a review", day100, ["repo", "author"]),
    "Dismissing reviews does not merge code on its own, so grants allow up to 24 h and 100 uses.",
  ),
  "review.resolve_thread": allow(
    "Resolve or unresolve a review thread",
    ["repo"],
    day100,
    "Resolving review threads is reversible, so grants allow up to 24 h and 100 uses.",
  ),
  "comment.create": allow(
    "Create an issue, PR, commit or discussion comment",
    ["repo"],
    day100,
    "Routine comments stay usable across a workday, capped at 24 h and 100 uses (chatops commands still ask separately).",
  ),
  "comment.edit": allow(
    "Edit a comment",
    ["repo"],
    day100,
    "Routine comment edits stay usable across a workday, capped at 24 h and 100 uses (chatops commands still ask separately).",
  ),
  "comment.delete": withCapReason(
    ask("Delete or minimize a comment", day100, ["repo", "author", "kind"]),
    "Deleting or minimizing comments is routine cleanup, capped at 24 h and 100 uses.",
  ),
  reaction: allow(
    "Add or remove a reaction",
    ["repo"],
    day100,
    "Reactions are low-impact and reversible, so grants allow up to 24 h and 100 uses.",
  ),
  "issue.create": allow(
    "Open an issue",
    ["repo"],
    day100,
    "Opening issues is routine workday workflow, capped at 24 h and 100 uses.",
  ),
  "issue.edit": allow(
    "Edit an issue",
    ["repo"],
    day100,
    "Editing issues is routine workday workflow, capped at 24 h and 100 uses.",
  ),
  "issue.close": allow(
    "Close or reopen an issue",
    ["repo"],
    day100,
    "Closing or reopening issues is reversible, so grants allow up to 24 h and 100 uses.",
  ),
  "issue.delete": ask("Delete an issue", "none", ["repo"]),
  "label.add": allow(
    "Add a label to an issue or PR",
    ["repo", "label"],
    day100,
    "Labeling is routine workflow state, capped at 24 h and 100 uses (gate labels stay scoped to one same-repo PR).",
  ),
  "label.remove": allow(
    "Remove a label from an issue or PR",
    ["repo", "label"],
    day100,
    "Removing labels is routine workflow state, capped at 24 h and 100 uses (gate labels stay scoped to one same-repo PR).",
  ),
  "label.manage": withCapReason(
    ask("Create, rename or delete a repo label", day100, ["repo", "label"]),
    "Managing repo labels is routine housekeeping, capped at 24 h and 100 uses.",
  ),
  "git.push": loophole(
    allow(
      "Create or move a branch",
      ["repo", "branch", "forced", "sensitive"],
      day250,
      "Frequent branch pushes exclude force pushes and sensitive paths by default, capped at 24 h and 250 uses.",
    ),
    "A pushed branch can change a workflow that runs on push, and that run gets the repo's secrets and a workflow token, which work outside scro.",
    "Allow pushes only to named repos and a branch prefix of the agent's own, such as agent/*, and run the workflow scan for the secrets such a push can reach.",
  ),
  "git.create_object": allow(
    "Create a git blob, tree, commit or tag object, or upload Git LFS objects; moves no ref",
    ["repo"],
    day100,
    "Creating git objects moves no ref, so grants allow up to 24 h and 100 uses.",
  ),
  "branch.delete": allow(
    "Delete a branch",
    ["repo", "branch"],
    day100,
    "Deleting branches is routine post-merge cleanup, capped at 24 h and 100 uses.",
  ),
  "tag.push": withCapReason(
    loophole(
      ask("Create or move a tag", hour20, ["repo", "tag", "forced"]),
      "A pushed tag can trigger release or publish workflows with the repo's secrets.",
      "Allow only non-release tags with forced: false so moving an existing tag or pushing a release tag (v*) still asks.",
    ),
    "Pushing tags can trigger release workflows with repository secrets, so grants stay capped at 1 h and 20 uses.",
  ),
  "tag.delete": withCapReason(
    ask("Delete a tag", hour20, ["repo", "tag"]),
    "Deleting tags can break releases or version references, so grants stay capped at 1 h and 20 uses.",
  ),
  "release.draft": allow(
    "Create or edit a draft release, upload assets to a draft",
    ["repo"],
    day100,
    "Draft releases are not public until published, so grants allow up to 24 h and 100 uses.",
  ),
  "release.publish": ask(
    "Publish a release, edit or upload assets to a published release",
    "none",
    ["repo", "tag"],
  ),
  "release.delete": ask("Delete a release or a release asset", "none", ["repo"]),
  "advisory.write": allow(
    "Create or edit a repository security advisory, comment on it, or open its temporary private fork",
    ["repo"],
    day100,
    "Draft advisory edits stay private until published or collaborators are added, so grants allow up to 24 h and 100 uses.",
  ),
  "advisory.publish": withCapReason(
    ask("Publish a repository security advisory or request a CVE for it", hour20, ["repo"]),
    "Publishing a security advisory or CVE is irreversible, so grants stay capped at 1 h and 20 uses.",
  ),
  "advisory.collaborators": ask(
    "Set the users or teams who collaborate on a security advisory and get its private fork",
    "none",
    ["repo"],
  ),
  "advisory.report": ask("Report a vulnerability privately to a repository's maintainers", "none", ["repo"]),
  "workflow.dispatch": withCapReason(
    loophole(
      ask("Trigger a workflow run", hour20, ["repo", "workflow", "ref"]),
      "The run gets the repo's secrets and a workflow token, and runs the workflow file as the ref has it.",
      "Name the repo, the workflow and the ref in the rule, so it allows one workflow file on one branch.",
    ),
    "Dispatched runs receive repository secrets and a workflow token, so grants stay capped at 1 h and 20 uses.",
  ),
  "workflow.rerun": withCapReason(
    {
      ...loophole(
        ask("Rerun a workflow run or its jobs", hour20, ["repo", "workflow", "event", "tagRun"]),
        "The rerun gets the repo's secrets and a workflow token again, and can redeploy or republish.",
        "Name the workflow and the event pull_request: a rerun of a pull request run repeats CI the agent can start by pushing anyway. Otherwise name tagRun false, so a rerun of a tag's run, which may publish, still asks.",
      ),
      widthCaps: { anyWorkflow: day20 },
    },
    "Reruns receive repository secrets again and stay capped at 1 h and 20 uses; anyWorkflow ends when its pull request closes and allows up to 24 h and 20 uses.",
  ),
  "workflow.cancel": allow(
    "Cancel a workflow run",
    ["repo", "workflow"],
    day100,
    "Canceling a workflow run exposes no secrets, so grants allow up to 24 h and 100 uses.",
  ),
  "workflow.approve": loophole(
    ask("Approve a fork PR's workflow run", "none", ["repo", "workflow"]),
    "The approved run executes code from someone else's fork with a workflow token and any secret the workflow hands it.",
    "Name the repo and the workflow in the rule, and keep the workflows that read secrets on ask.",
  ),
  "workflow.manage": ask("Enable or disable a workflow", "none", ["repo", "workflow"]),
  "workflow.token_permissions": locked(
    "Set the default permissions of the workflow token (GITHUB_TOKEN) for a repo or org",
    ["repo"],
  ),
  "status.set": withCapReason(
    ask("Create a commit status or check run", hour50, ["repo", "context"]),
    "Commit statuses can satisfy required checks, so grants stay capped at 1 h and 50 uses.",
  ),
  "bot.invoke": loophole(
    ask(
      "Make a bot or AI agent act: mention it in a comment, issue, PR or review, assign it an issue or PR, or request its review; it acts with its own token and the repo's secrets",
      "none",
      ["repo", "bot", "command"],
    ),
    "The bot acts with its own token and the repo's secrets, which scro never sees, on bot text it reads whole.",
    "Name the bot and the exact command, such as bot @coderabbitai and command review. A command matches exactly, so bot text that says more still asks.",
  ),
  "deployment.create": loophole(
    ask("Create a deployment or deployment status", "none", ["repo", "environment"]),
    "A deployment releases the environment's secrets to the run that deploys.",
    "Name the repo and an environment whose secrets the agent may use, never a production one.",
  ),
  "environment.approve": loophole(
    ask("Approve or reject a pending deployment", "none", ["repo", "environment"]),
    "The approval releases the environment's secrets to the waiting run, in place of the reviewers the environment requires.",
    "Name the repo and an environment whose secrets the agent may use, never a production one.",
  ),
  "secret.write": ask("Set or delete an Actions, Dependabot or agent secret, or an org private registry", "none", [
    "repo",
    "secret",
  ]),
  "variable.write": ask("Set, rename or delete an Actions or agent variable", "none", ["repo", "variable"]),
  "repo.create": withCapReason(
    ask("Create a repository", min15Uses5, ["owner"]),
    "Creating repositories caps at 15 min and 5 uses under an explicit owner or repo prefix for short-lived project scaffolding.",
  ),
  "repo.fork": ask("Fork a repository", "none", ["owner"]),
  "gist.write": ask("Create or edit a gist", "none", []),
  "repo.settings": withCapReason(
    { ...deny("Repo settings, topics, merge options", ["repo"]), grantCap: min15Uses5 },
    "Repository settings stay denied by default and cap at 15 min and 5 uses when a policy rule asks instead of denies.",
  ),
  "repo.protection": withCapReason(
    { ...deny("Branch protection, rulesets, required checks", ["repo"]), grantCap: min15Uses5 },
    "Branch protection and rulesets stay denied by default and cap at 15 min and 5 uses when a policy rule asks instead of denies.",
  ),
  "repo.admin": deny("Pages, environment config, Actions permissions, other repo admin", [
    "repo",
  ]),
  "org.admin": deny("Org settings, members, teams", ["owner"]),
  // No repo target, so GitHub's grant scope cannot represent account.activity.
  "account.activity": allow("Star, watch, mark notifications read", [], "none"),
  "account.write": deny("User profile, emails, follows", []),
  "credential.write": locked(
    "Create an SSH, GPG or deploy key, an app, or an app installation or runner token; reset or scope a token; unsuspend an app installation",
    [],
  ),
  "credential.remove": ask(
    "Delete an SSH, GPG or deploy key, revoke or delete a token or app authorization, delete or suspend an app installation, or check an OAuth token",
    "none",
    ["repo"],
  ),
  "access.invite": locked(
    "Invite a collaborator or org member, give a team or user access to a repo",
    ["repo"],
  ),
  "access.remove": ask(
    "Remove a collaborator, a Copilot Space collaborator or a repo from an app installation; delete, decline or cancel an invitation",
    "none",
    ["repo"],
  ),
  "webhook.write": locked("Create, edit or delete a repo or org webhook", ["repo"]),
  "codespace.access": locked("Any codespaces route, reads included", []),
  "repo.make_public": locked("Change a repository's visibility to public", ["repo"]),
  "repo.transfer": locked("Transfer a repository", ["repo"]),
  "repo.delete": locked("Delete a repository", ["repo"]),
  "write.other": ask("A write the classifier does not name, keyed by its operation id", "none", [
    "repo",
  ]),
}

export const isLocked = (action: ActionName): boolean => actions[action].locked

/**
 * High-impact actions (D177, spar-07 H4): a proposal that makes one `allow`
 * shows in red under "Only you can make this change" and requires the person's
 * confirmation before signing, and "Stop asking" reviews it on the approval
 * page first. `git.push` counts only on the default branch and on
 * `highImpactPushBranches`, `workflow.rerun` only for a run other than a
 * `pull_request` one, which the agent can trigger by pushing anyway (D123). A
 * locked action counts too, though no policy can make it `allow`.
 * `review.approve` is here because an agent's approving review counts as the
 * person's for branch protection; a rerun or an approved fork run runs CI with
 * the repo's secrets (spar-09 §1.3). Publishing an advisory or requesting its
 * CVE makes it public for good, and an advisory's collaborators get its private
 * fork. The removals were locked before C34 and stay high-impact: deleting a
 * key or an installation breaks whatever uses it.
 */
export const highImpactActions: ReadonlyArray<ActionName> = [
  "pr.merge",
  "pr.auto_merge",
  "review.approve",
  "git.push",
  "tag.push",
  "tag.delete",
  "release.publish",
  "release.delete",
  "advisory.publish",
  "advisory.collaborators",
  "deployment.create",
  "environment.approve",
  "secret.write",
  "variable.write",
  "workflow.dispatch",
  "workflow.rerun",
  "workflow.approve",
  "workflow.manage",
  "status.set",
  "bot.invoke",
  "credential.remove",
  "access.remove",
]

/** Branch patterns besides the default branch where a `git.push` is high-impact. */
export const highImpactPushBranches: ReadonlyArray<string> = ["release/*"]

/** Whether `action` is high-impact; for `git.push`, on the default branch and `highImpactPushBranches` only. */
export const isHighImpact = (action: ActionName): boolean => isLocked(action) || highImpactActions.includes(action)
