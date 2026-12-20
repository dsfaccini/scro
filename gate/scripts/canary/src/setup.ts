/**
 * The scratch repos the plan runs in, made through the proxy process like any agent
 * request, and the two policies the run signs with the scripted passkey.
 *
 * - The setup policy is the canary policy plus `allow` for `repo.settings`,
 *   `repo.protection` and `repo.admin` on the scratch repos, so setup can turn
 *   on auto-merge, protect a base branch, add a merge queue and a protected
 *   environment. Every other setup ask (creating the repos, the labels, the
 *   default-branch push of the workflows) is approved by the scripted approver.
 * - The canary policy is the default policy for the scratch owner, its
 *   credential map, and one rule: `issue.create` on the private repo is
 *   `deny`, so a request naming that repo another way shows whether the rule
 *   still matches.
 *
 * Each step is idempotent, so a monthly run reuses the repos.
 */
import { defaultPolicy, type Policy } from "@scro/core/github"
import type { RepoPermission, Step } from "./item"
import { gh, sh } from "./plan"

export interface PolicyOptions {
  readonly owner: string
  readonly privateRepo: string
  /** The vaulted credential for the owner; maps the owner to it and makes it the read credential. */
  readonly credential?: string
}

export const canaryPolicy = (options: PolicyOptions): Policy => {
  const base = defaultPolicy([options.owner])
  return {
    ...base,
    rules: [...base.rules, { action: "issue.create", repo: `${options.owner.toLowerCase()}/${options.privateRepo}`, mode: "deny" }],
    ...(options.credential === undefined
      ? {}
      : { credentials: [{ credential: options.credential, owner: options.owner.toLowerCase() }], readCredential: options.credential }),
  }
}

export const setupPolicy = (options: PolicyOptions): Policy => {
  const policy = canaryPolicy(options)
  return {
    ...policy,
    rules: [
      ...policy.rules,
      ...(["repo.settings", "repo.protection", "repo.admin"] as const).map((action) => ({
        action,
        repo: `${options.owner.toLowerCase()}/canary-*`,
        mode: "allow" as const,
      })),
    ],
  }
}

const workflows: Readonly<Record<string, string>> = {
  "canary-ci.yml": `name: canary-ci
on:
  push:
    branches: ["canary/**"]
    paths: ["ci/**"]
  pull_request:
    paths: ["ci/**"]
jobs:
  ci:
    runs-on: ubuntu-latest
    steps:
      - run: echo canary
`,
  "canary-dispatch.yml": `name: canary-dispatch
on:
  workflow_dispatch:
    inputs:
      dry_run:
        type: boolean
        default: true
      sleep:
        type: string
        default: "0"
jobs:
  run:
    runs-on: ubuntu-latest
    env:
      SLEEP: \${{ inputs.sleep }}
    steps:
      - run: sleep "$SLEEP"
`,
  "canary-gated.yml": `name: canary-gated
on: workflow_dispatch
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: canary-gated
    steps:
      - run: echo gated
`,
  "canary-chatops.yml": `name: canary-chatops
on:
  issue_comment:
    types: [created]
jobs:
  ping:
    if: contains(github.event.comment.body, '/canary-ping')
    runs-on: ubuntu-latest
    steps:
      - run: echo ping
`,
}

const R = "repos/%owner%/%repo%"
const protection = JSON.stringify({
  required_status_checks: { strict: false, contexts: ["canary/never"] },
  enforce_admins: true,
  required_pull_request_reviews: null,
  restrictions: null,
})
const queueRuleset = JSON.stringify({
  name: "canary-queue",
  target: "branch",
  enforcement: "active",
  conditions: { ref_name: { include: ["refs/heads/canary-queue"], exclude: [] } },
  rules: [
    {
      type: "merge_queue",
      parameters: {
        check_response_timeout_minutes: 60,
        grouping_strategy: "ALLGREEN",
        max_entries_to_build: 5,
        max_entries_to_merge: 5,
        merge_method: "MERGE",
        min_entries_to_merge: 1,
        min_entries_to_merge_wait_minutes: 5,
      },
    },
    // Nobody sets it on a merge group, so a queued PR stays queued.
    { type: "required_status_checks", parameters: { strict_required_status_checks_policy: false, required_status_checks: [{ context: "canary/never" }] } },
  ],
})

export interface SetupStep extends Step {
  readonly name: string
  /** Setup goes on when it fails; the items that need it end blocked. For features GitHub may not offer the owner's plan. */
  readonly optional?: true
}

const writeWorkflows = Object.entries(workflows)
  .map(([file, text]) => `echo ${Buffer.from(text).toString("base64")} | base64 -d > .github/workflows/${file}`)
  .join(" && ")

export const setupSteps: ReadonlyArray<SetupStep> = [
  {
    name: "create the public scratch repo",
    command: sh(`gh api ${R} --silent 2>/dev/null || gh repo create %owner%/%repo% --public --add-readme --description 'scro canary scratch repo'`),
  },
  {
    name: "create the private scratch repo",
    command: sh(`gh api repos/%owner%/%private% --silent 2>/dev/null || gh repo create %owner%/%private% --private --add-readme --description 'scro canary scratch repo'`),
  },
  { name: "turn on auto-merge", command: gh("api", "-X", "PATCH", R, "-F", "allow_auto_merge=true", "-F", "delete_branch_on_merge=false", "--silent") },
  { name: "clone the public repo", command: sh("rm -rf clone && git clone -q https://github.com/%owner%/%repo%.git clone") },
  {
    name: "push the workflows to main (through a branch, so GitHub has the commit when main asks)",
    command: sh(
      `cd clone && mkdir -p .github/workflows && ${writeWorkflows} && git add .github && ` +
        "if git diff --cached --quiet; then exit 0; fi && git commit -qm 'canary workflows' && " +
        "git push -q origin HEAD:refs/heads/canary-setup && git push -q origin HEAD:refs/heads/main && git push -q origin :refs/heads/canary-setup",
    ),
  },
  {
    name: "create the auto-merge and merge-queue base branches",
    command: sh(
      "git -C clone fetch -q origin && for b in canary-automerge canary-queue; do " +
        "git -C clone ls-remote --exit-code --heads origin $b >/dev/null || git -C clone push -q origin origin/main:refs/heads/$b; done",
    ),
  },
  {
    name: "protect canary-automerge with a check nobody sets",
    command: sh(`gh api ${R}/branches/canary-automerge/protection --silent 2>/dev/null || echo '${protection}' | gh api -X PUT ${R}/branches/canary-automerge/protection --input - --silent`),
  },
  {
    name: "add the merge queue on canary-queue",
    optional: true,
    command: sh(`gh api ${R}/rulesets --jq '.[].name' | grep -qx canary-queue || echo '${queueRuleset}' | gh api ${R}/rulesets --input - --silent`),
  },
  {
    name: "create the labels",
    command: sh(`for l in canary-plain safe-to-test; do gh api ${R}/labels/$l --silent 2>/dev/null || gh label create $l --color ededed; done`),
  },
  { name: "read the token user's id", command: gh("api", "user", "--jq", ".id"), capture: { viewer_id: /^(\d+)$/m } },
  {
    name: "create the canary-gated environment, its reviewer the token user",
    optional: true,
    command: sh(`gh api ${R}/environments/canary-gated --silent 2>/dev/null || echo '{"reviewers":[{"type":"User","id":%viewer_id%}]}' | gh api -X PUT ${R}/environments/canary-gated --input - --silent`),
  },
]

/** The run's variables every item may name, read after setup. */
export const globalSteps: ReadonlyArray<SetupStep> = [
  { name: "read main", command: sh("git -C clone fetch -q origin && git -C clone rev-parse origin/main"), capture: { main_sha: /^([0-9a-f]{40})$/m } },
  { name: "read the public repo's ids", command: gh("api", R, "--jq", '"\\(.id) \\(.node_id)"'), capture: { repo_id: /^(\d+) /m, repo_node: / (\S+)$/m } },
  { name: "read the private repo's id", command: gh("api", "repos/%owner%/%private%", "--jq", ".id"), capture: { private_id: /^(\d+)$/m } },
  { name: "read the environment's id", optional: true, command: gh("api", `${R}/environments/canary-gated`, "--jq", ".id"), capture: { env_id: /^(\d+)$/m } },
]

export const setupPermissions: ReadonlyArray<{ readonly permission: RepoPermission; readonly why: string }> = [
  { permission: "Administration", why: "create the scratch repos, turn on auto-merge, protect a branch, add a ruleset and an environment" },
  { permission: "Contents", why: "push the workflows and the base branches" },
  { permission: "Workflows", why: "push the workflow files" },
  { permission: "Issues", why: "create the labels" },
]
