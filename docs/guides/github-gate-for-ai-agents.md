# Gate `gh` and `git push` for AI coding agents

Keep fine-grained GitHub tokens in scro's vault and let the `github` gate
decide every REST, GraphQL, release asset upload, and git smart HTTP request.
Routine reads and feature-branch work pass automatically; merges,
default-branch pushes, releases, secrets, and workflows wait for a passkey tap
on your phone. See [Approve a git push or deploy from your phone](approve-from-your-phone.md)
for the phone approval flow, and [actions.md](../../gate/docs/actions.md) for
the full action table.

## Before you start

1. **Create one fine-grained token per owner.** On your own device or with
   `scro github token-url --owner OWNER`, create a fine-grained personal access
   token scoped to only the repositories the agent needs. Leave the
   **Workflows** permission off so GitHub rejects workflow edits. Store it in
   the vault under the `github` preset.
2. **Clear existing logins and SSH keys on the machine:**

   ```sh
   env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN gh auth logout --no-revoke
   ```

   Without `--no-revoke`, `gh` 2.106.0 and later revoke the token at GitHub,
   including a copy in the vault. Unset all four variables because `gh` refuses
   to log out while they are set.
3. **Use HTTPS remotes only.** `git` sends `git@github.com:` and `ssh://`
   remotes over SSH, bypassing `HTTPS_PROXY`. Switch any SSH remote with:

   ```sh
   git remote set-url origin https://github.com/OWNER/REPO.git
   ```

   Remove any GitHub SSH key accepted from the machine at
   `https://github.com/settings/keys`. Run `scro doctor` in each repo folder to
   check for leftover tokens, SSH remotes, and `insteadOf` rules.

## What the `github` gate allows, asks, and locks

| Mode | Examples |
| --- | --- |
| Allow | Reads; in listed owners: pull requests, issues, comments, reactions, draft releases, pushes to feature branches and deleting them, rerunning `pull_request` CI runs, cancelling runs. |
| Ask | `pr.merge`, `pr.auto_merge`, `review.approve`, `review.dismiss`, pushes to the default branch or `release/*`, tags, `release.publish`, `release.delete`, `workflow.dispatch` on the default branch, `secret.write`, `variable.write`, `deployment.create`, `environment.approve`, ask labels (`safe-to-test`, `lgtm`, `approved`, `automerge`, and others), `bot.invoke` mentions on the policy list. |
| Deny | `repo.settings`, `repo.protection`, `repo.admin`, `org.admin`, `account.write`, `workflow.dispatch` on any ref other than the default branch unless a rule names it. A signed policy can change these. |
| Locked | `credential.write`, `access.invite`, `workflow.token_permissions`, `webhook.write`, `codespace.access`, `repo.make_public`, `repo.delete`, `repo.transfer`. These stay `deny` in every policy. |

## Required agent behaviors

- **Pin merges with `--match-head-commit`.** An unpinned merge is denied.
  Read the head commit you reviewed first, then merge:

  ```sh
  gh pr view 42 --json headRefOid
  gh pr merge 42 --merge --match-head-commit <sha>
  ```

- **Give GitHub commands at least 100 seconds.** The gate holds asked requests
  for up to 90 seconds. In Codex, set `timeout_ms` to at least `100000`.
- **Wait on late approvals.** If the 90-second hold expires, the command fails
  with `scro: … is waiting for approval (approval apr_…)`. Run:

  ```sh
  scro approval wait apr_…
  ```

  Once approved, the exact same command passes once within 15 minutes. Use
  `scro approval list --pending` after a killed or hung command, and
  `scro approval withdraw <approval-id>` to cancel an ask you no longer need.
- **Push new commits to a branch first.** A default-branch push that asks is
  denied if GitHub does not already have the commit, because the approval page
  must show what changed rather than a bare SHA. In an empty repo, create the
  default branch first, as the deny shows: the first branch pushed becomes the
  default.

## Grants and frozen head branches

- **Grants:** On the approval page, you can change **just once** to a timed
  grant where the action permits one (for example, up to 24 hours and 250 uses
  for `git.push` or 24 hours and 100 uses for `pr.merge`). Actions such as
  `release.publish`, `release.delete`, `bot.invoke`, `deployment.create`,
  `environment.approve`, `secret.write`, `variable.write`, and `issue.delete`
  offer no grant.
- **Frozen head branches:** Enabling auto-merge, adding a merge label
  (`automerge`, `auto-merge`, `ready-to-merge`, `approved`, or `lgtm`),
  posting a bot merge or approve chatops command, or enabling Copilot's Agent
  Merge freezes the PR's head branch so the agent can push no unapproved
  commits. Wait for the PR to merge or close, turn auto-merge off (or remove
  the PR from GitHub's merge queue, since turning auto-merge off does not
  dequeue it), or request an unfreeze. Turning Agent Merge off does not end
  its freeze. To request an unfreeze, run:

  ```sh
  scro branch unfreeze OWNER/REPO#PR
  ```

## Propose policy changes without loosening custody

Agents cannot edit policy directly. To propose a change:

```sh
scro policy show --gate github --json
scro policy actions --gate github --json
scro policy check pr.merge acme/web#12
scro policy propose edits.json --gate github --reason "Explain the change"
scro policy proposals
```

Nothing takes effect until you sign the proposal with a passkey on the vault
page. High-impact edits (such as allowing merges, default-branch pushes,
secrets, or removing an ask or merge label) must be submitted as single-edit
proposals and require an explicit confirmation before signing.
