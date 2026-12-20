# gh write commands: GitHub API inventory

Source: the GitHub CLI at commit `5056c0a8e`. Request shapes were read from source.

- Paths are relative to the cli repo.
- `READ` marks a preceding lookup the command runs to find ids or state.
- GraphQL rows give the mutation field name and, in parentheses, the operation name passed to the client.
- "Not traced" means the read exists but its query was not followed.

## Pull requests

| command | protocol | method+path or mutation | key input fields | source |
|---|---|---|---|---|
| gh pr create | READ GraphQL | `RepoMetadata` (labels, assignees, reviewers, projects, milestones lookup) | — | pkg/cmd/pr/shared/params.go :: AddMetadataToIssueParams → api/queries_repo.go :: RepoMetadata |
| gh pr create | GraphQL | mutation `createPullRequest` (op `PullRequestCreate`) | repositoryId, title, body, draft, baseRefName, headRefName, maintainerCanModify | api/queries_pr.go :: CreatePullRequest; called from pkg/cmd/pr/create/create.go :: submitPR |
| gh pr create | GraphQL | mutation `updatePullRequest` (op `PullRequestCreateMetadata`); only when labelIds, assigneeIds, projectIds or milestoneId is non-blank | pullRequestId, labelIds, assigneeIds, projectIds, milestoneId | api/queries_pr.go :: CreatePullRequest |
| gh pr create | GraphQL | mutation `replaceActorsForAssignable` (op `ReplaceActorsForAssignable`); github.com path when assignees are set | assignableId, actorLogins | api/queries_pr.go :: ReplaceActorsForAssignableByLogin; called from CreatePullRequest |
| gh pr create | GraphQL | mutation `requestReviewsByLogin` (op `RequestReviewsByLogin`); when user, bot or team reviewers are set | pullRequestId, userLogins, botLogins, teamSlugs, union=true | api/queries_pr_review.go :: RequestReviewsByLogin; called from CreatePullRequest |
| gh pr create | GraphQL | mutation `requestReviews` (op `PullRequestCreateRequestReviews`); GHES fallback when no login lists | pullRequestId, userIds, teamIds, union=true | api/queries_pr.go :: CreatePullRequest |
| gh pr create | GraphQL | mutations `addProjectV2ItemById` / `deleteProjectV2Item` (op `UpdateProjectV2Items`); when projectV2Ids are set | projectId, contentId (PR node id) | api/queries_projects_v2.go :: UpdateProjectV2Items; called from CreatePullRequest |
| gh pr create | REST | POST `repos/{owner}/{repo}/forks`; only when the head branch must go to a fork | body from ForkRepo | api/queries_repo.go :: ForkRepo; called from pkg/cmd/pr/create/create.go :: handlePush |
| gh pr create | REST (uploads host) | POST `https://uploads.github.com/user-attachments/assets`; only when the body has local attachments | file bytes, query params | internal/attachments/client.go :: postAsset |
| gh pr merge | READ GraphQL | query `PullRequestByNumber` (or `PullRequestForBranch`) | id, mergeStateStatus, isInMergeQueue, isMergeQueueEnabled, headRefName, baseRefName | pkg/cmd/pr/shared/finder.go :: findByNumber, findForRefs |
| gh pr merge | READ GraphQL | query `PullRequestMergeText` (interactive only, to prefill subject/body) | node id, mergeType | pkg/cmd/pr/merge/http.go :: getMergeText |
| gh pr merge | GraphQL | mutation `mergePullRequest` (op `PullRequestMerge`) | pullRequestId, mergeMethod (MERGE/REBASE/SQUASH), commitHeadline, commitBody (if set), authorEmail, expectedHeadOid (from --match-head-commit) | pkg/cmd/pr/merge/http.go :: mergePullRequest; called from pkg/cmd/pr/merge/merge.go :: mergeContext.merge |
| gh pr merge --auto | GraphQL | mutation `enablePullRequestAutoMerge` (op `PullRequestAutoMerge`); used when the PR is not immediately mergeable, or when the base has a merge queue | same input as MergePullRequestInput (embedded) | pkg/cmd/pr/merge/http.go :: mergePullRequest (payload.auto); decision in merge.go :: NewMergeContext (`autoMerge`) and mergeContext.shouldAddToMergeQueue |
| gh pr merge --disable-auto | GraphQL | mutation `disablePullRequestAutoMerge` (op `PullRequestAutoMergeDisable`) | pullRequestId | pkg/cmd/pr/merge/http.go :: disableAutoMerge; called from merge.go :: mergeContext.disableAutoMerge |
| gh pr merge --admin | GraphQL | no admin field is sent; same `mergePullRequest` mutation | as above | pkg/cmd/pr/merge/merge.go :: blockedReason, mergeContext.canMerge (client-side check only); mutation in pkg/cmd/pr/merge/http.go :: mergePullRequest |
| gh pr merge (branch cleanup) | REST | DELETE `repos/{owner}/{repo}/git/refs/heads/{branch}`; skipped if already merged, cross-repo, or --auto | — | api/queries_pr.go :: BranchDeleteRemote; called from pkg/cmd/pr/merge/merge.go :: mergeContext.deleteRemoteBranch |
| gh pr review --approve / --request-changes / --comment | READ GraphQL | query `PullRequestByNumber` (fields id, number) | — | pkg/cmd/pr/shared/finder.go :: findByNumber |
| gh pr review | GraphQL | mutation `addPullRequestReview` (op `PullRequestReviewAdd`) | pullRequestId, event (APPROVE / REQUEST_CHANGES / COMMENT), body | api/queries_pr_review.go :: AddReview; called from pkg/cmd/pr/review/review.go :: reviewRun |
| gh pr comment | READ GraphQL | query `CommentsForPullRequest` (only for --edit-last / --delete-last) | — | pkg/cmd/pr/shared/finder.go :: preloadPrComments |
| gh pr comment | GraphQL | mutation `addComment` (op `CommentCreate`) | subjectId (PR node id), body | api/queries_comments.go :: CommentCreate; called from pkg/cmd/pr/shared/commentable.go :: createComment; entry NewCmdComment in pkg/cmd/pr/comment/comment.go |
| gh pr comment --edit-last | GraphQL | mutation `updateIssueComment` (op `CommentUpdate`) | id, body | api/queries_comments.go :: CommentUpdate; called from pkg/cmd/pr/shared/commentable.go :: updateComment |
| gh pr comment --delete-last | GraphQL | mutation `deleteIssueComment` (op `CommentDelete`) | id | api/queries_comments.go :: CommentDelete; called from pkg/cmd/pr/shared/commentable.go :: deleteComment |
| gh pr comment --web | none | opens browser; no API write | — | pkg/cmd/pr/shared/commentable.go :: createComment (InputTypeWeb branch) |
| gh pr edit (title, body, base, milestone, assignees, projects) | GraphQL | mutation `updatePullRequest` (op `PullRequestUpdate`) | pullRequestId, title, body, baseRefName (only if base edited), assigneeIds (only if actors not supported), projectIds, milestoneId; each field nil unless edited | pkg/cmd/pr/shared/editable_http.go :: UpdateIssue → replaceIssueFields → updatePullRequest; entry pkg/cmd/pr/edit/edit.go :: updatePullRequest |
| gh pr edit (assignees, github.com) | GraphQL | mutation `replaceActorsForAssignable` (op `ReplaceActorsForAssignable`) | assignableId, actorLogins | api/queries_pr.go :: ReplaceActorsForAssignableByLogin; called from pkg/cmd/pr/shared/editable_http.go :: UpdateIssue |
| gh pr edit --add-label / --remove-label | READ GraphQL then GraphQL | label ids resolved from repo metadata, then mutations `addLabelsToLabelable` (op `LabelAdd`) and `removeLabelsFromLabelable` (op `LabelRemove`); discrete per call, not a replace | labelableId, labelIds | pkg/cmd/pr/shared/editable_http.go :: addLabels, removeLabels (via UpdateIssue) |
| gh pr edit --add-reviewer / --remove-reviewer (github.com) | GraphQL | mutation `requestReviewsByLogin` (op `RequestReviewsByLogin`) with union=false (replace to full set) | pullRequestId, userLogins, botLogins (`[bot]` suffix added), teamSlugs, union=false | api/queries_pr_review.go :: RequestReviewsByLogin; called from pkg/cmd/pr/edit/edit.go :: updatePullRequestReviewsGraphQL |
| gh pr edit --add-reviewer / --remove-reviewer (GHES) | REST | POST `repos/{owner}/{repo}/pulls/{number}/requested_reviewers` (add) and DELETE same path (remove) | reviewers, team_reviewers | api/queries_pr_review.go :: AddPullRequestReviews, RemovePullRequestReviews; called from pkg/cmd/pr/edit/edit.go :: updatePullRequestReviewsREST |
| gh pr edit --add-project / --remove-project | GraphQL | mutations `addProjectV2ItemById` / `deleteProjectV2Item` (op `UpdateProjectV2Items`) | projectId, contentId or itemId | api/queries_projects_v2.go :: UpdateProjectV2Items; called from pkg/cmd/pr/shared/editable_http.go :: UpdateIssue |
| gh pr close | GraphQL | mutation `closePullRequest` (op `PullRequestClose`) | pullRequestId | api/queries_pr.go :: PullRequestClose; called from pkg/cmd/pr/close/close.go :: closeRun |
| gh pr close --comment | GraphQL | mutation `addComment` (op `CommentCreate`) | subjectId, body | pkg/cmd/pr/shared/commentable.go :: CommentableRun → createComment → api/queries_comments.go :: CommentCreate |
| gh pr close --delete-branch | REST | DELETE `repos/{owner}/{repo}/git/refs/heads/{headRefName}`; not for cross-repo PRs | — | api/queries_pr.go :: BranchDeleteRemote; called from pkg/cmd/pr/close/close.go :: closeRun |
| gh pr reopen | GraphQL | mutation `reopenPullRequest` (op `PullRequestReopen`) | pullRequestId | api/queries_pr.go :: PullRequestReopen; called from pkg/cmd/pr/reopen/reopen.go :: reopenRun |
| gh pr ready | GraphQL | mutation `markPullRequestReadyForReview` (op `PullRequestReadyForReview`) | pullRequestId | api/queries_pr.go :: PullRequestReady; called from pkg/cmd/pr/ready/ready.go :: readyRun |
| gh pr ready --undo | GraphQL | mutation `convertPullRequestToDraft` (op `ConvertPullRequestToDraft`) | pullRequestId | api/queries_pr.go :: ConvertPullRequestToDraft; called from pkg/cmd/pr/ready/ready.go :: readyRun |
| gh pr update-branch | READ GraphQL | `compare(headRef)` (ComparePullRequestBaseBranchWith); write skipped when behind count is 0 | — | api/queries_pr.go :: ComparePullRequestBaseBranchWith; pkg/cmd/pr/update-branch/update_branch.go :: updateBranchRun |
| gh pr update-branch | GraphQL | mutation `updatePullRequestBranch` (op `PullRequestUpdateBranch`) | pullRequestId, expectedHeadOid (pr.HeadRefOid), updateMethod (MERGE default, REBASE with --rebase) | api/queries_pr.go :: UpdatePullRequestBranch; called from pkg/cmd/pr/update-branch/update_branch.go :: updatePullRequestBranch |

## Issues

| command | protocol | method+path or mutation | key input fields | source |
|---|---|---|---|---|
| gh issue create | READ GraphQL | `RepoMetadata` (metadata lookup), `IssueRepoInfo`, `RepoIssueTypes` (when a type is set) | — | pkg/cmd/issue/create/create.go :: createRun; api/queries_repo.go :: RepoMetadata |
| gh issue create | GraphQL | mutation `createIssue` (op `IssueCreate`) | repositoryId, title, body, issueTemplate, labelIds, assigneeIds (not when actors supported), milestoneId, projectIds | api/queries_issue.go :: IssueCreate; called from pkg/cmd/issue/create/create.go :: createRun |
| gh issue create (post-create) | GraphQL | mutation `replaceActorsForAssignable` (op `ReplaceActorsForAssignable`) when assigneeLogins set | assignableId, actorLogins | api/queries_issue.go :: IssueCreate → api/queries_pr.go :: ReplaceActorsForAssignableByLogin |
| gh issue create (post-create) | GraphQL | mutations `addProjectV2ItemById` (op `UpdateProjectV2Items`) when projectV2Ids set | projectId, contentId | api/queries_issue.go :: IssueCreate → api/queries_projects_v2.go :: UpdateProjectV2Items |
| gh issue create --parent / --blocked-by / --blocking (deferred) | GraphQL | mutations `updateIssueIssueType` (op `UpdateIssueIssueType`), `addSubIssue` (op `AddSubIssue`), `addBlockedBy` (op `AddBlockedBy`), plus remove variants | issueId, issueTypeId, parent/child ids | api/queries_issue.go :: DeferredUpdateIssue; called from pkg/cmd/issue/create/create.go :: createRun |
| gh issue edit (title, body, assignees, milestone, projects) | GraphQL | mutation `updateIssue` (op `IssueUpdate`) | id, title, body, assigneeIds, projectIds, milestoneId; nil unless edited | pkg/cmd/pr/shared/editable_http.go :: UpdateIssue → replaceIssueFields → updateIssue; entry pkg/cmd/issue/edit/edit.go :: editRun |
| gh issue edit --add-label / --remove-label | GraphQL | mutations `addLabelsToLabelable` (op `LabelAdd`) and `removeLabelsFromLabelable` (op `LabelRemove`) | labelableId, labelIds | pkg/cmd/pr/shared/editable_http.go :: addLabels, removeLabels; called from UpdateIssue (from pkg/cmd/issue/edit/edit.go :: editRun) |
| gh issue edit (sub-issues / blocked-by / issue type) | GraphQL | `DeferredUpdateIssue` mutations as above | — | api/queries_issue.go :: DeferredUpdateIssue; called from pkg/cmd/issue/edit/edit.go :: editRun |
| gh issue comment | GraphQL | mutation `addComment` (op `CommentCreate`); `--edit-last` → `updateIssueComment` (op `CommentUpdate`); `--delete-last` → `deleteIssueComment` (op `CommentDelete`) | subjectId (issue node id), body / id | pkg/cmd/pr/shared/commentable.go :: CommentableRun, createComment, updateComment, deleteComment; api/queries_comments.go :: CommentCreate, CommentUpdate, CommentDelete; entry pkg/cmd/issue/comment/comment.go :: NewCmdComment |
| gh issue close | GraphQL | mutation `closeIssue` (op `IssueClose`) | issueId, stateReason (COMPLETED / NOT_PLANNED / DUPLICATE), duplicateIssueId | pkg/cmd/issue/close/close.go :: apiClose; called from closeRun |
| gh issue close --comment | GraphQL | `addComment` (op `CommentCreate`) | subjectId, body | pkg/cmd/pr/shared/commentable.go :: CommentableRun |
| gh issue reopen | GraphQL | mutation `reopenIssue` (op `IssueReopen`) | issueId | pkg/cmd/issue/reopen/reopen.go :: apiReopen |

## Labels

| command | protocol | method+path or mutation | key input fields | source |
|---|---|---|---|---|
| gh label create | REST | POST `repos/{owner}/{repo}/labels` | name, description, color | pkg/cmd/label/create.go :: createLabel |
| gh label create --force | REST | on "already exists", PATCH `repos/{owner}/{repo}/labels/{name}` | description, color (name in path) | pkg/cmd/label/create.go :: createLabel → updateLabel |
| gh label delete | REST | DELETE `repos/{owner}/{repo}/labels/{name}` | name in path | pkg/cmd/label/delete.go :: deleteLabel; called from deleteRun |

## Releases

| command | protocol | method+path or mutation | key input fields | source |
|---|---|---|---|---|
| gh release create | READ GraphQL | query `RepositoryFindRef` (tag exists on remote) | qualifiedName `refs/tags/{tag}` | pkg/cmd/release/create/http.go :: remoteTagExists |
| gh release create | READ REST | HEAD `repos/{owner}/{repo}/releases/tags/{tag}` (published release exists check; 404 means no) | — | pkg/cmd/release/create/http.go :: publishedReleaseExists |
| gh release create --generate-notes | REST | POST `repos/{owner}/{repo}/releases/generate-notes` | tag_name, target_commitish, previous_tag_name | pkg/cmd/release/create/http.go :: generateReleaseNotes |
| gh release create | REST | POST `repos/{owner}/{repo}/releases` | tag_name, target_commitish, name, body, draft (true when assets are attached and not --draft), prerelease, make_latest, discussion_category_name, generate_release_notes | pkg/cmd/release/create/http.go :: createRelease; called from pkg/cmd/release/create/create.go :: createRun |
| gh release create (assets) | REST (uploads host) | POST `upload_url` of the new release (`{?name,label}` template stripped), once per asset | file bytes; query name, label | pkg/cmd/release/shared/upload.go :: ConcurrentUpload → uploadAsset; called from createRun |
| gh release create (assets, draft-while-uploading) | REST | PATCH release `api_url` (`repos/{owner}/{repo}/releases/{id}`) with draft=false | draft, make_latest, discussion_category_name | pkg/cmd/release/create/http.go :: publishRelease |
| gh release create (upload failure) | REST | DELETE release `api_url` to clean up the draft | — | pkg/cmd/release/create/http.go :: deleteRelease; called from createRun (cleanupDraftRelease) |
| gh release upload | READ REST | GET `repos/{owner}/{repo}/releases/tags/{tag}` | — | pkg/cmd/release/shared/fetch.go :: FetchRelease; called from pkg/cmd/release/upload/upload.go :: uploadRun |
| gh release upload --clobber | REST | DELETE existing asset `api_url`, then re-upload | — | pkg/cmd/release/shared/upload.go :: deleteAsset, uploadWithDelete; ExistingURL set in pkg/cmd/release/upload/upload.go :: uploadRun |
| gh release upload | REST (uploads host) | POST `upload_url` (`{?name,label}` template stripped) | file bytes; name, label query params | pkg/cmd/release/shared/upload.go :: uploadAsset, ConcurrentUpload; called from uploadRun |
| gh release delete | READ REST | GET `repos/{owner}/{repo}/releases/tags/{tag}` | — | pkg/cmd/release/shared/fetch.go :: FetchRelease; called from pkg/cmd/release/delete/delete.go :: deleteRun |
| gh release delete | REST | DELETE release `api_url` (`repos/{owner}/{repo}/releases/{id}`) | — | pkg/cmd/release/delete/delete.go :: deleteRelease |
| gh release delete --cleanup-tag | REST | DELETE `repos/{owner}/{repo}/git/refs/tags/{tag}` | — | pkg/cmd/release/delete/delete.go :: deleteTag |

## Actions: workflow run, run rerun, run cancel

| command | protocol | method+path or mutation | key input fields | source |
|---|---|---|---|---|
| gh workflow run | READ REST | GET `repos/{owner}/{repo}/actions/workflows` (list) or `.../actions/workflows/{id}` (by id) to resolve the workflow | — | pkg/cmd/workflow/shared/shared.go :: GetWorkflows, getWorkflowByID |
| gh workflow run | READ REST | GET workflow file contents to read `workflow_dispatch` inputs | ref | pkg/cmd/workflow/shared/shared.go :: GetWorkflowContent |
| gh workflow run | REST | POST `repos/{owner}/{repo}/actions/workflows/{workflow_id}/dispatches` | ref, inputs, return_run_details (true when the DispatchRunDetails feature is on); response parsed for workflow_run_id, run_url, html_url | pkg/cmd/workflow/run/run.go :: runRun |
| gh run rerun | READ REST | GET `repos/{owner}/{repo}/actions/runs/{run_id}` (or runs list with filter) and GET `repos/{owner}/{repo}/actions/jobs/{job_id}` for --job | — | pkg/cmd/run/shared/shared.go :: GetRun, GetJob, GetRunsWithFilter; called from pkg/cmd/run/rerun/rerun.go :: runRerun |
| gh run rerun | REST | POST `repos/{owner}/{repo}/actions/runs/{run_id}/rerun`; with --failed, POST `.../rerun-failed-jobs` | enable_debug_logging (body only with --debug; otherwise no body) | pkg/cmd/run/rerun/rerun.go :: rerunRun, requestBody |
| gh run rerun --job | REST | POST `repos/{owner}/{repo}/actions/jobs/{job_id}/rerun` | enable_debug_logging (only with --debug) | pkg/cmd/run/rerun/rerun.go :: rerunJob |
| gh run cancel | READ REST | GET `repos/{owner}/{repo}/actions/runs/{run_id}` or filtered runs list (interactive selection) | — | pkg/cmd/run/shared/shared.go :: GetRun, GetRunsWithFilter; called from pkg/cmd/run/cancel/cancel.go :: runCancel |
| gh run cancel | REST | POST `repos/{owner}/{repo}/actions/runs/{run_id}/cancel`; with --force, POST `.../force-cancel` | no body | pkg/cmd/run/cancel/cancel.go :: cancelWorkflowRun |

## Secrets and variables

| command | protocol | method+path or mutation | key input fields | source |
|---|---|---|---|---|
| gh secret set (repo, actions or dependabot app) | READ REST | GET `repos/{owner}/{repo}/{app}/secrets/public-key` | — | pkg/cmd/secret/set/http.go :: getRepoPubKey |
| gh secret set (repo) | REST | PUT `repos/{owner}/{repo}/{app}/secrets/{name}` | encrypted_value, key_id | pkg/cmd/secret/set/http.go :: putRepoSecret → putSecret; called from pkg/cmd/secret/set/set.go :: setSecret |
| gh secret set --env | REST | PUT `repos/{owner}/{repo}/environments/{env}/secrets/{name}` (public key via GET `.../environments/{env}/secrets/public-key`) | encrypted_value, key_id | pkg/cmd/secret/set/http.go :: putEnvSecret, getEnvPubKey |
| gh secret set --org | REST | PUT `orgs/{org}/{app}/secrets/{name}` | encrypted_value, key_id, visibility, selected_repository_ids (int64; string ids for dependabot) | pkg/cmd/secret/set/http.go :: putOrgSecret |
| gh secret set --user (codespaces) | REST | PUT `user/codespaces/secrets/{name}` | encrypted_value, key_id, selected_repository_ids | pkg/cmd/secret/set/http.go :: putUserSecret |
| gh secret set --repos (org/user) | READ GraphQL | repo name → id lookup | — | api/queries_repo.go :: GetRepoIDs; called from pkg/cmd/secret/set/set.go :: mapRepoNamesToIDs |
| gh variable set (repo) | REST | POST `repos/{owner}/{repo}/actions/variables`; on 409, PATCH `repos/{owner}/{repo}/actions/variables/{name}` | name, value | pkg/cmd/variable/set/http.go :: postRepoVariable, patchRepoVariable; orchestrated by setVariable |
| gh variable set --env | READ GraphQL then REST | repo id lookup (api.GetRepoIDs); POST `repositories/{repo_id}/environments/{env}/variables`; on 409, PATCH `repositories/{repo_id}/environments/{env}/variables/{name}` | name, value | pkg/cmd/variable/set/http.go :: postEnvVariable, patchEnvVariable; setVariable |
| gh variable set --org | REST | POST `orgs/{org}/actions/variables`; on 409, PATCH `orgs/{org}/actions/variables/{name}` | name, value, visibility, selected_repository_ids | pkg/cmd/variable/set/http.go :: postOrgVariable, patchOrgVariable; setVariable |

## Repositories

| command | protocol | method+path or mutation | key input fields | source |
|---|---|---|---|---|
| gh repo create (no template, no gitignore/license/readme) | GraphQL | mutation `createRepository` (op `RepositoryCreate`) | name, description, homepageUrl, visibility, ownerId, teamId, hasIssuesEnabled, hasWikiEnabled | pkg/cmd/repo/create/http.go :: repoCreate |
| gh repo create --template | GraphQL | mutation `cloneTemplateRepository` (op `CloneTemplateRepository`); then mutation `updateRepository` (op `UpdateRepository`) if wiki, issues or homepage differ from defaults | name, visibility, description, ownerId, repositoryId (template), includeAllBranches; updateRepository: repositoryId, hasWikiEnabled, hasIssuesEnabled, homepageUrl | pkg/cmd/repo/create/http.go :: repoCreate |
| gh repo create (gitignore, license or readme) | REST | POST `user/repos` or POST `orgs/{org}/repos` | name, description, homepage, private, visibility (org), team_id, has_issues, has_wiki, gitignore_template, license_template, auto_init | pkg/cmd/repo/create/http.go :: repoCreate; api/queries_repo.go :: CreateRepoTransformToV4 |
| gh repo create (owner lookup) | READ GraphQL | owner resolution; current user id | — | pkg/cmd/repo/create/http.go :: resolveOwner; api/queries_user.go :: CurrentUserID |
| gh repo delete | READ GraphQL | `viewer { login }` when no owner in the argument | — | api/queries_user.go :: CurrentLoginName; called from pkg/cmd/repo/delete/delete.go :: deleteRun |
| gh repo delete | REST | DELETE `repos/{owner}/{repo}` | — | pkg/cmd/repo/delete/http.go :: deleteRepo |
| gh repo edit (settings) | REST | PATCH `repos/{owner}/{repo}` | allow_forking, allow_update_branch, default_branch, delete_branch_on_merge, description, allow_auto_merge, has_issues, allow_merge_commit, has_projects, has_discussions, allow_rebase_merge, allow_squash_merge, has_wiki, homepage, is_template, security_and_analysis, squash_merge_commit_title/message, visibility (sent only when the body is non-empty) | api/queries_repo.go :: CreateRepoTransformToV4 (method PATCH); called from pkg/cmd/repo/edit/edit.go :: editRun |
| gh repo edit --add-topic / --remove-topic | READ REST | GET `repos/{owner}/{repo}/topics` (non-interactive only) | — | pkg/cmd/repo/edit/edit.go :: getTopics |
| gh repo edit --add-topic / --remove-topic | REST | PUT `repos/{owner}/{repo}/topics`; skipped when the set is unchanged | names (full resulting set) | pkg/cmd/repo/edit/edit.go :: setTopics; called from editRun |

## Ruleset

| command | protocol | method+path or mutation | key input fields | source |
|---|---|---|---|---|
| gh ruleset (any writes) | not found | no POST, PUT, PATCH or DELETE and no mutation exists. Subcommands are `check`, `list`, `view` only | — | pkg/cmd/ruleset/ruleset.go (command tree); pkg/cmd/ruleset/{check,list,view,shared}/ searched for write methods and mutations |
| gh ruleset list (read, for reference) | READ GraphQL | repository and org ruleset queries | — | pkg/cmd/ruleset/shared/http.go :: listRulesets, rulesetsQuery |
| gh ruleset view (read, for reference) | READ REST | GET ruleset by path (path built by the caller) | — | pkg/cmd/ruleset/view/http.go :: viewRuleset |
| gh ruleset check (read, for reference) | READ REST | GET `repos/{owner}/{repo}/rules/branches/{branch}` | — | pkg/cmd/ruleset/check/check.go :: checkRun |

## Auth

| command | protocol | method+path or mutation | key input fields | source |
|---|---|---|---|---|
| gh auth token | none on the default path | reads the stored token from config or keyring; no API call | — | pkg/cmd/auth/token/token.go :: tokenRun, getTokenReadOnly |
| gh auth token (expired refreshable token) | OAuth, not in repo | token refresh via `oauth.Refresh` (external module `github.com/cli/oauth` v1.3.0). The exact endpoint is not in this repo. `script/refreshable-token-e2e.sh` greps for `login/oauth/access_token`, which suggests `POST {host}/login/oauth/access_token` with grant_type=refresh_token | refresh token, client id | internal/config/refreshable.go (ActiveTokenWithRefresh, TokenForUserWithRefresh); internal/authflow/refresh.go :: TokenRefresher.Refresh. UNRESOLVED: exact path and body not verified from source |
| gh auth refresh | OAuth, not in repo | device flow via `oauth.Flow` (external module, v1.3.0). Endpoints are not in this repo. The e2e script above is the only in-repo reference to `login/oauth/access_token`. UNRESOLVED: device-code and token-poll paths not verified from source | scopes, clipboard, requestRefreshToken | pkg/cmd/auth/refresh/refresh.go :: refreshRun; internal/authflow/flow.go :: AuthFlow |
| gh auth refresh (identity check) | READ GraphQL | query `UserCurrent` (`viewer { login }`) | — | pkg/cmd/auth/shared/login_flow.go :: GetCurrentLogin |
| gh auth refresh (scope check) | READ REST | GET host root; reads the `X-Oauth-Scopes` response header | — | pkg/cmd/auth/shared/oauth_scopes.go :: GetScopes; called from pkg/cmd/auth/refresh/refresh.go :: refreshRun |
| gh auth refresh (https setup) | none (local) | configures git credential helper locally; no API call | — | pkg/cmd/auth/refresh/refresh.go :: refreshRun (interactive https branch) |

## Summary

- Entries: 29 (`gh auth token` and `gh auth refresh` counted separately).
- Unresolved: 2. `gh auth refresh` (device flow and token exchange) and the refresh branch of `gh auth token`. Both go through the external `github.com/cli/oauth` v1.3.0 module, which is not on disk, so the exact paths were not verified.
- `gh ruleset`: no write subcommands exist (`check`, `list`, `view` only). Its write row is "not found".
- Deliberate scope choices: `gh release delete-asset`, `gh release edit`, and `gh label edit` were not inventoried (not in the requested list). `gh repo create --clone`/`--push` local git operations are not API calls and are not listed.
