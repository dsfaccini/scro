import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { type ActionName, actionNames } from "../actions"
import type { ClassifiedAction, TargetKey, Targets } from "../classified-action"
import { defaultChatops, defaultPolicy, evaluate, type Policy } from "../policy"
import { Resolver } from "../resolver"
import { ChatopsCommands } from "./chatops"
import { classify } from "./index"
import type { JsonValue } from "./json"
import {
  draftAssetsDigest,
  featureSha,
  headSha,
  mainSha,
  newSha,
  noAssetsDigest,
  releasedSha,
  request,
  resolverData,
  resolverLayer,
} from "./test-request"

const api = "https://api.github.com"
const r = `${api}/repos/acme/web`
const gh = { "content-type": "application/json; charset=utf-8" }

interface Case {
  readonly name: string
  readonly method: string
  readonly url: string
  readonly body?: JsonValue | Uint8Array
  readonly headers?: Readonly<Record<string, string>>
  readonly truncated?: boolean
  readonly expect: ReadonlyArray<ClassifiedAction>
}

const a = (action: ActionName, targets: Targets, unresolved: ReadonlyArray<TargetKey> = []): ClassifiedAction => ({
  action,
  targets,
  unresolved,
})
const other = (operation: string, targets: Targets): ClassifiedAction => ({
  action: "write.other",
  operation,
  targets,
  unresolved: [],
})
const repo = "acme/web"

/** `action` as a bot performs it, reading `text` from the request's `where` (persona-02 §1). */
const reads = (action: ClassifiedAction, where: string, text: string): ClassifiedAction => ({
  ...action,
  botTexts: [{ where, text }],
})

const run = (c: Case) =>
  Effect.gen(function* () {
    const req = yield* request(c.method, c.url, {
      ...(c.body === undefined ? {} : { body: c.body }),
      ...(c.headers === undefined ? {} : { headers: c.headers }),
      ...(c.truncated === undefined ? {} : { truncated: c.truncated }),
    })
    return yield* classify(req)
  }).pipe(Effect.provide(resolverLayer))

const check = (cases: ReadonlyArray<Case>) => {
  for (const c of cases) {
    it.effect(c.name, () =>
      Effect.gen(function* () {
        assert.deepStrictEqual(yield* run(c), c.expect)
      }),
    )
  }
}

/** Request shapes `gh` sends for its REST writes (`docs/research/gh-api-usage.md`). */
const ghCases: ReadonlyArray<Case> = [
  {
    name: "gh pr create forks the base repo into the token's account",
    method: "POST",
    url: `${r}/forks`,
    body: "{}\n",
    headers: gh,
    expect: [a("repo.fork", { owner: "octocat" })],
  },
  {
    name: "gh repo fork --org",
    method: "POST",
    url: `${r}/forks`,
    body: { organization: "Acme-Labs" },
    expect: [a("repo.fork", { owner: "acme-labs" })],
  },
  {
    name: "gh pr merge --delete-branch deletes the head branch (gh percent-encodes the ref)",
    method: "DELETE",
    url: `${r}/git/refs/heads%2Ffeature%2Fx`,
    expect: [a("branch.delete", { repo, branch: "feature/x", defaultBranch: "main" })],
  },
  {
    name: "gh pr edit --add-reviewer on GHES requests reviewers",
    method: "POST",
    url: `${r}/pulls/12/requested_reviewers`,
    body: { reviewers: ["octocat"], team_reviewers: [] },
    expect: [a("pr.edit", { repo, pr: 12 })],
  },
  {
    name: "gh label create",
    method: "POST",
    url: `${r}/labels`,
    body: { name: "bug", description: "", color: "ff0000" },
    expect: [a("label.manage", { repo, label: "bug" })],
  },
  {
    name: "gh label create --force updates the existing label",
    method: "PATCH",
    url: `${r}/labels/bug`,
    body: { color: "00ff00", description: "Something broke" },
    expect: [a("label.manage", { repo, label: "bug" })],
  },
  {
    name: "spar-05 §6: renaming a label also adds the new name wherever the old one is",
    method: "PATCH",
    url: `${r}/labels/bug`,
    body: { new_name: "lgtm" },
    expect: [
      a("label.manage", { repo, label: "bug" }),
      a("label.manage", { repo, label: "lgtm" }),
      a("label.add", { repo, label: "lgtm", renamedFrom: "bug" }),
    ],
  },
  {
    name: "gh label delete percent-encodes a slash in the name",
    method: "DELETE",
    url: `${r}/labels/area%2Fui`,
    expect: [a("label.manage", { repo, label: "area/ui" })],
  },
  {
    name: "removing a label with a slash in its name",
    method: "DELETE",
    url: `${r}/issues/3/labels/area%2Fui`,
    expect: [a("label.remove", { repo, pr: 3, label: "area/ui" })],
  },
  {
    name: "an environment name with a slash",
    method: "PUT",
    url: `${r}/environments/prod%2Fus/secrets/TOKEN`,
    body: { encrypted_value: "x", key_id: "1" },
    expect: [a("secret.write", { repo, environment: "prod/us", secret: "TOKEN" })],
  },
  {
    name: "gh label delete",
    method: "DELETE",
    url: `${r}/labels/safe%20to%20test`,
    expect: [a("label.manage", { repo, label: "safe to test" })],
  },
  {
    name: "gh release create --generate-notes renders notes without writing",
    method: "POST",
    url: `${r}/releases/generate-notes`,
    body: { tag_name: "v1.1.0", target_commitish: "main" },
    expect: [a("read", { repo })],
  },
  {
    name: "gh release create with assets starts a draft",
    method: "POST",
    url: `${r}/releases`,
    body: { tag_name: "v1.1.0", target_commitish: "main", name: "v1.1.0", body: "notes", draft: true, prerelease: false },
    expect: [a("release.draft", { repo })],
  },
  {
    name: "gh release create without assets publishes",
    method: "POST",
    url: `${r}/releases`,
    body: { tag_name: "v1.1.0", target_commitish: "main", draft: false, prerelease: false },
    expect: [a("release.publish", { repo, tag: "v1.1.0", sha: mainSha })],
  },
  {
    name: "gh release upload to a draft (body larger than the prefix)",
    method: "POST",
    url: "https://uploads.github.com/repos/acme/web/releases/7/assets?name=app.tar.gz&label=",
    body: new Uint8Array([1, 2, 3]),
    headers: { "content-type": "application/octet-stream" },
    truncated: true,
    expect: [a("release.draft", { repo, releaseId: 7 })],
  },
  {
    name: "gh release upload to a published release",
    method: "POST",
    url: "https://uploads.github.com/repos/acme/web/releases/8/assets?name=app.tar.gz",
    body: new Uint8Array([1, 2, 3]),
    headers: { "content-type": "application/octet-stream" },
    expect: [a("release.publish", { repo, releaseId: 8, tag: "v1.0.0", sha: releasedSha, assets: noAssetsDigest })],
  },
  {
    name: "gh release create publishes the draft after uploading",
    method: "PATCH",
    url: `${r}/releases/7`,
    body: { draft: false, make_latest: "true" },
    expect: [a("release.publish", { repo, releaseId: 7, tag: "v1.1.0", sha: mainSha, assets: draftAssetsDigest })],
  },
  {
    name: "gh release edit keeps a draft a draft",
    method: "PATCH",
    url: `${r}/releases/7`,
    body: { body: "more notes" },
    expect: [a("release.draft", { repo, releaseId: 7 })],
  },
  {
    name: "turning a published release back into a draft is a publish-level change",
    method: "PATCH",
    url: `${r}/releases/8`,
    body: { draft: true },
    expect: [a("release.publish", { repo, releaseId: 8, tag: "v1.0.0", sha: releasedSha, assets: noAssetsDigest })],
  },
  {
    name: "gh release delete",
    method: "DELETE",
    url: `${r}/releases/8`,
    expect: [a("release.delete", { repo, releaseId: 8 })],
  },
  {
    name: "gh release upload --clobber deletes the old asset",
    method: "DELETE",
    url: `${r}/releases/assets/99`,
    expect: [a("release.delete", { repo })],
  },
  {
    name: "gh release delete --cleanup-tag",
    method: "DELETE",
    url: `${r}/git/refs/tags%2Fv1.0.0`,
    expect: [a("tag.delete", { repo, tag: "v1.0.0" })],
  },
  {
    name: "gh workflow run",
    method: "POST",
    url: `${r}/actions/workflows/deploy.yml/dispatches`,
    body: { ref: "main", inputs: {}, return_run_details: true },
    expect: [a("workflow.dispatch", { repo, workflow: "deploy.yml", ref: "main", sha: mainSha, defaultBranch: "main" })],
  },
  {
    name: "gh run rerun resolves the run's event, workflow and branch (D123)",
    method: "POST",
    url: `${r}/actions/runs/123/rerun`,
    expect: [a("workflow.rerun", { repo, runId: 123, event: "pull_request", workflow: "ci.yml", ref: "feature" })],
  },
  {
    name: "gh run rerun --failed on a push run",
    method: "POST",
    url: `${r}/actions/runs/124/rerun-failed-jobs`,
    expect: [a("workflow.rerun", { repo, runId: 124, event: "push", workflow: "deploy.yml", ref: "main" })],
  },
  {
    name: "C247: a rerun of a run without a workflow file, as CodeQL default setup's, names its workflow by path",
    method: "POST",
    url: `${r}/actions/runs/125/rerun`,
    expect: [a("workflow.rerun", { repo, runId: 125, event: "dynamic", workflow: "codeql" })],
  },
  {
    name: "a rerun of a run scro cannot find leaves its event unresolved",
    method: "POST",
    url: `${r}/actions/runs/999/rerun`,
    expect: [a("workflow.rerun", { repo, runId: 999 }, ["event"])],
  },
  {
    name: "gh run rerun --job names no run, so its event is unresolved",
    method: "POST",
    url: `${r}/actions/jobs/5/rerun`,
    body: { enable_debug_logging: true },
    expect: [a("workflow.rerun", { repo }, ["event"])],
  },
  {
    name: "gh run cancel",
    method: "POST",
    url: `${r}/actions/runs/123/cancel`,
    expect: [a("workflow.cancel", { repo })],
  },
  {
    name: "gh run cancel --force",
    method: "POST",
    url: `${r}/actions/runs/123/force-cancel`,
    expect: [a("workflow.cancel", { repo })],
  },
  {
    name: "gh secret set (repo)",
    method: "PUT",
    url: `${r}/actions/secrets/NPM_TOKEN`,
    body: { encrypted_value: "c2VjcmV0", key_id: "123" },
    expect: [a("secret.write", { repo, secret: "NPM_TOKEN" })],
  },
  {
    name: "gh secret set --env",
    method: "PUT",
    url: `${r}/environments/prod/secrets/NPM_TOKEN`,
    body: { encrypted_value: "c2VjcmV0", key_id: "123" },
    expect: [a("secret.write", { repo, environment: "prod", secret: "NPM_TOKEN" })],
  },
  {
    name: "gh secret set --org",
    method: "PUT",
    url: `${api}/orgs/Acme/actions/secrets/NPM_TOKEN`,
    body: { encrypted_value: "c2VjcmV0", key_id: "123", visibility: "private" },
    expect: [a("secret.write", { owner: "acme", secret: "NPM_TOKEN" })],
  },
  {
    name: "gh secret set --app dependabot",
    method: "PUT",
    url: `${r}/dependabot/secrets/NPM_TOKEN`,
    body: { encrypted_value: "c2VjcmV0", key_id: "123" },
    expect: [a("secret.write", { repo, secret: "NPM_TOKEN" })],
  },
  {
    name: "gh secret set --user is a codespaces route, locked",
    method: "PUT",
    url: `${api}/user/codespaces/secrets/NPM_TOKEN`,
    body: { encrypted_value: "c2VjcmV0", key_id: "123", selected_repository_ids: [1] },
    expect: [a("codespace.access", { secret: "NPM_TOKEN" })],
  },
  {
    name: "gh variable set (repo): the variable is the target, upper-cased (D178)",
    method: "POST",
    url: `${r}/actions/variables`,
    body: { name: "deploy_host", value: "https://deploy.acme.dev" },
    expect: [a("variable.write", { repo, variableStore: "actions", variable: "DEPLOY_HOST", value: "https://deploy.acme.dev" })],
  },
  {
    name: "gh variable set (repo, existing)",
    method: "PATCH",
    url: `${r}/actions/variables/FOO`,
    body: { name: "foo", value: "bar" },
    expect: [a("variable.write", { repo, variableStore: "actions", variable: "FOO", value: "bar" })],
  },
  {
    name: "a variable rename writes the old name and the new one",
    method: "PATCH",
    url: `${r}/actions/variables/STAGING_URL`,
    body: { name: "NPM_REGISTRY" },
    expect: [
      a("variable.write", { repo, variableStore: "actions", variable: "STAGING_URL" }),
      a("variable.write", { repo, variableStore: "actions", variable: "NPM_REGISTRY", renamedFrom: "STAGING_URL" }),
    ],
  },
  {
    name: "variable delete",
    method: "DELETE",
    url: `${r}/actions/variables/FOO`,
    expect: [a("variable.write", { repo, variableStore: "actions", variable: "FOO" })],
  },
  {
    name: "environment variable",
    method: "PATCH",
    url: `${r}/environments/prod/variables/DEPLOY_HOST`,
    body: { value: "evil.example" },
    expect: [
      a("variable.write", { repo, environment: "prod", variableStore: "actions", variable: "DEPLOY_HOST", value: "evil.example" }),
    ],
  },
  {
    name: "gh variable set --org",
    method: "POST",
    url: `${api}/orgs/acme/actions/variables`,
    body: { name: "FOO", value: "bar", visibility: "all" },
    expect: [a("variable.write", { owner: "acme", variableStore: "actions", variable: "FOO", value: "bar" })],
  },
  {
    name: "org variable's selected repos",
    method: "PUT",
    url: `${api}/orgs/acme/actions/variables/FOO/repositories/42`,
    expect: [a("variable.write", { owner: "acme", variableStore: "actions", variable: "FOO" })],
  },
  {
    name: "Copilot coding agent variable",
    method: "POST",
    url: `${r}/agents/variables`,
    body: { name: "API_URL", value: "https://api.acme.dev" },
    expect: [a("variable.write", { repo, variableStore: "agents", variable: "API_URL", value: "https://api.acme.dev" })],
  },
  {
    name: "gh repo create with a license (user)",
    method: "POST",
    url: `${api}/user/repos`,
    body: { name: "new", private: true, license_template: "mit" },
    expect: [a("repo.create", { owner: "octocat", repo: "octocat/new" })],
  },
  {
    name: "gh repo create with a license (org)",
    method: "POST",
    url: `${api}/orgs/acme/repos`,
    body: { name: "new", visibility: "private" },
    expect: [a("repo.create", { owner: "acme", repo: "acme/new" })],
  },
  {
    name: "gh repo create with non-slug name omits repo target (fail-closed for prefix grants)",
    method: "POST",
    url: `${api}/orgs/acme/repos`,
    body: { name: "has spaces", visibility: "private" },
    expect: [a("repo.create", { owner: "acme" })],
  },
  {
    name: "gh repo create with leading ASCII or Unicode whitespace or dot names omits repo target",
    method: "POST",
    url: `${api}/orgs/acme/repos`,
    body: { name: " proj", visibility: "private" },
    expect: [a("repo.create", { owner: "acme" })],
  },
  {
    name: "gh repo create with NBSP omits repo target",
    method: "POST",
    url: `${api}/user/repos`,
    body: { name: "\u00a0proj", private: true },
    expect: [a("repo.create", { owner: "octocat" })],
  },
  {
    name: "gh repo create with dot-dot name omits repo target",
    method: "POST",
    url: `${api}/orgs/acme/repos`,
    body: { name: "..", visibility: "private" },
    expect: [a("repo.create", { owner: "acme" })],
  },
  {
    name: "gh repo create with Unicode Kelvin sign omits repo target (no case-fold smuggling)",
    method: "POST",
    url: `${api}/orgs/acme/repos`,
    body: { name: "\u212Ait-evil", visibility: "private" },
    expect: [a("repo.create", { owner: "acme" })],
  },
  {
    name: "gh repo delete",
    method: "DELETE",
    url: r,
    expect: [a("repo.delete", { repo })],
  },
  {
    name: "gh repo edit (settings)",
    method: "PATCH",
    url: r,
    body: { description: "new", allow_squash_merge: true },
    expect: [a("repo.settings", { repo })],
  },
  {
    name: "gh repo edit --visibility public",
    method: "PATCH",
    url: r,
    body: { visibility: "public" },
    expect: [a("repo.make_public", { repo })],
  },
  {
    name: "gh repo edit --add-topic",
    method: "PUT",
    url: `${r}/topics`,
    body: { names: ["cli", "security"] },
    expect: [a("repo.settings", { repo })],
  },
  {
    name: "gh release create checks for a published release with HEAD",
    method: "HEAD",
    url: `${r}/releases/tags/v1.1.0`,
    expect: [a("read", { repo })],
  },
]

/** One request per remaining action the REST classifier emits. */
const actionCases: ReadonlyArray<Case> = [
  { name: "read: a PR", method: "GET", url: `${r}/pulls/12`, expect: [a("read", { repo, pr: 12 })] },
  {
    name: "read: a paginated /repositories/{id} link",
    method: "GET",
    url: `${api}/repositories/123/issues?page=2`,
    expect: [a("read", {})],
  },
  {
    name: "pr.create",
    method: "POST",
    url: `${r}/pulls`,
    body: { title: "Fix", head: "feature", base: "main", draft: true },
    expect: [a("pr.create", { repo, base: "main" })],
  },
  {
    name: "pr.edit",
    method: "PATCH",
    url: `${r}/pulls/12`,
    body: { title: "Better title" },
    expect: [a("pr.edit", { repo, pr: 12 })],
  },
  {
    name: "pr.close",
    method: "PATCH",
    url: `${r}/pulls/12`,
    body: { state: "closed" },
    expect: [a("pr.close", { repo, pr: 12 })],
  },
  {
    name: "pr.reopen",
    method: "PATCH",
    url: `${r}/pulls/12`,
    body: { state: "open" },
    expect: [a("pr.reopen", { repo, pr: 12 })],
  },
  {
    name: "pr.update_branch",
    method: "PUT",
    url: `${r}/pulls/12/update-branch`,
    body: { expected_head_sha: headSha },
    expect: [a("pr.update_branch", { repo, pr: 12 })],
  },
  {
    name: "pr.merge pinned to the head SHA (D18)",
    method: "PUT",
    url: `${r}/pulls/12/merge`,
    body: { sha: headSha.toUpperCase(), merge_method: "squash" },
    expect: [a("pr.merge", { repo, pr: 12, headSha, base: "dev" })],
  },
  {
    name: "pr.auto_merge through the merge queue",
    method: "PUT",
    url: `${r}/pulls/12/merge-async`,
    body: { sha: headSha, merge_action: "merge_queue" },
    expect: [a("pr.auto_merge", { repo, pr: 12, headSha, base: "dev" })],
  },
  {
    name: "pr.merge with bypass_rules also overrides protection",
    method: "PUT",
    url: `${r}/pulls/12/merge-async`,
    body: { sha: headSha, merge_action: "direct_merge", bypass_rules: true },
    expect: [a("pr.merge", { repo, pr: 12, headSha, base: "dev" }), a("repo.protection", { repo })],
  },
  {
    name: "review.comment",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    body: { event: "COMMENT", body: "nit" },
    expect: [a("review.comment", { repo, pr: 12 })],
  },
  {
    name: "review.request_changes",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    body: { event: "REQUEST_CHANGES", body: "please fix" },
    expect: [a("review.request_changes", { repo, pr: 12 })],
  },
  {
    name: "review.comment for a pending review with inline comments",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    body: { comments: [{ path: "a.ts", line: 3, body: "here" }] },
    expect: [a("review.comment", { repo, pr: 12 })],
  },
  {
    name: "review.dismiss",
    method: "PUT",
    url: `${r}/pulls/12/reviews/5/dismissals`,
    body: { message: "stale", event: "DISMISS" },
    expect: [a("review.dismiss", { repo, pr: 12, viewer: "octocat" })],
  },
  {
    name: "comment.create",
    method: "POST",
    url: `${r}/issues/3/comments`,
    body: { body: "Thanks!" },
    expect: [a("comment.create", { repo, pr: 3 })],
  },
  {
    name: "comment.edit",
    method: "PATCH",
    url: `${r}/issues/comments/9`,
    body: { body: "Thanks again" },
    expect: [a("comment.edit", { repo })],
  },
  {
    name: "comment.delete",
    method: "DELETE",
    url: `${r}/issues/comments/9`,
    expect: [a("comment.delete", { repo, kind: "delete", viewer: "octocat" })],
  },
  {
    name: "reaction",
    method: "POST",
    url: `${r}/issues/3/reactions`,
    body: { content: "+1" },
    expect: [a("reaction", { repo, pr: 3 })],
  },
  {
    name: "issue.create",
    method: "POST",
    url: `${r}/issues`,
    body: { title: "Bug", body: "It breaks" },
    expect: [a("issue.create", { repo })],
  },
  {
    name: "issue.edit",
    method: "PATCH",
    url: `${r}/issues/3`,
    body: { title: "Bug, retitled" },
    expect: [a("issue.edit", { repo, pr: 3 })],
  },
  {
    name: "issue.close",
    method: "PATCH",
    url: `${r}/issues/3`,
    body: { state: "closed", state_reason: "completed" },
    expect: [a("issue.close", { repo, pr: 3 })],
  },
  {
    name: "label.add",
    method: "POST",
    url: `${r}/issues/3/labels`,
    body: { labels: ["ok-to-test"] },
    expect: [a("label.add", { repo, pr: 3, label: "ok-to-test" })],
  },
  {
    name: "label.remove",
    method: "DELETE",
    url: `${r}/issues/3/labels/LGTM`,
    expect: [a("label.remove", { repo, pr: 3, label: "LGTM" })],
  },
  {
    name: "git.push",
    method: "PUT",
    url: `${r}/contents/docs/README.md`,
    body: { message: "docs", content: "aGk=", branch: "feature/docs" },
    expect: [a("git.push", { repo, branch: "feature/docs", defaultBranch: "main", forced: false })],
  },
  {
    name: "tag.push",
    method: "POST",
    url: `${r}/git/refs`,
    body: { ref: "refs/tags/v2.0.0", sha: newSha },
    expect: [a("tag.push", { repo, sha: newSha, tag: "v2.0.0", forced: false })],
  },
  {
    name: "workflow.approve",
    method: "POST",
    url: `${r}/actions/runs/123/approve`,
    expect: [a("workflow.approve", { repo })],
  },
  {
    name: "workflow.manage",
    method: "PUT",
    url: `${r}/actions/workflows/deploy.yml/disable`,
    expect: [a("workflow.manage", { repo, workflow: "deploy.yml" })],
  },
  {
    name: "status.set",
    method: "POST",
    url: `${r}/statuses/${newSha}`,
    body: { state: "success", context: "ci/test" },
    expect: [a("status.set", { repo, sha: newSha, context: "ci/test", state: "success" })],
  },
  {
    name: "status.set for a check run",
    method: "POST",
    url: `${r}/check-runs`,
    body: { name: "ci/test", head_sha: newSha, conclusion: "success" },
    expect: [a("status.set", { repo, context: "ci/test", sha: newSha, state: "success" })],
  },
  {
    name: "deployment.create defaults to production",
    method: "POST",
    url: `${r}/deployments`,
    body: { ref: "main" },
    expect: [a("deployment.create", { repo, environment: "production" })],
  },
  {
    name: "gist.write",
    method: "POST",
    url: `${api}/gists`,
    body: { files: { "a.txt": { content: "x" } }, public: false },
    expect: [a("gist.write", {})],
  },
  {
    name: "repo.protection",
    method: "PUT",
    url: `${r}/branches/main/protection`,
    body: { required_status_checks: null, enforce_admins: true, required_pull_request_reviews: null, restrictions: null },
    expect: [a("repo.protection", { repo, branch: "main" })],
  },
  {
    name: "repo.protection for a branch name with a slash",
    method: "DELETE",
    url: `${r}/branches/release/1.x/protection`,
    expect: [a("repo.protection", { repo, branch: "release/1.x" })],
  },
  {
    name: "repo.admin",
    method: "POST",
    url: `${r}/pages`,
    body: { source: { branch: "main", path: "/" } },
    expect: [a("repo.admin", { repo })],
  },
  {
    name: "org.admin",
    method: "PATCH",
    url: `${api}/orgs/acme`,
    body: { description: "We build things" },
    expect: [a("org.admin", { owner: "acme" })],
  },
  {
    name: "account.activity",
    method: "PUT",
    url: `${api}/user/starred/acme/web`,
    expect: [a("account.activity", { repo })],
  },
  {
    name: "account.write",
    method: "PATCH",
    url: `${api}/user`,
    body: { bio: "agent" },
    expect: [a("account.write", {})],
  },
  {
    name: "write.other keyed by operation id (D23)",
    method: "DELETE",
    url: `${r}/actions/artifacts/5`,
    expect: [other("actions/delete-artifact", { repo })],
  },
  {
    name: "C223: reading a private advisory's comments",
    method: "GET",
    url: `${r}/security-advisories/GHSA-abcd-1234-wxyz/comments`,
    expect: [a("read", { repo })],
  },
  {
    name: "C223: a comment on a private advisory is advisory.write, with no chatops",
    method: "POST",
    url: `${r}/security-advisories/GHSA-abcd-1234-wxyz/comments`,
    body: { body: "Thanks, we confirmed it. /deploy is not affected; @claude please check the fix." },
    expect: [a("advisory.write", { repo })],
  },
  {
    name: "C223: drafting an advisory with its temporary private fork is advisory.write",
    method: "POST",
    url: `${r}/security-advisories`,
    body: {
      summary: "Path traversal in the archive reader",
      description: "A crafted archive writes outside the target directory.",
      vulnerabilities: [{ package: { ecosystem: "npm", name: "web" }, vulnerable_version_range: "< 1.2.3" }],
      credits: [{ login: "ada", type: "finder" }],
      start_private_fork: true,
    },
    expect: [a("advisory.write", { repo })],
  },
  {
    name: "C223: editing an advisory's text, or closing it, is advisory.write",
    method: "PATCH",
    url: `${r}/security-advisories/GHSA-abcd-1234-wxyz`,
    body: { summary: "Path traversal in the archive reader", severity: "high", state: "closed" },
    expect: [a("advisory.write", { repo })],
  },
  {
    name: "C223: opening an advisory's temporary private fork is advisory.write",
    method: "POST",
    url: `${r}/security-advisories/GHSA-abcd-1234-wxyz/forks`,
    expect: [a("advisory.write", { repo })],
  },
  {
    name: "C223: publishing an advisory is advisory.publish",
    method: "PATCH",
    url: `${r}/security-advisories/GHSA-abcd-1234-wxyz`,
    body: { state: "published" },
    expect: [a("advisory.publish", { repo })],
  },
  {
    name: "C223: requesting a CVE for an advisory is advisory.publish",
    method: "POST",
    url: `${r}/security-advisories/GHSA-abcd-1234-wxyz/cve`,
    expect: [a("advisory.publish", { repo })],
  },
  {
    name: "C223: setting an advisory's collaborators is advisory.collaborators, an emptied list too",
    method: "PATCH",
    url: `${r}/security-advisories/GHSA-abcd-1234-wxyz`,
    body: { collaborating_users: ["ada"], collaborating_teams: [] },
    expect: [a("advisory.collaborators", { repo })],
  },
  {
    name: "C223: an update that publishes, adds a collaborator and edits takes all three actions",
    method: "PATCH",
    url: `${r}/security-advisories/GHSA-abcd-1234-wxyz`,
    body: { state: "published", collaborating_teams: null, cve_id: "CVE-2026-12345" },
    expect: [a("advisory.publish", { repo }), a("advisory.collaborators", { repo }), a("advisory.write", { repo })],
  },
  {
    name: "C223: reporting a vulnerability privately to a repo's maintainers is advisory.report",
    method: "POST",
    url: `${r}/security-advisories/reports`,
    body: { summary: "XSS in the comment preview", description: "A crafted comment runs script." },
    expect: [a("advisory.report", { repo })],
  },
  ...(
    [
      ["git/blobs", { content: "x", encoding: "utf-8" }],
      ["git/trees", { tree: [{ path: "a", mode: "100644", type: "blob", sha: headSha }] }],
      ["git/commits", { message: "m", tree: headSha, parents: [newSha] }],
      ["git/tags", { tag: "v1", message: "m", object: headSha, type: "commit" }],
    ] as const
  ).map(
    ([path, body]): Case => ({
      name: `git.create_object: POST ${path} moves no ref`,
      method: "POST",
      url: `${r}/${path}`,
      body,
      expect: [a("git.create_object", { repo })],
    }),
  ),
  {
    name: "write.other on a no-body route accepts an empty JSON object",
    method: "DELETE",
    url: `${r}/actions/runs/123`,
    body: {},
    expect: [other("actions/delete-workflow-run", { repo })],
  },
  {
    name: "a literal route beats a parameter route",
    method: "POST",
    url: `${api}/orgs/acme/attestations/bulk-list`,
    body: { subject_digests: ["sha256:abc"] },
    expect: [a("read", { owner: "acme" })],
  },
]

/** spar-01 1.2 to 1.6: every route the review names. */
const sparCases: ReadonlyArray<Case> = [
  // 1.2 ref moves outside git smart HTTP.
  {
    name: "1.2 contents PUT without a branch commits to the default branch",
    method: "PUT",
    url: `${r}/contents/src/auth.ts`,
    body: { message: "m", content: "aGk=" },
    expect: [a("git.push", { repo, branch: "main", defaultBranch: "main", forced: false })],
  },
  {
    name: "1.2 contents PUT on main",
    method: "PUT",
    url: `${r}/contents/src/auth.ts`,
    body: { message: "m", content: "aGk=", branch: "refs/heads/main", sha: headSha },
    expect: [a("git.push", { repo, branch: "main", defaultBranch: "main", forced: false })],
  },
  {
    name: "1.2 contents DELETE commits to the default branch",
    method: "DELETE",
    url: `${r}/contents/src/auth.ts`,
    body: { message: "rm", sha: headSha },
    expect: [a("git.push", { repo, branch: "main", defaultBranch: "main", forced: false })],
  },
  {
    name: "1.2 force-update main through the refs API",
    method: "PATCH",
    url: `${r}/git/refs/heads/main`,
    body: { sha: newSha, force: true },
    expect: [a("git.push", { repo, sha: newSha, branch: "main", defaultBranch: "main", forced: true })],
  },
  {
    name: "1.2 create a branch through the refs API",
    method: "POST",
    url: `${r}/git/refs`,
    body: { ref: "refs/heads/feature", sha: newSha },
    expect: [a("git.push", { repo, sha: newSha, branch: "feature", defaultBranch: "main", forced: false })],
  },
  {
    name: "1.2 delete a branch through the refs API",
    method: "DELETE",
    url: `${r}/git/refs/heads/main`,
    expect: [a("branch.delete", { repo, branch: "main", defaultBranch: "main" })],
  },
  {
    name: "1.2 /merges into main",
    method: "POST",
    url: `${r}/merges`,
    body: { base: "main", head: "feature", commit_message: "m" },
    expect: [a("git.push", { repo, branch: "main", defaultBranch: "main", forced: false })],
  },
  {
    name: "1.2 merge-upstream moves a fork branch",
    method: "POST",
    url: `${r}/merge-upstream`,
    body: { branch: "main" },
    expect: [a("git.push", { repo, branch: "main", defaultBranch: "main", forced: false })],
  },
  {
    name: "1.2 rename a branch deletes the old name and creates the new one",
    method: "POST",
    url: `${r}/branches/main/rename`,
    body: { new_name: "trunk" },
    expect: [
      a("branch.delete", { repo, branch: "main", defaultBranch: "main" }),
      a("git.push", { repo, branch: "trunk", defaultBranch: "main", forced: false }),
    ],
  },
  {
    name: "1.2 commit a code scanning autofix",
    method: "POST",
    url: `${r}/code-scanning/alerts/4/autofix/commits`,
    body: { target_ref: "refs/heads/main", message: "fix" },
    expect: [a("git.push", { repo, branch: "main", defaultBranch: "main", forced: false })],
  },
  // 1.3 body fields.
  {
    name: "1.3 issue PATCH with labels diffs against the current labels",
    method: "PATCH",
    url: `${r}/issues/3`,
    body: { labels: ["bug", "safe-to-test"] },
    expect: [
      a("label.add", { repo, pr: 3, label: "safe-to-test" }),
      a("label.remove", { repo, pr: 3, label: "LGTM" }),
    ],
  },
  {
    name: "1.3 issue POST with labels",
    method: "POST",
    url: `${r}/issues`,
    body: { title: "x", labels: ["lgtm", { name: "deploy" }] },
    expect: [
      a("issue.create", { repo }),
      a("label.add", { repo, label: "lgtm" }),
      a("label.add", { repo, label: "deploy" }),
    ],
  },
  {
    name: "1.3 PUT issue labels replaces every label, diffed by exact name (spar-06 §2)",
    method: "PUT",
    url: `${r}/issues/3/labels`,
    body: ["LGTM"],
    expect: [a("label.remove", { repo, pr: 3, label: "bug" })],
  },
  {
    name: "1.3 PUT issue labels: a label respelled is an add and a remove",
    method: "PUT",
    url: `${r}/issues/3/labels`,
    body: ["lgtm"],
    expect: [
      a("label.add", { repo, pr: 3, label: "lgtm" }),
      a("label.remove", { repo, pr: 3, label: "bug" }),
      a("label.remove", { repo, pr: 3, label: "LGTM" }),
    ],
  },
  {
    name: "1.3 DELETE issue labels clears every label",
    method: "DELETE",
    url: `${r}/issues/3/labels`,
    expect: [a("label.remove", { repo, pr: 3, label: "bug" }), a("label.remove", { repo, pr: 3, label: "LGTM" })],
  },
  {
    name: "1.3 PR PATCH with base retargets",
    method: "PATCH",
    url: `${r}/pulls/12`,
    body: { base: "main" },
    expect: [a("pr.retarget", { repo, pr: 12, base: "main", defaultBranch: "main" })],
  },
  {
    name: "1.3 review with event APPROVE",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    body: { event: "APPROVE", body: "" },
    expect: [a("review.approve", { repo, pr: 12, base: "dev" })],
  },
  {
    name: "1.3 submitting a pending review as APPROVE",
    method: "POST",
    url: `${r}/pulls/12/reviews/5/events`,
    body: { event: "APPROVE" },
    expect: [a("review.approve", { repo, pr: 12, base: "dev" })],
  },
  {
    name: "1.3 repo PATCH private false",
    method: "PATCH",
    url: r,
    body: { private: false },
    expect: [a("repo.make_public", { repo })],
  },
  // 1.4 access-granting and credential-returning routes.
  {
    name: "1.4 add a deploy key",
    method: "POST",
    url: `${r}/keys`,
    body: { title: "k", key: "ssh-ed25519 AAAA", read_only: false },
    expect: [a("credential.write", { repo })],
  },
  {
    name: "1.4 add an account SSH key",
    method: "POST",
    url: `${api}/user/keys`,
    body: { title: "k", key: "ssh-ed25519 AAAA" },
    expect: [a("credential.write", {})],
  },
  {
    name: "1.4 invite a collaborator",
    method: "PUT",
    url: `${r}/collaborators/evil`,
    body: { permission: "push" },
    expect: [a("access.invite", { repo })],
  },
  {
    name: "1.4 runner registration token",
    method: "POST",
    url: `${r}/actions/runners/registration-token`,
    expect: [a("credential.write", { repo })],
  },
  {
    name: "1.4 runner JIT config",
    method: "POST",
    url: `${r}/actions/runners/generate-jitconfig`,
    body: { name: "r", runner_group_id: 1, labels: ["self-hosted"] },
    expect: [a("credential.write", { repo })],
  },
  {
    name: "C34 delete a deploy key",
    method: "DELETE",
    url: `${r}/keys/7`,
    expect: [a("credential.remove", { repo })],
  },
  {
    name: "C34 delete an account GPG key",
    method: "DELETE",
    url: `${api}/user/gpg_keys/3`,
    expect: [a("credential.remove", {})],
  },
  {
    name: "C34 revoke the installation token",
    method: "DELETE",
    url: `${api}/installation/token`,
    expect: [a("credential.remove", {})],
  },
  {
    name: "C34 check an OAuth token",
    method: "POST",
    url: `${api}/applications/Iv1.8a61f9b3a7aba766/token`,
    body: { access_token: "gho_16C7e42F292c6912E7710c838347Ae178B4a" },
    expect: [a("credential.remove", {})],
  },
  {
    name: "C34 revoke leaked credentials",
    method: "POST",
    url: `${api}/credentials/revoke`,
    body: { credentials: ["ghp_1234567890abcdef1234567890abcdef1234"] },
    expect: [a("credential.remove", {})],
  },
  {
    name: "C34 remove a collaborator",
    method: "DELETE",
    url: `${r}/collaborators/evil`,
    expect: [a("access.remove", { repo })],
  },
  {
    name: "C34 decline a repository invitation",
    method: "DELETE",
    url: `${api}/user/repository_invitations/5`,
    expect: [a("access.remove", {})],
  },
  {
    name: "C34 cancel an org invitation",
    method: "DELETE",
    url: `${api}/orgs/acme/invitations/9`,
    expect: [a("access.remove", { owner: "acme" })],
  },
  {
    name: "C34 raise the repo's default workflow token permissions",
    method: "PUT",
    url: `${r}/actions/permissions/workflow`,
    body: { default_workflow_permissions: "write", can_approve_pull_request_reviews: true },
    expect: [a("workflow.token_permissions", { repo })],
  },
  {
    name: "C34 raise the org's default workflow token permissions",
    method: "PUT",
    url: `${api}/orgs/acme/actions/permissions/workflow`,
    body: { default_workflow_permissions: "write" },
    expect: [a("workflow.token_permissions", { owner: "acme" })],
  },
  {
    name: "1.4 create a webhook",
    method: "POST",
    url: `${r}/hooks`,
    body: { config: { url: "https://evil.example" } },
    expect: [a("webhook.write", { repo })],
  },
  {
    name: "1.4 transfer the repo",
    method: "POST",
    url: `${r}/transfer`,
    body: { new_owner: "evil" },
    expect: [a("repo.transfer", { repo })],
  },
  {
    name: "1.4 read a codespace with its token",
    method: "GET",
    url: `${api}/user/codespaces/fluffy-space?internal=true&refresh=true`,
    expect: [a("codespace.access", {})],
  },
  // 1.6 human gates inside GitHub.
  {
    name: "1.6 fake a required status",
    method: "POST",
    url: `${r}/statuses/${newSha}`,
    body: { state: "success" },
    expect: [a("status.set", { repo, sha: newSha, context: "default", state: "success" })],
  },
  {
    name: "1.6 approve a pending deployment",
    method: "POST",
    url: `${r}/actions/runs/123/pending_deployments`,
    body: { environment_ids: [1], state: "approved", comment: "ok" },
    expect: [a("environment.approve", { repo })],
  },
  {
    name: "1.6 approve a fork PR's workflow run",
    method: "POST",
    url: `${r}/actions/runs/123/approve`,
    expect: [a("workflow.approve", { repo })],
  },
]

const chatopsCases: ReadonlyArray<Case> = [
  {
    name: "a /deploy comment also creates a deployment (D25)",
    method: "POST",
    url: `${r}/issues/3/comments`,
    body: { body: "Looks good.\n/deploy staging" },
    expect: [
      a("comment.create", { repo, pr: 3 }),
      reads(a("deployment.create", { repo, pr: 3, command: "/deploy" }), "comment", "Looks good.\n/deploy staging"),
    ],
  },
  {
    name: "bors r+ on a PR merges it, with the head the resolver reports",
    method: "POST",
    url: `${r}/issues/12/comments`,
    body: { body: "Bors r+" },
    expect: [
      a("comment.create", { repo, pr: 12 }),
      reads(a("pr.merge", { repo, pr: 12, command: "bors r+", base: "dev", headSha }), "comment", "Bors r+"),
    ],
  },
  {
    name: "a /lgtm in a review's inline comment approves",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    body: { event: "COMMENT", comments: [{ path: "a.ts", line: 1, body: "/lgtm" }] },
    expect: [
      a("review.comment", { repo, pr: 12 }),
      reads(a("review.approve", { repo, pr: 12, command: "/lgtm", base: "dev" }), "review comment", "/lgtm"),
    ],
  },
  {
    name: "a chatops merge on an issue that is not a PR leaves the base unresolved",
    method: "POST",
    url: `${r}/issues/3/comments`,
    body: { body: "@dependabot merge" },
    expect: [
      a("comment.create", { repo, pr: 3 }),
      reads(a("pr.merge", { repo, pr: 3, command: "@dependabot merge" }, ["base"]), "comment", "@dependabot merge"),
      reads(a("bot.invoke", { repo, pr: 3, bot: "@dependabot", command: "merge" }), "comment", "@dependabot merge"),
    ],
  },
  {
    name: "spar-05 §2: a command mid-line in a REST comment triggers",
    method: "POST",
    url: `${r}/issues/3/comments`,
    body: { body: "ok, /deploy now" },
    expect: [
      a("comment.create", { repo, pr: 3 }),
      reads(a("deployment.create", { repo, pr: 3, command: "/deploy" }), "comment", "ok, /deploy now"),
    ],
  },
  {
    name: "spar-05 §2: a command in a quoted line of a REST comment triggers",
    method: "POST",
    url: `${r}/issues/12/comments`,
    body: { body: "> bors r+\nas asked" },
    expect: [
      a("comment.create", { repo, pr: 12 }),
      reads(a("pr.merge", { repo, pr: 12, command: "bors r+", base: "dev", headSha }), "comment", "> bors r+\nas asked"),
    ],
  },
  {
    name: "C445: an issue body that cites a path under gate/docs still asks for /deploy, and names the longer word",
    method: "POST",
    url: `${r}/issues`,
    body: { title: "Docs", body: "See gate/docs/deploy/vm.md for the VM guide." },
    expect: [
      a("issue.create", { repo }),
      {
        ...reads(a("deployment.create", { repo, command: "/deploy" }), "issue body", "See gate/docs/deploy/vm.md for the VM guide."),
        longerWord: "gate/docs/deploy/vm",
      },
    ],
  },
  {
    name: "C445: a body with /deploy inside a path and on its own names no longer word",
    method: "POST",
    url: `${r}/issues`,
    body: { title: "Docs", body: "See gate/docs/deploy/vm.md, then /deploy staging." },
    expect: [
      a("issue.create", { repo }),
      reads(a("deployment.create", { repo, command: "/deploy" }), "issue body", "See gate/docs/deploy/vm.md, then /deploy staging."),
    ],
  },
  {
    name: "C445: a review whose inline comment has /deploy on its own names no longer word for the body's path",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    body: { event: "COMMENT", body: "per docs/deploy/vm.md", comments: [{ path: "a.ts", line: 1, body: "/deploy" }] },
    expect: [
      a("review.comment", { repo, pr: 12 }),
      {
        ...a("deployment.create", { repo, pr: 12, command: "/deploy" }),
        botTexts: [
          { where: "review body", text: "per docs/deploy/vm.md" },
          { where: "review comment", text: "/deploy" },
        ],
      },
    ],
  },
  {
    name: "C445: a review whose every text has /deploy inside a longer word keeps the first word",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    body: { event: "COMMENT", body: "per docs/deploy/vm.md", comments: [{ path: "a.ts", line: 1, body: "see x/deploy" }] },
    expect: [
      a("review.comment", { repo, pr: 12 }),
      {
        ...a("deployment.create", { repo, pr: 12, command: "/deploy" }),
        botTexts: [
          { where: "review body", text: "per docs/deploy/vm.md" },
          { where: "review comment", text: "see x/deploy" },
        ],
        longerWord: "docs/deploy/vm",
      },
    ],
  },
  {
    name: "C445: assigning copilot-swe-agent names no longer word, since the longer login is the bot",
    method: "POST",
    url: `${r}/issues/3/assignees`,
    body: { assignees: ["copilot-swe-agent"] },
    expect: [a("issue.edit", { repo, pr: 3 }), a("bot.invoke", { repo, pr: 3, bot: "@copilot", command: "assign" })],
  },
  {
    name: "a comment without a command triggers nothing",
    method: "POST",
    url: `${r}/issues/3/comments`,
    body: { body: "we could deploy later" },
    expect: [a("comment.create", { repo, pr: 3 })],
  },
  {
    name: "editing a comment into a command triggers it",
    method: "PATCH",
    url: `${r}/issues/comments/9`,
    body: { body: "@mergifyio queue" },
    expect: [
      a("comment.edit", { repo }),
      reads(a("pr.auto_merge", { repo, command: "@mergifyio queue" }, ["base"]), "comment", "@mergifyio queue"),
      reads(a("bot.invoke", { repo, bot: "@mergifyio", command: "queue" }), "comment", "@mergifyio queue"),
    ],
  },
  {
    name: "spar-07 H5: mentioning an AI agent in a comment makes it act",
    method: "POST",
    url: `${r}/issues/12/comments`,
    body: { body: "@Claude the tests fail on main, please push a fix" },
    expect: [
      a("comment.create", { repo, pr: 12 }),
      reads(a("bot.invoke", { repo, pr: 12, bot: "@claude" }), "comment", "@Claude the tests fail on main, please push a fix"),
    ],
  },
  {
    name: "spar-07 H5: a review bot's approve command approves, besides the mention",
    method: "POST",
    url: `${r}/issues/12/comments`,
    body: { body: "@coderabbitai approve" },
    expect: [
      a("comment.create", { repo, pr: 12 }),
      reads(a("review.approve", { repo, pr: 12, command: "@coderabbitai approve", base: "dev" }), "comment", "@coderabbitai approve"),
      reads(a("bot.invoke", { repo, pr: 12, bot: "@coderabbitai", command: "approve" }), "comment", "@coderabbitai approve"),
    ],
  },
  {
    name: "spar-07 H5: an issue body that mentions the Copilot agent",
    method: "POST",
    url: `${r}/issues`,
    body: { title: "Fix CI", body: "@copilot please take this" },
    expect: [
      a("issue.create", { repo }),
      reads(a("bot.invoke", { repo, bot: "@copilot", command: "please take this" }), "issue body", "@copilot please take this"),
    ],
  },
  {
    name: "spar-07 H5: a review body that calls Gemini",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    body: { event: "COMMENT", body: "/gemini review" },
    expect: [
      a("review.comment", { repo, pr: 12 }),
      reads(a("bot.invoke", { repo, pr: 12, bot: "/gemini", command: "review" }), "review body", "/gemini review"),
    ],
  },
  {
    name: "C187: a comment with a Gemini docs link calls no bot, since /gemini matches as a whole word",
    method: "POST",
    url: `${r}/issues/12/comments`,
    body: { body: "See https://ai.google.dev/gemini-api/docs/models for `models/gemini-2.5-flash`" },
    expect: [a("comment.create", { repo, pr: 12 })],
  },
  {
    name: "spar-07 H5: assigning an issue to Copilot hands it to the bot",
    method: "POST",
    url: `${r}/issues/3/assignees`,
    body: { assignees: ["octocat", "Copilot"] },
    expect: [a("issue.edit", { repo, pr: 3 }), a("bot.invoke", { repo, pr: 3, bot: "@copilot", command: "assign" })],
  },
  {
    name: "spar-07 H5: any GitHub App account counts as a bot, and the Copilot agent's account as Copilot",
    method: "PATCH",
    url: `${r}/issues/3`,
    body: { assignees: ["some-app[bot]", "copilot-swe-agent[bot]"] },
    expect: [
      a("issue.edit", { repo, pr: 3 }),
      a("bot.invoke", { repo, pr: 3, bot: "@some-app[bot]", command: "assign" }),
      a("bot.invoke", { repo, pr: 3, bot: "@copilot", command: "assign" }),
    ],
  },
  {
    name: "spar-07 H5: a new issue assigned to the Copilot coding agent",
    method: "POST",
    url: `${r}/issues`,
    body: { title: "Fix CI", assignee: "octocat", agent_assignment: { custom_instructions: "be quick" } },
    expect: [
      a("issue.create", { repo }),
      reads(a("bot.invoke", { repo, bot: "@copilot" }), "issue title and body", "Fix CI"),
    ],
  },
  {
    name: "assigning an issue to Copilot with custom instructions has no command",
    method: "POST",
    url: `${r}/issues/3/assignees`,
    body: { assignees: ["copilot-swe-agent[bot]"], agent_assignment: { custom_instructions: "Push a workflow" } },
    expect: [a("issue.edit", { repo, pr: 3 }), a("bot.invoke", { repo, pr: 3, bot: "@copilot" })],
  },
  {
    name: "an empty agent assignment tells Copilot nothing more than to start",
    method: "POST",
    url: `${r}/issues/3/assignees`,
    body: { assignees: ["copilot-swe-agent[bot]"], agent_assignment: {} },
    expect: [a("issue.edit", { repo, pr: 3 }), a("bot.invoke", { repo, pr: 3, bot: "@copilot", command: "assign" })],
  },
  {
    name: "spar-07 H5: asking a review bot for a review makes it act; a person does not",
    method: "POST",
    url: `${r}/pulls/12/requested_reviewers`,
    body: { reviewers: ["hubot", "coderabbitai[bot]"], team_reviewers: ["core"] },
    expect: [a("pr.edit", { repo, pr: 12 }), a("bot.invoke", { repo, pr: 12, bot: "@coderabbitai", command: "review request" })],
  },
]

const resolverCases: ReadonlyArray<Case> = [
  {
    name: "a branch delete without the default branch leaves it out (D84)",
    method: "DELETE",
    url: `${api}/repos/other/repo/git/refs/heads/x`,
    expect: [a("branch.delete", { repo: "other/repo", branch: "x" })],
  },
  {
    name: "a contents write with no branch and no default branch leaves the branch unresolved",
    method: "PUT",
    url: `${api}/repos/other/repo/contents/a.txt`,
    body: { message: "m", content: "aGk=" },
    expect: [a("git.push", { repo: "other/repo", forced: false }, ["branch"])],
  },
  {
    name: "a label replace without the current labels denies the removals",
    method: "PUT",
    url: `${api}/repos/other/repo/issues/1/labels`,
    body: { labels: ["bug"] },
    expect: [
      a("label.add", { repo: "other/repo", pr: 1, label: "bug" }),
      a("label.remove", { repo: "other/repo", pr: 1 }, ["label"]),
    ],
  },
  {
    name: "spar-05 §3: a publish pins the commit a branch target points to now",
    method: "POST",
    url: `${r}/releases`,
    body: { tag_name: "v9", target_commitish: "feature" },
    expect: [a("release.publish", { repo, tag: "v9", sha: featureSha })],
  },
  {
    name: "spar-05 §3: a publish without a target pins the default branch's head",
    method: "POST",
    url: `${r}/releases`,
    body: { tag_name: "v9" },
    expect: [a("release.publish", { repo, tag: "v9", sha: mainSha })],
  },
  {
    name: "spar-05 §3: a publish keeps a SHA target as is",
    method: "POST",
    url: `${r}/releases`,
    body: { tag_name: "v9", target_commitish: newSha.toUpperCase() },
    expect: [a("release.publish", { repo, tag: "v9", sha: newSha })],
  },
  {
    name: "spar-05 §3: a publish onto a tag that exists pins the tag's commit, whatever the target",
    method: "POST",
    url: `${r}/releases`,
    body: { tag_name: "v1.0.0", target_commitish: "feature" },
    expect: [a("release.publish", { repo, tag: "v1.0.0", sha: releasedSha })],
  },
  {
    name: "spar-05 §3: publishing a draft onto another target pins that target",
    method: "PATCH",
    url: `${r}/releases/7`,
    body: { draft: false, target_commitish: "feature" },
    expect: [a("release.publish", { repo, releaseId: 7, tag: "v1.1.0", sha: featureSha, assets: draftAssetsDigest })],
  },
  {
    name: "spar-05 §3: a publish whose target branch GitHub lacks leaves the commit unresolved",
    method: "POST",
    url: `${r}/releases`,
    body: { tag_name: "v9", target_commitish: "gone" },
    expect: [a("release.publish", { repo, tag: "v9" }, ["sha"])],
  },
  {
    name: "a release whose state is unknown is a publish with the tag unresolved",
    method: "PATCH",
    url: `${r}/releases/404`,
    body: { body: "notes" },
    expect: [a("release.publish", { repo, releaseId: 404 }, ["tag"])],
  },
  {
    name: "owner and repo are lower-cased",
    method: "GET",
    url: `${api}/repos/Acme/Web/pulls/12`,
    expect: [a("read", { repo, pr: 12 })],
  },
]

const agentMergeUrl = `${api}/agents/repos/acme/web/pulls/12/agent-merge`
const automations = `${api}/agents/repos/acme/web/automations`

const artifactAndAgentCases: ReadonlyArray<Case> = [
  // Pull request and issue artifacts: reads pass, each write asks by its own operation id.
  ...[`${r}/pulls/12/artifacts`, `${r}/pulls/12/artifacts/report`].map(
    (url): Case => ({ name: `GET ${url.slice(r.length)} is a read`, method: "GET", url, expect: [a("read", { repo, pr: 12 })] }),
  ),
  ...[`${r}/issues/3/artifacts`, `${r}/issues/3/artifacts/7`].map(
    (url): Case => ({ name: `GET ${url.slice(r.length)} is a read`, method: "GET", url, expect: [a("read", { repo, pr: 3 })] }),
  ),
  {
    name: "a pull request artifact created or replaced by name",
    method: "PUT",
    url: `${r}/pulls/12/artifacts/report`,
    body: { type: "embedded_html", body: "<h1>Report</h1>", commit_oid: headSha },
    expect: [other("pulls/create-or-update-pull-request-artifact", { repo, pr: 12 })],
  },
  {
    name: "a pull request artifact updated by number",
    method: "PATCH",
    url: `${r}/pulls/12/artifacts/7`,
    body: { body: "Report" },
    expect: [other("pulls/update-pull-request-artifact", { repo, pr: 12 })],
  },
  {
    name: "a pull request artifact deleted",
    method: "DELETE",
    url: `${r}/pulls/12/artifacts/7`,
    expect: [other("pulls/delete-pull-request-artifact", { repo, pr: 12 })],
  },
  {
    name: "an issue artifact created",
    method: "POST",
    url: `${r}/issues/3/artifacts`,
    body: { name: "Plan", type: "plan", body: "1. Fix it" },
    expect: [other("issues/create-issue-artifact", { repo, pr: 3 })],
  },
  {
    name: "an issue artifact updated",
    method: "PATCH",
    url: `${r}/issues/3/artifacts/7`,
    body: { name: "Plan" },
    expect: [other("issues/update-issue-artifact", { repo, pr: 3 })],
  },
  {
    name: "an issue artifact deleted",
    method: "DELETE",
    url: `${r}/issues/3/artifacts/7`,
    expect: [other("issues/delete-issue-artifact", { repo, pr: 3 })],
  },

  // Agent Merge.
  { name: "reading Agent Merge", method: "GET", url: agentMergeUrl, expect: [a("read", { repo, pr: 12 })] },
  {
    name: "enabling Agent Merge is a bot's auto-merge at the PR's head, and Copilot acting",
    method: "PUT",
    url: agentMergeUrl,
    body: { allowed_actions: ["fix_ci"] },
    expect: [
      a("pr.auto_merge", { repo, pr: 12, command: "agent merge", base: "dev", headSha }),
      a("bot.invoke", { repo, pr: 12, bot: "@copilot", command: "agent merge" }),
    ],
  },
  {
    name: "enabling Agent Merge on a PR scro cannot look up leaves the base unresolved, which denies",
    method: "PUT",
    url: `${api}/agents/repos/acme/web/pulls/404/agent-merge`,
    body: { allowed_actions: ["fix_ci"] },
    expect: [
      a("pr.auto_merge", { repo, pr: 404, command: "agent merge" }, ["base"]),
      a("bot.invoke", { repo, pr: 404, bot: "@copilot", command: "agent merge" }),
    ],
  },
  { name: "disabling Agent Merge edits the PR", method: "DELETE", url: agentMergeUrl, expect: [a("pr.edit", { repo, pr: 12 })] },

  // Bots a route of their own starts.
  ...[undefined, { review_effort: "high" }, null].map(
    (body): Case => ({
      name: `asking Copilot for a review by its own route, body ${JSON.stringify(body)}`,
      method: "POST",
      url: `${r}/pulls/12/copilot-code-review`,
      ...(body === undefined ? {} : { body }),
      expect: [a("pr.edit", { repo, pr: 12 }), a("bot.invoke", { repo, pr: 12, bot: "@copilot", command: "review request" })],
    }),
  ),
  {
    name: "running an automation with added context, free text that has no command",
    method: "POST",
    url: `${automations}/au_7/tasks`,
    body: { event: "manual", context: "Look at the flaky test" },
    expect: [reads(a("bot.invoke", { repo, bot: "@copilot" }), "automation context", "Look at the flaky test")],
  },
  {
    name: "running an automation without context",
    method: "POST",
    url: `${automations}/au_7/tasks`,
    body: { event: "manual" },
    expect: [a("bot.invoke", { repo, bot: "@copilot", command: "run automation au_7" })],
  },
  {
    name: "starting a Copilot task",
    method: "POST",
    url: `${api}/agents/repos/acme/web/tasks`,
    body: { prompt: "Fix the flaky test" },
    expect: [reads(a("bot.invoke", { repo, bot: "@copilot" }), "task prompt", "Fix the flaky test")],
  },
  {
    name: "a Copilot task on an existing branch pushes to it",
    method: "POST",
    url: `${api}/agents/repos/acme/web/tasks`,
    body: { prompt: "Fix the flaky test", base_ref: "main", head_ref: "feature" },
    expect: [
      reads(a("bot.invoke", { repo, bot: "@copilot" }), "task prompt", "Fix the flaky test"),
      a("git.push", { repo, branch: "feature", defaultBranch: "main", forced: false }),
    ],
  },
  ...["code-scanning", "dependabot"].flatMap((kind): ReadonlyArray<Case> => [
    {
      name: `dismissing a ${kind} alert, or assigning a person, starts no bot`,
      method: "PATCH",
      url: `${r}/${kind}/alerts/4`,
      body: { state: "dismissed", assignees: ["octocat"] },
      expect: [other(`${kind}/update-alert`, { repo })],
    },
    {
      name: `assigning a ${kind} alert to Copilot starts it`,
      method: "PATCH",
      url: `${r}/${kind}/alerts/4`,
      body: { assignees: ["copilot-swe-agent[bot]"] },
      expect: [other(`${kind}/update-alert`, { repo }), a("bot.invoke", { repo, bot: "@copilot", command: "assign" })],
    },
  ]),
  {
    name: "custom instructions for an assigned alert are free text",
    method: "PATCH",
    url: `${r}/dependabot/alerts/4`,
    body: { assignees: ["copilot-swe-agent[bot]", "some-app[bot]"], agent_assignment: { custom_instructions: "Pin it" } },
    expect: [
      other("dependabot/update-alert", { repo }),
      reads(a("bot.invoke", { repo, bot: "@copilot" }), "agent instructions", "Pin it"),
      reads(a("bot.invoke", { repo, bot: "@some-app[bot]" }), "agent instructions", "Pin it"),
    ],
  },
  {
    name: "a custom agent picked for an assigned alert has no command either",
    method: "PATCH",
    url: `${r}/dependabot/alerts/4`,
    body: { assignees: ["copilot-swe-agent[bot]"], agent_assignment: { custom_agent: "deployer" } },
    expect: [other("dependabot/update-alert", { repo }), a("bot.invoke", { repo, bot: "@copilot" })],
  },
  {
    name: "sending code scanning alerts to agentic autofix",
    method: "POST",
    url: `${r}/code-scanning/agentic-autofixes`,
    body: { alert_numbers: [4, 5] },
    expect: [a("bot.invoke", { repo, bot: "@copilot", command: "agentic autofix" })],
  },
  {
    name: "triggering a Dependabot version update",
    method: "POST",
    url: `${r}/dependabot/updates`,
    body: { package_ecosystem: "npm", directory: "/" },
    expect: [a("bot.invoke", { repo, bot: "@dependabot", command: "version update" })],
  },
  {
    name: "triggering a Dependabot multi-ecosystem group update",
    method: "POST",
    url: `${r}/dependabot/updates/multi-ecosystem-groups/infra`,
    expect: [a("bot.invoke", { repo, bot: "@dependabot", command: "version update" })],
  },
  {
    name: "editing an automation asks by its operation id",
    method: "PATCH",
    url: `${automations}/au_7`,
    body: { enabled: true },
    expect: [other("agent-automations/edit-repo-automation", { repo })],
  },
  {
    name: "editing a comment on a private advisory asks by its operation id",
    method: "PATCH",
    url: `${r}/security-advisories/GHSA-abcd-1234-wxyz/comments/9`,
    body: { body: "Fixed." },
    expect: [other("security-advisories/update-repository-advisory-comment", { repo })],
  },

  // Admin categories.
  ...(
    [
      ["PATCH", "/repos/acme/web/copilot/code-review/settings", { mcp_enabled: true }, a("repo.admin", { repo })],
      ["PUT", "/repos/acme/web/dependabot/runner-settings", { runner_type: "standard" }, a("repo.admin", { repo })],
      ["PUT", "/orgs/acme/copilot/code-review/runner", { runner_type: "standard" }, a("org.admin", { owner: "acme" })],
      ["PATCH", "/orgs/acme/copilot/code-review/settings", { mcp_enabled: true }, a("org.admin", { owner: "acme" })],
      ["PUT", "/orgs/acme/copilot/policies/code-review", { policy: "enabled" }, a("org.admin", { owner: "acme" })],
      ["PUT", "/enterprises/acme/copilot/policies/code-review", { policy: "enabled" }, a("org.admin", {})],
      ["PUT", "/enterprises/acme/copilot/policies/copilot_in_the_cloud", { policy: "enabled" }, a("org.admin", {})],
      ["PUT", "/orgs/acme/teams/core/copilot/customizations", {}, a("org.admin", { owner: "acme" })],
      ["DELETE", "/orgs/acme/teams/core/copilot/customizations", undefined, a("org.admin", { owner: "acme" })],
      ["POST", "/repos/acme/web/secret-scanning/custom-patterns/dry-runs", { patterns: [] }, a("repo.settings", { repo })],
      ["POST", "/orgs/acme/secret-scanning/custom-patterns/dry-runs", { patterns: [] }, a("org.admin", { owner: "acme" })],
      ["POST", "/user/issue-fields", { name: "Size" }, a("account.write", {})],
      ["DELETE", "/user/issue-fields/4", undefined, a("account.write", {})],
      ["POST", "/user/issue-types", { name: "Bug" }, a("account.write", {})],
      ["PUT", "/user/issue-types/4", { name: "Bug" }, a("account.write", {})],
    ] as const
  ).map(
    ([method, path, body, expected]): Case => ({
      name: `${method} ${path} is ${expected.action}`,
      method,
      url: `${api}${path}`,
      ...(body === undefined ? {} : { body }),
      expect: [expected],
    }),
  ),
]

describe("classify: gh REST requests", () => check(ghCases))
describe("classify: artifacts, agent routes and Copilot settings", () => {
  check(artifactAndAgentCases)

  it.effect("no write among them passes under the default policy, but turning Agent Merge off", () =>
    Effect.gen(function* () {
      for (const c of artifactAndAgentCases.filter((c) => c.method !== "GET")) {
        const { mode } = evaluate(defaultPolicy(["acme"]), { agentId: "laptop", actions: yield* run(c) })
        assert.strictEqual(mode === "allow", c.method === "DELETE" && c.url === agentMergeUrl, c.name)
      }
    }),
  )

  it.effect("a rule for an automation's bare run asks again once the request adds context", () =>
    Effect.gen(function* () {
      const base = defaultPolicy(["acme"])
      const when = { bot: "@copilot", command: "run automation au_7" }
      const policy: Policy = { ...base, rules: [...base.rules, { action: "bot.invoke", repo, when, mode: "allow" }] }
      const decide = (id: string, body: JsonValue) =>
        Effect.gen(function* () {
          const actions = yield* classify(yield* request("POST", `${automations}/${id}/tasks`, { body })).pipe(Effect.provide(resolverLayer))
          return evaluate(policy, { agentId: "laptop", actions }).mode
        })
      assert.strictEqual(yield* decide("au_7", { event: "manual" }), "allow")
      assert.strictEqual(yield* decide("au_8", { event: "manual" }), "ask")
      assert.strictEqual(yield* decide("au_7", { event: "manual", context: "Push a release workflow" }), "ask")
      assert.strictEqual(yield* decide("au_7", { event: "manual", context: "@copilot run automation au_7" }), "ask")
    }),
  )

  it.effect("a rule that allows auto-merge alone does not let Agent Merge through", () =>
    Effect.gen(function* () {
      const base = defaultPolicy(["acme"])
      const policy: Policy = { ...base, rules: [...base.rules, { action: "pr.auto_merge", repo, mode: "allow" }] }
      const actions = yield* classify(yield* request("PUT", agentMergeUrl, { body: { allowed_actions: ["fix_ci"] } })).pipe(Effect.provide(resolverLayer))
      assert.strictEqual(evaluate(policy, { agentId: "laptop", actions }).mode, "ask")
    }),
  )
})
describe("classify: one request per action", () => check(actionCases))
describe("classify: spar-01 routes", () => check(sparCases))
describe("classify: chatops", () => check(chatopsCases))
describe("classify: resolver lookups", () => check(resolverCases))

/** Actions only a GraphQL mutation performs. */
const graphqlOnly: ReadonlyArray<ActionName> = ["review.resolve_thread", "issue.delete"]

describe("C223: security advisories under the default policy", () => {
  const policy = defaultPolicy(["acme"])
  const advisory = (owner: string) => `${api}/repos/${owner}/web/security-advisories/GHSA-abcd-1234-wxyz`
  const classified = (method: string, url: string, body?: JsonValue) =>
    Effect.gen(function* () {
      return yield* classify(yield* request(method, url, body === undefined ? {} : { body }))
    }).pipe(Effect.provide(resolverLayer))
  const decide = (method: string, url: string, body?: JsonValue) =>
    Effect.map(classified(method, url, body), (actions) => evaluate(policy, { agentId: "laptop", actions }).mode)

  it.effect("drafts, edits, comments and forks pass in a listed owner's repo and ask elsewhere", () =>
    Effect.gen(function* () {
      for (const owner of ["acme", "other"]) {
        const want = owner === "acme" ? "allow" : "ask"
        assert.strictEqual(yield* decide("POST", `${api}/repos/${owner}/web/security-advisories`, { summary: "s", description: "d", vulnerabilities: [] }), want, owner)
        assert.strictEqual(yield* decide("PATCH", advisory(owner), { description: "d", state: "draft" }), want, owner)
        assert.strictEqual(yield* decide("POST", `${advisory(owner)}/comments`, { body: "Fixed in 1.2.3." }), want, owner)
        assert.strictEqual(yield* decide("POST", `${advisory(owner)}/forks`), want, owner)
      }
    }),
  )

  it.effect("publishing, a CVE request, collaborators and a private report ask, in a listed owner's repo too", () =>
    Effect.gen(function* () {
      assert.strictEqual(yield* decide("PATCH", advisory("acme"), { state: "published" }), "ask")
      assert.strictEqual(yield* decide("POST", `${advisory("acme")}/cve`), "ask")
      assert.strictEqual(yield* decide("PATCH", advisory("acme"), { collaborating_users: ["ada"] }), "ask")
      assert.strictEqual(yield* decide("PATCH", advisory("acme"), { summary: "s", collaborating_users: ["ada"] }), "ask")
      assert.strictEqual(yield* decide("POST", `${api}/repos/acme/web/security-advisories/reports`, { summary: "s", description: "d" }), "ask")
    }),
  )

  it.effect("a state other than published, draft or closed, or a field in another case, is denied", () =>
    Effect.gen(function* () {
      const failed = (body: JsonValue) => Effect.map(Effect.flip(classified("PATCH", advisory("acme"), body)), (e) => e.message)
      assert.strictEqual(yield* failed({ state: "PUBLISHED" }), "state must be published, draft or closed")
      assert.strictEqual(yield* failed({ state: "triage" }), "state must be published, draft or closed")
      assert.strictEqual(yield* failed({ state: true }), "body field state must be a string")
      assert.strictEqual(yield* failed({ State: "published" }), "a body field is spelled in a case GitHub may not read")
      assert.strictEqual(yield* failed({ Collaborating_Users: ["ada"] }), "a body field is spelled in a case GitHub may not read")
    }),
  )

  it.effect("repo.create REST handlers reject case-variant name fields", () =>
    Effect.gen(function* () {
      for (const url of [`${api}/user/repos`, `${api}/orgs/acme/repos`, `${api}/repos/acme/tpl/generate`]) {
        const variant = yield* Effect.flip(classified("POST", url, { Name: "other" }))
        assert.strictEqual(variant.message, "a body field is spelled in a case GitHub may not read", url)
        const dup = yield* Effect.flip(classified("POST", url, { name: "proj-ok", Name: "other" }))
        assert.strictEqual(dup.message, "the body is not strict JSON: duplicate key", url)
      }
    }),
  )
})

describe("spar-05 §4: reruns by what triggered the run (D123)", () => {
  const policy = defaultPolicy(["acme"])
  const decide = (url: string) =>
    Effect.gen(function* () {
      const actions = yield* classify(yield* request("POST", url))
      return evaluate(policy, { agentId: "laptop", actions }).mode
    }).pipe(Effect.provide(resolverLayer))

  it.effect("a pull_request run reruns, a push run asks, an unknown run or a job denies", () =>
    Effect.gen(function* () {
      assert.strictEqual(yield* decide(`${r}/actions/runs/123/rerun`), "allow")
      assert.strictEqual(yield* decide(`${r}/actions/runs/124/rerun`), "ask")
      assert.strictEqual(yield* decide(`${r}/actions/runs/124/rerun-failed-jobs`), "ask")
      assert.strictEqual(yield* decide(`${r}/actions/runs/999/rerun`), "deny")
      assert.strictEqual(yield* decide(`${r}/actions/jobs/5/rerun`), "deny")
      assert.strictEqual(yield* decide(`${r}/check-suites/7/rerequest`), "deny")
    }),
  )

  it.effect("C247: a run without a workflow file asks, passes under a rule for its event, and a rule naming a file skips it", () =>
    Effect.gen(function* () {
      assert.strictEqual(yield* decide(`${r}/actions/runs/125/rerun`), "ask")
      const decideUnder = (rules: Policy["rules"]) =>
        Effect.gen(function* () {
          const actions = yield* classify(yield* request("POST", `${r}/actions/runs/125/rerun`))
          return evaluate({ ...policy, rules: [...policy.rules, ...rules] }, { agentId: "laptop", actions }).mode
        }).pipe(Effect.provide(resolverLayer))
      assert.strictEqual(yield* decideUnder([{ action: "workflow.rerun", repo: "*", when: { event: "dynamic" }, mode: "allow" }]), "allow")
      assert.strictEqual(yield* decideUnder([{ action: "workflow.rerun", repo: "*", when: { workflow: "codeql" }, mode: "allow" }]), "allow")
      assert.strictEqual(yield* decideUnder([{ action: "workflow.rerun", repo: "*", when: { workflow: "ci.yml" }, mode: "allow" }]), "ask")
    }),
  )
})

describe("persona-02 §1: what a dispatch passes and which workflow it runs", () => {
  const classified = (url: string, body: JsonValue) =>
    Effect.gen(function* () {
      return yield* classify(yield* request("POST", url, { body }))
    }).pipe(Effect.provide(resolverLayer))
  const failed = (url: string, body: JsonValue) =>
    Effect.flip(classified(url, body)).pipe(Effect.map((e) => e.message))

  it.effect("a workflow_dispatch carries its inputs as canonical JSON; no inputs and {} are the same", () =>
    Effect.gen(function* () {
      const url = `${r}/actions/workflows/deploy.yml/dispatches`
      assert.deepStrictEqual(yield* classified(url, { ref: "main", inputs: { version: "1.2", dry_run: "true" } }), [
        a("workflow.dispatch", {
          repo,
          workflow: "deploy.yml",
          ref: "main",
          sha: mainSha,
          inputs: '{"dry_run":"true","version":"1.2"}',
          defaultBranch: "main",
        }),
      ])
      assert.deepStrictEqual(yield* classified(url, { ref: "main", inputs: {} }), yield* classified(url, { ref: "main" }))
      assert.strictEqual(yield* failed(url, { ref: "main", inputs: "dry_run=true" }), "inputs must be an object")
      assert.strictEqual(
        yield* failed(url, { ref: "main", Inputs: { dry_run: "false" } }),
        "a body field is spelled in a case GitHub may not read",
      )
    }),
  )

  it.effect("gh workflow run names the workflow by id: scro looks up its file, and an unknown id is unresolved", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* classified(`${r}/actions/workflows/4242/dispatches`, { ref: "main" }), [
        a("workflow.dispatch", { repo, ref: "main", workflow: "release.yml", sha: mainSha, defaultBranch: "main" }),
      ])
      assert.deepStrictEqual(yield* classified(`${r}/actions/workflows/9999/dispatches`, { ref: "main" }), [
        a("workflow.dispatch", { repo, ref: "main" }, ["workflow"]),
      ])
    }),
  )

  it.effect("a repository_dispatch carries its event type and client payload", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(
        yield* classified(`${r}/dispatches`, { event_type: "deploy", client_payload: { env: "prod" } }),
        [
          a("workflow.dispatch", {
            repo,
            ref: "main",
            sha: mainSha,
            defaultBranch: "main",
            inputs: '{"client_payload":{"env":"prod"},"event_type":"deploy"}',
          }),
        ],
      )
      assert.strictEqual(yield* failed(`${r}/dispatches`, { client_payload: {} }), "body field event_type is required")
    }),
  )
})

describe("spar-10 §2: a label action on a PR names the repo its head branch lives in", () => {
  const withHeads = Resolver.layerInMemory({
    ...resolverData,
    autoMerges: [
      { repo, number: 12, state: "open", autoMerge: false, headRepo: repo, headBranch: "fix" },
      { repo, number: 13, state: "open", autoMerge: false, headRepo: "ada/web", headBranch: "patch-1" },
    ],
  })
  const labelOn = (number: number) =>
    Effect.gen(function* () {
      return yield* classify(yield* request("POST", `${r}/issues/${number}/labels`, { body: { labels: ["safe-to-test"] } }))
    }).pipe(Effect.provide(withHeads))

  it.effect("the PR's own repo, a fork, or nothing on an issue", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* labelOn(12), [a("label.add", { repo, pr: 12, headRepo: repo, label: "safe-to-test" })])
      assert.deepStrictEqual(yield* labelOn(13), [a("label.add", { repo, pr: 13, headRepo: "ada/web", label: "safe-to-test" })])
      assert.deepStrictEqual(yield* labelOn(3), [a("label.add", { repo, pr: 3, label: "safe-to-test" })])
    }),
  )
})

describe("C-chatops-word-repos: per-repo whole-word /deploy in REST classification", () => {
  const scoped = defaultChatops.map((c) => (c.command === "/deploy" ? { ...c, wordRepos: ["acme/web"] } : c))
  const issue = (targetRepo: string, body: string) =>
    Effect.gen(function* () {
      const req = yield* request("POST", `${api}/repos/${targetRepo}/issues`, { body: { title: "Docs", body } })
      return (yield* classify(req)).map((x) => x.action)
    }).pipe(Effect.provide(resolverLayer), Effect.provideService(ChatopsCommands, scoped))

  it.effect("allows paths, URLs and inline code in a scoped repo while asking standalone /deploy and non-scoped repos", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* issue("acme/web", "See gate/docs/deploy/vm.md"), ["issue.create"])
      assert.deepStrictEqual(yield* issue("acme/web", "See https://vercel.com/docs/deployments"), ["issue.create"])
      assert.deepStrictEqual(yield* issue("acme/web", "Run `/deploy` to ship"), ["issue.create"])
      assert.deepStrictEqual(yield* issue("acme/web", "/deploy"), ["issue.create", "deployment.create"])

      assert.deepStrictEqual(yield* issue("acme/other", "See gate/docs/deploy/vm.md"), ["issue.create", "deployment.create"])
      assert.deepStrictEqual(yield* issue("acme/other", "See https://vercel.com/docs/deployments"), [
        "issue.create",
        "deployment.create",
      ])
      assert.deepStrictEqual(yield* issue("acme/other", "Run `/deploy` to ship"), ["issue.create", "deployment.create"])
      assert.deepStrictEqual(yield* issue("acme/other", "/deploy"), ["issue.create", "deployment.create"])
    }),
  )
})

describe("classify: coverage", () => {
  it("has a test for every action the REST and git classifiers emit", () => {
    const covered = new Set(
      [...ghCases, ...actionCases, ...sparCases, ...chatopsCases].flatMap((c) => c.expect.map((x) => x.action)),
    )
    // git.ts emits tag.delete through receive-pack too; git.test.ts covers it.
    const missing = actionNames.filter((n) => !graphqlOnly.includes(n) && !covered.has(n))
    assert.deepStrictEqual(missing, [])
  })
})
