/** An in-memory resolver over one repo, `acme/web`, and the node ids the GraphQL tests use. */
import { Effect, Schema } from "effect"
import { ClassifiedAction } from "../classified-action"
import { Resolver } from "../resolver"
import { classifyGraphql, type GraphqlPayload } from "./graphql"

export const head = "0123456789abcdef0123456789abcdef01234567"

export const ids = {
  repo: "R_kgDOAAABcw",
  pr: "PR_kwDOAAABc84AAAAB",
  issue: "I_kwDOAAABc84AAAAC",
  bug: "LA_kwDOAAABc88AAAAD",
  lgtm: "LA_kwDOAAABc88AAAAE",
  comment: "IC_kwDOAAABc84AAAAF",
  review: "PRR_kwDOAAABc84AAAAG",
  main: "REF_kwDOAAABc84AAAAH",
  feature: "REF_kwDOAAABc84AAAAI",
  tag: "REF_kwDOAAABc84AAAAJ",
  user: "U_kgDOAAAAAQ",
  org: "O_kgDOAAAAAg",
  run: "WFR_kwDOAAABc84AAAAK",
  production: "EN_kwDOAAABc84AAAAL",
  deployment: "DE_kwDOAAABc84AAAAM",
  parent: "I_kwDOAAABc84AAAAH",
  blocking: "I_kwDOAAABc84AAAAI",
  discussion: "D_kwDOAAABc84AAAAK",
  discussionComment: "DC_kwDOAAABc84AAAAM",
  otherRepo: "R_kgDOAAABdA",
  templateRepo: "R_kgDOAAABdQ",
  foreignRepo: "R_kgDOAAABdw",
  viewer: "U_kgDOAAABdg",
  missing: "PR_kwDOAAABc84AAAAZ",
} as const

export const fixture = Resolver.layerInMemory({
  nodes: [
    { id: ids.repo, type: "Repository", repo: "acme/web" },
    { id: ids.pr, type: "PullRequest", repo: "acme/web", number: 12 },
    { id: ids.issue, type: "Issue", repo: "acme/web", number: 3 },
    { id: ids.bug, type: "Label", repo: "acme/web", name: "bug" },
    { id: ids.lgtm, type: "Label", repo: "acme/web", name: "lgtm" },
    { id: ids.comment, type: "IssueComment", repo: "acme/web", number: 3 },
    { id: ids.review, type: "PullRequestReview", repo: "acme/web", number: 12 },
    { id: ids.main, type: "Ref", repo: "acme/web", name: "refs/heads/main" },
    { id: ids.feature, type: "Ref", repo: "acme/web", name: "refs/heads/feature" },
    { id: ids.tag, type: "Ref", repo: "acme/web", name: "refs/tags/v1.0.0" },
    { id: ids.user, type: "User", login: "dsfaccini" },
    { id: ids.org, type: "Organization", login: "acme" },
    { id: ids.run, type: "WorkflowRun", repo: "acme/web" },
    { id: ids.production, type: "Environment", name: "production" },
    { id: ids.deployment, type: "Deployment", repo: "acme/web" },
    { id: ids.parent, type: "Issue", repo: "acme/web", number: 5 },
    { id: ids.blocking, type: "Issue", repo: "acme/web", number: 6 },
    { id: ids.discussion, type: "Discussion", repo: "acme/web", number: 9 },
    { id: ids.discussionComment, type: "DiscussionComment", repo: "acme/web", number: 9 },
    { id: ids.otherRepo, type: "Repository", repo: "acme/other" },
    { id: ids.templateRepo, type: "Repository", repo: "acme/template" },
    { id: ids.foreignRepo, type: "Repository", repo: "octo/elsewhere" },
    { id: ids.viewer, type: "User", login: "dsfaccini" },
  ],
  pullRequests: [
    { repo: "acme/web", number: 12, base: "dev", headSha: head, title: "Fix", labels: ["bug"] },
  ],
  issues: [{ repo: "acme/web", number: 3, labels: ["bug", "lgtm"] }],
  defaultBranches: [{ repo: "acme/web", branch: "main" }],
  labels: [
    { id: ids.bug, name: "bug" },
    { id: ids.lgtm, name: "lgtm" },
  ],
  viewer: "dsfaccini",
})

const decode = Schema.decodeUnknownSync(ClassifiedAction)

export const classify = (payload: GraphqlPayload) =>
  classifyGraphql(payload).pipe(
    Effect.tap((actions) => Effect.sync(() => actions.forEach((a) => decode(a)))),
    Effect.provide(fixture),
  )

/** Action names, with `write.other` keyed by its operation. */
export const names = (actions: ReadonlyArray<ClassifiedAction>) =>
  actions.map((a) => (a.action === "write.other" ? `write.other:${a.operation ?? ""}` : a.action))

