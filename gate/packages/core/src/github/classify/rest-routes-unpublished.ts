/**
 * REST routes GitHub serves but leaves out of its published OpenAPI
 * description, so `rest-routes.gen.ts` lacks them (C184). Kept by hand, in
 * the generated table's shape, with an operation id in GitHub's style, which
 * `rest-actions.ts` or a `write.other` rule names. A test fails once the
 * generated table holds the same method and path, and then the entry here goes.
 */
import type { RestOperation } from "./rest-routes.gen"

export const unpublishedOperations: ReadonlyArray<RestOperation> = [
  // A private repository advisory's comments, which its reporter and the repo's collaborators read.
  {
    method: "GET",
    path: "/repos/{owner}/{repo}/security-advisories/{ghsa_id}/comments",
    operationId: "security-advisories/list-repository-advisory-comments",
    category: "security-advisories/repository-advisories",
  },
  {
    method: "POST",
    path: "/repos/{owner}/{repo}/security-advisories/{ghsa_id}/comments",
    operationId: "security-advisories/create-repository-advisory-comment",
    category: "security-advisories/repository-advisories",
    summary: "Create a repository security advisory comment",
    query: [],
    body: ["application/json"],
  },
]
