/**
 * Routes `cf` and Wrangler call that Cloudflare's OpenAPI lacks
 * (`docs/design/cloudflare.md` §8.2 step 4). Each is verified absent from the
 * vendored copy (`match.test.ts`); its source is named beside it. The ids
 * start `scro:` so no OpenAPI `operationId` can collide with one.
 */
import type { CloudflareOperation } from "./model"

/** A hand row: an operation, and whether it is a pass route the proxy forwards with the client's own `Authorization` (§7.3). */
export interface HandRow extends CloudflareOperation {
  readonly pass?: true
}

export const handRows: ReadonlyArray<HandRow> = [
  // The GraphQL Analytics API, https://developers.cloudflare.com/analytics/graphql-api/.
  { id: "scro:graphql", method: "POST", template: "/graphql", requestTypes: ["application/json"] },
  // wrangler dev --remote, packages/wrangler/src/dev/create-worker-preview.ts at 12e6b5a3:
  // the preview session, then each save's upload with cf-preview-upload-config-token.
  { id: "scro:edge-preview-session", method: "GET", template: "/accounts/{account_id}/workers/scripts/{script_name}/subdomain/edge-preview" },
  { id: "scro:zone-edge-preview-session", method: "GET", template: "/zones/{zone_id}/workers/edge-preview" },
  {
    id: "scro:edge-preview-upload",
    method: "POST",
    template: "/accounts/{account_id}/workers/scripts/{script_name}/edge-preview",
    headers: ["cf-preview-upload-config-token"],
    requestTypes: ["multipart/form-data"],
  },
  // Route and custom domain publishing, packages/deploy-helpers/src/triggers/publish-routes.ts
  // and triggers/deploy.ts at 12e6b5a3.
  { id: "scro:script-routes-put", method: "PUT", template: "/accounts/{account_id}/workers/scripts/{script_name}/routes", requestTypes: ["application/json"] },
  {
    id: "scro:script-domains-changeset",
    method: "POST",
    template: "/accounts/{account_id}/workers/scripts/{script_name}/domains/changeset",
    query: ["replace_state"],
    requestTypes: ["application/json"],
  },
  { id: "scro:script-domains-records-put", method: "PUT", template: "/accounts/{account_id}/workers/scripts/{script_name}/domains/records", requestTypes: ["application/json"] },
  { id: "scro:domains-records-list", method: "GET", template: "/accounts/{account_id}/workers/domains/records" },
  { id: "scro:domains-records-delete", method: "DELETE", template: "/accounts/{account_id}/workers/domains/records/{record_id}" },
  // The service read every wrangler deploy starts with, and its secret and tail commands
  // (packages/wrangler/src/deploy/deploy.ts at wrangler@4.169.0).
  { id: "scro:service-read", method: "GET", template: "/accounts/{account_id}/workers/services/{service_name}" },
  {
    id: "scro:service-environment-routes",
    method: "GET",
    template: "/accounts/{account_id}/workers/services/{service_name}/environments/{environment_name}/routes",
    query: ["show_zonename"],
  },
  // The dashboard-drift download wrangler deploy runs when the Worker was last
  // deployed from the dashboard (fetchWorkerConfig in wrangler@4.169.0's
  // cli.js): the environment itself, its bindings and its subdomain status.
  {
    id: "scro:service-environment-read",
    method: "GET",
    template: "/accounts/{account_id}/workers/services/{service_name}/environments/{environment_name}",
  },
  {
    id: "scro:service-environment-bindings",
    method: "GET",
    template: "/accounts/{account_id}/workers/services/{service_name}/environments/{environment_name}/bindings",
  },
  {
    id: "scro:service-environment-subdomain",
    method: "GET",
    template: "/accounts/{account_id}/workers/services/{service_name}/environments/{environment_name}/subdomain",
  },
  // The workers.dev name check before wrangler deploy registers the account's subdomain:
  // registerSubdomain in wrangler@4.169.0's wrangler-dist/cli.js, and cf 1.0.0-rc.6's deploy.
  { id: "scro:subdomain-check", method: "GET", template: "/accounts/{account_id}/workers/subdomains/{subdomain}" },
  // wrangler delete's dependency checks, then its delete of the Worker's service, with force=false
  // unless a dependency needs it: the delete command and checkAndConfirmForceDeleteIfNecessary in
  // wrangler@4.169.0's wrangler-dist/cli.js.
  { id: "scro:script-references", method: "GET", template: "/accounts/{account_id}/workers/scripts/{script_name}/references" },
  { id: "scro:tail-producers", method: "GET", template: "/accounts/{account_id}/workers/tails/by-consumer/{script_name}" },
  { id: "scro:service-delete", method: "DELETE", template: "/accounts/{account_id}/workers/services/{service_name}", query: ["force"] },
  // The containers account (its external account id and limits) wrangler deploy reads before it
  // pushes a container image: getContainerAccount in wrangler@4.169.0's wrangler-dist/cli.js.
  { id: "scro:containers-account", method: "GET", template: "/accounts/{account_id}/containers/me" },
  // Single-asset uploads with the session's JWT, packages/deploy-helpers/src/deploy/helpers/assets.ts at 12e6b5a3.
  { id: "scro:assets-upload-one", method: "POST", template: "/accounts/{account_id}/workers/assets/upload/{hash}", security: ["assets_jwt"], pass: true },
  // Workers AI's OpenAI-compatible routes, https://developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility/
  // (the paths are inference until the dogfood, §15).
  { id: "scro:ai-chat-completions", method: "POST", template: "/accounts/{account_id}/ai/v1/chat/completions", requestTypes: ["application/json"] },
  { id: "scro:ai-embeddings", method: "POST", template: "/accounts/{account_id}/ai/v1/embeddings", requestTypes: ["application/json"] },
]
