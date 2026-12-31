/**
 * The proxy process settings scro ships for its read-through fetch: the fetch
 * allowlists of the GitHub gate, the AWS gate, the Cloudflare gate, the
 * Railway gate and the Fly gate (`proxy/docs/deploy.md`).
 * `apps/web/scripts/proxy-gate-env.ts` writes them to `brokerEnvFile`;
 * a test fails when that file differs from `brokerAuthorizerEnv()`.
 */
import { awsFetchOperations, awsFetchPaths, awsFetchSubresources } from "@scro/core/aws"
import { cloudflareFetchPaths } from "@scro/core/cloudflare"
import { flyFetchPaths } from "@scro/core/fly"
import { readThroughHashes } from "@scro/core/github"
import { railwayLookupHashes } from "@scro/core/railway"

/**
 * Segment globs of the paths scro `GET`s through the read-through fetch:
 * what GraphQL cannot read, or must not wait on, each glob as narrow as its lookup allows,
 * since anyone holding the seam secret can `GET` what it matches. Every
 * other lookup is a persisted GraphQL query. A lookup that needs REST adds
 * its glob here, and the shipped file changes with it.
 *
 * - A repo, for its default branch: a push to any branch needs it, and the
 *   vaulted token's GraphQL quota runs out apart from its REST one. The
 *   answer is metadata: names, settings, counts and the token's permissions.
 * - A pull request, for its state, auto-merge, head branch and labels: every
 *   push to a frozen branch checks its freeze, for the same reason. The
 *   answer is metadata and the PR's title and body, which the `pullRequest`
 *   and `issueText` lookups read already; never the diff, which is another
 *   path.
 * - A release by id: GraphQL has no release target (spar-05 §3).
 * - One Actions or Copilot agent variable of a repo, an environment or an
 *   org, for its value now (D178): GraphQL has no variables.
 * - The compare of two commits, for a small PR's patch on the approval page
 *   (spar-07 H8): GraphQL gives no file contents or patches. The compare is
 *   pinned to both commits, which a PR's file list is not.
 * - A workflow by its REST id, for its file path (persona-02 §1): `gh workflow
 *   run` names the workflow by id, and GraphQL finds no workflow by id. The
 *   answer is metadata: name, path and state.
 * - The workflow directory of a repo's default branch and one file in it, for
 *   chatops discovery (spar-07 H5, D245): the triggers and `if:` tests a
 *   workflow runs on. Only `.github/workflows/`, never another path, ref or
 *   subdirectory: the answer is code, and a GraphQL document would return it
 *   unbudgeted and unaudited.
 * - A PR review by its REST id, for its author (C231): GraphQL finds no
 *   review by its REST id. The answer is the review: its author, state and
 *   text.
 * - An issue, PR review or commit comment by its REST id, for its author:
 *   GraphQL finds no comment by its REST id. The answer is the comment: its
 *   id, author and text.
 */
export const readThroughPaths: ReadonlyArray<string> = [
  "/repos/*/*",
  "/repos/*/*/pulls/*",
  "/repos/*/*/releases/*",
  "/repos/*/*/compare/*",
  "/repos/*/*/actions/workflows/*",
  "/repos/*/*/pulls/*/reviews/*",
  "/repos/*/*/issues/comments/*",
  "/repos/*/*/pulls/comments/*",
  "/repos/*/*/comments/*",
  "/repos/*/*/contents/.github/workflows",
  "/repos/*/*/contents/.github/workflows/*",
  "/repos/*/*/actions/variables/*",
  "/repos/*/*/agents/variables/*",
  "/repos/*/*/environments/*/variables/*",
  "/orgs/*/actions/variables/*",
  "/orgs/*/agents/variables/*",
]

/** The generated file, relative to the repo root. */
export const brokerEnvFile = "deploy/proxy-gate.env.example"

export const brokerAuthorizerEnv = (): string => {
  const hashes = Object.entries(readThroughHashes)
  const width = Math.max(...hashes.map(([name]) => name.length))
  const railway = Object.entries(railwayLookupHashes)
  const railwayWidth = Math.max(...railway.map(([name]) => name.length))
  return [
    "# Proxy process settings for the GitHub, AWS, Cloudflare, Railway and Fly gates:",
    "# what each may read through the read-through fetch (proxy/docs/deploy.md).",
    "# Generated from packages/core/src/github/read-through.ts,",
    "# packages/core/src/aws/lookup.ts, packages/core/src/cloudflare/lookup.ts,",
    "# packages/core/src/railway/lookup.ts, packages/core/src/fly/lookup.ts and",
    "# apps/web/src/server/github/read-through/broker-env.ts by",
    "#   bun apps/web/scripts/proxy-gate-env.ts",
    "# A test fails when this file is stale. Do not edit it by hand.",
    "#",
    "# These settings are the github gate's. SCRO_PROXY_GATE_URL and",
    "# SCRO_PROXY_SEAM_SECRET, set next to them, name the one gate process",
    "# that runs every gate.",
    "#",
    "# FETCH_QUERIES: SHA-256 of each GraphQL document the gate POSTs to /graphql.",
    ...hashes.map(([name, hash]) => `#   ${name.padEnd(width)}  ${hash}`),
    `SCRO_PROXY_GATE_GITHUB_FETCH_QUERIES=${hashes.map(([, hash]) => hash).join(",")}`,
    "#",
    readThroughPaths.length === 0
      ? "# FETCH_PATHS: path globs the gate GETs. Empty: the gate sends no GET."
      : "# FETCH_PATHS: path globs the gate GETs.",
    `SCRO_PROXY_GATE_GITHUB_FETCH_PATHS=${readThroughPaths.join(",")}`,
    "#",
    "# The aws gate's: its lookups (gate/docs/design/aws-gate.md §8).",
    "# FETCH_OPERATIONS: the operation fetches, {service model}:{Operation}.",
    `SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS=${awsFetchOperations.join(",")}`,
    "# FETCH_PATHS: the rest-json GETs, {service model}:{glob}.",
    `SCRO_PROXY_GATE_AWS_FETCH_PATHS=${awsFetchPaths.join(",")}`,
    "# FETCH_SUBRESOURCES: the S3 subresources a GET reads.",
    `SCRO_PROXY_GATE_AWS_FETCH_SUBRESOURCES=${awsFetchSubresources.join(",")}`,
    "#",
    "# The cloudflare gate's: its lookups (docs/design/cloudflare.md §8.4).",
    "# FETCH_PATHS: path globs the gate GETs.",
    `SCRO_PROXY_GATE_CLOUDFLARE_FETCH_PATHS=${cloudflareFetchPaths.join(",")}`,
    "#",
    "# The railway gate's: its lookups (docs/design/railway.md §8.3).",
    "# FETCH_QUERIES: SHA-256 of each GraphQL document the gate POSTs to /graphql/v2.",
    ...railway.map(([name, hash]) => `#   ${name.padEnd(railwayWidth)}  ${hash}`),
    `SCRO_PROXY_GATE_RAILWAY_FETCH_QUERIES=${railway.map(([, hash]) => hash).join(",")}`,
    "#",
    "# The fly gate's: its lookups on api.machines.dev (docs/design/fly.md §6.3).",
    "# FETCH_PATHS: path globs the gate GETs: an app's org, an app's volumes, a volume's snapshots, the token's org.",
    `SCRO_PROXY_GATE_FLY_FETCH_PATHS=${flyFetchPaths.join(",")}`,
    "",
  ].join("\n")
}
