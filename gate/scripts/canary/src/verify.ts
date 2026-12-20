/**
 * Every `**[verify…]**` tag in the reviews under `docs/reviews/`, in file
 * order, and what the canary does with it: plan items answer it, or it is no
 * GitHub behavior the agent side can reach, and `outOfReach` says why.
 *
 * `quote` is text from the tagged sentence. spar-02, spar-03-egress-broker-code
 * and spar-04 live only in the main checkout, untracked, so `verify.test.ts`
 * checks the tracked reviews only.
 */
export interface VerifyTag {
  /** `{review}:{topic}`; plan items name it in `verify`. */
  readonly id: string
  /** The review file under `docs/reviews/`. */
  readonly review: string
  readonly quote: string
  /** The GitHub behavior in question. */
  readonly question: string
  /** Why no plan item answers it. */
  readonly outOfReach?: string
}

const deployment = "a deployment or platform property of the proxy VM, not GitHub behavior an agent request can show"
const perBot = "depends on a bot's own matcher; the scratch owner has no bot installed"

export const verifyTags: ReadonlyArray<VerifyTag> = [
  // spar-01-architecture.md
  { id: "spar-01:codespace-token", review: "spar-01-architecture.md", quote: "real token on a host the agent reaches", question: "Whether a codespace read hands the agent a usable token. scro denies every codespaces route, so the canary checks the deny." },
  { id: "spar-01:json-differentials", review: "spar-01-architecture.md", quote: "GitHub's parser may", question: "How GitHub parses duplicate keys, a BOM, a form body or a gzip body that scro reads differently." },
  { id: "spar-01:query-on-write", review: "spar-01-architecture.md", quote: "POST .../reviews?event=APPROVE", question: "Whether GitHub merges query parameters into a write's body." },
  { id: "spar-01:method-override", review: "spar-01-architecture.md", quote: "X-HTTP-Method-Override", question: "Whether GitHub honours a method override header or `_method`." },
  { id: "spar-01:path-forms", review: "spar-01-architecture.md", quote: "/repositories/{id}/...", question: "How GitHub reads `%2F`, dot segments, double slashes and owner or repo case, and whether `/repositories/{id}/…` aliases exist, which a repo rule never matches." },

  // spar-02-egress-broker.md (main checkout only)
  { id: "spar-02:fetch-query-key", review: "spar-02-egress-broker.md", quote: "The GitHub", question: "Whether GitHub reads the exact key `query` when a body also has `QUERY` or a second `query`. On the agent path scro denies both; the read-through fetch path is the proxy process's (proxy D29)." },
  { id: "spar-02:fetch-get-mutation", review: "spar-02-egress-broker.md", quote: "executes a mutation over GET", question: "Whether GitHub runs a mutation sent as a GET. scro denies a GraphQL GET; the read-through fetch path is the proxy process's." },
  { id: "spar-02:fetch-query-param", review: "spar-02-egress-broker.md", quote: "if GitHub merges query", question: "Whether GitHub merges `?query=` into a GraphQL POST. scro denies a GraphQL query string; the read-through fetch path is the proxy process's." },
  { id: "spar-02:vault-key-hop", review: "spar-02-egress-broker.md", quote: "a second process", question: "Whether the TLS terminator in front of the vault listener is a third party.", outOfReach: deployment },
  { id: "spar-02:admin-reachable", review: "spar-02-egress-broker.md", quote: "if the listener is reachable from the agent machine", question: "Whether the agent machine reaches the vault listener.", outOfReach: deployment },
  { id: "spar-02:installation-repositories", review: "spar-02-egress-broker.md", quote: "adds a repo to an installed app", question: "Whether `PUT /user/installations/*/repositories/*` adds a repo to an app." },
  { id: "spar-02:graphql-access-mutations", review: "spar-02-egress-broker.md", quote: "which of these mutations exist", question: "Which GraphQL mutations grant standing access. GitHub's public schema (`packages/core/vendor/github/schema.docs.graphql`) has `updateTeamsRepository` and no collaborator invite, webhook, repo transfer or repo delete mutation." },
  { id: "spar-02:token-cidr", review: "spar-02-egress-broker.md", quote: "CIDRs either match everything or nothing", question: "Whether an L4 proxy hides the agent's address from the proxy process.", outOfReach: deployment },

  // spar-03-egress-broker-code.md (main checkout only)
  { id: "spar-03-egress:method-case", review: "spar-03-egress-broker-code.md", quote: "accepts methods without regard to case", question: "Whether GitHub accepts `post` as POST." },
  { id: "spar-03-egress:nat-hairpin", review: "spar-03-egress-broker-code.md", quote: "past any source-IP firewall", question: "Whether the proxy VM reaches its own vault page through NAT.", outOfReach: deployment },

  // spar-03-core.md
  { id: "spar-03-core:contains-anywhere", review: "spar-03-core.md", quote: "which matches anywhere in the", question: "Whether an Actions `contains()` gate matches a command mid-line." },
  { id: "spar-03-core:bots-mid-line", review: "spar-03-core.md", quote: "Some bots also accept commands mid-line", question: "Which bots accept commands mid-line or quoted.", outOfReach: perBot },
  { id: "spar-03-core:branch-head", review: "spar-03-core.md", quote: "to the default branch **[verify]**, this is an unapproved", question: "Whether GitHub resolves a body branch `HEAD` or `@` to the default branch. scro denies both names, so the canary checks the deny." },
  { id: "spar-03-core:header-semantics", review: "spar-03-core.md", quote: "a header changes semantics", question: "How much each forwarded header changes an endpoint's effect.", outOfReach: "no single request answers it; the approval fingerprint now hashes the proxy process's `request_hash`, forwarded headers included, so a retry with other headers asks again" },

  // spar-04-egress-broker.md (main checkout only)
  { id: "spar-04:docker-userland-proxy", review: "spar-04-egress-broker.md", quote: "the Docker userland proxy", question: "Whether Docker's userland proxy keeps the client's source address.", outOfReach: deployment },
  { id: "spar-04:cdn-hairpin", review: "spar-04-egress-broker.md", quote: "hairpin tunnel", question: "Whether a CDN-fronted VM stays reachable through a hairpin on NAT clouds.", outOfReach: deployment },

  // spar-05-rest-authorizer.md
  { id: "spar-05:contents-branch-head", review: "spar-05-rest-authorizer.md", quote: "`HEAD` to the default branch for a body `branch` field", question: "Whether a contents write or `POST /merges` with branch `HEAD` writes the default branch. scro denies `HEAD`, so the canary checks the deny." },
  { id: "spar-05:draft-asset-delete", review: "spar-05-rest-authorizer.md", quote: "classifies as `release.draft` on a draft", question: "Whether deleting a draft's asset classifies as `release.delete`." },
  { id: "spar-05:semicolon-query", review: "spar-05-rest-authorizer.md", quote: "also splits on `;`", question: "Whether GitHub splits a query string on `;`. scro denies `;` on a write." },

  // spar-06-fixes-agent-api.md
  { id: "spar-06:proposal-reject-path", review: "spar-06-fixes-agent-api.md", quote: "verify the reject path", question: "Whether a person can reject a proposal whose page crashes scro.", outOfReach: "scro's own proposal page, not GitHub; D256 reviews a proposal edit by edit" },
  { id: "spar-06:bots-fold", review: "spar-06-fixes-agent-api.md", quote: "case-insensitively is", question: "Which bots compile their command matcher case-insensitively.", outOfReach: perBot },
  { id: "spar-06:actions-contains-case", review: "spar-06-fixes-agent-api.md", quote: "case-insensitive in .NET", question: "Whether Actions `contains()` ignores case." },
  { id: "spar-06:label-variants", review: "spar-06-fixes-agent-api.md", quote: "verify on a scratch repo", question: "Which label GitHub applies for `ſafe-to-test`, `safé-to-test` (combining accent) and fullwidth `ｓafe-to-test` when `safe-to-test` exists." },
  { id: "spar-06:bots-bodies", review: "spar-06-fixes-agent-api.md", quote: "issues: [opened, edited]", question: "Which bots act on an issue or PR body.", outOfReach: perBot },
  { id: "spar-06:broker-body-cap", review: "spar-06-fixes-agent-api.md", quote: "verify the broker cap", question: "Whether the proxy process caps the body it forwards to scro.", outOfReach: "the proxy process's code, not GitHub; route to the proxy process PM" },
  { id: "spar-06:branch-heads-prefix", review: "spar-06-fixes-agent-api.md", quote: "heads/<default>", question: "Whether a contents write with branch `heads/main` writes `main`. scro denies the name, so the canary checks the deny." },

  // spar-07-system.md
  { id: "spar-07:merge-queue-push", review: "spar-07-system.md", quote: "for `enqueuePullRequest`", question: "Whether a push removes a PR from the merge queue. scro freezes the head once the PR is queued, so the canary checks the push is denied." },
  { id: "spar-07:installed-bots", review: "spar-07-system.md", quote: "which of them each org has", question: "Which AI agents and bots each org has installed.", outOfReach: "a per-org fact the person checks; chatops discovery reads a repo's workflows on request (D289)" },

  // spar-08.md
  { id: "spar-08:retarget-keeps-auto-merge", review: "spar-08.md", quote: "on **[verify]**. The approved head then merges", question: "Whether a retarget by a writer keeps auto-merge on. scro denies a retarget of a frozen PR, so the canary checks the deny." },
  { id: "spar-08:reopen-keeps-auto-merge", review: "spar-08.md", quote: "whether reopening keeps", question: "Whether closing and reopening a PR keeps auto-merge on." },
  { id: "spar-08:mergify-requeue", review: "spar-08.md", quote: "Mergify re-evaluates", question: "Whether Mergify keeps a queued PR after a push.", outOfReach: perBot },
  { id: "spar-08:dispatch-ref-tag", review: "spar-08.md", quote: "verify GitHub's resolution order", question: "Whether GitHub runs a branch's or a same-named tag's workflow for a bare dispatch ref. scro denies such a dispatch (D293), so the canary checks the deny." },

  // spar-10.md
  { id: "spar-10:dismiss-stale", review: "spar-10.md", quote: "dismiss stale approvals", question: "Whether a push after a bot's approving review keeps the approval.", outOfReach: "needs an approving review from another account; GitHub refuses one on the token user's own PR, and the scratch owner has no review bot" },
]
