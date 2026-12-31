# Default Deny and Ask

**Accepted design.** Use Ask for the listed operations when the person can
review the verified target and material effects before the request runs.
Keep the off-default GitHub workflow dispatch Deny until scro can enforce
that GitHub runs the reviewed workload. The approved changes apply to
shipped defaults. Existing signed policies retain their effective decisions.
Implementation and activation each need separate review.

## When to keep Deny

| Case | Reason |
| --- | --- |
| Export or mint credentials that work outside scro | The caller gains authority that can outlast the approved request. |
| Create new access, trust, or external delivery | Membership, federation, private network access, and webhooks can give another party lasting access. |
| Change security, recovery, or execution controls | The change can remove safeguards or widen what future callers can do. |
| Publish a whole private resource, transfer its ownership, or destroy a whole resource | The resource can leave the person's control or become unrecoverable. |
| Open opaque execution, a remote session, or a continuation outside scro | The person cannot review or constrain what runs there. |
| Change billing authority or remove spend protections | The change can commit future spend or redirect payments beyond the request under review. |

These cases describe the denials retained by this proposal. Existing named
Ask actions and GitHub's `write.other` classification for recognized writes
keep their current behavior. Keep locked actions and known equivalents
covered across REST, GraphQL, and proxy routes. An exception requires a
supported operation, a validated request, and all facts the person would
need to review it. A mixed update or batch keeps the strictest disposition
of its effects.

## Operations moving to Ask

| Exact operation | Current disposition | What the person reviews |
| --- | --- | --- |
| GitHub `repos/replace-all-topics`, `PUT /repos/{owner}/{repo}/topics` with `names` | `repo.settings`, Deny by default. | Repository and the full replacement list, including an empty list to clear all topics. GitHub stores topics in lowercase. |
| GitHub `repos/update`, `PATCH /repos/{owner}/{repo}` with only `description` | `repo.settings`, Deny by default. The handler separately emits locked `repo.make_public` for a visibility change it classifies as public. | Repository and exact description. |
| GitHub `orgs/update`, `PATCH /orgs/{org}` with only `description` | `org.admin`, Deny by default through the `orgs/orgs` category. | Organization and exact public description. |
| GitHub `users/update-authenticated`, `PATCH /user` with only `bio` | `account.write`, Deny by default through the `users/users` category. | Verified authenticated account and exact biography. |
| GitHub `users/follow` and `users/unfollow`, `PUT` and `DELETE /user/following/{username}` respectively, with no request body | `account.write`, Deny by default through the `users/followers` category. | Verified authenticated account, exact target, and whether the account will follow or unfollow it. |
| AWS IAM `CreateAccountAlias` and `DeleteAccountAlias`, IAM Query `POST /` with `AccountAlias` | `iam.account_write`, Deny by default. | Verified AWS partition and account, the alias scro observed, the exact alias to create or delete, and the effect on sign-in URLs. The account-ID sign-in URL remains available. |
| Cloudflare `user-edit-user`, `PATCH /client/v4/user` with only `first_name` and/or `last_name` | `user.write`, Deny by default. The preset independently denies this method and path before the gate receives it. | Verified authenticated user, exact name fields, and profile data the response may disclose. |

Apply the field exceptions only to strictly decoded bodies containing the
listed fields. An empty body, duplicate or extra field, invalid value, or
alternate operation ID is ineligible. Preserve the current handler's other
classifications, including the locked visibility action on repository
updates. Resolve the acting account for biography, follow, and unfollow
through the credential scro will forward the request with.

The GitHub [REST route table](../../gate/packages/core/src/github/classify/rest-routes.gen.ts)
and [action classifier](../../gate/packages/core/src/github/classify/rest-actions.ts)
give the current mappings. Provider references define [repository topics](https://docs.github.com/en/rest/repos/repos#replace-all-repository-topics),
[repository updates](https://docs.github.com/en/rest/repos/repos#update-a-repository),
[organization updates](https://docs.github.com/en/rest/orgs/orgs#update-an-organization),
[profile updates](https://docs.github.com/en/rest/users/users#update-the-authenticated-user),
and [follow and unfollow](https://docs.github.com/en/rest/users/followers#follow-a-user).

For an AWS alias change, verify the partition and account and look up the
current alias under the credential selected for the write. Recheck these
facts before forwarding. Refuse the request if the lookup is inconclusive or
if the partition, account, or current alias differs from the signed intent.
AWS replaces the alias in effect when it processes `CreateAccountAlias`. If
the alias changes after the final lookup, the create can retire a different
alias URL from the one shown for approval. `DeleteAccountAlias` names the
exact alias to remove. The account-ID sign-in URL remains available in
either case.
The [AWS operation table](../../gate/packages/core/src/aws/operation-actions.ts)
and [IAM request models](../../gate/packages/core/src/aws/models.gen.ts) cover
both writes and the alias lookup.
[AWS caller identity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)
· [AWS alias lookup](https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListAccountAliases.html)
· [CreateAccountAlias](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateAccountAlias.html)
· [DeleteAccountAlias](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteAccountAlias.html)
· [AWS account aliases](https://docs.aws.amazon.com/IAM/latest/UserGuide/console-account-alias.html)

The [Cloudflare operation table](../../gate/packages/core/src/cloudflare/operation-actions.ts)
classifies the profile edit as one action. The [API model](../../gate/packages/core/src/cloudflare/models.gen.ts)
also lists `country`, `telephone`, and `zipcode` as request fields. The
documented response can include email, telephone, organization memberships
with roles and permissions, and two-factor status. Verify what the selected
credential can receive and cover that disclosure in the approval. Require
the named Cloudflare gate to verify the intended user, validate the nonempty
name-only body, and bind forwarding to that credential and request. Omit
unrelated profile values from approval records and logs.
[Cloudflare Edit User](https://developers.cloudflare.com/api/user/methods/edit/)

Apply any new preset defaults only after the named gate can enforce the
approved edit. The proxy matches the rules stored on each credential, so
saved credentials keep their Deny until a separately authorized scoped
credential rule edit. Keep the refusal for requests that would proceed
without the named gate, including through the Route gate.
[Cloudflare preset](../../proxy/internal/presets/services.go)
· [Credential rule edits](../../proxy/internal/admin/mutate.go)

### Signed policy continuity

An action split can change the effect of an existing signed policy even if
its bytes stay the same. The [policy evaluator](../../gate/packages/core/src/policy.ts)
defaults a resolved action with no matching rule to Ask. Preserve the old
action semantics for signed versions until the person signs adoption, or use
an explicit compatibility model that preserves existing rule scope,
conditions, and precedence. Keep older signed policies and history
decodable. An in-flight approval can authorize only a request that still
matches its signed action and targets.

### Workflow dispatch

The [default policy](../../gate/packages/core/src/github/policy.ts) has a
wildcard ref Deny and a narrower default-branch Ask (D178). The
[`workflow.dispatch` action](../../gate/packages/core/src/github/actions.ts)
has a built-in cap of one hour and 20 uses. A dispatch grant pins the ref and
commit, so the approval page currently offers no grant on the default branch.
Keep default-branch Ask with no grant offer.
[Dispatch grants](../../gate/packages/core/src/github/grant.ts)

Keep the default Deny for REST workflow dispatch on a non-default branch
or tag until execution binding is verified. Any later Ask on that path covers
one dispatch with no grant.
Preserve the current treatment of `repository_dispatch` and chatops, which
can produce the same action ID.

The [classifier](../../gate/packages/core/src/github/classify/rest-actions.ts)
resolves the workflow name and commit and records the supplied inputs. The
[re-check](../../gate/packages/core/src/github/recheck.ts) compares signed
targets before forwarding and confirms the ref's head at lookup time. The
dispatch API accepts a branch or tag and has no documented expected-head
precondition. GitHub resolves the ref for execution after scro's lookup, so
the re-check establishes what scro reviewed at that time.
[GitHub dispatch API](https://docs.github.com/en/rest/actions/workflows#create-a-workflow-dispatch-event)
· [GitHub dispatch event](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch)

Require a verified provider guarantee or a separately reviewed immutable-ref
design that covers the approved workflow and its material executable
dependencies. Verify who can create or change an immutable ref, how long
it stays protected, and which dependencies can change.

For a future off-default Ask, resolve runner eligibility, effective permissions,
reachable environments and credentials, and the workflows, actions and code
the run calls. Bind the approval to those facts, the repository, workflow,
ref, inspected commit, and effective inputs. Refuse requests with unresolved
dynamic inputs or dependencies. Use a fake upstream to verify scro's
forwarding and refusal behavior. Verify any GitHub execution guarantee
against the provider separately.

## Current named gate inventory

Locked actions are Deny in every policy. The editable column lists actions
and conditions that ship as Deny in the default policy. The proposal splits
only the operations above out of those defaults.

| Gate source | Locked | Editable defaults with Deny |
| --- | --- | --- |
| [GitHub](../../gate/packages/core/src/github/actions.ts) | `credential.write`, `access.invite`, `webhook.write`, `workflow.token_permissions`, `codespace.access`, `repo.make_public`, `repo.transfer`, `repo.delete` | `repo.settings`, `repo.protection`, `repo.admin`, `org.admin`, `account.write`, and the [`workflow.dispatch` ref rule](../../gate/packages/core/src/github/policy.ts). Keep other settings and controls in their current classes, including default branch, repository and environment protections, Actions trust, organization privileges, and account settings. |
| [AWS](../../gate/packages/core/src/aws/actions.ts) | `iam.policy_grant`, `iam.credential_write`, `iam.federation_write`, `sts.credential_mint`, `ssm.credential_mint`, `s3.session` | `iam.account_write`, `ssm.session`, `ssm.run`, `ssm.snapshot_url`. Keep password policy, STS preferences, server certificates, node sessions and execution, and externally redeemable snapshot URLs under the current defaults. |
| [Azure](../../gate/packages/core/src/azure/actions.ts) | `access.grant_broad` | `secret.purge`, `subscription.cancel`, `shell.open`. Keep both defaults. |
| [Google Cloud](../../gate/packages/core/src/gcp/actions.ts) | `vertex.token_mint`, `storage.hmac_key_write`, `iam.credential_write`, `iam.policy_grant`, `iam.federation_write` | `project.org_policy_write`, `project.delete`. Keep both defaults. |
| [Google Workspace](../../gate/packages/core/src/googleworkspace/actions.ts) | `mail.delegate_write`, `file.token_mint`, `calendar.clear` | `mail.forward_write`, `mail.sender_write`, `file.transfer`, `drive.destroy`, `calendar.destroy`. Keep these defaults. |
| [Cloudflare](../../gate/packages/core/src/cloudflare/actions.ts) | `access.grant`, `credential.mint`, `store.destroy` | `access.app_delete`, `billing.write`, `user.write`. Keep access app deletion and the current billing defaults. Review any specific charge separately once its amount, payment effect and credential scope can be verified. |
| [Railway](../../gate/packages/core/src/railway/actions.ts) | `credential.mint`, `access.grant`, `project.transfer`, `project.make_public`, `store.destroy` | `shell.service`, `workspace.policy_write`, `billing.write`, `user.write`. Keep these defaults. Review any specific limit-setting operation separately once its account and spend effect can be verified. |
| [Fly.io](../../gate/packages/core/src/fly/actions.ts) | `wireguard.connect`, `credential.mint`, `access.grant`, `store.destroy` | `build.remote`, `user.write`. Keep both defaults. |
| [Hetzner Cloud](../../gate/packages/core/src/hetzner/actions.ts) | None | None. Credential rules and gate validation still apply. |
| [Slack](../../gate/packages/core/src/slack/actions.ts) | `socket.open`, `credential.mint` | `connect.write`, `app.write`. Keep both defaults. |
| [Session Syncer broker](../../gate/packages/core/src/ssbroker/actions.ts) | None | None. Every write defaults to Ask, and an Allow covers a `controller` enrollment only when the rule names that tier. |
| [Polar](../../gate/packages/core/src/polar/actions.ts) | `webhook.write`, `customer_session.create`, `token.mint`, `payout.write` | None. |
| [Route](../../gate/packages/core/src/route/index.ts) | None | None. `route.call` defaults to Ask and handles matched credential ask rules where no named gate applies. |

## Current credential preset inventory

A preset supplies rules to a credential. The proxy applies the stored
[deny, ask, and allow rules](../../proxy/internal/allowlist/allowlist.go) when
[it selects candidate credentials](../../proxy/internal/proxy/terminated.go).
A matching deny rule excludes that credential before a gate decision. The
list below covers explicit deny rules supplied by built-in presets. Host,
protocol, and response checks also apply independently.

| Presets with deny rules | Refused route families | Source |
| --- | --- | --- |
| GitHub | App and OAuth credential routes, runner tokens, Codespaces and internal Copilot tokens, key creation, grants of standing access, webhook writes, repository transfer, and Git LFS. | [`githubDeny`](../../proxy/internal/presets/presets.go) |
| AWS | Bedrock bidirectional invocation streams, whose events require individual signatures. IAM Query operations are classified by the named gate. | [`AWS`](../../proxy/internal/presets/aws.go) |
| Cloudflare | Token and trust operations, user profile edit, billing and spend controls, credential-returning routes, deployment hooks, and Instant Logs. The exact name-only edit is the approved preset exception once the named gate enforces it. | [`Cloudflare`](../../proxy/internal/presets/services.go) |
| Hetzner Cloud | Server actions that return passwords or console access, and actions that make disk copies. | [`HetznerCloud`](../../proxy/internal/presets/services.go) |
| Fly.io | Login and session tokens, deploy tokens, OIDC and KMS tokens, and Postgres credentials and password rotation through REST. GraphQL operations are classified by the named gate. | [`Fly`](../../proxy/internal/presets/services.go) |
| Slack (bot and user token) | Organization administration, OAuth and OpenID token routes, app configuration tokens, app manifests, another service's tokens, and WebSocket connections. | [`Slack`](../../proxy/internal/presets/services.go) |
| Tailscale, Vultr, and E2B | Credentials, membership and trust, access and security settings, and external delivery or remote access. Vultr also refuses sub-account routes; E2B also refuses project secrets, event webhooks, template visibility publishing, existing-sandbox network replacement (`PUT /sandboxes/*/network`), sandbox-create `iam`/`network.rules`/`network.egressProxy` bodies (`proxy/internal/e2b`), and admin/cluster/node routes. Each has separate ask rules for selected destructive operations. | [`Tailscale`, `Vultr`, and `E2B`](../../proxy/internal/presets/services.go) |
| Polar | Tokens and OAuth, webhook endpoint writes, customer sessions and payout writes. The named gate classifies every other route. The sandbox preset has no deny rules. | [`Polar`](../../proxy/internal/presets/services.go) |
| fal.ai, Vercel, PlanetScale, Agent37, Fish Audio, and Scaleway | Depending on the preset, keys, auth/OAuth, secrets, workspace/team/organization access grants, and billing routes. Vercel also refuses single-env decryption across all API versions, domain purchases/transfers/auth-codes, and project/domain/team deletes while asking on promotes, aliases, env writes, DNS, webhooks, and deployments; PlanetScale also refuses SQL password/role minting, webhooks, and database deletion while asking on branch/backup deletes; Agent37 also refuses public-port exposure and signed URLs while asking on instance deletes; Fish Audio also refuses ephemeral token minting (`/v1/auth/tokens/**`), key revocation/management (`/v1/api-keys/**`), wallet/billing (`/wallet/**`), and audit logs (`/v1/audit-logs/**`); Scaleway allows `GET` reads, asks on `POST`/`PUT`/`PATCH`/`DELETE` writes, and denies Secret Manager (`/secret-manager/**`), Kubernetes cluster kubeconfigs (`/k8s/*/regions/*/clusters/*/kubeconfig`), IAM API-key/JWT mutations, and standing IAM policy/rule/group/user/SSH-key mutations. | [`Fal`, `Vercel`, `PlanetScale`, `Agent37`, `FishAudio`, and `Scaleway`](../../proxy/internal/presets/services.go) |
| Tavily, Pinecone, and ElevenLabs | Organization-wide usage and logs (Tavily), the admin API (Pinecone), and keys, conversation tokens, sharing, membership, webhooks, stored secrets, billing, and reseller routes (ElevenLabs). | [Service presets](../../proxy/internal/presets/services.go) |
| OpenAI, Anthropic, Claude Code, Gemini, Mistral, OpenRouter, Hugging Face, Fireworks, Together AI, DeepInfra, xAI, Refuseless, and Meta | Depending on the preset, administration, credential export and exchange, trust and sharing, external channels, billing, or spend controls. Meta denies `POST /muse-code/key` (all methods under `/muse-code/key/**`) key-minting by default. | [Model provider presets](../../proxy/internal/presets/llm.go) |

[Preset constructors](../../proxy/internal/presets/presets.go) enumerate the
full set, including presets with empty deny lists. Preserve the listed
refusals apart from the conditional Cloudflare profile edit.

## Acceptance before implementation ships

- Verify every Ask row with inert fixtures for its exact operation, fields,
  and verified scope. Exercise empty, malformed, duplicate-field, mixed, and
  unknown inputs, REST and GraphQL equivalents, and batches. Cover credentials
  that cannot verify the acting account and a changed AWS alias.
- Exercise a saved Cloudflare credential that keeps its preset Deny, a new
  credential with the scoped named-gate path, and an ungated or Route gate
  path that refuses the request. Verify the response boundary for the
  credential in use.
- Verify that default-branch dispatch still asks and offers no grant. Verify
  that off-default branches and tags still deny under the shipped defaults.
  Before enabling a future off-default Ask, prove the provider or immutable-ref
  binding. Cover ambiguous refs, unavailable execution facts and a ref that
  moves after the final lookup. Exercise one-use approval and no grant with
  a fake provider. Cover other requests that classify as
  `workflow.dispatch`.
- For each split, run the same requests before and after reclassification
  under policies signed before the change. Compare matching scoped and
  wildcard Deny, explicit Ask and Allow, contextual rules, and a request
  with no matching rule. Compare standing denials, grant scope and limits,
  and exact signed approval matches. Verify old policy and history decoding.
  Check that the new unsigned policy changes only the approved defaults,
  with locked equivalents still denied and no new Allow rule or grant.
- Update the product decision, action reference, and relevant guidance with
  the reviewed implementation.
