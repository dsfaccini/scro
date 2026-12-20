# GitHub Enterprise Server: gate inventory and proposal

Status: parked by David on 2026-10-24; not built. The proxy process side is in
`proxy/docs/design/github-enterprise.md`. The two merge into one proposal for David.
Checked against canupls `main` d6ff617 and GHES 3.18–3.22 data on 2026-10-24.

## Where the gate assumes github.com

- **Hosts.** `packages/core/src/classify/canonical.ts` (`apiHost`, `gitHost`,
  `uploadsHost`, `parseUrl`) denies any other host. `classify/index.ts` `route`
  picks the classifier by host. On GHES one host serves `/api/v3/…`,
  `/api/graphql`, `/api/uploads/…` and git at `/{owner}/{repo}.git/…`, so routing
  has to go by path prefix.
- **Fixed URLs.** `credentials.ts` `graphqlUrl`; `read-through/broker-fetch.ts`
  `githubApiUrl`, `githubGraphqlUrl`; `authorize/answers.ts` `okDenyAnswer`
  checks only `/graphql`; `rest-match.ts` and `rest.ts` `classifyUpload` assume
  uploads.github.com; `resolver.ts` `workflowRun` builds a github.com run URL.
- **Route table.** `scripts/generate-rest-routes.ts` generates
  `rest-routes.gen.ts` from `descriptions/api.github.com` only. Against GHES
  3.22, 407 operations exist only on github.com and 270 only on GHES, mostly
  `enterprise-admin/*` (impersonation tokens, site-admin promotion, pre-receive
  hooks). Today those deny as `unknown-route`.
- **GraphQL.** The completeness gate (D79) uses the github.com schema only.
  `addEnterpriseAdmin` exists on GHES and would fall to `write.other` (`ask`):
  it must be locked. All 17 read-through queries validate on GHES 3.18 and 3.22.
- **Fetch paths.** `deploy/proxy-gate.env.example` `FETCH_PATHS` have no
  `/api/v3` prefix; the fetch POST goes to `/graphql`.
- **Policy and credentials.** `Owner` is a bare login and `RepoName` is
  `owner/name`; `credentialMapIssue` allows one credential per owner. octo on
  github.com and octo on a GHES host cannot both be mapped, and a rule on
  `octo/*` would match both.
- **UI links.** `apps/web/src/lib/github-link.ts` `linkFor` and
  `intent-facts.ts` (`:diff`) build github.com URLs.
- **Tooling.** `deploy/run-local.sh`, `scripts/canary/`, `e2e/src/fake-github/`
  and CLI examples assume github.com.

## GHES feature support

| Feature | First GHES | Source |
|---|---|---|
| Fine-grained tokens | 3.10 (beta) | docs.github.com/en/enterprise-server@3.10/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens |
| Auto-merge | 3.1 | docs.github.com/en/enterprise-server@3.1/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-auto-merge-for-pull-requests-in-your-repository |
| Rulesets | 3.11 | docs.github.com/en/enterprise-server@3.11/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets |
| Merge queue | 3.12 | docs.github.com/en/enterprise-server@3.12/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue |
| Merge queue rule in rulesets | 3.15 | github/docs `data/features/repo-rules-merge-queue.yml` |
| Copilot `agent_assignment` | absent on 3.22 | github/docs `data/features/copilot.yml` |

Unverified: bot logins (`[bot]` suffix, `act.ts` `isAppLogin`) on GHES.

## Options (sizes are estimates)

- **A. One GitHub host per deployment.** A gate setting names `github.com`
  or a GHES host and version. Canonicalization maps `/api/v3`, `/api/graphql`
  and `/api/uploads` onto the internal routes. One route table and one GraphQL
  gate per supported description; `enterprise-admin/*` and
  `addEnterpriseAdmin` locked. The policy schema does not change. Medium,
  about 15–25 files.
- **B. A host on every owner.** `Owner` and `RepoName` carry the host, which
  re-keys rules, grants, approvals, fingerprints and every signed policy
  version, with a passkey-signed migration. Large.
- **C. Several hosts, one policy each.** A, plus selecting the policy by the
  request's host and a host switcher in the UI. Medium to large.

**The gate side recommends A.** Owner logins stay unambiguous and no signed
state changes. github.com plus GHES means two scro deployments.

## Contract proposal from the gate (option A)

- `url` already carries the host. The gate denies a request whose host is not
  its configured GitHub host; no new field.
- §1: the 200-status GraphQL deny applies to `/graphql` on github.com and
  `/api/graphql` on GHES.
- §2: the fetch POST goes to the host's GraphQL path; `FETCH_PATHS` are
  written with the host's REST prefix (`/api/v3/repos/*/*/…` on GHES).
- One authorizer serves one GitHub host. A credential group never spans hosts.
