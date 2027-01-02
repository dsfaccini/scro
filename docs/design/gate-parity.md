# Gate parity

What the person sees and can do on each gated service: GitHub, AWS, Google
Cloud, Cloudflare and Railway. Parity means the same powers for the person, not the
same screens: where a service's semantics differ, the row says so.

Status: matrix and recommendations, 2026-11-30. G1 to G3 are built
(`DECISIONS.md` has the entry), and G4 for proposals
(C-agent-gate-option); the owner questions moved to
`cloudflare-deploys.md` §6 (section 4).

## 1. What the owner hit

The first real Cloudflare use on v0.6.0, 2026-11-30: `wrangler d1 migrations
list --remote`, then `wrangler deploy` of the Worker `team-site` with a
custom domain. Seven approvals, each its own passkey tap (`scro approvals
--json`):

| Request | Action | Why it asked |
|---|---|---|
| `POST {d1}/query`: `CREATE TABLE IF NOT EXISTS "d1_migrations"(…)` | `d1.query` | SQL may write; this one does, the first time |
| `POST {d1}/query`: `SELECT * FROM "d1_migrations" ORDER BY id` | `d1.query` | the approval above offered no grant (§3, G1) |
| `PUT {w}` the upload | `worker.deploy` | its grant, `anyOperation` for 15 min, covers `worker.deploy` only |
| `POST {w}/subdomain` | `worker.settings_write` | workers.dev, a settings write |
| `POST {w}/domains/changeset?replace_state=true` | `worker.route_write` | Wrangler's diff before it writes (below) |
| `PUT {w}/schedules` | `worker.settings_write` | cron triggers, a settings write |
| `PUT {w}/domains/records` | `worker.route_write` | the custom domain `team.example.com` |

Wrangler 4.169.0 sends both D1 queries for every `migrations list`
(`wrangler-dist/cli.js`, `initMigrationsTable` then `listAppliedMigrations`),
so the first is a write even when the table exists. It sends the
`changeset` POST, reads its answer as `added`, `removed`, `updated` and
`conflicting`, goes on with an empty one when the POST fails off a terminal,
and only then writes with the records PUT: the POST looks like a dry run.
Inferred from Wrangler's code; Cloudflare documents no such route.

One GitHub command is one request: a `git push` is one `receive-pack`, a
`gh pr merge` one mutation. So it asks once, and "from now on" ends the
asking. One `wrangler deploy` is about a dozen requests over three actions,
and nothing on the approval page ends the asking.

## 2. The matrix

`pages.ts` is `gate/apps/web/src/server/<gate>/pages.ts`; `actions.ts` is
`gate/packages/core/src/<gate>/actions.ts`.

| Row | GitHub | AWS | Google Cloud | Cloudflare | Railway | Gap |
|---|---|---|---|---|---|---|
| Configuration reads | `read` allow | `read` allow | `read` allow | `read` allow (C349) | `read` allow (`railway.md` §8.5) | none |
| Stored data reads | a repo's files are `read`, allow | `object.read`, `secret.read`, `parameter.read`, `ssm.data_read` ask (`aws-gate.md` "Data reads") | `object.read`, `vertex.data_read` ask (`google-cloud.md` §4.3) | `data.read`, `d1.query`, `analytics.query`, `secret.read` ask (C349, `cloudflare.md` §5) | `data.read`, `secret.read` ask (`railway.md` §8.5) | deliberate: a repo's files are the agent's work; a bucket, store or database holds production data. Challenged for D1: Q2 |
| Hold | 90 s | 0: answers at once (`aws-gate.md` Summary, item 5) | 90 s | 50 s, `cf` gives up at 60 s (C352) | 50 s (`railway.md` §7.3) | deliberate, client timeouts |
| Just once | yes | yes | yes | yes | yes | none |
| Until 18:40 (a grant, picked on the approval page) | yes (C192, C227) | yes | yes | yes; the deploy's, Worker settings', Worker route's, tail's and D1 export's picked at the cap (C351, C379, C519) | yes; `railway up`'s picked, `exact` for 15 min (C407) | built: G1 |
| From now on (Stop asking) | yes (C192) | this resource or named target, the account (C518) | this resource (not ephemeral Vertex caches), the project (C518) | this resource or zone (and DNS record type), the account (C518) | this service, environment or project (C407) | built: G2 |
| Always allow a bot command | yes (D277) | — | — | — | — | GitHub semantics only |
| Deny with a note, deny for 1 h, the link that blocks the machine | yes | yes | yes | yes (`GateApprovalView.tsx`) | yes | none |
| A version cannot allow a request denied for 1 h (C273) | yes | yes | yes | yes | yes | built: G3 |
| Settling (C191) | yes | yes | yes | yes | yes | built: G3 |
| A version ends a yes it makes pointless (C246) | yes | yes | yes | yes | yes | built: G3 |
| "Not covered by" line | yes | — | — | — | — | semantics differ: only GitHub's grants have exclusions |
| Grant widths | `exact`, `anyCommit`, `anyPr`, `wholeRepo`, with exclusions (C190) | `exact`, `keyPrefix` (C68) | `exact` | `exact`, `anyOperation` (C351), `recordPrefix` and `anyInZone` (C-cloudflare-zone-widths, C-cloudflare-zone-settings-width), `anyResource` (C-cloudflare-target-widening), the model widths, `teardown` (C-tracked-create-teardown) | `exact`, `anyOperation` on one service or resource (C407), `teardown` (C-tracked-create-teardown) | semantics differ: fine |
| Grant caps | 24 h and 5× uses for ten daily actions, else 1 h (C190) | 15 min to 8 h (`aws-gate.md` §6) | 1 h to 8 h (`google-cloud.md` §4.3) | 15 min to 8 h (`cloudflare.md` §8.5) | 15 min to 1 h (`railway.md` §8.5) | set before the cloud gates had options: Q3 |
| One command, one tap | yes | one CLI call is one request | one call is one request | a deploy asks per action: upload, settings, routes, 2 to 4 taps (`cloudflare-deploys.md` §3, C519) | a command asks per action: `up` with no service and `variable delete` ask twice (C407) | deliberate, challenged: `cloudflare-deploys.md` |
| Policy page | editor: Actions, Owners, Labels, Chatops, Grant caps (`PolicyView.tsx`) | JSON, with the account check (`AwsPolicyPanel.tsx`, C85) | JSON (`JsonPolicyPanel.tsx`) | JSON (C353) | JSON | deliberate (C353); G2 lowers the need |
| Agent proposals | `scro policy show`, `actions`, `propose` | `--gate aws`, and `gate` on the MCP tools; `MapCredential` proposes an unmapped credential's first account (C-aws-initial-map-proposal) | `--gate gcp` | `--gate cloudflare` | `--gate railway` | built: G4 |
| `scro can` | yes (`agent/can.ts`) | no | no | no | no | **not deliberate**: G4 |
| Store choice | no | no | no | yes (C365, C369 to C372) | no (C408) | deliberate: each gate gets it once its design names the scope (C365) |
| Onboarding page | `/onboarding`: owners and the credential map | none; the credential map is on the policy page (C85) | none | `/onboarding/cloudflare/<credential>`, the store choice (C369) | none | deliberate |
| "First time" and "changed since" lines | yes | no | no | no (`pages.ts`: "none yet") | no | not deliberate, low value: later |
| Skill | GitHub sections | "Work on AWS" | "Work on Google Cloud" | "Work on Cloudflare" | "Work on Railway" | follows each build |

## 3. Gaps and recommendations

- **G1. The cloud gates lost their grants.** C287 made the vault page offer
  only the grant picked on the approval page, and the approval pages of
  AWS, Google Cloud and Cloudflare offer no pick (`options: () => null` in
  each `pages.ts`). So those grants are unreachable, but Cloudflare's
  preselected ones, while the approval page still says "On the vault page
  you approve once, or allow later d1.query requests for up to 1 hour"
  (`ApprovalDecision.tsx`). A regression of C287, which weighed GitHub
  alone. **Built** (C386): "until 18:40" from each gate's grant
  offer, and the stale line is gone.
- **G2. No "from now on" on the cloud gates.** Deferred, not refused:
  `approval-options.md` §7 and Q11 ("Build GitHub first, the AWS gate's
  options after? Yes."). **Built** (C386) from each gate's rule
  scope, narrowest first: this resource, then the whole account (AWS,
  Cloudflare) or project (Google Cloud). A high-impact action goes through
  the approval page's review first, as on GitHub.
- **G3. Nothing settles on the cloud gates,** and a version neither ends
  their yeses nor respects their hour-long denies (`letsThrough`,
  `policyEnds` stubbed in each `pages.ts`). **Built** (C386): a
  grant or a version that lets the waiting requests through settles them.
- **G4. The agent's CLI is GitHub's.** `scro can`, `scro policy`, `scro
  actions` and `scro propose` take no gate, though the agent API does.
  **Built** for proposals: `scro policy show`, `actions` and `propose` take
  `--gate`, the MCP tools `gate`, and `GET /v1/agent/actions` lists any
  gate's actions and edit kinds (C-agent-gate-option).
  `scro can` still takes GitHub's only.
- **Cloudflare classifier: the `changeset` POST.** If a dry run, it is a
  `read` and one tap of each deploy with a custom domain goes. **Verify** on
  a throwaway account, then reclassify (`cloudflare-deploys.md` §4.1).
- **Later, deliberate:** a policy editor for the cloud gates, the store
  choice for AWS and Google Cloud, "First time" lines.

## 4. Owner questions

Q1 to Q3 moved to `cloudflare-deploys.md` §6: what one `wrangler deploy`
sends, and one approval per deploy, change the answers to all three.
