# One deploy, one approval (Cloudflare)

What one `wrangler deploy` sends to Cloudflare, what scro asks for each
request, and a proposal to ask once per deploy, as one GitHub command asks
once (`gate-parity.md` §1, "One command, one tap").

Status: inventory and proposal, 2026-12-06. Section 6 waits for the
owner's answers; nothing in sections 4 and 5 is built.

## 1. Sources

- **Recorded runs.** Wrangler 4.169.0, the version
  `gate/e2e/cloudflare-clients` pins, ran `wrangler deploy` for one Worker
  per configuration of section 2, each once as a new Worker and once as an
  existing one. It ran against a recording fake of the Cloudflare API
  (`CLOUDFLARE_API_BASE_URL`), which answered each route with a plausible
  success. Each recorded request then went through scro's classifier
  (`classifyCloudflareCall`), with the default policy's mode and the action
  table's grant cap (`cloudflare.md` §8.5).
- **Wrangler's source,** as Wrangler 4.169.0 bundles it
  (`wrangler-dist/cli.js`). Its `#region` comments name the files of
  `workers-sdk`, which this doc names under `deploy-helpers/src/` and
  `containers-shared/`. Rows marked "source" were read there and not
  recorded.
- **Real runs:** the dogfood on a throwaway account (`cloudflare.md` §10)
  and the owner's deploy of 2026-11-30 (`gate-parity.md` §1). Both match
  the recorded runs for the same configuration.

Paths are under `/client/v4`. `…` is `/accounts/{account_id}` and `{w}` is
`…/workers/scripts/{name}`.

## 2. What one deploy sends

| Configuration | Requests (reads left out) | scro today |
|---|---|---|
| Every deploy, reads | `GET …/workers/services/{name}` (a hand row), `…/workers/subdomain`, `{w}/deployments`, `{w}/settings`, `…/workers/workers/{name}`; with bindings, `{w}/secrets` | `read`, allow |
| Every deploy, the upload: a new Worker, or one with Durable Object migrations or exports, or containers | `PUT {w}?excludeScript=true&bindings_inherit=strict` (`deploy/deploy.ts`) | `worker.deploy`, asks; the approval preselects `anyOperation` on `worker/{name}` (§8.7) |
| Every deploy, the upload: any other existing Worker | `POST {w}/versions`, `POST {w}/deployments`, then `PATCH {w}/script-settings` with tail consumers, Logpush, observability and tags, sent every time (`deploy/helpers/versions-api.ts`) | `worker.deploy` asks, and its grant takes the deployment; `worker.settings_write` asks and preselects `anyOperation` on `worker/{name}` (C519) |
| Every deploy, workers.dev | `POST {w}/subdomain` with `enabled` and `previews_enabled`, sent every time, `workers_dev: false` included (`triggers/deploy.ts`, `subdomainDeploy`) | `worker.settings_write`, asks (passes under an existing settings grant) |
| Static assets | `POST {w}/assets-upload-session`; `POST …/workers/assets/upload` with the session's JWT | `assets.upload` allows; the uploads are pass routes (§7.3) |
| Bindings: KV, D1, R2, services, variables, Durable Objects, Workflows, secrets from `--secrets-file` | in the upload's metadata, no request of their own | the upload's findings name each store binding (§8.6) |
| A binding with no id | `POST …/storage/kv/namespaces`, `…/d1/database`, `…/r2/buckets`, one per store (`deploy/helpers/provision-bindings.ts`) | `kv.write`, `d1.write`, `r2.bucket_write`, each asks |
| Routes | `PUT {w}/routes` (`triggers/publish-routes.ts`); when it fails, `POST /zones/{zone_id}/workers/routes` per route (source); on an existing Worker with `workers_dev: false`, `GET /zones?name=` and `/zones/{zone_id}/workers/routes` first, to refuse a route another Worker holds | `worker.route_write`, asks and preselects `anyOperation` on `worker/{name}` (C519; a zone route with a `script` also preselects `anyOperation` once its zone is looked up) |
| Custom domains | `POST {w}/domains/changeset?replace_state=true`, then `PUT {w}/domains/records` (`triggers/publish-routes.ts`) | `worker.route_write`, asks once: the changeset's preselected `anyOperation` grant on `worker/{name}` takes `records` (C519) |
| Cron triggers | `PUT {w}/schedules` | `worker.settings_write`, asks (passes under an existing settings grant) |
| Queue producers and consumers | `GET …/queues?name={queue}&page=1`, three times (`triggers/queue-consumers.ts`); a new consumer `POST …/queues/{queue_id}/consumers`, a changed one `PUT …/consumers/{consumer_id}` (source) | the lookup was refused, so the deploy failed, until C469; now `read`. The consumer is `queue.write`, asks |
| Workflows the Worker defines | `GET …/workflows/{name}`, `PUT …/workflows/{name}` | `worker.deploy` on `worker/{name}`: the deploy's grant takes it |
| Event triggers (`triggers.events`, source) | `PUT …/triggers/{name}` | `worker.deploy` on `worker/{name}`: the grant takes it |
| Containers, an image built from a Dockerfile | `GET …/containers/me`; `POST …/containers/registries/registry.cloudflare.com/credentials`, a 15-minute push and pull credential (`containers-shared`, `dockerLoginImageRegistry`); then `docker login` and `docker push` to `registry.cloudflare.com` itself, not the API | the account read `read`; the credentials `worker.deploy` on `registry/registry.cloudflare.com`: asks, since the Worker's grant does not reach it |
| Containers, the application | `GET …/containers/applications`; a new one `POST …/containers/applications`; an existing one `PATCH …/applications/{id}`, then `POST …/applications/{id}/rollouts` | `worker.deploy`: the create names no resource and asks; the change asks on `container/{id}`, and its grant takes the rollout |
| Email routing addresses (`addresses`, source) | `POST …/email/routing/rules/plan`, a dry run whose token group is "Email Routing Account Rules Read"; then per change `POST`, `PUT` or `DELETE /zones/{zone_id}/email/routing/rules…` (`triggers/email-routing.ts`) | `email.routing_write`, the plan included, asks |
| Images URL transformations (source) | `PUT …/settings/transformations/workers/{name}` (`deploy/helpers/images-url-transformations.ts`) | `write.other`, asks |
| A migration that deletes Durable Object classes | the upload | `store.destroy`, locked |

## 3. Taps today

Each approval below is one passkey tap, approved with what the page
preselects. A tap's grant takes later requests of its own action on the
same resource only.

| Deploy | New Worker | Existing Worker |
|---|---|---|
| A Worker alone, on workers.dev | 2: upload, workers.dev | 2: version, script settings (grant takes workers.dev) |
| The owner's: a D1 binding, a cron, a custom domain, workers.dev | 3: upload, workers.dev (grant takes schedules), changeset (grant takes records) | 3: version, script settings (grant takes workers.dev and schedules), changeset (grant takes records) |
| A route | 3 | 3 |
| A Queue consumer | 3, after the fix | 3, after the fix |
| A container built from a Dockerfile | 4: upload, registry credentials, application, workers.dev | 4: upload, registry credentials, application change, workers.dev |
| Each binding scro must create | one more | one more |

The owner's deploy originally took seven: the five of the PUT path (before
`worker.settings_write` and `worker.route_write` preselected `anyOperation`
in C519), and the two D1 queries of `d1 migrations list` before it. It
changed no route and no custom domain, yet those asked twice.

Since C519, `worker.settings_write` and `worker.route_write` preselect
`anyOperation` on `worker/{name}` (15 min, 5 uses), matching `worker.deploy`
(15 min, 20 uses) and `worker.tail`'s `anyOperation` preselection
(C-cloudflare-worker-deploy-uses), so each action asks once per deploy and
across reruns within the grant window (three taps for the owner's deploy,
beside D1 queries). Combining the actions into one approval per deploy waits on
section 6.

**Why it asks per step.** Each request is its own action, and Wrangler
restates the Worker's whole wanted state on every deploy: workers.dev,
Preview URLs, the schedules, the routes, the custom domains and the script
settings, changed or not.

## 4. Proposal: "Deploy team-site"

Two parts, so that a deploy that changes only code asks once, and a
deploy that changes more asks once for the code and once for each change
that reaches past the Worker.

### 4.1 No change, no ask

A write that restates the Worker's live state changes nothing, so the gate
answers it as a read. It looks the state up with the vaulted token, as
Wrangler's own `deploy --show-diff` does (`fetchRemoteTriggers`,
`triggers/deploy.ts`):

| Write | Compared with |
|---|---|
| `POST {w}/subdomain` | the `subdomain` of `GET …/workers/workers/{name}` |
| `PUT {w}/schedules` | `GET {w}/schedules` |
| `PATCH {w}/script-settings` | `GET {w}/script-settings` |
| `PUT {w}/routes` | `GET …/workers/services/{name}/environments/production/routes` |
| `PUT {w}/domains/records` | `GET …/workers/domains/records?service={name}` |
| A queue consumer's `PUT` | the consumer in `GET …/queues/{queue_id}` |

- Dry runs change nothing by design: the custom domain `changeset`, once
  verified on a throwaway account (`gate-parity.md` §3), and the email
  routing `plan`, which Cloudflare's own token groups list as a read.
- A lookup that fails asks, as today (fail closed). Between the lookup and
  the write, someone else's change could be undone without asking: the
  window every lookup-based answer has (`cloudflare.md` §8.4).
- With this alone, a deploy that changes only the code asks once, beside
  its D1 queries.

### 4.2 The deploy's steps under one approval

The steps a deploy sends for one Worker become `worker.deploy` on
`worker/{name}`, so the approval of the upload, and its grant, take them
all:

- the version and its deployment, as today;
- the script settings (observability, the Logpush flag, tail consumers,
  tags), which the upload's metadata already carries on the PUT path, so
  they give no power the upload does not;
- the cron schedules, which run the deployed code on a timer;
- turning workers.dev or Preview URLs **off**;
- the Workflows and event triggers it defines, as today;
- its container application and rollout, keyed to the Worker by the
  application's Durable Object namespace (a lookup), and the 15-minute
  registry credentials the deploy's image push needs. A pull credential
  also reads the account's other images: the approval says so behind the
  fold.

The approval reads **Deploy team-site**, with what changes against the live
Worker: its code, the bindings it gains or loses, and each store and
secret those reach. Behind a fold, each step and its request. A grant's
uses count uploads, not steps, so "5 uses" stays five deploys.

Still asked on their own, each one a change that reaches past the Worker:

- a route or custom domain that changes: it can take a hostname in any
  zone of the account (`cloudflare.md` §8.5, finding on patterns);
- turning workers.dev or Preview URLs **on**: the Worker then answers at a
  public URL, outside any Access app that guards its domains;
- a store scro must create, a queue consumer that changes, email routing
  rules, Images transformations;
- a migration that deletes Durable Object classes stays locked.

"From now on" on the deploy's approval stops asking for every step above,
for that Worker. The person who wants a step to ask on its own still sees
it in the fold and in the audit log; a rule per step is left until someone
asks for one.

### 4.3 What the owner's deploy becomes

`wrangler d1 migrations list --remote`, then `wrangler deploy` of `team-site`
with its D1 binding, cron, custom domain and workers.dev:

| | Only the code changed | The code and the cron changed |
|---|---|---|
| Today (since C519; 7 before) | 5: two D1 queries, upload, settings, routes | 5 |
| 4.1 alone | 3: two D1 queries, the upload | 4: and the schedules |
| 4.1 and 4.2 | 3 | 3: "Deploy team-site" takes the schedules |
| 4.1, 4.2 and Q2 a | 1: the first D1 query's approval offers "Everything for Worker team-site" | 1 |

4.1 needs the `changeset` verified as a dry run; until then, a deploy with
a custom domain asks once more.

## 5. A Cloudflare approval and policy UI

Options, each built from what the vaulted token can read:

- **A. The deploy card** (section 4.2): one card per deploy, with what
  changes against the live Worker. It replaces a row per request on the
  approval page and the Now page.
- **B. Workers on the policy page.** The account's Workers
  (`GET …/workers/scripts`), each with three settings: deploys, routes and
  domains, and the data in its stores, each `ask` or `allow`. Each change
  is a policy version the person signs, as the JSON panel's are (C353).
  The JSON stays for the rules a row cannot say.
- **C. Workers at onboarding.** The Cloudflare onboarding page (C369)
  asks which Workers agents may deploy without asking, and signs the
  first policy version with those rules.
- **D. Grouped by Worker.** The Now page groups the grants, approvals and
  rules of each Worker, so "what may agents do to `team-site`" is one place.

A comes with section 4. B is the next step: it answers "which Workers do
I have, and what may agents do to each" without JSON.

## 6. Owner questions

Replace Q1 to Q3 of `gate-parity.md` §4.

- **Q1. Package a deploy?** a) Sections 4.1 and 4.2: unchanged writes
  pass, the steps go under "Deploy team-site", route and domain changes and
  public URLs turned on still ask. b) As a, with routes and custom
  domains in the package too. c) Only 4.1.
- **Q2. A deploy script's D1 queries.** A deployed Worker's code can
  already read and write the stores it is bound to, so a grant for the
  Worker could cover them too. a) The Worker's approvals offer
  "Everything for Worker team-site, until 18:40": its deploy, its steps, and
  the data in its bound D1 databases, KV namespaces and R2 buckets; the
  first D1 approval offers it beside "D1 queries on this database"; other
  databases keep asking. b) Keep D1 apart: once per database, and "from
  now on" ends it. c) Allow `d1.query` by default, `DROP TABLE` too.
- **Q3. How long may "until" run?** a) A Worker's grant up to 1 h and 5
  deploys (15 min today); the data actions of the cloud gates up to 24 h
  with 5 times the uses, as GitHub's daily actions (C190). b) The Worker's
  grant stays at 15 min; data up to 24 h. c) Today's caps.
- **Q4. Which Cloudflare screen after the deploy card?** Section 5: B, C,
  D, or none yet.
