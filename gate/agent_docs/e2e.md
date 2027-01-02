# End-to-end run

This file covers Vitest cross-process suites with a software authenticator. For
single-process gate UI layout, axe and CSP checks (with a stubbed vault page and
fetch listener), read `agent_docs/browser.md`. For fast Vitest-free autonomous
rehearsal with headless Chromium, a CDP virtual passkey and both origins, read
`agent_docs/rehearse.md`.

`bun run e2e` runs the real `gh`, `git` and `scro` CLI on this machine
through the proxy process's test build and the built gate web server to a fake
GitHub. Nothing reaches the real GitHub. Terms are in `../GLOSSARY.md`.

The run is not part of `bun run check`: it needs the proxy process source and
its test build (`proxy/agent_docs/local-e2e.md`). CI runs it in
`.github/workflows/seam-e2e.yml`, only on a pull request or a push to `main`
that changes the seam between the two processes.

## Run it

```sh
bun run e2e
```

- `SCRO_PROXY_DIR` names the proxy process source; it defaults to `../proxy`.
  It needs `cmd/scro-proxy-testkit` and credential groups (proxy D106): the
  gate refuses the authorize calls of an older proxy process.
- The machine needs Go in `PATH` or `~/.local/go/bin`, `gh`, `git`, `curl`,
  `openssl`, and `uv` for the fake AWS and the fake Google, on Linux x86_64
  or arm64, with Node 22.23, 24.22 or 26.12 or later for `cf`, and `strace`
  for the railway and fly files. `gcloud` is optional: without it on `PATH` the gcp
  file skips its gcloud case.
- Each run builds the proxy process's test binaries (Go's cache reuses unchanged
  ones), the web app and the CLI, then starts every process on loopback ports
  in a fresh scratch directory under the system temp directory.
- A run takes five to six minutes, scenario 22 about three more, `gcp.test.ts` about two more,
  `cloudflare.test.ts` about one and a half, `railway.test.ts` about one
  and a half, `fly.test.ts` about two and a half and `slack.test.ts` about
  two. Each test file has a stack.
  Scenario 22 starts a second stack in parallel. Scenario 5 and the gcp file's c2 wait out the 90 s
  hold, the checks of a full hold against the proxy process's authorize call
  timeout, `SCRO_PROXY_GATE_TIMEOUT`. Scenarios 12, 17, 18 and 22 end some
  holds by killing `gh` after 5 s, and 19 by killing `git`.
  These scenarios need a proxy process with proxy D120, which
  aborts the authorize call when the agent's connection closes.
- A failed scenario prints the scratch directory and the last log lines of
  the gate process and the proxy process, and the run keeps the directory. `E2E_KEEP=1` keeps
  it after a passing run too.
- `E2E_VERBOSE=1 bun run e2e --silent=false` prints every agent command with
  its exit code and output.
- `bun run e2e -t "7\."` runs one scenario. The stack still starts in full.
- `bun run e2e two-owners` runs only `e2e/src/two-owners.test.ts`,
  `bun run e2e scenarios` only `e2e/src/scenarios.test.ts`,
  `bun run e2e canary` only `e2e/src/canary.test.ts`,
  `bun run e2e passkey-offer` only `e2e/src/passkey-offer.test.ts`,
  `bun run e2e intake` only `e2e/src/intake.test.ts`,
  `bun run e2e aws` only `e2e/src/aws.test.ts`,
  `bun run e2e gcp` only `e2e/src/gcp.test.ts`,
  `bun run e2e cloudflare` only `e2e/src/cloudflare.test.ts`,
  `bun run e2e railway` only `e2e/src/railway.test.ts`,
  `bun run e2e fly` only `e2e/src/fly.test.ts`,
  `bun run e2e slack` only `e2e/src/slack.test.ts`, and
  `bun run e2e ssh.test` only `e2e/src/ssh.test.ts`.

## What starts

Once per run, before the first test file, `e2e/src/build.ts` builds the
`scro` CLI (`bun run --filter @scro/cli build`), and `deploy/run-local.sh build`
builds the gate process and the proxy process's test build with
`scro-proxy-testkit`.

Then `e2e/src/stack.ts`, `Stack.start`, in each test file, in this order:

1. The fake GitHub: HTTPS on `127.0.0.1` with its own CA
   (`e2e/src/fake-github/`).
2. `deploy/run-local.sh start` with `PROXY_BUILD=test` and `BUILT_BIN`, so it
   builds nothing: the gate process over a fresh
   SQLite file and the proxy process's test build, wired as in compose, with the three
   GitHub hosts mapped to the fake through `SCRO_PROXY_TEST_UPSTREAM`. The run
   stops both with `run-local.sh stop`, also when the test process exits early.
   `stop` waits up to 10 s after SIGTERM and kills what is left; the run fails
   when it had to. `run-local.sh restart` stops one of them the same way and
   starts it again on the same data and ports (`Stack.restartProxy`,
   `Stack.restartGate`).
3. `scro-proxy-testkit bootstrap`: the vault with a software passkey, a
   random `ghp_e2e…` token as the vaulted credential, and a machine token
   for agent `e2e-agent`.
4. The approver device (`e2e/src/approver.ts`): a `SoftwareAuthenticator`
   adopts the passkey the testkit registered, from its state file
   (`testkitApprover`). It signs in through the vault relay (C18), then signs
   policy version 1, `defaultPolicy(["e2e-owner"])`. `VaultPage` plays the
   vault page against the proxy process's vault listener: the relay, the
   request record check of intent v3's `sentUrl`, and the tap. An approval's
   model is validated and its grant built by the page's own module,
   `proxy/internal/admin/assets/render-model.js`.

The agent (`e2e/src/agent.ts`) gets an environment built from scratch:
`HTTPS_PROXY`, `SSL_CERT_FILE`, `GIT_SSL_CAINFO`, `GIT_PROXY_SSL_CAINFO`, a
placeholder `GH_TOKEN`, and a `HOME` in the scratch directory. Nothing from
your shell reaches it: no real token, no `~/.config/gh`, no git credential
helper.

## Native pairing fixture

From `gate/`, run the targeted portable checks together:

```sh
bun run e2e src/native-vault-fixture.test.ts src/scenarios.test.ts \
  -t 'drives the real approval reads|4[.] a pinned merge holds'
```

For a client harness, set `SCRO_NATIVE_FIXTURE_MANIFEST` to a new file in a
private temporary directory and run:

```sh
SCRO_NATIVE_FIXTURE_MANIFEST="$fixture_dir/manifest.json" \
  bun run e2e src/native-vault-fixture.test.ts -t 'serves an isolated native pairing fixture'
```

Use `gateOrigin` and `vaultOrigin` for origin and RP checks. The test transport
routes their paths to `gateURL` and `vaultURL` on loopback. Send JSON `POST`
requests to `controlURL` with `Authorization: Bearer <controlToken>`. The
manifest and synthetic session cookies are for the local harness.

| `op` | Effect and parameters |
| --- | --- |
| `waiting` | Opens two synthetic Waiting items and returns their `ids` |
| `deny-waiting` | Denies the synthetic Waiting item named by `id` through the Gate |
| `session` | Returns the test client's `gate` and `vault` cookie headers |
| `rotate-session` | Signs in again and returns the new `gate` session |
| `arm` | Sets a one-shot fault for `side`, `method` and exact `path`. `mode` is `hold`, `drop`, `redirect` or `stale`. For a Vault `POST` with `hold` or `drop`, `/v1/passkey-offers/{id}/possession` also matches the next possession request before the harness knows its offer ID |
| `release` | Delivers a held successful response, with its original cookies |
| `events` | Returns route names and statuses for the forwarded requests and faults |
| `add-admin` | Adds a second passkey that unlocks so the next add waits |
| `add-offer` | Accepts the possessed offer, returning the pending change when it waits |
| `finish-change` | Finishes the change named by `id` using its original signer |
| `advance` | Moves the proxy clock forward by `seconds` |
| `restart` | Starts the proxy locked on the same state |
| `unlock` | Verifies the proxy state using the fixture passkey |
| `stop` | Tears down the bridge, proxy, gate and fake upstream |

`hold` and `drop` act after the upstream operation succeeds. Poll `events`
before releasing a held reply. Hold `POST /api/signin/finish` on `gate` or
`POST /v1/actions` on `vault` to preserve the upstream response and its
individual cookie fields. Complete the app's Gate sign-in through the bridge
to test a change of app owner. `rotate-session` signs in the fixture's own
browser. Redirects go to the bridge's inert sink.
Arm `stale` at approval begin or in a separate run after the real begin has
returned a request ID. The bridge only substitutes the Vault cookie for the
matching request. Start a new fixture to reset the clock and Waiting items.

## Scenarios

`e2e/src/scenarios.test.ts`. The scenarios run in order on a shared stack.

| # | Agent runs | Expected |
|---|---|---|
| 1 | `gh api repos/{o}/{r}` | allowed; upstream gets the vaulted token, never the placeholder |
| 2 | `gh pr comment` | allowed; one `addComment` upstream |
| 3 | `gh pr merge` without `--match-head-commit` | denied with the gate's message; no `mergePullRequest` upstream |
| 4 | `gh pr merge --match-head-commit` | held, with sensitive paths `none` and CI `success` at the pinned head, not marked; the approver approves while `gh` waits; one merge upstream |
| 5 | the same, approved after the hold | `gh` gets the deny with the approval URL; the retry passes once; the next retry asks again and the approver denies it |
| 6 | `gh api -X POST repos/{o}/{r}/keys`, `gh repo delete` | both denied; no write upstream, only the read of the repo that gh 2.104 and later make before a delete. The proxy process's GitHub preset refuses deploy keys before the gate is asked; the gate denies the locked `repo.delete` |
| 7 | `git clone`, `git push` | a commit GitHub lacks, pushed to the default branch, is denied; pushed to a feature branch it lands; the default-branch push then asks with the compare facts (CI `pending`, the pushed commit's), is approved, and lands |
| 8 | `gh api` through a plain tunnel to the fake GitHub, around the proxy process | GitHub gets the placeholder and answers 401, so `gh` fails: the agent side holds no credential; the vaulted token is nowhere in the agent's environment or home |
| 9 | `scro whoami` | the machine name the proxy process signs, policy version 1 |
| 10 | `scro approvals --pending` | lists the approval a held `gh pr merge` opened |
| 11 | `gh pr merge --auto --match-head-commit`, then `git push` to the PR's head branch | the auto-merge asks, says the branch will be frozen, is approved, and reaches upstream once; the push is denied with the freeze message and never reaches upstream (D176) |
| 12 | `gh release upload`, `gh api -X PATCH …/releases/11 -F draft=false` | uploads to the draft are allowed; the publish asks with the tag, commit and asset facts; `timeout` kills gh, and it is approved after the hold ends; the agent uploads another asset; the retry is denied 409 by the re-check and nothing is published |
| 13 | `git tag -a`, `git push origin refs/tags/v0.1.0` | asks with the commit the annotated tag points to, compared with `main`; approved while git waits, the tag lands |
| 14 | `gh api -i repos/{o}/{r}/issues/1`, which echoes the request headers | the agent's output carries `[scro:redacted]`, never the vaulted token: the proxy process's response scrub (proxy D84) |
| 15 | `gh pr merge --match-head-commit` on a PR whose head fails CI | held, with CI `failure` at the head, marked for attention; the approver denies it; no merge upstream |
| 16 | `gh api -X POST …/actions/workflows/deploy.yml/dispatches -f ref=main -f inputs[dry_run]=true` | held, the intent shows the workflow file and each input; approved, one dispatch upstream with those inputs; the same with `dry_run=false` asks again, is denied, and sends nothing |
| 17 | `timeout 5 gh pr comment` mentioning `@claude` | held, the intent shows the comment as the text the bot reads; `timeout` kills gh, the proxy process aborts the call (proxy D120) and the approval stops waiting; approved then, it is `approved`, not used, and nothing reached upstream; the retry posts the comment once |
| 18 | policy version 2 with an `ask` rule for dispatches on `e2e-staging`; `git push` to it, `timeout 5 gh api -X POST …/dispatches -f ref=e2e-staging`, then another push to it and the retry | the approval shows the ref's head and offers no grant; approved after `timeout` killed gh, the retry after the second push is denied 409 naming both commits, the approval expires, and nothing is dispatched (spar-10 §1a) |
| 19 | `timeout 5 git push --quiet` to the default branch, then `git push --progress` | the push asks; `timeout` kills git and it is approved after the hold ends; the retry from the other shell, whose body leaves `quiet` out, rides the approval: it lands once and the approval is `consumed` (C199) |
| 20 | `git push` to a new `release/e2e`, then a second and a third commit to it, each pushed to a feature branch first | the first push asks with no grant offered, since GitHub has no branch to compare it with (C-grants-cover-their-request), and is approved once; the second asks with only `exact` offered (no whole-repo grant on `release/*`, C-github-grant-scoping) and is approved with `exact`, whose scope names `branch`, `forced: false`, and `sensitive: false`; the third goes out under the grant, unasked |
| 22 | `gh pr merge --match-head-commit` until its first hold runs out, then `scro wait apr_X --timeout 5m` through one proxy restart, two proxy restarts, and a gate restart. The resends that leave an approval pending on the shared stack use `timeout 5`. | `gh` names the initial approval. After a proxy restart the vault state gives `locked` by `start`, a new request gets "vault locked: scro restarted" and nothing reaches upstream, and `scro wait` keeps waiting. After unlock, the restart check ends the approval within one poll, the approval page and History say scro restarted before the person decided, and `scro wait` exits 4. The resend opens a fresh approval that `scro approvals --pending` lists. The person approves it, `scro wait` exits 0, and the next resend merges once with the vaulted credential. Another resend asks again. After a gate restart the approval stays approvable and `scro wait` exits 0 once approved (C442, C443). |
| 23 | `gh pr merge --match-head-commit`, then a vault lock and an unlock while the gate holds it, an approval, and the same command again | the lock ends the first command at once with "vault locked: the person locked the vault" and leaves the approval pending; after one tap the second command merges |

On the second stack, scenario 22 interrupts the first merge, restarts the
proxy process, and unlocks the vault. Once the old approval expires by
restart, the next merge waits out the full hold. `gh` prints the fresh
approval ID, and `scro approvals --pending` lists the same ID. The person
approves that ID, `scro wait` exits 0, and the next resend consumes the
approval and merges once with the vaulted credential.

Scenario 8's tunnel (`fake-github/tunnel.ts`) connects only to the fake
GitHub and refuses every other host, so going around the proxy process never
reaches the real GitHub. Its requests are the only ones upstream may see
without the vaulted token.

What the agent sees of a deny depends on the client. `gh api` and REST
commands print `HTTP 403: <message>`. The gate answers a denied GraphQL call
or push with status 200 (D187): `gh` prints `GraphQL: scro: …` and git
prints `! [remote rejected] <ref> (scro: …)`.

## Two owners

`e2e/src/two-owners.test.ts`. Its own stack, on the same proxy process source:
`Stack.start` with `credentialOwners` bootstraps one token per owner in the
credential group `github` (`proxy/agent_docs/local-e2e.md`, "Several
owners in one credential group") and signs policy version 1 listing both
owners, mapping each credential to its owner, with the first as the read
credential: `gh` asks for the viewer and runs introspection queries, reads that
name no owner. The fake GitHub records which token each request carried
(`token`).

| # | Agent runs | Expected |
|---|---|---|
| 1 | `gh api repos/{o}/{r}` for each owner | each goes out with its owner's token |
| 2 | `gh api` on an owner no token covers | a write is denied naming the owner and saying the action is not available through scro there, nothing upstream; a read goes out with the read credential |
| 3 | `gh pr comment` | the GraphQL query and mutation, and the gate's lookups, carry the owner's token |
| 4 | `gh pr merge --match-head-commit` | the approval's intent names the credential, and the page flags an approver on the agent's address (both on loopback); approved, the merge goes out with it |
| 5 | `gh pr merge` unpinned | `gh` prints `GraphQL: scro: denied …` |
| 6 | `git push` of a commit GitHub lacks to `main` | git prints `! [remote rejected] HEAD -> main (scro: denied git.push …)` |
| 7 | `scro whoami` | passes the proxy process's agent signature, which signs the agent addr |

## Canary runner

`e2e/src/canary.test.ts`. Its own stack. It runs the canary runner
(`agent_docs/canary.md`) on a few plan items and a few made for the fake, and
checks each status the runner records: a read and two denies agree, one by
the proxy process's preset with no decision record; a `curl` item reaches the
gate through the proxy process; a merge is approved by the scripted approver but
disagrees, since the fake's mutations change nothing; a bot mention the
approver denies agrees; a skipped item is not run; an unknown variable is
blocked. The dated record holds the counts and never the machine token.

## Passkey offer

`e2e/src/passkey-offer.test.ts`. Its own stack, with
`SCRO_PROXY_PASSKEY_OFFERS=on` (`Stack.start` with `passkeyOffers`), as the
canary box gets its runner's passkey (`proxy/docs/design/ui-merge.md` §8):

| # | Step | Expected |
|---|---|---|
| 1 | `scro-proxy-testkit offer`; the test plays the vault page: lists the offer, derives its code, taps a `passkey.add` naming it with the testkit's passkey that unlocks | the code matches the testkit's; the testkit exits 0; the passkey is listed as approves only |
| 2 | `gh pr merge --match-head-commit`, approved with the offered passkey from its state file | the merge goes out once |
| 3 | the offered passkey tries to sign policy version 2; the passkey that unlocks signs version 2, then version 3, whose base the test checks as the vault page does | the offered passkey gets `403 unlocks_required` (G3); `POST /v1/verify-assertion` answers `verified: true` with the passkey that unlocks and kind `unlocks`; version 3 is in force |

## Intake

`e2e/src/intake.test.ts`. Its own stack. `scro import`, the built CLI, runs
in a project directory under the agent's `HOME`, over fake keys in `.env`
(mode 600), `.env.local` (mode 400) and `~/.aws/credentials`
(`proxy/docs/intake.md`). The test plays the vault page with the testkit's
passkey and the page's own module, `proxy/internal/admin/assets/vault.js`,
which `e2e/tsconfig.json` admits with `allowJs`: the WebCrypto key pair, the
HPKE open, the plaintext checks and `putManyAction`. It reads the vault key
with softpasskey's PRF over the state file's PRF secret. The test picks the
entries to seal; the page's review is not played.

| # | Step | Expected |
|---|---|---|
| 1 | `scro import --source env --source aws`, its `HTTPS_PROXY` through a TCP relay to the proxy listener; the page seals the OpenAI, Hugging Face and Tavily keys and the `[default]` AWS pair as one credential | without `SSL_CERT_FILE` the CLI does not get past the proxy listener; each sealed value becomes its placeholder, every other byte and each file's mode stay; the CLI names each AWS key's `env_name` and prints the result's `setup` lines; `gate.log` has no `/v1/intake/` |
| 2 | the relay loses the answer to the CLI's first read after the seal; the test reads the result twice on the agent host, then cancels the intake | the CLI reads again on its next poll; both reads give the same mapping and setup lines; after the cancel a read gets `404` |
| 3 | five `scro import` runs with wrong codes | each prints the proxy process's `404`; the fifth closes the intake, and its own code then gets the same `404` |
| 4 | a second `scro import` while the first waits, then a cancel | the second gets `409 already_uploaded`; the first ends with "Nothing rewritten"; no file changed |
| 5 | a vault lock while the CLI waits, then an unlock | the CLI's first read after the lock gets `503 vault_locked` and ends the wait with "Nothing rewritten" (C28); a second run prints the locked vault's refusal; after the unlock the intake reads `404`; no file changed; the gate's vault state read gives `locked_by` `passkey` after the lock and `unlocked` after the unlock |
| 6 | `scro import` with no machine token; then with a minted token that the page revokes during the wait | the first prints the proxy listener's `407`; the second prints the `403` for a revoked token; no file changed |
| 7 | `scro import --source gh` over a fake token in gh's `hosts.yml`; the page sees only `GH_TOKEN` and cancels | one `404`, the gh steps and "Nothing rewritten"; `hosts.yml` unchanged |
| 8 | — | no intake code in a request path, a process log or the CLI's output; no fake key in a log or the CLI's output |

The relay holds what the CLI's tunnel sends during the seal, then sends it on
and drops the answer. It relies on the CLI keeping one tunnel for all its
calls. Expiry is not run: the intake's 10 minutes have no test-build override.
`proxy/internal/intake/box_test.go` covers it.

`e2e/src/vault-actions.ts` plays the vault page's own actions for this file
and the AWS one: signed changes, the vault lock and unlock, and the intake
from its open to its seal.

## Key onboarding

`e2e/src/keys.test.ts` (`docs/design/key-onboarding.md`). Its own stack:
`Stack.start` with `keyApis` also starts `e2e/src/fake-key-apis.ts`, one
HTTPS listener for `api.typesafe.ai` and `api.tailscale.com` that records
each request's `Authorization` and answers `200`. The agent's env file holds
only its proxy line, as a mint leaves it. The test plays the vault page's
store screen with the testkit's passkey and `vault.js`: it derives the
offer's code and checks it against the CLI's, then signs `credential.add`.

| # | Step | Expected |
|---|---|---|
| 1 | `scro add-key typesafe --label e2e --for e2e-agent --stdin`; the page stores the offer; `scro setup env`; `scro run -- curl https://api.typesafe.ai/v1/models` | the CLI prints the page's code and "Stored as …", and its env file now sets `TYPESAFE_API_KEY`, its proxy line first; `setup env` says it is up to date; curl gets `200`, and the fake saw the key as `Bearer` |
| 2 | `scro add-key tailscale … --drop-deny 'POST api.tailscale.com/api/v2/tailnet/*/keys'`; the page stores it without that deny rule; `scro run -- curl -X POST` to `/keys`, then to `/acl` | the offer carries the rule; the stored credential has the preset's deny rules less that one; `/keys` gets `200` with the key, `/acl` is refused and never reaches the fake |
| 3 | `scro request-key deepseek` waits; `scro add-key deepseek --label e2e --stdin`, no `--for`; the page stores it | the offer answers the request and proposes `e2e-agent`; request-key exits 0 and its env file sets `DEEPSEEK_API_KEY`; no request stays open |

## AWS

`e2e/src/aws.test.ts` (`docs/design/aws-gate.md` §10, 5c). Its own stack:
`Stack.start` with `aws` also starts the fake AWS of the proxy side,
`proxy/e2e/fake-aws` (its `README.md` is the interface), after `uv sync
--locked` of its environment, maps its hosts beside GitHub's in
`SCRO_PROXY_TEST_UPSTREAM`, and puts both fakes' CAs in one file for
`SCRO_PROXY_TEST_UPSTREAM_CA`. The fake checks each signature with botocore's
own signer and accepts only the key pairs in its fixtures, so a request it verified
was signed by the proxy process. Its `requests.jsonl` is what reached
upstream: `stack.fakeAws.calls(operation, mark)`.

Before the scenarios, the person seals that key pair from the agent's
`~/.aws/credentials` through `scro import` as credential `aws-main`, gate
`aws`; the vault page adds it to the machine token
(`token.set_credentials`) and signs AWS policy version 1, the defaults with
the credential mapped to the fake's account, which the policy page checks
with `GetCallerIdentity` through the fetch. The clients, the fake's
environment's `aws` (awscli 1.46.2) and `python` (boto3 1.43.123), run with
the agent's environment, the setup lines `scro import` printed, and the
`~/.aws/config` `scro setup aws` wrote.

| # | Agent runs | Expected |
|---|---|---|
| 1 | `aws iam list-roles`, `bedrock list-foundation-models`, `s3 ls` | allowed; one request each in the proxy log, one verified call upstream |
| 2 | `aws sts assume-role`, `iam create-access-key`, under `AWS_RETRY_MODE` legacy and standard | `AccessDenied`, locked; one attempt; upstream never reached |
| 3 | `aws bedrock create-model-customization-job --role-arn …`, four times | the ask refusal names `bedrock.job_create` and `iam.pass_role`; the second run, with its own `clientRequestToken`, joins and moves the approval's request id; the vault page checks the moved record and approves; the third run goes out once; the fourth asks again |
| 4 | `aws secretsmanager get-secret-value`, `ssm get-parameter --with-decryption` | ask, naming the secret or parameter, without its value; approved, the retry prints the value; the value is in no gate log or database file |
| 5 | `aws s3api put-bucket-policy` | asks; the approval holds the policy in force, looked up with a verified `GetBucketPolicy`; on `scro-e2e-missing` the failed lookup denies; no `PutBucketPolicy` upstream |
| 6 | an IAM operation added to the client's own models (`~/.aws/models`); a SigV2 URL from `aws s3 presign` and a SigV4 one from boto3, fetched with `curl` | the operation is denied as unclassified; both URLs get the proxy process's query authentication refusal (C81); nothing upstream |
| 7 | `aws s3api put-object`, approved with a `keyPrefix` grant; another put; `copy-object`; `delete-object` | the second put goes out under the grant; the copy asks as `object.read` and `object.put`, and approved, goes out with `x-amz-copy-source` under the proxy's signature; the delete still asks |
| 7b | `aws s3 cp` of a 9 MiB file, which the CLI sends in parts with no expected owner; the same to another key | asks once, with the bucket owner scro confirmed by `GetBucketAcl`; under the approved `exact` grant the upload, both parts and the completion go out; the other key asks |
| 8 | `aws bedrock-runtime converse` with a document's `s3Location`, then without, then by inference profile ARN | the first asks as `object.read`; the others are allowed and reach upstream once; the gate's `/v1/authorize` round trip for a captured `Converse` is timed 30 times, and ten boto3 `Converse` calls through the whole chain; the run prints both |
| 9 | `aws ssm send-command`, before and after AWS policy version 2 allows `ssm.run` for one document and instance | denied by default; allowed once under the rule; denied for another instance |
| 10 | `curl` to `/model/…/invoke-with-bidirectional-stream` | the proxy process's `403` deny rule; the fake would answer `501`, and nothing reached it |
| 11 | boto3 `get_caller_identity` while the vault is locked, then after the unlock | `503 ServiceUnavailable`, `scro: vault locked`; after the unlock it goes out |
| 12 | `aws s3api put-object` without `AWS_REQUEST_CHECKSUM_CALCULATION` | the proxy process refuses the `aws-chunked` body with its reason and the setup line to set |
| 13 | AWS policy version 3 allows `secret.read` of `scro-e2e-secret` in the mapped account; `aws secretsmanager get-secret-value`, then the vault page's Replace seals the same key pair again, then twice more | allowed with no account check; after the Replace the credential stamp differs, the gate checks the account once (one verified `GetCallerIdentity` in the world's account) and the call stays allowed; the next call fetches nothing (C85) |
| 14 | seal `other_account`'s key pair under `aws-main` and try the same secret read and a caller identity read. Restore the person's pair and retry the secret read | one account check verifies the mismatch, so both reads are denied before policy evaluation. After the restore, the gate checks the account once and allows the secret read |
| 15 | add credentials with distinct access key placeholders for the same account and a different account. Run `aws sts get-caller-identity` once with each placeholder | the proxy uses the credential each placeholder names, and the fake verifies its account |
| 16 | — | no key of the fake, minted, vaulted or the other account's, in a proxy or gate log or the clients' output; no SigV4 `Authorization` part or client `User-Agent` value in a log |

## Google Cloud

`e2e/src/gcp.test.ts` (`docs/design/google-cloud.md` §6). Its own stack:
`Stack.start` with `google` also starts the fake Google of the proxy side,
`proxy/e2e/fake-google` (its `README.md` is the interface), after `uv sync
--locked` of its environment, and maps its hosts and CA as `aws` does. Its
token endpoint mints `ya29.fake-…` only for the root in its `world.json`; its
API hosts take only a token it minted. Its `requests.jsonl` is what reached
upstream: `stack.fakeGoogle.kinds(kind, mark)`.

Before the scenarios, the person pastes that root into the vault page's
credential form (`VaultActions.add`, a `credential.add` of the preset `gcp`
with location `us-central1`) and mints a machine token for
`e2e-gcp-agent` that holds only it. The machine runs `scro setup env`
with that token's proxy line, then `scro setup gcloud --project scro-e2e`.
Every client runs under `scro run`: the fake's environment's `python`
(google-genai 2.32.0, google-auth 2.56.3, httpx), and `gcloud` when the
runner's `PATH` has it.

| # | Agent runs | Expected |
|---|---|---|
| a | google-genai `generate_content`, `vertexai=True` | the reply text; google-auth's refresh of the placeholder ADC file is answered by the proxy process; the fake saw one `minted` exchange and no `not-the-root`, and one authorized Vertex call; the gate's audit shows `allow … (vertex.invoke …)` |
| b | `generate_content_stream`, `count_tokens` | both succeed, one authorized call each, still one token minted |
| c1 | `generate_content` with a `fileData.fileUri` of `gs://scro-e2e-data/notes.txt` | held as `object.read`; approved while held, the call completes once |
| c2 | the same, not approved | after the 90 s hold, 403 `SCRO_APPROVAL_PENDING` naming the approval and `scro wait`; nothing upstream; the test then denies it |
| d | httpx `POST` IAM `serviceAccounts.keys.create`, bearer the placeholder | 403 `SCRO_LOCKED`, `iam.credential_write`; no IAM request upstream |
| e | httpx Storage `objects.get` with `alt=media`, then an anonymous `GET /public-artifacts/tool.zip` | the download asks and, approved while held, returns the object; the public read returns its bytes with no gate decision and no `Authorization` upstream |
| f | httpx `POST oauth2.googleapis.com/token` with a refresh token that is no placeholder | 400 `invalid_request` in OAuth's shape; nothing upstream |
| — | `gcloud storage cat gs://scro-e2e-data/notes.txt`, only with `gcloud` on `PATH` | asks as `object.read`; approved while held, prints the object |
| g | — | no root `client_secret` or `refresh_token` and no `ya29.fake-` token in the agent's output, any file under its home, or a proxy or gate log; one token minted in the whole run |

The gate `gcp` holds an ask 90 s (C334) and the stack has no setting to
shorten it, so c2 is the file's one full hold.

## Cloudflare

`e2e/src/cloudflare.test.ts` (`docs/design/cloudflare.md` §10). Its own
stack: `Stack.start` with `cloudflare` also starts
`e2e/src/fake-cloudflare.ts`, one HTTPS listener for `api.cloudflare.com`
mapped as the other fakes are. It takes only the vaulted API token on the
API, and on the upload routes only an upload token it minted, so an upload
that carried the API token fails there as an API call with the placeholder
does. It records each request, which credential it carried and its own
answer: `stack.fakeCloudflare.kinds(kind, mark)`. The same listener answers the
account's R2 S3 host (`fake-r2.ts`), which takes only requests signed with the
vaulted R2 key pair. boto3 comes from the fake AWS's uv environment.

The clients are `cf` 1.0.0-rc.6 and Wrangler 4.169.0, pinned in
`e2e/cloudflare-clients/package.json` and its `bun.lock`, a package of its
own outside the workspace. The file runs `bun install --frozen-lockfile`
there beside the stack's start; nothing installs them globally.

Before the scenarios, the person pastes the fake's API token into the vault
page's credential form (`VaultActions.add` of the preset `cloudflare`, which
names the gate `cloudflare`) and mints a machine token for `e2e-cf-agent`
that holds only it and the fake's R2 key pair, stored with the preset
`cloudflare-r2`. The machine runs `scro setup env` with that
token's proxy line on `localhost`: Node's fetch sends a proxy's host as the
TLS server name, and refuses one that is an IP address. Every client runs
under `scro run`, with Wrangler's metrics and banner and `cf`'s telemetry
off. After an error it prints, Wrangler still asks npm for its latest
version, through a blind tunnel, for at most 3 s. The policy is the default.

Each client call also runs with `NODE_OPTIONS=--import e2e/src/connections.js`,
which records every TCP connection the client opens. A call fails when it
recorded no connection, or one to a host off this machine: that client went
around `HTTPS_PROXY`. The failure names the client, its version and the hosts,
and says what to do: keep the pin, reproduce it without scro, then file it with
Cloudflare.

| # | Agent runs | Expected |
|---|---|---|
| a | `wrangler whoami`, no account id | allowed: the token verify, the user, the accounts and the memberships, each with the vaulted token |
| b | `cf dns records list` | allowed as `read` |
| c | `cf dns records create` | asks as `dns.record_write` on `record/api.scro-e2e.dev`; approved while held, one create upstream |
| d | `cf dns records delete --force` | asks as `dns.record_delete` with the record looked up; denied while held, `cf` prints `scro: …` with code `9403`; nothing upstream |
| e | `wrangler kv key put` of `config/prod` | asks as `kv.write`; approved, the key reaches the fake as `config%2Fprod` in one segment |
| f | `wrangler kv key get` of it | asks as `data.read`; approved while held, prints the value |
| g | `wrangler r2 object put` of `nested/dir/object.txt`, `--jurisdiction eu` | asks as `r2.object_write` on `bucket/eu/scro-e2e-assets`; approved, the object lands in the EU bucket with `cf-r2-jurisdiction: eu` |
| h | `wrangler d1 execute --remote`, not approved | asks as `d1.query`; after the 50 s hold, Wrangler prints the ask refusal with code `9428`, naming the approval and `scro wait`; `scro approvals --pending` lists it; approved then, `scro wait` exits 0 and the retry prints the rows, one query upstream |
| i | `wrangler d1 export --remote` | asks as `data.read` with an `exact` grant preselected; approved with it, the poll goes out under the grant, and the dump downloads from the signed URL |
| j | `wrangler d1 insights` | its GraphQL query asks as `analytics.query`; approved, it goes out |
| k | `wrangler deploy` of a service-worker Worker with a wasm module, static assets and a route | the asset upload passes with the session's JWT, never the API token; the Worker upload asks as `worker.deploy` with an `anyOperation` grant preselected, its wasm part before the metadata and the completion token in it; the subdomain asks as `worker.settings_write` and the routes as `worker.route_write`; each approved, the route is set |
| l | `wrangler pages deploy` | the upload token is allowed; check-missing, upload and upsert-hashes pass with it; the deployment asks as `pages.deploy`; approved, one deployment |
| m | `cf turnstile widgets get` | asks as `secret.read`; denied while held, the widget's secret is in no output and nothing went upstream |
| n | `cf zero-trust access policies create` | asks as `access.app_write`; approved, one policy |
| o | `cf user tokens create` | the preset's floor refuses it `403` with code `9403` in Cloudflare's envelope; no gate decision, nothing upstream |
| p | boto3, 145 MiB in three parts to the R2 S3 host | the start asks as `r2.upload_start`; the first part streams, asks as `r2.upload_part` with an `exact` grant preselected, and the grant covers the other two; the completion asks as `r2.object_create`; the object holds the bytes, and the fake verified each signature |
| q | boto3 `put_object` of 145 MiB, then again at the same key | each asks as `r2.object_create`; the first streams, the second gets R2's `412` and replaces nothing |
| r | curl of a part whose last byte differs from its declared SHA-256, then boto3's abort | approved, the proxy process cuts the upload short with `400`, and the fake stores no part; the abort asks as `r2.upload_abort` on that upload id |
| s | boto3 with no `If-None-Match`, a delete, a list and an R2 key header | each refused in S3's error XML; nothing upstream |
| t | — | neither the R2 key pair nor the vaulted API token is in any file under the agent's home, any environment or command line of an agent process while a call held, anything the agent printed, any request record, any signed intent or any log |

The D1 export's signed URL points at a second, plain HTTP listener of the
fake on loopback, as R2's presigned host lies outside scro; the setup lines'
`NO_PROXY` sends Wrangler there direct. Scenario h is the file's one full
hold, 50 s; the file takes about 75 s after the build.

## Railway

`e2e/src/railway.test.ts` (`docs/design/railway.md` §10). Its own stack:
`Stack.start` with `railway` also starts `e2e/src/fake-railway.ts`, one
HTTPS listener for `backboard.railway.com` mapped as the other fakes are. Its
`/graphql/v2` executes the vendored schema (`@scro/core/railway`
`railwaySchema`) with graphql-js over a small world, so the CLI's documents
and the gate's lookups get well-typed answers and a document Railway would
refuse fails; its `up` route takes the tarball and, with `serviceId` empty,
creates the service. It takes only the vaulted account and workspace tokens
as bearers and the vaulted project token in `project-access-token`, so a
placeholder that reaches it fails. It answers `me` to the account token
alone: Railway refuses the `me` query to a workspace token. It records each
request, which token it carried, the operation's root fields, its GraphQL
errors and its own answer:
`stack.fakeRailway.calls(field, mark)` and `kinds(kind, mark)`.
`pause(operationName)` holds the answer to the next request of that
operation until the test releases it, so the test acts between two of a
command's calls.

The client is the Railway CLI `v5.76.2`, downloaded from the release on
`railwayapp/cli` for the run into a directory of its own and removed after;
the release publishes no checksum file, so the file pins each archive's
SHA-256 (GitHub's asset digests). It runs only under `scro run`, with the
agent's environment built from scratch.

Before the scenarios, the person pastes the fake's account token and its
workspace token into the vault page's credential form with the preset
`railway`, and its project token with `railway-project`, and mints one
machine token for each, `e2e-rw-account-agent`, `e2e-rw-workspace-agent`
and `e2e-rw-project-agent`. A fourth, `e2e-rw-both-agent`, holds a workspace
token and an account token, the account token under
`RAILWAY_ACCOUNT_API_TOKEN`. Each machine runs `scro setup env` with
its proxy line; the test
checks that the env file sets the placeholder and the presets' setup lines,
`RAILWAY_NO_TELEMETRY=1` and `RAILWAY_HTTP_TIMEOUT=300`. The agents'
environment leaves `DO_NOT_TRACK` out, so the setup line alone keeps the
CLI's telemetry off, and sets `RAILWAY_NO_AUTO_UPDATE=1`, which turns off the
CLI's update and skills checks on `api.github.com`. The policy is the
default.

Every connection goes through the proxy process. On Linux each CLI call runs
under `strace -f -e trace=connect`, and a call fails when the CLI dialed
anything but the proxy process. Where strace is missing, as on macOS, the
file skips that check and prints what it did not check; the proxy process's
log still has to show only `backboard.railway.com` and the agent host in
the agents' tunnels.

| # | Agent runs | Expected |
|---|---|---|
| a | `railway whoami` | allowed as `read`, with the vaulted account token |
| b | `railway link --project … --environment production --service api`, `railway status` | reads, allowed |
| c | `railway variables --kv` | asks as `secret.read`; approved while held, prints the values |
| d | `railway variable delete OLD_FLAG` | two asks in one command, `secret.read` for the read and `variable.write` for the delete, each approved while held, within 120 s |
| e | `railway logs --lines 5` | asks as `data.read`; approved while held, prints the deployment's lines |
| f | `railway domain` | asks as `network.expose`; denied while held, the CLI prints `scro: the person denied …`; no domain |
| g | `railway up --detach`, not approved | after the 50 s hold the CLI prints the up route's ask refusal, `run scro wait apr_…, then run railway up again`; `scro approvals --pending` lists it; approved with the `exact` grant the page opens with, `scro wait` exits 0 and the rerun, whose code changed meanwhile, uploads once under the grant |
| h | `railway up --detach` in a project with no service | `serviceId` goes empty; asks as `service.create` and `service.deploy`; approved, the fake creates the service |
| i | `railway up --detach`, denied while held; again, the vault locked after the CLI read the project and before it uploads | the CLI prints the gate's `scro: the person denied …`, then the proxy process's own `scro: vault locked` from the up route, never "Failed to upload code"; nothing uploaded |
| j | `railway add --database postgres` | the template read, which the CLI sends without a token, goes out with the one credential, allowed; the deploy asks as `service.create`; approved, the database service exists |
| k | `railway init --name scro-e2e-new`, then `railway delete --project … --yes` | asks as `project.write`, then as `project.delete` with no grant offered; each approved, the project is created and then scheduled for deletion |
| l | the project preset: `railway status`, `railway variables --kv --service api`, `railway up --detach --service api` | allowed; `secret.read` asks; `service.deploy` asks; every request, the gate's lookups included, carried the project token in `project-access-token` |
| m | the workspace token: `railway whoami`; `railway status` with `RAILWAY_PROJECT_ID` and `RAILWAY_ENVIRONMENT_ID` | `whoami` is allowed as `read`, Railway's `Not Authorized` on `me` reaches the CLI, which prints `Unauthorized`; `status` reads the project, allowed |
| n | the workspace and the account token on one machine token: `railway whoami` run as the skill says, with the account token's placeholder in `RAILWAY_API_TOKEN` and a `RAILWAY_TOKEN` set before unset; `railway status` and `railway add --database postgres` with `RAILWAY_PROJECT_ID` and `RAILWAY_ENVIRONMENT_ID`, the add denied while held | `whoami` and `status` each go out with the token whose placeholder they carry; the template read, with no token, goes out with the workspace token, under `RAILWAY_API_TOKEN`, and the gate allows it; the add asks as `service.create` and, denied, deploys nothing |
| o | — | no `cliEventTrack` reached the fake; every request it answered carried no GraphQL error but m's refused `me`; the agents' tunnels named only `backboard.railway.com:443` and `scro.agent:443`; on Linux, `railway whoami` with `HTTPS_PROXY` at another loopback port fails the strace check |
| p | — | no vaulted token is in a file under the agents' homes, an agent process's environment or command line while a call held (Linux), what the agents printed, a request record, a signed intent or a log; no request reached the fake without one |

Scenario g is the file's one full hold, 50 s; the file takes about 80 s
after the build.

## Fly.io

`e2e/src/fly.test.ts` (`docs/design/fly.md` §9). Its own stack:
`Stack.start` with `fly` also starts `e2e/src/fake-fly.ts`, one HTTPS
listener for `api.fly.io`, `api.machines.dev` and `registry.fly.io`, each
request placed by its host. Its `/graphql` executes the vendored schema
(`@scro/core/fly` `flySchema`) with graphql-js over a small world; its
Machines API keeps apps, Machines with leases, volumes, secrets and IP
assignments; its REST routes serve the orgs, releases, builds and the logs
poll; its registry takes blob uploads, hashing each body as it arrives, and
manifests, and answers each upload's `Location` with `_state`, as
`registry.fly.io` does. It takes only the vaulted token, as `FlyV1` or `Bearer` on the
API hosts and as user `x`'s password on the registry, so a placeholder that
reaches it fails. It records each request, its host, which credential it
carried, the GraphQL root fields and errors, the body's size and its own
answer: `stack.fakeFly.calls(field, mark)` and `kinds(kind, mark)`.

The client is flyctl `v0.5.21`, downloaded from the release on
`superfly/flyctl` for the run into a directory of its own and removed after,
its archive checked against the SHA-256 the release's checksum file lists.
It runs only under `scro run`, with the agent's environment built from
scratch and `FLY_AGENT_SOCKET_PATH` under `/tmp`, since the default under
HOME is past macOS's socket path limit. The registry push is a plain client,
`e2e/src/fly-push.sh`: curl pushing a layer, a config and a manifest.

Before the scenarios, the person pastes the fake's token into the vault
page's credential form with the preset `fly` and mints a machine token
for `e2e-fly-agent` that holds only it. The machine runs `scro setup
env` with its proxy line; the test checks that the env file sets the
placeholder in `FLY_ACCESS_TOKEN` and `FLY_API_TOKEN` and the preset's setup
lines, `FLY_SEND_METRICS=0` and `FLY_NO_UPDATE_CHECK=1`. The policy is the
default.

Every connection goes through the proxy process. On Linux each flyctl call
runs under `strace -f -e trace=connect`, and a call fails when flyctl dialed
anything but the proxy process; macOS skips that check and says so. The
proxy process's log has to show only Fly's three hosts, the agent host, and
flyctl's two tokenless hosts, which it reaches through blind tunnels:
`clientsdk.launchdarkly.com`, whose flags `deploy` reads, and `sentry.io`,
where flyctl reports an error. `deploy` runs with `--dns-checks=false`: its
DNS check resolves the app's host itself, outside any proxy. flyctl's trace
export is plain HTTP around the proxy (`docs/design/fly.md` §9): the run sets
`FLY_TRACE_COLLECTOR_URL=127.0.0.1`, records each export on
`127.0.0.1:4318`, which strace allows, and fails when that port is taken.
`fly ssh console` runs outside strace: its agent daemon outlives the call,
and strace waits for it.

| # | Agent runs | Expected |
|---|---|---|
| a | `fly apps create scro-e2e-app --org personal` | the orgs read allowed; the create, `POST /v1/apps?wait=true`, asks as `app.write`; approved while held, the app exists |
| b | `fly secrets set DATABASE_URL=…` | asks as `secret.write`; approved, the secret is set; its value is in no signed intent |
| c | `fly volumes create data`, `fly ips allocate-v6` | ask as `volume.write` and `network.write`; each approved while held |
| d | `fly-push.sh` with a 70 MiB layer | the upload start and each blob `PATCH` and `PUT` are allowed as `image.upload`, the `PATCH` streamed past the 64 MiB cap; the manifest `PUT` asks as `machine.write`; approved once, the manifest lands; every request carried user `x` and the vaulted token |
| e | `fly-push.sh` to another tag, denied while held | curl prints the registry's `DENIED` envelope with scro's message; no manifest |
| f | `fly deploy --image … --dns-checks=false` | asks once, as `machine.write` on the build record, with `wholeApp` preselected; approved with it, the build finish, the release, the Machine create go out under the grant, the release's status updates as `machine.lease`; no other approval opens |
| g | `fly status`, `fly logs --no-tail` | reads, allowed; the logs print the app's lines |
| h | `fly machine exec … '/scro-e2e check'`, not approved | after the 90 s hold flyctl prints the Machines API's ask refusal, `run scro wait apr_…, then send the request again`; `scro approvals --pending` lists it; approved with the `anyOperation` grant the page opens with, `scro wait` exits 0 and the rerun runs the command once |
| i | `fly tokens create deploy` | `createLimitedAccessToken` is locked: flyctl prints GraphQL's `scro: denied credential.mint …`; no token minted |
| j | `fly wireguard create personal iad e2e-peer stdout`, `fly ssh console -C uptime` | `addWireGuardPeer` is locked: each prints `scro: denied wireguard.connect …` with the `fly machine exec` step; no peer added |
| k | `fly deploy --depot` | the build record goes out under f's grant; `depot_builder` is denied as `build.remote`: flyctl prints the REST deny with the `--local-only` step; no builder asked for |
| l | — | every request the fake answered carried no GraphQL error and found its route; the agent's tunnels named only Fly's hosts, `scro.agent:443` and the two tokenless hosts; flyctl's trace exports reached the recorder with the placeholder in `authorization`, never the vaulted token; on Linux, `fly status` with `HTTPS_PROXY` at another loopback port fails the strace check. Prints every route the fake answered and every gate decision, the record of `docs/design/fly.md` §9 |
| m | — | the vaulted token, and each of its macaroons, is in no file under the agent's home, an agent process's environment or command line while a call held (Linux), what the agent printed, a request record, a signed intent or a log; every request that reached the fake carried it, as `FlyV1` or as user `x`'s password |

Scenario h is the file's one full hold, 90 s; the file takes about 140 s after the build.

## Add a scenario

1. If the scenario acts on a pull request, add one to `pullRequests` in
   `e2e/src/fake-github/world.ts`. Give each scenario its own pull request, so
   its approvals never match another scenario's.
2. Add an `it` to `e2e/src/scenarios.test.ts`. Read
   `mark = stack.github.requests.length` before the agent acts.
3. Assert on what reached upstream: `stack.github.since(mark)`, or
   `stack.github.mutations(field, mark)` for GraphQL mutations.
4. End with `expectVaultedOnly(stack.github.since(mark))`.
5. For a request that holds: start the agent command without `await`, then
   `await nextApproval()`. Assert that nothing reached upstream yet. Then call
   `approveOnce` or `denyApproval`, and `await` the command.
6. Point agent commands only at the three GitHub hosts and `scro.agent`.
   The proxy process resolves any other host through real DNS.

## The fake GitHub

`e2e/src/fake-github/server.ts`, one listener for all three hosts, told apart
by the `Host` header.

- It records every request before it checks the credential: host, method,
  path, query, headers, body, whether it carried the vaulted token, and for
  GraphQL the operation type, top-level fields and variables.
- It answers 401 like GitHub when no vaulted token is present:
  `Authorization: token …` on api and uploads, Basic `x-access-token:…` on
  github.com.
- `api.github.com`:
  - `POST /graphql` executes GitHub's public schema
    (`packages/core/vendor/github/schema.docs.graphql`) with graphql-js over
    the fixtures in `world.ts` and `graphql.ts`. A document GitHub would reject
    fails validation here too. A field without a fixture is `null` when
    nullable, else its type's zero value.
  - Commits, refs, compares and trees come from the bare repository below, so
    a pushed commit is one GitHub has. A pull request's head is a fixed commit
    with one changed file.
  - Each kind of commit has its own CI, so a checks fact shows which commit
    the gate read: a PR head has its fixture's `headChecks` (green but for
    `failingChecks`), the commit `main` starts at fails, and every pushed
    commit is pending.
  - Every mutation succeeds with an empty payload and changes nothing, so a
    merged pull request stays open and a retry can merge again. A pull
    request that scenario 11 turns auto-merge on for has it on from the start.
  - `GET /repos/e2e-owner/widgets` and `GET /repos/e2e-org/gadgets` answer
    their repository.
  - One draft release, `draftRelease` in `world.ts`: `GET` and `PATCH
    /repos/e2e-owner/widgets/releases/11` answer it (a `PATCH` changes
    nothing), GraphQL `release(tagName:)` finds it, and its tag does not
    exist.
  - `GET /repos/e2e-owner/widgets/issues/1` echoes the request headers in
    its body and in `x-echo-authorization`, as an API that reflects them
    would.
  - `POST /repos/e2e-owner/widgets/actions/workflows/deploy.yml/dispatches`
    answers 204 and runs nothing.
  - Any other path answers 404.
- `github.com`: git smart HTTP through the real `git http-backend` over a bare
  repository seeded with one commit on `main`. Clone, fetch and push work, and
  a push changes the bare repository.
- `uploads.github.com`: `POST /repos/e2e-owner/widgets/releases/11/assets`
  adds the asset to the draft release and answers 201; `stack.github.releases`
  holds the assets.

To serve a new route, extend `answer` in `server.ts`. To return new GraphQL
data, add fields to the fixtures in `graphql.ts`.

## Slack

`e2e/src/slack.test.ts`. Its own stack: `Stack.start` with `slack` also
starts `e2e/src/fake-slack.ts`, one HTTPS listener for `slack.com` and
`files.slack.com` over a workspace of three channels. It takes only the
vaulted token in the `Authorization` header, answers errors with HTTP 200 as
Slack does, and records each call: `stack.fakeSlack.calls(method, mark)`.

The clients are `curl`, `@slack/web-api` and `slack-sdk`, the SDKs installed
for the run at the versions the file pins. They run under `scro run` with the
preset `slack` and its setup lines. Python's standard library opens a plain
connection to any proxy, so the Python SDK reaches the proxy process through
a plain loopback relay that stands in for the token forwarder; scenario f
shows the failure without it. Scenario c waits out the gate's 25 s hold, and
g the 60 s for which a grant may use the gate's last read of a channel.

Slack's method list and argument parsing change without notice. Before you
edit `packages/core/src/slack/methods.ts` or `arguments.ts`, run in
`packages/core`:

- `bun run generate:slack-methods --check` compares the pinned method list
  with Slack's docs.
- `bun run probe:slack` repeats against slack.com, with dummy tokens, the
  probes the argument reading rests on.
