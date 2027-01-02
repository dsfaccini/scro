# Service onboarding

**Status: designed, partly built: §8 marks what is built.** This doc covers how a person who already uses a gated
service brings it into scro. They start with real tokens on their machines.
They finish with their agents using the service through its gate, and
nothing on their machines bypasses scro. The onboarding owner
(`agent_docs/roles/onboarding/ROLE.md`) owns this file. Terms are in
`GLOSSARY.md`. §4 to §6 cover the gated services: GitHub, AWS and
Cloudflare.

"Verified" means read or run on 2026-11-28, at `origin/main` `02911c3`.
"Inference" marks the rest. The gh facts are from gh 2.106.0. The AWS
facts are from aws-cli 2.39.6. The Cloudflare CLI facts are from
workers-sdk `41bacf7c`.

People and labels in this doc:

- **Maya** installs scro after the gates ship. Maya approves on a phone,
  sets scro up from a Mac, where Claude Code runs while Maya watches, and
  runs Codex unattended on `buildbox`, an agent factory (C153). §4 to §6
  follow Maya through GitHub, AWS and Cloudflare.
- **Sam** stored a Cloudflare token in scro before the Cloudflare gate
  shipped. §7 follows that key through the upgrade.
- **G1 to G18** are gaps in what is built, and **P1 to P9** proposals, both
  in §8. **Q1 to Q4** are the product owner's questions, answered in §10.

## 1. The problem

Every piece of service onboarding exists, but nothing runs the pieces in order. A person
who moves a machine follows `gate/docs/getting-started.md`, "Move a machine
that already holds tokens", by hand:

1. Enroll the machine with `sudo scro setup forwarder --enroll` (or mint a direct machine token).
2. Store the key.
3. Log out of the vendor CLI.
4. Revoke the old token.
5. Run `scro doctor`.
6. Map owners on the gate app's onboarding page.

Each gated service adds steps of its own, in other docs. A real token left on a machine
bypasses scro, whatever the vault holds. So a skipped step undoes the rest.

## 2. What service onboarding guarantees

- **Every key a gate covers is stored with its gate.** The proxy process
  refuses a credential on a host of a preset with a gate it does not carry
  (C4; `gateRules.check` in `proxy/internal/admin/actions.go`, verified). No
  install, `.env` import or `scro import` stores such a key without its gate. A key
  stored before its service got a gate is an upgrade's concern: §7.
- **Service onboarding ends when nothing bypasses scro.** It finishes only once
  `scro doctor` finds no bypass, real tokens and left-behind sources
  included, for each service it moved, and a call made without the proxy
  finds no login (§3.6).
- **The phone keeps every tap** (K7). The person's computer is trusted for
  service onboarding. An agent factory runs only the agent side (C153).

## 3. The six steps

Service onboarding runs per gated service, on the person's computer first, then on each
machine. On each machine it runs as each OS user the agents run
under, and in each project folder, since `scro doctor` reads the current
folder's `.env` files (`dotenvSource`,
`gate/apps/cli/src/intake/sources/dotenv.ts`) and the git config,
`.gitmodules` and project MCP configs of the checkout it runs in
(`fromGitRemotes`, `fromMcpConfigs`, `gate/apps/cli/src/doctor.ts`).

### 3.1 Detect

`scro doctor --json` lists each bypass, real tokens and left-behind sources
included, by place, never by value (C156). Service onboarding groups the findings by service.
Doctor reads local files and macOS keychain item attributes. It calls no service
before a key is in the vault.

### 3.2 Suggest

One line per finding, in one of three kinds:

- **Move.** Move a key the vault can hold as it is.
- **Replace.** Replace a key or login the vault cannot hold, or should not
  hold, with a key made for scro from the preset's secret page.
- **Remove.** Remove a credential nothing should keep.

Two rules hold for every service:

- **Prefer a new narrow key over moving an old one** (§10, C321). An old
  key reaches as far as it was made to. Agents may have copied it. Another
  system may use it too. A vendor CLI's own login token is never moved: gh's
  reaches every owner, and gh's plain logout revokes it, a vaulted copy
  included (§4.2). An old key
  moves only when the person picks "keep my agents working now". It is then
  named a key that works outside scro until revoked.
- **Ask whether anything else uses a key before moving it.** The move
  rewrites the copy to a placeholder (C26). AWS's backstop then locks the key
  to the scro VM (`proxy/docs/deploy.md`, "IAM policy backstop").

### 3.3 Move

- **Mint before you store.** Mint each machine's token
  first (`scro mint-request`, C150). Then `scro add-key --for` adds the key to
  those tokens in the same tap (C221).
- **A key a gate covers is stored one key at a time.** `credential.put_many`
  refuses gated hosts, except a new AWS or Google Cloud credential (proxy
  D134, C58). The `.env` import and the intake send GitHub and Cloudflare
  keys to the single-key flow (`SINGLE_ONLY` in
  `proxy/internal/admin/assets/dotenv.js`, C357). The intake then seals no
  such key, so `scro import` leaves it on disk (§6.3).
- **Taps:** `scro add-key` or a key pasted on a request takes 1 tap (C219,
  C221). The `.env` import takes 2 and the intake 3 (`proxy/docs/intake.md`,
  "Taps"). Add 1 for an unlock.

### 3.4 Gate setup

Each gate needs different things before its policy decides well. The table
names them, and when each must happen.

| Gate | Needs before the agents start | Without it |
|---|---|---|
| GitHub | listed owners, the credential map, the read credential, a signed version 1 | with two tokens, every request is denied, reads too (§4.4) |
| AWS | the credential map, one entry per credential | reads and Bedrock inference go out; every ask is denied with nothing to tap (§5.4) |
| Cloudflare | nothing: the account comes from the path or a lookup; with the store choice, the version it signs (§6.7) | the defaults decide (§6.4) |

Scans and lookups that need a signed policy run as the last step: GitHub's
workflow scan and chatops discovery.

### 3.5 Clean up

- **Log gh out without revoking.** Run
  `env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN gh auth logout --no-revoke`. It clears the login on the
  machine and makes no network call. Unset all four gh token variables
  (`GH_TOKEN`, `GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN`,
  `GITHUB_ENTERPRISE_TOKEN`): gh refuses the logout while `GH_TOKEN`
  or `GITHUB_TOKEN` is set for github.com, or the enterprise pair is
  set for a GitHub Enterprise Server host. On a host with several
  accounts add `--user <account>`; one run removes one account.
  `--no-revoke` leaves gh's refresh token valid at GitHub (6 months
  in gh 2.108); if an agent may have read gh's credentials, revoke
  the GitHub CLI grant at GitHub too.
  A revoking logout kills a copy in the vault, and scro cannot tell whether
  the vault holds one (§4.5, C452).
- **Log the other CLIs out with scro's env unset.** Run each other vendor
  CLI's logout with the service's placeholder names, `HTTPS_PROXY` and
  `https_proxy` unset. workers-auth's logout does nothing while any env
  token is set (§6.5). Running each logout before the setup line has the
  same effect (C322).
- **Start running agents again** with `scro run --`. A running agent keeps
  the environment it started with (`docs/design/key-onboarding.md` §4.6).
- **Revoke the old key at the provider** once the new one works.

### 3.6 Check

Service onboarding is done on a machine when all of these hold for each agent OS user:

1. `scro doctor` exits 0 in each project folder and each folder with a `.env`.
2. A call through scro answers, such as `gh api user`,
   `aws sts get-caller-identity` or `wrangler whoami`.
3. The same call with scro's env unset finds no identity
   (`env -i HOME="$HOME" PATH="$PATH" …`). This proves no source doctor
   cannot see, such as a keychain, an SSH key or an instance role. This call
   goes to the service directly, so it belongs to service onboarding, never to doctor,
   which calls nothing (C156; C364).
4. One request asks, and the person approves it.

### 3.7 The agent

- **During:** the agent on a machine runs `scro doctor`, the logouts,
  `scro import --code` with the person's code, `scro request-key`,
  `scro setup env`, `scro setup aws` and the checks
  (`gate/skills/scro/references/setup.md`). It names
  where each real token is, never its value. It never runs `scro add-key`
  (C283) and never asks for a key in chat (C222).
- **After:** it uses only placeholders. A real token it finds it reports and
  never uses.

## 4. GitHub

Maya works in the GitHub user `maya` and the org `acme`. Claude Code runs
on the Mac while Maya watches. Codex runs unattended on `buildbox`, an agent factory
(C153).

### 4.1 Before scro

| Where | GitHub access | `scro doctor` reads it | `scro import` reads it |
|---|---|---|---|
| Mac | gh's login: a `gho_` token in the keychain, accounts `maya` (active) and `maya-acme` | the active account only (`ghSource`, `gate/apps/cli/src/intake/sources/gh.ts`) | as left behind, never uploaded (C452) |
| Mac | that token again in git's `osxkeychain` helper, where gh wrote it (cli/cli `git_credential.go`) | no: no keychain, no helper | no |
| Mac | `~/.ssh/id_ed25519`, remotes `git@github.com:acme/web.git` | GitHub SSH remotes and submodules in this repo, `insteadOf` rules to them, and GitHub hosts (`github.com`, `ssh.github.com`, `gist.github.com`) in `~/.ssh/config`; `~/.ssh/id_*` files and `ssh-agent` keys, as doctor notes | no |
| Mac | `GITHUB_PERSONAL_ACCESS_TOKEN` in Claude Code's config for GitHub's MCP server | yes (`fromMcpConfigs`, `doctor.ts`) | no |
| buildbox | `GH_TOKEN=github_pat_…` in `~/.bashrc`, a token in `~/.git-credentials`, a deploy key | the first two (`fromRcFiles`, `gitCredentialHost` in `doctor.ts`) | none |
| GitHub | org secret `RELEASE_PAT`, which a push workflow reads | not on a machine | no: GitHub never returns a secret value |

gh's login asks for `repo`, `read:org` and `gist`. It adds `workflow` when it sets up
git, and `admin:public_key` when it uploads an SSH key (cli/cli
`internal/authflow/flow.go`). That is classic reach, over every owner.

### 4.2 Detect and suggest

- **Never move gh's token.** It reaches every owner. In gh 2.106.0,
  `gh auth logout` revokes a gh OAuth token by default (`gh auth logout --help`,
  verified), a vaulted copy included. `scro import` uploads none of it: it
  lists gh's login as left behind, named by the gh it ran (C452). A CLI
  before C452 still uploads it, and the intake review then offers "Store
  with the GitHub flow" for it (`intakeSingleButton`,
  `proxy/internal/admin/assets/app.js`).
- Service onboarding reads the owners in git remotes under the current folder and in gh's
  accounts, and suggests one new fine-grained token per owner from the secret
  page. Workflows stay off (`getting-started.md`, "The GitHub tokens").

### 4.3 Move

Per owner, on the Mac: make the token, then
`scro add-key github --for mac-claude --for buildbox-codex --label acme`. That
is 1 tap. The vault assigns a `github-…` id in group `github` (C149).

| Cannot move | Replaced by |
|---|---|
| gh's login | the per-owner tokens; gh sends `GH_TOKEN`'s placeholder |
| SSH and deploy keys | HTTPS remotes through the proxy for GitHub, whose gate sees no SSH; for your own servers, SSH keys in the vault (`docs/design/ssh-keys.md`) |
| the MCP server's PAT | `GITHUB_PERSONAL_ACCESS_TOKEN` among the credential's placeholder names (C209); the server starts under `scro run --` |
| Actions secrets | a new key, or the planned OIDC path (`docs/design/github-actions-setup.md` §4.6) |
| a ghcr.io classic token | stays outside scro. The Docker check in doctor reports a nonempty inline `auth` or `identitytoken` entry. The [accepted registry design](container-registries.md#8-scro-doctor-and-scro-key-import) adds saved-login reporting in Stage 1 and vault custody in Stage 2. Implementation is pending. |

An agent factory asks with `scro request-key github` once. A token that uses
a GitHub credential then gets `409 has_credential`
(`proxy/internal/proxy/keyrequests.go`, verified). So an agent cannot ask for
a second owner's token: G7.

### 4.4 Gate setup

| Order | What | Where today | Taps |
|---|---|---|---|
| 1 | sign in | `/login`, then the vault page | 1 |
| 2 | listed owners | onboarding step 1, typed (`gate/apps/web/src/routes/onboarding.tsx`) | — |
| 3 | credential map | onboarding step 2, prefilled only for one owner and one token (`prefilledId`, `components/Onboarding.tsx`); Check reads the token's user, not its owner | — |
| 4 | read credential | onboarding step 2, the first token unless picked | — |
| 5 | adopted defaults, signed as version 1 | onboarding steps 3 and 4 | 1 |
| 6 | workflow scan, chatops discovery | History and the policy page, after version 1 | 1 per draft |

Steps 2 to 5 come before the agents start. Service onboarding starts the scan at once and
offers discovery on the repos it read, as one draft: G6.

### 4.5 Clean up

| Source | Step | `scro doctor` today |
|---|---|---|
| gh's login | `env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN gh auth logout --no-revoke --hostname github.com --user NAME`, per account `gh auth status` lists. `--no-revoke` removes the local login and git helpers' github.com credentials and calls nothing (cli/cli v2.106.0 and v2.106.1 `pkg/cmd/auth/logout/logout.go`, verified). Without it, gh revokes through `DELETE /applications/<client id>/token` (`internal/authflow/revoke.go`), which `githubDeny` refuses through scro (`/applications/**` in `proxy/internal/presets/presets.go`) and which kills a vaulted copy without scro. gh before 2.106.0 has no `--no-revoke` and revokes nothing (v2.105.0, verified) | the active account only, named by the gh doctor ran (C452) |
| git's helpers | `printf 'protocol=https\nhost=github.com\n\n' \| git credential reject` reaches every helper ([git-credential](https://git-scm.com/docs/git-credential)) | store files only |
| variables, rc lines, `.env` values | delete them, or set them to the placeholder | yes |
| SSH keys, deploy keys | remove them from the machine, and from GitHub when they lived on an agent factory; `git config --global url."https://github.com/".insteadOf git@github.com:`; `gh config set git_protocol https` | SSH remotes and submodules here, `insteadOf` rules to GitHub over SSH (after applying the rest, so this step's rule clears the remotes it rewrites), and GitHub hosts in `~/.ssh/config`; `~/.ssh/id_*` files and `ssh-agent` keys, as doctor notes; `credential.helper`: G4 |
| the MCP server's PAT | the placeholder (§4.3) | yes |
| old tokens, a PAT in an Actions secret | revoke at GitHub; delete the secret, or move it to an environment with reviewers | — |

### 4.6 Check

§3.6, with `gh api user --jq .login` through scro, and
`ssh -T -o BatchMode=yes git@github.com` answering "Permission denied
(publickey)". The overview no longer shows "Secrets reach any branch an
agent pushes." (`routes/index.tsx`), or Maya read each finding. Two owners
and two machines take about 15 taps (estimate).

## 5. AWS

Maya also uses AWS from the Mac and `buildbox`. `aws-gate.md` is in
`gate/docs/design/`, `aws-proxy.md` in `proxy/docs/design/`.

### 5.1 Before scro

| AWS access | Where | `scro import` | `scro doctor` |
|---|---|---|---|
| `[default]` key pair of IAM user `maya` | `~/.aws/credentials`, Mac and a copy on buildbox | uploads it; the page seals a new credential (C58) | lists it |
| SSO profile, `[sso-session]`, `~/.aws/sso/cache`, `~/.aws/cli/cache` | Mac | left-behind sources (C54) | lists each, the profile even after `aws sso logout`: P8 |
| `[profile prod]`: `role_arn`, `source_profile = default` | Mac | no line once `[default]` is sealed | no line |
| `.env` pair of IAM user `shop-uploader`, which the shop's servers also use | `~/code/shop/.env` | uploads it when run there | lists it only when run there |
| `.env` with an `ASIA` key and `AWS_SESSION_TOKEN` | buildbox | the page refuses it as temporary (`pairAws`, `dotenv.js`) | lists it, with the fix "scro import moves it": G9 |
| `AWS_BEARER_TOKEN_BEDROCK`, a Bedrock API key | buildbox's environment or `~/.bashrc` | no | the rc line only: `fromEnvironment` skips every `AWS_` name (verified), and the AWS source does not list this one: G8 |
| instance role | instance metadata | cannot list it | cannot: it calls nothing |

### 5.2 Detect and suggest

- **Move** an `AKIA` pair nothing else uses. **Replace** SSO, `aws login`,
  temporary keys, `credential_process`, assume-role, a Bedrock API key and an
  instance role. **Remove** the rest.
- Ask per pair whether anything else uses it. `shop-uploader`'s answer is yes,
  so it stays and a new key replaces it.
- Before any key moves, name the services scro serves (`aws-gate.md` §1):
  IAM, STS, Bedrock, Secrets Manager, SSM, EC2, Service Quotas and S3. The
  rest fail at AWS.
- Suggest a new IAM user, `scro`, under the backstop, over a move.

### 5.3 Move

With Maya's own access outside scro, Maya makes IAM user `scro` and its access
key. Then `scro add-key aws --for buildbox --region eu-west-1` reads the ID
and secret at hidden prompts: 1 tap (C221).

| Cannot move | Why | Replaced by |
|---|---|---|
| SSO, `aws login`, `ASIA` keys, caches, `credential_process` | temporary; the vault takes `AKIA` keys only (C31) | an IAM user's access key |
| `[profile prod]` | `AssumeRole` is `sts.credential_mint`, locked (`aws-gate.md` §2) | an IAM user's key in that account |
| Bedrock API key | the preset injects only `sigv4` | the key pair, whose placeholder serves Bedrock |
| instance role | no file | the key pair, then detach the role |

- A machine token can hold AWS credentials with overlapping hosts. When
  several match or the token holds another key under distinct names, the
  access key ID must name the placeholder of a credential that matches the
  request. Ask for a second key with distinct `--env` names and map
  them to the AWS environment variables inside `scro run`
  (`gate/skills/scro/references/aws.md`).
- Prefer one region. With several, the setup lines drop `AWS_REGION`
  (`aws-proxy.md` §7).

### 5.4 Gate setup

1. **Before the key.** The IAM user's policy allows the agents' calls and the
   lookups of `aws-gate.md` §8. The account check needs no permission
   (`aws sts get-caller-identity help`).
2. **The credential map, right after the store.** On the policy page, open AWS, then
   Edit the AWS policy. Add `{"credential": "aws-…", "account": "…"}` under
   `credentials`, as JSON, and sign: 1 tap
   (`gate/apps/web/src/components/AwsPolicyPanel.tsx`). `/onboarding` serves
   GitHub only. An agent on a machine that holds the credential can propose
   the entry instead, with a `MapCredential` edit
   (`scro policy propose --gate aws`); the person reviews what it changes and
   signs (C-aws-initial-map-proposal).
3. **Map before the first ask.** An unmapped credential's asks are denied
   with nothing to tap: "the policy maps aws-… to no account, so no approval
   can let it through" (`awsUnapprovable`, `gate/packages/core/src/aws/intent.ts`,
   verified). AWS runs on `awsDefaultPolicy` until a version is signed, so
   nothing shows the gap before then: P2.

### 5.5 Clean up

| Source | Step | Doctor sees it |
|---|---|---|
| moved pair | `scro import` rewrites it to the placeholder (C26) | yes |
| replaced pair | delete the lines; deactivate and delete the key in IAM | the lines |
| `.env` temporary keys, rc lines, `~/.boto`, `AWS_CREDENTIAL_FILE` | delete them | yes |
| SSO | `aws sso logout` removes every cached SSO token and the role credentials got with them; on an agent factory, also delete the `sso_` keys and `[sso-session]` | yes, the profile still |
| `aws login` | `aws logout --all`, then delete `login_session` | yes |
| `~/.aws/cli/cache`, `~/.aws/boto/cache` | delete the files: the first holds `AssumeRole` and web identity credentials (aws-cli `config-vars.rst`) | yes |
| instance role | `aws ec2 disassociate-iam-instance-profile`, or `modify-instance-metadata-options --http-endpoint disabled` | no |

### 5.6 Check

§3.6, with `aws sts get-caller-identity` printing user `scro`'s ARN through
scro, `scro setup aws` run on the machine (C61), and an `aws s3 cp`
that answers `ScroApprovalPending`, then goes through after the approval.

## 6. Cloudflare

The gate `cloudflare` is designed (C310, `docs/design/cloudflare.md`, cited
as CF§) and on: the preset names it (C355, CF§14 step 3), so a new
Cloudflare credential carries it. A credential stored before has no gate,
and only its deny rules guard it (C99, C316, C317, C315).

### 6.1 Before scro

| Where | What | `scro doctor` today | `scro import` today |
|---|---|---|---|
| Mac, buildbox | `wrangler login`, `cf auth login`: profile files under `config/` of `.wrangler` and `cloudflare` | yes, by path (C314) | nothing to move |
| Mac | `CLOUDFLARE_API_KEY` and `CLOUDFLARE_EMAIL` in `~/.zshrc`: the global API key | yes, by name | refused (C105) |
| Mac | `~/.cloudflared/cert.pem` from `cloudflared tunnel login`, which holds an API token | yes (C318) | no |
| buildbox | a wide `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` in `~/app/.env` | only when run in `~/app` | the token; the account id stays a local setting |
| buildbox | R2 S3 keys in `.env` or an `[r2]` profile in `~/.aws` | yes, with the fix "scro import moves it", which the import does not map: G10 | the `[r2]` profile as an `aws` key pair (inference) |
| GitHub Actions | `CLOUDFLARE_API_TOKEN` as a repo secret | no; the workflow scan lists a job that reads it unguarded | no |

Wrangler sends the global key and email before `CLOUDFLARE_API_TOKEN`.
With neither set, both CLIs use their login (workers-auth `credentials.ts`).
So the global key outranks the placeholder. Doctor also lacks Cloudflare's
token prefixes `cfk_`, `cfut_`, `cfat_` and `cfoat_`
([token formats](https://developers.cloudflare.com/fundamentals/api/get-started/token-formats/)): G11.

### 6.2 Detect and suggest

| Finding | What service onboarding says |
|---|---|
| a `cf` or Wrangler login | Replace: scro stores a token in its place |
| a real `CLOUDFLARE_API_TOKEN` | Replace with a narrow token from `scro cloudflare token-url --permission …` (C312) |
| the global key | Remove it, then Change it on Cloudflare, which offers no delete ([keys](https://developers.cloudflare.com/fundamentals/api/get-started/keys/)) |
| R2 keys | uploads alone, with the preset `cloudflare-r2` (CF§7.8) |

A new narrow token's IP filter, set to the scro VM's egress addresses, is the
one bound that holds when a copy leaks (CF§2). `api.cloudflare.com` answers
over IPv4 and IPv6, so a dual-stack scro VM needs both addresses. The vault
page shows them beside the field that takes the key, with what the provider's
filter takes (C-vault-egress-ips). Behind NAT or in a container on a bridge
network, it shows them once `SCRO_EGRESS_IPS` names them for the proxy
process, which a Compose install does in `deploy/compose.local.yml` (#425).

### 6.3 Move

Maya opens the token page, or the one buildbox's
`scro request-key cloudflare --permission …` links (C313), and makes the
token. Then `scro add-key cloudflare --for buildbox` on the Mac: 1 tap.

| Path | Before the gate | With the gate |
|---|---|---|
| `scro add-key`, or a key pasted on a request | no gate | gate `cloudflare`, from the preset (C4) |
| `.env` import, intake | no gate | the Cloudflare flow, one key at a time, with the gate (C357). After an intake `scro import` leaves the token on disk, and the person puts its placeholder there by hand |

Nothing else moves: an OAuth login, the global key, R2 S3 keys,
`cert.pem` or a CI secret. A narrow token replaces each.

### 6.4 Gate setup

1. On Cloudflare's token page: groups, account, zones, the IP filter and an
   expiry. The URL fills only the groups and the name (CF§3). scro never
   narrows the token later.
2. Nothing in the policy at first: no credential map, no listed owners. The
   account comes from the path, or from a zone lookup made with the call's own
   credential (CF§7.1, §8.4), and the defaults decide (CF§8.5).
3. Rules from real asks, often by Stop asking, on the policy page's
   Cloudflare tab (CF§8.7).
4. Or, on the store screen, "Let agents do what this token allows", which
   signs the account's rules right after the store (§6.7).

### 6.5 Clean up

| What | Step | `scro doctor` |
|---|---|---|
| Wrangler login | Delete the reported profile file directly (and revoke the OAuth session in Cloudflare if needed), or run the real absolute Wrangler binary outside scro in a clean environment targeting that config root and profile | the file; withholds a copyable direct-logout command and gives manual cleanup guidance |
| `cf` login | Delete the reported profile file directly (and revoke the OAuth session in Cloudflare if needed), or verify you are running Cloudflare's absolute `cf` binary (not Cloud Foundry's `cf`) outside scro in a clean environment targeting that config root and profile | each file; withholds a copyable direct-logout command and gives manual cleanup guidance |
| Wrangler file holding only a v1 `api_token` | delete it and revoke the token: logout finds no refresh token and keeps it | the file |
| old API token | delete it on Cloudflare once the new one works | copies, by name |
| global key | delete its lines, then Change it | by name |
| `cert.pem` | delete it | yes (C318) |

### 6.6 Check

§3.6, with `scro run -- wrangler whoami` answering, and
`env -i HOME="$HOME" PATH="$PATH" wrangler whoami` finding no login
(inference; CF§10 runs it).

### 6.7 Let agents do what this token allows

Built (P9; C365, C369 to C372, C-cloudflare-store-choice-policy-state). Maya stores the token `buildbox` asked
for with `scro key add cloudflare --for buildbox`. It serves one Worker,
and Maya wants no asks for it.

1. **The store screen, on the vault page.** Every route of §6.3 stores a
   Cloudflare key there: the screen of a credential offer (`scro key add`)
   and of a credential request (a key pasted on it), and the credential
   form, which the `.env` import and the intake send a Cloudflare token to
   (C357). Before the store tap, the pre-store key check (`POST /v1/check-key`)
   reads the token's Cloudflare account and asks the gate whether its active
   Cloudflare policy already allows every store-choice action on that account
   (`GET /v1/internal/cloudflare/store-choice`) (C-cloudflare-store-choice-policy-state).
   - When the account asks before changes (or the policy state is unavailable,
     such as for a multi-account token), "What agents may do" shows the
     current state when known ("This account asks before changes.") and offers
     **Ask me before changes**, picked, or **Let agents do what this token
     allows** (`storeChoiceField`, `proxy/internal/admin/assets/app.js`). The
     allow choice states its full scope directly on the choice — every
     Cloudflare action on that account for every machine holding a key there,
     while locked actions, deleting an Access app, billing, and user profile
     writes stay denied — and links to the Cloudflare policy editor
     (`/policy?gate=cloudflare`) for machine-scoped or read-only rules.
     Neither choice enters `credential.add`: the store tap signs the key alone.
   - When the active policy already allows every store-choice action on the
     token's account, "What agents may do" states that directly ("This account
     already lets agents act without asking (policy vN).", omitting
     `(policy vN)` when no version number is present) with the same scope
     and policy editor link, omits the radio choice, and skips the post-store
     asks warning and sign button.
2. **The hand-over to the gate app.** The vault page cannot sign a policy
   version: the gate process stores drafts only for a session on the UI
   origin, and every tap of a gate ceremony starts from a hand-off (C3).
   When the person picks **Let agents do what this token allows** on an
   account that still asks, once the key is stored, the store screen says
   default asks stay in force until the policy is signed and links "Next:
   sign policy to allow" to `/onboarding/cloudflare/<credential id>` on
   `SCRO_PROXY_UI_ORIGIN` (`storeChoicePath`, `dotenv.js`), the way a
   hand-off goes back to its return path. When the active policy already
   allows actions on that account, no sign button or asks warning is shown.
   Without a UI origin the choice is not shown. Without a session there,
   `/login` signs Maya in and comes back (C234).
3. **The account, from the token itself.** scro never sees Cloudflare's
   token page, where Maya picked the account. The gate app's page reads
   `GET /client/v4/accounts` with the new key through the read-through
   fetch (`readCloudflareAccounts`, `gate/packages/core/src/cloudflare/store-choice.ts`;
   `GET /api/cloudflare/accounts`), a seventh path of
   `SCRO_PROXY_GATE_CLOUDFLARE_FETCH_PATHS`. Any token may call it: the
   OpenAPI gives the operation no permission group (verified,
   `operations.json` at the pin), and `wrangler whoami` reads it. An
   account token lists its one account, which the page takes; a user token
   may list several, and Maya picks one; none leaves nothing to sign. The
   fetch sends no query, so the page reads Cloudflare's first page, 20
   accounts (inference from the API's default `per_page`).
4. **What Maya signs.** The page shows the review of the version: the
   policy in force plus one `allow` rule per action on the account, each
   change with its loophole warning (`CloudflareStoreChoice`,
   `gate/apps/web/src/components/CloudflareStoreChoice.tsx`). "Sign on the
   vault page" hands off `#policy=<draft id>`; the vault page's policy
   ceremony shows the same loosening lines and loophole warnings, and asks
   the loosening confirm before the tap. Then the page reads "Signed.
   Agents do what this token allows, without asking."
5. **What it allows, tested** (`store-choice.test.ts`). One `allow` rule
   on action `*` scoped to the account does **not** skip the asks: the
   policy keeps each action's default rule, which names no account, and
   the `*` rule is narrower in scope but wider in action, so the two tie
   and the stricter mode wins. One rule per action, naming the account, is
   narrower than its default in scope alone and wins. High-impact rows and
   grant caps do not keep anything asking: H requires a single-edit proposal
   with red confirmation and an approval-page review on Stop asking, and a
   grant cap only grants, so `r2.public_write` and `spend.commit`, H and with
   no grant, are allowed too. What still asks or stays denied:
   - locked actions, as in every policy;
   - the `deny` rows, `access.app_delete`, `billing.write` and
     `user.write`, which the choice leaves out (C371);
   - a GraphQL analytics query without a single readable target, and a call
     on a user route or another account, which no rule of the account matches
     (doubt, CF§8.4): these keep their defaults, so the store screen's and
     the page's hints say "still asks" (C372, C-cloudflare-graphql-targets).
6. **Later.** History, a block of the machine and a tightening work as for any
   version: Maya edits the Cloudflare policy, and the key stays as stored.
   The rules name the account, not the key, so they reach every Cloudflare
   key on that account (C372).

Taps: the store tap, then one for the version, plus a sign-in tap when the
browser holds no session: 2 or 3, against 1 for Ask me before changes. The
extra tap signs what agents may do, which only a policy version can.

## 7. Keys stored before a gate

Service onboarding never stores such a key (§2). An upgrade can leave one. Take Sam, who
stores a Cloudflare token today, while the preset has no gate. The record
says "no gate" under its record MAC. When the gate ships, the proxy cannot
add the gate itself, so the key keeps working as it did: deny rules, no gate
(C315). Deny rules a preset adds later reach Sam's key the same way: only at
a Replace or an Edit rules (C317).

Sam's key keeps the old floor too: every method on `/memberships/**` and on
the Pages upload token, so `wrangler whoami`, Wrangler's account prompt and
`wrangler pages deploy` fail (C316, C355). Three things broke for Sam when the
gate shipped. All three are fixed:

- **Replace works.** The form carries the preset's gate and its current
  rules for a credential that skips the gate (`skippedGate`,
  `upgradeRules`, `fillCredentialDialog`,
  `proxy/internal/admin/assets/app.js`; `TestReplaceBeforeGate`, C358,
  C367). The vault page shows C315's notice on Sam's key: "Skips the
  gate `cloudflare`. Edit rules or Replace stores it with the gate."
- **Edit rules works.** It opens on the preset's current rules and adds the
  gate, keeping the token: `credential.set_rules` takes a gate only on a
  credential stored with none, and only the gate its hosts carry (`setRules`,
  `proxy/internal/admin/mutate.go`; `fillRulesDialog`, `setCredentialRules`
  in `app.js`; `TestReplaceBeforeGate`, `TestSetRulesGate`, C366, C368).
- Either way the tap shows the new group and the dropped deny rules, the
  old floor, in red with the second confirmation. The gate now decides each
  of those routes: it allows `GET /memberships` and the Pages upload token
  (`read`, `assets.upload`) and locks the membership writes (`access.grant`,
  `gate/packages/core/src/cloudflare/actions.ts`). The browser check runs
  both paths (`proxy/e2e/browser/browser.mjs`).
- **A gated key beside it works.** On `api.cloudflare.com` the request's
  placeholder picks the one candidate among gated and ungated credentials
  (`byPlaceholder`, `proxy/internal/proxy`;
  `TestCloudflareGatedBesideUngated`) (C348).

A gate that brings its own custody cannot keep an old key working: AWS's
`sigv4`, Google's OAuth root. Its hosts take only credentials of its kind
(`FitsHost`, `terminated.go`), so an old Custom credential there stops
attaching. Its release notes name such credentials.

## 8. Gaps

| # | Gap | Where |
|---|---|---|
| G1 | ~~The intake review offers to store gh's `gho_` token; list it as left behind, "make a fine-grained token"~~ Fixed (C452): `scro import` uploads no gh token and lists gh's login as left behind | `ghSource`, `intake/sources/gh.ts` |
| G2 | ~~Doctor's gh fix leaves `HTTPS_PROXY` set~~ Fixed (C452): the fix is `--no-revoke`, which calls nothing | `fromImportSources`, `doctor.ts` |
| G3 | Doctor reads only the active gh account, and `hosts.yml` never under `GH_CONFIG_DIR` | `runDoctor`, `ghSource` |
| G4 | Doctor notes `~/.ssh/id_*` files and `ssh-agent` keys, but reads no `IdentityFile`. It notes a `credential.helper` that applies to the scro proxy URL (C-machine-token-stays-in-scro) | `doctor.ts` |
| G5 | ~~Doctor reads no harness config that starts an MCP server (`~/.claude.json`, `~/.codex/config.toml`)~~ Fixed (C547): `fromMcpConfigs` flags remote MCP servers, direct or through an MCP bridge (`mcp-remote`, `mcp-proxy`, `supergateway`, `mcp-proxy-for-aws`, `railway mcp`), and real tokens in MCP configs, across the configs of Claude Code, Claude Desktop, Codex, Cursor, VS Code, Copilot CLI, opencode, Gemini CLI, Windsurf, Factory, pi, Zed, Cline, Roo Code, Amp, Continue and Goose, and Claude Code plugins; one for a gated service whose only credentials are placeholders passes, as do loopback URLs, and any other remote MCP server, one whose host is a variable included, is a doctor note. It does not read Amp's VS Code setting `amp.mcpServers` | `doctor.ts` |
| G6 | Onboarding's last step starts the workflow scan and offers chatops discovery as one draft | `Onboarding.tsx` |
| G7 | `scro request-key github --owner`, not refused while the token uses another owner's credential | `keyrequests.go` |
| G8 | Doctor misses `AWS_BEARER_TOKEN_BEDROCK` in its environment | `fromEnvironment`, `intake/sources/aws.ts` |
| G9 | Doctor says `scro import` moves a `.env` `ASIA` pair, which `pairAws` refuses | `fromImportSources` |
| G10 | Doctor says `scro import` moves R2 keys, which the import does not map; `scro key add cloudflare-r2` takes them | `fromImportSources` |
| G11 | Doctor lacks Cloudflare's token prefixes | `prefixes`, `doctor.ts` |
| G12 | ~~No screen shows the scro VM's egress addresses for a token's IP filter~~ Fixed (C-vault-egress-ips): the add, replace and key request screens show the vault egress IPs, each with a Copy button, and how the provider limits a key to them. A Compose install needs `SCRO_EGRESS_IPS` set by hand (#425) | `egressBox`, `SECRET_PAGE_COPY` (`app.js`), `VaultEgressIPs` (`egress.go`) |
| G13 | ~~The import sends only GitHub keys to the single-key flow, so a Cloudflare token fails the seal once the gate ships~~ Fixed (C357): a Cloudflare token goes to the Cloudflare flow | `SINGLE_ONLY` (`dotenv.js`), `PUT_MANY_GATES`, `importRefuses` (`app.js`) |
| G14 | ~~Doctor's Cloudflare fixes say plain `wrangler logout` and `cf auth logout`~~ Fixed: `fromCloudflareLogins` withholds copyable automatic direct-logout commands and instructs deleting the reported profile file or running the verified absolute binary outside scro in a clean environment targeting that config root and profile | `fromCloudflareLogins` |
| G15 | ~~Replace and Edit rules of a gateless key on a now-gated host are refused~~ Fixed: Replace (C358) and Edit rules (C368) store it with the gate and the preset's rules (C367) | `fillCredentialDialog`, `fillRulesDialog`, `setRules` |
| G16 | The AWS credential map is JSON with a typed account id; no form | `AwsPolicyPanel.tsx` |
| G17 | Without a GitHub policy, every sign-in lands on GitHub's `/onboarding` | `landAfterSignIn`, `lib/landing.ts` |
| G18 | No command runs the six steps in order | — |

Proposals, each designed and not built:

- **P1.** `scro setup`, run alone, runs service onboarding on this machine. Today, alone,
  it changes nothing (`setupCommand`, `gate/apps/cli/src/cli.ts`). The
  gate app gains one onboarding page per gate in place of GitHub's alone (G6,
  G16, G17).
- **P2.** On an unmapped AWS credential's first call, the gate reads the
  account in that call's region, and the policy page offers the entry to sign.
- **P3.** `credential.put_many` takes a new `cloudflare` credential, never a
  replace, as C58 does for `aws` (G13). Then the intake seals a Cloudflare
  token and `scro import` puts its placeholder on disk, which the
  single-key flow of C357 leaves to the person.
- **P4.** Replace and Edit rules of a gateless key on a now-gated host give
  it the preset's gate (G15), decided as C366. Built: Replace (C358) and
  Edit rules (C368), each with the preset's current rules (C367).
- **P5.** Doctor's findings carry the preset they belong to, so service onboarding checks
  each service on its own.
- **P6.** Counters, added to `docs/design/telemetry.md` §2 when built: keys
  that skip their host's gate, by gate (added with C358 as
  `credentials_skipping_gate`); unmapped AWS credentials; stores that pick
  "Let agents do what this token allows" (C365), by gate (added with P9 as
  `store_choices`).
- **P7.** `scro request-key aws --region`, shown as proposed on the store
  screen.
- **P8.** Doctor lists an SSO or `aws login` profile only while its cache
  holds a token.
- **P9.** The store screen of a gated service's key offers "Ask me before
  changes", the default, or "Let agents do what this token allows", which
  signs a policy version with one `allow` rule for every action in the key's
  scope (C365). Cloudflare first, scoped to the token's account. Then
  nothing asks, locked actions stay denied, and History and a block of the machine
  keep working. Other gates get it once their designs name the scope.
  **Built for Cloudflare** (§6.7, C369 to C372, C-cloudflare-graphql-targets):
  one rule per action on the account, never `*`; the `deny` rows stay denied;
  GraphQL analytics queries without a single readable target and calls outside
  the account still ask, and the screens say so.

## 9. Terms

`GLOSSARY.md` gains **gated service** and **service onboarding**. A step's
name, such as "gate setup", stays plain words, not a term: "setup" already
names setup lines, the setup line, the setup command and the setup code.

## 10. Decisions and owner questions

Logged:

- C319: the onboarding owner role, the product owner's decision.
- C320: the six steps, the done check, and C315 and C317 as upgrade rules.
- C321: a new narrow key over moving an old one; never a vendor CLI's login
  token.
- C322: logouts run with scro's env unset.
- C357: the `.env` import and the intake store a Cloudflare token through
  the single-key flow (G13).
- C358: Replace of a key stored before its preset's gate carries the gate,
  and the vault page shows C315's notice on it (G15, its Replace half).
- C363: `scro doctor` must pass on every machine, the person's own included
  (Q2, answered).
- C364: service onboarding's last check may call the service once with
  scro's env unset (Q3, answered).
- C365: a gated service's key keeps its gate; the store offers "Let agents
  do what this token allows" instead (Q4, answered; P9).
- C366: keys stored before any later gate follow C315, and Edit rules may
  add the gate (Q1, answered; P4).
- C367: that Replace stores the preset's current rules, not the stored
  ones, the product owner's decision (G15).
- C368: Edit rules adds the gate and opens on the preset's rules (P4,
  built).
- C369: the store choice sits on the vault page's store screen and credential
  form, and the gate app's page signs it after the store (P9, §6.7).
- C370: the gate reads the token's accounts with `GET /accounts`; the person
  picks one when it lists several.
- C371: one `allow` rule per action on the account, never `*`; the `deny`
  rows stay denied.
- C372: GraphQL analytics queries without a single readable target, user
  routes and other accounts still ask, the screens say so, and the rules
  reach every key on the account (partly superseded by
  C-cloudflare-graphql-targets).
- C452: gh's logout runs with `--no-revoke`; `scro import` uploads no gh
  token and lists gh's login as left behind (G1, G2).

Each question as asked, with its answer:

- **Q1.** Do keys stored before any later gate follow C315, and may Edit
  rules add the gate with one tap, keeping the secret? Yes to both (C366).
- **Q2.** May the person keep their own CLI logins on a machine where agents
  run as the same OS user? No: doctor must pass there too (C363).
- **Q3.** May service onboarding's last check call the service with scro's
  env unset? Yes, service onboarding only (C364).
- **Q4.** May a person store a gated service's key without its gate, for a
  key with one use? No: the gate stays, and the store offers "Let agents do
  what this token allows" (C365).

## 11. Scope decisions

Each deliberate:

- Google Cloud (`gcp`, branch `gcloud`) gets its section once its gate lands.
  `agent_docs/roles/onboarding/onboard-a-gated-service/SKILL.md` is the guide
  for it.
- Google Workspace gets no section: `docs/guides/google-workspace.md` walks its
  steps, and `fromWorkspaceLogins` (`gate/apps/cli/src/doctor.ts`) finds the
  logins of `gws` and `gog`.
- No screens: §3's lines say what service onboarding says, not how it lays them out.
- CI credentials are named, not designed: `docs/design/github-actions-setup.md`
  owns them.
- GitHub Enterprise hosts, an import of R2 S3 keys and AWS services outside the sigv4 host
  table are named, not designed.
- The counters of P6 join the counter list when their source is built:
  `credentials_skipping_gate` with C358, `store_choices` with P9; unmapped
  AWS credentials not yet.
