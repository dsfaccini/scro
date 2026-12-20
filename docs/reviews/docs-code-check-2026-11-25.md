# Docs against code, 2026-11-25

Checked at `a3a9a3a`. The docs a person or their assistant follows to deploy scro and set up an agent machine were compared with the code, and edited where they differed. No code changed.

"Verified" means read in the code, or run, this session. "Not verified" marks what was not checked.

**Docs in scope:** `README.md`, `gate/README.md`, `proxy/README.md`, `gate/docs/getting-started.md`, `gate/docs/deploy/{README,vm,tailnet,fly,unsupported}.md`, `proxy/docs/deploy.md`, `gate/skills/scro/SKILL.md`, `gate/apps/cli/packaging/README.md`, and `proxy/docs/how-it-works.md`, which the two READMEs link as the starting point.

**Code read:**

- The CLI: `gate/apps/cli/src/{cli,client,operations,format,mcp}.ts`, `src/intake/flow.ts`, `src/intake/sources/`, `src/setup/`, `packaging/`.
- The vault page: `proxy/internal/admin/assets/{index.html,app.js,vault.js,dotenv.js}`.
- The host kit: `gate/deploy/host/` and `gate/deploy/{compose.yml,tailnet.yml,Caddyfile,.env.example}`.
- The proxy process: `proxy/internal/config/config.go`, `proxy/internal/proxy/{proxy,refusal}.go`, `proxy/cmd/scro-proxy/main.go`, `proxy/internal/presets/presets.go`, `proxy/Dockerfile`.
- The gate's pages and messages: `gate/apps/web/src/routes/{login,onboarding,index,approvals.index}.tsx`, `src/components/{Onboarding,ApprovalDecision,AgentBlock}.tsx`, `src/server/authorize/flow.ts`, `src/server/github/answers.ts`, `src/server/gates.ts`.

## 1. Disparities, and what changed

Each row names the doc, what it said, the code that proves otherwise, and the edit.

| # | Doc | It said | The code | Edit |
|---|---|---|---|---|
| 1 | `gate/docs/deploy/vm.md`, "Install the scro CLI"; `gate/docs/getting-started.md` step 5; `gate/README.md`, "Use it" | The CLI comes only from a bun build in a checkout, copied with `scp`. | `gate/apps/cli/packaging/names.json` and `.github/workflows/cli-release.yml` publish `@scro/cli` to npm and `scro` to PyPI, command `scro`; `packaging/build.py` `PLATFORMS` gives the four platforms. | `npm install -g @scro/cli` or `uv tool install scro` is the default, with `npx @scro/cli` and `uvx scro`; the bun build stays as the source path. |
| 2 | `gate/docs/deploy/vm.md` step 4.6 | "**Lifetime**: 1 hour to 7 days." | `TTL_CHOICES` and `durationField.setCap` in `app.js`: 1 h, 8 h, 1 d, 3 d, 7 d, then the cap, "30 d (maximum)" with the default `SCRO_PROXY_MAX_TOKEN_TTL` (`config.go`), then "Custom…" from 1 min. `DEFAULT_TTL_S` preselects 1 h. | The step names the start, the cap and Custom. |
| 3 | `gate/docs/deploy/vm.md` step 4.6 and "Operate"; `gate/docs/deploy/README.md` custody step 5 | The labels **Setup command for the agent machine** and **Command that writes the proxy CA**, as text to tap or find. | `codeBox` in `app.js` puts both strings in `aria-label` only. The visible text is the copy icon's title, "Copy the setup command" and "Copy the CA command", and the paragraph "After the proxy CA changed, such as a rotate:" (`caSection`). | The steps name the copy icons and that paragraph. |
| 4 | `gate/docs/deploy/vm.md` step 5.2.1 | The step shows "You have N passkeys." and, with one, the button. | `BackupPasskey` in `gate/apps/web/src/components/Onboarding.tsx` shows the sentence only with two or more, the button only with fewer. | Reworded. |
| 5 | `gate/docs/deploy/vm.md` step 3 | "When a second run would restart the proxy process, which locks the vault, it says so." | `cmd_install` in `gate/deploy/host/scro-host` calls `warn_proxy_restart` without `source`, so it warns only when `proxy_settings_changed` sees a new compose config hash. A changed proxy source in the tree rebuilds the image and recreates the container with no warning. Only `cmd_upgrade` compares the source. | The doc says which case `install` reports. The code gap is §3.1. |
| 6 | `gate/docs/deploy/vm.md`, "Operate", backups | "`scro_gate-data` (policy, passkeys, audit log) and `scro_proxy-data` (ciphertext only)." | The gate keeps no passkeys (`gate/apps/web/src/server/db/sqlite.test.ts`, "migrates a new database"). The proxy's data directory holds `state.json` with the passkey list, `audit.jsonl`, and `ca.key`, which `proxy/internal/ca/ca.go` keeps as plaintext PKCS #8. | Each volume's contents named as they are. |
| 7 | `proxy/docs/deploy.md`, "Operations" | "Back up `/data`. It holds ciphertext only." | Same as row 6: `ca.key` is not encrypted. | Says so. |
| 8 | `gate/docs/deploy/vm.md`, "Operate", "From cram" | The commands use `$H`, which step 3 sets to `scroadmin@…`. | `migrate` in `scro-host` keeps the cram admin: `env_set SCRO_HOST_ADMIN cramadmin` when the old file names none. `scroadmin` does not exist on that VM. | The bullet says which user `$H` is there. |
| 9 | `gate/docs/deploy/README.md`, "An agent user on the scro VM" | `install --agent-user NAME`, "with keys from" `set-agent-key NAME`. | `preflight` refuses `install` until the agent user exists with a key; `set_keys agent` creates the user and writes `SCRO_HOST_AGENT_USER`, so `install` then needs no flag. | The order is `set-agent-key`, then `install`. |
| 10 | `gate/docs/deploy/README.md`, "What install hardens" | auditd watches "both `.ssh` folders". | `setup_audit` watches root's, the admin user's and, when there is one, the agent user's. | Names the three. |
| 11 | `gate/docs/getting-started.md`, "What expires", capability token row | An expired token gets 403 "capability token expired or revoked". | `Token.Accepts` (`proxy/internal/store/token.go`) fails an expired token at the `CONNECT`, which answers 407 with `tokenRefusal`, "capability token missing, unknown or expired" (`proxy/internal/proxy/proxy.go`). The 403 comes from `verifiedToken`, only on a connection opened before the expiry. | The row gives both. |
| 12 | `gate/docs/getting-started.md` step 3 | "Enter the setup code from the proxy process's log." | With the host kit, which step 2 installs, `sudo scro-host setup-code` (`cmd_setup_code`) reads the log and prints only a code that is still valid, as `vm.md` step 4.1 says. | Names the command. |
| 13 | `proxy/README.md`, "Run it" | `GH_TOKEN=scro-github-main`, "from the preset and its id". | The page assigns every id (`assignCredentialId` in `vault.js`, C149): `github-` and 8 random characters. `credentialPlaceholder` in `dotenv.js` joins the preset's placeholder, `scro`, and that id. `github-main` can no longer be an id. | `scro-github-k3n9x2ab`, as `vm.md` has it. |
| 14 | `proxy/docs/how-it-works.md`, "One product, two processes" | `OPENAI_API_KEY=scro-openai`. | Same as row 13: `scro-openai-` and the suffix. | `scro-openai-7hq4m2wz`. |
| 15 | `proxy/README.md`, `proxy/docs/deploy.md` "Lost passkeys", `proxy/docs/how-it-works.md` step 2 | `docker logs scro-proxy \| grep setup_code`. | `serve` in `proxy/cmd/scro-proxy/main.go` logs to stderr, and `docker logs` keeps stderr apart, so `grep` filters nothing. Run this session against a container that writes the line to stderr: the pipe matched 0 lines, `2>&1 \|` matched 1. `docker compose logs` merges both, so `vm.md`'s by-hand command is right; also run. | `docker logs scro-proxy 2>&1 \| grep setup_code`. |
| 16 | `proxy/docs/how-it-works.md`, "One product, two processes" and "What changes next" | "GitHub's gate is the only one built"; the AWS gate and `scro import` are "not built yet". | `gate/apps/web/src/server/gates.ts` serves `githubGate` and `awsGate`; `importCommand` in `gate/apps/cli/src/cli.ts` is `scro import`. | Both statements corrected; "What changes next" keeps only what is not built. |
| 17 | `proxy/docs/deploy.md`, "Running the preset `aws`" | "Until the gate process runs the gate `aws` … every request through such a credential gets `503`." | Same as row 16: the gate process runs it. | The 503 is now described as what a gate process without that gate causes. |
| 18 | `proxy/docs/how-it-works.md` step 4 | `scro import` finds "`.env` files, AWS profiles, the `gh` token and other tools' configs". | `sources` in `gate/apps/cli/src/intake/sources/index.ts`: `env`, `aws`, `gh`, nothing else. | "and other tools' configs" removed. The vault page says the same; §3.2. |

No safety step was removed, softened or added. Rows 5, 6, 7 and 11 change how a step or a risk is described, to what the code does.

## 2. Checked and found to match

- **`gate/skills/scro/SKILL.md`.** Every command, flag and exit code against `cli.ts` (`canExitCodes`, `waitExitCodes`, the `wait` and `import` flags); the MCP tool names against `Tool.make` in `mcp.ts`; each proxy message in "Act on every proxy message" against `refusals` in `proxy/internal/proxy/refusal.go`; the gate messages against `flow.ts`, `github/answers.ts`, `aws/answers.ts`, `frozen-branches.ts`. No edit.
- **`gate/apps/cli/packaging/README.md`.** Install lines, platforms and commands against `build.py` and `launcher.js`. No edit.
- **The vault page steps in `vm.md` step 4**, label by label against `index.html` and `app.js`, apart from rows 2 and 3.
- **The setup command and its lines** in `proxy/README.md` and `vm.md` step 6 against `setupLines`, `setupCommand`, `SETUP_VARIANTS` and `PRINT_LOAD_HINTS` in `app.js` and the `Setup` lines of `GitHub()` in `presets.go`.
- **The gate's pages in `vm.md` step 5** against the routes and components listed above, apart from row 4.
- **Every `scro-host` command, flag and behavior** in `README.md`, `vm.md` and `tailnet.md` against `scro-host`: `install`, `set-admin-key`, `set-agent-key`, `set-admin-password`, `set-dns-token`, `setup-code`, `reset`, `rotate`, `upgrade`, `check`, `compose`, `migrate-from`. "What install hardens" against the `harden_*` functions.
- **The environment table in `proxy/docs/deploy.md`** against `Parse` in `config.go`: names and defaults.
- **Lifetimes:** the 12 h and 7 d session, 30 d notifications, 1 h pending approval, 15 min retry, 15 pending approvals, 6 h repeat of lock alerts, against `sessions.ts`, `push-subscriptions.ts`, `packages/core/src/approval.ts`, `authorize/flow.ts`, `notify/lock-alerts.ts`.
- **`fly.md`:** only the names it takes from this repo (env variables, the Caddyfile's upstream variables, the Dockerfile path, the image user). Fly's own behavior is not verified, as the guide says.

## 3. Code issues, not fixed

1. **`install` does not say when a changed proxy source will restart the proxy process.** `cmd_install` in `gate/deploy/host/scro-host` calls `warn_proxy_restart` with no argument. C124 says `install` reports a source change as `upgrade` does. A tree edited in place, such as a second `tar -x` over `/opt/scro` followed by `install`, locks the vault unannounced. Read in the code, not run.
2. **The vault page names sources `scro import` does not read.** The intake step in `proxy/internal/admin/assets/index.html` says it "finds the API keys in .env files, AWS profiles, gh and other tools' configs". `gate/apps/cli/src/intake/sources/index.ts` has three sources.
3. **The vault page's placeholder example predates vault-assigned ids.** The "Placeholder names" hint in `index.html` gives "such as scro-openai", and so does the comment on `credentialPlaceholder` in `dotenv.js`. Since C149 the value is `scro-openai-` and 8 characters.
4. **Onboarding's prefill by owner name can no longer match a new id.** `namesOwner` in `gate/apps/web/src/components/Onboarding.tsx` matches an id that ends in the owner, such as `github-acme`. Ids are now `github-` and random characters, so the branch fires only for a credential stored before C149. `vm.md` step 5.2.3 describes it as the code has it.
5. **The CLI's root description names GitHub only.** `scro` in `cli.ts`: "the GitHub policy gate between this agent and GitHub". `scro approvals` and `scro wait` also serve AWS approvals, as the skill says.
6. **The setup command has no visible caption.** Row 3: `codeBox` gives its label to screen readers only, so a sighted person has only the step's sentence and the icon's tooltip to name it by.

## 4. Details specific to the owner's deployment

Listed, not changed. A search of the in-scope docs for the owner's GitHub login, his machines' names, his name, an email address, a tailnet address (100.64.0.0/10) and any other IPv4 literal found **no real hostname, address, email or account id**. Example values are documentation ranges and stand-ins: `203.0.113.7`, `198.51.100.20`, `example.com`, `100.x.y.z`, the compose subnet `172.30.0.0/24`, `acme`, `laptop-claude`, `you-proxy.fly.dev`.

What would still read as out of place on a public site:

- **The first deployment's history.** `gate/docs/deploy/vm.md`, "First deployment, 2026-11-25": a rebuilt Hetzner VM set up by an agent as root, an iPhone and a Mac, `gh` 2.105.0, a 91 MB CLI build, Face ID, 24 s for the certificates. `gate/docs/deploy/tailnet.md` repeats it in "How this guide was checked", and cites it in step 3 (the old outbound firewall list of TCP 80, 443, 6543 and UDP 123), step 4 (the token's "Cannot use the access token from location" answer) and step 6.3. `vm.md` step 5.3 cites it too.
- **The rehearsal's record.** `vm.md`, "How this guide was checked": commit `12276ab`, a KVM VM, `gh` 2.105 and git 2.43. `gate/README.md`, "Rehearsed on a VM". `gate/docs/deploy/fly.md`: "The machine that wrote this guide has no Fly account."
- **The cram migration.** Only the owner's deployment ran cram. `vm.md`, "Operate", "From cram": `/opt/cram`, `cram-host`, `cramadmin`, `tag:cram`. `proxy/docs/deploy.md`, "Environment": the refusal of `CRAM_…` variables. The "formerly canupls" and "formerly egress-broker" notes in `README.md`, `proxy/docs/how-it-works.md`.
- **Version history no public reader has.** `gate/docs/getting-started.md`: "a proxy process older than proxy D123", "a proxy process with credential groups (proxy D106)". `tailnet.md`, "Operate": "A deployment older than C128".
- **Provider choices.** Hetzner console URLs in `gate/docs/deploy/README.md` custody step 2 and `vm.md` step 1, with `<project id>` and `<server id>` as placeholders. Cloudflare and Tailscale console URLs in `README.md` and `tailnet.md`. These name the owner's providers, not his accounts.
- **Internal references.** Decision ids throughout (`C126`, `proxy D124`, `gate D254`), and links to files outside the published set: `docs/backlog.md`, `docs/rename-scro.md`, `gate/docs/design/scro.md`, `agent_docs/canary.md`, `proxy/PRODUCT.md`.
- **Two linked files that do hold the owner's details**, both out of scope: `docs/rename-scro.md`, "The hostnames", has the deployment's two real hostnames and the VM's name; `docs/backlog.md` names the VM.
- **The repository's owner.** The docs copy scro with `git archive` from `~/scro`, a checkout of a private repository. The npm packages will carry that repository's URL: `repository()` in `gate/apps/cli/packaging/build.py` reads it from `origin`. The Go module path in `proxy/go.mod` carries the GitHub login.

Outside the scope, seen in passing: `AGENTS.md`, `proxy/STATUS.md` and `gate/OVERNIGHT.md` name the owner; `gate/docs/canary/` holds logs with a real GitHub repository's URLs; `gate/apps/web/src/components/components.test.tsx` uses the owner's login as a test value.

## 5. Scope decisions

Each is deliberate.

- **No `DECISIONS.md` entry.** The edits make docs match code. The registry install as the default is C143 and C146.
- **QR-prefilled mint links and `scro run` are not documented.** Another worker holds them.
- **`gate/skills/scro/SKILL.md` and `gate/apps/cli/packaging/README.md` are unchanged.** They matched.
- **`proxy/docs/how-it-works.md` was edited** although the task's list does not name it: both READMEs send a new reader there first.
- **`proxy/docs/intake.md`, `docs/rename-scro.md` and `gate/docs/actions.md` were not checked.** The first two are design records; the third is a reference a check reads (`.github/workflows/gate-ci.yml`).
- **The first-deployment and rehearsal narratives stay**, §4. They are history, not instructions.
- **`vm.md` step 7's quoted deny message** runs two lines of `intent-facts.ts` together with a period. Left as it is.
- **The vault page's own text was not changed** where it differs from the CLI, §3.2 and §3.3: it is code.

## 6. Not verified

- **That the packages are on npm and PyPI.** The docs now install from them. No registry was queried.
- **Anything on a phone, a real VM, Fly, GitHub or AWS.** Everything here is from reading the code, plus the two `docker logs` runs in row 15.
- **§3.1** was read, not reproduced on a VM.
- **The gate's passkeys page and notification settings** ("stop the device on the passkeys page" in `getting-started.md`) were not read.
- **Sizes and timings** the docs quote: the CLI's 90 to 110 MB, install's two minutes.
