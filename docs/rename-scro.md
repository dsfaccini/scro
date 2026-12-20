# The scro rename: plan

Status: approved and run: steps 1 and 2 of the order of work (C147,
C148). The product owner's decisions (2026-11-25, C145): cram becomes scro,
with K1 to K4 below as recommended. keyp was the first choice, dropped for
its many namesakes and search results; this plan replaces
`docs/rename-keyp.md`. PyPI took a `scro` 0.0.1 upload and the npm org
`@scro` is the product owner's. This file is the map, as `rename.md` is for
the first rename; `rename.md` stays as history.

Size: 500 tracked files, about 4,500 lines naming cram (2026-11-25), outside the frozen
`gate/DECISIONS.md`, `proxy/DECISIONS.md` and the historical
`docs/reviews/`, `gate/docs/canary/`, `gate/docs/reviews/` and
`gate/docs/research/`.

## Rules

1. Every product name in code, binaries, env names, packaging, wire strings,
   UI, CLI, log and doc copy becomes scro, as C9 did for cram.
2. Kept: every string that enters a signature, hash, MAC, challenge, HPKE
   info or stored signed record, byte for byte (list below), and the history
   files above. Earlier `C` entries in `DECISIONS.md` keep their text.
3. Unlike C9, a running deployment migrates instead of setting up again,
   since the first deployment holds a vault. There is no compatibility layer, with one
   exception, the placeholder marker below: no process reads an old name.
4. Old names fail closed. Both processes refuse to start while any `CRAM_*`
   variable is set, and name its new name. A silently ignored old setting
   could open a hole: without `CRAM_PROXY_SELF_ADDRS` read, agents could
   tunnel back to the VM. The proxy process already refuses unknown
   variables under its own prefix (`proxy/internal/config/config.go`), but
   not under another one.

## Map

| Now | After |
|---|---|
| CLI `cram`, MCP server `cram`, skill `gate/skills/cram/` | `scro`, `scro`, `gate/skills/scro/` |
| binaries `cram-proxy`, `cram-proxy-test`, `cram-proxy-testkit`, `cmd/cram-proxy*`; console `cram-gate-admin` | `scro-proxy`, `scro-proxy-test`, `scro-proxy-testkit`, `cmd/scro-proxy*`; `scro-gate-admin` |
| images `cram-proxy:local`, `cram-gate:local`, `cram-caddy-dns:local` | `scro-proxy:local`, `scro-gate:local`, `scro-caddy-dns:local` |
| env `CRAM_PROXY_*`, `CRAM_GATE_*`, `CRAM_AWS_*`; compose `.env` `CRAM_GATE_HOST`, `CRAM_VAULT_HOST`, `CRAM_TAILNET_IP`, `CRAM_HOST_*` | `SCRO_PROXY_*`, `SCRO_GATE_*`, `SCRO_AWS_*`; `SCRO_GATE_HOST`, `SCRO_VAULT_HOST`, `SCRO_TAILNET_IP`, `SCRO_HOST_*` |
| TS packages `cram`, `@cram/*`, `cram-proxy-browser` | `scro`, `@scro/*`, `scro-proxy-browser`. They are workspace-only. The release (C143) publishes `@scro/cli` and `@scro/cli-darwin-arm64`, `-darwin-x64`, `-linux-x64`, `-linux-arm64` on npm, and `scro` on PyPI; the packaging files name them in one place |
| Go module `github.com/dsfaccini/cram/proxy` | `github.com/dsfaccini/scro/proxy`, if the repo is renamed (K1) |
| compose project `cram`, volumes `cram_proxy-data`, `cram_gate-data`, `cram_caddy-data`, `cram_caddy-config` | `scro`, `scro_*`; the migration copies them |
| database `cram.db` | `scro.db`; the migration renames it |
| capability token `cram_{id}_{secret}` | `scro_{id}_{secret}`. The token records carry over, so an old token's id and secret still work with the `scro_` prefix: mint every token again and revoke the old ones |
| agent host `cram.agent` | `scro.agent`; agent machines need the new CLI |
| seam headers `X-Cram-*` | `X-Scro-*`; the proxy drops a client's `X-Scro-*` headers. Both processes change in one commit (`proxy/docs/seam.md`) |
| refusal prefix `cram:`, scrub marker `[cram:redacted]`, `realm="cram"`, `User-Agent` `cram`, `cram-cli/<v>` | `scro:`, `[scro:redacted]`, `realm="scro"`, `scro`, `scro-cli/<v>`; the skill's copy changes in the same commit |
| placeholder defaults: `DEFAULT_PLACEHOLDER = "cram"` and the preset-built `cram-<id>` (`proxy/internal/admin/assets/app.js`, `dotenv.js`), `hf_cram`, `pylf_v1_us_cram`, the CLI's "it contains \"cram\"" (`gate/apps/cli/src/intake/flow.ts`) | `scro`, `scro-<id>`, `hf_scro`, `pylf_v1_us_scro`, "it contains \"scro\" or \"cram\"", by the marker below |
| placeholder marker: a placeholder must contain `cram` (C93, C106) in three validators, `ValidatePlaceholder` (`proxy/internal/store/records.go`), `placeholderValid` (`proxy/internal/admin/assets/vault.js`) and `isPlaceholder` (`gate/apps/cli/src/intake/wire.ts`) | must contain `scro` or `cram`, in all three. The one old name kept: a credential signs its placeholder at `credential.put` (C93), `Validate` checks it when `state.json` loads (`proxy/internal/store/store.go`), so a `cram` placeholder that fails would stop the proxy process loading the vault; and agent machines' `.env` files hold `cram` placeholders that `scro import` must still skip. New placeholders get `scro` |
| cookies `__Host-cram-session`, `__Host-cram-signin` | `__Host-scro-*`; every browser signs in again once |
| `localStorage` prefix `cram.` | `scro.`; each device loses its drafts and its rollback baseline once |
| WebAuthn `rp.name` "cram", CA subject "cram CA", page and push titles "… · cram" | "scro", "scro CA" for a new CA, "… · scro". The RP ID is the vault host and stays, so passkeys keep working |
| persisted GraphQL operation names `Cram*` | `Scro*`; their hashes change, and the tracked `deploy/proxy-gate.env.example` carries the new ones |
| agent machine `~/.config/cram/` and its rc line | `~/.config/scro/`; the new setup command writes it; remove the old line and folder |
| host kit `gate/deploy/host/cram-host`, `/opt/cram`, `/usr/local/sbin/cram-host` | `scro-host`, `/opt/scro`, `/usr/local/sbin/scro-host` |
| every file the kit writes: `/etc/ssh/sshd_config.d/00-cram-host.conf`, `/etc/sysctl.d/90-cram-host.conf`, `/etc/security/limits.d/90-cram-host.conf`, `/etc/systemd/system.conf.d/90-cram-host.conf`, `/etc/apt/apt.conf.d/52cram-host`, `/etc/audit/rules.d/90-cram-host.rules` and its key `cram-env`, `/etc/sudoers.d/90-cram-host-*`, `/usr/local/libexec/cram-host-*`, `docker.service.d/10-cram-host.conf`, `cram-host-agent-net.service`, `/etc/cram-host/`, the nftables table `cram_host_agent` | the same with `scro-host`, `scro_host_agent`, `scro-env`. The migration deletes the old ones: sshd keeps the first value it reads, and `00-cram-host.conf` sorts before `00-scro-host.conf` |
| tailnet tag `tag:cram` | `tag:scro` in the templates; the kit reads the tag from `SCRO_HOST_TAILNET_TAG`, so the first deployment keeps `tag:cram` without re-tagging (K3) |
| the kit's default admin user `cramadmin` (`host/cloud-init*.yaml`) | `scroadmin`; the migration keeps `cramadmin` in `SCRO_HOST_ADMIN` when the old `.env` names none |
| glossary terms cram, cram VM | scro, scro VM |

Kept, signed or hashed: the 13 `egress-broker/v1/…` and `egress-broker/v2/…`
domain labels (`proxy/docs/formats.md`); `cram/v1/body-key`,
`cram/v1/retry-key`, `cram/v1/{gate}-retry` (`cram/v1/aws-retry` among them),
`cram/v1/passkey-offer` and `cram/v1/intake` (the HPKE info); the gate's
canonical forms and the test vectors. The paths `/v1/authorize`, `/v1/fetch`
and `/v1/agent/` carry no name.

Kept, not names of the product: the paths no step moves, the checkout
on the agents' box and the canary deployment
`~/canary/cram-proxy`; the first deployment's hostnames (below); and the history in
dated records, such as "the first run after the cram rename".

## Migrating a running deployment

A new `scro-host migrate-from /opt/cram`, run once from the new tree, which
the person copies to `/opt/scro` first (C148):

1. Writes `/opt/scro/gate/deploy/.env` from the old one with each `CRAM_`
   name turned `SCRO_`, and refuses a name it does not know. It adds
   `SCRO_HOST_ADMIN=cramadmin` when the old file names no admin, and in the
   tailnet model `SCRO_HOST_TAILNET_TAG=tag:cram`. It refuses while
   `compose.local.yml` is in the old tree: the person reads it, then moves
   it over with the scro names.
2. Builds scro while cram runs, so a failed build changes nothing.
3. Stops cram: its containers and network go, its volumes and images stay.
   The vault locks.
4. Copies each `cram_*` volume into a new `scro_*` volume, and renames
   `cram.db` to `scro.db` in the gate's.
5. Moves the old kit's sudoers files to the new names, since `install`
   writes none, and deletes its audit rules file, since auditd refuses a
   rule twice and the loaded rules stay until `install` loads the new file.
   Then it runs `install`, which writes the new files and starts scro. Only
   then it deletes every other file the old kit wrote, so the hardening
   never lapses.
6. Leaves `/opt/cram` without its `.env`, and the old volumes, for a
   rollback: `migrate-from /opt/cram --rollback` stops scro, writes the old
   `.env` back from the new one, unless a migration that stopped early left
   it, and starts cram on its old volumes; it refuses while
   `compose.local.yml` is only in the new tree. scro's volumes stay, and a
   later migration refuses until the person removes them.
   `migrate-from /opt/cram --finish` deletes cram's volumes, the images
   compose built for it, and its tree.

Then the person unlocks the vault, signs in again, mints every capability
token again, and on each agent machine runs the new setup command and
installs the `scro` CLI and skill. Passkeys, credentials, the policy and the
audit log carry over. It gets a VM rehearsal before the first deployment, as the kit did.

## The hostnames

The first deployment keeps its UI and vault hostnames, which name cram.
Moving them later costs:

- **The UI origin** alone: every browser signs in again, and the phone's
  Web Push subscription and home-screen app are made again. The person also
  changes the DNS record, `install --gate-host`, and the certificate Caddy
  gets. Passkeys keep working, since they bind to the vault host.
- **The vault host**: it is every passkey's RP ID, so a new one invalidates
  every passkey, and only passkeys open the vault key. That means a new vault
  (`proxy/docs/deploy.md`, "Lost passkeys"): a new setup code and passkeys,
  every credential stored again, every capability token minted again with
  the new proxy host, and the policy signed again by the new passkeys. Then
  DNS, `install --vault-host` and the certificate. The proxy process has no
  move between RP IDs, and this plan adds none.

## Order of work, once approved

1. One series on `main`, gate and proxy together, since the seam headers,
   the token format and the agent host change on both sides. Each commit
   passes `bun run check` and `make check`; the last also passes seam e2e,
   `bun run browser`, `make browser` and both e2e suites. The CLI's root
   command becomes `scro`, so `scro --version` prints `scro v<version>`, and
   `gate/apps/cli/src/bin.ts` stays where the release build reads it. The
   migration gets a VM rehearsal before the series lands.
2. The `DECISIONS.md` entry, numbered at the final rebase: "The product
   owner's decision (2026-11-25): cram becomes scro. `docs/rename-scro.md` is
   the map. No compatibility layer; old `CRAM_*` names fail closed; running
   deployments migrate with `scro-host migrate-from`. A placeholder contains
   `scro` or `cram` (amends C106): stored credentials sign theirs."
3. K1: the GitHub repo rename to `dsfaccini/scro`, then `git remote set-url`
   in each checkout. The repo stays private: a rename keeps visibility, and
   `gh repo view --json visibility` must read `PRIVATE` after it. It comes
   before the first release tag, since the npm packages name the repo.
4. The owner's host kit: `cram-host/` becomes `scro-host/`, with every
   reference to it.
5. The first deployment: the migration, at a time David can tap.

## Decisions, approved as recommended (2026-11-25)

- **K1. Rename the GitHub repo** `dsfaccini/cram` to `dsfaccini/scro`, and
  the Go module path with it. Recommend yes: GitHub redirects the old URL, so
  existing clones keep working until their remotes change.
- **K2. A migration, no compatibility layer**, with old names failing
  closed. Recommend yes: one deployment exists, and a dual-name window would
  leave both names in every file.
- **K3. Keep `tag:cram` on the first deployment**, behind `SCRO_HOST_TAILNET_TAG`. Recommend
  yes: the tag lives in the live tailnet policy and on the node, outside this
  repo, and nothing is gained by changing both on a running deployment.
- **K4. Rename after the first deployment's custody transfer.** Recommend after: the
  transfer need not wait for a change this size. The cost is one more vault
  lock and minting every capability token once more.
