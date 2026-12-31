# Upgrade robustness

How scro survives its own upgrades and restarts without losing what agents
asked for, and how an upgrade restarts only what changed. Built, except sealed
request records (Q2, not now) and split upgrades (Q11, no): the restart check
(§3.1, step 1; C442); agents wait through restarts and window-end locks (§3.3,
§3.5; C443, C484); part of §3.5's hints (C385); Caddy only on change (§3.2,
step 4; C441); the ordered restart, graceful stop, build id, planned-restart
label, fetch-lists reload, approved retry window and rollback (§3.2 to §3.6;
C484). §7 lists the owner's decisions.

Read at `origin/main` `b1b04f7` on 2026-11-26; the first deployment ran v0.3.2
(`094be31`). Terms are in `GLOSSARY.md`; §6 proposes new ones.
"Inference" marks a claim nobody checked.

## 1. What was lost on 2026-11-26

The owner upgraded the first deployment from `045d15e` to v0.3.2 (`094be31`) with
`sudo scro-host upgrade < ~/scro.tar`, then
`sudo scro-host upgrade --apply && sudo scro-host check`. The proxy
process's source changed, so `--apply` restarted it, which locked the vault,
and the owner unlocked it. Agents on buildbox, all under machine name `buildbox`,
kept asking.

### 1.1 Timeline (UTC)

Approval times come from `scro approvals --json` on the agents' box
(`createdAt`; `deadline` is 1 h after a pending approval opened, 15 min after
an approval). Agents A, B and C are Claude sessions on buildbox (§1.4), and
their output comes from those transcripts.

| Time | What happened |
|---|---|
| 22:19:27 | Agent B asks `tag.delete dsfaccini/pydantic-ai tag verify-tag-gate-1`: `apr_Xbd6j9lbSubprEGa`. The 90 s hold ends with "is waiting for approval". |
| 22:20:58 | Agent B asks the same for `verify-tag-gate-2`: `apr_UYKQqm24450gn2Eh`. Same. B runs `scro wait` on each, gate-1 first. |
| 22:24:04.9 | The owner approves `apr_UYKQ…` (its deadline is 22:39:04.9). |
| 22:24:05.5 | Agent A pushes commit `9efd655d` to `acme/notes` `main`: `apr_nE8GsBQzSnCBgXxk` opens and the push holds. |
| 22:24:06 to 22:24:11 | The proxy process stops. A's held push dies without an answer, and its `git fetch` prints "Failed to connect to github.com port 443 via vault.example.com after 98 ms: Could not connect to server". B's two waits exit 1 with "Could not reach scro at https://scro.agent: ECONNREFUSED … Set HTTPS_PROXY to the proxy process (with your capability token) and SSL_CERT_FILE or NODE_EXTRA_CA_CERTS to the proxy CA." |
| 22:24:15 to 22:24:18 | The new proxy process answers, locked: A's two retry pushes and agent C's label read get `503` "scro: vault locked; ask the person to open an unlock window on the vault page". |
| by 22:24:24 | The owner has unlocked: a read through the proxy goes through at 22:24:24. |
| 22:24:29 | A stops GitHub work, as the skill's `vault locked` row says, and reports "committed locally, not pushed". It never learned `apr_nE8G…`. |
| 22:24:38 | B notices and reruns its waits by hand, gate-1 first, for up to 10 min. |
| 22:26:28 | C's manager tells C to retry; C pushes at 22:28. |
| 22:34:42 | B's gate-2 wait returns approved and the delete goes through: 10.5 min after the approval, 4.5 min before it would have expired. |
| after the upgrade | The owner opens the pre-upgrade `tag.delete` approval: the gate app lists it as waiting, and the vault page refuses it with "scro no longer has this request". |
| 22:39 | `apr_Xbd6…` and `apr_nE8G…` are still `pending`. Neither can be approved, and neither agent will send its request again. They expire at 23:19 and 23:24. |

### 1.2 What was lost

1. **Every approval pending at the restart became unapprovable.** Two of
   them: `apr_Xbd6…` (gate-1's delete) and `apr_nE8G…` (A's push). The
   gate app still lists both as waiting, and the agent API still says
   "pending: the person has not decided". The vault page refuses each with
   "scro no longer has this request, so it cannot be approved." Each stays
   so until its hour runs out, unless its agent sends the same request
   again, and neither will: B waits for the approval before it resends, and
   A stopped.
2. **A held request lost its answer.** A's push was held when the proxy
   process closed its connection. A got a connection error with no approval
   id, so it never knew `apr_nE8G…` existed.
3. **Waits broke.** B's `scro wait`s exited 1 six seconds after the owner
   approved gate-2. B recovered only because it read its own failed output
   and reran the loop.
4. **Requests in the lock asked nothing.** A's and C's requests between
   22:24:15 and the unlock were refused before the gate, so they opened no
   approval. Both agents stopped, as the skill says. C resumed when its
   manager re-dispatched it; A had not resumed at 22:39.

Nothing in the gate's store was lost: every approval, grant and decision is
in `scro approvals`. What broke is the link between a pending approval and
the request it approves, and the agents' hold on their place.

### 1.3 Why

| # | Today | Where |
|---|---|---|
| R1 | An approval has two halves. The gate's half is the approval row, in SQLite on the `gate-data` volume, naming the `request_id` of the latest call that opened or joined it. The proxy's half is the **request record** of that call, in the proxy process's memory only, 1 h plus the gate timeout. | gate: `approvals` table, `gate/apps/web/src/server/approvals/store.ts` (`request_id`, `joined`); proxy: `Table` in `proxy/internal/requests/requests.go` ("the bounded in-memory table") |
| R2 | The vault page approves only against the request record: it reads `GET /v1/requests/{request_id}` and refuses when the record is gone. A restart drops every record. | `ceremonyChecks` in `proxy/internal/admin/assets/app.js`; `requestRecord` in `proxy/internal/admin/requests.go`; C19 |
| R3 | A retry that joins a pending approval names its own call's `request_id`, so a resend revives the approval. `proxy/docs/design/ui-merge.md` §4 and the comment in `ceremonyChecks` say the retry "opens a new approval"; the code joins the pending one. | `openApproval` (`findPending`, `join`) in `gate/apps/web/src/server/authorize/flow.ts`; `joined` in `approvals/store.ts` |
| R4 | Nothing tells either side the record is gone. The approval stays `pending` for its full hour; the queue says "agent stopped waiting; approving lets one retry through within 15 min", and the agent API says "the person has not decided". | `pendingTtlMs` in `gate/packages/core/src/approval.ts`; `QueueItem.tsx`; `gate/apps/web/src/server/agent/approvals.ts` |
| R5 | The skill's flow resends only after an approval: "On approved, send the exact same request again". An agent waiting on a dead approval waits for the hour. | `gate/skills/scro/SKILL.md`, "When the person must approve" |
| R6 | On SIGTERM the proxy process closes every connection at once, held calls included. | `Run` in `proxy/internal/server/server.go` (`px.Close()`); `Close` in `proxy/internal/proxy/proxy.go` |
| R7 | The gate process's SIGTERM answers each held call with its approval id ("is waiting for approval … (approval apr_…)"), and the approval stays pending. That answer reaches the agent only through a proxy process that still runs. | `stopOnSignal` in `gate/apps/web/src/server/shutdown.ts`; `endHolds` in `approvals/signals.ts`; `authorize/end-holds.test.ts` |
| R8 | `upgrade --finish` runs `compose up -d proxy gate`, which recreates both at once, and `compose.yml` declares no order between them. So the proxy can close before the gate's answers pass (inference: the order at 22:24 was not observed). | `cmd_upgrade` in `gate/deploy/host/scro-host`; `gate/deploy/compose.yml` (no `depends_on`) |
| R9 | `scro wait` ends at the first failed call, and a failed connection's hint blames the setup. | `waitForApproval` in `gate/apps/cli/src/operations.ts`; `proxyHint` in `gate/apps/cli/src/client.ts` |
| R10 | While the vault is locked the proxy process refuses every request on a terminated connection before it asks the gate, the agent host's calls included, so a request opens no approval and `scro wait` cannot read one. | `serveRequest` and `verifiedToken` in `proxy/internal/proxy/terminated.go` and `proxy.go` (D48) |
| R11 | The skill's `vault locked` row says "Otherwise stop GitHub work", and nothing tells an agent the vault opened again. | `gate/skills/scro/SKILL.md`, "Act on every proxy message"; C55 |
| R12 | Two risks this upgrade did not hit. An approved request's 15 min to retry run through the outage (B had 4.5 min left). The gate's batched approval notices live in memory, so a gate restart drops a notice still waiting to go out, up to 60 s. | `approvedTtlMs` in `approval.ts` (D27); `ApprovalNotices` in `gate/apps/web/src/server/notify/approval-notices.ts` |

### 1.4 What I could not check

I had no root or Docker on that VM. Not checked:

- when each container restarted, and whether the gate process stopped
  before or after the proxy process;
- whether a notice was dropped, and which taps the vault page refused
  besides the one the owner reported;
- the request records themselves.

The owner can read them with
`sudo scro-host compose logs --since 2026-11-26T22:15:00Z proxy gate`, where
the proxy process logs each request's decision, and
`sudo scro-host compose ps`.

The agents' sessions were read on their box. B's rerun loop printed its
result to its task output, read at 22:39.

## 2. What restarts a process today

| Change | Restarts | Must it? | Where |
|---|---|---|---|
| The proxy's build inputs: Go code, `go.mod`, the vault page | proxy, which locks the vault | Yes: a new binary needs a new process. The vault page is embedded in the binary. | `proxy/Dockerfile`; `//go:embed assets` in `proxy/internal/admin/page.go` |
| Only docs or tests under `proxy/` | `upgrade` says the proxy restarts. `--apply` rebuilds the image, and when the compose that built the running image builds it, it comes out with the same id, so compose keeps the container | No. The message is wrong: it diffs the whole folder. A rebuild after a docs-only change kept the image id (real Docker, 2026-12-02). | `diff -rq "$SCRO/proxy" …` in `cmd_upgrade`; `build_changed` in `scro-host`; C124, C441 |
| Nothing in an image's build inputs, such as a second `install` | nothing: the kit builds only an image whose build inputs changed since it built it | No. compose writes its own version into every image it builds, so a rebuild by another compose gets a new image id, and compose recreates the container. `install` upgrades compose. | `build_changed` in `scro-host`; C441 |
| The fetch lists in `gate/deploy/proxy-gate.env.example`, generated from gate code | proxy, through its compose config hash | No: the lists can be reloaded (§3.3), except from one release's deploy bundle to another's, whose proxy image differs. This upgrade changed them (C182's `/repos/*/*`). | `env_file:` in `compose.yml`; `parseGates` in `proxy/internal/config/config.go` |
| Other proxy compose settings | proxy | Yes: the proxy reads its environment at start. | `proxy_settings_changed` in `scro-host` |
| Anything in `gate/` | gate, on every upgrade, since `version.ts` changes with every commit, and a release's image with its tag | Yes, and it is cheap. | `gate/apps/web/src/lib/version.ts` (`export-subst`); `gate/docs/deploy/vm.md`, "Operate" |
| Caddy's Caddyfile, image or compose settings | Caddy, so both person-facing hosts drop briefly | Yes: Caddy reads its Caddyfile only at start. | `start_caddy` in `scro-host`; C441 |
| `rotate`, `reset`, a reboot, a crash, a Docker minor or major upgrade | all | Yes. | `scro-host`; `gate/docs/deploy/tailnet.md`, "Operate" |

Every tagged release so far changed the proxy's build inputs:
`git diff --name-only v0.3.1..v0.3.2 -- proxy/cmd proxy/internal proxy/go.mod proxy/Dockerfile`,
less tests, lists 6 files, and each earlier pair of tags lists 7 to 20. So
today every release restarts the proxy, and every release locks the vault.
Cutting restarts helps between releases; making a restart lossless helps
every time.

## 3. Design

An ask is durable: its approval row survives any restart, and a retry finds
it by fingerprint, since the retry key derives from the seam secret
(`GLOSSARY.md`, "retry key"). So a restart loses nothing if three things
hold:

- each pending approval keeps both halves, or ends with an outcome both the
  person and the agent read;
- each agent with a call in flight gets an answer: its approval id, or
  "nothing was asked; send it again";
- each agent waits for scro to come back instead of stopping.

On top: restart the proxy only when it must, and make the unlock after it
one prompted tap.

### 3.1 The two halves of a pending approval

**End the gate's half when the proxy's half is gone: the restart check.**
After every proxy start the gate process sees, and once at its own start,
it checks each pending approval of every gate against the proxy process, as
soon as the vault is unlocked: while it is locked the person cannot approve
anyway (C178), and sealed records (below) come back only at the unlock.
Built (C442) without seeing the start: the gate reads every pending
approval's record at its start and every 15 s, and the read answers only
while unlocked. Every proxy start locks the vault, so the check runs within
15 s of the unlock, also after a lock shorter than the vault state read's
minute.

- The fetch listener gains a request record read, with the seam secret:
  `GET /v1/request-records/{request_id}` answers whether the proxy process
  holds that record. It returns no member of the record. Seam change,
  `proxy/docs/seam.md`.
- The gate ends each approval whose record is gone, unless a retry joined it
  since the read: `Expire` with reason `restart` on the approval's state and
  `approval.expire` with that reason (`approvals/restart-check.ts`). It
  expires rather than settles: `settled` means a grant or a policy version
  let the request through (C191).
- The person reads, in the queue and on the activity page: "Ended: scro
  restarted before you decided, so it no longer has the request. The agent's
  next try asks again." Built on the approval's page, which the queue and the
  notice open, and on the History page (C442).
- The agent reads, from `scro approvals` and `scro wait`: "expired: scro
  restarted before the person decided, so this approval ended. Send the same
  request again: it asks the person again." `scro wait` exits 4, "send it
  again", for this outcome only (§3.5).
- Between the unlock and the check (up to one poll, 15 s), the vault page
  refuses such an approval with: "scro restarted after this request, so it
  cannot be approved. It ends within a minute, and the agent's next try asks
  again."

**Keep both halves across a planned restart: sealed request records**
(Q2, not recommended now). At a graceful stop while the vault is unlocked,
the proxy process seals its held and pending request records with AES-GCM
under a key it derives from the vault key, writes them to the data volume,
and restores and deletes them at the first unlock. The records are no
secret, but they hold query strings and header values, so they never touch
disk in clear, and nobody without the vault key can forge one. It saves one
resend per pending ask per planned restart. It costs a new file format in
`proxy/docs/formats.md`, its tests and a spar review, and an unplanned
restart still needs the restart check.

### 3.2 The ordered restart

`scro-host upgrade` and `upgrade --apply` change as follows. Each step is
the host kit's.

1. **Stage images and plan.** `upgrade` pulls the images a deploy bundle's
   `compose.yml` pins by digest (C-deploy-bundle). It builds a source tree's as
   `scro-proxy:staged` and `scro-gate:staged`: each `image:` in
   `compose.build.yml` takes the tag `${SCRO_IMAGE_TAG:-local}`, so the running
   config hash stays the same. It then compares each target image (the `:staged`
   image id for a built service, or the pinned image reference for a deploy
   bundle's service) and each service's
   config hash with its running container and prints one line per process:
   restarts and why, reloads its fetch lists, or unchanged. A proxy restart
   says "the vault locks; you unlock it with one tap". It also prints the
   pending approvals and the held calls, from the gate status read (§3.4).
2. **Apply swaps.** For a source tree, `--apply` tags `:local` as `:previous`
   and `:staged` as `:local`. Then it swaps the trees, as today.
3. **Agent update notice, then gate and proxy.** Before it replaces either
   process, the kit starts a refusal-only listener and checks that the
   installed agent address serves the notice. Requests already held by the
   proxy remain on their existing connections. When the proxy restarts, the kit writes the
   planned-restart marker (§3.3), runs `compose stop gate`, whose SIGTERM
   answers every held call with its approval id through the proxy that still
   runs (R7), recreates the proxy, which stops gracefully (§3.3), then starts
   the gate. When only the fetch lists changed, it recreates the gate and
   sends the proxy `SIGHUP`. Otherwise it recreates the gate alone.
4. **Caddy** is recreated only when its Caddyfile, image or compose
   settings changed (built, C441). While
   an upstream is down, Caddy answers both hosts with "scro is restarting.
   This page reloads itself." and a `Refresh: 5` header: no script, so the
   vault page's CSP is untouched.
5. **The unlock prompt.** After a proxy restart the kit prints the unlock
   link, `https://<vault host>/#unlock=/` (C178), and its QR code, as
   `setup-code --qr` does, then waits up to 10 min for `vault: unlocked` on
   `GET /v1/status`. Ctrl-C leaves it waiting on its own.
6. **Verify** with `scro-host status` (§3.6). The kit checks the selected
   images, Docker ingress selectors and forwarding rule order. It
   probes each published address family with the installed scheme and
   trust, including TLS clients that omit SNI. If a forwarding rule depends
   on the proxy container address, the kit stops before replacing either
   process. A failed restoration leaves the notice in place and prints
   the recovery commands. The agent route returns as soon as the selected
   images run and the proxy and the gate pass their health checks, before
   step 5. A web origin, unlock or status check that fails later exits
   non-zero but does not keep agents on the notice.

The gate is down a few seconds longer than today (inference: one more stop
and start). Requests in that time get "the gate process did not answer",
which §3.5 turns into a wait.

### 3.3 The proxy process

- **Graceful stop.** On SIGTERM it stops accepting. A request waiting on the
  gate, or not yet sent upstream, gets a new refusal, `503`: "scro: the proxy
  process is restarting and sent nothing upstream; run scro wait, then send
  the same request again; a request that asked the person joins its
  approval." A request already sent upstream finishes within 20 s
  (`stop_grace_period: 30s` in `compose.yml`). Blind tunnels close at the
  end.
- **Fetch lists from a file, reloaded on SIGHUP.** `SCRO_PROXY_GATES_FILE`
  names the file, mounted read-only (`/var/lib/scro-host/gates/proxy-gate.env`
  under the host kit so a tree swap never unlinks the bind mount;
  `./proxy-gate.env.example` in standalone compose). A file that does not
  parse keeps the old lists and logs why. It is deploy config that root
  writes, like `deploy/.env`, so a reload trusts nothing a restart did not.
  `SIGUSR1` stays the lock (D102).
- **The vault-locked refusal says why**, from the vault's `locked_by`
  (`proxy/docs/seam.md` §7). After a restart: "vault locked: scro restarted,
  which locks the vault, and the person was told; run scro wait, which returns
  once it is unlocked, then send the same request again." After a window end:
  the same, with "its unlock window ended". After Lock (`passkey`, `local`):
  "vault locked: the person locked the vault; stop work through scro and tell
  the person."
- **Planned restarts carry a label.** Before a planned restart the kit
  writes `planned-restart.json` (the new version, the time) to the data
  volume. The new process reads and deletes it at start, and the vault state
  read reports `locked_by: upgrade` and the version. The lock alert and the
  vault page then say "Locked by the upgrade to v0.3.2 at 22:24 UTC", and an
  unplanned start says "The proxy process restarted, and no upgrade
  announced it. Find out why before you unlock" (`tailnet.md`, "Unexpected
  locks"). Before a read tap, the vault page shows a general warning to
  find out why the vault locked. Signed-in readers get the specific label.
  Root can write the marker, so it is a label, not a control: it
  keeps the routine tap from teaching the person to unlock every lock.
- **Build id and start time.** The Dockerfile hashes the build inputs (Go
  files but tests, `go.mod`, the vault page) into
  `-X main.build=…`. The id changes only when those build inputs change, so
  two releases with unchanged inputs share it, although each release image also
  bakes its tag into `-X main.version=…` (C-deploy-bundle). Source-tree builds
  still avoid forcing a restart when those inputs are unchanged. Authenticated
  status and vault state reads report `build` and `started_at`.
- **Health.** A `scro-proxy health` subcommand reads `/v1/status` on its own
  vault listener, for a compose `healthcheck`: the image is distroless, with
  no curl.

### 3.4 The gate process

- **The restart check** of §3.1.
- **Held calls ended by a stop** say so: "scro is restarting. Your request
  is waiting for approval (approval apr_…). Run scro wait apr_…, which waits
  through the restart."
- **Notices after a start.** An approval and a proposal record when a
  notice named them (`notified_at`). Once the pollers' first reads are in,
  a start sends one notice per agent for its pending approvals and one for
  its open proposals that no notice named, since the batch in memory is
  gone (R12); one already announced is not announced again (C264).
- **Versions and status.** `GET /api/health` answers `{ok, version}`; the
  header shows the version already (C201). A seam-secret `GET /v1/status`
  answers `{version, pending, held}` for the kit, which reaches it by the
  container's address as `setup-code` reaches the proxy. The overview's
  vault line adds the proxy's build id and start time from the vault state
  read.
- **The approved retry window** (Q9): an approval approved before a restart
  lock and not yet used gets its 15 min again from the unlock, once.

### 3.5 Agents: CLI, refusals, skill

- **`scro wait <id>` waits through outages.** On a failed connection, a
  `502` or `503` from the proxy, or a vault-locked refusal, it says once on
  stderr what it waits for and polls every 5 s until its timeout. Exit codes
  stay: 0 approved, 2 still pending, 3 denied or expired, and the new 4,
  ended by a restart: send it again.
- **`scro wait` with no id** returns 0 once scro answers again (the proxy
  process up, the vault unlocked, the gate process up), 2 at the timeout. It
  polls `whoami`.
- **Hints.** A failed connection with `HTTPS_PROXY` set says "the proxy
  process did not answer; it may be restarting. scro wait waits for it."
  The setup hint stays for an unset `HTTPS_PROXY`. Built (C385): a
  timeout or a refused or unresolved connection to the proxy host names
  that host, "The proxy process at HOST did not answer: it may be
  restarting, or this computer cannot reach HOST."; "scro wait waits for
  it" joins it with `scro wait` through outages. A refusal body
  `{"message": …}` prints its message, not the raw JSON it prints today
  (`errorMessage` in `client.ts`).
- **Skill rows**, pinned to the refusals by C166's test, so they change in
  the same commit:
  - `vault locked` after a restart or a window end: tell the person once,
    run `scro wait --timeout 10m`, then send the same request again. After
    Lock: stop and tell the person.
  - `the proxy process is restarting`, `the gate process did not answer`,
    and a connection error to the proxy host (git's "Could not connect to
    server … via <proxy host>", "Connection reset", "Empty reply", gh's
    `EOF`): run `scro wait`, then send the same request again. A request
    that asked the person joins its approval.
  - `scro wait` exit 4: send the same request again; it asks again.
  - After any outage: `scro approvals --pending`, then follow each
    approval's next step.

### 3.6 Verify, versions, rollback

- **`scro-host status`**, which `--finish` runs: each container up and its
  restart count; the gate's health and version; the proxy listener answers a
  `CONNECT` with no token with the token refusal, which proves its TLS; the
  proxy's build id, vault state and window end; the seam, from the gate
  status read; the pending approvals; the tree's version and the previous
  tree. `check` keeps hardening and exposure.
- **Versions.** The kit keeps `deploy/versions.json`: each build id and the
  tree version that first built it. `status` prints "proxy: build 3f2a9c,
  from v0.3.1, up since …" and "gate: v0.3.2".
- **`scro-host upgrade --rollback`** swaps `/opt/scro.old` back in with this
  tree's `deploy/.env` and `deploy/compose.local.yml`, tags `:previous` as
  `:local` when both trees build their images, and restarts in the order of
  §3.2, with no build. A bundle lists its migrations and state version in
  `deploy/release.json`. It refuses when
  the newer tree adds a gate migration
  (`gate/apps/web/src/server/db/migrations/`) or a proxy state version
  (`baseStateVersion` and `stateVersion` in `proxy/internal/store/store.go`),
  and says to fix forward. When a newer tree raises `stateVersion` only
  conditionally (`baseStateVersion <= old.stateVersion < cur.stateVersion`),
  rollback inspects the live `state.json` version and refuses only when
  `state.json` is above the previous tree's `stateVersion` or cannot be
  read. This upgrade added three migrations (0026 to 0028), so it would
  have refused. No data snapshot is restored: an older gate database would
  bring back grants the person revoked since.

### 3.7 The vault lock

| Option | A planned restart | An unplanned restart | Security |
|---|---|---|---|
| A. Keep it: every start locks (C55), with the prompt of §3.2 and the label of §3.3 | one tap, prompted at once | one tap; lock alert (C117) | Unchanged. The key lives only in memory. |
| B. Hand the vault key to the new process | no tap | one tap | A route that returns the vault key, which `proxy/AGENTS.md` forbids and C55 lists under "do not build". Compose stops the old container before it starts the new one on the same ports (inference), so both would have to run at once on other addresses. |
| C. A sealed vault key (TPM, KMS) | no tap | no tap | Gives up "at rest, control of the VM does not reveal the credentials" (`proxy/PRODUCT.md`, "Custodian"; proxy D124). The owner answered never, for now (C55). |
| D. Defer proxy restarts: run a new gate with the old proxy until the person picks a time | the tap when they choose | one tap | Unchanged, but a new gate with an old proxy needs a seam version and a mixed-version test matrix, and every release so far changed the proxy (§2). |

Recommended: **A**. In this incident the vault was locked for under 20 s.
The cost was the lost link between approvals and requests, and agents that
stopped, which §3.1 and §3.5 fix whatever the lock does.

## 4. What an agent sees, today and after

| Phase | Today | After |
|---|---|---|
| Held when the proxy stops | a connection error, no approval id | its approval id and "run scro wait apr_…" (gate first), or "the proxy process is restarting … send it again" |
| Waiting in `scro wait` | exit 1, "Set HTTPS_PROXY …" | keeps waiting, says why once |
| A new request during a planned proxy stop | "Could not connect to server" | 503 with the target version and "Run scro vault wait" |
| A new request while the gate is down | "the gate process did not answer … try again later" | the same text; the skill row says run `scro wait`, then resend |
| A new request while locked by the restart | "vault locked", and the skill says stop | "scro restarted … run scro wait … send the same request again" |
| Its approval pending at the restart | "pending: the person has not decided", unapprovable for its hour | ended by the restart check: exit 4, "send the same request again" |
| Its approval approved before the restart | fine, if it resends within the 15 min | fine; the 15 min start again at the unlock (Q9) |

## 5. Build order

Each step is its own commit and runs the checks of the folders it changes.

1. **The restart check.** The fetch listener's request record read and its
   seam entry; the gate's check, the `restart` expiry and its texts in the
   queue, the activity page and the agent API; the vault page's refusal
   text; `scro wait` exit 4 and its skill row. Tests: a gate test where the
   record read answers "gone" after a proxy start, and the approval ends
   with reason `restart`; a seam e2e that restarts the proxy test build with
   a pending approval, unlocks, and sees it end, then a resend open one the
   vault page approves. Fixes "opens a new approval" in ui-merge.md §4 and
   in `ceremonyChecks`. This step alone fixes loss 1. Built (C442).
2. **Agents wait.** `scro wait` through outages, `scro wait` with no id, the
   hints, the `{message}` decode; the proxy's restarting and `locked_by`
   refusals; the skill rows. Fixes losses 3 and 4. Built (C443, C484): the
   gate-down refusal text keeps `try again later` while the skill row directs
   agents to run `scro wait`, then resend.
3. **The ordered restart.** Gate first, the staged build and exact plan,
   Caddy's restart page, the unlock prompt,
   `scro-host status`. Its kit test runs the plan against real Docker
   stand-ins. Fixes loss 2. Built (C484).
4. **The proxy's graceful stop**, build id, start time, health subcommand
   and the planned-restart label. Built (C484).
5. **Fetch lists reload** on SIGHUP. Built (C484).
6. **Rollback.** Built (C484).
7. **Approved retry window** (Q9, built, C484); sealed request records (Q2,
   not now).

Each step updates the docs and CE it touches: `GLOSSARY.md` (§6),
`DECISIONS.md`, `proxy/docs/seam.md`, `proxy/docs/ARCHITECTURE.md`
("Refusals"), `gate/docs/ARCHITECTURE.md`, `gate/docs/deploy/vm.md` and
`tailnet.md` ("Operate"), and the agent skill `gate/skills/scro/SKILL.md`.

## 6. Glossary terms

Added to `GLOSSARY.md` (C442, C484):

| Term | Meaning |
|---|---|
| restart check | The gate process's check, after a proxy process start and at its own start, of each pending approval's request record; it ends each approval whose record is gone, with reason `restart`. |
| request record read | `GET /v1/request-records/{request_id}` on the fetch listener, with the seam secret: whether the proxy process holds that request record. |
| planned restart | A proxy process restart the host kit announced with `planned-restart.json`; its lock reads `locked_by: upgrade`. A label, not a control. |
| restart plan | What `scro-host upgrade` prints per process before `--apply`: restarts and why, reloads its fetch lists, or unchanged. |
| build id | The hash of a proxy process's build inputs, in its binary; it changes when those inputs do, although each release binary also carries its tag (C-deploy-bundle). |
| gate status read | The gate process's `GET /v1/status`, with the seam secret: its version, pending approvals and held calls. |

## 7. Decisions for the owner

Each a yes or no, with the recommendation.

1. **Q1.** After a proxy restart, the restart check ends each pending
   approval whose request record is gone, tells the person "scro restarted
   before you decided", and tells the agent to send the request again (exit
   4), instead of leaving it waiting and unapprovable for its hour? **Yes.**
   The owner said yes on 2026-12-02, crashes included (C442).
2. **Q2.** Also seal pending request records at a graceful stop and restore
   them at the first unlock, so a planned restart keeps both halves? **No,
   not now.** Q1 gives every restart a clear outcome; sealing saves one
   resend per pending ask and costs a new format under the vault key and a
   spar review. The owner said not now on 2026-12-02.
3. **Q3.** Keep the vault lock on every proxy start (C55), with no hand-over
   of the vault key? **Yes.** The owner said yes on 2026-12-06 (C484).
4. **Q4.** After a lock by a restart or a window end, an agent tells the
   person once, waits with `scro wait`, then sends the same request again;
   only a lock by the person still stops its work? **Yes.** It revises the
   skill's `vault locked` row of C55. The owner said yes on 2026-12-06
   (C484).
5. **Q5.** `--apply` stops the gate before the proxy, so held calls get
   their approval ids, and does not wait up to 90 s for holds to end?
   **Yes.** A drain would hold the upgrade for the hold limit; the approval
   ids and the waiting CLI make it unnecessary. The owner said yes on
   2026-12-06 (C484).
6. **Q6.** `upgrade` builds the images while staging, so its restart plan is
   exact, at the price of the build running beside the agents (about two
   minutes for a whole install on a 2 vCPU VM, builds included)? A deploy
   bundle's images are pulled instead (C-deploy-bundle).
   **Yes.** The owner said yes on 2026-12-06 (C484).
7. **Q7.** The proxy reads its fetch lists from a file and reloads it on
   SIGHUP, so a gate change that adds a lookup never restarts the proxy?
   **Yes.** The owner said yes on 2026-12-06 (C484).
8. **Q8.** The kit labels a planned restart, and an unplanned start says to
   find out why before unlocking? **Yes.** Root can fake the label; it is
   there so the routine tap does not teach the person to unlock every lock.
   The owner said yes on 2026-12-06 (C484).
9. **Q9.** An approval approved before a restart lock and not yet used gets
   its 15 min again from the unlock, once? **Yes.** It allows the same one
   request, only later; the re-check still runs at the retry. The owner said
   yes on 2026-12-06 (C484).
10. **Q10.** `upgrade --rollback` goes back to the previous tree and images
    with no build, and refuses across a gate migration or a proxy state
    version? **Yes.** The owner said yes on 2026-12-06 (C484).
11. **Q11.** Split upgrades: a new gate runs with the old proxy until the
    person picks a time for the proxy? **No.** Every release so far changed
    the proxy, and it needs a seam version and mixed-version tests. The owner
    said no on 2026-12-06 (C484).

## 8. Scope decisions

Each deliberate:

- No replay of a request by the proxy or the gate after a restart: a
  request record keeps no body (C19), and the agent resends.
- The agent host stays refused while the vault is locked (D48): an unlocked
  vault is what verifies a token's record. The CLI waits instead.
- No restore of a data snapshot on rollback, for the revoked grants it would
  bring back.
- The vault page stays embedded in the proxy binary: a page change usually
  comes with an API change, and one artifact keeps them matched.
- `scro-host check` keeps hardening and exposure; process health goes in
  `status`.
