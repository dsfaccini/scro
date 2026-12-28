# Unattended deployments

**Status: decided in part (C55); phase 0 done, phase 1 planned.** Phase 1's
lock alerts are built, as `gate/docs/design/github-actions.md` §7 changed
them (C117). Written for
the product owner: options, trade-offs and a recommendation. The product owner
answered section 8 on 2026-11-01. Section 8 records the answers, and sections 6
and 7 follow them. Sections 1 to 5 keep the analysis as written, with a note
where a fact has changed since. Terms are in `../../../GLOSSARY.md`; section 7
proposes new ones. Paths are repo-relative. Read at `origin/main` `29df30e` on
2026-11-01. "Inference" marks a claim that was not checked. Every size is an
estimate, not a measurement.

## Summary

An unattended deployment runs agents on servers day and night, with no person
at a keyboard and the phone asleep. scro is built for a developer at a laptop
with a phone in reach (`gate/docs/design/scro.md` §1, §13 items 7 and 10). The
two uses share one deployment, so they should share one product.

Recommendation:

1. Keep the vault promise as it is. A restart locks the vault, and only a
   passkey tap on the phone opens it. No sealed vault key and no passkey held
   by a machine, for now.
2. Make the lock cheap to notice and cheap to undo. The gate process alerts the
   phone before the window ends, when the vault locks, and before a machine
   token expires. The person extends or unlocks with one tap.
3. Add one stored concept, the **unattended agent**: a machine name the signed
   policy lists. Its asks deny at once, with no hold and no notification.
4. Add no setup-time mode and no second onboarding. Deployment-wide values stay
   env vars, documented for unattended use.

The product owner took 1, 2 and 4, and kept today's queue for every agent's
asks in place of 3 (section 8).

## 1. What changes when nobody is watching

The topology is the same: machine, proxy VM, approver device
(`proxy/docs/ARCHITECTURE.md` "Topology"). The first users are solo
self-hosters (`gate/docs/design/scro.md` §1, §13 item 10). So the likely first
unattended case is that same person with one VM and one phone: a laptop agent by
day, plus one or more server agents around the clock, such as a nightly job or
an issue-triage bot (inference: nobody has run this yet).

These promises apply, and every option below is judged against them:

- **At rest.** "At rest, control of the VM does not reveal the credentials. The
  vault key is not on the disk." (`proxy/PRODUCT.md` "Custodian";
  `proxy/AGENTS.md` "Never write the vault key or a secret to disk"; proxy D124.)
- **A person opens.** "The proxy can decrypt a credential only during an unlock
  window a person opened with a passkey." (`proxy/PRODUCT.md` "Goal".) Every
  admin mutation needs a fresh assertion (`proxy/AGENTS.md`).
- **A lock holds.** A vault lock stops every agent's use of the vault at
  once (glossary "vault lock").
- **The agent cannot.** An agent cannot open or extend a window
  (`proxy/PRODUCT.md` "Goal", "Custodian").

To attach a credential, the proxy process needs its plaintext ("During an
open window the proxy can read the credentials, because attaching one requires
the plaintext", `proxy/PRODUCT.md` "Vault"). So an agent that works at 3 am
needs an open window at 3 am. Whoever controls the VM during a window can read
the credentials. The reviews accept that for one person (`gate/docs/reviews/persona-03.md`
"What I would be afraid of"; `gate/docs/reviews/spar-07-system.md` "Five
things", item 4). No option here removes it. The options differ only in **who
opens the window after a restart** and **who answers an ask**.

## 2. What it needs, and what scro has

| Need | What scro does today | Where | Gap |
|---|---|---|---|
| Stay unlocked for days | A window lasts at most `SCRO_PROXY_MAX_WINDOW`, default 12 h. The variable takes any positive duration. | proxy D51; `proxy/docs/deploy.md` "Environment"; `proxy/internal/config/config.go` `parsePositiveDuration` | An open window cannot be extended. `vault.extend` is being built: one tap of a passkey that unlocks sets a new end, up to the cap from now (work in progress, not on `origin/main`; since built, C49). |
| Survive a restart | A restart starts locked. Tokens work again after the next unlock. | proxy D5; `proxy/docs/ARCHITECTURE.md` "Vault"; `proxy/internal/vault/vault.go` `New`, `Transition` | Every restart stops every agent until the person taps. Restarts come from a crash (compose restarts the container: `restart: unless-stopped`, `gate/deploy/compose.yml`), an upgrade (both processes ship at one version, `gate/docs/design/scro.md` §10 "Upgrades"), a seam secret rotation (`proxy/docs/deploy.md` "Operations"), a vault certificate renewal when the proxy process terminates TLS ("Reload means restart", `proxy/docs/deploy.md`), and a host reboot. |
| Know the vault locked | Expiry appends a `vault.expire` record. Agents get `503` "vault locked". Public `GET /v1/status` reports `vault`. The authenticated vault state read also returns `window_ends_at`. | `proxy/internal/admin/admin.go` `RecordExpiry`; `proxy/docs/ARCHITECTURE.md` "Admin API"; `gate/docs/getting-started.md` "What expires" | Nothing tells the person: "I get no notification that the vault locked" (`gate/docs/reviews/persona-01.md` §7). The gate's notifier serves approvals only (gate D112). A restart leaves no audit record (`proxy/internal/audit/audit.go`: no start kind). |
| Decisions with no person | On GitHub an ask holds 90 s, then denies with the approval id. An approval stays pending 1 h (gate D56). Once approved it lets one retry through within 15 min (gate D27). An agent may hold 5 asks and keep 15 pending (gate D237). AWS asks answer the ask refusal at once (C45). A rule can name an agent (`agent` condition). Locked actions deny in every policy. | `gate/docs/ARCHITECTURE.md` "Decision flow", "Approvals and grants"; `gate/packages/core/src/github/policy.ts` | scro has no notion of an agent nobody watches. Its asks notify a sleeping phone, expire after an hour, and fill the agent's pending cap. |
| Renewal | A machine token lives up to 30 days (C46). Renew is one tap and keeps the token's secret (proxy D122), but works only while the vault is unlocked. A push subscription ends 30 days after the device's last signed-in visit (glossary "push subscription"). | `gate/docs/getting-started.md` "What expires" | A notice before a token expires comes only from its expiry alerts, by default a day before for a token that lives 3 days or more (C179); a token without one is found out from the refusal, which says when it expired. A push subscription that lapses silences every later alert. |
| Rotation | Provider keys: the import links each provider's rotation page (proxy D136). scro rotates nothing, and rotation through provider OAuth is deferred. Vault key rotation is deferred (proxy D42). The seam secret rotates by hand and restarts both processes (`proxy/docs/deploy.md` "Operations"). The proxy CA lasts 10 years and leaf certificates renew themselves (`proxy/internal/ca/ca.go`). | as cited | scro does not see when a provider key expires. A search of `proxy/internal` and `gate/apps/web/src` for an expiration check found none. Out of scope here, except as a later alert. |
| Identity on a server | One machine token per machine name. Agents under one OS user share one identity (`gate/docs/design/scro.md` §7). Source CIDRs are required at mint, and the form starts at any address (C46). Hardware binding is not built (proxy D126). | `proxy/docs/ARCHITECTURE.md` "Machine tokens" | A server token sits for weeks in an environment nobody watches. A server keeps its address, so source CIDRs are a cheap binding there (inference: true of most VMs). |

## 3. Keeping credentials usable without a person

### 3.1 Option A: long windows, lock alerts, unlock from the phone

**What.** The passkey stays the only way to open a window. A deployment sets a
longer `SCRO_PROXY_MAX_WINDOW`, which already works. The person extends a window
from the phone with `vault.extend`, which is being built (since built, C49). The
gate process alerts the phone before the window ends and when the vault locks.
That turns a restart into one tap, not a silent outage.

**Alerts.** The gate process already notifies the phone through Web Push, and
through ntfy when `SCRO_GATE_NTFY_URL` is set (gate D112). Proposal:

- The fetch listener gains a **vault state read**, guarded by the seam secret
  like the passkey read: `{vault, window_ends_at, started_at, tokens:
  [{agent_id, expires_at}]}`. Each member is something the vault listener already
  serves with no assertion (proxy D9), except `started_at`, which is new.
- The gate polls it once a minute and sends **lock alerts**:
  - "the vault locks in 1 h", with an Extend link;
  - "the vault locked", and why: the window ended, a passkey locked it, or the
    proxy process restarted (`started_at` is newer than the last unlock);
  - "the proxy process is unreachable";
  - "the token for agent X expires in 3 days".
- The gate polls instead of waiting for a call from the proxy, so a proxy
  process that is down also raises an alert (inference: polling is the simpler
  of the two). Either way it is a seam change (`proxy/docs/seam.md`; the proxy
  PM owns it).
- The tap still runs on the vault page. The push opens the UI origin, which
  hands off to the vault page (C3).
- An outside monitor needs nothing new: it polls `GET /v1/status` on the
  vault origin and alerts on `"vault": "locked"`. It also sees the VM go down,
  which a poller on that same VM cannot.

**Fewer restarts.** Reload the vault TLS certificate without a restart, which
today needs one (inference: Go's `tls.Config.GetCertificate` can read the file
again at each handshake; a small change). The unattended docs say to run
upgrades and seam secret rotations while the person is around.

**Rejected variant.** At a planned restart, the old process could hand the vault
key to the new one over a local socket. That socket would be a route that
returns the vault key, which `proxy/AGENTS.md` forbids.

**Protects.** Everything it protects today. The at-rest promise and "a person
opens" hold, and a lock still holds across a restart.

**Gives up.** After an unplanned restart, agents stay stopped until the person
taps. A longer window lengthens the time in which control of the VM reads every
credential. An unattended deployment keeps the window open anyway, so in
practice the cap sets how often the person taps.

**Supersedes.** Nothing. Raising the default cap for everyone would change proxy
D51's default.

**Size (estimate).** Alerts and the vault state read take 1 to 1.5 weeks,
certificate reload 1 to 2 days, and docs 1 to 2 days. `vault.extend` is built
separately.

### 3.2 Option B: a sealed vault key (TPM, cloud KMS, HSM)

**What.** During a window a person opened, the proxy process wraps the vault key
under a key it can use but cannot export: a TPM on the VM, a cloud KMS key that
the instance's role may call, or an HSM. It stores this **sealed vault key** in
the data directory. At start it unseals the key and opens a window with no tap.

| Backend | A copy of the disk | Remote revocation | Cost to the self-hoster |
|---|---|---|---|
| TPM | Useless off that chip. On a cloud VM the TPM is virtual, and the host provides it (inference). | None. A copy of the sealed blob made before a lock still unseals on that TPM (inference: unless the seal uses a counter that the lock bumps). | No new service. A Go TPM library, since the standard library has none. |
| Cloud KMS | Useless without the role's permission. | Yes. Remove the permission or disable the key, from outside the VM, even while it is compromised (inference: each provider's key policy model). | A cloud account and an outbound call at every start. That account's operators become custodians. |
| HSM | As KMS, on hardware the person runs. | Yes, on the HSM. | PKCS#11 needs cgo and a vendor library (inference). The least likely choice for a solo self-hoster. |

**Guards it would need.**

- A lock deletes the sealed vault key, so the lock holds across a restart.
- The proxy refuses a sealed key once N days have passed since the last passkey
  unlock. The proxy itself enforces this, so root on the VM can bypass it.
- Every unseal appends a vault audit record with no assertion, which
  `audit verify` must learn to accept, as it accepts `vault.expire`.

**Protects.** Uptime across every restart, planned or not. Disk copies and
backups stay ciphertext under TPM or KMS.

**Gives up.** The at-rest promise, against whoever controls the VM. Root on the
VM, or the cloud account under KMS, can open the vault at any time, with no
passkey and no window a person chose. That is the line `proxy/PRODUCT.md`
"Custodian" draws today. Proxy D124 rejects an escrowed vault key for this
reason: "a code that opens the vault is a secret at rest that the broker VM or
its backups could leak". The machine gains nothing, since the agent cannot
log into the VM (`proxy/PRODUCT.md` "Proxy").

**Supersedes.**

- `proxy/PRODUCT.md` "Goal" bullet 2, "Vault" bullet 1 ("does not store a
  credential in a form it can read on its own") and "Custodian" bullet 2.
- Proxy D124 and proxy D5.
- `proxy/AGENTS.md` "Every admin mutation needs a fresh assertion" for unlock.
  It also breaks "Never write the vault key or a secret to disk" in substance:
  the plaintext never reaches disk, but at rest a blob the VM opens alone is
  the same thing.

It needs a decision in `../decisions/` and a `PRODUCT.md` change.

**Size (estimate).** The first backend takes 4 to 6 weeks: a vault event and its
transition, the sealing adapter and its dependency, vault page controls, the
audit kind and `audit verify`, docs, and a spar review. Each further backend
takes 1 to 2 weeks. On AWS KMS, `internal/sigv4` would need a signing path off
the sigv4 host table, which grows only with a gate (`gate/docs/design/scro.md`
§5; inference).

### 3.3 Option C: a passkey held by a machine

**What.** A passkey that unlocks, held by a machine that runs the unlock
ceremony at start. It could be a software authenticator, or a security key on
the VM or on a small unlock box.

**Facts.**

- The proxy checks UP and UV on every assertion
  (`proxy/internal/webauthn/verify.go`). A security key therefore needs a touch
  and a PIN at each unlock. Unattended use would mean dropping UP for this
  passkey, or a software authenticator, which `proxy/AGENTS.md` keeps to tests.
- A passkey that unlocks can add and remove passkeys (C2, C16). This one would
  need a new passkey kind, limited to `vault.unlock`.
- Today the vault page unwraps the vault key and sends it to the proxy
  (`proxy/docs/ARCHITECTURE.md` "Vault"). The unlock box would unwrap it
  itself, which makes the box a second custodian.

**Protects.** The same uptime as B. Each unlock is an assertion that
`audit verify` checks, and one tap removes the passkey.

**Gives up.** Everything B gives up. It also gives up "the phone is the only
approver device" (`gate/docs/design/scro.md` §13 item 7), and it puts an
authenticator into production.

**Variant.** A passkey that approves only, held by a machine that taps the asks:
a robot approver. A signed `allow` rule says the same thing, in the policy
where the person can read it.

**Verdict.** B with more moving parts. Build neither form. **Size (estimate):**
2 to 4 weeks.

### 3.4 Option D: the hardware forwarder (proxy D126)

**What.** A local proxy on the agent server that holds a non-exportable TPM key
and authenticates to the proxy listener with mTLS (proxy D126, glossary
"hardware forwarder"). It binds the machine token to that server. It unlocks
nothing, so it does not keep credentials usable. It limits what a stolen token
can do.

**Why it matters here.** A server token lives up to 30 days (C46) in an
environment nobody watches. A copy works from any address its source CIDRs
allow.

**Cheaper first.** Set source CIDRs to the server's address. A copy used from
another host then gets `407` (`proxy/docs/ARCHITECTURE.md` "Request path",
step 1). Neither CIDRs nor the forwarder stop an attacker on the server itself
("an agent on the same machine can still use the hardware forwarder", proxy
D126).

**Supersedes.** Nothing. It would meet the `proxy/PRODUCT.md` "Machine token"
requirement that v1 does not meet.

**Size (estimate).** 4 to 8 weeks: a binary per platform, key enrollment on the
vault page, mTLS on the proxy listener, and revocation. **Verdict.** Keep it
deferred, and bind server tokens by CIDR.

### 3.5 Option E: no asks for unattended agents

**What.** The person lists machine names in the signed policy as **unattended
agents**. For them every `ask` answers `deny` at once: no approval opens, no
hold, no notification. The message says why. Locked actions stay denied, and
allowed actions stay allowed. To let such an agent do an asked action at night,
the person signs a rule that allows it for that agent.

**Why a marker, not rules.** Today's rules can do this only by mirroring every
`ask` cell of the defaults with a narrower `deny` for the agent, since ties go
to the strictest mode (`gate/docs/ARCHITECTURE.md` "Specificity"). Even then,
"an action no rule matches is `ask`" stays an ask. By the same tie rule, one
broad `deny` for the agent would also deny its reads. The AWS gate's action table makes the mirror
list long.

**Protects.** At 7 am, no sleepy tap approves a request from 3 am. No queue of
stale approvals builds up. It fails closed (`gate/AGENTS.md` "Security
invariants").

**Gives up.** Night work that needs a decision stops. It also adds pressure to
sign broad `allow` rules for the agent: the habit in
`gate/docs/reviews/spar-07-system.md` H4 and H7. The loophole warning still
shows on such rules (C36).

**Supersedes.** Nothing; it only narrows. Removing an agent from the list turns
its denies back into asks, which is a loosening. It then needs the loosening
confirm, as a raised grant cap does (gate D69).

**Size (estimate).** About 1 week. That covers an optional policy member, an
evaluator step in the generic core, the policy page, `scro can`, the proposal
diff and the activity page. Older signed policy versions must keep their bytes
(`gate/docs/design/scro.md` §10 "Upgrades"); an absent optional member should
leave the canonical form unchanged (inference: check before building).

### 3.6 Side by side

| Option | After an unplanned restart | At rest | A person opens | Supersedes | Size (estimate) |
|---|---|---|---|---|---|
| A. Long windows, alerts, phone | locked until a tap | kept | kept | nothing (proxy D51's default only if raised) | 1.5–2 weeks |
| B. Sealed vault key | unlocks itself | lost against whoever controls the VM | lost | `PRODUCT.md` Goal, Vault, Custodian; proxy D124, D5 | 4–6 weeks, first backend |
| C. Passkey held by a machine | unlocks itself | lost | lost | B's list, plus C2's kinds, scro.md §13 item 7, the test-only software passkey | 2–4 weeks |
| D. Hardware forwarder | unchanged (binds tokens) | kept | kept | nothing | 4–8 weeks |
| E. No asks for unattended agents | unchanged (decides asks) | kept | kept | nothing | about 1 week |

## 4. Asks with nobody around

**Today**, for an agent nobody watches (`gate/docs/ARCHITECTURE.md` "Decision
flow"):

1. The phone gets a push, at most twice a minute per agent (gate D238, C-approval-notice-deadline).
2. GitHub holds the call 90 s, then denies with the approval id. AWS answers the
   ask refusal at once (C45).
3. The approval stays pending 1 h (gate D56). Once approved, it lets one retry
   through within 15 min (gate D27).
4. The agent may hold 5 asks and keep 15 pending; the 16th gets `429` (gate
   D237).
5. The vault page refuses a tap once the request record is gone. Records live
   1 h plus the gate timeout, in memory only (C19, C43, glossary "request
   record").

So at night each ask becomes a push the person sleeps through, then an expired
approval.

**Options.**

- **Deny at once** (option E). Simple. Nothing goes stale, and the agent learns
  at once that it must move on or stop. The activity page lists what was denied.
- **Queue** (today). A deny that comes later. The agent's harness can run `scro
  wait` (`gate/skills/scro/SKILL.md`), but nobody decides within the hour.
- **Approve from the phone later**, hours later. This needs three changes:
  - a pending life beyond 1 h, which supersedes gate D56;
  - an agent that retries after the approval, or an approved life beyond
    15 min (gate D27);
  - a request record that outlives the night.

  Request records live in memory only and are never logged. Writing them to
  disk would put URLs and headers at rest, the values `proxy/AGENTS.md` keeps
  out of logs. The restart that locks the vault also drops them.

  Within the hour, AWS already works this way: each retry joins the approval and
  moves its request id, so the record heals on the next retry (C43, C45).

  Facts also go stale. The re-check catches a changed target (gate D196), but
  the person would judge CI and diffs from hours earlier. A morning batch of
  taps is the fatigue spar-07 warns about: "treat it as a speed bump that leaves
  a record, not a gate" (`gate/docs/reviews/spar-07-system.md` "Five things",
  item 2).

**Recommendation.** Unattended agents get deny at once. Other agents keep
today's queue. Do not build approve-later now. If it is wanted later, build it
as the AWS pattern for every gate: the ask refusal at once, the agent retries on
a schedule, each retry keeps the record fresh, and pending life runs to the
window's end instead of a fixed hour (inference: not sized).

## 5. How far to separate the two uses

| Separation | Verdict | Why |
|---|---|---|
| A setup-time mode ("developer" or "unattended") | no | One VM usually serves both: a laptop agent by day and a nightly job (inference, from the first user in `gate/docs/design/scro.md` §1 and §10). A mode forces one set of defaults on both, hides security behavior behind a choice made once at setup, and doubles the test matrix. |
| A flag on the machine token, signed at mint and sent on the authorize call | no | It would put the control on the vault page while the behavior it changes, asks, lives in the gate's policy. It adds a seam member and a second answer to "why was this denied". |
| A per-agent marker in the signed policy (option E) | yes | The behavior and its control sit in one place, versioned and signed like every rule. |
| Different defaults | yes, as docs | Deployment-wide values stay env vars (`SCRO_PROXY_MAX_WINDOW`), documented for unattended use. |
| Different onboarding | one question | The mint dialog asks "Does a person watch this agent?". "No" changes only form defaults: Source CIDRs start empty and required, with a hint to enter the server's address, instead of C46's any address. After mint it links to the policy page with a draft that marks that machine name. There is no separate flow. |

**The vault page** knows tokens, not policy, so it changes little:

- Status shows when the window ends, with Extend. When locked, it says why:
  the window ended, a passkey locked it, or the proxy process restarted (from
  `started_at`).
- Token rows warn when a token expires within 3 days. The number is for the
  product owner to pick.
- The mint dialog asks the question above.
- The page never knows which agents are unattended.

**The policy page** carries the marker:

- An "Unattended agents" list of machine name patterns, signed with the policy
  version.
- For a listed agent, the policy summary and `scro actions` show each ask as
  "deny (unattended)", and so does the dry run (`scro can`).
- Removing an agent from the list asks for the loosening confirm.
- The activity page lists "Denied while unattended", by agent and action.

**Recommendation.** Store one concept, the per-agent marker. Add the mint
question, and a docs section for deployment values. That is the smallest
separation that keeps each path clear: the developer path changes not at all,
and an unattended agent is visible in the one place that decides what it may
do.

## 6. Recommendation, phased

**Phase 0: docs (done, C55).** `proxy/docs/deploy.md` "Running agents
unattended", linked from `gate/docs/getting-started.md` "What expires", covers:

- `SCRO_PROXY_MAX_WINDOW=168h`, a week, and what the longer window trades
  (question 5); the default stays 12 h;
- extending the window with `vault.extend` (C49);
- binding each server token to the server's address;
- one OS user or container per agent (`gate/docs/design/scro.md` §7);
- an outside monitor on `GET /v1/status`;
- what a restart costs, and restarting only when someone can unlock;
- that asks notify the phone as any other agent's, and expire within the hour
  (question 3).

The agent skill's `vault locked` row (`gate/skills/scro/SKILL.md`) tells an
agent with no person in its session to send the request again every 5 minutes
instead of ending its job. Whether it can wait depends on the harness.

**Phase 1: lock alerts (planned; 1.5 to 2 weeks, estimate).**

- The vault state read on the fetch listener, and `started_at` in
  `GET /v1/status`.
- The gate's poller and the lock alerts, on the gate's channels today: Web
  Push, and ntfy when it is set. That is question 6's recommendation, not yet
  confirmed.
- Reloading the vault TLS certificate without a restart.
- Extend from the alert, on `vault.extend` (C49).
- The alerts also count restarts and the hours agents sat stalled. Phase 3
  waits on those numbers.

**Phase 2: dropped (C55).** Every agent's asks keep today's queue (question 3),
so no policy marker, evaluator step, policy or activity page change, `scro can`
change, proposal diff or mint question is built. Phase 0's docs say to bind
each server token by source CIDR by hand instead.

**Phase 3: not planned.** Question 2 is answered never, for now (C55). Revisit
it only with phase 1's numbers and a new answer to question 2. A sealed vault
key with one backend, opt-in per deployment. A lock deletes it. A decision in
`../decisions/` supersedes what section 3.2 lists, and a spar review comes before the
build.
Prefer KMS for its remote revocation, unless the product owner rules out a cloud
dependency.

**Do not build:**

- a passkey held by a machine, or a software authenticator in production
  (option C);
- a robot approver;
- approve-later queues past the hour;
- a setup-time mode;
- any attach while locked, or a read pass-through (proxy D113);
- a vault key hand-over between processes;
- the hardware forwarder now (proxy D126 stays deferred).

Each phase updates the docs it touches: `GLOSSARY.md`, `decisions/` (a
file per decision), `proxy/docs/seam.md` for the vault state read,
`proxy/docs/ARCHITECTURE.md`, `gate/docs/ARCHITECTURE.md`,
`gate/docs/getting-started.md` "What expires", `proxy/docs/deploy.md` and the
agent skill.

## 7. Proposed terms

To add to `GLOSSARY.md` before building phase 1:

| Term | Meaning |
|---|---|
| lock alert | A notification from the gate process: the window nears its end, the vault locked, the proxy process restarted or cannot be reached, or a machine token nears its expiry. |
| vault state read | A read on the fetch listener, guarded by the seam secret, that gives the vault's state, the window's end, the proxy process's start time and each token's expiry. The gate process polls it for lock alerts. |

Only if phase 3 is built: **sealed vault key**, the vault key wrapped under a
TPM, KMS or HSM key that the proxy VM can use without a passkey.

## 8. Questions for the product owner

Answered on 2026-11-01 (C55), except question 6.

1. **Who is the unattended user for the first release?**
   - A. Nobody: document the limits only.
   - B. The solo self-hoster's own server agents, on the same VM and phone
     (phases 0 to 2).
   - C. Teams and CI fleets. These need the separated org deployment first
     (`gate/docs/reviews/spar-07-system.md` "Five things", item 4).

   Recommended: **B**. It serves the first users without a trust change.

   **Answer: B.** The first users' own server agents, on the same proxy VM and
   phone. Answer 3 drops phase 2, so B means phases 0 and 1.

2. **May the proxy process ever open the vault without a passkey tap?**
   - A. Never. A restart locks, and `PRODUCT.md` "Custodian" and proxy D124
     stand.
   - B. Opt-in per deployment, one backend, decided once phase 1's numbers are
     in.
   - C. On by default for unattended deployments.

   Recommended: **A now**. Revisit B after measuring phase 1 restarts.

   **Answer: A, never, for now.** A restart locks the vault, and
   `proxy/PRODUCT.md` "Custodian" and proxy D124 stand.

3. **What does an ask from an unattended agent do?**
   - A. Deny at once (option E).
   - B. Today's queue: a 90 s hold, then pending for 1 h.
   - C. Pending until the person decides, hours later, with the agent retrying.

   Recommended: **A**. Nothing goes stale, and no morning batch of taps.

   **Answer: B, today's queue.** No person at the computer does not mean no
   person to get the phone's notifications. An ask from an agent nobody watches
   holds and notifies the phone as any other ask. Option E's marker, whose only
   effect was to deny asks at once, is dropped, and phase 2 with it.

4. **Where does "unattended" live?**
   - A. A list of machine names in the signed policy.
   - B. A flag on the machine token, signed at mint.
   - C. A setup-time mode.

   Recommended: **A**. The marker sits beside the rules it changes.

   **Dropped** with answer 3: there is no marker to place.

5. **How long may a window be in an unattended deployment?**
   - A. Keep the 12 h default and document nothing else. Extend and alerts do
     the rest.
   - B. Keep 12 h as the default, and have the unattended docs suggest a
     longer value that you name.
   - C. Raise the default for everyone.

   Recommended: **B**. My suggestion is 72 h, which covers Friday evening to
   Monday morning with one tap.

   **Answer: B, with a week.** 12 h stays the default, and the unattended docs
   suggest `SCRO_PROXY_MAX_WINDOW=168h`. The vault page offers the cap as its
   "(maximum)" duration choice, which reads "7 d (maximum)" at 168 h.

6. **Where do lock alerts go?**
   - A. The gate's channels today: Web Push, plus ntfy when it is set.
   - B. Also email or a webhook.

   Recommended: **A**. No new channel, and the outside monitor of phase 0
   covers a VM that is down.

   **Not answered.** Recommendation A stands as the plan for phase 1,
   unconfirmed.
