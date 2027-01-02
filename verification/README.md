# Formal verification

Use TLC when event order matters, such as a retry arriving during restart
reconciliation. Use Lean for properties of an abstract computation, such as
combining the modes of two nonempty action lists. Use implementation tests
for effects a person or client sees, such as refusal of a stale approval tap.

## Run the checks

From the repository root, use Bash, Java with TLC 1.7.4, Lean 4.19.0 and
Bun. Use a trusted checkout for the local comparison commands.

```bash
(cd gate && bun install --frozen-lockfile --ignore-scripts)
TLA_JAR=/absolute/path/to/tla2tools.jar sh verification/tla/run.sh
(
  set -euo pipefail
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  lean --run verification/policy/Policy.lean > "$work/expected.jsonl"
  bun verification/policy/compare.ts inputs "$work/expected.jsonl" |
    bun verification/policy/evaluate.ts "$PWD" > "$work/actual.jsonl"
  bun verification/policy/compare.ts check "$work/expected.jsonl" "$work/actual.jsonl"
)
```

On Linux with Docker, reproduce the CI invocation from a trusted verifier
checkout with `TLA_JAR=/absolute/path/to/tla2tools.jar bash verification/ci.sh /absolute/path/to/candidate`.
Install the candidate's gate dependencies first.

## Protocol models and implementation tests

TLC checks finite configurations with abstract atomic steps. Witnesses check
that named schedules are reachable. Weakened configurations check that
removing selected safeguards produces an invariant violation.

- `RestartCheck.tla` checks that an obsolete missing-record answer cannot end
  a rebound approval. It covers one scan, one observation, one possible rebind
  and a sampled deadline. In [restart-check.test.ts](../gate/apps/web/src/server/approvals/restart-check.test.ts),
  a retry rebinds a pending approval while the old record's answer is delayed.
  The test checks that the approval stays pending without an expiry audit.
- `Approval.tla` checks that approval requires the ceremony's fingerprint
  and displayed intent. In `vault/approval.ts`, `begin` stores the fingerprint
  server-side. `finish` verifies the assertion over intent, grant scope and
  nonce. `approveApproval` uses `sameRequest` separately to compare the
  fingerprint and allow only `request.bodyHmac` to differ in the intent.
  The model also checks that at most one attempt consumes the
  approval. It covers one ceremony, one possible join and two competing
  attempts. Delivery or loss is part of the consume step. A witness reaches
  a successful consume whose reply is lost and a second attempt that fails.
  [ask-refusal.test.ts](../gate/apps/web/src/server/authorize/ask-refusal.test.ts)
  checks that a changed fingerprint requires a fresh tap and that a changed
  intent refuses the approval.
  [authorize.test.ts](../gate/apps/web/src/server/authorize/authorize.test.ts)
  checks that exactly one concurrent retry passes and a later request asks again.
- `Permit.tla` checks that credential open requires a matching permit and
  a compatible record at the pre-open check. Open uses the captured candidate.
  The first write requires open and a second authority check. The model
  covers one attempt, one candidate and one possible edit, replacement or
  revocation. It combines the first-write check and write into one step.
  In [proxy_test.go](../proxy/internal/proxy/proxy_test.go),
  `TestCredentialGroupGatePicks` checks the selected credential at a fake
  upstream. `TestCredentialGroupAllowFailuresFailClosed` and
  `TestGateFailuresFailClosed` check that unusable replies fail closed.
  `TestAuthorityEndsWhileRequestWaits` in [recheck_test.go](../proxy/internal/proxy/recheck_test.go)
  checks refusal after the credential is replaced while the gate decides.
- `ScopeAuthority.tla` checks authority boundaries across hardware-bound
  machine keys, forwarder session credential attenuation (including an explicit
  empty credential subset), group-scoped vs machine-wide grants, and concurrent
  member, explicit group (`fw:<tok>:g_<group>/*`), and whole-machine blocks.
  It proves `NoCrossGroupGrant`, `NoBlockedOrRevokedAllow`, `NoEmptySubsetAllow`,
  and `GroupBlockRevokesGroupGrant`, with weakened-fault configs showing each
  guard is load-bearing and witnesses confirming sibling grant sharing and
  member-block isolation.
  In [group-grants.test.ts](../gate/apps/web/src/server/approvals/group-grants.test.ts),
  group grants isolate sibling groups, member blocks preserve sibling grants,
  and explicit group blocks revoke only that group's grants.
  In [keyproof_test.go](../proxy/internal/proxy/keyproof_test.go),
  TLS 1.3 key-proof enforcement, empty credential subset attenuation, session
  expiry, and group block matching are exercised against the proxy.
- `McpApprovalBind.tla` checks MCP JSON-RPC 2.0 approval retry binding across
  changing request IDs (`id: 1` -> `id: 2`), `inputSchema` SHA-256 pinning on
  `Stop asking` rules under concurrent schema-cache updates, trimmed-blob
  SHA-256 binding, and stale restart reconciliation after a retry rebinds the
  approval. Using state-derived fingerprint and rule-match operators matching
  `flow.ts`, it proves `ExactToolAndArgsBind`, `TrimmedBlobShaBind`,
  `RpcIdIndependentBind`, `SchemaPinDowngradesOnDrift`, and
  `StaleRestartPreservesReboundRetry`, with weakened-fault configs
  (`ignoreArgs`, `doubleConsume`, `includeRpcId`, `ignoreSchemaDrift`,
  `ignoreTrimmedSha`) exiting 12 and witnesses confirming reachability.
  Paired with the deterministic schedule replay tests in
  [gate.test.ts](../gate/apps/web/src/server/mcp/gate.test.ts).
- `McpOAuthRefresh.tla` checks MCP OAuth 2.1 singleflight refresh, lock/close
  epoch checks, `credStamp` AAD isolation across `credential.replace`, and
  atomic persist-before-attach ordering for `oauth_sessions.json` against a
  single-use rotating upstream refresh token and two concurrent requests.
  It proves `ZeroPlaintextWhenLocked`, `StampAADIsolation`, and
  `SingleflightPersistBeforeAttach`, with weakened-fault configs
  (`noEpochCheck`, `noStampAAD`, `noSingleflight`, `useBeforeFsync`) exiting
  12 and witnesses confirming reachability of normal attach, abort after lock,
  abort after replace, and unlock recovery. Paired with the deterministic
  schedule replay tests in
  [exchange_test.go](../proxy/internal/oauthcache/exchange_test.go).
- `ConfinementLease.tla` checks opt-in local confinement across preflight,
  bind-before-publish session lease allocation on finite ports `p1`, `p2`
  (including external `EADDRINUSE` collision and exhaustion), strict data-only
  listener scoping (rejecting control routes, root secrets, and sibling
  session secrets), record rotation and teardown before pool reuse, and nested
  confined run non-widening. It proves `NoUnconfinedFallback`,
  `ExclusiveBoundLease`, `DataPortStrictlyScoped`,
  `NoOrphanedTunnelAfterRevoke`, `NoNestedWideningOrEscape`, and
  `SafePoolReuse`, with weakened-fault configs (`fallbackUnconfined`,
  `publishBeforeBind`, `reuseBeforeClose`, `allowControlOnLease`,
  `acceptSiblingOnLease`, `skipGenCheck`, `keepTunnelOnRevoke`,
  `allowNestedEscape`) exiting 12 and four witnesses confirming reachability.
  Paired with the deterministic schedule replay tests in
  [confinement-lease.test.ts](../gate/apps/cli/src/forwarder/confinement-lease.test.ts).
- `NamedActionCommit.tla` checks named PostgreSQL mutation authorization,
  pre-hold connection release, atomic single-use approval consumption, policy
  epoch and revocation rechecks, live `pg_catalog` object/revision drift checks,
  post-send socket drops, and read-only receipt reconciliation across two
  sessions (`S1`, `S2`) and two call slots (`C1`, `C2`). Using purely
  state-derived invariants (no `Fault` predicates inside invariants), it proves
  `AtMostOneMutationPerApproval`, `TenantAndBindingIsolation`,
  `NoAuthorityAfterRevokeOrPolicyChange`, `NoDBConnectionDuringHold`, and
  `TruthfulOutcomeUnderCrash`, with eight negative fault controls
  (`nonAtomicConsume`, `autoRetryOnDrop`, `callerTenantOverride`,
  `skipRevisionCheck`, `skipObjectDriftCheck`, `skipDispatchRecheck`,
  `holdWithOpenConn`, `claimRefusedOnAmbiguousDrop`) exiting 12 and five
  reachability witnesses. Paired with
  [action-commit.test.ts](../gate/apps/web/src/server/pg/action-commit.test.ts).
- `SshHostboundSign.tla` checks how the proxy process signs SSH logins while the
  gate process is the adversary: it may answer any login with any assertion the
  person made, or with any grant id. Two machines, two servers, three logins and
  one lock, one block, or one target deleted and enrolled again. It proves `NoCrossHostOrUnboundSignature`,
  `NoSignatureWithoutVerifiedPhoneProof`, `NoForwardedHopWhenDenied`,
  `NoSignOrActiveLifelineAfterLockOrBlock` (an open `scro ssh dial` connection
  outlives a lock or a block by less than its lease), `NoSignatureAfterDeadline`,
  `NoGrantAfterLockOrBlock` and `NoGrantResurrectionAfterTargetDelete`. Each
  weakened config in `run.sh` (`skipBind`, `trustGate`, `anyNonce`, `anyTarget`, `endlessGrant`,
  `allowBrowserWhenPhoneRequired`, `ignoreForward`, `skipRecheck`, `skipEpoch`,
  `keepOpen`, `timerOnly`, `grantTimerOnly`, `grantAfterBlock`,
  `grantAfterDeadline`, `resurrectGrant`) exits 12. Eight witnesses, each
  exiting 12 too, show what the guards still allow. Among them,
  `NoOtherMachineSignsAcrossBlock` finds machine `b` signing while machine `a` is
  blocked, and `NoLifelineEnds` finds an open connection that a lock or a block
  closed. It models no key
  imported with `--legacy-target`, whose logins may name no host key. Paired with the
  schedule replay tests in
  [sign_replay_test.go](../proxy/internal/sshbroker/sign_replay_test.go).
- `CanaryResponse.tla` checks breach-canary safety and queue isolation across
  two machines (`M1`, `M2`), session groups (`G1`, `G2`, `G3`), token
  generations, decoy states (`prepared`, `active`, `retired`), response
  policies (`alert`, `block_session`, `block_machine`, `lock_vault`), and the
  shared 30-token push-relay budget (`SettlementCap = 4`, `CanaryBurstCap = 6`).
  It proves `CanaryNeverAuthorizesUpstream`, `DefaultNeverLocksVault`,
  `CoalescedQueueNeverStarvesApprovals`, and `ScopedBlockIsolatesTargetOnly`,
  with negative fault configs (`allowFallbackOnDecoy`, `lockOnDefaultAlert`,
  `unboundedCanaryRelay`, `crossMachineBlock`, `escalateUnattributedSession`,
  `enforceOnPreparedOrRetired`, `extendBlockOnRepeat`, `enforceOnAnomaly`)
  exiting 12 and witnesses confirming reachability. Paired with
  [response_replay_test.go](../proxy/internal/canaries/response_replay_test.go)
  and
  [canary-alerts.test.ts](../gate/apps/web/src/server/notify/canary-alerts.test.ts).
- `TrackedTeardown.tla` checks a teardown grant across one approved create, the
  service's answer, a lost or repeated report, the end of the grant, and up to
  three deletes that name the created or an older resource, here or under
  another credential, app, account or project. It proves `OnlyTheCreated`,
  `OnlyAfterVerifiedCreate`, `OnlyAtHome`, `AtMostOneDelete` and
  `OnlyUnderLiveGrant`, with weakened-fault configs (`trackFailed`,
  `trackAmbiguous`, `ignoreId`, `deletePending`, `ignorePlace`, `noSpend`,
  `retrack`, `ignoreEnd`) exiting 12 and witnesses confirming reachability of
  a teardown and of each refusal. Paired with
  [teardown.test.ts](../gate/apps/web/src/server/teardown/teardown.test.ts)
  and [created_test.go](../proxy/internal/proxy/created_test.go).
- `SuspendDeadline.tla` checks suspend/wake deadline enforcement across wall
  time (`wallNow`), a suspend-aware monotonic clock (`contNow`,
  `CLOCK_BOOTTIME` on Linux / `wall - kern.boottime` on macOS), and an
  OS-paused monotonic clock (`monoNow`), covering proxy vault unlock windows, in-flight credential open
  and first-write checks, in-flight holds (splitting wakeup signal from
  transactional consumption), approval pending and consume deadlines, NTP
  forward/backward wall steps, continuous-TTL request-record eviction (`expired`
  reason vs missing after proxy restart), and gate restart reconciliation.
  Using purely state-derived invariants, it proves `NoOverdueOpenOrWriteOnWake`,
  `NoExtensionOnBackwardClockStep`, `NoFreshHoldBudgetOnWake`,
  `NoOverdueApprovalConsume`, `NoExpiredHoldConsume`, `NoLateHoldWake`, and
  `SleepDoesNotTriggerRestartExpiry`, with negative fault controls
  (`monoOnlyVault`, `wallOnlyVault`, `freshHoldAfterSleep`,
  `skipConsumeDeadline`, `skipHoldDeadlineOnConsume`, `signalBeforeClockCheck`,
  `sleepTriggersRestart`, `expiredRecordTriggersRestart`) exiting 12 and eight
  witnesses confirming reachability. Paired with
  [vault_suspend_test.go](../proxy/internal/vault/vault_suspend_test.go) and
  [suspend-deadlines.test.ts](../gate/apps/web/src/server/suspend-deadlines.test.ts).

For a lost reply after consumption, the gate tests cover concurrent
consumption and the proxy's `TestGateFailuresFailClosed` covers a truncated
allow reply from a fake gate. Only the model checks consumption, loss of the
reply and the failed retry in a single schedule.

## Policy proof and differential check

`policy/Policy.lean` proves that concatenating nonempty action lists takes
the stricter decision and that the winning mode can only tighten under fixed
winners. It also proves properties of locked and unresolved handling. The
differential check takes a finite set emitted by Lean, sends only the inputs
to the TypeScript evaluator and compares its outputs separately. It compares
request mode and action reasons, including indexes.
Cases cover three-rule lists with two scope ranks, two condition ranks and
three modes, with action pattern and agent fixed. Smaller cases cover bounds,
match outcomes, mixed decisions, locked and unresolved actions, and an empty
request.
Classification, provider matching vocabularies and general equivalence with
TypeScript remain outside the proof.

## Review verifier changes

The **Formal verification** workflow checks out the exact pull request head
or the commit pushed to `main` as the candidate. It takes the verifier from
the pull request base or the revision before the push to `main`. On a pull
request, the regular application workflows can still test GitHub's synthetic
merge commit. Use the candidate and baseline SHAs in the verification job's
summary to identify the revisions it tested. The accepted suite checks its own
protocol models. Its independent comparison with candidate code covers only
the TypeScript policy evaluator. The host retains the expected outcomes and
compares them with results from the candidate evaluator in a read-only
container without networking. Current implementation replays run in their
gate and proxy workflows. Proposed verifier changes run separately. On the
first run, only the proposed verifier can run because the baseline has no
suite. The baseline comparison assumes a trusted baseline and a trusted
workflow. A candidate can propose workflow edits. Review those edits along
with the properties, bounds and correspondence to implementation tests
before accepting a new baseline.

In GitHub Actions, open **Verification critic** and choose **Run workflow**
on the default branch. Use full lowercase commit SHAs for `base` and
`candidate`. The base must be in the history of both the workflow revision
and the candidate. Explicit dispatch sends selected patches and exact-candidate
check metadata to the configured model. The workflow fetches the candidate
commit without checking out or executing its code. Each patch is capped at
100,000 bytes. Truncated or binary patches and missing check evidence can
leave a review incomplete. Read `verification-evidence-<attempt>` and
`verification-advice-<attempt>` in the run's artifacts. Use a new dispatch
to repeat the review. The report is advisory. A check observed on the exact
candidate does not establish which baseline its run used. Check findings
and gaps against the linked evidence before acting on them.
