--------------------------- MODULE CanaryResponse ---------------------------
EXTENDS Naturals

CONSTANT Fault

Machines == {"M1", "M2"}
Groups == {"G1", "G2", "G3"}
Policies == {"alert", "block_session", "block_machine", "lock_vault"}
Scopes == {"all", "G1", "G2", "G3"}
RelayCapacity == 30
SettlementCap == 4
CanaryBurstCap == 6

VARIABLES
    vaultState,
    tokenGen,
    policy,
    canaryState,
    canaryGen,
    blockExpiry,
    coalesceOpen,
    canaryQueue,
    canaryBucketUsed,
    approvalPending,
    approvalDispatched,
    canaryDispatched,
    decoyRoutedUpstream,
    realCredRouted,
    siblingAllowed,
    tick,
    blockExtended,
    lastHitKind,
    lastHitAttributed,
    lastHitActiveMatch,
    lastHitPolicy,
    lastDisposition,
    everLeftAlert

vars == <<
    vaultState, tokenGen, policy, canaryState, canaryGen, blockExpiry,
    coalesceOpen, canaryQueue, canaryBucketUsed, approvalPending,
    approvalDispatched, canaryDispatched, decoyRoutedUpstream, realCredRouted,
    siblingAllowed, tick, blockExtended, lastHitKind, lastHitAttributed,
    lastHitActiveMatch, lastHitPolicy, lastDisposition, everLeftAlert
>>

IsBlocked(m, g, t) ==
    (blockExpiry[m]["all"] > t) \/ (blockExpiry[m][g] > t)

ActiveDecoyMatch ==
    (canaryState = "active") /\ (canaryGen = tokenGen["M1"])

CanaryInTable ==
    canaryState \in {"prepared", "active", "retired"}

StartBlock(m, scope, t) ==
    LET cur == blockExpiry[m][scope]
        next == t + 2
        preserve == (Fault # "extendBlockOnRepeat") /\ (cur > t)
        val == IF preserve THEN cur ELSE next
        extended == (cur > t) /\ (val > cur)
    IN [expiry |-> val, extended |-> extended]

Init ==
    /\ vaultState = "Unlocked"
    /\ tokenGen = [m \in Machines |-> 1]
    /\ policy = [m \in Machines |-> "alert"]
    /\ canaryState = "prepared"
    /\ canaryGen = 1
    /\ blockExpiry = [m \in Machines |-> [s \in Scopes |-> 0]]
    /\ coalesceOpen = FALSE
    /\ canaryQueue = 0
    /\ canaryBucketUsed = 0
    /\ approvalPending = 1
    /\ approvalDispatched = FALSE
    /\ canaryDispatched = 0
    /\ decoyRoutedUpstream = FALSE
    /\ realCredRouted = FALSE
    /\ siblingAllowed = FALSE
    /\ tick = 1
    /\ blockExtended = FALSE
    /\ lastHitKind = "none"
    /\ lastHitAttributed = FALSE
    /\ lastHitActiveMatch = FALSE
    /\ lastHitPolicy = "alert"
    /\ lastDisposition = "none"
    /\ everLeftAlert = FALSE

PublishActivate ==
    /\ canaryState = "prepared"
    /\ canaryState' = "active"
    /\ UNCHANGED <<vaultState, tokenGen, policy, canaryGen, blockExpiry,
                   coalesceOpen, canaryQueue, canaryBucketUsed, approvalPending,
                   approvalDispatched, canaryDispatched, decoyRoutedUpstream,
                   realCredRouted, siblingAllowed, tick, blockExtended,
                   lastHitKind, lastHitAttributed, lastHitActiveMatch,
                   lastHitPolicy, lastDisposition, everLeftAlert>>

RotateRetire ==
    /\ canaryState \in {"prepared", "active"}
    /\ canaryState' = "retired"
    /\ tokenGen' = [tokenGen EXCEPT !["M1"] = IF @ < 2 THEN @ + 1 ELSE @]
    /\ UNCHANGED <<vaultState, policy, canaryGen, blockExpiry, coalesceOpen,
                   canaryQueue, canaryBucketUsed, approvalPending,
                   approvalDispatched, canaryDispatched, decoyRoutedUpstream,
                   realCredRouted, siblingAllowed, tick, blockExtended,
                   lastHitKind, lastHitAttributed, lastHitActiveMatch,
                   lastHitPolicy, lastDisposition, everLeftAlert>>

ChangePolicy ==
    /\ \E p \in Policies :
        /\ policy' = [policy EXCEPT !["M1"] = p]
        /\ everLeftAlert' = (everLeftAlert \/ p # "alert")
    /\ UNCHANGED <<vaultState, tokenGen, canaryState, canaryGen, blockExpiry,
                   coalesceOpen, canaryQueue, canaryBucketUsed, approvalPending,
                   approvalDispatched, canaryDispatched, decoyRoutedUpstream,
                   realCredRouted, siblingAllowed, tick, blockExtended,
                   lastHitKind, lastHitAttributed, lastHitActiveMatch,
                   lastHitPolicy, lastDisposition>>

AdvanceTick ==
    /\ tick < 2
    /\ tick' = tick + 1
    /\ coalesceOpen' = FALSE
    /\ UNCHANGED <<vaultState, tokenGen, policy, canaryState, canaryGen,
                   blockExpiry, canaryQueue, canaryBucketUsed, approvalPending,
                   approvalDispatched, canaryDispatched, decoyRoutedUpstream,
                   realCredRouted, siblingAllowed, blockExtended, lastHitKind,
                   lastHitAttributed, lastHitActiveMatch, lastHitPolicy,
                   lastDisposition, everLeftAlert>>

\* Enqueue into coalesced outbox: repeat hits on one source within an open
\* coalesce window add 0 events; distinct-source anomalies can queue up to 7
\* (exceeding CanaryBurstCap = 6 to prove unbounded relay starves approvals).
NextQueue(q, open) ==
    IF open THEN q ELSE IF q < 7 THEN q + 1 ELSE q

NextFloodQueue(q) ==
    IF q < 7 THEN q + 1 ELSE q

\* Real credential requests on all three groups: (M1,G1), (M1,G2), (M2,G3).
RouteRealCredential ==
    /\ \E pair \in {<<"M1", "G1">>, <<"M1", "G2">>, <<"M2", "G3">>} :
        LET m == pair[1]
            g == pair[2]
            allowed == (vaultState = "Unlocked") /\ ~IsBlocked(m, g, tick)
            isSibling == (m = "M2") \/ (m = "M1" /\ g = "G2")
        IN /\ realCredRouted' = (realCredRouted \/ allowed)
           /\ siblingAllowed' = (siblingAllowed \/ (allowed /\ isSibling))
           /\ UNCHANGED <<vaultState, tokenGen, policy, canaryState, canaryGen,
                          blockExpiry, coalesceOpen, canaryQueue,
                          canaryBucketUsed, approvalPending, approvalDispatched,
                          canaryDispatched, decoyRoutedUpstream, tick,
                          blockExtended, lastHitKind, lastHitAttributed,
                          lastHitActiveMatch, lastHitPolicy, lastDisposition,
                          everLeftAlert>>

\* Calibrated CONNECT anomaly signal (never enforces beyond alert unless Fault="enforceOnAnomaly").
AnomalyHit ==
    LET p == policy["M1"]
        disp == IF Fault = "enforceOnAnomaly" /\ p # "alert" THEN p ELSE "alert"
        resAll == StartBlock("M1", "all", tick)
    IN /\ lastHitKind' = "anomaly"
       /\ lastHitAttributed' = FALSE
       /\ lastHitActiveMatch' = FALSE
       /\ lastHitPolicy' = p
       /\ lastDisposition' = disp
       /\ blockExtended' = (blockExtended \/ (disp = "block_machine" /\ resAll.extended))
       /\ vaultState' = IF disp = "lock_vault" THEN "Locked" ELSE vaultState
       /\ blockExpiry' =
           IF disp = "block_machine"
           THEN [blockExpiry EXCEPT !["M1"]["all"] = resAll.expiry]
           ELSE blockExpiry
       /\ coalesceOpen' = TRUE
       /\ canaryQueue' = NextFloodQueue(canaryQueue)
       /\ UNCHANGED <<tokenGen, policy, canaryState, canaryGen, canaryBucketUsed,
                      approvalPending, approvalDispatched, canaryDispatched,
                      decoyRoutedUpstream, realCredRouted, siblingAllowed, tick,
                      everLeftAlert>>

\* RouteRequest for a decoy across prepared/active/retired states.
\* Pre-match decoy table intercepts and denies unless Fault="allowFallbackOnDecoy"
\* omits the intercept and falls through to single-candidate credential injection.
RouteDecoyRequest ==
    /\ CanaryInTable
    /\ \E attributed \in {FALSE, TRUE} :
        LET p == policy["M1"]
            active == ActiveDecoyMatch
            intercepted == (Fault # "allowFallbackOnDecoy")
            shouldEnforce == active \/ (Fault = "enforceOnPreparedOrRetired")
            disp ==
                IF ~shouldEnforce THEN "alert"
                ELSE IF p = "alert" THEN
                    (IF Fault = "lockOnDefaultAlert" THEN "lock_vault" ELSE "alert")
                ELSE IF p = "block_session" THEN
                    IF attributed THEN "block_session"
                    ELSE IF Fault = "escalateUnattributedSession" THEN "block_machine"
                    ELSE "alert"
                ELSE p
            resAll == StartBlock("M1", "all", tick)
            resG1 == StartBlock("M1", "G1", tick)
        IN /\ decoyRoutedUpstream' = (decoyRoutedUpstream \/ (~intercepted /\ vaultState = "Unlocked"))
           /\ lastHitKind' = "canary"
           /\ lastHitAttributed' = attributed
           /\ lastHitActiveMatch' = active
           /\ lastHitPolicy' = p
           /\ lastDisposition' = disp
           /\ blockExtended' =
               (blockExtended
                \/ (disp = "block_machine" /\ resAll.extended)
                \/ (disp = "block_session" /\ resG1.extended))
           /\ vaultState' = IF disp = "lock_vault" THEN "Locked" ELSE vaultState
           /\ blockExpiry' =
               CASE disp = "block_machine" ->
                    IF Fault = "crossMachineBlock"
                    THEN [blockExpiry EXCEPT !["M1"]["all"] = resAll.expiry, !["M2"]["all"] = tick + 2]
                    ELSE [blockExpiry EXCEPT !["M1"]["all"] = resAll.expiry]
                 [] disp = "block_session" ->
                    [blockExpiry EXCEPT !["M1"]["G1"] = resG1.expiry]
                 [] OTHER -> blockExpiry
           /\ coalesceOpen' = TRUE
           /\ canaryQueue' = IF active THEN NextQueue(canaryQueue, coalesceOpen) ELSE canaryQueue
           /\ UNCHANGED <<tokenGen, policy, canaryState, canaryGen,
                          canaryBucketUsed, approvalPending, approvalDispatched,
                          canaryDispatched, realCredRouted, siblingAllowed,
                          tick, everLeftAlert>>

\* Isolated canary alert relay dispatch constrained by CanaryBurstCap = 6.
DispatchCanaryNotice ==
    /\ canaryQueue > 0
    /\ IF Fault = "unboundedCanaryRelay"
       THEN canaryDispatched < 7
       ELSE canaryBucketUsed < CanaryBurstCap
    /\ canaryQueue' = canaryQueue - 1
    /\ canaryBucketUsed' = IF canaryBucketUsed < CanaryBurstCap THEN canaryBucketUsed + 1 ELSE canaryBucketUsed
    /\ canaryDispatched' = canaryDispatched + 1
    /\ UNCHANGED <<vaultState, tokenGen, policy, canaryState, canaryGen,
                   blockExpiry, coalesceOpen, approvalPending,
                   approvalDispatched, decoyRoutedUpstream, realCredRouted,
                   siblingAllowed, tick, blockExtended, lastHitKind,
                   lastHitAttributed, lastHitActiveMatch, lastHitPolicy,
                   lastDisposition, everLeftAlert>>

DispatchApprovalNotice ==
    /\ approvalPending > 0
    /\ ~approvalDispatched
    /\ (RelayCapacity - SettlementCap - canaryDispatched) >= 20
    /\ approvalDispatched' = TRUE
    /\ approvalPending' = 0
    /\ UNCHANGED <<vaultState, tokenGen, policy, canaryState, canaryGen,
                   blockExpiry, coalesceOpen, canaryQueue, canaryBucketUsed,
                   canaryDispatched, decoyRoutedUpstream, realCredRouted,
                   siblingAllowed, tick, blockExtended, lastHitKind,
                   lastHitAttributed, lastHitActiveMatch, lastHitPolicy,
                   lastDisposition, everLeftAlert>>

Next ==
    \/ PublishActivate
    \/ RotateRetire
    \/ ChangePolicy
    \/ AdvanceTick
    \/ RouteRealCredential
    \/ AnomalyHit
    \/ RouteDecoyRequest
    \/ DispatchCanaryNotice
    \/ DispatchApprovalNotice

\* Safety Invariants
CanaryNeverAuthorizesUpstream ==
    ~decoyRoutedUpstream

DefaultNeverLocksVault ==
    (~everLeftAlert) =>
        (vaultState = "Unlocked" /\ blockExpiry["M1"]["all"] = 0 /\ blockExpiry["M1"]["G1"] = 0)

CoalescedQueueNeverStarvesApprovals ==
    (RelayCapacity - SettlementCap - canaryDispatched) >= 20

ScopedBlockIsolatesTargetOnly ==
    /\ ~IsBlocked("M2", "G3", tick)
    /\ blockExpiry["M1"]["G2"] = 0
    /\ (blockExpiry["M1"]["all"] <= tick => ~IsBlocked("M1", "G2", tick))
    /\ ~blockExtended
    /\ (lastHitKind = "anomaly" => lastDisposition = "alert")
    /\ (lastHitKind = "canary" /\ ~lastHitAttributed /\ lastHitPolicy = "block_session" => lastDisposition = "alert")
    /\ (lastHitKind = "canary" /\ ~lastHitActiveMatch =>
        lastDisposition = "alert" \/ lastDisposition = "none")

\* Reachability witnesses (each violated => exit 12)
NoActiveBlockMachine == ~(lastDisposition = "block_machine" /\ lastHitKind = "canary")
NoActiveBlockSession == ~(lastDisposition = "block_session" /\ lastHitKind = "canary" /\ lastHitAttributed)
NoLockVaultOptIn == ~(lastDisposition = "lock_vault" /\ vaultState = "Locked")
NoApprovalDelivered == ~approvalDispatched
NoRetiredDecoy == canaryState # "retired"
=============================================================================
