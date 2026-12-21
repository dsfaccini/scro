--------------------------- MODULE CanaryResponse ---------------------------
EXTENDS Naturals

CONSTANT Fault

Machines == {"M1", "M2"}
Groups == {"G1", "G2", "G3"}
Policies == {"alert", "block_session", "block_machine", "lock_vault"}
CanaryStates == {"prepared", "active", "retired"}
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
    canaryUsed,
    approvalPending,
    approvalDispatched,
    canaryDispatched,
    upstreamAuthorized,
    tick,
    lastHitKind,
    lastAttributed,
    lastPolicyApplied,
    lastBlockExtended,
    lastHitActiveMatch,
    lastHitPolicy,
    everLeftAlert

vars == <<
    vaultState, tokenGen, policy, canaryState, canaryGen, blockExpiry,
    canaryUsed, approvalPending, approvalDispatched, canaryDispatched,
    upstreamAuthorized, tick, lastHitKind, lastAttributed,
    lastPolicyApplied, lastBlockExtended, lastHitActiveMatch, lastHitPolicy,
    everLeftAlert
>>

Init ==
    /\ vaultState = "Unlocked"
    /\ tokenGen = [m \in Machines |-> 1]
    /\ policy = [m \in Machines |-> "alert"]
    /\ canaryState = "prepared"
    /\ canaryGen = 1
    /\ blockExpiry = [m \in Machines |-> [g \in {"all", "G1", "G2", "G3"} |-> 0]]
    /\ canaryUsed = 0
    /\ approvalPending = 1
    /\ approvalDispatched = FALSE
    /\ canaryDispatched = 0
    /\ upstreamAuthorized = FALSE
    /\ tick = 1
    /\ lastHitKind = "none"
    /\ lastAttributed = FALSE
    /\ lastPolicyApplied = "none"
    /\ lastBlockExtended = FALSE
    /\ lastHitActiveMatch = FALSE
    /\ lastHitPolicy = "alert"
    /\ everLeftAlert = FALSE

PublishActivate ==
    /\ canaryState = "prepared"
    /\ canaryState' = "active"
    /\ UNCHANGED <<vaultState, tokenGen, policy, canaryGen, blockExpiry, canaryUsed,
                   approvalPending, approvalDispatched, canaryDispatched, upstreamAuthorized,
                   tick, lastHitKind, lastAttributed, lastPolicyApplied, lastBlockExtended,
                   lastHitActiveMatch, lastHitPolicy, everLeftAlert>>

RotateRetire ==
    /\ canaryState \in {"prepared", "active"}
    /\ canaryState' = "retired"
    /\ tokenGen' = [tokenGen EXCEPT !["M1"] = IF @ < 2 THEN @ + 1 ELSE @]
    /\ UNCHANGED <<vaultState, policy, canaryGen, blockExpiry, canaryUsed,
                   approvalPending, approvalDispatched, canaryDispatched, upstreamAuthorized,
                   tick, lastHitKind, lastAttributed, lastPolicyApplied, lastBlockExtended,
                   lastHitActiveMatch, lastHitPolicy, everLeftAlert>>

ChangePolicy ==
    /\ \E p \in Policies :
        /\ policy' = [policy EXCEPT !["M1"] = p]
        /\ everLeftAlert' = (everLeftAlert \/ p # "alert")
    /\ UNCHANGED <<vaultState, tokenGen, canaryState, canaryGen, blockExpiry, canaryUsed,
                   approvalPending, approvalDispatched, canaryDispatched, upstreamAuthorized,
                   tick, lastHitKind, lastAttributed, lastPolicyApplied, lastBlockExtended,
                   lastHitActiveMatch, lastHitPolicy>>

AdvanceTick ==
    /\ tick < 3
    /\ tick' = tick + 1
    /\ UNCHANGED <<vaultState, tokenGen, policy, canaryState, canaryGen, blockExpiry,
                   canaryUsed, approvalPending, approvalDispatched, canaryDispatched,
                   upstreamAuthorized, lastHitKind, lastAttributed, lastPolicyApplied,
                   lastBlockExtended, lastHitActiveMatch, lastHitPolicy, everLeftAlert>>

EnforceFor(m, isDecoy, attributed, curState, curGen) ==
    LET p == policy[m]
        activeMatch == (curState = "active" /\ curGen = tokenGen[m])
        shouldEnforce ==
            IF ~isDecoy THEN (Fault = "enforceOnAnomaly")
            ELSE IF ~activeMatch THEN (Fault = "enforceOnPreparedOrRetired")
            ELSE TRUE
    IN IF ~shouldEnforce THEN "alert"
       ELSE IF p = "alert" THEN (IF Fault = "lockOnDefaultAlert" THEN "lock_vault" ELSE "alert")
       ELSE IF p = "block_session" THEN
            IF attributed THEN "block_session"
            ELSE IF Fault = "escalateUnattributedSession" THEN "block_machine"
            ELSE "alert"
       ELSE p

AnomalyHit ==
    /\ LET disp == EnforceFor("M1", FALSE, FALSE, canaryState, canaryGen)
       IN /\ lastHitKind' = "anomaly"
          /\ lastAttributed' = FALSE
          /\ lastPolicyApplied' = disp
          /\ lastBlockExtended' = FALSE
          /\ lastHitActiveMatch' = FALSE
          /\ lastHitPolicy' = policy["M1"]
          /\ vaultState' = IF disp = "lock_vault" THEN "Locked" ELSE vaultState
          /\ blockExpiry' =
              IF disp = "block_machine" THEN
                  [blockExpiry EXCEPT !["M1"]["all"] = tick + 1]
              ELSE blockExpiry
          /\ canaryUsed' = IF canaryUsed < CanaryBurstCap THEN canaryUsed + 1 ELSE canaryUsed
          /\ UNCHANGED <<tokenGen, policy, canaryState, canaryGen, approvalPending,
                         approvalDispatched, canaryDispatched, upstreamAuthorized, tick, everLeftAlert>>

CanaryHit ==
    /\ \E attributed \in {FALSE, TRUE} :
        LET disp == EnforceFor("M1", TRUE, attributed, canaryState, canaryGen)
            curAll == blockExpiry["M1"]["all"]
            curG1 == blockExpiry["M1"]["G1"]
            newExpiry == tick + 1
            extAll == (disp = "block_machine" /\ curAll > tick)
            extG1 == (disp = "block_session" /\ curG1 > tick)
            doExtend == (Fault = "extendBlockOnRepeat")
        IN /\ lastHitKind' = "canary"
           /\ lastAttributed' = attributed
           /\ lastPolicyApplied' = disp
           /\ lastBlockExtended' = (doExtend /\ (extAll \/ extG1))
           /\ lastHitActiveMatch' = (canaryState = "active" /\ canaryGen = tokenGen["M1"])
           /\ lastHitPolicy' = policy["M1"]
           /\ upstreamAuthorized' = (Fault = "allowFallbackOnDecoy")
           /\ vaultState' = IF disp = "lock_vault" THEN "Locked" ELSE vaultState
           /\ blockExpiry' =
               CASE disp = "block_machine" ->
                    LET nextM1 == IF curAll <= tick \/ doExtend THEN newExpiry ELSE curAll
                        nextM2 == IF Fault = "crossMachineBlock" THEN newExpiry ELSE blockExpiry["M2"]["all"]
                    IN [blockExpiry EXCEPT !["M1"]["all"] = nextM1, !["M2"]["all"] = nextM2]
                 [] disp = "block_session" ->
                    LET nextG1 == IF curG1 <= tick \/ doExtend THEN newExpiry ELSE curG1
                    IN [blockExpiry EXCEPT !["M1"]["G1"] = nextG1]
                 [] OTHER -> blockExpiry
           /\ canaryUsed' = IF canaryUsed < CanaryBurstCap THEN canaryUsed + 1 ELSE canaryUsed
           /\ UNCHANGED <<tokenGen, policy, canaryState, canaryGen, approvalPending,
                          approvalDispatched, canaryDispatched, tick, everLeftAlert>>

DispatchCanaryNotice ==
    /\ canaryDispatched < 2
    /\ canaryUsed > 0
    /\ IF Fault = "unboundedCanaryRelay" THEN TRUE ELSE canaryDispatched < CanaryBurstCap
    /\ canaryDispatched' = IF Fault = "unboundedCanaryRelay" THEN RelayCapacity ELSE canaryDispatched + 1
    /\ UNCHANGED <<vaultState, tokenGen, policy, canaryState, canaryGen, blockExpiry,
                   canaryUsed, approvalPending, approvalDispatched, upstreamAuthorized,
                   tick, lastHitKind, lastAttributed, lastPolicyApplied, lastBlockExtended,
                   lastHitActiveMatch, lastHitPolicy, everLeftAlert>>

DispatchApprovalNotice ==
    /\ approvalPending > 0
    /\ ~approvalDispatched
    /\ (RelayCapacity - SettlementCap - canaryDispatched) >= 20
    /\ approvalDispatched' = TRUE
    /\ approvalPending' = 0
    /\ UNCHANGED <<vaultState, tokenGen, policy, canaryState, canaryGen, blockExpiry,
                   canaryUsed, canaryDispatched, upstreamAuthorized,
                   tick, lastHitKind, lastAttributed, lastPolicyApplied, lastBlockExtended,
                   lastHitActiveMatch, lastHitPolicy, everLeftAlert>>

Next ==
    \/ PublishActivate
    \/ RotateRetire
    \/ ChangePolicy
    \/ AdvanceTick
    \/ AnomalyHit
    \/ CanaryHit
    \/ DispatchCanaryNotice
    \/ DispatchApprovalNotice

\* Safety Invariants
CanaryNeverAuthorizesUpstream == ~upstreamAuthorized

DefaultNeverLocksVault ==
    (~everLeftAlert) =>
        (vaultState = "Unlocked" /\ blockExpiry["M1"]["all"] = 0 /\ blockExpiry["M1"]["G1"] = 0)

CoalescedQueueNeverStarvesApprovals ==
    (RelayCapacity - SettlementCap - canaryDispatched) >= 20

ScopedBlockIsolatesTargetOnly ==
    /\ blockExpiry["M2"]["all"] = 0
    /\ blockExpiry["M1"]["G2"] = 0
    /\ ~lastBlockExtended
    /\ (lastHitKind = "anomaly" => lastPolicyApplied = "alert")
    /\ (lastHitKind = "canary" /\ ~lastAttributed /\ lastHitPolicy = "block_session" => lastPolicyApplied = "alert")
    /\ (lastHitKind = "canary" /\ ~lastHitActiveMatch =>
        lastPolicyApplied = "alert" \/ lastPolicyApplied = "none")

\* Reachability witnesses (each violated => exit 12)
NoActiveBlockMachine == ~(lastPolicyApplied = "block_machine" /\ lastHitKind = "canary")
NoActiveBlockSession == ~(lastPolicyApplied = "block_session" /\ lastHitKind = "canary" /\ lastAttributed)
NoLockVaultOptIn == ~(lastPolicyApplied = "lock_vault" /\ vaultState = "Locked")
NoApprovalDelivered == ~approvalDispatched
NoRetiredDecoy == canaryState # "retired"
=============================================================================
