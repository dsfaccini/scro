----------------------- MODULE NamedActionCommit -----------------------
EXTENDS Naturals, FiniteSets, Sequences

(*
 * Models named PostgreSQL mutation authorization, hold, atomic single-use
 * consume, pre-open/catalog checks, asynchronous PostgreSQL backend commit,
 * decoupled post-send socket drop, and read-only receipt reconciliation.
 *
 * Every safety invariant is derived strictly from state transitions.
 * Fault only relaxes transition guards inside Next; no invariant reads Fault.
 *)

CONSTANT Fault

Sessions == {"S1", "S2"}
Tenants == {"T1", "T2"}
Calls == {"C1", "C2"}
Kinds == {"read", "mutation"}

SessionTenant(s) == IF s = "S1" THEN "T1" ELSE "T2"
NoBinding == [tenant |-> "none", idem |-> "none", expectedRev |-> 0, objRev |-> 0, policyEpoch |-> 0]

VARIABLES
    policyEpoch,       \* Current signed policy epoch (1 or 2)
    sessionRevoked,    \* [Sessions -> BOOLEAN]
    dbJobRev,          \* [Tenants -> {1, 2}] current DB row revision per tenant
    dbObjRev,          \* Current live pg_catalog object revision (1 or 2)
    approvalState,     \* "none" | "pending" | "approved" | "consumed"
    approvedBinding,   \* Binding committed by passkey approval
    consumedCount,     \* Count of approval consumptions across calls
    callSession,       \* [Calls -> Sessions]
    callKind,          \* [Calls -> Kinds]
    callTenant,        \* [Calls -> Tenants] resolved tenant sent on call
    callIdem,          \* [Calls -> {"K1", "K2"}]
    callExpectedRev,   \* [Calls -> {1, 2}]
    callPinnedObjRev,  \* [Calls -> {1, 2}]
    callPhase,         \* [Calls -> {"idle","holding","authorized","dispatched","done"}]
    dbConnHeld,        \* [Calls -> {"none","read","exec"}]
    dbInFlight,        \* [Calls -> {"none","committing","committed","aborted"}] backend execution state
    brokerWait,        \* [Calls -> {"none","waiting_reply","dropped"}] transport state decoupled from backend
    dispatchUnguarded, \* [Calls -> BOOLEAN] true only when autoRetryOnDrop re-dispatches without idempotency/revision guard
    dbEffectCount,     \* Number of committed DB mutations
    dbEffects,         \* Sequence of committed DB effect records
    dbReceipts,        \* Set of committed receipt records
    dispatchAuthEpoch, \* [Calls -> {0,1,2}] policy epoch observed at exec dispatch
    dispatchRevoked,   \* [Calls -> BOOLEAN] session revocation observed at exec dispatch
    dispatchJobRev,    \* [Calls -> {0,1,2}] DB row revision observed at exec dispatch
    dispatchObjRev,    \* [Calls -> {0,1,2}] catalog object revision observed at exec dispatch
    gateOutcome,       \* [Calls -> {"none","allowed","succeeded","succeeded_reconciled","conflict","refused","outcome_unknown"}]
    readDone,          \* BOOLEAN: at least one read completed
    disconnectSeen,    \* BOOLEAN: client disconnected during hold while approval preserved
    conflictSeen,      \* BOOLEAN: concurrent revision drift triggered conflict
    reconciledSeen,    \* BOOLEAN: post-send drop reconciled via committed receipt
    unknownSeen        \* BOOLEAN: post-send drop with in-flight commit reported outcome_unknown

vars == <<
    policyEpoch, sessionRevoked, dbJobRev, dbObjRev,
    approvalState, approvedBinding, consumedCount,
    callSession, callKind, callTenant, callIdem, callExpectedRev, callPinnedObjRev,
    callPhase, dbConnHeld, dbInFlight, brokerWait, dispatchUnguarded,
    dbEffectCount, dbEffects, dbReceipts,
    dispatchAuthEpoch, dispatchRevoked, dispatchJobRev, dispatchObjRev, gateOutcome,
    readDone, disconnectSeen, conflictSeen, reconciledSeen, unknownSeen
>>

Init ==
    /\ policyEpoch = 1
    /\ sessionRevoked = [s \in Sessions |-> FALSE]
    /\ dbJobRev = [t \in Tenants |-> 1]
    /\ dbObjRev = 1
    /\ approvalState = "none"
    /\ approvedBinding = NoBinding
    /\ consumedCount = 0
    /\ callSession = [c \in Calls |-> IF c = "C1" THEN "S1" ELSE "S2"]
    /\ callKind = [c \in Calls |-> "mutation"]
    /\ callTenant = [c \in Calls |-> SessionTenant(IF c = "C1" THEN "S1" ELSE "S2")]
    /\ callIdem = [c \in Calls |-> "K1"]
    /\ callExpectedRev = [c \in Calls |-> 1]
    /\ callPinnedObjRev = [c \in Calls |-> 1]
    /\ callPhase = [c \in Calls |-> "idle"]
    /\ dbConnHeld = [c \in Calls |-> "none"]
    /\ dbInFlight = [c \in Calls |-> "none"]
    /\ brokerWait = [c \in Calls |-> "none"]
    /\ dispatchUnguarded = [c \in Calls |-> FALSE]
    /\ dbEffectCount = 0
    /\ dbEffects = <<>>
    /\ dbReceipts = {}
    /\ dispatchAuthEpoch = [c \in Calls |-> 0]
    /\ dispatchRevoked = [c \in Calls |-> FALSE]
    /\ dispatchJobRev = [c \in Calls |-> 0]
    /\ dispatchObjRev = [c \in Calls |-> 0]
    /\ gateOutcome = [c \in Calls |-> "none"]
    /\ readDone = FALSE
    /\ disconnectSeen = FALSE
    /\ conflictSeen = FALSE
    /\ reconciledSeen = FALSE
    /\ unknownSeen = FALSE

ReceiptExists(c) ==
    \E r \in dbReceipts :
        /\ r.tenant = callTenant[c]
        /\ r.idem = callIdem[c]
        /\ r.expectedRev = callExpectedRev[c]

ReceiptExistsForCall(c) ==
    \E r \in dbReceipts :
        /\ r.call = c
        /\ r.tenant = callTenant[c]
        /\ r.idem = callIdem[c]
        /\ r.expectedRev = callExpectedRev[c]

BindingMatchesApproval(c) ==
    /\ approvedBinding.tenant = callTenant[c]
    /\ approvedBinding.idem = callIdem[c]
    /\ approvedBinding.expectedRev = callExpectedRev[c]
    /\ approvedBinding.objRev = callPinnedObjRev[c]

\* Read-only query (fast path)
RunRead(c) ==
    /\ callPhase[c] = "idle"
    /\ ~sessionRevoked[callSession[c]]
    /\ dbObjRev = callPinnedObjRev[c]
    /\ callKind' = [callKind EXCEPT ![c] = "read"]
    /\ callPhase' = [callPhase EXCEPT ![c] = "done"]
    /\ gateOutcome' = [gateOutcome EXCEPT ![c] = "succeeded"]
    /\ readDone' = TRUE
    /\ UNCHANGED <<
        policyEpoch, sessionRevoked, dbJobRev, dbObjRev,
        approvalState, approvedBinding, consumedCount,
        callSession, callTenant, callIdem, callExpectedRev, callPinnedObjRev,
        dbConnHeld, dbInFlight, brokerWait, dispatchUnguarded,
        dbEffectCount, dbEffects, dbReceipts,
        dispatchAuthEpoch, dispatchRevoked, dispatchJobRev, dispatchObjRev,
        disconnectSeen, conflictSeen, reconciledSeen, unknownSeen
       >>

\* Caller optionally tries to override tenant (only allowed under callerTenantOverride fault)
OverrideCallerTenant(c) ==
    /\ Fault = "callerTenantOverride"
    /\ callPhase[c] = "idle"
    /\ callTenant[c] = SessionTenant(callSession[c])
    /\ callTenant' = [callTenant EXCEPT ![c] = IF SessionTenant(callSession[c]) = "T1" THEN "T2" ELSE "T1"]
    /\ UNCHANGED <<
        policyEpoch, sessionRevoked, dbJobRev, dbObjRev,
        approvalState, approvedBinding, consumedCount,
        callSession, callKind, callIdem, callExpectedRev, callPinnedObjRev,
        callPhase, dbConnHeld, dbInFlight, brokerWait, dispatchUnguarded,
        dbEffectCount, dbEffects, dbReceipts,
        dispatchAuthEpoch, dispatchRevoked, dispatchJobRev, dispatchObjRev, gateOutcome,
        readDone, disconnectSeen, conflictSeen, reconciledSeen, unknownSeen
       >>

\* Mutation enters hold after preflight closes read connection
StartHold(c) ==
    /\ callPhase[c] = "idle"
    /\ callKind[c] = "mutation"
    /\ callTenant[c] = SessionTenant(callSession[c]) \/ Fault = "callerTenantOverride"
    /\ approvalState = "none"
    /\ callPhase' = [callPhase EXCEPT ![c] = "holding"]
    /\ approvalState' = "pending"
    /\ approvedBinding' = [
        tenant |-> callTenant[c],
        idem |-> callIdem[c],
        expectedRev |-> callExpectedRev[c],
        objRev |-> callPinnedObjRev[c],
        policyEpoch |-> policyEpoch
       ]
    /\ dbConnHeld' = [dbConnHeld EXCEPT ![c] = IF Fault = "holdWithOpenConn" THEN "read" ELSE "none"]
    /\ UNCHANGED <<
        policyEpoch, sessionRevoked, dbJobRev, dbObjRev,
        consumedCount, callSession, callKind, callTenant, callIdem, callExpectedRev, callPinnedObjRev,
        dbInFlight, brokerWait, dispatchUnguarded, dbEffectCount, dbEffects, dbReceipts,
        dispatchAuthEpoch, dispatchRevoked, dispatchJobRev, dispatchObjRev, gateOutcome,
        readDone, disconnectSeen, conflictSeen, reconciledSeen, unknownSeen
       >>

\* Client disconnects while held; approval remains pending (never falsely consumed)
DisconnectDuringHold(c) ==
    /\ callPhase[c] = "holding"
    /\ callPhase' = [callPhase EXCEPT ![c] = "idle"]
    /\ dbConnHeld' = [dbConnHeld EXCEPT ![c] = "none"]
    /\ gateOutcome' = [gateOutcome EXCEPT ![c] = "refused"]
    /\ disconnectSeen' = TRUE
    /\ UNCHANGED <<
        policyEpoch, sessionRevoked, dbJobRev, dbObjRev,
        approvalState, approvedBinding, consumedCount,
        callSession, callKind, callTenant, callIdem, callExpectedRev, callPinnedObjRev,
        dbInFlight, brokerWait, dispatchUnguarded, dbEffectCount, dbEffects, dbReceipts,
        dispatchAuthEpoch, dispatchRevoked, dispatchJobRev, dispatchObjRev,
        readDone, conflictSeen, reconciledSeen, unknownSeen
       >>

\* Concurrent retry by the same session/tenant arrives on C2
RetrySameRequest ==
    /\ callPhase["C2"] = "idle"
    /\ approvalState \in {"pending", "approved", "consumed"}
    /\ callSession["C2"] # "S1"
    /\ callSession' = [callSession EXCEPT !["C2"] = "S1"]
    /\ callTenant' = [callTenant EXCEPT !["C2"] = "T1"]
    /\ UNCHANGED <<
        policyEpoch, sessionRevoked, dbJobRev, dbObjRev,
        approvalState, approvedBinding, consumedCount,
        callKind, callIdem, callExpectedRev, callPinnedObjRev,
        callPhase, dbConnHeld, dbInFlight, brokerWait, dispatchUnguarded,
        dbEffectCount, dbEffects, dbReceipts,
        dispatchAuthEpoch, dispatchRevoked, dispatchJobRev, dispatchObjRev, gateOutcome,
        readDone, disconnectSeen, conflictSeen, reconciledSeen, unknownSeen
       >>

\* Person approves pending request with passkey
ApprovePending ==
    /\ approvalState = "pending"
    /\ approvalState' = "approved"
    /\ UNCHANGED <<
        policyEpoch, sessionRevoked, dbJobRev, dbObjRev,
        approvedBinding, consumedCount,
        callSession, callKind, callTenant, callIdem, callExpectedRev, callPinnedObjRev,
        callPhase, dbConnHeld, dbInFlight, brokerWait, dispatchUnguarded,
        dbEffectCount, dbEffects, dbReceipts,
        dispatchAuthEpoch, dispatchRevoked, dispatchJobRev, dispatchObjRev, gateOutcome,
        readDone, disconnectSeen, conflictSeen, reconciledSeen, unknownSeen
       >>

\* Atomic single-use consume (nonAtomicConsume fault allows C2 to also consume)
ConsumeApproval(c) ==
    /\ callPhase[c] \in {"idle", "holding"}
    /\ callKind[c] = "mutation"
    /\ \/ approvalState = "approved"
       \/ (Fault = "nonAtomicConsume" /\ approvalState = "consumed" /\ consumedCount = 1)
    /\ BindingMatchesApproval(c) \/ Fault = "callerTenantOverride"
    /\ (policyEpoch = approvedBinding.policyEpoch /\ ~sessionRevoked[callSession[c]])
       \/ Fault = "skipDispatchRecheck"
    /\ approvalState' = "consumed"
    /\ consumedCount' = consumedCount + 1
    /\ callPhase' = [callPhase EXCEPT ![c] = "authorized"]
    /\ dbConnHeld' = [dbConnHeld EXCEPT ![c] = "none"]
    /\ dispatchAuthEpoch' = [dispatchAuthEpoch EXCEPT ![c] = policyEpoch]
    /\ dispatchRevoked' = [dispatchRevoked EXCEPT ![c] = sessionRevoked[callSession[c]]]
    /\ gateOutcome' = [gateOutcome EXCEPT ![c] = "allowed"]
    /\ UNCHANGED <<
        policyEpoch, sessionRevoked, dbJobRev, dbObjRev,
        approvedBinding, callSession, callKind, callTenant, callIdem, callExpectedRev, callPinnedObjRev,
        dbInFlight, brokerWait, dispatchUnguarded, dbEffectCount, dbEffects, dbReceipts,
        dispatchJobRev, dispatchObjRev,
        readDone, disconnectSeen, conflictSeen, reconciledSeen, unknownSeen
       >>

\* Dispatch opens fresh exec connection, sends SQL once, and awaits reply asynchronously
DispatchExec(c) ==
    /\ callPhase[c] = "authorized"
    /\ (policyEpoch = approvedBinding.policyEpoch /\ ~sessionRevoked[callSession[c]])
       \/ Fault = "skipDispatchRecheck"
       \/ dispatchUnguarded[c]
    /\ (dbObjRev = callPinnedObjRev[c])
       \/ Fault = "skipObjectDriftCheck"
       \/ dispatchUnguarded[c]
    /\ (dbJobRev[callTenant[c]] = callExpectedRev[c])
       \/ Fault = "skipRevisionCheck"
       \/ dispatchUnguarded[c]
    /\ callPhase' = [callPhase EXCEPT ![c] = "dispatched"]
    /\ dbConnHeld' = [dbConnHeld EXCEPT ![c] = "exec"]
    /\ dbInFlight' = [dbInFlight EXCEPT ![c] = "committing"]
    /\ brokerWait' = [brokerWait EXCEPT ![c] = "waiting_reply"]
    /\ dispatchAuthEpoch' = [dispatchAuthEpoch EXCEPT ![c] = policyEpoch]
    /\ dispatchRevoked' = [dispatchRevoked EXCEPT ![c] = sessionRevoked[callSession[c]]]
    /\ dispatchJobRev' = [dispatchJobRev EXCEPT ![c] = dbJobRev[callTenant[c]]]
    /\ dispatchObjRev' = [dispatchObjRev EXCEPT ![c] = dbObjRev]
    /\ UNCHANGED <<
        policyEpoch, sessionRevoked, dbJobRev, dbObjRev,
        approvalState, approvedBinding, consumedCount,
        callSession, callKind, callTenant, callIdem, callExpectedRev, callPinnedObjRev,
        dispatchUnguarded, dbEffectCount, dbEffects, dbReceipts, gateOutcome,
        readDone, disconnectSeen, conflictSeen, reconciledSeen, unknownSeen
       >>

\* Stale revision or object drift causes safe pre-exec conflict/refusal
ConflictPreExec(c) ==
    /\ callPhase[c] = "authorized"
    /\ (dbJobRev[callTenant[c]] # callExpectedRev[c] \/ dbObjRev # callPinnedObjRev[c])
    /\ callPhase' = [callPhase EXCEPT ![c] = "done"]
    /\ dbConnHeld' = [dbConnHeld EXCEPT ![c] = "none"]
    /\ gateOutcome' = [gateOutcome EXCEPT ![c] = "conflict"]
    /\ conflictSeen' = TRUE
    /\ UNCHANGED <<
        policyEpoch, sessionRevoked, dbJobRev, dbObjRev,
        approvalState, approvedBinding, consumedCount,
        callSession, callKind, callTenant, callIdem, callExpectedRev, callPinnedObjRev,
        dbInFlight, brokerWait, dispatchUnguarded, dbEffectCount, dbEffects, dbReceipts,
        dispatchAuthEpoch, dispatchRevoked, dispatchJobRev, dispatchObjRev,
        readDone, disconnectSeen, reconciledSeen, unknownSeen
       >>

\* PostgreSQL backend executes asynchronously while dbInFlight[c] = "committing".
\* Checks idempotency receipt and row revision (unless bypassed by an unguarded retry,
\* revision fault, or non-atomic double consumption of a single-use approval).
PostgresBackendCommit(c) ==
    /\ dbInFlight[c] = "committing"
    /\ IF (~ReceiptExists(c) /\ dbJobRev[callTenant[c]] = callExpectedRev[c])
          \/ dispatchUnguarded[c]
          \/ Fault \in {"skipRevisionCheck", "nonAtomicConsume"}
       THEN LET rec == [
                call |-> c,
                session |-> callSession[c],
                tenant |-> callTenant[c],
                idem |-> callIdem[c],
                expectedRev |-> callExpectedRev[c],
                objRev |-> callPinnedObjRev[c],
                observedJobRev |-> dispatchJobRev[c],
                observedObjRev |-> dispatchObjRev[c],
                policyEpoch |-> dispatchAuthEpoch[c],
                revoked |-> dispatchRevoked[c]
               ]
            IN /\ dbEffectCount' = dbEffectCount + 1
               /\ dbEffects' = Append(dbEffects, rec)
               /\ dbReceipts' = dbReceipts \cup {rec}
               /\ dbJobRev' = [dbJobRev EXCEPT ![callTenant[c]] = 2]
               /\ dbInFlight' = [dbInFlight EXCEPT ![c] = "committed"]
               /\ UNCHANGED conflictSeen
       ELSE /\ dbInFlight' = [dbInFlight EXCEPT ![c] = "aborted"]
            /\ conflictSeen' = TRUE
            /\ UNCHANGED <<dbEffectCount, dbEffects, dbReceipts, dbJobRev>>
    /\ UNCHANGED <<
        policyEpoch, sessionRevoked, dbObjRev,
        approvalState, approvedBinding, consumedCount,
        callSession, callKind, callTenant, callIdem, callExpectedRev, callPinnedObjRev,
        callPhase, dbConnHeld, brokerWait, dispatchUnguarded,
        dispatchAuthEpoch, dispatchRevoked, dispatchJobRev, dispatchObjRev, gateOutcome,
        readDone, disconnectSeen, reconciledSeen, unknownSeen
       >>

\* Broker receives backend reply normally (no socket drop)
CompleteReply(c) ==
    /\ callPhase[c] = "dispatched"
    /\ brokerWait[c] = "waiting_reply"
    /\ dbInFlight[c] \in {"committed", "aborted"}
    /\ callPhase' = [callPhase EXCEPT ![c] = "done"]
    /\ dbConnHeld' = [dbConnHeld EXCEPT ![c] = "none"]
    /\ brokerWait' = [brokerWait EXCEPT ![c] = "none"]
    /\ gateOutcome' = [gateOutcome EXCEPT ![c] = IF dbInFlight[c] = "committed" THEN "succeeded" ELSE "conflict"]
    /\ UNCHANGED <<
        policyEpoch, sessionRevoked, dbJobRev, dbObjRev,
        approvalState, approvedBinding, consumedCount,
        callSession, callKind, callTenant, callIdem, callExpectedRev, callPinnedObjRev,
        dbInFlight, dispatchUnguarded, dbEffectCount, dbEffects, dbReceipts,
        dispatchAuthEpoch, dispatchRevoked, dispatchJobRev, dispatchObjRev,
        readDone, disconnectSeen, conflictSeen, reconciledSeen, unknownSeen
       >>

\* Transport socket drops post-send while backend is still committing OR already committed
SocketDropPostSend(c) ==
    /\ callPhase[c] = "dispatched"
    /\ brokerWait[c] = "waiting_reply"
    /\ dbInFlight[c] \in {"committing", "committed"}
    /\ brokerWait' = [brokerWait EXCEPT ![c] = "dropped"]
    /\ dbConnHeld' = [dbConnHeld EXCEPT ![c] = "none"]
    /\ UNCHANGED <<
        policyEpoch, sessionRevoked, dbJobRev, dbObjRev,
        approvalState, approvedBinding, consumedCount,
        callSession, callKind, callTenant, callIdem, callExpectedRev, callPinnedObjRev,
        callPhase, dbInFlight, dispatchUnguarded, dbEffectCount, dbEffects, dbReceipts,
        dispatchAuthEpoch, dispatchRevoked, dispatchJobRev, dispatchObjRev, gateOutcome,
        readDone, disconnectSeen, conflictSeen, reconciledSeen, unknownSeen
       >>

\* After a post-send socket drop:
\* - Fault = "none": read-only check of dbReceipts; reports succeeded_reconciled if present,
\*   else outcome_unknown (remaining truthful even if PostgresBackendCommit(c) finishes later).
\* - Fault = "autoRetryOnDrop": re-enters "authorized" with an unguarded write, causing a
\*   genuine second DispatchExec -> PostgresBackendCommit cycle.
\* - Fault = "claimRefusedOnAmbiguousDrop": wrongly claims "refused" while backend may commit.
ReconcileAfterDrop(c) ==
    /\ callPhase[c] = "dispatched"
    /\ brokerWait[c] = "dropped"
    /\ IF Fault = "autoRetryOnDrop" /\ dbEffectCount = 1 /\ dbInFlight[c] = "committed"
       THEN /\ callPhase' = [callPhase EXCEPT ![c] = "authorized"]
            /\ brokerWait' = [brokerWait EXCEPT ![c] = "none"]
            /\ dispatchUnguarded' = [dispatchUnguarded EXCEPT ![c] = TRUE]
            /\ UNCHANGED <<gateOutcome, reconciledSeen, unknownSeen>>
       ELSE IF Fault = "claimRefusedOnAmbiguousDrop" /\ dbInFlight[c] \in {"committing", "committed"}
       THEN /\ callPhase' = [callPhase EXCEPT ![c] = "done"]
            /\ brokerWait' = [brokerWait EXCEPT ![c] = "none"]
            /\ gateOutcome' = [gateOutcome EXCEPT ![c] = "refused"]
            /\ UNCHANGED <<dispatchUnguarded, reconciledSeen, unknownSeen>>
       ELSE IF ReceiptExists(c)
       THEN /\ callPhase' = [callPhase EXCEPT ![c] = "done"]
            /\ brokerWait' = [brokerWait EXCEPT ![c] = "none"]
            /\ gateOutcome' = [gateOutcome EXCEPT ![c] = "succeeded_reconciled"]
            /\ reconciledSeen' = TRUE
            /\ UNCHANGED <<dispatchUnguarded, unknownSeen>>
       ELSE /\ callPhase' = [callPhase EXCEPT ![c] = "done"]
            /\ brokerWait' = [brokerWait EXCEPT ![c] = "none"]
            /\ gateOutcome' = [gateOutcome EXCEPT ![c] = "outcome_unknown"]
            /\ unknownSeen' = TRUE
            /\ UNCHANGED <<dispatchUnguarded, reconciledSeen>>
    /\ UNCHANGED <<
        policyEpoch, sessionRevoked, dbJobRev, dbObjRev,
        approvalState, approvedBinding, consumedCount,
        callSession, callKind, callTenant, callIdem, callExpectedRev, callPinnedObjRev,
        dbConnHeld, dbInFlight, dbEffectCount, dbEffects, dbReceipts,
        dispatchAuthEpoch, dispatchRevoked, dispatchJobRev, dispatchObjRev,
        readDone, disconnectSeen, conflictSeen
       >>

\* Environment mutations: policy change, revoke, concurrent job revision bump, catalog drift
AdvancePolicyEpoch ==
    /\ policyEpoch = 1
    /\ policyEpoch' = 2
    /\ UNCHANGED <<
        sessionRevoked, dbJobRev, dbObjRev,
        approvalState, approvedBinding, consumedCount,
        callSession, callKind, callTenant, callIdem, callExpectedRev, callPinnedObjRev,
        callPhase, dbConnHeld, dbInFlight, brokerWait, dispatchUnguarded,
        dbEffectCount, dbEffects, dbReceipts,
        dispatchAuthEpoch, dispatchRevoked, dispatchJobRev, dispatchObjRev, gateOutcome,
        readDone, disconnectSeen, conflictSeen, reconciledSeen, unknownSeen
       >>

RevokeSession(s) ==
    /\ ~sessionRevoked[s]
    /\ sessionRevoked' = [sessionRevoked EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<
        policyEpoch, dbJobRev, dbObjRev,
        approvalState, approvedBinding, consumedCount,
        callSession, callKind, callTenant, callIdem, callExpectedRev, callPinnedObjRev,
        callPhase, dbConnHeld, dbInFlight, brokerWait, dispatchUnguarded,
        dbEffectCount, dbEffects, dbReceipts,
        dispatchAuthEpoch, dispatchRevoked, dispatchJobRev, dispatchObjRev, gateOutcome,
        readDone, disconnectSeen, conflictSeen, reconciledSeen, unknownSeen
       >>

BumpJobRevision(t) ==
    /\ dbJobRev[t] = 1
    /\ dbJobRev' = [dbJobRev EXCEPT ![t] = 2]
    /\ UNCHANGED <<
        policyEpoch, sessionRevoked, dbObjRev,
        approvalState, approvedBinding, consumedCount,
        callSession, callKind, callTenant, callIdem, callExpectedRev, callPinnedObjRev,
        callPhase, dbConnHeld, dbInFlight, brokerWait, dispatchUnguarded,
        dbEffectCount, dbEffects, dbReceipts,
        dispatchAuthEpoch, dispatchRevoked, dispatchJobRev, dispatchObjRev, gateOutcome,
        readDone, disconnectSeen, conflictSeen, reconciledSeen, unknownSeen
       >>

DriftCatalogObject ==
    /\ dbObjRev = 1
    /\ dbObjRev' = 2
    /\ UNCHANGED <<
        policyEpoch, sessionRevoked, dbJobRev,
        approvalState, approvedBinding, consumedCount,
        callSession, callKind, callTenant, callIdem, callExpectedRev, callPinnedObjRev,
        callPhase, dbConnHeld, dbInFlight, brokerWait, dispatchUnguarded,
        dbEffectCount, dbEffects, dbReceipts,
        dispatchAuthEpoch, dispatchRevoked, dispatchJobRev, dispatchObjRev, gateOutcome,
        readDone, disconnectSeen, conflictSeen, reconciledSeen, unknownSeen
       >>

Next ==
    \/ (\E c \in Calls :
        \/ RunRead(c)
        \/ OverrideCallerTenant(c)
        \/ StartHold(c)
        \/ DisconnectDuringHold(c)
        \/ ConsumeApproval(c)
        \/ DispatchExec(c)
        \/ ConflictPreExec(c)
        \/ PostgresBackendCommit(c)
        \/ CompleteReply(c)
        \/ SocketDropPostSend(c)
        \/ ReconcileAfterDrop(c))
    \/ ApprovePending
    \/ RetrySameRequest
    \/ AdvancePolicyEpoch
    \/ (\E s \in Sessions : RevokeSession(s))
    \/ (\E t \in Tenants : BumpJobRevision(t))
    \/ DriftCatalogObject
    \/ UNCHANGED vars

\* ---- Safety invariants (zero Fault checks) ----

AtMostOneMutationPerApproval ==
    dbEffectCount <= 1

TenantAndBindingIsolation ==
    \A i \in 1..Len(dbEffects) :
        LET e == dbEffects[i]
        IN /\ e.tenant = SessionTenant(e.session)
           /\ e.tenant = approvedBinding.tenant
           /\ e.idem = approvedBinding.idem
           /\ e.expectedRev = approvedBinding.expectedRev
           /\ e.objRev = approvedBinding.objRev
           /\ e.observedJobRev = e.expectedRev
           /\ e.observedObjRev = e.objRev

\* Tighter check that dispatched effects match the live DB object/revision at dispatch
NoAuthorityAfterRevokeOrPolicyChange ==
    \A i \in 1..Len(dbEffects) :
        LET e == dbEffects[i]
        IN /\ e.policyEpoch = approvedBinding.policyEpoch
           /\ e.revoked = FALSE

NoDBConnectionDuringHold ==
    \A c \in Calls : callPhase[c] = "holding" => dbConnHeld[c] = "none"

TruthfulOutcomeUnderCrash ==
    \A c \in Calls :
        /\ (gateOutcome[c] \in {"succeeded", "succeeded_reconciled"} /\ callKind[c] = "mutation")
           => ReceiptExists(c)
        /\ (gateOutcome[c] = "refused" /\ callKind[c] = "mutation")
           => (dbInFlight[c] \in {"none", "aborted"} /\ ~ReceiptExistsForCall(c))

\* ---- Reachability witnesses (each expected to be violated under Fault = "none") ----

WitnessHappyPathReadAndApprovedRetry ==
    ~(readDone /\ dbEffectCount = 1 /\ \E c \in Calls : gateOutcome[c] = "succeeded" /\ callKind[c] = "mutation")

WitnessConcurrentRevisionDriftConflict ==
    ~conflictSeen

WitnessDisconnectDuringHoldPreservesApproval ==
    ~(disconnectSeen /\ approvalState \in {"pending", "approved", "consumed"})

WitnessCrashPostSendReconcilesCommittedReceipt ==
    ~reconciledSeen

WitnessCrashPostSendInFlightReportsOutcomeUnknown ==
    ~unknownSeen

========================================================================
