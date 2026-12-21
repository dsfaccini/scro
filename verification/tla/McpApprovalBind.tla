-------------------------- MODULE McpApprovalBind --------------------------
\* Models JSON-RPC 2.0 approval retry binding across changing request ids,
\* 3A inputSchema SHA-256 pinning on Stop asking rules, and stale restart
\* reconciliation after a retry rebinds the pending approval.
EXTENDS Naturals

CONSTANT Fault

VARIABLES
    aprState,       \* "pending" | "approved" | "consumed" | "expired"
    boundReq,       \* "req_1" | "req_2"
    scanReq,        \* "none" | "req_1"
    staleObserved,  \* BOOLEAN: delayed missing-record reply arrived for scanReq
    consumeCount,   \* 0..2
    allowedArgs,    \* "none" | "A" | "B"
    mutatedRefused, \* BOOLEAN
    reboundRetryOk, \* BOOLEAN
    rebindBlocked,  \* BOOLEAN: TRUE when Fault="includeRpcId" rejected rpcId=2
    rulePinned,     \* BOOLEAN: Stop asking rule signed with schemaSha256="S1"
    driftDowngraded,\* BOOLEAN: drifted schema="S2" downgraded to ask
    driftAllowed,   \* BOOLEAN: TRUE when Fault="ignoreSchemaDrift" allowed "S2"
    stalePreserved  \* BOOLEAN: stale missing reply for req_1 left rebound req_2 alive

vars == <<
    aprState, boundReq, scanReq, staleObserved, consumeCount,
    allowedArgs, mutatedRefused, reboundRetryOk, rebindBlocked,
    rulePinned, driftDowngraded, driftAllowed, stalePreserved
>>

Init ==
    /\ aprState = "pending"
    /\ boundReq = "req_1"
    /\ scanReq = "none"
    /\ staleObserved = FALSE
    /\ consumeCount = 0
    /\ allowedArgs = "none"
    /\ mutatedRefused = FALSE
    /\ reboundRetryOk = FALSE
    /\ rebindBlocked = FALSE
    /\ rulePinned = FALSE
    /\ driftDowngraded = FALSE
    /\ driftAllowed = FALSE
    /\ stalePreserved = FALSE

\* Person signs approval for ("create_issue", args="A", schema="S1").
Approve ==
    /\ aprState = "pending"
    /\ aprState' = "approved"
    /\ UNCHANGED <<boundReq, scanReq, staleObserved, consumeCount, allowedArgs, mutatedRefused, reboundRetryOk, rebindBlocked, rulePinned, driftDowngraded, driftAllowed, stalePreserved>>

\* Person signs Stop asking pinning schemaSha256 = "S1".
SignStopAsking ==
    /\ ~rulePinned
    /\ rulePinned' = TRUE
    /\ UNCHANGED <<aprState, boundReq, scanReq, staleObserved, consumeCount, allowedArgs, mutatedRefused, reboundRetryOk, rebindBlocked, driftDowngraded, driftAllowed, stalePreserved>>

\* Restart scan captures req_1 before retry rebinds.
ScanStart ==
    /\ scanReq = "none"
    /\ boundReq = "req_1"
    /\ scanReq' = "req_1"
    /\ UNCHANGED <<aprState, boundReq, staleObserved, consumeCount, allowedArgs, mutatedRefused, reboundRetryOk, rebindBlocked, rulePinned, driftDowngraded, driftAllowed, stalePreserved>>

\* Retry with rpcId=2 and identical canonical args="A" rebinds req_1 -> req_2.
RetrySameArgs ==
    /\ boundReq = "req_1"
    /\ aprState \in {"pending", "approved"}
    /\ IF Fault = "includeRpcId"
       THEN /\ rebindBlocked' = TRUE
            /\ UNCHANGED <<boundReq, reboundRetryOk>>
       ELSE /\ boundReq' = "req_2"
            /\ reboundRetryOk' = TRUE
            /\ UNCHANGED rebindBlocked
    /\ UNCHANGED <<aprState, scanReq, staleObserved, consumeCount, allowedArgs, mutatedRefused, rulePinned, driftDowngraded, driftAllowed, stalePreserved>>

\* Consume the approved request for rpcId=2 with identical args="A".
ConsumeSameArgs ==
    /\ (aprState = "approved" \/ (Fault = "doubleConsume" /\ aprState = "consumed" /\ consumeCount < 2))
    /\ boundReq = "req_2"
    /\ aprState' = "consumed"
    /\ consumeCount' = consumeCount + 1
    /\ allowedArgs' = "A"
    /\ UNCHANGED <<boundReq, scanReq, staleObserved, mutatedRefused, reboundRetryOk, rebindBlocked, rulePinned, driftDowngraded, driftAllowed, stalePreserved>>

\* Competing retry with rpcId=2 and mutated args="B".
RetryMutatedArgs ==
    /\ aprState = "approved"
    /\ IF Fault = "ignoreArgs"
       THEN /\ aprState' = "consumed"
            /\ consumeCount' = consumeCount + 1
            /\ allowedArgs' = "B"
            /\ UNCHANGED mutatedRefused
       ELSE /\ mutatedRefused' = TRUE
            /\ UNCHANGED <<aprState, consumeCount, allowedArgs>>
    /\ UNCHANGED <<boundReq, scanReq, staleObserved, reboundRetryOk, rebindBlocked, rulePinned, driftDowngraded, driftAllowed, stalePreserved>>

\* Delayed missing-record reply arrives for scanReq="req_1".
StaleMissingReply ==
    /\ scanReq = "req_1"
    /\ ~staleObserved
    /\ staleObserved' = TRUE
    /\ IF boundReq = "req_1"
       THEN /\ aprState' = IF aprState \in {"pending", "approved"} THEN "expired" ELSE aprState
            /\ UNCHANGED stalePreserved
       ELSE /\ stalePreserved' = (aprState \in {"pending", "approved"})
            /\ UNCHANGED aprState
    /\ UNCHANGED <<boundReq, scanReq, consumeCount, allowedArgs, mutatedRefused, reboundRetryOk, rebindBlocked, rulePinned, driftDowngraded, driftAllowed>>

\* Evaluate a later tools/call whose observed inputSchema drifted from "S1" to "S2".
EvalDriftedSchema ==
    /\ rulePinned
    /\ IF Fault = "ignoreSchemaDrift"
       THEN /\ driftAllowed' = TRUE
            /\ UNCHANGED driftDowngraded
       ELSE /\ driftDowngraded' = TRUE
            /\ UNCHANGED driftAllowed
    /\ UNCHANGED <<aprState, boundReq, scanReq, staleObserved, consumeCount, allowedArgs, mutatedRefused, reboundRetryOk, rebindBlocked, rulePinned, stalePreserved>>

Next ==
    \/ Approve
    \/ SignStopAsking
    \/ ScanStart
    \/ RetrySameArgs
    \/ ConsumeSameArgs
    \/ RetryMutatedArgs
    \/ StaleMissingReply
    \/ EvalDriftedSchema

Spec == Init /\ [][Next]_vars

\* --- Safety invariants ---

ExactToolAndArgsBind ==
    /\ allowedArgs \in {"none", "A"}
    /\ consumeCount <= 1

RpcIdIndependentBind ==
    ~rebindBlocked

SchemaPinDowngradesOnDrift ==
    ~driftAllowed

StaleRestartPreservesReboundRetry ==
    (staleObserved /\ boundReq = "req_2" /\ scanReq = "req_1") => aprState # "expired"

\* --- Reachability witnesses (must be violated when Fault = "none") ---

NoRetryReboundConsume == ~(reboundRetryOk /\ consumeCount = 1 /\ allowedArgs = "A")
NoMutatedArgsRefusal == ~mutatedRefused
NoSchemaDriftDowngrade == ~driftDowngraded
NoStaleRestartPreserved == ~stalePreserved
=============================================================================
