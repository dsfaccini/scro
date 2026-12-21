-------------------------- MODULE McpApprovalBind --------------------------
\* State-derived model of MCP JSON-RPC 2.0 approval retry binding matching
\* flow.ts Pending-join (store.joined) and Approved-consume
\* (findApproved(fingerprint)), trimmed-field SHA-256 binding, concurrent
\* schema-cache updates, and stale restart reconciliation.
EXTENDS Naturals

CONSTANT Fault

VARIABLES
    aprState,       \* "pending" | "approved" | "consumed" | "expired"
    aprFp,          \* stored fingerprint <<rpcPart, tool, argsPart, trimPart>>
    boundReq,       \* "req_1" | "req_2"
    scanReq,        \* "none" | "req_1"
    staleObserved,  \* BOOLEAN
    consumeCount,   \* 0..2
    consumedReq,    \* "none" | request record
    mutArgsRefused, \* BOOLEAN
    mutTrimRefused, \* BOOLEAN
    rebindOk,       \* BOOLEAN
    rebindFailed,   \* BOOLEAN
    rulePinned,     \* BOOLEAN: Stop asking rule signed with schemaSha256="S1"
    cachedSchema,   \* "S1" | "S2" (updated concurrently by UpdateSchemaCache)
    driftDowngraded,\* BOOLEAN
    driftAllowed,   \* BOOLEAN
    stalePreserved  \* BOOLEAN

vars == <<
    aprState, aprFp, boundReq, scanReq, staleObserved,
    consumeCount, consumedReq, mutArgsRefused, mutTrimRefused,
    rebindOk, rebindFailed, rulePinned, cachedSchema,
    driftDowngraded, driftAllowed, stalePreserved
>>

NoneReq == [id |-> "none", rpcId |-> 0, tool |-> "none", args |-> "none", trimmed |-> "none"]
R1 == [id |-> "req_1", rpcId |-> 1, tool |-> "create_issue", args |-> "A", trimmed |-> "T1"]
R2Same == [id |-> "req_2", rpcId |-> 2, tool |-> "create_issue", args |-> "A", trimmed |-> "T1"]
R2MutArgs == [id |-> "req_mut", rpcId |-> 2, tool |-> "create_issue", args |-> "B", trimmed |-> "T1"]
R2MutTrim == [id |-> "req_tmut", rpcId |-> 2, tool |-> "create_issue", args |-> "A", trimmed |-> "T2"]

Fingerprint(r) ==
    <<
        IF Fault = "includeRpcId" THEN r.rpcId ELSE 0,
        r.tool,
        IF Fault = "ignoreArgs" THEN "ANY" ELSE r.args,
        IF Fault = "ignoreTrimmedSha" THEN "ANY" ELSE r.trimmed
    >>

RuleAllows(schema) ==
    rulePinned /\ (Fault = "ignoreSchemaDrift" \/ schema = "S1")

Init ==
    /\ aprState = "pending"
    /\ aprFp = Fingerprint(R1)
    /\ boundReq = "req_1"
    /\ scanReq = "none"
    /\ staleObserved = FALSE
    /\ consumeCount = 0
    /\ consumedReq = NoneReq
    /\ mutArgsRefused = FALSE
    /\ mutTrimRefused = FALSE
    /\ rebindOk = FALSE
    /\ rebindFailed = FALSE
    /\ rulePinned = FALSE
    /\ cachedSchema = "S1"
    /\ driftDowngraded = FALSE
    /\ driftAllowed = FALSE
    /\ stalePreserved = FALSE

\* Person approves the pending approval (leaves it unconsumed).
Approve ==
    /\ aprState = "pending"
    /\ aprState' = "approved"
    /\ UNCHANGED <<aprFp, boundReq, scanReq, staleObserved, consumeCount, consumedReq, mutArgsRefused, mutTrimRefused, rebindOk, rebindFailed, rulePinned, cachedSchema, driftDowngraded, driftAllowed, stalePreserved>>

\* Person signs Stop asking pinning schemaSha256="S1".
SignStopAsking ==
    /\ ~rulePinned
    /\ rulePinned' = TRUE
    /\ UNCHANGED <<aprState, aprFp, boundReq, scanReq, staleObserved, consumeCount, consumedReq, mutArgsRefused, mutTrimRefused, rebindOk, rebindFailed, cachedSchema, driftDowngraded, driftAllowed, stalePreserved>>

\* Concurrent tools/list SSE response updates the proxy schema cache S1 -> S2.
UpdateSchemaCache ==
    /\ cachedSchema = "S1"
    /\ cachedSchema' = "S2"
    /\ UNCHANGED <<aprState, aprFp, boundReq, scanReq, staleObserved, consumeCount, consumedReq, mutArgsRefused, mutTrimRefused, rebindOk, rebindFailed, rulePinned, driftDowngraded, driftAllowed, stalePreserved>>

\* Restart scan snapshots req_1 before retry rebinds.
ScanStart ==
    /\ scanReq = "none"
    /\ boundReq = "req_1"
    /\ scanReq' = "req_1"
    /\ UNCHANGED <<aprState, aprFp, boundReq, staleObserved, consumeCount, consumedReq, mutArgsRefused, mutTrimRefused, rebindOk, rebindFailed, rulePinned, cachedSchema, driftDowngraded, driftAllowed, stalePreserved>>

\* Retry with rpcId=2 and identical tool, args, and trimmed leaf SHA-256.
\* Joins while pending (store.joined), or binds via findApproved(Fingerprint(R2Same)).
RetrySameArgs ==
    /\ boundReq = "req_1"
    /\ aprState \in {"pending", "approved"}
    /\ IF Fingerprint(R2Same) = aprFp
       THEN /\ boundReq' = "req_2"
            /\ aprFp' = Fingerprint(R2Same)
            /\ rebindOk' = TRUE
            /\ UNCHANGED rebindFailed
       ELSE /\ rebindFailed' = TRUE
            /\ UNCHANGED <<boundReq, aprFp, rebindOk>>
    /\ UNCHANGED <<aprState, scanReq, staleObserved, consumeCount, consumedReq, mutArgsRefused, mutTrimRefused, rulePinned, cachedSchema, driftDowngraded, driftAllowed, stalePreserved>>

\* Consume via findApproved(Fingerprint(R2Same)).
ConsumeSameArgs ==
    /\ (aprState = "approved" \/ (Fault = "doubleConsume" /\ aprState = "consumed" /\ consumeCount < 2))
    /\ boundReq = "req_2"
    /\ Fingerprint(R2Same) = aprFp
    /\ aprState' = "consumed"
    /\ consumeCount' = consumeCount + 1
    /\ consumedReq' = R2Same
    /\ UNCHANGED <<aprFp, boundReq, scanReq, staleObserved, mutArgsRefused, mutTrimRefused, rebindOk, rebindFailed, rulePinned, cachedSchema, driftDowngraded, driftAllowed, stalePreserved>>

\* Competing retry with rpcId=2 and mutated args="B".
RetryMutatedArgs ==
    /\ aprState = "approved"
    /\ IF Fingerprint(R2MutArgs) = aprFp
       THEN /\ aprState' = "consumed"
            /\ consumeCount' = consumeCount + 1
            /\ consumedReq' = R2MutArgs
            /\ UNCHANGED mutArgsRefused
       ELSE /\ mutArgsRefused' = TRUE
            /\ UNCHANGED <<aprState, consumeCount, consumedReq>>
    /\ UNCHANGED <<aprFp, boundReq, scanReq, staleObserved, mutTrimRefused, rebindOk, rebindFailed, rulePinned, cachedSchema, driftDowngraded, driftAllowed, stalePreserved>>

\* Competing retry with identical visible preview args="A" but mutated trimmed SHA-256="T2".
RetryMutatedTrimmed ==
    /\ aprState = "approved"
    /\ IF Fingerprint(R2MutTrim) = aprFp
       THEN /\ aprState' = "consumed"
            /\ consumeCount' = consumeCount + 1
            /\ consumedReq' = R2MutTrim
            /\ UNCHANGED mutTrimRefused
       ELSE /\ mutTrimRefused' = TRUE
            /\ UNCHANGED <<aprState, consumeCount, consumedReq>>
    /\ UNCHANGED <<aprFp, boundReq, scanReq, staleObserved, mutArgsRefused, rebindOk, rebindFailed, rulePinned, cachedSchema, driftDowngraded, driftAllowed, stalePreserved>>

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
    /\ UNCHANGED <<aprFp, boundReq, scanReq, consumeCount, consumedReq, mutArgsRefused, mutTrimRefused, rebindOk, rebindFailed, rulePinned, cachedSchema, driftDowngraded, driftAllowed>>

\* Evaluate a tools/call after cachedSchema drifted to "S2".
EvalDriftedSchema ==
    /\ rulePinned
    /\ cachedSchema = "S2"
    /\ IF RuleAllows(cachedSchema)
       THEN /\ driftAllowed' = TRUE
            /\ UNCHANGED driftDowngraded
       ELSE /\ driftDowngraded' = TRUE
            /\ UNCHANGED driftAllowed
    /\ UNCHANGED <<aprState, aprFp, boundReq, scanReq, staleObserved, consumeCount, consumedReq, mutArgsRefused, mutTrimRefused, rebindOk, rebindFailed, rulePinned, cachedSchema, stalePreserved>>

Next ==
    \/ Approve
    \/ SignStopAsking
    \/ UpdateSchemaCache
    \/ ScanStart
    \/ RetrySameArgs
    \/ ConsumeSameArgs
    \/ RetryMutatedArgs
    \/ RetryMutatedTrimmed
    \/ StaleMissingReply
    \/ EvalDriftedSchema

Spec == Init /\ [][Next]_vars

\* --- State-derived safety invariants ---

ExactToolAndArgsBind ==
    /\ (consumedReq # NoneReq => consumedReq.tool = R1.tool /\ consumedReq.args = R1.args)
    /\ consumeCount <= 1

TrimmedBlobShaBind ==
    consumedReq # NoneReq => consumedReq.trimmed = R1.trimmed

RpcIdIndependentBind ==
    ~rebindFailed

SchemaPinDowngradesOnDrift ==
    ~driftAllowed

StaleRestartPreservesReboundRetry ==
    (staleObserved /\ boundReq = "req_2" /\ scanReq = "req_1") => aprState # "expired"

\* --- Reachability witnesses (must be violated when Fault = "none") ---

NoRetryReboundConsume == ~(rebindOk /\ consumeCount = 1 /\ consumedReq = R2Same)
NoMutatedArgsRefusal == ~mutArgsRefused
NoTrimmedMutationRefusal == ~mutTrimRefused
NoSchemaDriftDowngrade == ~driftDowngraded
NoStaleRestartPreserved == ~stalePreserved
=============================================================================