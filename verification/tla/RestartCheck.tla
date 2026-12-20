--------------------------- MODULE RestartCheck ---------------------------
\* One pending approval and one round of restartCheck.
\* Finish models endAfterRestart with a successful store apply when eligible.
\* Deadline eligibility uses the clock sample taken before the transaction.
\* Rebind and Decide stand for committed changes visible to that transaction.
CONSTANT WeakGuard

VARIABLES requestId, status, beforeDeadline, scannedId, observation, observedOriginal, done

vars == <<requestId, status, beforeDeadline, scannedId, observation, observedOriginal, done>>

Init ==
    /\ requestId = "first"
    /\ status = "pending"
    /\ beforeDeadline = TRUE
    /\ scannedId = "unscanned"
    /\ observation = "unread"
    /\ observedOriginal = FALSE
    /\ done = FALSE

Scan ==
    /\ status = "pending"
    /\ scannedId = "unscanned"
    /\ scannedId' = requestId
    /\ UNCHANGED <<requestId, status, beforeDeadline, observation, observedOriginal, done>>

Observe ==
    /\ scannedId # "unscanned"
    /\ observation = "unread"
    /\ observation' \in {"missing", "kept", "unavailable"}
    /\ observedOriginal' = (requestId = "first")
    /\ UNCHANGED <<requestId, status, beforeDeadline, scannedId, done>>

Rebind ==
    /\ ~done /\ status = "pending" /\ beforeDeadline
    /\ requestId = "first"
    /\ requestId' = "second"
    /\ UNCHANGED <<status, beforeDeadline, scannedId, observation, observedOriginal, done>>

ReachDeadline ==
    /\ ~done /\ beforeDeadline
    /\ beforeDeadline' = FALSE
    /\ UNCHANGED <<requestId, status, scannedId, observation, observedOriginal, done>>

Decide ==
    /\ ~done /\ scannedId # "unscanned"
    /\ status = "pending" /\ beforeDeadline
    /\ status' = "decided"
    /\ UNCHANGED <<requestId, beforeDeadline, scannedId, observation, observedOriginal, done>>

Finish ==
    /\ ~done /\ observation # "unread"
    /\ done' = TRUE
    /\ status' = IF /\ observation = "missing"
                    /\ status = "pending"
                    /\ beforeDeadline
                    /\ (WeakGuard \/ requestId = scannedId)
                 THEN "expiredByRestart"
                 ELSE status
    /\ UNCHANGED <<requestId, beforeDeadline, scannedId, observation, observedOriginal>>

Next ==
    \/ Scan \/ Observe \/ Rebind \/ ReachDeadline \/ Decide \/ Finish
    \/ (done /\ UNCHANGED vars)

StaleObservationPreservesRebound ==
    status = "expiredByRestart" => requestId = scannedId

FreshMissingExpires ==
    (done /\ observation = "missing" /\ requestId = scannedId
          /\ beforeDeadline /\ status # "decided")
    => status = "expiredByRestart"

KeptOrUnavailablePreserves ==
    observation \in {"kept", "unavailable"} => status # "expiredByRestart"

DeadlinePreservesRestartReason ==
    status = "expiredByRestart" => beforeDeadline

\* TLC refutes each No... predicate to demonstrate a reachable completion.
NoStaleMissingCompletion ==
    ~(done /\ beforeDeadline /\ observation = "missing" /\ observedOriginal
           /\ scannedId = "first" /\ requestId = "second" /\ status = "pending")

NoFreshMissingExpiry ==
    ~(done /\ observation = "missing" /\ requestId = scannedId /\ status = "expiredByRestart")

NoKeptCompletion ==
    ~(done /\ beforeDeadline /\ observation = "kept"
           /\ requestId = scannedId /\ status = "pending")

NoUnavailableCompletion ==
    ~(done /\ beforeDeadline /\ observation = "unavailable"
           /\ requestId = scannedId /\ status = "pending")

NoDeadlineCompletion ==
    ~(done /\ ~beforeDeadline /\ observation = "missing"
           /\ requestId = scannedId /\ status = "pending")

NoDecidedCompletion ==
    ~(done /\ beforeDeadline /\ observation = "missing"
           /\ requestId = scannedId /\ status = "decided")
=============================================================================
