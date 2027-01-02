------------------------ MODULE ApprovalCoordination ------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Fault

\* Models approval communication & coordination across two same-session
\* pending approvals ("a1", "a2"):
\*   1. Re-armed `reply --wait` handoff (`ZeroStrandedApprovedWaiter`)
\*   2. Invisible session hold release on Ask (`NoSiblingHoldDeadlock`)
\*   3. Reservation guard against withdraw (`NoWithdrawUnderReservation`)
\*   4. Atomic batch approval commit (`AtomicBatchCommit`)
\*   5. Replacement never withdraws human approval (`NoLostHumanApproval`)
\*   6. Consume vs bundle settle execution bound (`AtMostOneExecutionPerRequest`)
\*   7. Whole-bundle turn-state atomicity (`WholeBundleTurnAtomicity`)

Approvals == {"a1", "a2"}
TurnStates == {"waiting_for_person", "waiting_for_agent", "replied", "timed_out"}

VARIABLES
    status,             \* [Approvals -> {"pending", "approved", "consumed", "settled", "withdrawn"}]
    turnState,          \* [Approvals -> TurnStates]
    held,               \* [Approvals -> BOOLEAN] (proxy inline HTTP hold open)
    replyWaiter,        \* [Approvals -> {"idle", "waiting"}] (re-armed reply --wait listener)
    replied,            \* [Approvals -> BOOLEAN]
    observedApproved,   \* [Approvals -> BOOLEAN]
    reserved,           \* SUBSET Approvals (active pending_commits reservations)
    everApproved,       \* SUBSET Approvals
    replaced,           \* SUBSET Approvals
    executions,         \* [Approvals -> 0..2]
    batchCommitted,     \* BOOLEAN
    batchSnapshot,      \* [Approvals -> {"none", "pending", "approved", "consumed", "settled", "withdrawn"}]
    bundleMemberTurn    \* [Approvals -> TurnStates]

vars == <<status, turnState, held, replyWaiter, replied, observedApproved,
          reserved, everApproved, replaced, executions,
          batchCommitted, batchSnapshot, bundleMemberTurn>>

Init ==
    /\ status = [a \in Approvals |-> "pending"]
    /\ turnState = [a \in Approvals |-> "waiting_for_person"]
    /\ held = [a \in Approvals |-> TRUE]
    /\ replyWaiter = [a \in Approvals |-> "idle"]
    /\ replied = [a \in Approvals |-> FALSE]
    /\ observedApproved = [a \in Approvals |-> FALSE]
    /\ reserved = {}
    /\ everApproved = {}
    /\ replaced = {}
    /\ executions = [a \in Approvals |-> 0]
    /\ batchCommitted = FALSE
    /\ batchSnapshot = [a \in Approvals |-> "none"]
    /\ bundleMemberTurn = [a \in Approvals |-> "waiting_for_person"]

\* Person asks a question on a pending approval `a`.
\* Correctly calls releaseSessionHolds(), clearing holds on all same-session siblings.
Ask(a) ==
    /\ status[a] = "pending"
    /\ turnState[a] \in {"waiting_for_person", "replied", "timed_out"}
    /\ turnState' = [turnState EXCEPT ![a] = "waiting_for_agent"]
    /\ held' = IF Fault = "holdSiblingsOnAsk"
               THEN [held EXCEPT ![a] = FALSE]
               ELSE [x \in Approvals |-> FALSE]
    /\ UNCHANGED <<status, replyWaiter, replied, observedApproved,
                   reserved, everApproved, replaced, executions,
                   batchCommitted, batchSnapshot, bundleMemberTurn>>

\* Agent posts a reply to `a`. Correctly re-arms replyWaiter atomically.
Reply(a) ==
    /\ status[a] = "pending"
    /\ turnState[a] = "waiting_for_agent"
    /\ turnState' = [turnState EXCEPT ![a] = "replied"]
    /\ replied' = [replied EXCEPT ![a] = TRUE]
    /\ replyWaiter' = IF Fault = "fireAndForgetReply"
                      THEN [replyWaiter EXCEPT ![a] = "idle"]
                      ELSE [replyWaiter EXCEPT ![a] = "waiting"]
    /\ UNCHANGED <<status, held, observedApproved,
                   reserved, everApproved, replaced, executions,
                   batchCommitted, batchSnapshot, bundleMemberTurn>>

\* Person reserves a single pending approval `a` for a Vault ceremony.
Reserve(a) ==
    /\ status[a] = "pending"
    /\ a \notin reserved
    /\ reserved' = reserved \cup {a}
    /\ UNCHANGED <<status, turnState, held, replyWaiter, replied, observedApproved,
                   everApproved, replaced, executions,
                   batchCommitted, batchSnapshot, bundleMemberTurn>>

\* Person approves a single pending approval `a`.
Approve(a) ==
    /\ status[a] = "pending"
    /\ status' = [status EXCEPT ![a] = "approved"]
    /\ held' = [held EXCEPT ![a] = FALSE]
    /\ reserved' = reserved \ {a}
    /\ everApproved' = everApproved \cup {a}
    /\ UNCHANGED <<turnState, replyWaiter, replied, observedApproved,
                   replaced, executions,
                   batchCommitted, batchSnapshot, bundleMemberTurn>>

\* Re-armed CLI waiter observes the human approval and wakes with exit 0.
ObserveApproved(a) ==
    /\ status[a] = "approved"
    /\ replyWaiter[a] = "waiting"
    /\ ~observedApproved[a]
    /\ observedApproved' = [observedApproved EXCEPT ![a] = TRUE]
    /\ UNCHANGED <<status, turnState, held, replyWaiter, replied,
                   reserved, everApproved, replaced, executions,
                   batchCommitted, batchSnapshot, bundleMemberTurn>>

\* Agent withdraws pending approval `a` (must fail closed if reserved).
Withdraw(a) ==
    /\ status[a] = "pending"
    /\ a \notin reserved \/ Fault = "skipReservationCheck"
    /\ status' = [status EXCEPT ![a] = "withdrawn"]
    /\ held' = [held EXCEPT ![a] = FALSE]
    /\ UNCHANGED <<turnState, replyWaiter, replied, observedApproved,
                   reserved, everApproved, replaced, executions,
                   batchCommitted, batchSnapshot, bundleMemberTurn>>

\* Replacement bundle attempts to withdraw `a` (must never overwrite approved/consumed).
Replace(a) ==
    /\ a \notin replaced
    /\ a \notin reserved
    /\ \/ status[a] = "pending"
       \/ (Fault = "withdrawApproved" /\ status[a] = "approved")
    /\ status' = [status EXCEPT ![a] = "withdrawn"]
    /\ held' = [held EXCEPT ![a] = FALSE]
    /\ replaced' = replaced \cup {a}
    /\ UNCHANGED <<turnState, replyWaiter, replied, observedApproved,
                   reserved, everApproved, executions,
                   batchCommitted, batchSnapshot, bundleMemberTurn>>

\* Agent retries and consumes an approved request (at most once).
Consume(a) ==
    /\ status[a] = "approved"
    /\ executions[a] < 2
    /\ status' = [status EXCEPT ![a] = "consumed"]
    /\ executions' = [executions EXCEPT ![a] = @ + 1]
    /\ UNCHANGED <<turnState, held, replyWaiter, replied, observedApproved,
                   reserved, everApproved, replaced,
                   batchCommitted, batchSnapshot, bundleMemberTurn>>

\* Bundle activation settles a waiting approval (must only settle unreserved pending rows).
SettleViaBundle(a) ==
    /\ executions[a] < 2
    /\ \/ /\ status[a] = "pending"
          /\ a \notin reserved
          /\ status' = [status EXCEPT ![a] = "settled"]
       \/ /\ Fault = "settleApproved"
          /\ status[a] = "approved"
          /\ status' = status
    /\ held' = [held EXCEPT ![a] = FALSE]
    /\ executions' = [executions EXCEPT ![a] = @ + 1]
    /\ UNCHANGED <<turnState, replyWaiter, replied, observedApproved,
                   reserved, everApproved, replaced,
                   batchCommitted, batchSnapshot, bundleMemberTurn>>

\* Atomic batch approval commits all pending approvals together (or none).
BatchCommit ==
    /\ ~batchCommitted
    /\ \A a \in Approvals : status[a] = "pending"
    /\ LET nextStatus == IF Fault = "partialBatch"
                         THEN [status EXCEPT !["a1"] = "approved"]
                         ELSE [a \in Approvals |-> "approved"]
       IN /\ status' = nextStatus
          /\ batchSnapshot' = nextStatus
          /\ everApproved' = IF Fault = "partialBatch"
                             THEN everApproved \cup {"a1"}
                             ELSE everApproved \cup Approvals
    /\ held' = [a \in Approvals |-> FALSE]
    /\ reserved' = {}
    /\ batchCommitted' = TRUE
    /\ UNCHANGED <<turnState, replyWaiter, replied, observedApproved,
                   replaced, executions, bundleMemberTurn>>

\* Whole-bundle turn transitions move every member atomically.
BundleAsk ==
    /\ \A a \in Approvals : bundleMemberTurn[a] \in {"waiting_for_person", "replied", "timed_out"}
    /\ bundleMemberTurn' = IF Fault = "partialBundleTurn"
                           THEN [bundleMemberTurn EXCEPT !["a1"] = "waiting_for_agent"]
                           ELSE [a \in Approvals |-> "waiting_for_agent"]
    /\ UNCHANGED <<status, turnState, held, replyWaiter, replied, observedApproved,
                   reserved, everApproved, replaced, executions,
                   batchCommitted, batchSnapshot>>

BundleReply ==
    /\ \A a \in Approvals : bundleMemberTurn[a] = "waiting_for_agent"
    /\ bundleMemberTurn' = [a \in Approvals |-> "replied"]
    /\ UNCHANGED <<status, turnState, held, replyWaiter, replied, observedApproved,
                   reserved, everApproved, replaced, executions,
                   batchCommitted, batchSnapshot>>

Next ==
    \/ \E a \in Approvals :
         \/ Ask(a)
         \/ Reply(a)
         \/ Reserve(a)
         \/ Approve(a)
         \/ ObserveApproved(a)
         \/ Withdraw(a)
         \/ Replace(a)
         \/ Consume(a)
         \/ SettleViaBundle(a)
    \/ BatchCommit
    \/ BundleAsk
    \/ BundleReply
    \/ UNCHANGED vars

\* ---------------- Safety Invariants ----------------

ZeroStrandedApprovedWaiter ==
    \A a \in Approvals :
        (replied[a] /\ status[a] = "approved") =>
            (replyWaiter[a] = "waiting" \/ observedApproved[a] \/ executions[a] > 0)

NoSiblingHoldDeadlock ==
    (\E a \in Approvals : turnState[a] = "waiting_for_agent") =>
        (\A b \in Approvals : ~held[b])

NoWithdrawUnderReservation ==
    \A a \in Approvals : a \in reserved => status[a] = "pending"

AtomicBatchCommit ==
    batchCommitted =>
        \A a, b \in Approvals : (batchSnapshot[a] = "approved") = (batchSnapshot[b] = "approved")

NoLostHumanApproval ==
    \A a \in everApproved : a \notin replaced

AtMostOneExecutionPerRequest ==
    \A a \in Approvals : executions[a] <= 1

WholeBundleTurnAtomicity ==
    \A a, b \in Approvals : bundleMemberTurn[a] = bundleMemberTurn[b]

\* ---------------- Reachability Witnesses (violated at exit 12 under Fault = "none") ----------------

WitnessAskReplyApproveObserve ==
    ~(replied["a1"] /\ observedApproved["a1"] /\ executions["a1"] = 1)

WitnessSiblingHoldReleased ==
    ~(turnState["a1"] = "waiting_for_agent" /\ ~held["a2"])

WitnessBatchCommitted ==
    ~(batchCommitted /\ status["a1"] = "approved" /\ status["a2"] = "approved")

WitnessBundleTurnCycle ==
    ~(bundleMemberTurn["a1"] = "replied" /\ bundleMemberTurn["a2"] = "replied")

WitnessReplacePending ==
    ~("a1" \in replaced /\ status["a1"] = "withdrawn" /\ "a1" \notin everApproved)
=============================================================================
