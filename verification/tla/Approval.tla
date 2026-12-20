------------------------------ MODULE Approval ------------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Fault

\* One ceremony begun on "original", followed by at most one join.
\* The retry can preserve or change each comparison with the shown request.
VARIABLES requestId, fingerprint, intent, result, attempted, consumed, replies
vars == <<requestId, fingerprint, intent, result, attempted, consumed, replies>>
Calls == {"left", "right"}

Init ==
    /\ requestId = "original"
    /\ fingerprint = "shown"
    /\ intent = "shown"
    /\ result = "pending"
    /\ attempted = {}
    /\ consumed = {}
    /\ replies = {}

Join ==
    /\ result = "pending"
    /\ requestId = "original"
    /\ requestId' = "retry"
    /\ fingerprint' \in {"shown", "changed"}
    /\ intent' \in {"shown", "changed"}
    /\ UNCHANGED <<result, attempted, consumed, replies>>

Finish ==
    /\ result = "pending"
    /\ result' = IF /\ (fingerprint = "shown" \/ Fault = "fingerprint")
                    /\ (intent = "shown" \/ Fault = "intent")
                 THEN "approved" ELSE "intent_changed"
    /\ UNCHANGED <<requestId, fingerprint, intent, attempted, consumed, replies>>

Attempt(call) ==
    /\ result = "approved"
    /\ call \notin attempted
    /\ attempted' = attempted \cup {call}
    /\ IF consumed = {} \/ Fault = "consume"
          THEN /\ consumed' = consumed \cup {call}
               /\ replies' \in {replies, replies \cup {call}}
          ELSE UNCHANGED <<consumed, replies>>
    /\ UNCHANGED <<requestId, fingerprint, intent, result>>

Next ==
    \/ Join \/ Finish
    \/ \E call \in Calls : Attempt(call)
    \/ UNCHANGED vars

TapCoversShown == result = "approved" => fingerprint = "shown" /\ intent = "shown"
AtMostOneConsumption == Cardinality(consumed) <= 1

NoSameFingerprintRetry ==
    ~(requestId = "retry" /\ fingerprint = "shown" /\ result = "approved")
NoChangedFingerprintRefusal ==
    ~(requestId = "retry" /\ fingerprint = "changed" /\ intent = "shown" /\ result = "intent_changed")
NoChangedIntentRefusal ==
    ~(requestId = "retry" /\ fingerprint = "shown" /\ intent = "changed" /\ result = "intent_changed")
NoLostReply ==
    ~(attempted = Calls /\ consumed = {"left"} /\ replies = {})
NoDeliveredReply ==
    ~(consumed = {"right"} /\ replies = {"right"})
=============================================================================
