------------------------------- MODULE Permit -------------------------------
CONSTANT Fault
VARIABLES authority, reply, preOpen, opened, send
vars == <<authority, reply, preOpen, opened, send>>

\* One credentialed attempt has taken its candidate snapshot. Authority
\* checks compare with that snapshot. Labels and folders do not affect them.
Init ==
    /\ authority = "original"
    /\ reply = "waiting"
    /\ preOpen = "pending"
    /\ opened = "none"
    /\ send = "pending"

CurrentAuthority == authority \in {"original", "metadata"}

Change ==
    /\ authority = "original"
    /\ send = "pending"
    /\ authority' \in {"metadata", "replaced", "revoked"}
    /\ UNCHANGED <<reply, preOpen, opened, send>>

Receive ==
    /\ reply = "waiting"
    /\ reply' \in {"missing", "denied", "matching", "wrongRequest", "outsideCandidates"}
    /\ UNCHANGED <<authority, preOpen, opened, send>>

CheckOpen ==
    /\ preOpen = "pending"
    /\ (reply = "matching" \/ (Fault = reply /\ reply \in {"missing", "wrongRequest", "outsideCandidates"}))
    /\ preOpen' = IF CurrentAuthority THEN "compatible" ELSE "incompatible"
    /\ UNCHANGED <<authority, reply, opened, send>>

Open ==
    /\ opened = "none"
    /\ (preOpen = "compatible" \/ (Fault = "preOpen" /\ preOpen = "incompatible"))
    /\ opened' = IF Fault = "snapshot" /\ authority = "replaced"
                 THEN "replacement" ELSE "candidate"
    /\ UNCHANGED <<authority, reply, preOpen, send>>

\* Model the first-write check and the start of forwarding as one step.
CheckSend ==
    /\ opened # "none"
    /\ send = "pending"
    /\ send' = IF CurrentAuthority \/ Fault = "send" THEN "sent" ELSE "refused"
    /\ UNCHANGED <<authority, reply, preOpen, opened>>

Next == Change \/ Receive \/ CheckOpen \/ Open \/ CheckSend \/ UNCHANGED vars

OpenRequiresMatchingPermit == opened # "none" => reply = "matching"
OpenRequiresCompatibleRecheck == opened # "none" => preOpen = "compatible"
OpenUsesCandidateSnapshot == opened # "none" => opened = "candidate"
SendRequiresOpenAndAuthority == send = "sent" => opened # "none" /\ CurrentAuthority

NoMetadataSend == ~(authority = "metadata" /\ send = "sent")
NoReplacementRefusal == ~(authority = "replaced" /\ preOpen = "incompatible" /\ opened = "none")
NoRevokedSendRefusal == ~(authority = "revoked" /\ opened = "candidate" /\ send = "refused")
NoMissingReply == reply # "missing"
NoWrongRequestReply == reply # "wrongRequest"
NoOutsideCandidateReply == reply # "outsideCandidates"
=============================================================================
