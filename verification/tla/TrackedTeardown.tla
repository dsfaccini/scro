-------------------------- MODULE TrackedTeardown --------------------------
EXTENDS Naturals, Sequences
CONSTANT Fault
VARIABLES grant, row, trackedId, answer, report, reports, tried, allowed
vars == <<grant, row, trackedId, answer, report, reports, tried, allowed>>

\* One approved create with a teardown grant, and up to three deletes the
\* agent then tries in any order against the create, its report, a lost or
\* repeated report, and the end of the grant.
\*
\* "new" is the resource the create makes. "old" is one that existed before.
\* "home" is the credential and partition the create was approved for, and
\* "other" any other credential, app, account or project. A service may use
\* the same id in both places.
\*
\* answer is what the service said:
\*   created    2xx, and the id at the path is the new resource's.
\*   failed     another status. Its body may name "old", as a conflict does.
\*   ambiguous  2xx, but an error, a missing id, or an answer whose id may be
\*              another resource's.
Ids == {"new", "old"}
Places == {"home", "other"}
Deletes == [id : Ids, place : Places]

NamedId == IF answer = "created" THEN "new" ELSE "old"

Init ==
    /\ grant = "active"
    /\ row = "none"
    /\ trackedId = "none"
    /\ answer = "none"
    /\ report = "none"
    /\ reports = 0
    /\ tried = 0
    /\ allowed = <<>>

\* The gate process consumes the approval and notes the create in one step.
AllowCreate ==
    /\ row = "none"
    /\ grant = "active"
    /\ row' = "pending"
    /\ UNCHANGED <<grant, trackedId, answer, report, reports, tried, allowed>>

ServiceAnswers ==
    /\ row = "pending"
    /\ answer = "none"
    /\ answer' \in {"created", "failed", "ambiguous"}
    /\ report' = "sent"
    /\ UNCHANGED <<grant, row, trackedId, reports, tried, allowed>>

LoseReport ==
    /\ report = "sent"
    /\ report' = "lost"
    /\ UNCHANGED <<grant, row, trackedId, answer, reports, tried, allowed>>

\* A report may arrive twice; only a pending row takes one.
TakeReport ==
    /\ report = "sent"
    /\ reports < 2
    /\ reports' = reports + 1
    /\ LET trusted ==
             \/ answer = "created"
             \/ (answer = "failed" /\ Fault = "trackFailed")
             \/ (answer = "ambiguous" /\ Fault = "trackAmbiguous")
           takes == row = "pending" \/ (Fault = "retrack" /\ row = "deleted")
       IN IF ~takes THEN UNCHANGED <<row, trackedId>>
          ELSE IF trusted /\ (grant = "active" \/ Fault = "retrack")
               THEN row' = "tracked" /\ trackedId' = NamedId
               ELSE row' = "untracked" /\ UNCHANGED trackedId
    /\ UNCHANGED <<grant, answer, report, tried, allowed>>

\* Revoked, expired, over the policy's cap, or ended by a block.
EndGrant ==
    /\ grant = "active"
    /\ grant' = "ended"
    /\ UNCHANGED <<row, trackedId, answer, report, reports, tried, allowed>>

\* A delete is matched and spent in one transaction. Any other asks the person.
TryDelete(d) ==
    /\ tried < 3
    /\ tried' = tried + 1
    /\ LET rowOk == row = "tracked" \/ (Fault = "deletePending" /\ row = "pending")
           idOk == d.id = trackedId \/ Fault \in {"ignoreId", "deletePending"}
           placeOk == d.place = "home" \/ Fault = "ignorePlace"
           grantOk == grant = "active" \/ (Fault = "ignoreEnd" /\ grant = "ended") \/ (Fault = "retrack" /\ grant = "used")
       IN IF rowOk /\ idOk /\ placeOk /\ grantOk
          THEN /\ allowed' = Append(allowed, [id |-> d.id, place |-> d.place, grant |-> grant])
               /\ row' = IF Fault = "noSpend" THEN row ELSE "deleted"
               /\ grant' = IF Fault = "noSpend" THEN grant ELSE "used"
          ELSE UNCHANGED <<allowed, row, grant>>
    /\ UNCHANGED <<trackedId, answer, report, reports>>

Next ==
    \/ AllowCreate \/ ServiceAnswers \/ LoseReport \/ TakeReport \/ EndGrant
    \/ (\E d \in Deletes : TryDelete(d))
    \/ UNCHANGED vars

Allowed == {allowed[i] : i \in 1..Len(allowed)}

\* A resource the create did not make is never deleted under its grant.
OnlyTheCreated == \A d \in Allowed : d.id = "new"

\* A failed or unverified create lets nothing be deleted.
OnlyAfterVerifiedCreate == allowed # <<>> => answer = "created" /\ reports > 0

\* Nor is a resource under another credential, app, account or project.
OnlyAtHome == \A d \in Allowed : d.place = "home"

AtMostOneDelete == Len(allowed) <= 1

\* A grant that ended lets nothing through.
OnlyUnderLiveGrant == \A d \in Allowed : d.grant = "active"

\* Reachability witnesses (each violated in a reachable state when Fault = "none").
NoTeardown == allowed = <<>>
NoLostReportAsks == ~(report = "lost" /\ row = "pending" /\ tried = 3)
NoFailedCreateAsks == ~(answer = "failed" /\ row = "untracked" /\ tried = 3)
NoSecondDeleteAsks == ~(Len(allowed) = 1 /\ tried = 3)
NoEndBeforeReport == ~(grant = "ended" /\ answer = "created" /\ row = "untracked")
=============================================================================
