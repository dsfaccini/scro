--------------------------- MODULE ScopeAuthority ---------------------------
CONSTANT Fault
VARIABLES keyState, blockState, recentBlock, blockStarted, gateSynced, caller, grantScope, grantRevoked, credSubset, sessionExpired, outcome
vars == <<keyState, blockState, recentBlock, blockStarted, gateSynced, caller, grantScope, grantRevoked, credSubset, sessionExpired, outcome>>

\* Models concurrent authority across hardware-key custody, forwarder session
\* attenuation, isolated-child ancestor block propagation, group vs machine
\* grant scope, and asynchronous block/lift/sync via recent_blocks tombstones.
\* Group g1 has sibling members g1_m1 and g1_m2; group g2 has member g2_m1;
\* g_child is an --isolated child spawned from g1_m1 (distinct group, carries
\* g1_m1 as an ancestor for block checks while receiving zero g1 grants).
Init ==
    /\ keyState = "enrolled"
    /\ blockState = "none"
    /\ recentBlock = "none"
    /\ blockStarted = "none"
    /\ gateSynced = TRUE
    /\ caller \in {"g1_m1", "g1_m2", "g2_m1", "g_child"}
    /\ grantScope \in {"g1", "machine"}
    /\ grantRevoked = FALSE
    /\ credSubset \in {"all", "narrow", "empty"}
    /\ sessionExpired = FALSE
    /\ outcome = "pending"

CallerInG1 == caller \in {"g1_m1", "g1_m2"}

\* True when caller or one of its signed ancestor suffixes is covered by blockState.
CallerBlocked ==
    \/ blockState = "machine"
    \/ (blockState = "group" /\ (CallerInG1 \/ caller = "g_child"))
    \/ (blockState = "member" /\ caller \in {"g1_m1", "g_child"})

\* Faulty block check that forgets signed ancestor_suffixes on isolated children.
CallerBlockedWithoutAncestors ==
    \/ blockState = "machine"
    \/ (blockState = "group" /\ CallerInG1)
    \/ (blockState = "member" /\ caller = "g1_m1")

GrantCoversCaller ==
    \/ grantScope = "machine"
    \/ (grantScope = "g1" /\ CallerInG1)

KeyChange ==
    /\ keyState = "enrolled"
    /\ outcome = "pending"
    /\ keyState' \in {"replaced", "revoked"}
    /\ UNCHANGED <<blockState, recentBlock, blockStarted, gateSynced, caller, grantScope, grantRevoked, credSubset, sessionExpired, outcome>>

ExpireSession ==
    /\ ~sessionExpired
    /\ outcome = "pending"
    /\ sessionExpired' = TRUE
    /\ UNCHANGED <<keyState, blockState, recentBlock, blockStarted, gateSynced, caller, grantScope, grantRevoked, credSubset, outcome>>

\* Starts a block on the proxy (member g1_m1, group g1/*, or whole machine)
\* and records the episode in recent_blocks before gate polls /v1/vault-state.
StartBlock ==
    /\ blockStarted = "none"
    /\ outcome = "pending"
    /\ \E nextBlock \in {"member", "group", "machine"} :
        /\ blockState' = nextBlock
        /\ recentBlock' = nextBlock
        /\ blockStarted' = nextBlock
        /\ gateSynced' = FALSE
    /\ UNCHANGED <<keyState, caller, grantScope, grantRevoked, credSubset, sessionExpired, outcome>>

\* Lifts an active block on the proxy (potentially before gate polls /v1/vault-state).
\* recent_blocks retains the episode tombstone unless Fault = "dropRecentBlock".
LiftBlock ==
    /\ blockState # "none"
    /\ outcome = "pending"
    /\ blockState' = "none"
    /\ recentBlock' = IF Fault = "dropRecentBlock" THEN "none" ELSE recentBlock
    /\ UNCHANGED <<keyState, blockStarted, gateSynced, caller, grantScope, grantRevoked, credSubset, sessionExpired, outcome>>

\* Gate polls /v1/vault-state (both active blocks and recent_blocks tombstones)
\* and revokes pre-block grants matching the episode.
\* Member block on g1_m1 leaves g1's grant intact for sibling g1_m2.
\* Group block on g1/* revokes g1's grant; machine block revokes all grants.
GateSyncBlocks ==
    /\ ~gateSynced
    /\ outcome = "pending"
    /\ LET observed == IF blockState # "none" THEN blockState ELSE recentBlock
       IN /\ gateSynced' = TRUE
          /\ grantRevoked' =
              IF Fault = "skipGroupRevoke" /\ observed = "group" THEN grantRevoked
              ELSE IF observed = "machine" THEN TRUE
              ELSE IF observed = "group" /\ grantScope = "g1" THEN TRUE
              ELSE grantRevoked
    /\ UNCHANGED <<keyState, blockState, recentBlock, blockStarted, caller, grantScope, credSubset, sessionExpired, outcome>>

Decide ==
    /\ outcome = "pending"
    /\ LET keyOk == keyState = "enrolled" \/ Fault = "staleKey"
           effectiveBlocked == IF Fault = "dropAncestorBlock" THEN CallerBlockedWithoutAncestors ELSE CallerBlocked
           blockOk == ~effectiveBlocked \/ Fault = "staleBlock"
           expiryOk == ~sessionExpired \/ Fault = "staleExpiry"
           credsOk == credSubset # "empty" \/ Fault = "emptyAsAll"
           grantOk == ~grantRevoked /\ (GrantCoversCaller \/ Fault = "crossGroup")
       IN outcome' = IF keyOk /\ blockOk /\ expiryOk /\ credsOk /\ grantOk
                     THEN "allowed_by_grant"
                     ELSE "refused"
    /\ UNCHANGED <<keyState, blockState, recentBlock, blockStarted, gateSynced, caller, grantScope, grantRevoked, credSubset, sessionExpired>>

Next == KeyChange \/ ExpireSession \/ StartBlock \/ LiftBlock \/ GateSyncBlocks \/ Decide \/ UNCHANGED vars

NoCrossGroupGrant ==
    outcome = "allowed_by_grant" => GrantCoversCaller

NoBlockedOrRevokedAllow ==
    outcome = "allowed_by_grant" =>
        (keyState = "enrolled" /\ ~sessionExpired /\ ~grantRevoked /\ ~CallerBlocked)

NoEmptySubsetAllow ==
    outcome = "allowed_by_grant" => credSubset # "empty"

\* Once gate syncs /v1/vault-state, a group or machine block episode always revokes
\* g1's grant even if the block was lifted before the poll ran.
GroupBlockRevokesGroupGrant ==
    (gateSynced /\ blockStarted \in {"group", "machine"} /\ grantScope = "g1") => grantRevoked

\* Reachability witnesses (each violated in at least one reachable state when Fault = "none").
NoSiblingGrantShare ==
    ~(caller = "g1_m2" /\ grantScope = "g1" /\ outcome = "allowed_by_grant")

NoMemberBlockPreservesSibling ==
    ~(blockState = "member" /\ gateSynced /\ caller = "g1_m2" /\ grantScope = "g1" /\ ~grantRevoked /\ outcome = "allowed_by_grant")

NoGroupBlockRefusal ==
    ~(blockState = "group" /\ gateSynced /\ caller = "g1_m2" /\ grantRevoked /\ outcome = "refused")

NoRapidBlockLiftRevokes ==
    ~(blockStarted = "group" /\ blockState = "none" /\ gateSynced /\ caller = "g1_m2" /\ grantScope = "g1" /\ grantRevoked /\ outcome = "refused")

NoAncestorBlockStopsChild ==
    ~(caller = "g_child" /\ blockState = "member" /\ grantScope = "machine" /\ outcome = "refused")

NoChildIsolatedFromParentGrant ==
    ~(caller = "g_child" /\ blockState = "none" /\ grantScope = "g1" /\ outcome = "refused")

NoCrossGroupRefusal ==
    ~(caller = "g2_m1" /\ grantScope = "g1" /\ outcome = "refused")

NoEmptySubsetRefusal ==
    ~(credSubset = "empty" /\ outcome = "refused")

NoKeyReplacedRefusal ==
    ~(keyState = "replaced" /\ outcome = "refused")
=============================================================================
