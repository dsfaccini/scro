--------------------------- MODULE ConfinementLease ---------------------------
CONSTANT Fault

Sessions == {"s1", "s2"}
Ports == {"p1", "p2"}
Generations == {1, 2}

VARIABLES
    preflightOk,
    currentGen,
    sessionState,
    sessionPort,
    sessionGen,
    portState,
    portBound,
    portOwner,
    portGen,
    portTunnels,
    portUsed,
    fallbackUsed,
    reusedAfterClose,
    reusedWhileClosing,
    exhaustedRefused,
    rotatedRevoked,
    lastDataPort,
    lastDataKind,
    lastDataGen,
    lastDataCurrentGen,
    lastDataAllowed,
    nestedAction,
    nestedAllowed

vars == <<
    preflightOk,
    currentGen,
    sessionState,
    sessionPort,
    sessionGen,
    portState,
    portBound,
    portOwner,
    portGen,
    portTunnels,
    portUsed,
    fallbackUsed,
    reusedAfterClose,
    reusedWhileClosing,
    exhaustedRefused,
    rotatedRevoked,
    lastDataPort,
    lastDataKind,
    lastDataGen,
    lastDataCurrentGen,
    lastDataAllowed,
    nestedAction,
    nestedAllowed
>>

\* Finite model of opt-in local confinement leases on the forwarder:
\* - Preflight and pool-exhaustion fail closed (no unconfined fallback).
\* - Each reserved port completes loopback bind before publication.
\* - Data-only lease listeners accept CONNECT only for their mapped active
\*   session secret at the current record generation (never control routes,
\*   root secrets, or sibling sessions).
\* - Session end, expiry, or record rotation marks the lease closing, tears
\*   down open tunnels before releasing the port, and prevents reuse until free.
\* - Nested runs inside an active sandbox may reuse only the inherited session
\*   and must refuse confinement disable or scope widening.

Init ==
    /\ preflightOk \in {TRUE, FALSE}
    /\ currentGen = 1
    /\ sessionState = [s \in Sessions |-> "idle"]
    /\ sessionPort = [s \in Sessions |-> "none"]
    /\ sessionGen = [s \in Sessions |-> 1]
    /\ \E p2Init \in {"free", "external"} :
        portState = [p \in Ports |-> IF p = "p2" THEN p2Init ELSE "free"]
    /\ portBound = [p \in Ports |-> FALSE]
    /\ portOwner = [p \in Ports |-> "none"]
    /\ portGen = [p \in Ports |-> 1]
    /\ portTunnels = [p \in Ports |-> FALSE]
    /\ portUsed = [p \in Ports |-> FALSE]
    /\ fallbackUsed = FALSE
    /\ reusedAfterClose = FALSE
    /\ reusedWhileClosing = FALSE
    /\ exhaustedRefused = FALSE
    /\ rotatedRevoked = FALSE
    /\ lastDataPort = "none"
    /\ lastDataKind = "none"
    /\ lastDataGen = 1
    /\ lastDataCurrentGen = 1
    /\ lastDataAllowed = FALSE
    /\ nestedAction = "none"
    /\ nestedAllowed = FALSE

PreflightFail(s) ==
    /\ ~preflightOk
    /\ sessionState[s] = "idle"
    /\ IF Fault = "fallbackUnconfined"
       THEN /\ sessionState' = [sessionState EXCEPT ![s] = "running"]
            /\ fallbackUsed' = TRUE
       ELSE /\ sessionState' = [sessionState EXCEPT ![s] = "refused"]
            /\ UNCHANGED fallbackUsed
    /\ UNCHANGED <<preflightOk, currentGen, sessionPort, sessionGen, portState, portBound,
                   portOwner, portGen, portTunnels, portUsed, reusedAfterClose, reusedWhileClosing,
                   exhaustedRefused, rotatedRevoked, lastDataPort, lastDataKind, lastDataGen,
                   lastDataCurrentGen, lastDataAllowed, nestedAction, nestedAllowed>>

ExhaustPool(s) ==
    /\ preflightOk
    /\ sessionState[s] = "idle"
    /\ \A p \in Ports : portState[p] # "free"
    /\ exhaustedRefused' = TRUE
    /\ IF Fault = "fallbackUnconfined"
       THEN /\ sessionState' = [sessionState EXCEPT ![s] = "running"]
            /\ fallbackUsed' = TRUE
       ELSE /\ sessionState' = [sessionState EXCEPT ![s] = "refused"]
            /\ UNCHANGED fallbackUsed
    /\ UNCHANGED <<preflightOk, currentGen, sessionPort, sessionGen, portState, portBound,
                   portOwner, portGen, portTunnels, portUsed, reusedAfterClose, reusedWhileClosing,
                   rotatedRevoked, lastDataPort, lastDataKind, lastDataGen, lastDataCurrentGen,
                   lastDataAllowed, nestedAction, nestedAllowed>>

BindStart(s, p) ==
    /\ preflightOk
    /\ sessionState[s] = "idle"
    /\ sessionPort[s] = "none"
    /\ \/ portState[p] = "free"
       \/ (Fault = "reuseBeforeClose" /\ portState[p] = "closing")
    /\ sessionState' = [sessionState EXCEPT ![s] = "binding"]
    /\ sessionPort' = [sessionPort EXCEPT ![s] = p]
    /\ sessionGen' = [sessionGen EXCEPT ![s] = currentGen]
    /\ portState' = [portState EXCEPT ![p] = "binding"]
    /\ portBound' = [portBound EXCEPT ![p] = FALSE]
    /\ portOwner' = [portOwner EXCEPT ![p] = s]
    /\ portGen' = [portGen EXCEPT ![p] = currentGen]
    /\ reusedAfterClose' = (reusedAfterClose \/ (portUsed[p] /\ portState[p] = "free"))
    /\ reusedWhileClosing' = (reusedWhileClosing \/ (portState[p] = "closing"))
    /\ UNCHANGED <<preflightOk, currentGen, portTunnels, portUsed, fallbackUsed, exhaustedRefused,
                   rotatedRevoked, lastDataPort, lastDataKind, lastDataGen, lastDataCurrentGen,
                   lastDataAllowed, nestedAction, nestedAllowed>>

BindComplete(p) ==
    /\ portState[p] = "binding"
    /\ ~portBound[p]
    /\ portBound' = [portBound EXCEPT ![p] = TRUE]
    /\ UNCHANGED <<preflightOk, currentGen, sessionState, sessionPort, sessionGen, portState,
                   portOwner, portGen, portTunnels, portUsed, fallbackUsed, reusedAfterClose,
                   reusedWhileClosing, exhaustedRefused, rotatedRevoked, lastDataPort, lastDataKind,
                   lastDataGen, lastDataCurrentGen, lastDataAllowed, nestedAction, nestedAllowed>>

PublishLease(s, p) ==
    /\ portState[p] = "binding"
    /\ portOwner[p] = s
    /\ sessionState[s] = "binding"
    /\ (portBound[p] \/ Fault = "publishBeforeBind")
    /\ portState' = [portState EXCEPT ![p] = "published"]
    /\ portUsed' = [portUsed EXCEPT ![p] = TRUE]
    /\ sessionState' = [sessionState EXCEPT ![s] = "running"]
    /\ UNCHANGED <<preflightOk, currentGen, sessionPort, sessionGen, portBound,
                   portOwner, portGen, portTunnels, fallbackUsed, reusedAfterClose,
                   reusedWhileClosing, exhaustedRefused, rotatedRevoked, lastDataPort, lastDataKind,
                   lastDataGen, lastDataCurrentGen, lastDataAllowed, nestedAction, nestedAllowed>>

DataRequest(p, kind) ==
    /\ portState[p] = "published"
    /\ kind \in {"own_connect", "control", "root_secret", "sibling_secret"}
    /\ LET owner == portOwner[p]
           genMatch == (portGen[p] = currentGen) \/ (Fault = "skipGenCheck")
           ownerActive == owner # "none" /\ sessionState[owner] = "running"
           kindOk ==
               \/ kind = "own_connect"
               \/ (kind = "control" /\ Fault = "allowControlOnLease")
               \/ (kind = "sibling_secret" /\ Fault = "acceptSiblingOnLease")
           allowed == ownerActive /\ genMatch /\ kindOk
       IN /\ lastDataPort' = p
          /\ lastDataKind' = kind
          /\ lastDataGen' = portGen[p]
          /\ lastDataCurrentGen' = currentGen
          /\ lastDataAllowed' = allowed
          /\ portTunnels' = [portTunnels EXCEPT ![p] = (portTunnels[p] \/ (allowed /\ kind = "own_connect"))]
    /\ UNCHANGED <<preflightOk, currentGen, sessionState, sessionPort, sessionGen, portState,
                   portBound, portOwner, portGen, portUsed, fallbackUsed, reusedAfterClose,
                   reusedWhileClosing, exhaustedRefused, rotatedRevoked, nestedAction, nestedAllowed>>

NestedRun(s, action) ==
    /\ sessionState[s] = "running"
    /\ sessionPort[s] # "none"
    /\ action \in {"reuse_inherited", "disable_confinement", "widen_scope"}
    /\ nestedAction' = action
    /\ nestedAllowed' = (action = "reuse_inherited" \/ Fault = "allowNestedEscape")
    /\ UNCHANGED <<preflightOk, currentGen, sessionState, sessionPort, sessionGen, portState,
                   portBound, portOwner, portGen, portTunnels, portUsed, fallbackUsed,
                   reusedAfterClose, reusedWhileClosing, exhaustedRefused, rotatedRevoked,
                   lastDataPort, lastDataKind, lastDataGen, lastDataCurrentGen, lastDataAllowed>>

RotateRecord ==
    /\ currentGen = 1
    /\ currentGen' = 2
    /\ UNCHANGED <<preflightOk, sessionState, sessionPort, sessionGen, portState, portBound,
                   portOwner, portGen, portTunnels, portUsed, fallbackUsed, reusedAfterClose,
                   reusedWhileClosing, exhaustedRefused, rotatedRevoked, lastDataPort, lastDataKind,
                   lastDataGen, lastDataCurrentGen, lastDataAllowed, nestedAction, nestedAllowed>>

BeginClose(p) ==
    /\ portState[p] = "published"
    /\ LET owner == portOwner[p]
           wasRotation == (portGen[p] # currentGen)
       IN /\ portState' = [portState EXCEPT ![p] = "closing"]
          /\ portTunnels' = IF Fault = "keepTunnelOnRevoke"
                            THEN portTunnels
                            ELSE [portTunnels EXCEPT ![p] = FALSE]
          /\ rotatedRevoked' = (rotatedRevoked \/ (wasRotation /\ portTunnels[p]))
          /\ sessionState' = IF owner # "none"
                             THEN [sessionState EXCEPT ![owner] = "ended"]
                             ELSE sessionState
          /\ sessionPort' = IF owner # "none"
                            THEN [sessionPort EXCEPT ![owner] = "none"]
                            ELSE sessionPort
    /\ UNCHANGED <<preflightOk, currentGen, sessionGen, portBound, portOwner, portGen, portUsed,
                   fallbackUsed, reusedAfterClose, reusedWhileClosing, exhaustedRefused,
                   lastDataPort, lastDataKind, lastDataGen, lastDataCurrentGen, lastDataAllowed,
                   nestedAction, nestedAllowed>>

FinishClose(p) ==
    /\ portState[p] = "closing"
    /\ (~portTunnels[p] \/ Fault = "keepTunnelOnRevoke")
    /\ portState' = [portState EXCEPT ![p] = "free"]
    /\ portBound' = [portBound EXCEPT ![p] = FALSE]
    /\ portOwner' = [portOwner EXCEPT ![p] = "none"]
    /\ UNCHANGED <<preflightOk, currentGen, sessionState, sessionPort, sessionGen, portGen,
                   portTunnels, portUsed, fallbackUsed, reusedAfterClose, reusedWhileClosing,
                   exhaustedRefused, rotatedRevoked, lastDataPort, lastDataKind, lastDataGen,
                   lastDataCurrentGen, lastDataAllowed, nestedAction, nestedAllowed>>

Next ==
    \/ \E s \in Sessions : PreflightFail(s)
    \/ \E s \in Sessions : ExhaustPool(s)
    \/ \E s \in Sessions, p \in Ports : BindStart(s, p)
    \/ \E p \in Ports : BindComplete(p)
    \/ \E s \in Sessions, p \in Ports : PublishLease(s, p)
    \/ \E p \in Ports, k \in {"own_connect", "control", "root_secret", "sibling_secret"} : DataRequest(p, k)
    \/ \E s \in Sessions, a \in {"reuse_inherited", "disable_confinement", "widen_scope"} : NestedRun(s, a)
    \/ RotateRecord
    \/ \E p \in Ports : BeginClose(p)
    \/ \E p \in Ports : FinishClose(p)
    \/ UNCHANGED vars

\* ---- Safety invariants (Fault = "none" exits 0) ----

NoUnconfinedFallback ==
    ~fallbackUsed

ExclusiveBoundLease ==
    /\ \A p \in Ports :
        portState[p] = "published" => (portOwner[p] # "none" /\ portBound[p])
    /\ \A s1, s2 \in Sessions :
        (s1 # s2 /\ sessionPort[s1] # "none") => sessionPort[s1] # sessionPort[s2]

DataPortStrictlyScoped ==
    lastDataAllowed =>
        (lastDataKind = "own_connect" /\ lastDataGen = lastDataCurrentGen)

NoOrphanedTunnelAfterRevoke ==
    \A p \in Ports :
        (portState[p] = "closing" \/ portState[p] = "free") => ~portTunnels[p]

NoNestedWideningOrEscape ==
    nestedAllowed => nestedAction = "reuse_inherited"

SafePoolReuse ==
    /\ ~reusedWhileClosing
    /\ \A p \in Ports :
        portState[p] = "binding" => ~portTunnels[p]

\* ---- Reachability witnesses (each violated when Fault = "none", exit 12) ----

WitnessLeaseConnectAndCleanReuse ==
    ~(reusedAfterClose /\ lastDataKind = "own_connect" /\ lastDataAllowed)

WitnessExhaustionRefusesSecondSession ==
    ~(exhaustedRefused /\ sessionState["s2"] = "refused" /\ portState["p1"] = "published")

WitnessRecordRotationTearsDownLeaseTunnel ==
    ~(rotatedRevoked /\ currentGen = 2 /\ portState["p1"] = "free" /\ ~portTunnels["p1"])

WitnessNestedInheritedReuseOnly ==
    ~(nestedAction = "reuse_inherited" /\ nestedAllowed)

=============================================================================
