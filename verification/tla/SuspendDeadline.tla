--------------------------- MODULE SuspendDeadline ---------------------------
EXTENDS Integers

(*
 * Models the suspend/wake deadline lifecycle across:
 * - Proxy vault unlock windows checked against both wall clock and a
 *   suspend-aware monotonic clock (`CLOCK_BOOTTIME` on Linux /
 *   `wall - kern.boottime` on macOS),
 *   contrasted with an OS-paused monotonic clock (monoNow).
 * - In-flight credential open and first-write checks across sleep and NTP
 *   wall-clock steps (forward and backward).
 * - In-flight hold wake checks without granting a fresh budget after sleep.
 * - Gate approval pending/consume deadlines across sleep.
 * - Gate restart reconciliation distinguishing OS sleep from proxy restart.
 *
 * Every safety invariant is derived strictly from state transitions.
 * Fault only relaxes transition guards inside Next; no invariant reads Fault.
 *)

CONSTANT Fault

InitClock      == 2
MaxClock       == 5
VaultTTL       == 2
HoldTTL        == 1
ApprPendingTTL == 3
ApprApproveTTL == 2
RecordTTL      == 3
StepSizes      == {1, 2}

VARIABLES
    wallNow,                   \* Wall-clock time (subject to NTP forward/backward steps)
    contNow,                   \* Suspend-aware monotonic clock (CLOCK_BOOTTIME on Linux / wall - kern.boottime on macOS)
    monoNow,                   \* OS-paused monotonic clock (stops during laptop suspend)
    ntpStepped,                \* Bound to at most one NTP step per trace
    vaultState,                \* "locked" | "unlocked"
    vaultUnlockedOnce,         \* Whether initial UnlockVault has occurred
    vaultReunlocked,           \* Whether a subsequent UnlockVault occurred after lock/window expiry/restart
    vaultExpWall,              \* Wall-clock vault unlock deadline (0 when locked)
    vaultExpCont,              \* Continuous-clock vault unlock deadline (0 when locked)
    vaultExpMono,              \* Paused-monotonic vault deadline (0 when locked; used by monoOnlyVault)
    sleptWhileUnlocked,        \* Whether Sleep occurred while vault was unlocked
    apprState,                 \* "none" | "pending" | "approved" | "consumed" | "expired" | "restart_expired"
    apprDeadline,              \* Wall-clock deadline for pending or approved state (0 when none)
    sleptWhilePending,         \* Whether Sleep occurred while approval was pending
    proxyRecordState,          \* "none" | "kept" | "expired" | "missing" (in-memory table + expired ring vs restart)
    proxyRecordExpWall,        \* Wall-clock TTL deadline of the proxy's request record (0 when none)
    proxyRecordExpCont,        \* Continuous-clock TTL deadline of the proxy's request record (0 when none)
    holdState,                 \* "idle" | "holding" | "ended_timeout" | "ended_woken"
    holdDeadlineWall,          \* Active wall-clock deadline for the in-flight hold (gate uses wall clock)
    holdInitDeadlineWall,      \* Initial wall-clock deadline captured at StartHold
    sleptWhileHolding,         \* Whether Sleep occurred while hold was active
    credOp,                    \* "none" | "opened" | "written"
    proxyRestarted,            \* Count of proxy restarts (0 or 1)
    \* Purely state-derived safety observation variables (never read Fault):
    overdueCredOpWall,         \* Credential open or write succeeded while wallNow >= vaultExpWall
    overdueCredOpCont,         \* Credential open or write succeeded while contNow >= vaultExpCont
    overdueConsume,            \* ConsumeFromHold or ConsumeFromRetry consumed while wallNow >= apprDeadline
    overdueHoldConsume,        \* ConsumeFromHold consumed while HoldOverdue
    lateHoldWake,              \* HoldWakeSignal entered ended_woken while HoldOverdue
    \* Witness observation flags:
    refusedOverdueOpen,        \* OpenCredential locked vault and refused when overdue
    expiredByContDespiteWall,  \* Vault locked on contNow >= vaultExpCont while wallNow < vaultExpWall
    survivedRestartAfterSleep, \* GateRestartCheck preserved pending approval after sleep without restart
    expiredByProxyRecordTtl    \* GateRestartCheck expired pending approval via reason "expired" (not "restart")

vars == <<
    wallNow, contNow, monoNow, ntpStepped,
    vaultState, vaultUnlockedOnce, vaultReunlocked, vaultExpWall, vaultExpCont, vaultExpMono, sleptWhileUnlocked,
    apprState, apprDeadline, sleptWhilePending, proxyRecordState, proxyRecordExpWall, proxyRecordExpCont,
    holdState, holdDeadlineWall, holdInitDeadlineWall, sleptWhileHolding,
    credOp, proxyRestarted,
    overdueCredOpWall, overdueCredOpCont, overdueConsume, overdueHoldConsume, lateHoldWake,
    refusedOverdueOpen, expiredByContDespiteWall, survivedRestartAfterSleep, expiredByProxyRecordTtl
>>

VaultOverdue ==
    wallNow >= vaultExpWall \/ contNow >= vaultExpCont

VaultCheckTriggers ==
    CASE Fault = "monoOnlyVault" -> monoNow >= vaultExpMono
      [] Fault = "wallOnlyVault" -> wallNow >= vaultExpWall
      [] OTHER                   -> VaultOverdue

\* Gate hold deadlines are checked against wall time (wallNow), matching
\* `wall-clock.ts`, `flow.ts`, and `authorize-action.ts`.
HoldOverdue ==
    wallNow >= holdDeadlineWall

Init ==
    /\ wallNow = InitClock
    /\ contNow = InitClock
    /\ monoNow = InitClock
    /\ ntpStepped = FALSE
    /\ vaultState = "locked"
    /\ vaultUnlockedOnce = FALSE
    /\ vaultReunlocked = FALSE
    /\ vaultExpWall = 0
    /\ vaultExpCont = 0
    /\ vaultExpMono = 0
    /\ sleptWhileUnlocked = FALSE
    /\ apprState = "none"
    /\ apprDeadline = 0
    /\ sleptWhilePending = FALSE
    /\ proxyRecordState = "none"
    /\ proxyRecordExpWall = 0
    /\ proxyRecordExpCont = 0
    /\ holdState = "idle"
    /\ holdDeadlineWall = 0
    /\ holdInitDeadlineWall = 0
    /\ sleptWhileHolding = FALSE
    /\ credOp = "none"
    /\ proxyRestarted = 0
    /\ overdueCredOpWall = FALSE
    /\ overdueCredOpCont = FALSE
    /\ overdueConsume = FALSE
    /\ overdueHoldConsume = FALSE
    /\ lateHoldWake = FALSE
    /\ refusedOverdueOpen = FALSE
    /\ expiredByContDespiteWall = FALSE
    /\ survivedRestartAfterSleep = FALSE
    /\ expiredByProxyRecordTtl = FALSE

\* ---- Clock transitions ----

\* Laptop suspend: wallNow and contNow advance while monoNow stays paused.
Sleep(dt) ==
    /\ vaultUnlockedOnce
    /\ dt \in StepSizes
    /\ wallNow + dt <= MaxClock
    /\ contNow + dt <= MaxClock
    /\ wallNow' = wallNow + dt
    /\ contNow' = contNow + dt
    /\ sleptWhileUnlocked' = (sleptWhileUnlocked \/ (vaultState = "unlocked"))
    /\ sleptWhilePending' = (sleptWhilePending \/ (apprState = "pending"))
    /\ sleptWhileHolding' = (sleptWhileHolding \/ (holdState = "holding"))
    /\ UNCHANGED <<monoNow, ntpStepped,
                   vaultState, vaultUnlockedOnce, vaultReunlocked, vaultExpWall, vaultExpCont, vaultExpMono,
                   apprState, apprDeadline, proxyRecordState, proxyRecordExpWall, proxyRecordExpCont,
                   holdState, holdDeadlineWall, holdInitDeadlineWall,
                   credOp, proxyRestarted,
                   overdueCredOpWall, overdueCredOpCont, overdueConsume, overdueHoldConsume, lateHoldWake,
                   refusedOverdueOpen, expiredByContDespiteWall, survivedRestartAfterSleep, expiredByProxyRecordTtl>>

\* Awake execution: all three clocks advance together.
Tick(dt) ==
    /\ vaultUnlockedOnce
    /\ dt \in StepSizes
    /\ wallNow + dt <= MaxClock
    /\ contNow + dt <= MaxClock
    /\ monoNow + dt <= MaxClock
    /\ wallNow' = wallNow + dt
    /\ contNow' = contNow + dt
    /\ monoNow' = monoNow + dt
    /\ UNCHANGED <<ntpStepped,
                   vaultState, vaultUnlockedOnce, vaultReunlocked, vaultExpWall, vaultExpCont, vaultExpMono, sleptWhileUnlocked,
                   apprState, apprDeadline, sleptWhilePending, proxyRecordState, proxyRecordExpWall, proxyRecordExpCont,
                   holdState, holdDeadlineWall, holdInitDeadlineWall, sleptWhileHolding,
                   credOp, proxyRestarted,
                   overdueCredOpWall, overdueCredOpCont, overdueConsume, overdueHoldConsume, lateHoldWake,
                   refusedOverdueOpen, expiredByContDespiteWall, survivedRestartAfterSleep, expiredByProxyRecordTtl>>

\* NTP backward step: only wallNow moves backward; contNow and monoNow do not regress.
NtpBackwardStep(dt) ==
    /\ vaultUnlockedOnce
    /\ ~ntpStepped
    /\ dt \in StepSizes
    /\ wallNow - dt >= 0
    /\ wallNow' = wallNow - dt
    /\ ntpStepped' = TRUE
    /\ UNCHANGED <<contNow, monoNow,
                   vaultState, vaultUnlockedOnce, vaultReunlocked, vaultExpWall, vaultExpCont, vaultExpMono, sleptWhileUnlocked,
                   apprState, apprDeadline, sleptWhilePending, proxyRecordState, proxyRecordExpWall, proxyRecordExpCont,
                   holdState, holdDeadlineWall, holdInitDeadlineWall, sleptWhileHolding,
                   credOp, proxyRestarted,
                   overdueCredOpWall, overdueCredOpCont, overdueConsume, overdueHoldConsume, lateHoldWake,
                   refusedOverdueOpen, expiredByContDespiteWall, survivedRestartAfterSleep, expiredByProxyRecordTtl>>

\* NTP forward step: only wallNow jumps forward.
NtpForwardStep(dt) ==
    /\ vaultUnlockedOnce
    /\ ~ntpStepped
    /\ dt \in StepSizes
    /\ wallNow + dt <= MaxClock
    /\ wallNow' = wallNow + dt
    /\ ntpStepped' = TRUE
    /\ UNCHANGED <<contNow, monoNow,
                   vaultState, vaultUnlockedOnce, vaultReunlocked, vaultExpWall, vaultExpCont, vaultExpMono, sleptWhileUnlocked,
                   apprState, apprDeadline, sleptWhilePending, proxyRecordState, proxyRecordExpWall, proxyRecordExpCont,
                   holdState, holdDeadlineWall, holdInitDeadlineWall, sleptWhileHolding,
                   credOp, proxyRestarted,
                   overdueCredOpWall, overdueCredOpCont, overdueConsume, overdueHoldConsume, lateHoldWake,
                   refusedOverdueOpen, expiredByContDespiteWall, survivedRestartAfterSleep, expiredByProxyRecordTtl>>

\* ---- Vault and credential transitions ----

UnlockVault ==
    /\ vaultState = "locked"
    /\ ~vaultReunlocked
    /\ vaultState' = "unlocked"
    /\ vaultUnlockedOnce' = TRUE
    /\ vaultReunlocked' = (vaultReunlocked \/ vaultUnlockedOnce)
    /\ vaultExpWall' = wallNow + VaultTTL
    /\ vaultExpCont' = contNow + VaultTTL
    /\ vaultExpMono' = monoNow + VaultTTL
    /\ UNCHANGED <<wallNow, contNow, monoNow, ntpStepped, sleptWhileUnlocked,
                   apprState, apprDeadline, sleptWhilePending, proxyRecordState, proxyRecordExpWall, proxyRecordExpCont,
                   holdState, holdDeadlineWall, holdInitDeadlineWall, sleptWhileHolding,
                   credOp, proxyRestarted,
                   overdueCredOpWall, overdueCredOpCont, overdueConsume, overdueHoldConsume, lateHoldWake,
                   refusedOverdueOpen, expiredByContDespiteWall, survivedRestartAfterSleep, expiredByProxyRecordTtl>>

VaultExpireCheck ==
    /\ vaultState = "unlocked"
    /\ VaultCheckTriggers
    /\ vaultState' = "locked"
    /\ vaultExpWall' = 0
    /\ vaultExpCont' = 0
    /\ vaultExpMono' = 0
    /\ credOp' = IF credOp = "opened" THEN "none" ELSE credOp
    /\ expiredByContDespiteWall' =
           (expiredByContDespiteWall \/ (wallNow < vaultExpWall /\ contNow >= vaultExpCont))
    /\ UNCHANGED <<wallNow, contNow, monoNow, ntpStepped, vaultUnlockedOnce, vaultReunlocked, sleptWhileUnlocked,
                   apprState, apprDeadline, sleptWhilePending, proxyRecordState, proxyRecordExpWall, proxyRecordExpCont,
                   holdState, holdDeadlineWall, holdInitDeadlineWall, sleptWhileHolding,
                   proxyRestarted,
                   overdueCredOpWall, overdueCredOpCont, overdueConsume, overdueHoldConsume, lateHoldWake,
                   refusedOverdueOpen, survivedRestartAfterSleep, expiredByProxyRecordTtl>>

OpenCredential ==
    /\ credOp = "none"
    /\ vaultState = "unlocked"
    /\ IF VaultCheckTriggers
       THEN /\ vaultState' = "locked"
            /\ vaultExpWall' = 0
            /\ vaultExpCont' = 0
            /\ vaultExpMono' = 0
            /\ refusedOverdueOpen' = TRUE
            /\ expiredByContDespiteWall' =
                   (expiredByContDespiteWall \/ (wallNow < vaultExpWall /\ contNow >= vaultExpCont))
            /\ UNCHANGED <<credOp, overdueCredOpWall, overdueCredOpCont>>
       ELSE /\ credOp' = "opened"
            /\ overdueCredOpWall' = (overdueCredOpWall \/ (wallNow >= vaultExpWall))
            /\ overdueCredOpCont' = (overdueCredOpCont \/ (contNow >= vaultExpCont))
            /\ UNCHANGED <<vaultState, vaultExpWall, vaultExpCont, vaultExpMono,
                           refusedOverdueOpen, expiredByContDespiteWall>>
    /\ UNCHANGED <<wallNow, contNow, monoNow, ntpStepped, vaultUnlockedOnce, vaultReunlocked, sleptWhileUnlocked,
                   apprState, apprDeadline, sleptWhilePending, proxyRecordState, proxyRecordExpWall, proxyRecordExpCont,
                   holdState, holdDeadlineWall, holdInitDeadlineWall, sleptWhileHolding,
                   proxyRestarted, overdueConsume, overdueHoldConsume, lateHoldWake,
                   survivedRestartAfterSleep, expiredByProxyRecordTtl>>

WriteCredential ==
    /\ credOp = "opened"
    /\ IF vaultState # "unlocked" \/ VaultCheckTriggers
       THEN /\ credOp' = "none"
            /\ IF vaultState = "unlocked"
               THEN /\ vaultState' = "locked"
                    /\ vaultExpWall' = 0
                    /\ vaultExpCont' = 0
                    /\ vaultExpMono' = 0
                    /\ expiredByContDespiteWall' =
                           (expiredByContDespiteWall \/ (wallNow < vaultExpWall /\ contNow >= vaultExpCont))
               ELSE UNCHANGED <<vaultState, vaultExpWall, vaultExpCont, vaultExpMono, expiredByContDespiteWall>>
            /\ UNCHANGED <<overdueCredOpWall, overdueCredOpCont>>
       ELSE /\ credOp' = "written"
            /\ overdueCredOpWall' = (overdueCredOpWall \/ (wallNow >= vaultExpWall))
            /\ overdueCredOpCont' = (overdueCredOpCont \/ (contNow >= vaultExpCont))
            /\ UNCHANGED <<vaultState, vaultExpWall, vaultExpCont, vaultExpMono, expiredByContDespiteWall>>
    /\ UNCHANGED <<wallNow, contNow, monoNow, ntpStepped, vaultUnlockedOnce, vaultReunlocked, sleptWhileUnlocked,
                   apprState, apprDeadline, sleptWhilePending, proxyRecordState, proxyRecordExpWall, proxyRecordExpCont,
                   holdState, holdDeadlineWall, holdInitDeadlineWall, sleptWhileHolding,
                   proxyRestarted, overdueConsume, overdueHoldConsume, lateHoldWake,
                   refusedOverdueOpen, survivedRestartAfterSleep, expiredByProxyRecordTtl>>

OpenAndWriteCredential ==
    OpenCredential \/ WriteCredential

\* ---- Hold, approval, and restart reconciliation transitions ----

StartHold ==
    /\ holdState = "idle"
    /\ apprState = "none"
    /\ vaultState = "unlocked"
    /\ ~VaultCheckTriggers
    /\ apprState' = "pending"
    /\ apprDeadline' = wallNow + ApprPendingTTL
    /\ proxyRecordState' = "kept"
    /\ proxyRecordExpWall' = wallNow + RecordTTL
    /\ proxyRecordExpCont' = contNow + RecordTTL
    /\ holdState' = "holding"
    /\ holdDeadlineWall' = wallNow + HoldTTL
    /\ holdInitDeadlineWall' = wallNow + HoldTTL
    /\ UNCHANGED <<wallNow, contNow, monoNow, ntpStepped,
                   vaultState, vaultUnlockedOnce, vaultReunlocked, vaultExpWall, vaultExpCont, vaultExpMono, sleptWhileUnlocked,
                   sleptWhilePending, sleptWhileHolding, credOp, proxyRestarted,
                   overdueCredOpWall, overdueCredOpCont, overdueConsume, overdueHoldConsume, lateHoldWake,
                   refusedOverdueOpen, expiredByContDespiteWall, survivedRestartAfterSleep, expiredByProxyRecordTtl>>

\* Proxy request-record TTL eviction (`proxy/internal/requests/requests.go`):
\* ages out when RecordTTL elapses on EITHER wall clock or continuous clock,
\* recording the ID in the in-memory expired ring so §11 reports
\* `{"kept": false, "reason": "expired"}` rather than a proxy restart.
ProxyRecordExpire ==
    /\ proxyRecordState = "kept"
    /\ (wallNow >= proxyRecordExpWall \/ contNow >= proxyRecordExpCont)
    /\ proxyRecordState' = "expired"
    /\ UNCHANGED <<wallNow, contNow, monoNow, ntpStepped,
                   vaultState, vaultUnlockedOnce, vaultReunlocked, vaultExpWall, vaultExpCont, vaultExpMono, sleptWhileUnlocked,
                   apprState, apprDeadline, sleptWhilePending, proxyRecordExpWall, proxyRecordExpCont,
                   holdState, holdDeadlineWall, holdInitDeadlineWall, sleptWhileHolding,
                   credOp, proxyRestarted,
                   overdueCredOpWall, overdueCredOpCont, overdueConsume, overdueHoldConsume, lateHoldWake,
                   refusedOverdueOpen, expiredByContDespiteWall, survivedRestartAfterSleep, expiredByProxyRecordTtl>>

\* Distinct from ConsumeFromHold so clocks may advance between wakeup and the
\* decisive post-validation consume UPDATE inside SQLite.
HoldWakeSignal ==
    /\ holdState = "holding"
    /\ \/ /\ HoldOverdue
          /\ IF Fault = "freshHoldAfterSleep" /\ sleptWhileHolding
             THEN /\ holdDeadlineWall' = wallNow + HoldTTL
                  /\ holdState' = "holding"
                  /\ UNCHANGED lateHoldWake
             ELSE /\ holdState' = "ended_timeout"
                  /\ UNCHANGED <<holdDeadlineWall, lateHoldWake>>
       \/ /\ (~HoldOverdue \/ Fault = "signalBeforeClockCheck")
          /\ apprState \in {"approved", "expired", "restart_expired"}
          /\ holdState' = "ended_woken"
          /\ lateHoldWake' = (lateHoldWake \/ HoldOverdue)
          /\ UNCHANGED holdDeadlineWall
    /\ UNCHANGED <<wallNow, contNow, monoNow, ntpStepped,
                   vaultState, vaultUnlockedOnce, vaultReunlocked, vaultExpWall, vaultExpCont, vaultExpMono, sleptWhileUnlocked,
                   apprState, apprDeadline, sleptWhilePending, proxyRecordState, proxyRecordExpWall, proxyRecordExpCont,
                   holdInitDeadlineWall, sleptWhileHolding, credOp, proxyRestarted,
                   overdueCredOpWall, overdueCredOpCont, overdueConsume, overdueHoldConsume,
                   refusedOverdueOpen, expiredByContDespiteWall, survivedRestartAfterSleep, expiredByProxyRecordTtl>>

ApproveApproval ==
    /\ apprState = "pending"
    /\ IF wallNow >= apprDeadline
       THEN /\ apprState' = "expired"
            /\ UNCHANGED apprDeadline
       ELSE /\ apprState' = "approved"
            /\ apprDeadline' = wallNow + ApprApproveTTL
    /\ UNCHANGED <<wallNow, contNow, monoNow, ntpStepped,
                   vaultState, vaultUnlockedOnce, vaultReunlocked, vaultExpWall, vaultExpCont, vaultExpMono, sleptWhileUnlocked,
                   sleptWhilePending, proxyRecordState, proxyRecordExpWall, proxyRecordExpCont,
                   holdState, holdDeadlineWall, holdInitDeadlineWall, sleptWhileHolding,
                   credOp, proxyRestarted,
                   overdueCredOpWall, overdueCredOpCont, overdueConsume, overdueHoldConsume, lateHoldWake,
                   refusedOverdueOpen, expiredByContDespiteWall, survivedRestartAfterSleep, expiredByProxyRecordTtl>>

\* Models the decisive wall-clock sample taken inside the consume SQLite
\* transaction immediately after final policy, authority, idempotency, and
\* intent validation, right before the atomic Consume UPDATE.
ConsumeFromHold ==
    /\ holdState = "ended_woken"
    /\ apprState = "approved"
    /\ IF wallNow >= apprDeadline /\ Fault # "skipConsumeDeadline"
       THEN /\ apprState' = "expired"
            /\ holdState' = "ended_timeout"
            /\ UNCHANGED <<overdueConsume, overdueHoldConsume>>
       ELSE IF HoldOverdue /\ Fault # "skipHoldDeadlineOnConsume"
            THEN /\ holdState' = "ended_timeout"
                 /\ UNCHANGED <<apprState, overdueConsume, overdueHoldConsume>>
            ELSE /\ apprState' = "consumed"
                 /\ overdueConsume' = (overdueConsume \/ (wallNow >= apprDeadline))
                 /\ overdueHoldConsume' = (overdueHoldConsume \/ HoldOverdue)
                 /\ UNCHANGED holdState
    /\ UNCHANGED <<wallNow, contNow, monoNow, ntpStepped,
                   vaultState, vaultUnlockedOnce, vaultReunlocked, vaultExpWall, vaultExpCont, vaultExpMono, sleptWhileUnlocked,
                   apprDeadline, sleptWhilePending, proxyRecordState, proxyRecordExpWall, proxyRecordExpCont,
                   holdDeadlineWall, holdInitDeadlineWall, sleptWhileHolding,
                   credOp, proxyRestarted,
                   overdueCredOpWall, overdueCredOpCont, lateHoldWake,
                   refusedOverdueOpen, expiredByContDespiteWall, survivedRestartAfterSleep, expiredByProxyRecordTtl>>

ConsumeFromRetry ==
    /\ holdState \in {"idle", "ended_timeout"}
    /\ apprState = "approved"
    /\ IF wallNow < apprDeadline \/ Fault = "skipConsumeDeadline"
       THEN /\ apprState' = "consumed"
            /\ overdueConsume' = (overdueConsume \/ (wallNow >= apprDeadline))
       ELSE /\ apprState' = "expired"
            /\ UNCHANGED overdueConsume
    /\ UNCHANGED <<wallNow, contNow, monoNow, ntpStepped,
                   vaultState, vaultUnlockedOnce, vaultReunlocked, vaultExpWall, vaultExpCont, vaultExpMono, sleptWhileUnlocked,
                   apprDeadline, sleptWhilePending, proxyRecordState, proxyRecordExpWall, proxyRecordExpCont,
                   holdState, holdDeadlineWall, holdInitDeadlineWall, sleptWhileHolding,
                   credOp, proxyRestarted,
                   overdueCredOpWall, overdueCredOpCont, overdueHoldConsume, lateHoldWake,
                   refusedOverdueOpen, expiredByContDespiteWall, survivedRestartAfterSleep, expiredByProxyRecordTtl>>

ProxyRestart ==
    /\ vaultUnlockedOnce
    /\ proxyRestarted = 0
    /\ proxyRestarted' = proxyRestarted + 1
    /\ vaultState' = "locked"
    /\ vaultExpWall' = 0
    /\ vaultExpCont' = 0
    /\ vaultExpMono' = 0
    /\ proxyRecordState' = IF proxyRecordState = "none" THEN "none" ELSE "missing"
    /\ proxyRecordExpWall' = 0
    /\ proxyRecordExpCont' = 0
    /\ credOp' = IF credOp = "opened" THEN "none" ELSE credOp
    /\ holdState' = IF holdState = "holding" THEN "ended_timeout" ELSE holdState
    /\ UNCHANGED <<wallNow, contNow, monoNow, ntpStepped, vaultUnlockedOnce, vaultReunlocked, sleptWhileUnlocked,
                   apprState, apprDeadline, sleptWhilePending,
                   holdDeadlineWall, holdInitDeadlineWall, sleptWhileHolding,
                   overdueCredOpWall, overdueCredOpCont, overdueConsume, overdueHoldConsume, lateHoldWake,
                   refusedOverdueOpen, expiredByContDespiteWall, survivedRestartAfterSleep, expiredByProxyRecordTtl>>

GateRestartCheck ==
    \/ /\ apprState \in {"pending", "approved"}
       /\ wallNow >= apprDeadline
       /\ apprState' = "expired"
       /\ UNCHANGED <<wallNow, contNow, monoNow, ntpStepped,
                      vaultState, vaultUnlockedOnce, vaultReunlocked, vaultExpWall, vaultExpCont, vaultExpMono, sleptWhileUnlocked,
                      apprDeadline, sleptWhilePending, proxyRecordState, proxyRecordExpWall, proxyRecordExpCont,
                      holdState, holdDeadlineWall, holdInitDeadlineWall, sleptWhileHolding,
                      credOp, proxyRestarted,
                      overdueCredOpWall, overdueCredOpCont, overdueConsume, overdueHoldConsume, lateHoldWake,
                      refusedOverdueOpen, expiredByContDespiteWall, survivedRestartAfterSleep, expiredByProxyRecordTtl>>
    \/ /\ apprState = "pending"
       /\ wallNow < apprDeadline
       \* Proxy request-record reconciliation (`serveRequestRecord`) only serves
       \* `kept`/`reason` while the vault is live and unlocked (not locked and
       \* not past its unlock window).
       /\ vaultState = "unlocked"
       /\ ~VaultCheckTriggers
       /\ LET sleepBug == (Fault = "sleepTriggersRestart" /\ sleptWhilePending)
          IN IF proxyRecordState = "missing" \/ sleepBug
             THEN /\ apprState' = "restart_expired"
                  /\ UNCHANGED <<survivedRestartAfterSleep, expiredByProxyRecordTtl>>
             ELSE IF proxyRecordState = "expired"
                  THEN IF Fault = "expiredRecordTriggersRestart"
                       THEN /\ apprState' = "restart_expired"
                            /\ UNCHANGED <<survivedRestartAfterSleep, expiredByProxyRecordTtl>>
                       ELSE /\ apprState' = "expired"
                            /\ expiredByProxyRecordTtl' = TRUE
                            /\ UNCHANGED survivedRestartAfterSleep
                  ELSE /\ apprState' = "pending"
                       /\ survivedRestartAfterSleep' = (survivedRestartAfterSleep \/ sleptWhilePending)
                       /\ UNCHANGED expiredByProxyRecordTtl
       /\ UNCHANGED <<wallNow, contNow, monoNow, ntpStepped,
                      vaultState, vaultUnlockedOnce, vaultReunlocked, vaultExpWall, vaultExpCont, vaultExpMono, sleptWhileUnlocked,
                      apprDeadline, sleptWhilePending, proxyRecordState, proxyRecordExpWall, proxyRecordExpCont,
                      holdState, holdDeadlineWall, holdInitDeadlineWall, sleptWhileHolding,
                      credOp, proxyRestarted,
                      overdueCredOpWall, overdueCredOpCont, overdueConsume, overdueHoldConsume, lateHoldWake,
                      refusedOverdueOpen, expiredByContDespiteWall>>

Next ==
    \/ \E dt \in StepSizes : Sleep(dt)
    \/ \E dt \in StepSizes : Tick(dt)
    \/ \E dt \in StepSizes : NtpBackwardStep(dt)
    \/ \E dt \in StepSizes : NtpForwardStep(dt)
    \/ UnlockVault
    \/ VaultExpireCheck
    \/ OpenAndWriteCredential
    \/ StartHold
    \/ ProxyRecordExpire
    \/ HoldWakeSignal
    \/ ApproveApproval
    \/ ConsumeFromHold
    \/ ConsumeFromRetry
    \/ ProxyRestart
    \/ GateRestartCheck
    \/ UNCHANGED vars

\* ---- Safety invariants (purely state-derived; Fault = "none" exits 0) ----

NoOverdueOpenOrWriteOnWake ==
    ~(overdueCredOpWall \/ overdueCredOpCont)

NoExtensionOnBackwardClockStep ==
    ~overdueCredOpCont

NoFreshHoldBudgetOnWake ==
    holdState = "holding" =>
        (holdDeadlineWall <= holdInitDeadlineWall)

NoOverdueApprovalConsume ==
    ~overdueConsume

NoExpiredHoldConsume ==
    ~overdueHoldConsume

NoLateHoldWake ==
    ~lateHoldWake

SleepDoesNotTriggerRestartExpiry ==
    proxyRestarted = 0 => apprState # "restart_expired"

\* ---- Reachability witnesses (each violated when Fault = "none", exit 12) ----

WitnessNormalUnlockApproveConsume ==
    ~(vaultState = "unlocked" /\ apprState = "consumed" /\ credOp = "written")

WitnessSleepPastVaultExpiryLocksBeforeOpen ==
    ~(refusedOverdueOpen /\ vaultState = "locked" /\ credOp = "none" /\ sleptWhileUnlocked)

WitnessBackwardNtpStillExpiresOnCont ==
    ~(expiredByContDespiteWall /\ vaultState = "locked" /\ credOp = "none")

WitnessSleepWithinPendingTtlSurvivesRestartCheck ==
    ~(survivedRestartAfterSleep /\ apprState = "pending" /\ proxyRestarted = 0)

WitnessHoldTimeoutAcrossSleep ==
    ~(holdState = "ended_timeout" /\ sleptWhileHolding)

WitnessLateApproveTimeoutThenRetryConsume ==
    ~(holdState = "ended_timeout" /\ sleptWhileHolding /\ apprState = "consumed" /\ proxyRestarted = 0 /\ ~overdueHoldConsume /\ ~overdueConsume)

WitnessRecordTtlExpiryAfterRollbackNotRestart ==
    ~(expiredByProxyRecordTtl /\ apprState = "expired" /\ proxyRestarted = 0 /\ proxyRecordState = "expired" /\ vaultState = "unlocked" /\ vaultReunlocked)

WitnessRealProxyRestartExpiresPending ==
    ~(apprState = "restart_expired" /\ proxyRestarted = 1 /\ proxyRecordState = "missing" /\ vaultState = "unlocked" /\ vaultReunlocked)

=============================================================================
