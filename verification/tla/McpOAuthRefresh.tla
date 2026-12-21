--------------------------- MODULE McpOAuthRefresh ---------------------------
EXTENDS Naturals, FiniteSets

CONSTANT Fault
ASSUME Fault \in {"none", "noEpochCheck", "noStampAAD", "noSingleflight", "useBeforeFsync"}

Reqs == {"R1", "R2"}
MaxEpoch == 2
MaxSeq == 2

VARIABLES
    vaultState,
    epoch,
    credStamp,
    diskSession,
    ramCache,
    asSeq,
    lockHeld,
    reqState,
    lastRead,
    lastPersist,
    lastAttach,
    sawAbortAfterLock,
    sawAbortAfterReplace,
    sawUnlockRecovery

vars == <<vaultState, epoch, credStamp, diskSession, ramCache, asSeq,
          lockHeld, reqState, lastRead, lastPersist, lastAttach,
          sawAbortAfterLock, sawAbortAfterReplace, sawUnlockRecovery>>

IdleReq == [phase |-> "idle", epoch |-> 0, stamp |-> "none", rt |-> 0, at |-> 0, seq |-> 0]
NoRead == [present |-> FALSE, reqStamp |-> "none", diskStamp |-> "none"]
NoPersist == [present |-> FALSE, vault |-> "locked", epoch |-> 0, reqEpoch |-> 0, credStamp |-> "none", reqStamp |-> "none"]
NoAttach == [present |-> FALSE, vault |-> "locked", epoch |-> 0, reqEpoch |-> 0, credStamp |-> "none", tokStamp |-> "none", tokSeq |-> 0, diskSeq |-> 0]

Init ==
    /\ vaultState = "unlocked"
    /\ epoch = 0
    /\ credStamp = "S1"
    /\ diskSession = [stamp |-> "S1", seq |-> 1, refreshTok |-> 1]
    /\ ramCache = [present |-> FALSE, epoch |-> 0, stamp |-> "none", accessTok |-> 0]
    /\ asSeq = 1
    /\ lockHeld = "none"
    /\ reqState = [r \in Reqs |-> IdleReq]
    /\ lastRead = NoRead
    /\ lastPersist = NoPersist
    /\ lastAttach = NoAttach
    /\ sawAbortAfterLock = FALSE
    /\ sawAbortAfterReplace = FALSE
    /\ sawUnlockRecovery = FALSE

Start(r) ==
    /\ vaultState = "unlocked"
    /\ reqState[r].phase = "idle"
    /\ IF Fault # "noSingleflight"
       THEN lockHeld = "none" /\ lockHeld' = r
       ELSE UNCHANGED lockHeld
    /\ reqState' = [reqState EXCEPT ![r] =
            [phase |-> "holding", epoch |-> epoch, stamp |-> credStamp, rt |-> 0, at |-> 0, seq |-> 0]]
    /\ UNCHANGED <<vaultState, epoch, credStamp, diskSession, ramCache, asSeq,
                   lastRead, lastPersist, lastAttach,
                   sawAbortAfterLock, sawAbortAfterReplace, sawUnlockRecovery>>

BeginRefresh(r) ==
    /\ reqState[r].phase = "holding"
    /\ diskSession.seq > 0
    /\ IF Fault # "noStampAAD"
       THEN diskSession.stamp = reqState[r].stamp
       ELSE TRUE
    /\ lastRead' = [present |-> TRUE, reqStamp |-> reqState[r].stamp, diskStamp |-> diskSession.stamp]
    /\ reqState' = [reqState EXCEPT ![r].phase = "inFlight", ![r].rt = diskSession.refreshTok]
    /\ UNCHANGED <<vaultState, epoch, credStamp, diskSession, ramCache, asSeq, lockHeld,
                   lastPersist, lastAttach,
                   sawAbortAfterLock, sawAbortAfterReplace, sawUnlockRecovery>>

ASRespond(r) ==
    /\ reqState[r].phase = "inFlight"
    /\ asSeq < MaxSeq
    /\ reqState[r].rt = asSeq
    /\ LET nextSeq == asSeq + 1 IN
        /\ asSeq' = nextSeq
        /\ reqState' = [reqState EXCEPT ![r].phase = "fetched",
                                        ![r].at = nextSeq,
                                        ![r].rt = nextSeq,
                                        ![r].seq = nextSeq]
    /\ UNCHANGED <<vaultState, epoch, credStamp, diskSession, ramCache, lockHeld,
                   lastRead, lastPersist, lastAttach,
                   sawAbortAfterLock, sawAbortAfterReplace, sawUnlockRecovery>>

Persist(r) ==
    /\ reqState[r].phase = "fetched"
    /\ IF Fault # "noEpochCheck"
       THEN vaultState = "unlocked" /\ reqState[r].epoch = epoch
       ELSE TRUE
    /\ IF Fault # "noStampAAD"
       THEN reqState[r].stamp = credStamp
       ELSE TRUE
    /\ diskSession' = [stamp |-> reqState[r].stamp, seq |-> reqState[r].seq, refreshTok |-> reqState[r].rt]
    /\ ramCache' = IF vaultState = "unlocked"
                   THEN [present |-> TRUE, epoch |-> epoch, stamp |-> reqState[r].stamp, accessTok |-> reqState[r].at]
                   ELSE ramCache
    /\ lastPersist' = [present |-> TRUE, vault |-> vaultState, epoch |-> epoch, reqEpoch |-> reqState[r].epoch,
                       credStamp |-> credStamp, reqStamp |-> reqState[r].stamp]
    /\ reqState' = [reqState EXCEPT ![r].phase = "persisted"]
    /\ UNCHANGED <<vaultState, epoch, credStamp, asSeq, lockHeld,
                   lastRead, lastAttach,
                   sawAbortAfterLock, sawAbortAfterReplace, sawUnlockRecovery>>

Attach(r) ==
    /\ \/ reqState[r].phase = "persisted"
       \/ (Fault = "useBeforeFsync" /\ reqState[r].phase = "fetched")
    /\ IF Fault # "noEpochCheck"
       THEN vaultState = "unlocked" /\ reqState[r].epoch = epoch
       ELSE TRUE
    /\ IF Fault # "noStampAAD"
       THEN reqState[r].stamp = credStamp
       ELSE TRUE
    /\ lastAttach' = [present |-> TRUE,
                      vault |-> vaultState,
                      epoch |-> epoch,
                      reqEpoch |-> reqState[r].epoch,
                      credStamp |-> credStamp,
                      tokStamp |-> reqState[r].stamp,
                      tokSeq |-> reqState[r].seq,
                      diskSeq |-> diskSession.seq]
    /\ sawUnlockRecovery' = (sawUnlockRecovery \/ (epoch >= 1 /\ vaultState = "unlocked" /\ reqState[r].epoch = epoch))
    /\ reqState' = [reqState EXCEPT ![r].phase = "done", ![r].at = 0, ![r].rt = 0]
    /\ lockHeld' = IF lockHeld = r THEN "none" ELSE lockHeld
    /\ UNCHANGED <<vaultState, epoch, credStamp, diskSession, ramCache, asSeq,
                   lastRead, lastPersist,
                   sawAbortAfterLock, sawAbortAfterReplace>>

Abort(r) ==
    /\ reqState[r].phase \in {"holding", "inFlight", "fetched", "persisted"}
    /\ (vaultState = "locked"
        \/ reqState[r].epoch # epoch
        \/ reqState[r].stamp # credStamp
        \/ (reqState[r].phase = "holding" /\ diskSession.stamp # reqState[r].stamp)
        \/ (reqState[r].phase = "inFlight" /\ reqState[r].rt # asSeq)
        \/ (reqState[r].phase = "inFlight" /\ asSeq >= MaxSeq))
    /\ sawAbortAfterLock' = (sawAbortAfterLock \/ (vaultState = "locked" \/ reqState[r].epoch # epoch))
    /\ sawAbortAfterReplace' = (sawAbortAfterReplace \/ (reqState[r].stamp # credStamp) \/ (reqState[r].phase = "holding" /\ diskSession.stamp # reqState[r].stamp))
    /\ reqState' = [reqState EXCEPT ![r] = [phase |-> "aborted", epoch |-> 0, stamp |-> "none", rt |-> 0, at |-> 0, seq |-> 0]]
    /\ lockHeld' = IF lockHeld = r THEN "none" ELSE lockHeld
    /\ UNCHANGED <<vaultState, epoch, credStamp, diskSession, ramCache, asSeq,
                   lastRead, lastPersist, lastAttach, sawUnlockRecovery>>

LockVault ==
    /\ vaultState = "unlocked"
    /\ epoch < MaxEpoch
    /\ vaultState' = "locked"
    /\ epoch' = epoch + 1
    /\ ramCache' = [present |-> FALSE, epoch |-> 0, stamp |-> "none", accessTok |-> 0]
    /\ UNCHANGED <<credStamp, diskSession, asSeq, lockHeld, reqState,
                   lastRead, lastPersist, lastAttach,
                   sawAbortAfterLock, sawAbortAfterReplace, sawUnlockRecovery>>

UnlockVault ==
    /\ vaultState = "locked"
    /\ vaultState' = "unlocked"
    /\ UNCHANGED <<epoch, credStamp, diskSession, ramCache, asSeq, lockHeld, reqState,
                   lastRead, lastPersist, lastAttach,
                   sawAbortAfterLock, sawAbortAfterReplace, sawUnlockRecovery>>

ReplaceCredential ==
    /\ vaultState = "unlocked"
    /\ credStamp = "S1"
    /\ credStamp' = "S2"
    /\ UNCHANGED <<vaultState, epoch, diskSession, ramCache, asSeq, lockHeld, reqState,
                   lastRead, lastPersist, lastAttach,
                   sawAbortAfterLock, sawAbortAfterReplace, sawUnlockRecovery>>

Done ==
    /\ (\A r \in Reqs : reqState[r].phase \in {"done", "aborted"})
    /\ UNCHANGED vars

Next ==
    \/ (\E r \in Reqs : Start(r) \/ BeginRefresh(r) \/ ASRespond(r) \/ Persist(r) \/ Attach(r) \/ Abort(r))
    \/ LockVault
    \/ UnlockVault
    \/ ReplaceCredential
    \/ Done

ZeroPlaintextWhenLocked ==
    /\ (vaultState = "locked" => ~ramCache.present)
    /\ (lastPersist.present => (lastPersist.vault = "unlocked" /\ lastPersist.epoch = lastPersist.reqEpoch))
    /\ (lastAttach.present => (lastAttach.vault = "unlocked" /\ lastAttach.epoch = lastAttach.reqEpoch))

StampAADIsolation ==
    /\ (lastRead.present => lastRead.diskStamp = lastRead.reqStamp)
    /\ (lastPersist.present => lastPersist.reqStamp = lastPersist.credStamp)
    /\ (lastAttach.present => lastAttach.tokStamp = lastAttach.credStamp)

SingleflightPersistBeforeAttach ==
    /\ Cardinality({r \in Reqs : reqState[r].phase = "inFlight"}) <= 1
    /\ (lastAttach.present => lastAttach.diskSeq >= lastAttach.tokSeq)

\* Reachability witnesses (each must exit 12 under Fault = "none").
NoSuccessfulAttach == ~lastAttach.present
NoAbortAfterLock == ~sawAbortAfterLock
NoAbortAfterReplace == ~sawAbortAfterReplace
NoUnlockRecovery == ~sawUnlockRecovery

=============================================================================
