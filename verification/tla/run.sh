#!/bin/sh
set -eu

java_bin=${JAVA:-java}
tlc_jar=${TLA_JAR:?Set TLA_JAR to the path of tla2tools.jar}
case $tlc_jar in
    /*) ;;
    *) tlc_jar=$PWD/$tlc_jar ;;
esac
case $java_bin in
    /*) ;;
    */*) java_bin=$PWD/$java_bin ;;
esac

expected_hash=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
if command -v sha256sum >/dev/null 2>&1; then
    checksum=$(sha256sum < "$tlc_jar")
else
    checksum=$(shasum -a 256 < "$tlc_jar")
fi
if [ "${checksum%% *}" != "$expected_hash" ]; then
    printf 'Unexpected SHA-256 for %s: %s\n' "$tlc_jar" "${checksum%% *}" >&2
    exit 1
fi

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/scro-tlc.XXXXXXXX")
trap 'rm -rf "$work_dir"' 0
trap 'exit 1' HUP INT TERM
cp "$(dirname "$0")"/*.tla "$work_dir"
(
    cd "$work_dir"

    check() {
        module=$1
        name=$2
        assignment=$3
        expected_exit=$4
        expected_line=$5
        shift 5
        {
            printf 'INIT Init\nNEXT Next\nCONSTANT %s\n' "$assignment"
            for invariant do
                printf 'INVARIANT %s\n' "$invariant"
            done
        } > "$name.cfg"

        log="$name.log"
        status=0
        "$java_bin" -XX:+UseParallelGC -cp "$tlc_jar" tlc2.TLC \
            -workers 1 -fp 0 -seed 1 -metadir "$name-states" \
            -config "$name.cfg" "$module.tla" > "$log" 2>&1 || status=$?
        if [ "$status" -ne "$expected_exit" ] || ! grep -Fxq "$expected_line" "$log"; then
            cat "$log" >&2
            printf 'Unexpected TLC result for %s (exit %s, expected %s)\n' "$name" "$status" "$expected_exit" >&2
            exit 1
        fi
        printf '\n%s (exit %s)\n' "$name" "$status"
        grep -E '^(Model checking completed\.|Error: Invariant |[0-9]+ states generated,)' "$log"
    }

    witness() {
        check "$1" "$3" "$2" 12 "Error: Invariant $3 is violated." "$3"
    }

    check RestartCheck RestartGuarded 'WeakGuard = FALSE' 0 'Model checking completed. No error has been found.' \
        StaleObservationPreservesRebound FreshMissingExpires KeptOrUnavailablePreserves DeadlinePreservesRestartReason
    check RestartCheck RestartWeakened 'WeakGuard = TRUE' 12 \
        'Error: Invariant StaleObservationPreservesRebound is violated.' StaleObservationPreservesRebound
    for predicate in NoStaleMissingCompletion NoFreshMissingExpiry NoKeptCompletion NoUnavailableCompletion NoDeadlineCompletion NoDecidedCompletion; do
        witness RestartCheck 'WeakGuard = FALSE' "$predicate"
    done

    check Approval ApprovalGuarded 'Fault = "none"' 0 'Model checking completed. No error has been found.' \
        TapCoversShown AtMostOneConsumption
    for comparison in fingerprint intent; do
        check Approval "$comparison" "Fault = \"$comparison\"" 12 \
            'Error: Invariant TapCoversShown is violated.' TapCoversShown
    done
    witness Approval 'Fault = "consume"' AtMostOneConsumption
    for predicate in NoSameFingerprintRetry NoChangedFingerprintRefusal NoChangedIntentRefusal NoLostReply NoDeliveredReply; do
        witness Approval 'Fault = "none"' "$predicate"
    done

    check Permit PermitGuarded 'Fault = "none"' 0 'Model checking completed. No error has been found.' \
        OpenRequiresMatchingPermit OpenRequiresCompatibleRecheck OpenUsesCandidateSnapshot SendRequiresOpenAndAuthority
    for reply in missing wrongRequest outsideCandidates; do
        check Permit "$reply" "Fault = \"$reply\"" 12 \
            'Error: Invariant OpenRequiresMatchingPermit is violated.' OpenRequiresMatchingPermit
    done
    witness Permit 'Fault = "snapshot"' OpenUsesCandidateSnapshot
    witness Permit 'Fault = "preOpen"' OpenRequiresCompatibleRecheck
    witness Permit 'Fault = "send"' SendRequiresOpenAndAuthority
    for predicate in NoMetadataSend NoReplacementRefusal NoRevokedSendRefusal NoMissingReply NoWrongRequestReply NoOutsideCandidateReply; do
        witness Permit 'Fault = "none"' "$predicate"
    done

    check ScopeAuthority ScopeAuthorityGuarded 'Fault = "none"' 0 'Model checking completed. No error has been found.' \
        NoCrossGroupGrant NoBlockedOrRevokedAllow NoEmptySubsetAllow GroupBlockRevokesGroupGrant
    witness ScopeAuthority 'Fault = "crossGroup"' NoCrossGroupGrant
    for fault in staleKey staleBlock staleExpiry dropAncestorBlock; do
        check ScopeAuthority "ScopeAuthority_$fault" "Fault = \"$fault\"" 12 \
            'Error: Invariant NoBlockedOrRevokedAllow is violated.' NoBlockedOrRevokedAllow
    done
    witness ScopeAuthority 'Fault = "emptyAsAll"' NoEmptySubsetAllow
    for fault in skipGroupRevoke dropRecentBlock; do
        check ScopeAuthority "ScopeAuthority_$fault" "Fault = \"$fault\"" 12 \
            'Error: Invariant GroupBlockRevokesGroupGrant is violated.' GroupBlockRevokesGroupGrant
    done
    for predicate in NoSiblingGrantShare NoMemberBlockPreservesSibling NoGroupBlockRefusal NoRapidBlockLiftRevokes NoAncestorBlockStopsChild NoChildIsolatedFromParentGrant NoCrossGroupRefusal NoEmptySubsetRefusal NoKeyReplacedRefusal; do
        witness ScopeAuthority 'Fault = "none"' "$predicate"
    done

    check McpApprovalBind McpApprovalBindGuarded 'Fault = "none"' 0 'Model checking completed. No error has been found.' \
        ExactToolAndArgsBind RpcIdIndependentBind SchemaPinDowngradesOnDrift StaleRestartPreservesReboundRetry TrimmedBlobShaBind
    for fault in ignoreArgs doubleConsume; do
        check McpApprovalBind "McpApprovalBind_$fault" "Fault = \"$fault\"" 12 \
            'Error: Invariant ExactToolAndArgsBind is violated.' ExactToolAndArgsBind
    done
    witness McpApprovalBind 'Fault = "includeRpcId"' RpcIdIndependentBind
    witness McpApprovalBind 'Fault = "ignoreSchemaDrift"' SchemaPinDowngradesOnDrift
    witness McpApprovalBind 'Fault = "ignoreTrimmedSha"' TrimmedBlobShaBind
    for predicate in NoRetryReboundConsume NoMutatedArgsRefusal NoSchemaDriftDowngrade NoStaleRestartPreserved NoTrimmedMutationRefusal; do
        witness McpApprovalBind 'Fault = "none"' "$predicate"
    done

    check McpOAuthRefresh McpOAuthRefreshGuarded 'Fault = "none"' 0 'Model checking completed. No error has been found.' \
        ZeroPlaintextWhenLocked StampAADIsolation SingleflightPersistBeforeAttach
    witness McpOAuthRefresh 'Fault = "noEpochCheck"' ZeroPlaintextWhenLocked
    witness McpOAuthRefresh 'Fault = "noStampAAD"' StampAADIsolation
    witness McpOAuthRefresh 'Fault = "noSingleflight"' SingleflightPersistBeforeAttach
    witness McpOAuthRefresh 'Fault = "useBeforeFsync"' SingleflightPersistBeforeAttach
    for predicate in NoSuccessfulAttach NoAbortAfterLock NoAbortAfterReplace NoUnlockRecovery; do
        witness McpOAuthRefresh 'Fault = "none"' "$predicate"
    done

    check ConfinementLease ConfinementLeaseGuarded 'Fault = "none"' 0 'Model checking completed. No error has been found.' \
        NoUnconfinedFallback ExclusiveBoundLease DataPortStrictlyScoped NoOrphanedTunnelAfterRevoke NoNestedWideningOrEscape SafePoolReuse
    witness ConfinementLease 'Fault = "fallbackUnconfined"' NoUnconfinedFallback
    witness ConfinementLease 'Fault = "publishBeforeBind"' ExclusiveBoundLease
    witness ConfinementLease 'Fault = "reuseBeforeClose"' SafePoolReuse
    witness ConfinementLease 'Fault = "allowControlOnLease"' DataPortStrictlyScoped
    witness ConfinementLease 'Fault = "acceptSiblingOnLease"' DataPortStrictlyScoped
    witness ConfinementLease 'Fault = "skipGenCheck"' DataPortStrictlyScoped
    witness ConfinementLease 'Fault = "keepTunnelOnRevoke"' NoOrphanedTunnelAfterRevoke
    witness ConfinementLease 'Fault = "allowNestedEscape"' NoNestedWideningOrEscape
    for predicate in WitnessLeaseConnectAndCleanReuse WitnessExhaustionRefusesSecondSession WitnessRecordRotationTearsDownLeaseTunnel WitnessNestedInheritedReuseOnly; do
        witness ConfinementLease 'Fault = "none"' "$predicate"
    done

    check CanaryResponse CanaryResponseGuarded 'Fault = "none"' 0 'Model checking completed. No error has been found.' \
        CanaryNeverAuthorizesUpstream DefaultNeverLocksVault CoalescedQueueNeverStarvesApprovals ScopedBlockIsolatesTargetOnly
    witness CanaryResponse 'Fault = "allowFallbackOnDecoy"' CanaryNeverAuthorizesUpstream
    witness CanaryResponse 'Fault = "lockOnDefaultAlert"' DefaultNeverLocksVault
    witness CanaryResponse 'Fault = "unboundedCanaryRelay"' CoalescedQueueNeverStarvesApprovals
    for fault in crossMachineBlock escalateUnattributedSession enforceOnPreparedOrRetired extendBlockOnRepeat enforceOnAnomaly; do
        check CanaryResponse "CanaryResponse_$fault" "Fault = \"$fault\"" 12 \
            'Error: Invariant ScopedBlockIsolatesTargetOnly is violated.' ScopedBlockIsolatesTargetOnly
    done
    for predicate in NoActiveBlockMachine NoActiveBlockSession NoLockVaultOptIn NoApprovalDelivered NoRetiredDecoy; do
        witness CanaryResponse 'Fault = "none"' "$predicate"
    done

    check SshHostboundSign SshHostboundSignGuarded 'Fault = "none"' 0 'Model checking completed. No error has been found.' \
        NoCrossHostOrUnboundSignature NoSignatureWithoutVerifiedPhoneProof NoForwardedHopWhenDenied \
        NoSignOrActiveLifelineAfterLockOrBlock NoSignatureAfterDeadline NoGrantAfterLockOrBlock \
        NoGrantResurrectionAfterTargetDelete
    witness SshHostboundSign 'Fault = "skipBind"' NoCrossHostOrUnboundSignature
    for fault in trustGate anyNonce anyTarget endlessGrant allowBrowserWhenPhoneRequired; do
        check SshHostboundSign "SshHostboundSign_$fault" "Fault = \"$fault\"" 12 \
            'Error: Invariant NoSignatureWithoutVerifiedPhoneProof is violated.' NoSignatureWithoutVerifiedPhoneProof
    done
    witness SshHostboundSign 'Fault = "ignoreForward"' NoForwardedHopWhenDenied
    for fault in skipRecheck skipEpoch keepOpen; do
        check SshHostboundSign "SshHostboundSign_$fault" "Fault = \"$fault\"" 12 \
            'Error: Invariant NoSignOrActiveLifelineAfterLockOrBlock is violated.' NoSignOrActiveLifelineAfterLockOrBlock
    done
    for fault in timerOnly grantTimerOnly grantAfterDeadline; do
        check SshHostboundSign "SshHostboundSign_$fault" "Fault = \"$fault\"" 12 \
            'Error: Invariant NoSignatureAfterDeadline is violated.' NoSignatureAfterDeadline
    done
    witness SshHostboundSign 'Fault = "grantAfterBlock"' NoGrantAfterLockOrBlock
    witness SshHostboundSign 'Fault = "resurrectGrant"' NoGrantResurrectionAfterTargetDelete
    for predicate in NoTapSigns NoGrantSigns NoForwardSigns NoOtherMachineSignsAcrossBlock NoSignAfterUnlock NoLifelineEnds NoBrowserSignsWhenAllowed NoSignAfterTargetReAdd; do
        witness SshHostboundSign 'Fault = "none"' "$predicate"
    done

    check NamedActionCommit NamedActionCommitGuarded 'Fault = "none"' 0 'Model checking completed. No error has been found.' \
        AtMostOneMutationPerApproval TenantAndBindingIsolation NoAuthorityAfterRevokeOrPolicyChange NoDBConnectionDuringHold TruthfulOutcomeUnderCrash
    for fault in nonAtomicConsume autoRetryOnDrop; do
        check NamedActionCommit "NamedActionCommit_$fault" "Fault = \"$fault\"" 12 \
            'Error: Invariant AtMostOneMutationPerApproval is violated.' AtMostOneMutationPerApproval
    done
    for fault in callerTenantOverride skipRevisionCheck skipObjectDriftCheck; do
        check NamedActionCommit "NamedActionCommit_$fault" "Fault = \"$fault\"" 12 \
            'Error: Invariant TenantAndBindingIsolation is violated.' TenantAndBindingIsolation
    done
    witness NamedActionCommit 'Fault = "skipDispatchRecheck"' NoAuthorityAfterRevokeOrPolicyChange
    witness NamedActionCommit 'Fault = "holdWithOpenConn"' NoDBConnectionDuringHold
    witness NamedActionCommit 'Fault = "claimRefusedOnAmbiguousDrop"' TruthfulOutcomeUnderCrash
    for predicate in WitnessHappyPathReadAndApprovedRetry WitnessConcurrentRevisionDriftConflict WitnessDisconnectDuringHoldPreservesApproval WitnessCrashPostSendReconcilesCommittedReceipt WitnessCrashPostSendInFlightReportsOutcomeUnknown; do
        witness NamedActionCommit 'Fault = "none"' "$predicate"
    done

    check TrackedTeardown TrackedTeardownGuarded 'Fault = "none"' 0 'Model checking completed. No error has been found.' \
        OnlyTheCreated OnlyAfterVerifiedCreate OnlyAtHome AtMostOneDelete OnlyUnderLiveGrant
    for fault in trackFailed trackAmbiguous ignoreId; do
        check TrackedTeardown "TrackedTeardown_$fault" "Fault = \"$fault\"" 12 \
            'Error: Invariant OnlyTheCreated is violated.' OnlyTheCreated
    done
    witness TrackedTeardown 'Fault = "deletePending"' OnlyAfterVerifiedCreate
    witness TrackedTeardown 'Fault = "ignorePlace"' OnlyAtHome
    for fault in noSpend retrack; do
        check TrackedTeardown "TrackedTeardown_$fault" "Fault = \"$fault\"" 12 \
            'Error: Invariant AtMostOneDelete is violated.' AtMostOneDelete
    done
    witness TrackedTeardown 'Fault = "ignoreEnd"' OnlyUnderLiveGrant
    for predicate in NoTeardown NoLostReportAsks NoFailedCreateAsks NoSecondDeleteAsks NoEndBeforeReport; do
        witness TrackedTeardown 'Fault = "none"' "$predicate"
    done

    check SuspendDeadline SuspendDeadlineGuarded 'Fault = "none"' 0 'Model checking completed. No error has been found.' \
        NoOverdueOpenOrWriteOnWake NoExtensionOnBackwardClockStep NoFreshHoldBudgetOnWake NoOverdueApprovalConsume NoExpiredHoldConsume NoLateHoldWake SleepDoesNotTriggerRestartExpiry
    check SuspendDeadline SuspendDeadline_monoOnlyVault 'Fault = "monoOnlyVault"' 12 \
        'Error: Invariant NoOverdueOpenOrWriteOnWake is violated.' NoOverdueOpenOrWriteOnWake
    check SuspendDeadline SuspendDeadline_wallOnlyVault 'Fault = "wallOnlyVault"' 12 \
        'Error: Invariant NoExtensionOnBackwardClockStep is violated.' NoExtensionOnBackwardClockStep
    check SuspendDeadline SuspendDeadline_freshHoldAfterSleep 'Fault = "freshHoldAfterSleep"' 12 \
        'Error: Invariant NoFreshHoldBudgetOnWake is violated.' NoFreshHoldBudgetOnWake
    check SuspendDeadline SuspendDeadline_skipConsumeDeadline 'Fault = "skipConsumeDeadline"' 12 \
        'Error: Invariant NoOverdueApprovalConsume is violated.' NoOverdueApprovalConsume
    check SuspendDeadline SuspendDeadline_skipHoldDeadlineOnConsume 'Fault = "skipHoldDeadlineOnConsume"' 12 \
        'Error: Invariant NoExpiredHoldConsume is violated.' NoExpiredHoldConsume
    check SuspendDeadline SuspendDeadline_signalBeforeClockCheck 'Fault = "signalBeforeClockCheck"' 12 \
        'Error: Invariant NoLateHoldWake is violated.' NoLateHoldWake
    check SuspendDeadline SuspendDeadline_sleepTriggersRestart 'Fault = "sleepTriggersRestart"' 12 \
        'Error: Invariant SleepDoesNotTriggerRestartExpiry is violated.' SleepDoesNotTriggerRestartExpiry
    check SuspendDeadline SuspendDeadline_expiredRecordTriggersRestart 'Fault = "expiredRecordTriggersRestart"' 12 \
        'Error: Invariant SleepDoesNotTriggerRestartExpiry is violated.' SleepDoesNotTriggerRestartExpiry
    for predicate in \
        WitnessNormalUnlockApproveConsume \
        WitnessSleepPastVaultExpiryLocksBeforeOpen \
        WitnessBackwardNtpStillExpiresOnCont \
        WitnessSleepWithinPendingTtlSurvivesRestartCheck \
        WitnessHoldTimeoutAcrossSleep \
        WitnessLateApproveTimeoutThenRetryConsume \
        WitnessRecordTtlExpiryAfterRollbackNotRestart \
        WitnessRealProxyRestartExpiresPending
    do
        witness SuspendDeadline 'Fault = "none"' "$predicate"
    done

    check ApprovalCoordination ApprovalCoordinationGuarded 'Fault = "none"' 0 'Model checking completed. No error has been found.' \
        ZeroStrandedApprovedWaiter NoSiblingHoldDeadlock NoWithdrawUnderReservation AtomicBatchCommit NoLostHumanApproval AtMostOneExecutionPerRequest WholeBundleTurnAtomicity
    witness ApprovalCoordination 'Fault = "fireAndForgetReply"' ZeroStrandedApprovedWaiter
    witness ApprovalCoordination 'Fault = "holdSiblingsOnAsk"' NoSiblingHoldDeadlock
    witness ApprovalCoordination 'Fault = "skipReservationCheck"' NoWithdrawUnderReservation
    witness ApprovalCoordination 'Fault = "partialBatch"' AtomicBatchCommit
    witness ApprovalCoordination 'Fault = "withdrawApproved"' NoLostHumanApproval
    witness ApprovalCoordination 'Fault = "settleApproved"' AtMostOneExecutionPerRequest
    witness ApprovalCoordination 'Fault = "partialBundleTurn"' WholeBundleTurnAtomicity
    for predicate in WitnessAskReplyApproveObserve WitnessSiblingHoldReleased WitnessBatchCommitted WitnessBundleTurnCycle WitnessReplacePending; do
        witness ApprovalCoordination 'Fault = "none"' "$predicate"
    done
)
