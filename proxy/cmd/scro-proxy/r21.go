package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }
func (s *stringListFlag) Set(v string) error {
	if v != "" {
		*s = append(*s, v)
	}
	return nil
}

func runCheckFence(args []string) int {
	fsFlags := flag.NewFlagSet("check-fence", flag.ContinueOnError)
	defDir, _ := dataDir()
	dir := fsFlags.String("data-dir", defDir, "proxy data directory")
	fencePath := fsFlags.String("fence", os.Getenv("SCRO_PROXY_FENCE_PATH"), "external fence file path")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	if *fencePath == "" {
		fmt.Fprintln(os.Stderr, "scro-proxy check-fence: --fence or SCRO_PROXY_FENCE_PATH is required")
		return 1
	}
	ff, err := devices.OpenFileFence(*dir, *fencePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scro-proxy check-fence:", err)
		return 1
	}
	st, err := store.Open(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scro-proxy check-fence: open store:", err)
		return 1
	}
	snap := st.Snapshot()
	metaKey, err := devices.LoadOrCreateDeviceMetaKey(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scro-proxy check-fence: device meta key:", err)
		return 1
	}
	df, dfErr := devices.ReadDevicesFile(*dir, metaKey)
	dfExists := dfErr == nil
	if dfErr != nil && !errors.Is(dfErr, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, "scro-proxy check-fence: devices.json:", dfErr)
		return 1
	}
	fenceRec, fenceErr := ff.Read()
	fenceExists := fenceErr == nil && fenceRec != nil
	if fenceErr != nil && !errors.Is(fenceErr, devices.ErrFenceMissing) {
		fmt.Fprintln(os.Stderr, "scro-proxy check-fence: read fence:", fenceErr)
		return 1
	}
	var stH, ldH, devH, localW, localMode string
	var localSeq uint64
	if dfExists {
		_, stH, _ = devices.VaultStateProjectionSHA256(snap.VaultStateProjection())
		_, ldH, _ = devices.LockedDefensesProjectionSHA256(snap.LockedDefensesProjection())
		_, devH, _ = devices.DevicesStoreProjectionSHA256(&df.Projection)
		_, localW, _ = devices.ComputeWitness(df.Projection.VaultID, df.Projection.EnforcementGeneration, df.Projection.FenceSeq, df.PrevWitnessHash, stH, ldH, devH)
		localSeq, _ = devices.ValidateD0(df.Projection.FenceSeq)
		localMode = df.Projection.EnforcementMode
	}
	setupIntent, setupErr := devices.ReadIntentFile(*dir, devices.SetupIntentFile)
	mutIntent, mutErr := devices.ReadIntentFile(*dir, devices.MutationIntent)
	intent := mutIntent
	if intent == nil {
		intent = setupIntent
	}
	verdict := devices.EvaluateStartupDivergence(devices.StartupDivergenceInput{
		FenceAvailable:         fenceExists,
		FencePhysicallyMissing: errors.Is(fenceErr, devices.ErrFenceMissing),
		Fence:                  fenceRec,
		HasState:               snap.VaultCheck != nil,
		HasDevices:             dfExists,
		HasSetupIntent:         setupErr == nil,
		HasMutationIntent:      mutErr == nil,
		Intent:                 intent,
		LocalFenceSeq:          localSeq,
		LocalVaultStateHash:    stH,
		LocalLockedDefHash:     ldH,
		LocalDevicesHash:       devH,
		LocalWitnessHash:       localW,
		LocalMode:              localMode,
	})
	out := map[string]any{
		"verdict":        verdict.Action,
		"reason":         verdict.Reason,
		"fence_exists":   fenceExists,
		"devices_exists": dfExists,
		"local_witness":  localW,
	}
	if fenceExists {
		out["fence_mode"] = fenceRec.EnforcementMode
		out["fence_seq"] = fenceRec.FenceSeq
		out["fence_generation"] = fenceRec.EnforcementGeneration
		out["fence_witness"] = fenceRec.WitnessHash
	}
	enc, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(enc))
	if verdict.Action != devices.StartupOK && verdict.Action != devices.StartupUninitialized && verdict.Action != devices.StartupCompleteCAS {
		return 1
	}
	return 0
}

func runRecoverSetup(args []string) int {
	fsFlags := flag.NewFlagSet("recover-setup", flag.ContinueOnError)
	defDir, _ := dataDir()
	dir := fsFlags.String("data-dir", defDir, "proxy data directory")
	fencePath := fsFlags.String("fence", os.Getenv("SCRO_PROXY_FENCE_PATH"), "external fence file path")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	if *fencePath == "" {
		fmt.Fprintln(os.Stderr, "scro-proxy recover-setup: --fence or SCRO_PROXY_FENCE_PATH is required")
		return 1
	}
	ff, err := devices.OpenFileFence(*dir, *fencePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scro-proxy recover-setup:", err)
		return 1
	}
	if f, ferr := ff.Read(); ferr == nil && f != nil && f.VaultID != nil && *f.VaultID != "" {
		fmt.Fprintln(os.Stderr, "scro-proxy recover-setup: refusing because external fence already records an initialized vault")
		return 1
	} else if ferr != nil && !errors.Is(ferr, devices.ErrFenceMissing) {
		fmt.Fprintln(os.Stderr, "scro-proxy recover-setup: read fence:", ferr)
		return 1
	}
	st, err := store.Open(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scro-proxy recover-setup: open store:", err)
		return 1
	}
	if st.Snapshot().VaultCheck != nil {
		fmt.Fprintln(os.Stderr, "scro-proxy recover-setup: state.json already has a committed vault_check; refusing")
		return 1
	}
	auditLog, err := audit.Open(filepath.Join(*dir, "audit.jsonl"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "scro-proxy recover-setup: open audit:", err)
		return 1
	}
	defer auditLog.Close()

	// Append compensating vault.setup.aborted record without removing any entry (§3.2)!
	ev, err := audit.SystemEvent(time.Now().UTC(), audit.KindVaultSetupAborted, map[string]any{
		"reason": "operator_recover_setup",
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "scro-proxy recover-setup: build audit event:", err)
		return 1
	}
	if err := auditLog.Append(ev); err != nil {
		fmt.Fprintln(os.Stderr, "scro-proxy recover-setup: append audit:", err)
		return 1
	}
	// Remove orphan devices.json and setup-intent.json, preserving HostedClaims in state.json!
	_ = os.Remove(filepath.Join(*dir, devices.DevicesStoreFile))
	_ = devices.RemoveIntentFile(*dir, devices.SetupIntentFile)
	fmt.Println("setup recovery complete: appended vault.setup.aborted and cleared orphan setup files")
	return 0
}

func runFenceReset(args []string) int {
	fsFlags := flag.NewFlagSet("fence-reset", flag.ContinueOnError)
	defDir, _ := dataDir()
	dir := fsFlags.String("data-dir", defDir, "proxy data directory")
	fencePath := fsFlags.String("fence", os.Getenv("SCRO_PROXY_FENCE_PATH"), "external fence file path")
	vaultOrigin := fsFlags.String("vault-origin", os.Getenv("SCRO_PROXY_VAULT_ORIGIN"), "vault origin (for verifier digest check)")
	vaultRPID := fsFlags.String("vault-rp-id", "", "vault WebAuthn RP ID (defaults to vault-origin host)")
	confirm := fsFlags.Bool("confirm-fence-diff", false, "confirm exact fence diff and execute Step A reset_pending CAS")
	var revokePasskeys, revokeRecoveryRoles stringListFlag
	fsFlags.Var(&revokePasskeys, "revoke-passkey", "additional passkey credential_id (B64u) to revoke")
	fsFlags.Var(&revokeRecoveryRoles, "revoke-recovery-role", "additional passkey credential_id (B64u) whose recovery role to revoke")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	if *fencePath == "" {
		fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: --fence or SCRO_PROXY_FENCE_PATH is required")
		return 1
	}
	if strings.TrimSpace(*vaultOrigin) == "" {
		fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: --vault-origin or SCRO_PROXY_VAULT_ORIGIN is required")
		return 1
	}
	if strings.TrimSpace(*vaultRPID) == "" {
		u, err := url.Parse(*vaultOrigin)
		if err != nil || u.Hostname() == "" {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: invalid --vault-origin (cannot derive RP ID)")
			return 1
		}
		*vaultRPID = u.Hostname()
	}
	ff, err := devices.OpenFileFence(*dir, *fencePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scro-proxy fence-reset:", err)
		return 1
	}
	journal, err := devices.NewFencedJournal(*dir, filepath.Dir(*fencePath))
	if err != nil {
		fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: init fenced journal:", err)
		return 1
	}

	exitCode := 0
	if lerr := journal.WithLock(func() error {
		// External Fence is UNCONDITIONALLY required (§2.2 #4)
		preFence, err := ff.Read()
		if err != nil || preFence == nil {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: fence_required_for_reset:", err)
			exitCode = 1
			return nil
		}
		if err := devices.ValidateFenceVerifierSet(preFence); err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: fence_verifier_set_inconsistent:", err)
			exitCode = 1
			return nil
		}

		if preFence.VaultID == nil || *preFence.VaultID == "" {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: external fence has no vault_id")
			exitCode = 1
			return nil
		}
		preVaultID := *preFence.VaultID

		// Verify external fenced-defenses journal prefix (refusing rollback/truncation)
		prefixRes, err := journal.VerifyAndRecoverPrefixLocked(preVaultID)
		if err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: fenced_journal_incomplete:", err)
			exitCode = 1
			return nil
		}

		st, err := store.Open(*dir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: open store:", err)
			exitCode = 1
			return nil
		}
		snap := st.Snapshot()
		if len(snap.VaultCheck) == 0 {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: state.json is uninitialized")
			exitCode = 1
			return nil
		}
		vidSum := sha256.Sum256(snap.VaultCheck)
		vaultID := hex.EncodeToString(vidSum[:])
		if vaultID != preVaultID {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: vault_id mismatch between state.json and external fence")
			exitCode = 1
			return nil
		}

		metaKey, err := devices.LoadOrCreateDeviceMetaKey(*dir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: device meta key:", err)
			exitCode = 1
			return nil
		}
		df, err := devices.ReadDevicesFile(*dir, metaKey)
		if err != nil || df == nil {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: proxy_commit_history_incomplete: missing or invalid devices.json")
			exitCode = 1
			return nil
		}

		// Exact Fence.commit_ledger_head.retained_commits_sha256 completeness gate (§2.2 #4 Step A — NO fallback!)
		_, localRetainedH, err := devices.RetainedCommitsProjectionSHA256(&df.Projection)
		if err != nil || preFence.CommitLedgerHead.RetainedCommitsSHA256 == "" || localRetainedH != preFence.CommitLedgerHead.RetainedCommitsSHA256 {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: proxy_commit_history_incomplete: restored devices.json retained commits do not match external fence")
			exitCode = 1
			return nil
		}

		// Build local passkey descriptors and run strict Step A verifier transition (byte-identical surviving digests + last_unlocks_passkey verifier-equality check!)
		localRecs := make([]devices.LocalPasskeyRecord, 0, len(snap.Passkeys))
		for _, p := range snap.Passkeys {
			if snap.RemovedWhileLocked(p.CredentialID) {
				continue
			}
			localRecs = append(localRecs, devices.LocalPasskeyRecord{
				Verifier: devices.PasskeyVerifierInput{
					Alg:               p.Alg,
					BackupEligible:    p.BackupEligible,
					CredentialID:      devices.EncodeB64u(p.CredentialID),
					Kind:              p.Kind(),
					Origin:            *vaultOrigin,
					PublicKeySPKIB64u: devices.EncodeB64u(p.PublicKey),
					RPID:              *vaultRPID,
				},
				Unlocks:     p.Unlocks(),
				HasRecovery: p.Recovery != nil,
			})
		}
		plan, err := devices.PlanStepAVerifierTransition(preFence, localRecs, revokePasskeys, revokeRecoveryRoles)
		if err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset:", err)
			exitCode = 1
			return nil
		}

		diffSummary := map[string]any{
			"vault_id":                    vaultID,
			"pre_fence_seq":               preFence.FenceSeq,
			"pre_generation":              preFence.EnforcementGeneration,
			"journal_epoch":               prefixRes.Head.Epoch,
			"journal_records":             len(prefixRes.Records),
			"signed_while_locked_records": len(snap.SignedWhileLocked),
			"surviving_passkey_ids":       plan.ActivePasskeyIDs,
			"surviving_recovery_ids":      plan.ActiveRecoveryPasskeyIDs,
			"excluded_passkeys":           plan.ExcludedPasskeys,
			"excluded_recovery_roles":     plan.ExcludedRecoveryRoles,
		}
		diffJSON, _ := json.MarshalIndent(diffSummary, "", "  ")
		fmt.Println(string(diffJSON))
		if !*confirm {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: pass --confirm-fence-diff to commit Step A reset_pending")
			exitCode = 2
			return nil
		}

		now := time.Now().UTC().Truncate(time.Second)
		nextProj := df.Projection
		nextProj.Normalize()

		prevGenVal, err := devices.ValidateD0(preFence.EnforcementGeneration)
		if err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: invalid pre_generation:", err)
			exitCode = 1
			return nil
		}
		newGenStr := devices.FormatD(prevGenVal + 1)
		localGSE, _ := devices.ValidateD0(nextProj.GlobalSignoutEpoch)
		fenceGSE, _ := devices.ValidateD0(preFence.GlobalSignoutEpoch)
		maxGSE := localGSE
		if fenceGSE > maxGSE {
			maxGSE = fenceGSE
		}
		nextProj.GlobalSignoutEpoch = devices.FormatD(maxGSE + 1)
		nextProj.EnforcementGeneration = newGenStr
		nextProj.EnforcementMode = devices.ModeResetPending

		fenceSeqVal, _ := devices.ValidateD0(preFence.FenceSeq)
		newFenceSeqStr := devices.FormatD(fenceSeqVal + 1)
		nextProj.FenceSeq = newFenceSeqStr

		// Retire unacked prior-generation Class 2 entries WITHOUT fabricating acked=true/publication_refused!
		for i := range nextProj.AuthorizedCommits {
			c := &nextProj.AuthorizedCommits[i]
			if !c.Acked && c.CommitClass == devices.CommitClassLivePublication && c.Status == devices.CommitStatusAuthorized {
				c.AuthorityRetired = true
			}
		}

		nextCommitVal, err := devices.ValidateDPlus(nextProj.CommitWatermarks.NextCommitSeq)
		if err != nil {
			nextCommitVal = 1
		}
		boundarySeqStr := devices.FormatD(nextCommitVal)
		nextProj.CommitWatermarks.NextCommitSeq = devices.FormatD(nextCommitVal + 1)
		maxPriorStr := "0"
		if nextCommitVal > 1 {
			maxPriorStr = devices.FormatD(nextCommitVal - 1)
		}
		boundaryID := "boundary-gen-" + newGenStr
		gb := devices.GenerationBoundary{
			BoundaryCommitID:        boundaryID,
			BoundaryCommitSeq:       boundarySeqStr,
			CommittedFenceSeq:       newFenceSeqStr,
			DecidedAt:               devices.FormatUtcSeconds(now),
			MaxPriorGenCommitSeq:    maxPriorStr,
			NewGeneration:           newGenStr,
			PrevGeneration:          preFence.EnforcementGeneration,
			PriorGCFloorCommitSeq:   nextProj.CommitWatermarks.GCFloorCommitSeq,
			PriorGCFloorDigestChain: nextProj.CommitWatermarks.GCFloorDigestChain,
		}
		nextProj.GenerationBoundaries = append(nextProj.GenerationBoundaries, gb)
		nextProj.AuthorizedCommits = append(nextProj.AuthorizedCommits, devices.AuthorizedCommit{
			Acked:                 false,
			CommitClass:           devices.CommitClassGenerationBoundary,
			CommitID:              boundaryID,
			CommitSeq:             boundarySeqStr,
			CommittedFenceSeq:     newFenceSeqStr,
			DecidedAt:             devices.FormatUtcSeconds(now),
			EnforcementGeneration: newGenStr,
			ExpiresAt:             devices.FormatUtcSeconds(now.Add(devices.CommitGCRetention)),
			OpKind:                "generation_reset_boundary",
			PayloadSHA256:         devices.StrPtr(nextProj.CommitWatermarks.GCFloorDigestChain),
			Status:                devices.CommitStatusGenerationResetBoundary,
		})

		nextProj.KnownDevices = []devices.KnownDevice{}
		nextProj.SessionBindings = []devices.SessionBinding{}
		nextProj.PendingAttempts = []devices.PendingAttempt{}

		resetCode := devices.RandomB32()
		nextProj.ResetCeremony = &devices.ResetCeremony{
			ExcludedPasskeys:      plan.ExcludedPasskeys,
			ExcludedRecoveryRoles: plan.ExcludedRecoveryRoles,
			ExpiresAt:             devices.FormatUtcSeconds(now.Add(devices.ResetCodeTTL)),
			Generation:            newGenStr,
			ResetCodeHash:         devices.ResetAuthDigest(resetCode),
		}
		nextProj.Normalize()

		_, stH, err := devices.VaultStateProjectionSHA256(snap.VaultStateProjection())
		if err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: state projection:", err)
			exitCode = 1
			return nil
		}
		_, ldH, err := devices.LockedDefensesProjectionSHA256(snap.LockedDefensesProjection())
		if err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: locked defenses projection:", err)
			exitCode = 1
			return nil
		}
		_, devH, err := devices.DevicesStoreProjectionSHA256(&nextProj)
		if err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: devices projection:", err)
			exitCode = 1
			return nil
		}
		_, targetW, err := devices.ComputeWitness(vaultID, newGenStr, newFenceSeqStr, preFence.WitnessHash, stH, ldH, devH)
		if err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: witness:", err)
			exitCode = 1
			return nil
		}
		_, newRetainedH, err := devices.RetainedCommitsProjectionSHA256(&nextProj)
		if err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: retained commits:", err)
			exitCode = 1
			return nil
		}

		intent := &devices.IntentFile{
			CreatedAt:                       devices.FormatUtcSeconds(now),
			ExpectedDevicesStoreSHA256:      devH,
			ExpectedLockedDefensesSHA256:    ldH,
			ExpectedVaultStateSHA256:        stH,
			OpKind:                          "fence.reset.step_a",
			PlannedActivePasskeyIDs:         append([]string(nil), plan.ActivePasskeyIDs...),
			PlannedActivePasskeyVerifiers:   append([]devices.PasskeyVerifierEntry(nil), plan.ActivePasskeyVerifiers...),
			PlannedActivePendingAttempts:    append([]devices.FencePendingAttempt(nil), preFence.ActivePendingAttempts...),
			PlannedActiveRecoveryPasskeyIDs: append([]string(nil), plan.ActiveRecoveryPasskeyIDs...),
			PrevWitnessHash:                 preFence.WitnessHash,
			TargetFenceSeq:                  newFenceSeqStr,
			TargetWitnessHash:               targetW,
			VaultID:                         vaultID,
		}
		if err := devices.WriteIntentFile(*dir, devices.MutationIntent, intent); err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: write mutation intent:", err)
			exitCode = 1
			return nil
		}

		nextFile := &devices.DevicesFile{
			Projection:      nextProj,
			PrevWitnessHash: preFence.WitnessHash,
			WitnessHash:     targetW,
		}
		if err := devices.WriteDevicesFile(*dir, metaKey, nextFile); err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: write devices.json:", err)
			exitCode = 1
			return nil
		}

		nextFence := devices.FenceRecord{
			V:                        1,
			MinProtocolVersion:       devices.MinProtocolVersion,
			VaultID:                  devices.StrPtr(vaultID),
			EnforcementMode:          devices.ModeResetPending,
			EnforcementGeneration:    newGenStr,
			GlobalSignoutEpoch:       nextProj.GlobalSignoutEpoch,
			FenceSeq:                 newFenceSeqStr,
			JournalEpoch:             preFence.JournalEpoch,
			PrevWitnessHash:          preFence.WitnessHash,
			VaultStateSHA256:         stH,
			LockedDefensesSHA256:     ldH,
			DevicesStoreSHA256:       devH,
			WitnessHash:              targetW,
			ActivePasskeyIDs:         plan.ActivePasskeyIDs,
			ActivePasskeyVerifiers:   plan.ActivePasskeyVerifiers,
			ActiveRecoveryPasskeyIDs: plan.ActiveRecoveryPasskeyIDs,
			ActivePendingAttempts:    slices.Clone(preFence.ActivePendingAttempts),
			CommitLedgerHead: devices.CommitLedgerHead{
				NextCommitSeq:            nextProj.CommitWatermarks.NextCommitSeq,
				ContiguousAckedCommitSeq: nextProj.CommitWatermarks.ContiguousAckedCommitSeq,
				GCFloorCommitSeq:         nextProj.CommitWatermarks.GCFloorCommitSeq,
				GCFloorDigestChain:       nextProj.CommitWatermarks.GCFloorDigestChain,
				RetainedCommitsSHA256:    newRetainedH,
			},
			UpdatedAt:        devices.FormatUtcSeconds(now),
			WriterInstanceID: "scro-proxy-fence-reset",
		}
		if err := ff.CompareAndSwap(preFence.FenceSeq, preFence.WitnessHash, nextFence); err != nil {
			fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: external fence CAS failed:", err)
			exitCode = 1
			return nil
		}
		_ = devices.RemoveIntentFile(*dir, devices.MutationIntent)
		fmt.Printf("RESET_CODE=%s\n", resetCode)
		fmt.Printf("RESET_EXPIRES_AT=%s\n", nextProj.ResetCeremony.ExpiresAt)
		fmt.Printf("ENFORCEMENT_GENERATION=%s\n", newGenStr)
		return nil
	}); lerr != nil {
		fmt.Fprintln(os.Stderr, "scro-proxy fence-reset: lock failed:", lerr)
		return 1
	}
	return exitCode
}
