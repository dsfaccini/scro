package devices

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// FenceBackend abstracts external Fence witness storage (local host-custody file outside data/
// or external service).
type FenceBackend interface {
	Read() (*FenceRecord, error)
	CompareAndSwap(expectedFenceSeq, expectedWitnessHash string, next FenceRecord) error
	Dir() string
}

// CheckNotColocated verifies that fencePath does not reside inside or equal dataDir (§2.1 #4).
func CheckNotColocated(dataDir, fencePath string) error {
	if dataDir == "" || fencePath == "" {
		return ErrFenceColocated
	}
	absData, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	absFence, err := filepath.Abs(fencePath)
	if err != nil {
		return err
	}
	if realData, err := filepath.EvalSymlinks(absData); err == nil {
		absData = realData
	}
	if realFenceDir, err := filepath.EvalSymlinks(filepath.Dir(absFence)); err == nil {
		absFence = filepath.Join(realFenceDir, filepath.Base(absFence))
	}
	rel, err := filepath.Rel(absData, absFence)
	if err != nil {
		return err
	}
	if rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..") {
		return ErrFenceColocated
	}
	return nil
}

// FileFence implements FenceBackend on a host-custody file outside Vault's DataDir,
// using flock(LOCK_EX) on a sibling lock file and atomic rename + fsync.
type FileFence struct {
	path     string
	lockPath string
}

// OpenFileFence opens a FileFence after refusing colocation with dataDir.
func OpenFileFence(dataDir, fencePath string) (*FileFence, error) {
	if err := CheckNotColocated(dataDir, fencePath); err != nil {
		return nil, err
	}
	absPath, err := filepath.Abs(fencePath)
	if err != nil {
		return nil, err
	}
	return &FileFence{
		path:     absPath,
		lockPath: absPath + ".lock",
	}, nil
}

// Dir returns the external custody directory containing the Fence file and fenced-defenses journal.
func (f *FileFence) Dir() string {
	return filepath.Dir(f.path)
}

// Path returns the absolute path of the Fence JSON file.
func (f *FileFence) Path() string {
	return f.path
}

func (f *FileFence) withLock(fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(f.lockPath), 0o700); err != nil {
		return err
	}
	lf, err := os.OpenFile(f.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN) }()
	return fn()
}

// Read returns the current FenceRecord, or ErrFenceMissing if absent/corrupt.
func (f *FileFence) Read() (*FenceRecord, error) {
	var rec *FenceRecord
	err := f.withLock(func() error {
		r, err := f.readUnlocked()
		if err != nil {
			return err
		}
		rec = r
		return nil
	})
	return rec, err
}

func (f *FileFence) readUnlocked() (*FenceRecord, error) {
	raw, err := os.ReadFile(f.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrFenceMissing
		}
		return nil, fmt.Errorf("%w: %v", ErrFenceCorrupt, err)
	}
	var rec FenceRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("%w: corrupt fence json: %v", ErrFenceCorrupt, err)
	}
	rec.Normalize()
	return &rec, nil
}

// InitializeEmpty creates an initial uninitialized Fence record (fence_seq="0", vault_id=null)
// if no Fence file exists yet. Never overwrites an existing Fence.
func (f *FileFence) InitializeEmpty(writerInstanceID, updatedAt string) error {
	return f.withLock(func() error {
		if _, err := os.Stat(f.path); err == nil {
			return nil
		}
		rec := FenceRecord{
			ActivePasskeyIDs:         []string{},
			ActivePasskeyVerifiers:   []PasskeyVerifierEntry{},
			ActivePendingAttempts:    []FencePendingAttempt{},
			ActiveRecoveryPasskeyIDs: []string{},
			CommitLedgerHead: CommitLedgerHead{
				ContiguousAckedCommitSeq: "0",
				GCFloorCommitSeq:         "0",
				GCFloorDigestChain:       ZeroWitnessHash,
				NextCommitSeq:            "1",
				RetainedCommitsSHA256:    ZeroWitnessHash,
			},
			DevicesStoreSHA256:    ZeroWitnessHash,
			EnforcementGeneration: "0",
			EnforcementMode:       ModeUninitialized,
			FenceSeq:              "0",
			GlobalSignoutEpoch:    "0",
			JournalEpoch:          "1",
			LockedDefensesSHA256:  ZeroWitnessHash,
			MinProtocolVersion:    MinProtocolVersion,
			PrevWitnessHash:       ZeroWitnessHash,
			UpdatedAt:             updatedAt,
			V:                     1,
			VaultID:               nil,
			VaultStateSHA256:      ZeroWitnessHash,
			WitnessHash:           ZeroWitnessHash,
			WriterInstanceID:      writerInstanceID,
		}
		raw, err := json.MarshalIndent(rec, "", "  ")
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
		return WriteFileAtomic(f.path, raw, 0o600)
	})
}

// CompareAndSwap atomically advances the external Fence record iff current (fence_seq, witness_hash)
// match (expectedFenceSeq, expectedWitnessHash) (§2.1 #4).
func (f *FileFence) CompareAndSwap(expectedFenceSeq, expectedWitnessHash string, next FenceRecord) error {
	next.Normalize()
	return f.withLock(func() error {
		cur, err := f.readUnlocked()
		if err != nil {
			if errors.Is(err, ErrFenceMissing) && expectedFenceSeq == "0" && expectedWitnessHash == ZeroWitnessHash {
				// Allow initial CAS from seq 0 when file does not yet exist.
			} else {
				return err
			}
		} else {
			if cur.FenceSeq != expectedFenceSeq || cur.WitnessHash != expectedWitnessHash {
				return ErrFenceCASConflict
			}
		}
		raw, err := json.MarshalIndent(next, "", "  ")
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
		return WriteFileAtomic(f.path, raw, 0o600)
	})
}

// BuildActivePasskeyVerifiers computes the sorted Fence.active_passkey_verifiers list (§2.1 #4).
func BuildActivePasskeyVerifiers(inputs []PasskeyVerifierInput) ([]PasskeyVerifierEntry, error) {
	out := make([]PasskeyVerifierEntry, 0, len(inputs))
	for _, in := range inputs {
		digest, err := PasskeyVerifierDigest(in)
		if err != nil {
			return nil, err
		}
		out = append(out, PasskeyVerifierEntry{
			CredentialID:   in.CredentialID,
			VerifierSHA256: digest,
		})
	}
	slices.SortFunc(out, func(a, b PasskeyVerifierEntry) int {
		return cmp.Compare(a.CredentialID, b.CredentialID)
	})
	return out, nil
}

// LookupPasskeyVerifier finds credentialID in Fence.active_passkey_verifiers.
func LookupPasskeyVerifier(fence *FenceRecord, credentialID string) (PasskeyVerifierEntry, bool) {
	if fence == nil {
		return PasskeyVerifierEntry{}, false
	}
	for _, entry := range fence.ActivePasskeyVerifiers {
		if entry.CredentialID == credentialID {
			return entry, true
		}
	}
	return PasskeyVerifierEntry{}, false
}

// LookupFencePendingAttempt finds attemptID in Fence.active_pending_attempts.
func LookupFencePendingAttempt(fence *FenceRecord, attemptID string) (FencePendingAttempt, bool) {
	if fence == nil {
		return FencePendingAttempt{}, false
	}
	for _, a := range fence.ActivePendingAttempts {
		if a.AttemptID == attemptID {
			return a, true
		}
	}
	return FencePendingAttempt{}, false
}

// ValidateFenceVerifierSet checks §2.2 Step A's pre-reset consistency gate:
// active_passkey_ids and active_passkey_verifiers must have exact 1:1 membership,
// sorted ascending by credential_id, zero duplicates, valid Hex64 verifier_sha256,
// and active_recovery_passkey_ids must be a subset of active_passkey_ids.
func ValidateFenceVerifierSet(fence *FenceRecord) error {
	if fence == nil {
		return ErrFenceMissing
	}
	if len(fence.ActivePasskeyIDs) != len(fence.ActivePasskeyVerifiers) {
		return ErrFenceVerifierSetInconsistent
	}
	idSet := make(map[string]struct{}, len(fence.ActivePasskeyIDs))
	for i, id := range fence.ActivePasskeyIDs {
		if id == "" {
			return ErrFenceVerifierSetInconsistent
		}
		if i > 0 && fence.ActivePasskeyIDs[i-1] >= id {
			return ErrFenceVerifierSetInconsistent
		}
		v := fence.ActivePasskeyVerifiers[i]
		if v.CredentialID != id || ValidateHex64(v.VerifierSHA256) != nil {
			return ErrFenceVerifierSetInconsistent
		}
		idSet[id] = struct{}{}
	}
	for i, rid := range fence.ActiveRecoveryPasskeyIDs {
		if i > 0 && fence.ActiveRecoveryPasskeyIDs[i-1] >= rid {
			return ErrFenceVerifierSetInconsistent
		}
		if _, ok := idSet[rid]; !ok {
			return ErrFenceVerifierSetInconsistent
		}
	}
	return nil
}

// LocalPasskeyRecord is a passkey record read from restored local state.json for Step A.
type LocalPasskeyRecord struct {
	Verifier    PasskeyVerifierInput
	Unlocks     bool
	HasRecovery bool
}

// StepAVerifierTransition holds the exact post-Step-A Fence verifier & exclusion sets (§2.2 #4 Step A).
type StepAVerifierTransition struct {
	ExcludedPasskeys         []string
	ExcludedRecoveryRoles    []string
	ActivePasskeyIDs         []string
	ActivePasskeyVerifiers   []PasskeyVerifierEntry
	ActiveRecoveryPasskeyIDs []string
}

// PlanStepAVerifierTransition derives post-Step-A active_passkey_ids, active_passkey_verifiers,
// and active_recovery_passkey_ids strictly from the verified pre-reset external Fence (§2.2 #4 Step A):
//   - Fails closed (ErrFenceVerifierSetInconsistent) if pre-reset Fence sets are inconsistent.
//   - Restored state.json supplies ZERO new verifier authority; local passkeys absent from
//     pre-reset Fence are mandatorily excluded.
//   - Copies surviving verifier_sha256 digests LITERALLY BYTE-IDENTICAL from pre-reset Fence.
//   - Counts a surviving local record toward last_unlocks_passkey ONLY after its canonical
//     verifier digest matches the filtered Fence entry (preventing a tampered local kind or key
//     from falsely satisfying last_unlocks_passkey).
func PlanStepAVerifierTransition(
	preResetFence *FenceRecord,
	restoredLocal []LocalPasskeyRecord,
	operatorRevokePasskeys []string,
	operatorRevokeRecovery []string,
) (StepAVerifierTransition, error) {
	if err := ValidateFenceVerifierSet(preResetFence); err != nil {
		return StepAVerifierTransition{}, err
	}
	preIDs := make(map[string]string, len(preResetFence.ActivePasskeyVerifiers))
	for _, entry := range preResetFence.ActivePasskeyVerifiers {
		preIDs[entry.CredentialID] = entry.VerifierSHA256
	}
	preRec := make(map[string]struct{}, len(preResetFence.ActiveRecoveryPasskeyIDs))
	for _, rid := range preResetFence.ActiveRecoveryPasskeyIDs {
		preRec[rid] = struct{}{}
	}

	exclPK := make(map[string]struct{})
	exclRec := make(map[string]struct{})
	for _, id := range operatorRevokePasskeys {
		exclPK[id] = struct{}{}
		exclRec[id] = struct{}{}
	}
	for _, id := range operatorRevokeRecovery {
		exclRec[id] = struct{}{}
	}
	for _, lp := range restoredLocal {
		cid := lp.Verifier.CredentialID
		if _, ok := preIDs[cid]; !ok {
			exclPK[cid] = struct{}{}
			exclRec[cid] = struct{}{}
		} else if lp.HasRecovery {
			if _, ok := preRec[cid]; !ok {
				exclRec[cid] = struct{}{}
			}
		}
	}

	survivingIDs := make([]string, 0, len(preResetFence.ActivePasskeyIDs))
	survivingVerifiers := make([]PasskeyVerifierEntry, 0, len(preResetFence.ActivePasskeyVerifiers))
	survivingMap := make(map[string]string, len(preResetFence.ActivePasskeyVerifiers))
	for _, entry := range preResetFence.ActivePasskeyVerifiers {
		if _, excluded := exclPK[entry.CredentialID]; excluded {
			continue
		}
		// Copy verifier_sha256 byte-identically from pre-reset verified Fence.
		survivingIDs = append(survivingIDs, entry.CredentialID)
		survivingVerifiers = append(survivingVerifiers, PasskeyVerifierEntry{
			CredentialID:   entry.CredentialID,
			VerifierSHA256: entry.VerifierSHA256,
		})
		survivingMap[entry.CredentialID] = entry.VerifierSHA256
	}

	survivingRec := make([]string, 0, len(preResetFence.ActiveRecoveryPasskeyIDs))
	for _, rid := range preResetFence.ActiveRecoveryPasskeyIDs {
		if _, excluded := exclRec[rid]; excluded {
			continue
		}
		if _, excluded := exclPK[rid]; excluded {
			continue
		}
		survivingRec = append(survivingRec, rid)
	}

	// Count a surviving local record as an unlocking passkey ONLY after its canonical
	// verifier digest matches the filtered Fence entry (Security v12 review requirement).
	verifiedUnlockers := 0
	for _, lp := range restoredLocal {
		wantDigest, surviving := survivingMap[lp.Verifier.CredentialID]
		if !surviving || !lp.Unlocks {
			continue
		}
		gotDigest, err := PasskeyVerifierDigest(lp.Verifier)
		if err != nil {
			continue
		}
		if gotDigest == wantDigest {
			verifiedUnlockers++
		}
	}
	if len(survivingIDs) == 0 || verifiedUnlockers == 0 {
		return StepAVerifierTransition{}, ErrLastUnlocksPasskey
	}

	excludedPKList := make([]string, 0, len(exclPK))
	for id := range exclPK {
		excludedPKList = append(excludedPKList, id)
	}
	slices.Sort(excludedPKList)
	excludedRecList := make([]string, 0, len(exclRec))
	for id := range exclRec {
		excludedRecList = append(excludedRecList, id)
	}
	slices.Sort(excludedRecList)

	return StepAVerifierTransition{
		ExcludedPasskeys:         excludedPKList,
		ExcludedRecoveryRoles:    excludedRecList,
		ActivePasskeyIDs:         survivingIDs,
		ActivePasskeyVerifiers:   survivingVerifiers,
		ActiveRecoveryPasskeyIDs: survivingRec,
	}, nil
}

// StartupAction enumerates the deterministic outcome of the 5-case startup divergence matrix (§2.2 #2).
type StartupAction string

const (
	StartupOK                StartupAction = "ok"
	StartupUninitialized     StartupAction = "uninitialized"
	StartupCompleteCAS       StartupAction = "complete_cas"
	StartupDeleteStaleIntent StartupAction = "delete_stale_intent"
	StartupFenced            StartupAction = "fenced"
	StartupSetupInterrupted  StartupAction = "setup_interrupted"
)

// StartupDivergenceInput captures the local and Fence facts needed by EvaluateStartupDivergence.
type StartupDivergenceInput struct {
	FenceAvailable         bool
	FencePhysicallyMissing bool
	Fence                  *FenceRecord
	HasState               bool
	HasDevices             bool
	HasSetupIntent         bool
	HasMutationIntent      bool
	Intent                 *IntentFile
	LocalFenceSeq          uint64
	LocalVaultStateHash    string
	LocalLockedDefHash     string
	LocalDevicesHash       string
	LocalWitnessHash       string
	LocalMode              string
	AuditHasSetupEntry     bool
}

// StartupDivergenceResult holds the deterministic action and reason code.
type StartupDivergenceResult struct {
	Action StartupAction
	Reason string
}

// EvaluateStartupDivergence implements the exact 5-case startup & read divergence matrix (§2.2 #2, §3.2).
func EvaluateStartupDivergence(in StartupDivergenceInput) StartupDivergenceResult {
	// Case 1: Fence missing / unreachable / corrupt
	if !in.FenceAvailable || in.Fence == nil {
		if !in.FencePhysicallyMissing {
			return StartupDivergenceResult{Action: StartupFenced, Reason: "fence_corrupt"}
		}
		if !in.HasState && !in.HasDevices && !in.HasSetupIntent && !in.HasMutationIntent {
			return StartupDivergenceResult{Action: StartupUninitialized, Reason: "fresh_uninitialized"}
		}
		if in.HasState && in.HasDevices && in.HasMutationIntent && in.Intent != nil && in.Intent.OpKind == "staged.bootstrap" && in.LocalFenceSeq == 1 {
			if intentMatchesLocal(in.Intent, ZeroWitnessHash, in) {
				return StartupDivergenceResult{Action: StartupCompleteCAS, Reason: "staged_bootstrap_complete_cas"}
			}
		}
		return StartupDivergenceResult{Action: StartupFenced, Reason: "fence_missing"}
	}

	fenceSeq, err := ValidateD0(in.Fence.FenceSeq)
	if err != nil {
		return StartupDivergenceResult{Action: StartupFenced, Reason: "fence_corrupt"}
	}

	// Case 5 / Setup & staged bootstrap paths when Fence.vault_id == nil
	if in.Fence.VaultID == nil {
		if !in.HasState && !in.HasDevices {
			if in.HasSetupIntent && in.AuditHasSetupEntry {
				return StartupDivergenceResult{Action: StartupSetupInterrupted, Reason: "setup_audit_without_stores"}
			}
			if in.HasSetupIntent {
				return StartupDivergenceResult{Action: StartupDeleteStaleIntent, Reason: "setup_orphan_intent"}
			}
			return StartupDivergenceResult{Action: StartupUninitialized, Reason: "uninitialized"}
		}
		if in.HasState && in.HasDevices && in.HasSetupIntent && in.Intent != nil && in.LocalFenceSeq == 1 {
			if intentMatchesLocal(in.Intent, in.Fence.WitnessHash, in) {
				return StartupDivergenceResult{Action: StartupCompleteCAS, Reason: "setup_complete_cas"}
			}
			return StartupDivergenceResult{Action: StartupSetupInterrupted, Reason: "setup_intent_hash_mismatch"}
		}
		if in.HasState && in.HasDevices && in.HasMutationIntent && in.Intent != nil && in.Intent.OpKind == "staged.bootstrap" && in.LocalFenceSeq == 1 {
			if intentMatchesLocal(in.Intent, in.Fence.WitnessHash, in) {
				return StartupDivergenceResult{Action: StartupCompleteCAS, Reason: "staged_bootstrap_complete_cas"}
			}
			return StartupDivergenceResult{Action: StartupFenced, Reason: "staged_bootstrap_intent_mismatch"}
		}
		return StartupDivergenceResult{Action: StartupSetupInterrupted, Reason: "setup_partial_state"}
	}

	// Fence has a vault_id: both stores must exist.
	if !in.HasState || !in.HasDevices {
		return StartupDivergenceResult{Action: StartupFenced, Reason: "partial_state"}
	}

	// Case 2: Fence ahead of local (snapshot restore / rollback)
	if fenceSeq > in.LocalFenceSeq {
		return StartupDivergenceResult{Action: StartupFenced, Reason: "fence_ahead_rollback"}
	}

	// Case 4: Equal counter
	if fenceSeq == in.LocalFenceSeq {
		if in.LocalWitnessHash != in.Fence.WitnessHash ||
			in.LocalVaultStateHash != in.Fence.VaultStateSHA256 ||
			in.LocalLockedDefHash != in.Fence.LockedDefensesSHA256 ||
			in.LocalDevicesHash != in.Fence.DevicesStoreSHA256 {
			return StartupDivergenceResult{Action: StartupFenced, Reason: "equal_counter_divergent"}
		}
		if in.HasSetupIntent || in.HasMutationIntent {
			return StartupDivergenceResult{Action: StartupDeleteStaleIntent, Reason: "post_cas_cleanup"}
		}
		return StartupDivergenceResult{Action: StartupOK, Reason: "matched"}
	}

	// Case 3: Local ahead of Fence
	if in.LocalFenceSeq == fenceSeq+1 && (in.HasMutationIntent || in.HasSetupIntent) && in.Intent != nil {
		if intentMatchesLocal(in.Intent, in.Fence.WitnessHash, in) {
			return StartupDivergenceResult{Action: StartupCompleteCAS, Reason: "complete_pending_intent_cas"}
		}
	}
	return StartupDivergenceResult{Action: StartupFenced, Reason: "fence_behind_unverified"}
}

func intentMatchesLocal(intent *IntentFile, fenceWitnessHash string, in StartupDivergenceInput) bool {
	return intent.PrevWitnessHash == fenceWitnessHash &&
		intent.ExpectedVaultStateSHA256 == in.LocalVaultStateHash &&
		intent.ExpectedLockedDefensesSHA256 == in.LocalLockedDefHash &&
		intent.ExpectedDevicesStoreSHA256 == in.LocalDevicesHash &&
		intent.TargetWitnessHash == in.LocalWitnessHash
}
