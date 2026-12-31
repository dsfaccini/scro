package admin

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// R21 action kinds (§3–§5).
const (
	KindDeviceEnrollInitialStart = "device.enroll.initial_start"
	KindDeviceEnrollStart        = "device.enroll.start"
	KindDeviceEnrollConfirm      = "device.enroll.confirm"
	KindDeviceEnrollRecover      = "device.enroll.recover"
	KindDeviceEnrollStop         = "device.enroll.stop"
	KindDeviceAttemptRefresh     = "device.attempt.refresh_number"
	KindDeviceReviewRead         = "device.review.read"
	KindDeviceForget             = "device.forget"
	KindSessionEndAll            = "session.end_all"
	KindDeviceUIKeyRebind        = "device.ui_key.rebind"
	KindVaultResetEnroll         = "vault.reset_enroll"
)

const (
	pendingAuthKindRelay      = "relay"
	pendingAuthKindScopedDeny = "scoped_deny"
	pendingAuthKindDirectPush = "direct_push"
)

type pendingRelayAuth struct {
	Kind                   string
	AuthID                 string
	DeviceID               *string
	PasskeyID              string
	CeremonyID             string
	ChallengeDigest        string
	BodySHA256             string
	Purpose                string
	RelayName              string
	ApprovalID             string
	VaultBindingID         *string
	SessionHash            *string
	SessionBindingID       *string
	UIDeviceID             string
	UIBindNonceHash        string
	SigninCodeHashB32      string
	SigninTxBindingHashB32 string
	RequestDigest          string
	EnforcementGeneration  string
	DeviceRevVer           string
	GlobalSignoutEpoch     string
	ExpiresAt              time.Time
}

func strPtrEqual(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func strPtrValEqual(a *string, b string) bool {
	return a != nil && *a == b
}

func validateAbortCommitClassOp(commitClass, opKind string) bool {
	switch commitClass {
	case devices.CommitClassHistoricDecision:
		switch opKind {
		case "approval.finish", "approvals.finish", "policy.finish", "unfreeze.finish", "audit_export.finish", "bundle_template.finish", "bundle_activate.finish", "bundle_remove.finish", "approval.deny_scoped":
			return true
		}
	case devices.CommitClassLivePublication:
		switch opKind {
		case "signin.finish", "push.subscribe", "push.apns", "push.apns_v1":
			return true
		}
	}
	return false
}

// validateOrdinaryCommitOpPurpose classifies an ordinary SeamCommitAuthorize request into
// "relay", "signin_direct", or "push_direct", rejecting unknown or cross-endpoint shapes.
func validateOrdinaryCommitOpPurpose(commitClass, opKind, purpose string, relayName *string) (string, bool) {
	switch commitClass {
	case devices.CommitClassHistoricDecision:
		switch opKind {
		case "approval.finish", "approvals.finish", "policy.finish", "unfreeze.finish", "audit_export.finish", "bundle_template.finish", "bundle_activate.finish", "bundle_remove.finish":
			if relayName != nil && *relayName == opKind && purpose == "relay.finish:"+opKind {
				return "relay", true
			}
		}
	case devices.CommitClassLivePublication:
		switch opKind {
		case "signin.finish":
			if relayName == nil && purpose == "gate.signin_finish" {
				return "signin_direct", true
			}
		case "push.subscribe", "push.apns", "push.apns_v1":
			if relayName == nil && purpose == "gate.push_write" {
				return "push_direct", true
			}
			if opKind == "push.apns_v1" && relayName == nil && purpose == "gate.session_action" {
				return "push_direct", true
			}
		}
	}
	return "", false
}

type deviceManager struct {
	dataDir          string
	deviceMetaKey    []byte
	fence            devices.FenceBackend
	journal          *devices.FencedJournal
	seamSecret       string
	admissionKey     []byte
	writerID         string
	vaultOrigin      string
	vaultRPID        string
	uiOrigin         string
	replay           *devices.ReplayCache
	state            *devices.DevicesFile
	fenced           bool
	setupInterrupted bool
	fenceUncertain   bool

	pendingAuths     map[string]pendingRelayAuth
	startRateVault   []time.Time
	startRatePasskey map[string][]time.Time

	// Fault-injection hooks for executable crash-boundary tests (nil in production).
	hooks *R21TestHooks
}

// R21TestHooks allows in-process tests to simulate crash points without altering production code paths.
type R21TestHooks struct {
	AfterSetupIntent  error
	AfterSetupAudit   error
	AfterSetupDevices error
	AfterSetupState   error
	AfterSetupCAS     error
	BeforeHeadCAS     func() error
	RolloverHooks     *devices.RolloverHooks
	OnAmbiguousCAS    func() error
}

// SetR21TestHooks attaches test-only crash-injection hooks when R21 is active.
func (h *Handler) SetR21TestHooks(hooks *R21TestHooks) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dev != nil {
		h.dev.hooks = hooks
	}
}

func newDeviceManager(h *Handler, o Options) (*deviceManager, error) {
	if o.Fence == nil {
		return nil, nil
	}
	if o.DataDir == "" {
		return nil, errors.New("admin: DataDir is required when Fence is configured")
	}
	metaKey := o.DeviceMetaKey
	if len(metaKey) == 0 {
		var err error
		metaKey, err = devices.LoadOrCreateDeviceMetaKey(o.DataDir)
		if err != nil {
			return nil, fmt.Errorf("admin: device-meta.key: %w", err)
		}
	}
	if len(metaKey) != 32 {
		return nil, errors.New("admin: DeviceMetaKey must be 32 bytes")
	}
	journal, err := devices.NewFencedJournal(o.DataDir, o.Fence.Dir())
	if err != nil {
		return nil, fmt.Errorf("admin: fenced journal: %w", err)
	}
	vaultOrigin := o.VaultOrigin
	if vaultOrigin == "" {
		vaultOrigin = o.RelyingPartyOrigin()
	}
	rpID := o.VaultRPID
	if rpID == "" {
		if rp, ok := o.RelyingParty.(webauthn.RelyingParty); ok {
			rpID = rp.ID
		}
	}
	dm := &deviceManager{
		dataDir:          o.DataDir,
		deviceMetaKey:    metaKey,
		fence:            o.Fence,
		journal:          journal,
		seamSecret:       o.SeamSecret,
		admissionKey:     o.AdmissionKey,
		writerID:         "proxy-" + devices.RandomB16(),
		vaultOrigin:      vaultOrigin,
		vaultRPID:        rpID,
		uiOrigin:         o.UIOrigin,
		replay:           devices.NewReplayCache(),
		pendingAuths:     make(map[string]pendingRelayAuth),
		startRatePasskey: make(map[string][]time.Time),
		hooks:            o.DeviceHooks,
	}
	if err := dm.reconcileStartup(h); err != nil {
		return nil, err
	}
	return dm, nil
}

func (d *deviceManager) isEnforced() bool {
	if d == nil || d.state == nil {
		return false
	}
	return d.state.Projection.EnforcementMode == devices.ModeEnforced
}

func (d *deviceManager) isStaged() bool {
	if d == nil || d.fenced || d.setupInterrupted || d.state == nil {
		return false
	}
	return d.state.Projection.EnforcementMode == devices.ModeStaged
}

func (d *deviceManager) isEnforcedOrFenced() bool {
	if d == nil {
		return false
	}
	if d.fenced || d.setupInterrupted {
		return true
	}
	if d.state == nil {
		return false
	}
	m := d.state.Projection.EnforcementMode
	return m == devices.ModeEnforced || m == devices.ModeResetPending || m == devices.ModeFenced
}

func (d *deviceManager) isFencedOrResetPending() bool {
	if d == nil {
		return false
	}
	if d.fenced || d.setupInterrupted {
		return true
	}
	if d.state == nil {
		return false
	}
	m := d.state.Projection.EnforcementMode
	return m == devices.ModeResetPending || m == devices.ModeFenced
}

func (d *deviceManager) healthSnapshotLocked() (mode, gen, witness string) {
	if d.setupInterrupted {
		return devices.ModeFenced, "0", ""
	}
	if d.fenced {
		if d.state != nil {
			return devices.ModeFenced, d.state.Projection.EnforcementGeneration, d.state.WitnessHash
		}
		return devices.ModeFenced, "0", ""
	}
	if d.state == nil {
		return devices.ModeUninitialized, "0", ""
	}
	return d.state.Projection.EnforcementMode, d.state.Projection.EnforcementGeneration, d.state.WitnessHash
}

// reconcileStartup runs the exact §2.2 5-case divergence matrix + post-CAS 3-phase
// journal rollover recovery BEFORE opening HTTP listeners.
func (d *deviceManager) reconcileStartup(h *Handler) error {
	st := h.o.Store.Snapshot()
	hasState := st.VaultCheck != nil
	devFile, devErr := devices.ReadDevicesFile(d.dataDir, d.deviceMetaKey)
	hasDevices := devErr == nil
	if devErr != nil && !errors.Is(devErr, os.ErrNotExist) {
		d.fenced = true
		return nil
	}
	setupIntent, setupIntentErr := devices.ReadIntentFile(d.dataDir, devices.SetupIntentFile)
	hasSetupIntent := setupIntentErr == nil
	mutIntent, mutIntentErr := devices.ReadIntentFile(d.dataDir, devices.MutationIntent)
	hasMutIntent := mutIntentErr == nil
	var activeIntent *devices.IntentFile
	if hasSetupIntent {
		activeIntent = setupIntent
	} else if hasMutIntent {
		activeIntent = mutIntent
	}

	fenceRec, fenceErr := d.fence.Read()
	fenceAvail := fenceErr == nil
	fenceMissing := errors.Is(fenceErr, devices.ErrFenceMissing)
	fenceCorrupt := fenceErr != nil && !fenceMissing
	if fenceCorrupt {
		// Preserve corrupt/unreadable Fence file and local stores untouched; fail closed!
		d.fenced = true
		d.state = devFile
		return nil
	}
	fencePositivelyUninit := fenceAvail && fenceRec.IsPositivelyUninitialized()

	var localSeq uint64
	var stHash, ldHash, devHash, wHash, localMode string
	if hasState && hasDevices {
		localSeq, _ = devices.ValidateD0(devFile.Projection.FenceSeq)
		localMode = devFile.Projection.EnforcementMode
		_, stHash, _ = devices.VaultStateProjectionSHA256(st.VaultStateProjection())
		_, ldHash, _ = devices.LockedDefensesProjectionSHA256(st.LockedDefensesProjection())
		_, devHash, _ = devices.DevicesStoreProjectionSHA256(&devFile.Projection)
		_, wHash, _ = devices.ComputeWitness(
			devFile.Projection.VaultID,
			devFile.Projection.EnforcementGeneration,
			devFile.Projection.FenceSeq,
			devFile.PrevWitnessHash,
			stHash, ldHash, devHash,
		)
	}

	// Detect legitimate existing vault upgrading into staged mode:
	// state.json exists, no devices.json, no setup intent, and Fence is physically absent OR positively uninitialized (NEVER corrupt/existing!).
	if hasState && !hasDevices && !hasSetupIntent && (fenceMissing || fencePositivelyUninit) {
		if hasMutIntent && mutIntent.OpKind != "staged.bootstrap" {
			d.fenced = true
			return nil
		}
		vid := devices.SHA256Hex(st.VaultCheck)
		proj := newInitialDevicesProjection(vid, devices.ModeStaged, "0", "1", "1")
		_, sH, err := devices.VaultStateProjectionSHA256(st.VaultStateProjection())
		if err != nil {
			return err
		}
		_, lH, err := devices.LockedDefensesProjectionSHA256(st.LockedDefensesProjection())
		if err != nil {
			return err
		}
		_, dH, err := devices.DevicesStoreProjectionSHA256(&proj)
		if err != nil {
			return err
		}
		prevW := devices.ZeroWitnessHash
		if fencePositivelyUninit && fenceRec.WitnessHash != "" {
			prevW = fenceRec.WitnessHash
		}
		_, wH, err := devices.ComputeWitness(vid, "0", "1", prevW, sH, lH, dH)
		if err != nil {
			return err
		}
		now := h.o.Now()
		stagedIntent := &devices.IntentFile{
			CreatedAt:                    devices.FormatUtcSeconds(now),
			ExpectedDevicesStoreSHA256:   dH,
			ExpectedLockedDefensesSHA256: lH,
			ExpectedVaultStateSHA256:     sH,
			OpKind:                       "staged.bootstrap",
			PrevWitnessHash:              prevW,
			TargetFenceSeq:               "1",
			TargetWitnessHash:            wH,
			VaultID:                      vid,
		}
		// Write recoverable mutation-intent.json BEFORE persisting devices.json!
		if err := devices.WriteIntentFile(d.dataDir, devices.MutationIntent, stagedIntent); err != nil {
			return err
		}
		df := &devices.DevicesFile{Projection: proj, PrevWitnessHash: prevW, WitnessHash: wH}
		if err := devices.WriteDevicesFile(d.dataDir, d.deviceMetaKey, df); err != nil {
			return err
		}
		if d.hooks != nil && d.hooks.AfterSetupDevices != nil {
			return d.hooks.AfterSetupDevices
		}
		nextFence, err := d.buildFenceRecord(st, &proj, prevW, sH, lH, dH, wH, "1", now)
		if err != nil {
			return err
		}
		if err := d.fence.CompareAndSwap("0", prevW, nextFence); err != nil {
			d.fenced = true
			return nil
		}
		_ = devices.RemoveIntentFile(d.dataDir, devices.MutationIntent)
		_ = d.journal.EnsureInitialized(vid, "1", "1")
		d.state = df
		return nil
	}

	auditHasSetup := false
	if tail, err := h.o.Audit.Tail(100); err == nil {
		for _, raw := range tail {
			var rec struct {
				Kind string `json:"kind"`
			}
			if json.Unmarshal(raw, &rec) == nil {
				if rec.Kind == KindVaultSetup {
					auditHasSetup = true
				} else if rec.Kind == audit.KindVaultSetupAborted {
					auditHasSetup = false
				}
			}
		}
	}

	res := devices.EvaluateStartupDivergence(devices.StartupDivergenceInput{
		FenceAvailable:         fenceAvail,
		FencePhysicallyMissing: fenceMissing,
		Fence:                  fenceRec,
		HasState:               hasState,
		HasDevices:             hasDevices,
		HasSetupIntent:         hasSetupIntent,
		HasMutationIntent:      hasMutIntent,
		Intent:                 activeIntent,
		LocalFenceSeq:          localSeq,
		LocalVaultStateHash:    stHash,
		LocalLockedDefHash:     ldHash,
		LocalDevicesHash:       devHash,
		LocalWitnessHash:       wHash,
		LocalMode:              localMode,
		AuditHasSetupEntry:     auditHasSetup,
	})

	switch res.Action {
	case devices.StartupUninitialized:
		return nil
	case devices.StartupDeleteStaleIntent:
		if hasSetupIntent {
			_ = devices.RemoveIntentFile(d.dataDir, devices.SetupIntentFile)
		}
		if hasMutIntent {
			_ = devices.RemoveIntentFile(d.dataDir, devices.MutationIntent)
		}
		if hasDevices {
			d.state = devFile
			return d.completePendingRolloverIfNeeded(h, fenceRec)
		}
		return nil
	case devices.StartupOK:
		d.state = devFile
		return d.completePendingRolloverIfNeeded(h, fenceRec)
	case devices.StartupCompleteCAS:
		// §3.2 hosted deadline check on already-admitted setup intent
		if hasSetupIntent && setupIntent.HostedClaimOp != nil {
			admittedAt, aerr := devices.ValidateUtcSeconds(setupIntent.AdmittedAt)
			deadline, derr := devices.ValidateUtcSeconds(setupIntent.HostedClaimOp.Deadline)
			if aerr != nil || derr != nil || !admittedAt.Before(deadline) {
				d.setupInterrupted = true
				return nil
			}
		}
		// Derive Step A / Step B reset transitions strictly from the verified pre-transition
		// external Fence and MAC-verified target projection — NEVER trust plain mutation-intent.json OpKind
		// to select or skip Step A recomputation or Step B journal epoch advancement!
		isStepATransition := devFile.Projection.EnforcementMode == devices.ModeResetPending || devFile.Projection.ResetCeremony != nil
		isStepBTransition := fenceRec != nil && fenceRec.EnforcementMode == devices.ModeResetPending && devFile.Projection.EnforcementMode != devices.ModeResetPending

		if hasMutIntent && mutIntent.OpKind == "" {
			d.fenced = true
			return nil
		}
		if isStepATransition {
			if !hasMutIntent || mutIntent.OpKind != "fence.reset.step_a" {
				d.fenced = true
				return nil
			}
		} else if hasMutIntent && mutIntent.OpKind == "fence.reset.step_a" {
			d.fenced = true
			return nil
		}
		if isStepBTransition {
			if !hasMutIntent || mutIntent.OpKind != KindVaultResetEnroll {
				d.fenced = true
				return nil
			}
		} else if hasMutIntent && mutIntent.OpKind == KindVaultResetEnroll {
			d.fenced = true
			return nil
		}

		journalEpoch := "1"
		if fenceRec != nil && fenceRec.JournalEpoch != "" {
			journalEpoch = fenceRec.JournalEpoch
		}
		if isStepBTransition {
			if devFile.Projection.EnforcementMode != devices.ModeEnforced ||
				devFile.Projection.LastConsumedFencedDefenseHead == nil ||
				devFile.Projection.LastConsumedFencedDefenseHead.Epoch != fenceRec.JournalEpoch {
				d.fenced = true
				return nil
			}
			e, verr := devices.ValidateDPlus(journalEpoch)
			if verr != nil {
				d.fenced = true
				return nil
			}
			journalEpoch = devices.FormatD(e + 1)
		}
		nextFence, err := d.buildFenceRecord(st, &devFile.Projection, devFile.PrevWitnessHash, stHash, ldHash, devHash, wHash, journalEpoch, h.o.Now())
		if err != nil {
			d.fenced = true
			return nil
		}
		// Never reconstruct Step A verifiers or pending attempts from restored state.json / purged proj.PendingAttempts!
		// Recompute the exact filtered verifier/role sets and preserved pending attempts directly from the live
		// pre-reset external Fence and MAC-verified reset ceremony, and require exact agreement with mutation-intent.json.
		if isStepATransition {
			if fenceRec == nil || fenceRec.VaultID == nil || *fenceRec.VaultID != devFile.Projection.VaultID ||
				devFile.Projection.EnforcementMode != devices.ModeResetPending || devFile.Projection.ResetCeremony == nil {
				d.fenced = true
				return nil
			}
			rc := devFile.Projection.ResetCeremony
			localRecs := make([]devices.LocalPasskeyRecord, 0, len(st.Passkeys))
			for _, p := range st.Passkeys {
				if st.RemovedWhileLocked(p.CredentialID) {
					continue
				}
				localRecs = append(localRecs, devices.LocalPasskeyRecord{
					Verifier:    d.passkeyVerifierInput(p),
					Unlocks:     p.Unlocks(),
					HasRecovery: p.Recovery != nil,
				})
			}
			plan, perr := devices.PlanStepAVerifierTransition(fenceRec, localRecs, rc.ExcludedPasskeys, rc.ExcludedRecoveryRoles)
			if perr != nil {
				d.fenced = true
				return nil
			}
			expectedExclPK := slices.Clone(rc.ExcludedPasskeys)
			slices.Sort(expectedExclPK)
			expectedExclRec := slices.Clone(rc.ExcludedRecoveryRoles)
			slices.Sort(expectedExclRec)
			if !slices.Equal(plan.ExcludedPasskeys, expectedExclPK) || !slices.Equal(plan.ExcludedRecoveryRoles, expectedExclRec) {
				d.fenced = true
				return nil
			}
			expectedPending := slices.Clone(fenceRec.ActivePendingAttempts)
			slices.SortFunc(expectedPending, func(a, b devices.FencePendingAttempt) int {
				return cmp.Compare(a.AttemptID, b.AttemptID)
			})
			if !slices.Equal(mutIntent.PlannedActivePasskeyIDs, plan.ActivePasskeyIDs) ||
				!slices.Equal(mutIntent.PlannedActivePasskeyVerifiers, plan.ActivePasskeyVerifiers) ||
				!slices.Equal(mutIntent.PlannedActiveRecoveryPasskeyIDs, plan.ActiveRecoveryPasskeyIDs) ||
				!slices.Equal(mutIntent.PlannedActivePendingAttempts, expectedPending) {
				d.fenced = true
				return nil
			}
			nextFence.ActivePasskeyIDs = slices.Clone(plan.ActivePasskeyIDs)
			nextFence.ActivePasskeyVerifiers = slices.Clone(plan.ActivePasskeyVerifiers)
			nextFence.ActiveRecoveryPasskeyIDs = slices.Clone(plan.ActiveRecoveryPasskeyIDs)
			nextFence.ActivePendingAttempts = expectedPending
			nextFence.Normalize()
			if err := devices.ValidateFenceVerifierSet(&nextFence); err != nil {
				d.fenced = true
				return nil
			}
		}
		expectedSeq := "0"
		expectedW := devices.ZeroWitnessHash
		if fenceRec != nil {
			expectedSeq = fenceRec.FenceSeq
			expectedW = fenceRec.WitnessHash
		}
		if err := d.fence.CompareAndSwap(expectedSeq, expectedW, nextFence); err != nil {
			d.fenced = true
			return nil
		}
		if hasSetupIntent {
			_ = devices.RemoveIntentFile(d.dataDir, devices.SetupIntentFile)
		}
		if hasMutIntent {
			_ = devices.RemoveIntentFile(d.dataDir, devices.MutationIntent)
		}
		_ = d.journal.EnsureInitialized(devFile.Projection.VaultID, nextFence.FenceSeq, nextFence.JournalEpoch)
		d.state = devFile
		return d.completePendingRolloverIfNeeded(h, &nextFence)
	case devices.StartupSetupInterrupted:
		d.setupInterrupted = true
		d.state = devFile
		return nil
	default:
		d.fenced = true
		d.state = devFile
		return nil
	}
}

func (d *deviceManager) completePendingRolloverIfNeeded(h *Handler, fenceRec *devices.FenceRecord) error {
	if d.state == nil || fenceRec == nil || d.state.Projection.LastConsumedFencedDefenseHead == nil {
		return nil
	}
	consumed := *d.state.Projection.LastConsumedFencedDefenseHead
	if consumed.Epoch == fenceRec.JournalEpoch {
		return nil
	}
	err := d.journal.WithLock(func() error {
		return d.journal.RolloverPostCASLocked(
			d.state.Projection.VaultID,
			consumed,
			fenceRec.FenceSeq,
			fenceRec.JournalEpoch,
			func(sha string, n int64) {
				if e, aerr := audit.SystemEvent(h.o.Now(), audit.KindFencedJournalUnackedSuffixTrunc, map[string]any{
					"suffix_sha256": sha,
					"suffix_bytes":  n,
				}); aerr == nil {
					_ = h.o.Audit.Append(e)
				}
			},
			nil,
		)
	})
	if err != nil {
		d.fenced = true
	}
	return nil
}

func newInitialDevicesProjection(vaultID, mode, gen, fenceSeq, signoutEpoch string) devices.DevicesProjection {
	p := devices.DevicesProjection{
		CommitWatermarks: devices.CommitWatermarks{
			ContiguousAckedCommitSeq: "0",
			GCFloorCommitSeq:         "0",
			GCFloorDigestChain:       devices.CommitChainGenesis(vaultID),
			MaxRevSeq:                "0",
			NextCommitSeq:            "1",
		},
		EnforcementGeneration: gen,
		EnforcementMode:       mode,
		FenceSeq:              fenceSeq,
		GlobalSignoutEpoch:    signoutEpoch,
		V:                     1,
		VaultID:               vaultID,
	}
	p.Normalize()
	return p
}

func (d *deviceManager) passkeyVerifierInput(p store.Passkey) devices.PasskeyVerifierInput {
	return devices.PasskeyVerifierInput{
		Alg:               p.Alg,
		BackupEligible:    p.BackupEligible,
		CredentialID:      devices.EncodeB64u(p.CredentialID),
		Kind:              p.Kind(),
		Origin:            d.vaultOrigin,
		PublicKeySPKIB64u: devices.EncodeB64u(p.PublicKey),
		RPID:              d.vaultRPID,
	}
}

func (d *deviceManager) buildFenceRecord(
	st store.State,
	proj *devices.DevicesProjection,
	prevWitnessHash, stHash, ldHash, devHash, witnessHash, journalEpoch string,
	now time.Time,
) (devices.FenceRecord, error) {
	proj.Normalize()
	_, retainedHash, err := devices.RetainedCommitsProjectionSHA256(proj)
	if err != nil {
		return devices.FenceRecord{}, err
	}
	pkIDs := make([]string, 0, len(st.Passkeys))
	verInputs := make([]devices.PasskeyVerifierInput, 0, len(st.Passkeys))
	recIDs := make([]string, 0)
	for _, p := range st.Passkeys {
		if st.RemovedWhileLocked(p.CredentialID) {
			continue
		}
		cid := devices.EncodeB64u(p.CredentialID)
		pkIDs = append(pkIDs, cid)
		verInputs = append(verInputs, d.passkeyVerifierInput(p))
		if p.Recovery != nil && p.RecoveryEligible() {
			recIDs = append(recIDs, cid)
		}
	}
	slices.Sort(pkIDs)
	slices.Sort(recIDs)
	verifiers, err := devices.BuildActivePasskeyVerifiers(verInputs)
	if err != nil {
		return devices.FenceRecord{}, err
	}
	activeAttempts := make([]devices.FencePendingAttempt, 0)
	for _, a := range proj.PendingAttempts {
		if a.Status == devices.AttemptStatusWaiting || a.Status == devices.AttemptStatusConfirmed || a.Status == devices.AttemptStatusRecoveryReady {
			activeAttempts = append(activeAttempts, devices.FencePendingAttempt{
				AttemptID:          a.AttemptID,
				InitiatorPasskeyID: a.InitiatorCredentialID,
				StartedAt:          a.StartedAt,
				TargetDeviceID:     a.DeviceID,
			})
		}
	}
	slices.SortFunc(activeAttempts, func(a, b devices.FencePendingAttempt) int {
		return cmp.Compare(a.AttemptID, b.AttemptID)
	})
	vid := proj.VaultID
	rec := devices.FenceRecord{
		ActivePasskeyIDs:         pkIDs,
		ActivePasskeyVerifiers:   verifiers,
		ActivePendingAttempts:    activeAttempts,
		ActiveRecoveryPasskeyIDs: recIDs,
		CommitLedgerHead: devices.CommitLedgerHead{
			ContiguousAckedCommitSeq: proj.CommitWatermarks.ContiguousAckedCommitSeq,
			GCFloorCommitSeq:         proj.CommitWatermarks.GCFloorCommitSeq,
			GCFloorDigestChain:       proj.CommitWatermarks.GCFloorDigestChain,
			NextCommitSeq:            proj.CommitWatermarks.NextCommitSeq,
			RetainedCommitsSHA256:    retainedHash,
		},
		DevicesStoreSHA256:    devHash,
		EnforcementGeneration: proj.EnforcementGeneration,
		EnforcementMode:       proj.EnforcementMode,
		FenceSeq:              proj.FenceSeq,
		GlobalSignoutEpoch:    proj.GlobalSignoutEpoch,
		JournalEpoch:          journalEpoch,
		LockedDefensesSHA256:  ldHash,
		MinProtocolVersion:    devices.MinProtocolVersion,
		PrevWitnessHash:       prevWitnessHash,
		UpdatedAt:             devices.FormatUtcSeconds(now),
		V:                     1,
		VaultID:               &vid,
		VaultStateSHA256:      stHash,
		WitnessHash:           witnessHash,
		WriterInstanceID:      d.writerID,
	}
	rec.Normalize()
	return rec, nil
}

// verifyLiveFenceUnfencedLocked enforces exact 3-projection witness equality against the live
// external Fence (§2.2, §4.3.1, §5.3.4).
func (h *Handler) verifyLiveFenceUnfencedLocked() (*devices.FenceRecord, store.State, error) {
	if h.dev == nil {
		return nil, store.State{}, errors.New("r21 devices not enabled")
	}
	if h.dev.fenceUncertain {
		return nil, store.State{}, &apiError{http.StatusServiceUnavailable, "fence_uncertain", "external witness fence outcome is uncertain"}
	}
	if h.dev.fenced || h.dev.setupInterrupted {
		return nil, store.State{}, conflict("fence_mismatch", "vault is fenced")
	}
	if h.dev.state == nil {
		return nil, store.State{}, conflict("not_set_up", "the vault is not set up")
	}
	liveFence, err := h.dev.fence.Read()
	if err != nil {
		h.dev.fenced = true
		_ = h.o.Vault.Lock(vault.EventErrorLock)
		return nil, store.State{}, &apiError{http.StatusServiceUnavailable, "fence_unavailable", "external witness fence is unavailable"}
	}
	if liveFence.EnforcementMode != devices.ModeEnforced && liveFence.EnforcementMode != devices.ModeStaged {
		return nil, store.State{}, conflict("fence_mismatch", "vault is not in an active mode")
	}
	st, err := h.o.Store.DurableSnapshot()
	if err != nil {
		return nil, store.State{}, &apiError{http.StatusServiceUnavailable, "fence_uncertain", "vault state durability is uncertain"}
	}
	_, stH, err := devices.VaultStateProjectionSHA256(st.VaultStateProjection())
	if err != nil {
		return nil, store.State{}, err
	}
	_, ldH, err := devices.LockedDefensesProjectionSHA256(st.LockedDefensesProjection())
	if err != nil {
		return nil, store.State{}, err
	}
	_, devH, err := devices.DevicesStoreProjectionSHA256(&h.dev.state.Projection)
	if err != nil {
		return nil, store.State{}, err
	}
	_, localW, err := devices.ComputeWitness(
		h.dev.state.Projection.VaultID,
		h.dev.state.Projection.EnforcementGeneration,
		h.dev.state.Projection.FenceSeq,
		h.dev.state.PrevWitnessHash,
		stH, ldH, devH,
	)
	if err != nil {
		return nil, store.State{}, err
	}
	if liveFence.FenceSeq != h.dev.state.Projection.FenceSeq ||
		liveFence.WitnessHash != localW ||
		liveFence.VaultStateSHA256 != stH ||
		liveFence.LockedDefensesSHA256 != ldH ||
		liveFence.DevicesStoreSHA256 != devH {
		h.dev.fenced = true
		_ = h.o.Vault.Lock(vault.EventErrorLock)
		return nil, store.State{}, conflict("fence_mismatch", "local state does not match external witness fence")
	}
	return liveFence, st, nil
}

// commitDevicesLocked executes the §2.2 #1 publish order (Intent -> Store -> Fence CAS -> Delete Intent -> Wake).
func (h *Handler) commitDevicesLocked(
	opKind string,
	mutateDevices func(*devices.DevicesProjection, time.Time) error,
	mutateState func(*store.State) error,
) (*devices.FenceRecord, error) {
	liveFence, st, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return nil, err
	}
	return h.commitDevicesWithVerifiedFenceLocked(liveFence, st, opKind, mutateDevices, mutateState)
}

func (h *Handler) commitDevicesWithVerifiedFenceLocked(
	liveFence *devices.FenceRecord,
	st store.State,
	opKind string,
	mutateDevices func(*devices.DevicesProjection, time.Time) error,
	mutateState func(*store.State) error,
) (*devices.FenceRecord, error) {
	now := h.o.Now()
	nextProj := cloneProjection(h.dev.state.Projection)
	curSeq, err := devices.ValidateD0(nextProj.FenceSeq)
	if err != nil {
		return nil, err
	}
	nextSeqStr := devices.FormatD(curSeq + 1)
	nextProj.FenceSeq = nextSeqStr

	if mutateDevices != nil {
		if err := mutateDevices(&nextProj, now); err != nil {
			return nil, err
		}
	}
	nextProj.Normalize()

	nextState := st.Clone()
	if mutateState != nil {
		if err := mutateState(&nextState); err != nil {
			return nil, err
		}
	}

	_, stH, err := devices.VaultStateProjectionSHA256(nextState.VaultStateProjection())
	if err != nil {
		return nil, err
	}
	_, ldH, err := devices.LockedDefensesProjectionSHA256(nextState.LockedDefensesProjection())
	if err != nil {
		return nil, err
	}
	_, devH, err := devices.DevicesStoreProjectionSHA256(&nextProj)
	if err != nil {
		return nil, err
	}
	prevW := h.dev.state.WitnessHash
	_, targetW, err := devices.ComputeWitness(nextProj.VaultID, nextProj.EnforcementGeneration, nextSeqStr, prevW, stH, ldH, devH)
	if err != nil {
		return nil, err
	}

	intent := &devices.IntentFile{
		CreatedAt:                    devices.FormatUtcSeconds(now),
		ExpectedDevicesStoreSHA256:   devH,
		ExpectedLockedDefensesSHA256: ldH,
		ExpectedVaultStateSHA256:     stH,
		OpKind:                       opKind,
		PrevWitnessHash:              prevW,
		TargetFenceSeq:               nextSeqStr,
		TargetWitnessHash:            targetW,
		VaultID:                      nextProj.VaultID,
	}
	if err := devices.WriteIntentFile(h.dev.dataDir, devices.MutationIntent, intent); err != nil {
		return nil, err
	}

	if mutateState != nil {
		if err := h.o.Store.Update(func(s *store.State) error {
			*s = nextState.Clone()
			return nil
		}); err != nil {
			_ = devices.RemoveIntentFile(h.dev.dataDir, devices.MutationIntent)
			return nil, err
		}
	}

	nextFile := &devices.DevicesFile{
		Projection:      nextProj,
		PrevWitnessHash: prevW,
		WitnessHash:     targetW,
	}
	if err := devices.WriteDevicesFile(h.dev.dataDir, h.dev.deviceMetaKey, nextFile); err != nil {
		h.dev.fenceUncertain = true
		return nil, &apiError{http.StatusServiceUnavailable, "fence_uncertain", "failed to write devices store"}
	}

	nextFence, err := h.dev.buildFenceRecord(nextState, &nextProj, prevW, stH, ldH, devH, targetW, liveFence.JournalEpoch, now)
	if err != nil {
		h.dev.fenceUncertain = true
		return nil, &apiError{http.StatusServiceUnavailable, "fence_uncertain", "failed to build fence record"}
	}
	if h.dev.hooks != nil && h.dev.hooks.OnAmbiguousCAS != nil {
		if hookErr := h.dev.hooks.OnAmbiguousCAS(); hookErr != nil {
			h.dev.fenceUncertain = true
			return nil, &apiError{http.StatusServiceUnavailable, "fence_uncertain", "external witness fence CAS uncertain"}
		}
	}
	if err := h.dev.fence.CompareAndSwap(liveFence.FenceSeq, liveFence.WitnessHash, nextFence); err != nil {
		h.dev.fenceUncertain = true
		return nil, &apiError{http.StatusServiceUnavailable, "fence_uncertain", "external witness fence CAS failed"}
	}
	_ = devices.RemoveIntentFile(h.dev.dataDir, devices.MutationIntent)
	prevEventCount := len(h.dev.state.Projection.SecurityEvents)
	h.dev.state = nextFile
	if len(nextProj.SecurityEvents) > prevEventCount {
		h.wakeGateSecurityEvents()
	}
	h.wakeGateGenesisWitness(&nextFence)
	return &nextFence, nil
}

// wakeGateGenesisWitness tells Gate to refresh its pinned first-setup witness
// after a commit advanced it. It does not wait: Gate's refresh reads the fence
// back through h.mu, which the caller holds.
func (h *Handler) wakeGateGenesisWitness(committed *devices.FenceRecord) {
	if !fenceAtGenesisLedgerHead(committed) {
		return
	}
	if r, ok := h.o.Relay.(GenesisWitnessRefresher); ok {
		h.refreshGateGenesisWitness(context.Background(), r, 0, false)
	}
}

func (h *Handler) wakeGateSecurityEvents() {
	if r, ok := h.o.Relay.(interface{ WakeSecurityEvents(context.Context) }); ok {
		go r.WakeSecurityEvents(context.Background())
	}
}

func (h *Handler) hasSecurityDestination(ctx context.Context) bool {
	if r, ok := h.o.Relay.(interface {
		HasSecurityDestination(context.Context) (bool, bool)
	}); ok {
		has, ok := r.HasSecurityDestination(ctx)
		return ok && has
	}
	return false
}

func cloneProjection(p devices.DevicesProjection) devices.DevicesProjection {
	raw, _ := json.Marshal(p)
	var out devices.DevicesProjection
	_ = json.Unmarshal(raw, &out)
	out.Normalize()
	return out
}

func (h *Handler) appendSecurityEvent(proj *devices.DevicesProjection, kind string, attemptID, recoveryEligibleAt, expiresAt *string, now time.Time) string {
	seq := uint64(len(proj.SecurityEvents) + 1)
	if len(proj.SecurityEvents) > 0 {
		if last, err := devices.ValidateDPlus(proj.SecurityEvents[len(proj.SecurityEvents)-1].EventSeq); err == nil {
			seq = last + 1
		}
	}
	eid := devices.RandomB16()
	proj.SecurityEvents = append(proj.SecurityEvents, devices.SecurityEvent{
		AttemptID:             attemptID,
		EnforcementGeneration: proj.EnforcementGeneration,
		EventID:               eid,
		EventSeq:              devices.FormatD(seq),
		ExpiresAt:             expiresAt,
		FenceSeq:              proj.FenceSeq,
		Kind:                  kind,
		OccurredAt:            devices.FormatUtcSeconds(now),
		RecoveryEligibleAt:    recoveryEligibleAt,
		VaultID:               proj.VaultID,
	})
	return eid
}

func (h *Handler) appendRevocation(proj *devices.DevicesProjection, kind string, deviceID *string, now time.Time) {
	maxSeq, _ := devices.ValidateD0(proj.CommitWatermarks.MaxRevSeq)
	nextSeq := devices.FormatD(maxSeq + 1)
	proj.CommitWatermarks.MaxRevSeq = nextSeq
	proj.Revocations = append(proj.Revocations, devices.RevocationRecord{
		DeviceID:           deviceID,
		FenceSeq:           proj.FenceSeq,
		GlobalSignoutEpoch: proj.GlobalSignoutEpoch,
		Kind:               kind,
		OccurredAt:         devices.FormatUtcSeconds(now),
		RevSeq:             nextSeq,
	})
}

func findKnownDevice(proj *devices.DevicesProjection, deviceID string) (*devices.KnownDevice, int) {
	for i := range proj.KnownDevices {
		if proj.KnownDevices[i].DeviceID == deviceID {
			return &proj.KnownDevices[i], i
		}
	}
	return nil, -1
}

func findPendingAttempt(proj *devices.DevicesProjection, attemptID string) (*devices.PendingAttempt, int) {
	for i := range proj.PendingAttempts {
		if proj.PendingAttempts[i].AttemptID == attemptID {
			return &proj.PendingAttempts[i], i
		}
	}
	return nil, -1
}

func isBlockedDevice(proj *devices.DevicesProjection, deviceID string) bool {
	for _, b := range proj.BlockedDevices {
		if b.DeviceID == deviceID {
			return true
		}
	}
	return false
}

func hasEligibleRecoveryPasskey(st store.State, attemptStartedAt time.Time, initiatorCredIDB64 string) bool {
	for _, p := range st.Passkeys {
		if st.RemovedWhileLocked(p.CredentialID) {
			continue
		}
		if devices.EncodeB64u(p.CredentialID) == initiatorCredIDB64 {
			continue
		}
		if p.RecoveryEligible() && p.Recovery != nil && p.Recovery.Before(attemptStartedAt) {
			return true
		}
	}
	return false
}

// verifyEnforcedVaultRead enforces HttpOnly __Host-scro-read v3 + Type C http_v1 X-Scro-Device-Proof
// (purpose "vault.read") following the exact §1.4 proof order (checks live authority BEFORE consuming nonce).
func (h *Handler) verifyEnforcedVaultRead(r *http.Request, rawBody []byte) error {
	_, _, err := h.verifyEnforcedVaultReadDetails(r, rawBody)
	return err
}

func (h *Handler) verifyEnforcedVaultReadDetails(r *http.Request, rawBody []byte) (parsedReadCookieV3, *devices.KnownDevice, error) {
	if h.dev == nil {
		return parsedReadCookieV3{}, nil, readTapNeeded()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.verifyEnforcedVaultReadLocked(r, rawBody)
}

func (h *Handler) verifyEnforcedVaultReadLocked(r *http.Request, rawBody []byte) (parsedReadCookieV3, *devices.KnownDevice, error) {
	liveFence, _, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return parsedReadCookieV3{}, nil, err
	}
	cookie, ok := h.parseReadCookieV3(r)
	if !ok {
		return parsedReadCookieV3{}, nil, readTapNeeded()
	}
	if devices.FormatD(cookie.EnforcementGen) != liveFence.EnforcementGeneration {
		return parsedReadCookieV3{}, nil, conflict("enforcement_generation_mismatch", "session generation mismatch")
	}
	if devices.FormatD(cookie.GlobalSignout) != h.dev.state.Projection.GlobalSignoutEpoch {
		return parsedReadCookieV3{}, nil, unauthorized("session_ended", "session ended")
	}
	if !slices.Contains(liveFence.ActivePasskeyIDs, cookie.PasskeyIDB64) {
		return parsedReadCookieV3{}, nil, &apiError{http.StatusForbidden, "passkey_removed", "passkey was removed"}
	}
	hdrRaw := r.Header.Get("X-Scro-Device-Proof")
	if hdrRaw == "" {
		return parsedReadCookieV3{}, nil, unauthorized("device_proof_required", "device proof required")
	}
	hdr, err := devices.ParseHTTPProofHeader(hdrRaw)
	if err != nil {
		return parsedReadCookieV3{}, nil, badRequest("malformed device proof header")
	}
	if hdr.Purpose != "vault.read" {
		return parsedReadCookieV3{}, nil, &apiError{http.StatusForbidden, "device_proof_invalid", "wrong proof purpose"}
	}
	now := h.o.Now()
	if _, err := devices.CheckTimestampWindow(hdr.TimestampS, now); err != nil {
		return parsedReadCookieV3{}, nil, unauthorized("proof_expired", "device proof expired")
	}
	dev, _ := findKnownDevice(&h.dev.state.Projection, cookie.DeviceID)
	if dev == nil || dev.Status != devices.DeviceStatusKnown {
		return parsedReadCookieV3{}, nil, conflict("device_revoked", "device is no longer known")
	}
	if err := devices.ValidateKeyAlgForKind(dev.DeviceKind, hdr.Alg); err != nil {
		return parsedReadCookieV3{}, nil, badRequest("wrong proof algorithm for device kind")
	}
	if dev.DeviceRevocationVersion != devices.FormatD(cookie.DeviceRevVer) ||
		hdr.DeviceRevocationVersion != dev.DeviceRevocationVersion ||
		hdr.EnforcementGeneration != liveFence.EnforcementGeneration ||
		hdr.GlobalSignoutEpoch != h.dev.state.Projection.GlobalSignoutEpoch ||
		hdr.KeyID != cookie.DeviceID ||
		hdr.SessionBindingID != cookie.VaultBindingID {
		return parsedReadCookieV3{}, nil, &apiError{http.StatusForbidden, "device_proof_invalid", "device proof bindings mismatch"}
	}
	if hdr.DeviceID != nil && *hdr.DeviceID != cookie.DeviceID {
		return parsedReadCookieV3{}, nil, &apiError{http.StatusForbidden, "device_proof_invalid", "device id mismatch"}
	}
	if h.dev.replay.Seen(hdr.KeyID, hdr.Purpose, hdr.RequestNonce, now) {
		return parsedReadCookieV3{}, nil, unauthorized("proof_replayed", "device proof replayed")
	}
	pub, _, err := devices.ParsePublicKey(dev.KeyAlg, dev.DevicePublicKey)
	if err != nil {
		return parsedReadCookieV3{}, nil, &apiError{http.StatusForbidden, "device_proof_invalid", "stored device key invalid"}
	}
	bodyHash := devices.EmptyBodySHA256Hex
	if len(rawBody) > 0 {
		bodyHash = devices.BodySHA256Hex(rawBody)
	}
	reqDigest := devices.BuildRequestDigest(r.Method, r.URL.RequestURI(), bodyHash)
	msg := devices.BuildMessage2(
		hdr.Alg, hdr.Purpose, h.dev.vaultOrigin, h.dev.uiOrigin, h.dev.state.Projection.VaultID,
		hdr.EnforcementGeneration, hdr.DeviceRevocationVersion, hdr.GlobalSignoutEpoch,
		hdr.SessionBindingID, reqDigest, hdr.KeyID, hdr.TimestampS, hdr.RequestNonce,
	)
	if err := devices.VerifyRawSignature(pub, hdr.Alg, msg, hdr.Signature); err != nil {
		return parsedReadCookieV3{}, nil, &apiError{http.StatusForbidden, "device_proof_invalid", "device proof signature invalid"}
	}
	// Consume nonce ONLY after all signature and live authority checks pass (§1.4 step 6).
	if err := h.dev.replay.Consume(hdr.KeyID, hdr.Purpose, hdr.RequestNonce, now); err != nil {
		return parsedReadCookieV3{}, nil, unauthorized("proof_replayed", "device proof replayed")
	}
	devCopy := *dev
	return cookie, &devCopy, nil
}

// verifyColdStartFencePasskeyLocked verifies a passkey assertion against Fence.active_passkey_verifiers
// at cold start while locked without requiring Vault unlock (§2.2 #3 Step 2, §4.3.1 Branch B).
func (h *Handler) verifyColdStartFencePasskeyLocked(
	liveFence *devices.FenceRecord,
	st store.State,
	challenge []byte,
	assertion webauthn.Assertion,
) (store.Passkey, error) {
	credIDB64 := devices.EncodeB64u(assertion.CredentialID)
	entry, ok := devices.LookupPasskeyVerifier(liveFence, credIDB64)
	if !ok {
		return store.Passkey{}, &apiError{http.StatusForbidden, "passkey_removed", "passkey is not active in external witness fence"}
	}
	idx := slices.IndexFunc(st.Passkeys, func(p store.Passkey) bool {
		return bytes.Equal(p.CredentialID, assertion.CredentialID)
	})
	if idx < 0 || st.RemovedWhileLocked(assertion.CredentialID) {
		_ = h.o.Vault.Lock(vault.EventErrorLock)
		return store.Passkey{}, &apiError{http.StatusForbidden, "passkey_verifier_mismatch", "local passkey missing or removed"}
	}
	localPK := st.Passkeys[idx]
	localDigest, err := devices.PasskeyVerifierDigest(h.dev.passkeyVerifierInput(localPK))
	if err != nil || subtle.ConstantTimeCompare([]byte(localDigest), []byte(entry.VerifierSHA256)) != 1 {
		_ = h.o.Vault.Lock(vault.EventErrorLock)
		return store.Passkey{}, &apiError{http.StatusForbidden, "passkey_verifier_mismatch", "local passkey verifier does not match external witness fence"}
	}
	if err := h.o.RelyingParty.CheckAssertion(challenge, webauthn.Passkey{
		CredentialID:   localPK.CredentialID,
		PublicKey:      localPK.PublicKey,
		Alg:            localPK.Alg,
		SignCount:      localPK.SignCount,
		BackupEligible: localPK.BackupEligible,
	}, assertion); err != nil {
		return store.Passkey{}, &apiError{http.StatusForbidden, "bad_assertion", "passkey assertion verification failed"}
	}
	return localPK, nil
}

// verifyActionDeviceProof checks Type A action_body_v1 proof (without consuming nonce yet when consume==false).
func (h *Handler) verifyActionDeviceProof(
	purpose, vaultID, scopeDigestB32, bodySHA256Hex, deviceID, deviceKind string,
	pub *ecdsa.PublicKey,
	proof *devices.DeviceProofBody,
	consume bool,
) error {
	if proof == nil {
		return unauthorized("device_proof_required", "device proof required")
	}
	if err := devices.ValidateKeyAlgForKind(deviceKind, proof.Alg); err != nil {
		return badRequest("unsupported or mismatched device proof algorithm")
	}
	if _, err := devices.ValidateB16(proof.RequestNonce); err != nil {
		return badRequest("invalid request_nonce")
	}
	now := h.o.Now()
	if _, err := devices.CheckTimestampWindow(proof.TimestampS, now); err != nil {
		return unauthorized("proof_expired", "device proof expired")
	}
	if consume && h.dev.replay.Seen(deviceID, purpose, proof.RequestNonce, now) {
		return unauthorized("proof_replayed", "device proof replayed")
	}
	msg := devices.BuildMessage1(
		proof.Alg, purpose, h.dev.vaultOrigin, h.dev.uiOrigin, vaultID,
		scopeDigestB32, bodySHA256Hex, deviceID, proof.TimestampS, proof.RequestNonce,
	)
	if err := devices.VerifyRawSignature(pub, proof.Alg, msg, proof.Signature); err != nil {
		return &apiError{http.StatusForbidden, "device_proof_invalid", "device proof signature invalid"}
	}
	if consume {
		if err := h.dev.replay.Consume(deviceID, purpose, proof.RequestNonce, now); err != nil {
			return unauthorized("proof_replayed", "device proof replayed")
		}
	}
	return nil
}

// handleDeviceSelf serves POST /v1/devices/self (§4.2 #1).
func (h *Handler) handleDeviceSelf(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.dev == nil {
		h.writeError(w, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"})
		return
	}
	var req struct {
		VaultID         string `json:"vault_id"`
		DeviceID        string `json:"device_id"`
		DeviceKeyAlg    string `json:"device_key_alg"`
		DevicePublicKey string `json:"device_public_key"`
		Alg             string `json:"alg"`
		TimestampS      string `json:"timestamp_s"`
		RequestNonce    string `json:"request_nonce"`
		Signature       string `json:"signature"`
	}
	if _, err := decodeBody(w, r, &req, MaxBodyBytes); err != nil {
		h.writeError(w, err)
		return
	}
	if req.Alg != req.DeviceKeyAlg {
		h.writeError(w, badRequest("alg must match device_key_alg"))
		return
	}
	pub, rawPub, err := devices.ParsePublicKey(req.DeviceKeyAlg, req.DevicePublicKey)
	if err != nil || devices.ComputeDeviceID(rawPub) != req.DeviceID {
		h.writeError(w, badRequest("invalid device public key or device_id"))
		return
	}
	projCanon, err := devices.CanonicalJSON(map[string]string{
		"device_id":         req.DeviceID,
		"device_key_alg":    req.DeviceKeyAlg,
		"device_public_key": req.DevicePublicKey,
		"vault_id":          req.VaultID,
	})
	if err != nil {
		h.writeError(w, badRequest("invalid request"))
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, _, err := h.verifyLiveFenceUnfencedLocked(); err != nil {
		h.writeError(w, err)
		return
	}
	if req.VaultID != h.dev.state.Projection.VaultID {
		h.writeError(w, conflict("vault_id_mismatch", "vault_id mismatch"))
		return
	}
	now := h.o.Now()
	if _, err := devices.CheckTimestampWindow(req.TimestampS, now); err != nil {
		h.writeError(w, unauthorized("proof_expired", "device proof expired"))
		return
	}
	if h.dev.replay.Seen(req.DeviceID, "device.status", req.RequestNonce, now) {
		h.writeError(w, unauthorized("proof_replayed", "device proof replayed"))
		return
	}
	scopeDigest := devices.ScopeDigestDeviceStatus(req.VaultID, req.DeviceID)
	msg := devices.BuildMessage1(
		req.Alg, "device.status", h.dev.vaultOrigin, h.dev.uiOrigin, req.VaultID,
		scopeDigest, devices.BodySHA256Hex(projCanon), req.DeviceID, req.TimestampS, req.RequestNonce,
	)
	if err := devices.VerifyRawSignature(pub, req.Alg, msg, req.Signature); err != nil {
		h.writeError(w, &apiError{http.StatusForbidden, "device_proof_invalid", "device proof signature invalid"})
		return
	}
	if err := h.dev.replay.Consume(req.DeviceID, "device.status", req.RequestNonce, now); err != nil {
		h.writeError(w, unauthorized("proof_replayed", "device proof replayed"))
		return
	}
	resp := map[string]any{
		"enforcement_mode":       h.dev.state.Projection.EnforcementMode,
		"enforcement_generation": h.dev.state.Projection.EnforcementGeneration,
		"global_signout_epoch":   h.dev.state.Projection.GlobalSignoutEpoch,
	}
	if isBlockedDevice(&h.dev.state.Projection, req.DeviceID) {
		resp["status"] = devices.DeviceStatusBlocked
	} else if kd, _ := findKnownDevice(&h.dev.state.Projection, req.DeviceID); kd != nil {
		resp["status"] = kd.Status
		if kd.Status == devices.DeviceStatusKnown {
			resp["ui_key_bound"] = kd.UIDeviceID != nil
		}
	} else {
		foundPending := false
		for _, a := range h.dev.state.Projection.PendingAttempts {
			if a.DeviceID == req.DeviceID && (a.Status == devices.AttemptStatusWaiting || a.Status == devices.AttemptStatusConfirmed || a.Status == devices.AttemptStatusRecoveryReady) {
				resp["status"] = devices.DeviceStatusPending
				resp["attempt_id"] = a.AttemptID
				foundPending = true
				break
			}
		}
		if !foundPending {
			resp["status"] = devices.DeviceStatusUnknown
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleUIKeyBindBegin serves POST /v1/devices/ui-key-bind/begin (§5.1 Step 0).
func (h *Handler) handleUIKeyBindBegin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.dev == nil {
		h.writeError(w, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64))
	if err != nil || len(raw) != 0 {
		h.writeError(w, badRequest("ui-key-bind/begin requires an empty body"))
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	cookie, kd, err := h.verifyEnforcedVaultReadLocked(r, nil)
	if err != nil {
		h.writeError(w, err)
		return
	}
	if kd.DeviceKind != devices.DeviceKindBrowser {
		h.writeError(w, badRequest("ui-key-bind/begin is for browser installations only"))
		return
	}
	uiBindNonce := devices.RandomB16()
	nonceHash := devices.UIBindNonceHash(uiBindNonce)
	expStr := devices.FormatUtcSeconds(h.o.Now().Add(devices.UIBindNonceTTL))
	if _, err := h.commitDevicesLocked("device.ui_key_bind.begin", func(p *devices.DevicesProjection, _ time.Time) error {
		dev, _ := findKnownDevice(p, cookie.DeviceID)
		if dev == nil || dev.Status != devices.DeviceStatusKnown {
			return conflict("device_revoked", "device revoked")
		}
		dev.PendingUIBindNonceHash = devices.StrPtr(nonceHash)
		dev.PendingUIBindExpiresAt = devices.StrPtr(expStr)
		return nil
	}, nil); err != nil {
		h.writeError(w, err)
		return
	}
	bindURL := fmt.Sprintf("%s/signin/bind#bind=%s&device=%s", h.dev.uiOrigin, uiBindNonce, cookie.DeviceID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ui_bind_nonce": uiBindNonce,
		"expires_at":    expStr,
		"bind_url":      bindURL,
	})
}

// handleSignedInAttemptReview serves POST /v1/devices/attempts/{attempt_id}/review (§4.3.1 Branch A).
// Strict empty body "", HttpOnly __Host-scro-read v3 + Type C http_v1 purpose:"vault.read",
// works in known+unlocked AND known+locked when live external Fence 3-projection witness matches,
// and returns confirmer fields ONLY when can_confirm == true.
func (h *Handler) handleSignedInAttemptReview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.dev == nil {
		h.writeError(w, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64))
	if err != nil || len(raw) != 0 {
		h.writeError(w, badRequest("signed-in review requires an empty body"))
		return
	}
	attemptID := r.PathValue("attempt_id")
	if _, err := devices.ValidateB16(attemptID); err != nil {
		h.writeError(w, badRequest("invalid attempt_id"))
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	_, kd, err := h.verifyEnforcedVaultReadLocked(r, nil)
	if err != nil {
		h.writeError(w, err)
		return
	}
	att, _ := findPendingAttempt(&h.dev.state.Projection, attemptID)
	if att == nil {
		h.writeError(w, &apiError{http.StatusNotFound, "not_found", "attempt not found"})
		return
	}
	st := h.o.Store.Snapshot()
	now := h.o.Now()
	startedAt, _ := devices.ValidateUtcSeconds(att.StartedAt)
	expiresAt, _ := devices.ValidateUtcSeconds(att.ExpiresAt)
	enrolledAt, _ := devices.ValidateUtcSeconds(kd.EnrolledAt)

	canConfirm := (att.Status == devices.AttemptStatusWaiting || att.Status == devices.AttemptStatusRecoveryReady) &&
		!att.MatchClosed &&
		now.Before(expiresAt) &&
		!enrolledAt.IsZero() && enrolledAt.Before(startedAt) &&
		kd.DeviceID != att.DeviceID

	stopBind, err := devices.StopTargetBinding(
		h.dev.state.Projection.VaultID,
		att.AttemptID,
		att.StartedAt,
		att.InitiatorCredentialID,
		att.DeviceID,
	)
	if err != nil {
		h.writeError(w, err)
		return
	}
	recAvail := att.FallbackAllowed && hasEligibleRecoveryPasskey(st, startedAt, att.InitiatorCredentialID)
	resp := map[string]any{
		"attempt_id":           att.AttemptID,
		"authority_source":     "live_store",
		"can_confirm":          canConfirm,
		"expires_at":           att.ExpiresAt,
		"match_closed":         att.MatchClosed,
		"recovery_available":   recAvail,
		"recovery_eligible_at": att.RecoveryEligibleAt,
		"started_at":           att.StartedAt,
		"status":               att.Status,
		"stop_target_binding":  stopBind,
	}
	if att.OutcomeAt != nil {
		resp["outcome_at"] = *att.OutcomeAt
	}
	if att.OutcomeReason != nil {
		resp["outcome_reason"] = *att.OutcomeReason
	}
	if canConfirm {
		resp["device_kind"] = att.DeviceKind
		resp["label"] = att.Label
		resp["match_generation"] = att.MatchGeneration
		resp["target_device_id"] = att.DeviceID
		resp["target_device_public_key"] = att.DevicePublicKey
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleAttemptStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.dev == nil {
		h.writeError(w, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil || string(bytes.TrimSpace(raw)) != "{}" {
		h.writeError(w, badRequest("attempt status requires {} body"))
		return
	}
	attemptID := r.PathValue("attempt_id")
	hdr, err := devices.ParseCeremonyProofHeader(r.Header.Get("X-Scro-Device-Proof"))
	if err != nil || hdr.Purpose != "device.attempt.read" {
		h.writeError(w, badRequest("invalid ceremony proof header"))
		return
	}
	h.mu.Lock()
	if _, _, err := h.verifyLiveFenceUnfencedLocked(); err != nil {
		h.mu.Unlock()
		h.writeError(w, err)
		return
	}
	att, _ := findPendingAttempt(&h.dev.state.Projection, attemptID)
	if att == nil {
		h.mu.Unlock()
		h.writeError(w, &apiError{http.StatusNotFound, "not_found", "attempt not found"})
		return
	}
	if err := h.verifyAttemptCeremonyProofLocked(hdr, att, raw, devices.ScopeDigestAttemptOp("device.attempt.read", h.dev.state.Projection.VaultID, attemptID)); err != nil {
		h.mu.Unlock()
		h.writeError(w, err)
		return
	}
	actionable := isActionablePendingAttempt(*att, h.o.Now())
	resp := map[string]any{
		"attempt_id":           att.AttemptID,
		"status":               att.Status,
		"match_generation":     att.MatchGeneration,
		"match_closed":         att.MatchClosed,
		"started_at":           att.StartedAt,
		"recovery_eligible_at": att.RecoveryEligibleAt,
		"expires_at":           att.ExpiresAt,
	}
	h.mu.Unlock()
	if actionable {
		resp["has_security_destination"] = h.hasSecurityDestination(r.Context())
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleAttemptCancel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.dev == nil {
		h.writeError(w, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		h.writeError(w, badRequest("invalid body"))
		return
	}
	var body struct {
		OperationID string `json:"operation_id"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		h.writeError(w, badRequest("invalid cancel body"))
		return
	}
	if _, err := devices.ValidateB16(body.OperationID); err != nil {
		h.writeError(w, badRequest("invalid operation_id"))
		return
	}
	attemptID := r.PathValue("attempt_id")
	hdr, err := devices.ParseCeremonyProofHeader(r.Header.Get("X-Scro-Device-Proof"))
	if err != nil || hdr.Purpose != "device.attempt.cancel" {
		h.writeError(w, badRequest("invalid ceremony proof header"))
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, _, err := h.verifyLiveFenceUnfencedLocked(); err != nil {
		h.writeError(w, err)
		return
	}
	att, _ := findPendingAttempt(&h.dev.state.Projection, attemptID)
	if att == nil {
		h.writeError(w, &apiError{http.StatusNotFound, "not_found", "attempt not found"})
		return
	}
	if err := h.verifyAttemptCeremonyProofLocked(hdr, att, raw, devices.ScopeDigestAttemptOp("device.attempt.cancel", h.dev.state.Projection.VaultID, attemptID)); err != nil {
		h.writeError(w, err)
		return
	}
	if att.Status == devices.AttemptStatusCancelled {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "attempt_id": attemptID, "status": devices.AttemptStatusCancelled})
		return
	}
	if att.Status != devices.AttemptStatusWaiting && att.Status != devices.AttemptStatusConfirmed && att.Status != devices.AttemptStatusRecoveryReady {
		h.writeError(w, conflict("attempt_not_cancellable", "attempt cannot be cancelled"))
		return
	}
	if _, err := h.commitDevicesLocked("device.attempt.cancel", func(p *devices.DevicesProjection, now time.Time) error {
		a, _ := findPendingAttempt(p, attemptID)
		if a == nil {
			return &apiError{http.StatusNotFound, "not_found", "attempt not found"}
		}
		a.Status = devices.AttemptStatusCancelled
		a.OutcomeAt = devices.StrPtr(devices.FormatUtcSeconds(now))
		a.OutcomeReason = devices.StrPtr("cancelled")
		h.appendSecurityEvent(p, devices.EventEnrollmentCancelled, devices.StrPtr(attemptID), nil, nil, now)
		return nil
	}, nil); err != nil {
		h.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "attempt_id": attemptID, "status": devices.AttemptStatusCancelled})
}

func (h *Handler) handleAttemptClaim(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.dev == nil {
		h.writeError(w, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		h.writeError(w, badRequest("invalid body"))
		return
	}
	var body struct {
		AttemptID   string `json:"attempt_id"`
		DeviceID    string `json:"device_id"`
		OperationID string `json:"operation_id"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		h.writeError(w, badRequest("invalid claim body"))
		return
	}
	attemptID := r.PathValue("attempt_id")
	if body.AttemptID != attemptID {
		h.writeError(w, badRequest("attempt_id mismatch"))
		return
	}
	if _, err := devices.ValidateB16(body.OperationID); err != nil {
		h.writeError(w, badRequest("invalid operation_id"))
		return
	}
	hdr, err := devices.ParseCeremonyProofHeader(r.Header.Get("X-Scro-Device-Proof"))
	if err != nil || hdr.Purpose != "device.attempt.claim" {
		h.writeError(w, badRequest("invalid ceremony proof header"))
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	liveFence, st, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		h.writeError(w, err)
		return
	}
	att, _ := findPendingAttempt(&h.dev.state.Projection, attemptID)
	if att == nil {
		h.writeError(w, &apiError{http.StatusNotFound, "not_found", "attempt not found"})
		return
	}
	if body.DeviceID != att.DeviceID {
		h.writeError(w, &apiError{http.StatusForbidden, "device_mismatch", "device_id mismatch"})
		return
	}
	if err := h.verifyAttemptCeremonyProofLocked(hdr, att, raw, devices.ScopeDigestAttemptClaim(h.dev.state.Projection.VaultID, attemptID, body.OperationID)); err != nil {
		h.writeError(w, err)
		return
	}

	// Idempotent claim receipt replay with fresh proof if still known
	for _, rec := range h.dev.state.Projection.OperationReceipts {
		if rec.Purpose == "device.attempt.claim" && rec.OperationID == body.OperationID && rec.AttemptID == attemptID && rec.DeviceID == body.DeviceID {
			kd, _ := findKnownDevice(&h.dev.state.Projection, body.DeviceID)
			if kd == nil || kd.Status != devices.DeviceStatusKnown {
				h.writeError(w, conflict("device_revoked", "device revoked"))
				return
			}
			initPK, ok := h.listedByB64(st, att.InitiatorCredentialID)
			if !ok {
				h.writeError(w, conflict("confirmer_revoked", "initiator passkey removed"))
				return
			}
			vb := devices.RandomB16()
			_ = h.setReadCookieV3(w, initPK, kd.DeviceID, liveFence.EnforcementGeneration, kd.DeviceRevocationVersion, h.dev.state.Projection.GlobalSignoutEpoch, vb)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":                        true,
				"attempt_id":                attemptID,
				"device_id":                 kd.DeviceID,
				"vault_binding_id":          vb,
				"ui_key_bound":              kd.UIDeviceID != nil,
				"status":                    "enrolled",
				"enforcement_generation":    liveFence.EnforcementGeneration,
				"device_revocation_version": kd.DeviceRevocationVersion,
				"global_signout_epoch":      h.dev.state.Projection.GlobalSignoutEpoch,
				"signin_handoff_live":       att.SigninNonceHash != nil,
			})
			return
		}
	}

	if att.Status == devices.AttemptStatusBlocked {
		h.writeError(w, conflict("attempt_blocked", "attempt was stopped"))
		return
	}
	if att.Status != devices.AttemptStatusConfirmed {
		h.writeError(w, conflict("attempt_not_confirmed", "attempt is not confirmed"))
		return
	}
	now := h.o.Now()
	if att.ClaimExpiresAt != nil {
		if ce, err := devices.ValidateUtcSeconds(*att.ClaimExpiresAt); err == nil && !now.Before(ce) {
			h.writeError(w, &apiError{http.StatusGone, "claim_expired", "claim window expired"})
			return
		}
	}
	// Recheck confirmer device STILL known + confirmer & initiator passkeys STILL listed (§4.3 #3)
	if att.ConfirmerDeviceID == nil || att.ConfirmerPasskeyID == nil {
		h.writeError(w, conflict("confirmer_revoked", "missing confirmer"))
		return
	}
	confDev, _ := findKnownDevice(&h.dev.state.Projection, *att.ConfirmerDeviceID)
	if confDev == nil || confDev.Status != devices.DeviceStatusKnown ||
		!slices.Contains(liveFence.ActivePasskeyIDs, *att.ConfirmerPasskeyID) ||
		!slices.Contains(liveFence.ActivePasskeyIDs, att.InitiatorCredentialID) {
		h.writeError(w, conflict("confirmer_revoked", "confirmer or passkey is no longer active"))
		return
	}
	initPK, ok := h.listedByB64(st, att.InitiatorCredentialID)
	if !ok {
		h.writeError(w, conflict("confirmer_revoked", "initiator passkey removed"))
		return
	}
	if ae, err := audit.SystemEvent(now, audit.KindDeviceEnrollFinish, map[string]any{
		"attempt_id": attemptID,
		"device_id":  att.DeviceID,
	}); err == nil {
		if err := h.o.Audit.Append(ae); err != nil {
			h.writeError(w, &apiError{http.StatusInternalServerError, "audit_failed", "audit append failed"})
			return
		}
	}
	var uiDevID *string
	var uiDevPub *string
	if att.DeviceKind == devices.DeviceKindIOS {
		uiDevID = devices.StrPtr(att.DeviceID)
		uiDevPub = devices.StrPtr(att.DevicePublicKey)
	}
	if _, err := h.commitDevicesLocked("device.attempt.claim", func(p *devices.DevicesProjection, t time.Time) error {
		a, _ := findPendingAttempt(p, attemptID)
		if a == nil || a.Status != devices.AttemptStatusConfirmed {
			return conflict("attempt_not_confirmed", "attempt state changed")
		}
		a.Status = devices.AttemptStatusEnrolled
		a.OutcomeAt = devices.StrPtr(devices.FormatUtcSeconds(t))
		a.OutcomeReason = devices.StrPtr("enrolled")
		kd := devices.KnownDevice{
			DeviceID:                a.DeviceID,
			DeviceKind:              a.DeviceKind,
			DevicePublicKey:         a.DevicePublicKey,
			DeviceRevocationVersion: "1",
			EnrolledAt:              devices.FormatUtcSeconds(t),
			EnrolledByPasskey:       a.InitiatorCredentialID,
			KeyAlg:                  a.DeviceKeyAlg,
			Label:                   a.Label,
			PairedPasskeyID:         a.PairedPasskeyID,
			PairingGeneration:       a.PairingGeneration,
			Status:                  devices.DeviceStatusKnown,
			UIDeviceID:              uiDevID,
			UIDevicePublicKey:       uiDevPub,
		}
		if existing, idx := findKnownDevice(p, a.DeviceID); existing != nil {
			p.KnownDevices[idx] = kd
		} else {
			p.KnownDevices = append(p.KnownDevices, kd)
		}
		p.OperationReceipts = append(p.OperationReceipts, devices.OperationReceipt{
			Purpose:     "device.attempt.claim",
			OperationID: body.OperationID,
			AttemptID:   attemptID,
			DeviceID:    a.DeviceID,
			StatusCode:  http.StatusOK,
		})
		h.appendSecurityEvent(p, devices.EventEnrollmentFinished, devices.StrPtr(attemptID), nil, nil, t)
		return nil
	}, nil); err != nil {
		h.writeError(w, err)
		return
	}
	vb := devices.RandomB16()
	_ = h.setReadCookieV3(w, initPK, att.DeviceID, h.dev.state.Projection.EnforcementGeneration, "1", h.dev.state.Projection.GlobalSignoutEpoch, vb)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                        true,
		"attempt_id":                attemptID,
		"device_id":                 att.DeviceID,
		"vault_binding_id":          vb,
		"ui_key_bound":              uiDevID != nil,
		"status":                    "enrolled",
		"enforcement_generation":    h.dev.state.Projection.EnforcementGeneration,
		"device_revocation_version": "1",
		"global_signout_epoch":      h.dev.state.Projection.GlobalSignoutEpoch,
		"signin_handoff_live":       att.SigninNonceHash != nil,
	})
}

type pendingAttemptSummary struct {
	AttemptID          string `json:"attempt_id"`
	Status             string `json:"status"`
	DeviceKind         string `json:"device_kind"`
	Label              string `json:"label"`
	StartedAt          string `json:"started_at"`
	RecoveryEligibleAt string `json:"recovery_eligible_at"`
	ExpiresAt          string `json:"expires_at"`
	MatchClosed        bool   `json:"match_closed"`
	CanConfirm         bool   `json:"can_confirm"`
}

func isActionablePendingAttempt(a devices.PendingAttempt, now time.Time) bool {
	if a.Status != devices.AttemptStatusWaiting &&
		a.Status != devices.AttemptStatusRecoveryReady &&
		a.Status != devices.AttemptStatusConfirmed {
		return false
	}
	exp, err := devices.ValidateUtcSeconds(a.ExpiresAt)
	if err != nil || !now.Before(exp) {
		return false
	}
	if a.Status == devices.AttemptStatusConfirmed && a.ClaimExpiresAt != nil {
		ce, err := devices.ValidateUtcSeconds(*a.ClaimExpiresAt)
		if err != nil || !now.Before(ce) {
			return false
		}
	}
	return true
}

func (h *Handler) handleDeviceList(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.dev == nil {
		h.writeError(w, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"})
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, _, err := h.verifyLiveFenceUnfencedLocked(); err != nil {
		h.writeError(w, err)
		return
	}
	p := h.dev.state.Projection
	now := h.o.Now()
	var callerDev *devices.KnownDevice
	enforced := h.dev.isEnforced()
	if enforced {
		if cookie, ok := h.parseReadCookieV3(r); ok {
			callerDev, _ = findKnownDevice(&p, cookie.DeviceID)
		}
	}
	pending := []pendingAttemptSummary{}
	for _, a := range p.PendingAttempts {
		if !isActionablePendingAttempt(a, now) {
			continue
		}
		canConfirm := (a.Status == devices.AttemptStatusWaiting || a.Status == devices.AttemptStatusRecoveryReady) && !a.MatchClosed
		if enforced {
			if callerDev == nil || callerDev.Status != devices.DeviceStatusKnown {
				canConfirm = false
			} else {
				startedAt, serr := devices.ValidateUtcSeconds(a.StartedAt)
				enrolledAt, eerr := devices.ValidateUtcSeconds(callerDev.EnrolledAt)
				canConfirm = canConfirm && serr == nil && eerr == nil && !enrolledAt.IsZero() && enrolledAt.Before(startedAt) && callerDev.DeviceID != a.DeviceID
			}
		}
		pending = append(pending, pendingAttemptSummary{
			AttemptID:          a.AttemptID,
			Status:             a.Status,
			DeviceKind:         a.DeviceKind,
			Label:              a.Label,
			StartedAt:          a.StartedAt,
			RecoveryEligibleAt: a.RecoveryEligibleAt,
			ExpiresAt:          a.ExpiresAt,
			MatchClosed:        a.MatchClosed,
			CanConfirm:         canConfirm,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"vault_id":               p.VaultID,
		"enforcement_mode":       p.EnforcementMode,
		"enforcement_generation": p.EnforcementGeneration,
		"global_signout_epoch":   p.GlobalSignoutEpoch,
		"known_devices":          p.KnownDevices,
		"blocked_devices":        p.BlockedDevices,
		"pending_attempts":       pending,
	})
}

func (h *Handler) verifyAttemptCeremonyProofLocked(hdr devices.CeremonyProofHeader, att *devices.PendingAttempt, rawBody []byte, wantScopeDigest string) error {
	if hdr.DeviceID != att.DeviceID || hdr.ScopeDigestB32 != wantScopeDigest {
		return &apiError{http.StatusForbidden, "device_proof_invalid", "ceremony proof binding mismatch"}
	}
	if err := devices.ValidateKeyAlgForKind(att.DeviceKind, hdr.Alg); err != nil {
		return badRequest("wrong proof algorithm for device kind")
	}
	now := h.o.Now()
	if _, err := devices.CheckTimestampWindow(hdr.TimestampS, now); err != nil {
		return unauthorized("proof_expired", "device proof expired")
	}
	if h.dev.replay.Seen(hdr.DeviceID, hdr.Purpose, hdr.RequestNonce, now) {
		return unauthorized("proof_replayed", "device proof replayed")
	}
	pub, _, err := devices.ParsePublicKey(att.DeviceKeyAlg, att.DevicePublicKey)
	if err != nil {
		return &apiError{http.StatusForbidden, "device_proof_invalid", "stored attempt key invalid"}
	}
	msg := devices.BuildMessage1(
		hdr.Alg, hdr.Purpose, h.dev.vaultOrigin, h.dev.uiOrigin, h.dev.state.Projection.VaultID,
		hdr.ScopeDigestB32, devices.BodySHA256Hex(rawBody), hdr.DeviceID, hdr.TimestampS, hdr.RequestNonce,
	)
	if err := devices.VerifyRawSignature(pub, hdr.Alg, msg, hdr.Signature); err != nil {
		return &apiError{http.StatusForbidden, "device_proof_invalid", "device proof signature invalid"}
	}
	if err := h.dev.replay.Consume(hdr.DeviceID, hdr.Purpose, hdr.RequestNonce, now); err != nil {
		return unauthorized("proof_replayed", "device proof replayed")
	}
	return nil
}

func (h *Handler) listedByB64(st store.State, credIDB64 string) (store.Passkey, bool) {
	for _, p := range st.Passkeys {
		if devices.EncodeB64u(p.CredentialID) == credIDB64 && !st.RemovedWhileLocked(p.CredentialID) {
			return p, true
		}
	}
	return store.Passkey{}, false
}

// SweepExpiredAttempts transitions expired pending attempts atomically under Handler.mu (§4.2 #7).
func (h *Handler) SweepExpiredAttempts() {
	if h.dev == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dev.fenced || h.dev.setupInterrupted || h.dev.fenceUncertain || h.dev.state == nil {
		return
	}
	now := h.o.Now()
	hasExpired := false
	for _, a := range h.dev.state.Projection.PendingAttempts {
		if a.Status == devices.AttemptStatusWaiting || a.Status == devices.AttemptStatusConfirmed || a.Status == devices.AttemptStatusRecoveryReady {
			if exp, err := devices.ValidateUtcSeconds(a.ExpiresAt); err == nil && !now.Before(exp) {
				hasExpired = true
				break
			}
		}
	}
	if !hasExpired {
		return
	}
	_, _ = h.commitDevicesLocked("device.attempt.expire", func(p *devices.DevicesProjection, t time.Time) error {
		for i := range p.PendingAttempts {
			a := &p.PendingAttempts[i]
			if a.Status == devices.AttemptStatusWaiting || a.Status == devices.AttemptStatusConfirmed || a.Status == devices.AttemptStatusRecoveryReady {
				if exp, err := devices.ValidateUtcSeconds(a.ExpiresAt); err == nil && !t.Before(exp) {
					a.Status = devices.AttemptStatusExpired
					a.OutcomeAt = devices.StrPtr(devices.FormatUtcSeconds(t))
					a.OutcomeReason = devices.StrPtr("expired")
					h.appendSecurityEvent(p, devices.EventEnrollmentExpired, devices.StrPtr(a.AttemptID), nil, nil, t)
				}
			}
		}
		return nil
	}, nil)
}

// --- R21 Action Structs & Validators (§3–§5) ---

type deviceEnrollInitialStartAction struct {
	kindField
	VaultID           string  `json:"vault_id"`
	DeviceID          string  `json:"device_id"`
	DeviceKeyAlg      string  `json:"device_key_alg"`
	DevicePublicKey   string  `json:"device_public_key"`
	DeviceKind        string  `json:"device_kind"`
	Label             string  `json:"label"`
	PairedPasskeyID   *string `json:"paired_passkey_id,omitempty"`
	PairingGeneration *string `json:"pairing_generation,omitempty"`
}

func (a *deviceEnrollInitialStartAction) check(limits) error {
	if err := devices.ValidateHex64(a.VaultID); err != nil {
		return errors.New("invalid vault_id")
	}
	if err := devices.ValidateKeyAlgForKind(a.DeviceKind, a.DeviceKeyAlg); err != nil {
		return err
	}
	_, rawPub, err := devices.ParsePublicKey(a.DeviceKeyAlg, a.DevicePublicKey)
	if err != nil {
		return err
	}
	if devices.ComputeDeviceID(rawPub) != a.DeviceID {
		return errors.New("device_id does not match device_public_key")
	}
	if err := checkName(a.Label); err != nil {
		return err
	}
	if (a.PairedPasskeyID != nil) != (a.PairingGeneration != nil) {
		return errors.New("paired_passkey_id and pairing_generation must be provided together")
	}
	if a.PairingGeneration != nil {
		if _, err := devices.ValidateDPlus(*a.PairingGeneration); err != nil {
			return errors.New("invalid pairing_generation")
		}
	}
	return nil
}

type deviceEnrollStartAction struct {
	kindField
	VaultID           string  `json:"vault_id"`
	DeviceID          string  `json:"device_id"`
	DeviceKeyAlg      string  `json:"device_key_alg,omitempty"`
	DevicePublicKey   string  `json:"device_public_key"`
	DeviceKind        string  `json:"device_kind"`
	Label             string  `json:"label"`
	SigninNonceHash   *string `json:"signin_nonce_hash,omitempty"`
	PairedPasskeyID   *string `json:"paired_passkey_id,omitempty"`
	PairingGeneration *string `json:"pairing_generation,omitempty"`
}

func (a *deviceEnrollStartAction) effectiveAlg() string {
	if a.DeviceKeyAlg != "" {
		return a.DeviceKeyAlg
	}
	if a.DeviceKind == devices.DeviceKindIOS {
		return devices.AlgES256
	}
	return ""
}

func (a *deviceEnrollStartAction) check(limits) error {
	if err := devices.ValidateHex64(a.VaultID); err != nil {
		return errors.New("invalid vault_id")
	}
	alg := a.effectiveAlg()
	if err := devices.ValidateKeyAlgForKind(a.DeviceKind, alg); err != nil {
		return err
	}
	_, rawPub, err := devices.ParsePublicKey(alg, a.DevicePublicKey)
	if err != nil {
		return err
	}
	if devices.ComputeDeviceID(rawPub) != a.DeviceID {
		return errors.New("device_id does not match device_public_key")
	}
	if err := checkName(a.Label); err != nil {
		return err
	}
	if a.SigninNonceHash != nil {
		if _, err := devices.ValidateB32(*a.SigninNonceHash); err != nil {
			return errors.New("invalid signin_nonce_hash")
		}
	}
	if (a.PairedPasskeyID != nil) != (a.PairingGeneration != nil) {
		return errors.New("paired_passkey_id and pairing_generation must be provided together")
	}
	if a.PairingGeneration != nil {
		if _, err := devices.ValidateDPlus(*a.PairingGeneration); err != nil {
			return errors.New("invalid pairing_generation")
		}
	}
	return nil
}

type deviceAttemptRefreshAction struct {
	kindField
	VaultID   string `json:"vault_id"`
	AttemptID string `json:"attempt_id"`
	DeviceID  string `json:"device_id"`
}

func (a *deviceAttemptRefreshAction) check(limits) error {
	if err := devices.ValidateHex64(a.VaultID); err != nil {
		return errors.New("invalid vault_id")
	}
	if _, err := devices.ValidateB16(a.AttemptID); err != nil {
		return errors.New("invalid attempt_id")
	}
	if _, err := devices.ValidateB32(a.DeviceID); err != nil {
		return errors.New("invalid device_id")
	}
	return nil
}

type deviceEnrollConfirmAction struct {
	kindField
	VaultID               string `json:"vault_id"`
	AttemptID             string `json:"attempt_id"`
	OperationID           string `json:"operation_id"`
	TargetDeviceID        string `json:"target_device_id"`
	TargetDevicePublicKey string `json:"target_device_public_key"`
	ConfirmerDeviceID     string `json:"confirmer_device_id"`
	MatchGeneration       string `json:"match_generation"`
}

func (a *deviceEnrollConfirmAction) check(limits) error {
	if err := devices.ValidateHex64(a.VaultID); err != nil {
		return errors.New("invalid vault_id")
	}
	if _, err := devices.ValidateB16(a.AttemptID); err != nil {
		return errors.New("invalid attempt_id")
	}
	if _, err := devices.ValidateB16(a.OperationID); err != nil {
		return errors.New("invalid operation_id")
	}
	if _, err := devices.ValidateB32(a.TargetDeviceID); err != nil {
		return errors.New("invalid target_device_id")
	}
	if _, err := devices.ValidateB32(a.ConfirmerDeviceID); err != nil {
		return errors.New("invalid confirmer_device_id")
	}
	if _, err := devices.ValidateDPlus(a.MatchGeneration); err != nil {
		return errors.New("invalid match_generation")
	}
	if a.TargetDevicePublicKey == "" {
		return errors.New("target_device_public_key is required")
	}
	return nil
}

type deviceEnrollRecoverAction struct {
	kindField
	VaultID         string `json:"vault_id"`
	AttemptID       string `json:"attempt_id"`
	DeviceID        string `json:"device_id"`
	DevicePublicKey string `json:"device_public_key"`
}

func (a *deviceEnrollRecoverAction) check(limits) error {
	if err := devices.ValidateHex64(a.VaultID); err != nil {
		return errors.New("invalid vault_id")
	}
	if _, err := devices.ValidateB16(a.AttemptID); err != nil {
		return errors.New("invalid attempt_id")
	}
	if _, err := devices.ValidateB32(a.DeviceID); err != nil {
		return errors.New("invalid device_id")
	}
	if a.DevicePublicKey == "" {
		return errors.New("device_public_key is required")
	}
	return nil
}

type deviceReviewReadAction struct {
	kindField
	VaultID   string `json:"vault_id"`
	AttemptID string `json:"attempt_id"`
}

func (a *deviceReviewReadAction) check(limits) error {
	if err := devices.ValidateHex64(a.VaultID); err != nil {
		return errors.New("invalid vault_id")
	}
	if _, err := devices.ValidateB16(a.AttemptID); err != nil {
		return errors.New("invalid attempt_id")
	}
	return nil
}

type deviceEnrollStopAction struct {
	kindField
	VaultID           string `json:"vault_id"`
	AttemptID         string `json:"attempt_id"`
	StopTargetBinding string `json:"stop_target_binding"`
	OperationID       string `json:"operation_id"`
}

func (a *deviceEnrollStopAction) check(limits) error {
	if err := devices.ValidateHex64(a.VaultID); err != nil {
		return errors.New("invalid vault_id")
	}
	if _, err := devices.ValidateB16(a.AttemptID); err != nil {
		return errors.New("invalid attempt_id")
	}
	if err := devices.ValidateHex64(a.StopTargetBinding); err != nil {
		return errors.New("invalid stop_target_binding")
	}
	if _, err := devices.ValidateB16(a.OperationID); err != nil {
		return errors.New("invalid operation_id")
	}
	return nil
}

type deviceForgetAction struct {
	kindField
	VaultID     string `json:"vault_id"`
	DeviceID    string `json:"device_id"`
	OperationID string `json:"operation_id"`
}

func (a *deviceForgetAction) check(limits) error {
	if err := devices.ValidateHex64(a.VaultID); err != nil {
		return errors.New("invalid vault_id")
	}
	if _, err := devices.ValidateB32(a.DeviceID); err != nil {
		return errors.New("invalid device_id")
	}
	if _, err := devices.ValidateB16(a.OperationID); err != nil {
		return errors.New("invalid operation_id")
	}
	return nil
}

type sessionEndAllAction struct {
	kindField
	VaultID     string `json:"vault_id"`
	OperationID string `json:"operation_id"`
}

func (a *sessionEndAllAction) check(limits) error {
	if err := devices.ValidateHex64(a.VaultID); err != nil {
		return errors.New("invalid vault_id")
	}
	if _, err := devices.ValidateB16(a.OperationID); err != nil {
		return errors.New("invalid operation_id")
	}
	return nil
}

type deviceUIKeyRebindAction struct {
	kindField
	VaultID     string `json:"vault_id"`
	DeviceID    string `json:"device_id"`
	OperationID string `json:"operation_id"`
}

func (a *deviceUIKeyRebindAction) check(limits) error {
	if err := devices.ValidateHex64(a.VaultID); err != nil {
		return errors.New("invalid vault_id")
	}
	if _, err := devices.ValidateB32(a.DeviceID); err != nil {
		return errors.New("invalid device_id")
	}
	if _, err := devices.ValidateB16(a.OperationID); err != nil {
		return errors.New("invalid operation_id")
	}
	return nil
}

type vaultResetEnrollAction struct {
	kindField
	VaultID           string  `json:"vault_id"`
	ResetAuthDigest   string  `json:"reset_auth_digest"`
	DeviceID          string  `json:"device_id"`
	DeviceKeyAlg      string  `json:"device_key_alg"`
	DevicePublicKey   string  `json:"device_public_key"`
	DeviceKind        string  `json:"device_kind"`
	PairedPasskeyID   *string `json:"paired_passkey_id,omitempty"`
	PairingGeneration *string `json:"pairing_generation,omitempty"`
}

func (a *vaultResetEnrollAction) check(limits) error {
	if err := devices.ValidateHex64(a.VaultID); err != nil {
		return errors.New("invalid vault_id")
	}
	if err := devices.ValidateHex64(a.ResetAuthDigest); err != nil {
		return errors.New("invalid reset_auth_digest")
	}
	if err := devices.ValidateKeyAlgForKind(a.DeviceKind, a.DeviceKeyAlg); err != nil {
		return err
	}
	_, rawPub, err := devices.ParsePublicKey(a.DeviceKeyAlg, a.DevicePublicKey)
	if err != nil {
		return err
	}
	if devices.ComputeDeviceID(rawPub) != a.DeviceID {
		return errors.New("device_id does not match device_public_key")
	}
	if (a.PairedPasskeyID != nil) != (a.PairingGeneration != nil) {
		return errors.New("paired_passkey_id and pairing_generation must be provided together")
	}
	if a.PairingGeneration != nil {
		if _, err := devices.ValidateDPlus(*a.PairingGeneration); err != nil {
			return errors.New("invalid pairing_generation")
		}
	}
	return nil
}

// --- R21 Action Execution Handlers (§2.2, §3, §4, §5) ---

// r21VaultSetup executes the atomic recoverable 5-step R21 first-passkey setup (§3.1–§3.2).
// Holds Handler.mu. Returns (response, passkeyID, deviceID, vaultBindingID, err).
func (h *Handler) r21VaultSetup(a parsedAction, body *setupAction, req *actionRequest) (any, []byte, string, string, error) {
	if h.dev.setupInterrupted {
		return nil, nil, "", "", &apiError{http.StatusServiceUnavailable, "setup_interrupted", "previous setup was interrupted; run scro-proxy recover-setup"}
	}
	if body.SetupAuthDigest == "" || body.DeviceID == "" || body.DeviceKeyAlg == "" || body.DevicePublicKey == "" || body.DeviceKind == "" {
		return nil, nil, "", "", badRequest("R21 vault.setup requires setup_auth_digest, device_id, device_key_alg, device_public_key and device_kind")
	}
	if req.DeviceProof == nil {
		return nil, nil, "", "", badRequest("R21 vault.setup requires device_proof")
	}
	if err := devices.ValidateKeyAlgForKind(body.DeviceKind, body.DeviceKeyAlg); err != nil {
		return nil, nil, "", "", badRequest(err.Error())
	}
	pub, rawPub, err := devices.ParsePublicKey(body.DeviceKeyAlg, body.DevicePublicKey)
	if err != nil || devices.ComputeDeviceID(rawPub) != body.DeviceID {
		return nil, nil, "", "", badRequest("invalid device public key or device_id")
	}
	vaultIDSum := sha256.Sum256(body.VaultCheck)
	vaultID := hex.EncodeToString(vaultIDSum[:])

	var pk webauthn.Passkey
	var claimExpiry time.Time
	var hostedOp *devices.HostedClaimOp
	var admittedAt time.Time

	err = h.redeem(a, req, func(challenge []byte) error {
		if h.o.Vault.State() != vault.Uninitialized {
			return conflict("already_set_up", "the vault is already set up")
		}
		admittedAt = h.o.Now()
		if h.o.HostedClaim == nil {
			if err := h.checkSetupCodeLocked(*req.SetupCode); err != nil {
				return err
			}
		} else {
			setup, links, herr := h.hostedSetupLocked()
			if herr != nil {
				return herr
			}
			if setup {
				return conflict("already_set_up", "the vault is already set up")
			}
			if len(links) == 0 {
				return claimRefused()
			}
			active := links[len(links)-1]
			sum := sha256.Sum256([]byte(*req.SetupCode))
			if subtle.ConstantTimeCompare([]byte(active.Hash), []byte(hex.EncodeToString(sum[:]))) != 1 {
				return claimRefused()
			}
			claimExpiry = active.ExpiresAt
			if !admittedAt.Before(claimExpiry) {
				return &apiError{http.StatusGone, "claim_expired", "hosted setup claim expired"}
			}
			kind := "create"
			if len(links) > 1 {
				kind = "rotate"
			}
			hostedOp = &devices.HostedClaimOp{
				Kind:        kind,
				OperationID: active.OperationID,
				ClaimHash:   active.Hash,
				Generation:  uint64(len(links)),
				Deadline:    devices.FormatUtcSeconds(active.ExpiresAt),
			}
		}
		wantAuthDigest := devices.SetupAuthDigest(*req.SetupCode)
		if subtle.ConstantTimeCompare([]byte(wantAuthDigest), []byte(body.SetupAuthDigest)) != 1 {
			return &apiError{http.StatusForbidden, "setup_code", "setup_auth_digest does not match setup_code"}
		}
		scopeDigest := devices.EncodeB64u(challenge)
		if err := h.verifyActionDeviceProof(KindVaultSetup, vaultID, scopeDigest, devices.BodySHA256Hex(a.canonical), body.DeviceID, body.DeviceKind, pub, req.DeviceProof, true); err != nil {
			return err
		}
		var verr error
		pk, verr = h.verifyNewPasskey(challenge, body.CredentialID, body.PublicKey, body.Alg, req)
		return verr
	})
	if err != nil {
		return nil, nil, "", "", err
	}

	// Build exact final state.json and devices.json projections BEFORE Step 1 so
	// setup-intent.json commits to the exact final hashes (ZERO post-CAS mutation!).
	curState := h.o.Store.Snapshot()
	nextState := curState.Clone()
	stored := newStoredPasskey(pk, body.Name, body.PRFSalt, body.WrappedVaultKey, nil, admittedAt)
	stored.MAC = req.PasskeyMAC
	nextState.VaultCheck = slices.Clone(body.VaultCheck)
	nextState.Passkeys = []store.Passkey{stored}
	nextState.StateSeq = 1
	nextState.SignedWhileLocked = nil

	var uiDevID *string
	var uiDevPub *string
	if body.DeviceKind == devices.DeviceKindIOS {
		uiDevID = devices.StrPtr(body.DeviceID)
		uiDevPub = devices.StrPtr(body.DevicePublicKey)
	}
	nextProj := devices.DevicesProjection{
		V:                     1,
		VaultID:               vaultID,
		EnforcementMode:       devices.ModeEnforced,
		EnforcementGeneration: "1",
		FenceSeq:              "1",
		GlobalSignoutEpoch:    "1",
		KnownDevices: []devices.KnownDevice{
			{
				DeviceID:                body.DeviceID,
				DeviceKind:              body.DeviceKind,
				DevicePublicKey:         body.DevicePublicKey,
				DeviceRevocationVersion: "1",
				EnrolledAt:              devices.FormatUtcSeconds(admittedAt),
				EnrolledByPasskey:       devices.EncodeB64u(pk.CredentialID),
				KeyAlg:                  body.DeviceKeyAlg,
				Label:                   body.Name,
				Status:                  devices.DeviceStatusKnown,
				UIDeviceID:              uiDevID,
				UIDevicePublicKey:       uiDevPub,
			},
		},
		CommitWatermarks: devices.CommitWatermarks{
			NextCommitSeq:            "1",
			ContiguousAckedCommitSeq: "0",
			GCFloorCommitSeq:         "0",
			GCFloorDigestChain:       devices.CommitChainGenesis(vaultID),
			MaxRevSeq:                "0",
		},
	}
	nextProj.Normalize()

	_, stH, err := devices.VaultStateProjectionSHA256(nextState.VaultStateProjection())
	if err != nil {
		return nil, pk.CredentialID, "", "", err
	}
	_, ldH, err := devices.LockedDefensesProjectionSHA256(nextState.LockedDefensesProjection())
	if err != nil {
		return nil, pk.CredentialID, "", "", err
	}
	_, devH, err := devices.DevicesStoreProjectionSHA256(&nextProj)
	if err != nil {
		return nil, pk.CredentialID, "", "", err
	}
	_, targetW, err := devices.ComputeWitness(vaultID, "1", "1", devices.ZeroWitnessHash, stH, ldH, devH)
	if err != nil {
		return nil, pk.CredentialID, "", "", err
	}

	h.hostedSetupUncertain = h.o.HostedClaim != nil

	// Step 1: Write durable setup-intent.json (ZERO raw secrets)
	intent := &devices.IntentFile{
		AdmittedAt:                   devices.FormatUtcSeconds(admittedAt),
		CreatedAt:                    devices.FormatUtcSeconds(admittedAt),
		DeviceID:                     body.DeviceID,
		ExpectedDevicesStoreSHA256:   devH,
		ExpectedLockedDefensesSHA256: ldH,
		ExpectedVaultStateSHA256:     stH,
		HostedClaimOp:                hostedOp,
		OpKind:                       KindVaultSetup,
		PrevWitnessHash:              devices.ZeroWitnessHash,
		SetupAuthDigest:              body.SetupAuthDigest,
		TargetFenceSeq:               "1",
		TargetWitnessHash:            targetW,
		VaultID:                      vaultID,
	}
	if err := devices.WriteIntentFile(h.dev.dataDir, devices.SetupIntentFile, intent); err != nil {
		return nil, pk.CredentialID, "", "", err
	}
	if h.dev.hooks != nil && h.dev.hooks.AfterSetupIntent != nil {
		return nil, pk.CredentialID, "", "", h.dev.hooks.AfterSetupIntent
	}

	// Step 2: Append vault.setup to append-only audit.jsonl
	if err := h.recordEntry(a, pk.CredentialID, req, audit.Entry{Time: admittedAt, Assertion: req.Possession}); err != nil {
		return nil, pk.CredentialID, "", "", err
	}
	if h.dev.hooks != nil && h.dev.hooks.AfterSetupAudit != nil {
		return nil, pk.CredentialID, "", "", h.dev.hooks.AfterSetupAudit
	}

	// Step 3: Commit exact final devices.json AND state.json (preserving HostedClaims)
	nextFile := &devices.DevicesFile{
		Projection:      nextProj,
		PrevWitnessHash: devices.ZeroWitnessHash,
		WitnessHash:     targetW,
	}
	if err := devices.WriteDevicesFile(h.dev.dataDir, h.dev.deviceMetaKey, nextFile); err != nil {
		return nil, pk.CredentialID, "", "", err
	}
	if h.dev.hooks != nil && h.dev.hooks.AfterSetupDevices != nil {
		return nil, pk.CredentialID, "", "", h.dev.hooks.AfterSetupDevices
	}
	if err := h.o.Store.Update(func(st *store.State) error {
		if st.VaultCheck != nil {
			return conflict("already_set_up", "the vault is already set up")
		}
		st.VaultCheck = nextState.VaultCheck
		st.Passkeys = nextState.Passkeys
		st.StateSeq = nextState.StateSeq
		st.SignedWhileLocked = nil
		return nil
	}); err != nil {
		return nil, pk.CredentialID, "", "", err
	}
	if h.dev.hooks != nil && h.dev.hooks.AfterSetupState != nil {
		return nil, pk.CredentialID, "", "", h.dev.hooks.AfterSetupState
	}

	// Step 4: Atomic external Fence CAS (expected_fence_seq "0")
	nextFence, err := h.dev.buildFenceRecord(nextState, &nextProj, devices.ZeroWitnessHash, stH, ldH, devH, targetW, "1", admittedAt)
	if err != nil {
		h.dev.fenceUncertain = true
		return nil, pk.CredentialID, "", "", &apiError{http.StatusServiceUnavailable, "fence_uncertain", "failed to build fence record"}
	}
	if err := h.dev.fence.CompareAndSwap("0", devices.ZeroWitnessHash, nextFence); err != nil {
		h.dev.fenceUncertain = true
		return nil, pk.CredentialID, "", "", &apiError{http.StatusServiceUnavailable, "fence_uncertain", "external witness fence CAS failed"}
	}
	_ = h.dev.journal.EnsureInitialized(vaultID, "1", "1")
	if h.dev.hooks != nil && h.dev.hooks.AfterSetupCAS != nil {
		return nil, pk.CredentialID, "", "", h.dev.hooks.AfterSetupCAS
	}

	// Step 5: Delete setup-intent.json, transition Vault.Setup, clear setup code/uncertain.
	_ = devices.RemoveIntentFile(h.dev.dataDir, devices.SetupIntentFile)
	if err := h.o.Vault.Setup(body.VaultCheck); err != nil {
		return nil, pk.CredentialID, "", "", err
	}
	h.setup = setupCode{}
	h.hostedSetupUncertain = false
	h.dev.state = nextFile

	vb := devices.RandomB16()
	resp := map[string]any{
		"ok":                        true,
		"vault_id":                  vaultID,
		"device_id":                 body.DeviceID,
		"vault_binding_id":          vb,
		"ui_key_bound":              uiDevID != nil,
		"enforcement_mode":          devices.ModeEnforced,
		"enforcement_generation":    "1",
		"device_revocation_version": "1",
		"global_signout_epoch":      "1",
	}
	return resp, pk.CredentialID, body.DeviceID, vb, nil
}

// deviceEnrollInitialStart handles staged first-device enrollment (§4.1).
func (h *Handler) deviceEnrollInitialStart(a parsedAction, body *deviceEnrollInitialStartAction, req *actionRequest, signer store.Passkey, challenge []byte) (any, error) {
	if h.dev == nil {
		return nil, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"}
	}
	if err := h.requireUnlocked(); err != nil {
		return nil, err
	}
	if !signer.Unlocks() {
		return nil, &apiError{http.StatusForbidden, "approves_only", "initial staged enrollment requires an unlocking passkey"}
	}
	liveFence, st, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return nil, err
	}
	if liveFence.EnforcementMode != devices.ModeStaged {
		return nil, conflict("not_staged", "device.enroll.initial_start is only allowed in staged mode")
	}
	if body.VaultID != h.dev.state.Projection.VaultID {
		return nil, conflict("vault_id_mismatch", "vault_id mismatch")
	}
	if isBlockedDevice(&h.dev.state.Projection, body.DeviceID) {
		return nil, &apiError{http.StatusForbidden, "device_blocked", "device is permanently blocked"}
	}
	// Require at least one active C268 recovery passkey
	hasRec := false
	for _, p := range st.Passkeys {
		if !st.RemovedWhileLocked(p.CredentialID) && p.RecoveryEligible() && p.Recovery != nil {
			hasRec = true
			break
		}
	}
	if !hasRec {
		return nil, conflict("recovery_passkey_required", "an active recovery passkey is required before staged enrollment")
	}
	// Staged iOS anti-downgrade rule (§4.1)
	if err := checkPairingRules(body.DeviceKind, body.PairedPasskeyID, body.PairingGeneration, signer, st, liveFence.EnforcementGeneration); err != nil {
		return nil, err
	}
	pub, _, err := devices.ParsePublicKey(body.DeviceKeyAlg, body.DevicePublicKey)
	if err != nil {
		return nil, badRequest("invalid device public key")
	}
	if err := h.verifyActionDeviceProof(KindDeviceEnrollInitialStart, body.VaultID, devices.EncodeB64u(challenge), devices.BodySHA256Hex(a.canonical), body.DeviceID, body.DeviceKind, pub, req.DeviceProof, true); err != nil {
		return nil, err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, err
	}
	attemptID := devices.RandomB16()
	now := h.o.Now()
	startedAt := devices.FormatUtcSeconds(now)
	recAt := devices.FormatUtcSeconds(now.Add(devices.RecoveryDelay))
	expAt := devices.FormatUtcSeconds(now.Add(devices.AttemptLifetime))
	if _, err := h.commitDevicesLocked(KindDeviceEnrollInitialStart, func(p *devices.DevicesProjection, t time.Time) error {
		p.PendingAttempts = append(p.PendingAttempts, devices.PendingAttempt{
			AttemptID:             attemptID,
			DeviceID:              body.DeviceID,
			DeviceKeyAlg:          body.DeviceKeyAlg,
			DeviceKind:            body.DeviceKind,
			DevicePublicKey:       body.DevicePublicKey,
			ExpiresAt:             expAt,
			FallbackAllowed:       true,
			InitiatorCredentialID: devices.EncodeB64u(signer.CredentialID),
			Label:                 body.Label,
			MatchClosed:           false,
			MatchGeneration:       "1",
			Mode:                  "initial_staged",
			PairedPasskeyID:       body.PairedPasskeyID,
			PairingGeneration:     body.PairingGeneration,
			RecoveryEligibleAt:    recAt,
			StartedAt:             startedAt,
			Status:                devices.AttemptStatusWaiting,
		})
		h.appendSecurityEvent(p, devices.EventEnrollmentOpened, devices.StrPtr(attemptID), devices.StrPtr(recAt), devices.StrPtr(expAt), t)
		return nil
	}, func(s *store.State) error {
		setSignCount(s, signer)
		return s.Seal(h.o.Vault)
	}); err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":                   true,
		"attempt_id":           attemptID,
		"status":               devices.AttemptStatusWaiting,
		"started_at":           startedAt,
		"recovery_eligible_at": recAt,
		"expires_at":           expAt,
	}, nil
}

func checkPairingRules(deviceKind string, pairedPasskeyID, pairingGen *string, signer store.Passkey, st store.State, _ string) error {
	signerIsApp := len(signer.UnwrapKey) > 0
	if signerIsApp && deviceKind != devices.DeviceKindIOS {
		return badRequest("an app passkey cannot enroll a browser device")
	}
	if deviceKind == devices.DeviceKindIOS {
		if pairedPasskeyID == nil || pairingGen == nil {
			return &apiError{http.StatusForbidden, "paired_passkey_required", "iOS enrollment requires paired_passkey_id and pairing_generation"}
		}
		if *pairedPasskeyID != devices.EncodeB64u(signer.CredentialID) || !signerIsApp {
			return &apiError{http.StatusForbidden, "paired_passkey_mismatch", "paired_passkey_id must match the admitted app passkey assertion"}
		}
		// Ensure pairing_generation matches current admitted app passkey generation (positive integer; "1" or higher matching passkey count)
		genVal, err := devices.ValidateDPlus(*pairingGen)
		if err != nil || genVal == 0 {
			return &apiError{http.StatusForbidden, "paired_passkey_mismatch", "invalid pairing_generation"}
		}
		// Check whether an expected pairing generation is recorded on the passkey offer status or default 1
		expectedGen := uint64(1)
		for _, os := range st.PasskeyOfferStatuses {
			if os.State == store.OfferAdmitted && bytes.Equal(os.CredentialID, signer.CredentialID) {
				expectedGen++
			}
		}
		if expectedGen > 1 {
			expectedGen--
		}
		if genVal != expectedGen {
			return &apiError{http.StatusForbidden, "paired_passkey_mismatch", "pairing_generation does not match current admitted app passkey"}
		}
	}
	return nil
}

// deviceEnrollStart handles enforced new-device enrollment start / lost-start resume (§4.2 #3).
func (h *Handler) deviceEnrollStart(a parsedAction, body *deviceEnrollStartAction, req *actionRequest, signer store.Passkey, challenge []byte) (any, error) {
	if h.dev == nil {
		return nil, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"}
	}
	liveFence, st, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return nil, err
	}
	if body.VaultID != h.dev.state.Projection.VaultID {
		return nil, conflict("vault_id_mismatch", "vault_id mismatch")
	}
	if isBlockedDevice(&h.dev.state.Projection, body.DeviceID) {
		return nil, &apiError{http.StatusForbidden, "device_blocked", "this installation is permanently blocked"}
	}
	if err := checkPairingRules(body.DeviceKind, body.PairedPasskeyID, body.PairingGeneration, signer, st, liveFence.EnforcementGeneration); err != nil {
		return nil, err
	}
	alg := body.effectiveAlg()
	pub, _, err := devices.ParsePublicKey(alg, body.DevicePublicKey)
	if err != nil {
		return nil, badRequest("invalid device public key")
	}
	if err := h.verifyActionDeviceProof(KindDeviceEnrollStart, body.VaultID, devices.EncodeB64u(challenge), devices.BodySHA256Hex(a.canonical), body.DeviceID, body.DeviceKind, pub, req.DeviceProof, true); err != nil {
		return nil, err
	}
	now := h.o.Now()
	signerB64 := devices.EncodeB64u(signer.CredentialID)

	// Check existing active pending attempt for this initiator passkey
	for _, att := range h.dev.state.Projection.PendingAttempts {
		if att.InitiatorCredentialID == signerB64 && (att.Status == devices.AttemptStatusWaiting || att.Status == devices.AttemptStatusRecoveryReady) {
			if att.DeviceID != body.DeviceID {
				return nil, conflict("attempt_already_pending", "this passkey already has a pending enrollment attempt for another device")
			}
			// Lost-start resume: preserve started_at / recovery_eligible_at / expires_at!
			if att.MatchClosed || att.WrongMatchCount >= devices.MatchMaxWrongCount {
				return map[string]any{
					"ok":                   true,
					"attempt_id":           att.AttemptID,
					"status":               att.Status,
					"match_generation":     att.MatchGeneration,
					"match_closed":         true,
					"match_number":         nil,
					"match_expires_at":     nil,
					"started_at":           att.StartedAt,
					"recovery_eligible_at": att.RecoveryEligibleAt,
					"expires_at":           att.ExpiresAt,
					"fallback_allowed":     att.FallbackAllowed,
				}, nil
			}
			newNum, err := devices.RandomMatchNumber()
			if err != nil {
				return nil, err
			}
			genVal, _ := devices.ValidateDPlus(att.MatchGeneration)
			nextGen := devices.FormatD(genVal + 1)
			nextExp := devices.FormatUtcSeconds(now.Add(devices.MatchNumberTTL))
			newHMAC := devices.MatchNumberHMAC(h.dev.deviceMetaKey, att.AttemptID, nextGen, newNum)
			if _, err := h.commitDevicesLocked(KindDeviceEnrollStart, func(p *devices.DevicesProjection, t time.Time) error {
				aRow, _ := findPendingAttempt(p, att.AttemptID)
				if aRow == nil {
					return &apiError{http.StatusNotFound, "not_found", "attempt not found"}
				}
				aRow.MatchGeneration = nextGen
				aRow.MatchNumberHMAC = devices.StrPtr(newHMAC)
				aRow.MatchExpiresAt = devices.StrPtr(nextExp)
				if body.SigninNonceHash != nil {
					aRow.SigninNonceHash = body.SigninNonceHash
				}
				return nil
			}, nil); err != nil {
				return nil, err
			}
			return map[string]any{
				"ok":                   true,
				"attempt_id":           att.AttemptID,
				"status":               att.Status,
				"match_generation":     nextGen,
				"match_closed":         false,
				"match_number":         newNum,
				"match_expires_at":     nextExp,
				"started_at":           att.StartedAt,
				"recovery_eligible_at": att.RecoveryEligibleAt,
				"expires_at":           att.ExpiresAt,
				"fallback_allowed":     att.FallbackAllowed,
			}, nil
		}
	}

	// Rate limits: max 10/hr per vault, 3/hr per passkey
	vaultCount, passkeyCount := 0, 0
	cutoff := now.Add(-time.Hour)
	for _, att := range h.dev.state.Projection.PendingAttempts {
		if stAt, err := devices.ValidateUtcSeconds(att.StartedAt); err == nil && !stAt.Before(cutoff) {
			vaultCount++
			if att.InitiatorCredentialID == signerB64 {
				passkeyCount++
			}
		}
	}
	if vaultCount >= 10 || passkeyCount >= 3 {
		return nil, &apiError{http.StatusTooManyRequests, "rate_limited", "too many enrollment attempts in the last hour"}
	}

	fallbackAllowed := true
	for _, cd := range h.dev.state.Projection.PasskeyCooldowns {
		if cd.PasskeyID == signerB64 {
			if until, err := devices.ValidateUtcSeconds(cd.CooldownUntil); err == nil && now.Before(until) {
				fallbackAllowed = false
				break
			}
		}
	}

	matchNum, err := devices.RandomMatchNumber()
	if err != nil {
		return nil, err
	}
	attemptID := devices.RandomB16()
	startedAt := devices.FormatUtcSeconds(now)
	recAt := devices.FormatUtcSeconds(now.Add(devices.RecoveryDelay))
	expAt := devices.FormatUtcSeconds(now.Add(devices.AttemptLifetime))
	matchExpAt := devices.FormatUtcSeconds(now.Add(devices.MatchNumberTTL))
	matchHMAC := devices.MatchNumberHMAC(h.dev.deviceMetaKey, attemptID, "1", matchNum)

	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, err
	}
	var stateMut func(*store.State) error
	if h.o.Vault.State() == vault.Unlocked {
		stateMut = func(s *store.State) error {
			setSignCount(s, signer)
			return s.Seal(h.o.Vault)
		}
	}
	if _, err := h.commitDevicesLocked(KindDeviceEnrollStart, func(p *devices.DevicesProjection, t time.Time) error {
		p.PendingAttempts = append(p.PendingAttempts, devices.PendingAttempt{
			AttemptID:             attemptID,
			DeviceID:              body.DeviceID,
			DeviceKeyAlg:          alg,
			DeviceKind:            body.DeviceKind,
			DevicePublicKey:       body.DevicePublicKey,
			ExpiresAt:             expAt,
			FallbackAllowed:       fallbackAllowed,
			InitiatorCredentialID: signerB64,
			Label:                 body.Label,
			MatchClosed:           false,
			MatchExpiresAt:        devices.StrPtr(matchExpAt),
			MatchGeneration:       "1",
			MatchNumberHMAC:       devices.StrPtr(matchHMAC),
			Mode:                  "enforced",
			PairedPasskeyID:       body.PairedPasskeyID,
			PairingGeneration:     body.PairingGeneration,
			RecoveryEligibleAt:    recAt,
			SigninNonceHash:       body.SigninNonceHash,
			StartedAt:             startedAt,
			Status:                devices.AttemptStatusWaiting,
		})
		h.appendSecurityEvent(p, devices.EventEnrollmentOpened, devices.StrPtr(attemptID), devices.StrPtr(recAt), devices.StrPtr(expAt), t)
		return nil
	}, stateMut); err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":                   true,
		"attempt_id":           attemptID,
		"status":               devices.AttemptStatusWaiting,
		"match_generation":     "1",
		"match_closed":         false,
		"match_number":         matchNum,
		"match_expires_at":     matchExpAt,
		"started_at":           startedAt,
		"recovery_eligible_at": recAt,
		"expires_at":           expAt,
		"fallback_allowed":     fallbackAllowed,
	}, nil
}

// deviceAttemptRefreshNumber handles POST /v1/actions kind:"device.attempt.refresh_number" (§4.2 #5).
func (h *Handler) deviceAttemptRefreshNumber(a parsedAction, body *deviceAttemptRefreshAction, req *actionRequest, signer store.Passkey, challenge []byte) (any, error) {
	if h.dev == nil {
		return nil, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"}
	}
	_, st, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return nil, err
	}
	if body.VaultID != h.dev.state.Projection.VaultID {
		return nil, conflict("vault_id_mismatch", "vault_id mismatch")
	}
	att, _ := findPendingAttempt(&h.dev.state.Projection, body.AttemptID)
	if att == nil {
		return nil, &apiError{http.StatusNotFound, "not_found", "attempt not found"}
	}
	if att.DeviceID != body.DeviceID {
		return nil, &apiError{http.StatusForbidden, "device_mismatch", "device_id mismatch"}
	}
	if att.InitiatorCredentialID != devices.EncodeB64u(signer.CredentialID) {
		return nil, &apiError{http.StatusForbidden, "not_initiator", "only the initiating passkey may refresh the comparison number"}
	}
	pub, _, err := devices.ParsePublicKey(att.DeviceKeyAlg, att.DevicePublicKey)
	if err != nil {
		return nil, &apiError{http.StatusForbidden, "device_proof_invalid", "stored key invalid"}
	}
	if err := h.verifyActionDeviceProof(KindDeviceAttemptRefresh, body.VaultID, devices.EncodeB64u(challenge), devices.BodySHA256Hex(a.canonical), att.DeviceID, att.DeviceKind, pub, req.DeviceProof, true); err != nil {
		return nil, err
	}
	now := h.o.Now()
	startedAt, _ := devices.ValidateUtcSeconds(att.StartedAt)
	expiresAt, _ := devices.ValidateUtcSeconds(att.ExpiresAt)
	switch {
	case att.Status == devices.AttemptStatusBlocked:
		return nil, conflict("attempt_blocked", "attempt was stopped")
	case att.Status == devices.AttemptStatusExpired || !now.Before(expiresAt):
		return nil, &apiError{http.StatusGone, "attempt_expired", "attempt expired"}
	case att.Status == devices.AttemptStatusCancelled:
		return nil, conflict("attempt_cancelled", "attempt cancelled")
	case att.Status == devices.AttemptStatusConfirmed || att.Status == devices.AttemptStatusEnrolled:
		return nil, conflict("attempt_already_confirmed", "attempt already confirmed")
	}
	// Exhausted-state precedence (§4.2 #5, §4.3 #2):
	if att.MatchClosed || att.WrongMatchCount >= devices.MatchMaxWrongCount {
		recAvail := att.FallbackAllowed && hasEligibleRecoveryPasskey(st, startedAt, att.InitiatorCredentialID)
		return nil, &richAPIError{
			status: http.StatusConflict,
			payload: map[string]any{
				"error":                "match_attempts_exhausted",
				"attempt_id":           att.AttemptID,
				"match_closed":         true,
				"wrong_match_count":    att.WrongMatchCount,
				"recovery_eligible_at": att.RecoveryEligibleAt,
				"expires_at":           att.ExpiresAt,
				"recovery_available":   recAvail,
			},
		}
	}
	if att.RefreshCount >= devices.MatchMaxRefreshes {
		return nil, &apiError{http.StatusTooManyRequests, "rate_limited", "maximum number of comparison refreshes reached"}
	}
	if att.LastRefreshAt != nil {
		if last, err := devices.ValidateUtcSeconds(*att.LastRefreshAt); err == nil && now.Sub(last) < devices.MatchRefreshMinGap {
			return nil, &apiError{http.StatusTooManyRequests, "rate_limited", "wait before refreshing the comparison number again"}
		}
	}
	newNum, err := devices.RandomMatchNumber()
	if err != nil {
		return nil, err
	}
	genVal, _ := devices.ValidateDPlus(att.MatchGeneration)
	nextGen := devices.FormatD(genVal + 1)
	nextExp := devices.FormatUtcSeconds(now.Add(devices.MatchNumberTTL))
	newHMAC := devices.MatchNumberHMAC(h.dev.deviceMetaKey, att.AttemptID, nextGen, newNum)
	if _, err := h.commitDevicesLocked(KindDeviceAttemptRefresh, func(p *devices.DevicesProjection, t time.Time) error {
		aRow, _ := findPendingAttempt(p, att.AttemptID)
		if aRow == nil {
			return &apiError{http.StatusNotFound, "not_found", "attempt not found"}
		}
		aRow.MatchGeneration = nextGen
		aRow.MatchNumberHMAC = devices.StrPtr(newHMAC)
		aRow.MatchExpiresAt = devices.StrPtr(nextExp)
		aRow.RefreshCount++
		aRow.LastRefreshAt = devices.StrPtr(devices.FormatUtcSeconds(t))
		return nil
	}, nil); err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":               true,
		"attempt_id":       att.AttemptID,
		"match_generation": nextGen,
		"match_number":     newNum,
		"match_expires_at": nextExp,
	}, nil
}

// richAPIError returns a structured JSON error payload (such as the 409 match_attempts_exhausted bodies).
type richAPIError struct {
	status  int
	payload map[string]any
}

func (e *richAPIError) Error() string {
	if code, ok := e.payload["error"].(string); ok {
		return code
	}
	return "error"
}

// deviceEnrollConfirm implements the exact 4-step single-redemption confirmation flow (§4.3 #2).
// Runs BEFORE generic verifyAssertion inside apply() while holding Handler.mu.
func (h *Handler) deviceEnrollConfirm(a parsedAction, body *deviceEnrollConfirmAction, req *actionRequest) (any, []byte, error) {
	if h.dev == nil {
		return nil, nil, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"}
	}
	if req.Assertion == nil || req.DeviceProof == nil || req.MatchNumber == nil {
		return nil, nil, badRequest("device.enroll.confirm requires assertion, device_proof and match_number")
	}
	if err := devices.ValidateMatchNumber(*req.MatchNumber); err != nil {
		return nil, req.Assertion.CredentialID, badRequest("match_number must be 6 digits")
	}
	now := h.o.Now()

	// --- Step 1: Parse, timestamp window & read-only cryptographic authentication FIRST (NO nonce redemption, NO SignCount advance!) ---
	if _, err := devices.CheckTimestampWindow(req.DeviceProof.TimestampS, now); err != nil {
		return nil, req.Assertion.CredentialID, unauthorized("proof_expired", "device proof expired")
	}
	if _, err := devices.ValidateB16(req.DeviceProof.RequestNonce); err != nil {
		return nil, req.Assertion.CredentialID, badRequest("invalid request_nonce")
	}
	// Look up confirmer device & passkey for read-only signature checks (authority verified in Step 2!)
	if h.dev.state == nil {
		return nil, req.Assertion.CredentialID, &apiError{http.StatusServiceUnavailable, "fence_uncertain", "devices store unavailable"}
	}
	confDev, _ := findKnownDevice(&h.dev.state.Projection, body.ConfirmerDeviceID)
	if confDev == nil {
		return nil, req.Assertion.CredentialID, &apiError{http.StatusForbidden, "device_not_known", "confirmer device is not known"}
	}
	if err := devices.ValidateKeyAlgForKind(confDev.DeviceKind, req.DeviceProof.Alg); err != nil {
		return nil, req.Assertion.CredentialID, badRequest("wrong proof algorithm for device kind")
	}
	pub, _, err := devices.ParsePublicKey(confDev.KeyAlg, confDev.DevicePublicKey)
	if err != nil {
		return nil, req.Assertion.CredentialID, &apiError{http.StatusForbidden, "device_proof_invalid", "stored confirmer key invalid"}
	}
	ch, err := webauthn.ChallengeFor(a.canonical, req.Nonce)
	if err != nil {
		return nil, req.Assertion.CredentialID, badRequest("invalid challenge inputs")
	}
	bodySHA := devices.BodySHA256Hex(a.canonical)
	msg := devices.BuildMessage1(
		req.DeviceProof.Alg, KindDeviceEnrollConfirm, h.dev.vaultOrigin, h.dev.uiOrigin, body.VaultID,
		devices.EncodeB64u(ch), bodySHA, body.ConfirmerDeviceID, req.DeviceProof.TimestampS, req.DeviceProof.RequestNonce,
	)
	if err := devices.VerifyRawSignature(pub, req.DeviceProof.Alg, msg, req.DeviceProof.Signature); err != nil {
		return nil, req.Assertion.CredentialID, &apiError{http.StatusForbidden, "device_proof_invalid", "device proof signature invalid"}
	}
	st := h.o.Store.Snapshot()
	pkIdx := slices.IndexFunc(st.Passkeys, func(p store.Passkey) bool {
		return bytes.Equal(p.CredentialID, req.Assertion.CredentialID)
	})
	if pkIdx < 0 {
		return nil, req.Assertion.CredentialID, &apiError{http.StatusForbidden, "passkey_removed", "confirmer passkey is not listed"}
	}
	localPK := st.Passkeys[pkIdx]
	if err := h.o.RelyingParty.CheckAssertion(ch, webauthn.Passkey{
		CredentialID:   localPK.CredentialID,
		PublicKey:      localPK.PublicKey,
		Alg:            localPK.Alg,
		SignCount:      localPK.SignCount,
		BackupEligible: localPK.BackupEligible,
	}, *req.Assertion); err != nil {
		return nil, req.Assertion.CredentialID, &apiError{http.StatusForbidden, "bad_assertion", "passkey assertion verification failed"}
	}

	// --- Step 2: Current Fence, current confirmer authority & terminal attempt state SECOND (NEVER bypassed by receipt!) ---
	liveFence, st, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return nil, req.Assertion.CredentialID, err
	}
	if body.VaultID != h.dev.state.Projection.VaultID {
		return nil, req.Assertion.CredentialID, conflict("vault_id_mismatch", "vault_id mismatch")
	}
	confDev, _ = findKnownDevice(&h.dev.state.Projection, body.ConfirmerDeviceID)
	if confDev == nil || confDev.Status != devices.DeviceStatusKnown {
		return nil, req.Assertion.CredentialID, conflict("device_revoked", "confirmer device is no longer known")
	}
	credIDB64 := devices.EncodeB64u(req.Assertion.CredentialID)
	if st.RemovedWhileLocked(req.Assertion.CredentialID) || !slices.Contains(liveFence.ActivePasskeyIDs, credIDB64) {
		return nil, req.Assertion.CredentialID, &apiError{http.StatusForbidden, "passkey_removed", "confirmer passkey was removed"}
	}
	att, _ := findPendingAttempt(&h.dev.state.Projection, body.AttemptID)
	if att == nil {
		return nil, req.Assertion.CredentialID, &apiError{http.StatusNotFound, "not_found", "attempt not found"}
	}
	if body.ConfirmerDeviceID == att.DeviceID {
		return nil, req.Assertion.CredentialID, &apiError{http.StatusForbidden, "self_confirm_refused", "a device cannot confirm its own enrollment"}
	}
	if body.TargetDeviceID != att.DeviceID || body.TargetDevicePublicKey != att.DevicePublicKey {
		return nil, req.Assertion.CredentialID, &apiError{http.StatusForbidden, "device_mismatch", "target device mismatch"}
	}
	startedAt, _ := devices.ValidateUtcSeconds(att.StartedAt)
	enrolledAt, _ := devices.ValidateUtcSeconds(confDev.EnrolledAt)
	if enrolledAt.IsZero() || !enrolledAt.Before(startedAt) {
		return nil, req.Assertion.CredentialID, &apiError{http.StatusForbidden, "device_not_known", "confirmer device was not enrolled before this attempt started"}
	}
	expiresAt, _ := devices.ValidateUtcSeconds(att.ExpiresAt)
	switch {
	case att.Status == devices.AttemptStatusBlocked:
		return nil, req.Assertion.CredentialID, conflict("attempt_blocked", "attempt was stopped")
	case att.Status == devices.AttemptStatusExpired || !now.Before(expiresAt):
		return nil, req.Assertion.CredentialID, &apiError{http.StatusGone, "attempt_expired", "attempt expired"}
	case att.Status == devices.AttemptStatusCancelled:
		return nil, req.Assertion.CredentialID, conflict("attempt_cancelled", "attempt cancelled")
	case att.Status == devices.AttemptStatusConfirmed || att.Status == devices.AttemptStatusEnrolled:
		return nil, req.Assertion.CredentialID, conflict("attempt_already_confirmed", "attempt already confirmed")
	}

	// --- Step 3: Read-only 10-binding exact lost-reply receipt lookup BEFORE generic 401 proof_replayed / 401 bad_nonce ---
	matchHMAC := devices.MatchNumberHMAC(h.dev.deviceMetaKey, body.AttemptID, body.MatchGeneration, *req.MatchNumber)
	challengeNonceHash := devices.WireNonceHash(devices.EncodeB64u(req.Nonce))
	requestNonceHash := devices.WireNonceHash(req.DeviceProof.RequestNonce)
	liveRecAvail := att.FallbackAllowed && hasEligibleRecoveryPasskey(st, startedAt, att.InitiatorCredentialID)

	for _, rec := range h.dev.state.Projection.OperationReceipts {
		if rec.Purpose == "device.enroll.confirm.exhausted" &&
			rec.OperationID == body.OperationID &&
			rec.AttemptID == body.AttemptID &&
			rec.MatchGeneration == body.MatchGeneration &&
			rec.ConfirmerDeviceID == body.ConfirmerDeviceID &&
			rec.ConfirmerPasskeyID == credIDB64 &&
			subtle.ConstantTimeCompare([]byte(rec.ActionSHA256), []byte(bodySHA)) == 1 &&
			subtle.ConstantTimeCompare([]byte(rec.MatchNumberHMAC), []byte(matchHMAC)) == 1 &&
			subtle.ConstantTimeCompare([]byte(rec.ChallengeNonceHash), []byte(challengeNonceHash)) == 1 &&
			subtle.ConstantTimeCompare([]byte(rec.RequestNonceHash), []byte(requestNonceHash)) == 1 {
			return nil, req.Assertion.CredentialID, &richAPIError{
				status: http.StatusConflict,
				payload: map[string]any{
					"error":                rec.ErrorCode,
					"attempt_id":           rec.AttemptID,
					"match_closed":         true,
					"wrong_match_count":    rec.WrongMatchCount,
					"recovery_eligible_at": rec.RecoveryEligibleAt,
					"expires_at":           rec.ExpiresAt,
					"recovery_available":   liveRecAvail,
					"event_id":             rec.EventID,
				},
			}
		}
	}

	// --- Step 4: Ordinary fresh-proof / non-matching path (ONE challenge redemption + monotonic VerifyAssertion!) ---
	if h.dev.replay.Seen(body.ConfirmerDeviceID, KindDeviceEnrollConfirm, req.DeviceProof.RequestNonce, now) {
		return nil, req.Assertion.CredentialID, unauthorized("proof_replayed", "device proof replayed")
	}
	var newSignCount uint32
	if err := h.redeem(a, req, func(challenge []byte) error {
		count, verr := h.o.RelyingParty.VerifyAssertion(challenge, webauthn.Passkey{
			CredentialID:   localPK.CredentialID,
			PublicKey:      localPK.PublicKey,
			Alg:            localPK.Alg,
			SignCount:      localPK.SignCount,
			BackupEligible: localPK.BackupEligible,
		}, *req.Assertion)
		if errors.Is(verr, webauthn.ErrBackupEligibility) {
			return &apiError{http.StatusForbidden, "backup_eligibility", "passkey backup eligibility changed"}
		}
		if verr != nil {
			return &apiError{http.StatusForbidden, "bad_assertion", "passkey assertion verification failed"}
		}
		newSignCount = count
		return nil
	}); err != nil {
		return nil, req.Assertion.CredentialID, err
	}
	if err := h.dev.replay.Consume(body.ConfirmerDeviceID, KindDeviceEnrollConfirm, req.DeviceProof.RequestNonce, now); err != nil {
		return nil, req.Assertion.CredentialID, unauthorized("proof_replayed", "device proof replayed")
	}

	// Explicit exhausted-state precedence BEFORE match_generation and match_expires_at (§4.3 #2 Step 4)!
	// Returns attempt-level 409 OMITTING event_id, with ZERO state/SignCount/Fence writes!
	if att.MatchClosed || att.WrongMatchCount >= devices.MatchMaxWrongCount {
		return nil, req.Assertion.CredentialID, &richAPIError{
			status: http.StatusConflict,
			payload: map[string]any{
				"error":                "match_attempts_exhausted",
				"attempt_id":           att.AttemptID,
				"match_closed":         true,
				"wrong_match_count":    att.WrongMatchCount,
				"recovery_eligible_at": att.RecoveryEligibleAt,
				"expires_at":           att.ExpiresAt,
				"recovery_available":   liveRecAvail,
			},
		}
	}

	if body.MatchGeneration != att.MatchGeneration {
		return nil, req.Assertion.CredentialID, conflict("match_generation_stale", "comparison number generation is stale")
	}
	if att.MatchExpiresAt != nil {
		if me, err := devices.ValidateUtcSeconds(*att.MatchExpiresAt); err == nil && !now.Before(me) {
			return nil, req.Assertion.CredentialID, &apiError{http.StatusGone, "match_number_expired", "comparison number expired"}
		}
	}

	// First-write sign-count boundary: persist pk.SignCount in state.json ONLY if Vault is unlocked AND newSignCount > localPK.SignCount.
	var signCountMut func(*store.State) error
	if h.o.Vault.State() == vault.Unlocked && newSignCount > localPK.SignCount {
		updatedSigner := localPK
		updatedSigner.SignCount = newSignCount
		signCountMut = func(s *store.State) error {
			setSignCount(s, updatedSigner)
			return s.Seal(h.o.Vault)
		}
	}

	wantHMAC := ""
	if att.MatchNumberHMAC != nil {
		wantHMAC = *att.MatchNumberHMAC
	}
	if wantHMAC == "" || subtle.ConstantTimeCompare([]byte(wantHMAC), []byte(matchHMAC)) != 1 {
		nextCount := att.WrongMatchCount + 1
		if nextCount >= devices.MatchMaxWrongCount {
			// Initial 5th mismatch: persist count=5, match_closed=true, 16-field receipt, single match_exhausted event.
			var emittedEventID string
			if _, err := h.commitDevicesLocked(KindDeviceEnrollConfirm, func(p *devices.DevicesProjection, t time.Time) error {
				aRow, _ := findPendingAttempt(p, att.AttemptID)
				if aRow == nil {
					return &apiError{http.StatusNotFound, "not_found", "attempt not found"}
				}
				aRow.WrongMatchCount = devices.MatchMaxWrongCount
				aRow.MatchClosed = true
				aRow.MatchNumberHMAC = nil
				emittedEventID = h.appendSecurityEvent(p, devices.EventEnrollmentMatchExhausted, devices.StrPtr(aRow.AttemptID), devices.StrPtr(aRow.RecoveryEligibleAt), devices.StrPtr(aRow.ExpiresAt), t)
				p.OperationReceipts = append(p.OperationReceipts, devices.OperationReceipt{
					Purpose:            "device.enroll.confirm.exhausted",
					OperationID:        body.OperationID,
					AttemptID:          aRow.AttemptID,
					MatchGeneration:    body.MatchGeneration,
					ConfirmerDeviceID:  body.ConfirmerDeviceID,
					ConfirmerPasskeyID: credIDB64,
					ActionSHA256:       bodySHA,
					MatchNumberHMAC:    matchHMAC,
					ChallengeNonceHash: challengeNonceHash,
					RequestNonceHash:   requestNonceHash,
					StatusCode:         http.StatusConflict,
					ErrorCode:          "match_attempts_exhausted",
					WrongMatchCount:    devices.MatchMaxWrongCount,
					EventID:            emittedEventID,
					RecoveryEligibleAt: aRow.RecoveryEligibleAt,
					ExpiresAt:          aRow.ExpiresAt,
				})
				return nil
			}, signCountMut); err != nil {
				return nil, req.Assertion.CredentialID, err
			}
			// Return initial 409 ONLY AFTER external Fence CAS commits!
			return nil, req.Assertion.CredentialID, &richAPIError{
				status: http.StatusConflict,
				payload: map[string]any{
					"error":                "match_attempts_exhausted",
					"attempt_id":           att.AttemptID,
					"match_closed":         true,
					"wrong_match_count":    devices.MatchMaxWrongCount,
					"recovery_eligible_at": att.RecoveryEligibleAt,
					"expires_at":           att.ExpiresAt,
					"recovery_available":   liveRecAvail,
					"event_id":             emittedEventID,
				},
			}
		}
		// Guesses 1–4 wrong: durably increment wrong_match_count -> 403 match_number_wrong
		if _, err := h.commitDevicesLocked(KindDeviceEnrollConfirm, func(p *devices.DevicesProjection, _ time.Time) error {
			aRow, _ := findPendingAttempt(p, att.AttemptID)
			if aRow == nil {
				return &apiError{http.StatusNotFound, "not_found", "attempt not found"}
			}
			aRow.WrongMatchCount = nextCount
			return nil
		}, signCountMut); err != nil {
			return nil, req.Assertion.CredentialID, err
		}
		return nil, req.Assertion.CredentialID, &apiError{http.StatusForbidden, "match_number_wrong", "comparison number does not match"}
	}

	// Match! Consume comparison number (one use), transition -> confirmed, set claim_expires_at = min(expires_at, now+15m).
	claimExp := now.Add(devices.ClaimWindow)
	if expiresAt.Before(claimExp) {
		claimExp = expiresAt
	}
	claimExpStr := devices.FormatUtcSeconds(claimExp)
	if err := h.record(a, req.Assertion.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, req.Assertion.CredentialID, err
	}
	if _, err := h.commitDevicesLocked(KindDeviceEnrollConfirm, func(p *devices.DevicesProjection, _ time.Time) error {
		aRow, _ := findPendingAttempt(p, att.AttemptID)
		if aRow == nil {
			return &apiError{http.StatusNotFound, "not_found", "attempt not found"}
		}
		aRow.Status = devices.AttemptStatusConfirmed
		aRow.MatchNumberHMAC = nil
		aRow.ConfirmerDeviceID = devices.StrPtr(body.ConfirmerDeviceID)
		aRow.ConfirmerPasskeyID = devices.StrPtr(credIDB64)
		aRow.ClaimExpiresAt = devices.StrPtr(claimExpStr)
		return nil
	}, signCountMut); err != nil {
		return nil, req.Assertion.CredentialID, err
	}
	return map[string]any{
		"ok":               true,
		"attempt_id":       att.AttemptID,
		"status":           devices.AttemptStatusConfirmed,
		"claim_expires_at": claimExpStr,
	}, req.Assertion.CredentialID, nil
}

// deviceEnrollRecover executes delayed C268 recovery finish (locked or unlocked, §4.4).
// Promotes C268 verifyLockedRecovery directly inside Handler.mu without unlocking a locked Vault!
func (h *Handler) deviceEnrollRecover(a parsedAction, body *deviceEnrollRecoverAction, req *actionRequest) (any, []byte, bool, error) {
	if h.dev == nil {
		return nil, nil, false, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"}
	}
	if req.Assertion == nil || req.DeviceProof == nil {
		return nil, nil, false, badRequest("device.enroll.recover requires assertion and device_proof")
	}
	isLocked := h.o.Vault.State() != vault.Unlocked
	if isLocked {
		if len(req.VaultKey) != vault.KeySize {
			return nil, req.Assertion.CredentialID, false, badRequest("vault_key (32 bytes) is required when vault is locked")
		}
	} else if len(req.VaultKey) != 0 {
		return nil, req.Assertion.CredentialID, false, badRequest("vault_key is forbidden when vault is unlocked")
	}
	defer clear(req.VaultKey)

	liveFence, st, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return nil, req.Assertion.CredentialID, false, err
	}
	if body.VaultID != h.dev.state.Projection.VaultID {
		return nil, req.Assertion.CredentialID, false, conflict("vault_id_mismatch", "vault_id mismatch")
	}
	att, _ := findPendingAttempt(&h.dev.state.Projection, body.AttemptID)
	if att == nil {
		return nil, req.Assertion.CredentialID, false, &apiError{http.StatusNotFound, "not_found", "attempt not found"}
	}
	if body.DeviceID != att.DeviceID || body.DevicePublicKey != att.DevicePublicKey {
		return nil, req.Assertion.CredentialID, false, &apiError{http.StatusForbidden, "device_mismatch", "device_id or device_public_key does not match attempt"}
	}
	now := h.o.Now()
	startedAt, _ := devices.ValidateUtcSeconds(att.StartedAt)
	recEligAt, _ := devices.ValidateUtcSeconds(att.RecoveryEligibleAt)
	expiresAt, _ := devices.ValidateUtcSeconds(att.ExpiresAt)
	switch {
	case !att.FallbackAllowed:
		return nil, req.Assertion.CredentialID, false, &apiError{http.StatusForbidden, "enrollment_cooldown", "recovery fallback is disabled during passkey cooldown"}
	case att.Status == devices.AttemptStatusBlocked:
		return nil, req.Assertion.CredentialID, false, conflict("attempt_blocked", "attempt was stopped")
	case att.Status == devices.AttemptStatusExpired || !now.Before(expiresAt):
		return nil, req.Assertion.CredentialID, false, &apiError{http.StatusGone, "attempt_expired", "attempt expired"}
	case att.Status == devices.AttemptStatusCancelled:
		return nil, req.Assertion.CredentialID, false, conflict("attempt_cancelled", "attempt cancelled")
	case att.Status == devices.AttemptStatusEnrolled:
		return nil, req.Assertion.CredentialID, false, conflict("attempt_already_enrolled", "attempt already enrolled")
	case now.Before(recEligAt):
		return nil, req.Assertion.CredentialID, false, conflict("recovery_delay", "recovery delay has not elapsed yet")
	}

	// Ensure waiting -> recovery_ready transition & event committed to Fence first (§4.4 #1)
	if att.Status == devices.AttemptStatusWaiting {
		if _, err := h.commitDevicesLocked("device.attempt.recovery_ready", func(p *devices.DevicesProjection, t time.Time) error {
			aRow, _ := findPendingAttempt(p, att.AttemptID)
			if aRow == nil {
				return &apiError{http.StatusNotFound, "not_found", "attempt not found"}
			}
			aRow.Status = devices.AttemptStatusRecoveryReady
			eid := h.appendSecurityEvent(p, devices.EventEnrollmentRecoveryReady, devices.StrPtr(aRow.AttemptID), devices.StrPtr(aRow.RecoveryEligibleAt), devices.StrPtr(aRow.ExpiresAt), t)
			_ = eid
			seq := p.SecurityEvents[len(p.SecurityEvents)-1].EventSeq
			aRow.RecoveryReadyEventSeq = seq
			return nil
		}, nil); err != nil {
			return nil, req.Assertion.CredentialID, false, err
		}
		att, _ = findPendingAttempt(&h.dev.state.Projection, body.AttemptID)
	}
	if att == nil || att.Status != devices.AttemptStatusRecoveryReady || att.RecoveryReadyEventSeq == "" {
		return nil, req.Assertion.CredentialID, false, conflict("recovery_not_ready", "attempt is not in recovery_ready state")
	}

	issuedAt, err := h.challenges.IssuedAt(KindDeviceEnrollRecover, req.Nonce)
	if err != nil || issuedAt.Before(recEligAt) {
		return nil, req.Assertion.CredentialID, false, conflict("recovery_finish_fresh", "request a fresh recovery challenge after the recovery delay")
	}

	credIDB64 := devices.EncodeB64u(req.Assertion.CredentialID)
	if credIDB64 == att.InitiatorCredentialID {
		return nil, req.Assertion.CredentialID, false, &apiError{http.StatusForbidden, "recovery_same_credential", "recovery requires a different passkey than the initiator"}
	}
	if !slices.Contains(liveFence.ActivePasskeyIDs, credIDB64) || !slices.Contains(liveFence.ActiveRecoveryPasskeyIDs, credIDB64) {
		return nil, req.Assertion.CredentialID, false, &apiError{http.StatusForbidden, "recovery_role_ineligible", "passkey does not hold an active recovery role in external fence"}
	}

	pub, _, err := devices.ParsePublicKey(att.DeviceKeyAlg, att.DevicePublicKey)
	if err != nil {
		return nil, req.Assertion.CredentialID, false, &apiError{http.StatusForbidden, "device_proof_invalid", "stored attempt key invalid"}
	}

	// Verify locked or unlocked recovery authority inside Handler.mu (zero unlocked interval when locked!)
	var signer store.Passkey
	if err := h.redeem(a, req, func(challenge []byte) error {
		if err := h.verifyActionDeviceProof(KindDeviceEnrollRecover, body.VaultID, devices.EncodeB64u(challenge), devices.BodySHA256Hex(a.canonical), att.DeviceID, att.DeviceKind, pub, req.DeviceProof, true); err != nil {
			return err
		}
		if isLocked {
			if err := h.o.Vault.CheckKey(req.VaultKey); err != nil {
				return &apiError{http.StatusForbidden, "wrong_vault_key", "vault key does not open vault check"}
			}
			macKey, err := vault.NewMACKey(req.VaultKey)
			if err != nil {
				return err
			}
			defer macKey.Clear()
			if err := st.CheckRecords(macKey); err != nil {
				return &apiError{http.StatusForbidden, "state_mac", "state.json MAC verification failed"}
			}
		} else {
			if err := h.checkState(st, h.o.Vault); err != nil {
				return err
			}
		}
		idx := slices.IndexFunc(st.Passkeys, func(p store.Passkey) bool {
			return bytes.Equal(p.CredentialID, req.Assertion.CredentialID)
		})
		if idx < 0 || st.RemovedWhileLocked(req.Assertion.CredentialID) {
			return &apiError{http.StatusForbidden, "recovery_role_ineligible", "recovery passkey not listed or removed"}
		}
		p := st.Passkeys[idx]
		if !p.RecoveryEligible() || p.Recovery == nil || !p.Recovery.Before(startedAt) {
			return &apiError{http.StatusForbidden, "recovery_role_ineligible", "passkey must have an active non-syncing recovery role established before the attempt started"}
		}
		count, verr := h.o.RelyingParty.VerifyAssertion(challenge, webauthn.Passkey{
			CredentialID:   p.CredentialID,
			PublicKey:      p.PublicKey,
			Alg:            p.Alg,
			SignCount:      p.SignCount,
			BackupEligible: p.BackupEligible,
		}, *req.Assertion)
		if verr != nil {
			return &apiError{http.StatusForbidden, "bad_assertion", "recovery passkey assertion failed"}
		}
		p.SignCount = count
		signer = p
		return nil
	}); err != nil {
		return nil, req.Assertion.CredentialID, false, err
	}

	// Append audit (ZERO vault_key!)
	if err := h.recordEntry(parsedAction{kind: audit.KindDeviceEnrollFinish, canonical: a.canonical}, signer.CredentialID, req, audit.Entry{Time: now, Assertion: req.Assertion}); err != nil {
		return nil, signer.CredentialID, false, err
	}

	var uiDevID, uiDevPub *string
	if att.DeviceKind == devices.DeviceKindIOS {
		uiDevID = devices.StrPtr(att.DeviceID)
		uiDevPub = devices.StrPtr(att.DevicePublicKey)
	}
	var stateMut func(*store.State) error
	if !isLocked {
		stateMut = func(s *store.State) error {
			setSignCount(s, signer)
			return s.Seal(h.o.Vault)
		}
	}
	if _, err := h.commitDevicesLocked(KindDeviceEnrollRecover, func(p *devices.DevicesProjection, t time.Time) error {
		aRow, _ := findPendingAttempt(p, att.AttemptID)
		if aRow == nil {
			return &apiError{http.StatusNotFound, "not_found", "attempt not found"}
		}
		aRow.Status = devices.AttemptStatusEnrolled
		aRow.OutcomeAt = devices.StrPtr(devices.FormatUtcSeconds(t))
		aRow.OutcomeReason = devices.StrPtr("recovered")
		if aRow.Mode == "initial_staged" && p.EnforcementMode == devices.ModeStaged {
			p.EnforcementMode = devices.ModeEnforced
			p.EnforcementGeneration = "1"
			p.CommitWatermarks.GCFloorDigestChain = devices.CommitChainGenesis(p.VaultID)
		}
		kd := devices.KnownDevice{
			DeviceID:                aRow.DeviceID,
			DeviceKind:              aRow.DeviceKind,
			DevicePublicKey:         aRow.DevicePublicKey,
			DeviceRevocationVersion: "1",
			EnrolledAt:              devices.FormatUtcSeconds(t),
			EnrolledByPasskey:       aRow.InitiatorCredentialID,
			KeyAlg:                  aRow.DeviceKeyAlg,
			Label:                   aRow.Label,
			PairedPasskeyID:         aRow.PairedPasskeyID,
			PairingGeneration:       aRow.PairingGeneration,
			Status:                  devices.DeviceStatusKnown,
			UIDeviceID:              uiDevID,
			UIDevicePublicKey:       uiDevPub,
		}
		if existing, idx := findKnownDevice(p, aRow.DeviceID); existing != nil {
			p.KnownDevices[idx] = kd
		} else {
			p.KnownDevices = append(p.KnownDevices, kd)
		}
		h.appendSecurityEvent(p, devices.EventEnrollmentFinished, devices.StrPtr(aRow.AttemptID), nil, nil, t)
		return nil
	}, stateMut); err != nil {
		return nil, signer.CredentialID, false, err
	}

	resp := map[string]any{
		"ok":                        true,
		"attempt_id":                att.AttemptID,
		"device_id":                 att.DeviceID,
		"status":                    "enrolled",
		"ui_key_bound":              uiDevID != nil,
		"enforcement_mode":          h.dev.state.Projection.EnforcementMode,
		"enforcement_generation":    h.dev.state.Projection.EnforcementGeneration,
		"device_revocation_version": "1",
		"global_signout_epoch":      h.dev.state.Projection.GlobalSignoutEpoch,
	}
	// Locked post-commit sets NO read cookie and opens NO unlock window (§4.4 #4)!
	return resp, signer.CredentialID, !isLocked, nil
}

// deviceReviewRead implements §4.3.1 Branch B (passkey-only scoped review, unfenced OR fenced/reset_pending).
func (h *Handler) deviceReviewRead(a parsedAction, body *deviceReviewReadAction, req *actionRequest) (any, []byte, error) {
	if h.dev == nil {
		return nil, nil, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"}
	}
	if req.Assertion == nil {
		return nil, nil, badRequest("device.review.read requires assertion")
	}
	if h.dev.isFencedOrResetPending() {
		liveFence, err := h.dev.fence.Read()
		if err != nil {
			_ = h.o.Vault.Lock(vault.EventErrorLock)
			return nil, req.Assertion.CredentialID, &apiError{http.StatusServiceUnavailable, "fence_unavailable", "external witness fence is unavailable"}
		}
		if liveFence.VaultID == nil || *liveFence.VaultID != body.VaultID {
			return nil, req.Assertion.CredentialID, conflict("vault_id_mismatch", "vault_id mismatch")
		}
		st := h.o.Store.Snapshot()
		if err := h.redeem(a, req, func(challenge []byte) error {
			_, verr := h.verifyColdStartFencePasskeyLocked(liveFence, st, challenge, *req.Assertion)
			return verr
		}); err != nil {
			return nil, req.Assertion.CredentialID, err
		}
		var found *devices.FencePendingAttempt
		for i := range liveFence.ActivePendingAttempts {
			if liveFence.ActivePendingAttempts[i].AttemptID == body.AttemptID {
				found = &liveFence.ActivePendingAttempts[i]
				break
			}
		}
		if found == nil {
			return nil, req.Assertion.CredentialID, &apiError{http.StatusNotFound, "not_found", "attempt not found in external witness fence"}
		}
		stopBind, err := devices.StopTargetBinding(*liveFence.VaultID, found.AttemptID, found.StartedAt, found.InitiatorPasskeyID, found.TargetDeviceID)
		if err != nil {
			return nil, req.Assertion.CredentialID, err
		}
		// Exact 6-field external_fence response (ZERO untrusted local devices.json fields!)
		return map[string]any{
			"attempt_id":          found.AttemptID,
			"authority_source":    "external_fence",
			"can_confirm":         false,
			"started_at":          found.StartedAt,
			"status":              "pending_fenced",
			"stop_target_binding": stopBind,
		}, req.Assertion.CredentialID, nil
	}

	// Unfenced path
	liveFence, st, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return nil, req.Assertion.CredentialID, err
	}
	if body.VaultID != h.dev.state.Projection.VaultID {
		return nil, req.Assertion.CredentialID, conflict("vault_id_mismatch", "vault_id mismatch")
	}
	if err := h.redeem(a, req, func(challenge []byte) error {
		_, verr := h.verifyColdStartFencePasskeyLocked(liveFence, st, challenge, *req.Assertion)
		return verr
	}); err != nil {
		return nil, req.Assertion.CredentialID, err
	}
	att, _ := findPendingAttempt(&h.dev.state.Projection, body.AttemptID)
	if att == nil {
		return nil, req.Assertion.CredentialID, &apiError{http.StatusNotFound, "not_found", "attempt not found"}
	}
	startedAt, _ := devices.ValidateUtcSeconds(att.StartedAt)
	stopBind, err := devices.StopTargetBinding(h.dev.state.Projection.VaultID, att.AttemptID, att.StartedAt, att.InitiatorCredentialID, att.DeviceID)
	if err != nil {
		return nil, req.Assertion.CredentialID, err
	}
	recAvail := att.FallbackAllowed && hasEligibleRecoveryPasskey(st, startedAt, att.InitiatorCredentialID)
	resp := map[string]any{
		"attempt_id":           att.AttemptID,
		"authority_source":     "live_store",
		"can_confirm":          false,
		"expires_at":           att.ExpiresAt,
		"match_closed":         att.MatchClosed,
		"recovery_available":   recAvail,
		"recovery_eligible_at": att.RecoveryEligibleAt,
		"started_at":           att.StartedAt,
		"status":               att.Status,
		"stop_target_binding":  stopBind,
	}
	if att.OutcomeAt != nil {
		resp["outcome_at"] = *att.OutcomeAt
	}
	if att.OutcomeReason != nil {
		resp["outcome_reason"] = *att.OutcomeReason
	}
	return resp, req.Assertion.CredentialID, nil
}

// appendFencedDefenseLocked executes the §2.2 #3 fenced defensive persistence pipeline:
// pins writerEpoch from live Fence, verifies cold-start verifier digest, locks Vault fail-closed,
// appends audit.jsonl, and appends to external FencedJournal under fenced-defenses.lock.
func (h *Handler) appendFencedDefenseLocked(
	a parsedAction,
	req *actionRequest,
	targetOrID string,
	extraStop *devices.FencePendingAttempt,
	stopBind string,
) ([]byte, error) {
	liveFence, err := h.dev.fence.Read()
	if err != nil {
		_ = h.o.Vault.Lock(vault.EventErrorLock)
		return nil, &apiError{http.StatusServiceUnavailable, "fence_unavailable", "external witness fence is unavailable"}
	}
	if liveFence.VaultID == nil || *liveFence.VaultID == "" {
		return nil, &apiError{http.StatusServiceUnavailable, "fence_unavailable", "external witness fence has no vault_id"}
	}
	switch liveFence.EnforcementMode {
	case devices.ModeEnforced, devices.ModeStaged, devices.ModeResetPending:
	default:
		return nil, conflict("fence_mismatch", "external witness fence mode cannot accept fenced defenses")
	}
	writerEpoch := liveFence.JournalEpoch
	fenceVaultID := *liveFence.VaultID

	var lastConsumedEpoch string
	if h.dev.state != nil && h.dev.state.Projection.LastConsumedFencedDefenseHead != nil {
		lastConsumedEpoch = h.dev.state.Projection.LastConsumedFencedDefenseHead.Epoch
	}
	// Precheck journal epoch and Stop target binding BEFORE redeeming nonce or writing audit log (§2.2 #3).
	if lastConsumedEpoch != "" && lastConsumedEpoch == writerEpoch {
		return req.Assertion.CredentialID, conflict("fenced_epoch_superseded", "fenced journal epoch was superseded by reset")
	}
	if head, herr := h.dev.journal.ReadHead(); herr == nil {
		if head.Epoch != writerEpoch {
			return req.Assertion.CredentialID, conflict("fenced_epoch_superseded", "fenced journal epoch was superseded by reset")
		}
	} else if !errors.Is(herr, os.ErrNotExist) {
		return req.Assertion.CredentialID, conflict("fenced_journal_incomplete", "fenced defense journal is incomplete or rolled back")
	}

	var targetDevID, initPKID, attStartedAt, bindVal string
	if a.kind == KindDeviceEnrollStop {
		if extraStop == nil {
			return req.Assertion.CredentialID, &apiError{http.StatusForbidden, "stop_attempt_unverified", "attempt not present in verified external fence"}
		}
		wantBind, err := devices.StopTargetBinding(fenceVaultID, extraStop.AttemptID, extraStop.StartedAt, extraStop.InitiatorPasskeyID, extraStop.TargetDeviceID)
		if err != nil || subtle.ConstantTimeCompare([]byte(wantBind), []byte(stopBind)) != 1 {
			return req.Assertion.CredentialID, &apiError{http.StatusForbidden, "stop_attempt_unverified", "stop_target_binding does not match verified external fence"}
		}
		targetDevID = extraStop.TargetDeviceID
		initPKID = extraStop.InitiatorPasskeyID
		attStartedAt = extraStop.StartedAt
		bindVal = stopBind
	}

	st := h.o.Store.Snapshot()
	var signer store.Passkey
	if err := h.redeem(a, req, func(challenge []byte) error {
		var verr error
		signer, verr = h.verifyColdStartFencePasskeyLocked(liveFence, st, challenge, *req.Assertion)
		return verr
	}); err != nil {
		return req.Assertion.CredentialID, err
	}

	now := h.o.Now()
	_ = h.o.Vault.Lock(vault.EventLock)

	rec := devices.FencedDefenseRecord{
		Kind:               a.kind,
		Target:             targetOrID,
		TargetDeviceID:     targetDevID,
		InitiatorPasskeyID: initPKID,
		AttemptStartedAt:   attStartedAt,
		StopTargetBinding:  bindVal,
		SignerCredentialID: devices.EncodeB64u(signer.CredentialID),
		At:                 devices.FormatUtcSeconds(now),
		CanonicalAction:    string(a.canonical),
		Nonce:              devices.EncodeB64u(req.Nonce),
		ClientDataJSON:     devices.EncodeB64u(req.Assertion.ClientDataJSON),
		AuthenticatorData:  devices.EncodeB64u(req.Assertion.AuthenticatorData),
		Signature:          devices.EncodeB64u(req.Assertion.Signature),
		LocalStateSeq:      st.StateSeq,
		ObservedFenceSeq:   liveFence.FenceSeq,
	}
	localMismatch := h.dev.fenced
	if !localMismatch && h.dev.state != nil {
		_, stH, _ := devices.VaultStateProjectionSHA256(st.VaultStateProjection())
		_, ldH, _ := devices.LockedDefensesProjectionSHA256(st.LockedDefensesProjection())
		_, devH, _ := devices.DevicesStoreProjectionSHA256(&h.dev.state.Projection)
		_, localW, _ := devices.ComputeWitness(h.dev.state.Projection.VaultID, h.dev.state.Projection.EnforcementGeneration, h.dev.state.Projection.FenceSeq, h.dev.state.PrevWitnessHash, stH, ldH, devH)
		localMismatch = localW != liveFence.WitnessHash || h.dev.state.Projection.FenceSeq != liveFence.FenceSeq
	}
	onTrunc := func(sha string, extra int64) {
		if ae, err := audit.SystemEvent(now, audit.KindFencedJournalUnackedSuffixTrunc, map[string]any{
			"truncated_suffix_sha256": sha,
			"truncated_bytes":         extra,
		}); err == nil {
			_ = h.o.Audit.Append(ae)
		}
	}
	if _, err := h.dev.journal.AppendFencedDefense(devices.AppendFencedDefenseRequest{
		VaultID:       fenceVaultID,
		WriterEpoch:   writerEpoch,
		RuntimeFenced: localMismatch,
		Fence:         h.dev.fence,
		HasUnprocessedResetEpoch: func(headEpoch string) bool {
			return lastConsumedEpoch != "" && lastConsumedEpoch == headEpoch
		},
		OnTruncatedSuffix: onTrunc,
		Record:            rec,
		BeforeHeadCAS: func() error {
			if h.dev.hooks != nil && h.dev.hooks.BeforeHeadCAS != nil {
				return h.dev.hooks.BeforeHeadCAS()
			}
			return nil
		},
	}); err != nil {
		if errors.Is(err, devices.ErrFencedEpochSuperseded) {
			return signer.CredentialID, conflict("fenced_epoch_superseded", "fenced journal epoch was superseded by reset")
		}
		if errors.Is(err, devices.ErrFencedJournalIncomplete) {
			return signer.CredentialID, conflict("fenced_journal_incomplete", "fenced defense journal is incomplete or rolled back")
		}
		return signer.CredentialID, &apiError{http.StatusServiceUnavailable, "fence_unavailable", "failed to append fenced defense journal"}
	}
	if err := h.recordEntry(a, signer.CredentialID, req, audit.Entry{Time: now, Assertion: req.Assertion}); err != nil {
		return signer.CredentialID, err
	}
	return signer.CredentialID, nil
}

// deviceEnrollStop handles defensive Stop ("This wasn't me") via opaque stop_target_binding (§4.3 #4).
func (h *Handler) deviceEnrollStop(a parsedAction, body *deviceEnrollStopAction, req *actionRequest) (any, []byte, error) {
	if h.dev == nil {
		return nil, nil, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"}
	}
	if req.Assertion == nil {
		return nil, nil, badRequest("device.enroll.stop requires assertion")
	}
	if h.dev.isFencedOrResetPending() {
		liveFence, err := h.dev.fence.Read()
		if err != nil {
			_ = h.o.Vault.Lock(vault.EventErrorLock)
			return nil, req.Assertion.CredentialID, &apiError{http.StatusServiceUnavailable, "fence_unavailable", "external witness fence is unavailable"}
		}
		var found *devices.FencePendingAttempt
		for i := range liveFence.ActivePendingAttempts {
			if liveFence.ActivePendingAttempts[i].AttemptID == body.AttemptID {
				found = &liveFence.ActivePendingAttempts[i]
				break
			}
		}
		signerID, err := h.appendFencedDefenseLocked(a, req, body.AttemptID, found, body.StopTargetBinding)
		if err != nil {
			return nil, signerID, err
		}
		return map[string]any{
			"ok":           true,
			"attempt_id":   body.AttemptID,
			"status":       devices.AttemptStatusBlocked,
			"persisted_in": "fenced_journal",
		}, signerID, nil
	}

	liveFence, st, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return nil, req.Assertion.CredentialID, err
	}
	if body.VaultID != h.dev.state.Projection.VaultID {
		return nil, req.Assertion.CredentialID, conflict("vault_id_mismatch", "vault_id mismatch")
	}
	var signer store.Passkey
	if err := h.redeem(a, req, func(challenge []byte) error {
		var verr error
		signer, verr = h.verifyColdStartFencePasskeyLocked(liveFence, st, challenge, *req.Assertion)
		return verr
	}); err != nil {
		return nil, req.Assertion.CredentialID, err
	}
	att, _ := findPendingAttempt(&h.dev.state.Projection, body.AttemptID)
	if att == nil {
		return nil, signer.CredentialID, &apiError{http.StatusForbidden, "stop_attempt_unverified", "attempt not found"}
	}
	wantBind, err := devices.StopTargetBinding(h.dev.state.Projection.VaultID, att.AttemptID, att.StartedAt, att.InitiatorCredentialID, att.DeviceID)
	if err != nil || subtle.ConstantTimeCompare([]byte(wantBind), []byte(body.StopTargetBinding)) != 1 {
		return nil, signer.CredentialID, &apiError{http.StatusForbidden, "stop_attempt_unverified", "stop_target_binding mismatch"}
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, signer.CredentialID, err
	}
	if _, err := h.commitDevicesLocked(KindDeviceEnrollStop, func(p *devices.DevicesProjection, t time.Time) error {
		aRow, _ := findPendingAttempt(p, body.AttemptID)
		if aRow == nil {
			return &apiError{http.StatusForbidden, "stop_attempt_unverified", "attempt not found"}
		}
		aRow.Status = devices.AttemptStatusBlocked
		aRow.MatchClosed = true
		aRow.MatchNumberHMAC = nil
		aRow.OutcomeAt = devices.StrPtr(devices.FormatUtcSeconds(t))
		aRow.OutcomeReason = devices.StrPtr("stopped")
		if !isBlockedDevice(p, aRow.DeviceID) {
			p.BlockedDevices = append(p.BlockedDevices, devices.BlockedDevice{
				BlockedAt: devices.FormatUtcSeconds(t),
				DeviceID:  aRow.DeviceID,
				Reason:    "stopped",
			})
		}
		until := devices.FormatUtcSeconds(t.Add(devices.PostBlockCooldown))
		updatedCD := false
		for i := range p.PasskeyCooldowns {
			if p.PasskeyCooldowns[i].PasskeyID == aRow.InitiatorCredentialID {
				p.PasskeyCooldowns[i].CooldownUntil = until
				updatedCD = true
				break
			}
		}
		if !updatedCD {
			p.PasskeyCooldowns = append(p.PasskeyCooldowns, devices.PasskeyCooldown{
				CooldownUntil: until,
				PasskeyID:     aRow.InitiatorCredentialID,
			})
		}
		h.appendSecurityEvent(p, devices.EventEnrollmentBlocked, devices.StrPtr(body.AttemptID), nil, nil, t)
		return nil
	}, nil); err != nil {
		return nil, signer.CredentialID, err
	}
	return map[string]any{
		"ok":         true,
		"attempt_id": body.AttemptID,
		"status":     devices.AttemptStatusBlocked,
	}, signer.CredentialID, nil
}

// deviceForget handles targeted Forget (§5.4 #2) without bumping global_signout_epoch.
func (h *Handler) deviceForget(a parsedAction, body *deviceForgetAction, req *actionRequest) (any, []byte, error) {
	if h.dev == nil {
		return nil, nil, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"}
	}
	if req.Assertion == nil {
		return nil, nil, badRequest("device.forget requires assertion")
	}
	if h.dev.isFencedOrResetPending() {
		signerID, err := h.appendFencedDefenseLocked(a, req, body.DeviceID, nil, "")
		if err != nil {
			return nil, signerID, err
		}
		return map[string]any{"ok": true, "device_id": body.DeviceID, "persisted_in": "fenced_journal"}, signerID, nil
	}
	liveFence, st, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return nil, req.Assertion.CredentialID, err
	}
	if body.VaultID != h.dev.state.Projection.VaultID {
		return nil, req.Assertion.CredentialID, conflict("vault_id_mismatch", "vault_id mismatch")
	}
	var signer store.Passkey
	if err := h.redeem(a, req, func(challenge []byte) error {
		var verr error
		signer, verr = h.verifyColdStartFencePasskeyLocked(liveFence, st, challenge, *req.Assertion)
		return verr
	}); err != nil {
		return nil, req.Assertion.CredentialID, err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, signer.CredentialID, err
	}
	if _, err := h.commitDevicesLocked(KindDeviceForget, func(p *devices.DevicesProjection, t time.Time) error {
		kd, _ := findKnownDevice(p, body.DeviceID)
		if kd != nil && kd.Status == devices.DeviceStatusKnown {
			ver, _ := devices.ValidateDPlus(kd.DeviceRevocationVersion)
			kd.DeviceRevocationVersion = devices.FormatD(ver + 1)
			kd.Status = devices.DeviceStatusRevoked
			kd.UIDeviceID = nil
			kd.UIDevicePublicKey = nil
			kd.PendingUIBindNonceHash = nil
			kd.PendingUIBindExpiresAt = nil
		}
		p.SessionBindings = slices.DeleteFunc(p.SessionBindings, func(sb devices.SessionBinding) bool {
			return sb.DeviceID == body.DeviceID
		})
		// Targeted Forget NEVER increments global_signout_epoch (§5.4 #2)!
		h.appendRevocation(p, "device_revoked", devices.StrPtr(body.DeviceID), t)
		h.appendSecurityEvent(p, devices.EventDeviceForgotten, nil, nil, nil, t)
		return nil
	}, nil); err != nil {
		return nil, signer.CredentialID, err
	}
	return map[string]any{"ok": true, "device_id": body.DeviceID}, signer.CredentialID, nil
}

// sessionEndAll handles global Sign Out Everywhere (§5.4 #4).
func (h *Handler) sessionEndAll(a parsedAction, body *sessionEndAllAction, req *actionRequest) (any, []byte, error) {
	if h.dev == nil {
		return nil, nil, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"}
	}
	if req.Assertion == nil {
		return nil, nil, badRequest("session.end_all requires assertion")
	}
	if h.dev.isFencedOrResetPending() {
		signerID, err := h.appendFencedDefenseLocked(a, req, "", nil, "")
		if err != nil {
			return nil, signerID, err
		}
		return map[string]any{"ok": true, "persisted_in": "fenced_journal"}, signerID, nil
	}
	liveFence, st, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return nil, req.Assertion.CredentialID, err
	}
	if body.VaultID != h.dev.state.Projection.VaultID {
		return nil, req.Assertion.CredentialID, conflict("vault_id_mismatch", "vault_id mismatch")
	}
	var signer store.Passkey
	if err := h.redeem(a, req, func(challenge []byte) error {
		var verr error
		signer, verr = h.verifyColdStartFencePasskeyLocked(liveFence, st, challenge, *req.Assertion)
		return verr
	}); err != nil {
		return nil, req.Assertion.CredentialID, err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, signer.CredentialID, err
	}
	if err := h.applySignoutEverywhereLocked(KindSessionEndAll); err != nil {
		return nil, signer.CredentialID, err
	}
	return map[string]any{
		"ok":                   true,
		"global_signout_epoch": h.dev.state.Projection.GlobalSignoutEpoch,
	}, signer.CredentialID, nil
}

func (h *Handler) applySignoutEverywhereLocked(opKind string) error {
	_, err := h.commitDevicesLocked(opKind, func(p *devices.DevicesProjection, t time.Time) error {
		ep, _ := devices.ValidateDPlus(p.GlobalSignoutEpoch)
		p.GlobalSignoutEpoch = devices.FormatD(ep + 1)
		p.SessionBindings = []devices.SessionBinding{}
		for i := range p.KnownDevices {
			if p.KnownDevices[i].DeviceKind == devices.DeviceKindBrowser {
				p.KnownDevices[i].UIDeviceID = nil
				p.KnownDevices[i].UIDevicePublicKey = nil
				p.KnownDevices[i].PendingUIBindNonceHash = nil
				p.KnownDevices[i].PendingUIBindExpiresAt = nil
			}
		}
		for i := range p.PendingAttempts {
			if p.PendingAttempts[i].Status == devices.AttemptStatusWaiting || p.PendingAttempts[i].Status == devices.AttemptStatusConfirmed || p.PendingAttempts[i].Status == devices.AttemptStatusRecoveryReady {
				p.PendingAttempts[i].Status = devices.AttemptStatusCancelled
				p.PendingAttempts[i].OutcomeAt = devices.StrPtr(devices.FormatUtcSeconds(t))
				p.PendingAttempts[i].OutcomeReason = devices.StrPtr("signout_everywhere")
			}
		}
		h.appendRevocation(p, "global_signout", nil, t)
		h.appendSecurityEvent(p, devices.EventSessionEndAll, nil, nil, nil, t)
		return nil
	}, nil)
	return err
}

// deviceUIKeyRebind handles partial-origin K_ui eviction recovery (§5.1).
func (h *Handler) deviceUIKeyRebind(a parsedAction, body *deviceUIKeyRebindAction, req *actionRequest, signer store.Passkey, challenge []byte) (any, error) {
	if h.dev == nil {
		return nil, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"}
	}
	if _, _, err := h.verifyLiveFenceUnfencedLocked(); err != nil {
		return nil, err
	}
	if body.VaultID != h.dev.state.Projection.VaultID {
		return nil, conflict("vault_id_mismatch", "vault_id mismatch")
	}
	kd, _ := findKnownDevice(&h.dev.state.Projection, body.DeviceID)
	if kd == nil || kd.Status != devices.DeviceStatusKnown {
		return nil, conflict("device_revoked", "device is not known")
	}
	if kd.DeviceKind != devices.DeviceKindBrowser {
		return nil, badRequest("device.ui_key.rebind is for browser installations only")
	}
	pub, _, err := devices.ParsePublicKey(kd.KeyAlg, kd.DevicePublicKey)
	if err != nil {
		return nil, &apiError{http.StatusForbidden, "device_proof_invalid", "stored key invalid"}
	}
	if err := h.verifyActionDeviceProof(KindDeviceUIKeyRebind, body.VaultID, devices.EncodeB64u(challenge), devices.BodySHA256Hex(a.canonical), kd.DeviceID, kd.DeviceKind, pub, req.DeviceProof, true); err != nil {
		return nil, err
	}
	if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
		return nil, err
	}
	if _, err := h.commitDevicesLocked(KindDeviceUIKeyRebind, func(p *devices.DevicesProjection, t time.Time) error {
		d, _ := findKnownDevice(p, body.DeviceID)
		if d == nil || d.Status != devices.DeviceStatusKnown {
			return conflict("device_revoked", "device revoked")
		}
		d.UIDeviceID = nil
		d.UIDevicePublicKey = nil
		d.PendingUIBindNonceHash = nil
		d.PendingUIBindExpiresAt = nil
		p.SessionBindings = slices.DeleteFunc(p.SessionBindings, func(sb devices.SessionBinding) bool {
			return sb.DeviceID == body.DeviceID
		})
		h.appendRevocation(p, "device_revoked", devices.StrPtr(body.DeviceID), t)
		return nil
	}, nil); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "device_id": body.DeviceID, "ui_key_bound": false}, nil
}

type resetWrappedVaultKeyView struct {
	CredentialID    string `json:"credential_id"`
	PRFSalt         string `json:"prf_salt"`
	WrappedVaultKey string `json:"wrapped_vault_key"`
}

func resetChallengeContext(vaultID, gen, fenceSeq, witnessHash, resetCodeHash, resetExpiresAt string, canonicalAction []byte) []byte {
	actionSHA := devices.SHA256Hex(canonicalAction)
	return []byte("scro/v1/reset-challenge\x00" + vaultID + "\x00" + gen + "\x00" + fenceSeq + "\x00" + witnessHash + "\x00" + resetCodeHash + "\x00" + resetExpiresAt + "\x00" + actionSHA)
}

func journalRemovedPasskeyIDs(records []devices.FencedDefenseRecord) map[string]struct{} {
	out := make(map[string]struct{})
	for _, rec := range records {
		if rec.Kind == KindPasskeyRemove || rec.Kind == "passkey.remove_locked" {
			if rec.Target != "" {
				out[rec.Target] = struct{}{}
			}
		}
	}
	return out
}

// issueResetEnrollChallenge implements the cleared v5 reset-scoped PRF challenge
// on POST /v1/challenges for action.kind == "vault.reset_enroll".
func (h *Handler) issueResetEnrollChallenge(a parsedAction, body *vaultResetEnrollAction, resetCode string) (any, error) {
	if h.dev == nil {
		return nil, &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"}
	}
	// Explicit browser/ES384 release gate at Proxy Handler (rejects valid iOS/ES256 directly).
	if body.DeviceKind != devices.DeviceKindBrowser || body.DeviceKeyAlg != devices.AlgES384 {
		return nil, &apiError{http.StatusForbidden, "reset_challenge_browser_only", "vault.reset_enroll challenge requires a browser ES384 device"}
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	var out any
	var gateErr error
	if werr := h.dev.journal.WithLock(func() error {
		if h.dev.fenceUncertain {
			gateErr = &apiError{http.StatusServiceUnavailable, "fence_uncertain", "external witness fence outcome is uncertain"}
			return nil
		}
		if h.dev.fenced || h.dev.setupInterrupted {
			gateErr = conflict("fence_mismatch", "vault is fenced")
			return nil
		}
		liveFence, rerr := h.dev.fence.Read()
		if rerr != nil {
			gateErr = &apiError{http.StatusServiceUnavailable, "fence_unavailable", "external witness fence unavailable"}
			return nil
		}
		if h.dev.state == nil || h.dev.state.Projection.EnforcementMode != devices.ModeResetPending ||
			h.dev.state.Projection.ResetCeremony == nil || liveFence.EnforcementMode != devices.ModeResetPending {
			gateErr = conflict("not_reset_pending", "vault is not in reset_pending mode")
			return nil
		}
		rc := h.dev.state.Projection.ResetCeremony
		if liveFence.VaultID == nil || *liveFence.VaultID != body.VaultID ||
			body.VaultID != h.dev.state.Projection.VaultID ||
			liveFence.EnforcementGeneration != h.dev.state.Projection.EnforcementGeneration {
			gateErr = conflict("fence_mismatch", "external fence does not match reset_pending state")
			return nil
		}
		liveVaultID := *liveFence.VaultID

		st, derr := h.o.Store.DurableSnapshot()
		if derr != nil {
			gateErr = &apiError{http.StatusServiceUnavailable, "fence_uncertain", "vault state durability is uncertain"}
			return nil
		}
		_, stH, err := devices.VaultStateProjectionSHA256(st.VaultStateProjection())
		if err != nil {
			gateErr = err
			return nil
		}
		_, ldH, err := devices.LockedDefensesProjectionSHA256(st.LockedDefensesProjection())
		if err != nil {
			gateErr = err
			return nil
		}
		_, devH, err := devices.DevicesStoreProjectionSHA256(&h.dev.state.Projection)
		if err != nil {
			gateErr = err
			return nil
		}
		_, localW, err := devices.ComputeWitness(h.dev.state.Projection.VaultID, h.dev.state.Projection.EnforcementGeneration, h.dev.state.Projection.FenceSeq, h.dev.state.PrevWitnessHash, stH, ldH, devH)
		if err != nil ||
			h.dev.state.Projection.FenceSeq != liveFence.FenceSeq ||
			h.dev.state.Projection.EnforcementGeneration != liveFence.EnforcementGeneration ||
			localW != liveFence.WitnessHash ||
			stH != liveFence.VaultStateSHA256 ||
			ldH != liveFence.LockedDefensesSHA256 ||
			devH != liveFence.DevicesStoreSHA256 {
			gateErr = conflict("fence_mismatch", "local state does not match reset_pending fence witness")
			return nil
		}

		// Read-only verification of acknowledged fenced-defense journal prefix (zero writes/truncation).
		prefixRes, perr := h.dev.journal.VerifyPrefixReadOnlyLocked(liveVaultID)
		if perr != nil {
			gateErr = conflict("fenced_journal_incomplete", "fenced defense journal verification failed")
			return nil
		}
		if prefixRes.Head.Epoch != liveFence.JournalEpoch {
			gateErr = conflict("fenced_epoch_superseded", "journal head epoch does not match fence journal_epoch")
			return nil
		}
		journalRemoved := journalRemovedPasskeyIDs(prefixRes.Records)

		now := h.o.Now()
		rcExp, expErr := devices.ValidateUtcSeconds(rc.ExpiresAt)
		if expErr != nil || !now.Before(rcExp) {
			gateErr = &apiError{http.StatusGone, "reset_expired", "reset ceremony expired"}
			return nil
		}
		wantDigest := devices.ResetAuthDigest(resetCode)
		if subtle.ConstantTimeCompare([]byte(wantDigest), []byte(rc.ResetCodeHash)) != 1 ||
			subtle.ConstantTimeCompare([]byte(wantDigest), []byte(body.ResetAuthDigest)) != 1 {
			gateErr = &apiError{http.StatusForbidden, "reset_code_invalid", "invalid reset code"}
			return nil
		}

		wrappedKeys := make([]resetWrappedVaultKeyView, 0, len(liveFence.ActivePasskeyIDs))
		for _, credID := range liveFence.ActivePasskeyIDs {
			if slices.Contains(rc.ExcludedPasskeys, credID) {
				continue
			}
			if _, removedInJournal := journalRemoved[credID]; removedInJournal {
				continue
			}
			entry, ok := devices.LookupPasskeyVerifier(liveFence, credID)
			if !ok {
				gateErr = conflict("fence_verifier_set_inconsistent", "external fence verifier set is inconsistent")
				return nil
			}
			localPK, found := h.listedByB64(st, credID)
			if !found {
				// If removed while locked, listedByB64 skips it; distinguish removed-while-locked from missing!
				idx := slices.IndexFunc(st.Passkeys, func(p store.Passkey) bool {
					return devices.EncodeB64u(p.CredentialID) == credID
				})
				if idx >= 0 && st.RemovedWhileLocked(st.Passkeys[idx].CredentialID) {
					continue
				}
				_ = h.o.Vault.Lock(vault.EventErrorLock)
				gateErr = &apiError{http.StatusForbidden, "passkey_verifier_mismatch", "local passkey missing from state"}
				return nil
			}
			localDigest, derr := devices.PasskeyVerifierDigest(h.dev.passkeyVerifierInput(localPK))
			if derr != nil || subtle.ConstantTimeCompare([]byte(localDigest), []byte(entry.VerifierSHA256)) != 1 {
				_ = h.o.Vault.Lock(vault.EventErrorLock)
				gateErr = &apiError{http.StatusForbidden, "passkey_verifier_mismatch", "local passkey verifier does not match external fence"}
				return nil
			}
			// Filter strictly to PRF-unlocking passkeys (omit approves-only and native unwrap_key passkeys).
			if localPK.Unlocks() && len(localPK.PRFSalt) > 0 && len(localPK.WrappedVaultKey) > 0 && len(localPK.UnwrapKey) == 0 {
				wrappedKeys = append(wrappedKeys, resetWrappedVaultKeyView{
					CredentialID:    credID,
					PRFSalt:         devices.EncodeB64u(localPK.PRFSalt),
					WrappedVaultKey: devices.EncodeB64u(localPK.WrappedVaultKey),
				})
			}
		}
		if len(wrappedKeys) == 0 {
			gateErr = conflict("no_unlocking_passkey", "no surviving PRF unlocking passkey available for reset")
			return nil
		}

		ctxBytes := resetChallengeContext(liveVaultID, liveFence.EnforcementGeneration, liveFence.FenceSeq, liveFence.WitnessHash, rc.ResetCodeHash, rc.ExpiresAt, a.canonical)
		issued, ierr := h.challenges.IssueWithContext(a.canonical, webauthn.ResetNonceDomain, ctxBytes, rcExp)
		if ierr != nil {
			gateErr = ierr
			return nil
		}
		out = map[string]any{
			"nonce":              issued.Nonce,
			"challenge":          issued.Challenge,
			"expires_at":         issued.ExpiresAt.UTC().Format(time.RFC3339),
			"wrapped_vault_keys": wrappedKeys,
		}
		return nil
	}); werr != nil {
		return nil, &apiError{http.StatusServiceUnavailable, "fence_unavailable", "failed to acquire external journal lock"}
	}
	if gateErr != nil {
		return nil, gateErr
	}
	return out, nil
}

// vaultResetEnroll implements §2.2 #4 Step B (one-use atomic zero-device reset re-entry
// with full 6-kind fenced defense replay + 3-phase crash-recoverable journal rollover).
func (h *Handler) vaultResetEnroll(a parsedAction, body *vaultResetEnrollAction, req *actionRequest) (any, []byte, string, string, error) {
	if h.dev == nil {
		return nil, nil, "", "", &apiError{http.StatusNotFound, "not_found", "device confirmation not enabled"}
	}
	if req.Assertion == nil || req.DeviceProof == nil || req.ResetCode == nil || len(req.VaultKey) != vault.KeySize {
		return nil, nil, "", "", badRequest("vault.reset_enroll requires assertion, device_proof, reset_code and 32-byte vault_key")
	}
	defer clear(req.VaultKey)

	if h.dev.fenceUncertain {
		return nil, req.Assertion.CredentialID, "", "", &apiError{http.StatusServiceUnavailable, "fence_uncertain", "external witness fence outcome is uncertain"}
	}
	if h.dev.fenced || h.dev.setupInterrupted {
		return nil, req.Assertion.CredentialID, "", "", conflict("fence_mismatch", "vault is fenced")
	}
	if h.dev.state == nil || h.dev.state.Projection.EnforcementMode != devices.ModeResetPending || h.dev.state.Projection.ResetCeremony == nil {
		return nil, req.Assertion.CredentialID, "", "", conflict("not_reset_pending", "vault is not in reset_pending mode")
	}
	rc := h.dev.state.Projection.ResetCeremony
	now := h.o.Now()
	if exp, err := devices.ValidateUtcSeconds(rc.ExpiresAt); err != nil || !now.Before(exp) {
		return nil, req.Assertion.CredentialID, "", "", &apiError{http.StatusGone, "reset_expired", "reset ceremony expired"}
	}
	wantDigest := devices.ResetAuthDigest(*req.ResetCode)
	if subtle.ConstantTimeCompare([]byte(wantDigest), []byte(rc.ResetCodeHash)) != 1 ||
		subtle.ConstantTimeCompare([]byte(wantDigest), []byte(body.ResetAuthDigest)) != 1 {
		return nil, req.Assertion.CredentialID, "", "", &apiError{http.StatusForbidden, "reset_code_invalid", "invalid reset code"}
	}

	var prefixRes devices.PrefixCheckResult
	var lockErr error
	var stepBResp any
	var stepBSignerID []byte
	var stepBDevID, stepBVB string

	// Acquire external fenced-defenses.lock across Step B verify -> replay -> Fence CAS -> 3-phase rollover!
	if werr := h.dev.journal.WithLock(func() error {
		if h.dev.fenceUncertain {
			lockErr = &apiError{http.StatusServiceUnavailable, "fence_uncertain", "external witness fence outcome is uncertain"}
			return nil
		}
		liveFence, rerr := h.dev.fence.Read()
		if rerr != nil {
			lockErr = &apiError{http.StatusServiceUnavailable, "fence_unavailable", "external witness fence unavailable"}
			return nil
		}
		if liveFence.EnforcementMode != devices.ModeResetPending ||
			liveFence.VaultID == nil ||
			*liveFence.VaultID != body.VaultID ||
			body.VaultID != h.dev.state.Projection.VaultID ||
			liveFence.EnforcementGeneration != h.dev.state.Projection.EnforcementGeneration {
			lockErr = conflict("fence_mismatch", "external fence does not match reset_pending state")
			return nil
		}
		liveVaultID := *liveFence.VaultID

		// Verify durable state and exact 3-projection match with reset_pending Fence
		st, derr := h.o.Store.DurableSnapshot()
		if derr != nil {
			lockErr = &apiError{http.StatusServiceUnavailable, "fence_uncertain", "vault state durability is uncertain"}
			return nil
		}
		_, stH, err := devices.VaultStateProjectionSHA256(st.VaultStateProjection())
		if err != nil {
			lockErr = err
			return nil
		}
		_, ldH, err := devices.LockedDefensesProjectionSHA256(st.LockedDefensesProjection())
		if err != nil {
			lockErr = err
			return nil
		}
		_, devH, err := devices.DevicesStoreProjectionSHA256(&h.dev.state.Projection)
		if err != nil {
			lockErr = err
			return nil
		}
		_, localW, err := devices.ComputeWitness(h.dev.state.Projection.VaultID, h.dev.state.Projection.EnforcementGeneration, h.dev.state.Projection.FenceSeq, h.dev.state.PrevWitnessHash, stH, ldH, devH)
		if err != nil ||
			h.dev.state.Projection.FenceSeq != liveFence.FenceSeq ||
			h.dev.state.Projection.EnforcementGeneration != liveFence.EnforcementGeneration ||
			localW != liveFence.WitnessHash ||
			stH != liveFence.VaultStateSHA256 ||
			ldH != liveFence.LockedDefensesSHA256 ||
			devH != liveFence.DevicesStoreSHA256 {
			lockErr = conflict("fence_mismatch", "local state does not match reset_pending fence witness")
			return nil
		}

		// Step 1 on active fenced-defenses-e<E>.jsonl: verify prefix & truncate any unacked crash suffix
		onTrunc := func(sha string, extra int64) {
			if ae, err := audit.SystemEvent(now, audit.KindFencedJournalUnackedSuffixTrunc, map[string]any{
				"truncated_suffix_sha256": sha,
				"truncated_bytes":         extra,
			}); err == nil {
				_ = h.o.Audit.Append(ae)
			}
		}
		prefixRes, err = h.dev.journal.VerifyAndRecoverPrefixLocked(liveVaultID)
		if err != nil {
			lockErr = conflict("fenced_journal_incomplete", "fenced defense journal verification failed")
			return nil
		}
		if prefixRes.TruncatedSuffixSHA256 != "" {
			onTrunc(prefixRes.TruncatedSuffixSHA256, prefixRes.TruncatedSuffixBytes)
		}
		head := prefixRes.Head
		records := prefixRes.Records
		if head.Epoch != liveFence.JournalEpoch {
			lockErr = conflict("fenced_epoch_superseded", "journal head epoch does not match fence journal_epoch")
			return nil
		}

		// Verify VaultKey & state MACs
		if err := h.o.Vault.CheckKey(req.VaultKey); err != nil {
			lockErr = &apiError{http.StatusForbidden, "wrong_vault_key", "vault key does not open vault check"}
			return nil
		}
		macKey, err := vault.NewMACKey(req.VaultKey)
		if err != nil {
			lockErr = err
			return nil
		}
		defer macKey.Clear()
		if err := st.CheckRecords(macKey); err != nil {
			lockErr = &apiError{http.StatusForbidden, "state_mac", "state.json MAC verification failed"}
			return nil
		}

		// Unconditionally verify signer is in Fence.active_passkey_ids, NOT excluded, and NOT removed in acknowledged journal.
		journalRemoved := journalRemovedPasskeyIDs(records)
		credIDB64 := devices.EncodeB64u(req.Assertion.CredentialID)
		if _, remInJ := journalRemoved[credIDB64]; remInJ {
			lockErr = &apiError{http.StatusForbidden, "passkey_removed", "passkey was removed in acknowledged fenced defense journal"}
			return nil
		}
		if !slices.Contains(liveFence.ActivePasskeyIDs, credIDB64) || slices.Contains(rc.ExcludedPasskeys, credIDB64) {
			lockErr = &apiError{http.StatusForbidden, "passkey_excluded", "passkey is excluded or not active in external fence"}
			return nil
		}
		pub, _, err := devices.ParsePublicKey(body.DeviceKeyAlg, body.DevicePublicKey)
		if err != nil {
			lockErr = badRequest("invalid device public key")
			return nil
		}

		rcExp, _ := devices.ValidateUtcSeconds(rc.ExpiresAt)
		resetCtx := resetChallengeContext(liveVaultID, liveFence.EnforcementGeneration, liveFence.FenceSeq, liveFence.WitnessHash, rc.ResetCodeHash, rc.ExpiresAt, a.canonical)
		var signer store.Passkey
		if err := h.challenges.RedeemWithContext(a.canonical, req.Nonce, webauthn.ResetNonceDomain, resetCtx, rcExp, func(challenge []byte) error {
			if err := h.verifyActionDeviceProof(KindVaultResetEnroll, body.VaultID, devices.EncodeB64u(challenge), devices.BodySHA256Hex(a.canonical), body.DeviceID, body.DeviceKind, pub, req.DeviceProof, true); err != nil {
				return err
			}
			pk, verr := h.verifyColdStartFencePasskeyLocked(liveFence, st, challenge, *req.Assertion)
			if verr != nil {
				return verr
			}
			if !pk.Unlocks() {
				return &apiError{http.StatusForbidden, "approves_only", "vault.reset_enroll requires an unlocking passkey"}
			}
			count, verr := h.o.RelyingParty.VerifyAssertion(challenge, webauthn.Passkey{
				CredentialID:   pk.CredentialID,
				PublicKey:      pk.PublicKey,
				Alg:            pk.Alg,
				SignCount:      pk.SignCount,
				BackupEligible: pk.BackupEligible,
			}, *req.Assertion)
			if verr != nil {
				return &apiError{http.StatusForbidden, "bad_assertion", "passkey assertion failed"}
			}
			pk.SignCount = count
			signer = pk
			return nil
		}); err != nil {
			if errors.Is(err, webauthn.ErrCapExpired) {
				lockErr = &apiError{http.StatusGone, "reset_expired", "reset ceremony expired"}
			} else if errors.Is(err, webauthn.ErrNonceExpired) {
				lockErr = unauthorized("nonce_expired", "challenge nonce expired; request a new challenge")
			} else if errors.Is(err, webauthn.ErrUnknownNonce) {
				lockErr = unauthorized("bad_nonce", "nonce unknown, used, wrong context or expired; request a new challenge")
			} else {
				lockErr = err
			}
			return nil
		}
		stepBSignerID = signer.CredentialID

		// Build nextState: apply mandatory & operator exclusions FIRST, then replay ALL 6 fenced defense kinds + signed_while_locked
		nextState := st.Clone()
		nextState.Passkeys = slices.DeleteFunc(nextState.Passkeys, func(p store.Passkey) bool {
			return slices.Contains(rc.ExcludedPasskeys, devices.EncodeB64u(p.CredentialID))
		})
		for i := range nextState.Passkeys {
			if slices.Contains(rc.ExcludedRecoveryRoles, devices.EncodeB64u(nextState.Passkeys[i].CredentialID)) {
				nextState.Passkeys[i].Recovery = nil
				msg, merr := nextState.Passkeys[i].MACMessage()
				if merr != nil {
					lockErr = merr
					return nil
				}
				mac, merr := macKey.RecordMAC(msg)
				if merr != nil {
					lockErr = merr
					return nil
				}
				nextState.Passkeys[i].MAC = mac
			}
		}
		if err := checkRemove(nextState, nil); err != nil {
			lockErr = err
			return nil
		}

		// Fold existing signed_while_locked against post-exclusion passkeys
		nextState.FoldSignedWhileLocked(h.verifySignedWhileLocked, now)

		nextProj := cloneProjection(h.dev.state.Projection)
		nextSeq, _ := devices.ValidateD0(nextProj.FenceSeq)
		newFenceSeqStr := devices.FormatD(nextSeq + 1)
		nextProj.FenceSeq = newFenceSeqStr
		nextProj.EnforcementMode = devices.ModeEnforced
		nextProj.ResetCeremony = nil
		nextProj.LastConsumedFencedDefenseHead = &devices.ConsumedFencedDefenseHead{
			Epoch:           head.Epoch,
			RecordCount:     head.RecordCount,
			ActiveFileBytes: head.ActiveFileBytes,
			ChainSHA256:     head.ChainSHA256,
		}

		// Replay all 6 fenced defense kinds from verified records[0..K-1] against post-exclusion passkeys & Fence.active_pending_attempts!
		for _, rec := range records {
			signerIdx := slices.IndexFunc(nextState.Passkeys, func(p store.Passkey) bool {
				return devices.EncodeB64u(p.CredentialID) == rec.SignerCredentialID
			})
			if signerIdx < 0 {
				continue
			}
			recPK := nextState.Passkeys[signerIdx]
			nonceBytes, err1 := base64.RawURLEncoding.Strict().DecodeString(rec.Nonce)
			cdBytes, err2 := base64.RawURLEncoding.Strict().DecodeString(rec.ClientDataJSON)
			adBytes, err3 := base64.RawURLEncoding.Strict().DecodeString(rec.AuthenticatorData)
			sigBytes, err4 := base64.RawURLEncoding.Strict().DecodeString(rec.Signature)
			if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
				continue
			}
			ch, err := webauthn.ChallengeFor([]byte(rec.CanonicalAction), nonceBytes)
			if err != nil {
				continue
			}
			if err := h.o.RelyingParty.CheckAssertion(ch, webauthn.Passkey{
				CredentialID:   recPK.CredentialID,
				PublicKey:      recPK.PublicKey,
				Alg:            recPK.Alg,
				SignCount:      recPK.SignCount,
				BackupEligible: recPK.BackupEligible,
			}, webauthn.Assertion{
				CredentialID:      recPK.CredentialID,
				ClientDataJSON:    cdBytes,
				AuthenticatorData: adBytes,
				Signature:         sigBytes,
			}); err != nil {
				continue
			}

			switch rec.Kind {
			case KindSecurityCancel:
				pa, perr := parseAction([]byte(rec.CanonicalAction), h.limits)
				if perr == nil {
					if sb, ok := pa.body.(*securityChangeAction); ok {
						for i := range nextState.SecurityChanges {
							if bytes.Equal(nextState.SecurityChanges[i].ID, sb.ID) {
								t := now
								nextState.SecurityChanges[i].CancelledAt = &t
							}
						}
					}
				}
			case KindPasskeyRemove:
				pa, perr := parseAction([]byte(rec.CanonicalAction), h.limits)
				if perr == nil {
					if rb, ok := pa.body.(*passkeyRemoveAction); ok {
						tIdx := slices.IndexFunc(nextState.Passkeys, func(p store.Passkey) bool {
							return bytes.Equal(p.CredentialID, rb.CredentialID)
						})
						if tIdx >= 0 && !nextState.Passkeys[tIdx].Unlocks() && checkRemove(nextState, rb.CredentialID) == nil {
							nextState.Passkeys = slices.Delete(nextState.Passkeys, tIdx, tIdx+1)
						}
					}
				}
			case KindDeviceEnrollStop:
				pa, perr := parseAction([]byte(rec.CanonicalAction), h.limits)
				if perr != nil {
					continue
				}
				sb, ok := pa.body.(*deviceEnrollStopAction)
				if !ok {
					continue
				}
				var foundAtt *devices.FencePendingAttempt
				for i := range liveFence.ActivePendingAttempts {
					if liveFence.ActivePendingAttempts[i].AttemptID == sb.AttemptID {
						foundAtt = &liveFence.ActivePendingAttempts[i]
						break
					}
				}
				if foundAtt == nil {
					lockErr = &apiError{http.StatusForbidden, "stop_attempt_unverified", "fenced Stop attempt missing from external fence"}
					return nil
				}
				wantBind, berr := devices.StopTargetBinding(liveVaultID, foundAtt.AttemptID, foundAtt.StartedAt, foundAtt.InitiatorPasskeyID, foundAtt.TargetDeviceID)
				if berr != nil || subtle.ConstantTimeCompare([]byte(wantBind), []byte(sb.StopTargetBinding)) != 1 {
					lockErr = &apiError{http.StatusForbidden, "stop_attempt_unverified", "fenced Stop target binding mismatch"}
					return nil
				}
				recAt, _ := devices.ValidateUtcSeconds(rec.At)
				attStart, _ := devices.ValidateUtcSeconds(foundAtt.StartedAt)
				if recAt.Before(attStart) {
					lockErr = &apiError{http.StatusForbidden, "stop_attempt_unverified", "fenced Stop timestamp precedes attempt start"}
					return nil
				}
				if !isBlockedDevice(&nextProj, foundAtt.TargetDeviceID) {
					nextProj.BlockedDevices = append(nextProj.BlockedDevices, devices.BlockedDevice{
						BlockedAt: rec.At,
						DeviceID:  foundAtt.TargetDeviceID,
						Reason:    "stopped_fenced",
					})
				}
				until := devices.FormatUtcSeconds(recAt.Add(devices.PostBlockCooldown))
				updatedCD := false
				for i := range nextProj.PasskeyCooldowns {
					if nextProj.PasskeyCooldowns[i].PasskeyID == foundAtt.InitiatorPasskeyID {
						if until > nextProj.PasskeyCooldowns[i].CooldownUntil {
							nextProj.PasskeyCooldowns[i].CooldownUntil = until
						}
						updatedCD = true
						break
					}
				}
				if !updatedCD {
					nextProj.PasskeyCooldowns = append(nextProj.PasskeyCooldowns, devices.PasskeyCooldown{
						CooldownUntil: until,
						PasskeyID:     foundAtt.InitiatorPasskeyID,
					})
				}
				h.appendSecurityEvent(&nextProj, devices.EventEnrollmentBlocked, devices.StrPtr(foundAtt.AttemptID), nil, nil, now)
			case KindDeviceForget, KindSessionEndAll, KindVaultLock:
			}
		}

		if isBlockedDevice(&nextProj, body.DeviceID) {
			lockErr = &apiError{http.StatusForbidden, "device_blocked", "enrolling device was stopped in fenced defense journal"}
			return nil
		}

		var uiDevID, uiDevPub *string
		if body.DeviceKind == devices.DeviceKindIOS {
			uiDevID = devices.StrPtr(body.DeviceID)
			uiDevPub = devices.StrPtr(body.DevicePublicKey)
		}
		nextProj.KnownDevices = []devices.KnownDevice{
			{
				DeviceID:                body.DeviceID,
				DeviceKind:              body.DeviceKind,
				DevicePublicKey:         body.DevicePublicKey,
				DeviceRevocationVersion: "1",
				EnrolledAt:              devices.FormatUtcSeconds(now),
				EnrolledByPasskey:       credIDB64,
				KeyAlg:                  body.DeviceKeyAlg,
				Label:                   signer.Name,
				PairedPasskeyID:         body.PairedPasskeyID,
				PairingGeneration:       body.PairingGeneration,
				Status:                  devices.DeviceStatusKnown,
				UIDeviceID:              uiDevID,
				UIDevicePublicKey:       uiDevPub,
			},
		}
		nextProj.Normalize()

		setSignCount(&nextState, signer)
		nextState.SignedWhileLocked = nil
		if err := nextState.Seal(macKey); err != nil {
			lockErr = err
			return nil
		}

		_, newStH, err := devices.VaultStateProjectionSHA256(nextState.VaultStateProjection())
		if err != nil {
			lockErr = err
			return nil
		}
		_, newLdH, err := devices.LockedDefensesProjectionSHA256(nextState.LockedDefensesProjection())
		if err != nil {
			lockErr = err
			return nil
		}
		_, newDevH, err := devices.DevicesStoreProjectionSHA256(&nextProj)
		if err != nil {
			lockErr = err
			return nil
		}
		prevW := h.dev.state.WitnessHash
		_, targetW, err := devices.ComputeWitness(nextProj.VaultID, nextProj.EnforcementGeneration, newFenceSeqStr, prevW, newStH, newLdH, newDevH)
		if err != nil {
			lockErr = err
			return nil
		}

		intent := &devices.IntentFile{
			ConsumedActiveFileBytes:      head.ActiveFileBytes,
			ConsumedChainSHA256:          head.ChainSHA256,
			ConsumedEpoch:                head.Epoch,
			ConsumedRecordCount:          head.RecordCount,
			CreatedAt:                    devices.FormatUtcSeconds(now),
			ExpectedDevicesStoreSHA256:   newDevH,
			ExpectedLockedDefensesSHA256: newLdH,
			ExpectedVaultStateSHA256:     newStH,
			OpKind:                       KindVaultResetEnroll,
			PrevWitnessHash:              prevW,
			TargetFenceSeq:               newFenceSeqStr,
			TargetWitnessHash:            targetW,
			VaultID:                      nextProj.VaultID,
		}
		if err := devices.WriteIntentFile(h.dev.dataDir, devices.MutationIntent, intent); err != nil {
			lockErr = err
			return nil
		}
		if err := h.record(a, signer.CredentialID, req, req.Assertion, 0); err != nil {
			lockErr = err
			return nil
		}
		if err := h.o.Store.Update(func(s *store.State) error {
			*s = nextState.Clone()
			return nil
		}); err != nil {
			lockErr = err
			return nil
		}
		nextFile := &devices.DevicesFile{
			Projection:      nextProj,
			PrevWitnessHash: prevW,
			WitnessHash:     targetW,
		}
		if err := devices.WriteDevicesFile(h.dev.dataDir, h.dev.deviceMetaKey, nextFile); err != nil {
			h.dev.fenceUncertain = true
			lockErr = &apiError{http.StatusServiceUnavailable, "fence_uncertain", "failed to write devices.json"}
			return nil
		}

		epVal, _ := devices.ValidateDPlus(liveFence.JournalEpoch)
		nextJournalEpoch := devices.FormatD(epVal + 1)
		nextFence, err := h.dev.buildFenceRecord(nextState, &nextProj, prevW, newStH, newLdH, newDevH, targetW, nextJournalEpoch, now)
		if err != nil {
			h.dev.fenceUncertain = true
			lockErr = &apiError{http.StatusServiceUnavailable, "fence_uncertain", "failed to build fence record"}
			return nil
		}
		nextFence.ActivePendingAttempts = []devices.FencePendingAttempt{}
		if err := h.dev.fence.CompareAndSwap(liveFence.FenceSeq, liveFence.WitnessHash, nextFence); err != nil {
			h.dev.fenceUncertain = true
			lockErr = &apiError{http.StatusServiceUnavailable, "fence_uncertain", "external witness fence CAS failed"}
			return nil
		}

		var rolloverHooks *devices.RolloverHooks
		if h.dev.hooks != nil {
			rolloverHooks = h.dev.hooks.RolloverHooks
		}
		if err := h.dev.journal.RolloverPostCASLocked(
			nextProj.VaultID,
			*nextProj.LastConsumedFencedDefenseHead,
			newFenceSeqStr,
			nextJournalEpoch,
			onTrunc,
			rolloverHooks,
		); err != nil {
			if errors.Is(err, devices.ErrFencedJournalUnexpected) {
				h.dev.fenced = true
				lockErr = conflict("fenced_journal_unexpected_tail", "fenced journal advanced unexpectedly; entering fenced mode")
				return nil
			}
			h.dev.fenced = true
			lockErr = &apiError{http.StatusServiceUnavailable, "fence_uncertain", "fenced journal rollover failed"}
			return nil
		}
		_ = devices.RemoveIntentFile(h.dev.dataDir, devices.MutationIntent)
		h.dev.state = nextFile
		h.dev.fenced = false
		h.dev.fenceUncertain = false
		if h.o.Vault.State() == vault.Locked {
			_ = h.o.Vault.Unlock(req.VaultKey, h.o.MaxWindow)
		}
		h.verified.set(nextState.Passkeys)

		vb := devices.RandomB16()
		stepBDevID = body.DeviceID
		stepBVB = vb
		stepBResp = map[string]any{
			"ok":                        true,
			"vault_id":                  nextProj.VaultID,
			"device_id":                 body.DeviceID,
			"vault_binding_id":          vb,
			"ui_key_bound":              uiDevID != nil,
			"enforcement_mode":          devices.ModeEnforced,
			"enforcement_generation":    nextProj.EnforcementGeneration,
			"device_revocation_version": "1",
			"global_signout_epoch":      nextProj.GlobalSignoutEpoch,
		}
		return nil
	}); werr != nil {
		return nil, req.Assertion.CredentialID, "", "", &apiError{http.StatusServiceUnavailable, "fence_unavailable", "failed to acquire fenced defense journal lock"}
	}
	if lockErr != nil {
		return nil, stepBSignerID, "", "", lockErr
	}
	return stepBResp, stepBSignerID, stepBDevID, stepBVB, nil
}

// --- Relay Ingress Helpers (§5.1, §5.3.2, §5.3.7) ---

// prepareRelayDeviceAuth verifies Fence, known device, X-Scro-Device-Proof (Type B ceremony_v1),
// optional gate_ceremony_mac / ui_bind_nonce_hash for signin.finish, records a single-use auth_id,
// and returns headers to forward to Gate (X-Scro-Enforcement-Generation, X-Scro-Device-Auth) + signer passkey & deviceID.
func (h *Handler) prepareRelayDeviceAuth(r *http.Request, relayName string, rawBody []byte) (map[string]string, store.Passkey, string, string, error) {
	if h.dev == nil {
		return nil, store.Passkey{}, "", "", nil
	}
	hdrRaw := r.Header.Get("X-Scro-Device-Proof")
	if hdrRaw == "" {
		return nil, store.Passkey{}, "", "", unauthorized("device_proof_required", "X-Scro-Device-Proof required for relay finish")
	}
	hdr, err := devices.ParseCeremonyProofHeader(hdrRaw)
	if err != nil {
		return nil, store.Passkey{}, "", "", badRequest("malformed X-Scro-Device-Proof")
	}
	wantPurpose := "relay.finish:" + relayName
	if hdr.Purpose != wantPurpose {
		return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "device_proof_invalid", "wrong relay proof purpose"}
	}

	var parsed struct {
		Assertion       gateAssertion `json:"assertion"`
		CeremonyID      string        `json:"ceremony_id"`
		GateCeremonyMAC string        `json:"gate_ceremony_mac"`
		UIBindNonceHash string        `json:"ui_bind_nonce_hash"`
		UIDeviceID      string        `json:"ui_device_id"`
		UIDevicePubKey  string        `json:"ui_device_public_key"`
		ExpiresAtS      string        `json:"expires_at_s"`
	}
	_ = json.Unmarshal(rawBody, &parsed)

	h.mu.Lock()
	defer h.mu.Unlock()
	liveFence, st, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return nil, store.Passkey{}, "", "", err
	}
	if _, ok := h.VerifiedPasskeys(); !ok {
		return nil, store.Passkey{}, "", "", &apiError{http.StatusServiceUnavailable, "passkeys_unavailable", "Unlock the vault to verify its passkeys."}
	}
	now := h.o.Now()
	if _, err := devices.CheckTimestampWindow(hdr.TimestampS, now); err != nil {
		return nil, store.Passkey{}, "", "", unauthorized("proof_expired", "device proof expired")
	}
	kd, _ := findKnownDevice(&h.dev.state.Projection, hdr.DeviceID)
	if kd == nil || kd.Status != devices.DeviceStatusKnown {
		return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "device_confirmation_required", "device is not known"}
	}
	if err := devices.ValidateKeyAlgForKind(kd.DeviceKind, hdr.Alg); err != nil {
		return nil, store.Passkey{}, "", "", badRequest("wrong proof algorithm for device kind")
	}
	if h.dev.replay.Seen(hdr.DeviceID, hdr.Purpose, hdr.RequestNonce, now) {
		return nil, store.Passkey{}, "", "", unauthorized("proof_replayed", "device proof replayed")
	}

	// Verify assertion challenge & passkey
	assertion, ok := parsed.Assertion.assertion()
	if !ok {
		return nil, store.Passkey{}, "", "", badRequest("missing assertion in relay finish body")
	}
	var cdata struct {
		Challenge webauthn.Base64URL `json:"challenge"`
	}
	if json.Unmarshal(assertion.ClientDataJSON, &cdata) != nil || len(cdata.Challenge) != sha256.Size {
		return nil, store.Passkey{}, "", "", badRequest("invalid assertion clientDataJSON")
	}
	challengeDigestB32 := devices.EncodeB64u(cdata.Challenge)
	if hdr.ScopeDigestB32 != challengeDigestB32 {
		return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "device_proof_invalid", "scope_digest_b32 does not match assertion challenge"}
	}
	passkeyIDB64 := devices.EncodeB64u(assertion.CredentialID)
	if !slices.Contains(liveFence.ActivePasskeyIDs, passkeyIDB64) {
		return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "passkey_removed", "passkey was removed"}
	}
	pk, pkOK := h.listedByB64(st, passkeyIDB64)
	if !pkOK {
		return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "passkey_removed", "passkey not listed"}
	}
	if err := h.o.RelyingParty.CheckAssertion(cdata.Challenge, webauthn.Passkey{
		CredentialID:   pk.CredentialID,
		PublicKey:      pk.PublicKey,
		Alg:            pk.Alg,
		SignCount:      pk.SignCount,
		BackupEligible: pk.BackupEligible,
	}, assertion); err != nil {
		return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "bad_assertion", "passkey assertion failed"}
	}

	// Verify device_proof signature (Message 1)
	pub, _, err := devices.ParsePublicKey(kd.KeyAlg, kd.DevicePublicKey)
	if err != nil {
		return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "device_proof_invalid", "stored device key invalid"}
	}
	bodySHA := devices.BodySHA256Hex(rawBody)
	msg := devices.BuildMessage1(
		hdr.Alg, hdr.Purpose, h.dev.vaultOrigin, h.dev.uiOrigin, h.dev.state.Projection.VaultID,
		hdr.ScopeDigestB32, bodySHA, hdr.DeviceID, hdr.TimestampS, hdr.RequestNonce,
	)
	if err := devices.VerifyRawSignature(pub, hdr.Alg, msg, hdr.Signature); err != nil {
		return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "device_proof_invalid", "device proof signature invalid"}
	}

	// For signin.finish: unconditionally enforce gate_ceremony_mac, unexpired ceremony window,
	// and Vault-rooted first K_ui / bound key identity (§5.1 Step 3)!
	if relayName == "signin.finish" {
		if parsed.CeremonyID == "" || parsed.ExpiresAtS == "" || parsed.GateCeremonyMAC == "" {
			return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "ceremony_mac_invalid", "signin.finish requires ceremony_id, expires_at_s, and gate_ceremony_mac"}
		}
		expS, err := strconv.ParseInt(parsed.ExpiresAtS, 10, 64)
		if err != nil || expS <= 0 || now.Unix() >= expS {
			return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "ceremony_mac_invalid", "signin ceremony expired or invalid expires_at_s"}
		}
		signinKey := devices.DeriveSeamSubkey(h.dev.seamSecret, devices.SubkeyLabelSigninCeremony)
		if err := devices.VerifyCanonicalMAC(signinKey, devices.DomainSigninCeremony, map[string]any{
			"ceremony_id":        parsed.CeremonyID,
			"expires_at_s":       parsed.ExpiresAtS,
			"gate_origin":        h.dev.uiOrigin,
			"ui_bind_nonce_hash": parsed.UIBindNonceHash,
			"ui_device_id":       parsed.UIDeviceID,
			"v":                  1,
			"vault_origin":       h.dev.vaultOrigin,
		}, parsed.GateCeremonyMAC); err != nil {
			return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "ceremony_mac_invalid", "invalid gate_ceremony_mac"}
		}
		if kd.DeviceKind == devices.DeviceKindBrowser {
			if kd.UIDeviceID == nil {
				if parsed.UIDeviceID == "" {
					return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "ui_key_bind_required", "first browser sign-in requires ui_device_id"}
				}
				if parsed.UIBindNonceHash == "" {
					return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "ui_key_bind_required", "first browser sign-in requires Vault-rooted ui_bind_nonce"}
				}
				if kd.PendingUIBindNonceHash == nil || subtle.ConstantTimeCompare([]byte(*kd.PendingUIBindNonceHash), []byte(parsed.UIBindNonceHash)) != 1 {
					return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "ui_bind_nonce_mismatch", "ui_bind_nonce_hash mismatch"}
				}
				if kd.PendingUIBindExpiresAt != nil {
					if exp, err := devices.ValidateUtcSeconds(*kd.PendingUIBindExpiresAt); err == nil && !now.Before(exp) {
						return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "ui_bind_nonce_mismatch", "ui_bind_nonce expired"}
					}
				}
			} else {
				if parsed.UIDeviceID != *kd.UIDeviceID {
					return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "gate_key_mismatch", "ui_device_id does not match bound browser key"}
				}
				if parsed.UIBindNonceHash != "" {
					return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "ui_bind_nonce_mismatch", "bound browser sign-in must not supply ui_bind_nonce_hash"}
				}
			}
		} else {
			if parsed.UIDeviceID != kd.DeviceID {
				return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "gate_key_mismatch", "ui_device_id does not match installation device key"}
			}
			if parsed.UIBindNonceHash != "" {
				return nil, store.Passkey{}, "", "", &apiError{http.StatusForbidden, "ui_bind_nonce_mismatch", "native sign-in must not supply ui_bind_nonce_hash"}
			}
		}
	}

	if err := h.dev.replay.Consume(hdr.DeviceID, hdr.Purpose, hdr.RequestNonce, now); err != nil {
		return nil, store.Passkey{}, "", "", unauthorized("proof_replayed", "device proof replayed")
	}

	var vaultBindingID *string
	if c, ok := h.parseReadCookieV3(r); ok && c.DeviceID == kd.DeviceID {
		vaultBindingID = devices.StrPtr(c.VaultBindingID)
	}

	authID := devices.RandomB16()
	issuedAt := now.Unix()
	expiresAt := now.Add(devices.SeamTokenTTL).Unix()
	payload := map[string]any{
		"auth_id":                   authID,
		"body_sha256":               bodySHA,
		"ceremony_id":               parsed.CeremonyID,
		"challenge_digest":          challengeDigestB32,
		"device_id":                 kd.DeviceID,
		"device_revocation_version": kd.DeviceRevocationVersion,
		"enforcement_generation":    liveFence.EnforcementGeneration,
		"expires_at_s":              strconv.FormatInt(expiresAt, 10),
		"global_signout_epoch":      h.dev.state.Projection.GlobalSignoutEpoch,
		"issued_at_s":               strconv.FormatInt(issuedAt, 10),
		"passkey_id":                passkeyIDB64,
		"purpose":                   wantPurpose,
		"relay_name":                relayName,
		"ui_origin":                 h.dev.uiOrigin,
		"v":                         1,
		"vault_binding_id":          vaultBindingID,
		"vault_id":                  h.dev.state.Projection.VaultID,
		"vault_origin":              h.dev.vaultOrigin,
	}
	key := devices.DeriveSeamSubkey(h.dev.seamSecret, devices.SubkeyLabelRelayDeviceAuth)
	mac, _, err := devices.SignCanonicalMAC(key, devices.DomainRelayDeviceAuth, payload)
	if err != nil {
		return nil, store.Passkey{}, "", "", err
	}
	payload["mac"] = mac
	envBytes, err := devices.CanonicalJSON(payload)
	if err != nil {
		return nil, store.Passkey{}, "", "", err
	}

	for k, v := range h.dev.pendingAuths {
		if !now.Before(v.ExpiresAt) {
			delete(h.dev.pendingAuths, k)
		}
	}
	h.dev.pendingAuths[authID] = pendingRelayAuth{
		Kind:                  pendingAuthKindRelay,
		AuthID:                authID,
		Purpose:               wantPurpose,
		RelayName:             relayName,
		DeviceID:              devices.StrPtr(kd.DeviceID),
		PasskeyID:             passkeyIDB64,
		CeremonyID:            parsed.CeremonyID,
		ChallengeDigest:       challengeDigestB32,
		BodySHA256:            bodySHA,
		VaultBindingID:        vaultBindingID,
		UIDeviceID:            parsed.UIDeviceID,
		UIBindNonceHash:       parsed.UIBindNonceHash,
		EnforcementGeneration: liveFence.EnforcementGeneration,
		DeviceRevVer:          kd.DeviceRevocationVersion,
		GlobalSignoutEpoch:    h.dev.state.Projection.GlobalSignoutEpoch,
		ExpiresAt:             now.Add(devices.SeamTokenTTL),
	}

	return map[string]string{
		"X-Scro-Enforcement-Generation": liveFence.EnforcementGeneration,
		"X-Scro-Device-Auth":            devices.EncodeB64u(envBytes),
	}, pk, kd.DeviceID, authID, nil
}

// bindSigninRelayHandoff verifies Gate's MAC-authenticated internal X-Scro-Signin-Handoff
// response header on Step 3 POST /v1/vault/signin.finish against auth_id, ceremony_id,
// origins, and the SHA-256 B32 digest of Gate's one-use handoff code, then binds both
// code_hash_b32 and the authenticated Step 1 signin_tx_binding_hash_b32 onto pendingAuths
// (never storing or logging plaintext code or exposing the header to clients).
func (h *Handler) bindSigninRelayHandoff(authID, code, handoffHeader string) bool {
	if h.dev == nil || authID == "" || code == "" || handoffHeader == "" {
		return false
	}
	sum := sha256.Sum256([]byte(code))
	codeHashB32 := devices.EncodeB64u(sum[:])
	h.mu.Lock()
	defer h.mu.Unlock()
	pa, ok := h.dev.pendingAuths[authID]
	if !ok || pa.Kind != pendingAuthKindRelay || pa.RelayName != "signin.finish" {
		return false
	}
	w, err := devices.VerifySigninHandoffWitness(
		h.dev.seamSecret,
		handoffHeader,
		authID,
		pa.CeremonyID,
		codeHashB32,
		h.dev.uiOrigin,
		h.dev.vaultOrigin,
	)
	if err != nil {
		return false
	}
	pa.SigninCodeHashB32 = codeHashB32
	pa.SigninTxBindingHashB32 = w.SigninTxBindingHashB32
	h.dev.pendingAuths[authID] = pa
	return true
}

func (h *Handler) revokePendingRelayAuth(authID string) {
	if h.dev == nil || authID == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.dev.pendingAuths, authID)
}

// prepareScopedDenyAuth verifies passkey-only approval.deny_scoped.finish (NO device proof, NO known device!)
// and issues single-use X-Scro-Scoped-Deny-Auth (device_id: null, §5.3.7).
func (h *Handler) prepareScopedDenyAuth(rawBody []byte) (map[string]string, error) {
	if h.dev == nil {
		return nil, nil
	}
	var parsed struct {
		ApprovalID string        `json:"approval_id"`
		CeremonyID string        `json:"ceremony_id"`
		Assertion  gateAssertion `json:"assertion"`
	}
	if err := json.Unmarshal(rawBody, &parsed); err != nil || parsed.ApprovalID == "" {
		return nil, badRequest("invalid approval.deny_scoped.finish body")
	}
	assertion, ok := parsed.Assertion.assertion()
	if !ok {
		return nil, badRequest("missing assertion in approval.deny_scoped.finish")
	}
	var cdata struct {
		Challenge webauthn.Base64URL `json:"challenge"`
	}
	if json.Unmarshal(assertion.ClientDataJSON, &cdata) != nil || len(cdata.Challenge) != sha256.Size {
		return nil, badRequest("invalid assertion clientDataJSON")
	}
	challengeDigestB32 := devices.EncodeB64u(cdata.Challenge)

	h.mu.Lock()
	defer h.mu.Unlock()
	liveFence, st, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return nil, err
	}
	passkeyIDB64 := devices.EncodeB64u(assertion.CredentialID)
	if !slices.Contains(liveFence.ActivePasskeyIDs, passkeyIDB64) {
		return nil, &apiError{http.StatusForbidden, "passkey_removed", "passkey was removed"}
	}
	pk, pkOK := h.listedByB64(st, passkeyIDB64)
	if !pkOK {
		return nil, &apiError{http.StatusForbidden, "passkey_removed", "passkey not listed"}
	}
	if err := h.o.RelyingParty.CheckAssertion(cdata.Challenge, webauthn.Passkey{
		CredentialID:   pk.CredentialID,
		PublicKey:      pk.PublicKey,
		Alg:            pk.Alg,
		SignCount:      pk.SignCount,
		BackupEligible: pk.BackupEligible,
	}, assertion); err != nil {
		return nil, &apiError{http.StatusForbidden, "bad_assertion", "passkey assertion failed"}
	}

	now := h.o.Now()
	authID := devices.RandomB16()
	bodySHA := devices.BodySHA256Hex(rawBody)
	payload := map[string]any{
		"approval_id":            parsed.ApprovalID,
		"auth_id":                authID,
		"body_sha256":            bodySHA,
		"ceremony_id":            parsed.CeremonyID,
		"challenge_digest":       challengeDigestB32,
		"device_id":              nil,
		"enforcement_generation": liveFence.EnforcementGeneration,
		"expires_at_s":           strconv.FormatInt(now.Add(devices.SeamTokenTTL).Unix(), 10),
		"issued_at_s":            strconv.FormatInt(now.Unix(), 10),
		"passkey_id":             passkeyIDB64,
		"purpose":                "relay.finish:approval.deny_scoped",
		"ui_origin":              h.dev.uiOrigin,
		"v":                      1,
		"vault_id":               h.dev.state.Projection.VaultID,
		"vault_origin":           h.dev.vaultOrigin,
	}
	key := devices.DeriveSeamSubkey(h.dev.seamSecret, devices.SubkeyLabelScopedDenyAuth)
	mac, _, err := devices.SignCanonicalMAC(key, devices.DomainScopedDenyAuth, payload)
	if err != nil {
		return nil, err
	}
	payload["mac"] = mac
	envBytes, err := devices.CanonicalJSON(payload)
	if err != nil {
		return nil, err
	}

	for k, v := range h.dev.pendingAuths {
		if !now.Before(v.ExpiresAt) {
			delete(h.dev.pendingAuths, k)
		}
	}
	h.dev.pendingAuths[authID] = pendingRelayAuth{
		Kind:                  pendingAuthKindScopedDeny,
		AuthID:                authID,
		Purpose:               "relay.finish:approval.deny_scoped",
		RelayName:             "approval.deny_scoped",
		DeviceID:              nil,
		PasskeyID:             passkeyIDB64,
		CeremonyID:            parsed.CeremonyID,
		ChallengeDigest:       challengeDigestB32,
		ApprovalID:            parsed.ApprovalID,
		BodySHA256:            bodySHA,
		EnforcementGeneration: liveFence.EnforcementGeneration,
		ExpiresAt:             now.Add(devices.SeamTokenTTL),
	}

	return map[string]string{
		"X-Scro-Enforcement-Generation": liveFence.EnforcementGeneration,
		"X-Scro-Scoped-Deny-Auth":       devices.EncodeB64u(envBytes),
	}, nil
}

// --- Gate-to-Proxy Seam Endpoints (all 14 fetch listener endpoints, §§5.2, 5.3, 6) ---

// SeamAuthorizeRequest handles POST /v1/devices/authorize-request (§5.2).
func (h *Handler) SeamAuthorizeRequest(rawBody []byte) (int, any) {
	if h.dev == nil {
		return http.StatusNotFound, map[string]string{"error": "not_found", "message": "device confirmation not enabled"}
	}
	var req struct {
		VaultID                 string `json:"vault_id"`
		EnforcementGeneration   string `json:"enforcement_generation"`
		DeviceID                string `json:"device_id"`
		DeviceRevocationVersion string `json:"device_revocation_version"`
		GlobalSignoutEpoch      string `json:"global_signout_epoch"`
		PasskeyID               string `json:"passkey_id"`
		SessionHash             string `json:"session_hash"`
		SessionBindingID        string `json:"session_binding_id"`
		Purpose                 string `json:"purpose"`
		RequestDigest           string `json:"request_digest"`
		ProofHeader             string `json:"proof_header"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid request body"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	liveFence, _, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return apiErrStatus(err)
	}
	if req.VaultID != h.dev.state.Projection.VaultID {
		return http.StatusConflict, map[string]string{"error": "vault_id_mismatch", "message": "vault_id mismatch"}
	}
	if req.EnforcementGeneration != liveFence.EnforcementGeneration {
		return http.StatusConflict, map[string]string{"error": "enforcement_generation_mismatch", "message": "enforcement generation mismatch"}
	}
	if req.GlobalSignoutEpoch != h.dev.state.Projection.GlobalSignoutEpoch {
		return http.StatusUnauthorized, map[string]string{"error": "session_ended", "message": "global signout epoch changed"}
	}
	if !slices.Contains(liveFence.ActivePasskeyIDs, req.PasskeyID) {
		return http.StatusForbidden, map[string]string{"error": "passkey_removed", "message": "passkey was removed"}
	}
	kd, _ := findKnownDevice(&h.dev.state.Projection, req.DeviceID)
	if kd == nil || kd.Status != devices.DeviceStatusKnown || kd.DeviceRevocationVersion != req.DeviceRevocationVersion {
		return http.StatusConflict, map[string]string{"error": "device_revoked", "message": "device revoked or version mismatch"}
	}
	sb, ok := h.findLiveSessionBindingLocked(req.SessionHash, req.DeviceID, req.SessionBindingID, req.PasskeyID, h.o.Now())
	if !ok {
		return http.StatusUnauthorized, map[string]string{"error": "session_ended", "message": "session binding not live"}
	}
	// Mandatory Type C proof + canonical request_digest for gate.push_write (Class 2 Phase 3 authority);
	// optional for non-push read authorization when Gate forwards X-Scro-Device-Proof.
	if req.Purpose == "gate.push_write" {
		if req.ProofHeader == "" {
			return http.StatusUnauthorized, map[string]string{"error": "device_proof_required", "message": "gate.push_write requires Type C proof_header"}
		}
		if err := devices.ValidateHex64(req.RequestDigest); err != nil {
			return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "gate.push_write requires canonical request_digest"}
		}
	}
	if req.ProofHeader != "" {
		hdr, err := devices.ParseHTTPProofHeader(req.ProofHeader)
		if err != nil {
			return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "malformed proof_header"}
		}
		now := h.o.Now()
		if _, err := devices.CheckTimestampWindow(hdr.TimestampS, now); err != nil {
			return http.StatusUnauthorized, map[string]string{"error": "proof_expired", "message": "device proof expired"}
		}
		if hdr.Purpose != req.Purpose || hdr.SessionBindingID != req.SessionBindingID ||
			hdr.EnforcementGeneration != liveFence.EnforcementGeneration ||
			hdr.DeviceRevocationVersion != kd.DeviceRevocationVersion ||
			hdr.GlobalSignoutEpoch != h.dev.state.Projection.GlobalSignoutEpoch {
			return http.StatusForbidden, map[string]string{"error": "device_proof_invalid", "message": "proof bindings mismatch"}
		}
		if err := devices.ValidateKeyAlgForKind(kd.DeviceKind, hdr.Alg); err != nil {
			return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "wrong proof algorithm"}
		}
		// Verify strictly under K_ui (browser) or K_install (iOS) — never fall back to K_vault for browser Gate requests!
		verifyKeyB64 := kd.DevicePublicKey
		verifyKeyID := kd.DeviceID
		if kd.DeviceKind == devices.DeviceKindBrowser {
			if kd.UIDevicePublicKey == nil || kd.UIDeviceID == nil {
				return http.StatusForbidden, map[string]string{"error": "gate_key_mismatch", "message": "browser device has no bound UI key"}
			}
			verifyKeyB64 = *kd.UIDevicePublicKey
			verifyKeyID = *kd.UIDeviceID
		}
		if hdr.KeyID != verifyKeyID {
			return http.StatusForbidden, map[string]string{"error": "device_proof_invalid", "message": "proof key_id mismatch"}
		}
		if h.dev.replay.Seen(hdr.KeyID, hdr.Purpose, hdr.RequestNonce, now) {
			return http.StatusUnauthorized, map[string]string{"error": "proof_replayed", "message": "device proof replayed"}
		}
		pub, _, err := devices.ParsePublicKey(kd.KeyAlg, verifyKeyB64)
		if err != nil {
			return http.StatusForbidden, map[string]string{"error": "device_proof_invalid", "message": "invalid stored key"}
		}
		msg := devices.BuildMessage2(
			hdr.Alg, hdr.Purpose, h.dev.uiOrigin, h.dev.vaultOrigin, h.dev.state.Projection.VaultID,
			hdr.EnforcementGeneration, hdr.DeviceRevocationVersion, hdr.GlobalSignoutEpoch,
			hdr.SessionBindingID, req.RequestDigest, hdr.KeyID, hdr.TimestampS, hdr.RequestNonce,
		)
		if err := devices.VerifyRawSignature(pub, hdr.Alg, msg, hdr.Signature); err != nil {
			return http.StatusForbidden, map[string]string{"error": "device_proof_invalid", "message": "invalid device proof signature"}
		}
		if err := h.dev.replay.Consume(hdr.KeyID, hdr.Purpose, hdr.RequestNonce, now); err != nil {
			return http.StatusUnauthorized, map[string]string{"error": "proof_replayed", "message": "device proof replayed"}
		}
	}

	now := h.o.Now()
	decID := devices.RandomB16()
	expS := strconv.FormatInt(now.Add(devices.SeamTokenTTL).Unix(), 10)
	payload := map[string]any{
		"decision":                  "allow",
		"decision_id":               decID,
		"device_id":                 kd.DeviceID,
		"device_revocation_version": kd.DeviceRevocationVersion,
		"enforcement_generation":    liveFence.EnforcementGeneration,
		"expires_at_s":              expS,
		"fence_seq":                 liveFence.FenceSeq,
		"global_signout_epoch":      h.dev.state.Projection.GlobalSignoutEpoch,
		"passkey_id":                sb.PasskeyID,
		"purpose":                   req.Purpose,
		"request_digest":            req.RequestDigest,
		"session_binding_id":        sb.GateBindingID,
		"session_hash":              sb.SessionHash,
		"ui_origin":                 h.dev.uiOrigin,
		"v":                         1,
		"vault_id":                  h.dev.state.Projection.VaultID,
		"vault_origin":              h.dev.vaultOrigin,
	}
	key := devices.DeriveSeamSubkey(h.dev.seamSecret, devices.SubkeyLabelDeviceDecision)
	mac, _, err := devices.SignCanonicalMAC(key, devices.DomainDeviceDecision, payload)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{"error": "internal", "message": "signing failed"}
	}
	if req.Purpose == "gate.push_write" || (req.Purpose == "gate.session_action" && req.ProofHeader != "" && req.RequestDigest != "") {
		for k, v := range h.dev.pendingAuths {
			if !now.Before(v.ExpiresAt) {
				delete(h.dev.pendingAuths, k)
			}
		}
		h.dev.pendingAuths[decID] = pendingRelayAuth{
			Kind:                  pendingAuthKindDirectPush,
			AuthID:                decID,
			DeviceID:              devices.StrPtr(kd.DeviceID),
			PasskeyID:             sb.PasskeyID,
			Purpose:               req.Purpose,
			RequestDigest:         req.RequestDigest,
			EnforcementGeneration: liveFence.EnforcementGeneration,
			DeviceRevVer:          kd.DeviceRevocationVersion,
			GlobalSignoutEpoch:    h.dev.state.Projection.GlobalSignoutEpoch,
			SessionHash:           devices.StrPtr(sb.SessionHash),
			SessionBindingID:      devices.StrPtr(sb.GateBindingID),
			ExpiresAt:             now.Add(devices.SeamTokenTTL),
		}
	}
	payload["mac"] = mac
	return http.StatusOK, payload
}

// SeamCheckLive handles POST /v1/devices/check-live (protected-read publication boundary, §5.2).
func (h *Handler) SeamCheckLive(rawBody []byte) (int, any) {
	if h.dev == nil {
		return http.StatusNotFound, map[string]string{"error": "not_found", "message": "device confirmation not enabled"}
	}
	var req struct {
		VaultID                 string `json:"vault_id"`
		EnforcementGeneration   string `json:"enforcement_generation"`
		DecisionID              string `json:"decision_id"`
		DeviceID                string `json:"device_id"`
		DeviceRevocationVersion string `json:"device_revocation_version"`
		GlobalSignoutEpoch      string `json:"global_signout_epoch"`
		SessionHash             string `json:"session_hash"`
		SessionBindingID        string `json:"session_binding_id"`
		PasskeyID               string `json:"passkey_id"`
		Method                  string `json:"method"`
		PathAndQuery            string `json:"path_and_query"`
		SnapshotSHA256          string `json:"snapshot_sha256"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid request body"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	liveFence, _, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return apiErrStatus(err)
	}
	if req.VaultID != h.dev.state.Projection.VaultID || req.EnforcementGeneration != liveFence.EnforcementGeneration {
		return http.StatusConflict, map[string]string{"error": "enforcement_generation_mismatch", "message": "vault or generation mismatch"}
	}
	if req.GlobalSignoutEpoch != h.dev.state.Projection.GlobalSignoutEpoch {
		return http.StatusUnauthorized, map[string]string{"error": "session_ended", "message": "global signout epoch changed"}
	}
	if !slices.Contains(liveFence.ActivePasskeyIDs, req.PasskeyID) {
		return http.StatusForbidden, map[string]string{"error": "passkey_removed", "message": "passkey removed"}
	}
	kd, _ := findKnownDevice(&h.dev.state.Projection, req.DeviceID)
	if kd == nil || kd.Status != devices.DeviceStatusKnown || kd.DeviceRevocationVersion != req.DeviceRevocationVersion {
		return http.StatusConflict, map[string]string{"error": "device_revoked", "message": "device revoked"}
	}
	if _, ok := h.findLiveSessionBindingLocked(req.SessionHash, req.DeviceID, req.SessionBindingID, req.PasskeyID, h.o.Now()); !ok {
		return http.StatusUnauthorized, map[string]string{"error": "session_ended", "message": "session ended"}
	}
	payload := map[string]any{
		"decision_id":               req.DecisionID,
		"device_id":                 req.DeviceID,
		"device_revocation_version": kd.DeviceRevocationVersion,
		"enforcement_generation":    liveFence.EnforcementGeneration,
		"fence_seq":                 liveFence.FenceSeq,
		"global_signout_epoch":      h.dev.state.Projection.GlobalSignoutEpoch,
		"method":                    req.Method,
		"passkey_id":                req.PasskeyID,
		"path_and_query":            req.PathAndQuery,
		"session_binding_id":        req.SessionBindingID,
		"session_hash":              req.SessionHash,
		"snapshot_sha256":           req.SnapshotSHA256,
		"status":                    "allow_publish",
		"v":                         1,
		"vault_id":                  h.dev.state.Projection.VaultID,
	}
	key := devices.DeriveSeamSubkey(h.dev.seamSecret, devices.SubkeyLabelDeviceDecision)
	mac, _, err := devices.SignCanonicalMAC(key, devices.DomainPublicationAllow, payload)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{"error": "internal", "message": "signing failed"}
	}
	payload["mac"] = mac
	return http.StatusOK, payload
}

// SeamCheckLiveCommit handles POST /v1/devices/check-live-commit (Class 2 Class2PublishAllow, §5.3.5).
// Enforces ALL 4 issuer provenance checks!
func (h *Handler) SeamCheckLiveCommit(rawBody []byte) (int, any) {
	if h.dev == nil {
		return http.StatusNotFound, map[string]string{"error": "not_found", "message": "device confirmation not enabled"}
	}
	var req struct {
		VaultID                 string `json:"vault_id"`
		CommitID                string `json:"commit_id"`
		CommitSeq               string `json:"commit_seq"`
		CommitClass             string `json:"commit_class"`
		OpKind                  string `json:"op_kind"`
		StagedRowID             string `json:"staged_row_id"`
		StagedRowVersion        string `json:"staged_row_version"`
		EffectDigest            string `json:"effect_digest"`
		ResultSHA256            string `json:"result_sha256"`
		SessionHash             string `json:"session_hash"`
		SessionBindingID        string `json:"session_binding_id"`
		PasskeyID               string `json:"passkey_id"`
		DeviceID                string `json:"device_id"`
		DeviceRevocationVersion string `json:"device_revocation_version"`
		GlobalSignoutEpoch      string `json:"global_signout_epoch"`
		EnforcementGeneration   string `json:"enforcement_generation"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid request body"}
	}
	if req.CommitClass != devices.CommitClassLivePublication {
		return http.StatusForbidden, map[string]string{"error": "permit_commit_mismatch", "message": "check-live-commit is for live_publication commits only"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	// Check 1: Live external Fence unfenced & exact 3-projection equality
	liveFence, _, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return apiErrStatus(err)
	}
	if req.VaultID != h.dev.state.Projection.VaultID || req.EnforcementGeneration != liveFence.EnforcementGeneration {
		return http.StatusConflict, map[string]string{"error": "enforcement_generation_mismatch", "message": "generation mismatch"}
	}
	// Check 2: Entry exists in witnessed authorized_commits, status=="authorized", !authority_retired, matching metadata, !publication_refused
	entry, _ := findAuthorizedCommit(&h.dev.state.Projection, req.CommitID)
	if entry == nil || entry.Status != devices.CommitStatusAuthorized ||
		entry.AuthorityRetired ||
		entry.CommitClass != devices.CommitClassLivePublication ||
		entry.CommitSeq != req.CommitSeq ||
		entry.EnforcementGeneration != liveFence.EnforcementGeneration ||
		entry.OpKind != req.OpKind ||
		entry.DeviceID == nil || *entry.DeviceID != req.DeviceID ||
		entry.PasskeyID == nil || *entry.PasskeyID != req.PasskeyID ||
		!strPtrValEqual(entry.SessionHash, req.SessionHash) ||
		!strPtrValEqual(entry.SessionBindingID, req.SessionBindingID) ||
		!strPtrValEqual(entry.DeviceRevocationVersion, req.DeviceRevocationVersion) ||
		!strPtrValEqual(entry.GlobalSignoutEpoch, req.GlobalSignoutEpoch) ||
		(entry.AckedOutcome != nil && *entry.AckedOutcome == devices.AckOutcomePublicationRefused) {
		return http.StatusForbidden, map[string]string{"error": "permit_commit_mismatch", "message": "commit entry does not match or authority retired"}
	}
	// Check 3: Exact preimage tie (effect_digest == entry.payload_sha256 AND result_sha256 == entry.result_sha256)
	if entry.PayloadSHA256 == nil || *entry.PayloadSHA256 != req.EffectDigest ||
		entry.ResultSHA256 == nil || *entry.ResultSHA256 != req.ResultSHA256 {
		return http.StatusForbidden, map[string]string{"error": "permit_commit_mismatch", "message": "effect_digest or result_sha256 mismatch"}
	}
	// Check 4: Live current authority (device known at version, global signout unchanged, passkey active, session binding live)
	if req.GlobalSignoutEpoch != h.dev.state.Projection.GlobalSignoutEpoch {
		return http.StatusUnauthorized, map[string]string{"error": "session_ended", "message": "global signout epoch changed"}
	}
	if !slices.Contains(liveFence.ActivePasskeyIDs, req.PasskeyID) {
		return http.StatusForbidden, map[string]string{"error": "passkey_removed", "message": "passkey was removed"}
	}
	kd, _ := findKnownDevice(&h.dev.state.Projection, req.DeviceID)
	if kd == nil || kd.Status != devices.DeviceStatusKnown || kd.DeviceRevocationVersion != req.DeviceRevocationVersion {
		return http.StatusConflict, map[string]string{"error": "device_revoked", "message": "device revoked"}
	}
	now := h.o.Now()
	if _, ok := h.findLiveSessionBindingLocked(req.SessionHash, req.DeviceID, req.SessionBindingID, req.PasskeyID, now); !ok {
		return http.StatusUnauthorized, map[string]string{"error": "session_ended", "message": "session binding ended or replaced"}
	}

	issuedAtS := strconv.FormatInt(now.Unix(), 10)
	expiresAtS := strconv.FormatInt(now.Add(devices.SeamTokenTTL).Unix(), 10)
	payload := map[string]any{
		"commit_class":              devices.CommitClassLivePublication,
		"commit_id":                 req.CommitID,
		"commit_seq":                req.CommitSeq,
		"device_id":                 kd.DeviceID,
		"device_revocation_version": kd.DeviceRevocationVersion,
		"effect_digest":             req.EffectDigest,
		"enforcement_generation":    liveFence.EnforcementGeneration,
		"expires_at_s":              expiresAtS,
		"fence_seq":                 liveFence.FenceSeq,
		"global_signout_epoch":      h.dev.state.Projection.GlobalSignoutEpoch,
		"issued_at_s":               issuedAtS,
		"op_kind":                   req.OpKind,
		"passkey_id":                req.PasskeyID,
		"purpose":                   "class2.publish",
		"result_sha256":             req.ResultSHA256,
		"session_binding_id":        req.SessionBindingID,
		"session_hash":              req.SessionHash,
		"staged_row_id":             req.StagedRowID,
		"staged_row_version":        req.StagedRowVersion,
		"status":                    "allow_class2_publish",
		"v":                         1,
		"vault_id":                  h.dev.state.Projection.VaultID,
	}
	key := devices.DeriveSeamSubkey(h.dev.seamSecret, devices.SubkeyLabelDeviceDecision)
	mac, _, err := devices.SignCanonicalMAC(key, devices.DomainClass2PublishAllow, payload)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{"error": "internal", "message": "signing failed"}
	}
	payload["mac"] = mac
	return http.StatusOK, payload
}

// SeamCheckOrdinaryNotify handles POST /v1/devices/check-ordinary-notify (OrdinaryDispatchAllow, §5.2).
func (h *Handler) SeamCheckOrdinaryNotify(rawBody []byte) (int, any) {
	if h.dev == nil {
		return http.StatusNotFound, map[string]string{"error": "not_found", "message": "device confirmation not enabled"}
	}
	type recipientIn struct {
		SubscriptionID          string `json:"subscription_id"`
		SubscriptionRevision    string `json:"subscription_revision"`
		DestinationSHA256       string `json:"destination_sha256"`
		DeviceID                string `json:"device_id"`
		PasskeyID               string `json:"passkey_id"`
		SessionBindingID        string `json:"session_binding_id"`
		SessionHash             string `json:"session_hash"`
		DeviceRevocationVersion string `json:"device_revocation_version"`
		GlobalSignoutEpoch      string `json:"global_signout_epoch"`
	}
	var req struct {
		VaultID               string        `json:"vault_id"`
		DispatchBatchID       string        `json:"dispatch_batch_id"`
		EnforcementGeneration string        `json:"enforcement_generation"`
		NotificationID        string        `json:"notification_id"`
		PayloadSHA256         string        `json:"payload_sha256"`
		Recipients            []recipientIn `json:"recipients"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid request body"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	liveFence, _, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return apiErrStatus(err)
	}
	if req.VaultID != h.dev.state.Projection.VaultID || req.EnforcementGeneration != liveFence.EnforcementGeneration {
		return http.StatusConflict, map[string]string{"error": "enforcement_generation_mismatch", "message": "generation mismatch"}
	}

	now := h.o.Now()
	authorized := []map[string]any{}
	rejected := []map[string]any{}
	for _, r := range req.Recipients {
		rejectReason := ""
		kd, _ := findKnownDevice(&h.dev.state.Projection, r.DeviceID)
		switch {
		case kd == nil || kd.Status != devices.DeviceStatusKnown || kd.DeviceRevocationVersion != r.DeviceRevocationVersion:
			rejectReason = "device_revoked"
		case !slices.Contains(liveFence.ActivePasskeyIDs, r.PasskeyID):
			rejectReason = "passkey_removed"
		case r.GlobalSignoutEpoch != h.dev.state.Projection.GlobalSignoutEpoch:
			rejectReason = "signout_epoch_stale"
		default:
			if _, ok := h.findLiveSessionBindingLocked(r.SessionHash, r.DeviceID, r.SessionBindingID, r.PasskeyID, now); !ok {
				rejectReason = "session_ended"
			}
		}
		if rejectReason != "" {
			rejected = append(rejected, map[string]any{
				"reason":          rejectReason,
				"subscription_id": r.SubscriptionID,
			})
			continue
		}
		authorized = append(authorized, map[string]any{
			"destination_sha256":        r.DestinationSHA256,
			"device_id":                 kd.DeviceID,
			"device_revocation_version": kd.DeviceRevocationVersion,
			"passkey_id":                r.PasskeyID,
			"session_binding_id":        r.SessionBindingID,
			"session_hash":              r.SessionHash,
			"subscription_id":           r.SubscriptionID,
			"subscription_revision":     r.SubscriptionRevision,
		})
	}

	issuedAtS := strconv.FormatInt(now.Unix(), 10)
	expiresAtS := strconv.FormatInt(now.Add(devices.SeamTokenTTL).Unix(), 10)
	payload := map[string]any{
		"authorized_recipients":  authorized,
		"dispatch_batch_id":      req.DispatchBatchID,
		"enforcement_generation": liveFence.EnforcementGeneration,
		"expires_at_s":           expiresAtS,
		"fence_seq":              liveFence.FenceSeq,
		"global_signout_epoch":   h.dev.state.Projection.GlobalSignoutEpoch,
		"issued_at_s":            issuedAtS,
		"notification_id":        req.NotificationID,
		"payload_sha256":         req.PayloadSHA256,
		"purpose":                "ordinary.notify.dispatch",
		"rejected_recipients":    rejected,
		"v":                      1,
		"vault_id":               h.dev.state.Projection.VaultID,
	}
	key := devices.DeriveSeamSubkey(h.dev.seamSecret, devices.SubkeyLabelDeviceDecision)
	mac, _, err := devices.SignCanonicalMAC(key, devices.DomainOrdinaryNotify, payload)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{"error": "internal", "message": "signing failed"}
	}
	payload["mac"] = mac
	return http.StatusOK, payload
}

// SeamCommitAuthorize handles POST /v1/devices/commit-authorize (§5.3.4).
func (h *Handler) SeamCommitAuthorize(rawBody []byte) (int, any) {
	if h.dev == nil {
		return http.StatusNotFound, map[string]string{"error": "not_found", "message": "device confirmation not enabled"}
	}
	var req struct {
		VaultID                 string  `json:"vault_id"`
		EnforcementGeneration   string  `json:"enforcement_generation"`
		CommitID                string  `json:"commit_id"`
		CommitClass             string  `json:"commit_class"`
		OpKind                  string  `json:"op_kind"`
		RelayName               *string `json:"relay_name"`
		AuthID                  string  `json:"auth_id"`
		CeremonyID              string  `json:"ceremony_id"`
		DeviceID                string  `json:"device_id"`
		DeviceRevocationVersion string  `json:"device_revocation_version"`
		GlobalSignoutEpoch      string  `json:"global_signout_epoch"`
		PasskeyID               string  `json:"passkey_id"`
		Purpose                 string  `json:"purpose"`
		BodySHA256              string  `json:"body_sha256"`
		PayloadSHA256           string  `json:"payload_sha256"`
		ResultSHA256            *string `json:"result_sha256,omitempty"`
		RedoPayloadJSON         *string `json:"redo_payload_json,omitempty"`
		VaultBindingID          *string `json:"vault_binding_id,omitempty"`
		SessionBindingID        *string `json:"session_binding_id,omitempty"`
		SessionHash             *string `json:"session_hash,omitempty"`
		SessionExpiresAt        *string `json:"session_expires_at,omitempty"`
		UIDeviceID              *string `json:"ui_device_id,omitempty"`
		UIDevicePublicKey       *string `json:"ui_device_public_key,omitempty"`
		UIBindNonceHash         *string `json:"ui_bind_nonce_hash,omitempty"`
		ProofHeader             string  `json:"proof_header,omitempty"`
		SigninTxBindingID       string  `json:"signin_tx_binding_id,omitempty"`
		HandoffBindingID        *string `json:"handoff_binding_id,omitempty"`
		RequestBody             string  `json:"request_body,omitempty"`
		RequestMethod           string  `json:"request_method,omitempty"`
		RequestPathAndQuery     string  `json:"request_path_and_query,omitempty"`
		ExpiresAt               string  `json:"expires_at"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid request body"}
	}
	authMode, validOp := validateOrdinaryCommitOpPurpose(req.CommitClass, req.OpKind, req.Purpose, req.RelayName)
	if !validOp {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "unsupported commit_class, op_kind, purpose, or relay_name"}
	}
	if err := devices.ValidateHex64(req.BodySHA256); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "body_sha256 must be canonical Hex64"}
	}
	if err := devices.ValidateHex64(req.PayloadSHA256); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "payload_sha256 must be canonical Hex64"}
	}
	if req.RedoPayloadJSON != nil && len(*req.RedoPayloadJSON) > 16*1024 {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "redo_payload_json exceeds 16 KiB"}
	}
	if req.CommitClass == devices.CommitClassLivePublication && req.RedoPayloadJSON != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "live_publication commit must not carry redo_payload_json"}
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	// Exact current 3-projection Fence check FIRST (§5.3.4)!
	liveFence, _, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return apiErrStatus(err)
	}
	if req.VaultID != h.dev.state.Projection.VaultID || req.EnforcementGeneration != liveFence.EnforcementGeneration {
		return http.StatusConflict, map[string]string{"error": "enforcement_generation_mismatch", "message": "generation mismatch"}
	}

	// Idempotent retry if commit_id already exists in Fence-verified store:
	// compare COMPLETE stored identity to incoming request and sign strictly from stored fields!
	if existing, _ := findAuthorizedCommit(&h.dev.state.Projection, req.CommitID); existing != nil {
		if existing.Status == devices.CommitStatusAbortedByRecovery || existing.Status == devices.CommitStatusRejected {
			return http.StatusConflict, map[string]string{"error": "commit_rejected", "message": "commit was previously rejected or aborted"}
		}
		if existing.Status == devices.CommitStatusAuthorized &&
			existing.ApprovalID == nil &&
			existing.CommitClass == req.CommitClass &&
			existing.OpKind == req.OpKind &&
			existing.EnforcementGeneration == req.EnforcementGeneration &&
			strPtrEqual(existing.RelayName, req.RelayName) &&
			strPtrValEqual(existing.AuthID, req.AuthID) &&
			strPtrValEqual(existing.BodySHA256, req.BodySHA256) &&
			strPtrValEqual(existing.CeremonyID, req.CeremonyID) &&
			strPtrValEqual(existing.Purpose, req.Purpose) &&
			strPtrValEqual(existing.DeviceID, req.DeviceID) &&
			strPtrValEqual(existing.PasskeyID, req.PasskeyID) &&
			strPtrValEqual(existing.DeviceRevocationVersion, req.DeviceRevocationVersion) &&
			strPtrValEqual(existing.GlobalSignoutEpoch, req.GlobalSignoutEpoch) &&
			strPtrValEqual(existing.PayloadSHA256, req.PayloadSHA256) &&
			strPtrEqual(existing.ResultSHA256, req.ResultSHA256) &&
			strPtrEqual(existing.VaultBindingID, req.VaultBindingID) &&
			strPtrEqual(existing.SessionBindingID, req.SessionBindingID) &&
			strPtrEqual(existing.SessionHash, req.SessionHash) {
			return h.signCommitReceiptFromStoredLocked(existing, liveFence.WitnessHash)
		}
		return http.StatusConflict, map[string]string{"error": "commit_conflict", "message": "commit_id already used with different identity or payload"}
	}

	now := h.o.Now()
	// Verify live, unused Phase 3 authority BEFORE any new commit or tombstone!
	if req.AuthID == "" {
		return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "missing phase 3 auth_id"}
	}
	pa, paOK := h.dev.pendingAuths[req.AuthID]
	if !paOK {
		return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "unknown or already consumed auth_id"}
	}
	if !now.Before(pa.ExpiresAt) {
		delete(h.dev.pendingAuths, req.AuthID)
		return http.StatusForbidden, map[string]string{"error": "auth_id_expired", "message": "phase 3 auth_id expired"}
	}
	switch authMode {
	case "relay":
		if req.SessionHash != nil || req.SessionBindingID != nil || req.UIDeviceID != nil || req.UIDevicePublicKey != nil || req.UIBindNonceHash != nil {
			return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "historic relay commit must not supply session or ui_device fields"}
		}
		if pa.Kind != pendingAuthKindRelay ||
			pa.DeviceID == nil || *pa.DeviceID != req.DeviceID ||
			pa.PasskeyID != req.PasskeyID ||
			pa.Purpose != req.Purpose ||
			req.RelayName == nil || pa.RelayName != *req.RelayName ||
			pa.CeremonyID != req.CeremonyID ||
			pa.BodySHA256 != req.BodySHA256 ||
			pa.EnforcementGeneration != req.EnforcementGeneration ||
			pa.DeviceRevVer != req.DeviceRevocationVersion ||
			pa.GlobalSignoutEpoch != req.GlobalSignoutEpoch ||
			!strPtrEqual(pa.VaultBindingID, req.VaultBindingID) {
			return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "relay auth_id bindings do not match"}
		}
	case "signin_direct":
		if pa.Kind != pendingAuthKindRelay ||
			pa.RelayName != "signin.finish" ||
			pa.DeviceID == nil || *pa.DeviceID != req.DeviceID ||
			pa.PasskeyID != req.PasskeyID ||
			pa.CeremonyID != req.CeremonyID ||
			pa.EnforcementGeneration != req.EnforcementGeneration ||
			pa.DeviceRevVer != req.DeviceRevocationVersion ||
			pa.GlobalSignoutEpoch != req.GlobalSignoutEpoch ||
			!strPtrEqual(pa.VaultBindingID, req.VaultBindingID) ||
			req.SessionHash == nil || *req.SessionHash == "" ||
			req.SessionBindingID == nil || *req.SessionBindingID == "" ||
			req.ResultSHA256 == nil || *req.ResultSHA256 == "" ||
			req.UIDeviceID == nil || *req.UIDeviceID == "" ||
			*req.UIDeviceID != pa.UIDeviceID {
			return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "signin.finish phase 3 auth_id bindings do not match"}
		}
		if pa.UIBindNonceHash != "" {
			if req.UIBindNonceHash == nil || subtle.ConstantTimeCompare([]byte(*req.UIBindNonceHash), []byte(pa.UIBindNonceHash)) != 1 {
				return http.StatusForbidden, map[string]string{"error": "ui_bind_nonce_mismatch", "message": "ui_bind_nonce_hash does not match relay ceremony"}
			}
		} else if req.UIBindNonceHash != nil && *req.UIBindNonceHash != "" {
			return http.StatusForbidden, map[string]string{"error": "ui_bind_nonce_mismatch", "message": "unexpected ui_bind_nonce_hash for bound sign-in"}
		}
		if req.ProofHeader == "" {
			return http.StatusUnauthorized, map[string]string{"error": "device_proof_required", "message": "signin.finish requires final Gate Type C proof_header"}
		}
		if pa.SigninCodeHashB32 == "" || pa.SigninTxBindingHashB32 == "" {
			return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "signin.finish relay handoff witness was not recorded"}
		}
		if req.RequestBody == "" {
			return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "signin.finish requires exact raw request_body for handoff verification"}
		}
		reqBodyBytes := []byte(req.RequestBody)
		defer clear(reqBodyBytes)
		if subtle.ConstantTimeCompare([]byte(devices.BodySHA256Hex(reqBodyBytes)), []byte(req.BodySHA256)) != 1 {
			return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "signin.finish request_body does not match body_sha256"}
		}
		if _, cerr := devices.CanonicalRawJSON(reqBodyBytes); cerr != nil {
			return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "signin.finish request_body must be strict duplicate-free JSON"}
		}
		var finBody struct {
			CeremonyID string `json:"ceremony_id"`
			Code       string `json:"code"`
		}
		dec := json.NewDecoder(bytes.NewReader(reqBodyBytes))
		dec.DisallowUnknownFields()
		if derr := dec.Decode(&finBody); derr != nil || finBody.CeremonyID == "" || finBody.Code == "" {
			return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "signin.finish request_body must carry exact ceremony_id and code"}
		}
		if finBody.CeremonyID != pa.CeremonyID {
			return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "signin.finish request_body ceremony_id does not match witnessed relay ceremony"}
		}
		codeSum := sha256.Sum256([]byte(finBody.Code))
		gotCodeHashB32 := devices.EncodeB64u(codeSum[:])
		if subtle.ConstantTimeCompare([]byte(gotCodeHashB32), []byte(pa.SigninCodeHashB32)) != 1 {
			return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "signin.finish request_body code does not match witnessed relay handoff"}
		}
		if req.SigninTxBindingID == "" {
			return http.StatusForbidden, map[string]string{"error": "device_proof_invalid", "message": "signin.finish requires signin_tx_binding_id for v12 handoff binding derivation"}
		}
		if _, berr := devices.ValidateB16(req.SigninTxBindingID); berr != nil {
			return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "signin_tx_binding_id must be canonical B16"}
		}
		gotTxHashB32 := devices.SigninTxBindingHashB32(req.SigninTxBindingID)
		if subtle.ConstantTimeCompare([]byte(gotTxHashB32), []byte(pa.SigninTxBindingHashB32)) != 1 {
			return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "signin_tx_binding_id does not match witnessed relay handoff transaction"}
		}
		wantHandoffID := devices.HandoffBindingID(pa.CeremonyID, pa.SigninCodeHashB32, req.SigninTxBindingID)
		if req.HandoffBindingID != nil {
			if _, berr := devices.ValidateB32(*req.HandoffBindingID); berr != nil ||
				subtle.ConstantTimeCompare([]byte(*req.HandoffBindingID), []byte(wantHandoffID)) != 1 {
				return http.StatusForbidden, map[string]string{"error": "device_proof_invalid", "message": "handoff_binding_id does not match derived v12 signin handoff"}
			}
		}
		if req.RequestMethod != "" && req.RequestMethod != http.MethodPost {
			return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "signin.finish request_method must be POST"}
		}
		if req.RequestPathAndQuery != "" && req.RequestPathAndQuery != "/api/signin/finish" {
			return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "signin.finish request_path_and_query mismatch"}
		}
		hdr, err := devices.ParseHTTPProofHeader(req.ProofHeader)
		if err != nil {
			return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "malformed proof_header"}
		}
		if _, err := devices.CheckTimestampWindow(hdr.TimestampS, now); err != nil {
			return http.StatusUnauthorized, map[string]string{"error": "proof_expired", "message": "device proof expired"}
		}
		if hdr.Purpose != "gate.signin_finish" ||
			subtle.ConstantTimeCompare([]byte(hdr.SessionBindingID), []byte(wantHandoffID)) != 1 ||
			hdr.EnforcementGeneration != req.EnforcementGeneration {
			return http.StatusForbidden, map[string]string{"error": "device_proof_invalid", "message": "signin.finish proof bindings mismatch"}
		}
		verifyKD, _ := findKnownDevice(&h.dev.state.Projection, req.DeviceID)
		if verifyKD == nil {
			return http.StatusForbidden, map[string]string{"error": "device_proof_invalid", "message": "device record absent for signin.finish proof verification"}
		}
		if err := devices.ValidateKeyAlgForKind(verifyKD.DeviceKind, hdr.Alg); err != nil {
			return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "wrong proof algorithm for device kind"}
		}
		var verifyKeyID, verifyKeyB64 string
		switch verifyKD.DeviceKind {
		case devices.DeviceKindBrowser:
			// Browser gate.signin_finish runs on Gate origin before sessionBinding is issued:
			// wire proof carries device_id=null and sentinel counters ("0","0"), while Proxy
			// enforces live (drv, epoch) on pa, req, verifyKD, and Projection (§1.4, §5.1).
			if hdr.DeviceID != nil || hdr.DeviceRevocationVersion != "0" || hdr.GlobalSignoutEpoch != "0" {
				return http.StatusForbidden, map[string]string{"error": "device_proof_invalid", "message": "browser signin.finish proof must use device_id null and zero wire counters"}
			}
			if verifyKD.UIDeviceID != nil {
				if *req.UIDeviceID != *verifyKD.UIDeviceID || verifyKD.UIDevicePublicKey == nil ||
					(req.UIDevicePublicKey != nil && *req.UIDevicePublicKey != *verifyKD.UIDevicePublicKey) {
					return http.StatusForbidden, map[string]string{"error": "gate_key_mismatch", "message": "ui_device key does not match bound browser key"}
				}
				verifyKeyID = *verifyKD.UIDeviceID
				verifyKeyB64 = *verifyKD.UIDevicePublicKey
			} else {
				if req.UIDevicePublicKey == nil || *req.UIDevicePublicKey == "" || req.UIBindNonceHash == nil || *req.UIBindNonceHash == "" {
					return http.StatusForbidden, map[string]string{"error": "ui_key_bind_required", "message": "first browser sign-in requires ui_device_public_key and ui_bind_nonce_hash"}
				}
				if verifyKD.PendingUIBindNonceHash == nil || subtle.ConstantTimeCompare([]byte(*verifyKD.PendingUIBindNonceHash), []byte(*req.UIBindNonceHash)) != 1 {
					return http.StatusForbidden, map[string]string{"error": "ui_bind_nonce_mismatch", "message": "pending_ui_bind_nonce_hash mismatch"}
				}
				if verifyKD.PendingUIBindExpiresAt != nil {
					if exp, err := devices.ValidateUtcSeconds(*verifyKD.PendingUIBindExpiresAt); err == nil && !now.Before(exp) {
						return http.StatusForbidden, map[string]string{"error": "ui_bind_nonce_mismatch", "message": "pending_ui_bind_nonce expired"}
					}
				}
				_, pubRaw, perr := devices.ParsePublicKey(verifyKD.KeyAlg, *req.UIDevicePublicKey)
				if perr != nil || devices.ComputeDeviceID(pubRaw) != *req.UIDeviceID {
					return http.StatusForbidden, map[string]string{"error": "gate_key_mismatch", "message": "ui_device_id does not match ui_device_public_key"}
				}
				verifyKeyID = *req.UIDeviceID
				verifyKeyB64 = *req.UIDevicePublicKey
			}
		case devices.DeviceKindIOS:
			if hdr.DeviceID == nil || *hdr.DeviceID != verifyKD.DeviceID ||
				hdr.DeviceRevocationVersion == "0" || hdr.DeviceRevocationVersion != req.DeviceRevocationVersion ||
				hdr.GlobalSignoutEpoch == "0" || hdr.GlobalSignoutEpoch != req.GlobalSignoutEpoch {
				return http.StatusForbidden, map[string]string{"error": "device_proof_invalid", "message": "native signin.finish proof device_id or counters mismatch"}
			}
			if *req.UIDeviceID != verifyKD.DeviceID || (req.UIDevicePublicKey != nil && *req.UIDevicePublicKey != verifyKD.DevicePublicKey) {
				return http.StatusForbidden, map[string]string{"error": "gate_key_mismatch", "message": "native ui_device key must match installation key"}
			}
			verifyKeyID = verifyKD.DeviceID
			verifyKeyB64 = verifyKD.DevicePublicKey
		default:
			return http.StatusForbidden, map[string]string{"error": "device_proof_invalid", "message": "unsupported device kind for signin.finish"}
		}
		if hdr.KeyID != verifyKeyID {
			return http.StatusForbidden, map[string]string{"error": "device_proof_invalid", "message": "signin.finish proof key_id mismatch"}
		}
		if h.dev.replay.Seen(hdr.KeyID, hdr.Purpose, hdr.RequestNonce, now) {
			return http.StatusUnauthorized, map[string]string{"error": "proof_replayed", "message": "device proof replayed"}
		}
		pub, _, perr := devices.ParsePublicKey(verifyKD.KeyAlg, verifyKeyB64)
		if perr != nil {
			return http.StatusForbidden, map[string]string{"error": "device_proof_invalid", "message": "invalid UI verification key"}
		}
		reqDigest := devices.BuildRequestDigest(http.MethodPost, "/api/signin/finish", req.BodySHA256)
		msg := devices.BuildMessage2(
			hdr.Alg, hdr.Purpose, h.dev.uiOrigin, h.dev.vaultOrigin, h.dev.state.Projection.VaultID,
			hdr.EnforcementGeneration, hdr.DeviceRevocationVersion, hdr.GlobalSignoutEpoch,
			hdr.SessionBindingID, reqDigest, hdr.KeyID, hdr.TimestampS, hdr.RequestNonce,
		)
		if err := devices.VerifyRawSignature(pub, hdr.Alg, msg, hdr.Signature); err != nil {
			return http.StatusForbidden, map[string]string{"error": "device_proof_invalid", "message": "invalid signin.finish device proof signature"}
		}
		if err := h.dev.replay.Consume(hdr.KeyID, hdr.Purpose, hdr.RequestNonce, now); err != nil {
			return http.StatusUnauthorized, map[string]string{"error": "proof_replayed", "message": "device proof replayed"}
		}
	case "push_direct":
		wantPath := "/api/push/subscribe"
		wantPurpose := "gate.push_write"
		if req.OpKind == "push.apns" {
			wantPath = "/api/push/apns"
		} else if req.OpKind == "push.apns_v1" {
			if req.Purpose == "gate.session_action" {
				wantPath = "/api/push/apns/v1/recovery/redeem"
				wantPurpose = "gate.session_action"
			} else {
				wantPath = "/api/push/apns/v1/registration"
			}
			if req.RequestBody == "" {
				return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "push.apns_v1 requires exact raw request_body"}
			}
			reqBodyBytes := []byte(req.RequestBody)
			if subtle.ConstantTimeCompare([]byte(devices.BodySHA256Hex(reqBodyBytes)), []byte(req.BodySHA256)) != 1 {
				return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "push.apns_v1 request_body does not match body_sha256"}
			}
			if _, cerr := devices.CanonicalRawJSON(reqBodyBytes); cerr != nil {
				return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "push.apns_v1 request_body must be strict JSON"}
			}
			var v1Meta map[string]any
			if jerr := json.Unmarshal(reqBodyBytes, &v1Meta); jerr != nil {
				return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "push.apns_v1 request_body must be a JSON object"}
			}
			if req.Purpose == "gate.session_action" {
				recID, _ := v1Meta["recovery_id"].(string)
				propKeyID, _ := v1Meta["proposed_key_id"].(string)
				propEpoch, _ := v1Meta["proposed_epoch"].(string)
				if _, err := devices.ValidateB16(recID); err != nil {
					return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "push.apns_v1 recover requires canonical recovery_id"}
				}
				if _, err := devices.ValidateB32(propKeyID); err != nil {
					return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "push.apns_v1 recover requires canonical proposed_key_id"}
				}
				if _, err := devices.ValidateDPlus(propEpoch); err != nil {
					return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "push.apns_v1 recover requires canonical proposed_epoch"}
				}
			} else {
				op, _ := v1Meta["operation"].(string)
				if op != "create" && op != "upgrade" && op != "refresh" {
					return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "push.apns_v1 operation must be create, upgrade, or refresh"}
				}
			}
		}
		if req.RequestMethod != "" && req.RequestMethod != http.MethodPost {
			return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "push write request_method must be POST"}
		}
		if req.RequestPathAndQuery != "" && req.RequestPathAndQuery != wantPath {
			return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "push write request_path_and_query does not match op_kind"}
		}
		wantDigest := devices.BuildRequestDigest(http.MethodPost, wantPath, req.BodySHA256)
		if pa.Kind != pendingAuthKindDirectPush ||
			pa.Purpose != wantPurpose ||
			pa.RequestDigest == "" ||
			subtle.ConstantTimeCompare([]byte(pa.RequestDigest), []byte(wantDigest)) != 1 ||
			pa.DeviceID == nil || *pa.DeviceID != req.DeviceID ||
			pa.PasskeyID != req.PasskeyID ||
			pa.EnforcementGeneration != req.EnforcementGeneration ||
			pa.DeviceRevVer != req.DeviceRevocationVersion ||
			pa.GlobalSignoutEpoch != req.GlobalSignoutEpoch ||
			req.SessionHash == nil || !strPtrEqual(pa.SessionHash, req.SessionHash) ||
			req.SessionBindingID == nil || !strPtrEqual(pa.SessionBindingID, req.SessionBindingID) ||
			req.ResultSHA256 == nil || *req.ResultSHA256 == "" {
			return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "gate.push_write phase 3 auth_id or request_digest bindings do not match"}
		}
	default:
		return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "unsupported auth mode"}
	}

	// Check live authority; if revocation won first (after valid Phase 3 auth), record "rejected" tombstone + Fence CAS!
	kd, _ := findKnownDevice(&h.dev.state.Projection, req.DeviceID)
	revoked := kd == nil || kd.Status != devices.DeviceStatusKnown ||
		kd.DeviceRevocationVersion != req.DeviceRevocationVersion ||
		req.GlobalSignoutEpoch != h.dev.state.Projection.GlobalSignoutEpoch ||
		!slices.Contains(liveFence.ActivePasskeyIDs, req.PasskeyID)
	if !revoked && authMode == "push_direct" {
		if _, ok := h.findLiveSessionBindingLocked(*req.SessionHash, req.DeviceID, *req.SessionBindingID, req.PasskeyID, now); !ok {
			revoked = true
		}
	}

	if revoked {
		_, err := h.commitDevicesLocked("commit.authorize.rejected", func(p *devices.DevicesProjection, t time.Time) error {
			seq, _ := devices.ValidateDPlus(p.CommitWatermarks.NextCommitSeq)
			seqStr := devices.FormatD(seq)
			p.CommitWatermarks.NextCommitSeq = devices.FormatD(seq + 1)
			expStr := req.ExpiresAt
			if expStr == "" {
				expStr = devices.FormatUtcSeconds(t.Add(24 * time.Hour))
			}
			p.AuthorizedCommits = append(p.AuthorizedCommits, devices.AuthorizedCommit{
				Acked:                 false,
				CommitClass:           req.CommitClass,
				CommitID:              req.CommitID,
				CommitSeq:             seqStr,
				CommittedFenceSeq:     p.FenceSeq,
				DecidedAt:             devices.FormatUtcSeconds(t),
				DeviceID:              devices.StrPtr(req.DeviceID),
				EnforcementGeneration: p.EnforcementGeneration,
				ExpiresAt:             expStr,
				OpKind:                req.OpKind,
				PasskeyID:             devices.StrPtr(req.PasskeyID),
				Status:                devices.CommitStatusRejected,
			})
			return nil
		}, nil)
		if err != nil {
			return apiErrStatus(err)
		}
		delete(h.dev.pendingAuths, req.AuthID)
		return http.StatusConflict, map[string]string{"error": "device_revoked", "message": "device or authority revoked before commit"}
	}

	// Commit authorized entry (+ first K_ui binding & session_bindings update for signin.finish!) + external Fence CAS!
	var committedEntry devices.AuthorizedCommit
	nextFence, err := h.commitDevicesLocked("commit.authorize", func(p *devices.DevicesProjection, t time.Time) error {
		seq, _ := devices.ValidateDPlus(p.CommitWatermarks.NextCommitSeq)
		seqStr := devices.FormatD(seq)
		p.CommitWatermarks.NextCommitSeq = devices.FormatD(seq + 1)
		expStr := req.ExpiresAt
		if expStr == "" {
			expStr = devices.FormatUtcSeconds(t.Add(24 * time.Hour))
		}
		entry := devices.AuthorizedCommit{
			Acked:                   false,
			AuthID:                  devices.StrPtr(req.AuthID),
			BodySHA256:              devices.StrPtr(req.BodySHA256),
			CeremonyID:              devices.StrPtr(req.CeremonyID),
			CommitClass:             req.CommitClass,
			CommitID:                req.CommitID,
			CommitSeq:               seqStr,
			CommittedFenceSeq:       p.FenceSeq,
			DecidedAt:               devices.FormatUtcSeconds(t),
			DeviceID:                devices.StrPtr(req.DeviceID),
			DeviceRevocationVersion: devices.StrPtr(kd.DeviceRevocationVersion),
			EnforcementGeneration:   p.EnforcementGeneration,
			ExpiresAt:               expStr,
			GlobalSignoutEpoch:      devices.StrPtr(p.GlobalSignoutEpoch),
			OpKind:                  req.OpKind,
			PasskeyID:               devices.StrPtr(req.PasskeyID),
			PayloadSHA256:           devices.StrPtr(req.PayloadSHA256),
			Purpose:                 devices.StrPtr(req.Purpose),
			RedoPayloadJSON:         req.RedoPayloadJSON,
			RelayName:               req.RelayName,
			ResultSHA256:            req.ResultSHA256,
			SessionBindingID:        req.SessionBindingID,
			SessionHash:             req.SessionHash,
			Status:                  devices.CommitStatusAuthorized,
			VaultBindingID:          req.VaultBindingID,
		}
		p.AuthorizedCommits = append(p.AuthorizedCommits, entry)
		committedEntry = entry

		if authMode == "signin_direct" && req.SessionHash != nil && req.SessionBindingID != nil {
			d, _ := findKnownDevice(p, req.DeviceID)
			if d == nil || d.Status != devices.DeviceStatusKnown {
				return conflict("device_revoked", "device revoked")
			}
			// Bind first K_ui & consume pending_ui_bind_nonce_hash if browser first bind (§5.1 Step 4)
			if d.DeviceKind == devices.DeviceKindBrowser && d.UIDeviceID == nil && req.UIDeviceID != nil && req.UIDevicePublicKey != nil {
				if req.UIBindNonceHash == nil || d.PendingUIBindNonceHash == nil || subtle.ConstantTimeCompare([]byte(*d.PendingUIBindNonceHash), []byte(*req.UIBindNonceHash)) != 1 {
					return &apiError{http.StatusForbidden, "ui_bind_nonce_mismatch", "ui_bind_nonce_hash mismatch"}
				}
				d.UIDeviceID = req.UIDeviceID
				d.UIDevicePublicKey = req.UIDevicePublicKey
				d.PendingUIBindNonceHash = nil
				d.PendingUIBindExpiresAt = nil
			}
			// Supersede any prior session binding on same (device_id, ui_device_id) (§5.1 Step 4 / §5.2)!
			p.SessionBindings = slices.DeleteFunc(p.SessionBindings, func(sb devices.SessionBinding) bool {
				return sb.DeviceID == req.DeviceID
			})
			sessExp := devices.FormatUtcSeconds(t.Add(ReadCookieLifetime))
			if req.SessionExpiresAt != nil && *req.SessionExpiresAt != "" {
				sessExp = *req.SessionExpiresAt
			}
			uiDevID := ""
			if d.UIDeviceID != nil {
				uiDevID = *d.UIDeviceID
			}
			uiDevPub := ""
			if d.UIDevicePublicKey != nil {
				uiDevPub = *d.UIDevicePublicKey
			}
			p.SessionBindings = append(p.SessionBindings, devices.SessionBinding{
				DeviceID:                req.DeviceID,
				DeviceRevocationVersion: d.DeviceRevocationVersion,
				EnforcementGeneration:   p.EnforcementGeneration,
				ExpiresAt:               sessExp,
				GateBindingID:           *req.SessionBindingID,
				GlobalSignoutEpoch:      p.GlobalSignoutEpoch,
				PasskeyID:               req.PasskeyID,
				SessionHash:             *req.SessionHash,
				UIDeviceID:              uiDevID,
				UIDevicePublicKey:       uiDevPub,
			})
		}
		return nil
	}, nil)
	if err != nil {
		return apiErrStatus(err)
	}
	delete(h.dev.pendingAuths, req.AuthID)
	return h.signCommitReceiptFromStoredLocked(&committedEntry, nextFence.WitnessHash)
}

// SeamCommitAuthorizeScopedDeny handles POST /v1/devices/commit-authorize-scoped-deny (passkey-only, device_id: null, §5.3.7).
func (h *Handler) SeamCommitAuthorizeScopedDeny(rawBody []byte) (int, any) {
	if h.dev == nil {
		return http.StatusNotFound, map[string]string{"error": "not_found", "message": "device confirmation not enabled"}
	}
	var req struct {
		VaultID               string  `json:"vault_id"`
		EnforcementGeneration string  `json:"enforcement_generation"`
		CommitID              string  `json:"commit_id"`
		AuthID                string  `json:"auth_id"`
		ApprovalID            string  `json:"approval_id"`
		CeremonyID            string  `json:"ceremony_id"`
		PasskeyID             string  `json:"passkey_id"`
		BodySHA256            string  `json:"body_sha256"`
		PayloadSHA256         string  `json:"payload_sha256"`
		RedoPayloadJSON       *string `json:"redo_payload_json,omitempty"`
		ExpiresAt             string  `json:"expires_at"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid request body"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	liveFence, _, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return apiErrStatus(err)
	}
	if req.VaultID != h.dev.state.Projection.VaultID || req.EnforcementGeneration != liveFence.EnforcementGeneration {
		return http.StatusConflict, map[string]string{"error": "enforcement_generation_mismatch", "message": "generation mismatch"}
	}
	if existing, _ := findAuthorizedCommit(&h.dev.state.Projection, req.CommitID); existing != nil {
		if existing.Status == devices.CommitStatusAuthorized &&
			existing.CommitClass == devices.CommitClassHistoricDecision &&
			existing.OpKind == "approval.deny_scoped" &&
			existing.EnforcementGeneration == req.EnforcementGeneration &&
			existing.DeviceID == nil &&
			strPtrValEqual(existing.ApprovalID, req.ApprovalID) &&
			strPtrValEqual(existing.AuthID, req.AuthID) &&
			strPtrValEqual(existing.BodySHA256, req.BodySHA256) &&
			strPtrValEqual(existing.CeremonyID, req.CeremonyID) &&
			strPtrValEqual(existing.PasskeyID, req.PasskeyID) &&
			strPtrValEqual(existing.PayloadSHA256, req.PayloadSHA256) &&
			strPtrValEqual(existing.Purpose, "relay.finish:approval.deny_scoped") &&
			strPtrValEqual(existing.RelayName, "approval.deny_scoped") {
			return h.signCommitReceiptFromStoredLocked(existing, liveFence.WitnessHash)
		}
		return http.StatusConflict, map[string]string{"error": "commit_conflict", "message": "commit already finalized differently"}
	}
	now := h.o.Now()
	if req.AuthID == "" {
		return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "missing scoped deny auth_id"}
	}
	pa, paOK := h.dev.pendingAuths[req.AuthID]
	if !paOK {
		return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "unknown or already consumed scoped deny auth_id"}
	}
	if !now.Before(pa.ExpiresAt) {
		delete(h.dev.pendingAuths, req.AuthID)
		return http.StatusForbidden, map[string]string{"error": "auth_id_expired", "message": "scoped deny auth_id expired"}
	}
	if pa.Kind != pendingAuthKindScopedDeny ||
		pa.DeviceID != nil ||
		pa.PasskeyID != req.PasskeyID ||
		pa.ApprovalID != req.ApprovalID ||
		pa.CeremonyID != req.CeremonyID ||
		pa.BodySHA256 != req.BodySHA256 ||
		pa.EnforcementGeneration != req.EnforcementGeneration ||
		pa.Purpose != "relay.finish:approval.deny_scoped" ||
		pa.RelayName != "approval.deny_scoped" {
		return http.StatusForbidden, map[string]string{"error": "auth_id_mismatch", "message": "scoped deny auth_id bindings do not match"}
	}
	if !slices.Contains(liveFence.ActivePasskeyIDs, req.PasskeyID) {
		return http.StatusForbidden, map[string]string{"error": "passkey_removed", "message": "passkey was removed"}
	}
	var committedEntry devices.AuthorizedCommit
	nextFence, err := h.commitDevicesLocked("commit.authorize.scoped_deny", func(p *devices.DevicesProjection, t time.Time) error {
		seq, _ := devices.ValidateDPlus(p.CommitWatermarks.NextCommitSeq)
		seqStr := devices.FormatD(seq)
		p.CommitWatermarks.NextCommitSeq = devices.FormatD(seq + 1)
		expStr := req.ExpiresAt
		if expStr == "" {
			expStr = devices.FormatUtcSeconds(t.Add(24 * time.Hour))
		}
		entry := devices.AuthorizedCommit{
			Acked:                 false,
			ApprovalID:            devices.StrPtr(req.ApprovalID),
			AuthID:                devices.StrPtr(req.AuthID),
			BodySHA256:            devices.StrPtr(req.BodySHA256),
			CeremonyID:            devices.StrPtr(req.CeremonyID),
			CommitClass:           devices.CommitClassHistoricDecision,
			CommitID:              req.CommitID,
			CommitSeq:             seqStr,
			CommittedFenceSeq:     p.FenceSeq,
			DecidedAt:             devices.FormatUtcSeconds(t),
			DeviceID:              nil,
			EnforcementGeneration: p.EnforcementGeneration,
			ExpiresAt:             expStr,
			OpKind:                "approval.deny_scoped",
			PasskeyID:             devices.StrPtr(req.PasskeyID),
			PayloadSHA256:         devices.StrPtr(req.PayloadSHA256),
			Purpose:               devices.StrPtr("relay.finish:approval.deny_scoped"),
			RedoPayloadJSON:       req.RedoPayloadJSON,
			RelayName:             devices.StrPtr("approval.deny_scoped"),
			Status:                devices.CommitStatusAuthorized,
		}
		p.AuthorizedCommits = append(p.AuthorizedCommits, entry)
		committedEntry = entry
		return nil
	}, nil)
	if err != nil {
		return apiErrStatus(err)
	}
	delete(h.dev.pendingAuths, req.AuthID)
	return h.signCommitReceiptFromStoredLocked(&committedEntry, nextFence.WitnessHash)
}

func (h *Handler) signCommitReceiptFromStoredLocked(entry *devices.AuthorizedCommit, currentWitnessHash string) (int, any) {
	deref := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	return h.signCommitReceiptLocked(
		entry,
		currentWitnessHash,
		deref(entry.AuthID),
		deref(entry.BodySHA256),
		deref(entry.CeremonyID),
		deref(entry.Purpose),
		entry.RelayName,
		deref(entry.DeviceRevocationVersion),
		deref(entry.GlobalSignoutEpoch),
		entry.ApprovalID,
		entry.VaultBindingID,
		entry.SessionBindingID,
		entry.SessionHash,
	)
}

func (h *Handler) signCommitReceiptLocked(
	entry *devices.AuthorizedCommit,
	currentWitnessHash, authID, bodySHA256, ceremonyID, purpose string,
	relayName *string,
	devRevVer, signoutEpoch string,
	approvalID, vaultBindingID, sessionBindingID, sessionHash *string,
) (int, any) {
	payload := map[string]any{
		"auth_id":                authID,
		"body_sha256":            bodySHA256,
		"ceremony_id":            ceremonyID,
		"commit_class":           entry.CommitClass,
		"commit_id":              entry.CommitID,
		"commit_seq":             entry.CommitSeq,
		"committed_fence_seq":    entry.CommittedFenceSeq,
		"current_witness_hash":   currentWitnessHash,
		"device_id":              entry.DeviceID,
		"enforcement_generation": entry.EnforcementGeneration,
		"passkey_id":             entry.PasskeyID,
		"payload_sha256":         *entry.PayloadSHA256,
		"purpose":                purpose,
		"relay_name":             relayName,
		"status":                 "authorized",
		"ui_origin":              h.dev.uiOrigin,
		"v":                      1,
		"vault_id":               h.dev.state.Projection.VaultID,
		"vault_origin":           h.dev.vaultOrigin,
	}
	if devRevVer != "" {
		payload["device_revocation_version"] = devRevVer
	}
	if signoutEpoch != "" {
		payload["global_signout_epoch"] = signoutEpoch
	}
	if approvalID != nil {
		payload["approval_id"] = *approvalID
	}
	if vaultBindingID != nil {
		payload["vault_binding_id"] = *vaultBindingID
	}
	if sessionBindingID != nil {
		payload["session_binding_id"] = *sessionBindingID
	}
	if sessionHash != nil {
		payload["session_hash"] = *sessionHash
	}
	key := devices.DeriveSeamSubkey(h.dev.seamSecret, devices.SubkeyLabelCommitReceipt)
	mac, _, err := devices.SignCanonicalMAC(key, devices.DomainCommitReceipt, payload)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{"error": "internal", "message": "signing failed"}
	}
	payload["mac"] = mac
	return http.StatusOK, payload
}

// SeamCommitStatus handles POST /v1/devices/commit-status (§5.3.4).
func (h *Handler) SeamCommitStatus(rawBody []byte) (int, any) {
	if h.dev == nil {
		return http.StatusNotFound, map[string]string{"error": "not_found", "message": "device confirmation not enabled"}
	}
	var req struct {
		VaultID  string `json:"vault_id"`
		CommitID string `json:"commit_id"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid request body"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	liveFence, _, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return apiErrStatus(err)
	}
	if req.VaultID != h.dev.state.Projection.VaultID {
		return http.StatusConflict, map[string]string{"error": "vault_id_mismatch", "message": "vault_id mismatch"}
	}
	entry, _ := findAuthorizedCommit(&h.dev.state.Projection, req.CommitID)
	if entry == nil {
		return http.StatusOK, map[string]any{
			"status":               "absent",
			"current_witness_hash": liveFence.WitnessHash,
			"fence_seq":            liveFence.FenceSeq,
		}
	}
	return http.StatusOK, map[string]any{
		"status":                 entry.Status,
		"commit_id":              entry.CommitID,
		"commit_seq":             entry.CommitSeq,
		"commit_class":           entry.CommitClass,
		"committed_fence_seq":    entry.CommittedFenceSeq,
		"enforcement_generation": entry.EnforcementGeneration,
		"authority_retired":      entry.AuthorityRetired,
		"acked":                  entry.Acked,
		"acked_outcome":          entry.AckedOutcome,
		"payload_sha256":         entry.PayloadSHA256,
		"current_witness_hash":   liveFence.WitnessHash,
		"fence_seq":              liveFence.FenceSeq,
	}
}

// SeamCommitAbortIfAbsent handles POST /v1/devices/commit-abort-if-absent (§5.3.6).
func (h *Handler) SeamCommitAbortIfAbsent(rawBody []byte) (int, any) {
	if h.dev == nil {
		return http.StatusNotFound, map[string]string{"error": "not_found", "message": "device confirmation not enabled"}
	}
	var req struct {
		VaultID                   string `json:"vault_id"`
		CommitID                  string `json:"commit_id"`
		CommitClass               string `json:"commit_class"`
		OpKind                    string `json:"op_kind"`
		ExpectedCurrentGeneration string `json:"expected_current_generation"`
		RequestNonce              string `json:"request_nonce"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid request body"}
	}
	if _, err := devices.ValidateB16(req.RequestNonce); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "request_nonce must be canonical B16"}
	}
	if _, err := devices.ValidateDPlus(req.ExpectedCurrentGeneration); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "expected_current_generation must be canonical D+"}
	}
	if !validateAbortCommitClassOp(req.CommitClass, req.OpKind) {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "unsupported commit_class or op_kind"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	liveFence, _, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return apiErrStatus(err)
	}
	if req.VaultID != h.dev.state.Projection.VaultID {
		return http.StatusConflict, map[string]string{"error": "vault_id_mismatch", "message": "vault_id mismatch"}
	}
	if req.ExpectedCurrentGeneration != liveFence.EnforcementGeneration {
		return http.StatusConflict, map[string]string{"error": "enforcement_generation_mismatch", "message": "expected_current_generation does not match live Fence"}
	}
	if existing, _ := findAuthorizedCommit(&h.dev.state.Projection, req.CommitID); existing != nil {
		if existing.CommitClass != req.CommitClass || existing.OpKind != req.OpKind {
			return http.StatusConflict, map[string]string{"error": "commit_conflict", "message": "existing commit class or op_kind does not match request"}
		}
		if existing.Status == devices.CommitStatusAuthorized {
			rcCode, receiptPayload := h.signCommitReceiptFromStoredLocked(existing, liveFence.WitnessHash)
			if rcCode != http.StatusOK {
				return rcCode, receiptPayload
			}
			return http.StatusOK, map[string]any{
				"status":            "authorized",
				"receipt":           receiptPayload,
				"redo_payload_json": existing.RedoPayloadJSON,
			}
		}
		tg, err := h.signTerminalGapLocked(existing)
		if err != nil {
			return http.StatusInternalServerError, map[string]string{"error": "internal", "message": "signing failed"}
		}
		prov, err := h.signCommitAbortProvenanceLocked(liveFence, existing, true, tg["proxy_gap_mac"].(string), req.RequestNonce)
		if err != nil {
			return http.StatusInternalServerError, map[string]string{"error": "internal", "message": "signing provenance failed"}
		}
		resp := map[string]any{
			"status":          existing.Status,
			"already_existed": true,
			"terminal_gap":    tg,
			"provenance":      prov,
		}
		if existing.EnforcementGeneration != liveFence.EnforcementGeneration {
			boundaries, berr := h.collectGapBoundariesLocked(existing)
			if berr != nil {
				return http.StatusInternalServerError, map[string]string{"error": "internal", "message": "signing boundaries failed"}
			}
			if len(boundaries) > 0 {
				resp["generation_boundaries"] = boundaries
			}
		}
		return http.StatusOK, resp
	}
	var abortedEntry devices.AuthorizedCommit
	nextFence, err := h.commitDevicesLocked("commit.abort_if_absent", func(p *devices.DevicesProjection, t time.Time) error {
		seq, _ := devices.ValidateDPlus(p.CommitWatermarks.NextCommitSeq)
		seqStr := devices.FormatD(seq)
		p.CommitWatermarks.NextCommitSeq = devices.FormatD(seq + 1)
		entry := devices.AuthorizedCommit{
			Acked:                 false,
			CommitClass:           req.CommitClass,
			CommitID:              req.CommitID,
			CommitSeq:             seqStr,
			CommittedFenceSeq:     p.FenceSeq,
			DecidedAt:             devices.FormatUtcSeconds(t),
			EnforcementGeneration: p.EnforcementGeneration,
			ExpiresAt:             devices.FormatUtcSeconds(t.Add(24 * time.Hour)),
			OpKind:                req.OpKind,
			Status:                devices.CommitStatusAbortedByRecovery,
		}
		p.AuthorizedCommits = append(p.AuthorizedCommits, entry)
		abortedEntry = entry
		return nil
	}, nil)
	if err != nil {
		return apiErrStatus(err)
	}
	tg, err := h.signTerminalGapLocked(&abortedEntry)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{"error": "internal", "message": "signing failed"}
	}
	prov, err := h.signCommitAbortProvenanceLocked(nextFence, &abortedEntry, false, tg["proxy_gap_mac"].(string), req.RequestNonce)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{"error": "internal", "message": "signing provenance failed"}
	}
	return http.StatusOK, map[string]any{
		"status":          devices.CommitStatusAbortedByRecovery,
		"already_existed": false,
		"terminal_gap":    tg,
		"provenance":      prov,
	}
}

// SeamCommitResolveSeq1 handles POST /v1/devices/commit-resolve-seq1.
// Dedicated guarded sequence-1 resolver for Case C initial-setup recovery:
//   - mode "lookup_only": read-only lookup strictly at commit_seq == "1" (never allocates;
//     returns 404 commit_not_found when absent, 409 commit_seq_mismatch when existing seq != "1").
//   - mode "abort_if_absent": returns existing seq-1 receipt/gap read-only, returns 409 commit_seq_mismatch
//     with zero Proxy/Fence mutation if existing seq != "1" or if absent while NextCommitSeq != "1",
//     and allocates AbortedByRecovery strictly at commit_seq == "1" only when absent and NextCommitSeq == "1".
func (h *Handler) SeamCommitResolveSeq1(rawBody []byte) (int, any) {
	if h.dev == nil {
		return http.StatusNotFound, map[string]string{"error": "not_found", "message": "device confirmation not enabled"}
	}
	var req struct {
		VaultID                   string `json:"vault_id"`
		CommitID                  string `json:"commit_id"`
		CommitClass               string `json:"commit_class"`
		OpKind                    string `json:"op_kind"`
		ExpectedCurrentGeneration string `json:"expected_current_generation"`
		RequestNonce              string `json:"request_nonce"`
		Mode                      string `json:"mode"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid request body"}
	}
	if err := devices.ValidateHex64(req.VaultID); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "vault_id must be canonical Hex64"}
	}
	if strings.TrimSpace(req.CommitID) == "" {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "commit_id is required"}
	}
	if _, err := devices.ValidateB16(req.RequestNonce); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "request_nonce must be canonical B16"}
	}
	if _, err := devices.ValidateDPlus(req.ExpectedCurrentGeneration); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "expected_current_generation must be canonical D+"}
	}
	if !validateAbortCommitClassOp(req.CommitClass, req.OpKind) {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "unsupported commit_class or op_kind"}
	}
	if req.Mode != "lookup_only" && req.Mode != "abort_if_absent" {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "mode must be lookup_only or abort_if_absent"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	liveFence, st, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return apiErrStatus(err)
	}
	p := &h.dev.state.Projection
	if req.VaultID != p.VaultID {
		return http.StatusConflict, map[string]string{"error": "vault_id_mismatch", "message": "vault_id mismatch"}
	}
	if req.ExpectedCurrentGeneration != liveFence.EnforcementGeneration {
		return http.StatusConflict, map[string]string{"error": "enforcement_generation_mismatch", "message": "expected_current_generation does not match live Fence"}
	}
	if _, err := devices.ValidateDPlus(p.CommitWatermarks.NextCommitSeq); err != nil {
		h.dev.fenced = true
		return http.StatusServiceUnavailable, map[string]string{"error": "fence_mismatch", "message": "invalid proxy next_commit_seq"}
	}
	if _, err := devices.ValidateDPlus(liveFence.CommitLedgerHead.NextCommitSeq); err != nil || liveFence.CommitLedgerHead.NextCommitSeq != p.CommitWatermarks.NextCommitSeq {
		h.dev.fenced = true
		return http.StatusServiceUnavailable, map[string]string{"error": "fence_mismatch", "message": "live Fence next_commit_seq disagrees with proxy projection"}
	}

	if existing, _ := findAuthorizedCommit(p, req.CommitID); existing != nil {
		if existing.CommitClass != req.CommitClass || existing.OpKind != req.OpKind {
			return http.StatusConflict, map[string]string{"error": "commit_conflict", "message": "existing commit class or op_kind does not match request"}
		}
		if existing.CommitSeq != "1" {
			return http.StatusConflict, map[string]string{"error": "commit_seq_mismatch", "message": "existing commit is not at sequence 1"}
		}
		if existing.Status == devices.CommitStatusAuthorized {
			rcCode, receiptPayload := h.signCommitReceiptFromStoredLocked(existing, liveFence.WitnessHash)
			if rcCode != http.StatusOK {
				return rcCode, receiptPayload
			}
			return http.StatusOK, map[string]any{
				"status":            "authorized",
				"receipt":           receiptPayload,
				"redo_payload_json": existing.RedoPayloadJSON,
			}
		}
		tg, err := h.signTerminalGapLocked(existing)
		if err != nil {
			return http.StatusInternalServerError, map[string]string{"error": "internal", "message": "signing failed"}
		}
		prov, err := h.signCommitAbortProvenanceLocked(liveFence, existing, true, tg["proxy_gap_mac"].(string), req.RequestNonce)
		if err != nil {
			return http.StatusInternalServerError, map[string]string{"error": "internal", "message": "signing provenance failed"}
		}
		resp := map[string]any{
			"status":          existing.Status,
			"already_existed": true,
			"terminal_gap":    tg,
			"provenance":      prov,
		}
		if existing.EnforcementGeneration != liveFence.EnforcementGeneration {
			boundaries, berr := h.collectGapBoundariesLocked(existing)
			if berr != nil {
				return http.StatusInternalServerError, map[string]string{"error": "internal", "message": "signing boundaries failed"}
			}
			if len(boundaries) > 0 {
				resp["generation_boundaries"] = boundaries
			}
		}
		return http.StatusOK, resp
	}

	if req.Mode == "lookup_only" {
		return http.StatusNotFound, map[string]string{"error": "commit_not_found", "message": "sequence-1 commit not found"}
	}
	if p.CommitWatermarks.NextCommitSeq != "1" {
		return http.StatusConflict, map[string]string{"error": "commit_seq_mismatch", "message": "next_commit_seq has already advanced past sequence 1"}
	}

	var abortedEntry devices.AuthorizedCommit
	nextFence, err := h.commitDevicesWithVerifiedFenceLocked(liveFence, st, "commit.resolve_seq1_abort", func(proj *devices.DevicesProjection, t time.Time) error {
		if proj.CommitWatermarks.NextCommitSeq != "1" {
			return conflict("commit_seq_mismatch", "next_commit_seq has already advanced past sequence 1")
		}
		proj.CommitWatermarks.NextCommitSeq = "2"
		entry := devices.AuthorizedCommit{
			Acked:                 false,
			CommitClass:           req.CommitClass,
			CommitID:              req.CommitID,
			CommitSeq:             "1",
			CommittedFenceSeq:     proj.FenceSeq,
			DecidedAt:             devices.FormatUtcSeconds(t),
			EnforcementGeneration: proj.EnforcementGeneration,
			ExpiresAt:             devices.FormatUtcSeconds(t.Add(24 * time.Hour)),
			OpKind:                req.OpKind,
			Status:                devices.CommitStatusAbortedByRecovery,
		}
		proj.AuthorizedCommits = append(proj.AuthorizedCommits, entry)
		abortedEntry = entry
		return nil
	}, nil)
	if err != nil {
		return apiErrStatus(err)
	}
	tg, err := h.signTerminalGapLocked(&abortedEntry)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{"error": "internal", "message": "signing failed"}
	}
	prov, err := h.signCommitAbortProvenanceLocked(nextFence, &abortedEntry, false, tg["proxy_gap_mac"].(string), req.RequestNonce)
	if err != nil {
		return http.StatusInternalServerError, map[string]string{"error": "internal", "message": "signing provenance failed"}
	}
	return http.StatusOK, map[string]any{
		"status":          devices.CommitStatusAbortedByRecovery,
		"already_existed": false,
		"terminal_gap":    tg,
		"provenance":      prov,
	}
}

func (h *Handler) signCommitAbortProvenanceLocked(liveFence *devices.FenceRecord, entry *devices.AuthorizedCommit, alreadyExisted bool, terminalGapMAC, requestNonce string) (map[string]any, error) {
	payload := map[string]any{
		"already_existed":                alreadyExisted,
		"commit_class":                   entry.CommitClass,
		"commit_id":                      entry.CommitID,
		"commit_seq":                     entry.CommitSeq,
		"current_enforcement_generation": liveFence.EnforcementGeneration,
		"current_fence_seq":              liveFence.FenceSeq,
		"current_witness_hash":           liveFence.WitnessHash,
		"gap_enforcement_generation":     entry.EnforcementGeneration,
		"request_nonce":                  requestNonce,
		"status":                         entry.Status,
		"terminal_gap_mac":               terminalGapMAC,
		"v":                              1,
		"vault_id":                       h.dev.state.Projection.VaultID,
	}
	key := devices.DeriveSeamSubkey(h.dev.seamSecret, devices.SubkeyLabelCommitReceipt)
	mac, _, err := devices.SignCanonicalMAC(key, devices.DomainCommitAbortProvenance, payload)
	if err != nil {
		return nil, err
	}
	payload["provenance_mac"] = mac
	return payload, nil
}

func (h *Handler) collectGapBoundariesLocked(entry *devices.AuthorizedCommit) ([]map[string]any, error) {
	entrySeq, err := devices.ValidateDPlus(entry.CommitSeq)
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for i := range h.dev.state.Projection.GenerationBoundaries {
		gb := &h.dev.state.Projection.GenerationBoundaries[i]
		bSeq, err := devices.ValidateDPlus(gb.BoundaryCommitSeq)
		if err != nil || bSeq <= entrySeq {
			continue
		}
		signed, err := h.signGenerationBoundaryLocked(gb)
		if err != nil {
			return nil, err
		}
		out = append(out, signed)
	}
	return out, nil
}

func (h *Handler) signTerminalGapLocked(entry *devices.AuthorizedCommit) (map[string]any, error) {
	tk := devices.TerminalKindTerminalGapAborted
	if entry.Status == devices.CommitStatusRejected {
		tk = devices.TerminalKindTerminalGapRejected
	}
	payload := map[string]any{
		"commit_class":           entry.CommitClass,
		"commit_id":              entry.CommitID,
		"commit_seq":             entry.CommitSeq,
		"committed_fence_seq":    entry.CommittedFenceSeq,
		"enforcement_generation": entry.EnforcementGeneration,
		"terminal_kind":          tk,
		"v":                      1,
		"vault_id":               h.dev.state.Projection.VaultID,
	}
	key := devices.DeriveSeamSubkey(h.dev.seamSecret, devices.SubkeyLabelCommitReceipt)
	mac, _, err := devices.SignCanonicalMAC(key, devices.DomainTerminalGap, payload)
	if err != nil {
		return nil, err
	}
	payload["proxy_gap_mac"] = mac
	return payload, nil
}

func (h *Handler) signGenerationBoundaryLocked(b *devices.GenerationBoundary) (map[string]any, error) {
	payload := map[string]any{
		"boundary_commit_seq":         b.BoundaryCommitSeq,
		"committed_fence_seq":         b.CommittedFenceSeq,
		"new_generation":              b.NewGeneration,
		"prev_generation":             b.PrevGeneration,
		"prior_gc_floor_commit_seq":   b.PriorGCFloorCommitSeq,
		"prior_gc_floor_digest_chain": b.PriorGCFloorDigestChain,
		"v":                           1,
		"vault_id":                    h.dev.state.Projection.VaultID,
	}
	key := devices.DeriveSeamSubkey(h.dev.seamSecret, devices.SubkeyLabelCommitReceipt)
	mac, _, err := devices.SignCanonicalMAC(key, devices.DomainGenerationBoundary, payload)
	if err != nil {
		return nil, err
	}
	payload["generation_boundary_mac"] = mac
	return payload, nil
}

// SeamCommitAcked handles POST /v1/devices/commit-acked (§5.3.6).
// Validates exact outcome transition, is idempotent on repeat identical ack, refuses 409 ack_outcome_conflict on conflict,
// advances contiguous_acked_commit_seq contiguously, and runs eligible GC advancing gc_floor_digest_chain!
func (h *Handler) SeamCommitAcked(rawBody []byte) (int, any) {
	if h.dev == nil {
		return http.StatusNotFound, map[string]string{"error": "not_found", "message": "device confirmation not enabled"}
	}
	var req struct {
		VaultID               string  `json:"vault_id"`
		EnforcementGeneration string  `json:"enforcement_generation"`
		CommitID              string  `json:"commit_id"`
		CommitSeq             string  `json:"commit_seq"`
		CommitClass           string  `json:"commit_class"`
		Outcome               string  `json:"outcome"`
		PayloadSHA256         *string `json:"payload_sha256"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid request body"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, _, err := h.verifyLiveFenceUnfencedLocked(); err != nil {
		return apiErrStatus(err)
	}
	if req.VaultID != h.dev.state.Projection.VaultID {
		return http.StatusConflict, map[string]string{"error": "vault_id_mismatch", "message": "vault_id mismatch"}
	}
	entry, _ := findAuthorizedCommit(&h.dev.state.Projection, req.CommitID)
	if entry == nil || entry.CommitSeq != req.CommitSeq || entry.EnforcementGeneration != req.EnforcementGeneration || entry.CommitClass != req.CommitClass {
		return http.StatusNotFound, map[string]string{"error": "not_found", "message": "matching commit entry not found"}
	}

	// Validate allowed outcome & payload_sha256 for this entry's status & class (§5.3.6)
	if err := validateAckOutcome(entry, req.Outcome, req.PayloadSHA256); err != nil {
		return http.StatusConflict, map[string]string{"error": "ack_outcome_conflict", "message": err.Error()}
	}
	// Idempotent repeat identical ack -> 200 ok (zero write!)
	if entry.Acked {
		if entry.AckedOutcome != nil && *entry.AckedOutcome == req.Outcome {
			return http.StatusOK, map[string]any{
				"ok":                          true,
				"contiguous_acked_commit_seq": h.dev.state.Projection.CommitWatermarks.ContiguousAckedCommitSeq,
				"gc_floor_commit_seq":         h.dev.state.Projection.CommitWatermarks.GCFloorCommitSeq,
			}
		}
		return http.StatusConflict, map[string]string{"error": "ack_outcome_conflict", "message": "commit already acknowledged with a different outcome"}
	}

	if _, err := h.commitDevicesLocked("commit.acked", func(p *devices.DevicesProjection, t time.Time) error {
		e, _ := findAuthorizedCommit(p, req.CommitID)
		if e == nil {
			return &apiError{http.StatusNotFound, "not_found", "commit not found"}
		}
		e.Acked = true
		e.AckedOutcome = devices.StrPtr(req.Outcome)
		advanceContiguousAndGCLocked(p, t)
		return nil
	}, nil); err != nil {
		return apiErrStatus(err)
	}
	return http.StatusOK, map[string]any{
		"ok":                          true,
		"contiguous_acked_commit_seq": h.dev.state.Projection.CommitWatermarks.ContiguousAckedCommitSeq,
		"gc_floor_commit_seq":         h.dev.state.Projection.CommitWatermarks.GCFloorCommitSeq,
	}
}

func validateAckOutcome(entry *devices.AuthorizedCommit, outcome string, payloadSHA *string) error {
	switch entry.Status {
	case devices.CommitStatusAuthorized:
		switch entry.CommitClass {
		case devices.CommitClassHistoricDecision:
			if outcome != devices.AckOutcomeApplied {
				return errors.New("historic_decision requires applied outcome")
			}
			if payloadSHA == nil || entry.PayloadSHA256 == nil || *payloadSHA != *entry.PayloadSHA256 {
				return errors.New("payload_sha256 mismatch")
			}
		case devices.CommitClassLivePublication:
			if outcome == devices.AckOutcomeApplied {
				if payloadSHA == nil || entry.PayloadSHA256 == nil || *payloadSHA != *entry.PayloadSHA256 {
					return errors.New("payload_sha256 mismatch for applied Class 2 commit")
				}
			} else if outcome == devices.AckOutcomePublicationRefused {
				if payloadSHA != nil {
					return errors.New("publication_refused must carry null payload_sha256")
				}
			} else {
				return errors.New("invalid outcome for live_publication commit")
			}
		default:
			return errors.New("unknown commit class")
		}
	case devices.CommitStatusAbortedByRecovery, devices.CommitStatusRejected:
		if outcome != devices.AckOutcomeTerminalGapIntegrated || payloadSHA != nil {
			return errors.New("terminal gap requires terminal_gap_integrated with null payload_sha256")
		}
	case devices.CommitStatusGenerationResetBoundary:
		if outcome != devices.AckOutcomeBoundaryIntegrated {
			return errors.New("generation_reset_boundary requires boundary_integrated")
		}
		if payloadSHA == nil || entry.PayloadSHA256 == nil || *payloadSHA != *entry.PayloadSHA256 {
			return errors.New("boundary payload_sha256 must match prior_gc_floor_digest_chain")
		}
	default:
		return errors.New("unknown commit status")
	}
	return nil
}

// advanceContiguousAndGCLocked advances contiguous_acked_commit_seq contiguously,
// and reclaims entries <= M only when BOTH acked AND now > max(expires_at, decided_at + 24h) (§5.3.6).
func advanceContiguousAndGCLocked(p *devices.DevicesProjection, now time.Time) {
	bySeq := make(map[uint64]*devices.AuthorizedCommit, len(p.AuthorizedCommits))
	for i := range p.AuthorizedCommits {
		if s, err := devices.ValidateDPlus(p.AuthorizedCommits[i].CommitSeq); err == nil {
			bySeq[s] = &p.AuthorizedCommits[i]
		}
	}
	contig, _ := devices.ValidateD0(p.CommitWatermarks.ContiguousAckedCommitSeq)
	for {
		next := contig + 1
		e, ok := bySeq[next]
		if !ok || !e.Acked || e.AckedOutcome == nil {
			break
		}
		contig = next
	}
	p.CommitWatermarks.ContiguousAckedCommitSeq = devices.FormatD(contig)

	// Reclaim eligible contiguous entries above gc_floor_commit_seq
	floor, _ := devices.ValidateD0(p.CommitWatermarks.GCFloorCommitSeq)
	chain := p.CommitWatermarks.GCFloorDigestChain
	for floor < contig {
		next := floor + 1
		e, ok := bySeq[next]
		if !ok || !e.Acked || e.AckedOutcome == nil {
			break
		}
		expAt, err1 := devices.ValidateUtcSeconds(e.ExpiresAt)
		decAt, err2 := devices.ValidateUtcSeconds(e.DecidedAt)
		if err1 != nil || err2 != nil {
			break
		}
		gcAfter := expAt
		if decPlus := decAt.Add(devices.CommitGCRetention); decPlus.After(gcAfter) {
			gcAfter = decPlus
		}
		if !now.After(gcAfter) {
			break
		}
		stepIn, err := devices.NormalizeCommitForChain(*e, p.GenerationBoundaries)
		if err != nil {
			break
		}
		nextChain, err := devices.CommitChainStep(chain, stepIn)
		if err != nil {
			break
		}
		chain = nextChain
		floor = next
	}
	if oldFloor, _ := devices.ValidateD0(p.CommitWatermarks.GCFloorCommitSeq); floor > oldFloor {
		p.CommitWatermarks.GCFloorCommitSeq = devices.FormatD(floor)
		p.CommitWatermarks.GCFloorDigestChain = chain
		p.AuthorizedCommits = slices.DeleteFunc(p.AuthorizedCommits, func(c devices.AuthorizedCommit) bool {
			s, err := devices.ValidateDPlus(c.CommitSeq)
			return err == nil && s <= floor
		})
	}
}

// SeamCommitReconcile handles POST /v1/devices/commit-reconcile (pre-serve bidirectional rollback & generation transition, §5.3.6).
func (h *Handler) SeamCommitReconcile(rawBody []byte) (int, any) {
	if h.dev == nil {
		return http.StatusNotFound, map[string]string{"error": "not_found", "message": "device confirmation not enabled"}
	}
	type gateLedgerEntry struct {
		CommitSeq             string  `json:"commit_seq"`
		CommitID              string  `json:"commit_id"`
		EnforcementGeneration string  `json:"enforcement_generation"`
		CommitClass           string  `json:"commit_class"`
		TerminalKind          string  `json:"terminal_kind"`
		PayloadSHA256         *string `json:"payload_sha256"`
		ProxyFenceSeq         string  `json:"proxy_fence_seq"`
	}
	var req struct {
		VaultID                   string            `json:"vault_id"`
		GateEnforcementGeneration string            `json:"gate_enforcement_generation"`
		ContiguousTerminalSeq     string            `json:"contiguous_terminal_seq"`
		LedgerDigestAtGCFloor     *string           `json:"ledger_digest_at_gc_floor,omitempty"`
		LedgerDigestAtContiguous  string            `json:"ledger_digest_at_contiguous"`
		KnownEntriesAboveGCFloor  []gateLedgerEntry `json:"known_entries_above_gc_floor"`
		LastRevSeq                string            `json:"last_rev_seq"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid request body"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	liveFence, _, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return apiErrStatus(err)
	}
	p := &h.dev.state.Projection
	if req.VaultID != p.VaultID {
		return http.StatusConflict, map[string]string{"error": "vault_id_mismatch", "message": "vault_id mismatch"}
	}

	gateContig, err := devices.ValidateD0(req.ContiguousTerminalSeq)
	if err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid contiguous_terminal_seq"}
	}
	gateLastRev, err := devices.ValidateD0(req.LastRevSeq)
	if err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid last_rev_seq"}
	}
	gateGen, err := devices.ValidateD0(req.GateEnforcementGeneration)
	if err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid gate_enforcement_generation"}
	}
	proxyGCFloor, err := devices.ValidateD0(p.CommitWatermarks.GCFloorCommitSeq)
	if err != nil {
		h.dev.fenced = true
		return http.StatusServiceUnavailable, map[string]string{"error": "fence_mismatch", "message": "invalid proxy gc_floor_commit_seq"}
	}
	proxyNextSeq, err := devices.ValidateDPlus(p.CommitWatermarks.NextCommitSeq)
	if err != nil {
		h.dev.fenced = true
		return http.StatusServiceUnavailable, map[string]string{"error": "fence_mismatch", "message": "invalid proxy next_commit_seq"}
	}
	proxyContigAcked, err := devices.ValidateD0(p.CommitWatermarks.ContiguousAckedCommitSeq)
	if err != nil {
		h.dev.fenced = true
		return http.StatusServiceUnavailable, map[string]string{"error": "fence_mismatch", "message": "invalid proxy contiguous_acked_commit_seq"}
	}
	proxyMaxRev, err := devices.ValidateD0(p.CommitWatermarks.MaxRevSeq)
	if err != nil {
		h.dev.fenced = true
		return http.StatusServiceUnavailable, map[string]string{"error": "fence_mismatch", "message": "invalid proxy max_rev_seq"}
	}
	if err := devices.ValidateHex64(liveFence.WitnessHash); err != nil || liveFence.WitnessHash != h.dev.state.WitnessHash {
		h.dev.fenced = true
		return http.StatusServiceUnavailable, map[string]string{"error": "fence_mismatch", "message": "invalid or mismatched live Fence witness_hash"}
	}
	liveNextSeq, err := devices.ValidateDPlus(liveFence.CommitLedgerHead.NextCommitSeq)
	if err != nil || liveFence.CommitLedgerHead.NextCommitSeq != p.CommitWatermarks.NextCommitSeq || liveNextSeq != proxyNextSeq {
		h.dev.fenced = true
		return http.StatusServiceUnavailable, map[string]string{"error": "fence_mismatch", "message": "live Fence next_commit_seq disagrees with proxy projection"}
	}
	liveGCFloor, err := devices.ValidateD0(liveFence.CommitLedgerHead.GCFloorCommitSeq)
	if err != nil || liveFence.CommitLedgerHead.GCFloorCommitSeq != p.CommitWatermarks.GCFloorCommitSeq || liveGCFloor != proxyGCFloor {
		h.dev.fenced = true
		return http.StatusServiceUnavailable, map[string]string{"error": "fence_mismatch", "message": "live Fence gc_floor_commit_seq disagrees with proxy projection"}
	}
	liveContigAcked, err := devices.ValidateD0(liveFence.CommitLedgerHead.ContiguousAckedCommitSeq)
	if err != nil || liveFence.CommitLedgerHead.ContiguousAckedCommitSeq != p.CommitWatermarks.ContiguousAckedCommitSeq || liveContigAcked != proxyContigAcked {
		h.dev.fenced = true
		return http.StatusServiceUnavailable, map[string]string{"error": "fence_mismatch", "message": "live Fence contiguous_acked_commit_seq disagrees with proxy projection"}
	}
	if proxyNextSeq <= proxyGCFloor || proxyNextSeq <= proxyContigAcked {
		h.dev.fenced = true
		return http.StatusServiceUnavailable, map[string]string{"error": "fence_mismatch", "message": "proxy commit watermarks are inconsistent"}
	}
	authBySeq := make(map[string]*devices.AuthorizedCommit, len(p.AuthorizedCommits))
	for i := range p.AuthorizedCommits {
		e := &p.AuthorizedCommits[i]
		eSeq, serr := devices.ValidateDPlus(e.CommitSeq)
		if serr != nil || eSeq >= proxyNextSeq {
			h.dev.fenced = true
			return http.StatusServiceUnavailable, map[string]string{"error": "fence_mismatch", "message": "proxy authorized commit_seq exceeds next_commit_seq"}
		}
		if _, dup := authBySeq[e.CommitSeq]; dup {
			h.dev.fenced = true
			return http.StatusServiceUnavailable, map[string]string{"error": "fence_mismatch", "message": "duplicate proxy commit_seq"}
		}
		authBySeq[e.CommitSeq] = e
	}
	boundaryBySeq := make(map[string]*devices.GenerationBoundary, len(p.GenerationBoundaries))
	for i := range p.GenerationBoundaries {
		b := &p.GenerationBoundaries[i]
		bSeq, berr := devices.ValidateDPlus(b.BoundaryCommitSeq)
		if berr != nil || bSeq >= proxyNextSeq {
			h.dev.fenced = true
			return http.StatusServiceUnavailable, map[string]string{"error": "fence_mismatch", "message": "proxy generation boundary_commit_seq exceeds next_commit_seq"}
		}
		if _, dup := boundaryBySeq[b.BoundaryCommitSeq]; dup {
			h.dev.fenced = true
			return http.StatusServiceUnavailable, map[string]string{"error": "fence_mismatch", "message": "duplicate proxy boundary_commit_seq"}
		}
		boundaryBySeq[b.BoundaryCommitSeq] = b
	}

	// Validate and index Gate's known_entries_above_gc_floor by commit_seq
	gateBySeq := make(map[string]gateLedgerEntry, len(req.KnownEntriesAboveGCFloor))
	gateEntrySeqs := make([]uint64, len(req.KnownEntriesAboveGCFloor))
	for i, ge := range req.KnownEntriesAboveGCFloor {
		geSeq, serr := devices.ValidateDPlus(ge.CommitSeq)
		if serr != nil {
			return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid known_entries_above_gc_floor commit_seq"}
		}
		if _, dup := gateBySeq[ge.CommitSeq]; dup {
			return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "duplicate known_entries_above_gc_floor commit_seq"}
		}
		gateBySeq[ge.CommitSeq] = ge
		gateEntrySeqs[i] = geSeq
	}

	// Detect Proxy restored behind Gate (including above-gap rows even when gateContig == 0)!
	if gateContig >= proxyNextSeq || gateLastRev > proxyMaxRev {
		h.dev.fenced = true
		return http.StatusServiceUnavailable, map[string]string{"error": "proxy_rollback_detected", "message": "proxy commit or revocation sequence is behind gate"}
	}
	for _, geSeq := range gateEntrySeqs {
		if geSeq >= proxyNextSeq {
			h.dev.fenced = true
			return http.StatusServiceUnavailable, map[string]string{"error": "proxy_rollback_detected", "message": "proxy next_commit_seq is behind gate above-gap ledger entry"}
		}
	}

	// Step 1a: Verify retained prior-generation prefix at Proxy.gc_floor_commit_seq
	if gateContig < proxyGCFloor {
		h.dev.fenced = true
		return http.StatusServiceUnavailable, map[string]string{"error": "gate_db_rollback_detected", "message": "gate contiguous_terminal_seq is behind proxy gc_floor_commit_seq"}
	}
	if proxyGCFloor > 0 {
		if req.LedgerDigestAtGCFloor == nil || *req.LedgerDigestAtGCFloor != p.CommitWatermarks.GCFloorDigestChain {
			h.dev.fenced = true
			return http.StatusServiceUnavailable, map[string]string{"error": "gate_db_rollback_detected", "message": "gate ledger_digest_at_gc_floor mismatches proxy gc_floor_digest_chain"}
		}
	}

	// Step 1b: Verify EVERY genuinely acknowledged entry (acked == true) above gc_floor_commit_seq!
	// Unacknowledged retired Class 2 entries (authority_retired == true, acked == false) are SKIPPED here so Step 2 reconciles them!
	for _, e := range p.AuthorizedCommits {
		if !e.Acked {
			continue
		}
		ge, ok := gateBySeq[e.CommitSeq]
		if !ok {
			h.dev.fenced = true
			return http.StatusServiceUnavailable, map[string]string{"error": "gate_db_rollback_detected", "message": "gate missing genuinely acknowledged commit " + e.CommitSeq}
		}
		wantStep, err := devices.NormalizeCommitForChain(e, p.GenerationBoundaries)
		if err != nil {
			h.dev.fenced = true
			return http.StatusServiceUnavailable, map[string]string{"error": "gate_db_rollback_detected", "message": "cannot normalize acknowledged commit"}
		}
		wantTK, wantPayload := wantStep.TerminalKind, wantStep.PayloadSHA256
		payloadMatch := (wantPayload == nil && ge.PayloadSHA256 == nil) || (wantPayload != nil && ge.PayloadSHA256 != nil && *wantPayload == *ge.PayloadSHA256)
		if ge.CommitID != e.CommitID || ge.EnforcementGeneration != e.EnforcementGeneration || ge.CommitClass != e.CommitClass || ge.TerminalKind != wantTK || !payloadMatch {
			h.dev.fenced = true
			return http.StatusServiceUnavailable, map[string]string{"error": "gate_db_rollback_detected", "message": "gate ledger entry disagrees with genuinely acknowledged commit " + e.CommitSeq}
		}
	}

	// Step 1c: Verify EVERY above-gap entry in req.KnownEntriesAboveGCFloor (acked, unacked, and unified canonical generation boundaries).
	for i, ge := range req.KnownEntriesAboveGCFloor {
		if gateEntrySeqs[i] <= proxyGCFloor {
			continue
		}
		e := authBySeq[ge.CommitSeq]
		b := boundaryBySeq[ge.CommitSeq]
		isBoundary := b != nil || (e != nil && (e.Status == devices.CommitStatusGenerationResetBoundary || e.CommitClass == devices.CommitClassGenerationBoundary))
		if isBoundary {
			if e != nil && e.Acked {
				// Step 1b already verified against NormalizeCommitForChain; still confirm exact BoundaryCommitID agreement if b is present.
				if b != nil && (e.CommitID != b.BoundaryCommitID || ge.CommitID != b.BoundaryCommitID) {
					h.dev.fenced = true
					return http.StatusServiceUnavailable, map[string]string{"error": "gate_db_rollback_detected", "message": "gate generation boundary commit_id disagrees with proxy boundary " + ge.CommitSeq}
				}
				continue
			}
			if b == nil {
				h.dev.fenced = true
				return http.StatusServiceUnavailable, map[string]string{"error": "gate_db_rollback_detected", "message": "proxy missing generation boundary for sequence " + ge.CommitSeq}
			}
			if e != nil {
				if e.CommitID != b.BoundaryCommitID || e.CommitSeq != b.BoundaryCommitSeq ||
					e.CommitClass != devices.CommitClassGenerationBoundary || e.Status != devices.CommitStatusGenerationResetBoundary ||
					e.EnforcementGeneration != b.NewGeneration || e.PayloadSHA256 == nil || *e.PayloadSHA256 != b.PriorGCFloorDigestChain {
					h.dev.fenced = true
					return http.StatusServiceUnavailable, map[string]string{"error": "gate_db_rollback_detected", "message": "proxy boundary entry disagrees with generation boundary " + ge.CommitSeq}
				}
			}
			if ge.CommitID != b.BoundaryCommitID || ge.CommitClass != devices.CommitClassGenerationBoundary ||
				ge.EnforcementGeneration != b.NewGeneration || ge.TerminalKind != devices.TerminalKindGenerationResetBoundary ||
				ge.PayloadSHA256 == nil || *ge.PayloadSHA256 != b.PriorGCFloorDigestChain {
				h.dev.fenced = true
				return http.StatusServiceUnavailable, map[string]string{"error": "gate_db_rollback_detected", "message": "gate above-gap generation boundary disagrees with proxy " + ge.CommitSeq}
			}
			continue
		}
		if e == nil {
			h.dev.fenced = true
			return http.StatusServiceUnavailable, map[string]string{"error": "gate_db_rollback_detected", "message": "gate above-gap commit sequence not found on proxy " + ge.CommitSeq}
		}
		if e.Acked {
			continue
		}
		if ge.CommitID != e.CommitID || ge.EnforcementGeneration != e.EnforcementGeneration || ge.CommitClass != e.CommitClass {
			h.dev.fenced = true
			return http.StatusServiceUnavailable, map[string]string{"error": "gate_db_rollback_detected", "message": "gate above-gap commit identity disagrees with proxy " + ge.CommitSeq}
		}
		validUnacked := false
		switch e.Status {
		case devices.CommitStatusAuthorized:
			switch e.CommitClass {
			case devices.CommitClassHistoricDecision:
				validUnacked = ge.TerminalKind == devices.TerminalKindApplied && e.PayloadSHA256 != nil && ge.PayloadSHA256 != nil && *ge.PayloadSHA256 == *e.PayloadSHA256
			case devices.CommitClassLivePublication:
				validUnacked = (ge.TerminalKind == devices.TerminalKindApplied && e.PayloadSHA256 != nil && ge.PayloadSHA256 != nil && *ge.PayloadSHA256 == *e.PayloadSHA256) ||
					(ge.TerminalKind == devices.TerminalKindPublicationRefused && ge.PayloadSHA256 == nil)
			}
		case devices.CommitStatusAbortedByRecovery:
			validUnacked = ge.TerminalKind == devices.TerminalKindTerminalGapAborted && ge.PayloadSHA256 == nil
		case devices.CommitStatusRejected:
			validUnacked = ge.TerminalKind == devices.TerminalKindTerminalGapRejected && ge.PayloadSHA256 == nil
		}
		if !validUnacked {
			h.dev.fenced = true
			return http.StatusServiceUnavailable, map[string]string{"error": "gate_db_rollback_detected", "message": "gate above-gap commit terminal outcome disagrees with proxy " + ge.CommitSeq}
		}
	}

	// Step 2: Gather unacked Class 1 redos, TerminalGaps, unacked authority_retired Class 2 entries (for Schedule A/B/C),
	// signed GenerationBoundary (when gateGen < proxyGen), and pending acks (for interrupted boundary-ack recovery at G+1)!
	proxyGen, err := devices.ValidateD0(liveFence.EnforcementGeneration)
	if err != nil {
		h.dev.fenced = true
		return http.StatusServiceUnavailable, map[string]string{"error": "fence_mismatch", "message": "invalid live Fence enforcement_generation"}
	}
	if gateGen > proxyGen {
		h.dev.fenced = true
		return http.StatusServiceUnavailable, map[string]string{"error": "proxy_rollback_detected", "message": "proxy enforcement_generation is behind gate"}
	}

	class1Redos := []map[string]any{}
	terminalGaps := []map[string]any{}
	retiredClass2 := []map[string]any{}
	pendingAcks := []map[string]any{}

	for i := range p.AuthorizedCommits {
		e := &p.AuthorizedCommits[i]
		if e.Acked {
			continue
		}
		// Check if Gate ALREADY integrated this entry (interrupted boundary-ack recovery!)
		if ge, ok := gateBySeq[e.CommitSeq]; ok {
			pendingAcks = append(pendingAcks, map[string]any{
				"commit_id":              e.CommitID,
				"commit_seq":             e.CommitSeq,
				"commit_class":           e.CommitClass,
				"enforcement_generation": e.EnforcementGeneration,
				"gate_terminal_kind":     ge.TerminalKind,
				"payload_sha256":         e.PayloadSHA256,
			})
		}
		switch {
		case e.Status == devices.CommitStatusAuthorized && e.CommitClass == devices.CommitClassHistoricDecision:
			class1Redos = append(class1Redos, map[string]any{
				"commit_id":              e.CommitID,
				"commit_seq":             e.CommitSeq,
				"commit_class":           e.CommitClass,
				"committed_fence_seq":    e.CommittedFenceSeq,
				"enforcement_generation": e.EnforcementGeneration,
				"op_kind":                e.OpKind,
				"passkey_id":             e.PasskeyID,
				"device_id":              e.DeviceID,
				"payload_sha256":         e.PayloadSHA256,
				"redo_payload_json":      e.RedoPayloadJSON,
			})
		case e.Status == devices.CommitStatusAbortedByRecovery || e.Status == devices.CommitStatusRejected:
			if tg, err := h.signTerminalGapLocked(e); err == nil {
				terminalGaps = append(terminalGaps, tg)
			}
		case e.Status == devices.CommitStatusAuthorized && e.CommitClass == devices.CommitClassLivePublication && e.AuthorityRetired:
			retiredClass2 = append(retiredClass2, map[string]any{
				"commit_id":              e.CommitID,
				"commit_seq":             e.CommitSeq,
				"commit_class":           e.CommitClass,
				"committed_fence_seq":    e.CommittedFenceSeq,
				"enforcement_generation": e.EnforcementGeneration,
				"op_kind":                e.OpKind,
				"payload_sha256":         e.PayloadSHA256,
				"authority_retired":      true,
			})
		}
	}

	var genBoundaries []map[string]any
	for i := range p.GenerationBoundaries {
		b := &p.GenerationBoundaries[i]
		bNew, _ := devices.ValidateDPlus(b.NewGeneration)
		if bNew > gateGen {
			if signed, err := h.signGenerationBoundaryLocked(b); err == nil {
				genBoundaries = append(genBoundaries, signed)
			}
		}
	}
	if genBoundaries == nil {
		genBoundaries = []map[string]any{}
	}

	return http.StatusOK, map[string]any{
		"ok":                          true,
		"vault_id":                    p.VaultID,
		"enforcement_mode":            p.EnforcementMode,
		"enforcement_generation":      liveFence.EnforcementGeneration,
		"global_signout_epoch":        p.GlobalSignoutEpoch,
		"fence_seq":                   liveFence.FenceSeq,
		"fence_witness_hash":          liveFence.WitnessHash,
		"gc_floor_commit_seq":         p.CommitWatermarks.GCFloorCommitSeq,
		"gc_floor_digest_chain":       p.CommitWatermarks.GCFloorDigestChain,
		"contiguous_acked_commit_seq": p.CommitWatermarks.ContiguousAckedCommitSeq,
		"next_commit_seq":             devices.FormatD(proxyNextSeq),
		"unacked_class1_redos":        class1Redos,
		"unacked_terminal_gaps":       terminalGaps,
		"retired_class2_entries":      retiredClass2,
		"generation_boundaries":       genBoundaries,
		"pending_acks":                pendingAcks,
		"all_acks_recorded":           len(pendingAcks) == 0 && len(class1Redos) == 0 && len(terminalGaps) == 0 && len(retiredClass2) == 0 && len(genBoundaries) == 0,
	}
}

// SeamSessionEnd handles POST /v1/devices/session-end (§5.2, §5.4 #6).
func (h *Handler) SeamSessionEnd(rawBody []byte) (int, any) {
	if h.dev == nil {
		return http.StatusNotFound, map[string]string{"error": "not_found", "message": "device confirmation not enabled"}
	}
	var req struct {
		VaultID     string `json:"vault_id"`
		SessionHash string `json:"session_hash"`
		DeviceID    string `json:"device_id"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid request body"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, _, err := h.verifyLiveFenceUnfencedLocked(); err != nil {
		return apiErrStatus(err)
	}
	if req.VaultID != h.dev.state.Projection.VaultID {
		return http.StatusConflict, map[string]string{"error": "vault_id_mismatch", "message": "vault_id mismatch"}
	}
	if _, err := h.commitDevicesLocked("session.end", func(p *devices.DevicesProjection, _ time.Time) error {
		p.SessionBindings = slices.DeleteFunc(p.SessionBindings, func(sb devices.SessionBinding) bool {
			return sb.SessionHash == req.SessionHash
		})
		return nil
	}, nil); err != nil {
		return apiErrStatus(err)
	}
	return http.StatusOK, map[string]any{"ok": true}
}

// SeamSignoutEverywhere handles POST /v1/devices/signout-everywhere (§5.4 #4).
func (h *Handler) SeamSignoutEverywhere(rawBody []byte) (int, any) {
	if h.dev == nil {
		return http.StatusNotFound, map[string]string{"error": "not_found", "message": "device confirmation not enabled"}
	}
	var req struct {
		VaultID string `json:"vault_id"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		return http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "invalid request body"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, _, err := h.verifyLiveFenceUnfencedLocked(); err != nil {
		return apiErrStatus(err)
	}
	if req.VaultID != h.dev.state.Projection.VaultID {
		return http.StatusConflict, map[string]string{"error": "vault_id_mismatch", "message": "vault_id mismatch"}
	}
	if err := h.applySignoutEverywhereLocked("session.signout_everywhere"); err != nil {
		return apiErrStatus(err)
	}
	return http.StatusOK, map[string]any{
		"ok":                   true,
		"global_signout_epoch": h.dev.state.Projection.GlobalSignoutEpoch,
	}
}

// SeamRevocations handles GET /v1/devices/revocations?after_seq=<D0>&limit=<1..100> (§6.2).
func (h *Handler) SeamRevocations(afterSeq uint64, limit int) (int, any) {
	if h.dev == nil {
		return http.StatusNotFound, map[string]string{"error": "not_found", "message": "device confirmation not enabled"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	liveFence, _, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return apiErrStatus(err)
	}
	fenceSeq, _ := devices.ValidateD0(liveFence.FenceSeq)
	p := &h.dev.state.Projection
	out := []devices.RevocationRecord{}
	for _, r := range p.Revocations {
		rs, err1 := devices.ValidateDPlus(r.RevSeq)
		fs, err2 := devices.ValidateDPlus(r.FenceSeq)
		if err1 == nil && err2 == nil && rs > afterSeq && fs <= fenceSeq {
			out = append(out, r)
			if len(out) >= limit {
				break
			}
		}
	}
	return http.StatusOK, map[string]any{
		"vault_id":               p.VaultID,
		"enforcement_generation": liveFence.EnforcementGeneration,
		"global_signout_epoch":   p.GlobalSignoutEpoch,
		"revocations":            out,
	}
}

// SeamSecurityEvents handles GET /v1/security-events?after_seq=<D0>&limit=<1..100> (§6.1).
// Runs SweepExpiredAttempts() before reading and serves ONLY events with fence_seq <= Fence.fence_seq.
func (h *Handler) SeamSecurityEvents(afterSeq uint64, limit int) (int, any) {
	if h.dev == nil {
		return http.StatusNotFound, map[string]string{"error": "not_found", "message": "device confirmation not enabled"}
	}
	h.SweepExpiredAttempts()
	h.mu.Lock()
	defer h.mu.Unlock()
	liveFence, _, err := h.verifyLiveFenceUnfencedLocked()
	if err != nil {
		return apiErrStatus(err)
	}
	fenceSeq, _ := devices.ValidateD0(liveFence.FenceSeq)
	p := &h.dev.state.Projection
	out := []devices.SecurityEvent{}
	for _, ev := range p.SecurityEvents {
		es, err1 := devices.ValidateDPlus(ev.EventSeq)
		fs, err2 := devices.ValidateDPlus(ev.FenceSeq)
		if err1 == nil && err2 == nil && es > afterSeq && fs <= fenceSeq {
			pubEv := ev
			pubEv.FenceSeq = ""
			out = append(out, pubEv)
			if len(out) >= limit {
				break
			}
		}
	}
	return http.StatusOK, map[string]any{
		"vault_id":               p.VaultID,
		"enforcement_generation": liveFence.EnforcementGeneration,
		"events":                 out,
	}
}

func (h *Handler) findLiveSessionBindingLocked(sessionHash, deviceID, sessionBindingID, passkeyID string, now time.Time) (devices.SessionBinding, bool) {
	for _, sb := range h.dev.state.Projection.SessionBindings {
		if sb.SessionHash == sessionHash && sb.DeviceID == deviceID && sb.GateBindingID == sessionBindingID && sb.PasskeyID == passkeyID {
			if exp, err := devices.ValidateUtcSeconds(sb.ExpiresAt); err == nil && now.Before(exp) {
				if sb.GlobalSignoutEpoch == h.dev.state.Projection.GlobalSignoutEpoch && sb.EnforcementGeneration == h.dev.state.Projection.EnforcementGeneration {
					return sb, true
				}
			}
		}
	}
	return devices.SessionBinding{}, false
}

func findAuthorizedCommit(proj *devices.DevicesProjection, commitID string) (*devices.AuthorizedCommit, int) {
	for i := range proj.AuthorizedCommits {
		if proj.AuthorizedCommits[i].CommitID == commitID {
			return &proj.AuthorizedCommits[i], i
		}
	}
	return nil, -1
}

func apiErrStatus(err error) (int, any) {
	var re *richAPIError
	if errors.As(err, &re) {
		return re.status, re.payload
	}
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.status, map[string]string{"error": ae.code, "message": ae.message}
	}
	return http.StatusInternalServerError, map[string]string{"error": "internal", "message": "internal error"}
}

type stagedLegacyFenceCommit struct {
	nextFile  *devices.DevicesFile
	nextFence devices.FenceRecord
}

// prepareLegacyStateFenceCommitLocked computes the target DevicesProjection,
// revokes any known devices enrolled by passkeys removed in nextState, and
// persists write-ahead mutation-intent.json BEFORE state.json hits disk (§2.2 #1, §5.4 #3).
func (h *Handler) prepareLegacyStateFenceCommitLocked(preFence *devices.FenceRecord, opKind string, nextState store.State) (*stagedLegacyFenceCommit, error) {
	if h.dev == nil || h.dev.state == nil || h.dev.isFencedOrResetPending() || preFence == nil {
		return nil, nil
	}
	now := h.o.Now()
	nextProj := cloneProjection(h.dev.state.Projection)
	curSeq, err := devices.ValidateD0(nextProj.FenceSeq)
	if err != nil {
		return nil, err
	}
	nextSeqStr := devices.FormatD(curSeq + 1)
	nextProj.FenceSeq = nextSeqStr

	// Detect any passkeys that were active in preFence and are now removed or RemovedWhileLocked in nextState.
	nextActive := make(map[string]struct{}, len(nextState.Passkeys))
	for _, p := range nextState.Passkeys {
		if !nextState.RemovedWhileLocked(p.CredentialID) {
			nextActive[devices.EncodeB64u(p.CredentialID)] = struct{}{}
		}
	}
	revokedAny := false
	for _, oldPK := range preFence.ActivePasskeyIDs {
		if _, stillActive := nextActive[oldPK]; stillActive {
			continue
		}
		for i := range nextProj.KnownDevices {
			if nextProj.KnownDevices[i].Status == devices.DeviceStatusKnown && nextProj.KnownDevices[i].EnrolledByPasskey == oldPK {
				ver, _ := devices.ValidateDPlus(nextProj.KnownDevices[i].DeviceRevocationVersion)
				nextProj.KnownDevices[i].DeviceRevocationVersion = devices.FormatD(ver + 1)
				nextProj.KnownDevices[i].Status = devices.DeviceStatusRevoked
				nextProj.KnownDevices[i].UIDeviceID = nil
				nextProj.KnownDevices[i].UIDevicePublicKey = nil
				devID := nextProj.KnownDevices[i].DeviceID
				nextProj.SessionBindings = slices.DeleteFunc(nextProj.SessionBindings, func(sb devices.SessionBinding) bool {
					return sb.DeviceID == devID
				})
				h.appendRevocation(&nextProj, "device_revoked", devices.StrPtr(devID), now)
				revokedAny = true
			}
		}
	}
	if revokedAny {
		h.appendSecurityEvent(&nextProj, devices.EventDeviceRevokedPKRemoved, nil, nil, nil, now)
	}
	nextProj.Normalize()

	_, stH, err := devices.VaultStateProjectionSHA256(nextState.VaultStateProjection())
	if err != nil {
		return nil, err
	}
	_, ldH, err := devices.LockedDefensesProjectionSHA256(nextState.LockedDefensesProjection())
	if err != nil {
		return nil, err
	}
	_, devH, err := devices.DevicesStoreProjectionSHA256(&nextProj)
	if err != nil {
		return nil, err
	}
	prevW := h.dev.state.WitnessHash
	_, targetW, err := devices.ComputeWitness(nextProj.VaultID, nextProj.EnforcementGeneration, nextSeqStr, prevW, stH, ldH, devH)
	if err != nil {
		return nil, err
	}

	intent := &devices.IntentFile{
		CreatedAt:                    devices.FormatUtcSeconds(now),
		ExpectedDevicesStoreSHA256:   devH,
		ExpectedLockedDefensesSHA256: ldH,
		ExpectedVaultStateSHA256:     stH,
		OpKind:                       opKind,
		PrevWitnessHash:              prevW,
		TargetFenceSeq:               nextSeqStr,
		TargetWitnessHash:            targetW,
		VaultID:                      nextProj.VaultID,
	}
	if err := devices.WriteIntentFile(h.dev.dataDir, devices.MutationIntent, intent); err != nil {
		return nil, err
	}
	nextFile := &devices.DevicesFile{
		Projection:      nextProj,
		PrevWitnessHash: prevW,
		WitnessHash:     targetW,
	}
	nextFence, err := h.dev.buildFenceRecord(nextState, &nextProj, prevW, stH, ldH, devH, targetW, preFence.JournalEpoch, now)
	if err != nil {
		_ = devices.RemoveIntentFile(h.dev.dataDir, devices.MutationIntent)
		return nil, err
	}
	return &stagedLegacyFenceCommit{nextFile: nextFile, nextFence: nextFence}, nil
}

// finishLegacyStateFenceCommitLocked writes devices.json, CAS-commits external Fence,
// and deletes mutation-intent.json after state.json has been persisted (§2.2 #1).
func (h *Handler) finishLegacyStateFenceCommitLocked(preFence *devices.FenceRecord, staged *stagedLegacyFenceCommit) error {
	if h.dev == nil || staged == nil || preFence == nil {
		return nil
	}
	if err := devices.WriteDevicesFile(h.dev.dataDir, h.dev.deviceMetaKey, staged.nextFile); err != nil {
		h.dev.fenceUncertain = true
		return &apiError{http.StatusServiceUnavailable, "fence_uncertain", "failed to write devices store"}
	}
	if h.dev.hooks != nil && h.dev.hooks.OnAmbiguousCAS != nil {
		if hookErr := h.dev.hooks.OnAmbiguousCAS(); hookErr != nil {
			h.dev.fenceUncertain = true
			return &apiError{http.StatusServiceUnavailable, "fence_uncertain", "external witness fence CAS uncertain"}
		}
	}
	if err := h.dev.fence.CompareAndSwap(preFence.FenceSeq, preFence.WitnessHash, staged.nextFence); err != nil {
		h.dev.fenceUncertain = true
		return &apiError{http.StatusServiceUnavailable, "fence_uncertain", "external witness fence CAS failed"}
	}
	_ = devices.RemoveIntentFile(h.dev.dataDir, devices.MutationIntent)
	prevEventCount := len(h.dev.state.Projection.SecurityEvents)
	h.dev.state = staged.nextFile
	if len(staged.nextFile.Projection.SecurityEvents) > prevEventCount {
		h.wakeGateSecurityEvents()
	}
	h.wakeGateGenesisWitness(&staged.nextFence)
	return nil
}

func (h *Handler) r21StatusSummaryLocked() (mode, gen, vaultID, signoutEpoch string) {
	if h.dev == nil {
		return "", "", "", ""
	}
	if h.dev.setupInterrupted || h.dev.fenced || h.dev.fenceUncertain {
		if h.dev.state != nil {
			return devices.ModeFenced, h.dev.state.Projection.EnforcementGeneration, h.dev.state.Projection.VaultID, h.dev.state.Projection.GlobalSignoutEpoch
		}
		return devices.ModeFenced, "0", "", "1"
	}
	if h.dev.state == nil {
		return devices.ModeUninitialized, "0", "", "1"
	}
	p := &h.dev.state.Projection
	return p.EnforcementMode, p.EnforcementGeneration, p.VaultID, p.GlobalSignoutEpoch
}

func (h *Handler) prepareRecoverChallenge(body *deviceEnrollRecoverAction) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, _, err := h.verifyLiveFenceUnfencedLocked(); err != nil {
		return err
	}
	if body.VaultID != h.dev.state.Projection.VaultID {
		return conflict("vault_id_mismatch", "vault_id mismatch")
	}
	att, _ := findPendingAttempt(&h.dev.state.Projection, body.AttemptID)
	if att == nil {
		return &apiError{http.StatusNotFound, "not_found", "attempt not found"}
	}
	now := h.o.Now()
	recEligAt, _ := devices.ValidateUtcSeconds(att.RecoveryEligibleAt)
	expiresAt, _ := devices.ValidateUtcSeconds(att.ExpiresAt)
	switch {
	case !att.FallbackAllowed:
		return &apiError{http.StatusForbidden, "enrollment_cooldown", "recovery fallback is disabled during passkey cooldown"}
	case att.Status == devices.AttemptStatusBlocked:
		return conflict("attempt_blocked", "attempt was stopped")
	case att.Status == devices.AttemptStatusExpired || !now.Before(expiresAt):
		return &apiError{http.StatusGone, "attempt_expired", "attempt expired"}
	case att.Status == devices.AttemptStatusCancelled:
		return conflict("attempt_cancelled", "attempt cancelled")
	case att.Status == devices.AttemptStatusEnrolled:
		return conflict("attempt_already_enrolled", "attempt already enrolled")
	case now.Before(recEligAt):
		return conflict("recovery_delay", "recovery delay has not elapsed yet")
	}
	if att.Status == devices.AttemptStatusWaiting {
		if _, err := h.commitDevicesLocked("device.attempt.recovery_ready", func(p *devices.DevicesProjection, t time.Time) error {
			aRow, _ := findPendingAttempt(p, att.AttemptID)
			if aRow == nil {
				return &apiError{http.StatusNotFound, "not_found", "attempt not found"}
			}
			aRow.Status = devices.AttemptStatusRecoveryReady
			_ = h.appendSecurityEvent(p, devices.EventEnrollmentRecoveryReady, devices.StrPtr(aRow.AttemptID), devices.StrPtr(aRow.RecoveryEligibleAt), devices.StrPtr(aRow.ExpiresAt), t)
			seq := p.SecurityEvents[len(p.SecurityEvents)-1].EventSeq
			aRow.RecoveryReadyEventSeq = seq
			return nil
		}, nil); err != nil {
			return err
		}
	}
	return nil
}

// verifyEnforcedActionDeviceProofLocked verifies Type A device_proof from a known device
// for vault.read, vault.unlock, and widening Vault actions when R21 enforced mode is active (§1.4, §5.5).
func (h *Handler) verifyEnforcedActionDeviceProofLocked(r *http.Request, a parsedAction, req *actionRequest, challenge []byte) (*devices.KnownDevice, error) {
	if h.dev == nil || !h.dev.isEnforced() {
		return nil, nil
	}
	if _, _, err := h.verifyLiveFenceUnfencedLocked(); err != nil {
		return nil, err
	}
	if req.DeviceProof == nil {
		return nil, unauthorized("device_proof_required", "device proof required in enforced mode")
	}
	deviceID := req.DeviceProof.DeviceID
	if deviceID == "" {
		if c, ok := h.parseReadCookieV3(r); ok {
			deviceID = c.DeviceID
		}
	}
	if deviceID == "" {
		return nil, &apiError{http.StatusForbidden, "device_confirmation_required", "device_id required in enforced mode"}
	}
	kd, _ := findKnownDevice(&h.dev.state.Projection, deviceID)
	if kd == nil || kd.Status != devices.DeviceStatusKnown {
		return nil, &apiError{http.StatusForbidden, "device_confirmation_required", "device is not known"}
	}
	pub, _, err := devices.ParsePublicKey(kd.KeyAlg, kd.DevicePublicKey)
	if err != nil {
		return nil, &apiError{http.StatusForbidden, "device_proof_invalid", "stored device key invalid"}
	}
	if err := h.verifyActionDeviceProof(a.kind, h.dev.state.Projection.VaultID, devices.EncodeB64u(challenge), devices.BodySHA256Hex(a.canonical), kd.DeviceID, kd.DeviceKind, pub, req.DeviceProof, true); err != nil {
		return nil, err
	}
	cp := *kd
	return &cp, nil
}

// R21State reports the R21 enforcement metadata for GET /v1/vault-state.
func (h *Handler) R21State() (mode, gen, signoutEpoch, fenceSeq string) {
	if h.dev == nil {
		return "", "", "", ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	mode, gen, _, signoutEpoch = h.r21StatusSummaryLocked()
	if h.dev.state != nil {
		fenceSeq = h.dev.state.Projection.FenceSeq
	}
	return mode, gen, signoutEpoch, fenceSeq
}
