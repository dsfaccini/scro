package devices_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/devices"
)

func TestFileFenceColocationAndCAS(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	extDir := filepath.Join(tmp, "external-fence")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(extDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Refuse colocation inside dataDir
	if _, err := devices.OpenFileFence(dataDir, filepath.Join(dataDir, "fence.json")); !errors.Is(err, devices.ErrFenceColocated) {
		t.Fatalf("expected colocation error, got %v", err)
	}
	if _, err := devices.OpenFileFence(dataDir, filepath.Join(dataDir, "sub", "fence.json")); !errors.Is(err, devices.ErrFenceColocated) {
		t.Fatalf("expected nested colocation error, got %v", err)
	}

	fencePath := filepath.Join(extDir, "fence.json")
	fence, err := devices.OpenFileFence(dataDir, fencePath)
	if err != nil {
		t.Fatalf("open fence: %v", err)
	}
	if err := fence.InitializeEmpty("writer-1", "2026-12-14T00:00:00Z"); err != nil {
		t.Fatalf("init fence: %v", err)
	}
	rec, err := fence.Read()
	if err != nil {
		t.Fatalf("read fence: %v", err)
	}
	if rec.FenceSeq != "0" || rec.VaultID != nil || rec.EnforcementMode != devices.ModeUninitialized {
		t.Fatalf("unexpected initial fence: %+v", rec)
	}

	next := *rec
	next.VaultID = devices.StrPtr(devices.SHA256Hex([]byte("vault-1")))
	next.FenceSeq = "1"
	next.EnforcementMode = devices.ModeEnforced
	next.EnforcementGeneration = "1"
	next.GlobalSignoutEpoch = "1"
	next.WitnessHash = devices.SHA256Hex([]byte("w1"))

	// Wrong expected seq -> CAS conflict
	if err := fence.CompareAndSwap("99", devices.ZeroWitnessHash, next); !errors.Is(err, devices.ErrFenceCASConflict) {
		t.Fatalf("expected CAS conflict on bad seq, got %v", err)
	}
	// Correct CAS succeeds
	if err := fence.CompareAndSwap("0", devices.ZeroWitnessHash, next); err != nil {
		t.Fatalf("CAS 0->1 failed: %v", err)
	}
	// Replay stale CAS -> conflict
	if err := fence.CompareAndSwap("0", devices.ZeroWitnessHash, next); !errors.Is(err, devices.ErrFenceCASConflict) {
		t.Fatalf("expected CAS conflict on replay, got %v", err)
	}
}

func TestStartupDivergenceMatrix(t *testing.T) {
	vid := devices.SHA256Hex([]byte("v"))
	w1 := devices.SHA256Hex([]byte("w1"))
	w2 := devices.SHA256Hex([]byte("w2"))
	s1 := devices.SHA256Hex([]byte("s1"))
	l1 := devices.SHA256Hex([]byte("l1"))
	d1 := devices.SHA256Hex([]byte("d1"))

	fenceAt1 := &devices.FenceRecord{
		VaultID:              &vid,
		FenceSeq:             "1",
		WitnessHash:          w1,
		VaultStateSHA256:     s1,
		LockedDefensesSHA256: l1,
		DevicesStoreSHA256:   d1,
	}

	// Case 1: Fence missing with local state -> fenced
	res := devices.EvaluateStartupDivergence(devices.StartupDivergenceInput{
		FenceAvailable: false, HasState: true, HasDevices: true,
	})
	if res.Action != devices.StartupFenced {
		t.Fatalf("case 1 want fenced, got %+v", res)
	}

	// Case 2: Fence ahead of local -> fenced
	fenceAt2 := *fenceAt1
	fenceAt2.FenceSeq = "2"
	fenceAt2.WitnessHash = w2
	res = devices.EvaluateStartupDivergence(devices.StartupDivergenceInput{
		FenceAvailable: true, Fence: &fenceAt2, HasState: true, HasDevices: true,
		LocalFenceSeq: 1, LocalVaultStateHash: s1, LocalLockedDefHash: l1, LocalDevicesHash: d1, LocalWitnessHash: w1,
	})
	if res.Action != devices.StartupFenced {
		t.Fatalf("case 2 want fenced, got %+v", res)
	}

	// Case 3a: Fence behind by 1 with verified matching intent -> complete_cas
	res = devices.EvaluateStartupDivergence(devices.StartupDivergenceInput{
		FenceAvailable: true, Fence: fenceAt1, HasState: true, HasDevices: true, HasMutationIntent: true,
		Intent: &devices.IntentFile{
			PrevWitnessHash:              w1,
			ExpectedVaultStateSHA256:     s1,
			ExpectedLockedDefensesSHA256: l1,
			ExpectedDevicesStoreSHA256:   d1,
			TargetWitnessHash:            w2,
		},
		LocalFenceSeq: 2, LocalVaultStateHash: s1, LocalLockedDefHash: l1, LocalDevicesHash: d1, LocalWitnessHash: w2,
	})
	if res.Action != devices.StartupCompleteCAS {
		t.Fatalf("case 3a want complete_cas, got %+v", res)
	}

	// Case 3b: Fence behind without intent -> fenced
	res = devices.EvaluateStartupDivergence(devices.StartupDivergenceInput{
		FenceAvailable: true, Fence: fenceAt1, HasState: true, HasDevices: true,
		LocalFenceSeq: 2, LocalVaultStateHash: s1, LocalLockedDefHash: l1, LocalDevicesHash: d1, LocalWitnessHash: w2,
	})
	if res.Action != devices.StartupFenced {
		t.Fatalf("case 3b want fenced, got %+v", res)
	}

	// Case 4: Equal counter divergent (e.g., overlay-only locked_defenses rollback) -> fenced
	res = devices.EvaluateStartupDivergence(devices.StartupDivergenceInput{
		FenceAvailable: true, Fence: fenceAt1, HasState: true, HasDevices: true,
		LocalFenceSeq: 1, LocalVaultStateHash: s1, LocalLockedDefHash: devices.SHA256Hex([]byte("stale-ld")), LocalDevicesHash: d1, LocalWitnessHash: w1,
	})
	if res.Action != devices.StartupFenced {
		t.Fatalf("case 4 want fenced, got %+v", res)
	}

	// Case 5: Setup crash after audit, before stores -> setup_interrupted
	fenceEmpty := &devices.FenceRecord{VaultID: nil, FenceSeq: "0", WitnessHash: devices.ZeroWitnessHash}
	res = devices.EvaluateStartupDivergence(devices.StartupDivergenceInput{
		FenceAvailable: true, Fence: fenceEmpty, HasSetupIntent: true, AuditHasSetupEntry: true,
	})
	if res.Action != devices.StartupSetupInterrupted {
		t.Fatalf("case 5 want setup_interrupted, got %+v", res)
	}
}

func TestFencedJournalCrashSuffixOldEpochAnd3PhaseRollover(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	extDir := filepath.Join(tmp, "ext")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(extDir, 0o700); err != nil {
		t.Fatal(err)
	}

	vid := devices.SHA256Hex([]byte("vault-journal-test"))
	fence, err := devices.OpenFileFence(dataDir, filepath.Join(extDir, "fence.json"))
	if err != nil {
		t.Fatal(err)
	}
	rec := devices.FenceRecord{
		VaultID:               &vid,
		FenceSeq:              "10",
		EnforcementMode:       devices.ModeEnforced, // persisted enforced while runtime fenced!
		EnforcementGeneration: "1",
		GlobalSignoutEpoch:    "1",
		JournalEpoch:          "1",
		WitnessHash:           devices.SHA256Hex([]byte("w10")),
		UpdatedAt:             "2026-12-14T00:00:00Z",
		V:                     1,
		MinProtocolVersion:    devices.MinProtocolVersion,
	}
	if err := fence.CompareAndSwap("0", devices.ZeroWitnessHash, rec); err != nil {
		t.Fatal(err)
	}

	j, err := devices.NewFencedJournal(dataDir, extDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.EnsureInitialized(vid, "10", "1"); err != nil {
		t.Fatal(err)
	}

	// 1. Valid runtime-fenced append with persisted Fence.enforcement_mode == "enforced" succeeds!
	head1, err := j.AppendFencedDefense(devices.AppendFencedDefenseRequest{
		VaultID:       vid,
		WriterEpoch:   "1",
		RuntimeFenced: true,
		Fence:         fence,
		Record: devices.FencedDefenseRecord{
			Kind:             "device.enroll.stop",
			AttemptID:        devices.RandomB16(),
			At:               "2026-12-14T00:01:00Z",
			ObservedFenceSeq: "10",
		},
	})
	if err != nil {
		t.Fatalf("runtime-fenced append failed: %v", err)
	}
	if head1.RecordCount != "1" || head1.Epoch != "1" {
		t.Fatalf("unexpected head1: %+v", head1)
	}

	// 2. Crash after append fsync and BEFORE fenced-defenses.head CAS -> leaves unacknowledged suffix!
	errSimulated := errors.New("simulated crash before head CAS")
	_, err = j.AppendFencedDefense(devices.AppendFencedDefenseRequest{
		VaultID:       vid,
		WriterEpoch:   "1",
		RuntimeFenced: true,
		Fence:         fence,
		Record: devices.FencedDefenseRecord{
			Kind:             "vault.lock",
			At:               "2026-12-14T00:02:00Z",
			ObservedFenceSeq: "10",
		},
		BeforeHeadCAS: func() error { return errSimulated },
	})
	if !errors.Is(err, errSimulated) {
		t.Fatalf("expected simulated crash, got %v", err)
	}

	// Next prefix check truncates unacked suffix and reports its SHA-256!
	prefixRes, err := j.VerifyAndRecoverPrefix(vid)
	if err != nil {
		t.Fatalf("VerifyAndRecoverPrefix failed: %v", err)
	}
	if prefixRes.TruncatedSuffixSHA256 == "" || prefixRes.TruncatedSuffixBytes == 0 {
		t.Fatal("expected unacknowledged crash suffix to be truncated and hashed")
	}
	if len(prefixRes.Records) != 1 || prefixRes.Head.ChainSHA256 != head1.ChainSHA256 {
		t.Fatalf("expected exact 1 acknowledged record after truncation, got %d", len(prefixRes.Records))
	}

	// 3. Advance Fence.journal_epoch 1 -> 2 (Step B CAS); old writer with writer_epoch=1 MUST fail BEFORE rollover!
	recNext := rec
	recNext.FenceSeq = "11"
	recNext.JournalEpoch = "2"
	recNext.EnforcementGeneration = "2"
	recNext.WitnessHash = devices.SHA256Hex([]byte("w11"))
	if err := fence.CompareAndSwap("10", rec.WitnessHash, recNext); err != nil {
		t.Fatal(err)
	}
	_, err = j.AppendFencedDefense(devices.AppendFencedDefenseRequest{
		VaultID:       vid,
		WriterEpoch:   "1",
		RuntimeFenced: true,
		Fence:         fence,
		Record:        devices.FencedDefenseRecord{Kind: "vault.lock", At: "2026-12-14T00:03:00Z", ObservedFenceSeq: "10"},
	})
	if !errors.Is(err, devices.ErrFencedEpochSuperseded) {
		t.Fatalf("expected ErrFencedEpochSuperseded before rollover, got %v", err)
	}

	// 4. 3-phase rollover crash recovery: stop after Phase 1, after Phase 2, after Phase 3, then finish cleanly!
	consumed := devices.ConsumedFencedDefenseHead{
		Epoch:           head1.Epoch,
		RecordCount:     head1.RecordCount,
		ActiveFileBytes: head1.ActiveFileBytes,
		ChainSHA256:     head1.ChainSHA256,
	}
	crash1 := errors.New("crash after phase 1")
	crash2 := errors.New("crash after phase 2")
	crash3 := errors.New("crash after phase 3")

	for i, hooks := range []*devices.RolloverHooks{
		{AfterPhase1: crash1},
		{AfterPhase2: crash2},
		{AfterPhase3: crash3},
		nil,
	} {
		err = j.WithLock(func() error {
			return j.RolloverPostCASLocked(vid, consumed, "11", "2", nil, hooks)
		})
		if i < 3 && err == nil {
			t.Fatalf("step %d expected simulated crash", i)
		}
		if i == 3 && err != nil {
			t.Fatalf("final rollover recovery failed: %v", err)
		}
	}

	// Verify archive exists, old e1 removed, new e2 active at record_count=0
	if _, err := os.Stat(filepath.Join(extDir, devices.FencedDefenseArchiveFile("11"))); err != nil {
		t.Fatalf("archive missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(extDir, devices.FencedDefenseEpochFile("1"))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old epoch file e1 should be removed, err=%v", err)
	}
	postRes, err := j.VerifyAndRecoverPrefix(vid)
	if err != nil {
		t.Fatalf("post-rollover verify failed: %v", err)
	}
	if postRes.Head.Epoch != "2" || postRes.Head.RecordCount != "0" || postRes.Head.ActiveFileBytes != "0" {
		t.Fatalf("unexpected post-rollover head: %+v", postRes.Head)
	}

	// Old writer pinned to writer_epoch=1 STILL fails even after head switches to epoch 2!
	_, err = j.AppendFencedDefense(devices.AppendFencedDefenseRequest{
		VaultID:       vid,
		WriterEpoch:   "1",
		RuntimeFenced: true,
		Fence:         fence,
		Record:        devices.FencedDefenseRecord{Kind: "vault.lock", At: "2026-12-14T00:04:00Z", ObservedFenceSeq: "10"},
	})
	if !errors.Is(err, devices.ErrFencedEpochSuperseded) {
		t.Fatalf("expected ErrFencedEpochSuperseded after rollover, got %v", err)
	}
}

func TestStepAVerifierTransitionAndLastUnlockerEquality(t *testing.T) {
	// Legacy pre-BE passkey (backup_eligible: nil) + approves-only passkey + recovery passkey + stale restored-only passkey
	pkLegacy := devices.PasskeyVerifierInput{
		Alg:               -7,
		BackupEligible:    nil,
		CredentialID:      "cGstbGVnYWN5LTAwMDE",
		Kind:              "unlocks",
		Origin:            "https://vault.test",
		PublicKeySPKIB64u: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAElegacy",
		RPID:              "vault.test",
	}
	pkApprOnly := devices.PasskeyVerifierInput{
		Alg:               -7,
		BackupEligible:    devices.BoolPtr(true),
		CredentialID:      "cGstYXBwcm92ZXMtMDAwMQ",
		Kind:              "approves only",
		Origin:            "https://vault.test",
		PublicKeySPKIB64u: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEapproves",
		RPID:              "vault.test",
	}
	pkRec := devices.PasskeyVerifierInput{
		Alg:               -7,
		BackupEligible:    devices.BoolPtr(false),
		CredentialID:      "cGstcmVjb3ZlcnktMDAwMg",
		Kind:              "unlocks",
		Origin:            "https://vault.test",
		PublicKeySPKIB64u: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErecovery",
		RPID:              "vault.test",
	}
	pkStaleRestored := devices.PasskeyVerifierInput{
		Alg:               -7,
		BackupEligible:    devices.BoolPtr(true),
		CredentialID:      "cGstc3RhbGUtcmVzdG8x",
		Kind:              "unlocks",
		Origin:            "https://vault.test",
		PublicKeySPKIB64u: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEstale",
		RPID:              "vault.test",
	}

	vers, err := devices.BuildActivePasskeyVerifiers([]devices.PasskeyVerifierInput{pkLegacy, pkApprOnly, pkRec})
	if err != nil {
		t.Fatal(err)
	}
	preFence := &devices.FenceRecord{
		ActivePasskeyIDs:         []string{pkApprOnly.CredentialID, pkLegacy.CredentialID, pkRec.CredentialID},
		ActivePasskeyVerifiers:   vers,
		ActiveRecoveryPasskeyIDs: []string{pkRec.CredentialID},
	}

	// 1. Valid Step A with legacy backup_eligible:null survivor + operator revoking recovery passkey + stale restored passkey mandatorily excluded
	tr, err := devices.PlanStepAVerifierTransition(
		preFence,
		[]devices.LocalPasskeyRecord{
			{Verifier: pkLegacy, Unlocks: true},
			{Verifier: pkApprOnly, Unlocks: false},
			{Verifier: pkRec, Unlocks: true, HasRecovery: true},
			{Verifier: pkStaleRestored, Unlocks: true},
		},
		[]string{pkRec.CredentialID},
		nil,
	)
	if err != nil {
		t.Fatalf("valid Step A with legacy nil BE failed: %v", err)
	}
	if len(tr.ActivePasskeyIDs) != 2 || len(tr.ActivePasskeyVerifiers) != 2 || len(tr.ActiveRecoveryPasskeyIDs) != 0 {
		t.Fatalf("unexpected Step A surviving sets: %+v", tr)
	}
	// Surviving verifier digests must match pre-reset Fence byte-for-byte
	dLegacy, _ := devices.PasskeyVerifierDigest(pkLegacy)
	if tr.ActivePasskeyVerifiers[1].CredentialID != pkLegacy.CredentialID || tr.ActivePasskeyVerifiers[1].VerifierSHA256 != dLegacy {
		t.Fatalf("legacy surviving verifier not preserved byte-identical: %+v", tr.ActivePasskeyVerifiers)
	}

	// 2. Security v12 control: tampered local kind ("approves only" forged to "unlocks" locally, while legacy unlocker is revoked) MUST fail ErrLastUnlocksPasskey because its canonical digest does not match filtered Fence!
	forgedApprAsUnlocker := pkApprOnly
	forgedApprAsUnlocker.Kind = "unlocks"
	_, err = devices.PlanStepAVerifierTransition(
		preFence,
		[]devices.LocalPasskeyRecord{
			{Verifier: pkLegacy, Unlocks: true},
			{Verifier: forgedApprAsUnlocker, Unlocks: true},
			{Verifier: pkRec, Unlocks: true, HasRecovery: true},
		},
		[]string{pkLegacy.CredentialID, pkRec.CredentialID},
		nil,
	)
	if !errors.Is(err, devices.ErrLastUnlocksPasskey) {
		t.Fatalf("forged local kind must NOT satisfy last_unlocks_passkey; got %v", err)
	}

	// 3. Tampered local public key on sole surviving unlocker MUST also fail ErrLastUnlocksPasskey!
	tamperedLegacy := pkLegacy
	tamperedLegacy.PublicKeySPKIB64u = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtampered"
	_, err = devices.PlanStepAVerifierTransition(
		preFence,
		[]devices.LocalPasskeyRecord{
			{Verifier: tamperedLegacy, Unlocks: true},
			{Verifier: pkApprOnly, Unlocks: false},
			{Verifier: pkRec, Unlocks: true, HasRecovery: true},
		},
		[]string{pkRec.CredentialID},
		nil,
	)
	if !errors.Is(err, devices.ErrLastUnlocksPasskey) {
		t.Fatalf("tampered sole surviving unlocker must fail ErrLastUnlocksPasskey; got %v", err)
	}

	// 4. Inconsistent pre-reset Fence verifier set (missing entry) MUST fail closed ErrFenceVerifierSetInconsistent
	badFence := *preFence
	badFence.ActivePasskeyVerifiers = vers[:2]
	if _, err := devices.PlanStepAVerifierTransition(&badFence, nil, nil, nil); !errors.Is(err, devices.ErrFenceVerifierSetInconsistent) {
		t.Fatalf("expected ErrFenceVerifierSetInconsistent, got %v", err)
	}
}
