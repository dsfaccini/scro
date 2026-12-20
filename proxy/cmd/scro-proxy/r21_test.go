package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

func setupTestFenceState(t *testing.T, backupEligible *bool) (dataDir, fencePath, vaultID, credID1, credID2 string, ff *devices.FileFence, metaKey []byte) {
	t.Helper()
	base := t.TempDir()
	dataDir = filepath.Join(base, "data")
	fenceDir := filepath.Join(base, "fence")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(fenceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fencePath = filepath.Join(fenceDir, "fence.json")
	var err error
	ff, err = devices.OpenFileFence(dataDir, fencePath)
	if err != nil {
		t.Fatal(err)
	}
	metaKey, err = devices.LoadOrCreateDeviceMetaKey(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	vk := make([]byte, vault.KeySize)
	_, _ = rand.Read(vk)
	vc, err := vault.SealVaultCheck(vk)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(vc)
	vaultID = hex.EncodeToString(sum[:])

	cred1 := make([]byte, 16)
	cred2 := make([]byte, 16)
	pub1 := make([]byte, 65)
	pub2 := make([]byte, 65)
	_, _ = rand.Read(cred1)
	_, _ = rand.Read(cred2)
	_, _ = rand.Read(pub1)
	_, _ = rand.Read(pub2)
	credID1 = devices.EncodeB64u(cred1)
	credID2 = devices.EncodeB64u(cred2)

	macKey, err := vault.NewMACKey(vk)
	if err != nil {
		t.Fatal(err)
	}
	defer macKey.Clear()
	recAt := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	nonSyncing := false
	if err := st.Update(func(s *store.State) error {
		s.VaultCheck = vc
		s.Passkeys = []store.Passkey{
			{
				CredentialID:    cred1,
				Name:            "Primary",
				PublicKey:       pub1,
				Alg:             -7,
				PRFSalt:         make([]byte, 32),
				WrappedVaultKey: make([]byte, 60),
				BackupEligible:  backupEligible,
			},
			{
				CredentialID:    cred2,
				Name:            "Secondary",
				PublicKey:       pub2,
				Alg:             -7,
				PRFSalt:         make([]byte, 32),
				WrappedVaultKey: make([]byte, 60),
				BackupEligible:  &nonSyncing,
				Recovery:        &recAt,
			},
		}
		for i := range s.Passkeys {
			msg, merr := s.Passkeys[i].MACMessage()
			if merr != nil {
				return merr
			}
			mac, merr := macKey.RecordMAC(msg)
			if merr != nil {
				return merr
			}
			s.Passkeys[i].MAC = mac
		}
		return s.Seal(macKey)
	}); err != nil {
		t.Fatal(err)
	}

	snap := st.Snapshot()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	commit4 := devices.AuthorizedCommit{
		Acked:                 false,
		CommitClass:           devices.CommitClassLivePublication,
		CommitID:              "c4",
		CommitSeq:             "4",
		CommittedFenceSeq:     "2",
		DecidedAt:             devices.FormatUtcSeconds(now),
		EnforcementGeneration: "1",
		ExpiresAt:             devices.FormatUtcSeconds(now.Add(24 * time.Hour)),
		OpKind:                "signin.finish",
		PayloadSHA256:         devices.StrPtr(devices.SHA256Hex([]byte("p4"))),
		Status:                devices.CommitStatusAuthorized,
	}
	ackedApplied := devices.AckOutcomeApplied
	commit5 := devices.AuthorizedCommit{
		Acked:                 true,
		AckedOutcome:          &ackedApplied,
		CommitClass:           devices.CommitClassLivePublication,
		CommitID:              "c5",
		CommitSeq:             "5",
		CommittedFenceSeq:     "3",
		DecidedAt:             devices.FormatUtcSeconds(now),
		EnforcementGeneration: "1",
		ExpiresAt:             devices.FormatUtcSeconds(now.Add(24 * time.Hour)),
		OpKind:                "signin.finish",
		PayloadSHA256:         devices.StrPtr(devices.SHA256Hex([]byte("p5"))),
		Status:                devices.CommitStatusAuthorized,
	}
	proj := devices.DevicesProjection{
		V:                     1,
		VaultID:               vaultID,
		EnforcementMode:       devices.ModeEnforced,
		EnforcementGeneration: "1",
		GlobalSignoutEpoch:    "1",
		FenceSeq:              "3",
		CommitWatermarks: devices.CommitWatermarks{
			NextCommitSeq:            "6",
			ContiguousAckedCommitSeq: "3",
			GCFloorCommitSeq:         "3",
			GCFloorDigestChain:       devices.CommitChainGenesis(vaultID),
			MaxRevSeq:                "0",
		},
		AuthorizedCommits: []devices.AuthorizedCommit{commit4, commit5},
	}
	proj.Normalize()

	_, stH, err := devices.VaultStateProjectionSHA256(snap.VaultStateProjection())
	if err != nil {
		t.Fatal(err)
	}
	_, ldH, err := devices.LockedDefensesProjectionSHA256(snap.LockedDefensesProjection())
	if err != nil {
		t.Fatal(err)
	}
	_, devH, err := devices.DevicesStoreProjectionSHA256(&proj)
	if err != nil {
		t.Fatal(err)
	}
	_, wH, err := devices.ComputeWitness(vaultID, "1", "3", devices.ZeroWitnessHash, stH, ldH, devH)
	if err != nil {
		t.Fatal(err)
	}
	_, retH, err := devices.RetainedCommitsProjectionSHA256(&proj)
	if err != nil {
		t.Fatal(err)
	}
	df := &devices.DevicesFile{
		Projection:      proj,
		PrevWitnessHash: devices.ZeroWitnessHash,
		WitnessHash:     wH,
	}
	if err := devices.WriteDevicesFile(dataDir, metaKey, df); err != nil {
		t.Fatal(err)
	}

	v1, err := devices.PasskeyVerifierDigest(devices.PasskeyVerifierInput{
		Alg: -7, BackupEligible: backupEligible, CredentialID: credID1,
		Kind: "unlocks", Origin: "https://vault.example", PublicKeySPKIB64u: devices.EncodeB64u(pub1), RPID: "vault.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	v2, err := devices.PasskeyVerifierDigest(devices.PasskeyVerifierInput{
		Alg: -7, BackupEligible: &nonSyncing, CredentialID: credID2,
		Kind: "unlocks", Origin: "https://vault.example", PublicKeySPKIB64u: devices.EncodeB64u(pub2), RPID: "vault.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	verifiers := []devices.PasskeyVerifierEntry{
		{CredentialID: credID1, VerifierSHA256: v1},
		{CredentialID: credID2, VerifierSHA256: v2},
	}
	ids := []string{credID1, credID2}
	if credID1 > credID2 {
		verifiers[0], verifiers[1] = verifiers[1], verifiers[0]
		ids[0], ids[1] = ids[1], ids[0]
	}
	fenceRec := devices.FenceRecord{
		V:                        1,
		MinProtocolVersion:       devices.MinProtocolVersion,
		VaultID:                  devices.StrPtr(vaultID),
		EnforcementMode:          devices.ModeEnforced,
		EnforcementGeneration:    "1",
		GlobalSignoutEpoch:       "1",
		FenceSeq:                 "3",
		JournalEpoch:             "1",
		PrevWitnessHash:          devices.ZeroWitnessHash,
		VaultStateSHA256:         stH,
		LockedDefensesSHA256:     ldH,
		DevicesStoreSHA256:       devH,
		WitnessHash:              wH,
		ActivePasskeyIDs:         ids,
		ActivePasskeyVerifiers:   verifiers,
		ActiveRecoveryPasskeyIDs: []string{credID2},
		ActivePendingAttempts: []devices.FencePendingAttempt{
			{AttemptID: "att-1", InitiatorPasskeyID: credID1, StartedAt: devices.FormatUtcSeconds(now), TargetDeviceID: "dev-target"},
		},
		CommitLedgerHead: devices.CommitLedgerHead{
			NextCommitSeq:            "6",
			ContiguousAckedCommitSeq: "3",
			GCFloorCommitSeq:         "3",
			GCFloorDigestChain:       devices.CommitChainGenesis(vaultID),
			RetainedCommitsSHA256:    retH,
		},
		UpdatedAt:        devices.FormatUtcSeconds(now),
		WriterInstanceID: "test-writer",
	}
	if err := ff.CompareAndSwap("0", devices.ZeroWitnessHash, fenceRec); err != nil {
		t.Fatal(err)
	}
	journal, err := devices.NewFencedJournal(dataDir, fenceDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.EnsureInitialized(vaultID, "3", "1"); err != nil {
		t.Fatal(err)
	}
	return dataDir, fencePath, vaultID, credID1, credID2, ff, metaKey
}

func TestCheckFenceAndRecoverSetup(t *testing.T) {
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	fenceDir := filepath.Join(base, "fence")
	_ = os.MkdirAll(dataDir, 0o700)
	_ = os.MkdirAll(fenceDir, 0o700)
	fencePath := filepath.Join(fenceDir, "fence.json")

	// Uninitialized check-fence exits 0
	if code := runCheckFence([]string{"--data-dir", dataDir, "--fence", fencePath}); code != 0 {
		t.Fatalf("uninitialized check-fence exited %d, want 0", code)
	}

	// Simulate setup crash after audit entry + orphan devices.json + setup-intent.json (no state.json, no fence)
	al, err := audit.Open(filepath.Join(dataDir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	ev, err := audit.SystemEvent(time.Now().UTC(), "vault.setup", map[string]any{"test": true})
	if err != nil {
		t.Fatal(err)
	}
	if err := al.Append(ev); err != nil {
		t.Fatal(err)
	}
	_ = al.Close()
	_ = os.WriteFile(filepath.Join(dataDir, devices.DevicesStoreFile), []byte(`{"orphan":true}`), 0o600)
	_ = devices.WriteIntentFile(dataDir, devices.SetupIntentFile, &devices.IntentFile{OpKind: "vault.setup", AdmittedAt: "2026-12-14T12:00:00Z"})

	if code := runRecoverSetup([]string{"--data-dir", dataDir, "--fence", fencePath}); code != 0 {
		t.Fatalf("recover-setup exited %d, want 0", code)
	}
	if _, err := os.Stat(filepath.Join(dataDir, devices.DevicesStoreFile)); !os.IsNotExist(err) {
		t.Fatal("recover-setup should remove orphan devices.json")
	}
	// Audit log must preserve original entry and append vault.setup.aborted
	al2, err := audit.Open(filepath.Join(dataDir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer al2.Close()
	tail, err := al2.Tail(10)
	if err != nil || len(tail) != 2 {
		t.Fatalf("expected 2 audit records (setup + setup.aborted), got %d err=%v", len(tail), err)
	}
	var last struct {
		Kind string `json:"kind"`
	}
	_ = json.Unmarshal(tail[1], &last)
	if last.Kind != audit.KindVaultSetupAborted {
		t.Fatalf("expected last audit record %s, got %s", audit.KindVaultSetupAborted, last.Kind)
	}
}

func TestFenceResetSameWatermarksRollbackAndSecurityV12Controls(t *testing.T) {
	// 1. Legacy backup_eligible: nil passkey succeeds cleanly in Step A!
	dataDir, fencePath, _, cred1, cred2, ff, metaKey := setupTestFenceState(t, nil)

	// First test same-watermarks rollback: revert commit #5 back to unacked while keeping ALL FOUR watermarks identical!
	df, err := devices.ReadDevicesFile(dataDir, metaKey)
	if err != nil {
		t.Fatal(err)
	}
	origBytes, err := os.ReadFile(filepath.Join(dataDir, devices.DevicesStoreFile))
	if err != nil {
		t.Fatal(err)
	}
	rolled := *df
	rolled.Projection.AuthorizedCommits = append([]devices.AuthorizedCommit(nil), df.Projection.AuthorizedCommits...)
	rolled.Projection.AuthorizedCommits[1].Acked = false
	rolled.Projection.AuthorizedCommits[1].AckedOutcome = nil
	if err := devices.WriteDevicesFile(dataDir, metaKey, &rolled); err != nil {
		t.Fatal(err)
	}
	if code := runFenceReset([]string{
		"--data-dir", dataDir, "--fence", fencePath,
		"--vault-origin", "https://vault.example", "--vault-rp-id", "vault.example",
		"--confirm-fence-diff",
	}); code == 0 {
		t.Fatal("same-watermarks Proxy rollback MUST fail proxy_commit_history_incomplete")
	}
	// Restore exact devices.json
	if err := os.WriteFile(filepath.Join(dataDir, devices.DevicesStoreFile), origBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Security v12 control: mismatched local passkey kind on sole surviving unlocking passkey MUST fail last_unlocks_passkey!
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(s *store.State) error {
		// Change Primary's local kind by flipping it to recovery-only (Wait: PRFSalt=nil changes Kind() to "recovery", AND keep Unlocks=true via alg mismatch!)
		s.Passkeys[0].Alg = -257
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if code := runFenceReset([]string{
		"--data-dir", dataDir, "--fence", fencePath,
		"--vault-origin", "https://vault.example", "--vault-rp-id", "vault.example",
		"--revoke-passkey", cred2,
		"--confirm-fence-diff",
	}); code == 0 {
		t.Fatal("tampered verifier on sole surviving unlocking passkey MUST fail last_unlocks_passkey")
	}
	// Restore Primary's Alg so canonical verifier digest matches filtered Fence entry!
	if err := st.Update(func(s *store.State) error {
		s.Passkeys[0].Alg = -7
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 3. Valid Step A with --revoke-passkey cred2 succeeds with legacy backup_eligible: nil,
	// preserves byte-identical surviving digest, journal epoch, pending attempts, and retires unacked seq 4 without fabricating acked=true!
	preFence, err := ff.Read()
	if err != nil {
		t.Fatal(err)
	}
	if code := runFenceReset([]string{
		"--data-dir", dataDir, "--fence", fencePath,
		"--vault-origin", "https://vault.example", "--vault-rp-id", "vault.example",
		"--revoke-passkey", cred2,
		"--confirm-fence-diff",
	}); code != 0 {
		t.Fatalf("valid Step A fence-reset failed with code %d", code)
	}

	postFence, err := ff.Read()
	if err != nil {
		t.Fatal(err)
	}
	if postFence.EnforcementMode != devices.ModeResetPending || postFence.EnforcementGeneration != "2" || postFence.JournalEpoch != "1" {
		t.Fatalf("unexpected post-Step-A fence: mode=%s gen=%s epoch=%s", postFence.EnforcementMode, postFence.EnforcementGeneration, postFence.JournalEpoch)
	}
	if len(postFence.ActivePasskeyIDs) != 1 || postFence.ActivePasskeyIDs[0] != cred1 || len(postFence.ActivePasskeyVerifiers) != 1 {
		t.Fatalf("expected only surviving cred1, got %+v", postFence.ActivePasskeyIDs)
	}
	if len(postFence.ActivePendingAttempts) != 1 || postFence.ActivePendingAttempts[0].AttemptID != "att-1" {
		t.Fatalf("expected active pending attempts preserved through reset_pending, got %+v", postFence.ActivePendingAttempts)
	}
	// Verify byte-identical surviving verifier digest from preFence
	var preDigest string
	for _, v := range preFence.ActivePasskeyVerifiers {
		if v.CredentialID == cred1 {
			preDigest = v.VerifierSHA256
		}
	}
	if postFence.ActivePasskeyVerifiers[0].VerifierSHA256 != preDigest {
		t.Fatalf("surviving verifier digest changed: got %s want %s", postFence.ActivePasskeyVerifiers[0].VerifierSHA256, preDigest)
	}
	// Verify seq 4 is authority_retired=true with acked=false (NOT fabricated acked=true/publication_refused)
	dfPost, err := devices.ReadDevicesFile(dataDir, metaKey)
	if err != nil {
		t.Fatal(err)
	}
	var seq4Found bool
	for _, c := range dfPost.Projection.AuthorizedCommits {
		if c.CommitSeq == "4" {
			seq4Found = true
			if !c.AuthorityRetired || c.Acked || c.AckedOutcome != nil {
				t.Fatalf("seq 4 must be retired without fabricating ack: %+v", c)
			}
		}
	}
	if !seq4Found {
		t.Fatal("seq 4 missing after Step A")
	}
}

func TestFenceResetDefaultRPIDSignoutEpochFloorAndStepACrashRecovery(t *testing.T) {
	dataDir, fencePath, _, _, cred2, ff, _ := setupTestFenceState(t, nil)

	// 1. Advance preFence.GlobalSignoutEpoch ahead of restored devices.json ("5" vs "1"),
	// and omit --vault-rp-id so runFenceReset derives vaultRPID from --vault-origin!
	preFence, err := ff.Read()
	if err != nil {
		t.Fatal(err)
	}
	preFence.GlobalSignoutEpoch = "5"
	if err := ff.CompareAndSwap(preFence.FenceSeq, preFence.WitnessHash, *preFence); err != nil {
		t.Fatal(err)
	}
	if code := runFenceReset([]string{
		"--data-dir", dataDir, "--fence", fencePath,
		"--vault-origin", "https://vault.example",
		"--revoke-passkey", cred2,
		"--confirm-fence-diff",
	}); code != 0 {
		t.Fatalf("runFenceReset without --vault-rp-id failed with code %d", code)
	}
	postFence, err := ff.Read()
	if err != nil {
		t.Fatal(err)
	}
	if postFence.GlobalSignoutEpoch != "6" {
		t.Fatalf("expected global_signout_epoch = max(5,1)+1 = 6, got %s", postFence.GlobalSignoutEpoch)
	}

	// 2. Step A crash between WriteDevicesFile and external Fence CAS:
	// Restore pre-CAS external Fence (enforced seq 3 with cred1+cred2 and att-1),
	// keep Step A's written devices.json (seq 4, reset_pending, PendingAttempts: []),
	// and restore Step A's mutation-intent.json with PlannedActivePasskey* & PlannedActivePendingAttempts!
	// Then boot a real admin.Handler (reconcileStartup -> StartupCompleteCAS) and assert
	// external Fence gets ONLY surviving cred1 (exact byte-identical verifier) and preserved att-1!
	dataDir2, fencePath2, _, c1, c2, ff2, metaKey2 := setupTestFenceState(t, nil)
	preFence2, err := ff2.Read()
	if err != nil {
		t.Fatal(err)
	}
	preFenceRaw, err := os.ReadFile(fencePath2)
	if err != nil {
		t.Fatal(err)
	}
	if code := runFenceReset([]string{
		"--data-dir", dataDir2, "--fence", fencePath2,
		"--vault-origin", "https://vault.example",
		"--revoke-passkey", c2,
		"--confirm-fence-diff",
	}); code != 0 {
		t.Fatalf("Step A setup for crash test failed: %d", code)
	}
	postDF, err := devices.ReadDevicesFile(dataDir2, metaKey2)
	if err != nil {
		t.Fatal(err)
	}
	postFence2, err := ff2.Read()
	if err != nil {
		t.Fatal(err)
	}
	// Simulate crash right after WriteDevicesFile BEFORE Fence CAS:
	// revert fence.json back to preFence2 and recreate the exact Step A mutation-intent.json!
	if err := os.WriteFile(fencePath2, preFenceRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	stepAIntent := &devices.IntentFile{
		CreatedAt:                       postFence2.UpdatedAt,
		ExpectedDevicesStoreSHA256:      postFence2.DevicesStoreSHA256,
		ExpectedLockedDefensesSHA256:    postFence2.LockedDefensesSHA256,
		ExpectedVaultStateSHA256:        postFence2.VaultStateSHA256,
		OpKind:                          "fence.reset.step_a",
		PlannedActivePasskeyIDs:         postFence2.ActivePasskeyIDs,
		PlannedActivePasskeyVerifiers:   postFence2.ActivePasskeyVerifiers,
		PlannedActivePendingAttempts:    postFence2.ActivePendingAttempts,
		PlannedActiveRecoveryPasskeyIDs: postFence2.ActiveRecoveryPasskeyIDs,
		PrevWitnessHash:                 preFence2.WitnessHash,
		TargetFenceSeq:                  postDF.Projection.FenceSeq,
		TargetWitnessHash:               postDF.WitnessHash,
		VaultID:                         postDF.Projection.VaultID,
	}
	if err := devices.WriteIntentFile(dataDir2, devices.MutationIntent, stepAIntent); err != nil {
		t.Fatal(err)
	}

	// Boot real Proxy admin.Handler: reconcileStartup MUST complete CAS using Step A's planned sets,
	// NOT re-injecting revoked c2 from state.json or wiping att-1 from purged PendingAttempts!
	st2, err := store.Open(dataDir2)
	if err != nil {
		t.Fatal(err)
	}
	al2, err := audit.Open(filepath.Join(dataDir2, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer al2.Close()
	ca2, err := ca.LoadOrCreate(dataDir2, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	rcKey2, err := admin.LoadOrCreateReadCookieKey(dataDir2)
	if err != nil {
		t.Fatal(err)
	}
	admKey2 := make([]byte, 32)
	_, _ = rand.Read(admKey2)
	v2 := vault.New(st2.Snapshot().VaultCheck, vault.SystemClock(), nil)
	h2, err := admin.New(admin.Options{
		Store:         st2,
		Vault:         v2,
		Audit:         al2,
		RelyingParty:  webauthn.RelyingParty{ID: "vault.example", Origin: "https://vault.example"},
		UIOrigin:      "https://gate.example",
		CA:            ca2,
		ReadCookieKey: rcKey2,
		Logger:        slog.New(slog.NewJSONHandler(os.Stderr, nil)),
		DataDir:       dataDir2,
		Fence:         ff2,
		DeviceMetaKey: metaKey2,
		SeamSecret:    "step-a-crash-recovery-seam-secret!!",
		AdmissionKey:  admKey2,
		VaultOrigin:   "https://vault.example",
		VaultRPID:     "vault.example",
	})
	if err != nil {
		t.Fatalf("admin.New after Step A crash failed: %v", err)
	}
	recH := httptest.NewRecorder()
	h2.ServeHTTP(recH, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	if recH.Code != http.StatusOK {
		t.Fatalf("health after Step A crash recovery failed: %d %s", recH.Code, recH.Body.String())
	}
	var hBody struct {
		Mode                  string `json:"mode"`
		EnforcementGeneration string `json:"enforcement_generation"`
	}
	_ = json.Unmarshal(recH.Body.Bytes(), &hBody)
	if hBody.Mode != devices.ModeResetPending || hBody.EnforcementGeneration != "2" {
		t.Fatalf("expected reset_pending gen 2 after Step A crash recovery, got %+v", hBody)
	}
	recoveredFence, err := ff2.Read()
	if err != nil {
		t.Fatal(err)
	}
	if len(recoveredFence.ActivePasskeyIDs) != 1 || recoveredFence.ActivePasskeyIDs[0] != c1 {
		t.Fatalf("Step A crash recovery poisoned ActivePasskeyIDs: got %+v want [%s]", recoveredFence.ActivePasskeyIDs, c1)
	}
	if len(recoveredFence.ActivePasskeyVerifiers) != 1 || recoveredFence.ActivePasskeyVerifiers[0].VerifierSHA256 != postFence2.ActivePasskeyVerifiers[0].VerifierSHA256 {
		t.Fatalf("Step A crash recovery altered verifier digest: got %+v", recoveredFence.ActivePasskeyVerifiers)
	}
	if len(recoveredFence.ActivePendingAttempts) != 1 || recoveredFence.ActivePendingAttempts[0].AttemptID != "att-1" {
		t.Fatalf("Step A crash recovery wiped ActivePendingAttempts: got %+v", recoveredFence.ActivePendingAttempts)
	}
}

func TestFenceResetStepAStartupRefusesTamperedPlanLists(t *testing.T) {
	cases := []struct {
		name   string
		tamper func(intent *devices.IntentFile, c1, c2 string)
	}{
		{
			name: "tampered_verifier_digest",
			tamper: func(intent *devices.IntentFile, _ string, _ string) {
				intent.PlannedActivePasskeyVerifiers[0].VerifierSHA256 = devices.SHA256Hex([]byte("tampered-verifier"))
			},
		},
		{
			name: "tampered_recovery_role",
			tamper: func(intent *devices.IntentFile, c1 string, _ string) {
				intent.PlannedActiveRecoveryPasskeyIDs = []string{c1}
			},
		},
		{
			name: "tampered_pending_attempts",
			tamper: func(intent *devices.IntentFile, _ string, _ string) {
				intent.PlannedActivePendingAttempts = []devices.FencePendingAttempt{}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dataDir, fencePath, _, c1, c2, ff, metaKey := setupTestFenceState(t, nil)
			preFenceRaw, err := os.ReadFile(fencePath)
			if err != nil {
				t.Fatal(err)
			}
			preFence, err := ff.Read()
			if err != nil {
				t.Fatal(err)
			}
			if code := runFenceReset([]string{
				"--data-dir", dataDir, "--fence", fencePath,
				"--vault-origin", "https://vault.example",
				"--revoke-passkey", c2,
				"--confirm-fence-diff",
			}); code != 0 {
				t.Fatalf("Step A setup failed: %d", code)
			}
			postDF, err := devices.ReadDevicesFile(dataDir, metaKey)
			if err != nil {
				t.Fatal(err)
			}
			postFence, err := ff.Read()
			if err != nil {
				t.Fatal(err)
			}
			// Restore pre-Step-A fence.json while keeping Step A devices.json + exact target/projection hashes intact,
			// then tamper ONLY one planned list in mutation-intent.json.
			if err := os.WriteFile(fencePath, preFenceRaw, 0o600); err != nil {
				t.Fatal(err)
			}
			intent := &devices.IntentFile{
				CreatedAt:                       postFence.UpdatedAt,
				ExpectedDevicesStoreSHA256:      postFence.DevicesStoreSHA256,
				ExpectedLockedDefensesSHA256:    postFence.LockedDefensesSHA256,
				ExpectedVaultStateSHA256:        postFence.VaultStateSHA256,
				OpKind:                          "fence.reset.step_a",
				PlannedActivePasskeyIDs:         append([]string(nil), postFence.ActivePasskeyIDs...),
				PlannedActivePasskeyVerifiers:   append([]devices.PasskeyVerifierEntry(nil), postFence.ActivePasskeyVerifiers...),
				PlannedActivePendingAttempts:    append([]devices.FencePendingAttempt(nil), postFence.ActivePendingAttempts...),
				PlannedActiveRecoveryPasskeyIDs: append([]string(nil), postFence.ActiveRecoveryPasskeyIDs...),
				PrevWitnessHash:                 preFence.WitnessHash,
				TargetFenceSeq:                  postDF.Projection.FenceSeq,
				TargetWitnessHash:               postDF.WitnessHash,
				VaultID:                         postDF.Projection.VaultID,
			}
			tc.tamper(intent, c1, c2)
			if err := devices.WriteIntentFile(dataDir, devices.MutationIntent, intent); err != nil {
				t.Fatal(err)
			}

			st, err := store.Open(dataDir)
			if err != nil {
				t.Fatal(err)
			}
			al, err := audit.Open(filepath.Join(dataDir, "audit.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			defer al.Close()
			caObj, err := ca.LoadOrCreate(dataDir, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			rcKey, err := admin.LoadOrCreateReadCookieKey(dataDir)
			if err != nil {
				t.Fatal(err)
			}
			admKey := make([]byte, 32)
			_, _ = rand.Read(admKey)
			v := vault.New(st.Snapshot().VaultCheck, vault.SystemClock(), nil)
			h, err := admin.New(admin.Options{
				Store:         st,
				Vault:         v,
				Audit:         al,
				RelyingParty:  webauthn.RelyingParty{ID: "vault.example", Origin: "https://vault.example"},
				UIOrigin:      "https://gate.example",
				CA:            caObj,
				ReadCookieKey: rcKey,
				Logger:        slog.New(slog.NewJSONHandler(os.Stderr, nil)),
				DataDir:       dataDir,
				Fence:         ff,
				DeviceMetaKey: metaKey,
				SeamSecret:    "step-a-tamper-test-seam-secret-32b!",
				AdmissionKey:  admKey,
				VaultOrigin:   "https://vault.example",
				VaultRPID:     "vault.example",
			})
			if err != nil {
				t.Fatalf("admin.New returned unexpected error: %v", err)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
			var body struct {
				Mode string `json:"mode"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			if body.Mode != devices.ModeFenced {
				t.Fatalf("%s: expected fenced mode on tampered Step A plan, got %q (%s)", tc.name, body.Mode, rec.Body.String())
			}
			afterFenceRaw, err := os.ReadFile(fencePath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(afterFenceRaw, preFenceRaw) {
				t.Fatalf("%s: external fence.json was modified despite tampered Step A plan", tc.name)
			}
		})
	}
}

func TestFenceResetStepAAndStepBStartupRefusesTamperedOpKind(t *testing.T) {
	// Subcase 1: Step A crash before CAS with ONLY mutation-intent.json OpKind changed -> fenced, external fence unchanged!
	t.Run("step_a_tampered_op_kind", func(t *testing.T) {
		dataDir, fencePath, _, _, c2, ff, metaKey := setupTestFenceState(t, nil)
		preFenceRaw, err := os.ReadFile(fencePath)
		if err != nil {
			t.Fatal(err)
		}
		preFence, err := ff.Read()
		if err != nil {
			t.Fatal(err)
		}
		if code := runFenceReset([]string{
			"--data-dir", dataDir, "--fence", fencePath,
			"--vault-origin", "https://vault.example",
			"--revoke-passkey", c2,
			"--confirm-fence-diff",
		}); code != 0 {
			t.Fatalf("Step A setup failed: %d", code)
		}
		postDF, err := devices.ReadDevicesFile(dataDir, metaKey)
		if err != nil {
			t.Fatal(err)
		}
		postFence, err := ff.Read()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fencePath, preFenceRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		// Keep ALL hashes and planned lists exact; alter ONLY OpKind!
		intent := &devices.IntentFile{
			CreatedAt:                       postFence.UpdatedAt,
			ExpectedDevicesStoreSHA256:      postFence.DevicesStoreSHA256,
			ExpectedLockedDefensesSHA256:    postFence.LockedDefensesSHA256,
			ExpectedVaultStateSHA256:        postFence.VaultStateSHA256,
			OpKind:                          "device.forget",
			PlannedActivePasskeyIDs:         append([]string(nil), postFence.ActivePasskeyIDs...),
			PlannedActivePasskeyVerifiers:   append([]devices.PasskeyVerifierEntry(nil), postFence.ActivePasskeyVerifiers...),
			PlannedActivePendingAttempts:    append([]devices.FencePendingAttempt(nil), postFence.ActivePendingAttempts...),
			PlannedActiveRecoveryPasskeyIDs: append([]string(nil), postFence.ActiveRecoveryPasskeyIDs...),
			PrevWitnessHash:                 preFence.WitnessHash,
			TargetFenceSeq:                  postDF.Projection.FenceSeq,
			TargetWitnessHash:               postDF.WitnessHash,
			VaultID:                         postDF.Projection.VaultID,
		}
		if err := devices.WriteIntentFile(dataDir, devices.MutationIntent, intent); err != nil {
			t.Fatal(err)
		}
		st, _ := store.Open(dataDir)
		al, _ := audit.Open(filepath.Join(dataDir, "audit.jsonl"))
		defer al.Close()
		caObj, _ := ca.LoadOrCreate(dataDir, time.Now)
		rcKey, _ := admin.LoadOrCreateReadCookieKey(dataDir)
		admKey := make([]byte, 32)
		_, _ = rand.Read(admKey)
		h, err := admin.New(admin.Options{
			Store: st, Vault: vault.New(st.Snapshot().VaultCheck, vault.SystemClock(), nil),
			Audit: al, RelyingParty: webauthn.RelyingParty{ID: "vault.example", Origin: "https://vault.example"},
			UIOrigin: "https://gate.example", CA: caObj, ReadCookieKey: rcKey,
			Logger: slog.New(slog.NewJSONHandler(os.Stderr, nil)), DataDir: dataDir,
			Fence: ff, DeviceMetaKey: metaKey, SeamSecret: "step-a-opkind-seam-secret-32b!!",
			AdmissionKey: admKey, VaultOrigin: "https://vault.example", VaultRPID: "vault.example",
		})
		if err != nil {
			t.Fatalf("admin.New error: %v", err)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
		var body struct {
			Mode string `json:"mode"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if body.Mode != devices.ModeFenced {
			t.Fatalf("Step A tampered OpKind expected fenced, got %q", body.Mode)
		}
		afterRaw, _ := os.ReadFile(fencePath)
		if !bytes.Equal(afterRaw, preFenceRaw) {
			t.Fatalf("Step A tampered OpKind modified external fence.json")
		}
	})

	// Subcase 2: Step B crash before CAS (reset_pending -> enforced) with ONLY mutation-intent.json OpKind changed -> fenced, fence.json and journal_epoch unchanged!
	t.Run("step_b_tampered_op_kind", func(t *testing.T) {
		dataDir, fencePath, vaultID, _, c2, ff, metaKey := setupTestFenceState(t, nil)
		if code := runFenceReset([]string{
			"--data-dir", dataDir, "--fence", fencePath,
			"--vault-origin", "https://vault.example",
			"--revoke-passkey", c2,
			"--confirm-fence-diff",
		}); code != 0 {
			t.Fatalf("Step A setup failed: %d", code)
		}
		stepAFenceRaw, err := os.ReadFile(fencePath)
		if err != nil {
			t.Fatal(err)
		}
		stepAFence, err := ff.Read()
		if err != nil {
			t.Fatal(err)
		}
		stepADF, err := devices.ReadDevicesFile(dataDir, metaKey)
		if err != nil {
			t.Fatal(err)
		}
		// Build a valid Step B target devices.json (reset_pending -> enforced, FenceSeq + 1, consumed head at epoch 1),
		// write mutation-intent.json with ALL matching hashes EXCEPT altered OpKind ("device.forget" instead of "vault.reset_enroll")!
		st, err := store.Open(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		snap := st.Snapshot()
		nextProj := stepADF.Projection
		curSeq, _ := devices.ValidateD0(stepAFence.FenceSeq)
		nextProj.FenceSeq = devices.FormatD(curSeq + 1)
		nextProj.EnforcementMode = devices.ModeEnforced
		nextProj.ResetCeremony = nil
		nextProj.LastConsumedFencedDefenseHead = &devices.ConsumedFencedDefenseHead{
			Epoch:           stepAFence.JournalEpoch,
			RecordCount:     "0",
			ActiveFileBytes: "0",
			ChainSHA256:     devices.ZeroWitnessHash,
		}
		nextProj.Normalize()
		_, stH, _ := devices.VaultStateProjectionSHA256(snap.VaultStateProjection())
		_, ldH, _ := devices.LockedDefensesProjectionSHA256(snap.LockedDefensesProjection())
		_, devH, _ := devices.DevicesStoreProjectionSHA256(&nextProj)
		_, wH, _ := devices.ComputeWitness(vaultID, nextProj.EnforcementGeneration, nextProj.FenceSeq, stepAFence.WitnessHash, stH, ldH, devH)
		if err := devices.WriteDevicesFile(dataDir, metaKey, &devices.DevicesFile{
			Projection: nextProj, PrevWitnessHash: stepAFence.WitnessHash, WitnessHash: wH,
		}); err != nil {
			t.Fatal(err)
		}
		intent := &devices.IntentFile{
			CreatedAt:                    stepAFence.UpdatedAt,
			ExpectedDevicesStoreSHA256:   devH,
			ExpectedLockedDefensesSHA256: ldH,
			ExpectedVaultStateSHA256:     stH,
			OpKind:                       "device.forget",
			PrevWitnessHash:              stepAFence.WitnessHash,
			TargetFenceSeq:               nextProj.FenceSeq,
			TargetWitnessHash:            wH,
			VaultID:                      vaultID,
		}
		if err := devices.WriteIntentFile(dataDir, devices.MutationIntent, intent); err != nil {
			t.Fatal(err)
		}
		al, _ := audit.Open(filepath.Join(dataDir, "audit.jsonl"))
		defer al.Close()
		caObj, _ := ca.LoadOrCreate(dataDir, time.Now)
		rcKey, _ := admin.LoadOrCreateReadCookieKey(dataDir)
		admKey := make([]byte, 32)
		_, _ = rand.Read(admKey)
		h, err := admin.New(admin.Options{
			Store: st, Vault: vault.New(snap.VaultCheck, vault.SystemClock(), nil),
			Audit: al, RelyingParty: webauthn.RelyingParty{ID: "vault.example", Origin: "https://vault.example"},
			UIOrigin: "https://gate.example", CA: caObj, ReadCookieKey: rcKey,
			Logger: slog.New(slog.NewJSONHandler(os.Stderr, nil)), DataDir: dataDir,
			Fence: ff, DeviceMetaKey: metaKey, SeamSecret: "step-b-opkind-seam-secret-32b!!",
			AdmissionKey: admKey, VaultOrigin: "https://vault.example", VaultRPID: "vault.example",
		})
		if err != nil {
			t.Fatalf("admin.New error: %v", err)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
		var body struct {
			Mode string `json:"mode"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if body.Mode != devices.ModeFenced {
			t.Fatalf("Step B tampered OpKind expected fenced, got %q", body.Mode)
		}
		afterRaw, _ := os.ReadFile(fencePath)
		if !bytes.Equal(afterRaw, stepAFenceRaw) {
			t.Fatalf("Step B tampered OpKind modified external fence.json")
		}
		afterFence, _ := ff.Read()
		if afterFence.JournalEpoch != stepAFence.JournalEpoch {
			t.Fatalf("Step B tampered OpKind altered journal_epoch: got %s want %s", afterFence.JournalEpoch, stepAFence.JournalEpoch)
		}
	})
}
