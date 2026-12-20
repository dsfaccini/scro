package devices

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
)

// VaultStateProjectionSHA256 hashes the canonical Vault-key-sealed state.json projection (§2.1 #1).
func VaultStateProjectionSHA256(proj any) (string, string, error) {
	canon, err := CanonicalJSON(proj)
	if err != nil {
		return "", "", err
	}
	return string(canon), SHA256Hex([]byte(DomainVaultStateProj+"\x00"), canon), nil
}

// LockedDefensesProjectionSHA256 hashes the canonical state.json.signed_while_locked array (§2.1 #2).
func LockedDefensesProjectionSHA256(arr any) (string, string, error) {
	if arr == nil {
		arr = []any{}
	}
	canon, err := CanonicalJSON(arr)
	if err != nil {
		return "", "", err
	}
	return string(canon), SHA256Hex([]byte(DomainLockedDefensesProj+"\x00"), canon), nil
}

// DevicesStoreProjectionSHA256 hashes the complete non-circular devices.projection (§2.1 #3).
func DevicesStoreProjectionSHA256(proj *DevicesProjection) (string, string, error) {
	p := *proj
	p.Normalize()
	canon, err := CanonicalJSON(p)
	if err != nil {
		return "", "", err
	}
	return string(canon), SHA256Hex([]byte(DomainDevicesStoreProj+"\x00"), canon), nil
}

// RetainedCommitsProjectionSHA256 computes retained_commits_sha256 binding all retained
// authorized_commits, generation_boundaries, and commit_watermarks (§2.1 #3).
func RetainedCommitsProjectionSHA256(proj *DevicesProjection) (string, string, error) {
	p := *proj
	p.Normalize()
	commits := slices.Clone(p.AuthorizedCommits)
	slices.SortFunc(commits, func(a, b AuthorizedCommit) int {
		an, _ := strconv.ParseUint(a.CommitSeq, 10, 64)
		bn, _ := strconv.ParseUint(b.CommitSeq, 10, 64)
		switch {
		case an < bn:
			return -1
		case an > bn:
			return 1
		default:
			return 0
		}
	})
	bounds := slices.Clone(p.GenerationBoundaries)
	slices.SortFunc(bounds, func(a, b GenerationBoundary) int {
		an, _ := strconv.ParseUint(a.BoundaryCommitSeq, 10, 64)
		bn, _ := strconv.ParseUint(b.BoundaryCommitSeq, 10, 64)
		switch {
		case an < bn:
			return -1
		case an > bn:
			return 1
		default:
			return 0
		}
	})
	cw := map[string]string{
		"contiguous_acked_commit_seq": p.CommitWatermarks.ContiguousAckedCommitSeq,
		"gc_floor_commit_seq":         p.CommitWatermarks.GCFloorCommitSeq,
		"gc_floor_digest_chain":       p.CommitWatermarks.GCFloorDigestChain,
		"next_commit_seq":             p.CommitWatermarks.NextCommitSeq,
	}
	canon, err := CanonicalJSON(map[string]any{
		"authorized_commits":    commits,
		"commit_watermarks":     cw,
		"generation_boundaries": bounds,
	})
	if err != nil {
		return "", "", err
	}
	return string(canon), SHA256Hex([]byte(DomainRetainedCommitsProj+"\x00"), canon), nil
}

// ComputeWitness computes canonical witness_core and witness_hash (§2.1 #4).
func ComputeWitness(vaultID, enforcementGen, fenceSeq, prevWitnessHash, vaultStateSHA256, lockedDefensesSHA256, devicesStoreSHA256 string) (string, string, error) {
	canon, err := CanonicalJSON(map[string]any{
		"devices_store_sha256":   devicesStoreSHA256,
		"enforcement_generation": enforcementGen,
		"fence_seq":              fenceSeq,
		"locked_defenses_sha256": lockedDefensesSHA256,
		"prev_witness_hash":      prevWitnessHash,
		"v":                      1,
		"vault_id":               vaultID,
		"vault_state_sha256":     vaultStateSHA256,
	})
	if err != nil {
		return "", "", err
	}
	return string(canon), SHA256Hex([]byte(DomainFenceWitness+"\x00"), canon), nil
}

// ComputeStoreMAC computes store_mac over devices.json's {prev_witness_hash, projection, witness_hash} (§2.1 #3).
func ComputeStoreMAC(deviceMetaKey []byte, prevWitnessHash string, proj *DevicesProjection, witnessHash string) (string, error) {
	p := *proj
	p.Normalize()
	canon, err := CanonicalJSON(map[string]any{
		"prev_witness_hash": prevWitnessHash,
		"projection":        p,
		"witness_hash":      witnessHash,
	})
	if err != nil {
		return "", err
	}
	return EncodeB64u(HMACParts(deviceMetaKey, []byte(DomainDeviceStoreMAC+"\x00"), canon)), nil
}

// VerifyStoreMAC checks DevicesFile.StoreMAC in constant time.
func VerifyStoreMAC(deviceMetaKey []byte, f *DevicesFile) error {
	got, err := ValidateB32(f.StoreMAC)
	if err != nil {
		return ErrStoreMACInvalid
	}
	wantB32, err := ComputeStoreMAC(deviceMetaKey, f.PrevWitnessHash, &f.Projection, f.WitnessHash)
	if err != nil {
		return err
	}
	want, err := ValidateB32(wantB32)
	if err != nil {
		return err
	}
	if !hmac.Equal(got, want) {
		return ErrStoreMACInvalid
	}
	return nil
}

// CommitChainStepInput is one canonical step in the shared Gate/Proxy commit digest chain (§5.3.6).
type CommitChainStepInput struct {
	CommitClass           string  `json:"commit_class"`
	CommitID              string  `json:"commit_id"`
	CommitSeq             string  `json:"commit_seq"`
	EnforcementGeneration string  `json:"enforcement_generation"`
	PayloadSHA256         *string `json:"payload_sha256"`
	TerminalKind          string  `json:"terminal_kind"`
}

// CommitChainGenesis returns the genesis commit chain digest computed once at vault creation under gen=1 (§5.3.6).
func CommitChainGenesis(vaultID string) string {
	return SHA256Hex([]byte(DomainCommitChainGenesis+"\x00"), []byte(vaultID), []byte("\x001"))
}

// CommitChainStep advances prevDigestHex by one canonical terminal entry (§5.3.6).
func CommitChainStep(prevDigestHex string, in CommitChainStepInput) (string, error) {
	canon, err := CanonicalJSON(in)
	if err != nil {
		return "", err
	}
	return SHA256Hex([]byte(DomainCommitChainStep+"\x00"), []byte(prevDigestHex), []byte("\x00"), canon), nil
}

// NormalizeCommitForChain maps a persisted acknowledged AuthorizedCommit to its exact
// canonical CommitChainStepInput using §5.3.6 payload normalization rules.
func NormalizeCommitForChain(c AuthorizedCommit, boundaries []GenerationBoundary) (CommitChainStepInput, error) {
	if !c.Acked || c.AckedOutcome == nil {
		return CommitChainStepInput{}, errors.New("commit not acknowledged")
	}
	out := CommitChainStepInput{
		CommitClass:           c.CommitClass,
		CommitID:              c.CommitID,
		CommitSeq:             c.CommitSeq,
		EnforcementGeneration: c.EnforcementGeneration,
	}
	switch *c.AckedOutcome {
	case AckOutcomeApplied:
		if c.PayloadSHA256 == nil {
			return CommitChainStepInput{}, errors.New("applied commit missing payload_sha256")
		}
		out.TerminalKind = TerminalKindApplied
		out.PayloadSHA256 = c.PayloadSHA256
		return out, nil
	case AckOutcomePublicationRefused:
		out.TerminalKind = TerminalKindPublicationRefused
		out.PayloadSHA256 = nil
		return out, nil
	case AckOutcomeTerminalGapIntegrated:
		switch c.Status {
		case CommitStatusAbortedByRecovery:
			out.TerminalKind = TerminalKindTerminalGapAborted
		case CommitStatusRejected:
			out.TerminalKind = TerminalKindTerminalGapRejected
		default:
			return CommitChainStepInput{}, fmt.Errorf("unexpected gap status %q", c.Status)
		}
		out.PayloadSHA256 = nil
		return out, nil
	case AckOutcomeBoundaryIntegrated:
		out.CommitClass = CommitClassGenerationBoundary
		out.TerminalKind = TerminalKindGenerationResetBoundary
		for _, b := range boundaries {
			if b.BoundaryCommitSeq == c.CommitSeq && b.BoundaryCommitID == c.CommitID {
				out.EnforcementGeneration = b.NewGeneration
				out.PayloadSHA256 = StrPtr(b.PriorGCFloorDigestChain)
				return out, nil
			}
		}
		if c.PayloadSHA256 != nil {
			out.PayloadSHA256 = c.PayloadSHA256
			return out, nil
		}
		return CommitChainStepInput{}, errors.New("generation boundary metadata missing")
	default:
		return CommitChainStepInput{}, fmt.Errorf("unknown acked_outcome %q", *c.AckedOutcome)
	}
}

// WriteFileAtomic writes data to path via same-directory temp file + fsync + rename + dir fsync.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

const (
	DeviceMetaKeyFile = "device-meta.key"
	DevicesStoreFile  = "devices.json"
	SetupIntentFile   = "setup-intent.json"
	MutationIntent    = "mutation-intent.json"
)

// LoadOrCreateDeviceMetaKey loads the 32-byte device-meta.key in dataDir or creates it atomically (0600).
func LoadOrCreateDeviceMetaKey(dataDir string) ([]byte, error) {
	path := filepath.Join(dataDir, DeviceMetaKeyFile)
	raw, err := os.ReadFile(path)
	if err == nil {
		if len(raw) != 32 {
			return nil, fmt.Errorf("invalid %s length %d", DeviceMetaKeyFile, len(raw))
		}
		return raw, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			raw, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil, rerr
			}
			if len(raw) != 32 {
				return nil, fmt.Errorf("invalid %s length %d", DeviceMetaKeyFile, len(raw))
			}
			return raw, nil
		}
		return nil, err
	}
	_, werr := f.Write(key)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil {
		return nil, werr
	}
	if serr != nil {
		return nil, serr
	}
	if cerr != nil {
		return nil, cerr
	}
	if err := syncDir(dataDir); err != nil {
		return nil, err
	}
	return key, nil
}

// WriteDevicesFile seals StoreMAC and atomically writes devices.json.
func WriteDevicesFile(dataDir string, deviceMetaKey []byte, f *DevicesFile) error {
	f.Projection.Normalize()
	mac, err := ComputeStoreMAC(deviceMetaKey, f.PrevWitnessHash, &f.Projection, f.WitnessHash)
	if err != nil {
		return err
	}
	f.StoreMAC = mac
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return WriteFileAtomic(filepath.Join(dataDir, DevicesStoreFile), raw, 0o600)
}

// ReadDevicesFile reads devices.json and verifies its StoreMAC.
func ReadDevicesFile(dataDir string, deviceMetaKey []byte) (*DevicesFile, error) {
	raw, err := os.ReadFile(filepath.Join(dataDir, DevicesStoreFile))
	if err != nil {
		return nil, err
	}
	var f DevicesFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, err
	}
	f.Projection.Normalize()
	if err := VerifyStoreMAC(deviceMetaKey, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

// WriteIntentFile atomically writes setup-intent.json or mutation-intent.json.
func WriteIntentFile(dataDir, name string, intent *IntentFile) error {
	raw, err := json.MarshalIndent(intent, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return WriteFileAtomic(filepath.Join(dataDir, name), raw, 0o600)
}

// ReadIntentFile reads setup-intent.json or mutation-intent.json.
func ReadIntentFile(dataDir, name string) (*IntentFile, error) {
	raw, err := os.ReadFile(filepath.Join(dataDir, name))
	if err != nil {
		return nil, err
	}
	var intent IntentFile
	if err := json.Unmarshal(raw, &intent); err != nil {
		return nil, err
	}
	return &intent, nil
}

// RemoveIntentFile deletes an intent file and fsyncs the directory.
func RemoveIntentFile(dataDir, name string) error {
	path := filepath.Join(dataDir, name)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(dataDir)
}
