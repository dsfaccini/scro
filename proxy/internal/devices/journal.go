package devices

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

const (
	FencedDefenseLockFile = "fenced-defenses.lock"
	FencedDefenseHeadFile = "fenced-defenses.head"
)

// FencedDefenseEpochFile returns "fenced-defenses-e<epoch>.jsonl".
func FencedDefenseEpochFile(epoch string) string {
	return "fenced-defenses-e" + epoch + ".jsonl"
}

// FencedDefenseArchiveFile returns "fenced-defenses-archived-<newFenceSeq>.jsonl".
func FencedDefenseArchiveFile(newFenceSeq string) string {
	return "fenced-defenses-archived-" + newFenceSeq + ".jsonl"
}

// FencedDefenseGenesis computes the immutable epoch genesis chain digest (§2.2 #3).
func FencedDefenseGenesis(vaultID, genesisFenceSeq string) string {
	return SHA256Hex([]byte(DomainFencedDefenseGenesis+"\x00"), []byte(vaultID), []byte("\x00"), []byte(genesisFenceSeq))
}

// FencedDefenseChainStep advances prevChainHex by one newline-terminated raw JSONL line (§2.2 #3).
func FencedDefenseChainStep(prevChainHex string, rawLineBytes []byte) string {
	return SHA256Hex([]byte(DomainFencedDefenseChain+"\x00"), []byte(prevChainHex), []byte("\x00"), rawLineBytes)
}

// FencedJournal manages the external-custody append-only fenced defensive journal (§2.2 #3 & #4).
type FencedJournal struct {
	dir      string
	lockPath string
}

// NewFencedJournal opens a FencedJournal in externalDir (outside Vault's DataDir).
func NewFencedJournal(dataDir, externalDir string) (*FencedJournal, error) {
	if err := CheckNotColocated(dataDir, filepath.Join(externalDir, FencedDefenseHeadFile)); err != nil {
		return nil, err
	}
	absDir, err := filepath.Abs(externalDir)
	if err != nil {
		return nil, err
	}
	return &FencedJournal{
		dir:      absDir,
		lockPath: filepath.Join(absDir, FencedDefenseLockFile),
	}, nil
}

// Dir returns the journal's external directory.
func (j *FencedJournal) Dir() string { return j.dir }

// WithLock acquires flock(LOCK_EX) on external fenced-defenses.lock for fn.
func (j *FencedJournal) WithLock(fn func() error) error {
	if err := os.MkdirAll(j.dir, 0o700); err != nil {
		return err
	}
	lf, err := os.OpenFile(j.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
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

// EnsureInitialized creates fenced-defenses.head and empty fenced-defenses-e<epoch>.jsonl if absent.
func (j *FencedJournal) EnsureInitialized(vaultID, genesisFenceSeq, epoch string) error {
	return j.WithLock(func() error {
		return j.ensureInitializedLocked(vaultID, genesisFenceSeq, epoch)
	})
}

func (j *FencedJournal) ensureInitializedLocked(vaultID, genesisFenceSeq, epoch string) error {
	headPath := filepath.Join(j.dir, FencedDefenseHeadFile)
	if _, err := os.Stat(headPath); err == nil {
		return nil
	}
	activeFile := FencedDefenseEpochFile(epoch)
	activePath := filepath.Join(j.dir, activeFile)
	if err := WriteFileAtomic(activePath, []byte{}, 0o600); err != nil {
		return err
	}
	head := FencedDefenseHead{
		ActiveFile:      activeFile,
		ActiveFileBytes: "0",
		ChainSHA256:     FencedDefenseGenesis(vaultID, genesisFenceSeq),
		Epoch:           epoch,
		GenesisFenceSeq: genesisFenceSeq,
		RecordCount:     "0",
		VaultID:         vaultID,
	}
	return j.writeHeadLocked(head)
}

func (j *FencedJournal) readHeadLocked() (FencedDefenseHead, error) {
	raw, err := os.ReadFile(filepath.Join(j.dir, FencedDefenseHeadFile))
	if err != nil {
		return FencedDefenseHead{}, err
	}
	var h FencedDefenseHead
	if err := json.Unmarshal(raw, &h); err != nil {
		return FencedDefenseHead{}, fmt.Errorf("%w: corrupt head: %v", ErrFencedJournalIncomplete, err)
	}
	return h, nil
}

func (j *FencedJournal) writeHeadLocked(h FencedDefenseHead) error {
	raw, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return WriteFileAtomic(filepath.Join(j.dir, FencedDefenseHeadFile), raw, 0o600)
}

// PrefixCheckResult holds the verified acknowledged prefix and any truncated unacked crash suffix.
type PrefixCheckResult struct {
	Head                  FencedDefenseHead
	Records               []FencedDefenseRecord
	RawPrefix             []byte
	TruncatedSuffixSHA256 string
	TruncatedSuffixBytes  int64
}

// VerifyAndRecoverPrefix executes §2.2 #3 Step 1 under fenced-defenses.lock.
func (j *FencedJournal) VerifyAndRecoverPrefix(vaultID string) (PrefixCheckResult, error) {
	var res PrefixCheckResult
	err := j.WithLock(func() error {
		r, err := j.VerifyAndRecoverPrefixLocked(vaultID)
		if err != nil {
			return err
		}
		res = r
		return nil
	})
	return res, err
}

// VerifyPrefixReadOnlyLocked verifies head and the exact acknowledged hash-chained
// prefix while caller holds fenced-defenses.lock, performing ZERO writes or truncation.
func (j *FencedJournal) VerifyPrefixReadOnlyLocked(vaultID string) (PrefixCheckResult, error) {
	head, err := j.readHeadLocked()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PrefixCheckResult{}, fmt.Errorf("%w: head missing", ErrFencedJournalIncomplete)
		}
		return PrefixCheckResult{}, err
	}
	if head.VaultID != vaultID {
		return PrefixCheckResult{}, fmt.Errorf("%w: head vault_id mismatch", ErrFencedJournalIncomplete)
	}
	wantFile := FencedDefenseEpochFile(head.Epoch)
	if head.ActiveFile != wantFile {
		return PrefixCheckResult{}, fmt.Errorf("%w: head active_file mismatch", ErrFencedJournalIncomplete)
	}
	wantCount, err := ValidateD0(head.RecordCount)
	if err != nil {
		return PrefixCheckResult{}, fmt.Errorf("%w: bad record_count", ErrFencedJournalIncomplete)
	}
	wantBytes, err := ValidateD0(head.ActiveFileBytes)
	if err != nil {
		return PrefixCheckResult{}, fmt.Errorf("%w: bad active_file_bytes", ErrFencedJournalIncomplete)
	}
	activePath := filepath.Join(j.dir, head.ActiveFile)
	data, err := os.ReadFile(activePath)
	if err != nil {
		return PrefixCheckResult{}, fmt.Errorf("%w: read active file: %v", ErrFencedJournalIncomplete, err)
	}
	if uint64(len(data)) < wantBytes {
		return PrefixCheckResult{}, fmt.Errorf("%w: active file truncated (%d < %d)", ErrFencedJournalIncomplete, len(data), wantBytes)
	}
	prefix := data[:wantBytes]
	chain := FencedDefenseGenesis(head.VaultID, head.GenesisFenceSeq)
	records := make([]FencedDefenseRecord, 0, wantCount)
	pos := 0
	for pos < len(prefix) {
		nl := bytes.IndexByte(prefix[pos:], '\n')
		if nl < 0 {
			return PrefixCheckResult{}, fmt.Errorf("%w: prefix missing trailing newline", ErrFencedJournalIncomplete)
		}
		line := prefix[pos : pos+nl+1]
		pos += nl + 1
		var rec FencedDefenseRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return PrefixCheckResult{}, fmt.Errorf("%w: corrupt journal line: %v", ErrFencedJournalIncomplete, err)
		}
		chain = FencedDefenseChainStep(chain, line)
		records = append(records, rec)
	}
	if uint64(len(records)) != wantCount || chain != head.ChainSHA256 {
		return PrefixCheckResult{}, fmt.Errorf("%w: count/chain mismatch (got %d/%s want %d/%s)", ErrFencedJournalIncomplete, len(records), chain, wantCount, head.ChainSHA256)
	}
	return PrefixCheckResult{
		Head:      head,
		Records:   records,
		RawPrefix: append([]byte(nil), prefix...),
	}, nil
}

// VerifyAndRecoverPrefixLocked executes §2.2 #3 Step 1 while caller holds fenced-defenses.lock.
func (j *FencedJournal) VerifyAndRecoverPrefixLocked(vaultID string) (PrefixCheckResult, error) {
	head, err := j.readHeadLocked()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PrefixCheckResult{}, fmt.Errorf("%w: head missing", ErrFencedJournalIncomplete)
		}
		return PrefixCheckResult{}, err
	}
	if head.VaultID != vaultID {
		return PrefixCheckResult{}, fmt.Errorf("%w: head vault_id mismatch", ErrFencedJournalIncomplete)
	}
	wantFile := FencedDefenseEpochFile(head.Epoch)
	if head.ActiveFile != wantFile {
		return PrefixCheckResult{}, fmt.Errorf("%w: head active_file mismatch", ErrFencedJournalIncomplete)
	}
	wantCount, err := ValidateD0(head.RecordCount)
	if err != nil {
		return PrefixCheckResult{}, fmt.Errorf("%w: bad record_count", ErrFencedJournalIncomplete)
	}
	wantBytes, err := ValidateD0(head.ActiveFileBytes)
	if err != nil {
		return PrefixCheckResult{}, fmt.Errorf("%w: bad active_file_bytes", ErrFencedJournalIncomplete)
	}
	activePath := filepath.Join(j.dir, head.ActiveFile)
	data, err := os.ReadFile(activePath)
	if err != nil {
		return PrefixCheckResult{}, fmt.Errorf("%w: read active file: %v", ErrFencedJournalIncomplete, err)
	}
	if uint64(len(data)) < wantBytes {
		return PrefixCheckResult{}, fmt.Errorf("%w: active file truncated (%d < %d)", ErrFencedJournalIncomplete, len(data), wantBytes)
	}
	prefix := data[:wantBytes]
	chain := FencedDefenseGenesis(head.VaultID, head.GenesisFenceSeq)
	records := make([]FencedDefenseRecord, 0, wantCount)
	pos := 0
	for pos < len(prefix) {
		nl := bytes.IndexByte(prefix[pos:], '\n')
		if nl < 0 {
			return PrefixCheckResult{}, fmt.Errorf("%w: prefix missing trailing newline", ErrFencedJournalIncomplete)
		}
		line := prefix[pos : pos+nl+1]
		pos += nl + 1
		var rec FencedDefenseRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return PrefixCheckResult{}, fmt.Errorf("%w: corrupt journal line: %v", ErrFencedJournalIncomplete, err)
		}
		chain = FencedDefenseChainStep(chain, line)
		records = append(records, rec)
	}
	if uint64(len(records)) != wantCount || chain != head.ChainSHA256 {
		return PrefixCheckResult{}, fmt.Errorf("%w: count/chain mismatch (got %d/%s want %d/%s)", ErrFencedJournalIncomplete, len(records), chain, wantCount, head.ChainSHA256)
	}
	res := PrefixCheckResult{
		Head:      head,
		Records:   records,
		RawPrefix: append([]byte(nil), prefix...),
	}
	if uint64(len(data)) > wantBytes {
		suffix := data[wantBytes:]
		res.TruncatedSuffixSHA256 = SHA256Hex(suffix)
		res.TruncatedSuffixBytes = int64(len(suffix))
		f, err := os.OpenFile(activePath, os.O_RDWR, 0o600)
		if err != nil {
			return PrefixCheckResult{}, err
		}
		terr := f.Truncate(int64(wantBytes))
		serr := f.Sync()
		cerr := f.Close()
		if terr != nil {
			return PrefixCheckResult{}, terr
		}
		if serr != nil {
			return PrefixCheckResult{}, serr
		}
		if cerr != nil {
			return PrefixCheckResult{}, cerr
		}
	}
	return res, nil
}

// AppendFencedDefenseRequest configures one serialized fenced defensive append (§2.2 #3 Steps 1–3).
type AppendFencedDefenseRequest struct {
	VaultID                  string
	WriterEpoch              string
	RuntimeFenced            bool
	Fence                    FenceBackend
	HasUnprocessedResetEpoch func(headEpoch string) bool
	VerifyAuthority          func(liveFence *FenceRecord) error
	OnTruncatedSuffix        func(suffixSHA256 string, suffixBytes int64)
	Record                   FencedDefenseRecord
	BeforeHeadCAS            func() error // test fault-injection hook (nil in production)
}

// AppendFencedDefense executes §2.2 #3 Steps 1–3 under external fenced-defenses.lock.
func (j *FencedJournal) AppendFencedDefense(req AppendFencedDefenseRequest) (FencedDefenseHead, error) {
	var updated FencedDefenseHead
	err := j.WithLock(func() error {
		liveFence, err := req.Fence.Read()
		if err != nil {
			return ErrFenceMissing
		}
		// Ensure journal initialized for this vault/epoch if never created yet.
		if _, statErr := os.Stat(filepath.Join(j.dir, FencedDefenseHeadFile)); errors.Is(statErr, os.ErrNotExist) {
			if err := j.ensureInitializedLocked(req.VaultID, liveFence.FenceSeq, liveFence.JournalEpoch); err != nil {
				return err
			}
		}
		// Step 1: exact acknowledged prefix verification + crash-suffix truncation
		prefixRes, err := j.VerifyAndRecoverPrefixLocked(req.VaultID)
		if err != nil {
			return err
		}
		if prefixRes.TruncatedSuffixSHA256 != "" && req.OnTruncatedSuffix != nil {
			req.OnTruncatedSuffix(prefixRes.TruncatedSuffixSHA256, prefixRes.TruncatedSuffixBytes)
		}
		head := prefixRes.Head

		// Step 2: 5-part attainable runtime-fenced predicate
		// (1) Attainable persisted Fence mode
		switch liveFence.EnforcementMode {
		case ModeEnforced, ModeStaged, ModeResetPending:
		default:
			return ErrFenceMismatch
		}
		// (2) Runtime fenced OR persisted reset_pending
		if !req.RuntimeFenced && liveFence.EnforcementMode != ModeResetPending {
			return ErrFenceMismatch
		}
		// (3) Pinned writer & head epoch equality
		if req.WriterEpoch != head.Epoch || head.Epoch != liveFence.JournalEpoch {
			return ErrFencedEpochSuperseded
		}
		// (4) No unprocessed reset transition for head.Epoch
		if req.HasUnprocessedResetEpoch != nil && req.HasUnprocessedResetEpoch(head.Epoch) {
			return ErrFencedEpochSuperseded
		}
		// (5) Caller-verified signer/key parameters & Stop target against liveFence
		if req.VerifyAuthority != nil {
			if err := req.VerifyAuthority(liveFence); err != nil {
				return err
			}
		}

		// Step 3: Append raw JSONL line + fsync, then atomic head CAS
		lineBytes, err := json.Marshal(req.Record)
		if err != nil {
			return err
		}
		lineBytes = append(lineBytes, '\n')
		activePath := filepath.Join(j.dir, head.ActiveFile)
		f, err := os.OpenFile(activePath, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		_, werr := f.Write(lineBytes)
		serr := f.Sync()
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		if serr != nil {
			return serr
		}
		if cerr != nil {
			return cerr
		}

		if req.BeforeHeadCAS != nil {
			if err := req.BeforeHeadCAS(); err != nil {
				return err
			}
		}

		oldCount, _ := strconv.ParseUint(head.RecordCount, 10, 64)
		oldBytes, _ := strconv.ParseUint(head.ActiveFileBytes, 10, 64)
		newHead := FencedDefenseHead{
			ActiveFile:      head.ActiveFile,
			ActiveFileBytes: FormatD(oldBytes + uint64(len(lineBytes))),
			ChainSHA256:     FencedDefenseChainStep(head.ChainSHA256, lineBytes),
			Epoch:           head.Epoch,
			GenesisFenceSeq: head.GenesisFenceSeq,
			RecordCount:     FormatD(oldCount + 1),
			VaultID:         head.VaultID,
		}
		if err := j.writeHeadLocked(newHead); err != nil {
			return err
		}
		updated = newHead
		return nil
	})
	return updated, err
}

// ReadHead returns the current fenced defense journal head under lock.
func (j *FencedJournal) ReadHead() (FencedDefenseHead, error) {
	var head FencedDefenseHead
	err := j.WithLock(func() error {
		var rerr error
		head, rerr = j.readHeadLocked()
		return rerr
	})
	return head, err
}

// RolloverHooks allows tests to inject crashes right after Phase 1, Phase 2, or Phase 3.
type RolloverHooks struct {
	AfterPhase1 error
	AfterPhase2 error
	AfterPhase3 error
}

// RolloverPostCASLocked runs the 3-phase crash-recoverable epoch-file rollover (§2.2 #4 Step B.5)
// while caller holds external fenced-defenses.lock.
func (j *FencedJournal) RolloverPostCASLocked(
	vaultID string,
	consumed ConsumedFencedDefenseHead,
	newFenceSeq string,
	newEpoch string,
	onTruncatedSuffix func(sha string, n int64),
	hooks *RolloverHooks,
) error {
	oldFile := FencedDefenseEpochFile(consumed.Epoch)
	oldPath := filepath.Join(j.dir, oldFile)
	archivePath := filepath.Join(j.dir, FencedDefenseArchiveFile(newFenceSeq))
	newFile := FencedDefenseEpochFile(newEpoch)
	newPath := filepath.Join(j.dir, newFile)

	head, err := j.readHeadLocked()
	if err != nil {
		return err
	}

	// Already completed Phase 3 before a crash: verify the archive recorded at
	// this epoch's genesis fence_seq (head.GenesisFenceSeq, not a later fence_seq),
	// clean up any orphan e<E>, and return cleanly.
	if head.Epoch == newEpoch {
		genesisArchivePath := filepath.Join(j.dir, FencedDefenseArchiveFile(head.GenesisFenceSeq))
		if _, err := os.Stat(genesisArchivePath); err != nil {
			return fmt.Errorf("%w: archive missing after phase 3", ErrFencedJournalIncomplete)
		}
		if err := os.Remove(oldPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return syncDir(j.dir)
	}

	if head.Epoch != consumed.Epoch {
		return fmt.Errorf("%w: head epoch %s != consumed %s", ErrFencedJournalIncomplete, head.Epoch, consumed.Epoch)
	}

	// Defense-in-depth invariant check: truncate unacked crash suffix, refuse unexpected acknowledged tail!
	prefixRes, err := j.VerifyAndRecoverPrefixLocked(vaultID)
	if err != nil {
		return err
	}
	if prefixRes.TruncatedSuffixSHA256 != "" && onTruncatedSuffix != nil {
		onTruncatedSuffix(prefixRes.TruncatedSuffixSHA256, prefixRes.TruncatedSuffixBytes)
	}
	if prefixRes.Head.RecordCount != consumed.RecordCount ||
		prefixRes.Head.ActiveFileBytes != consumed.ActiveFileBytes ||
		prefixRes.Head.ChainSHA256 != consumed.ChainSHA256 {
		return ErrFencedJournalUnexpected
	}

	// Phase 1: Immutable archive of exact consumed 0..B_K bytes
	if err := WriteFileAtomic(archivePath, prefixRes.RawPrefix, 0o600); err != nil {
		return err
	}
	if hooks != nil && hooks.AfterPhase1 != nil {
		return hooks.AfterPhase1
	}

	// Phase 2: Brand-new empty epoch file e<E+1> (never mutates e<E>)
	if err := WriteFileAtomic(newPath, []byte{}, 0o600); err != nil {
		return err
	}
	if hooks != nil && hooks.AfterPhase2 != nil {
		return hooks.AfterPhase2
	}

	// Phase 3: Single atomic fenced-defenses.head switch
	newHead := FencedDefenseHead{
		ActiveFile:      newFile,
		ActiveFileBytes: "0",
		ChainSHA256:     FencedDefenseGenesis(vaultID, newFenceSeq),
		Epoch:           newEpoch,
		GenesisFenceSeq: newFenceSeq,
		RecordCount:     "0",
		VaultID:         vaultID,
	}
	if err := j.writeHeadLocked(newHead); err != nil {
		return err
	}
	if hooks != nil && hooks.AfterPhase3 != nil {
		return hooks.AfterPhase3
	}

	// Post-Phase 3 cleanup: remove old e<E>
	if err := os.Remove(oldPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(j.dir)
}
