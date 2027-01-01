// Package blocks keeps the blocks: the machines and runs of cloud jobs the
// person stopped for an hour (docs/ARCHITECTURE.md, "Blocks").
package blocks

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	// FileName is the blocks' file in the data directory. It is not part of
	// state.json: a block starts with no passkey, so it carries no record MAC,
	// and a build that knows no blocks still opens state.json. Its JSON schema
	// remains {"blocks":[...]} with no added fields so older binaries whose
	// blocks.Open uses DisallowUnknownFields still open retained volumes.
	FileName = "blocks.json"
	// RevFileName stores the crash-consistent monotonic revision linked by
	// SHA-256 to FileName without modifying FileName's v0.10.0 schema.
	RevFileName = "blocks-rev.json"
	// RecentFileName stores recent block episodes (including lifted ones) in
	// its own optional sidecar so blocks.json and blocks-rev.json keep their
	// exact schemas across upgrades and rollbacks.
	RecentFileName = "blocks-recent.json"
	// Duration is how long a block lasts.
	Duration = time.Hour
	// RecentRetention keeps recent block episodes (including lifted ones) so
	// the gate process still revokes pre-block grants even when a block is
	// lifted before the next /v1/vault-state poll.
	RecentRetention = 2 * time.Hour
)

var (
	// ErrInvalidFile means blocks.json or blocks-rev.json does not parse or
	// fails consistency checks.
	ErrInvalidFile = errors.New("invalid blocks file")
	// ErrUncertain means a prior block-file write ended with unknown disk
	// durability (such as an unsynced post-rename failure or unreadable/unexpected
	// file); mutations and authoritative reads stay closed until restart reconciles,
	// while live admission enforces the conservative union of prior and pending blocks.
	ErrUncertain = errors.New("blocks file durability is uncertain")
)

// OpenOptions configures sidecar initialization and rollback/restore checks in
// OpenWithOptions.
type OpenOptions struct {
	// PersistOnInit writes blocks-rev.json on a fresh volume ("0") or genuine
	// legacy upgrade so subsequent restarts can distinguish missing sidecar
	// loss from a first upgrade.
	PersistOnInit bool
	// RequireSidecar marks an established volume (such as an R21 volume where
	// devices.json or the external Fence already exists): a missing
	// blocks-rev.json fails closed with ErrInvalidFile instead of treating the
	// volume as a first v0.10.0 upgrade.
	RequireSidecar bool
	// AllowLegacyBlocksMutation permits OpenWithOptions to advance blocks_rev
	// strictly past max(blocks_rev, pending_rev) when blocks.json's SHA-256
	// matches neither committed blocks_sha256 nor pending_blocks_sha256 (for
	// supported staged rollback to an older binary such as v0.10.0). When
	// false, an unexplained checksum mismatch fails closed with ErrInvalidFile.
	AllowLegacyBlocksMutation bool
}

// Block stops every request under AgentID that would use a credential, or,
// with InstanceID, only those of that one run.
type Block struct {
	AgentID    string    `json:"agent_id"`
	InstanceID string    `json:"instance_id,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	EndsAt     time.Time `json:"ends_at"`
}

func (b Block) is(agentID, instanceID string) bool {
	return b.AgentID == agentID && b.InstanceID == instanceID
}

// List holds the blocks. It is safe for concurrent use.
type List struct {
	now        func() time.Time
	path       string
	revPath    string
	recentPath string

	mu           sync.Mutex
	blocks       []Block
	recent       []Block
	enforced     []Block
	rev          uint64
	blocksSHA256 string
	uncertain    bool
	onStart      func(agentID, instanceID string)

	// Test-only crash/fault injection hooks (nil in production).
	afterPhase1     func() error
	afterPhase2     func() error
	writeBlocksFile func(path string, data []byte) error
}

// SetWriteBlocksFileHook installs a test-only fault-injection hook for Phase-2
// blocks.json writes (nil in production).
func (l *List) SetWriteBlocksFileHook(fn func(path string, data []byte) error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.writeBlocksFile = fn
}

type file struct {
	Blocks []Block `json:"blocks"`
}

type revFile struct {
	BlocksRev           string `json:"blocks_rev"`
	BlocksSHA256        string `json:"blocks_sha256,omitempty"`
	PendingRev          string `json:"pending_rev,omitempty"`
	PendingBlocksSHA256 string `json:"pending_blocks_sha256,omitempty"`
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func parseCanonicalUint64(s string) (uint64, error) {
	if s == "" {
		return 0, errors.New("empty revision")
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, errors.New("non-canonical leading zero")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("non-decimal revision")
		}
	}
	return strconv.ParseUint(s, 10, 64)
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func marshalRevFile(rf revFile) ([]byte, error) {
	data, err := json.MarshalIndent(rf, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func parseRevFile(data []byte) (revFile, uint64, uint64, bool, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var rf revFile
	if err := dec.Decode(&rf); err != nil {
		return revFile{}, 0, 0, false, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return revFile{}, 0, 0, false, errors.New("trailing data")
	}
	committedRev, err := parseCanonicalUint64(rf.BlocksRev)
	if err != nil {
		return revFile{}, 0, 0, false, fmt.Errorf("blocks_rev: %w", err)
	}
	if rf.BlocksSHA256 == "" {
		if committedRev != 0 {
			return revFile{}, 0, 0, false, errors.New("non-zero blocks_rev without blocks_sha256")
		}
	} else if !isLowerHex64(rf.BlocksSHA256) {
		return revFile{}, 0, 0, false, errors.New("invalid blocks_sha256")
	}
	hasPending := rf.PendingRev != "" || rf.PendingBlocksSHA256 != ""
	var pendingRev uint64
	if hasPending {
		if rf.PendingRev == "" || rf.PendingBlocksSHA256 == "" {
			return revFile{}, 0, 0, false, errors.New("incomplete pending intent")
		}
		pendingRev, err = parseCanonicalUint64(rf.PendingRev)
		if err != nil {
			return revFile{}, 0, 0, false, fmt.Errorf("pending_rev: %w", err)
		}
		if committedRev == math.MaxUint64 || pendingRev != committedRev+1 {
			return revFile{}, 0, 0, false, errors.New("pending_rev must equal blocks_rev + 1")
		}
		if !isLowerHex64(rf.PendingBlocksSHA256) {
			return revFile{}, 0, 0, false, errors.New("invalid pending_blocks_sha256")
		}
	}
	return rf, committedRev, pendingRev, hasPending, nil
}

// Open loads dir/blocks.json and its linked revision sidecar dir/blocks-rev.json
// with default options.
func Open(dir string, now func() time.Time) (*List, error) {
	return OpenWithOptions(dir, now, OpenOptions{})
}

type recentFile struct {
	Recent []Block `json:"recent"`
}

func loadRecentFile(path string) ([]Block, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var rf recentFile
	if err := dec.Decode(&rf); err != nil {
		return nil, fmt.Errorf("%s: %w: %w", RecentFileName, ErrInvalidFile, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s: %w: trailing data", RecentFileName, ErrInvalidFile)
	}
	for _, b := range rf.Recent {
		if b.AgentID == "" || b.StartedAt.IsZero() || b.EndsAt.IsZero() {
			return nil, fmt.Errorf("%s: %w: a recent block without agent_id, started_at or ends_at", RecentFileName, ErrInvalidFile)
		}
	}
	return rf.Recent, nil
}

// OpenWithOptions loads dir/blocks.json and dir/blocks-rev.json according to
// opts. Corrupt files, missing sidecars on established volumes, and
// unauthorized checksum mismatches fail closed with ErrInvalidFile.
func OpenWithOptions(dir string, now func() time.Time, opts OpenOptions) (*List, error) {
	l := &List{
		now:        now,
		path:       filepath.Join(dir, FileName),
		revPath:    filepath.Join(dir, RevFileName),
		recentPath: filepath.Join(dir, RecentFileName),
	}
	recent, err := loadRecentFile(l.recentPath)
	if err != nil {
		return nil, err
	}
	l.recent = recent

	var blocksExist bool
	var diskHash string
	data, err := os.ReadFile(l.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		blocksExist = true
		diskHash = sha256Hex(data)
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		var f file
		if err := dec.Decode(&f); err != nil {
			return nil, fmt.Errorf("%s: %w: %w", FileName, ErrInvalidFile, err)
		}
		if _, err := dec.Token(); err != io.EOF {
			return nil, fmt.Errorf("%s: %w: trailing data", FileName, ErrInvalidFile)
		}
		for _, b := range f.Blocks {
			if b.AgentID == "" || b.EndsAt.IsZero() {
				return nil, fmt.Errorf("%s: %w: a block without agent_id or ends_at", FileName, ErrInvalidFile)
			}
		}
		l.blocks = f.Blocks
	}

	revData, err := os.ReadFile(l.revPath)
	if errors.Is(err, os.ErrNotExist) {
		if opts.RequireSidecar {
			return nil, fmt.Errorf("%s: %w: missing revision sidecar on established volume", RevFileName, ErrInvalidFile)
		}
		if !blocksExist {
			if opts.PersistOnInit {
				if err := l.persistRev(revFile{BlocksRev: "0"}); err != nil {
					return nil, err
				}
			}
			return l, nil
		}
		// Genuine first upgrade from an older build (e.g. v0.10.0) that wrote
		// blocks.json without blocks-rev.json.
		if len(l.blocks) > 0 {
			l.rev = 1
		}
		l.blocksSHA256 = diskHash
		if err := l.persistRev(revFile{BlocksRev: strconv.FormatUint(l.rev, 10), BlocksSHA256: l.blocksSHA256}); err != nil {
			return nil, err
		}
		return l, nil
	}
	if err != nil {
		return nil, err
	}

	rf, committedRev, pendingRev, hasPending, err := parseRevFile(revData)
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %w", RevFileName, ErrInvalidFile, err)
	}

	if !blocksExist {
		if rf.BlocksSHA256 != "" {
			return nil, fmt.Errorf("%s: %w: %s is missing for committed blocks_rev %d", RevFileName, ErrInvalidFile, FileName, committedRev)
		}
		// Brand-new rev 0 where a Phase-1 intent crashed before Phase-2 wrote blocks.json.
		l.rev = 0
		l.blocksSHA256 = ""
		if hasPending {
			if err := l.persistRev(revFile{BlocksRev: "0"}); err != nil {
				return nil, err
			}
		}
		return l, nil
	}

	needsRewrite := false
	if hasPending {
		needsRewrite = true
		switch {
		case diskHash == rf.PendingBlocksSHA256:
			// Crash occurred after Phase 2 wrote blocks.json and before Phase 3 committed blocks-rev.json: roll forward.
			l.rev = pendingRev
		case diskHash == rf.BlocksSHA256:
			// Crash occurred after Phase 1 intent and before Phase 2 wrote blocks.json: roll back intent.
			l.rev = committedRev
		default:
			// An unresolved Phase-1 intent whose blocks.json matches neither
			// the committed nor pending SHA-256 must always fail closed, even
			// when AllowLegacyBlocksMutation is true (staged mode), so restart
			// cannot clear the intent or discard conservative enforcement on an
			// unrelated file.
			return nil, fmt.Errorf("%s: %w: %s checksum matches neither committed nor pending revision", RevFileName, ErrInvalidFile, FileName)
		}
	} else if diskHash == rf.BlocksSHA256 {
		l.rev = committedRev
	} else {
		if !opts.AllowLegacyBlocksMutation {
			return nil, fmt.Errorf("%s: %w: %s checksum does not match committed blocks_rev %d", RevFileName, ErrInvalidFile, FileName, committedRev)
		}
		// Supported rollback to an older binary mutated blocks.json outside blocks-rev.json: advance strictly past committedRev.
		if committedRev == math.MaxUint64 {
			return nil, fmt.Errorf("%s: %w: revision overflow", RevFileName, ErrInvalidFile)
		}
		l.rev = committedRev + 1
		needsRewrite = true
	}
	l.blocksSHA256 = diskHash
	if needsRewrite {
		if err := l.persistRev(revFile{BlocksRev: strconv.FormatUint(l.rev, 10), BlocksSHA256: l.blocksSHA256}); err != nil {
			return nil, err
		}
	}
	return l, nil
}

func (l *List) persistRev(rf revFile) error {
	b, err := marshalRevFile(rf)
	if err != nil {
		return err
	}
	return store.WriteAtomic(l.revPath, b)
}

// Start blocks agentID, or with instanceID one run under it, for Duration
// from now. A block in force starts over.
func (l *List) Start(agentID, instanceID string) (Block, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now().UTC().Truncate(time.Second)
	b := Block{AgentID: agentID, InstanceID: instanceID, StartedAt: now, EndsAt: now.Add(Duration)}
	if err := l.write(append(l.withoutAt(now, agentID, instanceID), b)); err != nil {
		return Block{}, err
	}
	nextRecent := append(l.recentInWindow(now), b)
	l.saveRecent(nextRecent)
	if l.onStart != nil {
		l.onStart(agentID, instanceID)
	}
	return b, nil
}

// OnStart sets fn to run each time a block starts. Set it before the list
// serves anyone. fn must not call the list.
func (l *List) OnStart(fn func(agentID, instanceID string)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.onStart = fn
}

// Lift ends the block Start made, if it is in force, and reports whether it was.
// The lifted block's start episode stays in recent for RecentRetention so the
// gate still revokes grants created before the block started.
func (l *List) Lift(agentID, instanceID string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.uncertain {
		return false, ErrUncertain
	}
	now := l.now().UTC().Truncate(time.Second)
	active := l.inForceAt(now)
	idx := slices.IndexFunc(active, func(b Block) bool { return b.is(agentID, instanceID) })
	if idx < 0 {
		return false, nil
	}
	lifted := active[idx]
	if err := l.write(l.withoutAt(now, agentID, instanceID)); err != nil {
		return false, err
	}
	nextRecent := l.recentInWindow(now)
	if !slices.ContainsFunc(nextRecent, func(r Block) bool {
		return r.is(lifted.AgentID, lifted.InstanceID) && r.StartedAt.Equal(lifted.StartedAt)
	}) {
		nextRecent = append(nextRecent, lifted)
	}
	l.saveRecent(nextRecent)
	return true, nil
}

func (l *List) saveRecent(next []Block) {
	slices.SortFunc(next, func(a, b Block) int {
		if a.StartedAt.Before(b.StartedAt) {
			return -1
		}
		if b.StartedAt.Before(a.StartedAt) {
			return 1
		}
		return cmp.Or(strings.Compare(a.AgentID, b.AgentID), strings.Compare(a.InstanceID, b.InstanceID))
	})
	l.recent = next
	if data, err := json.MarshalIndent(recentFile{Recent: next}, "", "  "); err == nil {
		_ = store.WriteAtomic(l.recentPath, append(data, '\n'))
	}
}

// Recent lists recent block episodes started within RecentRetention (including
// blocks that were already lifted), sorted by started_at, agent_id, instance_id.
func (l *List) Recent() []Block {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.recentInWindow(l.now())
}

func (l *List) recentInWindow(now time.Time) []Block {
	cutoff := now.Add(-RecentRetention)
	out := make([]Block, 0, len(l.recent))
	for _, b := range l.recent {
		if b.StartedAt.After(cutoff) {
			out = append(out, b)
		}
	}
	slices.SortFunc(out, func(a, b Block) int {
		if a.StartedAt.Before(b.StartedAt) {
			return -1
		}
		if b.StartedAt.Before(a.StartedAt) {
			return 1
		}
		return cmp.Or(strings.Compare(a.AgentID, b.AgentID), strings.Compare(a.InstanceID, b.InstanceID))
	})
	return out
}

// Err reports ErrUncertain while a prior block-file write's durability is unknown.
func (l *List) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.uncertain {
		return ErrUncertain
	}
	return nil
}

// Until is when agentID's block ends, or the block of instanceID's group
// (fw:<tok>:g_<group>/*) or exact instance, the latest of all matching blocks;
// ok is false while none is in force. While a write outcome is uncertain, Until
// evaluates the conservative union of prior committed and pending blocks so an
// ambiguous Start blocks immediately and an ambiguous Lift never widens admission.
func (l *List) Until(agentID, instanceID string) (until time.Time, ok bool) {
	return l.UntilAny(agentID, instanceID)
}

// UntilAny checks agentID against one or more instanceIDs (e.g. a session's own
// instance_id plus any ancestor instances) and returns the latest matching end.
func (l *List) UntilAny(agentID string, instanceIDs ...string) (until time.Time, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	src := l.blocks
	if l.uncertain {
		src = l.enforced
	}
	for _, b := range inForceFrom(src, l.now()) {
		if b.AgentID != agentID {
			continue
		}
		matched := b.InstanceID == ""
		if !matched {
			groupSelectorTarget := store.GroupOfBlockSelector(b.InstanceID)
			for _, id := range instanceIDs {
				if id == "" {
					continue
				}
				if groupSelectorTarget != "" {
					if grp := store.GroupOfInstance(id); grp != "" && grp == groupSelectorTarget {
						matched = true
						break
					}
				} else if b.InstanceID == id {
					matched = true
					break
				}
			}
		}
		if matched && b.EndsAt.After(until) {
			until, ok = b.EndsAt, true
		}
	}
	return until, ok
}

// Active lists the blocks in force, by agent id, then instance id. While a
// write outcome is uncertain, Active returns the conservative enforcement union.
func (l *List) Active() []Block {
	l.mu.Lock()
	defer l.mu.Unlock()
	src := l.blocks
	if l.uncertain {
		src = l.enforced
	}
	return inForceFrom(src, l.now())
}

// ActiveWithRev returns the blocks in force at l.now() and the current
// committed monotonic block-list revision from one lock acquisition, or
// ErrUncertain while a prior write's disk durability is unknown.
func (l *List) ActiveWithRev() ([]Block, uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.uncertain {
		return nil, 0, ErrUncertain
	}
	return inForceFrom(l.blocks, l.now()), l.rev, nil
}

// ActiveWithRevAt returns the blocks in force at the caller-supplied
// observation time now and the current committed monotonic revision from one
// lock acquisition so VaultStateSnapshot evaluates all expiring projections at
// one common timestamp, or ErrUncertain while a prior write's durability is
// unknown.
func (l *List) ActiveWithRevAt(now time.Time) ([]Block, uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.uncertain {
		return nil, 0, ErrUncertain
	}
	return inForceFrom(l.blocks, now), l.rev, nil
}

// Rev returns the current committed monotonic block-list revision.
func (l *List) Rev() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rev
}

func (l *List) inForceAt(now time.Time) []Block {
	return inForceFrom(l.blocks, now)
}

func inForceFrom(src []Block, now time.Time) []Block {
	out := []Block{}
	for _, b := range src {
		if now.Before(b.EndsAt) {
			out = append(out, b)
		}
	}
	slices.SortFunc(out, func(a, b Block) int {
		return cmp.Or(strings.Compare(a.AgentID, b.AgentID), strings.Compare(a.InstanceID, b.InstanceID))
	})
	return out
}

// conservativeUnion returns the union of blocks in a and b, keeping the later
// EndsAt for matching (AgentID, InstanceID), so live admission never drops a
// prior block on an ambiguous Lift and immediately enforces a new block on an
// ambiguous Start.
func conservativeUnion(a, b []Block) []Block {
	out := make([]Block, 0, len(a)+len(b))
	add := func(cand Block) {
		for i := range out {
			if out[i].is(cand.AgentID, cand.InstanceID) {
				if cand.EndsAt.After(out[i].EndsAt) {
					out[i] = cand
				}
				return
			}
		}
		out = append(out, cand)
	}
	for _, bl := range a {
		add(bl)
	}
	for _, bl := range b {
		add(bl)
	}
	slices.SortFunc(out, func(x, y Block) int {
		return cmp.Or(strings.Compare(x.AgentID, y.AgentID), strings.Compare(x.InstanceID, y.InstanceID))
	})
	return out
}

// withoutAt is the blocks in force at now minus the one Start made for agentID
// and instanceID.
func (l *List) withoutAt(now time.Time, agentID, instanceID string) []Block {
	return slices.DeleteFunc(l.inForceAt(now), func(b Block) bool { return b.is(agentID, instanceID) })
}

// write persists next with a 2-phase write-ahead intent in blocks-rev.json so
// blocks.json keeps its exact v0.10.0 schema while revision advancement stays
// crash-consistent with the durable block write.
func (l *List) write(next []Block) error {
	if l.uncertain {
		return ErrUncertain
	}
	if l.rev == math.MaxUint64 {
		return errors.New("blocks revision overflow")
	}
	nextData, err := json.MarshalIndent(file{Blocks: next}, "", "  ")
	if err != nil {
		return err
	}
	nextData = append(nextData, '\n')
	nextHash := sha256Hex(nextData)
	nextRev := l.rev + 1

	// Phase 1: durably record write-ahead intent linking nextRev to sha256(nextData).
	if err := l.persistRev(revFile{
		BlocksRev:           strconv.FormatUint(l.rev, 10),
		BlocksSHA256:        l.blocksSHA256,
		PendingRev:          strconv.FormatUint(nextRev, 10),
		PendingBlocksSHA256: nextHash,
	}); err != nil {
		return err
	}
	if l.afterPhase1 != nil {
		if err := l.afterPhase1(); err != nil {
			return err
		}
	}

	// Phase 2: atomically write v0.10.0-compatible blocks.json.
	writeFn := store.WriteAtomic
	if l.writeBlocksFile != nil {
		writeFn = l.writeBlocksFile
	}
	if err := writeFn(l.path, nextData); err != nil {
		// Only a definite pre-rename failure (blocks.json unchanged on disk)
		// may clear the unused Phase-1 intent and retain the prior state.
		// Any other outcome — including a visible-but-unsynced post-rename
		// error where a crash can revert the directory entry, or unreadable /
		// unexpected disk bytes — preserves the Phase-1 intent on disk, keeps
		// the committed revision unchanged so uncommitted revisions are never
		// published, latches ErrUncertain so authoritative reads and further
		// mutations fail closed, and enforces conservativeUnion(l.blocks, next)
		// on live admission so an ambiguous Start blocks immediately and an
		// ambiguous Lift never widens.
		diskBytes, readErr := os.ReadFile(l.path)
		definitePreRename := (errors.Is(readErr, os.ErrNotExist) && l.blocksSHA256 == "") ||
			(readErr == nil && sha256Hex(diskBytes) == l.blocksSHA256)
		if definitePreRename {
			if clearErr := l.persistRev(revFile{
				BlocksRev:    strconv.FormatUint(l.rev, 10),
				BlocksSHA256: l.blocksSHA256,
			}); clearErr == nil {
				return err
			}
		}
		l.uncertain = true
		l.enforced = conservativeUnion(l.blocks, next)
		return fmt.Errorf("%w: %w", ErrUncertain, err)
	}
	if l.afterPhase2 != nil {
		if err := l.afterPhase2(); err != nil {
			// Phase 2 already committed blocks.json and Phase 1 durably
			// linked PendingRev to nextHash; roll in-memory state forward to
			// match what Open will recover on restart.
			l.blocks = next
			l.rev = nextRev
			l.blocksSHA256 = nextHash
			return err
		}
	}

	// Phase 3: commit nextRev and clear pending intent in blocks-rev.json.
	// Even if Phase 3 fails transiently, blocks.json + Phase-1 intent already
	// commit (next, nextRev) durably on disk and Open will roll forward to it.
	_ = l.persistRev(revFile{
		BlocksRev:    strconv.FormatUint(nextRev, 10),
		BlocksSHA256: nextHash,
	})
	l.blocks = next
	l.rev = nextRev
	l.blocksSHA256 = nextHash
	return nil
}
