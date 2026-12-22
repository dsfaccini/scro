package canaries

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	defaultFlushInterval = 2 * time.Second
	defaultWakeInterval  = time.Second
)

// WakeFunc pokes Gate's isolated canary alerts poller without carrying event data.
type WakeFunc func(ctx context.Context)

// Options configures a Manager.
type Options struct {
	DataDir       string
	Now           func() time.Time
	Logger        *slog.Logger
	Wake          WakeFunc
	WakeInterval  time.Duration
	FlushInterval time.Duration
	Blocker       Blocker
	VaultLocker   VaultLocker
	AuditLogger   AuditLogger
}

type storedIncident struct {
	Incident
	CoalesceKey string `json:"coalesce_key"`
	WindowStart string `json:"window_start"`
}

type incidentsDisk struct {
	NextSeq   uint64           `json:"next_seq"`
	Incidents []storedIncident `json:"incidents"`
	Outbox    []OutboxEvent    `json:"outbox"`
	SeenIDs   []string         `json:"seen_ids,omitempty"`
}

type canariesDisk struct {
	Tokens map[string]TokenMirror `json:"tokens"`
	Decoys []DecoyEntry           `json:"decoys"`
}

// HitInput describes a calibrated anomaly or verified active canary hit.
type HitInput struct {
	EventID    string // optional idempotency key for forwarder reports
	Kind       string
	Surface    string
	AgentID    string
	TokenID    string
	SourceKey  string
	SourceIP   string
	LocalPeer  *LocalPeerEvidence
	InstanceID string // verified fw:<tok>:g_<group>[/m_<member>] only
	Generation uint64 // decoy generation; 0 for anomaly signals
}

// Manager coordinates bounded redacted incident storage, HMAC-indexed decoys,
// token policy mirrors, and opt-in response policy enforcement.
type Manager struct {
	dataDir       string
	key           []byte
	incidentsPath string
	canariesPath  string
	now           func() time.Time
	log           *slog.Logger
	wakeFn        WakeFunc
	wakeInterval  time.Duration
	flushInterval time.Duration
	policy        *PolicyExecutor

	mu             sync.Mutex
	nextSeq        uint64
	incidents      []storedIncident
	outbox         []OutboxEvent
	seenIDs        []string
	seenSet        map[string]struct{}
	tokens         map[string]TokenMirror
	decoys         []DecoyEntry
	dirtyIncidents bool
	dirtyCanaries  bool
	lastWakeAt     time.Time
	wakePending    bool
	closed         bool

	flushCh chan struct{}
	wakeCh  chan struct{}
	stopCh  chan struct{}
	wg      sync.WaitGroup

	// Aggregate non-incident diagnostic counters (atomic so refusal path stays lock-free).
	diagExpiredKeyProof        atomic.Uint64
	diagUnboundKeyProof        atomic.Uint64
	diagUnknownToken           atomic.Uint64
	diagExpiredToken           atomic.Uint64
	diagFirstUseLocked         atomic.Uint64
	diagUnknownForwarderSecret atomic.Uint64
	diagNonConnectProbe        atomic.Uint64
	diagDroppedCoalesced       atomic.Uint64
}

// Open opens or initializes canary-meta.key, security-incidents.json, and
// canaries.json inside dataDir.
func Open(o Options) (*Manager, error) {
	if o.DataDir == "" {
		return nil, errors.New("canaries: DataDir is required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.WakeInterval <= 0 {
		o.WakeInterval = defaultWakeInterval
	}
	if o.FlushInterval <= 0 {
		o.FlushInterval = defaultFlushInterval
	}
	if err := os.MkdirAll(o.DataDir, 0o700); err != nil {
		return nil, err
	}
	key, err := LoadOrCreateMetaKey(o.DataDir)
	if err != nil {
		return nil, err
	}
	m := &Manager{
		dataDir:       o.DataDir,
		key:           key,
		incidentsPath: filepath.Join(o.DataDir, IncidentsFile),
		canariesPath:  filepath.Join(o.DataDir, CanariesFile),
		now:           o.Now,
		log:           o.Logger,
		wakeFn:        o.Wake,
		wakeInterval:  o.WakeInterval,
		flushInterval: o.FlushInterval,
		policy: &PolicyExecutor{
			Blocker: o.Blocker,
			Vault:   o.VaultLocker,
			Audit:   o.AuditLogger,
			Now:     o.Now,
			Logger:  o.Logger,
		},
		seenSet: map[string]struct{}{},
		tokens:  map[string]TokenMirror{},
		flushCh: make(chan struct{}, 1),
		wakeCh:  make(chan struct{}, 1),
		stopCh:  make(chan struct{}),
	}
	var incDisk incidentsDisk
	found, err := readSignedFile(m.incidentsPath, m.key, incidentsFileDomain, &incDisk)
	if err != nil {
		return nil, err
	}
	if found {
		m.nextSeq = incDisk.NextSeq
		m.incidents = incDisk.Incidents
		m.outbox = incDisk.Outbox
		m.seenIDs = incDisk.SeenIDs
		for _, id := range m.seenIDs {
			m.seenSet[id] = struct{}{}
		}
	}
	var canDisk canariesDisk
	foundCan, err := readSignedFile(m.canariesPath, m.key, canariesFileDomain, &canDisk)
	if err != nil {
		return nil, err
	}
	if foundCan {
		if canDisk.Tokens != nil {
			m.tokens = canDisk.Tokens
		}
		m.decoys = canDisk.Decoys
	}
	m.wg.Add(1)
	go m.bgLoop()
	return m, nil
}

// SetExecutor wires policy dependencies constructed after Manager.Open.
func (m *Manager) SetExecutor(blocker Blocker, locker VaultLocker, auditLog AuditLogger) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policy.Blocker = blocker
	m.policy.Vault = locker
	m.policy.Audit = auditLog
}

// SetWake sets the debounced Gate wake callback.
func (m *Manager) SetWake(fn WakeFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.wakeFn = fn
}

// Key returns a copy of canary-meta.key.
func (m *Manager) Key() []byte {
	out := make([]byte, len(m.key))
	copy(out, m.key)
	return out
}

func (m *Manager) bgLoop() {
	defer m.wg.Done()
	flushTimer := time.NewTimer(m.flushInterval)
	defer flushTimer.Stop()
	wakeTimer := time.NewTimer(m.wakeInterval)
	defer wakeTimer.Stop()
	stopTimer := func(t *time.Timer) {
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
	}
	stopTimer(flushTimer)
	stopTimer(wakeTimer)
	flushArmed := false
	wakeArmed := false
	for {
		select {
		case <-m.stopCh:
			_ = m.Flush()
			return
		case <-m.flushCh:
			if !flushArmed {
				flushTimer.Reset(m.flushInterval)
				flushArmed = true
			}
		case <-flushTimer.C:
			flushArmed = false
			if err := m.Flush(); err != nil {
				m.log.Warn("canaries: background flush failed", "err", err)
			}
		case <-m.wakeCh:
			m.mu.Lock()
			since := m.now().Sub(m.lastWakeAt)
			if since >= m.wakeInterval {
				m.lastWakeAt = m.now()
				m.wakePending = false
				fn := m.wakeFn
				m.mu.Unlock()
				if fn != nil {
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					fn(ctx)
					cancel()
				}
			} else {
				m.wakePending = true
				wait := m.wakeInterval - since
				m.mu.Unlock()
				if !wakeArmed {
					wakeTimer.Reset(wait)
					wakeArmed = true
				}
			}
		case <-wakeTimer.C:
			wakeArmed = false
			m.mu.Lock()
			if m.wakePending {
				m.lastWakeAt = m.now()
				m.wakePending = false
				fn := m.wakeFn
				m.mu.Unlock()
				if fn != nil {
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					fn(ctx)
					cancel()
				}
			} else {
				m.mu.Unlock()
			}
		}
	}
}

// Close stops background workers and synchronously flushes any dirty state.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	close(m.stopCh)
	m.mu.Unlock()
	m.wg.Wait()
	return m.Flush()
}

// Flush persists dirty incident or canary state atomically under canary-meta.key.
func (m *Manager) Flush() error {
	m.mu.Lock()
	incDirty := m.dirtyIncidents
	canDirty := m.dirtyCanaries
	var incCopy incidentsDisk
	if incDirty {
		incCopy = incidentsDisk{
			NextSeq:   m.nextSeq,
			Incidents: append([]storedIncident(nil), m.incidents...),
			Outbox:    append([]OutboxEvent(nil), m.outbox...),
			SeenIDs:   append([]string(nil), m.seenIDs...),
		}
		m.dirtyIncidents = false
	}
	var canCopy canariesDisk
	if canDirty {
		toks := make(map[string]TokenMirror, len(m.tokens))
		for k, v := range m.tokens {
			toks[k] = v
		}
		canCopy = canariesDisk{
			Tokens: toks,
			Decoys: append([]DecoyEntry(nil), m.decoys...),
		}
		m.dirtyCanaries = false
	}
	m.mu.Unlock()

	var errs []error
	if incDirty {
		if err := writeSignedFile(m.incidentsPath, m.key, incidentsFileDomain, incCopy); err != nil {
			m.mu.Lock()
			m.dirtyIncidents = true
			m.mu.Unlock()
			errs = append(errs, err)
		}
	}
	if canDirty {
		if err := writeSignedFile(m.canariesPath, m.key, canariesFileDomain, canCopy); err != nil {
			m.mu.Lock()
			m.dirtyCanaries = true
			m.mu.Unlock()
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) scheduleFlush() {
	select {
	case m.flushCh <- struct{}{}:
	default:
	}
}

func (m *Manager) scheduleWake() {
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

// Diagnostic counter helpers (lock-free on CONNECT refusal path).
func (m *Manager) IncExpiredKeyProof()        { m.diagExpiredKeyProof.Add(1) }
func (m *Manager) IncUnboundKeyProof()        { m.diagUnboundKeyProof.Add(1) }
func (m *Manager) IncUnknownToken()           { m.diagUnknownToken.Add(1) }
func (m *Manager) IncExpiredToken()           { m.diagExpiredToken.Add(1) }
func (m *Manager) IncFirstUseLocked()         { m.diagFirstUseLocked.Add(1) }
func (m *Manager) IncUnknownForwarderSecret() { m.diagUnknownForwarderSecret.Add(1) }
func (m *Manager) IncNonConnectProbe()        { m.diagNonConnectProbe.Add(1) }

// Diagnostics returns a snapshot of aggregate non-incident diagnostic counters.
func (m *Manager) Diagnostics() Diagnostics {
	return Diagnostics{
		ExpiredKeyProof:        m.diagExpiredKeyProof.Load(),
		UnboundKeyProof:        m.diagUnboundKeyProof.Load(),
		UnknownToken:           m.diagUnknownToken.Load(),
		ExpiredToken:           m.diagExpiredToken.Load(),
		FirstUseLocked:         m.diagFirstUseLocked.Load(),
		UnknownForwarderSecret: m.diagUnknownForwarderSecret.Load(),
		NonConnectProbe:        m.diagNonConnectProbe.Load(),
		DroppedCoalesced:       m.diagDroppedCoalesced.Load(),
	}
}

// RecordAnomaly records a calibrated anomaly signal without blocking or locking.
// Zero synchronous disk fsync or network call runs on this path.
func (m *Manager) RecordAnomaly(kind, surface, agentID, tokenID, sourceKey, sourceIP string) {
	if kind != KindAnomalyKeyProof && kind != KindAnomalySourceCIDR {
		return
	}
	_, _ = m.RecordHit(HitInput{
		Kind:      kind,
		Surface:   surface,
		AgentID:   strings.ToLower(agentID),
		TokenID:   tokenID,
		SourceKey: sourceKey,
		SourceIP:  sourceIP,
	})
}

// RecordHit records a calibrated anomaly or verified active canary hit with
// 10-minute coalescing and per-agent/total cardinality bounds. Policy
// enforcement completes before inserting or exposing the incident/outbox event
// so readers never observe a transient "alert" disposition on an enforced hit.
// Returns the updated incident and whether a duplicate event_id was ignored.
func (m *Manager) RecordHit(in HitInput) (Incident, bool) {
	now := m.now().UTC().Truncate(time.Second)
	nowStr := formatUTCSeconds(now)
	agentID := strings.ToLower(in.AgentID)
	coalesceKey := ComputeMAC(m.key, "scro/v1/coalesce\x00", []byte(in.Kind+"\x00"+agentID+"\x00"+in.SourceKey))

	m.mu.Lock()
	if in.EventID != "" {
		if _, dup := m.seenSet[in.EventID]; dup {
			m.mu.Unlock()
			return Incident{}, true
		}
		m.rememberEventIDLocked(in.EventID)
	}
	m.pruneExpiredIncidentsLocked(now)

	var tokenPolicy string
	var currentGen uint64
	if tm, ok := m.tokens[in.TokenID]; ok {
		tokenPolicy = tm.CanaryPolicy
		currentGen = tm.TokenGeneration
	}

	idx := slices.IndexFunc(m.incidents, func(si storedIncident) bool {
		return si.CoalesceKey == coalesceKey
	})
	incidentID := randomPrefixedHex("inc_", 16)
	needEnforce := true
	if idx >= 0 {
		si := m.incidents[idx]
		incidentID = si.IncidentID
		ws, ok := parseUTCSeconds(si.WindowStart)
		inWindow := ok && now.Sub(ws) < CoalesceWindow
		needEnforce = !inWindow || isDecoyKind(in.Kind)
	}
	policy := m.policy
	m.mu.Unlock()

	// Enforce response policy outside m.mu (serialized per (agentID, selector))
	// so block/vault callbacks never deadlock and the final disposition is
	// persisted atomically with the incident and outbox event.
	disposition := DispositionAlert
	if policy != nil && needEnforce {
		if d := policy.Enforce(in, incidentID, tokenPolicy, currentGen); d != "" {
			disposition = d
		}
	}

	m.mu.Lock()
	idx = slices.IndexFunc(m.incidents, func(si storedIncident) bool {
		return si.CoalesceKey == coalesceKey
	})
	var outInc Incident
	enqueued := false
	if idx >= 0 {
		si := &m.incidents[idx]
		ws, ok := parseUTCSeconds(si.WindowStart)
		inWindow := ok && now.Sub(ws) < CoalesceWindow
		si.HitCount++
		si.LastOccurredAt = nowStr
		if in.SourceIP != "" {
			si.SourceIP = in.SourceIP
		}
		if in.LocalPeer != nil {
			si.LocalPeer = clonePeer(in.LocalPeer)
		}
		if needEnforce && disposition != "" {
			si.Disposition = disposition
		}
		if !inWindow {
			si.WindowStart = nowStr
			si.WindowSeq++
			si.AcknowledgedAt = ""
			enqueued = m.appendOutboxLocked(si.Incident, nowStr)
		} else {
			m.diagDroppedCoalesced.Add(1)
		}
		outInc = si.Incident
		m.dirtyIncidents = true
	} else {
		if !m.evictForInsertLocked(agentID, in.Kind) {
			m.diagDroppedCoalesced.Add(1)
			m.mu.Unlock()
			return Incident{}, false
		}
		inc := storedIncident{
			Incident: Incident{
				IncidentID:      incidentID,
				Kind:            in.Kind,
				Surface:         in.Surface,
				AgentID:         agentID,
				TokenID:         in.TokenID,
				FirstOccurredAt: nowStr,
				LastOccurredAt:  nowStr,
				HitCount:        1,
				WindowSeq:       1,
				Disposition:     disposition,
				SourceIP:        in.SourceIP,
				LocalPeer:       clonePeer(in.LocalPeer),
			},
			CoalesceKey: coalesceKey,
			WindowStart: nowStr,
		}
		m.incidents = append(m.incidents, inc)
		enqueued = m.appendOutboxLocked(inc.Incident, nowStr)
		outInc = inc.Incident
		m.dirtyIncidents = true
	}
	m.mu.Unlock()

	m.scheduleFlush()
	if enqueued {
		m.scheduleWake()
	}
	return outInc, false
}

func isDecoyKind(kind string) bool {
	return kind == KindCanaryForwarderToken || kind == KindCanaryProxyToken || kind == KindCanaryPlaceholder
}

func clonePeer(p *LocalPeerEvidence) *LocalPeerEvidence {
	if p == nil {
		return nil
	}
	cp := LocalPeerEvidence{ExecutablePath: p.ExecutablePath}
	if p.UID != nil {
		u := *p.UID
		cp.UID = &u
	}
	if p.PID != nil {
		pid := *p.PID
		cp.PID = &pid
	}
	return &cp
}

func (m *Manager) rememberEventIDLocked(id string) {
	m.seenSet[id] = struct{}{}
	m.seenIDs = append(m.seenIDs, id)
	for len(m.seenIDs) > MaxOfflineReportsSeen {
		old := m.seenIDs[0]
		m.seenIDs = m.seenIDs[1:]
		delete(m.seenSet, old)
	}
}

func (m *Manager) appendOutboxLocked(inc Incident, occurredAt string) bool {
	incomingDecoy := isDecoyKind(inc.Kind)
	if len(m.outbox) >= MaxOutboxEvents {
		evictIdx := -1
		// Always prefer evicting the oldest anomaly.* event so anomaly floods
		// never evict unpolled canary.* outbox events.
		for i, existing := range m.outbox {
			if !isDecoyKind(existing.Kind) {
				evictIdx = i
				break
			}
		}
		if evictIdx < 0 {
			if !incomingDecoy {
				m.diagDroppedCoalesced.Add(1)
				return false
			}
			evictIdx = 0
		}
		m.outbox = append(m.outbox[:evictIdx], m.outbox[evictIdx+1:]...)
	}
	m.nextSeq++
	ev := OutboxEvent{
		EventSeq:        strconv.FormatUint(m.nextSeq, 10),
		EventID:         randomPrefixedHex("evt_", 16),
		IncidentID:      inc.IncidentID,
		WindowSeq:       strconv.Itoa(inc.WindowSeq),
		Kind:            inc.Kind,
		Surface:         inc.Surface,
		AgentID:         inc.AgentID,
		TokenID:         inc.TokenID,
		FirstOccurredAt: inc.FirstOccurredAt,
		LastOccurredAt:  inc.LastOccurredAt,
		HitCount:        inc.HitCount,
		Disposition:     inc.Disposition,
		OccurredAt:      occurredAt,
	}
	m.outbox = append(m.outbox, ev)
	return true
}

func (m *Manager) pruneExpiredIncidentsLocked(now time.Time) {
	cutoff := now.Add(-IncidentRetention)
	m.incidents = slices.DeleteFunc(m.incidents, func(si storedIncident) bool {
		t, ok := parseUTCSeconds(si.LastOccurredAt)
		return ok && t.Before(cutoff)
	})
}

func (m *Manager) evictForInsertLocked(agentID, incomingKind string) bool {
	agentCount := 0
	for _, si := range m.incidents {
		if si.AgentID == agentID {
			agentCount++
		}
	}
	for agentCount >= MaxIncidentsPerAgent {
		idx := oldestIncidentIndex(m.incidents, agentID, incomingKind)
		if idx < 0 {
			return false
		}
		m.incidents = append(m.incidents[:idx], m.incidents[idx+1:]...)
		agentCount--
	}
	for len(m.incidents) >= MaxIncidentsTotal {
		idx := oldestIncidentIndex(m.incidents, "", incomingKind)
		if idx < 0 {
			return false
		}
		m.incidents = append(m.incidents[:idx], m.incidents[idx+1:]...)
	}
	return true
}

// oldestIncidentIndex returns the eviction victim index: prefers acknowledged
// incidents before unacknowledged ones, then anomaly.* before canary.* among
// unacknowledged incidents, oldest LastOccurredAt first. Never lets an
// anomaly.* flood evict an unacknowledged canary.* incident.
func oldestIncidentIndex(items []storedIncident, filterAgent, incomingKind string) int {
	incomingIsDecoy := isDecoyKind(incomingKind)
	best := -1
	var bestRank int
	var bestTime time.Time
	for i, si := range items {
		if filterAgent != "" && si.AgentID != filterAgent {
			continue
		}
		ack := si.AcknowledgedAt != ""
		decoy := isDecoyKind(si.Kind)
		if !incomingIsDecoy && !ack && decoy {
			// Protect unacknowledged canary.* incidents from anomaly.* floods.
			continue
		}
		// Lower rank is evicted first: 0=acknowledged, 1=unacked anomaly, 2=unacked canary.
		rank := 0
		if !ack {
			if decoy {
				rank = 2
			} else {
				rank = 1
			}
		}
		t, _ := parseUTCSeconds(si.LastOccurredAt)
		if best < 0 || rank < bestRank || (rank == bestRank && t.Before(bestTime)) {
			best = i
			bestRank = rank
			bestTime = t
		}
	}
	return best
}

// ReadEvents returns up to limit outbox events strictly after afterSeq.
func (m *Manager) ReadEvents(afterSeq uint64, limit int) []OutboxEvent {
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]OutboxEvent, 0, min(limit, len(m.outbox)))
	for _, ev := range m.outbox {
		seq, err := strconv.ParseUint(ev.EventSeq, 10, 64)
		if err != nil || seq <= afterSeq {
			continue
		}
		out = append(out, ev)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// Incidents returns all retained redacted incidents, unacknowledged first,
// then newest LastOccurredAt first.
func (m *Manager) Incidents() []Incident {
	now := m.now().UTC()
	m.mu.Lock()
	m.pruneExpiredIncidentsLocked(now)
	out := make([]Incident, len(m.incidents))
	for i, si := range m.incidents {
		cp := si.Incident
		cp.LocalPeer = clonePeer(si.LocalPeer)
		out[i] = cp
	}
	m.mu.Unlock()
	slices.SortFunc(out, func(a, b Incident) int {
		aAck := a.AcknowledgedAt != ""
		bAck := b.AcknowledgedAt != ""
		if aAck != bAck {
			if !aAck {
				return -1
			}
			return 1
		}
		return cmp.Or(strings.Compare(b.LastOccurredAt, a.LastOccurredAt), strings.Compare(a.IncidentID, b.IncidentID))
	})
	return out
}

// AckIncident marks incidentID acknowledged and persists immediately.
func (m *Manager) AckIncident(incidentID string) (Incident, error) {
	nowStr := formatUTCSeconds(m.now())
	m.mu.Lock()
	idx := slices.IndexFunc(m.incidents, func(si storedIncident) bool {
		return si.IncidentID == incidentID
	})
	if idx < 0 {
		m.mu.Unlock()
		return Incident{}, ErrNotFound
	}
	m.incidents[idx].AcknowledgedAt = nowStr
	out := m.incidents[idx].Incident
	out.LocalPeer = clonePeer(m.incidents[idx].LocalPeer)
	m.dirtyIncidents = true
	m.mu.Unlock()
	if err := m.Flush(); err != nil {
		return out, fmt.Errorf("canaries: persist ack: %w", err)
	}
	return out, nil
}

// SyncTokenMirror updates the mirrored policy and generation for tokenID in
// canaries.json. It persists immediately so policy reads stay coherent while
// locked.
func (m *Manager) SyncTokenMirror(tokenID, agentID, canaryPolicy string) error {
	if err := store.ValidateCanaryPolicy(canaryPolicy); err != nil {
		return err
	}
	eff := store.EffectiveCanaryPolicy(canaryPolicy)
	m.mu.Lock()
	cur := m.tokens[tokenID]
	if cur.TokenGeneration == 0 {
		cur.TokenGeneration = 1
	}
	cur.TokenID = tokenID
	cur.AgentID = strings.ToLower(agentID)
	cur.CanaryPolicy = eff
	m.tokens[tokenID] = cur
	m.dirtyCanaries = true
	m.mu.Unlock()
	return m.Flush()
}

// BumpTokenGeneration increments a token's generation (on rotation), retires
// all prior non-retired decoys for that token, and returns the new generation.
func (m *Manager) BumpTokenGeneration(tokenID, agentID, canaryPolicy string) (uint64, error) {
	eff := store.EffectiveCanaryPolicy(canaryPolicy)
	if err := store.ValidateCanaryPolicy(eff); err != nil {
		return 0, err
	}
	nowStr := formatUTCSeconds(m.now())
	m.mu.Lock()
	cur := m.tokens[tokenID]
	if cur.TokenGeneration == 0 {
		cur.TokenGeneration = 1
	}
	cur.TokenID = tokenID
	cur.AgentID = strings.ToLower(agentID)
	cur.CanaryPolicy = eff
	cur.TokenGeneration++
	gen := cur.TokenGeneration
	m.tokens[tokenID] = cur
	for i := range m.decoys {
		if m.decoys[i].TokenID == tokenID && m.decoys[i].State != StateRetired {
			m.decoys[i].State = StateRetired
			m.decoys[i].RetiredAt = nowStr
		}
	}
	m.dirtyCanaries = true
	m.mu.Unlock()
	if err := m.Flush(); err != nil {
		return gen, err
	}
	return gen, nil
}

// TokenMirror returns the mirrored metadata for tokenID.
func (m *Manager) TokenMirror(tokenID string) (TokenMirror, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tm, ok := m.tokens[tokenID]
	return tm, ok
}

// AllTokenMirrors returns all mirrored token policies sorted by token_id.
func (m *Manager) AllTokenMirrors() []TokenMirror {
	m.mu.Lock()
	out := make([]TokenMirror, 0, len(m.tokens))
	for _, tm := range m.tokens {
		out = append(out, tm)
	}
	m.mu.Unlock()
	slices.SortFunc(out, func(a, b TokenMirror) int {
		return strings.Compare(a.TokenID, b.TokenID)
	})
	return out
}

// DecoySummaries returns public non-secret metadata for all non-pruned decoys.
func (m *Manager) DecoySummaries() []PublicDecoySummary {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]PublicDecoySummary, 0, len(m.decoys))
	for _, d := range m.decoys {
		health := d.Health
		if health == "" {
			health = HealthUnknown
		}
		out = append(out, PublicDecoySummary{
			CanaryID:   d.CanaryID,
			TokenID:    d.TokenID,
			AgentID:    d.AgentID,
			Surface:    d.Surface,
			State:      d.State,
			Generation: d.Generation,
			Health:     health,
			CreatedAt:  d.CreatedAt,
			RetiredAt:  d.RetiredAt,
		})
	}
	return out
}
