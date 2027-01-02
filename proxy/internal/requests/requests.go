// Package requests keeps the request record of each authorize call in memory,
// for the vault page to check an approval against (docs/seam.md §5, "What the
// proxy process holds for the vault page"). It does no I/O and logs nothing: a
// record holds a query string and header values.
package requests

import (
	"container/heap"
	"container/list"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/sigv4"
)

const (
	// TTL is how long a record lives from its call, before the gate timeout
	// New adds (gate D56): a pending approval lives 1 h from its creation,
	// which comes during the call.
	TTL = time.Hour
	// MaxRecords bounds the table by count: one gated call a second for the
	// whole hour, several times over, so an approval's record outlives the
	// calls that follow it.
	MaxRecords = 16384
	// MaxBytes bounds the table by the summed size of its records. A record's
	// URL and header values come from one request head, at most 64 KiB on the
	// proxy listener, so the count alone would allow a gigabyte.
	MaxBytes = 32 << 20

	// recordOverhead is what size adds per record for its fixed members.
	recordOverhead = 256
)

// Record is one authorize call without its body, body SHA-256 and credential
// stamps: every other member of the call (docs/seam.md §1), with URL byte for
// byte as sent upstream, plus the body HMAC.
type Record struct {
	RequestID     string
	Gate          string
	AgentID       string
	InstanceID    string
	DisplayHint   string
	AgentAddr     string
	CredentialIDs []string
	Method        string
	URL           string
	Headers       map[string]string
	BodyHMAC      string
	BodyTruncated bool
	// Signing is the call's signing, nil off the sigv4 host table.
	Signing *sigv4.Signing
}

func (r Record) size() int {
	n := recordOverhead + len(r.RequestID) + len(r.Gate) + len(r.AgentID) + len(r.InstanceID) + len(r.DisplayHint) + len(r.AgentAddr) + len(r.Method) + len(r.URL) + len(r.BodyHMAC)
	if r.Signing != nil {
		n += len(r.Signing.Service) + len(r.Signing.Region) + len(r.Signing.ServiceModel)
	}
	for _, id := range r.CredentialIDs {
		n += len(id)
	}
	for k, v := range r.Headers {
		n += len(k) + len(v)
	}
	return n
}

func (r Record) clone() Record {
	r.CredentialIDs = slices.Clone(r.CredentialIDs)
	r.Headers = maps.Clone(r.Headers)
	if r.Signing != nil {
		s := *r.Signing
		r.Signing = &s
	}
	return r
}

// State is whether the authorize call still waits for the gate process, and
// once it returned, whether a pending approval names it.
type State int

const (
	// Held: the call is out and its answer has not come.
	Held State = iota
	// Answered: the call returned an error or a deny that no pending approval
	// names.
	Answered
	// Pending: the call returned a deny with pending_approval true, so a
	// pending approval names it and the vault page will read its record.
	Pending
)

// Outcome is what an authorize call returned, as Answered takes it.
type Outcome int

const (
	// OutcomeOther: an error, or a deny with pending_approval false.
	OutcomeOther Outcome = iota
	// OutcomeAllow: an allow. It consumed its approval or had none, so no
	// pending approval needs the record, and it leaves the table.
	OutcomeAllow
	// OutcomePending: a deny with pending_approval true.
	OutcomePending
)

// ErrIllegalTransition is returned for a transition the state machine does not have.
var ErrIllegalTransition = errors.New("requests: illegal transition")

// next is the state machine: held → answered or held → pending. An allow
// takes held → answered, and the table then drops the record.
func (s State) next(to State) (State, error) {
	if s == Held && (to == Answered || to == Pending) {
		return to, nil
	}
	return s, ErrIllegalTransition
}

// protected reports whether eviction spares s while it can: a held call, or
// one a pending approval names.
func (s State) protected() bool {
	return s == Held || s == Pending
}

// Entry is a record with when its call went out and whether it is still held.
type Entry struct {
	Record
	ArrivedAt time.Time
	State     State
}

// entryNode wraps an Entry with its insertion-order list element, wall-clock
// expiry heap index, and optional suspend-aware monotonic arrival timestamp.
type entryNode struct {
	entry       Entry
	listEl      *list.Element
	wallIdx     int
	arrivedCont time.Duration
	hasCont     bool
}

type entryWallHeap []*entryNode

func (h entryWallHeap) Len() int           { return len(h) }
func (h entryWallHeap) Less(i, j int) bool { return h[i].entry.ArrivedAt.Before(h[j].entry.ArrivedAt) }
func (h entryWallHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].wallIdx = i
	h[j].wallIdx = j
}
func (h *entryWallHeap) Push(x any) {
	n := x.(*entryNode)
	n.wallIdx = len(*h)
	*h = append(*h, n)
}
func (h *entryWallHeap) Pop() any {
	old := *h
	i := len(old) - 1
	n := old[i]
	old[i] = nil
	n.wallIdx = -1
	*h = old[:i]
	return n
}

// RecordStatus reports whether a request record is currently held, was
// aged out by TTL in this process, or is absent (for example after a restart).
type RecordStatus int

const (
	StatusMissing RecordStatus = iota
	StatusKept
	StatusExpired
)

// Table is the bounded in-memory table of request records. It is safe for
// concurrent use.
type Table struct {
	now     func() time.Time
	contNow func() (time.Duration, bool)
	// ttl is how long a record lives from its call.
	ttl time.Duration

	mu           sync.Mutex
	order        *list.List // of *entryNode, insertion order (oldest call first)
	wallHeap     entryWallHeap
	byID         map[string]*entryNode
	bytes        int
	expiredOrder *list.List               // of string request IDs aged out by TTL in this process
	expiredByID  map[string]*list.Element // bounded to MaxRecords
}

// New returns an empty table on the clock now; nil means time.Now().Round(0). Each
// record lives TTL plus gateTimeout, SCRO_PROXY_GATE_TIMEOUT, from its call,
// so it outlives every approval the call opened: the gate opens one during
// the call, which the gate timeout bounds.
func New(now func() time.Time, gateTimeout time.Duration) *Table {
	return NewWithClocks(now, nil, gateTimeout)
}

// NewWithClocks returns an empty table using wall clock now (nil means
// time.Now().Round(0)) and an optional suspend-aware monotonic clock contNow.
// A record expires when ttl elapses on either clock, and wall-clock expiry uses
// a min-heap so a backward wall step never hides an older entry behind a newer one.
func NewWithClocks(now func() time.Time, contNow func() (time.Duration, bool), gateTimeout time.Duration) *Table {
	if now == nil {
		now = func() time.Time { return time.Now().Round(0) }
	}
	return &Table{
		now:          now,
		contNow:      contNow,
		ttl:          TTL + gateTimeout,
		order:        list.New(),
		byID:         map[string]*entryNode{},
		expiredOrder: list.New(),
		expiredByID:  map[string]*list.Element{},
	}
}

func (t *Table) readClocks() (time.Time, time.Duration, bool) {
	now := t.now().Round(0)
	if t.contNow == nil {
		return now, 0, false
	}
	cont, ok := t.contNow()
	return now, cont, ok
}

// Held records an authorize call as it goes out. It evicts records past
// their lifetime, then, until the table fits its bounds, the oldest record
// that is neither held nor pending, and once none is left the oldest of
// those. A request id already in the table, which a fresh 128-bit id never
// is, drops both records: the vault page then finds none and refuses the tap.
func (t *Table) Held(r Record) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now, cont, hasCont := t.readClocks()
	t.expireLocked(now, cont, hasCont)
	if existing, ok := t.byID[r.RequestID]; ok {
		t.removeLocked(existing)
		return
	}
	if el, ok := t.expiredByID[r.RequestID]; ok {
		t.expiredOrder.Remove(el)
		delete(t.expiredByID, r.RequestID)
	}
	n := &entryNode{
		entry:       Entry{Record: r.clone(), ArrivedAt: now, State: Held},
		wallIdx:     -1,
		arrivedCont: cont,
		hasCont:     hasCont,
	}
	n.listEl = t.order.PushBack(n)
	heap.Push(&t.wallHeap, n)
	t.byID[r.RequestID] = n
	t.bytes += n.entry.size()
	for t.order.Len() > MaxRecords || t.bytes > MaxBytes {
		t.removeLocked(t.evictableLocked())
	}
}

// evictableLocked is the oldest record that is neither held nor pending, or
// the oldest record when every one is.
func (t *Table) evictableLocked() *entryNode {
	for el := t.order.Front(); el != nil; el = el.Next() {
		n := el.Value.(*entryNode)
		if !n.entry.State.protected() {
			return n
		}
	}
	return t.order.Front().Value.(*entryNode)
}

// Answered marks the call answered with what it returned: an allow drops its
// record, a deny with pending_approval true keeps it pending, anything else
// answered. It returns ErrIllegalTransition for a call already answered, and
// an error for one not in the table.
func (t *Table) Answered(requestID string, o Outcome) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	n, ok := t.byID[requestID]
	if !ok {
		return errors.New("requests: no record of this request")
	}
	to := Answered
	if o == OutcomePending {
		to = Pending
	}
	s, err := n.entry.State.next(to)
	if err != nil {
		return err
	}
	if o == OutcomeAllow {
		t.removeLocked(n)
		return nil
	}
	n.entry.State = s
	return nil
}

// Lookup returns a copy of the record of requestID, unless it is gone: never
// recorded, answered with an allow, evicted, or past its lifetime.
func (t *Table) Lookup(requestID string) (Entry, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now, cont, hasCont := t.readClocks()
	t.expireLocked(now, cont, hasCont)
	n, ok := t.byID[requestID]
	if !ok {
		return Entry{}, false
	}
	if t.isExpiredLocked(n, now, cont, hasCont) {
		t.expireNodeLocked(n)
		return Entry{}, false
	}
	e := n.entry
	e.Record = e.Record.clone()
	return e, true
}

// Check reports whether requestID is currently held, was aged out by TTL in
// this process (without a restart), or is absent.
func (t *Table) Check(requestID string) RecordStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	now, cont, hasCont := t.readClocks()
	t.expireLocked(now, cont, hasCont)
	n, ok := t.byID[requestID]
	if !ok {
		if _, expired := t.expiredByID[requestID]; expired {
			return StatusExpired
		}
		return StatusMissing
	}
	if t.isExpiredLocked(n, now, cont, hasCont) {
		t.expireNodeLocked(n)
		return StatusExpired
	}
	return StatusKept
}

// Holds reports whether the table holds the record of requestID, as Lookup
// finds it, without copying it.
func (t *Table) Holds(requestID string) bool {
	return t.Check(requestID) == StatusKept
}

// Len is the number of records the table holds.
func (t *Table) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.order.Len()
}

func (t *Table) isExpiredLocked(n *entryNode, now time.Time, cont time.Duration, hasCont bool) bool {
	if now.Sub(n.entry.ArrivedAt) >= t.ttl {
		return true
	}
	if hasCont && n.hasCont && cont >= n.arrivedCont && cont-n.arrivedCont >= t.ttl {
		return true
	}
	return false
}

func (t *Table) expireNodeLocked(n *entryNode) {
	id := n.entry.RequestID
	t.removeLocked(n)
	if el, ok := t.expiredByID[id]; ok {
		t.expiredOrder.MoveToBack(el)
		return
	}
	el := t.expiredOrder.PushBack(id)
	t.expiredByID[id] = el
	for t.expiredOrder.Len() > MaxRecords {
		front := t.expiredOrder.Front()
		t.expiredOrder.Remove(front)
		delete(t.expiredByID, front.Value.(string))
	}
}

// expireLocked drops records past their lifetime on either the wall clock or
// the continuous clock. Wall-clock expiry pops from wallHeap so a backward NTP
// step cannot stall expiry behind an entry with a later ArrivedAt; continuous
// expiry walks insertion order because contNow is monotonically non-decreasing.
func (t *Table) expireLocked(now time.Time, cont time.Duration, hasCont bool) {
	for len(t.wallHeap) > 0 && now.Sub(t.wallHeap[0].entry.ArrivedAt) >= t.ttl {
		t.expireNodeLocked(t.wallHeap[0])
	}
	if hasCont {
		for el := t.order.Front(); el != nil; {
			next := el.Next()
			n := el.Value.(*entryNode)
			if n.hasCont {
				if cont >= n.arrivedCont && cont-n.arrivedCont < t.ttl {
					break
				}
				if cont >= n.arrivedCont {
					t.expireNodeLocked(n)
				}
			}
			el = next
		}
	}
}

func (t *Table) removeLocked(n *entryNode) {
	t.order.Remove(n.listEl)
	if n.wallIdx >= 0 {
		heap.Remove(&t.wallHeap, n.wallIdx)
	}
	delete(t.byID, n.entry.RequestID)
	t.bytes -= n.entry.size()
}
