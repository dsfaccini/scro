// Package requests keeps the request record of each authorize call in memory,
// for the vault page to check an approval against (docs/seam.md §5, "What the
// proxy process holds for the vault page"). It does no I/O and logs nothing: a
// record holds a query string and header values.
package requests

import (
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

// Table is the bounded in-memory table of request records. It is safe for
// concurrent use.
type Table struct {
	now func() time.Time
	// ttl is how long a record lives from its call.
	ttl time.Duration

	mu    sync.Mutex
	order *list.List // of *Entry, oldest first
	byID  map[string]*list.Element
	bytes int
}

// New returns an empty table on the clock now; nil means time.Now().Round(0). Each
// record lives TTL plus gateTimeout, SCRO_PROXY_GATE_TIMEOUT, from its call,
// so it outlives every approval the call opened: the gate opens one during
// the call, which the gate timeout bounds.
func New(now func() time.Time, gateTimeout time.Duration) *Table {
	if now == nil {
		now = func() time.Time { return time.Now().Round(0) }
	}
	return &Table{now: now, ttl: TTL + gateTimeout, order: list.New(), byID: map[string]*list.Element{}}
}

// Held records an authorize call as it goes out. It evicts records past
// their lifetime, then, until the table fits its bounds, the oldest record
// that is neither held nor pending, and once none is left the oldest of
// those. A request id already in the table, which a fresh 128-bit id never
// is, drops both records: the vault page then finds none and refuses the tap.
func (t *Table) Held(r Record) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now().Round(0)
	t.expireLocked(now)
	if el, ok := t.byID[r.RequestID]; ok {
		t.removeLocked(el)
		return
	}
	e := &Entry{Record: r.clone(), ArrivedAt: now, State: Held}
	t.byID[r.RequestID] = t.order.PushBack(e)
	t.bytes += e.size()
	for t.order.Len() > MaxRecords || t.bytes > MaxBytes {
		t.removeLocked(t.evictableLocked())
	}
}

// evictableLocked is the oldest record that is neither held nor pending, or
// the oldest record when every one is.
func (t *Table) evictableLocked() *list.Element {
	for el := t.order.Front(); el != nil; el = el.Next() {
		if !el.Value.(*Entry).State.protected() {
			return el
		}
	}
	return t.order.Front()
}

// Answered marks the call answered with what it returned: an allow drops its
// record, a deny with pending_approval true keeps it pending, anything else
// answered. It returns ErrIllegalTransition for a call already answered, and
// an error for one not in the table.
func (t *Table) Answered(requestID string, o Outcome) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	el, ok := t.byID[requestID]
	if !ok {
		return errors.New("requests: no record of this request")
	}
	e := el.Value.(*Entry)
	to := Answered
	if o == OutcomePending {
		to = Pending
	}
	s, err := e.State.next(to)
	if err != nil {
		return err
	}
	if o == OutcomeAllow {
		t.removeLocked(el)
		return nil
	}
	e.State = s
	return nil
}

// Lookup returns a copy of the record of requestID, unless it is gone: never
// recorded, answered with an allow, evicted, or past its lifetime.
func (t *Table) Lookup(requestID string) (Entry, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.expireLocked(t.now().Round(0))
	el, ok := t.byID[requestID]
	if !ok {
		return Entry{}, false
	}
	e := *el.Value.(*Entry)
	e.Record = e.Record.clone()
	return e, true
}

// Holds reports whether the table holds the record of requestID, as Lookup
// finds it, without copying it.
func (t *Table) Holds(requestID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.expireLocked(t.now().Round(0))
	_, ok := t.byID[requestID]
	return ok
}

// Len is the number of records the table holds.
func (t *Table) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.order.Len()
}

// expireLocked drops records past their lifetime. Records are in the order
// their calls went out, so the expired ones lead.
func (t *Table) expireLocked(now time.Time) {
	for el := t.order.Front(); el != nil && now.Sub(el.Value.(*Entry).ArrivedAt) >= t.ttl; el = t.order.Front() {
		t.removeLocked(el)
	}
}

func (t *Table) removeLocked(el *list.Element) {
	e := t.order.Remove(el).(*Entry)
	delete(t.byID, e.RequestID)
	t.bytes -= e.size()
}
