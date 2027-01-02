package requests

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/sigv4"
)

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func newClock() *clock { return &clock{now: time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)} }

func record(id string) Record {
	return Record{
		RequestID: id, Gate: "github", AgentID: "laptop-claude", AgentAddr: "203.0.113.7",
		CredentialIDs: []string{"github-acme", "github-octo"}, Method: "PUT",
		URL:      "https://api.github.com/repos/Octo/Hello/pulls/12/merge?x=1",
		Headers:  map[string]string{"accept": "application/json", "user-agent": "gh/2.0"},
		BodyHMAC: strings.Repeat("ab", 32), BodyTruncated: true,
	}
}

func TestHeldThenAnswered(t *testing.T) {
	c := newClock()
	tab := New(c.Now, 0)
	tab.Held(record("req_a"))
	e, ok := tab.Lookup("req_a")
	if !ok || e.State != Held || !e.ArrivedAt.Equal(c.now) {
		t.Fatalf("after Held: %+v %v", e, ok)
	}
	if e.URL != record("req_a").URL || e.Headers["user-agent"] != "gh/2.0" || !e.BodyTruncated || len(e.CredentialIDs) != 2 {
		t.Fatalf("record members: %+v", e.Record)
	}
	if err := tab.Answered("req_a", OutcomeOther); err != nil {
		t.Fatal(err)
	}
	if e, _ := tab.Lookup("req_a"); e.State != Answered {
		t.Fatalf("after Answered: %v", e.State)
	}
	if err := tab.Answered("req_a", OutcomeOther); !errors.Is(err, ErrIllegalTransition) {
		t.Fatalf("answered twice: %v, want ErrIllegalTransition", err)
	}
	if err := tab.Answered("req_none", OutcomeOther); err == nil {
		t.Fatal("answering an unknown request succeeded")
	}
}

func TestStateMachine(t *testing.T) {
	for _, c := range []struct {
		from, to State
		ok       bool
	}{
		{Held, Answered, true}, {Held, Pending, true}, {Held, Held, false}, {Answered, Answered, false}, {Answered, Held, false},
		{Answered, Pending, false}, {Pending, Answered, false}, {Pending, Pending, false}, {Pending, Held, false},
	} {
		got, err := c.from.next(c.to)
		if (err == nil) != c.ok || (c.ok && got != c.to) || (!c.ok && got != c.from) {
			t.Errorf("%v → %v: %v %v", c.from, c.to, got, err)
		}
	}
}

// A lookup hands out a copy: changing it changes nothing in the table.
func TestLookupCopies(t *testing.T) {
	tab := New(newClock().Now, 0)
	r := record("req_a")
	r.Signing = &sigv4.Signing{Service: "bedrock", Region: "us-east-1", ServiceModel: "bedrock-runtime"}
	tab.Held(r)
	r.Headers["accept"] = "changed by the caller"
	r.Signing.Region = "eu-west-1"
	e, _ := tab.Lookup("req_a")
	e.Headers["accept"] = "changed"
	e.CredentialIDs[0] = "changed"
	e.Signing.ServiceModel = "changed"
	again, _ := tab.Lookup("req_a")
	if again.Headers["accept"] != "application/json" || again.CredentialIDs[0] != "github-acme" ||
		*again.Signing != (sigv4.Signing{Service: "bedrock", Region: "us-east-1", ServiceModel: "bedrock-runtime"}) {
		t.Fatalf("the table shares memory with a caller: %+v", again.Record)
	}
}

func TestExpiresAfterAnHour(t *testing.T) {
	c := newClock()
	tab := New(c.Now, 0)
	tab.Held(record("req_a"))
	c.now = c.now.Add(30 * time.Minute)
	tab.Held(record("req_b"))
	c.now = c.now.Add(TTL - 30*time.Minute - time.Nanosecond)
	if _, ok := tab.Lookup("req_a"); !ok {
		t.Fatal("record gone before 1 h")
	}
	c.now = c.now.Add(time.Nanosecond)
	if _, ok := tab.Lookup("req_a"); ok {
		t.Fatal("record kept for 1 h")
	}
	if _, ok := tab.Lookup("req_b"); !ok || tab.Len() != 1 {
		t.Fatalf("the younger record: %v, len %d", ok, tab.Len())
	}
	c.now = c.now.Add(30 * time.Minute)
	if tab.Holds("req_b") || tab.Len() != 0 {
		t.Fatalf("Holds keeps a record past its hour: len %d", tab.Len())
	}
}

// TestHolds: Holds finds a record as Lookup does, and not one an allow dropped.
func TestHolds(t *testing.T) {
	tab := New(newClock().Now, 0)
	tab.Held(record("req_a"))
	if !tab.Holds("req_a") || tab.Holds("req_b") {
		t.Fatal("Holds differs from the table")
	}
	if err := tab.Answered("req_a", OutcomeAllow); err != nil {
		t.Fatal(err)
	}
	if tab.Holds("req_a") {
		t.Fatal("Holds finds a record an allow dropped")
	}
}

func TestBoundEvictsOldestFirst(t *testing.T) {
	tab := New(newClock().Now, 0)
	for i := range MaxRecords + 2 {
		tab.Held(record("req_" + strconv.Itoa(i)))
	}
	if tab.Len() != MaxRecords {
		t.Fatalf("len %d, want %d", tab.Len(), MaxRecords)
	}
	for _, id := range []string{"req_0", "req_1"} {
		if _, ok := tab.Lookup(id); ok {
			t.Errorf("%s kept past the bound", id)
		}
	}
	if _, ok := tab.Lookup("req_2"); !ok {
		t.Error("req_2 evicted")
	}
	if _, ok := tab.Lookup("req_" + strconv.Itoa(MaxRecords+1)); !ok {
		t.Error("the newest record evicted")
	}
}

func TestByteBound(t *testing.T) {
	tab := New(newClock().Now, 0)
	big := record("req_big")
	big.URL = "https://api.github.com/" + strings.Repeat("a", MaxBytes/2)
	tab.Held(big)
	big.RequestID = "req_big2"
	tab.Held(big)
	if _, ok := tab.Lookup("req_big"); ok {
		t.Fatal("the byte bound kept the oldest record")
	}
	if _, ok := tab.Lookup("req_big2"); !ok {
		t.Fatal("the newest record evicted")
	}
	huge := record("req_huge")
	huge.URL = strings.Repeat("a", MaxBytes)
	tab.Held(huge)
	if tab.Len() != 0 {
		t.Fatalf("a record over the byte bound is kept, len %d", tab.Len())
	}
}

// A request id seen twice drops both records, so the vault page refuses the tap.
func TestDuplicateIDDropsBoth(t *testing.T) {
	tab := New(newClock().Now, 0)
	tab.Held(record("req_a"))
	other := record("req_a")
	other.Method = "DELETE"
	tab.Held(other)
	if _, ok := tab.Lookup("req_a"); ok {
		t.Fatal("a duplicated request id kept a record")
	}
}

// An allowed call leaves the table: no pending approval needs its record. A
// deny that names a pending approval keeps it pending, which the vault
// listener reads as not held.
func TestAnsweredByOutcome(t *testing.T) {
	tab := New(newClock().Now, 0)
	for _, id := range []string{"req_allow", "req_pending", "req_other"} {
		tab.Held(record(id))
	}
	for id, o := range map[string]Outcome{"req_allow": OutcomeAllow, "req_pending": OutcomePending, "req_other": OutcomeOther} {
		if err := tab.Answered(id, o); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
	if _, ok := tab.Lookup("req_allow"); ok || tab.Len() != 2 {
		t.Fatalf("an allowed call kept its record, len %d", tab.Len())
	}
	if e, _ := tab.Lookup("req_pending"); e.State != Pending {
		t.Fatalf("pending: %v", e.State)
	}
	if e, _ := tab.Lookup("req_other"); e.State != Answered {
		t.Fatalf("other: %v", e.State)
	}
	for _, o := range []Outcome{OutcomeAllow, OutcomePending, OutcomeOther} {
		if err := tab.Answered("req_pending", o); !errors.Is(err, ErrIllegalTransition) {
			t.Errorf("answering a pending record again (%v): %v", o, err)
		}
	}
	if _, ok := tab.Lookup("req_pending"); !ok {
		t.Fatal("a refused transition dropped the record")
	}
}

// A record lives 1 h plus the gate timeout: an approval its call opened, up
// to the gate timeout after the call went out, lives 1 h and still finds it.
func TestLifetimeCoversTheGateTimeout(t *testing.T) {
	c := newClock()
	const gateTimeout = 2 * time.Minute
	tab := New(c.Now, gateTimeout)
	tab.Held(record("req_a"))
	if err := tab.Answered("req_a", OutcomePending); err != nil {
		t.Fatal(err)
	}
	approvalCreated := c.now.Add(gateTimeout)
	c.now = approvalCreated.Add(TTL - time.Nanosecond)
	if _, ok := tab.Lookup("req_a"); !ok {
		t.Fatal("the record went before the approval its call opened")
	}
	c.now = c.now.Add(time.Nanosecond)
	if _, ok := tab.Lookup("req_a"); ok {
		t.Fatal("the record outlived 1 h plus the gate timeout")
	}
}

// Past the bound, a flood of denies evicts the unprotected records first;
// held and pending records go last, the oldest of them first.
func TestEvictionSparesHeldAndPending(t *testing.T) {
	tab := New(newClock().Now, 0)
	tab.Held(record("req_pending_old"))
	tab.Answered("req_pending_old", OutcomePending)
	tab.Held(record("req_held"))
	tab.Held(record("req_pending_new"))
	tab.Answered("req_pending_new", OutcomePending)
	for i := range MaxRecords - 3 + 10 {
		id := "req_" + strconv.Itoa(i)
		tab.Held(record(id))
		tab.Answered(id, OutcomeOther)
	}
	if tab.Len() != MaxRecords {
		t.Fatalf("len %d", tab.Len())
	}
	for _, id := range []string{"req_pending_old", "req_held", "req_pending_new"} {
		if _, ok := tab.Lookup(id); !ok {
			t.Errorf("%s evicted while unprotected records remained", id)
		}
	}
	for i := range 10 {
		if _, ok := tab.Lookup("req_" + strconv.Itoa(i)); ok {
			t.Errorf("req_%d kept past the bound", i)
		}
	}

	// Once only protected records are left, the oldest of them goes first.
	full := New(newClock().Now, 0)
	for i := range MaxRecords + 1 {
		id := "req_" + strconv.Itoa(i)
		full.Held(record(id))
		if i%2 == 0 {
			full.Answered(id, OutcomePending)
		}
	}
	if _, ok := full.Lookup("req_0"); ok {
		t.Error("the oldest protected record kept past the bound")
	}
	if _, ok := full.Lookup("req_1"); !ok {
		t.Error("a younger protected record evicted first")
	}
}

// A backward wall-clock step between two inserts must not stall expiry of the
// entry with the earlier ArrivedAt behind an entry with a later ArrivedAt.
func TestWallClockRollbackDoesNotHideOlderEntry(t *testing.T) {
	c := &clock{now: time.Date(2026, 11, 1, 12, 30, 0, 0, time.UTC)}
	tab := New(c.Now, 0)
	tab.Held(record("req_1"))

	c.now = c.now.Add(-30 * time.Minute) // 12:00
	tab.Held(record("req_2"))

	c.now = c.now.Add(61 * time.Minute) // 13:01 (req_1 age=31m, req_2 age=61m)
	if _, ok := tab.Lookup("req_2"); ok {
		t.Fatal("req_2 survived past 1h wall age after backward clock rollback")
	}
	if tab.Holds("req_2") {
		t.Fatal("Holds kept req_2 past 1h wall age after backward clock rollback")
	}
	if tab.Len() != 1 {
		t.Fatalf("len %d, want 1", tab.Len())
	}
	if _, ok := tab.Lookup("req_1"); !ok {
		t.Fatal("req_1 evicted while wall age is only 31m")
	}

	c.now = c.now.Add(29 * time.Minute) // 13:30 (req_1 age=60m)
	if _, ok := tab.Lookup("req_1"); ok || tab.Len() != 0 {
		t.Fatalf("req_1 survived at 60m wall age: ok=%v len=%d", ok, tab.Len())
	}
}

// With a continuous clock, an entry expires after TTL even if NTP rolled the
// wall clock backward across a suspend window.
func TestContinuousClockExpiresAcrossRollbackAndSuspend(t *testing.T) {
	c := &clock{now: time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)}
	cont := 100 * time.Minute
	hasCont := true
	tab := NewWithClocks(c.Now, func() (time.Duration, bool) {
		return cont, hasCont
	}, 0)

	tab.Held(record("req_1"))

	// Simulate 30m backward NTP step combined with 60m suspend.
	c.now = c.now.Add(-30 * time.Minute) // 11:30 (wall age -30m)
	cont += 60 * time.Minute             // 160m (cont age 60m)
	if _, ok := tab.Lookup("req_1"); ok {
		t.Fatal("req_1 survived past 1h continuous age after NTP rollback + suspend")
	}
	if tab.Holds("req_1") || tab.Len() != 0 {
		t.Fatalf("req_1 kept by Holds: len=%d", tab.Len())
	}
	if got := tab.Check("req_1"); got != StatusExpired {
		t.Fatalf("Check(req_1) = %v, want StatusExpired", got)
	}
	if got := tab.Check("req_never_seen"); got != StatusMissing {
		t.Fatalf("Check(req_never_seen) = %v, want StatusMissing", got)
	}

	// Normal suspend advancing both wall and continuous clocks expires cleanly at TTL.
	tab.Held(record("req_2"))
	c.now = c.now.Add(TTL - time.Second)
	cont += TTL - time.Second
	if _, ok := tab.Lookup("req_2"); !ok {
		t.Fatal("req_2 evicted before TTL")
	}
	c.now = c.now.Add(time.Second)
	cont += time.Second
	if _, ok := tab.Lookup("req_2"); ok || tab.Len() != 0 {
		t.Fatalf("req_2 survived suspend reaching TTL: ok=%v len=%d", ok, tab.Len())
	}

	// An entry recorded while contNow was unavailable does not block continuous
	// expiry of later entries recorded once contNow is available again.
	hasCont = false
	tab.Held(record("req_nocont"))
	hasCont = true
	tab.Held(record("req_withcont"))
	cont += TTL
	if _, ok := tab.Lookup("req_withcont"); ok {
		t.Fatal("req_withcont survived past continuous TTL behind !hasCont entry")
	}
	if _, ok := tab.Lookup("req_nocont"); !ok {
		t.Fatal("req_nocont evicted before wall TTL")
	}
}

// Removing interior entries from wallHeap (via Answered OutcomeAllow) preserves
// heap indices and ordering across backward wall-clock steps.
func TestWallClockHeapMiddleRemovalAndRollback(t *testing.T) {
	base := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	c := &clock{now: base.Add(40 * time.Minute)} // 12:40
	tab := New(c.Now, 0)
	tab.Held(record("req_a")) // 12:40

	c.now = base.Add(20 * time.Minute) // 12:20 (-20m rollback)
	tab.Held(record("req_b"))          // 12:20

	c.now = base.Add(10 * time.Minute) // 12:10 (-10m rollback)
	tab.Held(record("req_c"))          // 12:10

	c.now = base.Add(30 * time.Minute) // 12:30 (+20m forward)
	tab.Held(record("req_d"))          // 12:30

	c.now = base // 12:00 (-30m rollback)
	tab.Held(record("req_e"))

	// Remove middle-of-heap entries via OutcomeAllow.
	if err := tab.Answered("req_c", OutcomeAllow); err != nil {
		t.Fatalf("Answered req_c: %v", err)
	}
	if err := tab.Answered("req_b", OutcomeAllow); err != nil {
		t.Fatalf("Answered req_b: %v", err)
	}
	if tab.Len() != 3 {
		t.Fatalf("len %d, want 3", tab.Len())
	}
	if tab.Holds("req_b") || tab.Holds("req_c") {
		t.Fatal("removed middle entries still held")
	}

	// Verify remaining entries expire in strict ArrivedAt order (req_e, req_d, req_a).
	c.now = base.Add(TTL - time.Nanosecond) // 12:59:59.999999999
	if !tab.Holds("req_e") || !tab.Holds("req_d") || !tab.Holds("req_a") {
		t.Fatal("entry expired before TTL")
	}
	c.now = base.Add(TTL) // 13:00 (req_e expires)
	if _, ok := tab.Lookup("req_e"); ok || tab.Len() != 2 {
		t.Fatalf("req_e after 1h: ok=%v len=%d", ok, tab.Len())
	}
	if !tab.Holds("req_d") || !tab.Holds("req_a") {
		t.Fatal("younger entry expired alongside req_e")
	}

	c.now = base.Add(30*time.Minute + TTL) // 13:30 (req_d expires)
	if _, ok := tab.Lookup("req_d"); ok || tab.Len() != 1 {
		t.Fatalf("req_d after 1h: ok=%v len=%d", ok, tab.Len())
	}
	if !tab.Holds("req_a") {
		t.Fatal("req_a expired before 13:40")
	}

	c.now = base.Add(40*time.Minute + TTL) // 13:40 (req_a expires)
	if _, ok := tab.Lookup("req_a"); ok || tab.Len() != 0 {
		t.Fatalf("req_a after 1h: ok=%v len=%d", ok, tab.Len())
	}
}
