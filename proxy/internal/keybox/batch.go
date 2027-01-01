package keybox

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"strconv"
)

const (
	// BatchPreset is the Preset of a batch offer. No preset has this name.
	BatchPreset = "batch"
	// MaxBatchEntries bounds the entries of a batch offer, and so the
	// credentials one credential.add_many stores.
	MaxBatchEntries = 32
)

// ErrNotBatch is a batch operation on an offer of one key.
var ErrNotBatch = errors.New("the credential offer is not a batch")

// CheckState is what the latest service check of a batch entry's key said.
type CheckState uint8

const (
	// Unchecked is no check since the send.
	Unchecked CheckState = iota
	// CheckPassed is a key its service accepted, or a service scro has no
	// check for.
	CheckPassed
	// CheckFailed is a key its service refused, or a service that did not
	// answer.
	CheckFailed
)

// Batch is what a batch offer holds: the values the person typed, each sealed
// once, and the entries, each of which becomes a credential of its own from
// the value it names. Entries that name one value share it.
type Batch struct {
	Values  []SealedValue
	Entries []BatchEntry
	// Results are what credential.add_many stored, one per entry in order;
	// nil until Stored.
	Results []StoredResult
}

// SealedValue is one value sealed to the seal key for the batch offer and its
// index in it (BatchValueUse).
type SealedValue struct {
	Enc          []byte
	Ciphertext   []byte
	SealedSHA256 [32]byte
}

// BatchEntry is one proposed credential: an Offer's proposals, with no id,
// sealed key, sender or lifecycle of its own.
type BatchEntry struct {
	Offer
	// Value is the index in Values of the value the entry stores.
	Value int
	Check CheckState
}

// BatchValueUse is what the HPKE info of a batch's value i names in place of
// a preset (vault.OfferInfo), so a value opens only at its own index.
func BatchValueUse(i int) string { return BatchPreset + "." + strconv.Itoa(i) }

// BatchSHA256 is a batch offer's sealed SHA-256: SHA-256 over its values'
// sealed SHA-256s in order, which its offer code covers.
func BatchSHA256(values []SealedValue) [32]byte {
	h := sha256.New()
	for _, v := range values {
		h.Write(v.SealedSHA256[:])
	}
	return [32]byte(h.Sum(nil))
}

// Title names the batch by its size, "3 credentials", in place of a preset's title.
func (b *Batch) Title() string { return strconv.Itoa(len(b.Entries)) + " credentials" }

func (b *Batch) dropSealed() {
	for i := range b.Values {
		clear(b.Values[i].Ciphertext)
		b.Values[i].Enc, b.Values[i].Ciphertext = nil, nil
	}
}

func (b *Batch) copy() *Batch {
	if b == nil {
		return nil
	}
	c := &Batch{Values: slices.Clone(b.Values), Entries: slices.Clone(b.Entries), Results: slices.Clone(b.Results)}
	for i, v := range c.Values {
		c.Values[i].Enc, c.Values[i].Ciphertext = bytes.Clone(v.Enc), bytes.Clone(v.Ciphertext)
	}
	for i := range c.Entries {
		c.Entries[i].Offer = copyOffer(&b.Entries[i].Offer)
	}
	for i, r := range c.Results {
		c.Results[i].Agents, c.Results[i].Env = slices.Clone(r.Agents), slices.Clone(r.Env)
	}
	return c
}

// batchLocked is the waiting batch offer id names. The caller holds b.mu.
func (b *Box) batchLocked(id []byte) (*Offer, error) {
	o, err := b.offerLocked(id)
	switch {
	case err != nil:
		return nil, err
	case o.Batch == nil:
		return nil, ErrNotBatch
	case o.State != Waiting:
		return nil, ErrNotWaiting
	}
	return o, nil
}

// SetChecks records the service checks of the waiting batch offer id names,
// one per entry in order.
func (b *Box) SetChecks(id []byte, checks []CheckState) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	o, err := b.batchLocked(id)
	if err != nil {
		return err
	}
	if len(checks) != len(o.Batch.Entries) {
		return errors.New("keybox: one check per batch entry")
	}
	for i, c := range checks {
		o.Batch.Entries[i].Check = c
	}
	return nil
}

// StoreBatch moves the waiting batch offer id names to stored with what
// credential.add_many stored, one result per entry, after it committed, and
// drops the sealed values.
func (b *Box) StoreBatch(id []byte, results []StoredResult) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	o, err := b.batchLocked(id)
	if err != nil {
		return err
	}
	if err := b.endLocked(o, EventStore); err != nil {
		return err
	}
	o.Batch.Results = (&Batch{Results: results}).copy().Results
	return nil
}

// Reject moves the waiting batch or SSH key offer id names to rejected and
// drops its sealed values: nothing of it can be stored any more.
func (b *Box) Reject(id []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	o, err := b.offerLocked(id)
	if err != nil {
		return err
	}
	if o.Batch == nil && o.SSH == nil {
		return ErrNotBatch
	}
	return b.endLocked(o, EventReject)
}

func (b *Box) endLocked(o *Offer, e OfferEvent) error {
	next, err := Transition(o.State, e)
	if err != nil {
		return ErrNotWaiting
	}
	dropSealed(o)
	b.batchEnded(o, next)
	o.State = next
	return nil
}
