package keybox

import (
	"errors"
	"slices"
	"testing"
)

// batch is a batch offer whose first two entries share value 0.
func batch(n byte) Offer {
	return Offer{ID: id(n), Preset: BatchPreset, Sender: mac, Batch: &Batch{
		Values: []SealedValue{{Enc: []byte{1}, Ciphertext: []byte("one")}, {Enc: []byte{2}, Ciphertext: []byte("two")}},
		Entries: []BatchEntry{
			{Offer: Offer{Preset: "typesafe", Label: "a"}}, {Offer: Offer{Preset: "typesafe", Label: "b"}}, {Offer: Offer{Preset: "openai", Label: "c"}, Value: 1},
		},
	}}
}

func sealedLeft(o Offer) bool {
	for _, v := range o.Batch.Values {
		if v.Enc != nil || v.Ciphertext != nil {
			return true
		}
	}
	return false
}

// TestBatch: a batch is one offer that is stored whole or rejected, never
// both; either drops every sealed value and stays readable; a reader's copy
// shares nothing with the box; a batch answers no credential request.
func TestBatch(t *testing.T) {
	e := newEnv(t)
	for _, n := range []byte{1, 2} {
		o, err := e.box.Send(batch(n), code)
		if err != nil || o.Answers != nil {
			t.Fatalf("send = %+v, %v", o, err)
		}
	}
	read, err := e.box.Offer(id(1))
	if err != nil {
		t.Fatal(err)
	}
	read.Batch.Values[0].Ciphertext[0] = 'X'
	read.Batch.Entries[0].Check = CheckPassed
	if again, _ := e.box.Offer(id(1)); string(again.Batch.Values[0].Ciphertext) != "one" || again.Batch.Entries[0].Check != Unchecked {
		t.Fatal("a reader's change reached the box")
	}
	if err := e.box.SetChecks(id(1), []CheckState{CheckPassed}); err == nil {
		t.Fatal("one check stood for three entries")
	}
	if err := e.box.SetChecks(id(1), []CheckState{CheckPassed, CheckPassed, CheckFailed}); err != nil {
		t.Fatal(err)
	}
	if o, _ := e.box.Offer(id(1)); o.Batch.Entries[2].Check != CheckFailed {
		t.Fatal("the check was not kept")
	}

	results := []StoredResult{{CredentialID: "a"}, {CredentialID: "b"}, {CredentialID: "c"}}
	if err := e.box.StoreBatch(id(1), results); err != nil {
		t.Fatal(err)
	}
	if err := e.box.Reject(id(1)); !errors.Is(err, ErrNotWaiting) {
		t.Fatalf("rejected a stored batch: %v", err)
	}
	if o, err := e.box.Result(id(1), mac.TokenID); err != nil || o.State != Stored || len(o.Batch.Results) != 3 || sealedLeft(o) {
		t.Fatalf("stored batch = %+v, %v", o, err)
	}
	if err := e.box.Reject(id(2)); err != nil {
		t.Fatal(err)
	}
	if err := e.box.StoreBatch(id(2), results); !errors.Is(err, ErrNotWaiting) {
		t.Fatalf("stored a rejected batch: %v", err)
	}
	if o, err := e.box.Result(id(2), mac.TokenID); err != nil || o.State != Rejected || o.Batch.Results != nil || sealedLeft(o) {
		t.Fatalf("rejected batch = %+v, %v", o, err)
	}

	if _, err := e.box.Send(offer(3, "typesafe"), code); err != nil {
		t.Fatal(err)
	}
	if err := e.box.Reject(id(3)); !errors.Is(err, ErrNotBatch) {
		t.Fatalf("rejected an offer of one key: %v", err)
	}
	sshKey := offer(4, SSHPreset)
	sshKey.SSH = &SSHOffer{CredentialID: "deploy-key"}
	if _, err := e.box.Send(sshKey, code); err != nil {
		t.Fatal(err)
	}
	if err := e.box.Reject(id(4)); err != nil {
		t.Fatal(err)
	}
	if err := e.box.Reject(id(4)); !errors.Is(err, ErrNotWaiting) {
		t.Fatalf("rejected an SSH key twice: %v", err)
	}
	if o, err := e.box.Result(id(4), mac.TokenID); err != nil || o.State != Rejected || o.Enc != nil || o.Ciphertext != nil {
		t.Fatalf("rejected SSH key = %+v, %v", o, err)
	}
}

// Each batch offer reports its end once: stored, rejected, or closed by its
// time or a lock while it waited. Another offer reports none.
func TestBatchEnded(t *testing.T) {
	e := newEnv(t)
	var ended []OfferState
	e.box.o.BatchEnded = func(s OfferState) { ended = append(ended, s) }
	for n := byte(1); n <= 4; n++ {
		o := batch(n)
		if n == 4 {
			o = Offer{ID: id(4), Preset: "openai", Sender: mac, Ciphertext: []byte("one")}
		}
		if _, err := e.box.Send(o, code); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.box.StoreBatch(id(1), make([]StoredResult, 3)); err != nil {
		t.Fatal(err)
	}
	if err := e.box.Reject(id(2)); err != nil {
		t.Fatal(err)
	}
	e.box.Close()
	e.box.Close()
	if !slices.Equal(ended, []OfferState{Stored, Rejected, OfferClosed}) {
		t.Fatalf("ended = %v", ended)
	}
}
