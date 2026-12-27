package keybox

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

type env struct {
	now      time.Time
	unlocked bool
	box      *Box
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{now: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), unlocked: true}
	b, err := New(Options{Now: func() time.Time { return e.now }, Unlocked: func() bool { return e.unlocked }})
	if err != nil {
		t.Fatal(err)
	}
	e.box = b
	return e
}

func id(n byte) []byte { return bytes.Repeat([]byte{n}, IDSize) }

var mac = Sender{AgentID: "zeppelin-claude", TokenID: "AAECAwQFBgc", TokenLabel: "Mac", AgentAddr: "100.64.0.2"}
var buildbox = Sender{AgentID: "buildbox", TokenID: "BAECAwQFBgc", AgentAddr: "100.64.0.3"}

func code(id []byte, _ [32]byte) string { return "1234 " + string(rune('0'+id[0]%10)) + "678" }

func offer(n byte, preset string) Offer {
	return Offer{ID: id(n), Preset: preset, For: []string{"ci-runner"}, Enc: []byte{4}, Ciphertext: []byte("sealed"), Sender: mac}
}

func TestTransition(t *testing.T) {
	legal := map[[2]uint8]OfferState{
		{uint8(Waiting), uint8(EventStore)}:  Stored,
		{uint8(Waiting), uint8(EventReject)}: Rejected,
		{uint8(Waiting), uint8(EventClose)}:  OfferClosed,
		{uint8(Stored), uint8(EventClose)}:   OfferClosed,
		{uint8(Rejected), uint8(EventClose)}: OfferClosed,
	}
	for _, s := range []OfferState{Waiting, Stored, Rejected, OfferClosed} {
		for _, e := range []OfferEvent{EventStore, EventReject, EventClose} {
			got, err := Transition(s, e)
			want, ok := legal[[2]uint8{uint8(s), uint8(e)}]
			if ok != (err == nil) || ok && got != want {
				t.Errorf("Transition(%s, %d) = %s, %v", s, e, got, err)
			}
		}
	}
}

// TestOffers: an offer waits 10 minutes from its send, stored or not; at most
// 8 wait; an id is taken once; only its sender reads its result; a store
// drops the sealed key and keeps the result readable until it closes.
func TestOffers(t *testing.T) {
	e := newEnv(t)
	o, err := e.box.Send(offer(1, "typesafe"), code)
	if err != nil {
		t.Fatal(err)
	}
	if o.State != Waiting || o.Code != "1234 1678" || !o.ExpiresAt.Equal(e.now.Add(OfferTTL)) || o.Answers != nil {
		t.Fatalf("sent offer %+v", o)
	}
	if _, err := e.box.Send(offer(1, "openai"), code); !errors.Is(err, ErrOfferExists) {
		t.Fatalf("a second offer with the id: %v", err)
	}
	if _, err := e.box.Result(id(1), buildbox.TokenID); !errors.Is(err, ErrNoOffer) {
		t.Fatalf("another token reads the result: %v", err)
	}
	for n := byte(2); n <= MaxOffers; n++ {
		if _, err := e.box.Send(offer(n, "openai"), code); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.box.Send(offer(9, "openai"), code); !errors.Is(err, ErrOffersFull) {
		t.Fatalf("a ninth offer: %v", err)
	}
	if err := e.box.Store(id(1), StoredResult{CredentialID: "typesafe-k3n9x2ab", Agents: []string{"buildbox"}, Env: []string{"TYPESAFE_API_KEY"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.box.Store(id(1), StoredResult{}); !errors.Is(err, ErrNotWaiting) {
		t.Fatalf("a second store: %v", err)
	}
	stored, err := e.box.Result(id(1), mac.TokenID)
	if err != nil || stored.State != Stored || stored.Result.CredentialID != "typesafe-k3n9x2ab" || stored.Ciphertext != nil {
		t.Fatalf("stored offer %+v, %v", stored, err)
	}
	if len(e.box.Offers()) != MaxOffers-1 {
		t.Fatalf("waiting offers %d", len(e.box.Offers()))
	}
	// A stored offer no longer counts toward the eight.
	e.now = e.now.Add(time.Minute)
	if _, err := e.box.Send(offer(9, "openai"), code); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(OfferTTL - time.Minute)
	if _, err := e.box.Offer(id(1)); !errors.Is(err, ErrNoOffer) {
		t.Fatalf("an offer after 10 minutes: %v", err)
	}
	if _, err := e.box.Offer(id(9)); err != nil {
		t.Fatalf("a later offer closed with the first: %v", err)
	}
}

// TestLockCloses: a lock closes every offer, and the box takes none while
// locked.
func TestLockCloses(t *testing.T) {
	e := newEnv(t)
	if _, err := e.box.Send(offer(1, "typesafe"), code); err != nil {
		t.Fatal(err)
	}
	e.unlocked = false
	if _, err := e.box.Send(offer(2, "typesafe"), code); !errors.Is(err, ErrLocked) {
		t.Fatalf("send while locked: %v", err)
	}
	e.unlocked = true
	if len(e.box.Offers()) != 0 {
		t.Fatal("a lock kept an offer")
	}
	if _, err := e.box.Send(offer(1, "typesafe"), code); err != nil {
		t.Fatal(err)
	}
	e.box.Close()
	if _, err := e.box.Offer(id(1)); !errors.Is(err, ErrNoOffer) {
		t.Fatalf("Close kept the offer: %v", err)
	}
}
