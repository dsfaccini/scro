package keybox

import (
	"bytes"
	"errors"
	"slices"
	"testing"
)

// TestRequests: one request per token and preset, asking again returns it
// with the latest ask's secret page; at most 16; 1 hour; an offer of the
// preset answers it and proposes its agent; only the asking token reads it by
// RequestFor.
func TestRequests(t *testing.T) {
	e := newEnv(t)
	r, created, err := e.box.Ask("typesafe", "https://example.com/first", nil, buildbox)
	if err != nil || !created || r.State != Asked || !r.ExpiresAt.Equal(e.now.Add(RequestTTL)) || r.SecretPage != "https://example.com/first" {
		t.Fatalf("ask %+v %v %v", r, created, err)
	}
	again, created, err := e.box.Ask("typesafe", "", nil, buildbox)
	if err != nil || created || !bytes.Equal(again.ID, r.ID) || again.SecretPage != "" {
		t.Fatalf("ask again %+v %v %v", again, created, err)
	}
	if read, err := e.box.Request(r.ID); err != nil || read.SecretPage != "" {
		t.Fatalf("the latest ask names no page, the request %+v %v", read, err)
	}
	if _, err := e.box.RequestFor(r.ID, mac.TokenID); !errors.Is(err, ErrNoRequest) {
		t.Fatalf("another token reads the request: %v", err)
	}
	o, err := e.box.Send(offer(1, "typesafe"), code)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(o.Answers, r.ID) || !slices.Equal(o.For, []string{"buildbox", "ci-runner"}) {
		t.Fatalf("offer answers %x for %v", o.Answers, o.For)
	}
	for i := 1; i < MaxRequests; i++ {
		s := buildbox
		s.TokenID = string(rune('a'+i)) + "AECAwQFBgc"
		if _, _, err := e.box.Ask("openai", "", nil, s); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := e.box.Ask("openai", "", nil, mac); !errors.Is(err, ErrRequestsFull) {
		t.Fatalf("a seventeenth request: %v", err)
	}
	e.now = e.now.Add(RequestTTL)
	if _, err := e.box.Request(r.ID); !errors.Is(err, ErrNoRequest) {
		t.Fatalf("a request after an hour: %v", err)
	}
}

// TestLockClosesRequests: a lock closes every request, and the box takes none
// while locked.
func TestLockClosesRequests(t *testing.T) {
	e := newEnv(t)
	if _, _, err := e.box.Ask("typesafe", "", nil, buildbox); err != nil {
		t.Fatal(err)
	}
	e.unlocked = false
	if _, _, err := e.box.Ask("openai", "", nil, buildbox); !errors.Is(err, ErrLocked) {
		t.Fatalf("ask while locked: %v", err)
	}
	e.unlocked = true
	if len(e.box.Requests()) != 0 {
		t.Fatal("a lock kept a request")
	}
	if _, _, err := e.box.Ask("typesafe", "", nil, buildbox); err != nil {
		t.Fatal(err)
	}
	e.box.Close()
	if len(e.box.Requests()) != 0 {
		t.Fatal("Close kept the request")
	}
}
