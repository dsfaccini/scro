package keybox

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/store"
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

func TestAskWithFormatReplacesOpenRequestOnFormatChange(t *testing.T) {
	e := newEnv(t)
	r1, created, err := e.box.AskWithFormat("openai", "", nil, store.PlaceholderFormatDefault, buildbox)
	if err != nil || !created || r1.PlaceholderFormat != "" {
		t.Fatalf("initial ask = %+v %v %v", r1, created, err)
	}
	same, created, err := e.box.AskWithFormat("openai", "https://example.com/key", nil, store.PlaceholderFormatDefault, buildbox)
	if err != nil || created || !bytes.Equal(same.ID, r1.ID) || same.SecretPage != "https://example.com/key" {
		t.Fatalf("same-format ask = %+v %v %v", same, created, err)
	}
	r2, created, err := e.box.AskWithFormat("openai", "", nil, store.PlaceholderFormatJWT, buildbox)
	if err != nil || !created || bytes.Equal(r2.ID, r1.ID) || r2.PlaceholderFormat != store.PlaceholderFormatJWT {
		t.Fatalf("format-changed ask = %+v %v %v", r2, created, err)
	}
	if _, err := e.box.Request(r1.ID); !errors.Is(err, ErrNoRequest) {
		t.Fatalf("expected replaced request r1 to be closed, got %v", err)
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

func TestRulesRequests(t *testing.T) {
	e := newEnv(t)
	r1 := allowlist.Rule{Host: "api.example.com", Methods: []string{"GET"}, Path: "/v1/**"}
	r2 := allowlist.Rule{Host: "api.example.com", Methods: []string{"POST"}, Path: "/v1/items"}
	inj := []store.Injection{{Host: "api.example.com", Scheme: store.SchemeBearer}}

	req, created, err := e.box.AskRules("custom-abc12345", "custom", RulesProposal{
		Allow: []allowlist.Rule{r1}, Inject: inj, AddAllow: []allowlist.Rule{r1},
	}, buildbox)
	if err != nil || !created || !req.IsRules() || req.RulesOf != "custom-abc12345" {
		t.Fatalf("AskRules = %+v %v %v", req, created, err)
	}
	// Asking again for the same token and credential updates in place without opening a second slot.
	updated, created, err := e.box.AskRules("custom-abc12345", "custom", RulesProposal{
		Allow: []allowlist.Rule{r1, r2}, Inject: inj, AddAllow: []allowlist.Rule{r2},
	}, buildbox)
	if err != nil || created || !bytes.Equal(updated.ID, req.ID) || len(updated.Rules.Allow) != 2 {
		t.Fatalf("AskRules update = %+v %v %v", updated, created, err)
	}
	// DecideRulesRequests marks matching commit as Decided with DecidedMatched=true.
	e.box.DecideRulesRequests("custom-abc12345", []allowlist.Rule{r2, r1}, nil, nil, inj)
	decided, err := e.box.RequestFor(req.ID, buildbox.TokenID)
	if err != nil || decided.State != Decided || !decided.DecidedMatched {
		t.Fatalf("after exact DecideRulesRequests: %+v %v", decided, err)
	}
	// A new ask after the previous one was decided opens a fresh request.
	req2, created, err := e.box.AskRules("custom-abc12345", "custom", RulesProposal{
		Replace: true, Allow: []allowlist.Rule{r1}, Inject: inj, AddAllow: []allowlist.Rule{r1},
	}, buildbox)
	if err != nil || !created || bytes.Equal(req2.ID, req.ID) {
		t.Fatalf("second AskRules = %+v %v %v", req2, created, err)
	}
	// An owner-adjusted commit marks Decided with DecidedMatched=false.
	e.box.DecideRulesRequests("custom-abc12345", []allowlist.Rule{r2}, nil, nil, inj)
	adjusted, err := e.box.RequestFor(req2.ID, buildbox.TokenID)
	if err != nil || adjusted.State != Decided || adjusted.DecidedMatched {
		t.Fatalf("after adjusted DecideRulesRequests: %+v %v", adjusted, err)
	}
}
