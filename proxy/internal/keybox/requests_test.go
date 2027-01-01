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

func TestFormatAwareOfferPairingAndCustomMatching(t *testing.T) {
	e := newEnv(t)
	jwtReq, created, err := e.box.AskWithFormat("openai", "", []string{"OPENAI_JWT_KEY"}, store.PlaceholderFormatJWT, buildbox)
	if err != nil || !created {
		t.Fatalf("AskWithFormat jwt: %v %v", created, err)
	}
	plainReq, created, err := e.box.AskWithFormat("openai", "", []string{"OPENAI_API_KEY"}, store.PlaceholderFormatDefault, mac)
	if err != nil || !created {
		t.Fatalf("AskWithFormat plain: %v %v", created, err)
	}

	// Plain offer must NOT attach to jwtReq.
	plainOffer := offer(10, "openai")
	plainOffer.Env = []string{"OPENAI_JWT_KEY"}
	plainOffer.PlaceholderFormat = store.PlaceholderFormatDefault
	sentPlain, err := e.box.Send(plainOffer, code)
	if err != nil {
		t.Fatal(err)
	}
	if sentPlain.Answers != nil {
		t.Fatalf("plain offer unexpectedly answered request %x", sentPlain.Answers)
	}

	// JWT offer with matching env attaches to jwtReq, never plainReq.
	jwtOffer := offer(11, "openai")
	jwtOffer.Env = []string{"OPENAI_JWT_KEY"}
	jwtOffer.PlaceholderFormat = store.PlaceholderFormatJWT
	sentJWT, err := e.box.Send(jwtOffer, code)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sentJWT.Answers, jwtReq.ID) {
		t.Fatalf("jwt offer answered %x, want %x", sentJWT.Answers, jwtReq.ID)
	}

	// Matching plain offer attaches to plainReq.
	plainOffer2 := offer(12, "openai")
	plainOffer2.Env = []string{"OPENAI_API_KEY"}
	plainOffer2.PlaceholderFormat = store.PlaceholderFormatDefault
	sentPlain2, err := e.box.Send(plainOffer2, code)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sentPlain2.Answers, plainReq.ID) {
		t.Fatalf("plain offer answered %x, want %x", sentPlain2.Answers, plainReq.ID)
	}

	// Custom proposal format matching & AnsweredBy.
	prop := CustomProposal{
		Hosts:  []string{"api.example.com"},
		Allow:  []allowlist.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Path: "/**"}},
		Deny:   []allowlist.Rule{},
		Inject: []store.Injection{{Host: "api.example.com", Scheme: store.SchemeBearer}},
		Label:  "Example",
	}
	jwtPlaceholder, err := store.FormatJWTPlaceholder("scro-custom-abc")
	if err != nil {
		t.Fatal(err)
	}
	plainCred := store.Credential{ID: "custom-plain", Allow: prop.Allow, Deny: prop.Deny, Inject: prop.Inject, Env: []string{"EXAMPLE_KEY"}, Placeholder: "scro-custom-plain"}
	jwtCred := store.Credential{ID: "custom-jwt", Allow: prop.Allow, Deny: prop.Deny, Inject: prop.Inject, Env: []string{"EXAMPLE_KEY"}, Placeholder: jwtPlaceholder}
	if _, ok := prop.AnsweredBy([]store.Credential{plainCred}, []string{"EXAMPLE_KEY"}, store.PlaceholderFormatJWT); ok {
		t.Fatal("plain credential answered jwt custom proposal")
	}
	if _, ok := prop.AnsweredBy([]store.Credential{jwtCred}, []string{"EXAMPLE_KEY"}, store.PlaceholderFormatDefault); ok {
		t.Fatal("jwt credential answered plain custom proposal")
	}
	if got, ok := prop.AnsweredBy([]store.Credential{plainCred, jwtCred}, []string{"EXAMPLE_KEY"}, store.PlaceholderFormatJWT); !ok || got.ID != "custom-jwt" {
		t.Fatalf("AnsweredBy(jwt) = (%q, %v), want (custom-jwt, true)", got.ID, ok)
	}
	if prop.Matches(plainCred, store.PlaceholderFormatJWT) {
		t.Fatal("Matches(plainCred, jwt) = true, want false")
	}
	if prop.Matches(jwtCred, store.PlaceholderFormatDefault) {
		t.Fatal("Matches(jwtCred, default) = true, want false")
	}
	if !prop.Matches(jwtCred, store.PlaceholderFormatJWT) {
		t.Fatal("Matches(jwtCred, jwt) = false, want true")
	}
}
