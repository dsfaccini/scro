package admin_test

import (
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
)

func firstUseMint() map[string]any {
	a := tokenMint()
	a["source_cidrs"] = []string{}
	a["bind_first_use"] = true
	return a
}

// tokenView is the token's entry in GET /v1/tokens.
func tokenView(t *testing.T, e *env, id string) map[string]any {
	t.Helper()
	_, resp := e.do("GET", "/v1/tokens", nil)
	for _, tok := range resp["tokens"].([]any) {
		if tok := tok.(map[string]any); tok["id"] == id {
			return tok
		}
	}
	t.Fatalf("GET /v1/tokens lacks %s", id)
	return nil
}

// C159: token.mint and token.set_cidrs take bind_first_use with no source
// CIDR; the first use binds the token once, to the /32 of an IPv4 peer, with
// the record and state MACs written again and a token.bind audit record; the
// person sets it back to wait for its next use with one signed token.set_cidrs.
func TestFirstUseBinding(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hp := e.runHappyPath()
	first := hp.second

	for name, a := range map[string]map[string]any{
		"first use with cidrs":           func() map[string]any { a := firstUseMint(); a["source_cidrs"] = []string{"203.0.113.0/24"}; return a }(),
		"first use false":                func() map[string]any { a := tokenMint(); a["bind_first_use"] = false; return a }(),
		"no cidrs, no first use":         func() map[string]any { a := tokenMint(); a["source_cidrs"] = []string{}; return a }(),
		"first use, cidrs null":          func() map[string]any { a := firstUseMint(); a["source_cidrs"] = nil; return a }(),
		"set_cidrs first use with cidrs": {"kind": admin.KindTokenSetCIDRs, "id": "AAAAAAAAAAA", "source_cidrs": []string{"10.0.0.0/8"}, "bind_first_use": true},
	} {
		status, resp := e.do("POST", "/v1/challenges", map[string]any{"action": a})
		wantError(t, name, status, resp, 400, "bad_request")
	}

	minted := e.mustAct(firstUseMint(), first.cred, nil, nil)
	id, secret, err := store.ParseToken(minted["token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := e.store.Token(id)
	if !tok.BindFirstUse || len(tok.SourceCIDRs) != 0 || store.CheckTokenMAC(e.vault, tok) != nil {
		t.Fatalf("minted = %+v", tok)
	}
	view := tokenView(t, e, id)
	if view["bind_first_use"] != true || !reflect.DeepEqual(view["source_cidrs"], []any{}) || view["bound_at"] != nil {
		t.Fatalf("GET /v1/tokens before the first use = %v", view)
	}
	peer := netip.MustParseAddr("198.51.100.7")
	if tok.Accepts(secret, e.clock.Now(), peer) {
		t.Fatal("a token that waits for its first use accepts an address")
	}

	// While locked nothing binds.
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	if _, err := e.h.BindFirstUse(id, peer); err == nil {
		t.Fatal("BindFirstUse while locked succeeded")
	}
	if tok, _ := e.store.Token(id); !tok.BindFirstUse {
		t.Fatalf("a locked bind changed the token: %+v", tok)
	}
	e.unlock(first, 600)

	seq := e.store.Snapshot().StateSeq
	bound, err := e.h.BindFirstUse(id, peer)
	if err != nil {
		t.Fatal(err)
	}
	if bound.BindFirstUse || !reflect.DeepEqual(bound.SourceCIDRs, []netip.Prefix{netip.MustParsePrefix("198.51.100.7/32")}) || !bound.BoundAt.Equal(e.clock.Now()) {
		t.Fatalf("bound = %+v", bound)
	}
	stored, _ := e.store.Token(id)
	if !reflect.DeepEqual(stored, bound) || store.CheckTokenMAC(e.vault, stored) != nil || e.store.Snapshot().StateSeq != seq+1 {
		t.Fatalf("stored = %+v, state_seq %d after %d", stored, e.store.Snapshot().StateSeq, seq)
	}
	if !stored.Accepts(secret, e.clock.Now(), peer) || stored.Accepts(secret, e.clock.Now(), netip.MustParseAddr("198.51.100.8")) {
		t.Fatal("the bound token does not take its one address")
	}
	// A second use binds nothing new.
	again, err := e.h.BindFirstUse(id, netip.MustParseAddr("203.0.113.1"))
	if err != nil || !reflect.DeepEqual(again, stored) {
		t.Fatalf("second bind = %+v, %v", again, err)
	}
	view = tokenView(t, e, id)
	if view["bind_first_use"] != false || !reflect.DeepEqual(view["source_cidrs"], []any{"198.51.100.7/32"}) || view["bound_at"] == nil {
		t.Fatalf("GET /v1/tokens after the first use = %v", view)
	}
	if !strings.Contains(e.logs.String(), "token bound at its first use") {
		t.Fatal("the bind is not logged")
	}

	// Bind again at its next use: one signed token.set_cidrs.
	reset := map[string]any{"kind": admin.KindTokenSetCIDRs, "id": id, "source_cidrs": []string{}, "bind_first_use": true}
	resp := e.mustAct(reset, first.cred, nil, nil)
	if resp["bind_first_use"] != true || !reflect.DeepEqual(resp["source_cidrs"], []any{}) {
		t.Fatalf("set_cidrs reset = %v", resp)
	}
	if tok, _ := e.store.Token(id); !tok.BindFirstUse || len(tok.SourceCIDRs) != 0 || !tok.BoundAt.IsZero() {
		t.Fatalf("after the reset = %+v", tok)
	}
	if rebound, err := e.h.BindFirstUse(id, netip.MustParseAddr("2001:db8:1:2::9")); err != nil || rebound.SourceCIDRs[0].String() != "2001:db8:1:2::/64" {
		t.Fatalf("rebind = %+v, %v", rebound, err)
	}
	// Naming CIDRs by hand clears the bind time.
	e.mustAct(map[string]any{"kind": admin.KindTokenSetCIDRs, "id": id, "source_cidrs": []string{"10.0.0.0/8"}}, first.cred, nil, nil)
	if tok, _ := e.store.Token(id); tok.BindFirstUse || !tok.BoundAt.IsZero() {
		t.Fatalf("after naming CIDRs = %+v", tok)
	}

	// audit verify takes the token.bind records and the reset.
	path := filepath.Join(e.dir, "audit.jsonl")
	if _, _, err := audit.Verify(path); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
	records, err := e.audit.Tail(100)
	if err != nil {
		t.Fatal(err)
	}
	binds := 0
	for _, r := range records {
		if strings.Contains(string(r), `"kind":"token.bind"`) {
			binds++
		}
	}
	if binds != 2 {
		t.Fatalf("token.bind records = %d, want 2", binds)
	}
}

// C159: connections that race to be a token's first use bind it once; each
// gets the token as the one that won left it.
func TestFirstUseBindRace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hp := e.runHappyPath()
	minted := e.mustAct(firstUseMint(), hp.second.cred, nil, nil)
	id, _, _ := store.ParseToken(minted["token"].(string))
	var wg sync.WaitGroup
	got := make([]store.Token, 16)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := e.h.BindFirstUse(id, netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}))
			if err != nil {
				t.Error(err)
			}
			got[i] = tok
		}()
	}
	wg.Wait()
	stored, _ := e.store.Token(id)
	for i, tok := range got {
		if !reflect.DeepEqual(tok, stored) {
			t.Fatalf("connection %d got %+v, stored %+v", i, tok, stored)
		}
	}
	if len(stored.SourceCIDRs) != 1 || e.vault.State() != vault.Unlocked {
		t.Fatalf("stored = %+v", stored)
	}
}

// C159: a failed audit append binds nothing and locks the vault (D52).
func TestFirstUseBindAuditFailure(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hp := e.runHappyPath()
	minted := e.mustAct(firstUseMint(), hp.second.cred, nil, nil)
	id, _, _ := store.ParseToken(minted["token"].(string))
	e.audit.failNext = true
	if _, err := e.h.BindFirstUse(id, netip.MustParseAddr("198.51.100.7")); err == nil {
		t.Fatal("bind with a failed audit append succeeded")
	}
	if tok, _ := e.store.Token(id); !tok.BindFirstUse || e.vault.State() != vault.Locked {
		t.Fatalf("token %+v, vault %s", tok, e.vault.State())
	}
}
