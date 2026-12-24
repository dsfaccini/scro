package admin_test

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestBreachCanariesDisabledFailsClosed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// newEnv leaves Options.Canaries untyped nil (default off).
	pk, _ := e.setUp()
	e.unlock(pk, 3600)

	// Authenticated /v1/status reports breach_canaries_enabled: false.
	code, st := e.do(http.MethodGet, "/v1/status", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/status = %d %v", code, st)
	}
	if enabled, ok := st["breach_canaries_enabled"].(bool); !ok || enabled {
		t.Fatalf("expected breach_canaries_enabled=false, got %#v", st["breach_canaries_enabled"])
	}

	// GET /v1/canaries returns 404 breach_canaries_disabled.
	code, body := e.do(http.MethodGet, "/v1/canaries", nil)
	if code != http.StatusNotFound || body["error"] != "breach_canaries_disabled" {
		t.Fatalf("GET /v1/canaries = %d %v", code, body)
	}

	// Mint a machine token so token.set_canary_policy and canary.rotate_remote target a real token.
	mint := tokenMint()
	mint["agent_id"], mint["ttl_s"], mint["credentials"] = "m-off", 3600, []string{}
	mintResp := e.mustAct(mint, pk.cred, nil, nil)
	tokID, _ := mintResp["id"].(string)
	if tokID == "" {
		t.Fatalf("token.mint returned no id: %v", mintResp)
	}

	statePath := filepath.Join(e.dir, "state.json")
	stateBefore, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		action map[string]any
	}{
		{"set_canary_policy", map[string]any{"kind": "token.set_canary_policy", "id": tokID, "canary_policy": "block_machine"}},
		{"ack_incident", map[string]any{"kind": "canary.ack_incident", "incident_id": "inc_0123456789abcdef0123456789abcdef"}},
		{"rotate_remote", map[string]any{"kind": "canary.rotate_remote", "id": tokID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actCode, actBody := e.act(tc.action, pk.cred, nil, nil)
			if actCode != http.StatusNotFound || actBody["error"] != "breach_canaries_disabled" {
				t.Fatalf("%s: expected 404 breach_canaries_disabled, got %d %v", tc.name, actCode, actBody)
			}
		})
	}

	// Zero state.json mutations occurred across disabled canary actions.
	stateAfter, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(stateBefore) != string(stateAfter) {
		t.Fatalf("state.json mutated while breach canaries disabled")
	}
}
