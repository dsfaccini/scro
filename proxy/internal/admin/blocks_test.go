package admin_test

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/audit"
)

func TestBlocks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 600)
	approver := e.newApprovesOnly()
	e.mustAct(approver.fields(admin.KindPasskeyAdd, "teammate"), first.cred, approver.cred, map[string]any{"registration": approver.reg})
	e.mustAct(map[string]any{"kind": admin.KindTokenMint, "agent_id": "laptop", "credentials": []string{}, "ttl_s": 3600, "source_cidrs": []string{"0.0.0.0/0"}}, first.cred, nil, nil)
	e.mustAct(map[string]any{
		"kind": admin.KindJWTTrustPut, "id": "ci", "issuer": "https://issuer.example", "profile": "oidc", "algorithms": []string{"ES256"},
		"claims": map[string]string{"repo": "acme/web"}, "agent_id": "ci-agent", "credentials": []string{}, "ttl_s": 3600,
	}, first.cred, nil, nil)

	for name, c := range map[string]struct {
		body   map[string]any
		status int
	}{
		"a machine":                   {map[string]any{"agent_id": "laptop"}, http.StatusOK},
		"a cloud job":                 {map[string]any{"agent_id": "ci-agent"}, http.StatusOK},
		"one run":                     {map[string]any{"agent_id": "ci-agent", "instance_id": "jwt:ci:run:1"}, http.StatusOK},
		"a run of another job":        {map[string]any{"agent_id": "ci-agent", "instance_id": "jwt:ci2:run:1"}, http.StatusNotFound},
		"a machine as a run":          {map[string]any{"agent_id": "laptop", "instance_id": "jwt:ci:run:1"}, http.StatusNotFound},
		"a name nothing has":          {map[string]any{"agent_id": "desktop"}, http.StatusNotFound},
		"no name":                     {map[string]any{}, http.StatusBadRequest},
		"something else than a run":   {map[string]any{"agent_id": "ci-agent", "instance_id": "run:1"}, http.StatusBadRequest},
		"a member the route does not": {map[string]any{"agent_id": "laptop", "hours": 8}, http.StatusBadRequest},
	} {
		if status, resp := e.do("POST", "/v1/blocks", c.body); status != c.status {
			t.Errorf("%s: %d %v, want %d", name, status, resp, c.status)
		}
	}
	list := e.blocks
	if until, ok := list.Until("laptop", ""); !ok || until.Sub(e.clock.Now()) > time.Hour {
		t.Errorf("blocked until %v %v", until, ok)
	}
	status, listed := e.do("GET", "/v1/blocks", nil)
	if items := listed["blocks"].([]any); status != http.StatusOK || len(items) != 3 {
		t.Fatalf("GET /v1/blocks = %d %v", status, listed)
	}

	// Lifting takes a passkey that unlocks and an unlocked vault.
	lift := map[string]any{"kind": admin.KindBlockLift, "agent_id": "laptop"}
	if status, resp := e.act(lift, approver.cred, nil, nil); status != http.StatusForbidden || resp["error"] != "approves_only" {
		t.Errorf("an approves-only lift = %d %v", status, resp)
	}
	e.mustAct(lift, first.cred, nil, nil)
	if _, ok := list.Until("laptop", ""); ok {
		t.Error("still blocked after the lift")
	}
	if status, resp := e.act(lift, first.cred, nil, nil); status != http.StatusNotFound {
		t.Errorf("a lift of no block = %d %v", status, resp)
	}
	e.mustAct(map[string]any{"kind": admin.KindBlockLift, "agent_id": "ci-agent", "instance_id": "jwt:ci:run:1"}, first.cred, nil, nil)
	if _, ok := list.Until("ci-agent", ""); !ok {
		t.Error("the run's lift lifted the whole job's block")
	}

	// A block starts while the vault is locked too.
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	if status, resp := e.do("POST", "/v1/blocks", map[string]any{"agent_id": "laptop"}); status != http.StatusOK {
		t.Errorf("a block while locked = %d %v", status, resp)
	}
	if _, _, err := audit.Verify(filepath.Join(e.dir, "audit.jsonl")); err != nil {
		t.Errorf("the audit log: %v", err)
	}
	// Another content type is one a page of a sibling host can send.
	req := httptest.NewRequest("POST", "/v1/blocks", strings.NewReader(`{"agent_id":"laptop"}`))
	req.AddCookie(&http.Cookie{Name: admin.ReadCookieName, Value: e.readCookie})
	rec := httptest.NewRecorder()
	if e.h.ServeHTTP(rec, req); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("a body that names no content type = %d", rec.Code)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Del("Cookie")
	rec = httptest.NewRecorder()
	if e.h.ServeHTTP(rec, req); rec.Code != http.StatusUnauthorized {
		t.Errorf("a block with no read cookie = %d", rec.Code)
	}
}
