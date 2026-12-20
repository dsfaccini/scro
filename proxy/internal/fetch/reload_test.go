package fetch

import (
	"maps"
	"net/http"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/config"
)

func TestReloadGates(t *testing.T) {
	hs := newHarness(t)
	newURL := "https://" + apiHost + "/repos/octo/hello/releases/42"
	req := fetchBody("github-ro", "GET", newURL, "")

	// Before reload, /repos/*/*/releases/* is not on the harness's fetch path list.
	if w := hs.do(t, seamSecret, req); w.Code != http.StatusForbidden {
		t.Fatalf("before reload: got %d %s, want 403", w.Code, w.Body)
	}

	// Reload with the new path added: allowed immediately with no restart.
	next := maps.Clone(hs.h.cfg.Gates)
	gh := next["github"]
	gh.FetchPaths = append(append([]string(nil), gh.FetchPaths...), "/repos/*/*/releases/*")
	next["github"] = gh
	if err := hs.h.ReloadGates(next); err != nil {
		t.Fatalf("ReloadGates: %v", err)
	}
	if w := hs.do(t, seamSecret, req); w.Code != http.StatusOK {
		t.Fatalf("after reload: got %d %s, want 200", w.Code, w.Body)
	}

	// Invalid reload is refused and keeps the working lists.
	bad := map[string]config.Gate{"github": {ID: "github", FetchGetPerMinute: 0}}
	if err := hs.h.ReloadGates(bad); err == nil {
		t.Fatal("expected error for zero fetch budget")
	}
	if w := hs.do(t, seamSecret, req); w.Code != http.StatusOK {
		t.Fatalf("after failed reload: got %d %s, want 200", w.Code, w.Body)
	}
}
