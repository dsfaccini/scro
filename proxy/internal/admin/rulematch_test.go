package admin_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
)

// TestRuleMatchCases checks testdata/rule_match.json against the allowlist,
// whose answers the vault page's rulesAllow must give too (dotenv.test.mjs).
func TestRuleMatchCases(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/rule_match.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Name  string `json:"name"`
			Rules struct {
				Allow []allowlist.Rule `json:"allow"`
				Ask   []allowlist.Rule `json:"ask"`
				Deny  []allowlist.Rule `json:"deny"`
			} `json:"rules"`
			Request struct {
				Method string `json:"method"`
				Host   string `json:"host"`
				Path   string `json:"path"`
				Socket bool   `json:"socket"`
			} `json:"request"`
			Allowed bool `json:"allowed"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) < 20 {
		t.Fatalf("%d cases", len(file.Cases))
	}
	for _, c := range file.Cases {
		req := allowlist.Request{Method: c.Request.Method, Host: c.Request.Host, Path: c.Request.Path, WebSocket: c.Request.Socket}
		if d := allowlist.MatchWithAsk(req, c.Rules.Allow, c.Rules.Ask, c.Rules.Deny); d.Allowed != c.Allowed {
			t.Errorf("%s: allowed %v, want %v (%s)", c.Name, d.Allowed, c.Allowed, d.Reason)
		}
	}
}
