package allowlist

import "testing"

func TestMatchWithAsk(t *testing.T) {
	allow := []Rule{{Host: "api.tailscale.com", Methods: []string{"*"}, Path: "/api/v2/**"}}
	ask := []Rule{
		{Host: "api.tailscale.com", Methods: []string{"DELETE"}, Path: "/api/v2/device/*"},
		{Host: "api.tailscale.com", Methods: []string{"*"}, Path: "/api/v2/device/*/expire"},
	}
	deny := []Rule{
		{Host: "api.tailscale.com", Methods: []string{"DELETE"}, Path: "/api/v2/device/protected"},
	}
	// Deny wins over ask.
	if d := MatchWithAsk(Request{Method: "DELETE", Host: "api.tailscale.com", Path: "/api/v2/device/protected"}, allow, ask, deny); d.Allowed || !d.DenyRule || d.AskRule {
		t.Fatalf("deny over ask = %+v", d)
	}
	// Ask wins over allow.
	if d := MatchWithAsk(Request{Method: "DELETE", Host: "api.tailscale.com", Path: "/api/v2/device/nX7kq2CNTRL"}, allow, ask, deny); !d.Allowed || !d.AskRule || d.MatchedRule == nil || FormatRule(*d.MatchedRule) != "DELETE api.tailscale.com/api/v2/device/*" {
		t.Fatalf("ask match = %+v", d)
	}
	// Format suffix cannot step around an ask rule.
	if d := MatchWithAsk(Request{Method: "POST", Host: "api.tailscale.com", Path: "/api/v2/device/n1/expire.json"}, allow, ask, deny); !d.Allowed || !d.AskRule {
		t.Fatalf("ask suffix match = %+v", d)
	}
	// Plain read passes allow without asking.
	if d := MatchWithAsk(Request{Method: "GET", Host: "api.tailscale.com", Path: "/api/v2/device/nX7kq2CNTRL"}, allow, ask, deny); !d.Allowed || d.AskRule {
		t.Fatalf("allow match = %+v", d)
	}
}
