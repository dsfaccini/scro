package ssbroker

import "testing"

func TestRefusalBody(t *testing.T) {
	status, body := RefusalBody(403, "scro: no <rule>")
	if status != 403 || string(body) != `{"error":"scro_denied","message":"scro: no <rule>"}` {
		t.Fatalf("RefusalBody = %d %s", status, body)
	}
}
