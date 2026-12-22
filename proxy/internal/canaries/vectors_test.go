package canaries

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSharedCanaryVectorsParity(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "testdata", "canary_events.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		HMACDomains map[string]string `json:"hmac_domains"`
		EventKinds  []string          `json:"event_kinds"`
		Surfaces    []string          `json:"surfaces"`
		SampleEvent OutboxEvent       `json:"sample_outbox_event"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	if vec.HMACDomains["forwarder_decoy"] != ForwarderDecoyDomain ||
		vec.HMACDomains["token_decoy"] != TokenDecoyDomain ||
		vec.HMACDomains["placeholder_decoy"] != PlaceholderDecoyDomain {
		t.Fatalf("HMAC domain mismatch with canary_events.json: %+v", vec.HMACDomains)
	}
	for _, k := range []string{KindAnomalyKeyProof, KindAnomalySourceCIDR, KindCanaryForwarderToken, KindCanaryProxyToken, KindCanaryPlaceholder} {
		if !slices.Contains(vec.EventKinds, k) {
			t.Fatalf("event kind %q missing from canary_events.json", k)
		}
	}
	for _, s := range []string{SurfaceProxyConnect, SurfaceProxyHTTPHeader, SurfaceLocalForwarder} {
		if !slices.Contains(vec.Surfaces, s) {
			t.Fatalf("surface %q missing from canary_events.json", s)
		}
	}
	if vec.SampleEvent.Kind != KindCanaryProxyToken || vec.SampleEvent.Surface != SurfaceProxyConnect {
		t.Fatalf("unexpected sample event: %+v", vec.SampleEvent)
	}
}
