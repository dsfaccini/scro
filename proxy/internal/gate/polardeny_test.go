package gate

import (
	"encoding/json"
	"os"
	"testing"
)

// TestPolarDenyVectors runs docs/testdata/polar_denies.json, which
// internal/proxy TestPolarVectors writes.
func TestPolarDenyVectors(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/polar_denies.json")
	if err != nil {
		t.Fatal(err)
	}
	type vector struct {
		Name            string `json:"name"`
		Status          int    `json:"status"`
		ContentType     string `json:"content_type"`
		PendingApproval bool   `json:"pending_approval"`
		Body            string `json:"body"`
	}
	var f struct{ Accepted, Refused []vector }
	if err := json.Unmarshal(raw, &f); err != nil || len(f.Accepted) == 0 || len(f.Refused) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	check := func(v vector) error {
		return checkPolarDeny(Decision{Status: v.Status, ContentType: v.ContentType, PendingApproval: v.PendingApproval, Body: []byte(v.Body)})
	}
	for _, v := range f.Accepted {
		if err := check(v); err != nil {
			t.Errorf("%s: %v", v.Name, err)
		}
	}
	for _, v := range f.Refused {
		if check(v) == nil {
			t.Errorf("%s: accepted", v.Name)
		}
	}
}
