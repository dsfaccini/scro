package gate

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/slack"
)

// TestSlackDenyVectors runs docs/testdata/slack_denies.json, which
// internal/proxy TestSlackVectors writes.
func TestSlackDenyVectors(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/slack_denies.json")
	if err != nil {
		t.Fatal(err)
	}
	type vector struct {
		Name            string `json:"name"`
		URL             string `json:"url"`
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
		return checkSlackDeny(Request{Gate: slack.Gate, URL: v.URL}, Decision{Status: v.Status, ContentType: v.ContentType, PendingApproval: v.PendingApproval, Body: []byte(v.Body)})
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
