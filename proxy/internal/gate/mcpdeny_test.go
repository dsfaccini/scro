package gate

import (
	"encoding/json"
	"os"
	"testing"
)

func TestMCPDenyVectors(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/mcp_denies.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Accepted []struct {
			Name        string `json:"name"`
			Status      int    `json:"status"`
			ContentType string `json:"content_type"`
			Body        string `json:"body"`
		} `json:"accepted"`
		Refused []struct {
			Name        string `json:"name"`
			Status      int    `json:"status"`
			ContentType string `json:"content_type"`
			Body        string `json:"body"`
		} `json:"refused"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Accepted) == 0 || len(doc.Refused) == 0 {
		t.Fatal("expected non-empty accepted and refused vectors")
	}
	for _, tc := range doc.Accepted {
		err := checkMCPDeny(Decision{Status: tc.Status, ContentType: tc.ContentType, Body: []byte(tc.Body)})
		if err != nil {
			t.Errorf("accepted %q failed: %v", tc.Name, err)
		}
	}
	for _, tc := range doc.Refused {
		err := checkMCPDeny(Decision{Status: tc.Status, ContentType: tc.ContentType, Body: []byte(tc.Body)})
		if err == nil {
			t.Errorf("refused %q unexpectedly passed", tc.Name)
		}
	}
}
