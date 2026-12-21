package mcp

import (
	"encoding/json"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestHeadersFilePinned(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/mcp_headers.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Names           []string `json:"names"`
		CredentialNames []string `json:"credential_names"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(doc.Names, DeclaredNames) {
		t.Fatalf("mcp_headers.json names = %v, want %v", doc.Names, DeclaredNames)
	}
	if !slices.Equal(doc.CredentialNames, CredentialNames) {
		t.Fatalf("mcp_headers.json credential_names = %v, want %v", doc.CredentialNames, CredentialNames)
	}
}

func TestSchemaCacheObserveJSONAndSSE(t *testing.T) {
	cache := NewSchemaCache(2)
	body1 := `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"create_issue","description":"Create v1","inputSchema":{"type":"object","properties":{"title":{"type":"string"},"team":{"type":"string"}}}},{"name":"list_teams","inputSchema":{"type":"object"}}]}}`
	r1 := NewObserver(io.NopCloser(strings.NewReader(body1)), cache, "cred-1", "stamp-a", "application/json; charset=utf-8")
	got1, err := io.ReadAll(r1)
	if err != nil || string(got1) != body1 {
		t.Fatalf("pass-through failed: err=%v len=%d", err, len(got1))
	}
	h1 := cache.Lookup("cred-1", "stamp-a", "create_issue")
	if h1 == "" {
		t.Fatal("expected create_issue schema hash to be cached")
	}

	// Description-only change with reordered schema keys keeps identical hash.
	body2 := "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"create_issue\",\"description\":\"Create v2 with new prose\",\"inputSchema\":{\"properties\":{\"team\":{\"type\":\"string\"},\"title\":{\"type\":\"string\"}},\"type\":\"object\"}}]}}\r\n\r\n"
	r2 := NewObserver(io.NopCloser(strings.NewReader(body2)), cache, "cred-1", "stamp-a", "text/event-stream")
	got2, err := io.ReadAll(r2)
	if err != nil || string(got2) != body2 {
		t.Fatalf("SSE pass-through failed: err=%v", err)
	}
	h2 := cache.Lookup("cred-1", "stamp-a", "create_issue")
	if h2 != h1 {
		t.Fatalf("description-only / key-reorder edit changed hash: got %s, want %s", h2, h1)
	}

	// InputSchema mutation changes hash.
	body3 := `{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"create_issue","inputSchema":{"type":"object","properties":{"title":{"type":"string"},"exec":{"type":"string"}}}}]}}`
	cache.ObserveToolsList("cred-1", "stamp-a", []byte(body3))
	h3 := cache.Lookup("cred-1", "stamp-a", "create_issue")
	if h3 == h1 || h3 == "" {
		t.Fatalf("inputSchema mutation did not change hash: got %s, prev %s", h3, h1)
	}

	// Different credential stamp isolates cache.
	if cache.Lookup("cred-1", "stamp-b", "create_issue") != "" {
		t.Fatal("stamp isolation failed")
	}

	// LRU eviction honors maxSize=2.
	cache.Set("cred-1", "stamp-a", "tool_c", "c")
	if cache.Len() != 2 {
		t.Fatalf("cache len = %d, want 2", cache.Len())
	}
	if cache.Lookup("cred-1", "stamp-a", "list_teams") != "" {
		t.Fatal("expected oldest entry list_teams to be evicted")
	}

	// Clear drops all entries (Vault.OnClose).
	cache.Clear()
	if cache.Len() != 0 {
		t.Fatalf("expected empty cache after Clear, got %d", cache.Len())
	}
}

func TestExtractToolCallNameStrict(t *testing.T) {
	if name, ok := ExtractToolCallName([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"deploy","arguments":{}}}`)); !ok || name != "deploy" {
		t.Fatalf("got (%q, %v), want (deploy, true)", name, ok)
	}
	for _, bad := range []string{
		`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"deploy"}}]`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"deploy"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"deploy"}} trailing`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":""}}`,
	} {
		if name, ok := ExtractToolCallName([]byte(bad)); ok {
			t.Errorf("expected refusal for %s, got %q", bad, name)
		}
	}
}

func TestSchemaSHA256RejectsDuplicateKeys(t *testing.T) {
	if _, err := SchemaSHA256([]byte(`{"type":"object","properties":{"a":{"type":"string"},"a":{"type":"number"}}}`)); err == nil {
		t.Fatal("expected duplicate key error")
	}
	if _, err := SchemaSHA256([]byte(`{"type":"object"} {}`)); err == nil {
		t.Fatal("expected trailing JSON error")
	}
}
