package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestPreparePreviewTrimsLargestStringLeavesAndKeepsProtectedFields(t *testing.T) {
	blob := strings.Repeat("A", 120<<10)
	nestedBlob := strings.Repeat("B", 80<<10)
	body := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"upload_media","arguments":{"title":"hero","count":3,"image_b64":"%s","attachments":[{"data":"%s","mime":"image/png"}]}}}`,
		blob,
		nestedBlob,
	)
	const limit = 64 << 10
	got, err := PreparePreview([]byte(body), limit)
	if err != nil {
		t.Fatalf("PreparePreview: %v", err)
	}
	if len(got.Preview) > limit {
		t.Fatalf("len(Preview) = %d > %d", len(got.Preview), limit)
	}
	if got.ToolName != "upload_media" {
		t.Fatalf("ToolName = %q, want upload_media", got.ToolName)
	}
	if len(got.Trimmed) != 2 {
		t.Fatalf("len(Trimmed) = %d, want 2: %+v", len(got.Trimmed), got.Trimmed)
	}
	// Sorted lexicographically by RFC 6901 JSON Pointer.
	want0 := TrimmedField{Path: "/params/arguments/attachments/0/data", Bytes: len(nestedBlob), SHA256: sha256Hex(nestedBlob)}
	want1 := TrimmedField{Path: "/params/arguments/image_b64", Bytes: len(blob), SHA256: sha256Hex(blob)}
	if got.Trimmed[0] != want0 || got.Trimmed[1] != want1 {
		t.Fatalf("Trimmed = %+v, want [%+v %+v]", got.Trimmed, want0, want1)
	}
	// Preview must still be valid JSON with protected fields & intact scalars kept, trimmed leaves set to "".
	var parsed map[string]any
	if err := json.Unmarshal(got.Preview, &parsed); err != nil {
		t.Fatalf("Preview is invalid JSON: %v", err)
	}
	if parsed["id"].(float64) != 42 || parsed["method"] != "tools/call" {
		t.Fatalf("protected fields lost: %+v", parsed)
	}
	args := parsed["params"].(map[string]any)["arguments"].(map[string]any)
	if args["title"] != "hero" || args["count"].(float64) != 3 {
		t.Fatalf("intact scalars lost: %+v", args)
	}
	if args["image_b64"] != "" {
		t.Fatalf("trimmed image_b64 = %q, want empty string", args["image_b64"])
	}
}

func TestPreparePreviewEscapesJSONPointerSegments(t *testing.T) {
	blob := strings.Repeat("Z", 70<<10)
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"put","arguments":{"a/b~c":"%s"}}}`, blob)
	got, err := PreparePreview([]byte(body), 64<<10)
	if err != nil {
		t.Fatalf("PreparePreview: %v", err)
	}
	if len(got.Trimmed) != 1 || got.Trimmed[0].Path != "/params/arguments/a~1b~0c" {
		t.Fatalf("Trimmed = %+v, want escaped pointer /params/arguments/a~1b~0c", got.Trimmed)
	}
}

func TestPreparePreviewRefusesHostileAndOversizedSkeleton(t *testing.T) {
	big := strings.Repeat("x", 80<<10)
	cases := []struct {
		name string
		body string
	}{
		{name: "batch array", body: `[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`},
		{name: "duplicate key after 64 KiB", body: fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"pad":"%s"}},"method":"tools/list"}`, big)},
		{name: "trailing token after 64 KiB", body: fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"pad":"%s"}}} {}`, big)},
		{name: "invalid UTF-8", body: string([]byte{0x7b, 0xff, 0x7d})},
		{name: "deep nesting", body: strings.Repeat(`{"a":`, 66) + `1` + strings.Repeat(`}`, 66)},
		{name: "missing jsonrpc 2.0", body: `{"id":1,"method":"tools/list"}`},
		{name: "missing method", body: `{"jsonrpc":"2.0","id":1}`},
		{name: "oversized protected params.uri", body: fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"https://example.com/%s"}}`, big)},
		{name: "oversized non-string skeleton", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"nums":[` + strings.Repeat("1,", 40<<10) + `1]}}}`},
		{name: "more than 256 trimmed fields", body: func() string {
			var parts []string
			for i := 0; i < MaxTrimmedFields+5; i++ {
				parts = append(parts, fmt.Sprintf(`"f%d":"%s"`, i, strings.Repeat("q", 300)))
			}
			// Keep a ~66 KiB numeric array so trimming 256 string leaves still leaves > 64 KiB (within maxJSONNodes).
			return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"nums":[` + strings.Repeat("12345,", 11000) + `1],` + strings.Join(parts, ",") + `}}}`
		}()},
		{name: "exceeds maxJSONNodes flat array", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"nums":[` + strings.Repeat("1,", maxJSONNodes+10) + `1]}}}`},
		{name: "lone high UTF-16 surrogate", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"s":"\uD800"}}}`},
		{name: "lone low UTF-16 surrogate", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"s":"\uDC00"}}}`},
		{name: "unknown top-level key", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","extra":true,"params":{"name":"a"}}`},
		{name: "unknown tools/call params key", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","evil":1}}`},
		{name: "non-object tools/call arguments", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":[1,2]}}`},
		{name: "unknown resources/read params key", body: `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"docs://a","extra":1}}`},
		{name: "unknown prompts/get params key", body: `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"p","extra":1}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := PreparePreview([]byte(tc.body), 64<<10); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestEncodedJSONStringLenMatchesWriteJSONString(t *testing.T) {
	samples := []string{
		"",
		"hello",
		"\"\\\b\f\n\r\t\x00\x1f",
		"<script>&</script>",
		"line\u2028sep\u2029end",
		"emoji \U0001F680 café",
	}
	for _, s := range samples {
		var buf bytes.Buffer
		writeJSONString(&buf, s)
		if got, want := encodedJSONStringLen(s), buf.Len(); got != want {
			t.Fatalf("encodedJSONStringLen(%q) = %d, want %d (%s)", s, got, want, buf.String())
		}
	}
}

func TestPreparePreviewAllowsValidSurrogatePair(t *testing.T) {
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"s":"\uD83D\uDE80"}}}`
	got, err := PreparePreview([]byte(body), 64<<10)
	if err != nil {
		t.Fatalf("valid surrogate pair rejected: %v", err)
	}
	if !strings.Contains(string(got.Preview), "🚀") {
		t.Fatalf("expected decoded rocket emoji in preview, got %s", got.Preview)
	}
}
