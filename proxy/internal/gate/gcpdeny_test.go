package gate

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/gcp"
)

func TestCheckGoogleDeny(t *testing.T) {
	ok := func(status int, reason string, meta map[string]string) Decision {
		return Decision{Status: status, ContentType: "application/json", Body: gcp.ErrorBody(status, gcp.StatusName(status), reason, "scro: denied <x> & y", meta)}
	}
	for name, d := range map[string]Decision{
		"policy deny": ok(403, "SCRO_DENIED", nil),
		"locked":      ok(403, "SCRO_LOCKED", nil),
		"ask":         ok(403, "SCRO_APPROVAL_PENDING", map[string]string{"approval": "apr_0123456789abcdef"}),
		"bad request": ok(400, "SCRO_DENIED", nil),
	} {
		if err := checkGoogleDeny(d); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string]Decision{
		"429":            ok(429, "SCRO_DENIED", nil),
		"500":            ok(500, "SCRO_DENIED", nil),
		"other reason":   ok(403, "SCRO_", nil),
		"ask no meta":    ok(403, "SCRO_APPROVAL_PENDING", nil),
		"ask bad id":     ok(403, "SCRO_APPROVAL_PENDING", map[string]string{"approval": "apr_x"}),
		"meta on deny":   ok(403, "SCRO_DENIED", map[string]string{"approval": "apr_0123456789abcdef"}),
		"extra member":   {Status: 403, ContentType: "application/json", Body: []byte(`{"error":{"code":403,"message":"scro: x","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SCRO_DENIED","domain":"scro.dev"}],"extra":1}}`)},
		"code mismatch":  {Status: 403, ContentType: "application/json", Body: gcp.ErrorBody(400, "PERMISSION_DENIED", "SCRO_DENIED", "scro: x", nil)},
		"status name":    {Status: 403, ContentType: "application/json", Body: gcp.ErrorBody(403, "UNAUTHENTICATED", "SCRO_DENIED", "scro: x", nil)},
		"no scro prefix": {Status: 403, ContentType: "application/json", Body: gcp.ErrorBody(403, "PERMISSION_DENIED", "SCRO_DENIED", "denied", nil)},
		"control char":   {Status: 403, ContentType: "application/json", Body: gcp.ErrorBody(403, "PERMISSION_DENIED", "SCRO_DENIED", "scro: a\tb", nil)},
		"content type":   {Status: 403, ContentType: "text/plain", Body: gcp.ErrorBody(403, "PERMISSION_DENIED", "SCRO_DENIED", "scro: x", nil)},
		"two objects":    {Status: 403, ContentType: "application/json", Body: append(gcp.ErrorBody(403, "PERMISSION_DENIED", "SCRO_DENIED", "scro: x", nil), gcp.ErrorBody(403, "PERMISSION_DENIED", "SCRO_DENIED", "scro: x", nil)...)},
		"too long":       {Status: 403, ContentType: "application/json", Body: gcp.ErrorBody(403, "PERMISSION_DENIED", "SCRO_DENIED", "scro: "+strings.Repeat("x", maxAWSDenyMessage), nil)},
	}
	for name, d := range bad {
		if err := checkGoogleDeny(d); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

const gcpDeniesPath = "../../docs/testdata/gcp_denies.json"

// gcpDenyCase is one deny of docs/testdata/gcp_denies.json.
type gcpDenyCase struct {
	Name        string `json:"name"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
}

type gcpDenyFile struct {
	Comment  string        `json:"comment"`
	Accepted []gcpDenyCase `json:"accepted"`
	Refused  []gcpDenyCase `json:"refused"`
}

func buildGCPDenies() gcpDenyFile {
	body := func(status int, reason, msg string, meta map[string]string) string {
		return string(gcp.ErrorBody(status, gcp.StatusName(status), reason, msg, meta))
	}
	ask := map[string]string{"approval": "apr_0123456789abcdef"}
	return gcpDenyFile{
		Comment: "Google's error shape for a deny of the gate gcp (docs/seam.md §1, docs/design/google-cloud.md §3 item 7): the denies the proxy process accepts, byte for byte as gcp.ErrorBody writes them, and one refusal per rule. internal/gate TestGCPDenyVectors writes and checks this file; the gate gcp's deny answers must produce the accepted bodies byte for byte.",
		Accepted: []gcpDenyCase{
			{"policy deny", 403, "application/json", body(403, "SCRO_DENIED", "scro: denied object.delete on bkt/a: the policy denies it", nil)},
			{"locked", 403, "application/json", body(403, "SCRO_LOCKED", "scro: denied iam.credential_write on sa@p.iam.gserviceaccount.com: the action is locked and no policy can allow it", nil)},
			{"ask refusal", 403, "application/json", body(403, "SCRO_APPROVAL_PENDING", "scro: object.read on bkt/a is waiting for approval (approval apr_0123456789abcdef); run scro approval wait apr_0123456789abcdef, then send the request again", ask)},
			{"unclassified", 400, "application/json", body(400, "SCRO_DENIED", "scro: denied: the gate gcp does not know this method <x> & \"y\"", nil)},
		},
		Refused: []gcpDenyCase{
			{"429", 429, "application/json", body(429, "SCRO_DENIED", "scro: x", nil)},
			{"5xx", 503, "application/json", body(503, "SCRO_DENIED", "scro: x", nil)},
			{"text/plain", 403, "text/plain", body(403, "SCRO_DENIED", "scro: x", nil)},
			{"ask without its approval", 403, "application/json", body(403, "SCRO_APPROVAL_PENDING", "scro: x", nil)},
			{"metadata on a deny", 403, "application/json", body(403, "SCRO_DENIED", "scro: x", ask)},
			{"unknown reason", 403, "application/json", body(403, "SCRO_NOPE", "scro: x", nil)},
			{"no scro prefix", 403, "application/json", body(403, "SCRO_DENIED", "denied", nil)},
			{"status name off", 403, "application/json", string(gcp.ErrorBody(403, "UNAUTHENTICATED", "SCRO_DENIED", "scro: x", nil))},
		},
	}
}

// TestGCPDenyVectors writes and runs docs/testdata/gcp_denies.json.
func TestGCPDenyVectors(t *testing.T) {
	f := buildGCPDenies()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(gcpDeniesPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	onDisk, err := os.ReadFile(gcpDeniesPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, buf.Bytes()) {
		t.Fatalf("%s differs from what the Go code produces; regenerate with -update and review the diff", gcpDeniesPath)
	}
	for _, c := range f.Accepted {
		if err := checkGoogleDeny(Decision{Status: c.Status, ContentType: c.ContentType, Body: []byte(c.Body)}); err != nil {
			t.Errorf("accepted %s: %v", c.Name, err)
		}
	}
	for _, c := range f.Refused {
		if err := checkGoogleDeny(Decision{Status: c.Status, ContentType: c.ContentType, Body: []byte(c.Body)}); err == nil {
			t.Errorf("refused %s: accepted", c.Name)
		}
	}
}
