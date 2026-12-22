package gate

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/azure"
)

const azureDeniesPath = "../../docs/testdata/azure_denies.json"

// azureDenyCase is one deny of docs/testdata/azure_denies.json.
type azureDenyCase struct {
	Name        string `json:"name"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
}

type azureDenyFile struct {
	Comment  string          `json:"comment"`
	Accepted []azureDenyCase `json:"accepted"`
	Refused  []azureDenyCase `json:"refused"`
}

func buildAzureDenies() azureDenyFile {
	const ct = "application/json"
	body := func(code, msg string) string { return string(azure.ErrorBody(code, msg)) }
	return azureDenyFile{
		Comment: "Azure's error shape for a deny of the gate azure (docs/seam.md §1): the denies the proxy process accepts, byte for byte as azure.ErrorBody writes them, and one refusal per rule. internal/gate TestAzureDenyVectors writes and checks this file; the gate azure's deny answers must produce the accepted bodies byte for byte.",
		Accepted: []azureDenyCase{
			{"policy deny", 403, ct, body(azure.CodeDenied, "scro: denied secret.purge on my-vault/db: the policy denies it")},
			{"locked", 403, ct, body(azure.CodeLocked, "scro: denied access.grant_broad on rg-app: the action is locked and no policy can allow it")},
			{"ask refusal", 403, ct, body(azure.CodeApprovalPending, "scro: resource.write on rg-app is waiting for approval (approval apr_0123456789abcdef); run scro approval wait apr_0123456789abcdef, then send the request again")},
			{"unclassified", 403, ct, body(azure.CodeDenied, "scro: denied: the gate azure does not know this path <x> & \"y\"")},
		},
		Refused: []azureDenyCase{
			{"400", 400, ct, body(azure.CodeDenied, "scro: x")},
			{"401", 401, ct, body(azure.CodeDenied, "scro: x")},
			{"429", 429, ct, body(azure.CodeDenied, "scro: x")},
			{"5xx", 503, ct, body(azure.CodeDenied, "scro: x")},
			{"text/plain", 403, "text/plain", body(azure.CodeDenied, "scro: x")},
			{"unknown code", 403, ct, body("AuthorizationFailed", "scro: x")},
			{"no scro prefix", 403, ct, body(azure.CodeDenied, "denied")},
			{"another member", 403, ct, `{"error":{"code":"ScroDenied","message":"scro: x","details":[]}}`},
			{"a member beside error", 403, ct, `{"error":{"code":"ScroDenied","message":"scro: x"},"status":403}`},
			{"a member twice", 403, ct, `{"error":{"code":"ScroDenied","code":"ScroLocked","message":"scro: x"}}`},
			{"two objects", 403, ct, body(azure.CodeDenied, "scro: x") + body(azure.CodeDenied, "scro: x")},
			{"control character", 403, ct, body(azure.CodeDenied, "scro: a\tb")},
		},
	}
}

// TestAzureDenyVectors writes and runs docs/testdata/azure_denies.json.
func TestAzureDenyVectors(t *testing.T) {
	f := buildAzureDenies()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(azureDeniesPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	onDisk, err := os.ReadFile(azureDeniesPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, buf.Bytes()) {
		t.Fatalf("%s differs from what the Go code produces; regenerate with -update and review the diff", azureDeniesPath)
	}
	check := func(c azureDenyCase) error {
		return checkAzureDeny(Decision{Status: c.Status, ContentType: c.ContentType, Body: []byte(c.Body)})
	}
	for _, c := range f.Accepted {
		if err := check(c); err != nil {
			t.Errorf("accepted %s: %v", c.Name, err)
		}
	}
	for _, c := range append(f.Refused, azureDenyCase{"too long", 403, "application/json", string(azure.ErrorBody(azure.CodeDenied, "scro: "+strings.Repeat("x", maxAWSDenyMessage)))}) {
		if err := check(c); err == nil {
			t.Errorf("refused %s: accepted", c.Name)
		}
	}
}
