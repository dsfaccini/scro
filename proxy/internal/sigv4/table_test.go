package sigv4

import (
	"encoding/json"
	"os"
	"testing"
)

// TestHostTable runs docs/testdata/sigv4_hosts.json: each accepted host gives
// its row, and each refused host is not in the table.
func TestHostTable(t *testing.T) {
	raw, err := os.ReadFile("../../docs/testdata/sigv4_hosts.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Accepted []struct {
			Host string `json:"host"`
			Row  Row    `json:"row"`
		} `json:"accepted"`
		Refused []struct {
			Host string `json:"host"`
			Why  string `json:"why"`
		} `json:"refused"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Accepted) == 0 || len(file.Refused) == 0 {
		t.Fatal("no hosts")
	}
	models := map[string]bool{}
	for _, a := range file.Accepted {
		row, ok := Lookup(a.Host)
		if !ok || row != a.Row {
			t.Errorf("Lookup(%q) = %+v, %v; want %+v", a.Host, row, ok, a.Row)
		}
		if p, ok := ServiceProtocol(row.ServiceModel); !ok || p != row.Protocol {
			t.Errorf("ServiceProtocol(%q) = %q, %v; the row of %q says %q", row.ServiceModel, p, ok, a.Host, row.Protocol)
		}
		models[row.ServiceModel] = true
	}
	if len(models) != len(serviceProtocols) {
		t.Errorf("the accepted hosts hold the service models %v; ServiceProtocol knows %v", models, serviceProtocols)
	}
	for _, r := range file.Refused {
		if row, ok := Lookup(r.Host); ok {
			t.Errorf("Lookup(%q) = %+v; want refused (%s)", r.Host, row, r.Why)
		}
	}
}
