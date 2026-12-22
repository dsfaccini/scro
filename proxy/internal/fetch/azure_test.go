package fetch

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/azure"
	"github.com/dsfaccini/scro/proxy/internal/proxy"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

// fakeAzureTokens answers one token, or err.
type fakeAzureTokens struct {
	calls int
	err   error
}

func (f *fakeAzureTokens) AzureToken(_ context.Context, cred store.Credential, host string, secret []byte) ([]byte, [][]byte, error) {
	f.calls++
	if f.err != nil {
		return nil, nil, f.err
	}
	return []byte("eyJ.access"), [][]byte{[]byte("root-secret")}, nil
}

const (
	azureSub  = "https://management.azure.com/subscriptions/99999999-2222-3333-4444-555555555555"
	azureRole = "/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c"
	azureAPI  = "?api-version=2022-04-01"
)

func newAzureHarness(t *testing.T) (*harness, *fakeAzureTokens) {
	t.Helper()
	hs := newHarness(t)
	tokens := &fakeAzureTokens{}
	hs.h.cfg.AzureTokens = tokens
	c := store.Credential{ID: "azure-main", Gate: azure.Gate}
	for _, host := range []string{azure.ARMHost, "my-vault.vault.azure.net"} {
		c.Allow = append(c.Allow, allowlist.Rule{Host: host, Methods: []string{"*"}, Path: "/**"})
		c.Inject = append(c.Inject, store.Injection{Host: host, Scheme: store.SchemeAzureOAuth})
	}
	hs.state.creds = append(hs.state.creds, c)
	return hs, tokens
}

// TestAzureLookups: the gate azure reads the lookups a decision needs, each
// with its api-version, and nothing else.
func TestAzureLookups(t *testing.T) {
	hs, tokens := newAzureHarness(t)
	for _, url := range []string{
		azureSub + azureAPI,
		azureSub + azureRole + azureAPI,
		azureSub + "/resourceGroups/rg-app" + azureRole + azureAPI,
		"https://management.azure.com" + azureRole + azureAPI,
		azureSub + "/resourceGroups/rg-app/resources" + azureAPI,
	} {
		if resp, _ := decode(t, hs.do(t, seamSecret, fetchBody("azure-main", "GET", url, ""))); resp.Status != http.StatusOK {
			t.Errorf("%s: %+v", url, resp)
		}
	}
	hits := hs.aws.received()
	if len(hits) != 5 || tokens.calls != 5 || hits[0].header.Get("Authorization") != "Bearer eyJ.access" || !strings.HasSuffix(hits[0].uri, azureAPI) {
		t.Fatalf("upstream got %+v", hits)
	}
	for name, c := range map[string][2]string{
		"no api-version":       {"GET", azureSub},
		"another query":        {"GET", azureSub + azureAPI + "&$expand=x"},
		"every subscription":   {"GET", "https://management.azure.com/subscriptions" + azureAPI},
		"a storage account":    {"GET", azureSub + "/resourceGroups/rg-app/providers/Microsoft.Storage/storageAccounts/sa" + azureAPI},
		"a secret":             {"GET", "https://my-vault.vault.azure.net/secrets/db" + azureAPI},
		"a lookup on a vault":  {"GET", "https://my-vault.vault.azure.net" + azureRole + azureAPI},
		"a write":              {"POST", azureSub + azureAPI},
		"an escaped separator": {"GET", azureSub + "/resourceGroups/a%2Fb/resources" + azureAPI},
	} {
		if w := hs.do(t, seamSecret, fetchBody("azure-main", c[0], c[1], "")); w.Code < 400 || w.Code >= 500 {
			t.Errorf("%s: status %d %s", name, w.Code, w.Body)
		}
	}
	if len(hs.aws.received()) != 5 || tokens.calls != 5 {
		t.Fatal("a refused lookup exchanged the root or reached Azure")
	}
}

// TestAzureLookupAnswer: the answer carries neither the token nor the root,
// and one that holds a credential is withheld.
func TestAzureLookupAnswer(t *testing.T) {
	hs, _ := newAzureHarness(t)
	send := func(body string) *httptest.ResponseRecorder {
		hs.aws.setAnswer(func(w http.ResponseWriter) { io.WriteString(w, body) })
		return hs.do(t, seamSecret, fetchBody("azure-main", "GET", azureSub+azureAPI, ""))
	}
	if _, body := decode(t, send(`{"a":"eyJ.access","b":"root-secret"}`)); string(body) != `{"a":"[scro:redacted]","b":"[scro:redacted]"}` {
		t.Fatalf("answer %s", body)
	}
	if w := send(`{"properties":{"adminPassword":"hunter2"}}`); w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), "hunter2") {
		t.Fatalf("a credential in the answer: %d %s", w.Code, w.Body)
	}
}

func TestAzureLookupTokenFailures(t *testing.T) {
	hs, tokens := newAzureHarness(t)
	get := func() (int, string) {
		w := hs.do(t, seamSecret, fetchBody("azure-main", "GET", azureSub+azureAPI, ""))
		return w.Code, w.Body.String()
	}
	tokens.err = errors.New("invalid_client")
	if code, body := get(); code != http.StatusBadGateway || strings.Contains(body, "invalid_client") {
		t.Errorf("exchange failure: %d %s", code, body)
	}
	tokens.err = proxy.ErrVaultLocked
	if code, body := get(); code != http.StatusServiceUnavailable || !strings.Contains(body, "vault_locked") {
		t.Errorf("locked: %d %s", code, body)
	}
	hs.h.cfg.AzureTokens = nil
	if code, _ := get(); code < 400 {
		t.Errorf("no exchanger: %d", code)
	}
	if len(hs.aws.received()) != 0 {
		t.Fatal("a lookup without a token reached Azure")
	}
}
