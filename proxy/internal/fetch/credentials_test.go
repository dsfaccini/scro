package fetch

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/allowlist"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func (hs *harness) readCredentials(t *testing.T, method, secret string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, CredentialsPath, nil)
	if secret != "" {
		r.Header.Set("Authorization", "Bearer "+secret)
	}
	w := httptest.NewRecorder()
	hs.h.ServeHTTP(w, r)
	return w
}

// GET /v1/credentials serves, while unlocked, the id, gate, group, display
// label, and for AWS credentials allowed regional STS regions, in state order,
// and nothing else a record holds (docs/seam.md §8, C149).
func TestCredentialsRead(t *testing.T) {
	hs := newHarness(t)
	hs.vaultState.set(VaultState{Vault: "unlocked", Since: t0, WindowEndsAt: t0.Add(1)})
	hs.state.mu.Lock()
	hs.state.creds = append(hs.state.creds,
		store.Credential{ID: "github-k3n9x2ab", Gate: "github", Group: "github", Label: "acme org", Placeholder: "scro-github-k3n9x2ab", Env: []string{"GH_TOKEN"}, Ciphertext: []byte("sealed")},
		store.Credential{
			ID:    "aws-eu",
			Gate:  "aws",
			Label: "eu workloads",
			Allow: []allowlist.Rule{
				{Host: "sts.us-east-2.amazonaws.com", Methods: []string{"POST"}, Path: "/"},
				{Host: "sts.eu-west-1.amazonaws.com", Methods: []string{"POST"}, Path: "/"},
				{Host: "sts.eu-west-1.amazonaws.com", Methods: []string{"POST"}, Path: "/"},
				{Host: "sts.eu-central-1.amazonaws.com:443", Methods: []string{"POST"}, Path: "/"},
				{Host: "sts.amazonaws.com", Methods: []string{"POST"}, Path: "/"},
				{Host: "sts.ca-central-1.amazonaws.com", Methods: []string{"GET"}, Path: "/"},
				{Host: "sts.sa-east-1.amazonaws.com", Methods: []string{"POST"}, Path: "/foo"},
				{Host: "sts.us-gov-west-1.amazonaws.com", Methods: []string{"POST"}, Path: "/"},
				{Host: "sts.ap-south-1.amazonaws.com", Methods: []string{"POST"}, Path: "/"},
				{Host: "s3.ap-northeast-1.amazonaws.com", Methods: []string{"GET"}, Path: "/**"},
			},
			Deny: []allowlist.Rule{
				{Host: "sts.ap-south-1.amazonaws.com", Methods: []string{"POST"}, Path: "/"},
			},
		},
		store.Credential{ID: "openai-x8k2m4pq", Label: "no gate", Placeholder: "scro-openai-x8k2m4pq"})
	hs.state.tokens = append(hs.state.tokens,
		store.Token{AgentID: "Laptop", Credentials: []string{"github-k3n9x2ab", "aws-eu"}},
		store.Token{AgentID: "laptop", Credentials: []string{"aws-eu"}},
		store.Token{AgentID: "phone", Credentials: []string{"github-k3n9x2ab"}})
	hs.state.trusts = append(hs.state.trusts, store.JWTTrust{AgentID: "ci", Credentials: []string{"aws-eu"}})
	awsEUStamp := hs.state.creds[len(hs.state.creds)-2].Stamp()
	hs.state.mu.Unlock()
	w := hs.readCredentials(t, http.MethodGet, seamSecret)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("read = %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	var got struct {
		Credentials []map[string]any `json:"credentials"`
	}
	dec := json.NewDecoder(strings.NewReader(w.Body.String()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, c := range got.Credentials {
		gate, _ := c["gate"].(string)
		if gate == "" {
			t.Fatalf("credential %v: want non-empty gate", c)
		}
		allowed := []string{"id", "gate", "group", "label"}
		if gate == "aws" {
			allowed = append(allowed, "stamp", "agents")
			if _, has := c["sts_regions"]; has {
				allowed = append(allowed, "sts_regions")
			}
		}
		allowedKeys := len(c) == len(allowed)
		for _, key := range allowed {
			if _, has := c[key]; !has {
				allowedKeys = false
			}
		}
		if !allowedKeys {
			t.Fatalf("credential %v: unexpected keys", c)
		}
		id, _ := c["id"].(string)
		ids = append(ids, id)
	}
	want := "github-ro github-other github-stray other-sigv4 aws-main aws-github aws-off-table aws-mixed github-k3n9x2ab aws-eu"
	if strings.Join(ids, " ") != want {
		t.Fatalf("ids = %v, want %s", ids, want)
	}
	gh := got.Credentials[len(got.Credentials)-2]
	if gh["group"] != "github" || gh["label"] != "acme org" {
		t.Fatalf("github = %v", gh)
	}
	if _, has := gh["sts_regions"]; has {
		t.Fatalf("non-aws credential should omit sts_regions: %v", gh)
	}
	awsEU := got.Credentials[len(got.Credentials)-1]
	rawRegions, ok := awsEU["sts_regions"].([]any)
	if !ok {
		t.Fatalf("aws-eu sts_regions = %#v", awsEU["sts_regions"])
	}
	var regions []string
	for _, r := range rawRegions {
		if s, ok := r.(string); ok {
			regions = append(regions, s)
		}
	}
	if !slices.Equal(regions, []string{"us-east-2", "eu-west-1", "eu-central-1"}) {
		t.Fatalf("aws-eu sts_regions = %v, want [us-east-2 eu-west-1 eu-central-1]", regions)
	}
	if awsEU["stamp"] != awsEUStamp {
		t.Fatalf("aws-eu stamp = %v, want %s", awsEU["stamp"], awsEUStamp)
	}
	if agents, err := json.Marshal(awsEU["agents"]); err != nil || string(agents) != `["ci","laptop"]` {
		t.Fatalf("aws-eu agents = %s, %v", agents, err)
	}
	for _, c := range got.Credentials {
		if agents, isList := c["agents"].([]any); c["gate"] == "aws" && c["id"] != "aws-eu" && (!isList || len(agents) != 0) {
			t.Fatalf("a credential no machine holds serves agents %v", c["agents"])
		}
	}
	for _, leak := range []string{"scro-github", "GH_TOKEN", "sealed", "openai", "api.example.com", "ap-northeast-1", "ap-south-1", "ca-central-1", "sa-east-1", "us-gov-west-1"} {
		if strings.Contains(w.Body.String(), leak) {
			t.Fatalf("the read serves %q: %s", leak, w.Body.String())
		}
	}
	if logs := hs.logs.String(); strings.Contains(logs, "credential read") {
		t.Fatalf("a served read logged:\n%s", logs)
	}
}

// The read authenticates as a fetch does, takes only GET, answers 503 while
// the vault is not unlocked, logs each refusal, and spends no fetch budget and
// writes no audit record.
func TestCredentialsReadRefusals(t *testing.T) {
	hs := newHarness(t)
	hs.vaultState.set(VaultState{Vault: "unlocked", Since: t0, WindowEndsAt: t0.Add(1)})
	for _, secret := range []string{"", otherSecret, seamSecret + "x"} {
		w := hs.readCredentials(t, http.MethodGet, secret)
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" || strings.Contains(w.Body.String(), "github") {
			t.Fatalf("bearer %q: %d %s", secret, w.Code, w.Body.String())
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead} {
		if w := hs.readCredentials(t, method, seamSecret); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodGet {
			t.Fatalf("%s: %d", method, w.Code)
		}
	}
	for _, state := range []VaultState{{Vault: "locked", Since: t0, LockedBy: "start"}, {Vault: "uninitialized", Since: t0}} {
		hs.vaultState.set(state)
		if w := hs.readCredentials(t, http.MethodGet, seamSecret); w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"vault locked"}`+"\n" {
			t.Fatalf("%s: %d %s", state.Vault, w.Code, w.Body.String())
		}
	}
	logs := hs.logs.String()
	for _, want := range []string{`status=401 reason=unauthorized`, `status=405 reason="method not allowed"`, `status=503 reason="vault locked"`} {
		if !strings.Contains(logs, `msg="credential read refused" `+want) {
			t.Errorf("no log line %s:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, seamSecret) || strings.Contains(logs, otherSecret) {
		t.Fatalf("the log holds a bearer:\n%s", logs)
	}
	if n := len(hs.audit.records()); n != 0 {
		t.Fatalf("credential reads wrote %d audit records", n)
	}
}
