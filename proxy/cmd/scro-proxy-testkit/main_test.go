package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/testing/brokeradmin"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

func TestCredentialFlags(t *testing.T) {
	for name, tc := range map[string]struct {
		secrets, ids repeated
		group        string
		want, err    string
	}{
		"one token, default id":   {secrets: repeated{"s"}, want: "github-main"},
		"one token, named":        {secrets: repeated{"s"}, ids: repeated{"gh"}, want: "gh"},
		"one token in a group":    {secrets: repeated{"s"}, group: "github", want: "github-main"},
		"two tokens in a group":   {secrets: repeated{"a", "b"}, ids: repeated{"x", "y"}, group: "github", want: "x,y"},
		"no token":                {err: "--github-token is required"},
		"two tokens, default ids": {secrets: repeated{"a", "b"}, group: "github", err: "one per token"},
		"two tokens, one id":      {secrets: repeated{"a", "b"}, ids: repeated{"x"}, group: "github", err: "one per token"},
		"two tokens, no group":    {secrets: repeated{"a", "b"}, ids: repeated{"x", "y"}, err: "--group is required"},
		"duplicate id":            {secrets: repeated{"a", "b"}, ids: repeated{"x", "x"}, group: "github", err: "given twice"},
	} {
		got, err := credentialFlags(tc.secrets, tc.ids, tc.group)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: err %v, want %q", name, err, tc.err)
			}
			continue
		}
		if err != nil || strings.Join(got, ",") != tc.want {
			t.Errorf("%s: %v, %v; want %s", name, got, err, tc.want)
		}
	}
}

func TestCheckGateFlag(t *testing.T) {
	str := func(s string) *string { return &s }
	for name, tc := range map[string]struct {
		given      *string
		presetGate string
		want, err  string
	}{
		"not given":           {presetGate: "github", want: "github"},
		"the preset's":        {given: str("github"), presetGate: "github", want: "github"},
		"empty":               {given: str(""), presetGate: "github", err: "C4"},
		"another gate":        {given: str("other"), presetGate: "github", err: "C4"},
		"preset with no gate": {presetGate: "", err: "names no gate"},
	} {
		got, err := checkGateFlag(tc.given, tc.presetGate)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: err %v, want %q", name, err, tc.err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%s: %q, %v; want %q", name, got, err, tc.want)
		}
	}
}

func TestLLMKeyFlags(t *testing.T) {
	got, err := llmKeyFlags(repeated{"openai=sk-a=b", "gemini=AIza"}, []string{"github-main"})
	if err != nil || len(got) != 2 || got[0] != (llmKey{"openai", "sk-a=b"}) || got[1] != (llmKey{"gemini", "AIza"}) {
		t.Fatalf("llmKeyFlags = %v, %v", got, err)
	}
	for name, tc := range map[string]struct {
		keys repeated
		err  string
	}{
		"no =":                     {repeated{"openai"}, "PRESET=SECRET"},
		"empty secret":             {repeated{"openai="}, "PRESET=SECRET"},
		"empty preset":             {repeated{"=sk"}, "PRESET=SECRET"},
		"github":                   {repeated{"github=ghp"}, "D134"},
		"twice":                    {repeated{"openai=a", "openai=b"}, "given twice"},
		"clashes with a GitHub id": {repeated{"github-main=x"}, "given twice"},
	} {
		if _, err := llmKeyFlags(tc.keys, []string{"github-main"}); err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: err %v, want %q", name, err, tc.err)
		}
	}
}

func TestPrepareOfferState(t *testing.T) {
	dir := t.TempDir()
	mode := func(path string) os.FileMode {
		t.Helper()
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode().Perm()
	}
	fresh := filepath.Join(dir, "fresh.json")
	if err := prepareOfferState(fresh); err != nil || mode(fresh) != 0o600 {
		t.Fatalf("new file: %v, mode %o", err, mode(fresh))
	}
	loose := filepath.Join(dir, "loose.json")
	if err := os.WriteFile(loose, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := prepareOfferState(loose); err != nil || mode(loose) != 0o600 {
		t.Fatalf("an empty file with mode 644: %v, mode %o", err, mode(loose))
	}
	approves := filepath.Join(dir, "approves.json")
	os.WriteFile(approves, []byte(`{"admin":"http://127.0.0.1:1","origin":"https://vault.test","name":"old","passkey":{"id":"AAAA","alg":-7,"sign_count":3,"private_key":"AAAA","prf_secret":"AAAA"}}`), 0o640)
	if err := prepareOfferState(approves); err != nil || mode(approves) != 0o600 {
		t.Fatalf("a state file whose passkey approves only: %v, mode %o", err, mode(approves))
	}
	unlocks := filepath.Join(dir, "unlocks.json")
	os.WriteFile(unlocks, []byte(`{"admin":"x","origin":"y","name":"phone","passkey":{"id":"AAAA"},"prf_salt":"AAAA","wrapped_vault_key":"AAAA"}`), 0o600)
	if err := prepareOfferState(unlocks); err == nil || !strings.Contains(err.Error(), "unlocks") {
		t.Fatalf("a state file whose passkey unlocks: %v", err)
	}
	other := filepath.Join(dir, "other.txt")
	os.WriteFile(other, []byte("notes"), 0o600)
	if err := prepareOfferState(other); err == nil {
		t.Fatal("a file that is not a testkit state was accepted")
	}
	if err := prepareOfferState(filepath.Join(dir, "missing", "state.json")); err == nil {
		t.Fatal("a state file in a missing directory was accepted")
	}
}

// startOffersServer runs a proxy process with passkey offers on, set up and
// unlocked by a passkey that unlocks, and returns its client and passkey.
func startOffersServer(t *testing.T) (*brokeradmin.Client, brokeradmin.Passkey) {
	t.Helper()
	const origin = "https://vault.test"
	cfg, err := config.Parse([]string{"SCRO_PROXY_DATA_DIR=" + t.TempDir(), "SCRO_PROXY_VAULT_ORIGIN=" + origin, "SCRO_PROXY_PASSKEY_OFFERS=on"})
	if err != nil {
		t.Fatal(err)
	}
	cfg.ProxyAddr, cfg.AdminAddr, cfg.FetchAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
	logs := &syncBuffer{}
	ready := make(chan server.Addrs, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- server.Run(ctx, cfg, server.Options{Log: logs, Ready: func(a server.Addrs) { ready <- a }})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	})
	var addrs server.Addrs
	select {
	case addrs = <-ready:
	case err := <-done:
		t.Fatalf("Run returned before ready: %v", err)
	}
	c, err := brokeradmin.New("http://"+addrs.Admin.String(), origin)
	if err != nil {
		t.Fatal(err)
	}
	code, err := brokeradmin.SetupCode(strings.NewReader(logs.String()))
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.Setup(ctx, code, "phone")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Unlock(ctx, p, time.Hour); err != nil {
		t.Fatal(err)
	}
	return c, p
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// runOffer runs offer in the background and returns the code it prints and
// a channel with its result.
func runOffer(t *testing.T, c *brokeradmin.Client, statePath string, extra ...string) (string, <-chan error) {
	t.Helper()
	stdout := &syncBuffer{}
	result := make(chan error, 1)
	args := append([]string{"--admin", c.Base, "--origin", "https://vault.test", "--name", "canary-runner", "--state", statePath}, extra...)
	go func() { result <- offer(context.Background(), args, stdout, io.Discard) }()
	for i := 0; i < 200; i++ {
		if code := strings.TrimSpace(stdout.String()); code != "" {
			return code, result
		}
		select {
		case err := <-result:
			t.Fatalf("offer returned before printing a code: %v", err)
		case <-time.After(25 * time.Millisecond):
		}
	}
	t.Fatal("offer printed no code")
	return "", nil
}

// TestOffer: offer writes the key with mode 0600 before possession, prints
// the code the vault page shows, and returns once a person adds the passkey.
// The state file then loads, its passkey locks the vault and cannot unlock.
func TestOffer(t *testing.T) {
	c, phone := startOffersServer(t)
	ctx := context.Background()
	statePath := filepath.Join(t.TempDir(), "runner.json")
	code, result := runOffer(t, c, statePath)
	if fi, err := os.Stat(statePath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v, %v", fi, err)
	}
	offers, err := c.Offers(ctx)
	if err != nil || len(offers) != 1 {
		t.Fatalf("offers = %v, %v", offers, err)
	}
	if want := webauthn.OfferCode(webauthn.OfferChallenge(offers[0].OfferID, offers[0].PublicKey, nil)); code != want {
		t.Fatalf("printed code %q, the page derives %q", code, want)
	}
	if err := c.AddOffer(ctx, phone, offers[0]); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatalf("offer = %v", err)
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "prf_salt") || strings.Contains(string(raw), "wrapped_vault_key") || !strings.Contains(string(raw), `"name": "canary-runner"`) {
		t.Fatalf("state file = %s", raw)
	}
	if fi, _ := os.Stat(statePath); fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode after the add = %o", fi.Mode().Perm())
	}
	if err := lock(ctx, []string{"--state", statePath}); err != nil {
		t.Fatalf("lock with the offered passkey: %v", err)
	}
	if err := unlock(ctx, []string{"--state", statePath}); err == nil || !strings.Contains(err.Error(), "approves only") {
		t.Fatalf("unlock with the offered passkey = %v", err)
	}
	// The vault is locked now: a new offer is refused before any key is made.
	if err := offer(ctx, []string{"--admin", c.Base, "--origin", "https://vault.test", "--name", "x", "--state", filepath.Join(t.TempDir(), "x.json")}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "the vault is locked") {
		t.Fatalf("offer while locked = %v", err)
	}
	// A state file whose passkey approves only may be replaced by the next offer.
	if err := prepareOfferState(statePath); err != nil {
		t.Fatalf("the next offer into the same state file: %v", err)
	}
}

// TestOfferFails: offer exits with the reason when the offer closes or the
// wait ends before the passkey is added.
func TestOfferFails(t *testing.T) {
	c, phone := startOffersServer(t)
	ctx := context.Background()
	_, result := runOffer(t, c, filepath.Join(t.TempDir(), "a.json"), "--timeout", "1s")
	if err := <-result; err == nil || !strings.Contains(err.Error(), "not added within 1s") {
		t.Fatalf("offer after its timeout = %v", err)
	}
	// The first offer is still open on the proxy process; a lock closes it.
	if err := c.Lock(ctx, phone); err != nil {
		t.Fatal(err)
	}
	if err := c.Unlock(ctx, phone, time.Hour); err != nil {
		t.Fatal(err)
	}
	_, result = runOffer(t, c, filepath.Join(t.TempDir(), "b.json"))
	if err := c.Lock(ctx, phone); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err == nil || !strings.Contains(err.Error(), "the vault locked before the passkey was added") {
		t.Fatalf("offer after a lock = %v", err)
	}
	for _, args := range [][]string{
		{"--origin", "https://vault.test", "--name", "x", "--state", "s"},
		{"--admin", c.Base, "--origin", "https://vault.test", "--name", "x", "--state", "s", "--timeout", "0s"},
	} {
		if err := offer(ctx, args, io.Discard, io.Discard); err == nil {
			t.Errorf("offer %v was accepted", args)
		}
	}
}
