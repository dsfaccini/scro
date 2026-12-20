package brokeradmin_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/server"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/brokeradmin"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestFlow(t *testing.T) {
	const origin = "https://vault.test"
	cfg, err := config.Parse([]string{"SCRO_PROXY_DATA_DIR=" + t.TempDir(), "SCRO_PROXY_VAULT_ORIGIN=" + origin})
	if err != nil {
		t.Fatal(err)
	}
	cfg.ProxyAddr, cfg.AdminAddr, cfg.FetchAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
	logs := &lockedBuffer{}
	ready := make(chan server.Addrs, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- server.Run(ctx, cfg, server.Options{Log: logs, Ready: func(a server.Addrs) { ready <- a }})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	}()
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
	p, err := c.Setup(ctx, code, "testkit")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Unlock(ctx, p, time.Hour); err != nil {
		t.Fatal(err)
	}
	preset, err := c.Preset(ctx, "github")
	if err != nil {
		t.Fatal(err)
	}
	cred := brokeradmin.Credential{ID: "github-main", Secret: []byte("ghp_generated"), Allow: preset.Allow, Deny: preset.Deny, Inject: preset.Inject}
	var apiErr *brokeradmin.Error
	if err := c.PutCredential(ctx, p, cred); !errors.As(err, &apiErr) || apiErr.Status != 400 {
		t.Fatalf("credential.put on GitHub preset hosts with no gate = %v, want refused (C4)", err)
	}
	if preset.Gate != "github" {
		t.Fatalf("GitHub preset gate = %q, want github", preset.Gate)
	}
	cred.Gate = preset.Gate
	if err := c.PutCredential(ctx, p, cred); err != nil {
		t.Fatal(err)
	}
	var llm []brokeradmin.Credential
	for _, name := range []string{"openai", "anthropic", "gemini"} {
		pr, err := c.Preset(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		llm = append(llm, brokeradmin.Credential{ID: name, Secret: []byte("sk-" + name), Allow: pr.Allow, Deny: pr.Deny, Inject: pr.Inject, Env: pr.Env})
	}
	if err := c.PutMany(ctx, p, llm); err != nil {
		t.Fatalf("PutMany: %v", err)
	}
	if err := c.PutMany(ctx, p, llm[:1]); !errors.As(err, &apiErr) || apiErr.Status != 409 {
		t.Fatalf("PutMany over a stored id without Replaces = %v, want 409", err)
	}
	llm[0].Replaces = true
	if err := c.PutMany(ctx, p, llm[:1]); err != nil {
		t.Fatalf("PutMany with Replaces: %v", err)
	}
	token, err := c.Mint(ctx, p, "agent-1", []string{cred.ID, "openai", "anthropic", "gemini"}, time.Hour, []string{"127.0.0.1/32"})
	if err != nil || !strings.HasPrefix(token, "scro_") {
		t.Fatalf("Mint = %q, %v", token, err)
	}
	id, _, err := store.ParseToken(token)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Renew(ctx, p, id, 2*time.Hour); err != nil {
		t.Fatalf("Renew: %v", err)
	}
	if err := c.SetCredentials(ctx, p, id, []string{"openai", cred.ID}); err != nil {
		t.Fatalf("SetCredentials: %v", err)
	}
	if err := c.SetCredentials(ctx, p, id, []string{"mistral"}); !errors.As(err, &apiErr) || apiErr.Status != 400 {
		t.Fatalf("SetCredentials with an unknown credential = %v, want 400", err)
	}
	gemini, err := c.Preset(ctx, "gemini")
	if err != nil || strings.Join(gemini.Env, ",") != "GEMINI_API_KEY,GOOGLE_API_KEY" {
		t.Fatalf("gemini preset env = %v, %v", gemini.Env, err)
	}
	if pem, err := c.CAPEM(ctx); err != nil || !bytes.HasPrefix(pem, []byte("-----BEGIN CERTIFICATE-----")) {
		t.Fatalf("CAPEM = %q, %v", pem, err)
	}
	if err := c.Lock(ctx, p); err != nil {
		t.Fatal(err)
	}
	if s, err := c.Status(ctx); err != nil || s.Vault != "locked" {
		t.Fatalf("status after lock = %+v, %v", s, err)
	}
	if err := c.Unlock(ctx, p, time.Minute); err != nil {
		t.Fatalf("unlock after lock: %v", err)
	}
	if strings.Contains(logs.String(), token) || strings.Contains(logs.String(), "ghp_generated") {
		t.Error("broker log contains the token or the secret")
	}
}

// TestOfferFlow: a passkey offer through the client, as the testkit makes
// it and the vault page adds it, on a proxy process with offers on.
func TestOfferFlow(t *testing.T) {
	const origin = "https://vault.test"
	cfg, err := config.Parse([]string{"SCRO_PROXY_DATA_DIR=" + t.TempDir(), "SCRO_PROXY_VAULT_ORIGIN=" + origin, "SCRO_PROXY_PASSKEY_OFFERS=on"})
	if err != nil {
		t.Fatal(err)
	}
	cfg.ProxyAddr, cfg.AdminAddr, cfg.FetchAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
	logs := &lockedBuffer{}
	ready := make(chan server.Addrs, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- server.Run(ctx, cfg, server.Options{Log: logs, Ready: func(a server.Addrs) { ready <- a }})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	}()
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
	var saved *softpasskey.Credential
	o, runner, err := c.OfferPasskey(ctx, "runner", func(cred *softpasskey.Credential) error { saved = cred; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if saved != runner || saved.SignCount != 1 || len(o.Code) != 9 {
		t.Fatalf("saved %v before the possession, code %q", saved, o.Code)
	}
	offers, err := c.Offers(ctx)
	if err != nil || len(offers) != 1 || !bytes.Equal(offers[0].OfferID, o.ID) || !bytes.Equal(offers[0].CredentialID, runner.ID) {
		t.Fatalf("Offers = %+v, %v", offers, err)
	}
	if err := c.AddOffer(ctx, p, offers[0]); err != nil {
		t.Fatal(err)
	}
	s, err := c.Status(ctx)
	if err != nil || !s.PasskeyOffers || len(s.Passkeys) != 2 || !bytes.Equal(s.Passkeys[1].CredentialID, runner.ID) || s.Passkeys[1].Kind != "approves only" {
		t.Fatalf("status = %+v, %v", s, err)
	}
	// The offered passkey locks the vault, and cannot unlock it.
	r := brokeradmin.Passkey{Cred: runner, Name: "runner"}
	if err := c.Lock(ctx, r); err != nil {
		t.Fatal(err)
	}
	var apiErr *brokeradmin.Error
	if _, err := c.Act(ctx, map[string]any{"kind": "vault.unlock", "duration_s": 60}, runner, nil, map[string]any{"vault_key": webauthn.Base64URL(make([]byte, 32))}); !errors.As(err, &apiErr) || apiErr.Status != 403 {
		t.Fatalf("unlock by the offered passkey = %v, want 403", err)
	}
}

func TestSetupCode(t *testing.T) {
	log := `{"msg":"starting"}
{"level":"WARN","msg":"vault is not set up","setup_code":"AAAAAAAAAAAAAAAAAAAAAAAAAA"}
not json
{"level":"WARN","msg":"vault is not set up","setup_code":"BBBBBBBBBBBBBBBBBBBBBBBBBB"}
`
	if got, err := brokeradmin.SetupCode(strings.NewReader(log)); err != nil || got != "BBBBBBBBBBBBBBBBBBBBBBBBBB" {
		t.Errorf("SetupCode = %q, %v, want the last code", got, err)
	}
	if _, err := brokeradmin.SetupCode(strings.NewReader(`{"msg":"starting"}`)); err == nil {
		t.Error("SetupCode found a code in a log without one")
	}
}
