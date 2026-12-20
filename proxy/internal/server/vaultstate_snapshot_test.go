package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/blocks"
	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/fetch"
	"github.com/dsfaccini/scro/proxy/internal/requests"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

type serverHoldingBlocks struct {
	inner *blocks.List

	mu          sync.Mutex
	holdLift    bool
	enteredLift chan struct{}
	releaseLift chan struct{}
}

func (b *serverHoldingBlocks) Start(agentID, instanceID string) (blocks.Block, error) {
	return b.inner.Start(agentID, instanceID)
}

func (b *serverHoldingBlocks) Lift(agentID, instanceID string) (bool, error) {
	b.mu.Lock()
	hold := b.holdLift
	entered := b.enteredLift
	release := b.releaseLift
	b.holdLift = false
	b.mu.Unlock()
	if hold {
		close(entered)
		<-release
	}
	return b.inner.Lift(agentID, instanceID)
}

func (b *serverHoldingBlocks) Active() []blocks.Block {
	return b.inner.Active()
}

func (b *serverHoldingBlocks) Err() error {
	return b.inner.Err()
}

func (b *serverHoldingBlocks) ActiveWithRev() ([]blocks.Block, uint64, error) {
	return b.inner.ActiveWithRev()
}

func (b *serverHoldingBlocks) ActiveWithRevAt(now time.Time) ([]blocks.Block, uint64, error) {
	return b.inner.ActiveWithRevAt(now)
}

type serverHoldingAudit struct {
	inner *audit.Log

	mu             sync.Mutex
	holdBeforeNext bool
	holdAfterNext  bool
	enteredAppend  chan struct{}
	releaseAppend  chan struct{}
}

func (a *serverHoldingAudit) Append(e audit.Entry) error {
	a.mu.Lock()
	holdBefore := a.holdBeforeNext
	holdAfter := a.holdAfterNext
	entered := a.enteredAppend
	release := a.releaseAppend
	a.holdBeforeNext = false
	a.holdAfterNext = false
	a.mu.Unlock()
	if holdBefore {
		close(entered)
		<-release
	}
	if err := a.inner.Append(e); err != nil {
		return err
	}
	if holdAfter {
		close(entered)
		<-release
	}
	return nil
}

func (a *serverHoldingAudit) Tail(n int) ([]json.RawMessage, error) {
	return a.inner.Tail(n)
}

func (a *serverHoldingAudit) Records() int {
	return a.inner.Records()
}

type fixedVaultClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fixedVaultClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fixedVaultClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func (c *fixedVaultClock) AfterFunc(d time.Duration, f func()) func() bool {
	return func() bool { return false }
}

type vaultStateHTTPResp struct {
	Vault        string  `json:"vault"`
	LockedBy     *string `json:"locked_by"`
	StateSeq     uint64  `json:"state_seq"`
	AuditRecords int     `json:"audit_records"`
	VaultID      string  `json:"vault_id"`
	BlocksRev    string  `json:"blocks_rev"`
	Blocks       []struct {
		AgentID    string `json:"agent_id"`
		InstanceID string `json:"instance_id"`
	} `json:"blocks"`
}

func TestAdapterVaultStateHeldBlockLiftAndBindFirstUseOverHTTP(t *testing.T) {
	dataDir := t.TempDir()
	clk := &fixedVaultClock{now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)}
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	al, err := audit.Open(filepath.Join(dataDir, AuditFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = al.Close() })
	ctlAudit := &serverHoldingAudit{inner: al}

	bl, err := blocks.Open(dataDir, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	hb := &serverHoldingBlocks{inner: bl}

	brokerCA, err := ca.LoadOrCreate(dataDir, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	rcKey, err := admin.LoadOrCreateReadCookieKey(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	v := vault.New(nil, clk, admin.RecordExpiry(ctlAudit, slog.New(slog.NewTextHandler(io.Discard, nil))))

	const (
		rpID        = "vault.example.com"
		vaultOrigin = "https://vault.example.com"
		seamSecret  = "test-seam-secret-at-least-32-bytes!!"
	)
	cfg, err := config.Parse([]string{
		"SCRO_PROXY_DATA_DIR=" + dataDir,
		"SCRO_PROXY_VAULT_ORIGIN=" + vaultOrigin,
		"SCRO_PROXY_GATE_URL=http://127.0.0.1:9",
		"SCRO_PROXY_SEAM_SECRET=" + seamSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	auth := softpasskey.New(rpID, vaultOrigin)
	h, err := admin.New(admin.Options{
		Store:         st,
		Vault:         v,
		Audit:         ctlAudit,
		Blocks:        hb,
		RelyingParty:  webauthn.RelyingParty{ID: rpID, Origin: vaultOrigin},
		CA:            brokerCA,
		ReadCookieKey: rcKey,
		Now:           clk.Now,
		Logger:        slog.New(slog.NewJSONHandler(logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	a := &adapter{
		store:       st,
		vault:       v,
		audit:       al,
		binder:      h,
		blocks:      bl,
		vaultOrigin: vaultOrigin,
		now:         clk.Now,
		startedAt:   clk.Now(),
	}
	fh, err := fetch.New(fetch.Config{
		Credentials: a,
		Tokens:      a,
		Vault:       a,
		Passkeys:    h,
		VaultStates: a,
		Requests:    requests.New(clk.Now, time.Minute),
		Audit:       al,
		SeamSecret:  cfg.GateProcess.SeamSecret,
		Now:         clk.Now,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Helpers to drive real admin HTTP routes and real GET /v1/vault-state.
	var readCookie string
	adminDo := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var r io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			r = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, r)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if readCookie != "" {
			req.AddCookie(&http.Cookie{Name: admin.ReadCookieName, Value: readCookie})
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		for _, c := range rec.Result().Cookies() {
			if c.Name == admin.ReadCookieName {
				readCookie = c.Value
			}
		}
		return rec
	}

	issueAndAct := func(act map[string]any, pk *softpasskey.Credential, extra map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		chRec := adminDo(http.MethodPost, "/v1/challenges", map[string]any{"action": act})
		if chRec.Code != http.StatusOK {
			t.Fatalf("POST /v1/challenges failed: %d %s", chRec.Code, chRec.Body.String())
		}
		var chResp struct {
			Challenge webauthn.Base64URL `json:"challenge"`
			Nonce     webauthn.Base64URL `json:"nonce"`
		}
		if err := json.Unmarshal(chRec.Body.Bytes(), &chResp); err != nil {
			t.Fatal(err)
		}
		body := map[string]any{"action": act, "nonce": chResp.Nonce}
		if pk != nil {
			ass, err := pk.Assert(chResp.Challenge)
			if err != nil {
				t.Fatal(err)
			}
			body["assertion"] = ass
		}
		for k, val := range extra {
			body[k] = val
		}
		return adminDo(http.MethodPost, "/v1/actions", body)
	}

	getVaultState := func() vaultStateHTTPResp {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, fetch.VaultStatePath, nil)
		req.Header.Set("Authorization", "Bearer "+seamSecret)
		rec := httptest.NewRecorder()
		fh.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /v1/vault-state failed: %d %s", rec.Code, rec.Body.String())
		}
		var out vaultStateHTTPResp
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// 1. Set up, unlock, and mint a bind-first-use token for agent "laptop".
	var code string
	for _, line := range bytes.Split([]byte(logs.String()), []byte("\n")) {
		var rec map[string]any
		if json.Unmarshal(line, &rec) == nil {
			if sc, ok := rec["setup_code"].(string); ok && sc != "" {
				code = sc
			}
		}
	}
	if code == "" {
		t.Fatalf("missing setup_code in logs: %s", logs.String())
	}
	vk := softpasskey.NewVaultKey()
	check, err := vault.SealVaultCheck(vk)
	if err != nil {
		t.Fatal(err)
	}
	salt := softpasskey.NewPRFSalt()
	pk, reg, err := auth.Register(salt)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := softpasskey.WrapWithPRF(pk.PRF(salt), vk)
	if err != nil {
		t.Fatal(err)
	}
	setupAct := map[string]any{
		"kind":              admin.KindVaultSetup,
		"vault_check":       webauthn.Base64URL(check),
		"credential_id":     webauthn.Base64URL(pk.ID),
		"name":              "laptop-key",
		"public_key":        webauthn.Base64URL(reg.PublicKey),
		"alg":               reg.Alg,
		"prf_salt":          webauthn.Base64URL(salt),
		"wrapped_vault_key": webauthn.Base64URL(wrapped),
	}
	chRec := adminDo(http.MethodPost, "/v1/challenges", map[string]any{"action": setupAct})
	if chRec.Code != http.StatusOK {
		t.Fatalf("setup challenge: %d %s", chRec.Code, chRec.Body.String())
	}
	var setupCh struct {
		Challenge webauthn.Base64URL `json:"challenge"`
		Nonce     webauthn.Base64URL `json:"nonce"`
	}
	_ = json.Unmarshal(chRec.Body.Bytes(), &setupCh)
	poss, err := pk.Assert(setupCh.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	mk, err := vault.NewMACKey(vk)
	if err != nil {
		t.Fatal(err)
	}
	defer mk.Clear()
	be := webauthn.BackupEligible(reg.AuthenticatorData)
	pkRec := store.Passkey{
		CredentialID:    pk.ID,
		Name:            "laptop-key",
		PublicKey:       reg.PublicKey,
		Alg:             reg.Alg,
		PRFSalt:         salt,
		WrappedVaultKey: wrapped,
		BackupEligible:  &be,
	}
	pkMACMsg, err := pkRec.MACMessage()
	if err != nil {
		t.Fatal(err)
	}
	pkMAC, err := mk.RecordMAC(pkMACMsg)
	if err != nil {
		t.Fatal(err)
	}
	if rec := adminDo(http.MethodPost, "/v1/actions", map[string]any{
		"action":       setupAct,
		"nonce":        setupCh.Nonce,
		"setup_code":   code,
		"registration": reg,
		"possession":   poss,
		"passkey_mac":  webauthn.Base64URL(pkMAC),
	}); rec.Code != http.StatusOK {
		t.Fatalf("vault.setup: %d %s", rec.Code, rec.Body.String())
	}
	if rec := issueAndAct(map[string]any{"kind": admin.KindVaultUnlock, "duration_s": 3600}, pk, map[string]any{
		"vault_key": webauthn.Base64URL(vk),
	}); rec.Code != http.StatusOK {
		t.Fatalf("vault.unlock: %d %s", rec.Code, rec.Body.String())
	}
	mintRec := issueAndAct(map[string]any{
		"kind":           admin.KindTokenMint,
		"agent_id":       "laptop",
		"credentials":    []string{},
		"ttl_s":          3600,
		"source_cidrs":   []string{},
		"bind_first_use": true,
	}, pk, nil)
	if mintRec.Code != http.StatusOK {
		t.Fatalf("token.mint: %d %s", mintRec.Code, mintRec.Body.String())
	}
	var mintResp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(mintRec.Body.Bytes(), &mintResp); err != nil || mintResp.ID == "" {
		t.Fatalf("mintResp decode: %v %s", err, mintRec.Body.String())
	}

	// 2. No-Fence producer omits blocks_rev on the wire (even as internal rev advances > 1).
	beforeBlock := getVaultState()
	if beforeBlock.BlocksRev != "" || len(beforeBlock.Blocks) != 0 {
		t.Fatalf("no-Fence beforeBlock expected omitted blocks_rev and blocks=[], got %+v", beforeBlock)
	}
	if rec := adminDo(http.MethodPost, "/v1/blocks", map[string]any{"agent_id": "laptop"}); rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/blocks: %d %s", rec.Code, rec.Body.String())
	}
	preLift := getVaultState()
	if len(preLift.Blocks) != 1 || preLift.Blocks[0].AgentID != "laptop" || preLift.BlocksRev != "" {
		t.Fatalf("no-Fence preLift expected laptop block with omitted blocks_rev, got %+v", preLift)
	}

	// 3. Hold block.lift right before blocks.Lift (after audit + state.json committed).
	liftAct := map[string]any{"kind": admin.KindBlockLift, "agent_id": "laptop"}
	chLift := adminDo(http.MethodPost, "/v1/challenges", map[string]any{"action": liftAct})
	if chLift.Code != http.StatusOK {
		t.Fatalf("lift challenge: %d %s", chLift.Code, chLift.Body.String())
	}
	var liftCh struct {
		Challenge webauthn.Base64URL `json:"challenge"`
		Nonce     webauthn.Base64URL `json:"nonce"`
	}
	_ = json.Unmarshal(chLift.Body.Bytes(), &liftCh)
	liftAss, err := pk.Assert(liftCh.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	liftBody := map[string]any{"action": liftAct, "nonce": liftCh.Nonce, "assertion": liftAss}

	enteredLift := make(chan struct{})
	releaseLift := make(chan struct{})
	hb.mu.Lock()
	hb.holdLift = true
	hb.enteredLift = enteredLift
	hb.releaseLift = releaseLift
	hb.mu.Unlock()

	liftDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		liftDone <- adminDo(http.MethodPost, "/v1/actions", liftBody)
	}()
	<-enteredLift

	// Confirm the raw state straddles (counters advanced, block still active).
	if st.StateSeq() != preLift.StateSeq+1 || al.Records() != preLift.AuditRecords+1 || len(bl.Active()) != 1 {
		t.Fatalf("expected straddle window state_seq=%d audit=%d blocks=%d", st.StateSeq(), al.Records(), len(bl.Active()))
	}

	httpSnapCh := make(chan vaultStateHTTPResp, 1)
	go func() {
		httpSnapCh <- getVaultState()
	}()
	select {
	case torn := <-httpSnapCh:
		close(releaseLift)
		<-liftDone
		t.Fatalf("GET /v1/vault-state returned torn pre-lift block with post-lift counters: %+v", torn)
	case <-time.After(40 * time.Millisecond):
	}

	close(releaseLift)
	if rec := <-liftDone; rec.Code != http.StatusOK {
		t.Fatalf("block.lift failed: %d %s", rec.Code, rec.Body.String())
	}
	postLift := <-httpSnapCh
	if postLift.StateSeq != preLift.StateSeq+1 || postLift.AuditRecords != preLift.AuditRecords+1 || len(postLift.Blocks) != 0 || postLift.BlocksRev != "" {
		t.Fatalf("postLift inconsistent: pre=%+v post=%+v", preLift, postLift)
	}

	// 4. Held BindFirstUse control: hold Audit.Append inside Store.Update before
	// state.json seals and verify GET /v1/vault-state cannot tear AuditRecords vs StateSeq.
	preBind := getVaultState()
	enteredBind := make(chan struct{})
	releaseBind := make(chan struct{})
	ctlAudit.mu.Lock()
	ctlAudit.holdAfterNext = true
	ctlAudit.enteredAppend = enteredBind
	ctlAudit.releaseAppend = releaseBind
	ctlAudit.mu.Unlock()

	bindErrCh := make(chan error, 1)
	go func() {
		_, berr := h.BindFirstUse(mintResp.ID, netip.MustParseAddr("198.51.100.7"))
		bindErrCh <- berr
	}()
	<-enteredBind
	// Confirm raw audit has already incremented while BindFirstUse is still inside Store.Update before sealing state.json.
	if al.Records() != preBind.AuditRecords+1 {
		t.Fatalf("expected BindFirstUse straddle audit=%d (want %d)", al.Records(), preBind.AuditRecords+1)
	}

	bindSnapCh := make(chan vaultStateHTTPResp, 1)
	go func() {
		bindSnapCh <- getVaultState()
	}()
	select {
	case torn := <-bindSnapCh:
		close(releaseBind)
		<-bindErrCh
		t.Fatalf("GET /v1/vault-state returned torn mid-BindFirstUse state: %+v", torn)
	case <-time.After(40 * time.Millisecond):
	}

	close(releaseBind)
	if berr := <-bindErrCh; berr != nil {
		t.Fatalf("BindFirstUse failed: %v", berr)
	}
	postBind := <-bindSnapCh
	if postBind.StateSeq != preBind.StateSeq+1 || postBind.AuditRecords != preBind.AuditRecords+1 {
		t.Fatalf("postBind inconsistent: pre=%+v post=%+v", preBind, postBind)
	}

	// 5. Held Vault expiry control over HTTP GET /v1/vault-state: hold
	// vault.expire audit.Append and verify GET /v1/vault-state blocks until
	// expiry audit lands, returning coherent (vault="locked", locked_by="window",
	// audit_records=pre+1).
	preExp := getVaultState()
	if preExp.Vault != "unlocked" {
		t.Fatalf("expected unlocked before expiry test, got %+v", preExp)
	}
	enteredExp := make(chan struct{})
	releaseExp := make(chan struct{})
	ctlAudit.mu.Lock()
	ctlAudit.holdBeforeNext = true
	ctlAudit.enteredAppend = enteredExp
	ctlAudit.releaseAppend = releaseExp
	ctlAudit.mu.Unlock()

	clk.Advance(2 * time.Hour)
	expDone := make(chan vault.State, 1)
	go func() {
		expDone <- v.State()
	}()
	<-enteredExp

	expSnapCh := make(chan vaultStateHTTPResp, 1)
	go func() {
		expSnapCh <- getVaultState()
	}()
	select {
	case torn := <-expSnapCh:
		close(releaseExp)
		<-expDone
		t.Fatalf("GET /v1/vault-state returned torn expiry state while vault.expire append held: %+v", torn)
	case <-time.After(40 * time.Millisecond):
	}

	close(releaseExp)
	if st := <-expDone; st != vault.Locked {
		t.Fatalf("expected Locked after expiry, got %v", st)
	}
	postExp := <-expSnapCh
	if postExp.Vault != "locked" || postExp.LockedBy == nil || *postExp.LockedBy != "window" || postExp.AuditRecords != preExp.AuditRecords+1 {
		t.Fatalf("postExp inconsistent: pre=%+v post=%+v", preExp, postExp)
	}
}

func TestServerRunBlocksRevUpgradeVsEstablishedSidecarLossAndMismatch(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	clk := &fixedVaultClock{now: now}

	makeCfg := func(t *testing.T) (config.Config, string, string) {
		t.Helper()
		base := t.TempDir()
		dataDir := filepath.Join(base, "data")
		fenceDir := filepath.Join(base, "fence")
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(fenceDir, 0o700); err != nil {
			t.Fatal(err)
		}
		fencePath := filepath.Join(fenceDir, "fence.json")
		cfg, err := config.Parse([]string{
			"SCRO_PROXY_DATA_DIR=" + dataDir,
			"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
			"SCRO_PROXY_FENCE_PATH=" + fencePath,
		})
		if err != nil {
			t.Fatal(err)
		}
		cfg.ProxyAddr, cfg.AdminAddr, cfg.FetchAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
		return cfg, dataDir, fencePath
	}

	writeDummyFence := func(t *testing.T, dataDir, fencePath, mode string) {
		t.Helper()
		ff, err := devices.OpenFileFence(dataDir, fencePath)
		if err != nil {
			t.Fatal(err)
		}
		rec := devices.FenceRecord{
			V:                        1,
			MinProtocolVersion:       1,
			VaultID:                  devices.StrPtr("0000000000000000000000000000000000000000000000000000000000000000"),
			EnforcementMode:          mode,
			EnforcementGeneration:    "1",
			FenceSeq:                 "1",
			GlobalSignoutEpoch:       "1",
			JournalEpoch:             "0",
			PrevWitnessHash:          devices.ZeroWitnessHash,
			WitnessHash:              "1111111111111111111111111111111111111111111111111111111111111111",
			VaultStateSHA256:         "2222222222222222222222222222222222222222222222222222222222222222",
			LockedDefensesSHA256:     "3333333333333333333333333333333333333333333333333333333333333333",
			DevicesStoreSHA256:       "4444444444444444444444444444444444444444444444444444444444444444",
			UpdatedAt:                devices.FormatUtcSeconds(now),
			WriterInstanceID:         "test-writer",
			ActivePasskeyIDs:         []string{},
			ActivePasskeyVerifiers:   []devices.PasskeyVerifierEntry{},
			ActivePendingAttempts:    []devices.FencePendingAttempt{},
			ActiveRecoveryPasskeyIDs: []string{},
		}
		if mode == devices.ModeStaged {
			rec.EnforcementGeneration = "0"
		}
		if err := ff.CompareAndSwap("0", devices.ZeroWitnessHash, rec); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Genuine first v0.10.0 upgrade: blocks.json exists, NO devices.json/fence.json/blocks-rev.json.
	// server.Run boots cleanly and persists blocks-rev.json ("1").
	t.Run("genuine_v010_upgrade_initializes_sidecar", func(t *testing.T) {
		cfg, dataDir, _ := makeCfg(t)
		legacyBlocks := []byte(`{"blocks":[{"agent_id":"laptop","started_at":"2026-12-14T12:00:00Z","ends_at":"2026-12-14T13:00:00Z"}]}` + "\n")
		if err := os.WriteFile(filepath.Join(dataDir, blocks.FileName), legacyBlocks, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		err := Run(ctx, cfg, Options{Clock: clk, Log: &syncBuffer{}, Ready: func(Addrs) { cancel() }})
		if err != nil {
			t.Fatalf("genuine v0.10.0 upgrade failed: %v", err)
		}
		bl, err := blocks.OpenWithOptions(dataDir, clk.Now, blocks.OpenOptions{RequireSidecar: true})
		if err != nil || bl.Rev() != 1 {
			t.Fatalf("expected persisted blocks-rev.json rev=1 after upgrade, got rev=%d err=%v", bl.Rev(), err)
		}
	})

	// 2. Established enforced R21 volume missing blocks-rev.json fails closed at server.Run.
	t.Run("established_enforced_missing_sidecar_fails_closed", func(t *testing.T) {
		cfg, dataDir, fencePath := makeCfg(t)
		writeDummyFence(t, dataDir, fencePath, devices.ModeEnforced)
		legacyBlocks := []byte(`{"blocks":[{"agent_id":"laptop","started_at":"2026-12-14T12:00:00Z","ends_at":"2026-12-14T13:00:00Z"}]}` + "\n")
		if err := os.WriteFile(filepath.Join(dataDir, blocks.FileName), legacyBlocks, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		err := Run(ctx, cfg, Options{Clock: clk, Log: &syncBuffer{}, Ready: func(Addrs) { cancel(); t.Error("server started despite missing sidecar") }})
		if !errors.Is(err, blocks.ErrInvalidFile) {
			t.Fatalf("expected blocks.ErrInvalidFile on missing sidecar, got %v", err)
		}
	})

	// 3. Established enforced R21 volume with mismatched blocks.json checksum fails closed.
	t.Run("established_enforced_mismatched_blocks_fails_closed", func(t *testing.T) {
		cfg, dataDir, fencePath := makeCfg(t)
		bl, err := blocks.OpenWithOptions(dataDir, clk.Now, blocks.OpenOptions{PersistOnInit: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bl.Start("laptop", ""); err != nil {
			t.Fatal(err)
		}
		writeDummyFence(t, dataDir, fencePath, devices.ModeEnforced)
		// Replace blocks.json with a different valid block list without updating blocks-rev.json.
		replaced := []byte(`{"blocks":[{"agent_id":"other","started_at":"2026-12-14T12:00:00Z","ends_at":"2026-12-14T13:00:00Z"}]}` + "\n")
		if err := os.WriteFile(filepath.Join(dataDir, blocks.FileName), replaced, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		err = Run(ctx, cfg, Options{Clock: clk, Log: &syncBuffer{}, Ready: func(Addrs) { cancel(); t.Error("server started despite enforced blocks checksum mismatch") }})
		if !errors.Is(err, blocks.ErrInvalidFile) {
			t.Fatalf("expected blocks.ErrInvalidFile on enforced mismatch, got %v", err)
		}
	})

	// 4. Supported staged R21 volume with v0.10.0 rollback mutation advances blocks_rev monotonically (1 -> 2).
	t.Run("established_staged_v010_rollback_advances_rev", func(t *testing.T) {
		cfg, dataDir, fencePath := makeCfg(t)
		bl, err := blocks.OpenWithOptions(dataDir, clk.Now, blocks.OpenOptions{PersistOnInit: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bl.Start("laptop", ""); err != nil {
			t.Fatal(err)
		}
		writeDummyFence(t, dataDir, fencePath, devices.ModeStaged)
		replaced := []byte(`{"blocks":[{"agent_id":"other","started_at":"2026-12-14T12:00:00Z","ends_at":"2026-12-14T13:00:00Z"}]}` + "\n")
		if err := os.WriteFile(filepath.Join(dataDir, blocks.FileName), replaced, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		// server.Run may subsequently fail or fence in admin.New because dummy fence
		// has synthetic hashes, which is fine — blocks.OpenWithOptions runs BEFORE admin.New
		// and must have advanced blocks-rev.json cleanly from 1 -> 2.
		_ = Run(ctx, cfg, Options{Clock: clk, Log: &syncBuffer{}, Ready: func(Addrs) { cancel() }})
		reopened, err := blocks.OpenWithOptions(dataDir, clk.Now, blocks.OpenOptions{RequireSidecar: true})
		if err != nil {
			t.Fatalf("reopen after staged rollback: %v", err)
		}
		if active, rev, err := reopened.ActiveWithRev(); err != nil || len(active) != 1 || active[0].AgentID != "other" || rev != 2 {
			t.Fatalf("expected staged rollback to advance rev 1 -> 2 with [other], got (%+v, %d, %v)", active, rev, err)
		}
	})

	// 5. Established no-Fence volume with accepted mutations (rev = 3 > 1)
	// omits blocks_rev on GET /v1/vault-state (so Gate never accepts a revision
	// before R21 fencing is configured), tolerates missing sidecar before R21
	// enablement, and once Fence-backed R21 is enabled publishes blocks_rev and
	// fails closed if blocks-rev.json is later removed.
	t.Run("established_no_fence_rev_gt_1_omits_blocks_rev_until_r21_fenced", func(t *testing.T) {
		base := t.TempDir()
		dataDir := filepath.Join(base, "data")
		fenceDir := filepath.Join(base, "fence")
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(fenceDir, 0o700); err != nil {
			t.Fatal(err)
		}
		const seamSecret = "test-seam-secret-at-least-32-bytes!!"

		// Seed an initialized state.json (VaultCheck + passkey + MAC) and an
		// established block history (rev=3 > 1).
		st, err := store.Open(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		auth := softpasskey.New("vault.example.com", "https://vault.example.com")
		vk := softpasskey.NewVaultKey()
		vc, err := vault.SealVaultCheck(vk)
		if err != nil {
			t.Fatal(err)
		}
		salt := softpasskey.NewPRFSalt()
		pk, reg, err := auth.Register(salt)
		if err != nil {
			t.Fatal(err)
		}
		wrapped, err := softpasskey.WrapWithPRF(pk.PRF(salt), vk)
		if err != nil {
			t.Fatal(err)
		}
		mk, err := vault.NewMACKey(vk)
		if err != nil {
			t.Fatal(err)
		}
		defer mk.Clear()
		be := webauthn.BackupEligible(reg.AuthenticatorData)
		pkRec := store.Passkey{
			CredentialID:    pk.ID,
			Name:            "laptop-key",
			PublicKey:       reg.PublicKey,
			Alg:             reg.Alg,
			PRFSalt:         salt,
			WrappedVaultKey: wrapped,
			BackupEligible:  &be,
		}
		pkMACMsg, err := pkRec.MACMessage()
		if err != nil {
			t.Fatal(err)
		}
		pkRec.MAC, err = mk.RecordMAC(pkMACMsg)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Update(func(s *store.State) error {
			s.VaultCheck = vc
			s.Passkeys = []store.Passkey{pkRec}
			return s.Seal(mk)
		}); err != nil {
			t.Fatal(err)
		}
		bl, err := blocks.OpenWithOptions(dataDir, clk.Now, blocks.OpenOptions{PersistOnInit: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bl.Start("laptop", ""); err != nil {
			t.Fatal(err)
		}
		if _, err := bl.Lift("laptop", ""); err != nil {
			t.Fatal(err)
		}
		if _, err := bl.Start("laptop", ""); err != nil {
			t.Fatal(err)
		}
		if bl.Rev() != 3 {
			t.Fatalf("expected seeded rev=3, got %d", bl.Rev())
		}

		fetchVaultStateBody := func(t *testing.T, cfg config.Config) string {
			t.Helper()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var gotBody string
			var fetchErr error
			err := Run(ctx, cfg, Options{
				Clock: clk,
				Log:   &syncBuffer{},
				Ready: func(a Addrs) {
					defer cancel()
					req, rErr := http.NewRequest(http.MethodGet, "http://"+a.Fetch.String()+fetch.VaultStatePath, nil)
					if rErr != nil {
						fetchErr = rErr
						return
					}
					req.Header.Set("Authorization", "Bearer "+seamSecret)
					resp, doErr := http.DefaultClient.Do(req)
					if doErr != nil {
						fetchErr = doErr
						return
					}
					defer resp.Body.Close()
					raw, _ := io.ReadAll(resp.Body)
					if resp.StatusCode != http.StatusOK {
						fetchErr = errors.New("status " + resp.Status + ": " + string(raw))
						return
					}
					gotBody = string(raw)
				},
			})
			if err != nil {
				t.Fatalf("server.Run failed: %v", err)
			}
			if fetchErr != nil {
				t.Fatalf("GET /v1/vault-state failed: %v", fetchErr)
			}
			return gotBody
		}

		// (a) Boot WITHOUT FencePath: GET /v1/vault-state MUST OMIT blocks_rev even at rev=3!
		noFenceCfg, err := config.Parse([]string{
			"SCRO_PROXY_DATA_DIR=" + dataDir,
			"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
			"SCRO_PROXY_GATE_URL=http://127.0.0.1:9",
			"SCRO_PROXY_SEAM_SECRET=" + seamSecret,
		})
		if err != nil {
			t.Fatal(err)
		}
		noFenceCfg.ProxyAddr, noFenceCfg.AdminAddr, noFenceCfg.FetchAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
		bodyNoFence := fetchVaultStateBody(t, noFenceCfg)
		if bytes.Contains([]byte(bodyNoFence), []byte(`"blocks_rev"`)) {
			t.Fatalf("no-Fence server with rev=3 must omit blocks_rev on wire, got: %s", bodyNoFence)
		}
		if !bytes.Contains([]byte(bodyNoFence), []byte(`"agent_id":"laptop"`)) {
			t.Fatalf("expected active laptop block in no-Fence vault-state, got: %s", bodyNoFence)
		}

		// (b) Remove blocks-rev.json while no-Fence (Gate never accepted any blocks_rev):
		// booting into Fence-backed R21 for the first time initializes devices.json,
		// fence.json, and blocks-rev.json ("1") and publishes "blocks_rev":"1".
		if err := os.Remove(filepath.Join(dataDir, blocks.RevFileName)); err != nil {
			t.Fatal(err)
		}
		fencePath := filepath.Join(fenceDir, "fence.json")
		r21Cfg, err := config.Parse([]string{
			"SCRO_PROXY_DATA_DIR=" + dataDir,
			"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
			"SCRO_PROXY_GATE_URL=http://127.0.0.1:9",
			"SCRO_PROXY_SEAM_SECRET=" + seamSecret,
			"SCRO_PROXY_FENCE_PATH=" + fencePath,
		})
		if err != nil {
			t.Fatal(err)
		}
		r21Cfg.ProxyAddr, r21Cfg.AdminAddr, r21Cfg.FetchAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
		bodyR21 := fetchVaultStateBody(t, r21Cfg)
		if !bytes.Contains([]byte(bodyR21), []byte(`"blocks_rev":"1"`)) {
			t.Fatalf("Fence-backed R21 server must publish blocks_rev:\"1\", got: %s", bodyR21)
		}

		// (c) Once Fence-backed R21 has initialized, losing blocks-rev.json MUST fail closed!
		if err := os.Remove(filepath.Join(dataDir, blocks.RevFileName)); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		err = Run(ctx, r21Cfg, Options{Clock: clk, Log: &syncBuffer{}, Ready: func(Addrs) { cancel(); t.Error("R21 server started without sidecar") }})
		if !errors.Is(err, blocks.ErrInvalidFile) {
			t.Fatalf("expected ErrInvalidFile after R21 sidecar loss, got %v", err)
		}
	})

	// 6. Pre-setup / uninitialized R21 authority (absent Fence or ModeUninitialized
	// Fence without devices.json) does NOT enforce RequireSidecar, so it MUST omit
	// blocks_rev on GET /v1/vault-state even when a retained high-revision
	// blocks-rev.json exists on disk; losing the sidecar then cannot reseed an
	// advertised revision.
	t.Run("uninitialized_fence_with_retained_high_rev_omits_blocks_rev_across_sidecar_loss", func(t *testing.T) {
		const seamSecret = "test-seam-secret-at-least-32-bytes!!"
		for _, withUninitFence := range []bool{false, true} {
			name := "absent_fence"
			if withUninitFence {
				name = "mode_uninitialized_fence"
			}
			t.Run(name, func(t *testing.T) {
				base := t.TempDir()
				dataDir := filepath.Join(base, "data")
				fenceDir := filepath.Join(base, "fence")
				if err := os.MkdirAll(dataDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(fenceDir, 0o700); err != nil {
					t.Fatal(err)
				}
				fencePath := filepath.Join(fenceDir, "fence.json")
				if withUninitFence {
					ff, err := devices.OpenFileFence(dataDir, fencePath)
					if err != nil {
						t.Fatal(err)
					}
					uninitRec := devices.FenceRecord{
						V:                        1,
						MinProtocolVersion:       1,
						VaultID:                  nil,
						EnforcementMode:          devices.ModeUninitialized,
						EnforcementGeneration:    "0",
						FenceSeq:                 "0",
						GlobalSignoutEpoch:       "0",
						JournalEpoch:             "0",
						PrevWitnessHash:          devices.ZeroWitnessHash,
						WitnessHash:              devices.ZeroWitnessHash,
						VaultStateSHA256:         devices.ZeroWitnessHash,
						LockedDefensesSHA256:     devices.ZeroWitnessHash,
						DevicesStoreSHA256:       devices.ZeroWitnessHash,
						UpdatedAt:                devices.FormatUtcSeconds(now),
						WriterInstanceID:         "test-writer",
						ActivePasskeyIDs:         []string{},
						ActivePasskeyVerifiers:   []devices.PasskeyVerifierEntry{},
						ActivePendingAttempts:    []devices.FencePendingAttempt{},
						ActiveRecoveryPasskeyIDs: []string{},
					}
					if err := ff.CompareAndSwap("0", devices.ZeroWitnessHash, uninitRec); err != nil {
						t.Fatal(err)
					}
				}

				// Plant a retained high-revision blocks-rev.json (rev=7) with matching blocks.json
				// on an uninitialized volume (no state.json, no devices.json).
				bl, err := blocks.OpenWithOptions(dataDir, clk.Now, blocks.OpenOptions{PersistOnInit: true})
				if err != nil {
					t.Fatal(err)
				}
				for i := 0; i < 3; i++ {
					if _, err := bl.Start("laptop", ""); err != nil {
						t.Fatal(err)
					}
					if _, err := bl.Lift("laptop", ""); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := bl.Start("laptop", ""); err != nil {
					t.Fatal(err)
				}
				if bl.Rev() != 7 {
					t.Fatalf("expected seeded rev=7, got %d", bl.Rev())
				}

				cfg, err := config.Parse([]string{
					"SCRO_PROXY_DATA_DIR=" + dataDir,
					"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
					"SCRO_PROXY_GATE_URL=http://127.0.0.1:9",
					"SCRO_PROXY_SEAM_SECRET=" + seamSecret,
					"SCRO_PROXY_FENCE_PATH=" + fencePath,
				})
				if err != nil {
					t.Fatal(err)
				}
				cfg.ProxyAddr, cfg.AdminAddr, cfg.FetchAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"

				fetchBody := func(t *testing.T) string {
					t.Helper()
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					var body string
					var fetchErr error
					if err := Run(ctx, cfg, Options{
						Clock: clk,
						Log:   &syncBuffer{},
						Ready: func(a Addrs) {
							defer cancel()
							req, rErr := http.NewRequest(http.MethodGet, "http://"+a.Fetch.String()+fetch.VaultStatePath, nil)
							if rErr != nil {
								fetchErr = rErr
								return
							}
							req.Header.Set("Authorization", "Bearer "+seamSecret)
							resp, doErr := http.DefaultClient.Do(req)
							if doErr != nil {
								fetchErr = doErr
								return
							}
							defer resp.Body.Close()
							raw, _ := io.ReadAll(resp.Body)
							if resp.StatusCode != http.StatusOK {
								fetchErr = errors.New("status " + resp.Status + ": " + string(raw))
								return
							}
							body = string(raw)
						},
					}); err != nil {
						t.Fatalf("server.Run failed: %v", err)
					}
					if fetchErr != nil {
						t.Fatalf("GET /v1/vault-state failed: %v", fetchErr)
					}
					return body
				}

				// Before sidecar loss: uninitialized authority MUST omit blocks_rev (never advertises "7").
				bodyBefore := fetchBody(t)
				if bytes.Contains([]byte(bodyBefore), []byte(`"blocks_rev"`)) {
					t.Fatalf("uninitialized R21 authority must omit blocks_rev, got: %s", bodyBefore)
				}
				if !bytes.Contains([]byte(bodyBefore), []byte(`"enforcement_mode":"uninitialized"`)) {
					t.Fatalf("expected enforcement_mode=uninitialized, got: %s", bodyBefore)
				}

				// After sidecar loss while still uninitialized: restart succeeds and STILL omits blocks_rev.
				if err := os.Remove(filepath.Join(dataDir, blocks.RevFileName)); err != nil {
					t.Fatal(err)
				}
				bodyAfter := fetchBody(t)
				if bytes.Contains([]byte(bodyAfter), []byte(`"blocks_rev"`)) {
					t.Fatalf("uninitialized R21 authority after sidecar loss must still omit blocks_rev, got: %s", bodyAfter)
				}
			})
		}
	})

	// 7. Inconsistent uninitialized Fence tuple (EnforcementMode="uninitialized"
	// with non-nil VaultID or non-zero FenceSeq) is NOT positively uninitialized,
	// so server.Run requires blocks-rev.json and fails closed on missing sidecar.
	t.Run("inconsistent_uninitialized_fence_tuple_requires_sidecar", func(t *testing.T) {
		cfg, dataDir, fencePath := makeCfg(t)
		writeDummyFence(t, dataDir, fencePath, devices.ModeUninitialized)
		legacyBlocks := []byte(`{"blocks":[{"agent_id":"laptop","started_at":"2026-12-14T12:00:00Z","ends_at":"2026-12-14T13:00:00Z"}]}` + "\n")
		if err := os.WriteFile(filepath.Join(dataDir, blocks.FileName), legacyBlocks, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		err := Run(ctx, cfg, Options{Clock: clk, Log: &syncBuffer{}, Ready: func(Addrs) {
			cancel()
			t.Error("server started with inconsistent uninitialized fence and missing sidecar")
		}})
		if !errors.Is(err, blocks.ErrInvalidFile) {
			t.Fatalf("expected blocks.ErrInvalidFile on inconsistent uninitialized Fence tuple, got %v", err)
		}
	})

	// 8. Established staged R21 volume with an unresolved pending intent and an
	// unrelated structurally valid blocks.json MUST fail closed (never clearing
	// the pending intent or dropping conservative enforcement on restart).
	t.Run("established_staged_unresolved_pending_intent_unrelated_blocks_fails_closed", func(t *testing.T) {
		cfg, dataDir, fencePath := makeCfg(t)
		bl, err := blocks.OpenWithOptions(dataDir, clk.Now, blocks.OpenOptions{PersistOnInit: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bl.Start("laptop", ""); err != nil {
			t.Fatal(err)
		}
		unrelated := []byte(`{"blocks":[{"agent_id":"unrelated","started_at":"2026-12-14T12:00:00Z","ends_at":"2026-12-14T13:00:00Z"}]}` + "\n")
		bl.SetWriteBlocksFileHook(func(path string, data []byte) error {
			_ = os.WriteFile(path, unrelated, 0o600)
			return errors.New("simulated ambiguous lift replaced by unrelated valid file")
		})
		if _, err := bl.Lift("laptop", ""); !errors.Is(err, blocks.ErrUncertain) {
			t.Fatalf("expected ErrUncertain, got %v", err)
		}
		revBefore, err := os.ReadFile(filepath.Join(dataDir, blocks.RevFileName))
		if err != nil {
			t.Fatal(err)
		}
		writeDummyFence(t, dataDir, fencePath, devices.ModeStaged)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		err = Run(ctx, cfg, Options{Clock: clk, Log: &syncBuffer{}, Ready: func(Addrs) {
			cancel()
			t.Error("staged server started despite unresolved pending intent + unrelated blocks.json")
		}})
		if !errors.Is(err, blocks.ErrInvalidFile) {
			t.Fatalf("expected blocks.ErrInvalidFile on staged unresolved pending intent + unrelated blocks.json, got %v", err)
		}
		revAfter, err := os.ReadFile(filepath.Join(dataDir, blocks.RevFileName))
		if err != nil || !bytes.Equal(revBefore, revAfter) {
			t.Fatalf("blocks-rev.json changed across failed staged boot: err=%v before=%s after=%s", err, revBefore, revAfter)
		}
	})
}

// TestAdapterVaultStateFenceBackedBlocksRevAndUncertainOverHTTP verifies real
// HTTP GET /v1/vault-state and GET /v1/blocks on a Fence-backed R21 producer:
// blocks_rev advances "0" -> "1" -> "2" -> "3", and an unsynced post-rename
// failure on block.lift makes GET /v1/vault-state return 503, GET /v1/blocks
// return 503 blocks_uncertain, and keeps live bl.Until("laptop", "") blocked.
func TestAdapterVaultStateFenceBackedBlocksRevAndUncertainOverHTTP(t *testing.T) {
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	fenceDir := filepath.Join(base, "fence")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(fenceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	clk := &fixedVaultClock{now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)}
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	al, err := audit.Open(filepath.Join(dataDir, AuditFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = al.Close() })
	bl, err := blocks.OpenWithOptions(dataDir, clk.Now, blocks.OpenOptions{PersistOnInit: true})
	if err != nil {
		t.Fatal(err)
	}
	brokerCA, err := ca.LoadOrCreate(dataDir, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	rcKey, err := admin.LoadOrCreateReadCookieKey(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	const (
		rpID        = "vault.example.com"
		vaultOrigin = "https://vault.example.com"
		seamSecret  = "test-seam-secret-at-least-32-bytes!!"
	)
	// Seed an initial v0.10.0-style passkey + VaultCheck so admin.New with Fence
	// upgrades cleanly into staged R21 (h.dev != nil) without needing device enrollment.
	auth := softpasskey.New(rpID, vaultOrigin)
	vk := softpasskey.NewVaultKey()
	vc, err := vault.SealVaultCheck(vk)
	if err != nil {
		t.Fatal(err)
	}
	salt := softpasskey.NewPRFSalt()
	pk, reg, err := auth.Register(salt)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := softpasskey.WrapWithPRF(pk.PRF(salt), vk)
	if err != nil {
		t.Fatal(err)
	}
	mk, err := vault.NewMACKey(vk)
	if err != nil {
		t.Fatal(err)
	}
	defer mk.Clear()
	be := webauthn.BackupEligible(reg.AuthenticatorData)
	pkRec := store.Passkey{
		CredentialID:    pk.ID,
		Name:            "laptop-key",
		PublicKey:       reg.PublicKey,
		Alg:             reg.Alg,
		PRFSalt:         salt,
		WrappedVaultKey: wrapped,
		BackupEligible:  &be,
	}
	pkMACMsg, err := pkRec.MACMessage()
	if err != nil {
		t.Fatal(err)
	}
	pkRec.MAC, err = mk.RecordMAC(pkMACMsg)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(s *store.State) error {
		s.VaultCheck = vc
		s.Passkeys = []store.Passkey{pkRec}
		return s.Seal(mk)
	}); err != nil {
		t.Fatal(err)
	}

	v := vault.New(vc, clk, admin.RecordExpiry(al, slog.New(slog.NewTextHandler(io.Discard, nil))))
	fencePath := filepath.Join(fenceDir, "fence.json")
	ff, err := devices.OpenFileFence(dataDir, fencePath)
	if err != nil {
		t.Fatal(err)
	}
	metaKey, err := devices.LoadOrCreateDeviceMetaKey(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]string{
		"SCRO_PROXY_DATA_DIR=" + dataDir,
		"SCRO_PROXY_VAULT_ORIGIN=" + vaultOrigin,
		"SCRO_PROXY_GATE_URL=http://127.0.0.1:9",
		"SCRO_PROXY_SEAM_SECRET=" + seamSecret,
		"SCRO_PROXY_FENCE_PATH=" + fencePath,
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := admin.New(admin.Options{
		Store:         st,
		Vault:         v,
		Audit:         al,
		Blocks:        bl,
		RelyingParty:  webauthn.RelyingParty{ID: rpID, Origin: vaultOrigin},
		CA:            brokerCA,
		ReadCookieKey: rcKey,
		Now:           clk.Now,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		DataDir:       dataDir,
		Fence:         ff,
		DeviceMetaKey: metaKey,
		SeamSecret:    seamSecret,
		VaultOrigin:   vaultOrigin,
		VaultRPID:     rpID,
	})
	if err != nil {
		t.Fatal(err)
	}
	a := &adapter{
		store:       st,
		vault:       v,
		audit:       al,
		binder:      h,
		blocks:      bl,
		vaultOrigin: vaultOrigin,
		now:         clk.Now,
		startedAt:   clk.Now(),
	}
	fh, err := fetch.New(fetch.Config{
		Credentials: a,
		Tokens:      a,
		Vault:       a,
		Passkeys:    h,
		VaultStates: a,
		Requests:    requests.New(clk.Now, time.Minute),
		Audit:       al,
		SeamSecret:  cfg.GateProcess.SeamSecret,
		Now:         clk.Now,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	var readCookie string
	adminDo := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var r io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			r = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, r)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if readCookie != "" {
			req.AddCookie(&http.Cookie{Name: admin.ReadCookieName, Value: readCookie})
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		for _, c := range rec.Result().Cookies() {
			if c.Name == admin.ReadCookieName {
				readCookie = c.Value
			}
		}
		return rec
	}
	issueAndAct := func(act map[string]any, extra map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		chRec := adminDo(http.MethodPost, "/v1/challenges", map[string]any{"action": act})
		if chRec.Code != http.StatusOK {
			t.Fatalf("POST /v1/challenges: %d %s", chRec.Code, chRec.Body.String())
		}
		var chResp struct {
			Challenge webauthn.Base64URL `json:"challenge"`
			Nonce     webauthn.Base64URL `json:"nonce"`
		}
		if err := json.Unmarshal(chRec.Body.Bytes(), &chResp); err != nil {
			t.Fatal(err)
		}
		ass, err := pk.Assert(chResp.Challenge)
		if err != nil {
			t.Fatal(err)
		}
		body := map[string]any{"action": act, "nonce": chResp.Nonce, "assertion": ass}
		for k, val := range extra {
			body[k] = val
		}
		return adminDo(http.MethodPost, "/v1/actions", body)
	}
	getVaultStateRec := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, fetch.VaultStatePath, nil)
		req.Header.Set("Authorization", "Bearer "+seamSecret)
		rec := httptest.NewRecorder()
		fh.ServeHTTP(rec, req)
		return rec
	}
	mustVaultState := func() vaultStateHTTPResp {
		t.Helper()
		rec := getVaultStateRec()
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /v1/vault-state = %d %s", rec.Code, rec.Body.String())
		}
		var out vaultStateHTTPResp
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	if rec := issueAndAct(map[string]any{"kind": admin.KindVaultUnlock, "duration_s": 3600}, map[string]any{
		"vault_key": webauthn.Base64URL(vk),
	}); rec.Code != http.StatusOK {
		t.Fatalf("vault.unlock: %d %s", rec.Code, rec.Body.String())
	}
	if rec := issueAndAct(map[string]any{
		"kind":         admin.KindTokenMint,
		"agent_id":     "laptop",
		"credentials":  []string{},
		"ttl_s":        3600,
		"source_cidrs": []string{"0.0.0.0/0"},
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("token.mint: %d %s", rec.Code, rec.Body.String())
	}

	// Fence-backed R21 producer publishes blocks_rev "0" -> "1" -> "2" -> "3".
	if vs := mustVaultState(); vs.BlocksRev != "0" || len(vs.Blocks) != 0 {
		t.Fatalf("initial R21 vault-state = %+v, want blocks_rev=0 blocks=[]", vs)
	}
	if rec := adminDo(http.MethodPost, "/v1/blocks", map[string]any{"agent_id": "laptop"}); rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/blocks (1): %d %s", rec.Code, rec.Body.String())
	}
	if vs := mustVaultState(); vs.BlocksRev != "1" || len(vs.Blocks) != 1 {
		t.Fatalf("after start (1) = %+v, want blocks_rev=1 blocks=[laptop]", vs)
	}
	if rec := issueAndAct(map[string]any{"kind": admin.KindBlockLift, "agent_id": "laptop"}, nil); rec.Code != http.StatusOK {
		t.Fatalf("block.lift (2): %d %s", rec.Code, rec.Body.String())
	}
	if vs := mustVaultState(); vs.BlocksRev != "2" || len(vs.Blocks) != 0 {
		t.Fatalf("after lift (2) = %+v, want blocks_rev=2 blocks=[]", vs)
	}
	if rec := adminDo(http.MethodPost, "/v1/blocks", map[string]any{"agent_id": "laptop"}); rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/blocks (3): %d %s", rec.Code, rec.Body.String())
	}
	if vs := mustVaultState(); vs.BlocksRev != "3" || len(vs.Blocks) != 1 {
		t.Fatalf("after start (3) = %+v, want blocks_rev=3 blocks=[laptop]", vs)
	}

	// Inject true unsynced rename failure on block.lift -> 500 store_failed.
	bl.SetWriteBlocksFileHook(func(path string, data []byte) error {
		tmp := path + ".unsynced.tmp"
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, path); err != nil {
			return err
		}
		return errors.New("simulated dir fsync EIO after unsynced rename")
	})
	if rec := issueAndAct(map[string]any{"kind": admin.KindBlockLift, "agent_id": "laptop"}, nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("unsynced block.lift = %d %s, want 500", rec.Code, rec.Body.String())
	}
	bl.SetWriteBlocksFileHook(nil)

	// GET /v1/vault-state MUST fail closed with 503 (never publishing rev 4 or empty blocks).
	if rec := getVaultStateRec(); rec.Code != http.StatusServiceUnavailable || !bytes.Contains(rec.Body.Bytes(), []byte("blocks state unavailable")) {
		t.Fatalf("GET /v1/vault-state under ErrUncertain = %d %s, want 503 blocks state unavailable", rec.Code, rec.Body.String())
	}
	// GET /v1/blocks MUST fail closed with 503 blocks_uncertain.
	if rec := adminDo(http.MethodGet, "/v1/blocks", nil); rec.Code != http.StatusServiceUnavailable || !bytes.Contains(rec.Body.Bytes(), []byte("blocks_uncertain")) {
		t.Fatalf("GET /v1/blocks under ErrUncertain = %d %s, want 503 blocks_uncertain", rec.Code, rec.Body.String())
	}
	// Live admission MUST STILL BLOCK laptop (zero widening).
	if _, blocked := bl.Until("laptop", ""); !blocked {
		t.Fatal("unsynced 500 block.lift widened live admission for laptop")
	}
}
