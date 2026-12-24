package admin_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/blocks"
	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

type holdingBlocks struct {
	inner *blocks.List

	mu           sync.Mutex
	holdLift     bool
	failNextLift error
	enteredLift  chan struct{}
	releaseLift  chan struct{}
}

func (b *holdingBlocks) Start(agentID, instanceID string) (blocks.Block, error) {
	return b.inner.Start(agentID, instanceID)
}

func (b *holdingBlocks) Lift(agentID, instanceID string) (bool, error) {
	b.mu.Lock()
	hold := b.holdLift
	fail := b.failNextLift
	entered := b.enteredLift
	release := b.releaseLift
	b.holdLift = false
	b.failNextLift = nil
	b.mu.Unlock()
	if hold {
		close(entered)
		<-release
	}
	if fail != nil {
		return false, fail
	}
	return b.inner.Lift(agentID, instanceID)
}

func (b *holdingBlocks) Active() []blocks.Block {
	return b.inner.Active()
}

func (b *holdingBlocks) Err() error {
	return b.inner.Err()
}

func (b *holdingBlocks) ActiveWithRev() ([]blocks.Block, uint64, error) {
	return b.inner.ActiveWithRev()
}

func (b *holdingBlocks) ActiveWithRevAt(now time.Time) ([]blocks.Block, uint64, error) {
	return b.inner.ActiveWithRevAt(now)
}

type controlledAudit struct {
	inner *audit.Log

	mu            sync.Mutex
	failNext      error
	holdNext      bool
	enteredAppend chan struct{}
	releaseAppend chan struct{}
}

func (a *controlledAudit) Append(e audit.Entry) error {
	a.mu.Lock()
	fail := a.failNext
	a.failNext = nil
	hold := a.holdNext
	entered := a.enteredAppend
	release := a.releaseAppend
	a.holdNext = false
	a.mu.Unlock()
	if hold {
		close(entered)
		<-release
	}
	if fail != nil {
		return fail
	}
	return a.inner.Append(e)
}

func (a *controlledAudit) Tail(n int) ([]json.RawMessage, error) {
	return a.inner.Tail(n)
}

func (a *controlledAudit) Records() int {
	return a.inner.Records()
}

// newR21BlockSnapshotEnv opens a real R21 enforced admin.Handler backed by
// FileFence, Store, Audit, Vault, and Blocks wrappers so tests can hold exact
// mid-mutation points deterministically.
func newR21BlockSnapshotEnv(t *testing.T) (*r21Env, *holdingBlocks, *controlledAudit, setupResult, string, string) {
	t.Helper()
	return newR21BlockSnapshotEnvWithHooks(t, nil)
}

func newR21BlockSnapshotEnvWithHooks(t *testing.T, hooks *admin.R21TestHooks) (*r21Env, *holdingBlocks, *controlledAudit, setupResult, string, string) {
	t.Helper()
	e := newR21Env(t, nil)
	hb := &holdingBlocks{}
	bl, err := blocks.Open(e.dataDir, e.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	hb.inner = bl
	caObj, err := loadAdminTestCA(t, e.dataDir, e.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	ctlAudit := &controlledAudit{inner: e.auditLog}
	e.logs = &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(e.logs, nil))
	e.v = vault.New(e.st.Snapshot().VaultCheck, e.clock, admin.RecordExpiry(ctlAudit, logger))
	h, err := admin.New(admin.Options{
		Store:         e.st,
		Vault:         e.v,
		Audit:         ctlAudit,
		Blocks:        hb,
		RelyingParty:  webauthn.RelyingParty{ID: e.rpID, Origin: e.vaultOrigin},
		UIOrigin:      e.uiOrigin,
		CA:            caObj,
		ReadCookieKey: e.readCookieK,
		Relay:         e.relay,
		RelayNames:    admin.RelayNames,
		Now:           e.clock.Now,
		Logger:        logger,
		DataDir:       e.dataDir,
		Fence:         e.fence,
		DeviceMetaKey: e.metaKey,
		SeamSecret:    e.seamSecret,
		AdmissionKey:  e.admissionKey,
		VaultOrigin:   e.vaultOrigin,
		VaultRPID:     e.rpID,
		DeviceHooks:   hooks,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.h = h

	sr := e.doAtomicR21Setup()

	// Unlock Vault in R21 enforced mode and capture the live v3 read cookie + vault_binding_id.
	unlockAct := map[string]any{"kind": admin.KindVaultUnlock, "duration_s": 3600}
	uCanon, uNonce, uCh := e.issueChallenge(unlockAct)
	uProof := sr.deviceKey.signActionProof(t, e, admin.KindVaultUnlock, sr.vaultID, uCanon, uNonce, e.clock.Now())
	uRec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(uCanon),
		"nonce":        webauthn.Base64URL(uNonce),
		"assertion":    e.mustAssert(sr.passkey, uCh),
		"device_proof": uProof,
		"vault_key":    webauthn.Base64URL(sr.vaultKey),
	}, nil)
	if uRec.Code != http.StatusOK {
		t.Fatalf("vault.unlock failed: %d %s", uRec.Code, uRec.Body.String())
	}
	var uResp struct {
		VaultBindingID string `json:"vault_binding_id"`
	}
	if err := json.Unmarshal(uRec.Body.Bytes(), &uResp); err != nil || uResp.VaultBindingID == "" {
		t.Fatalf("decode vault.unlock resp: %v %s", err, uRec.Body.String())
	}
	var readCookie string
	for _, c := range uRec.Result().Cookies() {
		if c.Name == admin.ReadCookieName {
			readCookie = c.Value
		}
	}
	if readCookie == "" {
		t.Fatalf("missing v3 read cookie after vault.unlock")
	}

	// Mint one token for agent "laptop" so POST /v1/blocks accepts it.
	mintAct := map[string]any{
		"kind":         admin.KindTokenMint,
		"agent_id":     "laptop",
		"credentials":  []string{},
		"ttl_s":        3600,
		"source_cidrs": []string{"0.0.0.0/0"},
	}
	mCanon, mNonce, mCh := e.issueChallenge(mintAct)
	mProof := sr.deviceKey.signActionProof(t, e, admin.KindTokenMint, sr.vaultID, mCanon, mNonce, e.clock.Now())
	mRec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(mCanon),
		"nonce":        webauthn.Base64URL(mNonce),
		"assertion":    e.mustAssert(sr.passkey, mCh),
		"device_proof": mProof,
	}, nil)
	if mRec.Code != http.StatusOK {
		t.Fatalf("token.mint failed: %d %s", mRec.Code, mRec.Body.String())
	}
	return e, hb, ctlAudit, sr, readCookie, uResp.VaultBindingID
}

func startBlockR21(t *testing.T, e *r21Env, sr setupResult, readCookie, vaultBindingID, agentID string) *httptest.ResponseRecorder {
	t.Helper()
	rawBody, err := json.Marshal(map[string]any{"agent_id": agentID})
	if err != nil {
		t.Fatal(err)
	}
	hdr := sr.deviceKey.signHTTPHeader(t, e, "vault.read", sr.vaultID, "1", "1", "1", vaultBindingID, http.MethodPost, "/v1/blocks", rawBody, e.clock.Now())
	req := httptest.NewRequest(http.MethodPost, "/v1/blocks", bytes.NewReader(rawBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Scro-Device-Proof", hdr)
	req.AddCookie(&http.Cookie{Name: admin.ReadCookieName, Value: readCookie})
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

// TestVaultStateSnapshotHeldBlockLiftAtomic proves that when a real R21
// enforced block.lift is held right before blocks.Lift (after audit.Append and
// store.Update have already committed post-lift counters to disk), a concurrent
// VaultStateSnapshot cannot observe post-lift counters paired with the pre-lift
// block or stale FenceSeq.
func TestVaultStateSnapshotHeldBlockLiftAtomic(t *testing.T) {
	t.Parallel()
	e, hb, ctlAudit, sr, readCookie, vbID := newR21BlockSnapshotEnv(t)

	if rec := startBlockR21(t, e, sr, readCookie, vbID, "laptop"); rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/blocks failed: %d %s", rec.Code, rec.Body.String())
	}

	pre := e.h.VaultStateSnapshot(ctlAudit.Records)
	if len(pre.Blocks) != 1 || pre.Blocks[0].AgentID != "laptop" || pre.BlocksRev != "1" {
		t.Fatalf("expected active laptop block rev=1 before lift, got blocks=%+v rev=%q", pre.Blocks, pre.BlocksRev)
	}
	if pre.EnforcementMode != devices.ModeEnforced || pre.VaultID != sr.vaultID {
		t.Fatalf("unexpected pre-lift R21 authority: %+v", pre)
	}
	preFenceSeq, err := strconv.Atoi(pre.FenceSeq)
	if err != nil {
		t.Fatalf("parse pre FenceSeq %q: %v", pre.FenceSeq, err)
	}

	// Prepare a real signed block.lift action.
	liftAct := map[string]any{"kind": admin.KindBlockLift, "agent_id": "laptop"}
	lCanon, lNonce, lCh := e.issueChallenge(liftAct)
	lBody := map[string]any{
		"action":       json.RawMessage(lCanon),
		"nonce":        webauthn.Base64URL(lNonce),
		"assertion":    e.mustAssert(sr.passkey, lCh),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindBlockLift, sr.vaultID, lCanon, lNonce, e.clock.Now()),
	}

	enteredLift := make(chan struct{})
	releaseLift := make(chan struct{})
	hb.mu.Lock()
	hb.holdLift = true
	hb.enteredLift = enteredLift
	hb.releaseLift = releaseLift
	hb.mu.Unlock()

	liftDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		liftDone <- e.doJSON(http.MethodPost, "/v1/actions", lBody, nil)
	}()

	// Wait until blockLift has committed audit + state.json and is paused at blocks.Lift.
	<-enteredLift

	// Prove the test actually sits inside the exact straddle window where
	// unserialized raw reads would pair post-lift counters with pre-lift blocks
	// and pre-lift FenceSeq.
	if rawSeq := e.st.StateSeq(); rawSeq != pre.StateSeq+1 {
		t.Fatalf("expected raw StateSeq=%d at held lift point, got %d", pre.StateSeq+1, rawSeq)
	}
	if rawAud := ctlAudit.Records(); rawAud != pre.AuditRecords+1 {
		t.Fatalf("expected raw AuditRecords=%d at held lift point, got %d", pre.AuditRecords+1, rawAud)
	}
	if rawBlocks := hb.Active(); len(rawBlocks) != 1 || rawBlocks[0].AgentID != "laptop" {
		t.Fatalf("expected raw pre-lift block still active at held lift point, got %+v", rawBlocks)
	}
	if rawFence, err := e.fence.Read(); err != nil || rawFence.FenceSeq != pre.FenceSeq {
		t.Fatalf("expected raw FenceSeq=%s still pre-commit at held lift point, got %+v err=%v", pre.FenceSeq, rawFence, err)
	}

	// Launch concurrent VaultStateSnapshot while lift is held: it MUST block
	// rather than return a torn snapshot.
	snapCh := make(chan admin.VaultStateSnapshot, 1)
	go func() {
		snapCh <- e.h.VaultStateSnapshot(ctlAudit.Records)
	}()

	select {
	case torn := <-snapCh:
		close(releaseLift)
		<-liftDone
		t.Fatalf("VaultStateSnapshot returned torn mid-lift state while blockLift held: %+v", torn)
	case <-time.After(40 * time.Millisecond):
	}

	// Release blockLift and wait for both lift and snapshot.
	close(releaseLift)
	liftRec := <-liftDone
	if liftRec.Code != http.StatusOK {
		t.Fatalf("block.lift failed: %d %s", liftRec.Code, liftRec.Body.String())
	}
	post := <-snapCh

	if post.StateSeq != pre.StateSeq+1 {
		t.Fatalf("post.StateSeq = %d, want %d", post.StateSeq, pre.StateSeq+1)
	}
	if post.AuditRecords != pre.AuditRecords+1 {
		t.Fatalf("post.AuditRecords = %d, want %d", post.AuditRecords, pre.AuditRecords+1)
	}
	if wantFence := strconv.Itoa(preFenceSeq + 1); post.FenceSeq != wantFence {
		t.Fatalf("post.FenceSeq = %q, want %q", post.FenceSeq, wantFence)
	}
	if len(post.Blocks) != 0 || post.BlocksRev != "2" {
		t.Fatalf("post.Blocks/BlocksRev inconsistent: blocks=%+v rev=%q (want [], 2)", post.Blocks, post.BlocksRev)
	}
	if post.VaultID != pre.VaultID || post.EnforcementMode != pre.EnforcementMode || post.EnforcementGeneration != pre.EnforcementGeneration || post.GlobalSignoutEpoch != pre.GlobalSignoutEpoch {
		t.Fatalf("post authority mismatch: pre=%+v post=%+v", pre, post)
	}
}

// TestVaultStateSnapshotHeldBlockStartAtomic proves a concurrent
// VaultStateSnapshot cannot observe a newly started block paired with the
// pre-start AuditRecords when audit.Append succeeds.
func TestVaultStateSnapshotHeldBlockStartAtomic(t *testing.T) {
	t.Parallel()
	e, hb, ctlAudit, sr, readCookie, vbID := newR21BlockSnapshotEnv(t)
	pre := e.h.VaultStateSnapshot(ctlAudit.Records)
	if len(pre.Blocks) != 0 || pre.BlocksRev != "0" {
		t.Fatalf("expected 0 blocks rev=0 before start, got blocks=%+v rev=%q", pre.Blocks, pre.BlocksRev)
	}

	enteredAppend := make(chan struct{})
	releaseAppend := make(chan struct{})
	ctlAudit.mu.Lock()
	ctlAudit.holdNext = true
	ctlAudit.enteredAppend = enteredAppend
	ctlAudit.releaseAppend = releaseAppend
	ctlAudit.mu.Unlock()

	startDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		startDone <- startBlockR21(t, e, sr, readCookie, vbID, "laptop")
	}()

	// Wait until Blocks.Start has persisted "laptop" and startBlock is paused in Audit.Append.
	<-enteredAppend
	if rawBlocks := hb.Active(); len(rawBlocks) != 1 || rawBlocks[0].AgentID != "laptop" {
		t.Fatalf("expected raw block persisted before held audit append, got %+v", rawBlocks)
	}
	if rawAud := ctlAudit.Records(); rawAud != pre.AuditRecords {
		t.Fatalf("expected raw AuditRecords=%d before held audit append completes, got %d", pre.AuditRecords, rawAud)
	}

	snapCh := make(chan admin.VaultStateSnapshot, 1)
	go func() {
		snapCh <- e.h.VaultStateSnapshot(ctlAudit.Records)
	}()

	select {
	case torn := <-snapCh:
		close(releaseAppend)
		<-startDone
		t.Fatalf("VaultStateSnapshot returned torn mid-startBlock state: %+v", torn)
	case <-time.After(40 * time.Millisecond):
	}

	close(releaseAppend)
	rec := <-startDone
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/blocks failed: %d %s", rec.Code, rec.Body.String())
	}
	post := <-snapCh
	if len(post.Blocks) != 1 || post.Blocks[0].AgentID != "laptop" || post.BlocksRev != "1" {
		t.Fatalf("expected laptop block rev=1 in post snapshot, got blocks=%+v rev=%q", post.Blocks, post.BlocksRev)
	}
	if post.AuditRecords != pre.AuditRecords+1 {
		t.Fatalf("post.AuditRecords = %d, want %d", post.AuditRecords, pre.AuditRecords+1)
	}
	if post.StateSeq != pre.StateSeq || post.FenceSeq != pre.FenceSeq {
		t.Fatalf("unexpected StateSeq/FenceSeq change on block start: pre=%+v post=%+v", pre, post)
	}
}

// TestVaultStateSnapshotBlockStartAuditFailureEqualCounters explicitly checks
// whether existing VaultState producer fields can order a block change when
// startBlock persists a block to blocks.json and Audit.Append fails (C226
// narrowing holds without an audit record). All existing ordering/counter
// fields remain identical before and after.
func TestVaultStateSnapshotBlockStartAuditFailureEqualCounters(t *testing.T) {
	t.Parallel()
	e, _, ctlAudit, sr, readCookie, vbID := newR21BlockSnapshotEnv(t)
	before := e.h.VaultStateSnapshot(ctlAudit.Records)
	if len(before.Blocks) != 0 || before.BlocksRev != "0" {
		t.Fatalf("expected 0 blocks rev=0 initially, got blocks=%+v rev=%q", before.Blocks, before.BlocksRev)
	}

	ctlAudit.mu.Lock()
	ctlAudit.failNext = errors.New("simulated audit disk full")
	ctlAudit.mu.Unlock()

	if rec := startBlockR21(t, e, sr, readCookie, vbID, "laptop"); rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/blocks should narrow despite audit failure: %d %s", rec.Code, rec.Body.String())
	}

	after := e.h.VaultStateSnapshot(ctlAudit.Records)
	if len(after.Blocks) != 1 || after.Blocks[0].AgentID != "laptop" {
		t.Fatalf("expected persisted laptop block after failed audit append, got %+v", after.Blocks)
	}
	if after.BlocksRev != "1" {
		t.Fatalf("expected blocks_rev to advance to \"1\" even when audit append fails, got %q", after.BlocksRev)
	}
	if after.StateSeq != before.StateSeq ||
		after.AuditRecords != before.AuditRecords ||
		after.FenceSeq != before.FenceSeq ||
		after.EnforcementMode != before.EnforcementMode ||
		after.EnforcementGeneration != before.EnforcementGeneration ||
		after.GlobalSignoutEpoch != before.GlobalSignoutEpoch ||
		after.VaultID != before.VaultID ||
		after.Vault != before.Vault {
		t.Fatalf("expected every legacy ordering field equal after failed-audit startBlock: before=%+v after=%+v", before, after)
	}
	// Verify restart persistence of blocks_rev="1" despite audit append failure.
	reopened, err := blocks.Open(e.dataDir, e.clock.Now)
	if err != nil {
		t.Fatalf("reopen blocks after failed-audit start: %v", err)
	}
	if active, rev, err := reopened.ActiveWithRev(); err != nil || len(active) != 1 || active[0].AgentID != "laptop" || rev != 1 {
		t.Fatalf("reopened blocks = (%+v, %d, %v), want ([laptop], 1, nil)", active, rev, err)
	}
	// Verify audit file remains valid despite the skipped append.
	if _, _, err := audit.Verify(filepath.Join(e.dataDir, "audit.jsonl")); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
}

// TestVaultStateSnapshotHeldVaultExpiryBoundary proves both directions of the
// Vault window expiry boundary:
// (A) When a concurrent timer/lazy expiry is held inside onExpire's
// vault.expire audit append, VaultStateSnapshot blocks and returns coherent
// (LockedBy="window", AuditRecords=pre+1) rather than tearing status vs audit.
// (B) When VaultStateSnapshot is held inside its auditRecords capture while
// Vault is Unlocked and the clock passes expiresAt, a concurrent lazy expiry
// cannot transition the vault or append vault.expire until capture finishes, so
// the in-flight snapshot never pairs Vault="unlocked" with post-expiry
// AuditRecords.
func TestVaultStateSnapshotHeldVaultExpiryBoundary(t *testing.T) {
	t.Parallel()
	// Direction A: expiry held inside vault.expire audit.Append.
	t.Run("held_expiry_audit_append", func(t *testing.T) {
		e, _, ctlAudit, _, _, _ := newR21BlockSnapshotEnv(t)
		pre := e.h.VaultStateSnapshot(ctlAudit.Records)
		if pre.Vault.State != vault.Unlocked {
			t.Fatalf("expected unlocked vault, got %+v", pre.Vault)
		}

		enteredExpire := make(chan struct{})
		releaseExpire := make(chan struct{})
		ctlAudit.mu.Lock()
		ctlAudit.holdNext = true
		ctlAudit.enteredAppend = enteredExpire
		ctlAudit.releaseAppend = releaseExpire
		ctlAudit.mu.Unlock()

		// Advance clock past the 3600s unlock window in a goroutine so the real
		// expireByTimer callback runs concurrently outside Handler.mu and pauses in audit.Append.
		expDone := make(chan struct{}, 1)
		go func() {
			e.clock.Advance(2 * time.Hour)
			close(expDone)
		}()
		<-enteredExpire

		// At this exact point, Vault is already Locked while vault.expire has NOT yet appended.
		if rawAud := ctlAudit.Records(); rawAud != pre.AuditRecords {
			t.Fatalf("expected pre-expiry audit count %d while append held, got %d", pre.AuditRecords, rawAud)
		}

		snapCh := make(chan admin.VaultStateSnapshot, 1)
		go func() {
			snapCh <- e.h.VaultStateSnapshot(ctlAudit.Records)
		}()
		select {
		case torn := <-snapCh:
			close(releaseExpire)
			<-expDone
			t.Fatalf("VaultStateSnapshot returned torn state while vault.expire append held: %+v", torn)
		case <-time.After(40 * time.Millisecond):
		}

		close(releaseExpire)
		<-expDone
		post := <-snapCh
		if post.Vault.State != vault.Locked || post.Vault.LockedBy() != "window" {
			t.Fatalf("expected Locked/window in post snapshot, got %+v", post.Vault)
		}
		if post.AuditRecords != pre.AuditRecords+1 {
			t.Fatalf("expected AuditRecords=%d including vault.expire, got %d", pre.AuditRecords+1, post.AuditRecords)
		}
	})

	// Direction B: VaultStateSnapshot held inside auditRecords capture while
	// Vault is Unlocked; concurrent timer expiry attempts to run before auditRecords finishes.
	t.Run("expiry_blocked_during_unlocked_snapshot", func(t *testing.T) {
		e, _, ctlAudit, _, _, _ := newR21BlockSnapshotEnv(t)
		pre := e.h.VaultStateSnapshot(ctlAudit.Records)
		if pre.Vault.State != vault.Unlocked {
			t.Fatalf("expected unlocked vault, got %+v", pre.Vault)
		}

		enteredAuditRead := make(chan struct{})
		releaseAuditRead := make(chan struct{})
		snapCh := make(chan admin.VaultStateSnapshot, 1)
		go func() {
			snapCh <- e.h.VaultStateSnapshot(func() int {
				close(enteredAuditRead)
				<-releaseAuditRead
				return ctlAudit.Records()
			})
		}()
		<-enteredAuditRead

		// Advance clock past window end in a goroutine to fire the real expireByTimer outside Handler.mu.
		expDone := make(chan struct{}, 1)
		go func() {
			e.clock.Advance(2 * time.Hour)
			close(expDone)
		}()

		// Expiry must block on Vault.mu and MUST NOT append vault.expire while
		// the unlocked SnapshotStatus capture is still reading AuditRecords.
		select {
		case <-expDone:
			close(releaseAuditRead)
			<-snapCh
			t.Fatalf("concurrent timer expiry completed before unlocked snapshot finished audit capture")
		case <-time.After(40 * time.Millisecond):
		}
		if rawAud := ctlAudit.Records(); rawAud != pre.AuditRecords {
			close(releaseAuditRead)
			<-snapCh
			<-expDone
			t.Fatalf("vault.expire appended (%d != %d) while unlocked snapshot was in flight", rawAud, pre.AuditRecords)
		}

		close(releaseAuditRead)
		snapUnlocked := <-snapCh
		if snapUnlocked.Vault.State != vault.Unlocked || snapUnlocked.AuditRecords != pre.AuditRecords {
			t.Fatalf("unlocked snapshot torn against expiry: vault=%+v audit=%d (want Unlocked, %d)", snapUnlocked.Vault, snapUnlocked.AuditRecords, pre.AuditRecords)
		}

		<-expDone
		snapLocked := e.h.VaultStateSnapshot(ctlAudit.Records)
		if snapLocked.Vault.State != vault.Locked || snapLocked.Vault.LockedBy() != "window" || snapLocked.AuditRecords != pre.AuditRecords+1 {
			t.Fatalf("post-expiry snapshot inconsistent: vault=%+v audit=%d (want Locked/window, %d)", snapLocked.Vault, snapLocked.AuditRecords, pre.AuditRecords+1)
		}
	})
}

// TestVaultStateSnapshotHeldFailedBlockLiftCoherent proves that when a held R21
// enforced block.lift fails writing blocks.json after h.commit already wrote
// state.json, the handler reconciles external Fence atomically before releasing
// Handler.mu: the block remains active at unchanged blocks_rev, FenceSeq stays
// coherent with the committed StateSeq, no mutation-intent.json dangles, and a
// retry succeeds cleanly.
func TestVaultStateSnapshotHeldFailedBlockLiftCoherent(t *testing.T) {
	t.Parallel()
	e, hb, ctlAudit, sr, readCookie, vbID := newR21BlockSnapshotEnv(t)
	if rec := startBlockR21(t, e, sr, readCookie, vbID, "laptop"); rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/blocks failed: %d %s", rec.Code, rec.Body.String())
	}
	pre := e.h.VaultStateSnapshot(ctlAudit.Records)
	preFenceSeq, err := strconv.Atoi(pre.FenceSeq)
	if err != nil {
		t.Fatalf("parse pre FenceSeq %q: %v", pre.FenceSeq, err)
	}

	liftAct := map[string]any{"kind": admin.KindBlockLift, "agent_id": "laptop"}
	lCanon, lNonce, lCh := e.issueChallenge(liftAct)
	lBody := map[string]any{
		"action":       json.RawMessage(lCanon),
		"nonce":        webauthn.Base64URL(lNonce),
		"assertion":    e.mustAssert(sr.passkey, lCh),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindBlockLift, sr.vaultID, lCanon, lNonce, e.clock.Now()),
	}

	enteredLift := make(chan struct{})
	releaseLift := make(chan struct{})
	hb.mu.Lock()
	hb.holdLift = true
	hb.failNextLift = errors.New("simulated blocks.json write refusal")
	hb.enteredLift = enteredLift
	hb.releaseLift = releaseLift
	hb.mu.Unlock()

	liftDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		liftDone <- e.doJSON(http.MethodPost, "/v1/actions", lBody, nil)
	}()
	<-enteredLift

	snapCh := make(chan admin.VaultStateSnapshot, 1)
	go func() {
		snapCh <- e.h.VaultStateSnapshot(ctlAudit.Records)
	}()
	select {
	case torn := <-snapCh:
		close(releaseLift)
		<-liftDone
		t.Fatalf("VaultStateSnapshot returned mid-failed-lift state: %+v", torn)
	case <-time.After(40 * time.Millisecond):
	}

	close(releaseLift)
	liftRec := <-liftDone
	if liftRec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 store_failed on refused blocks.json lift, got %d %s", liftRec.Code, liftRec.Body.String())
	}

	afterFail := <-snapCh
	if afterFail.EnforcementMode != devices.ModeEnforced {
		t.Fatalf("expected enforced mode after reconciled failed lift, got %+v", afterFail)
	}
	if afterFail.StateSeq != pre.StateSeq+1 || afterFail.AuditRecords != pre.AuditRecords+1 || afterFail.FenceSeq != strconv.Itoa(preFenceSeq+1) {
		t.Fatalf("failed lift left Fence/StateSeq/Audit incoherent: pre=%+v afterFail=%+v", pre, afterFail)
	}
	if len(afterFail.Blocks) != 1 || afterFail.Blocks[0].AgentID != "laptop" || afterFail.BlocksRev != "1" {
		t.Fatalf("failed lift must keep laptop active at blocks_rev=1, got blocks=%+v rev=%q", afterFail.Blocks, afterFail.BlocksRev)
	}
	if _, err := os.Stat(filepath.Join(e.dataDir, devices.MutationIntent)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mutation-intent.json should be cleared after reconciled failed lift: %v", err)
	}
	liveFence, err := e.fence.Read()
	if err != nil || liveFence.FenceSeq != afterFail.FenceSeq {
		t.Fatalf("live Fence diverged after failed lift: fence=%+v err=%v snap=%+v", liveFence, err, afterFail)
	}

	// Retry block.lift cleanly -> succeeds and lifts laptop at blocks_rev="2"!
	l2Canon, l2Nonce, l2Ch := e.issueChallenge(liftAct)
	l2Rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(l2Canon),
		"nonce":        webauthn.Base64URL(l2Nonce),
		"assertion":    e.mustAssert(sr.passkey, l2Ch),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindBlockLift, sr.vaultID, l2Canon, l2Nonce, e.clock.Now()),
	}, nil)
	if l2Rec.Code != http.StatusOK {
		t.Fatalf("retry block.lift failed: %d %s", l2Rec.Code, l2Rec.Body.String())
	}
	afterRetry := e.h.VaultStateSnapshot(ctlAudit.Records)
	if len(afterRetry.Blocks) != 0 || afterRetry.BlocksRev != "2" || afterRetry.FenceSeq != strconv.Itoa(preFenceSeq+2) {
		t.Fatalf("post-retry snapshot mismatch: %+v", afterRetry)
	}
}

// TestR21BindFirstUseAndReleaseCredentialsFenceCommit verifies both non-passkey
// token writers (BindFirstUse and ReleaseCredentials) in enforced R21 mode:
// each commits its new StateSeq/StateMAC through the external Fence CAS so
// live-Fence verification and subsequent R21 actions succeed, and an
// unverifiable Fence CAS fails closed into ModeFenced / fence_uncertain.
func TestR21BindFirstUseAndReleaseCredentialsFenceCommit(t *testing.T) {
	t.Parallel()
	var failCAS bool
	hooks := &admin.R21TestHooks{
		OnAmbiguousCAS: func() error {
			if failCAS {
				return errors.New("simulated ambiguous Fence CAS")
			}
			return nil
		},
	}
	e, _, ctlAudit, sr, _, _ := newR21BlockSnapshotEnvWithHooks(t, hooks)

	// Seed a credential + bind-first-use token carrying that credential.
	ct, err := vault.SealCredential(sr.vaultKey, "cred-1", []byte("ghp_r21_token_writer_secret"))
	if err != nil {
		t.Fatal(err)
	}
	putAct := credentialPut("cred-1", ct)
	pCanon, pNonce, pCh := e.issueChallenge(putAct)
	if rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(pCanon),
		"nonce":        webauthn.Base64URL(pNonce),
		"assertion":    e.mustAssert(sr.passkey, pCh),
		"ciphertext":   webauthn.Base64URL(ct),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindCredentialPut, sr.vaultID, pCanon, pNonce, e.clock.Now()),
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("credential.put failed: %d %s", rec.Code, rec.Body.String())
	}

	mintBFU := func(agent string) string {
		t.Helper()
		act := map[string]any{
			"kind":           admin.KindTokenMint,
			"agent_id":       agent,
			"credentials":    []string{"cred-1"},
			"ttl_s":          3600,
			"source_cidrs":   []string{},
			"bind_first_use": true,
		}
		c, n, ch := e.issueChallenge(act)
		rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
			"action":       json.RawMessage(c),
			"nonce":        webauthn.Base64URL(n),
			"assertion":    e.mustAssert(sr.passkey, ch),
			"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindTokenMint, sr.vaultID, c, n, e.clock.Now()),
		}, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("token.mint failed: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.ID == "" {
			t.Fatalf("decode mint: %v %s", err, rec.Body.String())
		}
		return out.ID
	}

	tok1 := mintBFU("agent-bfu-1")
	tok2 := mintBFU("agent-bfu-2")

	// 1. BindFirstUse advances StateSeq, AuditRecords, AND external FenceSeq coherently.
	preBind := e.h.VaultStateSnapshot(ctlAudit.Records)
	preBindFSeq, _ := strconv.Atoi(preBind.FenceSeq)
	if _, err := e.h.BindFirstUse(tok1, netip.MustParseAddr("198.51.100.7")); err != nil {
		t.Fatalf("BindFirstUse in enforced R21 failed: %v", err)
	}
	postBind := e.h.VaultStateSnapshot(ctlAudit.Records)
	if postBind.StateSeq != preBind.StateSeq+1 || postBind.AuditRecords != preBind.AuditRecords+1 || postBind.FenceSeq != strconv.Itoa(preBindFSeq+1) || postBind.EnforcementMode != devices.ModeEnforced {
		t.Fatalf("postBind incoherent: pre=%+v post=%+v", preBind, postBind)
	}
	if lf, err := e.fence.Read(); err != nil || lf.FenceSeq != postBind.FenceSeq {
		t.Fatalf("live Fence did not witness BindFirstUse: %+v err=%v", lf, err)
	}

	// Verify a subsequent R21 action passes live-Fence check against the BindFirstUse-sealed state.
	extAct := map[string]any{"kind": admin.KindVaultExtend, "duration_s": 1800}
	ec1, en1, ech1 := e.issueChallenge(extAct)
	if rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(ec1),
		"nonce":        webauthn.Base64URL(en1),
		"assertion":    e.mustAssert(sr.passkey, ech1),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindVaultExtend, sr.vaultID, ec1, en1, e.clock.Now()),
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("post-BindFirstUse vault.extend failed live-Fence check: %d %s", rec.Code, rec.Body.String())
	}

	// 2. ReleaseCredentials advances StateSeq, AuditRecords, AND external FenceSeq coherently.
	preRel := e.h.VaultStateSnapshot(ctlAudit.Records)
	preRelFSeq, _ := strconv.Atoi(preRel.FenceSeq)
	rel, _, rem, err := e.h.ReleaseCredentials(tok1, "198.51.100.7", []string{"cred-1"})
	if err != nil || len(rel) != 1 || rel[0] != "cred-1" || len(rem) != 0 {
		t.Fatalf("ReleaseCredentials in enforced R21 failed: rel=%v rem=%v err=%v", rel, rem, err)
	}
	postRel := e.h.VaultStateSnapshot(ctlAudit.Records)
	if postRel.StateSeq != preRel.StateSeq+1 || postRel.AuditRecords != preRel.AuditRecords+1 || postRel.FenceSeq != strconv.Itoa(preRelFSeq+1) || postRel.EnforcementMode != devices.ModeEnforced {
		t.Fatalf("postRel incoherent: pre=%+v post=%+v", preRel, postRel)
	}
	if lf, err := e.fence.Read(); err != nil || lf.FenceSeq != postRel.FenceSeq {
		t.Fatalf("live Fence did not witness ReleaseCredentials: %+v err=%v", lf, err)
	}
	ec2, en2, ech2 := e.issueChallenge(extAct)
	if rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(ec2),
		"nonce":        webauthn.Base64URL(en2),
		"assertion":    e.mustAssert(sr.passkey, ech2),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindVaultExtend, sr.vaultID, ec2, en2, e.clock.Now()),
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("post-ReleaseCredentials vault.extend failed live-Fence check: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Unverifiable Fence CAS on BindFirstUse fails closed: returns error,
	// preserves mutation-intent.json, and VaultStateSnapshot reports ModeFenced.
	failCAS = true
	if _, err := e.h.BindFirstUse(tok2, netip.MustParseAddr("198.51.100.8")); err == nil {
		t.Fatal("expected BindFirstUse to fail closed on ambiguous Fence CAS")
	}
	closedSnap := e.h.VaultStateSnapshot(ctlAudit.Records)
	if closedSnap.EnforcementMode != devices.ModeFenced {
		t.Fatalf("expected ModeFenced after unverifiable BindFirstUse Fence CAS, got %+v", closedSnap)
	}
	if _, err := os.Stat(filepath.Join(e.dataDir, devices.MutationIntent)); err != nil {
		t.Fatalf("expected mutation-intent.json preserved after ambiguous Fence CAS: %v", err)
	}
	// Subsequent ReleaseCredentials refuses closed too.
	if _, _, _, err := e.h.ReleaseCredentials(tok2, "198.51.100.8", []string{"cred-1"}); err == nil {
		t.Fatal("expected ReleaseCredentials to refuse while fenceUncertain")
	}
}

// TestVaultStateSnapshotSimultaneousDeadlineBoundary proves that Vault window
// expiry, AuditRecords, Blocks, and SecurityChanges are all projected at ONE
// common observation timestamp obsAt:
// (A) Advancing the clock across a shared Vault-window + block deadline AFTER
// SnapshotStatus captured obsAt (1s before expiry) does not tear the in-flight
// snapshot (all projections stay coherent at obsAt), and the next snapshot at
// the exact deadline flips Vault, AuditRecords, and Blocks together.
// (B) When a pending C289 security change, a block, and the Vault window share
// the exact same expiry instant, all three flip together at that instant.
func TestVaultStateSnapshotSimultaneousDeadlineBoundary(t *testing.T) {
	t.Parallel()
	e, _, ctlAudit, sr, readCookie, vbID := newR21BlockSnapshotEnv(t)

	// Add a second unlocking passkey so a third passkey.add enters C289 pending security_changes.
	salt2 := softpasskey.NewPRFSalt()
	pk2, reg2, err := e.auth.Register(salt2)
	if err != nil {
		t.Fatal(err)
	}
	w2, err := softpasskey.WrapWithPRF(pk2.PRF(salt2), sr.vaultKey)
	if err != nil {
		t.Fatal(err)
	}
	add2 := map[string]any{
		"kind": admin.KindPasskeyAdd, "credential_id": webauthn.Base64URL(pk2.ID),
		"name": "Backup Key", "public_key": webauthn.Base64URL(reg2.PublicKey), "alg": reg2.Alg,
		"prf_salt": webauthn.Base64URL(salt2), "wrapped_vault_key": webauthn.Base64URL(w2),
	}
	c2, n2, ch2 := e.issueChallenge(add2)
	if rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action": json.RawMessage(c2), "nonce": webauthn.Base64URL(n2),
		"assertion": e.mustAssert(sr.passkey, ch2), "registration": reg2, "possession": e.mustAssert(pk2, ch2),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindPasskeyAdd, sr.vaultID, c2, n2, e.clock.Now()),
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("second passkey.add failed: %d %s", rec.Code, rec.Body.String())
	}

	// Queue a C289 delayed passkey.add (LatestFinishAt = now + SecurityDelay + SecurityFinishWindow).
	salt3 := softpasskey.NewPRFSalt()
	pk3, reg3, err := e.auth.Register(salt3)
	if err != nil {
		t.Fatal(err)
	}
	w3, err := softpasskey.WrapWithPRF(pk3.PRF(salt3), sr.vaultKey)
	if err != nil {
		t.Fatal(err)
	}
	add3 := map[string]any{
		"kind": admin.KindPasskeyAdd, "credential_id": webauthn.Base64URL(pk3.ID),
		"name": "Delayed Key", "public_key": webauthn.Base64URL(reg3.PublicKey), "alg": reg3.Alg,
		"prf_salt": webauthn.Base64URL(salt3), "wrapped_vault_key": webauthn.Base64URL(w3),
	}
	c3, n3, ch3 := e.issueChallenge(add3)
	if rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action": json.RawMessage(c3), "nonce": webauthn.Base64URL(n3),
		"assertion": e.mustAssert(sr.passkey, ch3), "registration": reg3, "possession": e.mustAssert(pk3, ch3),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindPasskeyAdd, sr.vaultID, c3, n3, e.clock.Now()),
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("delayed passkey.add failed: %d %s", rec.Code, rec.Body.String())
	}
	secChangeLatest := e.clock.Now().Add(store.SecurityDelay + store.SecurityFinishWindow)
	// SecurityChange.Pending is inclusive (!now.After(LatestFinishAt)), so it lapses
	// at LatestFinishAt + 1s; align Vault WindowEndsAt and block.EndsAt to that exact second.
	sharedDeadline := secChangeLatest.Add(time.Second)

	// Advance clock to exactly 1 hour before sharedDeadline, re-unlock for
	// exactly 1 hour, and start a 1-hour block at that exact second so Vault
	// WindowEndsAt == block.EndsAt == sharedDeadline!
	e.clock.Advance(sharedDeadline.Add(-blocks.Duration).Sub(e.clock.Now()))
	uAct := map[string]any{"kind": admin.KindVaultUnlock, "duration_s": int(blocks.Duration / time.Second)}
	uc, un, uch := e.issueChallenge(uAct)
	uRec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action": json.RawMessage(uc), "nonce": webauthn.Base64URL(un),
		"assertion": e.mustAssert(sr.passkey, uch), "vault_key": webauthn.Base64URL(sr.vaultKey),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindVaultUnlock, sr.vaultID, uc, un, e.clock.Now()),
	}, nil)
	if uRec.Code != http.StatusOK {
		t.Fatalf("re-unlock failed: %d %s", uRec.Code, uRec.Body.String())
	}
	var uResp struct {
		VaultBindingID string `json:"vault_binding_id"`
	}
	_ = json.Unmarshal(uRec.Body.Bytes(), &uResp)
	for _, c := range uRec.Result().Cookies() {
		if c.Name == admin.ReadCookieName {
			readCookie = c.Value
		}
	}
	vbID = uResp.VaultBindingID

	if rec := startBlockR21(t, e, sr, readCookie, vbID, "laptop"); rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/blocks failed: %d %s", rec.Code, rec.Body.String())
	}

	// Move to 1 second BEFORE the shared deadline T = secChangeLatest.
	e.clock.Advance(blocks.Duration - time.Second)
	preAudit := ctlAudit.Records()

	// Capture VaultStateSnapshot while advancing the clock across T inside the
	// auditRecords callback (after SnapshotStatus sampled obsAt = T-1s, BEFORE
	// ActiveWithRevAt(obsAt) and SecurityChangeViews(obsAt) run).
	// Notice: e.clock.Advance fires expireByTimer in a goroutine so it doesn't
	// deadlock on Vault.mu held by SnapshotStatus.
	timerDone := make(chan struct{})
	snapAtPre := e.h.VaultStateSnapshot(func() int {
		n := ctlAudit.Records()
		go func() {
			e.clock.Advance(time.Second)
			close(timerDone)
		}()
		// Give the goroutine a moment to advance c.now past T before capture returns.
		time.Sleep(25 * time.Millisecond)
		return n
	})
	<-timerDone

	// All four projections in snapAtPre MUST reflect the coherent T-1s instant obsAt:
	// Vault Unlocked, preAudit count, laptop block active, security change active!
	if snapAtPre.Vault.State != vault.Unlocked || snapAtPre.AuditRecords != preAudit ||
		len(snapAtPre.Blocks) != 1 || snapAtPre.Blocks[0].AgentID != "laptop" || snapAtPre.BlocksRev != "1" ||
		len(snapAtPre.SecurityChanges) != 1 {
		t.Fatalf("T-1s snapshot tore across simultaneous deadline: vault=%+v audit=%d(want %d) blocks=%+v rev=%q changes=%d",
			snapAtPre.Vault, snapAtPre.AuditRecords, preAudit, snapAtPre.Blocks, snapAtPre.BlocksRev, len(snapAtPre.SecurityChanges))
	}

	// Immediately following snapshot at T MUST flip Vault, AuditRecords, Blocks,
	// AND SecurityChanges together (while BlocksRev stays "1" on natural expiry)!
	snapAtT := e.h.VaultStateSnapshot(ctlAudit.Records)
	if snapAtT.Vault.State != vault.Locked || snapAtT.Vault.LockedBy() != "window" ||
		snapAtT.AuditRecords != preAudit+1 ||
		len(snapAtT.Blocks) != 0 || snapAtT.BlocksRev != "1" ||
		len(snapAtT.SecurityChanges) != 0 {
		t.Fatalf("T snapshot did not flip all expiring projections together: vault=%+v audit=%d(want %d) blocks=%+v rev=%q changes=%d",
			snapAtT.Vault, snapAtT.AuditRecords, preAudit+1, snapAtT.Blocks, snapAtT.BlocksRev, len(snapAtT.SecurityChanges))
	}
}

// TestVaultStateSnapshotAndAdminBlockEndpointsFailClosedOnUncertain proves that
// an unsynced post-rename Phase-2 failure during block.lift keeps live admission
// narrowed (laptop still blocked), makes VaultStateSnapshot report BlocksErr
// with no authoritative blocks or uncommitted revision, makes GET /v1/blocks
// fail closed with 503 blocks_uncertain, and makes a subsequent block.lift fail
// closed with 503 before advancing StateSeq or FenceSeq.
func TestVaultStateSnapshotAndAdminBlockEndpointsFailClosedOnUncertain(t *testing.T) {
	t.Parallel()
	e, hb, ctlAudit, sr, readCookie, vbID := newR21BlockSnapshotEnv(t)
	if rec := startBlockR21(t, e, sr, readCookie, vbID, "laptop"); rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/blocks failed: %d %s", rec.Code, rec.Body.String())
	}

	unsyncedRenameFail := func(path string, data []byte) error {
		tmp := path + ".unsynced.tmp"
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, path); err != nil {
			return err
		}
		return errors.New("simulated dir fsync EIO after unsynced rename")
	}
	hb.inner.SetWriteBlocksFileHook(unsyncedRenameFail)

	liftAct := map[string]any{"kind": admin.KindBlockLift, "agent_id": "laptop"}
	lCanon, lNonce, lCh := e.issueChallenge(liftAct)
	lRec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(lCanon),
		"nonce":        webauthn.Base64URL(lNonce),
		"assertion":    e.mustAssert(sr.passkey, lCh),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindBlockLift, sr.vaultID, lCanon, lNonce, e.clock.Now()),
	}, nil)
	if lRec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 store_failed on unsynced block.lift, got %d %s", lRec.Code, lRec.Body.String())
	}
	hb.inner.SetWriteBlocksFileHook(nil)

	// Live admission MUST STILL BLOCK laptop (zero widening on 500 lift).
	if _, blocked := hb.inner.Until("laptop", ""); !blocked {
		t.Fatal("unsynced 500 block.lift widened live admission for laptop")
	}

	// VaultStateSnapshot MUST report BlocksErr=ErrUncertain with empty Blocks/BlocksRev.
	snap := e.h.VaultStateSnapshot(ctlAudit.Records)
	if !errors.Is(snap.BlocksErr, blocks.ErrUncertain) || snap.Blocks != nil || snap.BlocksRev != "" {
		t.Fatalf("VaultStateSnapshot under ErrUncertain = (err=%v, blocks=%+v, rev=%q), want (ErrUncertain, nil, \"\")",
			snap.BlocksErr, snap.Blocks, snap.BlocksRev)
	}

	// GET /v1/blocks MUST fail closed with 503 blocks_uncertain.
	getHdr := sr.deviceKey.signHTTPHeader(t, e, "vault.read", sr.vaultID, "1", "1", "1", vbID, http.MethodGet, "/v1/blocks", nil, e.clock.Now())
	getReq := httptest.NewRequest(http.MethodGet, "/v1/blocks", nil)
	getReq.Header.Set("X-Scro-Device-Proof", getHdr)
	getReq.AddCookie(&http.Cookie{Name: admin.ReadCookieName, Value: readCookie})
	getRec := httptest.NewRecorder()
	e.h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusServiceUnavailable || !bytes.Contains(getRec.Body.Bytes(), []byte(`"blocks_uncertain"`)) {
		t.Fatalf("GET /v1/blocks under ErrUncertain = %d %s, want 503 blocks_uncertain", getRec.Code, getRec.Body.String())
	}

	// Subsequent block.lift MUST fail closed with 503 before bumping StateSeq or FenceSeq.
	seqBefore := e.st.StateSeq()
	fenceBefore, err := e.fence.Read()
	if err != nil {
		t.Fatal(err)
	}
	l2Canon, l2Nonce, l2Ch := e.issueChallenge(liftAct)
	l2Rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(l2Canon),
		"nonce":        webauthn.Base64URL(l2Nonce),
		"assertion":    e.mustAssert(sr.passkey, l2Ch),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindBlockLift, sr.vaultID, l2Canon, l2Nonce, e.clock.Now()),
	}, nil)
	if l2Rec.Code != http.StatusServiceUnavailable || !bytes.Contains(l2Rec.Body.Bytes(), []byte(`"blocks_uncertain"`)) {
		t.Fatalf("subsequent block.lift under ErrUncertain = %d %s, want 503 blocks_uncertain", l2Rec.Code, l2Rec.Body.String())
	}
	if e.st.StateSeq() != seqBefore {
		t.Fatalf("subsequent block.lift bumped StateSeq from %d to %d under ErrUncertain", seqBefore, e.st.StateSeq())
	}
	fenceAfter, err := e.fence.Read()
	if err != nil || fenceAfter.FenceSeq != fenceBefore.FenceSeq {
		t.Fatalf("subsequent block.lift bumped FenceSeq from %s to %+v (err=%v)", fenceBefore.FenceSeq, fenceAfter, err)
	}
}

// TestAdminBlockListAtomicAgainstConcurrentUncertainWrite proves that GET
// /v1/blocks reads uncertainty and active blocks atomically under one blocks.List
// lock acquisition so a concurrent write that latches ErrUncertain cannot slip
// between an Err() check and an Active() call to return HTTP 200 with the
// conservative admission union.
func TestAdminBlockListAtomicAgainstConcurrentUncertainWrite(t *testing.T) {
	t.Parallel()
	e, hb, _, sr, readCookie, vbID := newR21BlockSnapshotEnv(t)

	getBlocks := func() *httptest.ResponseRecorder {
		getHdr := sr.deviceKey.signHTTPHeader(t, e, "vault.read", sr.vaultID, "1", "1", "1", vbID, http.MethodGet, "/v1/blocks", nil, e.clock.Now())
		getReq := httptest.NewRequest(http.MethodGet, "/v1/blocks", nil)
		getReq.Header.Set("X-Scro-Device-Proof", getHdr)
		getReq.AddCookie(&http.Cookie{Name: admin.ReadCookieName, Value: readCookie})
		getRec := httptest.NewRecorder()
		e.h.ServeHTTP(getRec, getReq)
		return getRec
	}

	// Normal positive GET /v1/blocks returns HTTP 200 with empty list, then with active block.
	if rec := getBlocks(); rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"blocks":[]`)) {
		t.Fatalf("positive empty GET /v1/blocks = %d %s, want 200 []", rec.Code, rec.Body.String())
	}
	if rec := startBlockR21(t, e, sr, readCookie, vbID, "laptop"); rec.Code != http.StatusOK {
		t.Fatalf("positive POST /v1/blocks = %d %s", rec.Code, rec.Body.String())
	}
	if rec := getBlocks(); rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"agent_id":"laptop"`)) {
		t.Fatalf("positive active GET /v1/blocks = %d %s, want 200 [laptop]", rec.Code, rec.Body.String())
	}

	// Advance clock by 1s so re-starting laptop produces a distinct blocks.json hash.
	e.clock.Advance(time.Second)

	enteredWrite := make(chan struct{})
	releaseWrite := make(chan struct{})
	hb.inner.SetWriteBlocksFileHook(func(path string, data []byte) error {
		close(enteredWrite)
		<-releaseWrite
		tmp := path + ".unsynced.tmp"
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, path); err != nil {
			return err
		}
		return errors.New("simulated dir fsync EIO after unsynced rename")
	})

	startDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		startDone <- startBlockR21(t, e, sr, readCookie, vbID, "laptop")
	}()
	<-enteredWrite

	getDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		getDone <- getBlocks()
	}()

	// GET /v1/blocks MUST block on blocks.List.mu while the Phase-2 write is in flight.
	select {
	case premature := <-getDone:
		close(releaseWrite)
		<-startDone
		t.Fatalf("GET /v1/blocks returned while concurrent write held blocks.List.mu: %d %s", premature.Code, premature.Body.String())
	case <-time.After(40 * time.Millisecond):
	}

	close(releaseWrite)
	if startRec := <-startDone; startRec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 store_failed on unsynced Start, got %d %s", startRec.Code, startRec.Body.String())
	}
	hb.inner.SetWriteBlocksFileHook(nil)

	getRec := <-getDone
	if getRec.Code != http.StatusServiceUnavailable || !bytes.Contains(getRec.Body.Bytes(), []byte(`"blocks_uncertain"`)) {
		t.Fatalf("GET /v1/blocks must fail closed with 503 blocks_uncertain after concurrent uncertain write, got %d %s", getRec.Code, getRec.Body.String())
	}
	// Live admission still enforces conservative narrowing for laptop.
	if _, blocked := hb.inner.Until("laptop", ""); !blocked {
		t.Fatal("Until(laptop) must remain blocked after uncertain Start")
	}
}
