package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/ca"
	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

type mockUpstream struct {
	mu       sync.Mutex
	role     string
	bootID   string
	r21      bool
	vaultID  string
	mode     string
	gen      string
	witness  string
	admKey   []byte
	srv      *httptest.Server
	hitCount int
}

func newMockUpstream(role string, admKey []byte) *mockUpstream {
	m := &mockUpstream{
		role:   role,
		bootID: devices.RandomB16(),
		r21:    true,
		mode:   devices.ModeEnforced,
		gen:    "1",
		admKey: admKey,
	}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if (m.role == "proxy" && r.URL.Path == "/v1/health") || (m.role == "gate" && r.URL.Path == "/api/health") {
			w.Header().Set("Content-Type", "application/json")
			if !m.r21 {
				// Pre-R21 legacy image: omits r21_device_auth_v1, boot_id, and X-Scro-Admission-Ack
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
				return
			}
			nonce := r.Header.Get("X-Scro-Admission-Nonce")
			if nonce != "" && len(m.admKey) == 32 {
				w.Header().Set("X-Scro-Admission-Ack", devices.ComputeAdmissionAck(m.admKey, m.role, m.bootID, nonce, m.gen, m.mode, m.witness))
			}
			resp := map[string]any{
				"ok":                     true,
				"r21_device_auth_v1":     true,
				"boot_id":                m.bootID,
				"mode":                   m.mode,
				"enforcement_generation": m.gen,
			}
			if m.vaultID != "" {
				resp["vault_id"] = m.vaultID
			}
			if m.witness != "" {
				resp["fence_witness_hash"] = m.witness
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		m.hitCount++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"served":true}`))
	}))
	return m
}

func TestScroIngressFenceTwoSidedAdmissionAnd5Modes(t *testing.T) {
	dir := t.TempDir()
	fencePath := filepath.Join(dir, "fence.json")
	admKey := make([]byte, 32)
	_, _ = rand.Read(admKey)

	vaultID := devices.SHA256Hex([]byte("vault-1"))
	witness := devices.SHA256Hex([]byte("witness-1"))

	writeFence := func(mode, gen string) {
		rec := devices.FenceRecord{
			V:                     1,
			VaultID:               devices.StrPtr(vaultID),
			EnforcementMode:       mode,
			EnforcementGeneration: gen,
			FenceSeq:              "5",
			JournalEpoch:          "1",
			WitnessHash:           witness,
		}
		raw, _ := json.Marshal(rec)
		if err := os.WriteFile(fencePath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeFence(devices.ModeEnforced, "1")

	vUp := newMockUpstream("proxy", admKey)
	defer vUp.srv.Close()
	vUp.vaultID = vaultID
	vUp.witness = witness

	gUp := newMockUpstream("gate", admKey)
	defer gUp.srv.Close()
	gUp.vaultID = vaultID

	fp, err := NewFenceProxy(Config{
		VaultUpstream: vUp.srv.URL,
		GateUpstream:  gUp.srv.URL,
		FencePath:     fencePath,
		AdmissionKey:  admKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	vh := fp.VaultHandler()
	gh := fp.GateHandler()

	// 1. Healthy enforced -> both origins admit traffic
	recV := httptest.NewRecorder()
	vh.ServeHTTP(recV, httptest.NewRequest(http.MethodGet, "/v1/credentials", nil))
	if recV.Code != http.StatusOK {
		t.Fatalf("healthy enforced vault expected 200, got %d %s", recV.Code, recV.Body.String())
	}
	recG := httptest.NewRecorder()
	gh.ServeHTTP(recG, httptest.NewRequest(http.MethodGet, "/api/waiting", nil))
	if recG.Code != http.StatusOK {
		t.Fatalf("healthy enforced gate expected 200, got %d %s", recG.Code, recG.Body.String())
	}

	// 2. Old/legacy Gate image (even with unchanged Fence!) -> Gate origin 503 IMMEDIATELY (zero cache!), Vault defensive stays OPEN, Vault relay BLOCKED!
	gUp.mu.Lock()
	gUp.r21 = false
	gUp.hitCount = 0
	gUp.mu.Unlock()

	recG2 := httptest.NewRecorder()
	gh.ServeHTTP(recG2, httptest.NewRequest(http.MethodGet, "/api/waiting", nil))
	if recG2.Code != http.StatusServiceUnavailable || gUp.hitCount != 0 {
		t.Fatalf("legacy gate must be blocked 503 with zero forwarded requests, got %d hits=%d", recG2.Code, gUp.hitCount)
	}
	recVRelay := httptest.NewRecorder()
	vh.ServeHTTP(recVRelay, httptest.NewRequest(http.MethodPost, "/v1/relay/approval.finish", bytes.NewBufferString(`{}`)))
	if recVRelay.Code != http.StatusServiceUnavailable {
		t.Fatalf("relay to legacy gate must be blocked 503, got %d", recVRelay.Code)
	}
	recVDef := httptest.NewRecorder()
	vh.ServeHTTP(recVDef, httptest.NewRequest(http.MethodPost, "/v1/actions", bytes.NewBufferString(`{"action":{"kind":"vault.lock"}}`)))
	if recVDef.Code != http.StatusOK {
		t.Fatalf("vault defensive route must stay open when gate is rolled back, got %d", recVDef.Code)
	}

	// 3. Old/legacy Proxy image -> BOTH origins 503 with ZERO forwarded requests!
	gUp.mu.Lock()
	gUp.r21 = true
	gUp.hitCount = 0
	gUp.mu.Unlock()
	vUp.mu.Lock()
	vUp.r21 = false
	vUp.hitCount = 0
	vUp.mu.Unlock()

	recV3 := httptest.NewRecorder()
	vh.ServeHTTP(recV3, httptest.NewRequest(http.MethodGet, "/v1/credentials", nil))
	recG3 := httptest.NewRecorder()
	gh.ServeHTTP(recG3, httptest.NewRequest(http.MethodGet, "/api/waiting", nil))
	if recV3.Code != http.StatusServiceUnavailable || recG3.Code != http.StatusServiceUnavailable || vUp.hitCount != 0 || gUp.hitCount != 0 {
		t.Fatalf("legacy proxy must block BOTH origins 503, got v=%d g=%d hits=%d/%d", recV3.Code, recG3.Code, vUp.hitCount, gUp.hitCount)
	}

	// 4. Fenced mode: Gate 503; Vault admits static review shell + device.review.read + Stop; BLOCKS signed-in /review & protected reads!
	vUp.mu.Lock()
	vUp.r21 = true
	vUp.mode = devices.ModeFenced
	vUp.mu.Unlock()

	recGFenced := httptest.NewRecorder()
	gh.ServeHTTP(recGFenced, httptest.NewRequest(http.MethodGet, "/api/waiting", nil))
	if recGFenced.Code != http.StatusServiceUnavailable {
		t.Fatalf("gate must be 503 in fenced mode, got %d", recGFenced.Code)
	}
	recStatic := httptest.NewRecorder()
	vh.ServeHTTP(recStatic, httptest.NewRequest(http.MethodGet, "/assets/app.js", nil))
	if recStatic.Code != http.StatusOK {
		t.Fatalf("static review shell asset must be admitted in fenced mode, got %d", recStatic.Code)
	}
	recRevRead := httptest.NewRecorder()
	vh.ServeHTTP(recRevRead, httptest.NewRequest(http.MethodPost, "/v1/actions", bytes.NewBufferString(`{"action":{"kind":"device.review.read"}}`)))
	if recRevRead.Code != http.StatusOK {
		t.Fatalf("device.review.read must be admitted in fenced mode, got %d", recRevRead.Code)
	}
	recSignedInReview := httptest.NewRecorder()
	vh.ServeHTTP(recSignedInReview, httptest.NewRequest(http.MethodPost, "/v1/devices/attempts/abc/review", nil))
	if recSignedInReview.Code != http.StatusServiceUnavailable {
		t.Fatalf("cookie-authenticated /review MUST be blocked 503 in fenced mode, got %d", recSignedInReview.Code)
	}
	recResetInFenced := httptest.NewRecorder()
	vh.ServeHTTP(recResetInFenced, httptest.NewRequest(http.MethodPost, "/v1/actions", bytes.NewBufferString(`{"action":{"kind":"vault.reset_enroll"}}`)))
	if recResetInFenced.Code != http.StatusServiceUnavailable {
		t.Fatalf("vault.reset_enroll MUST be blocked 503 in fenced mode (only reset_pending), got %d", recResetInFenced.Code)
	}
	recDupKeySmuggle := httptest.NewRecorder()
	vh.ServeHTTP(recDupKeySmuggle, httptest.NewRequest(http.MethodPost, "/v1/actions", bytes.NewBufferString(`{"action":{"kind":"credential.add"},"action":{"kind":"vault.lock"}}`)))
	if recDupKeySmuggle.Code != http.StatusServiceUnavailable {
		t.Fatalf("duplicate-key action smuggling MUST be blocked 503 in fenced mode, got %d", recDupKeySmuggle.Code)
	}

	// 5. reset_pending mode: admits vault.reset_enroll + device.review.read + static shell; blocks /review & Gate!
	writeFence(devices.ModeResetPending, "2")
	vUp.mu.Lock()
	vUp.mode = devices.ModeResetPending
	vUp.gen = "2"
	vUp.mu.Unlock()

	recResetOK := httptest.NewRecorder()
	vh.ServeHTTP(recResetOK, httptest.NewRequest(http.MethodPost, "/v1/actions", bytes.NewBufferString(`{"action":{"kind":"vault.reset_enroll"}}`)))
	if recResetOK.Code != http.StatusOK {
		t.Fatalf("vault.reset_enroll must be admitted in reset_pending, got %d", recResetOK.Code)
	}
	recSignedInRevRP := httptest.NewRecorder()
	vh.ServeHTTP(recSignedInRevRP, httptest.NewRequest(http.MethodPost, "/v1/devices/attempts/abc/review", nil))
	if recSignedInRevRP.Code != http.StatusServiceUnavailable {
		t.Fatalf("cookie-authenticated /review MUST be blocked 503 in reset_pending, got %d", recSignedInRevRP.Code)
	}

	// 6. Planned transition close -> immediately 503!
	fp.SetClosed(true)
	recClosed := httptest.NewRecorder()
	vh.ServeHTTP(recClosed, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	if recClosed.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when closed for planned transition, got %d", recClosed.Code)
	}
}

func TestScroIngressFenceSameConnectionNoSwapAndHeldProbeClose(t *testing.T) {
	dir := t.TempDir()
	fencePath := filepath.Join(dir, "fence.json")
	admKey := make([]byte, 32)
	_, _ = rand.Read(admKey)

	vaultID := devices.SHA256Hex([]byte("vault-conn-1"))
	witness := devices.SHA256Hex([]byte("witness-conn-1"))
	rec := devices.FenceRecord{
		V:                     1,
		VaultID:               devices.StrPtr(vaultID),
		EnforcementMode:       devices.ModeEnforced,
		EnforcementGeneration: "1",
		FenceSeq:              "5",
		JournalEpoch:          "1",
		WitnessHash:           witness,
	}
	rawFence, _ := json.Marshal(rec)
	if err := os.WriteFile(fencePath, rawFence, 0o600); err != nil {
		t.Fatal(err)
	}

	// --- (A) Prove probe and forward ride the EXACT SAME TCP connection on both origins ---
	var vHealthAddr, vReqAddr, gHealthAddr, gReqAddr string
	var addrMu sync.Mutex
	vBoot := devices.RandomB16()
	gBoot := devices.RandomB16()

	vSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addrMu.Lock()
		defer addrMu.Unlock()
		if r.URL.Path == "/v1/health" {
			vHealthAddr = r.RemoteAddr
			nonce := r.Header.Get("X-Scro-Admission-Nonce")
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Scro-Admission-Ack", devices.ComputeAdmissionAck(admKey, "proxy", vBoot, nonce, "1", devices.ModeEnforced, witness))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "r21_device_auth_v1": true, "boot_id": vBoot,
				"vault_id": vaultID, "mode": devices.ModeEnforced,
				"enforcement_generation": "1", "fence_witness_hash": witness,
			})
			return
		}
		vReqAddr = r.RemoteAddr
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer vSrv.Close()

	gSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addrMu.Lock()
		defer addrMu.Unlock()
		if r.URL.Path == "/api/health" {
			gHealthAddr = r.RemoteAddr
			nonce := r.Header.Get("X-Scro-Admission-Nonce")
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Scro-Admission-Ack", devices.ComputeAdmissionAck(admKey, "gate", gBoot, nonce, "1", devices.ModeEnforced, ""))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "r21_device_auth_v1": true, "boot_id": gBoot,
				"vault_id": vaultID, "mode": devices.ModeEnforced,
				"enforcement_generation": "1",
			})
			return
		}
		gReqAddr = r.RemoteAddr
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer gSrv.Close()

	fp, err := NewFenceProxy(Config{
		VaultUpstream: vSrv.URL,
		GateUpstream:  gSrv.URL,
		FencePath:     fencePath,
		AdmissionKey:  admKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	wV := httptest.NewRecorder()
	fp.VaultHandler().ServeHTTP(wV, httptest.NewRequest(http.MethodGet, "/v1/credentials", nil))
	if wV.Code != http.StatusOK || vHealthAddr == "" || vHealthAddr != vReqAddr {
		t.Fatalf("vault probe and forward must share exact conn: code=%d health=%q req=%q", wV.Code, vHealthAddr, vReqAddr)
	}
	wG := httptest.NewRecorder()
	fp.GateHandler().ServeHTTP(wG, httptest.NewRequest(http.MethodGet, "/api/waiting", nil))
	if wG.Code != http.StatusOK || gHealthAddr == "" || gHealthAddr != gReqAddr {
		t.Fatalf("gate probe and forward must share exact conn: code=%d health=%q req=%q", wG.Code, gHealthAddr, gReqAddr)
	}

	// --- (B) Upstream replacement between health ack and forward -> 503 & ZERO requests at replacement ---
	testSwapBlocked := func(role, healthPath, reqPath string) {
		t.Helper()
		ln1, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln1.Addr().String()
		var replacementHits atomic.Int32
		var replSrv *http.Server
		var replMu sync.Mutex
		boot := devices.RandomB16()
		wHash := ""
		if role == "proxy" {
			wHash = witness
		}

		// First upstream answers /health validly with Connection: close, closes ln1,
		// and immediately binds an unattested replacement server on the exact same address!
		var oldSrv *http.Server
		oldSrv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != healthPath {
				t.Errorf("unexpected non-health request on old %s: %s", role, r.URL.Path)
				return
			}
			nonce := r.Header.Get("X-Scro-Admission-Nonce")
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Connection", "close")
			w.Header().Set("X-Scro-Admission-Ack", devices.ComputeAdmissionAck(admKey, role, boot, nonce, "1", devices.ModeEnforced, wHash))
			resp := map[string]any{
				"ok": true, "r21_device_auth_v1": true, "boot_id": boot,
				"vault_id": vaultID, "mode": devices.ModeEnforced, "enforcement_generation": "1",
			}
			if wHash != "" {
				resp["fence_witness_hash"] = wHash
			}
			_ = json.NewEncoder(w).Encode(resp)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			// Swap the listening socket to an unattested replacement process on the same host:port.
			_ = ln1.Close()
			ln2, lerr := net.Listen("tcp", addr)
			if lerr == nil {
				replMu.Lock()
				replSrv = &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
					replacementHits.Add(1)
					rw.WriteHeader(http.StatusOK)
				})}
				replMu.Unlock()
				go func() { _ = replSrv.Serve(ln2) }()
			}
		})}
		go func() { _ = oldSrv.Serve(ln1) }()
		defer func() {
			_ = oldSrv.Close()
			replMu.Lock()
			if replSrv != nil {
				_ = replSrv.Close()
			}
			replMu.Unlock()
		}()

		cfg := Config{VaultUpstream: vSrv.URL, GateUpstream: gSrv.URL, FencePath: fencePath, AdmissionKey: admKey}
		if role == "proxy" {
			cfg.VaultUpstream = "http://" + addr
		} else {
			cfg.GateUpstream = "http://" + addr
		}
		swapFP, err := NewFenceProxy(cfg)
		if err != nil {
			t.Fatal(err)
		}
		recOut := httptest.NewRecorder()
		if role == "proxy" {
			swapFP.VaultHandler().ServeHTTP(recOut, httptest.NewRequest(http.MethodGet, reqPath, nil))
		} else {
			swapFP.GateHandler().ServeHTTP(recOut, httptest.NewRequest(http.MethodGet, reqPath, nil))
		}
		if recOut.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s swap between probe and forward expected 503, got %d %s", role, recOut.Code, recOut.Body.String())
		}
		if replacementHits.Load() != 0 {
			t.Fatalf("%s replacement upstream received %d requests, want 0", role, replacementHits.Load())
		}
	}
	testSwapBlocked("proxy", "/v1/health", "/v1/credentials")
	testSwapBlocked("gate", "/api/health", "/api/waiting")

	// --- (C) Transition close (SetClosed/SIGUSR2) while health probe is held -> 503 & ZERO forward ---
	probeEntered := make(chan struct{})
	releaseProbe := make(chan struct{})
	var heldForwardHits atomic.Int32
	heldBoot := devices.RandomB16()
	heldSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/health" {
			close(probeEntered)
			<-releaseProbe
			nonce := r.Header.Get("X-Scro-Admission-Nonce")
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Scro-Admission-Ack", devices.ComputeAdmissionAck(admKey, "proxy", heldBoot, nonce, "1", devices.ModeEnforced, witness))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "r21_device_auth_v1": true, "boot_id": heldBoot,
				"vault_id": vaultID, "mode": devices.ModeEnforced,
				"enforcement_generation": "1", "fence_witness_hash": witness,
			})
			return
		}
		heldForwardHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer heldSrv.Close()

	heldFP, err := NewFenceProxy(Config{
		VaultUpstream: heldSrv.URL,
		FencePath:     fencePath,
		AdmissionKey:  admKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rr := httptest.NewRecorder()
		heldFP.VaultHandler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/credentials", nil))
		done <- rr
	}()
	select {
	case <-probeEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for held probe")
	}
	// Trigger planned transition closure while probe is still in flight!
	heldFP.SetClosed(true)
	close(releaseProbe)
	rr := <-done
	if rr.Code != http.StatusServiceUnavailable || heldForwardHits.Load() != 0 {
		t.Fatalf("closed during held probe expected 503 and 0 forwards, got code=%d hits=%d body=%s", rr.Code, heldForwardHits.Load(), rr.Body.String())
	}
	if rr.Header().Get("Connection") != "close" {
		t.Fatalf("expected Connection: close when closed during held probe, got %q", rr.Header().Get("Connection"))
	}
}

// TestScroIngressFenceResetPendingV5ChallengeAndStepB runs a real scro-ingress-fence
// in front of a real R21 Proxy admin.Handler in Step A reset_pending, proving:
// (1) GET /v1/wrapped-vault-keys, vault.unlock, signed-in /review, and Gate origin are 503;
// (2) POST /v1/challenges (vault.reset_enroll + reset_code) succeeds 200 through real ingress;
// (3) Client unwraps real vault_key from returned PRF entry and completes Step B POST /v1/actions
//
//	through real ingress, advancing external Fence atomically to witnessed enforced gen 2!
func TestScroIngressFenceResetPendingV5ChallengeAndStepB(t *testing.T) {
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	fenceDir := filepath.Join(base, "fence")
	_ = os.MkdirAll(dataDir, 0o700)
	_ = os.MkdirAll(fenceDir, 0o700)
	fencePath := filepath.Join(fenceDir, "fence.json")

	admKey := make([]byte, 32)
	_, _ = rand.Read(admKey)
	metaKey, err := devices.LoadOrCreateDeviceMetaKey(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	rcKey, err := admin.LoadOrCreateReadCookieKey(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	ff, err := devices.OpenFileFence(dataDir, fencePath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	vaultOrigin := "https://vault.example"
	uiOrigin := "https://gate.example"
	rpID := "vault.example"

	// Create real Vault state + primary unlocking passkey via softpasskey
	auth := softpasskey.New(rpID, vaultOrigin)
	vk := softpasskey.NewVaultKey()
	vc, err := vault.SealVaultCheck(vk)
	if err != nil {
		t.Fatal(err)
	}
	vidSum := sha256.Sum256(vc)
	vaultID := hex.EncodeToString(vidSum[:])
	pk, reg, err := auth.Register(softpasskey.NewPRFSalt())
	if err != nil {
		t.Fatal(err)
	}
	salt := softpasskey.NewPRFSalt()
	wrapped, err := softpasskey.WrapWithPRF(pk.PRF(salt), vk)
	if err != nil {
		t.Fatal(err)
	}
	macKey, err := vault.NewMACKey(vk)
	if err != nil {
		t.Fatal(err)
	}
	defer macKey.Clear()
	be := webauthn.BackupEligible(reg.AuthenticatorData)
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(s *store.State) error {
		s.VaultCheck = vc
		sp := store.Passkey{
			CredentialID: pk.ID, Name: "Owner", PublicKey: reg.PublicKey, Alg: reg.Alg,
			PRFSalt: salt, WrappedVaultKey: wrapped, BackupEligible: &be, CreatedAt: now,
		}
		msg, merr := sp.MACMessage()
		if merr != nil {
			return merr
		}
		mac, merr := macKey.RecordMAC(msg)
		if merr != nil {
			return merr
		}
		sp.MAC = mac
		s.Passkeys = []store.Passkey{sp}
		return s.Seal(macKey)
	}); err != nil {
		t.Fatal(err)
	}

	// Stage witnessed reset_pending (Step A output, gen "2")
	resetCode := "real-ingress-v5-reset-code-32b!!"
	resetDigest := devices.ResetAuthDigest(resetCode)
	proj := devices.DevicesProjection{
		V: 1, VaultID: vaultID, EnforcementMode: devices.ModeResetPending,
		EnforcementGeneration: "2", GlobalSignoutEpoch: "2", FenceSeq: "4",
		CommitWatermarks: devices.CommitWatermarks{
			NextCommitSeq: "1", ContiguousAckedCommitSeq: "0", GCFloorCommitSeq: "0",
			GCFloorDigestChain: devices.CommitChainGenesis(vaultID), MaxRevSeq: "0",
		},
		ResetCeremony: &devices.ResetCeremony{
			ExcludedPasskeys: []string{}, ExcludedRecoveryRoles: []string{},
			ExpiresAt:  devices.FormatUtcSeconds(now.Add(15 * time.Minute)),
			Generation: "2", ResetCodeHash: resetDigest,
		},
	}
	proj.Normalize()
	snap := st.Snapshot()
	_, stH, _ := devices.VaultStateProjectionSHA256(snap.VaultStateProjection())
	_, ldH, _ := devices.LockedDefensesProjectionSHA256(snap.LockedDefensesProjection())
	_, devH, _ := devices.DevicesStoreProjectionSHA256(&proj)
	_, wH, _ := devices.ComputeWitness(vaultID, "2", "4", devices.ZeroWitnessHash, stH, ldH, devH)
	_, retH, _ := devices.RetainedCommitsProjectionSHA256(&proj)
	if err := devices.WriteDevicesFile(dataDir, metaKey, &devices.DevicesFile{
		Projection: proj, PrevWitnessHash: devices.ZeroWitnessHash, WitnessHash: wH,
	}); err != nil {
		t.Fatal(err)
	}
	credB64 := devices.EncodeB64u(pk.ID)
	vDigest, err := devices.PasskeyVerifierDigest(devices.PasskeyVerifierInput{
		Alg: reg.Alg, BackupEligible: &be, CredentialID: credB64,
		Kind: store.PasskeyUnlocks, Origin: vaultOrigin,
		PublicKeySPKIB64u: devices.EncodeB64u(reg.PublicKey), RPID: rpID,
	})
	if err != nil {
		t.Fatal(err)
	}
	fenceRec := devices.FenceRecord{
		V: 1, MinProtocolVersion: devices.MinProtocolVersion, VaultID: devices.StrPtr(vaultID),
		EnforcementMode: devices.ModeResetPending, EnforcementGeneration: "2", GlobalSignoutEpoch: "2",
		FenceSeq: "4", JournalEpoch: "1", PrevWitnessHash: devices.ZeroWitnessHash,
		VaultStateSHA256: stH, LockedDefensesSHA256: ldH, DevicesStoreSHA256: devH, WitnessHash: wH,
		ActivePasskeyIDs:         []string{credB64},
		ActivePasskeyVerifiers:   []devices.PasskeyVerifierEntry{{CredentialID: credB64, VerifierSHA256: vDigest}},
		ActiveRecoveryPasskeyIDs: []string{}, ActivePendingAttempts: []devices.FencePendingAttempt{},
		CommitLedgerHead: devices.CommitLedgerHead{
			NextCommitSeq: "1", ContiguousAckedCommitSeq: "0", GCFloorCommitSeq: "0",
			GCFloorDigestChain: devices.CommitChainGenesis(vaultID), RetainedCommitsSHA256: retH,
		},
		UpdatedAt: devices.FormatUtcSeconds(now), WriterInstanceID: "test-step-a",
	}
	if err := ff.CompareAndSwap("0", devices.ZeroWitnessHash, fenceRec); err != nil {
		t.Fatal(err)
	}
	journal, err := devices.NewFencedJournal(dataDir, fenceDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.EnsureInitialized(vaultID, "4", "1"); err != nil {
		t.Fatal(err)
	}

	// Start REAL R21 Proxy admin.Handler HTTP server + Gate mock behind REAL scro-ingress-fence!
	al, err := audit.Open(filepath.Join(dataDir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Close()
	caObj, _ := ca.LoadOrCreate(dataDir, func() time.Time { return now })
	v := vault.New(vc, vault.SystemClock(), nil)
	h, err := admin.New(admin.Options{
		Store: st, Vault: v, Audit: al,
		RelyingParty: webauthn.RelyingParty{ID: rpID, Origin: vaultOrigin},
		UIOrigin:     uiOrigin, CA: caObj, ReadCookieKey: rcKey,
		Now: func() time.Time { return now }, Logger: slog.New(slog.NewJSONHandler(os.Stderr, nil)),
		DataDir: dataDir, Fence: ff, DeviceMetaKey: metaKey,
		SeamSecret: "real-ingress-v5-seam-secret-32b!", AdmissionKey: admKey,
		VaultOrigin: vaultOrigin, VaultRPID: rpID,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()
	gateUp := newMockUpstream("gate", admKey)
	defer gateUp.srv.Close()
	gateUp.vaultID = vaultID
	gateUp.mode = devices.ModeResetPending
	gateUp.gen = "2"

	fp, err := NewFenceProxy(Config{
		VaultUpstream: proxySrv.URL,
		GateUpstream:  gateUp.srv.URL,
		FencePath:     fencePath,
		AdmissionKey:  admKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	vh := fp.VaultHandler()
	gh := fp.GateHandler()

	// (1) Ordinary routes blocked 503 through real scro-ingress-fence!
	for _, tc := range []struct {
		method, path, body string
		handler            http.Handler
	}{
		{http.MethodGet, "/v1/wrapped-vault-keys", "", vh},
		{http.MethodPost, "/v1/challenges", `{"action":{"kind":"vault.unlock","duration_s":3600}}`, vh},
		{http.MethodPost, "/v1/devices/attempts/abc/review", "", vh},
		{http.MethodGet, "/api/waiting", "", gh},
	} {
		rr := httptest.NewRecorder()
		tc.handler.ServeHTTP(rr, httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body)))
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s in reset_pending expected 503, got %d %s", tc.method, tc.path, rr.Code, rr.Body.String())
		}
	}

	// (2) Browser ES384 device calls POST /v1/challenges (vault.reset_enroll + reset_code) through REAL ingress -> 200!
	devPriv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	devPubRaw, _ := devPriv.PublicKey.Bytes()
	devID := devices.ComputeDeviceID(devPubRaw)
	devPubB64 := devices.EncodeB64u(devPubRaw)
	resetAct := map[string]any{
		"kind": admin.KindVaultResetEnroll, "vault_id": vaultID,
		"device_id": devID, "device_key_alg": devices.AlgES384,
		"device_public_key": devPubB64, "device_kind": devices.DeviceKindBrowser,
		"reset_auth_digest": resetDigest,
	}
	actBytes, _ := json.Marshal(resetAct)
	canonAct, _ := webauthn.CanonicalAction(actBytes)
	chReqBytes, _ := json.Marshal(map[string]any{"action": json.RawMessage(canonAct), "reset_code": resetCode})
	chRR := httptest.NewRecorder()
	chReq := httptest.NewRequest(http.MethodPost, "/v1/challenges", bytes.NewReader(chReqBytes))
	chReq.Header.Set("Content-Type", "application/json")
	vh.ServeHTTP(chRR, chReq)
	if chRR.Code != http.StatusOK || chRR.Header().Get("Cache-Control") != "no-store" || len(chRR.Result().Cookies()) != 0 {
		t.Fatalf("real-ingress v5 reset challenge failed: %d hdr=%v body=%s", chRR.Code, chRR.Header(), chRR.Body.String())
	}
	var chOut struct {
		Nonce            webauthn.Base64URL `json:"nonce"`
		Challenge        webauthn.Base64URL `json:"challenge"`
		WrappedVaultKeys []struct {
			CredentialID    string `json:"credential_id"`
			PRFSalt         string `json:"prf_salt"`
			WrappedVaultKey string `json:"wrapped_vault_key"`
		} `json:"wrapped_vault_keys"`
	}
	if err := json.Unmarshal(chRR.Body.Bytes(), &chOut); err != nil || len(chOut.WrappedVaultKeys) != 1 {
		t.Fatalf("unexpected real-ingress v5 response: %s err=%v", chRR.Body.String(), err)
	}

	// (3) Unwrap vault_key via returned PRF salt/wrap and complete Step B POST /v1/actions through REAL ingress!
	retSalt, _ := base64.RawURLEncoding.DecodeString(chOut.WrappedVaultKeys[0].PRFSalt)
	retWrap, _ := base64.RawURLEncoding.DecodeString(chOut.WrappedVaultKeys[0].WrappedVaultKey)
	unwrappedVK, err := softpasskey.UnwrapWithPRF(pk.PRF(retSalt), retWrap)
	if err != nil || !bytes.Equal(unwrappedVK, vk) {
		t.Fatalf("PRF unwrap failed: %v", err)
	}
	assertion, err := pk.Assert(chOut.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	reqNonce := devices.RandomB16()
	tsS := strconv.FormatInt(now.Unix(), 10)
	msg := devices.BuildMessage1(devices.AlgES384, admin.KindVaultResetEnroll, vaultOrigin, uiOrigin, vaultID, devices.EncodeB64u(chOut.Challenge), devices.BodySHA256Hex(canonAct), devID, tsS, reqNonce)
	sig, err := devices.SignRaw(devPriv, devices.AlgES384, msg)
	if err != nil {
		t.Fatal(err)
	}
	actReqBytes, _ := json.Marshal(map[string]any{
		"action": json.RawMessage(canonAct), "nonce": chOut.Nonce,
		"assertion": assertion, "vault_key": webauthn.Base64URL(unwrappedVK),
		"reset_code": resetCode,
		"device_proof": devices.DeviceProofBody{
			Alg: devices.AlgES384, TimestampS: tsS, RequestNonce: reqNonce, Signature: sig,
		},
	})
	actRR := httptest.NewRecorder()
	actReq := httptest.NewRequest(http.MethodPost, "/v1/actions", bytes.NewReader(actReqBytes))
	actReq.Header.Set("Content-Type", "application/json")
	vh.ServeHTTP(actRR, actReq)
	if actRR.Code != http.StatusOK {
		t.Fatalf("real-ingress Step B vault.reset_enroll failed: %d %s", actRR.Code, actRR.Body.String())
	}
	postFence, err := ff.Read()
	if err != nil || postFence.EnforcementMode != devices.ModeEnforced || postFence.EnforcementGeneration != "2" {
		t.Fatalf("expected witnessed enforced gen 2 after real-ingress Step B, got %+v err=%v", postFence, err)
	}

	// (4) Replay of reset_code on POST /v1/challenges through real ingress fails closed 409 not_reset_pending!
	repRR := httptest.NewRecorder()
	repReq := httptest.NewRequest(http.MethodPost, "/v1/challenges", bytes.NewReader(chReqBytes))
	repReq.Header.Set("Content-Type", "application/json")
	vh.ServeHTTP(repRR, repReq)
	if repRR.Code != http.StatusConflict || bytes.Contains(repRR.Body.Bytes(), []byte("wrapped_vault_keys")) {
		t.Fatalf("post-commit replay expected 409 with zero keys, got %d %s", repRR.Code, repRR.Body.String())
	}

	// (5) Reads that run while real mutations advance the witness are all admitted.
	stop := make(chan struct{})
	var readers sync.WaitGroup
	var reads atomic.Int64
	for range 4 {
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				rr := httptest.NewRecorder()
				vh.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/presets", nil))
				if rr.Code != http.StatusOK {
					t.Errorf("read during a mutation: %d %s", rr.Code, rr.Body.String())
					return
				}
				reads.Add(1)
			}
		})
	}
	post := func(path string, body map[string]any) []byte {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("%s: %d %s", path, rr.Code, rr.Body.String())
		}
		return rr.Body.Bytes()
	}
	for i := 0; i < 10 && !t.Failed(); i++ {
		raw, _ := json.Marshal(map[string]any{
			"kind": admin.KindSessionEndAll, "vault_id": vaultID, "operation_id": devices.RandomB16(),
		})
		act, _ := webauthn.CanonicalAction(raw)
		var ch struct {
			Nonce     webauthn.Base64URL `json:"nonce"`
			Challenge webauthn.Base64URL `json:"challenge"`
		}
		if err := json.Unmarshal(post("/v1/challenges", map[string]any{"action": json.RawMessage(act)}), &ch); err != nil {
			t.Error(err)
			break
		}
		proof, err := pk.Assert(ch.Challenge)
		if err != nil {
			t.Error(err)
			break
		}
		post("/v1/actions", map[string]any{"action": json.RawMessage(act), "nonce": ch.Nonce, "assertion": proof})
	}
	close(stop)
	readers.Wait()
	endFence, err := ff.Read()
	if err != nil || endFence.WitnessHash == postFence.WitnessHash || reads.Load() == 0 {
		t.Fatalf("the witness did not advance under reads: reads=%d err=%v", reads.Load(), err)
	}
}

// TestShippedSystemdUnitAndRoleKeyBoot parses the actual shipped systemd unit
// (gate/deploy/admission-fence/scro-ingress-fence.service) and Compose override
// (compose.r21.yml), verifies zero shell-default syntax and distinct per-role 0600
// key mounts, builds and boots the real scro-ingress-fence binary with the unit's
// parsed flags, and proves authenticated /v1/health and /api/health for both
// proxy and gate container roles plus 0640 key refusal and SIGUSR2 closure.
func TestShippedSystemdUnitAndRoleKeyBoot(t *testing.T) {
	repoRoot := filepath.Clean(filepath.Join("..", "..", ".."))
	unitPath := filepath.Join(repoRoot, "gate", "deploy", "admission-fence", "scro-ingress-fence.service")
	composePath := filepath.Join(repoRoot, "gate", "deploy", "admission-fence", "compose.r21.yml")

	unitRaw, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatalf("read shipped systemd unit: %v", err)
	}
	unitText := string(unitRaw)
	for _, setting := range []string{"Group=caddy", "RuntimeDirectory=scro-ingress-fence", "RuntimeDirectoryMode=0750", "UMask=0077",
		"--vault-listen=unix:///run/scro-ingress-fence/vault.sock", "--gate-listen=unix:///run/scro-ingress-fence/gate.sock"} {
		if !strings.Contains(unitText, setting) {
			t.Fatalf("missing shipped unit setting %q", setting)
		}
	}
	for _, bad := range []string{":-", ":=", ":+", ":?"} {
		if strings.Contains(unitText, bad) {
			t.Fatalf("shipped systemd unit contains unsupported shell expansion %q:\n%s", bad, unitText)
		}
	}

	// Verify compose.r21.yml mounts distinct per-role 0600 key copies (proxy 65532:65532, gate 1000:1000).
	composeRaw, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("read shipped compose.r21.yml: %v", err)
	}
	composeText := string(composeRaw)
	if !strings.Contains(composeText, "/etc/scro-fence/proxy/admission.key:/etc/scro-fence/admission.key:ro") {
		t.Fatalf("compose.r21.yml missing proxy per-role admission key mount")
	}
	if !strings.Contains(composeText, "/etc/scro-fence/gate/admission.key:/etc/scro-fence/admission.key:ro") {
		t.Fatalf("compose.r21.yml missing gate per-role admission key mount")
	}

	// Parse Environment= defaults and backslash-continued ExecStart= using systemd literal ${VAR} rules.
	envMap := map[string]string{}
	var execLines []string
	inExec := false
	for _, rawLine := range strings.Split(unitText, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if inExec {
			cont := strings.HasSuffix(line, "\\")
			execLines = append(execLines, strings.TrimSpace(strings.TrimSuffix(line, "\\")))
			inExec = cont
			continue
		}
		if strings.HasPrefix(line, "Environment=") {
			kv := strings.TrimPrefix(line, "Environment=")
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				t.Fatalf("malformed Environment line: %q", line)
			}
			envMap[k] = v
		} else if strings.HasPrefix(line, "ExecStart=") {
			rhs := strings.TrimPrefix(line, "ExecStart=")
			cont := strings.HasSuffix(rhs, "\\")
			execLines = append(execLines, strings.TrimSpace(strings.TrimSuffix(rhs, "\\")))
			inExec = cont
		}
	}
	if envMap["SCRO_FENCE_VAULT_UPSTREAM"] != "http://172.30.0.11:8081" ||
		envMap["SCRO_FENCE_GATE_UPSTREAM"] != "http://172.30.0.12:3000" {
		t.Fatalf("unexpected systemd Environment defaults: %+v", envMap)
	}
	execCmd := strings.Join(execLines, " ")
	for k, v := range envMap {
		execCmd = strings.ReplaceAll(execCmd, "${"+k+"}", v)
	}
	if strings.Contains(execCmd, "${") {
		t.Fatalf("unresolved variable remaining in ExecStart after systemd substitution: %s", execCmd)
	}
	tokens := strings.Fields(execCmd)
	if len(tokens) < 2 || tokens[0] != "/usr/local/bin/scro-ingress-fence" {
		t.Fatalf("unexpected ExecStart command: %q", execCmd)
	}

	// Provision three distinct 0600 role key files (host, proxy, gate) with identical 32-byte material.
	base := t.TempDir()
	keyBytes := make([]byte, 32)
	_, _ = rand.Read(keyBytes)
	hostKeyDir := filepath.Join(base, "etc-scro-fence")
	proxyKeyDir := filepath.Join(hostKeyDir, "proxy")
	gateKeyDir := filepath.Join(hostKeyDir, "gate")
	for _, dir := range []string{hostKeyDir, proxyKeyDir, gateKeyDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	hostKeyPath := filepath.Join(hostKeyDir, "admission.key")
	proxyKeyPath := filepath.Join(proxyKeyDir, "admission.key")
	gateKeyPath := filepath.Join(gateKeyDir, "admission.key")
	for _, p := range []string{hostKeyPath, proxyKeyPath, gateKeyPath} {
		if err := os.WriteFile(p, keyBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Prepare a witnessed Fence record.
	fenceDir := filepath.Join(base, "var-lib-scro-fence")
	_ = os.MkdirAll(fenceDir, 0o700)
	fencePath := filepath.Join(fenceDir, "fence.json")
	vaultID := devices.SHA256Hex([]byte("boot-unit-vault"))
	witness := devices.SHA256Hex([]byte("boot-unit-witness"))
	fenceRec := devices.FenceRecord{
		V:                     1,
		MinProtocolVersion:    devices.MinProtocolVersion,
		VaultID:               devices.StrPtr(vaultID),
		EnforcementMode:       devices.ModeEnforced,
		EnforcementGeneration: "1",
		GlobalSignoutEpoch:    "1",
		FenceSeq:              "1",
		JournalEpoch:          "1",
		PrevWitnessHash:       devices.ZeroWitnessHash,
		VaultStateSHA256:      devices.SHA256Hex([]byte("st")),
		LockedDefensesSHA256:  devices.SHA256Hex([]byte("ld")),
		DevicesStoreSHA256:    devices.SHA256Hex([]byte("dv")),
		WitnessHash:           witness,
		ActivePasskeyIDs:      []string{"pk1"},
		UpdatedAt:             "2026-12-14T12:00:00Z",
		WriterInstanceID:      "boot-test",
	}
	fenceRaw, err := json.Marshal(fenceRec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fencePath, fenceRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Proxy upstream loads its own 0600 role key copy on every health request (failing closed on widened mode).
	var upstreamRequests atomic.Int64
	observeAddress := func(w http.ResponseWriter, r *http.Request) {
		upstreamRequests.Add(1)
		w.Header().Set("X-Test-Client-IP", r.Header.Get("X-Forwarded-For"))
		w.Header().Set("X-Test-Host", r.Host)
		w.Header().Set("X-Test-Scheme", r.Header.Get("X-Forwarded-Proto"))
	}
	proxyBootID := devices.RandomB16()
	proxyUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observeAddress(w, r)
		if r.URL.Path == "/v1/health" {
			if nonce := r.Header.Get("X-Scro-Admission-Nonce"); nonce != "" {
				if k, kerr := loadKeyFile(proxyKeyPath); kerr == nil {
					w.Header().Set("X-Scro-Admission-Ack", devices.ComputeAdmissionAck(k, "proxy", proxyBootID, nonce, "1", devices.ModeEnforced, witness))
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(healthResponse{
				OK: true, R21DeviceAuthV1: true, BootID: proxyBootID,
				VaultID: devices.StrPtr(vaultID), Mode: devices.ModeEnforced,
				EnforcementGeneration: "1", FenceWitnessHash: devices.StrPtr(witness),
			})
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"role":"proxy"}`))
	}))
	defer proxyUpstream.Close()

	// Gate upstream loads its own 0600 role key copy (modeled identically to gate/apps/web/src/server/health.ts).
	gateBootID := devices.RandomB16()
	gateUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observeAddress(w, r)
		if r.URL.Path == "/api/health" {
			if nonce := r.Header.Get("X-Scro-Admission-Nonce"); nonce != "" {
				if k, kerr := loadKeyFile(gateKeyPath); kerr == nil {
					w.Header().Set("X-Scro-Admission-Ack", devices.ComputeAdmissionAck(k, "gate", gateBootID, nonce, "1", devices.ModeEnforced, ""))
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(healthResponse{
				OK: true, R21DeviceAuthV1: true, BootID: gateBootID,
				VaultID: devices.StrPtr(vaultID), Mode: devices.ModeEnforced,
				EnforcementGeneration: "1",
			})
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"role":"gate"}`))
	}))
	defer gateUpstream.Close()

	// Boot the shipped Unix listener mode under the test user's custody.
	socketDir := filepath.Join(base, "run")
	if err := os.Mkdir(socketDir, 0o750); err != nil {
		t.Fatal(err)
	}
	vaultListen := filepath.Join(socketDir, "vault.sock")
	gateListen := filepath.Join(socketDir, "gate.sock")

	binPath := filepath.Join(base, "scro-ingress-fence")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, berr := buildCmd.CombinedOutput(); berr != nil {
		t.Fatalf("go build scro-ingress-fence failed: %v\n%s", berr, string(out))
	}

	// Substitute ONLY addresses and temp paths into the exact parsed systemd ExecStart flag list.
	var args []string
	for _, tok := range tokens[1:] {
		switch {
		case strings.HasPrefix(tok, "--vault-listen="):
			args = append(args, "--vault-listen=unix://"+vaultListen)
		case strings.HasPrefix(tok, "--gate-listen="):
			args = append(args, "--gate-listen=unix://"+gateListen)
		case strings.HasPrefix(tok, "--vault-upstream="):
			args = append(args, "--vault-upstream="+proxyUpstream.URL)
		case strings.HasPrefix(tok, "--gate-upstream="):
			args = append(args, "--gate-upstream="+gateUpstream.URL)
		case strings.HasPrefix(tok, "--fence="):
			args = append(args, "--fence="+fencePath)
		case strings.HasPrefix(tok, "--admission-key-file="):
			args = append(args, "--admission-key-file="+hostKeyPath)
		default:
			t.Fatalf("unexpected ExecStart flag in shipped unit: %q", tok)
		}
	}

	var stderr bytes.Buffer
	proc := exec.Command(binPath, args...)
	proc.Stderr = &stderr
	if err := proc.Start(); err != nil {
		t.Fatalf("start scro-ingress-fence: %v", err)
	}
	defer func() {
		_ = proc.Process.Signal(syscall.SIGTERM)
		_ = proc.Wait()
	}()

	dialer := net.Dialer{}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			path := gateListen
			if addr == "vault.test:80" {
				path = vaultListen
			}
			return dialer.DialContext(ctx, "unix", path)
		},
	}}
	defer client.CloseIdleConnections()
	const vaultHealth = "http://vault.test/v1/health"
	const gateHealth = "http://gate.test/api/health"
	get := func(url string, values ...string) (*http.Response, error) {
		req, rerr := http.NewRequest(http.MethodGet, url, nil)
		if rerr != nil {
			return nil, rerr
		}
		for _, value := range values {
			req.Header.Add("X-Forwarded-For", value)
		}
		req.Header.Set("X-Forwarded-Proto", "https")
		return client.Do(req)
	}
	waitOK := func(url, wantHost string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			resp, rerr := get(url, "::ffff:192.0.2.21")
			if rerr == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					if resp.Header.Get("X-Test-Client-IP") != "192.0.2.21" || resp.Header.Get("X-Test-Host") != wantHost ||
						resp.Header.Get("X-Test-Scheme") != "https" {
						t.Fatalf("unexpected forwarded address or origin headers: %v", resp.Header)
					}
					return
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for 200 from %s; stderr:\n%s", url, stderr.String())
	}
	waitOK(vaultHealth, "vault.test")
	waitOK(gateHealth, "gate.test")
	for _, path := range []string{vaultListen, gateListen} {
		info, err := os.Lstat(path)
		if err != nil || info.Mode().Type() != os.ModeSocket || info.Mode().Perm() != 0o660 {
			t.Fatalf("shipped ingress socket custody at %s: %v, %v", path, info, err)
		}
	}
	before := upstreamRequests.Load()
	for _, url := range []string{vaultHealth, gateHealth} {
		for _, values := range [][]string{nil, {""}, {"192.0.2.21:80"}, {"192.0.2.21, 172.30.0.1"}, {"192.0.2.21", "172.30.0.1"}} {
			resp, err := get(url, values...)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("invalid Caddy address reached ingress admission: %d", resp.StatusCode)
			}
		}
	}
	if n := upstreamRequests.Load() - before; n != 0 {
		t.Fatalf("invalid Caddy metadata sent %d upstream requests", n)
	}

	// Widening Gate's 0600 key copy to 0640 MUST immediately fail closed (503) at the booted admission fence!
	if err := os.Chmod(gateKeyPath, 0o640); err != nil {
		t.Fatal(err)
	}
	resp, err := get(gateHealth, "192.0.2.21")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("widened 0640 gate key expected 503 from booted fence, got %d", resp.StatusCode)
	}
	if err := os.Chmod(gateKeyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	waitOK(gateHealth, "gate.test")

	// SIGUSR2 (ExecReload) MUST immediately close both listeners to 503.
	if err := proc.Process.Signal(syscall.SIGUSR2); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	closed := false
	for time.Now().Before(deadline) {
		r, rerr := get(vaultHealth, "192.0.2.21")
		if rerr == nil {
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
			if r.StatusCode == http.StatusServiceUnavailable {
				closed = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !closed {
		t.Fatalf("SIGUSR2 did not close booted scro-ingress-fence")
	}
}

func TestTCPIngressUsesTheSocketPeer(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test-Client-IP", r.Header.Get("X-Forwarded-For"))
		w.Header().Set("X-Test-Scheme", r.Header.Get("X-Forwarded-Proto"))
	}))
	defer upstream.Close()
	target, err := buildUpstream(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://vault.test", nil)
	req.RemoteAddr = "127.0.0.1:3000"
	req.Header.Set("X-Forwarded-For", "172.30.0.1")
	req.Header.Set("X-Forwarded-Proto", "https")
	session, err := target.openSession(req.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	rec := httptest.NewRecorder()
	(&FenceProxy{}).forward(session, rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Test-Client-IP") != "127.0.0.1" || rec.Header().Get("X-Test-Scheme") != "" {
		t.Fatalf("TCP ingress accepted caller-supplied forwarding metadata: %d %v", rec.Code, rec.Header())
	}
}

func TestScroIngressFenceFirstSetupPostHealthExactFenceAndHeldProbeCut(t *testing.T) {
	dir := t.TempDir()
	fencePath := filepath.Join(dir, "fence.json")
	admKey := make([]byte, 32)
	_, _ = rand.Read(admKey)

	vaultID := devices.SHA256Hex([]byte("v-first-setup"))
	w1 := devices.SHA256Hex([]byte("w1-genesis"))
	w2 := devices.SHA256Hex([]byte("w2-allocated"))

	writeFence := func(rec devices.FenceRecord) {
		t.Helper()
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fencePath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	baseFence := func(w, gen, epoch, nextSeq, gcFloor, contigAcked string) devices.FenceRecord {
		return devices.FenceRecord{
			V:                     1,
			VaultID:               devices.StrPtr(vaultID),
			EnforcementMode:       devices.ModeEnforced,
			EnforcementGeneration: gen,
			GlobalSignoutEpoch:    epoch,
			FenceSeq:              "2",
			JournalEpoch:          "1",
			WitnessHash:           w,
			CommitLedgerHead: devices.CommitLedgerHead{
				NextCommitSeq:            nextSeq,
				GCFloorCommitSeq:         gcFloor,
				ContiguousAckedCommitSeq: contigAcked,
			},
		}
	}

	vUp := newMockUpstream("proxy", admKey)
	defer vUp.srv.Close()
	vUp.vaultID = vaultID
	vUp.witness = w1

	// Custom gate mock supporting a deterministic held-probe barrier on /api/health.
	var gMu sync.Mutex
	gBoot := devices.RandomB16()
	gMode := devices.ModeEnforced
	gGen := "1"
	gVault := vaultID
	gWitness := w1
	var gHits atomic.Int32
	var holdEntered chan struct{}
	var holdRelease chan struct{}

	gSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			gMu.Lock()
			entered := holdEntered
			release := holdRelease
			mode, gen, vid, wit := gMode, gGen, gVault, gWitness
			gMu.Unlock()
			if entered != nil {
				close(entered)
				<-release
			}
			nonce := r.Header.Get("X-Scro-Admission-Nonce")
			w.Header().Set("X-Scro-Admission-Ack", devices.ComputeAdmissionAck(admKey, "gate", gBoot, nonce, gen, mode, wit))
			w.Header().Set("Content-Type", "application/json")
			resp := map[string]any{
				"ok":                     true,
				"r21_device_auth_v1":     true,
				"boot_id":                gBoot,
				"vault_id":               vid,
				"mode":                   mode,
				"enforcement_generation": gen,
			}
			if wit != "" {
				resp["fence_witness_hash"] = wit
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		gHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"gate":"ok"}`))
	}))
	defer gSrv.Close()

	fp, err := NewFenceProxy(Config{
		VaultUpstream: vUp.srv.URL,
		GateUpstream:  gSrv.URL,
		FencePath:     fencePath,
		AdmissionKey:  admKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	vHandler := fp.VaultHandler()
	gHandler := fp.GateHandler()

	doReq := func(h http.Handler, method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Valid genesis W1 on post-health finalFence -> admits BOTH GateHandler and VaultHandler /v1/relay/*.
	writeFence(baseFence(w1, "1", "1", "1", "0", "0"))
	if rec := doReq(gHandler, http.MethodGet, "/api/waiting"); rec.Code != http.StatusOK {
		t.Fatalf("valid genesis GateHandler expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(vHandler, http.MethodPost, "/v1/relay/signin.begin"); rec.Code != http.StatusOK {
		t.Fatalf("valid genesis VaultHandler /v1/relay/* expected 200, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. Held-probe cut on GateHandler AND VaultHandler /v1/relay/*:
	//    Initial Fence & Proxy health are W1; while Gate /api/health is held, external Fence advances
	//    W1 -> W2 (NextCommitSeq "1" -> "2"); held Gate replies authenticated W1 -> MUST refuse 503 with zero forward!
	runHeldProbeCut := func(name string, h http.Handler, method, path string, wantCode int) {
		t.Helper()
		writeFence(baseFence(w1, "1", "1", "1", "0", "0"))
		vUp.mu.Lock()
		vUp.witness = w1
		prevVHits := vUp.hitCount
		vUp.mu.Unlock()
		prevGHits := gHits.Load()

		entered := make(chan struct{})
		release := make(chan struct{})
		gMu.Lock()
		gWitness = w1
		holdEntered = entered
		holdRelease = release
		gMu.Unlock()

		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			done <- doReq(h, method, path)
		}()
		<-entered
		// Advance external Fence W1 -> W2 and NextCommitSeq "1" -> "2" strictly before Gate health returns!
		writeFence(baseFence(w2, "1", "1", "2", "0", "0"))
		close(release)
		rec := <-done

		gMu.Lock()
		holdEntered = nil
		holdRelease = nil
		gMu.Unlock()

		if rec.Code != wantCode {
			t.Fatalf("%s: expected HTTP %d, got %d %s", name, wantCode, rec.Code, rec.Body.String())
		}
		if wantCode == http.StatusServiceUnavailable {
			if !strings.Contains(rec.Body.String(), "fence_admission_blocked") {
				t.Fatalf("%s: expected fence_admission_blocked, got %s", name, rec.Body.String())
			}
			if gHits.Load() != prevGHits {
				t.Fatalf("%s: Gate upstream received forwarded request despite post-health cut", name)
			}
			vUp.mu.Lock()
			afterVHits := vUp.hitCount
			vUp.mu.Unlock()
			if afterVHits != prevVHits {
				t.Fatalf("%s: Vault upstream received forwarded relay request despite post-health cut", name)
			}
		}
	}
	runHeldProbeCut("GateHandler held-probe cut", gHandler, http.MethodGet, "/api/waiting", http.StatusServiceUnavailable)
	runHeldProbeCut("VaultHandler /v1/relay/* held-probe cut", vHandler, http.MethodPost, "/v1/relay/signin.begin", http.StatusServiceUnavailable)
	// Vault owner defensive route (GET /v1/status) stays open even when Gate's post-health check fails!
	runHeldProbeCut("VaultHandler defensive route stays open", vHandler, http.MethodGet, "/v1/status", http.StatusOK)

	// 2b. Enforced gen=1 with GlobalSignoutEpoch="2" (e.g. staged session.end_all prior to promotion)
	//     and exact matching post-health WitnessHash MUST admit BOTH GateHandler and VaultHandler /v1/relay/*,
	//     while a post-W witness mismatch at epoch=2 MUST still fail closed 503 (v12 §1.1).
	writeFence(baseFence(w1, "1", "2", "1", "0", "0"))
	vUp.mu.Lock()
	vUp.witness = w1
	vUp.gen = "1"
	vUp.mu.Unlock()
	gMu.Lock()
	gWitness = w1
	gGen = "1"
	gMu.Unlock()
	if rec := doReq(gHandler, http.MethodGet, "/api/waiting"); rec.Code != http.StatusOK {
		t.Fatalf("enforced gen=1 epoch=2 exact witness on GateHandler expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(vHandler, http.MethodPost, "/v1/relay/signin.begin"); rec.Code != http.StatusOK {
		t.Fatalf("enforced gen=1 epoch=2 exact witness on VaultHandler /v1/relay/* expected 200, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. Individual post-health invariant refusals (W != finalFence.WitnessHash, epoch=2 witness mismatch, NextCommitSeq=2, Epoch=0, GCFloor=1, ContigAcked=1, Gen=2, unreadable Fence).
	invariants := []struct {
		name string
		rec  devices.FenceRecord
		vWit string
		gWit string
		gGen string
	}{
		{"witness mismatch", baseFence(w2, "1", "1", "1", "0", "0"), w2, w1, "1"},
		{"epoch=2 witness mismatch", baseFence(w2, "1", "2", "1", "0", "0"), w2, w1, "1"},
		{"NextCommitSeq=2", baseFence(w1, "1", "1", "2", "0", "0"), w1, w1, "1"},
		{"GlobalSignoutEpoch=0", baseFence(w1, "1", "0", "1", "0", "0"), w1, w1, "1"},
		{"GCFloor=1", baseFence(w1, "1", "1", "1", "1", "0"), w1, w1, "1"},
		{"ContigAcked=1", baseFence(w1, "1", "1", "1", "0", "1"), w1, w1, "1"},
		{"Gen=2", baseFence(w1, "2", "1", "1", "0", "0"), w1, w1, "2"},
	}
	for _, tc := range invariants {
		writeFence(tc.rec)
		vUp.mu.Lock()
		vUp.witness = tc.vWit
		vUp.gen = tc.gGen
		vUp.mu.Unlock()
		gMu.Lock()
		gWitness = tc.gWit
		gGen = tc.gGen
		gMu.Unlock()
		if rec := doReq(gHandler, http.MethodGet, "/api/waiting"); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("invariant %s on GateHandler expected 503, got %d", tc.name, rec.Code)
		}
		if rec := doReq(vHandler, http.MethodPost, "/v1/relay/signin.begin"); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("invariant %s on VaultHandler /v1/relay/* expected 503, got %d", tc.name, rec.Code)
		}
		if rec := doReq(vHandler, http.MethodGet, "/v1/status"); rec.Code != http.StatusOK {
			t.Fatalf("invariant %s on VaultHandler defensive /v1/status expected 200, got %d", tc.name, rec.Code)
		}
	}

	// Unreadable/missing finalFence during held probe MUST fail closed 503!
	writeFence(baseFence(w1, "1", "1", "1", "0", "0"))
	vUp.mu.Lock()
	vUp.witness = w1
	vUp.gen = "1"
	vUp.mu.Unlock()
	entered := make(chan struct{})
	release := make(chan struct{})
	gMu.Lock()
	gWitness = w1
	gGen = "1"
	holdEntered = entered
	holdRelease = release
	gMu.Unlock()
	doneMissing := make(chan *httptest.ResponseRecorder, 1)
	go func() { doneMissing <- doReq(gHandler, http.MethodGet, "/api/waiting") }()
	<-entered
	_ = os.Remove(fencePath)
	close(release)
	if rec := <-doneMissing; rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing post-health finalFence expected 503, got %d", rec.Code)
	}
	gMu.Lock()
	holdEntered = nil
	holdRelease = nil
	gMu.Unlock()

	// 4. Normal post-commit-1 graduated Gate (fence_witness_hash omitted) with NextCommitSeq >= 2 admits cleanly!
	writeFence(baseFence(w2, "1", "1", "2", "0", "1"))
	vUp.mu.Lock()
	vUp.witness = w2
	vUp.gen = "1"
	vUp.mu.Unlock()
	gMu.Lock()
	gWitness = ""
	gGen = "1"
	gMu.Unlock()
	if rec := doReq(gHandler, http.MethodGet, "/api/waiting"); rec.Code != http.StatusOK {
		t.Fatalf("graduated post-commit-1 GateHandler expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(vHandler, http.MethodPost, "/v1/relay/signin.begin"); rec.Code != http.StatusOK {
		t.Fatalf("graduated post-commit-1 VaultHandler /v1/relay/* expected 200, got %d %s", rec.Code, rec.Body.String())
	}
}

// TestScroIngressFenceStagedLiveWitnessPostHealth proves v12 §1.2:
// paired ModeStaged admission on GateHandler and VaultHandler (/v1/relay/* and
// non-defensive Vault routes) requires an authenticated post-health exact
// live-Fence witness check, fails closed 503 with zero forwarding on omitted
// witness (cold start), stale witness, or held-probe Fence advance, while
// keeping allowVaultMinimalRoute defensive Vault routes reachable.
func TestScroIngressFenceStagedLiveWitnessPostHealth(t *testing.T) {
	dir := t.TempDir()
	fencePath := filepath.Join(dir, "fence.json")
	admKey := make([]byte, 32)
	_, _ = rand.Read(admKey)

	vaultID := devices.SHA256Hex([]byte("vault-staged-post-health"))
	w1 := devices.SHA256Hex([]byte("staged-witness-1"))
	w2 := devices.SHA256Hex([]byte("staged-witness-2"))

	writeFence := func(rec devices.FenceRecord) {
		raw, _ := json.Marshal(rec)
		if err := os.WriteFile(fencePath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stagedFence := func(mode, w, gen, epoch, nextSeq, gcFloor, contigAcked string) devices.FenceRecord {
		return devices.FenceRecord{
			V:                     1,
			VaultID:               devices.StrPtr(vaultID),
			EnforcementMode:       mode,
			EnforcementGeneration: gen,
			GlobalSignoutEpoch:    epoch,
			FenceSeq:              "1",
			JournalEpoch:          "1",
			WitnessHash:           w,
			CommitLedgerHead: devices.CommitLedgerHead{
				NextCommitSeq:            nextSeq,
				GCFloorCommitSeq:         gcFloor,
				ContiguousAckedCommitSeq: contigAcked,
			},
		}
	}

	vUp := newMockUpstream("proxy", admKey)
	defer vUp.srv.Close()
	vUp.vaultID = vaultID
	vUp.mode = devices.ModeStaged
	vUp.gen = "0"
	vUp.witness = w1

	var gMu sync.Mutex
	gBoot := devices.RandomB16()
	gMode := devices.ModeStaged
	gGen := "0"
	gVault := vaultID
	gWitness := w1
	var gHits atomic.Int32
	var holdEntered chan struct{}
	var holdRelease chan struct{}

	gSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			gMu.Lock()
			entered, release := holdEntered, holdRelease
			mode, gen, vid, wit := gMode, gGen, gVault, gWitness
			gMu.Unlock()
			if entered != nil {
				close(entered)
				<-release
			}
			nonce := r.Header.Get("X-Scro-Admission-Nonce")
			w.Header().Set("X-Scro-Admission-Ack", devices.ComputeAdmissionAck(admKey, "gate", gBoot, nonce, gen, mode, wit))
			w.Header().Set("Content-Type", "application/json")
			resp := map[string]any{
				"ok":                     true,
				"r21_device_auth_v1":     true,
				"boot_id":                gBoot,
				"vault_id":               vid,
				"mode":                   mode,
				"enforcement_generation": gen,
			}
			if wit != "" {
				resp["fence_witness_hash"] = wit
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		gHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"gate":"ok"}`))
	}))
	defer gSrv.Close()

	fp, err := NewFenceProxy(Config{
		VaultUpstream: vUp.srv.URL,
		GateUpstream:  gSrv.URL,
		FencePath:     fencePath,
		AdmissionKey:  admKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	fp.gateCatchUp = 600 * time.Millisecond
	vHandler := fp.VaultHandler()
	gHandler := fp.GateHandler()

	doReq := func(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
		var rBody io.Reader
		if body != "" {
			rBody = bytes.NewBufferString(body)
		}
		req := httptest.NewRequest(method, path, rBody)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Valid ModeStaged W1 (epoch=1 and epoch=2) -> admits Gate, Vault relay, and non-defensive Vault routes.
	for _, epoch := range []string{"1", "2"} {
		writeFence(stagedFence(devices.ModeStaged, w1, "0", epoch, "1", "0", "0"))
		if rec := doReq(gHandler, http.MethodGet, "/api/waiting", ""); rec.Code != http.StatusOK {
			t.Fatalf("staged epoch=%s GateHandler expected 200, got %d %s", epoch, rec.Code, rec.Body.String())
		}
		if rec := doReq(vHandler, http.MethodPost, "/v1/relay/signin.begin", `{}`); rec.Code != http.StatusOK {
			t.Fatalf("staged epoch=%s VaultHandler /v1/relay/* expected 200, got %d %s", epoch, rec.Code, rec.Body.String())
		}
		if rec := doReq(vHandler, http.MethodGet, "/v1/credentials", ""); rec.Code != http.StatusOK {
			t.Fatalf("staged epoch=%s VaultHandler non-defensive expected 200, got %d %s", epoch, rec.Code, rec.Body.String())
		}
	}

	// 2. Cold-boot / unbound Gate (omitted fence_witness_hash) -> 503 with ZERO forward on Gate, Vault relay,
	//    and non-defensive Vault routes; defensive Vault routes stay 200 OK!
	writeFence(stagedFence(devices.ModeStaged, w1, "0", "1", "1", "0", "0"))
	gMu.Lock()
	gWitness = ""
	gMu.Unlock()
	prevG := gHits.Load()
	vUp.mu.Lock()
	prevV := vUp.hitCount
	vUp.mu.Unlock()
	if rec := doReq(gHandler, http.MethodGet, "/api/waiting", ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("cold-boot staged GateHandler expected 503, got %d", rec.Code)
	}
	if rec := doReq(vHandler, http.MethodPost, "/v1/relay/signin.begin", `{}`); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("cold-boot staged VaultHandler /v1/relay/* expected 503, got %d", rec.Code)
	}
	if rec := doReq(vHandler, http.MethodGet, "/v1/credentials", ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("cold-boot staged VaultHandler non-defensive expected 503, got %d", rec.Code)
	}
	if gHits.Load() != prevG {
		t.Fatalf("cold-boot staged Gate received unexpected forward")
	}
	vUp.mu.Lock()
	afterV := vUp.hitCount
	vUp.mu.Unlock()
	if afterV != prevV {
		t.Fatalf("cold-boot staged Vault non-defensive received unexpected forward")
	}
	if rec := doReq(vHandler, http.MethodGet, "/v1/status", ""); rec.Code != http.StatusOK {
		t.Fatalf("staged defensive GET /v1/status expected 200, got %d", rec.Code)
	}
	if rec := doReq(vHandler, http.MethodPost, "/v1/actions", `{"action":{"kind":"session.end_all"}}`); rec.Code != http.StatusOK {
		t.Fatalf("staged defensive session.end_all expected 200, got %d", rec.Code)
	}

	// 3. Held-probe post-health cut (staged session.end_all advances W1 -> W2 epoch 1->2 while Gate /api/health is held).
	runStagedCut := func(name string, h http.Handler, method, path string, nextFence devices.FenceRecord, wantCode int) {
		t.Helper()
		writeFence(stagedFence(devices.ModeStaged, w1, "0", "1", "1", "0", "0"))
		vUp.mu.Lock()
		vUp.witness = w1
		prevVH := vUp.hitCount
		vUp.mu.Unlock()
		prevGH := gHits.Load()

		entered := make(chan struct{})
		release := make(chan struct{})
		gMu.Lock()
		gWitness = w1
		holdEntered = entered
		holdRelease = release
		gMu.Unlock()

		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- doReq(h, method, path, "") }()
		<-entered
		writeFence(nextFence)
		close(release)
		rec := <-done

		gMu.Lock()
		holdEntered = nil
		holdRelease = nil
		gMu.Unlock()

		if rec.Code != wantCode {
			t.Fatalf("%s: expected HTTP %d, got %d %s", name, wantCode, rec.Code, rec.Body.String())
		}
		if wantCode == http.StatusServiceUnavailable {
			if gHits.Load() != prevGH {
				t.Fatalf("%s: Gate received forwarded request despite post-health cut", name)
			}
			vUp.mu.Lock()
			afterVH := vUp.hitCount
			vUp.mu.Unlock()
			if afterVH != prevVH {
				t.Fatalf("%s: Vault received forwarded request despite post-health cut", name)
			}
		}
	}
	epochBumpFence := stagedFence(devices.ModeStaged, w2, "0", "2", "1", "0", "0")
	promotedFence := stagedFence(devices.ModeEnforced, w2, "1", "1", "1", "0", "0")
	runStagedCut("GateHandler staged epoch bump cut", gHandler, http.MethodGet, "/api/waiting", epochBumpFence, http.StatusServiceUnavailable)
	runStagedCut("VaultHandler relay staged epoch bump cut", vHandler, http.MethodPost, "/v1/relay/signin.begin", epochBumpFence, http.StatusServiceUnavailable)
	runStagedCut("VaultHandler non-defensive staged promotion cut", vHandler, http.MethodGet, "/v1/credentials", promotedFence, http.StatusServiceUnavailable)
	runStagedCut("VaultHandler defensive route stays open across cut", vHandler, http.MethodGet, "/v1/status", epochBumpFence, http.StatusOK)

	// 4. Individual staged invariant refusals (witness mismatch, NextCommitSeq=2, Epoch=0, GCFloor=1, ContigAcked=1).
	invariants := []struct {
		name string
		rec  devices.FenceRecord
		vWit string
		gWit string
	}{
		{"witness mismatch", stagedFence(devices.ModeStaged, w2, "0", "2", "1", "0", "0"), w2, w1},
		{"NextCommitSeq=2", stagedFence(devices.ModeStaged, w1, "0", "1", "2", "0", "0"), w1, w1},
		{"GlobalSignoutEpoch=0", stagedFence(devices.ModeStaged, w1, "0", "0", "1", "0", "0"), w1, w1},
		{"GCFloor=1", stagedFence(devices.ModeStaged, w1, "0", "1", "1", "1", "0"), w1, w1},
		{"ContigAcked=1", stagedFence(devices.ModeStaged, w1, "0", "1", "1", "0", "1"), w1, w1},
	}
	for _, tc := range invariants {
		writeFence(tc.rec)
		vUp.mu.Lock()
		vUp.witness = tc.vWit
		vUp.mu.Unlock()
		gMu.Lock()
		gWitness = tc.gWit
		gMu.Unlock()
		if rec := doReq(gHandler, http.MethodGet, "/api/waiting", ""); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("staged invariant %s on GateHandler expected 503, got %d", tc.name, rec.Code)
		}
		if rec := doReq(vHandler, http.MethodPost, "/v1/relay/signin.begin", `{}`); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("staged invariant %s on VaultHandler /v1/relay/* expected 503, got %d", tc.name, rec.Code)
		}
		if rec := doReq(vHandler, http.MethodGet, "/v1/credentials", ""); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("staged invariant %s on VaultHandler non-defensive expected 503, got %d", tc.name, rec.Code)
		}
		if rec := doReq(vHandler, http.MethodGet, "/v1/status", ""); rec.Code != http.StatusOK {
			t.Fatalf("staged invariant %s on VaultHandler defensive /v1/status expected 200, got %d", tc.name, rec.Code)
		}
	}

	// 5. Absent Gate peer (GateUpstream == "") and unavailable Gate peer (unreachable):
	//    staged /v1/relay/* and non-defensive Vault routes MUST fail closed 503 with zero forwarding,
	//    while defensive Vault routes (GET /v1/status, POST /v1/actions session.end_all) stay 200 OK.
	writeFence(stagedFence(devices.ModeStaged, w1, "0", "1", "1", "0", "0"))
	vUp.mu.Lock()
	vUp.witness = w1
	vUp.mu.Unlock()

	closedGateSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	closedGateURL := closedGateSrv.URL
	closedGateSrv.Close()

	for _, tc := range []struct {
		name         string
		gateUpstream string
	}{
		{"absent Gate peer", ""},
		{"unavailable Gate peer", closedGateURL},
	} {
		peerFP, err := NewFenceProxy(Config{
			VaultUpstream: vUp.srv.URL,
			GateUpstream:  tc.gateUpstream,
			FencePath:     fencePath,
			AdmissionKey:  admKey,
		})
		if err != nil {
			t.Fatalf("%s: NewFenceProxy: %v", tc.name, err)
		}
		peerVH := peerFP.VaultHandler()
		vUp.mu.Lock()
		prevVH := vUp.hitCount
		vUp.mu.Unlock()
		if rec := doReq(peerVH, http.MethodPost, "/v1/relay/signin.begin", `{}`); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "fence_admission_blocked") {
			t.Fatalf("%s: staged /v1/relay/* expected 503 fence_admission_blocked, got %d %s", tc.name, rec.Code, rec.Body.String())
		}
		if rec := doReq(peerVH, http.MethodGet, "/v1/credentials", ""); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "fence_admission_blocked") {
			t.Fatalf("%s: staged non-defensive /v1/credentials expected 503 fence_admission_blocked, got %d %s", tc.name, rec.Code, rec.Body.String())
		}
		vUp.mu.Lock()
		afterBlockedVH := vUp.hitCount
		vUp.mu.Unlock()
		if afterBlockedVH != prevVH {
			t.Fatalf("%s: Vault received unexpected forwarded request (hits %d -> %d)", tc.name, prevVH, afterBlockedVH)
		}
		if rec := doReq(peerVH, http.MethodGet, "/v1/status", ""); rec.Code != http.StatusOK {
			t.Fatalf("%s: staged defensive GET /v1/status expected 200, got %d %s", tc.name, rec.Code, rec.Body.String())
		}
		if rec := doReq(peerVH, http.MethodPost, "/v1/actions", `{"action":{"kind":"session.end_all"}}`); rec.Code != http.StatusOK {
			t.Fatalf("%s: staged defensive session.end_all expected 200, got %d %s", tc.name, rec.Code, rec.Body.String())
		}
	}
}

func TestVerifyGateGenesisPostHealthLag1PrevAcceptance(t *testing.T) {
	dir := t.TempDir()
	fencePath := filepath.Join(dir, "fence.json")
	fp := &FenceProxy{cfg: Config{FencePath: fencePath}}

	vaultID := devices.SHA256Hex([]byte("v-lag1"))
	w0 := devices.SHA256Hex([]byte("w0"))
	w1 := devices.SHA256Hex([]byte("w1"))
	w2 := devices.SHA256Hex([]byte("w2"))

	base := func() devices.FenceRecord {
		return devices.FenceRecord{
			V:                     1,
			VaultID:               devices.StrPtr(vaultID),
			EnforcementMode:       devices.ModeEnforced,
			EnforcementGeneration: "1",
			GlobalSignoutEpoch:    "1",
			FenceSeq:              "3",
			JournalEpoch:          "1",
			WitnessHash:           w2,
			PrevWitnessHash:       w1,
			CommitLedgerHead: devices.CommitLedgerHead{
				NextCommitSeq:            "1",
				GCFloorCommitSeq:         "0",
				ContiguousAckedCommitSeq: "0",
			},
		}
	}
	write := func(rec devices.FenceRecord) {
		t.Helper()
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fencePath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	health := func(witness string) *healthResponse {
		return &healthResponse{
			OK:                    true,
			VaultID:               devices.StrPtr(vaultID),
			Mode:                  devices.ModeEnforced,
			EnforcementGeneration: "1",
			FenceWitnessHash:      devices.StrPtr(witness),
		}
	}

	cases := []struct {
		name      string
		mutate    func(*devices.FenceRecord)
		vhWitness string
		gate      string
		want      bool
	}{
		{"current witness admits", func(r *devices.FenceRecord) {}, w2, w2, true},
		{"lag-1 prev witness admits", func(r *devices.FenceRecord) {}, w2, w1, true},
		{"lag-2 witness rejects", func(r *devices.FenceRecord) {}, w2, w0, false},
		{"vh must equal current even at lag-1", func(r *devices.FenceRecord) {}, w1, w1, false},
		{"ledger advance rejects lag-1", func(r *devices.FenceRecord) { r.CommitLedgerHead.NextCommitSeq = "2" }, w2, w1, false},
		{"generation break rejects lag-1", func(r *devices.FenceRecord) { r.EnforcementGeneration = "2" }, w2, w1, false},
		{"zero prev never widens", func(r *devices.FenceRecord) { r.PrevWitnessHash = devices.ZeroWitnessHash }, w2, devices.ZeroWitnessHash, false},
		{"empty prev never widens", func(r *devices.FenceRecord) { r.PrevWitnessHash = "" }, w2, w1, false},
		{"non-hex prev rejects", func(r *devices.FenceRecord) { r.PrevWitnessHash = "zz" }, w2, w1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := base()
			tc.mutate(&rec)
			write(rec)
			if got := fp.verifyGateGenesisPostHealth(health(tc.vhWitness), health(tc.gate)); got != tc.want {
				t.Fatalf("verifyGateGenesisPostHealth = %v, want %v", got, tc.want)
			}
		})
	}

	// Vault-ID break: gate pinned on a different vault never matches.
	rec := base()
	write(rec)
	other := health(w1)
	other.VaultID = devices.StrPtr(devices.SHA256Hex([]byte("v-other")))
	if fp.verifyGateGenesisPostHealth(health(w2), other) {
		t.Fatal("foreign-vault gate witness must reject")
	}
}

func TestWriteBlockedNavigationGetsReloadingPage(t *testing.T) {
	fp, err := NewFenceProxy(Config{
		VaultUpstream: "http://127.0.0.1:1",
		FencePath:     filepath.Join(t.TempDir(), "fence.json"),
		AdmissionKey:  make([]byte, 32),
		Logger:        slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	nav := httptest.NewRequest(http.MethodGet, "/login", nil)
	nav.Header.Set("Accept", "text/html,application/xhtml+xml")
	nav.Header.Set("Sec-Fetch-Mode", "navigate")
	rec := httptest.NewRecorder()
	fp.writeBlocked(rec, nav, "fence_admission_blocked", "gate failed enforced external fence check")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("navigation: expected 503, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("navigation: expected HTML content type, got %q", ct)
	}
	if refresh := rec.Header().Get("Refresh"); refresh != "5" {
		t.Fatalf("navigation: expected Refresh 5 header, got %q", refresh)
	}
	if !strings.Contains(rec.Body.String(), "scro is restarting. This page reloads itself.") {
		t.Fatalf("navigation: expected reloading page body, got %s", rec.Body.String())
	}

	api := httptest.NewRequest(http.MethodGet, "/v1/credentials", nil)
	api.Header.Set("Accept", "application/json")
	rec = httptest.NewRecorder()
	fp.writeBlocked(rec, api, "fence_admission_blocked", "gate failed enforced external fence check")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("api: expected 503, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("api: expected JSON content type, got %q", ct)
	}
	if !strings.Contains(rec.Body.String(), `"error":"fence_admission_blocked"`) {
		t.Fatalf("api: expected JSON fence_admission_blocked, got %s", rec.Body.String())
	}

	fetch := httptest.NewRequest(http.MethodGet, "/login", nil)
	fetch.Header.Set("Sec-Fetch-Mode", "navigate")
	rec = httptest.NewRecorder()
	fp.writeBlocked(rec, fetch, "fence_admission_blocked", "gate failed enforced external fence check")
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("fetch-mode navigate: expected HTML content type, got %q", ct)
	}
}

// TestHostCaddyfilePreservesCaddyXFFAndDisablesEarlyData prevents regressing
// HTTP/3 0-RTT handling on host-owned Caddy: overriding X-Forwarded-For with
// {http.request.remote.host} runs after Caddy's addForwardedHeaders and emits
// "" while !HandshakeComplete, causing 400 from scro-ingress-fence.
func TestHostCaddyfilePreservesCaddyXFFAndDisablesEarlyData(t *testing.T) {
	caddyPath := filepath.Join("..", "..", "..", "gate", "deploy", "admission-fence", "Caddyfile.host")
	raw, err := os.ReadFile(caddyPath)
	if err != nil {
		t.Fatalf("read Caddyfile.host: %v", err)
	}
	var activeLines []string
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		activeLines = append(activeLines, trimmed)
	}
	active := strings.Join(activeLines, "\n")
	lower := strings.ToLower(active)
	if strings.Contains(lower, "header_up x-forwarded-for") {
		t.Fatalf("Caddyfile.host must not override X-Forwarded-For via header_up:\n%s", active)
	}
	if strings.Contains(lower, "trusted_proxies") {
		t.Fatalf("Caddyfile.host must leave trusted_proxies unset so Caddy replaces client X-Forwarded-For:\n%s", active)
	}
	for _, want := range []string{
		"(no_early_data) {",
		"@early tls early_data",
		"handle @early {",
		`respond "Too Early" 425`,
	} {
		if !strings.Contains(active, want) {
			t.Fatalf("Caddyfile.host missing %q:\n%s", want, active)
		}
	}
	for _, site := range []string{"{$SCRO_GATE_HOST} {", "{$SCRO_VAULT_HOST} {"} {
		_, after, ok := strings.Cut(active, site)
		if !ok {
			t.Fatalf("Caddyfile.host missing site block %q", site)
		}
		earlyIdx := strings.Index(after, "import no_early_data")
		proxyIdx := strings.Index(after, "reverse_proxy unix//run/scro-ingress-fence/")
		handleIdx := strings.Index(after, "handle {")
		if earlyIdx < 0 || proxyIdx < 0 || earlyIdx >= proxyIdx {
			t.Fatalf("site %q must import no_early_data before reverse_proxy", site)
		}
		if handleIdx < 0 || handleIdx >= proxyIdx {
			t.Fatalf("site %q must wrap reverse_proxy inside handle { ... } so handle @early takes precedence", site)
		}
	}

	kitPath := filepath.Join("..", "..", "..", "gate", "deploy", "host", "scro-host")
	kitRaw, err := os.ReadFile(kitPath)
	if err != nil {
		t.Fatalf("read scro-host: %v", err)
	}
	_, fnBody, ok := strings.Cut(string(kitRaw), "r21_caddy_config() {")
	if !ok {
		t.Fatalf("scro-host missing r21_caddy_config()")
	}
	fnBody, _, ok = strings.Cut(fnBody, "\n  cat \"$DEPLOY/admission-fence/Caddyfile.host\"\n}")
	if !ok {
		t.Fatalf("scro-host r21_caddy_config() must append Caddyfile.host")
	}
	if got := strings.Count(fnBody, "0rtt off"); got != 2 {
		t.Fatalf("r21_caddy_config() must emit '0rtt off' in both tailnet and non-tailnet blocks, got %d:\n%s", got, fnBody)
	}
}

// admissionFixture is a staged Vault and Gate whose witness answers a test scripts per probe.
type admissionFixture struct {
	fp         *FenceProxy
	fencePath  string
	vaultID    string
	logs       *bytes.Buffer
	vaultProbe func(n int) string
	gateProbe  func(n int) string
	serve      http.HandlerFunc
	vaultHits  atomic.Int32
	gateProbes atomic.Int32
}

func (f *admissionFixture) writeFence(t *testing.T, witness string) {
	t.Helper()
	raw, err := json.Marshal(devices.FenceRecord{
		V: 1, VaultID: devices.StrPtr(f.vaultID), EnforcementMode: devices.ModeStaged,
		EnforcementGeneration: "0", GlobalSignoutEpoch: "1", FenceSeq: "1", JournalEpoch: "1", WitnessHash: witness,
		CommitLedgerHead: devices.CommitLedgerHead{NextCommitSeq: "1", GCFloorCommitSeq: "0", ContiguousAckedCommitSeq: "0"},
	})
	if err != nil {
		t.Error(err)
		return
	}
	if err := devices.WriteFileAtomic(f.fencePath, raw, 0o600); err != nil {
		t.Error(err)
	}
}

func newAdmissionFixture(t *testing.T, witness string) *admissionFixture {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	f := &admissionFixture{
		fencePath: filepath.Join(t.TempDir(), "fence.json"),
		vaultID:   devices.SHA256Hex([]byte("vault-admission-fixture")),
		logs:      &bytes.Buffer{},
		serve:     func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) },
	}
	f.vaultProbe = func(int) string { return witness }
	f.gateProbe = f.vaultProbe
	f.writeFence(t, witness)
	upstream := func(role, healthPath string, probe func() string) *httptest.Server {
		boot := devices.RandomB16()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != healthPath {
				f.vaultHits.Add(1)
				f.serve(w, r)
				return
			}
			got := probe()
			w.Header().Set("X-Scro-Admission-Ack", devices.ComputeAdmissionAck(key, role, boot, r.Header.Get("X-Scro-Admission-Nonce"), "0", devices.ModeStaged, got))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "r21_device_auth_v1": true, "boot_id": boot, "vault_id": f.vaultID,
				"mode": devices.ModeStaged, "enforcement_generation": "0", "fence_witness_hash": got,
			})
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	var vaultProbes atomic.Int32
	vault := upstream("proxy", "/v1/health", func() string { return f.vaultProbe(int(vaultProbes.Add(1))) })
	gate := upstream("gate", "/api/health", func() string { return f.gateProbe(int(f.gateProbes.Add(1))) })
	fp, err := NewFenceProxy(Config{
		VaultUpstream: vault.URL, GateUpstream: gate.URL, FencePath: f.fencePath, AdmissionKey: key,
		Logger: slog.New(slog.NewJSONHandler(f.logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.fp = fp
	return f
}

func (f *admissionFixture) do(method, target, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	f.fp.VaultHandler().ServeHTTP(rec, httptest.NewRequest(method, target, strings.NewReader(body)))
	return rec
}

func TestVaultReadSurvivesAWitnessChange(t *testing.T) {
	w1 := devices.SHA256Hex([]byte("w1"))
	w2 := devices.SHA256Hex([]byte("w2"))

	t.Run("a mutation between the fence read and the probe", func(t *testing.T) {
		f := newAdmissionFixture(t, w1)
		f.vaultProbe = func(int) string { f.writeFence(t, w2); return w2 }
		f.gateProbe = func(int) string { return w2 }
		if rec := f.do(http.MethodGet, "/v1/credentials", ""); rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d %s", rec.Code, rec.Body)
		}
	})
	t.Run("a witness the fence never names", func(t *testing.T) {
		f := newAdmissionFixture(t, w1)
		f.vaultProbe = func(int) string { return w2 }
		if rec := f.do(http.MethodGet, "/v1/credentials", ""); rec.Code != http.StatusServiceUnavailable || f.vaultHits.Load() != 0 {
			t.Fatalf("expected 503 and no forward, got %d hits=%d", rec.Code, f.vaultHits.Load())
		}
	})
	t.Run("a fence that moves past every probe", func(t *testing.T) {
		f := newAdmissionFixture(t, w1)
		f.vaultProbe = func(n int) string {
			f.writeFence(t, devices.SHA256Hex([]byte("fence-"+strconv.Itoa(n))))
			return devices.SHA256Hex([]byte("vault-" + strconv.Itoa(n)))
		}
		if rec := f.do(http.MethodGet, "/v1/credentials", ""); rec.Code != http.StatusServiceUnavailable || f.vaultHits.Load() != 0 {
			t.Fatalf("expected 503 and no forward, got %d hits=%d", rec.Code, f.vaultHits.Load())
		}
	})
	t.Run("a read waits until Gate names the witness", func(t *testing.T) {
		f := newAdmissionFixture(t, w2)
		f.gateProbe = func(n int) string {
			if f.vaultHits.Load() != 0 {
				t.Error("forwarded before Gate named the witness")
			}
			if n < 3 {
				return w1
			}
			return w2
		}
		if rec := f.do(http.MethodGet, "/v1/credentials", ""); rec.Code != http.StatusOK || f.gateProbes.Load() != 3 {
			t.Fatalf("expected 200 after 3 Gate probes, got %d after %d", rec.Code, f.gateProbes.Load())
		}
	})
	t.Run("Gate learns the witness before the fence reads it", func(t *testing.T) {
		f := newAdmissionFixture(t, w1)
		f.vaultProbe = func(n int) string {
			if n == 1 {
				return w1
			}
			return w2
		}
		f.gateProbe = func(int) string { f.writeFence(t, w2); return w2 }
		if rec := f.do(http.MethodGet, "/v1/credentials", ""); rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d %s", rec.Code, rec.Body)
		}
	})
	t.Run("a Gate that never catches up", func(t *testing.T) {
		f := newAdmissionFixture(t, w2)
		f.fp.gateCatchUp = 600 * time.Millisecond
		f.gateProbe = func(int) string { return w1 }
		if rec := f.do(http.MethodGet, "/v1/credentials", ""); rec.Code != http.StatusServiceUnavailable || f.vaultHits.Load() != 0 {
			t.Fatalf("expected 503 and no forward, got %d hits=%d", rec.Code, f.vaultHits.Load())
		}
	})
	t.Run("a write and a read past the limit do not wait", func(t *testing.T) {
		f := newAdmissionFixture(t, w2)
		f.gateProbe = func(int) string { return w1 }
		if rec := f.do(http.MethodPost, "/v1/blocks", "{}"); rec.Code != http.StatusServiceUnavailable || f.gateProbes.Load() != 1 {
			t.Fatalf("write: expected 503 after 1 Gate probe, got %d after %d", rec.Code, f.gateProbes.Load())
		}
		f.fp.gateCatchUpSlots = make(chan struct{})
		if rec := f.do(http.MethodGet, "/v1/credentials", ""); rec.Code != http.StatusServiceUnavailable || f.gateProbes.Load() != 2 {
			t.Fatalf("read past the limit: expected 503 after 1 more Gate probe, got %d after %d", rec.Code, f.gateProbes.Load())
		}
	})
}

func TestUpstreamDropAfterForwardIsUncertain(t *testing.T) {
	f := newAdmissionFixture(t, devices.SHA256Hex([]byte("w1")))
	f.serve = func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		panic(http.ErrAbortHandler)
	}
	rec := f.do(http.MethodPost, "/v1/actions", `{"action":{"kind":"credential.add"}}`)
	if f.vaultHits.Load() != 1 || rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"error":"fence_upstream_closed"`) {
		t.Fatalf("action the upstream received: got %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(http.MethodGet, "/v1/credentials", ""); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"error":"fence_admission_blocked"`) {
		t.Fatalf("read the upstream dropped: got %d %s", rec.Code, rec.Body)
	}
	for _, path := range []string{"/v1/challenges", "/v1/relay/approval.begin"} {
		if rec := f.do(http.MethodPost, path, "{}"); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s stores no change: got %d %s", path, rec.Code, rec.Body)
		}
	}

	// The upstream closes the attested connection before the action is written.
	session, err := f.fp.vaultTarget.openSession(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.probe(t.Context(), "/v1/health", "proxy", f.fp.cfg.AdmissionKey); err != nil {
		t.Fatal(err)
	}
	session.tr.CloseIdleConnections()
	hits := f.vaultHits.Load()
	rec = httptest.NewRecorder()
	f.fp.forward(session, rec, httptest.NewRequest(http.MethodPost, "/v1/actions", strings.NewReader("{}")))
	if f.vaultHits.Load() != hits || rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"error":"fence_admission_blocked"`) {
		t.Fatalf("action never sent: got %d %s", rec.Code, rec.Body)
	}
}

func TestRefusalLogNamesOnlyReasonAndRoute(t *testing.T) {
	f := newAdmissionFixture(t, devices.SHA256Hex([]byte("w1")))
	f.fp.SetClosed(true)
	for range refusalLogBurst + 3 {
		f.do(http.MethodPost, "/v1/devices/attempts/Qm9vdFNlY3JldElk/review?token=query-secret", "body-secret")
	}
	lines := strings.Split(strings.TrimSpace(f.logs.String()), "\n")
	if len(lines) != refusalLogBurst {
		t.Fatalf("expected %d lines, got %d: %s", refusalLogBurst, len(lines), f.logs)
	}
	var line map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &line); err != nil {
		t.Fatal(err)
	}
	if line["time"] == nil || line["reason"] != "admission fence is closed for transition" || line["route"] != "/v1/devices/attempts/:id/review" || len(line) != 6 {
		t.Fatalf("unexpected log line %v", line)
	}

	f.logs.Reset()
	gone, leave := context.WithCancel(t.Context())
	leave()
	f.fp.logRefusal(httptest.NewRequestWithContext(gone, http.MethodGet, "/v1/status", nil), "another reason")
	if f.logs.Len() != 0 {
		t.Fatalf("logged a client that left: %s", f.logs)
	}
	f.fp.refusals["admission fence is closed for transition"].start = time.Now().Add(-refusalLogEvery)
	f.do(http.MethodGet, "/v1/credentials", "")
	if !strings.Contains(f.logs.String(), `"suppressed":3`) {
		t.Fatalf("the next window does not say what it left out: %s", f.logs)
	}
}
