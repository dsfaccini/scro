package admin_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

func (e *r21Env) nativeOfferEnv() *env {
	return &env{t: e.t, clock: e.clock, store: e.st, vault: e.v, h: e.h, auth: e.auth}
}

func stagedNativeOfferEnv(t *testing.T) (*r21Env, passkey, []byte) {
	t.Helper()
	legacy := newEnv(t)
	owner, key := legacy.setUp()
	e := newR21Env(t, nil)
	e.dataDir, e.clock, e.auth = legacy.dir, legacy.clock, legacy.auth
	e.open(nil)
	t.Cleanup(func() { _ = e.auditLog.Close() })
	return e, owner, key
}

func offerFence(t *testing.T, e *r21Env) devices.FenceRecord {
	t.Helper()
	rec, err := e.fence.Read()
	if err != nil {
		t.Fatal(err)
	}
	return *rec
}

func requireOfferAdvance(t *testing.T, before, after devices.FenceRecord) {
	t.Helper()
	seq, err := devices.ValidateD0(before.FenceSeq)
	if err != nil || after.FenceSeq != strconv.FormatUint(seq+1, 10) ||
		after.PrevWitnessHash != before.WitnessHash || after.WitnessHash == before.WitnessHash {
		t.Fatalf("possession did not advance Fence once: %s -> %s", before.FenceSeq, after.FenceSeq)
	}
}

func TestNativeOfferPossessionAdvancesActiveFence(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{devices.ModeStaged, devices.ModeEnforced} {
		t.Run(mode, func(t *testing.T) {
			var e *r21Env
			var key []byte
			var act func(map[string]any)
			if mode == devices.ModeStaged {
				var owner passkey
				e, owner, key = stagedNativeOfferEnv(t)
				front := e.nativeOfferEnv()
				front.unlock(owner, 3600)
				act = func(action map[string]any) { front.mustAct(action, owner.cred, nil, nil) }
			} else {
				e = newR21Env(t, nil)
				t.Cleanup(func() { _ = e.auditLog.Close() })
				setup := e.doAtomicR21Setup()
				e.unlockVault(setup)
				key = setup.vaultKey
				act = func(action map[string]any) {
					canon, nonce, challenge := e.issueChallenge(action)
					response := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
						"action":       json.RawMessage(canon),
						"nonce":        webauthn.Base64URL(nonce),
						"assertion":    e.mustAssert(setup.passkey, challenge),
						"device_proof": setup.deviceKey.signActionProof(t, e, action["kind"].(string), setup.vaultID, canon, nonce, e.clock.Now()),
					}, nil)
					if response.Code != http.StatusOK {
						t.Fatalf("signed action: %d %s", response.Code, response.Body.String())
					}
				}
			}
			front := e.nativeOfferEnv()
			statusKey := bytes.Repeat([]byte{0x61}, sha256.Size)
			offer, add := front.nativeOffer(statusKey, key)
			front.nativeOfferStatus(offer, statusKey, nil)
			before := offerFence(t, e)
			if before.EnforcementMode != mode {
				t.Fatalf("fixture mode: got %s, want %s", before.EnforcementMode, mode)
			}
			beforeState := e.st.Snapshot()
			code, reply := front.possess(bytes.Repeat([]byte{0x64}, webauthn.OfferIDSize), offer.p.cred, offer.challenge)
			wantError(t, "wrong offer", code, reply, http.StatusNotFound, "no_offer")
			if e.st.StateSeq() != beforeState.StateSeq || offerFence(t, e).FenceSeq != before.FenceSeq {
				t.Fatal("wrong offer changed the Vault or Fence")
			}
			front.mustPossess(offer)
			after := offerFence(t, e)
			requireOfferAdvance(t, before, after)
			afterState := e.st.Snapshot()
			if afterState.StateSeq != beforeState.StateSeq+1 || len(afterState.PasskeyOfferStatuses) != 1 ||
				len(afterState.Passkeys) != len(beforeState.Passkeys) {
				t.Fatal("possession must seal one binding without admitting the offered passkey")
			}
			code, reply = front.possess(offer.id, offer.p.cred, offer.challenge)
			wantError(t, "duplicate possession", code, reply, http.StatusConflict, "offer_not_pending")
			if e.st.StateSeq() != afterState.StateSeq || offerFence(t, e).FenceSeq != after.FenceSeq {
				t.Fatal("duplicate possession advanced state or Fence")
			}

			offered := map[string]any{"state": "offered", "expires_at": e.clock.Now().Add(admin.OfferTTL).UTC().Format(time.RFC3339)}
			front.nativeOfferStatus(offer, statusKey, offered)
			fenceBytes := readFile(t, e.fencePath)
			for _, corrupt := range [][]byte{nil, []byte("{"), bytes.Replace(fenceBytes, []byte(after.WitnessHash), bytes.Repeat([]byte("0"), 64), 1)} {
				if corrupt == nil {
					if err := os.Remove(e.fencePath); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(e.fencePath, corrupt, 0o600); err != nil {
					t.Fatal(err)
				}
				front.nativeOfferStatus(offer, statusKey, nil)
				if e.v.State() != vault.Unlocked {
					t.Fatal("a status read locked the Vault")
				}
				if err := os.WriteFile(e.fencePath, fenceBytes, 0o600); err != nil {
					t.Fatal(err)
				}
				front.nativeOfferStatus(offer, statusKey, offered)
			}

			act(add)
			front.nativeOfferStatus(offer, statusKey, map[string]any{"state": "admitted"})
			act(map[string]any{"kind": admin.KindVaultLock})
			if e.v.State() != vault.Locked {
				t.Fatal("fixture did not lock")
			}
			front.nativeOfferStatus(offer, statusKey, map[string]any{"state": "admitted"})
		})
	}
}

func TestNativeOfferStatusWaitsForFenceRecovery(t *testing.T) {
	t.Parallel()
	for _, committed := range []bool{false, true} {
		t.Run("cas-committed-"+strconv.FormatBool(committed), func(t *testing.T) {
			e, owner, key := stagedNativeOfferEnv(t)
			front := e.nativeOfferEnv()
			front.unlock(owner, 3600)
			statusKey := bytes.Repeat([]byte{0x62}, sha256.Size)
			offer, _ := front.nativeOffer(statusKey, key)
			before, stateSeq := offerFence(t, e), e.st.StateSeq()
			e.h.SetR21TestHooks(&admin.R21TestHooks{OnAmbiguousCAS: func() error {
				if committed {
					intent, err := devices.ReadIntentFile(e.dataDir, devices.MutationIntent)
					if err != nil {
						t.Fatal(err)
					}
					next := before
					next.FenceSeq, next.PrevWitnessHash, next.WitnessHash = intent.TargetFenceSeq, intent.PrevWitnessHash, intent.TargetWitnessHash
					next.VaultStateSHA256 = intent.ExpectedVaultStateSHA256
					next.LockedDefensesSHA256 = intent.ExpectedLockedDefensesSHA256
					next.DevicesStoreSHA256 = intent.ExpectedDevicesStoreSHA256
					if err := e.fence.CompareAndSwap(before.FenceSeq, before.WitnessHash, next); err != nil {
						t.Fatal(err)
					}
				}
				return errors.New("uncertain result of possession Fence CAS")
			}})
			code, reply := front.possess(offer.id, offer.p.cred, offer.challenge)
			wantError(t, "ambiguous possession", code, reply, http.StatusServiceUnavailable, "fence_uncertain")
			if len(front.offerList()) != 0 || e.st.StateSeq() != stateSeq+1 || len(e.st.Snapshot().PasskeyOfferStatuses) != 1 {
				t.Fatal("the cut must leave one sealed row and no admitted in-memory offer")
			}
			front.nativeOfferStatus(offer, statusKey, nil)
			if e.v.State() != vault.Unlocked {
				t.Fatal("an uncertain status read locked the Vault")
			}
			e.open(nil)
			requireOfferAdvance(t, before, offerFence(t, e))
			if e.st.StateSeq() != stateSeq+1 {
				t.Fatal("recovery repeated the sealed write")
			}
			front = e.nativeOfferEnv()
			front.unlock(owner, 3600)
			// The restart ended the old window. Unlock verifies the recovered
			// binding and seals the end of the offer under the existing rules.
			front.nativeOfferStatus(offer, statusKey, map[string]any{"state": "ended"})
			recovered := e.st.Snapshot()
			fence := offerFence(t, e)
			code, reply = front.possess(offer.id, offer.p.cred, offer.challenge)
			wantError(t, "possession replay after recovery", code, reply, http.StatusNotFound, "no_offer")
			if e.st.StateSeq() != recovered.StateSeq || len(recovered.PasskeyOfferStatuses) != 1 ||
				len(recovered.Passkeys) != 1 || offerFence(t, e).FenceSeq != fence.FenceSeq {
				t.Fatal("replay changed the recovered status, passkeys or Fence")
			}
		})
	}
}

func TestNativeOfferPossessionRefusesBeforePersistence(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"proof", "expired", "locked", "stale Fence", "missing Fence", "reset pending", "missing hook", "intent write"} {
		t.Run(fault, func(t *testing.T) {
			e, owner, key := stagedNativeOfferEnv(t)
			front := e.nativeOfferEnv()
			front.unlock(owner, 3600)
			if fault == "missing hook" {
				caObj, err := loadAdminTestCA(t, e.dataDir, e.clock.Now)
				if err != nil {
					t.Fatal(err)
				}
				// Embedding only the interface deliberately hides SetBeforePersist.
				front.h, err = admin.New(admin.Options{
					Store: struct{ admin.Store }{e.st}, Vault: e.v, Audit: e.auditLog, CA: caObj,
					RelyingParty: webauthn.RelyingParty{ID: e.rpID, Origin: e.vaultOrigin},
					Now:          e.clock.Now, ReadCookieKey: e.readCookieK, DataDir: e.dataDir,
					Fence: e.fence, DeviceMetaKey: e.metaKey, SeamSecret: e.seamSecret,
					AdmissionKey: e.admissionKey, VaultOrigin: e.vaultOrigin, VaultRPID: e.rpID, UIOrigin: e.uiOrigin,
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			statusKey := bytes.Repeat([]byte{0x63}, sha256.Size)
			offer, _ := front.nativeOffer(statusKey, key)
			fence := offerFence(t, e)
			fencePath, intentPath := e.fencePath, filepath.Join(e.dataDir, devices.MutationIntent)
			fenceBytes := readFile(t, fencePath)
			var status int
			var errorCode string
			switch fault {
			case "proof":
				offer.challenge = make([]byte, sha256.Size)
				status, errorCode = http.StatusUnauthorized, "possession_failed"
			case "expired":
				e.clock.Advance(admin.OfferTTL)
				status, errorCode = http.StatusNotFound, "no_offer"
			case "locked":
				if err := e.v.Lock(vault.EventLocalLock); err != nil {
					t.Fatal(err)
				}
				status, errorCode = http.StatusNotFound, "no_offer"
			case "stale Fence", "reset pending":
				from, to := fence.WitnessHash, string(bytes.Repeat([]byte("0"), 64))
				if fault == "reset pending" {
					from, to = devices.ModeStaged, devices.ModeResetPending
				}
				fenceBytes = bytes.Replace(fenceBytes, []byte(from), []byte(to), 1)
				if err := os.WriteFile(fencePath, fenceBytes, 0o600); err != nil {
					t.Fatal(err)
				}
				status, errorCode = http.StatusConflict, "fence_mismatch"
			case "missing Fence":
				if err := os.Remove(fencePath); err != nil {
					t.Fatal(err)
				}
				fenceBytes = nil
				status, errorCode = http.StatusServiceUnavailable, "fence_unavailable"
			case "missing hook":
				status, errorCode = http.StatusServiceUnavailable, "fence_unavailable"
			case "intent write":
				if err := os.Mkdir(intentPath, 0o700); err != nil {
					t.Fatal(err)
				}
				status = http.StatusInternalServerError
			}

			stateBytes := readFile(t, filepath.Join(e.dataDir, "state.json"))
			code, reply := front.possess(offer.id, offer.p.cred, offer.challenge)
			if errorCode == "" {
				if code != status {
					t.Fatalf("before-persist refusal: %d %v", code, reply)
				}
			} else {
				wantError(t, fault, code, reply, status, errorCode)
			}
			if fault == "intent write" {
				if err := os.Remove(intentPath); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := os.Stat(intentPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("refused possession published a mutation intent: %v", err)
			}
			gotFence, err := os.ReadFile(fencePath)
			_, _, _, shown := front.h.ShownPasskeyOffer()
			if (err != nil && !(fenceBytes == nil && errors.Is(err, os.ErrNotExist))) ||
				!bytes.Equal(gotFence, fenceBytes) ||
				!bytes.Equal(readFile(t, filepath.Join(e.dataDir, "state.json")), stateBytes) ||
				len(e.st.Snapshot().PasskeyOfferStatuses) != 0 || shown {
				t.Fatal("refused possession changed the sealed state, Fence or in-memory admission")
			}
		})
	}
}

func (e *env) nativeOffer(key, vaultKey []byte) (offered, map[string]any) {
	e.t.Helper()
	p := e.newApprovesOnly()
	unwrap, err := hpke.DHKEM(ecdh.P256()).GenerateKey()
	if err != nil {
		e.t.Fatal(err)
	}
	point := unwrap.PublicKey().Bytes()
	digest := sha256.Sum256(key)
	code, opened := e.do("POST", "/v1/passkey-offers", map[string]any{
		"name": "Fixture phone", "registration": p.reg, "unwrap_key": webauthn.Base64URL(point),
		"status_key_sha256": webauthn.Base64URL(digest[:]),
	})
	if code != http.StatusOK || len(opened) != 4 || opened["expires_at"] != e.clock.Now().Add(admin.OfferTTL).UTC().Format(time.RFC3339) {
		e.t.Fatalf("open native offer: %d %v", code, opened)
	}
	id := fromB64(e.t, opened["offer_id"])
	base := fromB64(e.t, opened["challenge"])
	if !bytes.Equal(base, webauthn.OfferChallenge(id, p.reg.PublicKey, point)) || opened["code"] != webauthn.OfferCode(base) {
		e.t.Fatal("native offer changed the comparison challenge")
	}
	o := offered{p: p, id: id, challenge: webauthn.OfferStatusChallenge(base, digest[:])}
	enc, ct, err := vault.SealToKey(point, vault.AppVaultKeyInfo(p.cred.ID), vaultKey)
	if err != nil {
		e.t.Fatal(err)
	}
	a := offerAddAction(o, "Fixture phone")
	a["unwrap_key"] = webauthn.Base64URL(point)
	a["wrapped_vault_key"] = webauthn.Base64URL(append(enc, ct...))
	return o, a
}

func (e *env) nativeOfferStatus(o offered, key []byte, want map[string]any) {
	e.t.Helper()
	data, err := json.Marshal(map[string]any{"offer_id": o.id, "status_key": webauthn.Base64URL(key)})
	if err != nil {
		e.t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/v1/passkey-offers/status", bytes.NewReader(data))
	if e.readCookie != "" {
		req.AddCookie(&http.Cookie{Name: admin.ReadCookieName, Value: e.readCookie})
	}
	response := httptest.NewRecorder()
	sequence := e.store.StateSeq()
	e.h.ServeHTTP(response, req)
	if response.Header().Get("Cache-Control") != "no-store" || e.store.StateSeq() != sequence {
		e.t.Fatal("offer status was cacheable or changed the vault")
	}
	var got map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		e.t.Fatal(err)
	}
	if want == nil {
		wantError(e.t, "offer status", response.Code, got, http.StatusNotFound, "offer_status_unavailable")
		return
	}
	if response.Code != http.StatusOK || !reflect.DeepEqual(got, want) {
		e.t.Fatalf("offer status = %d %v, want %v", response.Code, got, want)
	}
}

func TestNativeOfferImmediateAndExpiry(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	key := bytes.Repeat([]byte{0x3c}, sha256.Size)
	o, action := e.nativeOffer(key, vaultKey)
	e.nativeOfferStatus(o, key, nil)
	e.mustPossess(o)
	sealed := e.store.Snapshot()
	code, reply := e.possess(o.id, o.p.cred, o.challenge)
	wantError(t, "possession retry", code, reply, http.StatusConflict, "offer_not_pending")
	if e.store.StateSeq() != sealed.StateSeq || sealed.PasskeyOfferStatuses[0].SignCount != 1 {
		t.Fatal("possession was not committed exactly once")
	}
	e.nativeOfferStatus(o, bytes.Repeat([]byte{0x22}, 32), nil)
	e.readCookie = ""
	e.nativeOfferStatus(o, key, map[string]any{"state": "offered", "expires_at": e.clock.Now().Add(admin.OfferTTL).UTC().Format(time.RFC3339)})
	e.mustAct(action, first.cred, nil, nil)
	e.nativeOfferStatus(o, key, map[string]any{"state": "admitted"})
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	e.open()
	e.nativeOfferStatus(o, key, nil)
	e.unlock(first, 3600)
	e.nativeOfferStatus(o, key, map[string]any{"state": "admitted"})
	e.clock.Advance(store.OfferReceiptLifetime)
	e.nativeOfferStatus(o, key, nil)
}

func TestNativeOfferDelayedOutcomes(t *testing.T) {
	t.Parallel()
	for _, outcome := range []string{"admitted", "cancelled", "cancelled while locked", "lapsed"} {
		t.Run(outcome, func(t *testing.T) {
			e := newEnv(t)
			first, vaultKey := e.setUp()
			e.unlock(first, 3600)
			second := e.newPasskey(vaultKey)
			e.mustAct(second.fields(admin.KindPasskeyAdd, "Second"), first.cred, second.cred, map[string]any{"registration": second.reg})
			key := bytes.Repeat([]byte{0x41}, sha256.Size)
			o, action := e.nativeOffer(key, vaultKey)
			e.mustPossess(o)
			change := e.pendingID(action, first.cred, nil, nil)
			retryCode, retry := e.possess(o.id, o.p.cred, o.challenge)
			wantError(t, "retry after transfer", retryCode, retry, http.StatusNotFound, "no_offer")
			start := e.clock.Now()
			waiting := map[string]any{"state": "waiting", "earliest_finish_at": start.Add(store.SecurityDelay).UTC().Format(time.RFC3339),
				"latest_finish_at": start.Add(store.SecurityDelay + store.SecurityFinishWindow).UTC().Format(time.RFC3339)}
			e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
			e.open()
			e.clock.Advance(admin.OfferTTL + time.Second)
			e.nativeOfferStatus(o, key, nil)
			e.unlock(first, 3600)
			e.nativeOfferStatus(o, key, waiting)
			terminal := "ended"
			switch outcome {
			case "admitted":
				e.clock.Advance(store.SecurityDelay)
				e.unlock(first, 3600)
				e.mustAct(securityAction(admin.KindSecurityFinish, change), first.cred, nil, nil)
				terminal = "admitted"
			case "cancelled":
				e.mustAct(securityAction(admin.KindSecurityCancel, change), second.cred, nil, nil)
			case "cancelled while locked":
				e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
				e.mustAct(securityAction(admin.KindSecurityCancel, change), second.cred, nil, nil)
				e.nativeOfferStatus(o, key, nil)
				if err := e.store.Update(func(st *store.State) error {
					st.SignedWhileLocked[0].At = e.clock.Now().Add(14 * 24 * time.Hour)
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				verifiedAt := e.clock.Now()
				e.unlock(first, 3600)
				if got := e.store.Snapshot().PasskeyOfferStatuses[0].ExpiresAt; !got.Equal(verifiedAt.Add(store.OfferReceiptLifetime)) {
					t.Fatalf("tampered locked cancellation moved the offer receipt cutoff: %v", got)
				}
			case "lapsed":
				e.clock.Advance(store.SecurityDelay + store.SecurityFinishWindow)
				e.nativeOfferStatus(o, key, map[string]any{"state": terminal})
				e.unlock(first, 3600)
			}
			e.nativeOfferStatus(o, key, map[string]any{"state": terminal})
			e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
			e.open()
			e.nativeOfferStatus(o, key, nil)
			e.unlock(first, 3600)
			e.nativeOfferStatus(o, key, map[string]any{"state": terminal})
			e.clock.Advance(store.OfferReceiptLifetime)
			e.nativeOfferStatus(o, key, nil)
		})
	}
}

func TestNativeOfferWindowExpirySurvivesRestart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 60)
	key := bytes.Repeat([]byte{0x3a}, sha256.Size)
	o, _ := e.nativeOffer(key, vaultKey)
	e.mustPossess(o)
	endedAt := e.clock.Now().Add(time.Minute)
	e.clock.Advance(2 * time.Minute)
	e.nativeOfferStatus(o, key, map[string]any{"state": "ended"})
	e.open()
	e.nativeOfferStatus(o, key, nil)
	e.unlock(first, 3600)
	if got := e.store.Snapshot().PasskeyOfferStatuses[0].ExpiresAt; !got.Equal(endedAt.Add(store.OfferReceiptLifetime)) {
		t.Fatalf("restart moved offer terminal receipt cutoff: %v", got)
	}
	e.clock.Advance(endedAt.Add(store.OfferReceiptLifetime).Sub(e.clock.Now()))
	e.nativeOfferStatus(o, key, nil)
}

func TestNativeOfferClosureAndReplacement(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, vaultKey := e.setUp()
	e.unlock(first, 3600)
	key := bytes.Repeat([]byte{0x4a}, sha256.Size)
	o, _ := e.nativeOffer(key, vaultKey)
	e.mustPossess(o)
	e.clock.Advance(admin.OfferTTL)
	e.nativeOfferStatus(o, key, map[string]any{"state": "ended"})
	next, _ := e.nativeOffer(bytes.Repeat([]byte{0x4b}, sha256.Size), vaultKey)
	e.mustPossess(next)
	e.nativeOfferStatus(next, key, nil)
	e.nativeOfferStatus(o, key, map[string]any{"state": "ended"})
	e.mustAct(map[string]any{"kind": admin.KindVaultLock}, first.cred, nil, nil)
	e.open()
	e.nativeOfferStatus(o, key, nil)
	e.unlock(first, 3600)
	e.nativeOfferStatus(next, bytes.Repeat([]byte{0x4b}, sha256.Size), map[string]any{"state": "ended"})
}
