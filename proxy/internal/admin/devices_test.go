package admin_test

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
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/devices"
	"github.com/dsfaccini/scro/proxy/internal/gate"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/testing/softpasskey"
	"github.com/dsfaccini/scro/proxy/internal/vault"
	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

type r21Env struct {
	t            *testing.T
	clock        *fakeClock
	dataDir      string
	fenceDir     string
	fencePath    string
	fence        *devices.FileFence
	metaKey      []byte
	readCookieK  []byte
	admissionKey []byte
	seamSecret   string
	st           *store.Store
	v            *vault.Vault
	auditLog     *audit.Log
	h            *admin.Handler
	logs         *syncBuffer
	auth         *softpasskey.Authenticator
	uiOrigin     string
	vaultOrigin  string
	rpID         string
	relay        *stubR21Relay
}

type stubR21Relay struct {
	seamSecret             string
	uiOrigin               string
	vaultOrigin            string
	lastName               string
	lastHeaders            map[string]string
	lastCode               string
	lastTxBindID           string
	nextTxBindID           string
	omitHandoffHeader      bool
	tamperHandoffHeader    bool
	hasSecurityDestination func() (bool, bool)
}

func (s *stubR21Relay) HasSecurityDestination(context.Context) (bool, bool) {
	if s.hasSecurityDestination == nil {
		return false, false
	}
	return s.hasSecurityDestination()
}

func (s *stubR21Relay) Relay(_ context.Context, name, _ string, _ []byte) (int, []byte, error) {
	s.lastName = name
	if name == "signin.finish" {
		s.lastCode = devices.RandomB16()
		return http.StatusOK, []byte(`{"code":"` + s.lastCode + `"}`), nil
	}
	return http.StatusOK, []byte(`{"ok":true}`), nil
}

func (s *stubR21Relay) RelayWithHeaders(ctx context.Context, name, ct string, body []byte, headers map[string]string) (int, []byte, error) {
	status, respBody, _, err := s.RelayWithHeadersAndResponse(ctx, name, ct, body, headers)
	return status, respBody, err
}

func (s *stubR21Relay) RelayWithHeadersAndResponse(_ context.Context, name, _ string, _ []byte, headers map[string]string) (int, []byte, http.Header, error) {
	s.lastName = name
	s.lastHeaders = map[string]string{}
	for k, v := range headers {
		s.lastHeaders[k] = v
	}
	if name == "signin.finish" {
		s.lastCode = devices.RandomB16()
		txBind := s.nextTxBindID
		s.nextTxBindID = ""
		if txBind == "" {
			txBind = devices.RandomB16()
		}
		s.lastTxBindID = txBind
		respHdrs := http.Header{}
		if !s.omitHandoffHeader {
			var da struct {
				AuthID     string `json:"auth_id"`
				CeremonyID string `json:"ceremony_id"`
			}
			if raw, err := devices.DecodeB64u(headers["X-Scro-Device-Auth"]); err == nil {
				_ = json.Unmarshal(raw, &da)
			}
			codeSum := sha256.Sum256([]byte(s.lastCode))
			witnessHdr, err := devices.SignSigninHandoffWitness(s.seamSecret, devices.SigninHandoffWitness{
				V:                      1,
				AuthID:                 da.AuthID,
				CeremonyID:             da.CeremonyID,
				CodeHashB32:            devices.EncodeB64u(codeSum[:]),
				SigninTxBindingHashB32: devices.SigninTxBindingHashB32(txBind),
				GateOrigin:             s.uiOrigin,
				VaultOrigin:            s.vaultOrigin,
			})
			if err == nil {
				if s.tamperHandoffHeader {
					witnessHdr = witnessHdr[:len(witnessHdr)-1] + "A"
				}
				respHdrs.Set(devices.SigninHandoffHeader, witnessHdr)
			}
		}
		return http.StatusOK, []byte(`{"code":"` + s.lastCode + `"}`), respHdrs, nil
	}
	return http.StatusOK, []byte(`{"ok":true}`), nil, nil
}

func (s *stubR21Relay) CheckGateHealth(_ context.Context, _ string, _ []byte) error {
	return nil
}

type testInstallKey struct {
	kind     string
	alg      string
	priv     *ecdsa.PrivateKey
	pubB64   string
	deviceID string
}

func newTestInstallKey(t *testing.T, kind string) *testInstallKey {
	t.Helper()
	var curve elliptic.Curve
	var alg string
	if kind == devices.DeviceKindBrowser {
		curve = elliptic.P384()
		alg = devices.AlgES384
	} else {
		curve = elliptic.P256()
		alg = devices.AlgES256
	}
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdhPub, err := priv.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	rawPub := ecdhPub.Bytes()
	return &testInstallKey{
		kind:     kind,
		alg:      alg,
		priv:     priv,
		pubB64:   devices.EncodeB64u(rawPub),
		deviceID: devices.ComputeDeviceID(rawPub),
	}
}

func (k *testInstallKey) signActionProof(t *testing.T, e *r21Env, purpose, vaultID string, canonicalAction, nonce []byte, ts time.Time) *devices.DeviceProofBody {
	t.Helper()
	ch, err := webauthn.ChallengeFor(canonicalAction, nonce)
	if err != nil {
		t.Fatal(err)
	}
	reqNonce := devices.RandomB16()
	tsS := strconv.FormatInt(ts.Unix(), 10)
	msg := devices.BuildMessage1(k.alg, purpose, e.vaultOrigin, e.uiOrigin, vaultID, devices.EncodeB64u(ch), devices.BodySHA256Hex(canonicalAction), k.deviceID, tsS, reqNonce)
	sig, err := devices.SignRaw(k.priv, k.alg, msg)
	if err != nil {
		t.Fatal(err)
	}
	return &devices.DeviceProofBody{
		Alg:          k.alg,
		DeviceID:     k.deviceID,
		TimestampS:   tsS,
		RequestNonce: reqNonce,
		Signature:    sig,
	}
}

func (k *testInstallKey) signHTTPHeader(t *testing.T, e *r21Env, purpose, vaultID, gen, devRevVer, gse, sessionBindingID, method, pathAndQuery string, rawBody []byte, ts time.Time) string {
	t.Helper()
	reqNonce := devices.RandomB16()
	tsS := strconv.FormatInt(ts.Unix(), 10)
	bodyHash := devices.EmptyBodySHA256Hex
	if len(rawBody) > 0 {
		bodyHash = devices.BodySHA256Hex(rawBody)
	}
	reqDigest := devices.BuildRequestDigest(method, pathAndQuery, bodyHash)
	msg := devices.BuildMessage2(k.alg, purpose, e.vaultOrigin, e.uiOrigin, vaultID, gen, devRevVer, gse, sessionBindingID, reqDigest, k.deviceID, tsS, reqNonce)
	sig, err := devices.SignRaw(k.priv, k.alg, msg)
	if err != nil {
		t.Fatal(err)
	}
	hdr := devices.HTTPProofHeader{
		Alg:                     k.alg,
		DeviceID:                devices.StrPtr(k.deviceID),
		DeviceRevocationVersion: devRevVer,
		EnforcementGeneration:   gen,
		Format:                  "http_v1",
		GlobalSignoutEpoch:      gse,
		KeyID:                   k.deviceID,
		Purpose:                 purpose,
		RequestNonce:            reqNonce,
		SessionBindingID:        sessionBindingID,
		Signature:               sig,
		TimestampS:              tsS,
		V:                       1,
	}
	canon, err := devices.CanonicalJSON(hdr)
	if err != nil {
		t.Fatal(err)
	}
	return devices.EncodeB64u(canon)
}

func (k *testInstallKey) signGateHTTPHeaderWithDeviceID(t *testing.T, e *r21Env, purpose, vaultID, gen, devRevVer, gse, sessionBindingID, method, pathAndQuery, bodySHA string, deviceID *string, ts time.Time) string {
	t.Helper()
	reqNonce := devices.RandomB16()
	tsS := strconv.FormatInt(ts.Unix(), 10)
	reqDigest := devices.BuildRequestDigest(method, pathAndQuery, bodySHA)
	msg := devices.BuildMessage2(k.alg, purpose, e.uiOrigin, e.vaultOrigin, vaultID, gen, devRevVer, gse, sessionBindingID, reqDigest, k.deviceID, tsS, reqNonce)
	sig, err := devices.SignRaw(k.priv, k.alg, msg)
	if err != nil {
		t.Fatal(err)
	}
	hdr := devices.HTTPProofHeader{
		Alg:                     k.alg,
		DeviceID:                deviceID,
		DeviceRevocationVersion: devRevVer,
		EnforcementGeneration:   gen,
		Format:                  "http_v1",
		GlobalSignoutEpoch:      gse,
		KeyID:                   k.deviceID,
		Purpose:                 purpose,
		RequestNonce:            reqNonce,
		SessionBindingID:        sessionBindingID,
		Signature:               sig,
		TimestampS:              tsS,
		V:                       1,
	}
	canon, err := devices.CanonicalJSON(hdr)
	if err != nil {
		t.Fatal(err)
	}
	return devices.EncodeB64u(canon)
}

func (k *testInstallKey) signGateHTTPHeader(t *testing.T, e *r21Env, purpose, vaultID, gen, devRevVer, gse, sessionBindingID, method, pathAndQuery, bodySHA string, ts time.Time) string {
	t.Helper()
	return k.signGateHTTPHeaderWithDeviceID(t, e, purpose, vaultID, gen, devRevVer, gse, sessionBindingID, method, pathAndQuery, bodySHA, devices.StrPtr(k.deviceID), ts)
}

func (k *testInstallKey) signBrowserSigninFinishHeader(t *testing.T, e *r21Env, vaultID, gen, handoffBindingID, bodySHA string, ts time.Time) string {
	t.Helper()
	return k.signGateHTTPHeaderWithDeviceID(t, e, "gate.signin_finish", vaultID, gen, "0", "0", handoffBindingID, http.MethodPost, "/api/signin/finish", bodySHA, nil, ts)
}

func (e *r21Env) signSigninCeremonyMAC(ceremonyID, expiresAtS, uiDeviceID, uiBindNonceHash string) string {
	e.t.Helper()
	signinKey := devices.DeriveSeamSubkey(e.seamSecret, devices.SubkeyLabelSigninCeremony)
	mac, _, err := devices.SignCanonicalMAC(signinKey, devices.DomainSigninCeremony, map[string]any{
		"ceremony_id":        ceremonyID,
		"expires_at_s":       expiresAtS,
		"gate_origin":        e.uiOrigin,
		"ui_bind_nonce_hash": uiBindNonceHash,
		"ui_device_id":       uiDeviceID,
		"v":                  1,
		"vault_origin":       e.vaultOrigin,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return mac
}

func (e *r21Env) beginUIBind(sr setupResult, gen, devRevVer, gse string) string {
	e.t.Helper()
	hdr := sr.deviceKey.signHTTPHeader(e.t, e, "vault.read", sr.vaultID, gen, devRevVer, gse, sr.vaultBindingID, http.MethodPost, "/v1/devices/ui-key-bind/begin", nil, e.clock.Now())
	rec := e.doJSON(http.MethodPost, "/v1/devices/ui-key-bind/begin", nil, map[string]string{
		"X-Scro-Device-Proof": hdr,
	}, sr.readCookie)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("POST /v1/devices/ui-key-bind/begin failed: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		UIBindNonce string `json:"ui_bind_nonce"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		e.t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(out.UIBindNonce))
	return devices.EncodeB64u(sum[:])
}

func (k *testInstallKey) signCeremonyHeader(t *testing.T, e *r21Env, purpose, vaultID, scopeDigestB32 string, rawBody []byte, ts time.Time) string {
	t.Helper()
	reqNonce := devices.RandomB16()
	tsS := strconv.FormatInt(ts.Unix(), 10)
	msg := devices.BuildMessage1(k.alg, purpose, e.vaultOrigin, e.uiOrigin, vaultID, scopeDigestB32, devices.BodySHA256Hex(rawBody), k.deviceID, tsS, reqNonce)
	sig, err := devices.SignRaw(k.priv, k.alg, msg)
	if err != nil {
		t.Fatal(err)
	}
	hdr := devices.CeremonyProofHeader{
		Alg:            k.alg,
		DeviceID:       k.deviceID,
		Format:         "ceremony_v1",
		Purpose:        purpose,
		RequestNonce:   reqNonce,
		ScopeDigestB32: scopeDigestB32,
		Signature:      sig,
		TimestampS:     tsS,
		V:              1,
	}
	canon, err := devices.CanonicalJSON(hdr)
	if err != nil {
		t.Fatal(err)
	}
	return devices.EncodeB64u(canon)
}

func newR21Env(t *testing.T, hooks *admin.R21TestHooks) *r21Env {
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
	clock := &fakeClock{now: time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)}
	admissionKey := make([]byte, 32)
	_, _ = rand.Read(admissionKey)
	e := &r21Env{
		t:            t,
		clock:        clock,
		dataDir:      dataDir,
		fenceDir:     fenceDir,
		fencePath:    fencePath,
		admissionKey: admissionKey,
		seamSecret:   "r21-test-seam-secret-32bytes-min!!",
		logs:         &syncBuffer{},
		auth:         softpasskey.New(rpID, origin),
		uiOrigin:     "https://gate.example.com",
		vaultOrigin:  origin,
		rpID:         rpID,
	}
	e.open(hooks)
	return e
}

func (e *r21Env) open(hooks *admin.R21TestHooks) {
	e.t.Helper()
	if e.auditLog != nil {
		_ = e.auditLog.Close()
	}
	ff, err := devices.OpenFileFence(e.dataDir, e.fencePath)
	if err != nil {
		e.t.Fatal(err)
	}
	metaKey, err := devices.LoadOrCreateDeviceMetaKey(e.dataDir)
	if err != nil {
		e.t.Fatal(err)
	}
	rcKey, err := admin.LoadOrCreateReadCookieKey(e.dataDir)
	if err != nil {
		e.t.Fatal(err)
	}
	st, err := store.Open(e.dataDir)
	if err != nil {
		e.t.Fatal(err)
	}
	al, err := audit.Open(filepath.Join(e.dataDir, "audit.jsonl"))
	if err != nil {
		e.t.Fatal(err)
	}
	caObj, err := loadAdminTestCA(e.t, e.dataDir, e.clock.Now)
	if err != nil {
		e.t.Fatal(err)
	}
	v := vault.New(st.Snapshot().VaultCheck, e.clock, admin.RecordExpiry(al, slog.New(slog.NewJSONHandler(e.logs, nil))))
	if e.relay == nil {
		e.relay = &stubR21Relay{seamSecret: e.seamSecret, uiOrigin: e.uiOrigin, vaultOrigin: e.vaultOrigin}
	}
	h, err := admin.New(admin.Options{
		Store:         st,
		Vault:         v,
		Audit:         al,
		RelyingParty:  webauthn.RelyingParty{ID: e.rpID, Origin: e.vaultOrigin},
		UIOrigin:      e.uiOrigin,
		CA:            caObj,
		ReadCookieKey: rcKey,
		Relay:         e.relay,
		RelayNames:    admin.RelayNames,
		Now:           e.clock.Now,
		Logger:        slog.New(slog.NewJSONHandler(e.logs, nil)),
		DataDir:       e.dataDir,
		Fence:         ff,
		DeviceMetaKey: metaKey,
		SeamSecret:    e.seamSecret,
		AdmissionKey:  e.admissionKey,
		VaultOrigin:   e.vaultOrigin,
		VaultRPID:     e.rpID,
		DeviceHooks:   hooks,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	e.fence = ff
	e.metaKey = metaKey
	e.readCookieK = rcKey
	e.st = st
	e.v = v
	e.auditLog = al
	e.h = h
}

func (e *r21Env) setupCodeFromLogs() string {
	e.t.Helper()
	for _, line := range bytes.Split([]byte(e.logs.String()), []byte("\n")) {
		var rec map[string]any
		if json.Unmarshal(line, &rec) == nil {
			if code, ok := rec["setup_code"].(string); ok && code != "" {
				return code
			}
		}
	}
	e.t.Fatal("setup_code not found in logs")
	return ""
}

func (e *r21Env) doJSON(method, path string, body any, headers map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	e.t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, r)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func (e *r21Env) issueChallenge(action any) (canonical []byte, nonce []byte, challenge []byte) {
	e.t.Helper()
	rawAct, err := json.Marshal(action)
	if err != nil {
		e.t.Fatal(err)
	}
	rec := e.doJSON(http.MethodPost, "/v1/challenges", map[string]json.RawMessage{"action": rawAct}, nil)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("issueChallenge failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Nonce     webauthn.Base64URL `json:"nonce"`
		Challenge webauthn.Base64URL `json:"challenge"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		e.t.Fatal(err)
	}
	canon, err := webauthn.CanonicalAction(rawAct)
	if err != nil {
		e.t.Fatal(err)
	}
	return canon, out.Nonce, out.Challenge
}

type setupResult struct {
	vaultID        string
	vaultKey       []byte
	passkey        *softpasskey.Credential
	passkeyPub     []byte
	deviceKey      *testInstallKey
	readCookie     *http.Cookie
	vaultBindingID string
}

func (e *r21Env) mustAssert(cred *softpasskey.Credential, challenge []byte) webauthn.Assertion {
	e.t.Helper()
	a, err := cred.Assert(challenge)
	if err != nil {
		e.t.Fatal(err)
	}
	return a
}

func (e *r21Env) doAtomicR21Setup() setupResult {
	e.t.Helper()
	return e.doAtomicR21SetupKind(devices.DeviceKindBrowser)
}

func (e *r21Env) doAtomicR21SetupKind(deviceKind string) setupResult {
	e.t.Helper()
	code := e.setupCodeFromLogs()
	vk := make([]byte, vault.KeySize)
	_, _ = rand.Read(vk)
	vc, err := vault.SealVaultCheck(vk)
	if err != nil {
		e.t.Fatal(err)
	}
	vidSum := sha256.Sum256(vc)
	vaultID := hex.EncodeToString(vidSum[:])

	pk, reg, err := e.auth.Register(softpasskey.NewPRFSalt())
	if err != nil {
		e.t.Fatal(err)
	}
	salt := softpasskey.NewPRFSalt()
	wrapped, err := softpasskey.WrapWithPRF(pk.PRF(salt), vk)
	if err != nil {
		e.t.Fatal(err)
	}
	devKey := newTestInstallKey(e.t, deviceKind)

	act := map[string]any{
		"kind":              admin.KindVaultSetup,
		"credential_id":     webauthn.Base64URL(pk.ID),
		"name":              "Owner Key",
		"public_key":        webauthn.Base64URL(reg.PublicKey),
		"alg":               reg.Alg,
		"prf_salt":          webauthn.Base64URL(salt),
		"wrapped_vault_key": webauthn.Base64URL(wrapped),
		"vault_check":       webauthn.Base64URL(vc),
		"setup_auth_digest": devices.SetupAuthDigest(code),
		"device_id":         devKey.deviceID,
		"device_key_alg":    devKey.alg,
		"device_public_key": devKey.pubB64,
		"device_kind":       devKey.kind,
	}
	canon, nonce, challenge := e.issueChallenge(act)
	poss := e.mustAssert(pk, challenge)
	macKey, err := vault.NewMACKey(vk)
	if err != nil {
		e.t.Fatal(err)
	}
	defer macKey.Clear()
	be := webauthn.BackupEligible(reg.AuthenticatorData)
	sp := store.Passkey{
		CredentialID:    pk.ID,
		Name:            "Owner Key",
		PublicKey:       reg.PublicKey,
		Alg:             reg.Alg,
		PRFSalt:         salt,
		WrappedVaultKey: wrapped,
		BackupEligible:  &be,
	}
	msg, err := sp.MACMessage()
	if err != nil {
		e.t.Fatal(err)
	}
	pmac, err := macKey.RecordMAC(msg)
	if err != nil {
		e.t.Fatal(err)
	}
	proof := devKey.signActionProof(e.t, e, admin.KindVaultSetup, vaultID, canon, nonce, e.clock.Now())
	rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(canon),
		"nonce":        webauthn.Base64URL(nonce),
		"registration": reg,
		"possession":   poss,
		"setup_code":   code,
		"passkey_mac":  webauthn.Base64URL(pmac),
		"device_proof": proof,
	}, nil)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("R21 vault.setup failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		OK             bool   `json:"ok"`
		VaultID        string `json:"vault_id"`
		DeviceID       string `json:"device_id"`
		VaultBindingID string `json:"vault_binding_id"`
		UIKeyBound     bool   `json:"ui_key_bound"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		e.t.Fatal(err)
	}
	if !out.OK || out.VaultID != vaultID || out.DeviceID != devKey.deviceID || out.UIKeyBound != (deviceKind == devices.DeviceKindIOS) {
		e.t.Fatalf("unexpected setup response: %+v", out)
	}
	var readC *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == admin.ReadCookieName {
			readC = c
		}
	}
	if readC == nil || !bytes.HasPrefix([]byte(readC.Value), []byte("v3.")) {
		e.t.Fatalf("expected v3 read cookie after R21 setup, got %+v", readC)
	}
	return setupResult{
		vaultID:        vaultID,
		vaultKey:       vk,
		passkey:        pk,
		deviceKey:      devKey,
		readCookie:     readC,
		vaultBindingID: out.VaultBindingID,
	}
}

func TestR21HealthAndAtomicSetupAndOptionAExhaustionAndStop(t *testing.T) {
	t.Parallel()
	e := newR21Env(t, nil)

	// 1. Health endpoint with X-Scro-Admission-Nonce -> X-Scro-Admission-Ack
	admNonce := devices.RandomB16()
	hRec := e.doJSON(http.MethodGet, "/v1/health", nil, map[string]string{"X-Scro-Admission-Nonce": admNonce})
	if hRec.Code != http.StatusOK {
		t.Fatalf("health status=%d body=%s", hRec.Code, hRec.Body.String())
	}
	var hBody struct {
		OK                    bool    `json:"ok"`
		R21DeviceAuthV1       bool    `json:"r21_device_auth_v1"`
		BootID                string  `json:"boot_id"`
		Mode                  string  `json:"mode"`
		EnforcementGeneration string  `json:"enforcement_generation"`
		FenceWitnessHash      *string `json:"fence_witness_hash"`
	}
	if err := json.Unmarshal(hRec.Body.Bytes(), &hBody); err != nil {
		t.Fatal(err)
	}
	if !hBody.OK || !hBody.R21DeviceAuthV1 || hBody.Mode != devices.ModeUninitialized {
		t.Fatalf("unexpected health body: %+v", hBody)
	}
	ack := hRec.Header().Get("X-Scro-Admission-Ack")
	if err := devices.VerifyAdmissionAck(e.admissionKey, "proxy", hBody.BootID, admNonce, hBody.EnforcementGeneration, hBody.Mode, "", ack); err != nil {
		t.Fatalf("admission ack failed: %v", err)
	}

	// 2. Atomic R21 vault.setup -> enforced gen 1 + Fence CAS + zero post-CAS mutation!
	sr := e.doAtomicR21Setup()

	// Reboot Proxy cleanly to prove zero post-CAS witness divergence!
	e.open(nil)
	hRec2 := e.doJSON(http.MethodGet, "/v1/health", nil, nil)
	if hRec2.Code != http.StatusOK || !bytes.Contains(hRec2.Body.Bytes(), []byte(`"mode":"enforced"`)) {
		t.Fatalf("after clean reboot expected enforced, got %d %s", hRec2.Code, hRec2.Body.String())
	}

	// 3. Protected Vault read requires v3 cookie + Type C vault.read proof
	unauthRec := e.doJSON(http.MethodGet, "/v1/devices", nil, nil, sr.readCookie)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 device_proof_required without Type C proof, got %d %s", unauthRec.Code, unauthRec.Body.String())
	}
	proofHdr := sr.deviceKey.signHTTPHeader(t, e, "vault.read", sr.vaultID, "1", "1", "1", sr.vaultBindingID, http.MethodGet, "/v1/devices", nil, e.clock.Now())
	okRec := e.doJSON(http.MethodGet, "/v1/devices", nil, map[string]string{"X-Scro-Device-Proof": proofHdr}, sr.readCookie)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /v1/devices with valid v3+Type C, got %d %s", okRec.Code, okRec.Body.String())
	}

	// 4. Start new-device enrollment from a second browser installation
	e.clock.Advance(10 * time.Second)
	newDev := newTestInstallKey(t, devices.DeviceKindBrowser)
	startAct := map[string]any{
		"kind":              admin.KindDeviceEnrollStart,
		"vault_id":          sr.vaultID,
		"device_id":         newDev.deviceID,
		"device_key_alg":    newDev.alg,
		"device_public_key": newDev.pubB64,
		"device_kind":       newDev.kind,
		"label":             "New Laptop",
	}
	canonStart, nonceStart, chStart := e.issueChallenge(startAct)
	startRec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(canonStart),
		"nonce":        webauthn.Base64URL(nonceStart),
		"assertion":    e.mustAssert(sr.passkey, chStart),
		"device_proof": newDev.signActionProof(t, e, admin.KindDeviceEnrollStart, sr.vaultID, canonStart, nonceStart, e.clock.Now()),
	}, nil)
	if startRec.Code != http.StatusOK {
		t.Fatalf("device.enroll.start failed: %d %s", startRec.Code, startRec.Body.String())
	}
	var startOut struct {
		AttemptID       string `json:"attempt_id"`
		MatchGeneration string `json:"match_generation"`
		MatchNumber     string `json:"match_number"`
	}
	if err := json.Unmarshal(startRec.Body.Bytes(), &startOut); err != nil {
		t.Fatal(err)
	}

	// 5. Signed-in Branch A POST /v1/devices/attempts/{id}/review in known + LOCKED state -> can_confirm: true!
	revPath := "/v1/devices/attempts/" + startOut.AttemptID + "/review"
	revHdr := sr.deviceKey.signHTTPHeader(t, e, "vault.read", sr.vaultID, "1", "1", "1", sr.vaultBindingID, http.MethodPost, revPath, nil, e.clock.Now())
	revRec := e.doJSON(http.MethodPost, revPath, nil, map[string]string{"X-Scro-Device-Proof": revHdr}, sr.readCookie)
	if revRec.Code != http.StatusOK {
		t.Fatalf("signed-in locked /review failed: %d %s", revRec.Code, revRec.Body.String())
	}
	var revOut struct {
		CanConfirm        bool   `json:"can_confirm"`
		AuthoritySource   string `json:"authority_source"`
		TargetDeviceID    string `json:"target_device_id"`
		StopTargetBinding string `json:"stop_target_binding"`
	}
	if err := json.Unmarshal(revRec.Body.Bytes(), &revOut); err != nil {
		t.Fatal(err)
	}
	if !revOut.CanConfirm || revOut.AuthoritySource != "live_store" || revOut.TargetDeviceID != newDev.deviceID || revOut.StopTargetBinding == "" {
		t.Fatalf("unexpected Branch A review response: %+v", revOut)
	}

	// 6. Match-attempts exhaustion: 4 wrong matches (403) + 5th wrong match (409 with event_id) + exact lost-reply resend across Proxy restart (409 with SAME event_id) + fresh-caller 409 OMITTING event_id even after 5-min match TTL expires!
	wrongNum := "000000"
	if startOut.MatchNumber == wrongNum {
		wrongNum = "999999"
	}
	for i := 1; i <= 4; i++ {
		cAct := map[string]any{
			"kind":                     admin.KindDeviceEnrollConfirm,
			"vault_id":                 sr.vaultID,
			"attempt_id":               startOut.AttemptID,
			"operation_id":             devices.RandomB16(),
			"target_device_id":         newDev.deviceID,
			"target_device_public_key": newDev.pubB64,
			"confirmer_device_id":      sr.deviceKey.deviceID,
			"match_generation":         startOut.MatchGeneration,
		}
		cCanon, cNonce, cCh := e.issueChallenge(cAct)
		cRec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
			"action":       json.RawMessage(cCanon),
			"nonce":        webauthn.Base64URL(cNonce),
			"assertion":    e.mustAssert(sr.passkey, cCh),
			"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindDeviceEnrollConfirm, sr.vaultID, cCanon, cNonce, e.clock.Now()),
			"match_number": wrongNum,
		}, nil)
		if cRec.Code != http.StatusForbidden {
			t.Fatalf("wrong match #%d expected 403, got %d %s", i, cRec.Code, cRec.Body.String())
		}
	}

	// 5th wrong match
	op5 := devices.RandomB16()
	c5Act := map[string]any{
		"kind":                     admin.KindDeviceEnrollConfirm,
		"vault_id":                 sr.vaultID,
		"attempt_id":               startOut.AttemptID,
		"operation_id":             op5,
		"target_device_id":         newDev.deviceID,
		"target_device_public_key": newDev.pubB64,
		"confirmer_device_id":      sr.deviceKey.deviceID,
		"match_generation":         startOut.MatchGeneration,
	}
	c5Canon, c5Nonce, c5Ch := e.issueChallenge(c5Act)
	c5Body := map[string]any{
		"action":       json.RawMessage(c5Canon),
		"nonce":        webauthn.Base64URL(c5Nonce),
		"assertion":    e.mustAssert(sr.passkey, c5Ch),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindDeviceEnrollConfirm, sr.vaultID, c5Canon, c5Nonce, e.clock.Now()),
		"match_number": wrongNum,
	}
	c5Rec := e.doJSON(http.MethodPost, "/v1/actions", c5Body, nil)
	if c5Rec.Code != http.StatusConflict {
		t.Fatalf("5th wrong match expected 409, got %d %s", c5Rec.Code, c5Rec.Body.String())
	}
	var c5Out map[string]any
	if err := json.Unmarshal(c5Rec.Body.Bytes(), &c5Out); err != nil {
		t.Fatal(err)
	}
	evID5, _ := c5Out["event_id"].(string)
	if c5Out["error"] != "match_attempts_exhausted" || evID5 == "" {
		t.Fatalf("expected 5th mismatch receipt with event_id, got %+v", c5Out)
	}

	// Restart Proxy (clearing h.challenges and replay cache) and replay EXACT 5th request within ±60s -> returns stored 409 WITH SAME event_id!
	e.open(nil)
	e.clock.Advance(15 * time.Second)
	c5Replay := e.doJSON(http.MethodPost, "/v1/actions", c5Body, nil)
	if c5Replay.Code != http.StatusConflict {
		t.Fatalf("exact lost-reply resend expected 409, got %d %s", c5Replay.Code, c5Replay.Body.String())
	}
	var c5ReplayOut map[string]any
	_ = json.Unmarshal(c5Replay.Body.Bytes(), &c5ReplayOut)
	if c5ReplayOut["event_id"] != evID5 {
		t.Fatalf("expected identical event_id %s on exact lost-reply resend, got %+v", evID5, c5ReplayOut)
	}

	// Advance past 5-min match_expires_at -> fresh authenticated confirm returns 409 match_attempts_exhausted OMITTING event_id!
	e.clock.Advance(6 * time.Minute)
	c6Act := map[string]any{
		"kind":                     admin.KindDeviceEnrollConfirm,
		"vault_id":                 sr.vaultID,
		"attempt_id":               startOut.AttemptID,
		"operation_id":             devices.RandomB16(),
		"target_device_id":         newDev.deviceID,
		"target_device_public_key": newDev.pubB64,
		"confirmer_device_id":      sr.deviceKey.deviceID,
		"match_generation":         startOut.MatchGeneration,
	}
	c6Canon, c6Nonce, c6Ch := e.issueChallenge(c6Act)
	c6Rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(c6Canon),
		"nonce":        webauthn.Base64URL(c6Nonce),
		"assertion":    e.mustAssert(sr.passkey, c6Ch),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindDeviceEnrollConfirm, sr.vaultID, c6Canon, c6Nonce, e.clock.Now()),
		"match_number": wrongNum,
	}, nil)
	if c6Rec.Code != http.StatusConflict {
		t.Fatalf("fresh post-exhaustion confirm expected 409, got %d %s", c6Rec.Code, c6Rec.Body.String())
	}
	var c6Out map[string]any
	_ = json.Unmarshal(c6Rec.Body.Bytes(), &c6Out)
	if _, hasEventID := c6Out["event_id"]; hasEventID {
		t.Fatalf("Step 4 fresh caller 409 MUST omit event_id, got %+v", c6Out)
	}

	// 7. Subsequent explicit Stop ("This wasn't me") supersedes exhaustion -> 409 attempt_blocked on replay!
	stopAct := map[string]any{
		"kind":                admin.KindDeviceEnrollStop,
		"vault_id":            sr.vaultID,
		"attempt_id":          startOut.AttemptID,
		"stop_target_binding": revOut.StopTargetBinding,
		"operation_id":        devices.RandomB16(),
	}
	sCanon, sNonce, sCh := e.issueChallenge(stopAct)
	sRec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":    json.RawMessage(sCanon),
		"nonce":     webauthn.Base64URL(sNonce),
		"assertion": e.mustAssert(sr.passkey, sCh),
	}, nil)
	if sRec.Code != http.StatusOK {
		t.Fatalf("device.enroll.stop failed: %d %s", sRec.Code, sRec.Body.String())
	}
	// Verify exact 1 match_exhausted event and 1 blocked event in SecurityEvents
	secCode, secBody := e.h.SeamSecurityEvents(0, 100)
	if secCode != http.StatusOK {
		t.Fatalf("SeamSecurityEvents failed: %d %+v", secCode, secBody)
	}
	rawSec, _ := json.Marshal(secBody)
	if bytes.Contains(rawSec, []byte(`"fence_seq"`)) {
		t.Fatalf("public SeamSecurityEvents response MUST omit internal fence_seq, got %s", string(rawSec))
	}
	var secOut struct {
		Events []devices.SecurityEvent `json:"events"`
	}
	_ = json.Unmarshal(rawSec, &secOut)
	exhCount, blkCount := 0, 0
	for _, ev := range secOut.Events {
		if ev.Kind == devices.EventEnrollmentMatchExhausted {
			exhCount++
		}
		if ev.Kind == devices.EventEnrollmentBlocked {
			blkCount++
		}
	}
	if exhCount != 1 || blkCount != 1 {
		t.Fatalf("expected 1 match_exhausted and 1 blocked event, got %d and %d", exhCount, blkCount)
	}
}

func TestR21FencedColdStartVerifierCheckAndExternalFenceReviewAndStop(t *testing.T) {
	t.Parallel()
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()

	// Start a pending enrollment attempt so Fence.active_pending_attempts has an entry
	e.clock.Advance(5 * time.Second)
	newDev := newTestInstallKey(t, devices.DeviceKindIOS)
	// First test Branch B fenced preview & Stop with a browser attempt (no iOS pairing needed)
	browserAtt := newTestInstallKey(t, devices.DeviceKindBrowser)
	_ = newDev
	startAct := map[string]any{
		"kind":              admin.KindDeviceEnrollStart,
		"vault_id":          sr.vaultID,
		"device_id":         browserAtt.deviceID,
		"device_key_alg":    browserAtt.alg,
		"device_public_key": browserAtt.pubB64,
		"device_kind":       browserAtt.kind,
		"label":             "Suspicious Device",
	}
	sCanon, sNonce, sCh := e.issueChallenge(startAct)
	sRec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(sCanon),
		"nonce":        webauthn.Base64URL(sNonce),
		"assertion":    e.mustAssert(sr.passkey, sCh),
		"device_proof": browserAtt.signActionProof(t, e, admin.KindDeviceEnrollStart, sr.vaultID, sCanon, sNonce, e.clock.Now()),
	}, nil)
	if sRec.Code != http.StatusOK {
		t.Fatalf("start failed: %d %s", sRec.Code, sRec.Body.String())
	}
	var sOut struct {
		AttemptID string `json:"attempt_id"`
	}
	_ = json.Unmarshal(sRec.Body.Bytes(), &sOut)

	// Simulate rollback / tampering of state.json (bump StateSeq and re-seal state.json without Fence CAS) so startup enters FENCED mode!
	mk, err := vault.NewMACKey(sr.vaultKey)
	if err != nil {
		t.Fatal(err)
	}
	defer mk.Clear()
	if err := e.st.Update(func(s *store.State) error {
		s.StateSeq += 99
		return s.Seal(mk)
	}); err != nil {
		t.Fatal(err)
	}
	e.open(nil)

	// Health must report mode: "fenced"
	hRec := e.doJSON(http.MethodGet, "/v1/health", nil, nil)
	if !bytes.Contains(hRec.Body.Bytes(), []byte(`"mode":"fenced"`)) {
		t.Fatalf("expected mode:fenced, got %s", hRec.Body.String())
	}

	// Branch A signed-in /review MUST fail closed in fenced mode
	revPath := "/v1/devices/attempts/" + sOut.AttemptID + "/review"
	revHdr := sr.deviceKey.signHTTPHeader(t, e, "vault.read", sr.vaultID, "1", "1", "1", sr.vaultBindingID, http.MethodPost, revPath, nil, e.clock.Now())
	revA := e.doJSON(http.MethodPost, revPath, nil, map[string]string{"X-Scro-Device-Proof": revHdr}, sr.readCookie)
	if revA.Code == http.StatusOK {
		t.Fatalf("signed-in /review must fail closed in fenced mode, got 200 %s", revA.Body.String())
	}

	// Branch B passkey-only device.review.read succeeds against verified external Fence -> exact 6-field external_fence response!
	rrAct := map[string]any{
		"kind":       admin.KindDeviceReviewRead,
		"vault_id":   sr.vaultID,
		"attempt_id": sOut.AttemptID,
	}
	rrCanon, rrNonce, rrCh := e.issueChallenge(rrAct)
	rrRec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":    json.RawMessage(rrCanon),
		"nonce":     webauthn.Base64URL(rrNonce),
		"assertion": e.mustAssert(sr.passkey, rrCh),
	}, nil)
	if rrRec.Code != http.StatusOK {
		t.Fatalf("fenced device.review.read failed: %d %s", rrRec.Code, rrRec.Body.String())
	}
	var rrOut map[string]any
	if err := json.Unmarshal(rrRec.Body.Bytes(), &rrOut); err != nil {
		t.Fatal(err)
	}
	if len(rrOut) != 6 || rrOut["authority_source"] != "external_fence" || rrOut["status"] != "pending_fenced" || rrOut["can_confirm"] != false {
		t.Fatalf("expected exact 6-field external_fence response, got %+v", rrOut)
	}
	stopBind, _ := rrOut["stop_target_binding"].(string)

	// Fenced device.enroll.stop persists in external fenced-defenses-e1.jsonl!
	stopAct := map[string]any{
		"kind":                admin.KindDeviceEnrollStop,
		"vault_id":            sr.vaultID,
		"attempt_id":          sOut.AttemptID,
		"stop_target_binding": stopBind,
		"operation_id":        devices.RandomB16(),
	}
	stCanon, stNonce, stCh := e.issueChallenge(stopAct)
	stRec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":    json.RawMessage(stCanon),
		"nonce":     webauthn.Base64URL(stNonce),
		"assertion": e.mustAssert(sr.passkey, stCh),
	}, nil)
	if stRec.Code != http.StatusOK || !bytes.Contains(stRec.Body.Bytes(), []byte(`"persisted_in":"fenced_journal"`)) {
		t.Fatalf("fenced Stop failed: %d %s", stRec.Code, stRec.Body.String())
	}

	// Cold-start tampered local passkey public key sharing unchanged credential_id MUST fail closed 403 passkey_verifier_mismatch!
	otherPK, otherReg, err := e.auth.Register(softpasskey.NewPRFSalt())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(s *store.State) error {
		s.Passkeys[0].PublicKey = otherReg.PublicKey
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rrCanon3, rrNonce3, rrCh3 := e.issueChallenge(rrAct)
	badAssert3 := e.mustAssert(otherPK, rrCh3)
	badAssert3.CredentialID = sr.passkey.ID
	rrTampered3 := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":    json.RawMessage(rrCanon3),
		"nonce":     webauthn.Base64URL(rrNonce3),
		"assertion": badAssert3,
	}, nil)
	if rrTampered3.Code != http.StatusForbidden || !bytes.Contains(rrTampered3.Body.Bytes(), []byte("passkey_verifier_mismatch")) {
		t.Fatalf("expected 403 passkey_verifier_mismatch for tampered local key, got %d %s", rrTampered3.Code, rrTampered3.Body.String())
	}
}

func (e *r21Env) unlockVault(sr setupResult) {
	e.t.Helper()
	act := map[string]any{
		"kind":       admin.KindVaultUnlock,
		"duration_s": 3600,
	}
	canon, nonce, ch := e.issueChallenge(act)
	proof := sr.deviceKey.signActionProof(e.t, e, admin.KindVaultUnlock, sr.vaultID, canon, nonce, e.clock.Now())
	rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(canon),
		"nonce":        webauthn.Base64URL(nonce),
		"assertion":    e.mustAssert(sr.passkey, ch),
		"device_proof": proof,
		"vault_key":    webauthn.Base64URL(sr.vaultKey),
	}, nil)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("vault.unlock failed: %d %s", rec.Code, rec.Body.String())
	}
}

func (e *r21Env) issueRelayAuth(vaultID, relayName, ceremonyID string, devKey *testInstallKey, pk *softpasskey.Credential, extraFields map[string]any) (authID string, bodySHA string, vaultBindingID *string) {
	e.t.Helper()
	ch := make([]byte, sha256.Size)
	_, _ = rand.Read(ch)
	a := e.mustAssert(pk, ch)
	credB64 := base64.RawURLEncoding.EncodeToString(a.CredentialID)
	bodyMap := map[string]any{
		"ceremony_id": ceremonyID,
		"assertion": map[string]any{
			"id":                     credB64,
			"rawId":                  credB64,
			"type":                   "public-key",
			"clientExtensionResults": map[string]any{},
			"response": map[string]any{
				"clientDataJSON":    base64.RawURLEncoding.EncodeToString(a.ClientDataJSON),
				"authenticatorData": base64.RawURLEncoding.EncodeToString(a.AuthenticatorData),
				"signature":         base64.RawURLEncoding.EncodeToString(a.Signature),
			},
		},
	}
	for k, v := range extraFields {
		bodyMap[k] = v
	}
	rawBody, err := json.Marshal(bodyMap)
	if err != nil {
		e.t.Fatal(err)
	}
	hdr := devKey.signCeremonyHeader(e.t, e, "relay.finish:"+relayName, vaultID, devices.EncodeB64u(ch), rawBody, e.clock.Now())
	req := httptest.NewRequest(http.MethodPost, "/v1/relay/"+relayName, bytes.NewReader(rawBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Scro-Device-Proof", hdr)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("POST /v1/relay/%s failed: %d %s", relayName, rec.Code, rec.Body.String())
	}
	envRaw, err := base64.RawURLEncoding.DecodeString(e.relay.lastHeaders["X-Scro-Device-Auth"])
	if err != nil {
		e.t.Fatalf("decode X-Scro-Device-Auth: %v", err)
	}
	var env struct {
		AuthID         string  `json:"auth_id"`
		BodySHA256     string  `json:"body_sha256"`
		VaultBindingID *string `json:"vault_binding_id"`
	}
	if err := json.Unmarshal(envRaw, &env); err != nil {
		e.t.Fatalf("unmarshal X-Scro-Device-Auth: %v", err)
	}
	return env.AuthID, env.BodySHA256, env.VaultBindingID
}

func (e *r21Env) issueScopedDenyAuth(approvalID, ceremonyID string, pk *softpasskey.Credential) (authID string, bodySHA string) {
	e.t.Helper()
	ch := make([]byte, sha256.Size)
	_, _ = rand.Read(ch)
	a := e.mustAssert(pk, ch)
	credB64 := base64.RawURLEncoding.EncodeToString(a.CredentialID)
	rawBody, err := json.Marshal(map[string]any{
		"approval_id": approvalID,
		"ceremony_id": ceremonyID,
		"assertion": map[string]any{
			"id":                     credB64,
			"rawId":                  credB64,
			"type":                   "public-key",
			"clientExtensionResults": map[string]any{},
			"response": map[string]any{
				"clientDataJSON":    base64.RawURLEncoding.EncodeToString(a.ClientDataJSON),
				"authenticatorData": base64.RawURLEncoding.EncodeToString(a.AuthenticatorData),
				"signature":         base64.RawURLEncoding.EncodeToString(a.Signature),
			},
		},
	})
	if err != nil {
		e.t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/relay/approval.deny_scoped.finish", bytes.NewReader(rawBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("POST /v1/relay/approval.deny_scoped.finish failed: %d %s", rec.Code, rec.Body.String())
	}
	envRaw, err := base64.RawURLEncoding.DecodeString(e.relay.lastHeaders["X-Scro-Scoped-Deny-Auth"])
	if err != nil {
		e.t.Fatalf("decode X-Scro-Scoped-Deny-Auth: %v", err)
	}
	var env struct {
		AuthID     string `json:"auth_id"`
		BodySHA256 string `json:"body_sha256"`
	}
	if err := json.Unmarshal(envRaw, &env); err != nil {
		e.t.Fatalf("unmarshal X-Scro-Scoped-Deny-Auth: %v", err)
	}
	return env.AuthID, env.BodySHA256
}

func TestR21SeamCommitLinearizationClass2PermitAndReconcile(t *testing.T) {
	t.Parallel()
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()
	e.unlockVault(sr)

	// 1. Commit Class 2 signin.finish via verified Step 3 relay auth + Step 4 Type C K_ui proof -> binds UI key + session + returns signed CommitAuthorizeReceipt
	uiKey := newTestInstallKey(t, devices.DeviceKindBrowser)
	uiBindNonceHash := e.beginUIBind(sr, "1", "1", "1")
	sessHash := devices.RandomB32()
	sessBindID := devices.RandomB16()
	signinTxBindID := devices.RandomB16()
	effectDigest := devices.SHA256Hex([]byte("signin-effect-1"))
	resultSHA := devices.SHA256Hex([]byte("signin-result-1"))
	commitID := devices.RandomB16()
	ceremonyID := devices.RandomB16()
	cerExpS := strconv.FormatInt(e.clock.Now().Add(5*time.Minute).Unix(), 10)
	cerMAC := e.signSigninCeremonyMAC(ceremonyID, cerExpS, uiKey.deviceID, uiBindNonceHash)
	e.relay.nextTxBindID = signinTxBindID
	signinAuthID, _, signinVB := e.issueRelayAuth(sr.vaultID, "signin.finish", ceremonyID, sr.deviceKey, sr.passkey, map[string]any{
		"expires_at_s":       cerExpS,
		"gate_ceremony_mac":  cerMAC,
		"ui_device_id":       uiKey.deviceID,
		"ui_bind_nonce_hash": uiBindNonceHash,
	})
	signinCode := e.relay.lastCode
	codeSum := sha256.Sum256([]byte(signinCode))
	handoffBindID := devices.HandoffBindingID(ceremonyID, devices.EncodeB64u(codeSum[:]), signinTxBindID)
	signinRawBody := `{"ceremony_id":"` + ceremonyID + `","code":"` + signinCode + `"}`
	signinBodySHA := devices.BodySHA256Hex([]byte(signinRawBody))
	signinProof := uiKey.signBrowserSigninFinishHeader(t, e, sr.vaultID, "1", handoffBindID, signinBodySHA, e.clock.Now())

	caReqMap := map[string]any{
		"vault_id":                  sr.vaultID,
		"enforcement_generation":    "1",
		"commit_id":                 commitID,
		"commit_class":              devices.CommitClassLivePublication,
		"op_kind":                   "signin.finish",
		"relay_name":                nil,
		"auth_id":                   signinAuthID,
		"ceremony_id":               ceremonyID,
		"device_id":                 sr.deviceKey.deviceID,
		"device_revocation_version": "1",
		"global_signout_epoch":      "1",
		"passkey_id":                devices.EncodeB64u(sr.passkey.ID),
		"purpose":                   "gate.signin_finish",
		"body_sha256":               signinBodySHA,
		"payload_sha256":            effectDigest,
		"result_sha256":             resultSHA,
		"session_binding_id":        sessBindID,
		"session_hash":              sessHash,
		"ui_device_id":              uiKey.deviceID,
		"ui_device_public_key":      uiKey.pubB64,
		"ui_bind_nonce_hash":        uiBindNonceHash,
		"proof_header":              signinProof,
		"signin_tx_binding_id":      signinTxBindID,
		"handoff_binding_id":        handoffBindID,
		"request_body":              signinRawBody,
		"expires_at":                devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
	}
	if signinVB != nil {
		caReqMap["vault_binding_id"] = *signinVB
	}
	caReq, _ := json.Marshal(caReqMap)
	code, resp := e.h.SeamCommitAuthorize(caReq)
	if code != http.StatusOK {
		t.Fatalf("SeamCommitAuthorize failed: %d %+v", code, resp)
	}
	rawResp, _ := json.Marshal(resp)
	var caOut map[string]any
	_ = json.Unmarshal(rawResp, &caOut)
	if caOut["commit_seq"] != "1" || caOut["mac"] == "" {
		t.Fatalf("unexpected commit-authorize receipt: %+v", caOut)
	}

	// 2. check-live-commit with matching effect_digest & result_sha256 -> Class2PublishAllow!
	stagedRowID := devices.RandomB16()
	clcReq, _ := json.Marshal(map[string]any{
		"vault_id":                  sr.vaultID,
		"commit_id":                 commitID,
		"commit_seq":                "1",
		"commit_class":              devices.CommitClassLivePublication,
		"op_kind":                   "signin.finish",
		"staged_row_id":             stagedRowID,
		"staged_row_version":        "1",
		"effect_digest":             effectDigest,
		"result_sha256":             resultSHA,
		"session_hash":              sessHash,
		"session_binding_id":        sessBindID,
		"passkey_id":                devices.EncodeB64u(sr.passkey.ID),
		"device_id":                 sr.deviceKey.deviceID,
		"device_revocation_version": "1",
		"global_signout_epoch":      "1",
		"enforcement_generation":    "1",
	})
	clcCode, clcResp := e.h.SeamCheckLiveCommit(clcReq)
	if clcCode != http.StatusOK {
		t.Fatalf("SeamCheckLiveCommit failed: %d %+v", clcCode, clcResp)
	}

	// Tampered effect_digest MUST be refused 403 permit_commit_mismatch!
	clcBad, _ := json.Marshal(map[string]any{
		"vault_id":                  sr.vaultID,
		"commit_id":                 commitID,
		"commit_seq":                "1",
		"commit_class":              devices.CommitClassLivePublication,
		"op_kind":                   "signin.finish",
		"staged_row_id":             stagedRowID,
		"staged_row_version":        "1",
		"effect_digest":             devices.SHA256Hex([]byte("tampered")),
		"result_sha256":             resultSHA,
		"session_hash":              sessHash,
		"session_binding_id":        sessBindID,
		"passkey_id":                devices.EncodeB64u(sr.passkey.ID),
		"device_id":                 sr.deviceKey.deviceID,
		"device_revocation_version": "1",
		"global_signout_epoch":      "1",
		"enforcement_generation":    "1",
	})
	if badCode, _ := e.h.SeamCheckLiveCommit(clcBad); badCode != http.StatusForbidden {
		t.Fatalf("expected 403 permit_commit_mismatch, got %d", badCode)
	}

	// 3. Ack commit #1 as applied; conflicting re-ack -> 409 ack_outcome_conflict; identical re-ack -> 200 idempotent!
	ackReq, _ := json.Marshal(map[string]any{
		"vault_id":               sr.vaultID,
		"enforcement_generation": "1",
		"commit_id":              commitID,
		"commit_seq":             "1",
		"commit_class":           devices.CommitClassLivePublication,
		"outcome":                devices.AckOutcomeApplied,
		"payload_sha256":         effectDigest,
	})
	if ac, _ := e.h.SeamCommitAcked(ackReq); ac != http.StatusOK {
		t.Fatalf("commit-acked failed: %d", ac)
	}
	if ac2, _ := e.h.SeamCommitAcked(ackReq); ac2 != http.StatusOK {
		t.Fatalf("idempotent commit-acked failed: %d", ac2)
	}
	conflictAck, _ := json.Marshal(map[string]any{
		"vault_id":               sr.vaultID,
		"enforcement_generation": "1",
		"commit_id":              commitID,
		"commit_seq":             "1",
		"commit_class":           devices.CommitClassLivePublication,
		"outcome":                devices.AckOutcomePublicationRefused,
		"payload_sha256":         nil,
	})
	if cc, _ := e.h.SeamCommitAcked(conflictAck); cc != http.StatusConflict {
		t.Fatalf("conflicting ack expected 409 ack_outcome_conflict, got %d", cc)
	}

	// 3b. commit-abort-if-absent returns signed CommitAuthorizeReceipt on existing commit AND signed TerminalGap + provenance on absent commit!
	abortExistReq, _ := json.Marshal(map[string]any{
		"vault_id":                    sr.vaultID,
		"commit_id":                   commitID,
		"commit_class":                devices.CommitClassLivePublication,
		"op_kind":                     "signin.finish",
		"expected_current_generation": "1",
		"request_nonce":               devices.RandomB16(),
	})
	aeCode, aeResp := e.h.SeamCommitAbortIfAbsent(abortExistReq)
	if aeCode != http.StatusOK {
		t.Fatalf("commit-abort-if-absent existing failed: %d %+v", aeCode, aeResp)
	}
	rawAE, _ := json.Marshal(aeResp)
	var aeOut struct {
		Status  string         `json:"status"`
		Receipt map[string]any `json:"receipt"`
	}
	if err := json.Unmarshal(rawAE, &aeOut); err != nil || aeOut.Status != "authorized" || aeOut.Receipt == nil {
		t.Fatalf("expected authorized with signed receipt, got %s", string(rawAE))
	}
	aeMac, _ := aeOut.Receipt["mac"].(string)
	delete(aeOut.Receipt, "mac")
	if err := devices.VerifyCanonicalMAC(
		devices.DeriveSeamSubkey(e.seamSecret, devices.SubkeyLabelCommitReceipt),
		devices.DomainCommitReceipt,
		aeOut.Receipt,
		aeMac,
	); err != nil {
		t.Fatalf("commit-abort-if-absent existing receipt MAC invalid: %v (%s)", err, string(rawAE))
	}

	abortReqNonce := devices.RandomB16()
	abortAbsentReq, _ := json.Marshal(map[string]any{
		"vault_id":                    sr.vaultID,
		"commit_id":                   devices.RandomB16(),
		"commit_class":                devices.CommitClassHistoricDecision,
		"op_kind":                     "approval.finish",
		"expected_current_generation": "1",
		"request_nonce":               abortReqNonce,
	})
	aaCode, aaResp := e.h.SeamCommitAbortIfAbsent(abortAbsentReq)
	if aaCode != http.StatusOK {
		t.Fatalf("commit-abort-if-absent absent failed: %d %+v", aaCode, aaResp)
	}
	rawAA, _ := json.Marshal(aaResp)
	if !bytes.Contains(rawAA, []byte(`"status":"aborted_by_recovery"`)) || !bytes.Contains(rawAA, []byte(`"already_existed":false`)) || !bytes.Contains(rawAA, []byte(`"proxy_gap_mac":`)) || !bytes.Contains(rawAA, []byte(`"provenance_mac":`)) {
		t.Fatalf("expected fresh aborted_by_recovery with already_existed=false, signed terminal_gap and provenance, got %s", string(rawAA))
	}
	var aaProv struct {
		Provenance map[string]any `json:"provenance"`
	}
	_ = json.Unmarshal(rawAA, &aaProv)
	if aaProv.Provenance["request_nonce"] != abortReqNonce {
		t.Fatalf("expected provenance request_nonce %q, got %v", abortReqNonce, aaProv.Provenance["request_nonce"])
	}
	pm, _ := aaProv.Provenance["provenance_mac"].(string)
	delete(aaProv.Provenance, "provenance_mac")
	if err := devices.VerifyCanonicalMAC(
		devices.DeriveSeamSubkey(e.seamSecret, devices.SubkeyLabelCommitReceipt),
		devices.DomainCommitAbortProvenance,
		aaProv.Provenance,
		pm,
	); err != nil {
		t.Fatalf("commit-abort-if-absent fresh provenance MAC invalid: %v (%s)", err, string(rawAA))
	}
	aaCode2, aaResp2 := e.h.SeamCommitAbortIfAbsent(abortAbsentReq)
	if aaCode2 != http.StatusOK {
		t.Fatalf("commit-abort-if-absent replay failed: %d %+v", aaCode2, aaResp2)
	}
	rawAA2, _ := json.Marshal(aaResp2)
	if !bytes.Contains(rawAA2, []byte(`"status":"aborted_by_recovery"`)) || !bytes.Contains(rawAA2, []byte(`"already_existed":true`)) || !bytes.Contains(rawAA2, []byte(`"proxy_gap_mac":`)) || !bytes.Contains(rawAA2, []byte(`"provenance_mac":`)) {
		t.Fatalf("expected replayed aborted_by_recovery with already_existed=true, signed terminal_gap and provenance, got %s", string(rawAA2))
	}

	// 4. check-ordinary-notify authorizes live recipient, then Forget revokes ONLY this device without bumping global_signout_epoch!
	destHash, _ := devices.APNsDestinationSHA256(newTestInstallKey(t, devices.DeviceKindIOS).pubB64, "tok-1234567890")
	onReq, _ := json.Marshal(map[string]any{
		"vault_id":               sr.vaultID,
		"dispatch_batch_id":      devices.RandomB16(),
		"enforcement_generation": "1",
		"notification_id":        devices.RandomB16(),
		"payload_sha256":         devices.SHA256Hex([]byte("ordinary-alert")),
		"recipients": []map[string]any{
			{
				"subscription_id":           "sub-1",
				"subscription_revision":     "1",
				"destination_sha256":        destHash,
				"device_id":                 sr.deviceKey.deviceID,
				"passkey_id":                devices.EncodeB64u(sr.passkey.ID),
				"session_binding_id":        sessBindID,
				"session_hash":              sessHash,
				"device_revocation_version": "1",
				"global_signout_epoch":      "1",
			},
		},
	})
	onCode, onResp := e.h.SeamCheckOrdinaryNotify(onReq)
	if onCode != http.StatusOK {
		t.Fatalf("check-ordinary-notify failed: %d %+v", onCode, onResp)
	}
	rawOn, _ := json.Marshal(onResp)
	if !bytes.Contains(rawOn, []byte(`"subscription_id":"sub-1"`)) || !bytes.Contains(rawOn, []byte(`"mac":`)) || bytes.Contains(rawOn, []byte(`"mac_b32":`)) {
		t.Fatalf("expected authorized recipient sub-1 with mac only, got %s", string(rawOn))
	}

	// Targeted device.forget revokes device without bumping global_signout_epoch!
	fAct := map[string]any{
		"kind":         admin.KindDeviceForget,
		"vault_id":     sr.vaultID,
		"device_id":    sr.deviceKey.deviceID,
		"operation_id": devices.RandomB16(),
	}
	fCanon, fNonce, fCh := e.issueChallenge(fAct)
	fRec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":    json.RawMessage(fCanon),
		"nonce":     webauthn.Base64URL(fNonce),
		"assertion": e.mustAssert(sr.passkey, fCh),
	}, nil)
	if fRec.Code != http.StatusOK {
		t.Fatalf("device.forget failed: %d %s", fRec.Code, fRec.Body.String())
	}
	// Check-ordinary-notify now rejects sub-1 as device_revoked AND global_signout_epoch stays "1"!
	onCode2, onResp2 := e.h.SeamCheckOrdinaryNotify(onReq)
	if onCode2 != http.StatusOK {
		t.Fatalf("check-ordinary-notify post-forget failed: %d %+v", onCode2, onResp2)
	}
	rawOn2, _ := json.Marshal(onResp2)
	if !bytes.Contains(rawOn2, []byte(`"rejected_recipients":[{"reason":"device_revoked","subscription_id":"sub-1"}]`)) || !bytes.Contains(rawOn2, []byte(`"global_signout_epoch":"1"`)) || !bytes.Contains(rawOn2, []byte(`"mac":`)) {
		t.Fatalf("expected canonical 2-key device_revoked rejection with mac and unchanged global_signout_epoch=1, got %s", string(rawOn2))
	}

	// 5. Reconcile with missing genuinely acked commit #1 -> 503 gate_db_rollback_detected!
	recBad, _ := json.Marshal(map[string]any{
		"vault_id":                     sr.vaultID,
		"gate_enforcement_generation":  "1",
		"contiguous_terminal_seq":      "0",
		"ledger_digest_at_contiguous":  devices.CommitChainGenesis(sr.vaultID),
		"known_entries_above_gc_floor": []any{},
		"last_rev_seq":                 "0",
	})
	if rc, _ := e.h.SeamCommitReconcile(recBad); rc != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 gate_db_rollback_detected when gate misses acked commit #1, got %d", rc)
	}
	_ = base64.RawURLEncoding
}

// TestR21SeamProducerAuthorityRetryAbortAndSessionBinding exercises all 4 producer invariants from repo-review-c8a87519:
// (1) strict live Phase 3 authority on ordinary relay, scoped deny, gate.signin_finish, and gate.push_write (15s TTL, zero write/tombstone on failure);
// (2) idempotent retry compares complete stored identity and signs strictly from stored fields (including unrelated Fence advancement & older retained gen refusal);
// (3) SeamCommitAbortIfAbsent checks expected_current_generation + commit_class/op_kind BEFORE any CAS (zero Proxy mutation on stale gen or wrong op);
// (4) SeamCheckLiveCommit requires original persisted (session_hash, session_binding_id) and counters, refusing a substituted live session.
func TestR21SeamProducerAuthorityRetryAbortAndSessionBinding(t *testing.T) {
	t.Parallel()
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()
	e.unlockVault(sr)
	pkID := devices.EncodeB64u(sr.passkey.ID)

	readLedgerState := func() (fenceSeq string, nextCommitSeq string, commitCount int) {
		f, err := e.fence.Read()
		if err != nil {
			t.Fatal(err)
		}
		df, err := devices.ReadDevicesFile(e.dataDir, e.metaKey)
		if err != nil {
			t.Fatal(err)
		}
		return f.FenceSeq, df.Projection.CommitWatermarks.NextCommitSeq, len(df.Projection.AuthorizedCommits)
	}

	// --- (1a) Ordinary relay approval.finish: missing, unknown, mismatched, cross-kind, expired (15s), consumed -> 403 & ZERO Proxy write ---
	f0, seq0, cnt0 := readLedgerState()
	payload1 := devices.SHA256Hex([]byte(`{"approval_id":"apr_TestApprove0001","decision":"approve"}`))

	for _, bad := range []struct {
		name   string
		authID string
	}{
		{"missing", ""},
		{"unknown", devices.RandomB16()},
	} {
		req, _ := json.Marshal(map[string]any{
			"vault_id": sr.vaultID, "enforcement_generation": "1",
			"commit_id": devices.RandomB16(), "commit_class": devices.CommitClassHistoricDecision,
			"op_kind": "approval.finish", "relay_name": "approval.finish",
			"auth_id": bad.authID, "ceremony_id": devices.RandomB16(),
			"device_id": sr.deviceKey.deviceID, "device_revocation_version": "1", "global_signout_epoch": "1",
			"passkey_id": pkID, "purpose": "relay.finish:approval.finish",
			"body_sha256": devices.EmptyBodySHA256Hex, "payload_sha256": payload1,
			"expires_at": devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
		})
		if code, resp := e.h.SeamCommitAuthorize(req); code != http.StatusForbidden {
			t.Fatalf("ordinary %s auth_id expected 403, got %d %+v", bad.name, code, resp)
		}
	}
	// Scoped-deny missing/unknown auth_id -> 403 & ZERO Proxy write
	for _, badAuth := range []string{"", devices.RandomB16()} {
		req, _ := json.Marshal(map[string]any{
			"vault_id": sr.vaultID, "enforcement_generation": "1",
			"commit_id": devices.RandomB16(), "auth_id": badAuth,
			"approval_id": "apr_ScopedDeny0001", "ceremony_id": devices.RandomB16(),
			"passkey_id": pkID, "body_sha256": devices.EmptyBodySHA256Hex,
			"payload_sha256": payload1, "expires_at": devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
		})
		if code, resp := e.h.SeamCommitAuthorizeScopedDeny(req); code != http.StatusForbidden {
			t.Fatalf("scoped-deny bad auth expected 403, got %d %+v", code, resp)
		}
	}
	if f1, seq1, cnt1 := readLedgerState(); f1 != f0 || seq1 != seq0 || cnt1 != cnt0 {
		t.Fatalf("refused missing/unknown auth mutated Proxy state: (%s,%s,%d) -> (%s,%s,%d)", f0, seq0, cnt0, f1, seq1, cnt1)
	}

	// Issue REAL approval.finish relay auth and verify mismatched body/ceremony/relay/cross-endpoint all refuse with ZERO write!
	apCerID := devices.RandomB16()
	apAuthID, apBodySHA, apVB := e.issueRelayAuth(sr.vaultID, "approval.finish", apCerID, sr.deviceKey, sr.passkey, nil)
	mkApproveReq := func(commitID, authID, cerID, bodySHA, opKind, relayName, purpose, payload string) []byte {
		m := map[string]any{
			"vault_id": sr.vaultID, "enforcement_generation": "1",
			"commit_id": commitID, "commit_class": devices.CommitClassHistoricDecision,
			"op_kind": opKind, "relay_name": relayName,
			"auth_id": authID, "ceremony_id": cerID,
			"device_id": sr.deviceKey.deviceID, "device_revocation_version": "1", "global_signout_epoch": "1",
			"passkey_id": pkID, "purpose": purpose,
			"body_sha256": bodySHA, "payload_sha256": payload,
			"expires_at": devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
		}
		if apVB != nil {
			m["vault_binding_id"] = *apVB
		}
		b, _ := json.Marshal(m)
		return b
	}
	// Mismatched body_sha256, ceremony_id, and relay_name/op_kind
	if code, _ := e.h.SeamCommitAuthorize(mkApproveReq(devices.RandomB16(), apAuthID, apCerID, devices.SHA256Hex([]byte("wrong")), "approval.finish", "approval.finish", "relay.finish:approval.finish", payload1)); code != http.StatusForbidden {
		t.Fatalf("mismatched body_sha256 expected 403, got %d", code)
	}
	if code, _ := e.h.SeamCommitAuthorize(mkApproveReq(devices.RandomB16(), apAuthID, devices.RandomB16(), apBodySHA, "approval.finish", "approval.finish", "relay.finish:approval.finish", payload1)); code != http.StatusForbidden {
		t.Fatalf("mismatched ceremony_id expected 403, got %d", code)
	}
	if code, _ := e.h.SeamCommitAuthorize(mkApproveReq(devices.RandomB16(), apAuthID, apCerID, apBodySHA, "policy.finish", "policy.finish", "relay.finish:policy.finish", payload1)); code != http.StatusForbidden {
		t.Fatalf("mismatched relay_name/purpose expected 403, got %d", code)
	}
	// Cross-endpoint: ordinary relay auth passed to SeamCommitAuthorizeScopedDeny -> 403
	crossSD, _ := json.Marshal(map[string]any{
		"vault_id": sr.vaultID, "enforcement_generation": "1",
		"commit_id": devices.RandomB16(), "auth_id": apAuthID,
		"approval_id": "apr_ScopedDeny0001", "ceremony_id": apCerID,
		"passkey_id": pkID, "body_sha256": apBodySHA,
		"payload_sha256": payload1, "expires_at": devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
	})
	if code, _ := e.h.SeamCommitAuthorizeScopedDeny(crossSD); code != http.StatusForbidden {
		t.Fatalf("relay auth passed to scoped deny expected 403, got %d", code)
	}
	if f1, seq1, cnt1 := readLedgerState(); f1 != f0 || seq1 != seq0 || cnt1 != cnt0 {
		t.Fatalf("mismatched auth mutated Proxy state: (%s,%s,%d) -> (%s,%s,%d)", f0, seq0, cnt0, f1, seq1, cnt1)
	}

	// Expiry at exact 15s SeamTokenTTL (NOT 2m!) -> 403 auth_id_expired with zero write
	expCerID := devices.RandomB16()
	expAuthID, expBodySHA, _ := e.issueRelayAuth(sr.vaultID, "approval.finish", expCerID, sr.deviceKey, sr.passkey, nil)
	e.clock.Advance(devices.SeamTokenTTL)
	if code, _ := e.h.SeamCommitAuthorize(mkApproveReq(devices.RandomB16(), expAuthID, expCerID, expBodySHA, "approval.finish", "approval.finish", "relay.finish:approval.finish", payload1)); code != http.StatusForbidden {
		t.Fatalf("expired 15s relay auth expected 403, got %d", code)
	}
	if f1, seq1, cnt1 := readLedgerState(); f1 != f0 || seq1 != seq0 || cnt1 != cnt0 {
		t.Fatalf("expired auth mutated Proxy state")
	}

	// Valid approval.finish succeeds and consumes auth_id; reusing consumed auth_id with a new commit_id fails 403 with zero write!
	apCommitID := devices.RandomB16()
	apCerID2 := devices.RandomB16()
	apAuthID2, apBodySHA2, apVB2 := e.issueRelayAuth(sr.vaultID, "approval.finish", apCerID2, sr.deviceKey, sr.passkey, nil)
	apVB = apVB2
	apValidReq := mkApproveReq(apCommitID, apAuthID2, apCerID2, apBodySHA2, "approval.finish", "approval.finish", "relay.finish:approval.finish", payload1)
	if code, resp := e.h.SeamCommitAuthorize(apValidReq); code != http.StatusOK {
		t.Fatalf("valid approval.finish commit failed: %d %+v", code, resp)
	}
	fAfterAp, seqAfterAp, cntAfterAp := readLedgerState()
	if code, _ := e.h.SeamCommitAuthorize(mkApproveReq(devices.RandomB16(), apAuthID2, apCerID2, apBodySHA2, "approval.finish", "approval.finish", "relay.finish:approval.finish", payload1)); code != http.StatusForbidden {
		t.Fatalf("consumed auth_id reuse expected 403, got %d", code)
	}
	if f2, seq2, cnt2 := readLedgerState(); f2 != fAfterAp || seq2 != seqAfterAp || cnt2 != cntAfterAp {
		t.Fatalf("consumed auth_id mutated Proxy state")
	}

	// Valid scoped deny + consumed reuse + cross-endpoint check
	sdCommitID := devices.RandomB16()
	sdCerID := devices.RandomB16()
	sdAuthID, sdBodySHA := e.issueScopedDenyAuth("apr_ScopedDeny0001", sdCerID, sr.passkey)
	// Scoped deny auth passed to ordinary SeamCommitAuthorize -> 403
	if code, _ := e.h.SeamCommitAuthorize(mkApproveReq(devices.RandomB16(), sdAuthID, sdCerID, sdBodySHA, "approval.finish", "approval.finish", "relay.finish:approval.finish", payload1)); code != http.StatusForbidden {
		t.Fatalf("scoped-deny auth passed to ordinary authorize expected 403, got %d", code)
	}
	sdReqMap := map[string]any{
		"vault_id": sr.vaultID, "enforcement_generation": "1",
		"commit_id": sdCommitID, "auth_id": sdAuthID,
		"approval_id": "apr_ScopedDeny0001", "ceremony_id": sdCerID,
		"passkey_id": pkID, "body_sha256": sdBodySHA,
		"payload_sha256": payload1, "expires_at": devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
	}
	sdReq, _ := json.Marshal(sdReqMap)
	if code, resp := e.h.SeamCommitAuthorizeScopedDeny(sdReq); code != http.StatusOK {
		t.Fatalf("valid scoped deny commit failed: %d %+v", code, resp)
	}
	// --- (2) Idempotent retry after unrelated Fence advancement vs changed metadata with SAME payload ---
	// Advance Fence via a Class 2 signin.finish (direct gate.signin_finish path, relay_name: null, first K_ui bind!)
	uiKey := newTestInstallKey(t, devices.DeviceKindBrowser)
	uiBindNonceHash := e.beginUIBind(sr, "1", "1", "1")
	sess1Hash := devices.RandomB32()
	sess1Bind := devices.RandomB16()
	s1TxBind := devices.RandomB16()
	eff1 := devices.SHA256Hex([]byte("c2-signin-1"))
	res1 := devices.SHA256Hex([]byte("c2-res-1"))
	c2Commit1 := devices.RandomB16()
	s1CerID := devices.RandomB16()
	s1ExpS := strconv.FormatInt(e.clock.Now().Add(5*time.Minute).Unix(), 10)
	s1MAC := e.signSigninCeremonyMAC(s1CerID, s1ExpS, uiKey.deviceID, uiBindNonceHash)
	e.relay.nextTxBindID = s1TxBind
	s1AuthID, _, s1VB := e.issueRelayAuth(sr.vaultID, "signin.finish", s1CerID, sr.deviceKey, sr.passkey, map[string]any{
		"expires_at_s": s1ExpS, "gate_ceremony_mac": s1MAC,
		"ui_device_id": uiKey.deviceID, "ui_bind_nonce_hash": uiBindNonceHash,
	})
	s1Code := e.relay.lastCode
	s1CodeSum := sha256.Sum256([]byte(s1Code))
	s1Handoff := devices.HandoffBindingID(s1CerID, devices.EncodeB64u(s1CodeSum[:]), s1TxBind)
	s1RawBody := `{"ceremony_id":"` + s1CerID + `","code":"` + s1Code + `"}`
	s1BodySHA := devices.BodySHA256Hex([]byte(s1RawBody))
	s1Proof := uiKey.signBrowserSigninFinishHeader(t, e, sr.vaultID, "1", s1Handoff, s1BodySHA, e.clock.Now())
	c2Req1Map := map[string]any{
		"vault_id": sr.vaultID, "enforcement_generation": "1",
		"commit_id": c2Commit1, "commit_class": devices.CommitClassLivePublication,
		"op_kind": "signin.finish", "relay_name": nil,
		"auth_id": s1AuthID, "ceremony_id": s1CerID,
		"device_id": sr.deviceKey.deviceID, "device_revocation_version": "1", "global_signout_epoch": "1",
		"passkey_id": pkID, "purpose": "gate.signin_finish",
		"body_sha256":    s1BodySHA,
		"payload_sha256": eff1, "result_sha256": res1,
		"session_binding_id": sess1Bind, "session_hash": sess1Hash,
		"ui_device_id": uiKey.deviceID, "ui_device_public_key": uiKey.pubB64, "ui_bind_nonce_hash": uiBindNonceHash,
		"proof_header": s1Proof, "signin_tx_binding_id": s1TxBind, "handoff_binding_id": s1Handoff, "request_body": s1RawBody,
		"expires_at": devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
	}
	if s1VB != nil {
		c2Req1Map["vault_binding_id"] = *s1VB
	}
	c2Req1, _ := json.Marshal(c2Req1Map)
	if code, resp := e.h.SeamCommitAuthorize(c2Req1); code != http.StatusOK {
		t.Fatalf("direct gate.signin_finish commit failed: %d %+v", code, resp)
	}
	// Genuine retry of earlier approval.finish & scoped_deny AFTER unrelated Fence advancement -> 200 with NEW witness_hash & exact original fields!
	curFence, _ := e.fence.Read()
	retryCode, retryResp := e.h.SeamCommitAuthorize(apValidReq)
	if retryCode != http.StatusOK {
		t.Fatalf("genuine approval retry after Fence advance failed: %d %+v", retryCode, retryResp)
	}
	retryRaw, _ := json.Marshal(retryResp)
	var retryMap map[string]any
	_ = json.Unmarshal(retryRaw, &retryMap)
	if retryMap["current_witness_hash"] != curFence.WitnessHash || retryMap["auth_id"] != apAuthID2 || retryMap["ceremony_id"] != apCerID2 {
		t.Fatalf("genuine retry receipt fields mismatch: %+v", retryMap)
	}
	sdRetryCode, sdRetryResp := e.h.SeamCommitAuthorizeScopedDeny(sdReq)
	if sdRetryCode != http.StatusOK {
		t.Fatalf("genuine scoped-deny retry after Fence advance failed: %d %+v", sdRetryCode, sdRetryResp)
	}
	sdRetryRaw, _ := json.Marshal(sdRetryResp)
	var sdRetryMap map[string]any
	_ = json.Unmarshal(sdRetryRaw, &sdRetryMap)
	if sdRetryMap["current_witness_hash"] != curFence.WitnessHash || sdRetryMap["approval_id"] != "apr_ScopedDeny0001" {
		t.Fatalf("genuine scoped-deny retry mismatch: %+v", sdRetryMap)
	}
	// Changed metadata with SAME commit_id & SAME payload_sha256 MUST fail 409 commit_conflict (no re-signing caller fields)!
	if code, _ := e.h.SeamCommitAuthorize(mkApproveReq(apCommitID, devices.RandomB16(), apCerID2, apBodySHA2, "approval.finish", "approval.finish", "relay.finish:approval.finish", payload1)); code != http.StatusConflict {
		t.Fatalf("retry with changed auth_id expected 409, got %d", code)
	}
	if code, _ := e.h.SeamCommitAuthorize(mkApproveReq(apCommitID, apAuthID2, devices.RandomB16(), apBodySHA2, "approval.finish", "approval.finish", "relay.finish:approval.finish", payload1)); code != http.StatusConflict {
		t.Fatalf("retry with changed ceremony_id expected 409, got %d", code)
	}
	sdBadAppr := map[string]any{
		"vault_id": sr.vaultID, "enforcement_generation": "1",
		"commit_id": sdCommitID, "auth_id": sdAuthID,
		"approval_id": "apr_OtherAppr00002", "ceremony_id": sdCerID,
		"passkey_id": pkID, "body_sha256": sdBodySHA,
		"payload_sha256": payload1, "expires_at": devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
	}
	sdBadApprBytes, _ := json.Marshal(sdBadAppr)
	if code, _ := e.h.SeamCommitAuthorizeScopedDeny(sdBadApprBytes); code != http.StatusConflict {
		t.Fatalf("scoped-deny retry with changed approval_id expected 409, got %d", code)
	}

	// --- (1b) Direct Class 2 gate.push_write requires live unused SeamAuthorizeRequest decision_id ---
	pushReqBad, _ := json.Marshal(map[string]any{
		"vault_id": sr.vaultID, "enforcement_generation": "1",
		"commit_id": devices.RandomB16(), "commit_class": devices.CommitClassLivePublication,
		"op_kind": "push.subscribe", "relay_name": nil,
		"auth_id": devices.RandomB16(), "ceremony_id": devices.RandomB16(),
		"device_id": sr.deviceKey.deviceID, "device_revocation_version": "1", "global_signout_epoch": "1",
		"passkey_id": pkID, "purpose": "gate.push_write",
		"body_sha256":        devices.SHA256Hex([]byte("push-sub")),
		"payload_sha256":     devices.SHA256Hex([]byte("push-eff")),
		"result_sha256":      devices.SHA256Hex([]byte("push-res")),
		"session_binding_id": sess1Bind, "session_hash": sess1Hash,
		"expires_at": devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
	})
	if code, _ := e.h.SeamCommitAuthorize(pushReqBad); code != http.StatusForbidden {
		t.Fatalf("gate.push_write with unknown decision_id expected 403, got %d", code)
	}
	pushBodySHA := devices.SHA256Hex([]byte("push-sub"))
	pushDigest := devices.BuildRequestDigest(http.MethodPost, "/api/push/subscribe", pushBodySHA)
	pushProof := uiKey.signGateHTTPHeader(t, e, "gate.push_write", sr.vaultID, "1", "1", "1", sess1Bind, http.MethodPost, "/api/push/subscribe", pushBodySHA, e.clock.Now())
	arReq, _ := json.Marshal(map[string]any{
		"vault_id": sr.vaultID, "enforcement_generation": "1",
		"device_id": sr.deviceKey.deviceID, "device_revocation_version": "1", "global_signout_epoch": "1",
		"passkey_id": pkID, "session_hash": sess1Hash, "session_binding_id": sess1Bind,
		"purpose": "gate.push_write", "request_digest": pushDigest, "proof_header": pushProof,
	})
	arCode, arResp := e.h.SeamAuthorizeRequest(arReq)
	if arCode != http.StatusOK {
		t.Fatalf("SeamAuthorizeRequest gate.push_write failed: %d %+v", arCode, arResp)
	}
	arRaw, _ := json.Marshal(arResp)
	var arOut struct {
		DecisionID string `json:"decision_id"`
	}
	_ = json.Unmarshal(arRaw, &arOut)
	pushReqOK, _ := json.Marshal(map[string]any{
		"vault_id": sr.vaultID, "enforcement_generation": "1",
		"commit_id": devices.RandomB16(), "commit_class": devices.CommitClassLivePublication,
		"op_kind": "push.subscribe", "relay_name": nil,
		"auth_id": arOut.DecisionID, "ceremony_id": devices.RandomB16(),
		"device_id": sr.deviceKey.deviceID, "device_revocation_version": "1", "global_signout_epoch": "1",
		"passkey_id": pkID, "purpose": "gate.push_write",
		"body_sha256":        pushBodySHA,
		"payload_sha256":     devices.SHA256Hex([]byte("push-eff")),
		"result_sha256":      devices.SHA256Hex([]byte("push-res")),
		"session_binding_id": sess1Bind, "session_hash": sess1Hash,
		"expires_at": devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
	})
	if code, resp := e.h.SeamCommitAuthorize(pushReqOK); code != http.StatusOK {
		t.Fatalf("gate.push_write with live decision_id failed: %d %+v", code, resp)
	}

	// --- (4) SeamCheckLiveCommit requires original persisted (session_hash, session_binding_id), refusing substituted live session ---
	// Commit a 2nd signin.finish superseding live session with (sess2Hash, sess2Bind) using already-bound K_ui!
	sess2Hash := devices.RandomB32()
	sess2Bind := devices.RandomB16()
	s2TxBind := devices.RandomB16()
	eff2 := devices.SHA256Hex([]byte("c2-signin-2"))
	res2 := devices.SHA256Hex([]byte("c2-res-2"))
	c2Commit2 := devices.RandomB16()
	s2CerID := devices.RandomB16()
	s2ExpS := strconv.FormatInt(e.clock.Now().Add(5*time.Minute).Unix(), 10)
	s2MAC := e.signSigninCeremonyMAC(s2CerID, s2ExpS, uiKey.deviceID, "")
	e.relay.nextTxBindID = s2TxBind
	s2AuthID, _, s2VB := e.issueRelayAuth(sr.vaultID, "signin.finish", s2CerID, sr.deviceKey, sr.passkey, map[string]any{
		"expires_at_s": s2ExpS, "gate_ceremony_mac": s2MAC,
		"ui_device_id": uiKey.deviceID, "ui_bind_nonce_hash": "",
	})
	s2Code := e.relay.lastCode
	s2CodeSum := sha256.Sum256([]byte(s2Code))
	s2Handoff := devices.HandoffBindingID(s2CerID, devices.EncodeB64u(s2CodeSum[:]), s2TxBind)
	s2RawBody := `{"ceremony_id":"` + s2CerID + `","code":"` + s2Code + `"}`
	s2BodySHA := devices.BodySHA256Hex([]byte(s2RawBody))
	s2Proof := uiKey.signBrowserSigninFinishHeader(t, e, sr.vaultID, "1", s2Handoff, s2BodySHA, e.clock.Now())
	c2Req2Map := map[string]any{
		"vault_id": sr.vaultID, "enforcement_generation": "1",
		"commit_id": c2Commit2, "commit_class": devices.CommitClassLivePublication,
		"op_kind": "signin.finish", "relay_name": nil,
		"auth_id": s2AuthID, "ceremony_id": s2CerID,
		"device_id": sr.deviceKey.deviceID, "device_revocation_version": "1", "global_signout_epoch": "1",
		"passkey_id": pkID, "purpose": "gate.signin_finish",
		"body_sha256":    s2BodySHA,
		"payload_sha256": eff2, "result_sha256": res2,
		"session_binding_id": sess2Bind, "session_hash": sess2Hash,
		"ui_device_id": uiKey.deviceID, "proof_header": s2Proof, "signin_tx_binding_id": s2TxBind, "handoff_binding_id": s2Handoff, "request_body": s2RawBody,
		"expires_at": devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
	}
	if s2VB != nil {
		c2Req2Map["vault_binding_id"] = *s2VB
	}
	c2Req2, _ := json.Marshal(c2Req2Map)
	if code, resp := e.h.SeamCommitAuthorize(c2Req2); code != http.StatusOK {
		t.Fatalf("2nd signin.finish failed: %d %+v", code, resp)
	}
	// Trying to mint Class2PublishAllow for commit #1 using commit #1's exact digests BUT live session #2 MUST fail 403!
	clcSubstituted, _ := json.Marshal(map[string]any{
		"vault_id": sr.vaultID, "commit_id": c2Commit1, "commit_seq": "3",
		"commit_class": devices.CommitClassLivePublication, "op_kind": "signin.finish",
		"staged_row_id": devices.RandomB16(), "staged_row_version": "1",
		"effect_digest": eff1, "result_sha256": res1,
		"session_hash": sess2Hash, "session_binding_id": sess2Bind,
		"passkey_id": pkID, "device_id": sr.deviceKey.deviceID,
		"device_revocation_version": "1", "global_signout_epoch": "1", "enforcement_generation": "1",
	})
	if code, resp := e.h.SeamCheckLiveCommit(clcSubstituted); code != http.StatusForbidden {
		t.Fatalf("check-live-commit with substituted live session expected 403, got %d %+v", code, resp)
	}
	// Genuine original-binding positive control on commit #2 (seq 5) succeeds 200!
	clcOriginalOK, _ := json.Marshal(map[string]any{
		"vault_id": sr.vaultID, "commit_id": c2Commit2, "commit_seq": "5",
		"commit_class": devices.CommitClassLivePublication, "op_kind": "signin.finish",
		"staged_row_id": devices.RandomB16(), "staged_row_version": "1",
		"effect_digest": eff2, "result_sha256": res2,
		"session_hash": sess2Hash, "session_binding_id": sess2Bind,
		"passkey_id": pkID, "device_id": sr.deviceKey.deviceID,
		"device_revocation_version": "1", "global_signout_epoch": "1", "enforcement_generation": "1",
	})
	if code, resp := e.h.SeamCheckLiveCommit(clcOriginalOK); code != http.StatusOK {
		t.Fatalf("check-live-commit original-binding control expected 200, got %d %+v", code, resp)
	}

	// --- (3) SeamCommitAbortIfAbsent checks expected_current_generation + class/op BEFORE CAS (ZERO Proxy mutation on refusal) ---
	fBeforeAbort, seqBeforeAbort, cntBeforeAbort := readLedgerState()
	// Stale/wrong generation ("2" while live Fence is "1") -> 409 with ZERO Proxy mutation!
	abortWrongGen, _ := json.Marshal(map[string]any{
		"vault_id": sr.vaultID, "commit_id": devices.RandomB16(),
		"commit_class": devices.CommitClassHistoricDecision, "op_kind": "approval.finish",
		"expected_current_generation": "2", "request_nonce": devices.RandomB16(),
	})
	if code, _ := e.h.SeamCommitAbortIfAbsent(abortWrongGen); code != http.StatusConflict {
		t.Fatalf("abort with wrong expected_current_generation expected 409, got %d", code)
	}
	// Unsupported (commit_class, op_kind) -> 400 with ZERO Proxy mutation!
	abortBadOp, _ := json.Marshal(map[string]any{
		"vault_id": sr.vaultID, "commit_id": devices.RandomB16(),
		"commit_class": devices.CommitClassLivePublication, "op_kind": "approval.finish",
		"expected_current_generation": "1", "request_nonce": devices.RandomB16(),
	})
	if code, _ := e.h.SeamCommitAbortIfAbsent(abortBadOp); code != http.StatusBadRequest {
		t.Fatalf("abort with unsupported class/op expected 400, got %d", code)
	}
	// Existing commit with mismatched op_kind -> 409 commit_conflict with ZERO Proxy mutation!
	abortWrongExistOp, _ := json.Marshal(map[string]any{
		"vault_id": sr.vaultID, "commit_id": apCommitID,
		"commit_class": devices.CommitClassHistoricDecision, "op_kind": "policy.finish",
		"expected_current_generation": "1", "request_nonce": devices.RandomB16(),
	})
	if code, _ := e.h.SeamCommitAbortIfAbsent(abortWrongExistOp); code != http.StatusConflict {
		t.Fatalf("abort existing commit with mismatched op_kind expected 409, got %d", code)
	}
	if fA, seqA, cntA := readLedgerState(); fA != fBeforeAbort || seqA != seqBeforeAbort || cntA != cntBeforeAbort {
		t.Fatalf("refused commit-abort-if-absent mutated Proxy state: (%s,%s,%d) -> (%s,%s,%d)", fBeforeAbort, seqBeforeAbort, cntBeforeAbort, fA, seqA, cntA)
	}
	// Genuine fresh abort at current gen "1" succeeds!
	freshAbortNonce := devices.RandomB16()
	abortFreshOK, _ := json.Marshal(map[string]any{
		"vault_id": sr.vaultID, "commit_id": devices.RandomB16(),
		"commit_class": devices.CommitClassHistoricDecision, "op_kind": "policy.finish",
		"expected_current_generation": "1", "request_nonce": freshAbortNonce,
	})
	if code, resp := e.h.SeamCommitAbortIfAbsent(abortFreshOK); code != http.StatusOK {
		t.Fatalf("genuine fresh abort expected 200, got %d %+v", code, resp)
	}
	// Also verify missing auth_id on a REVOKED device writes ZERO tombstone!
	fAct := map[string]any{
		"kind": admin.KindDeviceForget, "vault_id": sr.vaultID,
		"device_id": sr.deviceKey.deviceID, "operation_id": devices.RandomB16(),
	}
	fCanon, fNonce, fCh := e.issueChallenge(fAct)
	if rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action": json.RawMessage(fCanon), "nonce": webauthn.Base64URL(fNonce), "assertion": e.mustAssert(sr.passkey, fCh),
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("device.forget failed: %d %s", rec.Code, rec.Body.String())
	}
	fRev, seqRev, cntRev := readLedgerState()
	if code, _ := e.h.SeamCommitAuthorize(mkApproveReq(devices.RandomB16(), "", devices.RandomB16(), devices.EmptyBodySHA256Hex, "approval.finish", "approval.finish", "relay.finish:approval.finish", payload1)); code != http.StatusForbidden {
		t.Fatalf("missing auth_id on revoked device expected 403 (not tombstone), got %d", code)
	}
	if fR2, seqR2, cntR2 := readLedgerState(); fR2 != fRev || seqR2 != seqRev || cntR2 != cntRev {
		t.Fatalf("missing auth_id on revoked device wrote unexpected tombstone: (%s,%s,%d) -> (%s,%s,%d)", fRev, seqRev, cntRev, fR2, seqR2, cntR2)
	}
}

// TestR21LegacyEnforcedMutationsAndLockedDefensesAndCrashRecovery proves legacy
// state.json-mutating actions witness cleanly via write-ahead mutation-intent.json:
// vault.unlock, passkey.add, credential.put, locked unfenced approves-only passkey.remove,
// locked unfenced security.cancel, overlay-only rollback detection, and crash recovery before Fence CAS.
func TestR21LegacyEnforcedMutationsAndLockedDefensesAndCrashRecovery(t *testing.T) {
	t.Parallel()
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()

	// 1. vault.unlock advances Fence cleanly without self-fencing!
	e.unlockVault(sr)
	f1, err := e.fence.Read()
	if err != nil || f1.EnforcementMode != devices.ModeEnforced || f1.FenceSeq != "2" {
		t.Fatalf("after vault.unlock expected enforced fence_seq=2, got %+v err=%v", f1, err)
	}

	// 2. passkey.add (approves-only pk2) -> advances Fence and updates ActivePasskeyIDs + ActivePasskeyVerifiers!
	pk2, reg2, err := e.auth.Register(softpasskey.NewPRFSalt())
	if err != nil {
		t.Fatal(err)
	}
	addPK2Act := map[string]any{
		"kind":          admin.KindPasskeyAdd,
		"credential_id": webauthn.Base64URL(pk2.ID),
		"name":          "Approves Only",
		"public_key":    webauthn.Base64URL(reg2.PublicKey),
		"alg":           reg2.Alg,
	}
	cAdd2, nAdd2, chAdd2 := e.issueChallenge(addPK2Act)
	poss2 := e.mustAssert(pk2, chAdd2)
	recAdd2 := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(cAdd2),
		"nonce":        webauthn.Base64URL(nAdd2),
		"assertion":    e.mustAssert(sr.passkey, chAdd2),
		"registration": reg2,
		"possession":   poss2,
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindPasskeyAdd, sr.vaultID, cAdd2, nAdd2, e.clock.Now()),
	}, nil)
	if recAdd2.Code != http.StatusOK {
		t.Fatalf("passkey.add approves-only failed: %d %s", recAdd2.Code, recAdd2.Body.String())
	}
	f2, _ := e.fence.Read()
	if len(f2.ActivePasskeyIDs) != 2 || len(f2.ActivePasskeyVerifiers) != 2 {
		t.Fatalf("expected 2 active passkeys in external fence after passkey.add, got %+v", f2.ActivePasskeyIDs)
	}

	// 3. passkey.add (second unlocking passkey pk3) so we can queue a delayed removal and cancel it while locked!
	salt3 := softpasskey.NewPRFSalt()
	pk3, reg3, err := e.auth.Register(salt3)
	if err != nil {
		t.Fatal(err)
	}
	wrapped3, err := softpasskey.WrapWithPRF(pk3.PRF(salt3), sr.vaultKey)
	if err != nil {
		t.Fatal(err)
	}
	addPK3Act := map[string]any{
		"kind":              admin.KindPasskeyAdd,
		"credential_id":     webauthn.Base64URL(pk3.ID),
		"name":              "Backup Unlocker",
		"public_key":        webauthn.Base64URL(reg3.PublicKey),
		"alg":               reg3.Alg,
		"prf_salt":          webauthn.Base64URL(salt3),
		"wrapped_vault_key": webauthn.Base64URL(wrapped3),
	}
	cAdd3, nAdd3, chAdd3 := e.issueChallenge(addPK3Act)
	poss3 := e.mustAssert(pk3, chAdd3)
	recAdd3 := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(cAdd3),
		"nonce":        webauthn.Base64URL(nAdd3),
		"assertion":    e.mustAssert(sr.passkey, chAdd3),
		"registration": reg3,
		"possession":   poss3,
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindPasskeyAdd, sr.vaultID, cAdd3, nAdd3, e.clock.Now()),
	}, nil)
	if recAdd3.Code != http.StatusOK {
		t.Fatalf("passkey.add unlocking pk3 failed: %d %s", recAdd3.Code, recAdd3.Body.String())
	}

	// 4. credential.put advances Fence cleanly!
	ct, err := vault.SealCredential(sr.vaultKey, "cred-1", []byte("ghp_r21_secret_value"))
	if err != nil {
		t.Fatal(err)
	}
	putAct := credentialPut("cred-1", ct)
	cPut, nPut, chPut := e.issueChallenge(putAct)
	recPut := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(cPut),
		"nonce":        webauthn.Base64URL(nPut),
		"assertion":    e.mustAssert(sr.passkey, chPut),
		"ciphertext":   webauthn.Base64URL(ct),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindCredentialPut, sr.vaultID, cPut, nPut, e.clock.Now()),
	}, nil)
	if recPut.Code != http.StatusOK {
		t.Fatalf("credential.put failed: %d %s", recPut.Code, recPut.Body.String())
	}

	// 5. Queue a delayed removal of unlocking pk3 (creates a pending SecurityChange)
	remPK3Act := map[string]any{
		"kind":          admin.KindPasskeyRemove,
		"credential_id": webauthn.Base64URL(pk3.ID),
	}
	cRem3, nRem3, chRem3 := e.issueChallenge(remPK3Act)
	recRem3 := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":    json.RawMessage(cRem3),
		"nonce":     webauthn.Base64URL(nRem3),
		"assertion": e.mustAssert(sr.passkey, chRem3),
	}, nil)
	if recRem3.Code != http.StatusOK {
		t.Fatalf("delayed passkey.remove of pk3 failed: %d %s", recRem3.Code, recRem3.Body.String())
	}
	var rem3Out struct {
		Pending *struct {
			ID webauthn.Base64URL `json:"id"`
		} `json:"pending"`
	}
	_ = json.Unmarshal(recRem3.Body.Bytes(), &rem3Out)
	if rem3Out.Pending == nil || len(rem3Out.Pending.ID) == 0 {
		t.Fatalf("expected pending security change for unlocking passkey removal, got %s", recRem3.Body.String())
	}

	// 6. Lock the Vault (no state.json write, Fence remains synchronized!)
	lockAct := map[string]any{"kind": admin.KindVaultLock}
	cLock, nLock, chLock := e.issueChallenge(lockAct)
	recLock := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":    json.RawMessage(cLock),
		"nonce":     webauthn.Base64URL(nLock),
		"assertion": e.mustAssert(sr.passkey, chLock),
	}, nil)
	if recLock.Code != http.StatusOK {
		t.Fatalf("vault.lock failed: %d %s", recLock.Code, recLock.Body.String())
	}

	// 7. Locked unfenced approves-only passkey.remove (pk2) -> advances LockedDefensesSHA256 & drops pk2 from external Fence!
	remPK2Act := map[string]any{
		"kind":          admin.KindPasskeyRemove,
		"credential_id": webauthn.Base64URL(pk2.ID),
	}
	cRem2, nRem2, chRem2 := e.issueChallenge(remPK2Act)
	recRem2 := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":    json.RawMessage(cRem2),
		"nonce":     webauthn.Base64URL(nRem2),
		"assertion": e.mustAssert(sr.passkey, chRem2),
	}, nil)
	if recRem2.Code != http.StatusOK {
		t.Fatalf("locked unfenced approves-only passkey.remove failed: %d %s", recRem2.Code, recRem2.Body.String())
	}
	fAfterRem2, _ := e.fence.Read()
	pk2B64 := devices.EncodeB64u(pk2.ID)
	for _, id := range fAfterRem2.ActivePasskeyIDs {
		if id == pk2B64 {
			t.Fatalf("locked approves-only passkey.remove did not drop pk2 from Fence.ActivePasskeyIDs")
		}
	}

	// Save state.json BEFORE locked security.cancel to prove overlay-only rollback detection!
	statePreCancel, err := os.ReadFile(filepath.Join(e.dataDir, store.FileName))
	if err != nil {
		t.Fatal(err)
	}

	// 8. Locked unfenced security.cancel -> appends to SignedWhileLocked & advances LockedDefensesSHA256 in Fence!
	cancelAct := map[string]any{
		"kind": admin.KindSecurityCancel,
		"id":   rem3Out.Pending.ID,
	}
	cCan, nCan, chCan := e.issueChallenge(cancelAct)
	recCan := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":    json.RawMessage(cCan),
		"nonce":     webauthn.Base64URL(nCan),
		"assertion": e.mustAssert(sr.passkey, chCan),
	}, nil)
	if recCan.Code != http.StatusOK {
		t.Fatalf("locked unfenced security.cancel failed: %d %s", recCan.Code, recCan.Body.String())
	}
	fAfterCan, _ := e.fence.Read()
	if fAfterCan.LockedDefensesSHA256 == fAfterRem2.LockedDefensesSHA256 {
		t.Fatalf("locked security.cancel must advance LockedDefensesSHA256")
	}
	statePostCancel, err := os.ReadFile(filepath.Join(e.dataDir, store.FileName))
	if err != nil {
		t.Fatal(err)
	}

	// Overlay-only rollback: revert ONLY state.json (same VaultStateSHA256, stale SignedWhileLocked!) -> boots FENCED!
	if err := os.WriteFile(filepath.Join(e.dataDir, store.FileName), statePreCancel, 0o600); err != nil {
		t.Fatal(err)
	}
	e.open(nil)
	hRoll := e.doJSON(http.MethodGet, "/v1/health", nil, nil)
	if !bytes.Contains(hRoll.Body.Bytes(), []byte(`"mode":"fenced"`)) {
		t.Fatalf("overlay-only SignedWhileLocked rollback MUST boot fenced, got %d %s", hRoll.Code, hRoll.Body.String())
	}
	// Restore post-cancel state.json -> boots enforced cleanly!
	if err := os.WriteFile(filepath.Join(e.dataDir, store.FileName), statePostCancel, 0o600); err != nil {
		t.Fatal(err)
	}
	e.open(nil)
	hOK := e.doJSON(http.MethodGet, "/v1/health", nil, nil)
	if !bytes.Contains(hOK.Body.Bytes(), []byte(`"mode":"enforced"`)) {
		t.Fatalf("restored post-cancel state expected enforced, got %d %s", hOK.Code, hOK.Body.String())
	}

	// 9. Write-ahead mutation-intent.json crash recovery on legacy vault.unlock:
	// Inject crash right before external Fence CAS -> 503 fence_uncertain, then clean reboot finishes CAS!
	fBeforeCrash, _ := e.fence.Read()
	e.open(&admin.R21TestHooks{
		OnAmbiguousCAS: func() error { return errors.New("simulated crash before legacy Fence CAS") },
	})
	unlockAct := map[string]any{"kind": admin.KindVaultUnlock, "duration_s": 3600}
	cU, nU, chU := e.issueChallenge(unlockAct)
	recU := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(cU),
		"nonce":        webauthn.Base64URL(nU),
		"assertion":    e.mustAssert(sr.passkey, chU),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindVaultUnlock, sr.vaultID, cU, nU, e.clock.Now()),
		"vault_key":    webauthn.Base64URL(sr.vaultKey),
	}, nil)
	if recU.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 fence_uncertain on simulated crash before CAS, got %d %s", recU.Code, recU.Body.String())
	}
	if _, err := os.Stat(filepath.Join(e.dataDir, devices.MutationIntent)); err != nil {
		t.Fatalf("expected write-ahead mutation-intent.json preserved on crash before CAS: %v", err)
	}
	// Reboot cleanly -> reconcileStartup executes StartupCompleteCAS and clears mutation-intent.json!
	e.open(nil)
	hRecov := e.doJSON(http.MethodGet, "/v1/health", nil, nil)
	if !bytes.Contains(hRecov.Body.Bytes(), []byte(`"mode":"enforced"`)) {
		t.Fatalf("reboot after legacy write-ahead intent crash expected enforced, got %d %s", hRecov.Code, hRecov.Body.String())
	}
	fAfterRecov, _ := e.fence.Read()
	if fAfterRecov.FenceSeq == fBeforeCrash.FenceSeq {
		t.Fatalf("expected FenceSeq to advance on StartupCompleteCAS, stayed %s", fAfterRecov.FenceSeq)
	}
	if _, err := os.Stat(filepath.Join(e.dataDir, devices.MutationIntent)); !os.IsNotExist(err) {
		t.Fatalf("mutation-intent.json must be removed after StartupCompleteCAS")
	}
}

// TestR21CorruptFenceRefusedAndStagedBootstrapCrashRecovery verifies Security #1:
// (1) corrupt external Fence on startup fails closed leaving corrupt Fence & local stores untouched (zero overwrite!);
// (2) legitimate legacy staged migration writes staged.bootstrap intent BEFORE devices.json and recovers cleanly after crash!
func TestR21CorruptFenceRefusedAndStagedBootstrapCrashRecovery(t *testing.T) {
	t.Parallel()
	// Helper to build a legacy pre-R21 dataDir with state.json ONLY (no devices.json, no fence.json)
	makeLegacyDir := func() (*r21Env, []byte) {
		e := newR21Env(t, nil)
		// Create valid legacy state.json directly via store.Open
		vk := make([]byte, vault.KeySize)
		_, _ = rand.Read(vk)
		vc, err := vault.SealVaultCheck(vk)
		if err != nil {
			t.Fatal(err)
		}
		salt := softpasskey.NewPRFSalt()
		pk, reg, err := e.auth.Register(salt)
		if err != nil {
			t.Fatal(err)
		}
		wrapped, err := softpasskey.WrapWithPRF(pk.PRF(salt), vk)
		if err != nil {
			t.Fatal(err)
		}
		macKey, err := vault.NewMACKey(vk)
		if err != nil {
			t.Fatal(err)
		}
		defer macKey.Clear()
		st, err := store.Open(e.dataDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Update(func(s *store.State) error {
			s.VaultCheck = vc
			p := store.Passkey{
				CredentialID:    pk.ID,
				Name:            "Legacy Primary",
				PublicKey:       reg.PublicKey,
				Alg:             reg.Alg,
				PRFSalt:         salt,
				WrappedVaultKey: wrapped,
				CreatedAt:       e.clock.Now(),
			}
			msg, merr := p.MACMessage()
			if merr != nil {
				return merr
			}
			mac, merr := macKey.RecordMAC(msg)
			if merr != nil {
				return merr
			}
			p.MAC = mac
			s.Passkeys = []store.Passkey{p}
			return s.Seal(macKey)
		}); err != nil {
			t.Fatal(err)
		}
		origState, _ := os.ReadFile(filepath.Join(e.dataDir, store.FileName))
		return e, origState
	}

	// (1) Corrupt pre-existing external Fence -> MUST fail closed fenced, leaving corrupt Fence & local stores byte-identical!
	eCorrupt, origState := makeLegacyDir()
	corruptBytes := []byte(`{"v":1, CORRUPT_FENCE_BYTES`)
	if err := os.WriteFile(eCorrupt.fencePath, corruptBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	eCorrupt.open(nil)
	hCorrupt := eCorrupt.doJSON(http.MethodGet, "/v1/health", nil, nil)
	if !bytes.Contains(hCorrupt.Body.Bytes(), []byte(`"mode":"fenced"`)) {
		t.Fatalf("corrupt external fence MUST boot fenced, got %d %s", hCorrupt.Code, hCorrupt.Body.String())
	}
	gotFence, _ := os.ReadFile(eCorrupt.fencePath)
	if !bytes.Equal(gotFence, corruptBytes) {
		t.Fatalf("corrupt external fence was modified or overwritten! got %q", string(gotFence))
	}
	if _, err := os.Stat(filepath.Join(eCorrupt.dataDir, devices.DevicesStoreFile)); !os.IsNotExist(err) {
		t.Fatalf("corrupt external fence MUST NOT write devices.json")
	}
	gotState, _ := os.ReadFile(filepath.Join(eCorrupt.dataDir, store.FileName))
	if !bytes.Equal(gotState, origState) {
		t.Fatalf("corrupt external fence MUST NOT modify state.json")
	}

	// (2) Legitimate legacy staged migration interrupted AFTER WriteDevicesFile BEFORE Fence CAS -> recovers cleanly!
	eStaged, _ := makeLegacyDir()
	// Open directly with admin.New so we can catch the injected AfterSetupDevices crash error cleanly
	ff, err := devices.OpenFileFence(eStaged.dataDir, eStaged.fencePath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(eStaged.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	al, err := audit.Open(filepath.Join(eStaged.dataDir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	caObj, _ := loadAdminTestCA(t, eStaged.dataDir, eStaged.clock.Now)
	v := vault.New(st.Snapshot().VaultCheck, eStaged.clock, nil)
	_, err = admin.New(admin.Options{
		Store: st, Vault: v, Audit: al,
		RelyingParty: webauthn.RelyingParty{ID: eStaged.rpID, Origin: eStaged.vaultOrigin},
		UIOrigin:     eStaged.uiOrigin, CA: caObj, ReadCookieKey: eStaged.readCookieK,
		Now: eStaged.clock.Now, Logger: slog.New(slog.NewJSONHandler(eStaged.logs, nil)),
		DataDir: eStaged.dataDir, Fence: ff, DeviceMetaKey: eStaged.metaKey,
		SeamSecret: eStaged.seamSecret, AdmissionKey: eStaged.admissionKey,
		VaultOrigin: eStaged.vaultOrigin, VaultRPID: eStaged.rpID,
		DeviceHooks: &admin.R21TestHooks{AfterSetupDevices: errors.New("simulated crash before staged CAS")},
	})
	_ = al.Close()
	if err == nil {
		t.Fatal("expected simulated crash error after staged WriteDevicesFile")
	}
	// Verify staged.bootstrap intent + devices.json exist while fence.json still does NOT exist
	mi, miErr := devices.ReadIntentFile(eStaged.dataDir, devices.MutationIntent)
	if miErr != nil || mi.OpKind != "staged.bootstrap" {
		t.Fatalf("expected staged.bootstrap mutation-intent.json on disk, got %+v err=%v", mi, miErr)
	}
	if _, err := os.Stat(eStaged.fencePath); !os.IsNotExist(err) {
		t.Fatalf("fence.json should not exist yet before staged CAS")
	}
	// Reboot cleanly -> StartupCompleteCAS commits staged gen 0 Fence and deletes mutation-intent.json!
	eStaged.open(nil)
	hStaged := eStaged.doJSON(http.MethodGet, "/v1/health", nil, nil)
	if !bytes.Contains(hStaged.Body.Bytes(), []byte(`"mode":"staged"`)) || !bytes.Contains(hStaged.Body.Bytes(), []byte(`"enforcement_generation":"0"`)) {
		t.Fatalf("expected recovered staged mode gen 0, got %d %s", hStaged.Code, hStaged.Body.String())
	}
	fStaged, err := eStaged.fence.Read()
	if err != nil || fStaged.EnforcementMode != devices.ModeStaged || fStaged.EnforcementGeneration != "0" || fStaged.FenceSeq != "1" {
		t.Fatalf("unexpected staged external fence after crash recovery: %+v err=%v", fStaged, err)
	}
	if _, err := os.Stat(filepath.Join(eStaged.dataDir, devices.MutationIntent)); !os.IsNotExist(err) {
		t.Fatalf("staged.bootstrap mutation-intent.json must be removed after recovery")
	}
}

// TestR21PostResetRestartAtSPlus1AndFencedDefensePrechecksAndCooldownDedup proves:
// (1) appendFencedDefenseLocked validates superseded epoch & bad stop_target_binding BEFORE nonce redemption and audit append;
// (2) vaultResetEnroll deduplicates PasskeyCooldowns by PasskeyID keeping max CooldownUntil;
// (3) Restarting Proxy after a post-reset mutation at fence_seq = S+1 boots cleanly unfenced (head.GenesisFenceSeq archive check);
// (4) Gen-1 -> Gen-2 retained commit retry conflict (409) and retained gen-1 gap replay with 1->2 GenerationBoundary.
func TestR21PostResetRestartAtSPlus1AndFencedDefensePrechecksAndCooldownDedup(t *testing.T) {
	t.Parallel()
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()
	e.unlockVault(sr)
	pkID := devices.EncodeB64u(sr.passkey.ID)

	// Commit 1 gen-1 historic decision + 1 gen-1 fresh abort so we also exercise Gen-1 -> Gen-2 ledger transitions!
	apCerID := devices.RandomB16()
	apAuthID, apBodySHA, apVB := e.issueRelayAuth(sr.vaultID, "approval.finish", apCerID, sr.deviceKey, sr.passkey, nil)
	gen1CommitID := devices.RandomB16()
	payload1 := devices.SHA256Hex([]byte(`{"approval_id":"apr_gen1"}`))
	apReqMap := map[string]any{
		"vault_id": sr.vaultID, "enforcement_generation": "1",
		"commit_id": gen1CommitID, "commit_class": devices.CommitClassHistoricDecision,
		"op_kind": "approval.finish", "relay_name": "approval.finish",
		"auth_id": apAuthID, "ceremony_id": apCerID,
		"device_id": sr.deviceKey.deviceID, "device_revocation_version": "1", "global_signout_epoch": "1",
		"passkey_id": pkID, "purpose": "relay.finish:approval.finish",
		"body_sha256": apBodySHA, "payload_sha256": payload1,
		"expires_at": devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
	}
	if apVB != nil {
		apReqMap["vault_binding_id"] = *apVB
	}
	apReq, _ := json.Marshal(apReqMap)
	if code, resp := e.h.SeamCommitAuthorize(apReq); code != http.StatusOK {
		t.Fatalf("gen-1 commit failed: %d %+v", code, resp)
	}
	gen1GapCommitID := devices.RandomB16()
	gapReq1, _ := json.Marshal(map[string]any{
		"vault_id": sr.vaultID, "commit_id": gen1GapCommitID,
		"commit_class": devices.CommitClassHistoricDecision, "op_kind": "policy.finish",
		"expected_current_generation": "1", "request_nonce": devices.RandomB16(),
	})
	if code, resp := e.h.SeamCommitAbortIfAbsent(gapReq1); code != http.StatusOK {
		t.Fatalf("gen-1 fresh abort failed: %d %+v", code, resp)
	}

	// Start TWO enrollment attempts by the same initiator passkey so we can test duplicate-cooldown dedup in Step B!
	startAttempt := func(label string) (string, string) {
		e.clock.Advance(10 * time.Second)
		dk := newTestInstallKey(t, devices.DeviceKindBrowser)
		act := map[string]any{
			"kind": admin.KindDeviceEnrollStart, "vault_id": sr.vaultID,
			"device_id": dk.deviceID, "device_key_alg": dk.alg,
			"device_public_key": dk.pubB64, "device_kind": dk.kind, "label": label,
		}
		c, n, ch := e.issueChallenge(act)
		rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
			"action": json.RawMessage(c), "nonce": webauthn.Base64URL(n),
			"assertion":    e.mustAssert(sr.passkey, ch),
			"device_proof": dk.signActionProof(t, e, admin.KindDeviceEnrollStart, sr.vaultID, c, n, e.clock.Now()),
		}, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("startAttempt %s failed: %d %s", label, rec.Code, rec.Body.String())
		}
		var out struct {
			AttemptID string `json:"attempt_id"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.AttemptID, dk.deviceID
	}
	att1ID, _ := startAttempt("Attempt A")

	// Force runtime fenced mode via Fence seq bump
	fNow, err := e.fence.Read()
	if err != nil {
		t.Fatal(err)
	}
	bumped := *fNow
	curSeq, _ := devices.ValidateD0(fNow.FenceSeq)
	bumped.FenceSeq = devices.FormatD(curSeq + 1)
	if err := e.fence.CompareAndSwap(fNow.FenceSeq, fNow.WitnessHash, bumped); err != nil {
		t.Fatal(err)
	}
	e.open(nil) // boots fenced

	auditCount := func() int {
		tail, err := e.auditLog.Tail(1000)
		if err != nil {
			t.Fatal(err)
		}
		return len(tail)
	}

	// (1a) Refused fenced Stop with bad stop_target_binding -> 403 BEFORE audit write!
	audBeforeBadStop := auditCount()
	badStopAct := map[string]any{
		"kind": admin.KindDeviceEnrollStop, "vault_id": sr.vaultID,
		"attempt_id": att1ID, "stop_target_binding": devices.SHA256Hex([]byte("wrong-binding")),
		"operation_id": devices.RandomB16(),
	}
	cBS, nBS, chBS := e.issueChallenge(badStopAct)
	recBS := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action": json.RawMessage(cBS), "nonce": webauthn.Base64URL(nBS),
		"assertion": e.mustAssert(sr.passkey, chBS),
	}, nil)
	if recBS.Code != http.StatusForbidden {
		t.Fatalf("bad fenced stop_target_binding expected 403, got %d %s", recBS.Code, recBS.Body.String())
	}
	if got := auditCount(); got != audBeforeBadStop {
		t.Fatalf("refused bad fenced Stop wrote audit entry: %d -> %d", audBeforeBadStop, got)
	}

	// (1b) Refused fenced vault.lock when journal head epoch disagrees -> 409 fenced_epoch_superseded,
	// leaving BOTH audit log untouched AND the challenge nonce UNCONSUMED so replaying the exact
	// same (action, nonce, assertion) succeeds once the head epoch matches again!
	headPath := filepath.Join(e.fenceDir, devices.FencedDefenseHeadFile)
	origHeadRaw, err := os.ReadFile(headPath)
	if err != nil {
		t.Fatal(err)
	}
	var fakeHead devices.FencedDefenseHead
	_ = json.Unmarshal(origHeadRaw, &fakeHead)
	fakeHead.Epoch = "99"
	fakeHeadRaw, _ := json.Marshal(fakeHead)
	if err := os.WriteFile(headPath, fakeHeadRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	audBeforeSup := auditCount()
	lockAct := map[string]any{"kind": admin.KindVaultLock}
	cSup, nSup, chSup := e.issueChallenge(lockAct)
	assertSup := e.mustAssert(sr.passkey, chSup)
	recSup := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action": json.RawMessage(cSup), "nonce": webauthn.Base64URL(nSup), "assertion": assertSup,
	}, nil)
	if recSup.Code != http.StatusConflict || !bytes.Contains(recSup.Body.Bytes(), []byte("fenced_epoch_superseded")) {
		t.Fatalf("superseded epoch expected 409 fenced_epoch_superseded, got %d %s", recSup.Code, recSup.Body.String())
	}
	if got := auditCount(); got != audBeforeSup {
		t.Fatalf("refused superseded fenced defense wrote audit entry: %d -> %d", audBeforeSup, got)
	}
	// Restore original head file and replay the EXACT SAME (action, nonce, assertion) -> 200!
	if err := os.WriteFile(headPath, origHeadRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	recReplayOK := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action": json.RawMessage(cSup), "nonce": webauthn.Base64URL(nSup), "assertion": assertSup,
	}, nil)
	if recReplayOK.Code != http.StatusOK {
		t.Fatalf("exact same nonce must remain unconsumed after superseded-epoch precheck refusal, got %d %s", recReplayOK.Code, recReplayOK.Body.String())
	}

	// Fetch stop_target_binding for att1 and att2 via fenced device.review.read, then append BOTH fenced Stops (10m apart)!
	doFencedStop := func(attID string) {
		rrAct := map[string]any{"kind": admin.KindDeviceReviewRead, "vault_id": sr.vaultID, "attempt_id": attID}
		cR, nR, chR := e.issueChallenge(rrAct)
		recR := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
			"action": json.RawMessage(cR), "nonce": webauthn.Base64URL(nR), "assertion": e.mustAssert(sr.passkey, chR),
		}, nil)
		if recR.Code != http.StatusOK {
			t.Fatalf("fenced device.review.read %s failed: %d %s", attID, recR.Code, recR.Body.String())
		}
		var out struct {
			StopTargetBinding string `json:"stop_target_binding"`
		}
		_ = json.Unmarshal(recR.Body.Bytes(), &out)
		stopAct := map[string]any{
			"kind": admin.KindDeviceEnrollStop, "vault_id": sr.vaultID,
			"attempt_id": attID, "stop_target_binding": out.StopTargetBinding,
			"operation_id": devices.RandomB16(),
		}
		cS, nS, chS := e.issueChallenge(stopAct)
		recS := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
			"action": json.RawMessage(cS), "nonce": webauthn.Base64URL(nS), "assertion": e.mustAssert(sr.passkey, chS),
		}, nil)
		if recS.Code != http.StatusOK {
			t.Fatalf("fenced stop %s failed: %d %s", attID, recS.Code, recS.Body.String())
		}
	}
	// Append TWO fenced Stops (10m apart) for the same initiator passkey to prove Step B deduplicates PasskeyCooldowns!
	doFencedStop(att1ID)
	e.clock.Advance(10 * time.Minute)
	secondStopAt := e.clock.Now()
	doFencedStop(att1ID)

	// Transition to Step A reset_pending (gen "2", preserving journal_epoch "1" and ActivePendingAttempts)
	resetCode := "test-step-a-reset-code-32bytes!!"
	resetDigest := devices.ResetAuthDigest(resetCode)
	dfPre, err := devices.ReadDevicesFile(e.dataDir, e.metaKey)
	if err != nil {
		t.Fatal(err)
	}
	fPreA, err := e.fence.Read()
	if err != nil {
		t.Fatal(err)
	}
	fPreASeq, _ := devices.ValidateD0(fPreA.FenceSeq)
	stepASeq := devices.FormatD(fPreASeq + 1)
	stepAProj := dfPre.Projection
	stepAProj.EnforcementMode = devices.ModeResetPending
	stepAProj.EnforcementGeneration = "2"
	stepAProj.GlobalSignoutEpoch = "2"
	stepAProj.FenceSeq = stepASeq
	stepAProj.KnownDevices = []devices.KnownDevice{}
	stepAProj.SessionBindings = []devices.SessionBinding{}
	stepAProj.PendingAttempts = []devices.PendingAttempt{}
	// Add GenerationBoundary 1 -> 2 (exact same structure as Step A CLI)
	stepAProj.GenerationBoundaries = append(stepAProj.GenerationBoundaries, devices.GenerationBoundary{
		BoundaryCommitID:        devices.RandomB16(),
		BoundaryCommitSeq:       "3",
		CommittedFenceSeq:       stepASeq,
		DecidedAt:               devices.FormatUtcSeconds(e.clock.Now()),
		MaxPriorGenCommitSeq:    "2",
		NewGeneration:           "2",
		PrevGeneration:          "1",
		PriorGCFloorCommitSeq:   stepAProj.CommitWatermarks.GCFloorCommitSeq,
		PriorGCFloorDigestChain: stepAProj.CommitWatermarks.GCFloorDigestChain,
	})
	stepAProj.CommitWatermarks.NextCommitSeq = "4"
	stepAProj.ResetCeremony = &devices.ResetCeremony{
		ExcludedPasskeys:      []string{},
		ExcludedRecoveryRoles: []string{},
		ExpiresAt:             devices.FormatUtcSeconds(e.clock.Now().Add(15 * time.Minute)),
		Generation:            "2",
		ResetCodeHash:         resetDigest,
	}
	stepAProj.Normalize()
	snapA := e.st.Snapshot()
	_, stHA, _ := devices.VaultStateProjectionSHA256(snapA.VaultStateProjection())
	_, ldHA, _ := devices.LockedDefensesProjectionSHA256(snapA.LockedDefensesProjection())
	_, devHA, _ := devices.DevicesStoreProjectionSHA256(&stepAProj)
	_, wHA, _ := devices.ComputeWitness(sr.vaultID, "2", stepASeq, fPreA.WitnessHash, stHA, ldHA, devHA)
	_, retHA, _ := devices.RetainedCommitsProjectionSHA256(&stepAProj)
	if err := devices.WriteDevicesFile(e.dataDir, e.metaKey, &devices.DevicesFile{
		Projection: stepAProj, PrevWitnessHash: fPreA.WitnessHash, WitnessHash: wHA,
	}); err != nil {
		t.Fatal(err)
	}
	fStepA := *fPreA
	fStepA.EnforcementMode = devices.ModeResetPending
	fStepA.EnforcementGeneration = "2"
	fStepA.GlobalSignoutEpoch = "2"
	fStepA.FenceSeq = stepASeq
	fStepA.PrevWitnessHash = fPreA.WitnessHash
	fStepA.VaultStateSHA256 = stHA
	fStepA.LockedDefensesSHA256 = ldHA
	fStepA.DevicesStoreSHA256 = devHA
	fStepA.WitnessHash = wHA
	fStepA.CommitLedgerHead.RetainedCommitsSHA256 = retHA
	if err := e.fence.CompareAndSwap(fPreA.FenceSeq, fPreA.WitnessHash, fStepA); err != nil {
		t.Fatal(err)
	}
	e.open(nil) // boots in reset_pending gen "2"

	// (2) Execute Step B vault.reset_enroll using cleared v5 POST /v1/challenges ({action, reset_code}) -> verifies deduplicated PasskeyCooldowns!
	newDev := newTestInstallKey(t, devices.DeviceKindBrowser)
	resetAct := map[string]any{
		"kind":              admin.KindVaultResetEnroll,
		"vault_id":          sr.vaultID,
		"device_id":         newDev.deviceID,
		"device_key_alg":    newDev.alg,
		"device_public_key": newDev.pubB64,
		"device_kind":       newDev.kind,
		"reset_auth_digest": resetDigest,
	}
	cB, err := webauthn.CanonicalAction(mustJSONBytes(t, resetAct))
	if err != nil {
		t.Fatal(err)
	}
	chBRec := e.doJSON(http.MethodPost, "/v1/challenges", map[string]any{
		"action":     json.RawMessage(cB),
		"reset_code": resetCode,
	}, nil)
	if chBRec.Code != http.StatusOK {
		t.Fatalf("v5 reset_enroll challenge failed: %d %s", chBRec.Code, chBRec.Body.String())
	}
	var chBOut struct {
		Nonce            webauthn.Base64URL `json:"nonce"`
		Challenge        webauthn.Base64URL `json:"challenge"`
		WrappedVaultKeys []struct {
			CredentialID    string `json:"credential_id"`
			PRFSalt         string `json:"prf_salt"`
			WrappedVaultKey string `json:"wrapped_vault_key"`
		} `json:"wrapped_vault_keys"`
	}
	if err := json.Unmarshal(chBRec.Body.Bytes(), &chBOut); err != nil || len(chBOut.WrappedVaultKeys) != 1 {
		t.Fatalf("unexpected v5 reset challenge response: %s err=%v", chBRec.Body.String(), err)
	}
	nB, chB := []byte(chBOut.Nonce), []byte(chBOut.Challenge)
	recB := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(cB),
		"nonce":        webauthn.Base64URL(nB),
		"assertion":    e.mustAssert(sr.passkey, chB),
		"vault_key":    webauthn.Base64URL(sr.vaultKey),
		"reset_code":   resetCode,
		"device_proof": newDev.signActionProof(t, e, admin.KindVaultResetEnroll, sr.vaultID, cB, nB, e.clock.Now()),
	}, nil)
	if recB.Code != http.StatusOK {
		t.Fatalf("vault.reset_enroll Step B failed: %d %s", recB.Code, recB.Body.String())
	}
	dfPostB, err := devices.ReadDevicesFile(e.dataDir, e.metaKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(dfPostB.Projection.PasskeyCooldowns) != 1 {
		t.Fatalf("expected 1 deduplicated PasskeyCooldown after 2 fenced Stops, got %d: %+v", len(dfPostB.Projection.PasskeyCooldowns), dfPostB.Projection.PasskeyCooldowns)
	}
	wantCooldown := devices.FormatUtcSeconds(secondStopAt.Add(devices.PostBlockCooldown))
	if dfPostB.Projection.PasskeyCooldowns[0].CooldownUntil != wantCooldown {
		t.Fatalf("expected max CooldownUntil %s, got %s", wantCooldown, dfPostB.Projection.PasskeyCooldowns[0].CooldownUntil)
	}
	fAtS, _ := e.fence.Read()

	// (3) Advance fence_seq from S to S+1 via a post-reset mutation (credential.put while unlocked after Step B), then REBOOT Proxy!
	ctPostB, err := vault.SealCredential(sr.vaultKey, "cred-post-reset", []byte("ghp_post_reset"))
	if err != nil {
		t.Fatal(err)
	}
	putPostBAct := credentialPut("cred-post-reset", ctPostB)
	cPB, nPB, chPB := e.issueChallenge(putPostBAct)
	recPB := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(cPB),
		"nonce":        webauthn.Base64URL(nPB),
		"assertion":    e.mustAssert(sr.passkey, chPB),
		"ciphertext":   webauthn.Base64URL(ctPostB),
		"device_proof": newDev.signActionProof(t, e, admin.KindCredentialPut, sr.vaultID, cPB, nPB, e.clock.Now()),
	}, nil)
	if recPB.Code != http.StatusOK {
		t.Fatalf("post-reset credential.put failed: %d %s", recPB.Code, recPB.Body.String())
	}
	fAtSPlus1, _ := e.fence.Read()
	if fAtSPlus1.FenceSeq == fAtS.FenceSeq {
		t.Fatalf("expected post-reset mutation to advance FenceSeq past %s", fAtS.FenceSeq)
	}
	e.open(nil) // MUST boot cleanly unfenced using head.GenesisFenceSeq (= S), NOT S+1!
	hPostRestart := e.doJSON(http.MethodGet, "/v1/health", nil, nil)
	if hPostRestart.Code != http.StatusOK || !bytes.Contains(hPostRestart.Body.Bytes(), []byte(`"mode":"enforced"`)) || !bytes.Contains(hPostRestart.Body.Bytes(), []byte(`"enforcement_generation":"2"`)) {
		t.Fatalf("reboot at fence_seq=S+1 after reset MUST boot enforced gen 2, got %d %s", hPostRestart.Code, hPostRestart.Body.String())
	}

	// (4) Gen-1 -> Gen-2 ledger checks:
	// (4a) Retrying gen-1 commit ID with enforcement_generation="2" -> 409 commit_conflict with zero Proxy mutation!
	fG2Before, _ := e.fence.Read()
	apReqMap["enforcement_generation"] = "2"
	apReqGen2, _ := json.Marshal(apReqMap)
	if code, _ := e.h.SeamCommitAuthorize(apReqGen2); code != http.StatusConflict {
		t.Fatalf("retrying gen-1 commit_id at gen-2 expected 409 commit_conflict, got %d", code)
	}
	// (4b) Replaying retained gen-1 aborted gap with expected_current_generation="2" -> 200 with gap.enforcement_generation="1" + 1->2 boundary!
	gapReplayGen2, _ := json.Marshal(map[string]any{
		"vault_id": sr.vaultID, "commit_id": gen1GapCommitID,
		"commit_class": devices.CommitClassHistoricDecision, "op_kind": "policy.finish",
		"expected_current_generation": "2", "request_nonce": devices.RandomB16(),
	})
	gCode, gResp := e.h.SeamCommitAbortIfAbsent(gapReplayGen2)
	if gCode != http.StatusOK {
		t.Fatalf("replaying retained gen-1 gap at gen-2 expected 200, got %d %+v", gCode, gResp)
	}
	gRaw, _ := json.Marshal(gResp)
	if !bytes.Contains(gRaw, []byte(`"enforcement_generation":"1"`)) || !bytes.Contains(gRaw, []byte(`"prev_generation":"1"`)) || !bytes.Contains(gRaw, []byte(`"new_generation":"2"`)) {
		t.Fatalf("expected retained gen-1 gap + 1->2 boundary, got %s", string(gRaw))
	}
	// (4c) Stale expected_current_generation="1" at gen-2 -> 409 with zero Proxy mutation!
	staleAbortGen1, _ := json.Marshal(map[string]any{
		"vault_id": sr.vaultID, "commit_id": devices.RandomB16(),
		"commit_class": devices.CommitClassHistoricDecision, "op_kind": "policy.finish",
		"expected_current_generation": "1", "request_nonce": devices.RandomB16(),
	})
	if code, _ := e.h.SeamCommitAbortIfAbsent(staleAbortGen1); code != http.StatusConflict {
		t.Fatalf("stale expected_current_generation=1 at gen-2 expected 409, got %d", code)
	}
	fG2After, _ := e.fence.Read()
	if fG2After.FenceSeq != fG2Before.FenceSeq {
		t.Fatalf("gen-2 conflict/replay/stale checks mutated FenceSeq: %s -> %s", fG2Before.FenceSeq, fG2After.FenceSeq)
	}
}

func mustJSONBytes(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestR21ResetEnrollChallengeV5Controls exercises the cleared operator-reset v5 spec
// (586c69ee / 31224b82) directly against Proxy Handler: strict duplicate-free omission-aware
// envelope (RC-N19/RC-N20), browser/ES384-only release (RC-N21), filtering of excluded/approves-only
// passkeys, exact exclusive deadline refusals at BOTH 5m TTL (RC-N17 401 nonce_expired) and
// ceremony expiry (RC-N18 410 reset_expired), same-ceremony changed action (RC-N16 401 bad_nonce),
// tampered local verifier (403 passkey_verifier_mismatch), lost-begin retry + real PRF unwrap -> Step B,
// and post-commit replay refusal (409 not_reset_pending).
func TestR21ResetEnrollChallengeV5Controls(t *testing.T) {
	t.Parallel()
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()
	e.unlockVault(sr)

	// Add an approves-only passkey so we can prove v5 omits approves-only entries!
	pkAO, regAO, err := e.auth.Register(softpasskey.NewPRFSalt())
	if err != nil {
		t.Fatal(err)
	}
	addAO := map[string]any{
		"kind": admin.KindPasskeyAdd, "credential_id": webauthn.Base64URL(pkAO.ID),
		"name": "Approves Only", "public_key": webauthn.Base64URL(regAO.PublicKey), "alg": regAO.Alg,
	}
	cAO, nAO, chAO := e.issueChallenge(addAO)
	if rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action": json.RawMessage(cAO), "nonce": webauthn.Base64URL(nAO),
		"assertion": e.mustAssert(sr.passkey, chAO), "registration": regAO, "possession": e.mustAssert(pkAO, chAO),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindPasskeyAdd, sr.vaultID, cAO, nAO, e.clock.Now()),
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("add approves-only passkey failed: %d %s", rec.Code, rec.Body.String())
	}

	// Put Vault into witnessed reset_pending (gen "2", ceremony expires in 7m so we can test BOTH 5m RC-N17 and shorter RC-N18!)
	resetCode := "v5-cleared-reset-code-32bytes!!!"
	resetDigest := devices.ResetAuthDigest(resetCode)
	ceremonyStart := e.clock.Now()
	ceremonyExpires := ceremonyStart.Add(7 * time.Minute)
	fPre, _ := e.fence.Read()
	dfPre, _ := devices.ReadDevicesFile(e.dataDir, e.metaKey)
	preSeq, _ := devices.ValidateD0(fPre.FenceSeq)
	stepASeq := devices.FormatD(preSeq + 1)
	stepAProj := dfPre.Projection
	stepAProj.EnforcementMode = devices.ModeResetPending
	stepAProj.EnforcementGeneration = "2"
	stepAProj.GlobalSignoutEpoch = "2"
	stepAProj.FenceSeq = stepASeq
	stepAProj.KnownDevices = []devices.KnownDevice{}
	stepAProj.SessionBindings = []devices.SessionBinding{}
	stepAProj.PendingAttempts = []devices.PendingAttempt{}
	stepAProj.ResetCeremony = &devices.ResetCeremony{
		ExcludedPasskeys:      []string{},
		ExcludedRecoveryRoles: []string{},
		ExpiresAt:             devices.FormatUtcSeconds(ceremonyExpires),
		Generation:            "2",
		ResetCodeHash:         resetDigest,
	}
	stepAProj.Normalize()
	snap := e.st.Snapshot()
	_, stH, _ := devices.VaultStateProjectionSHA256(snap.VaultStateProjection())
	_, ldH, _ := devices.LockedDefensesProjectionSHA256(snap.LockedDefensesProjection())
	_, devH, _ := devices.DevicesStoreProjectionSHA256(&stepAProj)
	_, wH, _ := devices.ComputeWitness(sr.vaultID, "2", stepASeq, fPre.WitnessHash, stH, ldH, devH)
	_, retH, _ := devices.RetainedCommitsProjectionSHA256(&stepAProj)
	if err := devices.WriteDevicesFile(e.dataDir, e.metaKey, &devices.DevicesFile{
		Projection: stepAProj, PrevWitnessHash: fPre.WitnessHash, WitnessHash: wH,
	}); err != nil {
		t.Fatal(err)
	}
	fNext := *fPre
	fNext.EnforcementMode = devices.ModeResetPending
	fNext.EnforcementGeneration = "2"
	fNext.GlobalSignoutEpoch = "2"
	fNext.FenceSeq = stepASeq
	fNext.PrevWitnessHash = fPre.WitnessHash
	fNext.VaultStateSHA256 = stH
	fNext.LockedDefensesSHA256 = ldH
	fNext.DevicesStoreSHA256 = devH
	fNext.WitnessHash = wH
	fNext.CommitLedgerHead.RetainedCommitsSHA256 = retH
	if err := e.fence.CompareAndSwap(fPre.FenceSeq, fPre.WitnessHash, fNext); err != nil {
		t.Fatal(err)
	}
	e.open(nil)

	newDev := newTestInstallKey(t, devices.DeviceKindBrowser)
	resetAct := map[string]any{
		"kind": admin.KindVaultResetEnroll, "vault_id": sr.vaultID,
		"device_id": newDev.deviceID, "device_key_alg": newDev.alg,
		"device_public_key": newDev.pubB64, "device_kind": newDev.kind,
		"reset_auth_digest": resetDigest,
	}
	canonReset, _ := webauthn.CanonicalAction(mustJSONBytes(t, resetAct))

	// RC-N19: duplicate top-level key directly at Proxy Handler -> 400
	dupRaw := []byte(`{"action":` + string(canonReset) + `,"reset_code":"` + resetCode + `","reset_code":"` + resetCode + `"}`)
	dupReq := httptest.NewRequest(http.MethodPost, "/v1/challenges", bytes.NewReader(dupRaw))
	dupReq.Header.Set("Content-Type", "application/json")
	dupRec := httptest.NewRecorder()
	e.h.ServeHTTP(dupRec, dupReq)
	if dupRec.Code != http.StatusBadRequest || bytes.Contains(dupRec.Body.Bytes(), []byte("wrapped_vault_keys")) {
		t.Fatalf("RC-N19 duplicate reset_code expected 400 with zero keys, got %d %s", dupRec.Code, dupRec.Body.String())
	}

	// RC-N20: explicit reset_code: null or "" on non-reset action -> 400
	for _, rcVal := range []string{"null", `""`} {
		nonResetRaw := []byte(`{"action":{"kind":"vault.lock"},"reset_code":` + rcVal + `}`)
		nrReq := httptest.NewRequest(http.MethodPost, "/v1/challenges", bytes.NewReader(nonResetRaw))
		nrReq.Header.Set("Content-Type", "application/json")
		nrRec := httptest.NewRecorder()
		e.h.ServeHTTP(nrRec, nrReq)
		if nrRec.Code != http.StatusBadRequest {
			t.Fatalf("RC-N20 non-reset with reset_code=%s expected 400, got %d %s", rcVal, nrRec.Code, nrRec.Body.String())
		}
	}

	// Missing reset_code on vault.reset_enroll -> 400
	if rec := e.doJSON(http.MethodPost, "/v1/challenges", map[string]any{"action": json.RawMessage(canonReset)}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing reset_code expected 400, got %d %s", rec.Code, rec.Body.String())
	}

	// Wrong reset_code -> 403 reset_code_invalid with no-store & no keys
	if rec := e.doJSON(http.MethodPost, "/v1/challenges", map[string]any{"action": json.RawMessage(canonReset), "reset_code": "wrong-code"}, nil); rec.Code != http.StatusForbidden || !bytes.Contains(rec.Body.Bytes(), []byte("reset_code_invalid")) || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("wrong reset_code expected 403 reset_code_invalid no-store, got %d %s", rec.Code, rec.Body.String())
	}

	// RC-N21: valid iOS/ES256 vault.reset_enroll + valid reset_code -> 403 reset_challenge_browser_only!
	iosDev := newTestInstallKey(t, devices.DeviceKindIOS)
	iosAct := map[string]any{
		"kind": admin.KindVaultResetEnroll, "vault_id": sr.vaultID,
		"device_id": iosDev.deviceID, "device_key_alg": iosDev.alg,
		"device_public_key": iosDev.pubB64, "device_kind": iosDev.kind,
		"reset_auth_digest": resetDigest,
	}
	iosCanon, _ := webauthn.CanonicalAction(mustJSONBytes(t, iosAct))
	iosRec := e.doJSON(http.MethodPost, "/v1/challenges", map[string]any{"action": json.RawMessage(iosCanon), "reset_code": resetCode}, nil)
	if iosRec.Code != http.StatusForbidden || !bytes.Contains(iosRec.Body.Bytes(), []byte("reset_challenge_browser_only")) || bytes.Contains(iosRec.Body.Bytes(), []byte("wrapped_vault_keys")) || len(iosRec.Result().Cookies()) != 0 {
		t.Fatalf("RC-N21 valid iOS/ES256 expected 403 reset_challenge_browser_only with zero keys/cookie, got %d %s", iosRec.Code, iosRec.Body.String())
	}

	// Positive #1 at t0: returns exact 4 fields, exact 3-key wrapped_vault_keys containing ONLY surviving PRF-unlocking sr.passkey (omits pkAO!)
	okRec1 := e.doJSON(http.MethodPost, "/v1/challenges", map[string]any{"action": json.RawMessage(canonReset), "reset_code": resetCode}, nil)
	if okRec1.Code != http.StatusOK || okRec1.Header().Get("Cache-Control") != "no-store" || okRec1.Header().Get("Pragma") != "no-cache" || len(okRec1.Result().Cookies()) != 0 {
		t.Fatalf("v5 reset challenge failed or bad headers: %d hdr=%v body=%s", okRec1.Code, okRec1.Header(), okRec1.Body.String())
	}
	var out1 struct {
		Nonce            webauthn.Base64URL `json:"nonce"`
		Challenge        webauthn.Base64URL `json:"challenge"`
		ExpiresAt        string             `json:"expires_at"`
		WrappedVaultKeys []map[string]any   `json:"wrapped_vault_keys"`
	}
	if err := json.Unmarshal(okRec1.Body.Bytes(), &out1); err != nil {
		t.Fatal(err)
	}
	if len(out1.WrappedVaultKeys) != 1 || len(out1.WrappedVaultKeys[0]) != 3 || out1.WrappedVaultKeys[0]["credential_id"] != devices.EncodeB64u(sr.passkey.ID) {
		t.Fatalf("expected 1 exact 3-key PRF entry for sr.passkey only, got %+v", out1.WrappedVaultKeys)
	}

	// RC-N16: same-ceremony changed canonical action using out1.Nonce -> 401 bad_nonce!
	otherDev := newTestInstallKey(t, devices.DeviceKindBrowser)
	changedAct := map[string]any{
		"kind": admin.KindVaultResetEnroll, "vault_id": sr.vaultID,
		"device_id": otherDev.deviceID, "device_key_alg": otherDev.alg,
		"device_public_key": otherDev.pubB64, "device_kind": otherDev.kind,
		"reset_auth_digest": resetDigest,
	}
	changedCanon, _ := webauthn.CanonicalAction(mustJSONBytes(t, changedAct))
	changedCh, _ := webauthn.ChallengeFor(changedCanon, out1.Nonce)
	recN16 := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action": json.RawMessage(changedCanon), "nonce": out1.Nonce,
		"assertion": e.mustAssert(sr.passkey, changedCh), "vault_key": webauthn.Base64URL(sr.vaultKey),
		"reset_code": resetCode, "device_proof": otherDev.signActionProof(t, e, admin.KindVaultResetEnroll, sr.vaultID, changedCanon, out1.Nonce, e.clock.Now()),
	}, nil)
	if recN16.Code != http.StatusUnauthorized || !bytes.Contains(recN16.Body.Bytes(), []byte("bad_nonce")) {
		t.Fatalf("RC-N16 changed action under same ceremony expected 401 bad_nonce, got %d %s", recN16.Code, recN16.Body.String())
	}

	// RC-N17: advance to EXACT 5m TTL equality (ceremony still has 2m left!) -> 401 nonce_expired, zero cookie, zero reset!
	e.clock.Advance(webauthn.ChallengeTTL)
	recN17 := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action": json.RawMessage(canonReset), "nonce": out1.Nonce,
		"assertion": e.mustAssert(sr.passkey, out1.Challenge), "vault_key": webauthn.Base64URL(sr.vaultKey),
		"reset_code": resetCode, "device_proof": newDev.signActionProof(t, e, admin.KindVaultResetEnroll, sr.vaultID, canonReset, out1.Nonce, e.clock.Now()),
	}, nil)
	if recN17.Code != http.StatusUnauthorized || !bytes.Contains(recN17.Body.Bytes(), []byte("nonce_expired")) || len(recN17.Result().Cookies()) != 0 {
		t.Fatalf("RC-N17 exact 5m TTL equality expected 401 nonce_expired, got %d %s", recN17.Code, recN17.Body.String())
	}

	// Lost-begin retry at t0+5m (2m left before ceremony expiry -> expires_at MUST be capped at ceremonyExpires!)
	okRec2 := e.doJSON(http.MethodPost, "/v1/challenges", map[string]any{"action": json.RawMessage(canonReset), "reset_code": resetCode}, nil)
	if okRec2.Code != http.StatusOK {
		t.Fatalf("retry under live ceremony expected 200, got %d %s", okRec2.Code, okRec2.Body.String())
	}
	var out2 struct {
		Nonce            webauthn.Base64URL `json:"nonce"`
		Challenge        webauthn.Base64URL `json:"challenge"`
		ExpiresAt        string             `json:"expires_at"`
		WrappedVaultKeys []struct {
			PRFSalt         string `json:"prf_salt"`
			WrappedVaultKey string `json:"wrapped_vault_key"`
		} `json:"wrapped_vault_keys"`
	}
	_ = json.Unmarshal(okRec2.Body.Bytes(), &out2)
	if out2.ExpiresAt != devices.FormatUtcSeconds(ceremonyExpires) {
		t.Fatalf("expected capped expires_at=%s, got %s", devices.FormatUtcSeconds(ceremonyExpires), out2.ExpiresAt)
	}

	// RC-N18: test exact ceremony expiry equality (now == ceremonyExpires while 5m TTL still has 3m left!) -> 410 reset_expired!
	e.clock.Advance(2 * time.Minute)
	recN18 := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action": json.RawMessage(canonReset), "nonce": out2.Nonce,
		"assertion": e.mustAssert(sr.passkey, out2.Challenge), "vault_key": webauthn.Base64URL(sr.vaultKey),
		"reset_code": resetCode, "device_proof": newDev.signActionProof(t, e, admin.KindVaultResetEnroll, sr.vaultID, canonReset, out2.Nonce, e.clock.Now()),
	}, nil)
	if recN18.Code != http.StatusGone || !bytes.Contains(recN18.Body.Bytes(), []byte("reset_expired")) || len(recN18.Result().Cookies()) != 0 {
		t.Fatalf("RC-N18 exact ceremony expiry equality expected 410 reset_expired, got %d %s", recN18.Code, recN18.Body.String())
	}

	// Wind clock back 1m (before ceremonyExpires), unwrap real vault_key from returned wrapped_vault_keys[0], and complete Step B!
	e.clock.Advance(-1 * time.Minute)
	saltBytes, _ := base64.RawURLEncoding.DecodeString(out2.WrappedVaultKeys[0].PRFSalt)
	wrappedBytes, _ := base64.RawURLEncoding.DecodeString(out2.WrappedVaultKeys[0].WrappedVaultKey)
	unwrappedVK, err := softpasskey.UnwrapWithPRF(sr.passkey.PRF(saltBytes), wrappedBytes)
	if err != nil || !bytes.Equal(unwrappedVK, sr.vaultKey) {
		t.Fatalf("failed to unwrap vault_key from v5 challenge wrapped_vault_keys: err=%v", err)
	}
	stepBRec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action": json.RawMessage(canonReset), "nonce": out2.Nonce,
		"assertion": e.mustAssert(sr.passkey, out2.Challenge), "vault_key": webauthn.Base64URL(unwrappedVK),
		"reset_code": resetCode, "device_proof": newDev.signActionProof(t, e, admin.KindVaultResetEnroll, sr.vaultID, canonReset, out2.Nonce, e.clock.Now()),
	}, nil)
	if stepBRec.Code != http.StatusOK {
		t.Fatalf("Step B with v5 unwrapped vault_key failed: %d %s", stepBRec.Code, stepBRec.Body.String())
	}

	// Post-commit replay of reset_code on POST /v1/challenges -> 409 not_reset_pending, zero keys!
	replayRec := e.doJSON(http.MethodPost, "/v1/challenges", map[string]any{"action": json.RawMessage(canonReset), "reset_code": resetCode}, nil)
	if replayRec.Code != http.StatusConflict || !bytes.Contains(replayRec.Body.Bytes(), []byte("not_reset_pending")) || bytes.Contains(replayRec.Body.Bytes(), []byte("wrapped_vault_keys")) {
		t.Fatalf("post-commit reset challenge replay expected 409 not_reset_pending with zero keys, got %d %s", replayRec.Code, replayRec.Body.String())
	}
}

// TestR21Class2SigninAndPushPhase3ProofAndBodyBinding verifies Class 2 Phase 3 proof and request binding:
// (1) signin.finish relay requires gate_ceremony_mac; Phase 3 signin_direct requires final Gate Type C
//
//	proof_header over POST /api/signin/finish + exact body_sha256 + K_ui/ui_bind_nonce_hash binding;
//	missing proof, wrong key, changed body, or legacy relay.finish:signin.finish refuse with ZERO UI-key bind,
//	ZERO session binding, ZERO commit, ZERO tombstone, and ZERO Fence CAS; valid commit + exact replay succeed!
//
// (2) gate.push_write requires Type C proof_header + canonical request_digest on SeamAuthorizeRequest,
//
//	and push_direct binds body_sha256 + exact push route (/api/push/subscribe vs /api/push/apns) against the
//	proved request_digest, refusing missing proof / changed body / swapped op with ZERO mutation, while
//	exact positive and authorized lost-reply replay from stored receipt succeed!
func TestR21Class2SigninAndPushPhase3ProofAndBodyBinding(t *testing.T) {
	t.Parallel()
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()
	e.unlockVault(sr)
	pkID := devices.EncodeB64u(sr.passkey.ID)

	snapshotState := func() (fenceSeq string, commitCount int, sessCount int, uiBound bool) {
		f, err := e.fence.Read()
		if err != nil {
			t.Fatal(err)
		}
		df, err := devices.ReadDevicesFile(e.dataDir, e.metaKey)
		if err != nil {
			t.Fatal(err)
		}
		bound := len(df.Projection.KnownDevices) > 0 && df.Projection.KnownDevices[0].UIDeviceID != nil
		return f.FenceSeq, len(df.Projection.AuthorizedCommits), len(df.Projection.SessionBindings), bound
	}

	// (1a) POST /v1/relay/signin.finish without gate_ceremony_mac MUST fail 403 ceremony_mac_invalid!
	ch := make([]byte, sha256.Size)
	_, _ = rand.Read(ch)
	a := e.mustAssert(sr.passkey, ch)
	credB64 := base64.RawURLEncoding.EncodeToString(a.CredentialID)
	noMacBody, _ := json.Marshal(map[string]any{
		"ceremony_id": devices.RandomB16(),
		"assertion": map[string]any{
			"id": credB64, "rawId": credB64, "type": "public-key", "clientExtensionResults": map[string]any{},
			"response": map[string]any{
				"clientDataJSON":    base64.RawURLEncoding.EncodeToString(a.ClientDataJSON),
				"authenticatorData": base64.RawURLEncoding.EncodeToString(a.AuthenticatorData),
				"signature":         base64.RawURLEncoding.EncodeToString(a.Signature),
			},
		},
	})
	noMacHdr := sr.deviceKey.signCeremonyHeader(t, e, "relay.finish:signin.finish", sr.vaultID, devices.EncodeB64u(ch), noMacBody, e.clock.Now())
	noMacReq := httptest.NewRequest(http.MethodPost, "/v1/relay/signin.finish", bytes.NewReader(noMacBody))
	noMacReq.Header.Set("Content-Type", "application/json")
	noMacReq.Header.Set("X-Scro-Device-Proof", noMacHdr)
	noMacRec := httptest.NewRecorder()
	e.h.ServeHTTP(noMacRec, noMacReq)
	if noMacRec.Code != http.StatusForbidden || !bytes.Contains(noMacRec.Body.Bytes(), []byte("ceremony_mac_invalid")) {
		t.Fatalf("signin.finish without gate_ceremony_mac expected 403 ceremony_mac_invalid, got %d %s", noMacRec.Code, noMacRec.Body.String())
	}

	// (1a2) The fixed vault-page body shape (ceremony_id + expires_at_s +
	// gate_ceremony_mac over empty bind hash + ui_device_id, no
	// ui_bind_nonce_hash key) MUST pass the ceremony MAC check: any later
	// refusal is fine, ceremony_mac_invalid is the live bug this pins.
	{
		uiKey0 := newTestInstallKey(t, devices.DeviceKindBrowser)
		cerID0 := devices.RandomB16()
		expS0 := strconv.FormatInt(e.clock.Now().Add(5*time.Minute).Unix(), 10)
		cerMAC0 := e.signSigninCeremonyMAC(cerID0, expS0, uiKey0.deviceID, "")
		ch0 := make([]byte, sha256.Size)
		_, _ = rand.Read(ch0)
		a0 := e.mustAssert(sr.passkey, ch0)
		cred0 := base64.RawURLEncoding.EncodeToString(a0.CredentialID)
		body0, _ := json.Marshal(map[string]any{
			"ceremony_id": cerID0, "expires_at_s": expS0, "gate_ceremony_mac": cerMAC0,
			"ui_device_id": uiKey0.deviceID,
			"assertion": map[string]any{
				"id": cred0, "rawId": cred0, "type": "public-key", "clientExtensionResults": map[string]any{},
				"response": map[string]any{
					"clientDataJSON":    base64.RawURLEncoding.EncodeToString(a0.ClientDataJSON),
					"authenticatorData": base64.RawURLEncoding.EncodeToString(a0.AuthenticatorData),
					"signature":         base64.RawURLEncoding.EncodeToString(a0.Signature),
				},
			},
		})
		hdr0 := sr.deviceKey.signCeremonyHeader(t, e, "relay.finish:signin.finish", sr.vaultID, devices.EncodeB64u(ch0), body0, e.clock.Now())
		req0 := httptest.NewRequest(http.MethodPost, "/v1/relay/signin.finish", bytes.NewReader(body0))
		req0.Header.Set("Content-Type", "application/json")
		req0.Header.Set("X-Scro-Device-Proof", hdr0)
		rec0 := httptest.NewRecorder()
		e.h.ServeHTTP(rec0, req0)
		if bytes.Contains(rec0.Body.Bytes(), []byte("ceremony_mac_invalid")) {
			t.Fatalf("signin.finish with vault-page body shape failed ceremony MAC: %d %s", rec0.Code, rec0.Body.String())
		}
		// (1a3) Tampering expires_at_s after the gate minted the MAC MUST
		// fail ceremony_mac_invalid (the expiry rides under the MAC).
		tamperedExpS := strconv.FormatInt(e.clock.Now().Add(6*time.Minute).Unix(), 10)
		tamperedBody := bytes.Replace(body0, []byte(expS0), []byte(tamperedExpS), 1)
		hdrT := sr.deviceKey.signCeremonyHeader(t, e, "relay.finish:signin.finish", sr.vaultID, devices.EncodeB64u(ch0), tamperedBody, e.clock.Now())
		reqT := httptest.NewRequest(http.MethodPost, "/v1/relay/signin.finish", bytes.NewReader(tamperedBody))
		reqT.Header.Set("Content-Type", "application/json")
		reqT.Header.Set("X-Scro-Device-Proof", hdrT)
		recT := httptest.NewRecorder()
		e.h.ServeHTTP(recT, reqT)
		if recT.Code != http.StatusForbidden || !bytes.Contains(recT.Body.Bytes(), []byte("ceremony_mac_invalid")) {
			t.Fatalf("signin.finish with tampered expires_at_s expected 403 ceremony_mac_invalid, got %d %s", recT.Code, recT.Body.String())
		}
	}

	// (1b) Missing or tampered internal X-Scro-Signin-Handoff from Gate MUST fail closed 502 and NEVER leak to clients!
	uiKey := newTestInstallKey(t, devices.DeviceKindBrowser)
	wrongUIKey := newTestInstallKey(t, devices.DeviceKindBrowser)
	uiBindNonceHash := e.beginUIBind(sr, "1", "1", "1")
	cerID := devices.RandomB16()
	expS := strconv.FormatInt(e.clock.Now().Add(5*time.Minute).Unix(), 10)
	cerMAC := e.signSigninCeremonyMAC(cerID, expS, uiKey.deviceID, uiBindNonceHash)
	postSigninRelay := func(omit, tamper bool) *httptest.ResponseRecorder {
		e.relay.omitHandoffHeader = omit
		e.relay.tamperHandoffHeader = tamper
		defer func() {
			e.relay.omitHandoffHeader = false
			e.relay.tamperHandoffHeader = false
		}()
		ch2 := make([]byte, sha256.Size)
		_, _ = rand.Read(ch2)
		a2 := e.mustAssert(sr.passkey, ch2)
		cB64 := base64.RawURLEncoding.EncodeToString(a2.CredentialID)
		b2, _ := json.Marshal(map[string]any{
			"ceremony_id": cerID, "expires_at_s": expS, "gate_ceremony_mac": cerMAC,
			"ui_device_id": uiKey.deviceID, "ui_bind_nonce_hash": uiBindNonceHash,
			"assertion": map[string]any{
				"id": cB64, "rawId": cB64, "type": "public-key", "clientExtensionResults": map[string]any{},
				"response": map[string]any{
					"clientDataJSON":    base64.RawURLEncoding.EncodeToString(a2.ClientDataJSON),
					"authenticatorData": base64.RawURLEncoding.EncodeToString(a2.AuthenticatorData),
					"signature":         base64.RawURLEncoding.EncodeToString(a2.Signature),
				},
			},
		})
		hdr2 := sr.deviceKey.signCeremonyHeader(t, e, "relay.finish:signin.finish", sr.vaultID, devices.EncodeB64u(ch2), b2, e.clock.Now())
		req2 := httptest.NewRequest(http.MethodPost, "/v1/relay/signin.finish", bytes.NewReader(b2))
		req2.Header.Set("Content-Type", "application/json")
		req2.Header.Set("X-Scro-Device-Proof", hdr2)
		rec2 := httptest.NewRecorder()
		e.h.ServeHTTP(rec2, req2)
		return rec2
	}
	if recOmit := postSigninRelay(true, false); recOmit.Code != http.StatusBadGateway {
		t.Fatalf("signin.finish missing X-Scro-Signin-Handoff expected 502, got %d %s", recOmit.Code, recOmit.Body.String())
	}
	if recTamper := postSigninRelay(false, true); recTamper.Code != http.StatusBadGateway {
		t.Fatalf("signin.finish tampered X-Scro-Signin-Handoff expected 502, got %d %s", recTamper.Code, recTamper.Body.String())
	}

	// (1c) Issue valid Step 3 signin.finish relay auth bound to txBind via authenticated X-Scro-Signin-Handoff (stripped from client response).
	txBind := devices.RandomB16()
	e.relay.nextTxBindID = txBind
	validRelayRec := postSigninRelay(false, false)
	if validRelayRec.Code != http.StatusOK {
		t.Fatalf("valid signin.finish relay failed: %d %s", validRelayRec.Code, validRelayRec.Body.String())
	}
	if validRelayRec.Header().Get(devices.SigninHandoffHeader) != "" {
		t.Fatalf("internal X-Scro-Signin-Handoff header leaked to client response")
	}
	var daEnv struct {
		AuthID         string  `json:"auth_id"`
		VaultBindingID *string `json:"vault_binding_id"`
	}
	if rawDA, derr := devices.DecodeB64u(e.relay.lastHeaders["X-Scro-Device-Auth"]); derr != nil || json.Unmarshal(rawDA, &daEnv) != nil || daEnv.AuthID == "" {
		t.Fatalf("missing X-Scro-Device-Auth header from valid signin.finish relay")
	}
	authID := daEnv.AuthID
	vb := daEnv.VaultBindingID

	f0, c0, s0, b0 := snapshotState()
	witnessedCode := e.relay.lastCode
	witnessedCodeSum := sha256.Sum256([]byte(witnessedCode))
	witnessedCodeHash := devices.EncodeB64u(witnessedCodeSum[:])
	rawBody := `{"ceremony_id":"` + cerID + `","code":"` + witnessedCode + `"}`
	bodySHA := devices.BodySHA256Hex([]byte(rawBody))
	changedRawBody := `{"ceremony_id":"` + cerID + `","code":"tampered-handoff"}`
	changedBodySHA := devices.BodySHA256Hex([]byte(changedRawBody))
	sessHash := devices.RandomB32()
	sessBind := devices.RandomB16()
	handoffBind := devices.HandoffBindingID(cerID, witnessedCodeHash, txBind)
	eff := devices.SHA256Hex([]byte("signin-eff-strict"))
	res := devices.SHA256Hex([]byte("signin-res-strict"))
	commitID := devices.RandomB16()

	mkSigninCommit := func(proofHdr, useRawBody, useBodySHA, useTxBind, useHandoffBind, useUIDevID, useUIPub, usePurpose string, useRelayName any) []byte {
		m := map[string]any{
			"vault_id": sr.vaultID, "enforcement_generation": "1",
			"commit_id": commitID, "commit_class": devices.CommitClassLivePublication,
			"op_kind": "signin.finish", "relay_name": useRelayName,
			"auth_id": authID, "ceremony_id": cerID,
			"device_id": sr.deviceKey.deviceID, "device_revocation_version": "1", "global_signout_epoch": "1",
			"passkey_id": pkID, "purpose": usePurpose,
			"body_sha256": useBodySHA, "payload_sha256": eff, "result_sha256": res,
			"session_binding_id": sessBind, "session_hash": sessHash,
			"ui_device_id": useUIDevID, "ui_device_public_key": useUIPub, "ui_bind_nonce_hash": uiBindNonceHash,
			"expires_at": devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
		}
		if useRawBody != "" {
			m["request_body"] = useRawBody
		}
		if useTxBind != "" {
			m["signin_tx_binding_id"] = useTxBind
		}
		if useHandoffBind != "" {
			m["handoff_binding_id"] = useHandoffBind
		}
		if proofHdr != "" {
			m["proof_header"] = proofHdr
		}
		if vb != nil {
			m["vault_binding_id"] = *vb
		}
		b, _ := json.Marshal(m)
		return b
	}

	// Legacy relay.finish:signin.finish attempt MUST be rejected 400!
	if code, _ := e.h.SeamCommitAuthorize(mkSigninCommit("", rawBody, bodySHA, txBind, handoffBind, uiKey.deviceID, uiKey.pubB64, "relay.finish:signin.finish", "signin.finish")); code != http.StatusBadRequest {
		t.Fatalf("relay.finish:signin.finish commit-authorize expected 400, got %d", code)
	}
	// Missing proof_header -> 401 device_proof_required
	if code, _ := e.h.SeamCommitAuthorize(mkSigninCommit("", rawBody, bodySHA, txBind, handoffBind, uiKey.deviceID, uiKey.pubB64, "gate.signin_finish", nil)); code != http.StatusUnauthorized {
		t.Fatalf("signin_direct missing proof_header expected 401, got %d", code)
	}
	// Signed by wrong K_ui -> 403
	badKeyProof := wrongUIKey.signBrowserSigninFinishHeader(t, e, sr.vaultID, "1", handoffBind, bodySHA, e.clock.Now())
	if code, _ := e.h.SeamCommitAuthorize(mkSigninCommit(badKeyProof, rawBody, bodySHA, txBind, handoffBind, uiKey.deviceID, uiKey.pubB64, "gate.signin_finish", nil)); code != http.StatusForbidden {
		t.Fatalf("signin_direct wrong K_ui signature expected 403, got %d", code)
	}
	// Valid K_ui signature over bodySHA, but caller substitutes changedBodySHA -> 403!
	validProof := uiKey.signBrowserSigninFinishHeader(t, e, sr.vaultID, "1", handoffBind, bodySHA, e.clock.Now())
	if code, _ := e.h.SeamCommitAuthorize(mkSigninCommit(validProof, rawBody, changedBodySHA, txBind, handoffBind, uiKey.deviceID, uiKey.pubB64, "gate.signin_finish", nil)); code != http.StatusForbidden {
		t.Fatalf("signin_direct changed body_sha256 expected 403, got %d", code)
	}
	// Correctly signed K_ui proof for a DIFFERENT ceremony_id & handoff -> 403!
	otherCerID := devices.RandomB16()
	otherRawBody := `{"ceremony_id":"` + otherCerID + `","code":"` + witnessedCode + `"}`
	otherBodySHA := devices.BodySHA256Hex([]byte(otherRawBody))
	otherHandoff := devices.HandoffBindingID(otherCerID, witnessedCodeHash, txBind)
	otherCerProof := uiKey.signBrowserSigninFinishHeader(t, e, sr.vaultID, "1", otherHandoff, otherBodySHA, e.clock.Now())
	if code, _ := e.h.SeamCommitAuthorize(mkSigninCommit(otherCerProof, otherRawBody, otherBodySHA, txBind, otherHandoff, uiKey.deviceID, uiKey.pubB64, "gate.signin_finish", nil)); code != http.StatusForbidden {
		t.Fatalf("signin_direct validly signed different ceremony expected 403, got %d", code)
	}
	// Correctly signed K_ui proof for a DIFFERENT handoff code on the SAME ceremony -> 403!
	otherCodeSum := sha256.Sum256([]byte("tampered-handoff"))
	otherCodeHandoff := devices.HandoffBindingID(cerID, devices.EncodeB64u(otherCodeSum[:]), txBind)
	otherCodeProof := uiKey.signBrowserSigninFinishHeader(t, e, sr.vaultID, "1", otherCodeHandoff, changedBodySHA, e.clock.Now())
	if code, _ := e.h.SeamCommitAuthorize(mkSigninCommit(otherCodeProof, changedRawBody, changedBodySHA, txBind, otherCodeHandoff, uiKey.deviceID, uiKey.pubB64, "gate.signin_finish", nil)); code != http.StatusForbidden {
		t.Fatalf("signin_direct validly signed different handoff code expected 403, got %d", code)
	}
	// Correctly signed K_ui proof over right body using session_binding_id fallback (omitting signin_tx_binding_id) -> 403!
	sessFallbackProof := uiKey.signBrowserSigninFinishHeader(t, e, sr.vaultID, "1", sessBind, bodySHA, e.clock.Now())
	if code, _ := e.h.SeamCommitAuthorize(mkSigninCommit(sessFallbackProof, rawBody, bodySHA, "", "", uiKey.deviceID, uiKey.pubB64, "gate.signin_finish", nil)); code != http.StatusForbidden {
		t.Fatalf("signin_direct session_binding_id fallback without signin_tx_binding_id expected 403, got %d", code)
	}
	// Correctly signed K_ui proof over right body using a DIFFERENT signin_tx_binding_id than the seam input -> 403!
	otherTxHandoff := devices.HandoffBindingID(cerID, witnessedCodeHash, devices.RandomB16())
	otherTxProof := uiKey.signBrowserSigninFinishHeader(t, e, sr.vaultID, "1", otherTxHandoff, bodySHA, e.clock.Now())
	if code, _ := e.h.SeamCommitAuthorize(mkSigninCommit(otherTxProof, rawBody, bodySHA, txBind, handoffBind, uiKey.deviceID, uiKey.pubB64, "gate.signin_finish", nil)); code != http.StatusForbidden {
		t.Fatalf("signin_direct proof signed for different handoff_binding_id expected 403, got %d", code)
	}
	// Complementary control: BOTH the K_ui proof AND the final seam signin_tx_binding_id/handoff_binding_id agree on a
	// nonwitnessed transaction (different from Step 3's authenticated X-Scro-Signin-Handoff digest) -> 403 auth_id_mismatch, ZERO writes!
	nonWitnessedTx := devices.RandomB16()
	nonWitnessedHandoff := devices.HandoffBindingID(cerID, witnessedCodeHash, nonWitnessedTx)
	nonWitnessedTxProof := uiKey.signBrowserSigninFinishHeader(t, e, sr.vaultID, "1", nonWitnessedHandoff, bodySHA, e.clock.Now())
	if code, resp := e.h.SeamCommitAuthorize(mkSigninCommit(nonWitnessedTxProof, rawBody, bodySHA, nonWitnessedTx, nonWitnessedHandoff, uiKey.deviceID, uiKey.pubB64, "gate.signin_finish", nil)); code != http.StatusForbidden {
		t.Fatalf("signin_direct agreeing proof+seam input on nonwitnessed transaction expected 403, got %d %+v", code, resp)
	}
	// Zero UI-key bind, zero session binding, zero commit/tombstone, zero Fence CAS across ALL refusals!
	if f1, c1, s1, b1 := snapshotState(); f1 != f0 || c1 != c0 || s1 != s0 || b1 != b0 {
		t.Fatalf("refused signin_direct mutated state: (%s,%d,%d,%v) -> (%s,%d,%d,%v)", f0, c0, s0, b0, f1, c1, s1, b1)
	}

	// Exact valid signin_direct commits, binds K_ui + session, and exact lost-reply retry returns 200 from stored receipt!
	validSigninReq := mkSigninCommit(validProof, rawBody, bodySHA, txBind, handoffBind, uiKey.deviceID, uiKey.pubB64, "gate.signin_finish", nil)
	code, resp := e.h.SeamCommitAuthorize(validSigninReq)
	if code != http.StatusOK {
		t.Fatalf("valid signin_direct failed: %d %+v", code, resp)
	}
	_, cAfterS, sAfterS, bAfterS := snapshotState()
	if cAfterS != c0+1 || sAfterS != 1 || !bAfterS {
		t.Fatalf("expected 1 commit, 1 session binding, and bound K_ui, got (%d,%d,%v)", cAfterS, sAfterS, bAfterS)
	}
	retryCode, retryResp := e.h.SeamCommitAuthorize(validSigninReq)
	if retryCode != http.StatusOK {
		t.Fatalf("exact authorized signin_direct retry expected 200, got %d %+v", retryCode, retryResp)
	}
	// (1d) Already-bound browser: a second signin.finish in the fixed
	// vault-page body shape (expires_at_s + ui_device_id, bind hash empty,
	// MAC over the empty hash) MUST pass relay auth.
	{
		cerIDB := devices.RandomB16()
		expSB := strconv.FormatInt(e.clock.Now().Add(5*time.Minute).Unix(), 10)
		cerMACB := e.signSigninCeremonyMAC(cerIDB, expSB, uiKey.deviceID, "")
		chB := make([]byte, sha256.Size)
		_, _ = rand.Read(chB)
		aB := e.mustAssert(sr.passkey, chB)
		credB := base64.RawURLEncoding.EncodeToString(aB.CredentialID)
		bodyB, _ := json.Marshal(map[string]any{
			"ceremony_id": cerIDB, "expires_at_s": expSB, "gate_ceremony_mac": cerMACB,
			"ui_device_id": uiKey.deviceID, "ui_bind_nonce_hash": "",
			"assertion": map[string]any{
				"id": credB, "rawId": credB, "type": "public-key", "clientExtensionResults": map[string]any{},
				"response": map[string]any{
					"clientDataJSON":    base64.RawURLEncoding.EncodeToString(aB.ClientDataJSON),
					"authenticatorData": base64.RawURLEncoding.EncodeToString(aB.AuthenticatorData),
					"signature":         base64.RawURLEncoding.EncodeToString(aB.Signature),
				},
			},
		})
		hdrB := sr.deviceKey.signCeremonyHeader(t, e, "relay.finish:signin.finish", sr.vaultID, devices.EncodeB64u(chB), bodyB, e.clock.Now())
		reqB := httptest.NewRequest(http.MethodPost, "/v1/relay/signin.finish", bytes.NewReader(bodyB))
		reqB.Header.Set("Content-Type", "application/json")
		reqB.Header.Set("X-Scro-Device-Proof", hdrB)
		recB := httptest.NewRecorder()
		e.h.ServeHTTP(recB, reqB)
		if recB.Code != http.StatusOK {
			t.Fatalf("bound-browser signin.finish relay expected 200, got %d %s", recB.Code, recB.Body.String())
		}
	}
	// Mutated body_sha256 on same commit_id retry MUST fail 409 commit_conflict!
	if code, _ := e.h.SeamCommitAuthorize(mkSigninCommit(validProof, changedRawBody, changedBodySHA, txBind, handoffBind, uiKey.deviceID, uiKey.pubB64, "gate.signin_finish", nil)); code != http.StatusConflict {
		t.Fatalf("signin_direct retry with changed body_sha256 expected 409, got %d", code)
	}

	// (2a) SeamAuthorizeRequest gate.push_write without proof_header MUST fail 401 (zero decision / zero pendingAuths)!
	pushBodySHA := devices.SHA256Hex([]byte(`{"endpoint":"https://push.example/sub1"}`))
	changedPushBodySHA := devices.SHA256Hex([]byte(`{"endpoint":"https://push.example/attacker"}`))
	pushDigest := devices.BuildRequestDigest(http.MethodPost, "/api/push/subscribe", pushBodySHA)
	arNoProof, _ := json.Marshal(map[string]any{
		"vault_id": sr.vaultID, "enforcement_generation": "1",
		"device_id": sr.deviceKey.deviceID, "device_revocation_version": "1", "global_signout_epoch": "1",
		"passkey_id": pkID, "session_hash": sessHash, "session_binding_id": sessBind,
		"purpose": "gate.push_write", "request_digest": pushDigest,
	})
	if code, _ := e.h.SeamAuthorizeRequest(arNoProof); code != http.StatusUnauthorized {
		t.Fatalf("gate.push_write missing proof_header expected 401, got %d", code)
	}

	// (2b) Valid Type C gate.push_write proof over POST /api/push/subscribe -> mints decision_id bound to pushDigest!
	pushProof := uiKey.signGateHTTPHeader(t, e, "gate.push_write", sr.vaultID, "1", "1", "1", sessBind, http.MethodPost, "/api/push/subscribe", pushBodySHA, e.clock.Now())
	arValid, _ := json.Marshal(map[string]any{
		"vault_id": sr.vaultID, "enforcement_generation": "1",
		"device_id": sr.deviceKey.deviceID, "device_revocation_version": "1", "global_signout_epoch": "1",
		"passkey_id": pkID, "session_hash": sessHash, "session_binding_id": sessBind,
		"purpose": "gate.push_write", "request_digest": pushDigest, "proof_header": pushProof,
	})
	arCode, arResp := e.h.SeamAuthorizeRequest(arValid)
	if arCode != http.StatusOK {
		t.Fatalf("valid gate.push_write authorize-request failed: %d %+v", arCode, arResp)
	}
	arRaw, _ := json.Marshal(arResp)
	var arOut struct {
		DecisionID string `json:"decision_id"`
	}
	_ = json.Unmarshal(arRaw, &arOut)

	fP0, cP0, _, _ := snapshotState()
	pushCommitID := devices.RandomB16()
	mkPushCommit := func(opKind, useBodySHA string) []byte {
		b, _ := json.Marshal(map[string]any{
			"vault_id": sr.vaultID, "enforcement_generation": "1",
			"commit_id": pushCommitID, "commit_class": devices.CommitClassLivePublication,
			"op_kind": opKind, "relay_name": nil,
			"auth_id": arOut.DecisionID, "ceremony_id": devices.RandomB16(),
			"device_id": sr.deviceKey.deviceID, "device_revocation_version": "1", "global_signout_epoch": "1",
			"passkey_id": pkID, "purpose": "gate.push_write",
			"body_sha256": useBodySHA, "payload_sha256": devices.SHA256Hex([]byte("push-eff")),
			"result_sha256":      devices.SHA256Hex([]byte("push-res")),
			"session_binding_id": sessBind, "session_hash": sessHash,
			"expires_at": devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
		})
		return b
	}
	// Changed body_sha256 -> 403, zero mutation!
	if code, _ := e.h.SeamCommitAuthorize(mkPushCommit("push.subscribe", changedPushBodySHA)); code != http.StatusForbidden {
		t.Fatalf("push_direct changed body_sha256 expected 403, got %d", code)
	}
	// Swapped op_kind (push.apns vs proved /api/push/subscribe) -> 403, zero mutation!
	if code, _ := e.h.SeamCommitAuthorize(mkPushCommit("push.apns", pushBodySHA)); code != http.StatusForbidden {
		t.Fatalf("push_direct swapped op_kind expected 403, got %d", code)
	}
	if fP1, cP1, _, _ := snapshotState(); fP1 != fP0 || cP1 != cP0 {
		t.Fatalf("refused push_direct mutated Proxy state: (%s,%d) -> (%s,%d)", fP0, cP0, fP1, cP1)
	}
	// Exact matching push.subscribe commits and exact authorized retry returns 200 from stored receipt!
	validPushReq := mkPushCommit("push.subscribe", pushBodySHA)
	if code, resp := e.h.SeamCommitAuthorize(validPushReq); code != http.StatusOK {
		t.Fatalf("valid push_direct failed: %d %+v", code, resp)
	}
	if code, resp := e.h.SeamCommitAuthorize(validPushReq); code != http.StatusOK {
		t.Fatalf("exact authorized push_direct retry expected 200, got %d %+v", code, resp)
	}
}

type uncertainAdminStore struct {
	admin.Store
	uncertainErr error
}

func (u *uncertainAdminStore) DurableSnapshot() (store.State, error) {
	if u.uncertainErr != nil {
		return store.State{}, u.uncertainErr
	}
	return u.Store.DurableSnapshot()
}

// TestR21OperatorResetDurabilityUncertaintyAndProjectionChecks verifies durable reset-pending admission:
// When Store.Snapshot() still matches the pre-Step-B external Fence (modeling a post-rename dir-sync
// failure) while Store.DurableSnapshot() reports durability uncertainty, BOTH POST /v1/challenges
// (vault.reset_enroll) AND POST /v1/actions (vault.reset_enroll) MUST fail closed 503 fence_uncertain
// with ZERO challenge, ZERO wrapped_vault_keys, ZERO cookie, and ZERO Fence transition.
func TestR21OperatorResetDurabilityUncertaintyAndProjectionChecks(t *testing.T) {
	t.Parallel()
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()
	e.unlockVault(sr)

	// Stage a valid witnessed reset_pending gen 2 state.
	resetCode := "durability-boundary-reset-code-32b!"
	resetDigest := devices.ResetAuthDigest(resetCode)
	curFence, err := e.fence.Read()
	if err != nil {
		t.Fatal(err)
	}
	curDF, err := devices.ReadDevicesFile(e.dataDir, e.metaKey)
	if err != nil {
		t.Fatal(err)
	}
	rpProj := curDF.Projection
	rpProj.EnforcementMode = devices.ModeResetPending
	rpProj.EnforcementGeneration = "2"
	rpProj.GlobalSignoutEpoch = "2"
	rpProj.FenceSeq = "2"
	rpProj.KnownDevices = []devices.KnownDevice{}
	rpProj.SessionBindings = []devices.SessionBinding{}
	rpProj.PendingAttempts = []devices.PendingAttempt{}
	rpProj.ResetCeremony = &devices.ResetCeremony{
		ExcludedPasskeys: []string{}, ExcludedRecoveryRoles: []string{},
		ExpiresAt:  devices.FormatUtcSeconds(e.clock.Now().Add(10 * time.Minute)),
		Generation: "2", ResetCodeHash: resetDigest,
	}
	rpProj.Normalize()
	snap := e.st.Snapshot()
	_, stH, _ := devices.VaultStateProjectionSHA256(snap.VaultStateProjection())
	_, ldH, _ := devices.LockedDefensesProjectionSHA256(snap.LockedDefensesProjection())
	_, devH, _ := devices.DevicesStoreProjectionSHA256(&rpProj)
	_, rpW, _ := devices.ComputeWitness(sr.vaultID, "2", "2", curFence.WitnessHash, stH, ldH, devH)
	_, rpRet, _ := devices.RetainedCommitsProjectionSHA256(&rpProj)
	if err := devices.WriteDevicesFile(e.dataDir, e.metaKey, &devices.DevicesFile{
		Projection: rpProj, PrevWitnessHash: curFence.WitnessHash, WitnessHash: rpW,
	}); err != nil {
		t.Fatal(err)
	}
	rpFence := *curFence
	rpFence.EnforcementMode = devices.ModeResetPending
	rpFence.EnforcementGeneration = "2"
	rpFence.GlobalSignoutEpoch = "2"
	rpFence.FenceSeq = "2"
	rpFence.PrevWitnessHash = curFence.WitnessHash
	rpFence.VaultStateSHA256 = stH
	rpFence.LockedDefensesSHA256 = ldH
	rpFence.DevicesStoreSHA256 = devH
	rpFence.WitnessHash = rpW
	rpFence.CommitLedgerHead.RetainedCommitsSHA256 = rpRet
	if err := e.fence.CompareAndSwap(curFence.FenceSeq, curFence.WitnessHash, rpFence); err != nil {
		t.Fatal(err)
	}

	// Build a Handler backed by uncertainAdminStore: Snapshot() matches rpFence, DurableSnapshot() toggles uncertain!
	uStore := &uncertainAdminStore{Store: e.st}
	caObj, err := loadAdminTestCA(e.t, e.dataDir, e.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	h, err := admin.New(admin.Options{
		Store:         uStore,
		Vault:         e.v,
		Audit:         e.auditLog,
		RelyingParty:  webauthn.RelyingParty{ID: e.rpID, Origin: e.vaultOrigin},
		UIOrigin:      e.uiOrigin,
		CA:            caObj,
		ReadCookieKey: e.readCookieK,
		Now:           e.clock.Now,
		Logger:        slog.New(slog.NewJSONHandler(e.logs, nil)),
		DataDir:       e.dataDir,
		Fence:         e.fence,
		DeviceMetaKey: e.metaKey,
		SeamSecret:    e.seamSecret,
		AdmissionKey:  e.admissionKey,
		VaultOrigin:   e.vaultOrigin,
		VaultRPID:     e.rpID,
	})
	if err != nil {
		t.Fatal(err)
	}

	newDev := newTestInstallKey(t, devices.DeviceKindBrowser)
	resetAct := map[string]any{
		"kind": admin.KindVaultResetEnroll, "vault_id": sr.vaultID,
		"device_id": newDev.deviceID, "device_key_alg": newDev.alg,
		"device_public_key": newDev.pubB64, "device_kind": newDev.kind,
		"reset_auth_digest": resetDigest,
	}
	canonReset, err := webauthn.CanonicalAction(mustJSONBytes(t, resetAct))
	if err != nil {
		t.Fatal(err)
	}
	doReq := func(path string, body any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Mint one valid challenge BEFORE durability becomes uncertain so we can test Step B finish under uncertainty too!
	preOK := doReq("/v1/challenges", map[string]any{"action": json.RawMessage(canonReset), "reset_code": resetCode})
	if preOK.Code != http.StatusOK {
		t.Fatalf("pre-uncertainty reset challenge failed: %d %s", preOK.Code, preOK.Body.String())
	}
	var preOut struct {
		Nonce     webauthn.Base64URL `json:"nonce"`
		Challenge webauthn.Base64URL `json:"challenge"`
	}
	_ = json.Unmarshal(preOK.Body.Bytes(), &preOut)

	// Simulate post-rename dir-sync durability uncertainty: Snapshot() still returns the pre-Step-B state
	// matching rpFence, while DurableSnapshot() returns an error!
	uStore.uncertainErr = errors.New("state.json directory sync uncertain")

	// (1) POST /v1/challenges (vault.reset_enroll) MUST fail 503 fence_uncertain with ZERO challenge/wraps/cookie!
	chUncertain := doReq("/v1/challenges", map[string]any{"action": json.RawMessage(canonReset), "reset_code": resetCode})
	if chUncertain.Code != http.StatusServiceUnavailable ||
		!bytes.Contains(chUncertain.Body.Bytes(), []byte("fence_uncertain")) ||
		bytes.Contains(chUncertain.Body.Bytes(), []byte("wrapped_vault_keys")) ||
		bytes.Contains(chUncertain.Body.Bytes(), []byte(`"nonce"`)) ||
		len(chUncertain.Result().Cookies()) != 0 {
		t.Fatalf("reset challenge under durability uncertainty expected 503 fence_uncertain with zero challenge/wraps/cookie, got %d %s", chUncertain.Code, chUncertain.Body.String())
	}

	// (2) POST /v1/actions (vault.reset_enroll) using the previously issued nonce MUST fail 503 fence_uncertain
	//     with ZERO cookie and ZERO Fence transition!
	actUncertain := doReq("/v1/actions", map[string]any{
		"action":       json.RawMessage(canonReset),
		"nonce":        preOut.Nonce,
		"assertion":    e.mustAssert(sr.passkey, preOut.Challenge),
		"vault_key":    webauthn.Base64URL(sr.vaultKey),
		"reset_code":   resetCode,
		"device_proof": newDev.signActionProof(t, e, admin.KindVaultResetEnroll, sr.vaultID, canonReset, preOut.Nonce, e.clock.Now()),
	})
	if actUncertain.Code != http.StatusServiceUnavailable ||
		!bytes.Contains(actUncertain.Body.Bytes(), []byte("fence_uncertain")) ||
		len(actUncertain.Result().Cookies()) != 0 {
		t.Fatalf("reset finish under durability uncertainty expected 503 fence_uncertain with zero cookie, got %d %s", actUncertain.Code, actUncertain.Body.String())
	}
	afterUncertainFence, err := e.fence.Read()
	if err != nil {
		t.Fatal(err)
	}
	if afterUncertainFence.FenceSeq != rpFence.FenceSeq || afterUncertainFence.EnforcementMode != devices.ModeResetPending {
		t.Fatalf("durability-uncertain reset mutated external Fence: %+v", afterUncertainFence)
	}
}

// persistMutatedProjection writes an updated devices projection + matching external Fence witness
// (with an optional post-witness fenceOverride to test Fence-head disagreement) and reopens e.h.
func persistMutatedProjection(
	t *testing.T,
	e *r21Env,
	mutateProj func(*devices.DevicesProjection),
	mutateFence func(*devices.FenceRecord),
) {
	t.Helper()
	df, err := devices.ReadDevicesFile(e.dataDir, e.metaKey)
	if err != nil {
		t.Fatal(err)
	}
	if mutateProj != nil {
		mutateProj(&df.Projection)
	}
	df.Projection.Normalize()
	st := e.st.Snapshot()
	_, stH, err := devices.VaultStateProjectionSHA256(st.VaultStateProjection())
	if err != nil {
		t.Fatal(err)
	}
	_, ldH, err := devices.LockedDefensesProjectionSHA256(st.LockedDefensesProjection())
	if err != nil {
		t.Fatal(err)
	}
	_, devH, err := devices.DevicesStoreProjectionSHA256(&df.Projection)
	if err != nil {
		t.Fatal(err)
	}
	_, w, err := devices.ComputeWitness(
		df.Projection.VaultID,
		df.Projection.EnforcementGeneration,
		df.Projection.FenceSeq,
		df.PrevWitnessHash,
		stH, ldH, devH,
	)
	if err != nil {
		t.Fatal(err)
	}
	df.WitnessHash = w
	if err := devices.WriteDevicesFile(e.dataDir, e.metaKey, df); err != nil {
		t.Fatal(err)
	}
	fRec, err := e.fence.Read()
	if err != nil {
		t.Fatal(err)
	}
	fRec.EnforcementMode = df.Projection.EnforcementMode
	fRec.EnforcementGeneration = df.Projection.EnforcementGeneration
	fRec.GlobalSignoutEpoch = df.Projection.GlobalSignoutEpoch
	fRec.FenceSeq = df.Projection.FenceSeq
	fRec.PrevWitnessHash = df.PrevWitnessHash
	fRec.WitnessHash = w
	fRec.VaultStateSHA256 = stH
	fRec.LockedDefensesSHA256 = ldH
	fRec.DevicesStoreSHA256 = devH
	fRec.CommitLedgerHead.NextCommitSeq = df.Projection.CommitWatermarks.NextCommitSeq
	fRec.CommitLedgerHead.GCFloorCommitSeq = df.Projection.CommitWatermarks.GCFloorCommitSeq
	fRec.CommitLedgerHead.GCFloorDigestChain = df.Projection.CommitWatermarks.GCFloorDigestChain
	fRec.CommitLedgerHead.ContiguousAckedCommitSeq = df.Projection.CommitWatermarks.ContiguousAckedCommitSeq
	if mutateFence != nil {
		mutateFence(fRec)
	}
	raw, err := json.Marshal(fRec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.fencePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	e.open(nil)
}

func TestR21FirstSetupGenesisReconcileAboveGapAndCorruption(t *testing.T) {
	t.Parallel()
	reconcileReq := func(vaultID, gen, contig string, entries []map[string]any) []byte {
		if entries == nil {
			entries = []map[string]any{}
		}
		raw, _ := json.Marshal(map[string]any{
			"vault_id":                     vaultID,
			"gate_enforcement_generation":  gen,
			"contiguous_terminal_seq":      contig,
			"ledger_digest_at_contiguous":  devices.CommitChainGenesis(vaultID),
			"known_entries_above_gc_floor": entries,
			"last_rev_seq":                 "0",
		})
		return raw
	}

	// 1. Fresh vault.setup -> next_commit_seq="1" + exact liveFence.WitnessHash, preserved across vault.unlock (fence_seq="2").
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()
	f1, err := e.fence.Read()
	if err != nil {
		t.Fatal(err)
	}
	rc, respAny := e.h.SeamCommitReconcile(reconcileReq(sr.vaultID, "1", "0", nil))
	if rc != http.StatusOK {
		t.Fatalf("post-setup reconcile failed: %d %+v", rc, respAny)
	}
	respMap := respAny.(map[string]any)
	if respMap["next_commit_seq"] != "1" || respMap["fence_witness_hash"] != f1.WitnessHash || respMap["fence_seq"] != "1" {
		t.Fatalf("unexpected post-setup reconcile genesis fields: %+v (want w=%s)", respMap, f1.WitnessHash)
	}

	e.unlockVault(sr)
	f2, err := e.fence.Read()
	if err != nil {
		t.Fatal(err)
	}
	if f2.FenceSeq != "2" || f2.WitnessHash == f1.WitnessHash {
		t.Fatalf("expected vault.unlock to advance fence_seq to 2 and witness hash, got seq=%s", f2.FenceSeq)
	}
	rc, respAny = e.h.SeamCommitReconcile(reconcileReq(sr.vaultID, "1", "0", nil))
	if rc != http.StatusOK {
		t.Fatalf("post-unlock reconcile failed: %d %+v", rc, respAny)
	}
	respMap = respAny.(map[string]any)
	if respMap["next_commit_seq"] != "1" || respMap["fence_witness_hash"] != f2.WitnessHash || respMap["fence_seq"] != "2" {
		t.Fatalf("post-unlock reconcile must preserve next_commit_seq=1 with new witness %s, got %+v", f2.WitnessHash, respMap)
	}

	// 2. Current-gen unacked non-retired Class 2 commit at seq 1 -> next_commit_seq="2", zero floors, empty recovery lists!
	effDigest := devices.SHA256Hex([]byte("class2-effect-1"))
	persistMutatedProjection(t, e, func(p *devices.DevicesProjection) {
		p.CommitWatermarks.NextCommitSeq = "2"
		p.AuthorizedCommits = []devices.AuthorizedCommit{{
			Acked:                 false,
			CommitClass:           devices.CommitClassLivePublication,
			CommitID:              "c2-hidden-1",
			CommitSeq:             "1",
			CommittedFenceSeq:     p.FenceSeq,
			DecidedAt:             devices.FormatUtcSeconds(e.clock.Now()),
			EnforcementGeneration: "1",
			ExpiresAt:             devices.FormatUtcSeconds(e.clock.Now().Add(24 * time.Hour)),
			OpKind:                "signin.finish",
			PayloadSHA256:         devices.StrPtr(effDigest),
			Status:                devices.CommitStatusAuthorized,
		}}
	}, nil)
	rc, respAny = e.h.SeamCommitReconcile(reconcileReq(sr.vaultID, "1", "0", nil))
	if rc != http.StatusOK {
		t.Fatalf("hidden live Class 2 reconcile failed: %d %+v", rc, respAny)
	}
	respMap = respAny.(map[string]any)
	if respMap["next_commit_seq"] != "2" || respMap["gc_floor_commit_seq"] != "0" || respMap["contiguous_acked_commit_seq"] != "0" || respMap["all_acks_recorded"] != true {
		t.Fatalf("expected next_commit_seq=2 with zero floors and empty recovery lists, got %+v", respMap)
	}

	// 3. Above-gap known_entries_above_gc_floor verification (Class 2 applied, Class 2 publication_refused, unified generation boundary, negatives, and geSeq >= proxyNextSeq).
	eff2 := devices.SHA256Hex([]byte("class2-effect-2"))
	priorDigest := devices.CommitChainGenesis(sr.vaultID)
	setupAboveGap := func(t *testing.T) (*r21Env, setupResult) {
		t.Helper()
		env := newR21Env(t, nil)
		s := env.doAtomicR21Setup()
		prior := devices.CommitChainGenesis(s.vaultID)
		persistMutatedProjection(t, env, func(p *devices.DevicesProjection) {
			p.EnforcementGeneration = "2"
			p.CommitWatermarks.NextCommitSeq = "4"
			p.AuthorizedCommits = []devices.AuthorizedCommit{
				{
					Acked:                 false,
					CommitClass:           devices.CommitClassLivePublication,
					CommitID:              "c2-seq1",
					CommitSeq:             "1",
					CommittedFenceSeq:     p.FenceSeq,
					DecidedAt:             devices.FormatUtcSeconds(env.clock.Now()),
					EnforcementGeneration: "1",
					ExpiresAt:             devices.FormatUtcSeconds(env.clock.Now().Add(24 * time.Hour)),
					OpKind:                "signin.finish",
					PayloadSHA256:         devices.StrPtr(effDigest),
					Status:                devices.CommitStatusAuthorized,
				},
				{
					Acked:                 false,
					CommitClass:           devices.CommitClassLivePublication,
					CommitID:              "c2-seq2",
					CommitSeq:             "2",
					CommittedFenceSeq:     p.FenceSeq,
					DecidedAt:             devices.FormatUtcSeconds(env.clock.Now()),
					EnforcementGeneration: "1",
					ExpiresAt:             devices.FormatUtcSeconds(env.clock.Now().Add(24 * time.Hour)),
					OpKind:                "push.subscribe",
					PayloadSHA256:         devices.StrPtr(eff2),
					Status:                devices.CommitStatusAuthorized,
				},
				{
					Acked:                 false,
					CommitClass:           devices.CommitClassGenerationBoundary,
					CommitID:              "gb-commit-3",
					CommitSeq:             "3",
					CommittedFenceSeq:     p.FenceSeq,
					DecidedAt:             devices.FormatUtcSeconds(env.clock.Now()),
					EnforcementGeneration: "2",
					ExpiresAt:             devices.FormatUtcSeconds(env.clock.Now().Add(24 * time.Hour)),
					OpKind:                "generation_boundary",
					PayloadSHA256:         devices.StrPtr(prior),
					Status:                devices.CommitStatusGenerationResetBoundary,
				},
			}
			p.GenerationBoundaries = []devices.GenerationBoundary{{
				BoundaryCommitID:        "gb-commit-3",
				BoundaryCommitSeq:       "3",
				CommittedFenceSeq:       p.FenceSeq,
				DecidedAt:               devices.FormatUtcSeconds(env.clock.Now()),
				MaxPriorGenCommitSeq:    "2",
				NewGeneration:           "2",
				PrevGeneration:          "1",
				PriorGCFloorCommitSeq:   "0",
				PriorGCFloorDigestChain: prior,
			}}
		}, nil)
		return env, s
	}

	// Valid unacked above-gap: seq 2 applied (matching payload) + seq 3 unified boundary (exact BoundaryCommitID).
	{
		env, s := setupAboveGap(t)
		prior := devices.CommitChainGenesis(s.vaultID)
		rc, out := env.h.SeamCommitReconcile(reconcileReq(s.vaultID, "1", "0", []map[string]any{
			{"commit_seq": "2", "commit_id": "c2-seq2", "enforcement_generation": "1", "commit_class": "live_publication", "terminal_kind": "applied", "payload_sha256": eff2, "proxy_fence_seq": "1"},
			{"commit_seq": "3", "commit_id": "gb-commit-3", "enforcement_generation": "2", "commit_class": "generation_boundary", "terminal_kind": "generation_reset_boundary", "payload_sha256": prior, "proxy_fence_seq": "1"},
		}))
		if rc != http.StatusOK {
			t.Fatalf("valid above-gap applied + unified boundary expected 200, got %d %+v", rc, out)
		}
	}
	// Valid unacked above-gap: seq 2 publication_refused with null payload_sha256.
	{
		env, s := setupAboveGap(t)
		rc, out := env.h.SeamCommitReconcile(reconcileReq(s.vaultID, "1", "0", []map[string]any{
			{"commit_seq": "2", "commit_id": "c2-seq2", "enforcement_generation": "1", "commit_class": "live_publication", "terminal_kind": "publication_refused", "payload_sha256": nil, "proxy_fence_seq": "1"},
		}))
		if rc != http.StatusOK {
			t.Fatalf("valid above-gap publication_refused (null payload) expected 200, got %d %+v", rc, out)
		}
	}
	// Negative above-gap cases -> 503 gate_db_rollback_detected and Proxy fenced.
	badCases := []struct {
		name  string
		entry map[string]any
		code  string
	}{
		{"changed BoundaryCommitID", map[string]any{"commit_seq": "3", "commit_id": "wrong-gb-id", "enforcement_generation": "2", "commit_class": "generation_boundary", "terminal_kind": "generation_reset_boundary", "payload_sha256": priorDigest, "proxy_fence_seq": "1"}, "gate_db_rollback_detected"},
		{"non-null payload on publication_refused", map[string]any{"commit_seq": "2", "commit_id": "c2-seq2", "enforcement_generation": "1", "commit_class": "live_publication", "terminal_kind": "publication_refused", "payload_sha256": eff2, "proxy_fence_seq": "1"}, "gate_db_rollback_detected"},
		{"wrong payload on applied", map[string]any{"commit_seq": "2", "commit_id": "c2-seq2", "enforcement_generation": "1", "commit_class": "live_publication", "terminal_kind": "applied", "payload_sha256": devices.SHA256Hex([]byte("wrong")), "proxy_fence_seq": "1"}, "gate_db_rollback_detected"},
		{"conflicting terminal_kind", map[string]any{"commit_seq": "2", "commit_id": "c2-seq2", "enforcement_generation": "1", "commit_class": "live_publication", "terminal_kind": "terminal_gap_aborted", "payload_sha256": nil, "proxy_fence_seq": "1"}, "gate_db_rollback_detected"},
		{"geSeq >= proxyNextSeq", map[string]any{"commit_seq": "4", "commit_id": "future-4", "enforcement_generation": "2", "commit_class": "live_publication", "terminal_kind": "applied", "payload_sha256": eff2, "proxy_fence_seq": "1"}, "proxy_rollback_detected"},
	}
	for _, tc := range badCases {
		env, s := setupAboveGap(t)
		entry := tc.entry
		if tc.name == "changed BoundaryCommitID" {
			entry["payload_sha256"] = devices.CommitChainGenesis(s.vaultID)
		}
		rc, out := env.h.SeamCommitReconcile(reconcileReq(s.vaultID, "1", "0", []map[string]any{entry}))
		raw, _ := json.Marshal(out)
		if rc != http.StatusServiceUnavailable || !strings.Contains(string(raw), tc.code) {
			t.Fatalf("case %q expected 503 %s, got %d %s", tc.name, tc.code, rc, string(raw))
		}
		// Verify Proxy actually fenced itself.
		if rc2, _ := env.h.SeamCommitReconcile(reconcileReq(s.vaultID, "1", "0", nil)); rc2 == http.StatusOK {
			t.Fatalf("case %q did not fence proxy on rollback", tc.name)
		}
	}
	// Unknown above-gap sequence (< proxyNextSeq) -> 503 gate_db_rollback_detected.
	{
		env := newR21Env(t, nil)
		s := env.doAtomicR21Setup()
		persistMutatedProjection(t, env, func(p *devices.DevicesProjection) {
			p.CommitWatermarks.NextCommitSeq = "3"
		}, nil)
		rc, out := env.h.SeamCommitReconcile(reconcileReq(s.vaultID, "1", "0", []map[string]any{
			{"commit_seq": "2", "commit_id": "ghost-2", "enforcement_generation": "1", "commit_class": "live_publication", "terminal_kind": "applied", "payload_sha256": eff2, "proxy_fence_seq": "1"},
		}))
		raw, _ := json.Marshal(out)
		if rc != http.StatusServiceUnavailable || !strings.Contains(string(raw), "gate_db_rollback_detected") {
			t.Fatalf("unknown above-gap seq expected 503 gate_db_rollback_detected, got %d %s", rc, string(raw))
		}
	}

	// 4. Corrupt / Fence-head-mismatched / watermark-inconsistent NextCommitSeq -> fail closed 503 + fenced!
	corruptCases := []struct {
		name        string
		mutateProj  func(*devices.DevicesProjection)
		mutateFence func(*devices.FenceRecord)
	}{
		{"zero NextCommitSeq", func(p *devices.DevicesProjection) { p.CommitWatermarks.NextCommitSeq = "0" }, nil},
		{"non-canonical NextCommitSeq", func(p *devices.DevicesProjection) { p.CommitWatermarks.NextCommitSeq = "01" }, nil},
		{"Fence-head NextCommitSeq mismatch", nil, func(f *devices.FenceRecord) { f.CommitLedgerHead.NextCommitSeq = "2" }},
		{"NextCommitSeq <= ContiguousAcked", func(p *devices.DevicesProjection) {
			p.CommitWatermarks.NextCommitSeq = "1"
			p.CommitWatermarks.ContiguousAckedCommitSeq = "1"
		}, nil},
	}
	for _, tc := range corruptCases {
		env := newR21Env(t, nil)
		s := env.doAtomicR21Setup()
		persistMutatedProjection(t, env, tc.mutateProj, tc.mutateFence)
		rc, _ := env.h.SeamCommitReconcile(reconcileReq(s.vaultID, "1", "0", nil))
		if rc != http.StatusServiceUnavailable {
			t.Fatalf("corrupt case %q expected 503 fail-closed, got %d", tc.name, rc)
		}
	}
}

func TestR21SeamCommitResolveSeq1AndFetchRoute(t *testing.T) {
	t.Parallel()
	resolveBody := func(vaultID, commitID, class, op, gen, mode string) []byte {
		raw, _ := json.Marshal(map[string]any{
			"vault_id":                    vaultID,
			"commit_id":                   commitID,
			"commit_class":                class,
			"op_kind":                     op,
			"expected_current_generation": gen,
			"request_nonce":               devices.RandomB16(),
			"mode":                        mode,
		})
		return raw
	}

	// 1. Fresh setup + benign unlock (fence_seq=2, NextCommitSeq=1):
	//    - lookup_only when absent -> 404 commit_not_found with ZERO allocation (NextCommitSeq stays 1, FenceSeq stays 2)!
	//    - abort_if_absent when absent and NextCommitSeq=1 -> allocates AbortedByRecovery strictly at seq 1 (NextCommitSeq -> 2)!
	//    - lookup_only & abort_if_absent on that existing seq 1 -> returns existing TerminalGap (already_existed=true, ZERO mutation)!
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()
	e.unlockVault(sr)
	fBefore, err := e.fence.Read()
	if err != nil {
		t.Fatal(err)
	}

	callResolve := func(body []byte) (int, []byte) {
		code, payload := e.h.SeamCommitResolveSeq1(body)
		raw, _ := json.Marshal(payload)
		return code, raw
	}

	nfCode, nfRaw := callResolve(resolveBody(sr.vaultID, "missing-1", devices.CommitClassLivePublication, "signin.finish", "1", "lookup_only"))
	if nfCode != http.StatusNotFound || !strings.Contains(string(nfRaw), `"commit_not_found"`) {
		t.Fatalf("lookup_only absent expected 404 commit_not_found, got %d %s", nfCode, string(nfRaw))
	}
	fAfterLookup, _ := e.fence.Read()
	if fAfterLookup.FenceSeq != fBefore.FenceSeq || fAfterLookup.CommitLedgerHead.NextCommitSeq != "1" {
		t.Fatalf("lookup_only mutated Fence: before=%+v after=%+v", fBefore, fAfterLookup)
	}

	// abort_if_absent at NextCommitSeq=1 -> allocates strictly at commit_seq=1!
	allocCode, allocRaw := callResolve(resolveBody(sr.vaultID, "prep-1", devices.CommitClassHistoricDecision, "approval.finish", "1", "abort_if_absent"))
	if allocCode != http.StatusOK {
		t.Fatalf("abort_if_absent at seq 1 failed: %d %s", allocCode, string(allocRaw))
	}
	var allocOut map[string]any
	if err := json.Unmarshal(allocRaw, &allocOut); err != nil {
		t.Fatal(err)
	}
	tg := allocOut["terminal_gap"].(map[string]any)
	if allocOut["already_existed"] != false || tg["commit_seq"] != "1" || tg["commit_id"] != "prep-1" {
		t.Fatalf("unexpected seq-1 abort allocation response: %+v", allocOut)
	}
	fAfterAlloc, _ := e.fence.Read()
	if fAfterAlloc.CommitLedgerHead.NextCommitSeq != "2" {
		t.Fatalf("expected NextCommitSeq=2 after seq-1 abort, got %s", fAfterAlloc.CommitLedgerHead.NextCommitSeq)
	}

	// Repeat lookup_only on existing seq-1 gap -> 200 already_existed=true, zero mutation!
	existCode, existRaw := callResolve(resolveBody(sr.vaultID, "prep-1", devices.CommitClassHistoricDecision, "approval.finish", "1", "lookup_only"))
	if existCode != http.StatusOK || !strings.Contains(string(existRaw), `"already_existed":true`) {
		t.Fatalf("lookup_only existing seq-1 expected 200 already_existed=true, got %d %s", existCode, string(existRaw))
	}
	fAfterExist, _ := e.fence.Read()
	if fAfterExist.FenceSeq != fAfterAlloc.FenceSeq || fAfterExist.CommitLedgerHead.NextCommitSeq != "2" {
		t.Fatalf("lookup_only existing seq-1 mutated Fence")
	}

	// Absent commit when NextCommitSeq >= 2 under abort_if_absent -> 409 commit_seq_mismatch with ZERO mutation and proxy unfenced!
	misCode, misRaw := callResolve(resolveBody(sr.vaultID, "other-local-x", devices.CommitClassHistoricDecision, "approval.finish", "1", "abort_if_absent"))
	if misCode != http.StatusConflict || !strings.Contains(string(misRaw), `"commit_seq_mismatch"`) {
		t.Fatalf("abort_if_absent at NextCommitSeq=2 expected 409 commit_seq_mismatch, got %d %s", misCode, string(misRaw))
	}
	fAfterMismatch, _ := e.fence.Read()
	if fAfterMismatch.FenceSeq != fAfterAlloc.FenceSeq || fAfterMismatch.CommitLedgerHead.NextCommitSeq != "2" {
		t.Fatalf("commit_seq_mismatch mutated Fence")
	}

	// Existing POST /v1/devices/commit-abort-if-absent remains 100% unchanged and allocates at seq 2!
	abortV1Body, _ := json.Marshal(map[string]any{
		"vault_id":                    sr.vaultID,
		"commit_id":                   "post-grad-seq2",
		"commit_class":                devices.CommitClassHistoricDecision,
		"op_kind":                     "approval.finish",
		"expected_current_generation": "1",
		"request_nonce":               devices.RandomB16(),
	})
	v1Code, v1Any := e.h.SeamCommitAbortIfAbsent(abortV1Body)
	v1Raw, _ := json.Marshal(v1Any)
	if v1Code != http.StatusOK || !strings.Contains(string(v1Raw), `"commit_seq":"2"`) {
		t.Fatalf("legacy commit-abort-if-absent expected 200 at seq 2, got %d %s", v1Code, string(v1Raw))
	}

	// Existing commit at seq 2 queried via commit-resolve-seq1 (BOTH lookup_only and abort_if_absent) -> 409 commit_seq_mismatch with zero mutation!
	fBeforeSeq2Check, _ := e.fence.Read()
	for _, mode := range []string{"lookup_only", "abort_if_absent"} {
		s2Code, s2Raw := callResolve(resolveBody(sr.vaultID, "post-grad-seq2", devices.CommitClassHistoricDecision, "approval.finish", "1", mode))
		if s2Code != http.StatusConflict || !strings.Contains(string(s2Raw), `"commit_seq_mismatch"`) {
			t.Fatalf("existing seq-2 commit under %s expected 409 commit_seq_mismatch, got %d %s", mode, s2Code, string(s2Raw))
		}
	}
	fAfterSeq2Check, _ := e.fence.Read()
	if fAfterSeq2Check.FenceSeq != fBeforeSeq2Check.FenceSeq || fAfterSeq2Check.CommitLedgerHead.NextCommitSeq != fBeforeSeq2Check.CommitLedgerHead.NextCommitSeq {
		t.Fatalf("existing seq-2 commit_seq_mismatch mutated Fence")
	}

	// Existing authorized Class 2 commit at seq 1 -> lookup_only returns signed CommitReceipt (status="authorized") with ZERO mutation!
	e2 := newR21Env(t, nil)
	sr2 := e2.doAtomicR21Setup()
	eff := devices.SHA256Hex([]byte("c2-auth-seq1"))
	bodyH := devices.SHA256Hex([]byte(`{"ceremony_id":"cer-1"}`))
	persistMutatedProjection(t, e2, func(p *devices.DevicesProjection) {
		p.CommitWatermarks.NextCommitSeq = "2"
		p.AuthorizedCommits = []devices.AuthorizedCommit{{
			Acked:                   false,
			AuthID:                  devices.StrPtr("auth-1"),
			BodySHA256:              devices.StrPtr(bodyH),
			CeremonyID:              devices.StrPtr("cer-1"),
			CommitClass:             devices.CommitClassLivePublication,
			CommitID:                "c2-auth-seq1",
			CommitSeq:               "1",
			CommittedFenceSeq:       p.FenceSeq,
			DecidedAt:               devices.FormatUtcSeconds(e2.clock.Now()),
			DeviceID:                devices.StrPtr(sr2.deviceKey.deviceID),
			DeviceRevocationVersion: devices.StrPtr("1"),
			EnforcementGeneration:   "1",
			ExpiresAt:               devices.FormatUtcSeconds(e2.clock.Now().Add(24 * time.Hour)),
			GlobalSignoutEpoch:      devices.StrPtr("1"),
			OpKind:                  "signin.finish",
			PasskeyID:               devices.StrPtr(devices.EncodeB64u(sr2.passkey.ID)),
			PayloadSHA256:           devices.StrPtr(eff),
			Purpose:                 devices.StrPtr("gate.signin_finish"),
			Status:                  devices.CommitStatusAuthorized,
		}}
	}, nil)
	f2Before, _ := e2.fence.Read()
	rcAuth, rawAuthAny := e2.h.SeamCommitResolveSeq1(resolveBody(sr2.vaultID, "c2-auth-seq1", devices.CommitClassLivePublication, "signin.finish", "1", "lookup_only"))
	rawAuth, _ := json.Marshal(rawAuthAny)
	if rcAuth != http.StatusOK || !strings.Contains(string(rawAuth), `"status":"authorized"`) || !strings.Contains(string(rawAuth), `"commit_seq":"1"`) || !strings.Contains(string(rawAuth), `"mac":`) {
		t.Fatalf("lookup_only existing authorized seq-1 expected 200 signed CommitReceipt, got %d %s", rcAuth, string(rawAuth))
	}
	// Confirm retained CommitAuthorizeReceipt has NO result_sha256 field (v7 §2.2 C2 invariant).
	if strings.Contains(string(rawAuth), `"result_sha256"`) {
		t.Fatalf("retained CommitAuthorizeReceipt must not carry result_sha256: %s", string(rawAuth))
	}
	f2After, _ := e2.fence.Read()
	if f2After.FenceSeq != f2Before.FenceSeq || f2After.CommitLedgerHead.NextCommitSeq != f2Before.CommitLedgerHead.NextCommitSeq {
		t.Fatalf("lookup_only existing authorized seq-1 mutated Fence")
	}
}

func TestR21DirectProxyRelayPostHealthLinearizationAndHeldProbeCut(t *testing.T) {
	t.Parallel()
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()
	f1, err := e.fence.Read()
	if err != nil {
		t.Fatal(err)
	}

	var gMu sync.Mutex
	gBoot := devices.RandomB16()
	gWitness := f1.WitnessHash
	gVault := sr.vaultID
	gGen := "1"
	var relayHits atomic.Int32
	var holdEntered chan struct{}
	var holdRelease chan struct{}

	gateSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			gMu.Lock()
			entered, release := holdEntered, holdRelease
			wit, vid, gen := gWitness, gVault, gGen
			gMu.Unlock()
			if entered != nil {
				close(entered)
				<-release
			}
			nonce := r.Header.Get("X-Scro-Admission-Nonce")
			w.Header().Set("X-Scro-Admission-Ack", devices.ComputeAdmissionAck(e.admissionKey, "gate", gBoot, nonce, gen, devices.ModeEnforced, wit))
			w.Header().Set("Content-Type", "application/json")
			resp := map[string]any{
				"ok":                     true,
				"r21_device_auth_v1":     true,
				"boot_id":                gBoot,
				"vault_id":               vid,
				"mode":                   devices.ModeEnforced,
				"enforcement_generation": gen,
			}
			if wit != "" {
				resp["fence_witness_hash"] = wit
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/vault/") {
			relayHits.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer gateSrv.Close()

	cfg, err := config.Parse([]string{
		"SCRO_PROXY_VAULT_ORIGIN=" + e.vaultOrigin,
		"SCRO_PROXY_GATE_URL=" + gateSrv.URL,
		"SCRO_PROXY_SEAM_SECRET=" + e.seamSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	realRelay := gate.NewRelay(*cfg.GateProcess, e.vaultOrigin, 0, nil)
	rcKey, err := admin.LoadOrCreateReadCookieKey(e.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	caObj, err := loadAdminTestCA(e.t, e.dataDir, e.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	h, err := admin.New(admin.Options{
		Store:         e.st,
		Vault:         e.v,
		Audit:         e.auditLog,
		RelyingParty:  webauthn.RelyingParty{ID: e.rpID, Origin: e.vaultOrigin},
		UIOrigin:      e.uiOrigin,
		CA:            caObj,
		ReadCookieKey: rcKey,
		Relay:         realRelay,
		RelayNames:    admin.RelayNames,
		Now:           e.clock.Now,
		Logger:        slog.New(slog.NewJSONHandler(e.logs, nil)),
		DataDir:       e.dataDir,
		Fence:         e.fence,
		DeviceMetaKey: e.metaKey,
		SeamSecret:    e.seamSecret,
		AdmissionKey:  e.admissionKey,
		VaultOrigin:   e.vaultOrigin,
		VaultRPID:     e.rpID,
	})
	if err != nil {
		t.Fatal(err)
	}

	callRelay := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/relay/signin.begin", bytes.NewReader([]byte(`{}`)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Exact matching W1 at NextCommitSeq=1, gen=1, epoch=1 -> 200 OK.
	if rec := callRelay(); rec.Code != http.StatusOK || relayHits.Load() != 1 {
		t.Fatalf("valid genesis direct relay expected 200 (hits=1), got %d hits=%d %s", rec.Code, relayHits.Load(), rec.Body.String())
	}

	// 2. Held-probe cut under allocator serialization (h.mu):
	//    While InspectGateHealth is in flight, direct-seam allocator allocates seq 1 (W1 -> W2, NextCommitSeq 1 -> 2).
	//    Held Gate health returns authenticated W1 -> post-health h.mu check MUST refuse 502 gate_incompatible with ZERO forwarding!
	entered := make(chan struct{})
	release := make(chan struct{})
	gMu.Lock()
	holdEntered = entered
	holdRelease = release
	gMu.Unlock()

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- callRelay() }()
	<-entered

	abortBody, _ := json.Marshal(map[string]any{
		"vault_id":                    sr.vaultID,
		"commit_id":                   "direct-seam-race-1",
		"commit_class":                devices.CommitClassHistoricDecision,
		"op_kind":                     "approval.finish",
		"expected_current_generation": "1",
		"request_nonce":               devices.RandomB16(),
		"mode":                        "abort_if_absent",
	})
	if rc, out := h.SeamCommitResolveSeq1(abortBody); rc != http.StatusOK {
		t.Fatalf("direct-seam allocation during held health probe failed: %d %+v", rc, out)
	}
	close(release)
	recCut := <-done
	gMu.Lock()
	holdEntered = nil
	holdRelease = nil
	gMu.Unlock()
	if recCut.Code != http.StatusBadGateway || !strings.Contains(recCut.Body.String(), "gate_incompatible") || relayHits.Load() != 1 {
		t.Fatalf("held-probe cut expected 502 gate_incompatible with zero forward (hits=1), got %d hits=%d %s", recCut.Code, relayHits.Load(), recCut.Body.String())
	}

	// 3. Even if Gate updates to W2, NextCommitSeq is now "2", so advertising a genesis fence_witness_hash MUST still fail 502!
	f2, _ := e.fence.Read()
	gMu.Lock()
	gWitness = f2.WitnessHash
	gMu.Unlock()
	if rec := callRelay(); rec.Code != http.StatusBadGateway || relayHits.Load() != 1 {
		t.Fatalf("genesis witness with NextCommitSeq=2 expected 502, got %d hits=%d %s", rec.Code, relayHits.Load(), rec.Body.String())
	}

	// 4. Normal post-commit-1 graduated Gate (fence_witness_hash omitted) with NextCommitSeq >= 2 admits cleanly!
	gMu.Lock()
	gWitness = ""
	gMu.Unlock()
	if rec := callRelay(); rec.Code != http.StatusOK || relayHits.Load() != 2 {
		t.Fatalf("graduated post-commit-1 direct relay expected 200 (hits=2), got %d hits=%d %s", rec.Code, relayHits.Load(), rec.Body.String())
	}
}

// Pairing a device commits to the fence three times. Gate pins a first-setup
// witness and otherwise refreshes it on a poll, which never runs here.
func TestR21SignInRightAfterPairingOnFreshVault(t *testing.T) {
	t.Parallel()
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()

	readWitness := func() string {
		t.Helper()
		f, err := e.fence.Read()
		if err != nil {
			t.Fatal(err)
		}
		if f.CommitLedgerHead.NextCommitSeq != "1" {
			t.Fatalf("next_commit_seq = %s, want 1", f.CommitLedgerHead.NextCommitSeq)
		}
		return f.WitnessHash
	}

	var gMu sync.Mutex
	pinned := readWitness()
	refreshes := true // whether Gate answers a refresh by reading the fence
	pinnedWitness := func() string {
		gMu.Lock()
		defer gMu.Unlock()
		return pinned
	}
	setRefreshes := func(on bool) {
		gMu.Lock()
		defer gMu.Unlock()
		refreshes = on
	}
	refreshed := make(chan struct{}, 64)
	var signins atomic.Int32
	boot := devices.RandomB16()
	gateSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/health":
			wit := pinnedWitness()
			w.Header().Set("X-Scro-Admission-Ack", devices.ComputeAdmissionAck(e.admissionKey, "gate", boot, r.Header.Get("X-Scro-Admission-Nonce"), "1", devices.ModeEnforced, wit))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "r21_device_auth_v1": true, "boot_id": boot, "vault_id": sr.vaultID,
				"mode": devices.ModeEnforced, "enforcement_generation": "1", "fence_witness_hash": wit,
			})
			return
		case "/v1/internal/fence-witness/refresh":
			if r.Header.Get("Authorization") != "Bearer "+e.seamSecret {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			gMu.Lock()
			if f, err := e.fence.Read(); err == nil && refreshes {
				pinned = f.WitnessHash
			}
			gMu.Unlock()
			refreshed <- struct{}{}
		case "/v1/vault/signin.begin":
			signins.Add(1)
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer gateSrv.Close()

	cfg, err := config.Parse([]string{
		"SCRO_PROXY_VAULT_ORIGIN=" + e.vaultOrigin,
		"SCRO_PROXY_GATE_URL=" + gateSrv.URL,
		"SCRO_PROXY_SEAM_SECRET=" + e.seamSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	caObj, err := loadAdminTestCA(t, e.dataDir, e.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	e.h, err = admin.New(admin.Options{
		Store:         e.st,
		Vault:         e.v,
		Audit:         e.auditLog,
		RelyingParty:  webauthn.RelyingParty{ID: e.rpID, Origin: e.vaultOrigin},
		UIOrigin:      e.uiOrigin,
		CA:            caObj,
		ReadCookieKey: e.readCookieK,
		Relay:         gate.NewRelay(*cfg.GateProcess, e.vaultOrigin, 0, nil),
		RelayNames:    admin.RelayNames,
		Now:           e.clock.Now,
		Logger:        slog.New(slog.NewJSONHandler(e.logs, nil)),
		DataDir:       e.dataDir,
		Fence:         e.fence,
		DeviceMetaKey: e.metaKey,
		SeamSecret:    e.seamSecret,
		AdmissionKey:  e.admissionKey,
		VaultOrigin:   e.vaultOrigin,
		VaultRPID:     e.rpID,
	})
	if err != nil {
		t.Fatal(err)
	}

	awaitRefresh := func(why string) {
		t.Helper()
		select {
		case <-refreshed:
		case <-time.After(10 * time.Second):
			t.Fatalf("no witness refresh reached Gate after %s", why)
		}
	}
	// pair runs one full enrollment and returns after Gate answered the refresh
	// each of its three commits asked for.
	pair := func(label string) {
		t.Helper()
		e.clock.Advance(10 * time.Second)
		dev := newTestInstallKey(t, devices.DeviceKindBrowser)
		commit := func(step string, run func() *httptest.ResponseRecorder) *httptest.ResponseRecorder {
			t.Helper()
			before := readWitness()
			rec := run()
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: %d %s", step, rec.Code, rec.Body.String())
			}
			if readWitness() == before {
				t.Fatalf("%s did not advance the witness", step)
			}
			awaitRefresh(step)
			return rec
		}
		rec := commit("enroll start", func() *httptest.ResponseRecorder {
			canon, nonce, ch := e.issueChallenge(map[string]any{
				"kind": admin.KindDeviceEnrollStart, "vault_id": sr.vaultID,
				"device_id": dev.deviceID, "device_key_alg": dev.alg,
				"device_public_key": dev.pubB64, "device_kind": dev.kind, "label": label,
			})
			return e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
				"action": json.RawMessage(canon), "nonce": webauthn.Base64URL(nonce),
				"assertion":    e.mustAssert(sr.passkey, ch),
				"device_proof": dev.signActionProof(t, e, admin.KindDeviceEnrollStart, sr.vaultID, canon, nonce, e.clock.Now()),
			}, nil)
		})
		var start struct {
			AttemptID       string `json:"attempt_id"`
			MatchGeneration string `json:"match_generation"`
			MatchNumber     string `json:"match_number"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &start); err != nil {
			t.Fatal(err)
		}
		commit("enroll confirm", func() *httptest.ResponseRecorder {
			canon, nonce, ch := e.issueChallenge(map[string]any{
				"kind": admin.KindDeviceEnrollConfirm, "vault_id": sr.vaultID,
				"attempt_id": start.AttemptID, "operation_id": devices.RandomB16(),
				"target_device_id": dev.deviceID, "target_device_public_key": dev.pubB64,
				"confirmer_device_id": sr.deviceKey.deviceID, "match_generation": start.MatchGeneration,
			})
			return e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
				"action": json.RawMessage(canon), "nonce": webauthn.Base64URL(nonce),
				"assertion":    e.mustAssert(sr.passkey, ch),
				"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindDeviceEnrollConfirm, sr.vaultID, canon, nonce, e.clock.Now()),
				"match_number": start.MatchNumber,
			}, nil)
		})
		commit("claim", func() *httptest.ResponseRecorder {
			op := devices.RandomB16()
			body, err := json.Marshal(map[string]string{"attempt_id": start.AttemptID, "device_id": dev.deviceID, "operation_id": op})
			if err != nil {
				t.Fatal(err)
			}
			hdr := dev.signCeremonyHeader(t, e, "device.attempt.claim", sr.vaultID, devices.ScopeDigestAttemptClaim(sr.vaultID, start.AttemptID, op), body, e.clock.Now())
			return e.doJSON(http.MethodPost, "/v1/devices/attempts/"+start.AttemptID+"/claim", json.RawMessage(body), map[string]string{"X-Scro-Device-Proof": hdr})
		})
	}
	signIn := func() *httptest.ResponseRecorder {
		return e.doJSON(http.MethodPost, "/v1/relay/signin.begin", json.RawMessage(`{}`), nil)
	}

	// 1. The commits alone bring Gate's pinned witness up to date.
	pair("Woken laptop")
	if got, want := pinnedWitness(), readWitness(); got != want {
		t.Fatalf("Gate pins %s after pairing, want the live witness %s", got, want)
	}
	if rec := signIn(); rec.Code != http.StatusOK || signins.Load() != 1 {
		t.Fatalf("sign-in after pairing = %d %s, forwarded %d", rec.Code, rec.Body.String(), signins.Load())
	}
	if n := len(refreshed); n != 0 {
		t.Fatalf("sign-in with a current witness asked for %d refreshes", n)
	}

	// 2. While Gate stays three commits behind, sign-in asks once and is refused.
	setRefreshes(false)
	pair("Missed laptop")
	rec := signIn()
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "gate first-setup witness does not match live Fence") || signins.Load() != 1 {
		t.Fatalf("sign-in with a stale witness = %d %s, forwarded %d", rec.Code, rec.Body.String(), signins.Load())
	}
	if n := len(refreshed); n != 1 {
		t.Fatalf("refused sign-in asked for %d refreshes, want 1", n)
	}
	<-refreshed

	// 3. Every wake was lost, but Gate can refresh again: the first sign-in works.
	setRefreshes(true)
	if rec := signIn(); rec.Code != http.StatusOK || signins.Load() != 2 {
		t.Fatalf("sign-in after lost wakes = %d %s, forwarded %d", rec.Code, rec.Body.String(), signins.Load())
	}
}

func TestR21ConcurrentLaggingSignInCoalescesGenesisRefresh(t *testing.T) {
	t.Parallel()
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()

	readWitness := func() string {
		t.Helper()
		f, err := e.fence.Read()
		if err != nil {
			t.Fatal(err)
		}
		return f.WitnessHash
	}

	var gMu sync.Mutex
	pinned := readWitness()
	refreshEnabled := false
	pinnedWitness := func() string {
		gMu.Lock()
		defer gMu.Unlock()
		return pinned
	}

	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	staleHealthSeen := make(chan struct{}, 64)
	var refreshCalls atomic.Int32
	var signins atomic.Int32
	boot := devices.RandomB16()
	gateSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/health":
			wit := pinnedWitness()
			w.Header().Set("X-Scro-Admission-Ack", devices.ComputeAdmissionAck(e.admissionKey, "gate", boot, r.Header.Get("X-Scro-Admission-Nonce"), "1", devices.ModeEnforced, wit))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "r21_device_auth_v1": true, "boot_id": boot, "vault_id": sr.vaultID,
				"mode": devices.ModeEnforced, "enforcement_generation": "1", "fence_witness_hash": wit,
			})
			select {
			case staleHealthSeen <- struct{}{}:
			default:
			}
			return
		case "/v1/internal/fence-witness/refresh":
			if r.Header.Get("Authorization") != "Bearer "+e.seamSecret {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			gMu.Lock()
			enabled := refreshEnabled
			gMu.Unlock()
			if enabled {
				n := refreshCalls.Add(1)
				if n == 1 {
					close(firstEntered)
					<-releaseFirst
				}
				if f, err := e.fence.Read(); err == nil {
					gMu.Lock()
					pinned = f.WitnessHash
					gMu.Unlock()
				}
			}
		case "/v1/vault/signin.begin":
			signins.Add(1)
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer gateSrv.Close()

	cfg, err := config.Parse([]string{
		"SCRO_PROXY_VAULT_ORIGIN=" + e.vaultOrigin,
		"SCRO_PROXY_GATE_URL=" + gateSrv.URL,
		"SCRO_PROXY_SEAM_SECRET=" + e.seamSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	caObj, err := loadAdminTestCA(t, e.dataDir, e.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	e.h, err = admin.New(admin.Options{
		Store:         e.st,
		Vault:         e.v,
		Audit:         e.auditLog,
		RelyingParty:  webauthn.RelyingParty{ID: e.rpID, Origin: e.vaultOrigin},
		UIOrigin:      e.uiOrigin,
		CA:            caObj,
		ReadCookieKey: e.readCookieK,
		Relay:         gate.NewRelay(*cfg.GateProcess, e.vaultOrigin, 0, nil),
		RelayNames:    admin.RelayNames,
		Now:           e.clock.Now,
		Logger:        slog.New(slog.NewJSONHandler(e.logs, nil)),
		DataDir:       e.dataDir,
		Fence:         e.fence,
		DeviceMetaKey: e.metaKey,
		SeamSecret:    e.seamSecret,
		AdmissionKey:  e.admissionKey,
		VaultOrigin:   e.vaultOrigin,
		VaultRPID:     e.rpID,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Advance the fence by two commits while refreshes are ignored so Gate lags past Lag-1.
	e.clock.Advance(10 * time.Second)
	dev := newTestInstallKey(t, devices.DeviceKindBrowser)
	canon, nonce, ch := e.issueChallenge(map[string]any{
		"kind": admin.KindDeviceEnrollStart, "vault_id": sr.vaultID,
		"device_id": dev.deviceID, "device_key_alg": dev.alg,
		"device_public_key": dev.pubB64, "device_kind": dev.kind, "label": "Burst laptop",
	})
	rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action": json.RawMessage(canon), "nonce": webauthn.Base64URL(nonce),
		"assertion":    e.mustAssert(sr.passkey, ch),
		"device_proof": dev.signActionProof(t, e, admin.KindDeviceEnrollStart, sr.vaultID, canon, nonce, e.clock.Now()),
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("enroll start: %d %s", rec.Code, rec.Body.String())
	}
	var start struct {
		AttemptID       string `json:"attempt_id"`
		MatchGeneration string `json:"match_generation"`
		MatchNumber     string `json:"match_number"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &start); err != nil {
		t.Fatal(err)
	}
	canon, nonce, ch = e.issueChallenge(map[string]any{
		"kind": admin.KindDeviceEnrollConfirm, "vault_id": sr.vaultID,
		"attempt_id": start.AttemptID, "operation_id": devices.RandomB16(),
		"target_device_id": dev.deviceID, "target_device_public_key": dev.pubB64,
		"confirmer_device_id": sr.deviceKey.deviceID, "match_generation": start.MatchGeneration,
	})
	rec = e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action": json.RawMessage(canon), "nonce": webauthn.Base64URL(nonce),
		"assertion":    e.mustAssert(sr.passkey, ch),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindDeviceEnrollConfirm, sr.vaultID, canon, nonce, e.clock.Now()),
		"match_number": start.MatchNumber,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("enroll confirm: %d %s", rec.Code, rec.Body.String())
	}

	gMu.Lock()
	refreshEnabled = true
	gMu.Unlock()

	const burst = 8
	codes := make([]int, burst)
	var wg sync.WaitGroup
	// Launch the first caller and wait until its refresh is in flight on Gate.
	wg.Add(1)
	go func() {
		defer wg.Done()
		codes[0] = e.doJSON(http.MethodPost, "/v1/relay/signin.begin", json.RawMessage(`{}`), nil).Code
	}()
	select {
	case <-firstEntered:
	case <-time.After(10 * time.Second):
		t.Fatal("first refresh did not reach Gate")
	}

	// Launch the rest of the burst while the first refresh is held in flight.
	for i := 1; i < burst; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[idx] = e.doJSON(http.MethodPost, "/v1/relay/signin.begin", json.RawMessage(`{}`), nil).Code
		}()
	}

	// Wait until every caller has observed the stale witness on /api/health
	// while the first refresh is still held in flight, then release it.
	for i := 0; i < burst; i++ {
		select {
		case <-staleHealthSeen:
		case <-time.After(10 * time.Second):
			t.Fatalf("only %d of %d callers probed /api/health", i, burst)
		}
	}
	close(releaseFirst)
	wg.Wait()

	for i, code := range codes {
		if code != http.StatusOK {
			t.Fatalf("caller %d got status %d, want 200", i, code)
		}
	}
	if got := refreshCalls.Load(); got > 2 {
		t.Fatalf("burst of %d lagging sign-ins triggered %d outbound refreshes, want <= 2", burst, got)
	}
	if got := signins.Load(); got != burst {
		t.Fatalf("forwarded %d sign-ins, want %d", got, burst)
	}
}

// TestR21DirectProxyRelayStagedPostHealthAndEnforcedEpoch2 proves v12 §1.1 & §1.2
// on direct Proxy /v1/relay/* forwarding:
// (1) ModeStaged (gen="0") requires live post-health witness match under h.mu,
//
//	rejecting omitted witness (cold start), wrong vault_id, and held-probe
//	staged session.end_all (W1 -> W2, epoch 1 -> 2) with 502 gate_incompatible
//	and zero forwarding, then admitting cleanly once Gate refreshes to W2;
//
// (2) After staged session.end_all + device.enroll.recover promotion to enforced
//
//	gen="1" at GlobalSignoutEpoch="2", exact post-health witness admits cleanly
//	while stale witness fails closed 502.
func TestR21DirectProxyRelayStagedPostHealthAndEnforcedEpoch2(t *testing.T) {
	t.Parallel()
	e := newR21Env(t, nil)
	// Seed a legacy pre-R21 vault with a primary unlocking passkey and recovery passkey (C268)
	// so opening admin.New bootstraps into real ModeStaged (gen="0", epoch="1").
	vk := softpasskey.NewVaultKey()
	vc, err := vault.SealVaultCheck(vk)
	if err != nil {
		t.Fatal(err)
	}
	vidSum := sha256.Sum256(vc)
	vaultID := hex.EncodeToString(vidSum[:])
	pk, reg, err := e.auth.Register(softpasskey.NewPRFSalt())
	if err != nil {
		t.Fatal(err)
	}
	salt := softpasskey.NewPRFSalt()
	wrapped, err := softpasskey.WrapWithPRF(pk.PRF(salt), vk)
	if err != nil {
		t.Fatal(err)
	}
	be := webauthn.BackupEligible(reg.AuthenticatorData)
	recPK, recReg, err := e.auth.Register(softpasskey.NewPRFSalt())
	if err != nil {
		t.Fatal(err)
	}
	recSalt := softpasskey.NewPRFSalt()
	recWrapped, err := softpasskey.WrapWithPRF(recPK.PRF(recSalt), vk)
	if err != nil {
		t.Fatal(err)
	}
	recBE := webauthn.BackupEligible(recReg.AuthenticatorData)
	macKey, err := vault.NewMACKey(vk)
	if err != nil {
		t.Fatal(err)
	}
	defer macKey.Clear()

	st, err := store.Open(e.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(s *store.State) error {
		s.VaultCheck = vc
		p1 := store.Passkey{
			CredentialID: pk.ID, Name: "Owner", PublicKey: reg.PublicKey, Alg: reg.Alg,
			PRFSalt: salt, WrappedVaultKey: wrapped, BackupEligible: &be, CreatedAt: e.clock.Now(),
		}
		m1, err := p1.MACMessage()
		if err != nil {
			return err
		}
		p1.MAC, err = macKey.RecordMAC(m1)
		if err != nil {
			return err
		}
		recAt := e.clock.Now().Add(-time.Hour)
		p2 := store.Passkey{
			CredentialID: recPK.ID, Name: "Recovery",
			PublicKey: recReg.PublicKey, Alg: recReg.Alg,
			PRFSalt: recSalt, WrappedVaultKey: recWrapped, BackupEligible: &recBE,
			Recovery: &recAt, CreatedAt: recAt,
		}
		m2, err := p2.MACMessage()
		if err != nil {
			return err
		}
		p2.MAC, err = macKey.RecordMAC(m2)
		if err != nil {
			return err
		}
		s.Passkeys = []store.Passkey{p1, p2}
		return s.Seal(macKey)
	}); err != nil {
		t.Fatal(err)
	}
	e.st = st
	e.v = vault.New(vc, e.clock, nil)

	var gMu sync.Mutex
	gBoot := devices.RandomB16()
	gMode := devices.ModeStaged
	gGen := "0"
	gVault := vaultID
	gWitness := ""
	var relayHits atomic.Int32
	var holdEntered chan struct{}
	var holdRelease chan struct{}

	gateSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			w.Header().Set("X-Scro-Admission-Ack", devices.ComputeAdmissionAck(e.admissionKey, "gate", gBoot, nonce, gen, mode, wit))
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
		if strings.HasPrefix(r.URL.Path, "/v1/vault/") {
			relayHits.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer gateSrv.Close()

	cfg, err := config.Parse([]string{
		"SCRO_PROXY_VAULT_ORIGIN=" + e.vaultOrigin,
		"SCRO_PROXY_GATE_URL=" + gateSrv.URL,
		"SCRO_PROXY_SEAM_SECRET=" + e.seamSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	realRelay := gate.NewRelay(*cfg.GateProcess, e.vaultOrigin, 0, nil)
	rcKey, err := admin.LoadOrCreateReadCookieKey(e.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	caObj, err := loadAdminTestCA(e.t, e.dataDir, e.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	h, err := admin.New(admin.Options{
		Store:         e.st,
		Vault:         e.v,
		Audit:         e.auditLog,
		RelyingParty:  webauthn.RelyingParty{ID: e.rpID, Origin: e.vaultOrigin},
		UIOrigin:      e.uiOrigin,
		CA:            caObj,
		ReadCookieKey: rcKey,
		Relay:         realRelay,
		RelayNames:    admin.RelayNames,
		Now:           e.clock.Now,
		Logger:        slog.New(slog.NewJSONHandler(e.logs, nil)),
		DataDir:       e.dataDir,
		Fence:         e.fence,
		DeviceMetaKey: e.metaKey,
		SeamSecret:    e.seamSecret,
		AdmissionKey:  e.admissionKey,
		VaultOrigin:   e.vaultOrigin,
		VaultRPID:     e.rpID,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.h = h

	f1, err := e.fence.Read()
	if err != nil || f1.EnforcementMode != devices.ModeStaged || f1.EnforcementGeneration != "0" || f1.GlobalSignoutEpoch != "1" {
		t.Fatalf("expected initial staged fence gen=0 epoch=1, got %+v err=%v", f1, err)
	}
	callRelay := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/relay/signin.begin", bytes.NewReader([]byte(`{}`)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Omitted witness (cold-boot Gate) -> 502 gate_incompatible, zero forward.
	if rec := callRelay(); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "gate_incompatible") || relayHits.Load() != 0 {
		t.Fatalf("staged omitted witness expected 502 gate_incompatible (hits=0), got %d hits=%d %s", rec.Code, relayHits.Load(), rec.Body.String())
	}

	// 2. Wrong vault_id -> 502 gate_incompatible, zero forward.
	gMu.Lock()
	gVault = devices.SHA256Hex([]byte("other-vault"))
	gWitness = f1.WitnessHash
	gMu.Unlock()
	if rec := callRelay(); rec.Code != http.StatusBadGateway || relayHits.Load() != 0 {
		t.Fatalf("staged wrong vault_id expected 502 (hits=0), got %d hits=%d %s", rec.Code, relayHits.Load(), rec.Body.String())
	}

	// 3. Matching live staged witness W1 -> 200 OK (hits=1).
	gMu.Lock()
	gVault = vaultID
	gWitness = f1.WitnessHash
	gMu.Unlock()
	if rec := callRelay(); rec.Code != http.StatusOK || relayHits.Load() != 1 {
		t.Fatalf("staged matching witness expected 200 (hits=1), got %d hits=%d %s", rec.Code, relayHits.Load(), rec.Body.String())
	}

	// 4. Held-probe cut under h.mu: run real staged session.end_all (epoch 1->2, W1->W2) while InspectGateHealth is held.
	//    Held Gate returns authenticated W1 -> MUST refuse 502 gate_incompatible with ZERO forwarding!
	entered := make(chan struct{})
	release := make(chan struct{})
	gMu.Lock()
	holdEntered = entered
	holdRelease = release
	gMu.Unlock()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- callRelay() }()
	<-entered

	endAllAct := map[string]any{
		"kind":         admin.KindSessionEndAll,
		"vault_id":     vaultID,
		"operation_id": devices.RandomB16(),
	}
	endCanon, endNonce, endCh := e.issueChallenge(endAllAct)
	endAllRes := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":    json.RawMessage(endCanon),
		"nonce":     webauthn.Base64URL(endNonce),
		"assertion": e.mustAssert(pk, endCh),
	}, nil)
	if endAllRes.Code != http.StatusOK {
		t.Fatalf("staged session.end_all failed: %d %s", endAllRes.Code, endAllRes.Body.String())
	}
	close(release)
	recCut := <-done
	gMu.Lock()
	holdEntered = nil
	holdRelease = nil
	gMu.Unlock()
	if recCut.Code != http.StatusBadGateway || !strings.Contains(recCut.Body.String(), "gate_incompatible") || relayHits.Load() != 1 {
		t.Fatalf("staged held-probe session.end_all cut expected 502 gate_incompatible (hits=1), got %d hits=%d %s", recCut.Code, relayHits.Load(), recCut.Body.String())
	}

	// 5. After Gate refreshes to W2 (epoch=2), staged direct relay admits cleanly (200 OK, hits=2).
	f2, err := e.fence.Read()
	if err != nil || f2.EnforcementMode != devices.ModeStaged || f2.GlobalSignoutEpoch != "2" || f2.WitnessHash == f1.WitnessHash {
		t.Fatalf("expected staged fence epoch=2 with new witness, got %+v err=%v", f2, err)
	}
	gMu.Lock()
	gWitness = f2.WitnessHash
	gMu.Unlock()
	if rec := callRelay(); rec.Code != http.StatusOK || relayHits.Load() != 2 {
		t.Fatalf("staged refreshed W2 expected 200 (hits=2), got %d hits=%d %s", rec.Code, relayHits.Load(), rec.Body.String())
	}

	// 6. Unlock Vault, start initial staged enrollment (device.enroll.initial_start), advance past recovery delay,
	//    and promote staged -> enforced gen=1 at GlobalSignoutEpoch=2 via device.enroll.recover during a held-probe cut!
	unlockAct := map[string]any{"kind": "vault.unlock", "duration_s": 3600}
	uCanon, uNonce, uCh := e.issueChallenge(unlockAct)
	uRes := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":    json.RawMessage(uCanon),
		"nonce":     webauthn.Base64URL(uNonce),
		"assertion": e.mustAssert(pk, uCh),
		"vault_key": webauthn.Base64URL(vk),
	}, nil)
	if uRes.Code != http.StatusOK {
		t.Fatalf("staged vault.unlock failed: %d %s", uRes.Code, uRes.Body.String())
	}
	dk := newTestInstallKey(t, devices.DeviceKindBrowser)
	startAct := map[string]any{
		"kind":              admin.KindDeviceEnrollInitialStart,
		"vault_id":          vaultID,
		"device_id":         dk.deviceID,
		"device_key_alg":    dk.alg,
		"device_public_key": dk.pubB64,
		"device_kind":       dk.kind,
		"label":             "MacBook",
	}
	sCanon, sNonce, sCh := e.issueChallenge(startAct)
	sRes := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(sCanon),
		"nonce":        webauthn.Base64URL(sNonce),
		"assertion":    e.mustAssert(pk, sCh),
		"device_proof": dk.signActionProof(t, e, admin.KindDeviceEnrollInitialStart, vaultID, sCanon, sNonce, e.clock.Now()),
	}, nil)
	if sRes.Code != http.StatusOK {
		t.Fatalf("device.enroll.initial_start failed: %d %s", sRes.Code, sRes.Body.String())
	}
	var sOut struct {
		AttemptID string `json:"attempt_id"`
	}
	if err := json.Unmarshal(sRes.Body.Bytes(), &sOut); err != nil || sOut.AttemptID == "" {
		t.Fatalf("decode initial_start: %v %s", err, sRes.Body.String())
	}
	fStart, err := e.fence.Read()
	if err != nil {
		t.Fatal(err)
	}
	gMu.Lock()
	gWitness = fStart.WitnessHash
	gMu.Unlock()

	e.clock.Advance(devices.RecoveryDelay + time.Minute)
	// Hold staged InspectGateHealth while device.enroll.recover promotes staged -> enforced!
	promEntered := make(chan struct{})
	promRelease := make(chan struct{})
	gMu.Lock()
	holdEntered = promEntered
	holdRelease = promRelease
	gMu.Unlock()
	promDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { promDone <- callRelay() }()
	<-promEntered

	recovAct := map[string]any{
		"kind":              admin.KindDeviceEnrollRecover,
		"vault_id":          vaultID,
		"attempt_id":        sOut.AttemptID,
		"device_id":         dk.deviceID,
		"device_public_key": dk.pubB64,
	}
	rCanon, rNonce, rCh := e.issueChallenge(recovAct)
	recovRes := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(rCanon),
		"nonce":        webauthn.Base64URL(rNonce),
		"assertion":    e.mustAssert(recPK, rCh),
		"vault_key":    webauthn.Base64URL(vk),
		"device_proof": dk.signActionProof(t, e, admin.KindDeviceEnrollRecover, vaultID, rCanon, rNonce, e.clock.Now()),
	}, nil)
	close(promRelease)
	recPromCut := <-promDone
	gMu.Lock()
	holdEntered = nil
	holdRelease = nil
	gMu.Unlock()
	if recovRes.Code != http.StatusOK {
		t.Fatalf("staged device.enroll.recover failed: %d %s", recovRes.Code, recovRes.Body.String())
	}
	if recPromCut.Code != http.StatusBadGateway || !strings.Contains(recPromCut.Body.String(), "gate_incompatible") || relayHits.Load() != 2 {
		t.Fatalf("staged held-probe promotion cut expected 502 gate_incompatible (hits=2), got %d hits=%d %s", recPromCut.Code, relayHits.Load(), recPromCut.Body.String())
	}
	fEnf, err := e.fence.Read()
	if err != nil || fEnf.EnforcementMode != devices.ModeEnforced || fEnf.EnforcementGeneration != "1" || fEnf.GlobalSignoutEpoch != "2" {
		t.Fatalf("expected enforced gen=1 epoch=2 fence, got %+v err=%v", fEnf, err)
	}

	// 7. Enforced gen=1 at epoch=2 with stale witness W_start -> 502; with exact W_enforced -> 200 OK (v12 §1.1)!
	gMu.Lock()
	gMode = devices.ModeEnforced
	gGen = "1"
	gWitness = fStart.WitnessHash
	gMu.Unlock()
	if rec := callRelay(); rec.Code != http.StatusBadGateway || relayHits.Load() != 2 {
		t.Fatalf("enforced epoch=2 stale witness expected 502 (hits=2), got %d hits=%d %s", rec.Code, relayHits.Load(), rec.Body.String())
	}
	gMu.Lock()
	gWitness = fEnf.WitnessHash
	gMu.Unlock()
	if rec := callRelay(); rec.Code != http.StatusOK || relayHits.Load() != 3 {
		t.Fatalf("enforced gen=1 epoch=2 exact witness expected 200 (hits=3), got %d hits=%d %s", rec.Code, relayHits.Load(), rec.Body.String())
	}
}

// TestR21SigninFinishBrowserES384AndNativeES256WireParity verifies that SeamCommitAuthorize
// enforces exact frozen v12 Type C gate.signin_finish wire bindings for both device kinds
// under nonzero trusted live counters (device_revocation_version="1", global_signout_epoch="2"/"3"):
//   - Browser ES384 requires device_id=null and wire counters ("0","0") while Proxy still enforces
//     live (drv, epoch) on pa, req, kd, and Projection (including rejection after a witnessed epoch advance);
//   - Native iOS ES256 requires device_id=kd.DeviceID and live (drv, epoch) matching req/pa/Projection;
//   - Scope/proof mismatches fail closed with zero state mutation; exact lost-reply retries replay 200.
func TestR21SigninFinishBrowserES384AndNativeES256WireParity(t *testing.T) {
	t.Parallel()
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()
	e.unlockVault(sr)
	pkID := devices.EncodeB64u(sr.passkey.ID)

	// (1) Bump global_signout_epoch from "1" -> "2" via real session.end_all so live trusted counters
	// are nonzero and distinct (drv="1", epoch="2").
	endAllAct1 := map[string]any{
		"kind":         admin.KindSessionEndAll,
		"vault_id":     sr.vaultID,
		"operation_id": devices.RandomB16(),
	}
	ea1Canon, ea1Nonce, ea1Ch := e.issueChallenge(endAllAct1)
	ea1Rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":    json.RawMessage(ea1Canon),
		"nonce":     webauthn.Base64URL(ea1Nonce),
		"assertion": e.mustAssert(sr.passkey, ea1Ch),
	}, nil)
	if ea1Rec.Code != http.StatusOK {
		t.Fatalf("session.end_all #1 failed: %d %s", ea1Rec.Code, ea1Rec.Body.String())
	}

	// Re-establish browser v3 read cookie at live epoch="2" so beginUIBind & relay work cleanly.
	readAct := map[string]any{"kind": admin.KindVaultRead}
	rCanon, rNonce, rCh := e.issueChallenge(readAct)
	rRec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(rCanon),
		"nonce":        webauthn.Base64URL(rNonce),
		"assertion":    e.mustAssert(sr.passkey, rCh),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindVaultRead, sr.vaultID, rCanon, rNonce, e.clock.Now()),
	}, nil)
	if rRec.Code != http.StatusOK || len(rRec.Result().Cookies()) == 0 {
		t.Fatalf("post-signout vault.read failed: %d %s", rRec.Code, rRec.Body.String())
	}
	sr.readCookie = rRec.Result().Cookies()[0]
	var rOut struct {
		VaultBindingID string `json:"vault_binding_id"`
	}
	if err := json.Unmarshal(rRec.Body.Bytes(), &rOut); err != nil || rOut.VaultBindingID == "" {
		t.Fatalf("missing vault_binding_id from vault.read: %s", rRec.Body.String())
	}
	sr.vaultBindingID = rOut.VaultBindingID

	caseFoldMember := func(hdrB64u, oldKey, newKey string) string {
		rawHdr, derr := devices.DecodeB64u(hdrB64u)
		if derr != nil {
			t.Fatal(derr)
		}
		var obj map[string]any
		if uerr := json.Unmarshal(rawHdr, &obj); uerr != nil {
			t.Fatal(uerr)
		}
		v, ok := obj[oldKey]
		if !ok {
			t.Fatalf("missing key %q in header", oldKey)
		}
		delete(obj, oldKey)
		obj[newKey] = v
		canon, cerr := devices.CanonicalJSON(obj)
		if cerr != nil {
			t.Fatal(cerr)
		}
		return devices.EncodeB64u(canon)
	}

	// (1b) Existing Type C caller (GET /v1/devices): exact 13 frozen keys pass 200; case-folded member name ("Alg") fails closed!
	readProofHdr := sr.deviceKey.signHTTPHeader(t, e, "vault.read", sr.vaultID, "1", "1", "2", sr.vaultBindingID, http.MethodGet, "/v1/devices", nil, e.clock.Now())
	if readRec := e.doJSON(http.MethodGet, "/v1/devices", nil, map[string]string{"X-Scro-Device-Proof": readProofHdr}, sr.readCookie); readRec.Code != http.StatusOK {
		t.Fatalf("valid protected GET /v1/devices expected 200, got %d %s", readRec.Code, readRec.Body.String())
	}
	readCaseFoldHdr := caseFoldMember(readProofHdr, "alg", "Alg")
	if _, perr := devices.ParseHTTPProofHeader(readCaseFoldHdr); perr == nil {
		t.Fatalf("ParseHTTPProofHeader accepted case-folded Alg member")
	}
	if badReadRec := e.doJSON(http.MethodGet, "/v1/devices", nil, map[string]string{"X-Scro-Device-Proof": readCaseFoldHdr}, sr.readCookie); badReadRec.Code == http.StatusOK {
		t.Fatalf("protected GET /v1/devices accepted case-folded Alg member: %d %s", badReadRec.Code, badReadRec.Body.String())
	}

	// (2) Browser ES384 gate.signin_finish at live nonzero counters drv="1", epoch="2".
	snap := func() (fenceSeq string, commits, sessions int, browserBound bool) {
		f, err := e.fence.Read()
		if err != nil {
			t.Fatal(err)
		}
		df, err := devices.ReadDevicesFile(e.dataDir, e.metaKey)
		if err != nil {
			t.Fatal(err)
		}
		for _, kd := range df.Projection.KnownDevices {
			if kd.DeviceID == sr.deviceKey.deviceID && kd.UIDeviceID != nil {
				browserBound = true
			}
		}
		return f.FenceSeq, len(df.Projection.AuthorizedCommits), len(df.Projection.SessionBindings), browserBound
	}

	uiKey := newTestInstallKey(t, devices.DeviceKindBrowser)
	uiBindNonceHash := e.beginUIBind(sr, "1", "1", "2")
	bCerID := devices.RandomB16()
	bTxBind := devices.RandomB16()
	bExpS := strconv.FormatInt(e.clock.Now().Add(5*time.Minute).Unix(), 10)
	bMAC := e.signSigninCeremonyMAC(bCerID, bExpS, uiKey.deviceID, uiBindNonceHash)
	e.relay.nextTxBindID = bTxBind
	bAuthID, _, bVB := e.issueRelayAuth(sr.vaultID, "signin.finish", bCerID, sr.deviceKey, sr.passkey, map[string]any{
		"expires_at_s":       bExpS,
		"gate_ceremony_mac":  bMAC,
		"ui_device_id":       uiKey.deviceID,
		"ui_bind_nonce_hash": uiBindNonceHash,
	})
	bCode := e.relay.lastCode
	bCodeSum := sha256.Sum256([]byte(bCode))
	bHandoff := devices.HandoffBindingID(bCerID, devices.EncodeB64u(bCodeSum[:]), bTxBind)
	bRawBody := `{"ceremony_id":"` + bCerID + `","code":"` + bCode + `"}`
	bBodySHA := devices.BodySHA256Hex([]byte(bRawBody))
	bSessHash := devices.RandomB32()
	bSessBind := devices.RandomB16()
	bCommitID := devices.RandomB16()
	bEff := devices.SHA256Hex([]byte("browser-es384-eff"))
	bRes := devices.SHA256Hex([]byte("browser-es384-res"))

	mkBrowserReq := func(proofHdr, reqDRV, reqGSE string) []byte {
		m := map[string]any{
			"vault_id":                  sr.vaultID,
			"enforcement_generation":    "1",
			"commit_id":                 bCommitID,
			"commit_class":              devices.CommitClassLivePublication,
			"op_kind":                   "signin.finish",
			"relay_name":                nil,
			"auth_id":                   bAuthID,
			"ceremony_id":               bCerID,
			"device_id":                 sr.deviceKey.deviceID,
			"device_revocation_version": reqDRV,
			"global_signout_epoch":      reqGSE,
			"passkey_id":                pkID,
			"purpose":                   "gate.signin_finish",
			"body_sha256":               bBodySHA,
			"payload_sha256":            bEff,
			"result_sha256":             bRes,
			"session_binding_id":        bSessBind,
			"session_hash":              bSessHash,
			"ui_device_id":              uiKey.deviceID,
			"ui_device_public_key":      uiKey.pubB64,
			"ui_bind_nonce_hash":        uiBindNonceHash,
			"proof_header":              proofHdr,
			"signin_tx_binding_id":      bTxBind,
			"handoff_binding_id":        bHandoff,
			"request_body":              bRawBody,
			"expires_at":                devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
		}
		if bVB != nil {
			m["vault_binding_id"] = *bVB
		}
		raw, _ := json.Marshal(m)
		return raw
	}

	f0, c0, s0, bound0 := snap()

	// Browser ES384 negative controls (all MUST fail 403 with zero durable mutations):
	// (3a) Live counters ("1","2") with device_id=null -> rejected (browser wire must carry "0","0")!
	bLiveCountersHdr := uiKey.signGateHTTPHeaderWithDeviceID(t, e, "gate.signin_finish", sr.vaultID, "1", "1", "2", bHandoff, http.MethodPost, "/api/signin/finish", bBodySHA, nil, e.clock.Now())
	if code, resp := e.h.SeamCommitAuthorize(mkBrowserReq(bLiveCountersHdr, "1", "2")); code != http.StatusForbidden {
		t.Fatalf("browser ES384 with live counters in proof header expected 403, got %d %+v", code, resp)
	}
	// (3b) Zero counters ("0","0") but non-null device_id -> rejected (browser wire must carry device_id=null)!
	bNonNullDevHdr := uiKey.signGateHTTPHeaderWithDeviceID(t, e, "gate.signin_finish", sr.vaultID, "1", "0", "0", bHandoff, http.MethodPost, "/api/signin/finish", bBodySHA, devices.StrPtr(sr.deviceKey.deviceID), e.clock.Now())
	if code, resp := e.h.SeamCommitAuthorize(mkBrowserReq(bNonNullDevHdr, "1", "2")); code != http.StatusForbidden {
		t.Fatalf("browser ES384 with non-null device_id expected 403, got %d %+v", code, resp)
	}
	// (3b2) Omitted device_id member (valid ES384 signature over "0","0", but device_id key absent instead of explicit null) -> MUST fail 400 with zero writes!
	omitDeviceID := func(hdrB64u string) string {
		rawHdr, derr := devices.DecodeB64u(hdrB64u)
		if derr != nil {
			t.Fatal(derr)
		}
		var obj map[string]any
		if uerr := json.Unmarshal(rawHdr, &obj); uerr != nil {
			t.Fatal(uerr)
		}
		delete(obj, "device_id")
		canon, cerr := devices.CanonicalJSON(obj)
		if cerr != nil {
			t.Fatal(cerr)
		}
		return devices.EncodeB64u(canon)
	}
	bOmittedDevHdr := omitDeviceID(uiKey.signBrowserSigninFinishHeader(t, e, sr.vaultID, "1", bHandoff, bBodySHA, e.clock.Now()))
	if code, resp := e.h.SeamCommitAuthorize(mkBrowserReq(bOmittedDevHdr, "1", "2")); code != http.StatusBadRequest {
		t.Fatalf("browser ES384 with omitted device_id member expected 400, got %d %+v", code, resp)
	}
	// (3b3) Case-folded member name ("Purpose" replacing "purpose", still 13 keys with explicit "device_id": null) -> MUST fail 400 with zero writes!
	bCaseFoldHdr := caseFoldMember(uiKey.signBrowserSigninFinishHeader(t, e, sr.vaultID, "1", bHandoff, bBodySHA, e.clock.Now()), "purpose", "Purpose")
	if code, resp := e.h.SeamCommitAuthorize(mkBrowserReq(bCaseFoldHdr, "1", "2")); code != http.StatusBadRequest {
		t.Fatalf("browser ES384 with case-folded Purpose member expected 400, got %d %+v", code, resp)
	}
	// (3c) Wrong proof purpose ("gate.read") -> rejected!
	bWrongPurposeHdr := uiKey.signGateHTTPHeaderWithDeviceID(t, e, "gate.read", sr.vaultID, "1", "0", "0", bHandoff, http.MethodPost, "/api/signin/finish", bBodySHA, nil, e.clock.Now())
	if code, resp := e.h.SeamCommitAuthorize(mkBrowserReq(bWrongPurposeHdr, "1", "2")); code != http.StatusForbidden {
		t.Fatalf("browser ES384 wrong purpose expected 403, got %d %+v", code, resp)
	}
	// (3d) Wrong enforcement_generation ("2") in proof header -> rejected!
	bWrongGenHdr := uiKey.signBrowserSigninFinishHeader(t, e, sr.vaultID, "2", bHandoff, bBodySHA, e.clock.Now())
	if code, resp := e.h.SeamCommitAuthorize(mkBrowserReq(bWrongGenHdr, "1", "2")); code != http.StatusForbidden {
		t.Fatalf("browser ES384 wrong generation expected 403, got %d %+v", code, resp)
	}
	// (3e) Valid browser wire proof ("0","0", device_id=null) paired with stale request global_signout_epoch ("1" != pa/live "2") -> rejected 403 auth_id_mismatch!
	bValidHdr := uiKey.signBrowserSigninFinishHeader(t, e, sr.vaultID, "1", bHandoff, bBodySHA, e.clock.Now())
	if code, resp := e.h.SeamCommitAuthorize(mkBrowserReq(bValidHdr, "1", "1")); code != http.StatusForbidden {
		t.Fatalf("browser ES384 stale req global_signout_epoch expected 403, got %d %+v", code, resp)
	}
	if f1, c1, s1, bound1 := snap(); f1 != f0 || c1 != c0 || s1 != s0 || bound1 != bound0 {
		t.Fatalf("refused browser ES384 controls mutated state: (%s,%d,%d,%v) -> (%s,%d,%d,%v)", f0, c0, s0, bound0, f1, c1, s1, bound1)
	}

	// (3f) Valid browser ES384 wire proof (device_id=null, drv="0", epoch="0") with live trusted counters (drv="1", epoch="2") -> 200 OK!
	bValidReq := mkBrowserReq(bValidHdr, "1", "2")
	code, resp := e.h.SeamCommitAuthorize(bValidReq)
	if code != http.StatusOK {
		t.Fatalf("valid browser ES384 signin.finish with nonzero live counters failed: %d %+v", code, resp)
	}
	// Verify committed receipt carries exact live counters drv="1", epoch="2".
	respRaw, _ := json.Marshal(resp)
	var respMap map[string]any
	_ = json.Unmarshal(respRaw, &respMap)
	if respMap["device_revocation_version"] != "1" || respMap["global_signout_epoch"] != "2" {
		t.Fatalf("browser ES384 commit receipt lost live counters: %+v", respMap)
	}
	// Exact lost-reply retry returns 200 stored receipt; mutated retry fails 409!
	if retryCode, retryResp := e.h.SeamCommitAuthorize(bValidReq); retryCode != http.StatusOK {
		t.Fatalf("browser ES384 exact retry expected 200, got %d %+v", retryCode, retryResp)
	}
	if mutCode, _ := e.h.SeamCommitAuthorize(mkBrowserReq(bValidHdr, "1", "1")); mutCode != http.StatusConflict {
		t.Fatalf("browser ES384 mutated commit_id retry expected 409, got %d", mutCode)
	}

	// (3g) Already-bound browser ES384 gate.signin_finish (ui_bind_nonce_hash=="") at live nonzero counters drv="1", epoch="2":
	//      still requires wire ("0","0", device_id=null), succeeds 200, records live ("1","2"), and supersedes prior session binding!
	bBoundCerID := devices.RandomB16()
	bBoundTxBind := devices.RandomB16()
	bBoundExpS := strconv.FormatInt(e.clock.Now().Add(5*time.Minute).Unix(), 10)
	bBoundMAC := e.signSigninCeremonyMAC(bBoundCerID, bBoundExpS, uiKey.deviceID, "")
	e.relay.nextTxBindID = bBoundTxBind
	bBoundAuthID, _, bBoundVB := e.issueRelayAuth(sr.vaultID, "signin.finish", bBoundCerID, sr.deviceKey, sr.passkey, map[string]any{
		"expires_at_s":       bBoundExpS,
		"gate_ceremony_mac":  bBoundMAC,
		"ui_device_id":       uiKey.deviceID,
		"ui_bind_nonce_hash": "",
	})
	bBoundCode := e.relay.lastCode
	bBoundCodeSum := sha256.Sum256([]byte(bBoundCode))
	bBoundHandoff := devices.HandoffBindingID(bBoundCerID, devices.EncodeB64u(bBoundCodeSum[:]), bBoundTxBind)
	bBoundRawBody := `{"ceremony_id":"` + bBoundCerID + `","code":"` + bBoundCode + `"}`
	bBoundBodySHA := devices.BodySHA256Hex([]byte(bBoundRawBody))
	bBoundHdr := uiKey.signBrowserSigninFinishHeader(t, e, sr.vaultID, "1", bBoundHandoff, bBoundBodySHA, e.clock.Now())
	bBoundReqMap := map[string]any{
		"vault_id":                  sr.vaultID,
		"enforcement_generation":    "1",
		"commit_id":                 devices.RandomB16(),
		"commit_class":              devices.CommitClassLivePublication,
		"op_kind":                   "signin.finish",
		"relay_name":                nil,
		"auth_id":                   bBoundAuthID,
		"ceremony_id":               bBoundCerID,
		"device_id":                 sr.deviceKey.deviceID,
		"device_revocation_version": "1",
		"global_signout_epoch":      "2",
		"passkey_id":                pkID,
		"purpose":                   "gate.signin_finish",
		"body_sha256":               bBoundBodySHA,
		"payload_sha256":            devices.SHA256Hex([]byte("browser-bound-es384-eff")),
		"result_sha256":             devices.SHA256Hex([]byte("browser-bound-es384-res")),
		"session_binding_id":        devices.RandomB16(),
		"session_hash":              devices.RandomB32(),
		"ui_device_id":              uiKey.deviceID,
		"proof_header":              bBoundHdr,
		"signin_tx_binding_id":      bBoundTxBind,
		"handoff_binding_id":        bBoundHandoff,
		"request_body":              bBoundRawBody,
		"expires_at":                devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
	}
	if bBoundVB != nil {
		bBoundReqMap["vault_binding_id"] = *bBoundVB
	}
	bBoundReq, _ := json.Marshal(bBoundReqMap)
	bBoundCodeRes, bBoundResp := e.h.SeamCommitAuthorize(bBoundReq)
	if bBoundCodeRes != http.StatusOK {
		t.Fatalf("already-bound browser ES384 signin.finish failed: %d %+v", bBoundCodeRes, bBoundResp)
	}
	bBoundRespRaw, _ := json.Marshal(bBoundResp)
	var bBoundRespMap map[string]any
	_ = json.Unmarshal(bBoundRespRaw, &bBoundRespMap)
	if bBoundRespMap["device_revocation_version"] != "1" || bBoundRespMap["global_signout_epoch"] != "2" {
		t.Fatalf("already-bound browser ES384 commit receipt lost live counters: %+v", bBoundRespMap)
	}
	if retryCode, retryResp := e.h.SeamCommitAuthorize(bBoundReq); retryCode != http.StatusOK {
		t.Fatalf("already-bound browser ES384 exact retry expected 200, got %d %+v", retryCode, retryResp)
	}

	// (4) Hold a signed browser finish across a witnessed epoch advance.
	b2CerID := devices.RandomB16()
	b2TxBind := devices.RandomB16()
	b2ExpS := strconv.FormatInt(e.clock.Now().Add(5*time.Minute).Unix(), 10)
	b2MAC := e.signSigninCeremonyMAC(b2CerID, b2ExpS, uiKey.deviceID, "")
	e.relay.nextTxBindID = b2TxBind
	b2AuthID, _, b2VB := e.issueRelayAuth(sr.vaultID, "signin.finish", b2CerID, sr.deviceKey, sr.passkey, map[string]any{
		"expires_at_s":       b2ExpS,
		"gate_ceremony_mac":  b2MAC,
		"ui_device_id":       uiKey.deviceID,
		"ui_bind_nonce_hash": "",
	})
	b2Code := e.relay.lastCode
	b2CodeSum := sha256.Sum256([]byte(b2Code))
	b2Handoff := devices.HandoffBindingID(b2CerID, devices.EncodeB64u(b2CodeSum[:]), b2TxBind)
	b2RawBody := `{"ceremony_id":"` + b2CerID + `","code":"` + b2Code + `"}`
	b2BodySHA := devices.BodySHA256Hex([]byte(b2RawBody))

	b2Hdr := uiKey.signBrowserSigninFinishHeader(t, e, sr.vaultID, "1", b2Handoff, b2BodySHA, e.clock.Now())
	b2ReqMap := map[string]any{
		"vault_id":                  sr.vaultID,
		"enforcement_generation":    "1",
		"commit_id":                 devices.RandomB16(),
		"commit_class":              devices.CommitClassLivePublication,
		"op_kind":                   "signin.finish",
		"relay_name":                nil,
		"auth_id":                   b2AuthID,
		"ceremony_id":               b2CerID,
		"device_id":                 sr.deviceKey.deviceID,
		"device_revocation_version": "1",
		"global_signout_epoch":      "2",
		"passkey_id":                pkID,
		"purpose":                   "gate.signin_finish",
		"body_sha256":               b2BodySHA,
		"payload_sha256":            devices.SHA256Hex([]byte("browser-revoked-eff")),
		"result_sha256":             devices.SHA256Hex([]byte("browser-revoked-res")),
		"session_binding_id":        devices.RandomB16(),
		"session_hash":              devices.RandomB32(),
		"ui_device_id":              uiKey.deviceID,
		"proof_header":              b2Hdr,
		"signin_tx_binding_id":      b2TxBind,
		"handoff_binding_id":        b2Handoff,
		"request_body":              b2RawBody,
		"expires_at":                devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
	}
	if b2VB != nil {
		b2ReqMap["vault_binding_id"] = *b2VB
	}
	b2Req, _ := json.Marshal(b2ReqMap)
	if err := e.h.SetSignoutEpochForTest("3"); err != nil {
		t.Fatal(err)
	}
	_, commitsBefore, sessionsBefore, boundBefore := snap()
	if !boundBefore {
		t.Fatal("epoch advance removed the browser UI key")
	}
	revCode, revResp := e.h.SeamCommitAuthorize(b2Req)
	if revCode != http.StatusConflict || revResp.(map[string]string)["error"] != "device_revoked" {
		t.Fatalf("held browser finish expected 409 device_revoked, got %d %+v", revCode, revResp)
	}
	_, commitsAfter, sessionsAfter, boundAfter := snap()
	df, err := devices.ReadDevicesFile(e.dataDir, e.metaKey)
	if err != nil {
		t.Fatal(err)
	}
	if commitsAfter != commitsBefore+1 || sessionsAfter != sessionsBefore || boundAfter != boundBefore {
		t.Fatal("held browser finish must only add a rejected tombstone")
	}
	if c := df.Projection.AuthorizedCommits[commitsAfter-1]; c.CommitID != b2ReqMap["commit_id"] || c.Status != devices.CommitStatusRejected {
		t.Fatal("held browser finish did not record the rejected commit")
	}

	// (5) Native iOS ES256 gate.signin_finish at live nonzero counters drv="1", epoch="3".
	eIOS := newR21Env(t, nil)
	srIOS := eIOS.doAtomicR21SetupKind(devices.DeviceKindIOS)
	eIOS.unlockVault(srIOS)
	iosKey := srIOS.deviceKey
	iosPKID := devices.EncodeB64u(srIOS.passkey.ID)
	for step := 1; step <= 2; step++ {
		eaAct := map[string]any{
			"kind":         admin.KindSessionEndAll,
			"vault_id":     srIOS.vaultID,
			"operation_id": devices.RandomB16(),
		}
		c, n, ch := eIOS.issueChallenge(eaAct)
		rec := eIOS.doJSON(http.MethodPost, "/v1/actions", map[string]any{
			"action":    json.RawMessage(c),
			"nonce":     webauthn.Base64URL(n),
			"assertion": eIOS.mustAssert(srIOS.passkey, ch),
		}, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("iOS env session.end_all #%d failed: %d %s", step, rec.Code, rec.Body.String())
		}
	}
	snapIOS := func() (fenceSeq string, commits, sessions int) {
		f, err := eIOS.fence.Read()
		if err != nil {
			t.Fatal(err)
		}
		df, err := devices.ReadDevicesFile(eIOS.dataDir, eIOS.metaKey)
		if err != nil {
			t.Fatal(err)
		}
		return f.FenceSeq, len(df.Projection.AuthorizedCommits), len(df.Projection.SessionBindings)
	}

	iCerID := devices.RandomB16()
	iTxBind := devices.RandomB16()
	iExpS := strconv.FormatInt(eIOS.clock.Now().Add(5*time.Minute).Unix(), 10)
	iMAC := eIOS.signSigninCeremonyMAC(iCerID, iExpS, iosKey.deviceID, "")
	eIOS.relay.nextTxBindID = iTxBind
	iAuthID, _, iVB := eIOS.issueRelayAuth(srIOS.vaultID, "signin.finish", iCerID, iosKey, srIOS.passkey, map[string]any{
		"expires_at_s":       iExpS,
		"gate_ceremony_mac":  iMAC,
		"ui_device_id":       iosKey.deviceID,
		"ui_bind_nonce_hash": "",
	})
	iCode := eIOS.relay.lastCode
	iCodeSum := sha256.Sum256([]byte(iCode))
	iHandoff := devices.HandoffBindingID(iCerID, devices.EncodeB64u(iCodeSum[:]), iTxBind)
	iRawBody := `{"ceremony_id":"` + iCerID + `","code":"` + iCode + `"}`
	iBodySHA := devices.BodySHA256Hex([]byte(iRawBody))
	iSessHash := devices.RandomB32()
	iSessBind := devices.RandomB16()
	iCommitID := devices.RandomB16()
	iEff := devices.SHA256Hex([]byte("ios-es256-eff"))
	iRes := devices.SHA256Hex([]byte("ios-es256-res"))

	mkIOSReq := func(proofHdr string) []byte {
		m := map[string]any{
			"vault_id":                  srIOS.vaultID,
			"enforcement_generation":    "1",
			"commit_id":                 iCommitID,
			"commit_class":              devices.CommitClassLivePublication,
			"op_kind":                   "signin.finish",
			"relay_name":                nil,
			"auth_id":                   iAuthID,
			"ceremony_id":               iCerID,
			"device_id":                 iosKey.deviceID,
			"device_revocation_version": "1",
			"global_signout_epoch":      "3",
			"passkey_id":                iosPKID,
			"purpose":                   "gate.signin_finish",
			"body_sha256":               iBodySHA,
			"payload_sha256":            iEff,
			"result_sha256":             iRes,
			"session_binding_id":        iSessBind,
			"session_hash":              iSessHash,
			"ui_device_id":              iosKey.deviceID,
			"proof_header":              proofHdr,
			"signin_tx_binding_id":      iTxBind,
			"handoff_binding_id":        iHandoff,
			"request_body":              iRawBody,
			"expires_at":                devices.FormatUtcSeconds(eIOS.clock.Now().Add(time.Hour)),
		}
		if iVB != nil {
			m["vault_binding_id"] = *iVB
		}
		raw, _ := json.Marshal(m)
		return raw
	}

	fi0, ci0, si0 := snapIOS()
	// (5a) ES256 with browser-style device_id=null and "0","0" counters -> MUST fail 403!
	iBrowserStyleHdr := iosKey.signGateHTTPHeaderWithDeviceID(t, eIOS, "gate.signin_finish", srIOS.vaultID, "1", "0", "0", iHandoff, http.MethodPost, "/api/signin/finish", iBodySHA, nil, eIOS.clock.Now())
	if code, resp := eIOS.h.SeamCommitAuthorize(mkIOSReq(iBrowserStyleHdr)); code != http.StatusForbidden {
		t.Fatalf("native ES256 with browser-style null/0/0 proof expected 403, got %d %+v", code, resp)
	}
	// (5a2) ES256 with omitted device_id member -> MUST fail 400 with zero writes!
	iOmittedDevHdr := omitDeviceID(iosKey.signGateHTTPHeader(t, eIOS, "gate.signin_finish", srIOS.vaultID, "1", "1", "3", iHandoff, http.MethodPost, "/api/signin/finish", iBodySHA, eIOS.clock.Now()))
	if code, resp := eIOS.h.SeamCommitAuthorize(mkIOSReq(iOmittedDevHdr)); code != http.StatusBadRequest {
		t.Fatalf("native ES256 with omitted device_id member expected 400, got %d %+v", code, resp)
	}
	// (5a3) ES256 with case-folded Request_Nonce member (still 13 keys with exact device_id) -> MUST fail 400 with zero writes!
	iCaseFoldHdr := caseFoldMember(iosKey.signGateHTTPHeader(t, eIOS, "gate.signin_finish", srIOS.vaultID, "1", "1", "3", iHandoff, http.MethodPost, "/api/signin/finish", iBodySHA, eIOS.clock.Now()), "request_nonce", "Request_Nonce")
	if code, resp := eIOS.h.SeamCommitAuthorize(mkIOSReq(iCaseFoldHdr)); code != http.StatusBadRequest {
		t.Fatalf("native ES256 with case-folded Request_Nonce member expected 400, got %d %+v", code, resp)
	}
	// (5b) ES256 with live counters ("1","3") but device_id=null -> MUST fail 403!
	iNullDevHdr := iosKey.signGateHTTPHeaderWithDeviceID(t, eIOS, "gate.signin_finish", srIOS.vaultID, "1", "1", "3", iHandoff, http.MethodPost, "/api/signin/finish", iBodySHA, nil, eIOS.clock.Now())
	if code, resp := eIOS.h.SeamCommitAuthorize(mkIOSReq(iNullDevHdr)); code != http.StatusForbidden {
		t.Fatalf("native ES256 with device_id=null expected 403, got %d %+v", code, resp)
	}
	// (5c) ES256 with wrong device_id (browser device_id) -> MUST fail 403!
	iWrongDevHdr := iosKey.signGateHTTPHeaderWithDeviceID(t, eIOS, "gate.signin_finish", srIOS.vaultID, "1", "1", "3", iHandoff, http.MethodPost, "/api/signin/finish", iBodySHA, devices.StrPtr(sr.deviceKey.deviceID), eIOS.clock.Now())
	if code, resp := eIOS.h.SeamCommitAuthorize(mkIOSReq(iWrongDevHdr)); code != http.StatusForbidden {
		t.Fatalf("native ES256 with wrong device_id expected 403, got %d %+v", code, resp)
	}
	// (5d) ES256 with stale counters ("1","2" != live "1","3") -> MUST fail 403!
	iStaleCountersHdr := iosKey.signGateHTTPHeader(t, eIOS, "gate.signin_finish", srIOS.vaultID, "1", "1", "2", iHandoff, http.MethodPost, "/api/signin/finish", iBodySHA, eIOS.clock.Now())
	if code, resp := eIOS.h.SeamCommitAuthorize(mkIOSReq(iStaleCountersHdr)); code != http.StatusForbidden {
		t.Fatalf("native ES256 with stale counters expected 403, got %d %+v", code, resp)
	}
	if fi1, ci1, si1 := snapIOS(); fi1 != fi0 || ci1 != ci0 || si1 != si0 {
		t.Fatalf("refused native ES256 controls mutated state: (%s,%d,%d) -> (%s,%d,%d)", fi0, ci0, si0, fi1, ci1, si1)
	}

	// (5e) Valid native ES256 wire proof (device_id=iosKey.deviceID, drv="1", epoch="3") -> 200 OK + exact retry replay!
	iValidHdr := iosKey.signGateHTTPHeader(t, eIOS, "gate.signin_finish", srIOS.vaultID, "1", "1", "3", iHandoff, http.MethodPost, "/api/signin/finish", iBodySHA, eIOS.clock.Now())
	iValidReq := mkIOSReq(iValidHdr)
	iCodeRes, iResp := eIOS.h.SeamCommitAuthorize(iValidReq)
	if iCodeRes != http.StatusOK {
		t.Fatalf("valid native ES256 signin.finish failed: %d %+v", iCodeRes, iResp)
	}
	iRespRaw, _ := json.Marshal(iResp)
	var iRespMap map[string]any
	_ = json.Unmarshal(iRespRaw, &iRespMap)
	if iRespMap["device_revocation_version"] != "1" || iRespMap["global_signout_epoch"] != "3" {
		t.Fatalf("native ES256 commit receipt lost live counters: %+v", iRespMap)
	}
	if retryCode, retryResp := eIOS.h.SeamCommitAuthorize(iValidReq); retryCode != http.StatusOK {
		t.Fatalf("native ES256 exact retry expected 200, got %d %+v", retryCode, retryResp)
	}

	// (5f) Isolated live stale-epoch refusal AFTER valid Phase 3 key & proof checks:
	//      issue native relay at epoch="3", bump live global_signout_epoch "3" -> "4" (native K_install stays bound!),
	//      submit validly signed epoch="3" ES256 proof -> passes all Phase 3 proof/key checks and fails 409 device_revoked with zero session!
	i2CerID := devices.RandomB16()
	i2TxBind := devices.RandomB16()
	i2ExpS := strconv.FormatInt(eIOS.clock.Now().Add(5*time.Minute).Unix(), 10)
	i2MAC := eIOS.signSigninCeremonyMAC(i2CerID, i2ExpS, iosKey.deviceID, "")
	eIOS.relay.nextTxBindID = i2TxBind
	i2AuthID, _, i2VB := eIOS.issueRelayAuth(srIOS.vaultID, "signin.finish", i2CerID, iosKey, srIOS.passkey, map[string]any{
		"expires_at_s":       i2ExpS,
		"gate_ceremony_mac":  i2MAC,
		"ui_device_id":       iosKey.deviceID,
		"ui_bind_nonce_hash": "",
	})
	i2Code := eIOS.relay.lastCode
	i2CodeSum := sha256.Sum256([]byte(i2Code))
	i2Handoff := devices.HandoffBindingID(i2CerID, devices.EncodeB64u(i2CodeSum[:]), i2TxBind)
	i2RawBody := `{"ceremony_id":"` + i2CerID + `","code":"` + i2Code + `"}`
	i2BodySHA := devices.BodySHA256Hex([]byte(i2RawBody))
	eaAct3 := map[string]any{
		"kind":         admin.KindSessionEndAll,
		"vault_id":     srIOS.vaultID,
		"operation_id": devices.RandomB16(),
	}
	ea3C, ea3N, ea3Ch := eIOS.issueChallenge(eaAct3)
	ea3Rec := eIOS.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":    json.RawMessage(ea3C),
		"nonce":     webauthn.Base64URL(ea3N),
		"assertion": eIOS.mustAssert(srIOS.passkey, ea3Ch),
	}, nil)
	if ea3Rec.Code != http.StatusOK {
		t.Fatalf("iOS env session.end_all #3 failed: %d %s", ea3Rec.Code, ea3Rec.Body.String())
	}
	_, _, siBeforeStale := snapIOS()
	i2ValidHdr := iosKey.signGateHTTPHeader(t, eIOS, "gate.signin_finish", srIOS.vaultID, "1", "1", "3", i2Handoff, http.MethodPost, "/api/signin/finish", i2BodySHA, eIOS.clock.Now())
	i2ReqMap := map[string]any{
		"vault_id":                  srIOS.vaultID,
		"enforcement_generation":    "1",
		"commit_id":                 devices.RandomB16(),
		"commit_class":              devices.CommitClassLivePublication,
		"op_kind":                   "signin.finish",
		"relay_name":                nil,
		"auth_id":                   i2AuthID,
		"ceremony_id":               i2CerID,
		"device_id":                 iosKey.deviceID,
		"device_revocation_version": "1",
		"global_signout_epoch":      "3",
		"passkey_id":                iosPKID,
		"purpose":                   "gate.signin_finish",
		"body_sha256":               i2BodySHA,
		"payload_sha256":            devices.SHA256Hex([]byte("ios-stale-epoch-eff")),
		"result_sha256":             devices.SHA256Hex([]byte("ios-stale-epoch-res")),
		"session_binding_id":        devices.RandomB16(),
		"session_hash":              devices.RandomB32(),
		"ui_device_id":              iosKey.deviceID,
		"proof_header":              i2ValidHdr,
		"signin_tx_binding_id":      i2TxBind,
		"handoff_binding_id":        i2Handoff,
		"request_body":              i2RawBody,
		"expires_at":                devices.FormatUtcSeconds(eIOS.clock.Now().Add(time.Hour)),
	}
	if i2VB != nil {
		i2ReqMap["vault_binding_id"] = *i2VB
	}
	i2Req, _ := json.Marshal(i2ReqMap)
	if staleCode, staleResp := eIOS.h.SeamCommitAuthorize(i2Req); staleCode != http.StatusConflict {
		t.Fatalf("native ES256 stale epoch after valid Phase 3 proof expected 409 device_revoked, got %d %+v", staleCode, staleResp)
	}
	_, _, siAfterStale := snapIOS()
	if siAfterStale != siBeforeStale {
		t.Fatalf("stale-epoch native ES256 published session binding: %d -> %d", siBeforeStale, siAfterStale)
	}
}

// The vault page signs the exact JSON body on every enforced relay *.begin
// (app.js relayCall) and on protected readers POSTs (readJSON). The Proxy
// must verify the vault.read proof against that body, not the empty body:
// regression where every enforced POST /v1/relay/*.begin failed live with
// 403 device_proof_invalid.
func TestRelayBeginAndReadersProofBindJSONBody(t *testing.T) {
	t.Parallel()
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()
	e.unlockVault(sr)

	do := func(method, path string, body []byte, rawBodyForProof []byte) *httptest.ResponseRecorder {
		t.Helper()
		hdr := sr.deviceKey.signHTTPHeader(t, e, "vault.read", sr.vaultID, "1", "1", "1", sr.vaultBindingID, method, path, rawBodyForProof, e.clock.Now())
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Scro-Device-Proof", hdr)
		req.AddCookie(sr.readCookie)
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		return rec
	}

	beginBody := []byte(`{"ceremony_id":"AAAAAAAAAAAAAAAAAAAAAA"}`)
	if rec := do(http.MethodPost, "/v1/relay/policy.begin", beginBody, beginBody); rec.Code != http.StatusOK {
		t.Fatalf("policy.begin with body-bound proof: got %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/v1/relay/policy.begin", beginBody, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("policy.begin with empty-body proof must refuse 403, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/v1/relay/approval.begin", beginBody, beginBody); rec.Code != http.StatusOK {
		t.Fatalf("approval.begin with body-bound proof: got %d %s", rec.Code, rec.Body.String())
	}

	// Readers POST: proof over the JSON body reaches the handler (400 for the
	// missing assertion), instead of dying at the proof check.
	chal := devices.EncodeB64u(make([]byte, sha256.Size))
	vaBody := []byte(`{"challenge":"` + chal + `"}`)
	rec := do(http.MethodPost, "/v1/verify-assertion", vaBody, vaBody)
	if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "device_proof") {
		t.Fatalf("verify-assertion with body-bound proof must reach handler (400), got %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/v1/verify-assertion", vaBody, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "device_proof_invalid") {
		t.Fatalf("verify-assertion with empty-body proof must refuse 403 device_proof_invalid, got %d %s", rec.Code, rec.Body.String())
	}

	// Every other POST readers route: body-bound proof reaches the handler
	// (whatever its own verdict), empty-body proof refuses at the proof check.
	for _, path := range []string{"/v1/jwt-trusts/check", "/v1/blocks", "/v1/check-key"} {
		b := []byte(`{}`)
		if rec := do(http.MethodPost, path, b, b); strings.Contains(rec.Body.String(), "device_proof_invalid") || rec.Code == http.StatusUnauthorized {
			t.Fatalf("%s with body-bound proof must pass the proof check, got %d %s", path, rec.Code, rec.Body.String())
		}
		if rec := do(http.MethodPost, path, b, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "device_proof_invalid") {
			t.Fatalf("%s with empty-body proof must refuse 403 device_proof_invalid, got %d %s", path, rec.Code, rec.Body.String())
		}
	}

	// GET readers unchanged: proof over the empty body still passes.
	getHdr := sr.deviceKey.signHTTPHeader(t, e, "vault.read", sr.vaultID, "1", "1", "1", sr.vaultBindingID, http.MethodGet, "/v1/credentials", nil, e.clock.Now())
	getReq := httptest.NewRequest(http.MethodGet, "/v1/credentials", nil)
	getReq.Header.Set("X-Scro-Device-Proof", getHdr)
	getReq.AddCookie(sr.readCookie)
	getRec := httptest.NewRecorder()
	e.h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/credentials with empty-body proof: got %d %s", getRec.Code, getRec.Body.String())
	}
}

func TestDeviceListPendingAttemptsAndNoticeDestination(t *testing.T) {
	t.Parallel()
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()

	listAs := func(dk *testInstallKey, devRev, epoch, bindID string, cookie *http.Cookie) (int, map[string]any) {
		t.Helper()
		hdr := dk.signHTTPHeader(t, e, "vault.read", sr.vaultID, "1", devRev, epoch, bindID, http.MethodGet, "/v1/devices", nil, e.clock.Now())
		rec := e.doJSON(http.MethodGet, "/v1/devices", nil, map[string]string{"X-Scro-Device-Proof": hdr}, cookie)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	startEnroll := func(dk *testInstallKey, label string) (int, map[string]any) {
		t.Helper()
		act := map[string]any{
			"kind":              admin.KindDeviceEnrollStart,
			"vault_id":          sr.vaultID,
			"device_id":         dk.deviceID,
			"device_key_alg":    dk.alg,
			"device_public_key": dk.pubB64,
			"device_kind":       dk.kind,
			"label":             label,
		}
		canon, nonce, ch := e.issueChallenge(act)
		rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
			"action":       json.RawMessage(canon),
			"nonce":        webauthn.Base64URL(nonce),
			"assertion":    e.mustAssert(sr.passkey, ch),
			"device_proof": dk.signActionProof(t, e, admin.KindDeviceEnrollStart, sr.vaultID, canon, nonce, e.clock.Now()),
		}, nil)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return rec.Code, out
	}
	attemptStatus := func(dk *testInstallKey, attemptID string) (int, map[string]any) {
		t.Helper()
		scope := devices.ScopeDigestAttemptOp("device.attempt.read", sr.vaultID, attemptID)
		hdr := dk.signCeremonyHeader(t, e, "device.attempt.read", sr.vaultID, scope, []byte("{}"), e.clock.Now())
		rec := e.doJSON(http.MethodPost, "/v1/devices/attempts/"+attemptID+"/status", json.RawMessage("{}"), map[string]string{"X-Scro-Device-Proof": hdr})
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return rec.Code, out
	}
	pendingOf := func(out map[string]any) []map[string]any {
		t.Helper()
		raw, ok := out["pending_attempts"].([]any)
		if !ok {
			t.Fatalf("expected pending_attempts array, got %#v", out["pending_attempts"])
		}
		res := make([]map[string]any, 0, len(raw))
		for _, item := range raw {
			m, ok := item.(map[string]any)
			if !ok {
				t.Fatalf("pending attempt item not object: %#v", item)
			}
			res = append(res, m)
		}
		return res
	}

	// Unauthenticated and unknown-device GET /v1/devices fail closed.
	if rec := e.doJSON(http.MethodGet, "/v1/devices", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /v1/devices expected 401, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.doJSON(http.MethodGet, "/v1/devices", nil, nil, sr.readCookie); rec.Code != http.StatusUnauthorized {
		t.Fatalf("proof-less GET /v1/devices expected 401, got %d %s", rec.Code, rec.Body.String())
	}
	unknown := newTestInstallKey(t, devices.DeviceKindBrowser)
	if code, _ := listAs(unknown, "1", "1", sr.vaultBindingID, sr.readCookie); code == http.StatusOK {
		t.Fatalf("unknown device proof must not read /v1/devices")
	}

	// Initially empty pending_attempts array.
	code, list := listAs(sr.deviceKey, "1", "1", sr.vaultBindingID, sr.readCookie)
	if code != http.StatusOK || len(pendingOf(list)) != 0 {
		t.Fatalf("initial /v1/devices expected 200 with empty pending_attempts, got %d %+v", code, list)
	}

	// 1. Start attempt with Gate reporting NO security destination -> false.
	e.relay.hasSecurityDestination = func() (bool, bool) { return false, true }
	e.clock.Advance(10 * time.Second)
	devA := newTestInstallKey(t, devices.DeviceKindBrowser)
	code, startA := startEnroll(devA, "Second Laptop")
	if code != http.StatusOK {
		t.Fatalf("startEnroll devA failed: %d %+v", code, startA)
	}
	if got, ok := startA["has_security_destination"].(bool); !ok || got {
		t.Fatalf("expected has_security_destination=false, got %#v", startA["has_security_destination"])
	}
	attemptA := startA["attempt_id"].(string)
	if sc, stOut := attemptStatus(devA, attemptA); sc != http.StatusOK || stOut["has_security_destination"] != false {
		t.Fatalf("status devA expected 200 has_security_destination=false, got %d %+v", sc, stOut)
	}

	// Gate unreachable -> fail-honest false.
	e.relay.hasSecurityDestination = func() (bool, bool) { return false, false }
	if sc, stOut := attemptStatus(devA, attemptA); sc != http.StatusOK || stOut["has_security_destination"] != false {
		t.Fatalf("status devA with unreachable gate expected false, got %d %+v", sc, stOut)
	}

	// Gate reports destination present -> true.
	e.relay.hasSecurityDestination = func() (bool, bool) { return true, true }
	if sc, stOut := attemptStatus(devA, attemptA); sc != http.StatusOK || stOut["has_security_destination"] != true {
		t.Fatalf("status devA with destination expected true, got %d %+v", sc, stOut)
	}

	// Unknown device still cannot see pending attempt.
	if uc, _ := listAs(devA, "1", "1", sr.vaultBindingID, sr.readCookie); uc == http.StatusOK {
		t.Fatalf("pending device must not read /v1/devices")
	}

	// Known device sees pending attempt with safe summary fields only.
	code, list = listAs(sr.deviceKey, "1", "1", sr.vaultBindingID, sr.readCookie)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/devices failed: %d %+v", code, list)
	}
	items := pendingOf(list)
	if len(items) != 1 {
		t.Fatalf("expected 1 pending attempt, got %+v", items)
	}
	pa := items[0]
	if pa["attempt_id"] != attemptA || pa["status"] != devices.AttemptStatusWaiting || pa["label"] != "Second Laptop" || pa["can_confirm"] != true || pa["device_kind"] != devices.DeviceKindBrowser {
		t.Fatalf("unexpected pending attempt summary: %+v", pa)
	}
	for _, forbidden := range []string{"match_number", "match_number_hmac", "match_generation", "signin_nonce_hash", "device_public_key", "initiator_credential_id", "device_id"} {
		if _, exists := pa[forbidden]; exists {
			t.Fatalf("pending_attempts entry must not expose %q: %+v", forbidden, pa)
		}
	}

	// Confirm devA -> still listed as confirmed with can_confirm=false (stoppable until claimed).
	cAct := map[string]any{
		"kind":                     admin.KindDeviceEnrollConfirm,
		"vault_id":                 sr.vaultID,
		"attempt_id":               attemptA,
		"operation_id":             devices.RandomB16(),
		"target_device_id":         devA.deviceID,
		"target_device_public_key": devA.pubB64,
		"confirmer_device_id":      sr.deviceKey.deviceID,
		"match_generation":         startA["match_generation"],
	}
	cCanon, cNonce, cCh := e.issueChallenge(cAct)
	cRec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(cCanon),
		"nonce":        webauthn.Base64URL(cNonce),
		"assertion":    e.mustAssert(sr.passkey, cCh),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindDeviceEnrollConfirm, sr.vaultID, cCanon, cNonce, e.clock.Now()),
		"match_number": startA["match_number"],
	}, nil)
	if cRec.Code != http.StatusOK {
		t.Fatalf("confirm devA failed: %d %s", cRec.Code, cRec.Body.String())
	}
	code, list = listAs(sr.deviceKey, "1", "1", sr.vaultBindingID, sr.readCookie)
	items = pendingOf(list)
	if code != http.StatusOK || len(items) != 1 || items[0]["status"] != devices.AttemptStatusConfirmed || items[0]["can_confirm"] != false {
		t.Fatalf("after confirm expected confirmed/can_confirm=false, got %d %+v", code, items)
	}

	// Past claim window (15m) -> confirmed attempt is no longer actionable and is hidden.
	e.clock.Advance(devices.ClaimWindow + time.Second)
	code, list = listAs(sr.deviceKey, "1", "1", sr.vaultBindingID, sr.readCookie)
	if code != http.StatusOK || len(pendingOf(list)) != 0 {
		t.Fatalf("expected claim-expired confirmed attempt hidden, got %d %+v", code, list["pending_attempts"])
	}

	// 2. Start + claim enrolled attempt -> disappears immediately and joins known_devices.
	e.clock.Advance(10 * time.Second)
	devB := newTestInstallKey(t, devices.DeviceKindBrowser)
	code, startB := startEnroll(devB, "Claimed Laptop")
	if code != http.StatusOK || startB["has_security_destination"] != true {
		t.Fatalf("startEnroll devB failed or missing true flag: %d %+v", code, startB)
	}
	attemptB := startB["attempt_id"].(string)
	c2Act := map[string]any{
		"kind":                     admin.KindDeviceEnrollConfirm,
		"vault_id":                 sr.vaultID,
		"attempt_id":               attemptB,
		"operation_id":             devices.RandomB16(),
		"target_device_id":         devB.deviceID,
		"target_device_public_key": devB.pubB64,
		"confirmer_device_id":      sr.deviceKey.deviceID,
		"match_generation":         startB["match_generation"],
	}
	c2Canon, c2Nonce, c2Ch := e.issueChallenge(c2Act)
	if rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":       json.RawMessage(c2Canon),
		"nonce":        webauthn.Base64URL(c2Nonce),
		"assertion":    e.mustAssert(sr.passkey, c2Ch),
		"device_proof": sr.deviceKey.signActionProof(t, e, admin.KindDeviceEnrollConfirm, sr.vaultID, c2Canon, c2Nonce, e.clock.Now()),
		"match_number": startB["match_number"],
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("confirm devB failed: %d %s", rec.Code, rec.Body.String())
	}
	claimOp := devices.RandomB16()
	claimBody, _ := json.Marshal(map[string]string{
		"attempt_id":   attemptB,
		"device_id":    devB.deviceID,
		"operation_id": claimOp,
	})
	claimScope := devices.ScopeDigestAttemptClaim(sr.vaultID, attemptB, claimOp)
	claimHdr := devB.signCeremonyHeader(t, e, "device.attempt.claim", sr.vaultID, claimScope, claimBody, e.clock.Now())
	if rec := e.doJSON(http.MethodPost, "/v1/devices/attempts/"+attemptB+"/claim", json.RawMessage(claimBody), map[string]string{"X-Scro-Device-Proof": claimHdr}); rec.Code != http.StatusOK {
		t.Fatalf("claim devB failed: %d %s", rec.Code, rec.Body.String())
	}
	code, list = listAs(sr.deviceKey, "1", "1", sr.vaultBindingID, sr.readCookie)
	if code != http.StatusOK || len(pendingOf(list)) != 0 {
		t.Fatalf("claimed attempt must be hidden, got %d %+v", code, list["pending_attempts"])
	}

	// 3. Cancelled attempt -> hidden.
	e.clock.Advance(10 * time.Second)
	devC := newTestInstallKey(t, devices.DeviceKindBrowser)
	code, startC := startEnroll(devC, "Cancelled Laptop")
	if code != http.StatusOK {
		t.Fatalf("startEnroll devC failed: %d %+v", code, startC)
	}
	attemptC := startC["attempt_id"].(string)
	cancelBody, _ := json.Marshal(map[string]string{"operation_id": devices.RandomB16()})
	cancelScope := devices.ScopeDigestAttemptOp("device.attempt.cancel", sr.vaultID, attemptC)
	cancelHdr := devC.signCeremonyHeader(t, e, "device.attempt.cancel", sr.vaultID, cancelScope, cancelBody, e.clock.Now())
	if rec := e.doJSON(http.MethodPost, "/v1/devices/attempts/"+attemptC+"/cancel", json.RawMessage(cancelBody), map[string]string{"X-Scro-Device-Proof": cancelHdr}); rec.Code != http.StatusOK {
		t.Fatalf("cancel devC failed: %d %s", rec.Code, rec.Body.String())
	}
	code, list = listAs(sr.deviceKey, "1", "1", sr.vaultBindingID, sr.readCookie)
	if code != http.StatusOK || len(pendingOf(list)) != 0 {
		t.Fatalf("cancelled attempt must be hidden, got %d %+v", code, list["pending_attempts"])
	}

	// 4. Stopped attempt -> hidden from pending_attempts and present in blocked_devices.
	// Advance past the 3/hr per-passkey enrollment rate limit before starting devD.
	e.clock.Advance(time.Hour + time.Minute)
	devD := newTestInstallKey(t, devices.DeviceKindBrowser)
	code, startD := startEnroll(devD, "Stopped Laptop")
	if code != http.StatusOK {
		t.Fatalf("startEnroll devD failed: %d %+v", code, startD)
	}
	attemptD := startD["attempt_id"].(string)
	revPath := "/v1/devices/attempts/" + attemptD + "/review"
	revHdr := sr.deviceKey.signHTTPHeader(t, e, "vault.read", sr.vaultID, "1", "1", "1", sr.vaultBindingID, http.MethodPost, revPath, nil, e.clock.Now())
	revRec := e.doJSON(http.MethodPost, revPath, nil, map[string]string{"X-Scro-Device-Proof": revHdr}, sr.readCookie)
	if revRec.Code != http.StatusOK {
		t.Fatalf("review devD failed: %d %s", revRec.Code, revRec.Body.String())
	}
	var revOut struct {
		StopTargetBinding string `json:"stop_target_binding"`
	}
	_ = json.Unmarshal(revRec.Body.Bytes(), &revOut)
	stopAct := map[string]any{
		"kind":                admin.KindDeviceEnrollStop,
		"vault_id":            sr.vaultID,
		"attempt_id":          attemptD,
		"operation_id":        devices.RandomB16(),
		"stop_target_binding": revOut.StopTargetBinding,
	}
	stopCanon, stopNonce, stopCh := e.issueChallenge(stopAct)
	if rec := e.doJSON(http.MethodPost, "/v1/actions", map[string]any{
		"action":    json.RawMessage(stopCanon),
		"nonce":     webauthn.Base64URL(stopNonce),
		"assertion": e.mustAssert(sr.passkey, stopCh),
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("stop devD failed: %d %s", rec.Code, rec.Body.String())
	}
	code, list = listAs(sr.deviceKey, "1", "1", sr.vaultBindingID, sr.readCookie)
	blockedRaw, _ := list["blocked_devices"].([]any)
	if code != http.StatusOK || len(pendingOf(list)) != 0 || len(blockedRaw) != 1 {
		t.Fatalf("stopped attempt must be hidden and blocked, got %d pending=%+v blocked=%+v", code, list["pending_attempts"], list["blocked_devices"])
	}

	// 5. Expired attempt -> hidden before SweepExpiredAttempts runs.
	e.clock.Advance(25 * time.Hour)
	devE := newTestInstallKey(t, devices.DeviceKindBrowser)
	code, startE := startEnroll(devE, "Expired Laptop")
	if code != http.StatusOK {
		t.Fatalf("startEnroll devE failed: %d %+v", code, startE)
	}
	if code, list = listAs(sr.deviceKey, "1", "1", sr.vaultBindingID, sr.readCookie); code != http.StatusOK || len(pendingOf(list)) != 1 {
		t.Fatalf("fresh devE should be visible, got %d %+v", code, list["pending_attempts"])
	}
	e.clock.Advance(devices.AttemptLifetime + time.Second)
	if code, list = listAs(sr.deviceKey, "1", "1", sr.vaultBindingID, sr.readCookie); code != http.StatusOK || len(pendingOf(list)) != 0 {
		t.Fatalf("expired devE must be hidden even before sweep, got %d %+v", code, list["pending_attempts"])
	}
}

func TestBundleFinishCommitOpPurposeAndAbortAllowlist(t *testing.T) {
	e := newR21Env(t, nil)
	sr := e.doAtomicR21Setup()
	e.unlockVault(sr)
	pkID := devices.EncodeB64u(sr.passkey.ID)

	for _, opKind := range []string{"bundle_template.finish", "bundle_activate.finish", "bundle_remove.finish"} {
		t.Run(opKind, func(t *testing.T) {
			payloadSHA := devices.SHA256Hex([]byte(`{"op":"` + opKind + `"}`))
			cerID := devices.RandomB16()
			authID, bodySHA, vb := e.issueRelayAuth(sr.vaultID, opKind, cerID, sr.deviceKey, sr.passkey, nil)

			mkReq := func(commitClass string, relayName any, purpose string) []byte {
				m := map[string]any{
					"vault_id":                  sr.vaultID,
					"enforcement_generation":    "1",
					"commit_id":                 devices.RandomB16(),
					"commit_class":              commitClass,
					"op_kind":                   opKind,
					"relay_name":                relayName,
					"auth_id":                   authID,
					"ceremony_id":               cerID,
					"device_id":                 sr.deviceKey.deviceID,
					"device_revocation_version": "1",
					"global_signout_epoch":      "1",
					"passkey_id":                pkID,
					"purpose":                   purpose,
					"body_sha256":               bodySHA,
					"payload_sha256":            payloadSHA,
					"expires_at":                devices.FormatUtcSeconds(e.clock.Now().Add(time.Hour)),
				}
				if vb != nil {
					m["vault_binding_id"] = *vb
				}
				b, _ := json.Marshal(m)
				return b
			}

			// Mismatched relay_name, nil relay_name, wrong purpose, and wrong commit_class all fail 400 before consuming auth.
			if code, _ := e.h.SeamCommitAuthorize(mkReq(devices.CommitClassHistoricDecision, "policy.finish", "relay.finish:"+opKind)); code != http.StatusBadRequest {
				t.Fatalf("%s wrong relay_name expected 400, got %d", opKind, code)
			}
			if code, _ := e.h.SeamCommitAuthorize(mkReq(devices.CommitClassHistoricDecision, nil, "relay.finish:"+opKind)); code != http.StatusBadRequest {
				t.Fatalf("%s nil relay_name expected 400, got %d", opKind, code)
			}
			if code, _ := e.h.SeamCommitAuthorize(mkReq(devices.CommitClassHistoricDecision, opKind, "relay.finish:policy.finish")); code != http.StatusBadRequest {
				t.Fatalf("%s wrong purpose expected 400, got %d", opKind, code)
			}
			if code, _ := e.h.SeamCommitAuthorize(mkReq(devices.CommitClassLivePublication, opKind, "relay.finish:"+opKind)); code != http.StatusBadRequest {
				t.Fatalf("%s wrong commit_class expected 400, got %d", opKind, code)
			}

			// Valid enforced commit-authorize succeeds.
			if code, resp := e.h.SeamCommitAuthorize(mkReq(devices.CommitClassHistoricDecision, opKind, "relay.finish:"+opKind)); code != http.StatusOK {
				t.Fatalf("%s valid enforced commit-authorize expected 200, got %d %+v", opKind, code, resp)
			}

			// Abort allowlist accepts historic_decision and rejects live_publication.
			mkAbort := func(commitClass string) []byte {
				b, _ := json.Marshal(map[string]any{
					"vault_id":                    sr.vaultID,
					"commit_id":                   devices.RandomB16(),
					"commit_class":                commitClass,
					"op_kind":                     opKind,
					"expected_current_generation": "1",
					"request_nonce":               devices.RandomB16(),
				})
				return b
			}
			if code, _ := e.h.SeamCommitAbortIfAbsent(mkAbort(devices.CommitClassLivePublication)); code != http.StatusBadRequest {
				t.Fatalf("%s abort wrong commit_class expected 400, got %d", opKind, code)
			}
			if code, resp := e.h.SeamCommitAbortIfAbsent(mkAbort(devices.CommitClassHistoricDecision)); code != http.StatusOK {
				t.Fatalf("%s abort valid commit_class expected 200, got %d %+v", opKind, code, resp)
			}
		})
	}
}
