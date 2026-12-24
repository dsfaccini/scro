package admin_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/admin"
	"github.com/dsfaccini/scro/proxy/internal/audit"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

func newTestMachineKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return priv, spki
}

func signOfferPossession(t *testing.T, priv *ecdsa.PrivateKey, challenge []byte, agentID, keyTier string, secretHash, statusKeyHash []byte, replaceTokenID string) []byte {
	t.Helper()
	msg := admin.MachineOfferPossessMessage(challenge, agentID, keyTier, secretHash, statusKeyHash, replaceTokenID)
	digest := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig
}

func TestMachineOffersEnrollmentAndBlocks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.setUp()
	e.unlock(first, 600)

	priv, spki := newTestMachineKey(t)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	secretHash := sha256.Sum256(secret)
	statusKey := make([]byte, 32)
	_, _ = rand.Read(statusKey)
	statusKeyHash := sha256.Sum256(statusKey)

	// 1. Request challenge.
	st, chResp := e.do("GET", "/v1/machine-offers/challenge", nil)
	if st != http.StatusOK {
		t.Fatalf("GET challenge = %d %v", st, chResp)
	}
	challengeBytes, err := base64.RawURLEncoding.DecodeString(chResp["challenge"].(string))
	if err != nil || len(challengeBytes) != 32 {
		t.Fatalf("bad challenge: %v %v", err, chResp)
	}
	nonceStr := chResp["nonce"].(string)

	// 2. Bad possession proof fails closed.
	badProof := make([]byte, 64)
	if st, resp := e.do("POST", "/v1/machine-offers", map[string]any{
		"agent_id":          "laptop",
		"public_key":        base64.RawURLEncoding.EncodeToString(spki),
		"key_tier":          store.KeyTierSecureEnclave,
		"secret_sha256":     base64.RawURLEncoding.EncodeToString(secretHash[:]),
		"status_key_sha256": base64.RawURLEncoding.EncodeToString(statusKeyHash[:]),
		"nonce":             nonceStr,
		"proof":             base64.RawURLEncoding.EncodeToString(badProof),
	}); st != http.StatusUnauthorized {
		t.Fatalf("bad proof = %d %v, want 401", st, resp)
	}

	// Nonce was consumed on failed attempt; get a fresh challenge.
	st, chResp = e.do("GET", "/v1/machine-offers/challenge", nil)
	if st != http.StatusOK {
		t.Fatalf("GET challenge 2 = %d %v", st, chResp)
	}
	challengeBytes, _ = base64.RawURLEncoding.DecodeString(chResp["challenge"].(string))
	nonceStr = chResp["nonce"].(string)

	// 3. Valid possession proof creates waiting offer with 8-digit code.
	proof := signOfferPossession(t, priv, challengeBytes, "laptop", store.KeyTierSecureEnclave, secretHash[:], statusKeyHash[:], "")
	st, created := e.do("POST", "/v1/machine-offers", map[string]any{
		"agent_id":          "laptop",
		"public_key":        base64.RawURLEncoding.EncodeToString(spki),
		"key_tier":          store.KeyTierSecureEnclave,
		"secret_sha256":     base64.RawURLEncoding.EncodeToString(secretHash[:]),
		"status_key_sha256": base64.RawURLEncoding.EncodeToString(statusKeyHash[:]),
		"nonce":             nonceStr,
		"proof":             base64.RawURLEncoding.EncodeToString(proof),
	})
	if st != http.StatusCreated {
		t.Fatalf("POST machine-offers = %d %v", st, created)
	}
	offerIDStr := created["offer_id"].(string)
	offerIDBytes, _ := base64.RawURLEncoding.DecodeString(offerIDStr)
	wantCode := admin.MachineOfferCode(offerIDBytes, spki, secretHash[:], "")
	if created["code"] != wantCode {
		t.Fatalf("code = %v, want %s", created["code"], wantCode)
	}

	// Notices surface the waiting offer code-first.
	notices := e.h.ShownMachineOffers()
	if len(notices) != 1 || notices[0].Code != wantCode || notices[0].KeyTier != store.KeyTierSecureEnclave {
		t.Fatalf("ShownMachineOffers = %+v", notices)
	}

	// Status read fails with wrong status_key, succeeds with right status_key.
	wrongKey := make([]byte, 32)
	if st, _ := e.do("POST", "/v1/machine-offers/status", map[string]any{
		"offer_id":   offerIDStr,
		"status_key": base64.RawURLEncoding.EncodeToString(wrongKey),
	}); st != http.StatusNotFound {
		t.Fatalf("wrong status_key = %d, want 404", st)
	}
	st, statusResp := e.do("POST", "/v1/machine-offers/status", map[string]any{
		"offer_id":   offerIDStr,
		"status_key": base64.RawURLEncoding.EncodeToString(statusKey),
	})
	if st != http.StatusOK || statusResp["state"] != "offered" {
		t.Fatalf("status while waiting = %d %v", st, statusResp)
	}

	// 4. 1-tap token.mint with offer, public_key, key_tier, secret_sha256, source_cidrs: [].
	mintResp := e.mustAct(map[string]any{
		"kind":          admin.KindTokenMint,
		"agent_id":      "laptop",
		"credentials":   []string{},
		"ttl_s":         3600,
		"source_cidrs":  []string{},
		"offer":         offerIDStr,
		"public_key":    base64.RawURLEncoding.EncodeToString(spki),
		"key_tier":      store.KeyTierSecureEnclave,
		"secret_sha256": base64.RawURLEncoding.EncodeToString(secretHash[:]),
	}, first.cred, nil, nil)
	if _, hasRawToken := mintResp["token"]; hasRawToken {
		t.Fatalf("key-bound offer mint must not return raw secret: %v", mintResp)
	}
	tokID := mintResp["id"].(string)
	if mintResp["key_tier"] != store.KeyTierSecureEnclave {
		t.Fatalf("key_tier = %v", mintResp["key_tier"])
	}

	// 5. CLI polls status and receives admitted receipt without any secret.
	st, statusResp = e.do("POST", "/v1/machine-offers/status", map[string]any{
		"offer_id":   offerIDStr,
		"status_key": base64.RawURLEncoding.EncodeToString(statusKey),
	})
	if st != http.StatusOK || statusResp["state"] != "admitted" || statusResp["token_id"] != tokID || statusResp["agent_id"] != "laptop" {
		t.Fatalf("admitted status = %d %v", st, statusResp)
	}
	if _, hasSecret := statusResp["token"]; hasSecret {
		t.Fatalf("status receipt must not carry token secret: %v", statusResp)
	}

	// 6. GET /v1/tokens reports key_tier and public_key_sha256.
	st, toks := e.do("GET", "/v1/tokens", nil)
	if st != http.StatusOK {
		t.Fatalf("GET /v1/tokens = %d", st)
	}
	list := toks["tokens"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["key_tier"] != store.KeyTierSecureEnclave {
		t.Fatalf("tokens = %v", toks)
	}

	// 7. Key-bound token allows empty source_cidrs in token.set_cidrs and rejects bind_first_use.
	e.mustAct(map[string]any{
		"kind":         admin.KindTokenSetCIDRs,
		"id":           tokID,
		"source_cidrs": []string{"203.0.113.0/24"},
	}, first.cred, nil, nil)
	e.mustAct(map[string]any{
		"kind":         admin.KindTokenSetCIDRs,
		"id":           tokID,
		"source_cidrs": []string{},
	}, first.cred, nil, nil)
	if st, _ := e.do("POST", "/v1/challenges", map[string]any{"action": map[string]any{
		"kind":           admin.KindTokenSetCIDRs,
		"id":             tokID,
		"source_cidrs":   []string{},
		"bind_first_use": true,
	}}); st != http.StatusBadRequest {
		t.Fatalf("bind_first_use on key-bound token = %d, want 400", st)
	}

	// 8. Group (fw:<tok>:g_swarm1/*) and member blocks work independently, and
	// jwt:... ids with '/' are never split by GroupOfInstance.
	groupSel := "fw:" + tokID + ":g_swarm1/*"
	memberInst := "fw:" + tokID + ":g_swarm1/m_worker1"
	if store.GroupOfInstance("jwt:ci:repo:octo/hello:pull_request") != "jwt:ci:repo:octo/hello:pull_request" {
		t.Fatalf("GroupOfInstance split jwt id: %s", store.GroupOfInstance("jwt:ci:repo:octo/hello:pull_request"))
	}
	if store.GroupOfInstance(memberInst) != "fw:"+tokID+":g_swarm1" {
		t.Fatalf("GroupOfInstance(%s) = %s", memberInst, store.GroupOfInstance(memberInst))
	}
	if st, resp := e.do("POST", "/v1/blocks", map[string]any{"agent_id": "laptop", "instance_id": groupSel}); st != http.StatusOK {
		t.Fatalf("POST group block = %d %v", st, resp)
	}
	if _, ok := e.blocks.Until("laptop", memberInst); !ok {
		t.Fatalf("group block did not cover member %s", memberInst)
	}
	if _, ok := e.blocks.Until("laptop", "fw:"+tokID+":g_swarm1"); !ok {
		t.Fatalf("group block did not cover memberless session")
	}
	if _, ok := e.blocks.Until("laptop", "fw:"+tokID+":g_other"); ok {
		t.Fatalf("group block leaked to sibling group")
	}
	if st, _ := e.do("POST", "/v1/blocks", map[string]any{"agent_id": "laptop", "instance_id": "fw:wrongtok123:g_swarm1/*"}); st != http.StatusNotFound {
		t.Fatalf("block with wrong token id = %d, want 404", st)
	}
	e.mustAct(map[string]any{"kind": admin.KindBlockLift, "agent_id": "laptop", "instance_id": groupSel}, first.cred, nil, nil)
	if _, ok := e.blocks.Until("laptop", memberInst); ok {
		t.Fatalf("group block still active after lift")
	}
	// Exact memberless session block fw:<tok>:g_swarm1 does NOT block sibling member fw:<tok>:g_swarm1/m_worker1.
	if st, resp := e.do("POST", "/v1/blocks", map[string]any{"agent_id": "laptop", "instance_id": "fw:" + tokID + ":g_swarm1"}); st != http.StatusOK {
		t.Fatalf("POST exact session block = %d %v", st, resp)
	}
	if _, ok := e.blocks.Until("laptop", "fw:"+tokID+":g_swarm1"); !ok {
		t.Fatalf("exact session block did not match itself")
	}
	if _, ok := e.blocks.Until("laptop", memberInst); ok {
		t.Fatalf("exact session block leaked to member %s", memberInst)
	}

	// 9. Machine offer with replace_token_id binds code & proof, refuses plain
	// token.mint without revokes, refuses revoking another machine's token, and
	// succeeds with token.replace targeting the same machine.
	otherMint := tokenMint()
	otherMint["agent_id"] = "otherbox"
	otherMint["credentials"] = []string{}
	otherTokID := e.mustAct(otherMint, first.cred, nil, nil)["id"].(string)

	st, chResp = e.do("GET", "/v1/machine-offers/challenge", nil)
	if st != http.StatusOK {
		t.Fatalf("GET challenge replace = %d %v", st, chResp)
	}
	chBytes2, _ := base64.RawURLEncoding.DecodeString(chResp["challenge"].(string))
	nonce2 := chResp["nonce"].(string)
	priv2, spki2 := newTestMachineKey(t)
	sec2 := sha256.Sum256([]byte("secret-2"))
	sk2 := sha256.Sum256([]byte("status-2"))
	proof2 := signOfferPossession(t, priv2, chBytes2, "laptop", store.KeyTierForwarder, sec2[:], sk2[:], tokID)
	st, repCreated := e.do("POST", "/v1/machine-offers", map[string]any{
		"agent_id":          "laptop",
		"public_key":        base64.RawURLEncoding.EncodeToString(spki2),
		"key_tier":          store.KeyTierForwarder,
		"secret_sha256":     base64.RawURLEncoding.EncodeToString(sec2[:]),
		"status_key_sha256": base64.RawURLEncoding.EncodeToString(sk2[:]),
		"nonce":             nonce2,
		"proof":             base64.RawURLEncoding.EncodeToString(proof2),
		"replace_token_id":  tokID,
	})
	if st != http.StatusCreated {
		t.Fatalf("POST replace offer = %d %v", st, repCreated)
	}
	repOfferID := repCreated["offer_id"].(string)
	repOfferBytes, _ := base64.RawURLEncoding.DecodeString(repOfferID)
	if repCreated["code"] != admin.MachineOfferCode(repOfferBytes, spki2, sec2[:], tokID) {
		t.Fatalf("replace code mismatch: %v", repCreated["code"])
	}
	// Plain token.mint (without revokes) must be rejected.
	if st, _ := e.do("POST", "/v1/challenges", map[string]any{"action": map[string]any{
		"kind":          admin.KindTokenMint,
		"agent_id":      "laptop",
		"credentials":   []string{},
		"ttl_s":         3600,
		"source_cidrs":  []string{},
		"offer":         repOfferID,
		"public_key":    base64.RawURLEncoding.EncodeToString(spki2),
		"key_tier":      store.KeyTierForwarder,
		"secret_sha256": base64.RawURLEncoding.EncodeToString(sec2[:]),
	}}); st != http.StatusBadRequest {
		t.Fatalf("token.mint without revokes on replace offer = %d, want 400", st)
	}
	// Cross-machine revocation (otherbox's token for laptop) must be rejected.
	if st, _ := e.do("POST", "/v1/challenges", map[string]any{"action": map[string]any{
		"kind":          admin.KindTokenReplace,
		"agent_id":      "otherbox",
		"credentials":   []string{},
		"ttl_s":         3600,
		"source_cidrs":  []string{},
		"revokes":       tokID,
		"offer":         repOfferID,
		"public_key":    base64.RawURLEncoding.EncodeToString(spki2),
		"key_tier":      store.KeyTierForwarder,
		"secret_sha256": base64.RawURLEncoding.EncodeToString(sec2[:]),
	}}); st != http.StatusBadRequest {
		t.Fatalf("cross-machine replace = %d, want 400", st)
	}
	_ = otherTokID
	// Proper token.replace targeting laptop + tokID succeeds.
	e.mustAct(map[string]any{
		"kind":          admin.KindTokenReplace,
		"agent_id":      "laptop",
		"credentials":   []string{},
		"ttl_s":         3600,
		"source_cidrs":  []string{},
		"revokes":       tokID,
		"offer":         repOfferID,
		"public_key":    base64.RawURLEncoding.EncodeToString(spki2),
		"key_tier":      store.KeyTierForwarder,
		"secret_sha256": base64.RawURLEncoding.EncodeToString(sec2[:]),
	}, first.cred, nil, nil)

	// 10. Audit log verifies cleanly.
	if _, _, err := audit.Verify(filepath.Join(e.dir, "audit.jsonl")); err != nil {
		t.Fatalf("audit.Verify: %v", err)
	}
}
