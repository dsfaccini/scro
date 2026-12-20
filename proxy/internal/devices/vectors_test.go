package devices_test

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/devices"
)

const wantFixtureSHA256 = "8744637696c7214aae3c214444622b3b7f0743b3dc675b6ccb5e20cb7e83f419"

func mustMap(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("expected object, got %T", v)
	}
	return m
}

func mustStr(t *testing.T, v any) string {
	t.Helper()
	s, ok := v.(string)
	if !ok {
		t.Fatalf("expected string, got %T", v)
	}
	return s
}

func mustB64u(t *testing.T, s string) []byte {
	t.Helper()
	// Variable-length base64url decode helper via exact length check where applicable.
	var b []byte
	for _, n := range []int{16, 32, 64, 65, 96, 97} {
		if raw, err := devices.DecodeB64uExact(s, n); err == nil {
			b = raw
			break
		}
	}
	if b == nil {
		t.Fatalf("failed strict b64u decode for %q", s)
	}
	return b
}

func verifyHexMsgSig(t *testing.T, label string, pub *ecdsa.PublicKey, alg, msgHex, sigB64 string) {
	t.Helper()
	msg, err := hex.DecodeString(msgHex)
	if err != nil {
		t.Fatalf("%s: bad hex: %v", label, err)
	}
	if err := devices.VerifyRawSignature(pub, alg, msg, sigB64); err != nil {
		t.Fatalf("%s: signature verification failed: %v", label, err)
	}
}

func TestCanonicalR21Vectors(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "docs", "testdata", "r21-known-device-v1.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != wantFixtureSHA256 {
		t.Fatalf("fixture sha256 mismatch: got %s want %s", got, wantFixtureSHA256)
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	if doc["synthetic_only"] != true {
		t.Fatal("synthetic_only must be true")
	}

	env := mustMap(t, doc["environment"])
	ids := mustMap(t, doc["identities"])
	devs := mustMap(t, ids["devices"])
	vecs := mustMap(t, doc["vectors"])

	vaultID := mustStr(t, env["vault_id"])
	seamSecret := mustStr(t, env["seam_secret"])
	deviceMetaKey := mustB64u(t, mustStr(t, env["device_meta_key_b32"]))
	admissionKey := mustB64u(t, mustStr(t, env["admission_key_b32"]))

	// Verify seam subkey derivation matches environment pins
	relayAuthKey := devices.DeriveSeamSubkey(seamSecret, devices.SubkeyLabelRelayDeviceAuth)
	scopedDenyKey := devices.DeriveSeamSubkey(seamSecret, devices.SubkeyLabelScopedDenyAuth)
	decisionKey := devices.DeriveSeamSubkey(seamSecret, devices.SubkeyLabelDeviceDecision)
	commitKey := devices.DeriveSeamSubkey(seamSecret, devices.SubkeyLabelCommitReceipt)
	signinCeremonyKey := devices.DeriveSeamSubkey(seamSecret, devices.SubkeyLabelSigninCeremony)

	if devices.EncodeB64u(relayAuthKey) != mustStr(t, env["relay_device_auth_key_b32"]) {
		t.Fatal("relay_device_auth_key derivation mismatch")
	}
	if devices.EncodeB64u(scopedDenyKey) != mustStr(t, env["scoped_deny_auth_key_b32"]) {
		t.Fatal("scoped_deny_auth_key derivation mismatch")
	}
	if devices.EncodeB64u(decisionKey) != mustStr(t, env["request_decision_key_b32"]) {
		t.Fatal("request_decision_key derivation mismatch")
	}
	if devices.EncodeB64u(commitKey) != mustStr(t, env["commit_receipt_key_b32"]) {
		t.Fatal("commit_receipt_key derivation mismatch")
	}
	if devices.EncodeB64u(signinCeremonyKey) != mustStr(t, env["signin_ceremony_key_b32"]) {
		t.Fatal("signin_ceremony_key derivation mismatch")
	}

	// Parse browser (ES384) and native iOS (ES256) keys & verify uniform device_id derivation
	parseDevKey := func(devName, subKey, alg, field string) *ecdsa.PublicKey {
		t.Helper()
		devObj := mustMap(t, devs[devName])
		keyObj := mustMap(t, devObj[subKey])
		pub, rawX963, err := devices.ParsePublicKey(alg, mustStr(t, keyObj[field]))
		if err != nil {
			t.Fatalf("%s.%s parse failed: %v", devName, subKey, err)
		}
		if subKey == "vault_key" || subKey == "install_key" {
			if got := devices.ComputeDeviceID(rawX963); got != mustStr(t, devObj["device_id"]) {
				t.Fatalf("%s device_id mismatch: got %s want %s", devName, got, mustStr(t, devObj["device_id"]))
			}
		}
		return pub
	}
	pubKnownVault := parseDevKey("browser_known", "vault_key", devices.AlgES384, "public_key_x963_b97")
	pubKnownUI := parseDevKey("browser_known", "ui_key", devices.AlgES384, "public_key_x963_b97")
	pubNewVault := parseDevKey("browser_new", "vault_key", devices.AlgES384, "public_key_x963_b97")
	pubNewUI := parseDevKey("browser_new", "ui_key", devices.AlgES384, "public_key_x963_b97")
	pubIOS := parseDevKey("ios_paired", "install_key", devices.AlgES256, "public_key_x963_b65")

	// 1. Non-circular 3-projection witness + retained_commits_sha256 + active_passkey_verifiers + admission ack
	fw := mustMap(t, vecs["fence_witness_record"])
	for _, k := range []string{"previous_witness", "current_witness_with_committed_and_aborted_entries"} {
		w := mustMap(t, fw[k])
		var stObj any
		if err := json.Unmarshal([]byte(mustStr(t, w["vault_state_projection_canonical"])), &stObj); err != nil {
			t.Fatal(err)
		}
		_, gotSt, err := devices.VaultStateProjectionSHA256(stObj)
		if err != nil || gotSt != mustStr(t, w["vault_state_sha256"]) {
			t.Fatalf("%s vault_state_sha256 mismatch: got %s err %v", k, gotSt, err)
		}

		var ldArr any
		if err := json.Unmarshal([]byte(mustStr(t, w["locked_defenses_projection_canonical"])), &ldArr); err != nil {
			t.Fatal(err)
		}
		_, gotLd, err := devices.LockedDefensesProjectionSHA256(ldArr)
		if err != nil || gotLd != mustStr(t, w["locked_defenses_sha256"]) {
			t.Fatalf("%s locked_defenses_sha256 mismatch: got %s err %v", k, gotLd, err)
		}

		var devProj devices.DevicesProjection
		if err := json.Unmarshal([]byte(mustStr(t, w["devices_store_projection_canonical"])), &devProj); err != nil {
			t.Fatalf("%s unmarshal devices projection: %v", k, err)
		}
		_, gotDev, err := devices.DevicesStoreProjectionSHA256(&devProj)
		if err != nil || gotDev != mustStr(t, w["devices_store_sha256"]) {
			t.Fatalf("%s devices_store_sha256 mismatch: got %s want %s err %v", k, gotDev, mustStr(t, w["devices_store_sha256"]), err)
		}

		var coreObj map[string]any
		if err := json.Unmarshal([]byte(mustStr(t, w["canonical_core"])), &coreObj); err != nil {
			t.Fatal(err)
		}
		_, gotW, err := devices.ComputeWitness(
			mustStr(t, coreObj["vault_id"]),
			mustStr(t, coreObj["enforcement_generation"]),
			mustStr(t, coreObj["fence_seq"]),
			mustStr(t, coreObj["prev_witness_hash"]),
			gotSt, gotLd, gotDev,
		)
		if err != nil || gotW != mustStr(t, w["witness_hash"]) {
			t.Fatalf("%s witness_hash mismatch: got %s want %s err %v", k, gotW, mustStr(t, w["witness_hash"]), err)
		}

		if k == "current_witness_with_committed_and_aborted_entries" {
			clh := mustMap(t, w["commit_ledger_head"])
			_, gotRetained, err := devices.RetainedCommitsProjectionSHA256(&devProj)
			if err != nil || gotRetained != mustStr(t, clh["retained_commits_sha256"]) {
				t.Fatalf("retained_commits_sha256 mismatch: got %s want %s err %v", gotRetained, mustStr(t, clh["retained_commits_sha256"]), err)
			}
			for _, rawItem := range w["active_passkey_verifiers"].([]any) {
				m := mustMap(t, rawItem)
				var pvIn devices.PasskeyVerifierInput
				if err := json.Unmarshal([]byte(mustStr(t, m["verifier_canonical"])), &pvIn); err != nil {
					t.Fatal(err)
				}
				gotPv, err := devices.PasskeyVerifierDigest(pvIn)
				if err != nil || gotPv != mustStr(t, m["verifier_sha256"]) {
					t.Fatalf("passkey verifier %s mismatch: got %s want %s err %v", pvIn.CredentialID, gotPv, mustStr(t, m["verifier_sha256"]), err)
				}
			}
		}
	}

	ack := mustMap(t, fw["upstream_admission_ack"])
	if err := devices.VerifyAdmissionAck(
		admissionKey,
		mustStr(t, ack["role"]),
		mustStr(t, ack["boot_id"]),
		mustStr(t, ack["admission_nonce"]),
		mustStr(t, ack["enforcement_generation"]),
		mustStr(t, ack["mode"]),
		mustStr(t, ack["fence_witness_hash"]),
		mustStr(t, ack["ack_mac_b32"]),
	); err != nil {
		t.Fatalf("admission ack failed: %v", err)
	}

	// 1b. Legacy backup_eligible:null & approves only passkey verifier canonicalization (v12)
	lap := mustMap(t, fw["legacy_and_approves_only_passkey_verifier_canonicalization"])
	for _, lk := range []string{"legacy_pre_be_unlocks", "approves_only_passkey"} {
		item := mustMap(t, lap[lk])
		var pvIn devices.PasskeyVerifierInput
		if err := json.Unmarshal([]byte(mustStr(t, item["verifier_canonical"])), &pvIn); err != nil {
			t.Fatal(err)
		}
		gotPv, err := devices.PasskeyVerifierDigest(pvIn)
		if err != nil || gotPv != mustStr(t, item["verifier_sha256"]) {
			t.Fatalf("%s verifier_sha256 mismatch: got %s err %v", lk, gotPv, err)
		}
	}

	// 1c. Step A reset_pending verifier transition (v12)
	sa := mustMap(t, fw["step_a_reset_pending_verifier_transition"])
	postSa := mustMap(t, sa["post_step_a_fence"])
	if mustStr(t, postSa["enforcement_mode"]) != devices.ModeResetPending {
		t.Fatalf("step_a mode want reset_pending, got %s", mustStr(t, postSa["enforcement_mode"]))
	}
	postIds := postSa["active_passkey_ids"].([]any)
	postVers := postSa["active_passkey_verifiers"].([]any)
	if len(postIds) != 2 || len(postVers) != 2 {
		t.Fatalf("step_a surviving count want 2, got %d/%d", len(postIds), len(postVers))
	}

	// 2. Setup, self-status, staged initial, reset, browser enroll, recovery
	for _, k := range []string{"setup_self_hosted", "setup_hosted_claim"} {
		dp := mustMap(t, mustMap(t, vecs[k])["device_proof"])
		verifyHexMsgSig(t, k, pubKnownVault, devices.AlgES384, mustStr(t, dp["signed_message_hex"]), mustStr(t, dp["signature_b64"]))
	}
	ds := mustMap(t, vecs["device_self_status_staged_and_reset"])
	verifyHexMsgSig(t, "self_status", pubNewVault, devices.AlgES384, mustStr(t, mustMap(t, mustMap(t, ds["self_status"])["device_proof"])["signed_message_hex"]), mustStr(t, mustMap(t, mustMap(t, ds["self_status"])["device_proof"])["signature_b64"]))
	verifyHexMsgSig(t, "staged_initial", pubKnownVault, devices.AlgES384, mustStr(t, mustMap(t, mustMap(t, ds["staged_initial_enroll_start"])["device_proof"])["signed_message_hex"]), mustStr(t, mustMap(t, mustMap(t, ds["staged_initial_enroll_start"])["device_proof"])["signature_b64"]))
	verifyHexMsgSig(t, "reset_enroll", pubNewVault, devices.AlgES384, mustStr(t, mustMap(t, mustMap(t, ds["operator_zero_device_reset_enroll"])["device_proof"])["signed_message_hex"]), mustStr(t, mustMap(t, mustMap(t, ds["operator_zero_device_reset_enroll"])["device_proof"])["signature_b64"]))

	eb := mustMap(t, vecs["enroll_browser_lifecycle"])
	if got := devices.MatchNumberHMAC(deviceMetaKey, mustStr(t, eb["attempt_id"]), mustStr(t, eb["match_generation"]), mustStr(t, eb["match_number"])); got != mustStr(t, eb["match_number_hmac_b32"]) {
		t.Fatalf("match_number_hmac mismatch: got %s", got)
	}
	verifyHexMsgSig(t, "enroll_start", pubNewVault, devices.AlgES384, mustStr(t, mustMap(t, mustMap(t, eb["start"])["device_proof"])["signed_message_hex"]), mustStr(t, mustMap(t, mustMap(t, eb["start"])["device_proof"])["signature_b64"]))
	for _, step := range []string{"status_read", "claim", "self_cancel"} {
		st := mustMap(t, eb[step])
		hdrObj, err := devices.ParseCeremonyProofHeader(mustStr(t, mustMap(t, st["header"])["header_b64u"]))
		if err != nil {
			t.Fatalf("parse ceremony header %s: %v", step, err)
		}
		verifyHexMsgSig(t, "enroll_"+step, pubNewVault, devices.AlgES384, mustStr(t, st["signed_message_hex"]), hdrObj.Signature)
	}
	verifyHexMsgSig(t, "refresh_number", pubNewVault, devices.AlgES384, mustStr(t, mustMap(t, mustMap(t, eb["refresh_number_in_recovery_ready"])["device_proof"])["signed_message_hex"]), mustStr(t, mustMap(t, mustMap(t, eb["refresh_number_in_recovery_ready"])["device_proof"])["signature_b64"]))
	verifyHexMsgSig(t, "confirm", pubKnownVault, devices.AlgES384, mustStr(t, mustMap(t, mustMap(t, eb["confirm"])["device_proof"])["signed_message_hex"]), mustStr(t, mustMap(t, mustMap(t, eb["confirm"])["device_proof"])["signature_b64"]))

	// 5th mismatch receipt + linked fresh retries
	fme := mustMap(t, eb["fifth_mismatch_exhaustion_and_lost_reply_receipt"])
	origReq := mustMap(t, fme["original_signed_request"])
	origDp := mustMap(t, origReq["device_proof"])
	verifyHexMsgSig(t, "5th_orig", pubKnownVault, devices.AlgES384, mustStr(t, origDp["signed_message_hex"]), mustStr(t, origDp["signature_b64"]))
	storedRec := mustMap(t, fme["stored_operation_receipt"])
	if devices.WireNonceHash(mustStr(t, origReq["nonce_b64u"])) != mustStr(t, storedRec["challenge_nonce_hash"]) {
		t.Fatal("5th mismatch challenge_nonce_hash mismatch")
	}
	if devices.WireNonceHash(mustStr(t, origDp["request_nonce"])) != mustStr(t, storedRec["request_nonce_hash"]) {
		t.Fatal("5th mismatch request_nonce_hash mismatch")
	}
	if devices.MatchNumberHMAC(deviceMetaKey, mustStr(t, fme["attempt_id"]), mustStr(t, fme["match_generation"]), mustStr(t, origReq["wrong_match_number"])) != mustStr(t, storedRec["match_number_hmac"]) {
		t.Fatal("5th mismatch match_number_hmac mismatch")
	}
	for _, fk := range []string{"fresh_retry_same_operation_after_match_ttl_request", "fresh_different_operation_after_match_ttl_request"} {
		fr := mustMap(t, fme[fk])
		fdp := mustMap(t, fr["device_proof"])
		verifyHexMsgSig(t, fk, pubKnownVault, devices.AlgES384, mustStr(t, fdp["signed_message_hex"]), mustStr(t, fdp["signature_b64"]))
	}

	rec := mustMap(t, vecs["enroll_locked_c268_recovery"])
	verifyHexMsgSig(t, "recovery", pubNewVault, devices.AlgES384, mustStr(t, mustMap(t, rec["device_proof"])["signed_message_hex"]), mustStr(t, mustMap(t, rec["device_proof"])["signature_b64"]))

	// 3. Session, Class 2 permits (Web Push + APNs destination_sha256), PublicationAllow, OrdinaryDispatchAllow
	verifyCanonicalStrMAC := func(label string, key []byte, domain, payloadStr, macB32 string) {
		t.Helper()
		var obj any
		if err := json.Unmarshal([]byte(payloadStr), &obj); err != nil {
			t.Fatalf("%s unmarshal: %v", label, err)
		}
		if err := devices.VerifyCanonicalMAC(key, domain, obj, macB32); err != nil {
			t.Fatalf("%s MAC failed: %v", label, err)
		}
	}

	sb := mustMap(t, vecs["session_and_cookies_browser"])
	fub := mustMap(t, sb["first_ui_key_bind_begin"])
	fubHdr, err := devices.ParseHTTPProofHeader(mustStr(t, mustMap(t, fub["header"])["header_b64u"]))
	if err != nil {
		t.Fatalf("parse first_ui_key_bind_begin header: %v", err)
	}
	verifyHexMsgSig(t, "first_ui_key_bind_begin", pubKnownVault, devices.AlgES384, mustStr(t, fub["signed_message_hex"]), fubHdr.Signature)
	gcm := mustMap(t, sb["gate_ceremony_mac"])
	verifyCanonicalStrMAC("gate_ceremony_mac", signinCeremonyKey, devices.DomainSigninCeremony, mustStr(t, gcm["canonical_payload"]), mustStr(t, gcm["mac_b32"]))
	ss := mustMap(t, sb["signin_start_proof"])
	verifyHexMsgSig(t, "signin_start", pubKnownUI, devices.AlgES384, mustStr(t, ss["signed_message_hex"]), mustStr(t, ss["ui_key_proof_b64"]))
	sf := mustMap(t, sb["signin_finish_exchange_proof"])
	sfHdr, err := devices.ParseHTTPProofHeader(mustStr(t, mustMap(t, sf["header"])["header_b64u"]))
	if err != nil {
		t.Fatalf("parse signin_finish header: %v", err)
	}
	verifyHexMsgSig(t, "signin_finish", pubKnownUI, devices.AlgES384, mustStr(t, sf["signed_message_hex"]), sfHdr.Signature)

	c2p := mustMap(t, sb["class2_publication_permit"])
	verifyCanonicalStrMAC("signin_finish class2_publish_allow", decisionKey, devices.DomainClass2PublishAllow, mustStr(t, c2p["class2_publish_allow_canonical"]), mustStr(t, c2p["class2_publish_allow_mac_b32"]))
	wp := mustMap(t, c2p["push_subscribe_permit"])
	var wpDest map[string]string
	if err := json.Unmarshal([]byte(mustStr(t, wp["webpush_destination_canonical"])), &wpDest); err != nil {
		t.Fatal(err)
	}
	gotWpDest, err := devices.WebPushDestinationSHA256(wpDest["endpoint"], wpDest["p256dh"], wpDest["auth"])
	if err != nil || gotWpDest != mustStr(t, wp["destination_sha256"]) {
		t.Fatalf("webpush destination_sha256 mismatch: got %s err %v", gotWpDest, err)
	}
	verifyCanonicalStrMAC("push_subscribe class2_publish_allow", decisionKey, devices.DomainClass2PublishAllow, mustStr(t, wp["class2_publish_allow_canonical"]), mustStr(t, wp["class2_publish_allow_mac_b32"]))

	ap := mustMap(t, c2p["push_apns_permit"])
	gotApDest, err := devices.APNsDestinationSHA256(mustStr(t, ap["apns_recipient_device_key_x963_b65"]), mustStr(t, ap["apns_relay_token_synthetic"]))
	if err != nil || gotApDest != mustStr(t, ap["destination_sha256"]) {
		t.Fatalf("apns destination_sha256 mismatch: got %s err %v", gotApDest, err)
	}
	verifyCanonicalStrMAC("push_apns class2_publish_allow", decisionKey, devices.DomainClass2PublishAllow, mustStr(t, ap["class2_publish_allow_canonical"]), mustStr(t, ap["class2_publish_allow_mac_b32"]))

	pvr := mustMap(t, vecs["protected_vault_read_browser"])
	pvrHdr, err := devices.ParseHTTPProofHeader(mustStr(t, mustMap(t, pvr["header"])["header_b64u"]))
	if err != nil {
		t.Fatal(err)
	}
	verifyHexMsgSig(t, "protected_vault_read", pubKnownVault, devices.AlgES384, mustStr(t, pvr["signed_message_hex"]), pvrHdr.Signature)

	pgr := mustMap(t, vecs["protected_gate_read_browser"])
	pgrHdr, err := devices.ParseHTTPProofHeader(mustStr(t, mustMap(t, pgr["header"])["header_b64u"]))
	if err != nil {
		t.Fatal(err)
	}
	verifyHexMsgSig(t, "protected_gate_read", pubKnownUI, devices.AlgES384, mustStr(t, pgr["signed_message_hex"]), pgrHdr.Signature)
	vd := mustMap(t, pgr["vault_decision"])
	verifyCanonicalStrMAC("vault_decision", decisionKey, devices.DomainDeviceDecision, mustStr(t, vd["canonical_payload"]), mustStr(t, vd["mac_b32"]))
	pgpc := mustMap(t, pgr["post_gather_publication_check"])
	verifyCanonicalStrMAC("publication_allow", decisionKey, devices.DomainPublicationAllow, mustStr(t, pgpc["publication_allow_canonical"]), mustStr(t, pgpc["publication_allow_mac_b32"]))
	ond := mustMap(t, pgr["ordinary_notify_dispatch_check"])
	verifyCanonicalStrMAC("ordinary_dispatch_allow", decisionKey, devices.DomainOrdinaryNotify, mustStr(t, ond["dispatch_allow_canonical"]), mustStr(t, ond["dispatch_allow_mac_b32"]))

	// 4. Relay finish + CommitAuthorizeReceipt + 3-seq + gen1->gen2 Schedule A/B/C chain
	prf := mustMap(t, vecs["privileged_relay_finish_browser"])
	prfHdr, err := devices.ParseCeremonyProofHeader(mustStr(t, mustMap(t, prf["header"])["header_b64u"]))
	if err != nil {
		t.Fatal(err)
	}
	verifyHexMsgSig(t, "privileged_relay_finish", pubKnownVault, devices.AlgES384, mustStr(t, prf["signed_message_hex"]), prfHdr.Signature)
	rda := mustMap(t, prf["relay_device_auth"])
	verifyCanonicalStrMAC("relay_device_auth", relayAuthKey, devices.DomainRelayDeviceAuth, mustStr(t, rda["canonical_payload"]), mustStr(t, rda["mac_b32"]))
	car := mustMap(t, prf["commit_authorize_receipt"])
	verifyCanonicalStrMAC("commit_authorize_receipt", commitKey, devices.DomainCommitReceipt, mustStr(t, car["canonical_payload"]), mustStr(t, car["mac_b32"]))

	tg := mustMap(t, prf["terminal_gap_and_post_gc_reconciliation"])
	verifyCanonicalStrMAC("terminal_gap", commitKey, devices.DomainTerminalGap, mustStr(t, tg["seq_1_terminal_gap_canonical"]), mustStr(t, tg["seq_1_terminal_gap_mac_b32"]))
	genesis := devices.CommitChainGenesis(vaultID)
	if genesis != mustStr(t, tg["genesis_digest_chain"]) {
		t.Fatalf("genesis mismatch: got %s", genesis)
	}
	var gapObj map[string]any
	if err := json.Unmarshal([]byte(mustStr(t, tg["seq_1_terminal_gap_canonical"])), &gapObj); err != nil {
		t.Fatal(err)
	}
	c1, err := devices.CommitChainStep(genesis, devices.CommitChainStepInput{
		CommitClass:           devices.CommitClassHistoricDecision,
		CommitID:              mustStr(t, gapObj["commit_id"]),
		CommitSeq:             "1",
		EnforcementGeneration: "1",
		PayloadSHA256:         nil,
		TerminalKind:          devices.TerminalKindTerminalGapAborted,
	})
	if err != nil || c1 != mustStr(t, tg["chain_after_seq_1_gap"]) {
		t.Fatalf("chain step 1 mismatch: %s %v", c1, err)
	}
	c2, err := devices.CommitChainStep(c1, devices.CommitChainStepInput{
		CommitClass:           devices.CommitClassHistoricDecision,
		CommitID:              mustStr(t, tg["seq_2_applied_commit_id"]),
		CommitSeq:             "2",
		EnforcementGeneration: "1",
		PayloadSHA256:         devices.StrPtr(mustStr(t, tg["seq_2_applied_payload_sha256"])),
		TerminalKind:          devices.TerminalKindApplied,
	})
	if err != nil || c2 != mustStr(t, tg["chain_after_seq_2_applied"]) {
		t.Fatalf("chain step 2 mismatch: %s %v", c2, err)
	}
	c3, err := devices.CommitChainStep(c2, devices.CommitChainStepInput{
		CommitClass:           devices.CommitClassLivePublication,
		CommitID:              mustStr(t, tg["seq_3_refused_class2_commit_id"]),
		CommitSeq:             "3",
		EnforcementGeneration: "1",
		PayloadSHA256:         nil,
		TerminalKind:          devices.TerminalKindPublicationRefused,
	})
	if err != nil || c3 != mustStr(t, tg["gc_floor_digest_chain"]) {
		t.Fatalf("chain step 3 mismatch: %s %v", c3, err)
	}

	grt := mustMap(t, tg["generation_reset_transition"])
	verifyCanonicalStrMAC("generation_boundary", commitKey, devices.DomainGenerationBoundary, mustStr(t, grt["seq_6_generation_boundary_canonical"]), mustStr(t, grt["seq_6_generation_boundary_mac_b32"]))
	c4, err := devices.CommitChainStep(c3, devices.CommitChainStepInput{
		CommitClass:           devices.CommitClassHistoricDecision,
		CommitID:              mustStr(t, grt["seq_4_unacked_gen1_historic_commit_id"]),
		CommitSeq:             "4",
		EnforcementGeneration: "1",
		PayloadSHA256:         devices.StrPtr(mustStr(t, grt["seq_4_unacked_gen1_historic_payload_sha256"])),
		TerminalKind:          devices.TerminalKindApplied,
	})
	if err != nil || c4 != mustStr(t, grt["chain_after_seq_4_gen1_historic"]) {
		t.Fatalf("chain step 4 mismatch: %s %v", c4, err)
	}
	schedA := mustMap(t, grt["schedule_a_staged_retired_as_refused"])
	c5A, err := devices.CommitChainStep(c4, devices.CommitChainStepInput{
		CommitClass:           devices.CommitClassLivePublication,
		CommitID:              mustStr(t, grt["seq_5_retired_gen1_class2_commit_id"]),
		CommitSeq:             "5",
		EnforcementGeneration: "1",
		PayloadSHA256:         nil,
		TerminalKind:          devices.TerminalKindPublicationRefused,
	})
	if err != nil || c5A != mustStr(t, schedA["chain_after_seq_5"]) {
		t.Fatalf("schedule A step 5 mismatch: %s %v", c5A, err)
	}
	c6A, err := devices.CommitChainStep(c5A, devices.CommitChainStepInput{
		CommitClass:           devices.CommitClassGenerationBoundary,
		CommitID:              mustStr(t, grt["seq_6_boundary_commit_id"]),
		CommitSeq:             "6",
		EnforcementGeneration: "2",
		PayloadSHA256:         devices.StrPtr(c3),
		TerminalKind:          devices.TerminalKindGenerationResetBoundary,
	})
	if err != nil || c6A != mustStr(t, schedA["post_reset_gc_floor_digest_chain"]) {
		t.Fatalf("schedule A step 6 mismatch: %s %v", c6A, err)
	}

	schedB := mustMap(t, grt["schedule_b_lost_ack_applied_preserved_deactivated"])
	c5B, err := devices.CommitChainStep(c4, devices.CommitChainStepInput{
		CommitClass:           devices.CommitClassLivePublication,
		CommitID:              mustStr(t, grt["seq_5_retired_gen1_class2_commit_id"]),
		CommitSeq:             "5",
		EnforcementGeneration: "1",
		PayloadSHA256:         devices.StrPtr(mustStr(t, grt["seq_5_retired_gen1_class2_original_payload_sha256"])),
		TerminalKind:          devices.TerminalKindApplied,
	})
	if err != nil || c5B != mustStr(t, schedB["chain_after_seq_5"]) {
		t.Fatalf("schedule B step 5 mismatch: %s %v", c5B, err)
	}
	c6B, err := devices.CommitChainStep(c5B, devices.CommitChainStepInput{
		CommitClass:           devices.CommitClassGenerationBoundary,
		CommitID:              mustStr(t, grt["seq_6_boundary_commit_id"]),
		CommitSeq:             "6",
		EnforcementGeneration: "2",
		PayloadSHA256:         devices.StrPtr(c3),
		TerminalKind:          devices.TerminalKindGenerationResetBoundary,
	})
	if err != nil || c6B != mustStr(t, schedB["post_reset_gc_floor_digest_chain"]) {
		t.Fatalf("schedule B step 6 mismatch: %s %v", c6B, err)
	}

	// 5. Defensive Stop opaque binding + Scoped deny
	defAct := mustMap(t, vecs["defensive_actions"])
	des := mustMap(t, defAct["device_enroll_stop"])
	var stopPre map[string]string
	if err := json.Unmarshal([]byte(mustStr(t, des["stop_target_binding_preimage_canonical"])), &stopPre); err != nil {
		t.Fatal(err)
	}
	gotStopBind, err := devices.StopTargetBinding(
		stopPre["vault_id"],
		stopPre["attempt_id"],
		stopPre["attempt_started_at"],
		stopPre["initiator_passkey_id"],
		stopPre["target_device_id"],
	)
	if err != nil || gotStopBind != mustStr(t, des["stop_target_binding"]) {
		t.Fatalf("stop_target_binding mismatch: got %s err %v", gotStopBind, err)
	}
	sd := mustMap(t, defAct["approval_deny_scoped_passkey_only_commit"])
	sda := mustMap(t, sd["scoped_deny_auth"])
	verifyCanonicalStrMAC("scoped_deny_auth", scopedDenyKey, devices.DomainScopedDenyAuth, mustStr(t, sda["canonical_payload"]), mustStr(t, sda["mac_b32"]))
	sdr := mustMap(t, sd["commit_authorize_scoped_deny_receipt"])
	verifyCanonicalStrMAC("scoped_deny_receipt", commitKey, devices.DomainCommitReceipt, mustStr(t, sdr["canonical_payload"]), mustStr(t, sdr["mac_b32"]))

	// 5b. Signed-in POST /v1/devices/attempts/{attempt_id}/review (v12 browser ES384 + iOS ES256)
	sir := mustMap(t, defAct["signed_in_device_review"])
	if mustStr(t, sir["body_sha256"]) != devices.EmptyBodySHA256Hex {
		t.Fatalf("signed_in_device_review body_sha256 mismatch")
	}
	sirBr := mustMap(t, sir["browser_eligible_confirmer_request"])
	sirBrHdr, err := devices.ParseHTTPProofHeader(mustStr(t, mustMap(t, sirBr["header"])["header_b64u"]))
	if err != nil {
		t.Fatal(err)
	}
	verifyHexMsgSig(t, "signed_in_review_browser", pubKnownVault, devices.AlgES384, mustStr(t, sirBr["signed_message_hex"]), sirBrHdr.Signature)
	sirIos := mustMap(t, sir["ios_eligible_confirmer_request"])
	sirIosHdr, err := devices.ParseHTTPProofHeader(mustStr(t, mustMap(t, sirIos["header"])["header_b64u"]))
	if err != nil {
		t.Fatal(err)
	}
	verifyHexMsgSig(t, "signed_in_review_ios", pubIOS, devices.AlgES256, mustStr(t, sirIos["signed_message_hex"]), sirIosHdr.Signature)

	// 6. Complete 7-step native iOS ES256 linked chain
	ios := mustMap(t, vecs["native_ios_linked_chain"])
	ios1 := mustMap(t, ios["step_1_paired_enroll_start"])
	verifyHexMsgSig(t, "ios_step_1", pubIOS, devices.AlgES256, mustStr(t, mustMap(t, ios1["device_proof"])["signed_message_hex"]), mustStr(t, mustMap(t, ios1["device_proof"])["signature_b64"]))
	ios2 := mustMap(t, ios["step_2_native_claim"])
	ios2Hdr, err := devices.ParseCeremonyProofHeader(mustStr(t, mustMap(t, ios2["header"])["header_b64u"]))
	if err != nil {
		t.Fatal(err)
	}
	verifyHexMsgSig(t, "ios_step_2", pubIOS, devices.AlgES256, mustStr(t, ios2["signed_message_hex"]), ios2Hdr.Signature)
	ios3 := mustMap(t, mustMap(t, ios["step_3_native_vault_cookie_and_read"])["vault_read_request"])
	ios3Hdr, err := devices.ParseHTTPProofHeader(mustStr(t, mustMap(t, ios3["header"])["header_b64u"]))
	if err != nil {
		t.Fatal(err)
	}
	verifyHexMsgSig(t, "ios_step_3", pubIOS, devices.AlgES256, mustStr(t, ios3["signed_message_hex"]), ios3Hdr.Signature)
	ios4 := mustMap(t, ios["step_4_native_signin_and_gate_cookie"])
	ios4Start := mustMap(t, ios4["signin_start_proof"])
	verifyHexMsgSig(t, "ios_step_4_start", pubIOS, devices.AlgES256, mustStr(t, ios4Start["signed_message_hex"]), mustStr(t, ios4Start["ui_key_proof_b64"]))
	ios4Hdr, err := devices.ParseHTTPProofHeader(mustStr(t, mustMap(t, ios4["header"])["header_b64u"]))
	if err != nil {
		t.Fatal(err)
	}
	verifyHexMsgSig(t, "ios_step_4_finish", pubIOS, devices.AlgES256, mustStr(t, ios4["signed_message_hex"]), ios4Hdr.Signature)
	ios5 := mustMap(t, ios["step_5_native_protected_gate_read_with_query"])
	ios5Hdr, err := devices.ParseHTTPProofHeader(mustStr(t, mustMap(t, ios5["header"])["header_b64u"]))
	if err != nil {
		t.Fatal(err)
	}
	verifyHexMsgSig(t, "ios_step_5", pubIOS, devices.AlgES256, mustStr(t, ios5["signed_message_hex"]), ios5Hdr.Signature)
	ios6 := mustMap(t, ios["step_6_native_privileged_relay_finish"])
	ios6Hdr, err := devices.ParseCeremonyProofHeader(mustStr(t, mustMap(t, ios6["header"])["header_b64u"]))
	if err != nil {
		t.Fatal(err)
	}
	verifyHexMsgSig(t, "ios_step_6", pubIOS, devices.AlgES256, mustStr(t, ios6["signed_message_hex"]), ios6Hdr.Signature)
	ios7 := mustMap(t, ios["step_7_native_apns_lifecycle"])
	for _, op := range []string{"register_or_refresh", "mute", "unregister"} {
		st := mustMap(t, ios7[op])
		hdr, err := devices.ParseHTTPProofHeader(mustStr(t, mustMap(t, st["header"])["header_b64u"]))
		if err != nil {
			t.Fatalf("ios step 7 %s header: %v", op, err)
		}
		verifyHexMsgSig(t, "ios_step_7_"+op, pubIOS, devices.AlgES256, mustStr(t, st["signed_message_hex"]), hdr.Signature)
	}

	// 7. Negative cryptographic checks (tampered cold-start verifier, cross-origin/purpose sig refusal)
	for _, rawNeg := range doc["negative_cases"].([]any) {
		nm := mustMap(t, rawNeg)
		switch mustStr(t, nm["name"]) {
		case "wrong_purpose_device_proof_on_gate_read", "wrong_origin_device_proof_on_gate_read", "cross_session_binding_replay":
			verifyHexMsgSig(t, mustStr(t, nm["name"])+"_mutated", pubKnownUI, devices.AlgES384, mustStr(t, nm["signed_message_hex"]), mustStr(t, nm["signature_b64"]))
			posMsg, _ := hex.DecodeString(mustStr(t, pgr["signed_message_hex"]))
			if err := devices.VerifyRawSignature(pubKnownUI, devices.AlgES384, posMsg, mustStr(t, nm["signature_b64"])); err == nil {
				t.Fatalf("negative sig %s verified against positive frame", mustStr(t, nm["name"]))
			}
		case "forwarded_signin_ceremony_wrong_tx_cookie":
			verifyHexMsgSig(t, "swapped_tx_mutated", pubNewUI, devices.AlgES384, mustStr(t, nm["signed_message_hex"]), mustStr(t, nm["signature_b64"]))
			posMsg, _ := hex.DecodeString(mustStr(t, sf["signed_message_hex"]))
			if err := devices.VerifyRawSignature(pubKnownUI, devices.AlgES384, posMsg, mustStr(t, nm["signature_b64"])); err == nil {
				t.Fatal("swapped tx negative sig verified against positive frame")
			}
		case "signed_in_review_copied_cookie_or_wrong_binding_refused":
			verifyHexMsgSig(t, "signed_in_review_wrong_bind_mutated", pubKnownVault, devices.AlgES384, mustStr(t, nm["signed_message_hex"]), mustStr(t, nm["signature_b64"]))
			posMsg, _ := hex.DecodeString(mustStr(t, sirBr["signed_message_hex"]))
			if err := devices.VerifyRawSignature(pubKnownVault, devices.AlgES384, posMsg, mustStr(t, nm["signature_b64"])); err == nil {
				t.Fatal("signed_in_review wrong binding sig verified against positive frame")
			}
		case "notice_link_fenced_cold_start_tampered_key_same_cred_id_refused":
			var pvIn devices.PasskeyVerifierInput
			if err := json.Unmarshal([]byte(mustStr(t, nm["tampered_local_verifier_canonical"])), &pvIn); err != nil {
				t.Fatal(err)
			}
			got, err := devices.PasskeyVerifierDigest(pvIn)
			if err != nil || got != mustStr(t, nm["local_verifier_sha256"]) {
				t.Fatalf("tampered verifier digest mismatch: got %s err %v", got, err)
			}
			if got == mustStr(t, nm["fence_verifier_sha256"]) {
				t.Fatal("tampered verifier digest must differ from fence_verifier_sha256")
			}
		}
	}

	// Verify platform alg enforcement rejects ES256 for browser and ES384 for iOS
	if err := devices.ValidateKeyAlgForKind(devices.DeviceKindBrowser, devices.AlgES256); err == nil {
		t.Fatal("browser must reject ES256")
	}
	if err := devices.ValidateKeyAlgForKind(devices.DeviceKindIOS, devices.AlgES384); err == nil {
		t.Fatal("iOS must reject ES384")
	}

	// Verify PasskeyVerifierDigest distinguishes legacy BackupEligible=nil from true and false
	base := devices.PasskeyVerifierInput{
		Alg:               -7,
		CredentialID:      "cGstbGVnYWN5LTAwMDE",
		Kind:              "unlocks",
		Origin:            "https://vault.test",
		PublicKeySPKIB64u: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE",
		RPID:              "vault.test",
	}
	dNil, err := devices.PasskeyVerifierDigest(base)
	if err != nil {
		t.Fatal(err)
	}
	base.BackupEligible = devices.BoolPtr(false)
	dFalse, err := devices.PasskeyVerifierDigest(base)
	if err != nil {
		t.Fatal(err)
	}
	base.BackupEligible = devices.BoolPtr(true)
	dTrue, err := devices.PasskeyVerifierDigest(base)
	if err != nil {
		t.Fatal(err)
	}
	if dNil == dFalse || dNil == dTrue || dFalse == dTrue {
		t.Fatalf("legacy BackupEligible=nil must hash distinctly from true/false: nil=%s false=%s true=%s", dNil, dFalse, dTrue)
	}
	canonNil, err := devices.CanonicalJSON(devices.PasskeyVerifierInput{
		Alg: -7, BackupEligible: nil, CredentialID: "id", Kind: "unlocks", Origin: "o", PublicKeySPKIB64u: "k", RPID: "r",
	})
	if err != nil || !strings.Contains(string(canonNil), `"backup_eligible":null`) {
		t.Fatalf("expected backup_eligible:null in canonical json, got %s (%v)", string(canonNil), err)
	}
}
