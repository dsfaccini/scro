package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// docs/testdata/seal_key.json pins docs/formats.md "Seal key" for the proxy
// process, which derives the key and opens; the vault page and scro add-key,
// which seal; and the page, which derives the offer code. Regenerate with:
// go test ./internal/vault -run TestSealKeyVectors -update
const sealKeyVectorPath = "../../docs/testdata/seal_key.json"

type sealCase struct {
	Name         string             `json:"name"`
	OfferID      webauthn.Base64URL `json:"offer_id,omitempty"`
	Preset       string             `json:"preset,omitempty"`
	CredentialID string             `json:"credential_id,omitempty"`
	Info         string             `json:"info"`
	IKME         webauthn.Base64URL `json:"ikm_e"`
	SKE          webauthn.Base64URL `json:"sk_e"`
	PKE          webauthn.Base64URL `json:"pk_e"`
	Plaintext    string             `json:"plaintext"`
	Enc          webauthn.Base64URL `json:"enc"`
	Ciphertext   webauthn.Base64URL `json:"ciphertext"`
	SealedSHA256 string             `json:"sealed_sha256"`
	Code         string             `json:"code,omitempty"`
}

type sealRefusal struct {
	Name       string             `json:"name"`
	Info       string             `json:"info"`
	Enc        webauthn.Base64URL `json:"enc"`
	Ciphertext webauthn.Base64URL `json:"ciphertext"`
}

type sealPQCase struct {
	Name         string             `json:"name"`
	OfferID      webauthn.Base64URL `json:"offer_id,omitempty"`
	Preset       string             `json:"preset,omitempty"`
	Info         string             `json:"info"`
	CTPQ         webauthn.Base64URL `json:"ct_pq"`
	SSPQ         webauthn.Base64URL `json:"ss_pq"`
	SKXE         webauthn.Base64URL `json:"sk_x_e"`
	PKXE         webauthn.Base64URL `json:"pk_x_e"`
	Plaintext    string             `json:"plaintext"`
	Enc          webauthn.Base64URL `json:"enc"`
	Ciphertext   webauthn.Base64URL `json:"ciphertext"`
	SealedSHA256 string             `json:"sealed_sha256"`
	Code         string             `json:"code,omitempty"`
}

type sealKeyPQSection struct {
	IKM      webauthn.Base64URL `json:"ikm"`
	SK       webauthn.Base64URL `json:"sk"`
	PK       webauthn.Base64URL `json:"pk"`
	Cases    []sealPQCase       `json:"cases"`
	Refusals []sealRefusal      `json:"refusals"`
}

type sealKeyFile struct {
	Comment        string             `json:"comment"`
	VaultKey       webauthn.Base64URL `json:"vault_key"`
	IKM            webauthn.Base64URL `json:"ikm"`
	SK             webauthn.Base64URL `json:"sk"`
	PK             webauthn.Base64URL `json:"pk"`
	Cases          []sealCase         `json:"cases"`
	Refusals       []sealRefusal      `json:"refusals"`
	MLKEM768X25519 *sealKeyPQSection  `json:"mlkem768_x25519,omitempty"`
}

var (
	sealSuiteID   = []byte{'H', 'P', 'K', 'E', 0x00, 0x10, 0x00, 0x01, 0x00, 0x02}
	sealPQSuiteID = []byte{'H', 'P', 'K', 'E', 0x64, 0x7a, 0x00, 0x01, 0x00, 0x02}
)

func labeled(t *testing.T, suiteID []byte, label string, parts ...[]byte) []byte {
	t.Helper()
	return bytes.Join(append([][]byte{[]byte("HPKE-v1"), suiteID, []byte(label)}, parts...), nil)
}

// fixedSeal seals plaintext to pk for info with the ephemeral key pair
// DeriveKeyPair(ikmE), writing out RFC 9180's base mode key schedule, since
// crypto/hpke's sender takes no fixed ephemeral key. The checks open the
// result with crypto/hpke.
func fixedSeal(t *testing.T, pk, ikmE []byte, info, plaintext string) (enc, ciphertext []byte) {
	t.Helper()
	ske, err := sealKEM.DeriveKeyPair(ikmE)
	if err != nil {
		t.Fatal(err)
	}
	skBytes, err := ske.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	e, err := ecdh.P256().NewPrivateKey(skBytes)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ecdh.P256().NewPublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	dh, err := e.ECDH(r)
	if err != nil {
		t.Fatal(err)
	}
	enc = e.PublicKey().Bytes()
	kemSuite := []byte{'K', 'E', 'M', 0x00, 0x10}
	extract := func(suite, salt []byte, label string, ikm []byte) []byte {
		out, err := hkdf.Extract(sha256.New, labeled(t, suite, label, ikm), salt)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	expand := func(suite, prk []byte, label string, info []byte, n int) []byte {
		out, err := hkdf.Expand(sha256.New, prk, string(bytes.Join([][]byte{{byte(n >> 8), byte(n)}, labeled(t, suite, label, info)}, nil)), n)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	shared := expand(kemSuite, extract(kemSuite, nil, "eae_prk", dh), "shared_secret", append(bytes.Clone(enc), pk...), 32)
	context := bytes.Join([][]byte{{0x00}, extract(sealSuiteID, nil, "psk_id_hash", nil), extract(sealSuiteID, nil, "info_hash", []byte(info))}, nil)
	secret := extract(sealSuiteID, shared, "secret", nil)
	key := expand(sealSuiteID, secret, "key", context, 32)
	nonce := expand(sealSuiteID, secret, "base_nonce", context, 12)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return enc, gcm.Seal(nil, nonce, []byte(plaintext), nil)
}

// fixedSealPQ seals plaintext to an MLKEM768-X25519 pk for info using a given
// ML-KEM-768 encapsulation (ctPQ, ssPQ) and X25519 ephemeral private key skXE,
// writing out draft-ietf-hpke-pq's X-Wing combiner and RFC 9180's base mode
// key schedule. TestSealKeyVectors opens the result with crypto/hpke.
func fixedSealPQ(t *testing.T, pk, ctPQ, ssPQ, skXE []byte, info, plaintext string) (pkXE, enc, ciphertext []byte) {
	t.Helper()
	ekX := pk[mlkem.EncapsulationKeySize768:]
	e, err := ecdh.X25519().NewPrivateKey(skXE)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ecdh.X25519().NewPublicKey(ekX)
	if err != nil {
		t.Fatal(err)
	}
	ssX, err := e.ECDH(r)
	if err != nil {
		t.Fatal(err)
	}
	ctX := e.PublicKey().Bytes()
	h := sha3.New256()
	h.Write(ssPQ)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(ekX)
	h.Write([]byte(`\./` + `/^\`))
	shared := h.Sum(nil)
	enc = append(bytes.Clone(ctPQ), ctX...)
	extract := func(suite, salt []byte, label string, ikm []byte) []byte {
		out, err := hkdf.Extract(sha256.New, labeled(t, suite, label, ikm), salt)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	expand := func(suite, prk []byte, label string, info []byte, n int) []byte {
		out, err := hkdf.Expand(sha256.New, prk, string(bytes.Join([][]byte{{byte(n >> 8), byte(n)}, labeled(t, suite, label, info)}, nil)), n)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	context := bytes.Join([][]byte{{0x00}, extract(sealPQSuiteID, nil, "psk_id_hash", nil), extract(sealPQSuiteID, nil, "info_hash", []byte(info))}, nil)
	secret := extract(sealPQSuiteID, shared, "secret", nil)
	key := expand(sealPQSuiteID, secret, "key", context, 32)
	nonce := expand(sealPQSuiteID, secret, "base_nonce", context, 12)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return ctX, enc, gcm.Seal(nil, nonce, []byte(plaintext), nil)
}

func seqBytes(start byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

func buildSealKeyPQSection(t *testing.T, vaultKey []byte, existing *sealKeyPQSection) *sealKeyPQSection {
	t.Helper()
	ikm, err := hkdf.Key(sha256.New, vaultKey, nil, sealKeyPQInfo, KeySize)
	if err != nil {
		t.Fatal(err)
	}
	k, err := DeriveSealKeyPQ(vaultKey)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := k.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	pk := k.PublicKey().Bytes()
	ekM, err := mlkem.NewEncapsulationKey768(pk[:mlkem.EncapsulationKeySize768])
	if err != nil {
		t.Fatal(err)
	}
	prior := map[string]sealPQCase{}
	if existing != nil {
		for _, c := range existing.Cases {
			prior[c.Name] = c
		}
	}
	mk := func(c sealPQCase, skXE []byte) sealPQCase {
		if prev, ok := prior[c.Name]; ok && len(prev.CTPQ) == mlkem.CiphertextSize768 && len(prev.SSPQ) == 32 {
			c.CTPQ, c.SSPQ = prev.CTPQ, prev.SSPQ
		} else {
			c.SSPQ, c.CTPQ = ekM.Encapsulate()
		}
		c.SKXE = skXE
		c.PKXE, c.Enc, c.Ciphertext = fixedSealPQ(t, pk, c.CTPQ, c.SSPQ, skXE, c.Info, c.Plaintext)
		sum := SealedSHA256(c.Enc, c.Ciphertext)
		c.SealedSHA256 = hex.EncodeToString(sum[:])
		if c.OfferID != nil {
			c.Code = OfferCode(c.OfferID, sum)
		}
		return c
	}
	offerID := seqBytes(0x00, 16)
	offer := mk(sealPQCase{Name: "credential offer", OfferID: offerID, Preset: "typesafe", Info: string(OfferInfo(offerID, "typesafe")),
		Plaintext: "ts_live_0123456789abcdefghijklmnopqrstuv"}, seqBytes(0xa0, 32))
	aws := mk(sealPQCase{Name: "credential offer, preset aws", OfferID: seqBytes(0x10, 16), Preset: "aws", Info: string(OfferInfo(seqBytes(0x10, 16), "aws")),
		Plaintext: "AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}, seqBytes(0xb0, 32))
	// Reuse offer's ML-KEM encapsulation for the U+0000 refusal so the file stays
	// deterministic without storing a separate refusal-only ct_pq/ss_pq pair.
	_, nulEnc, nulCT := fixedSealPQ(t, pk, offer.CTPQ, offer.SSPQ, seqBytes(0xc0, 32), string(OfferInfo(offerID, "typesafe")), "ts\x00live")
	flipped := bytes.Clone(offer.Ciphertext)
	flipped[0] ^= 1
	return &sealKeyPQSection{
		IKM: ikm, SK: sk, PK: pk,
		Cases: []sealPQCase{offer, aws},
		Refusals: []sealRefusal{
			{Name: "an offer's seal opened for another preset", Info: string(OfferInfo(offerID, "openai")), Enc: offer.Enc, Ciphertext: offer.Ciphertext},
			{Name: "an offer's seal opened as the page's credential.add", Info: string(AddInfo("typesafe-k3n9x2ab")), Enc: offer.Enc, Ciphertext: offer.Ciphertext},
			{Name: "a flipped ciphertext byte", Info: offer.Info, Enc: offer.Enc, Ciphertext: flipped},
			{Name: "a secret holding U+0000", Info: string(OfferInfo(offerID, "typesafe")), Enc: nulEnc, Ciphertext: nulCT},
		},
	}
}

func buildSealKeyFile(t *testing.T, existingPQ *sealKeyPQSection) sealKeyFile {
	t.Helper()
	vaultKey := seqBytes(0x40, KeySize)
	ikm, err := hkdf.Key(sha256.New, vaultKey, nil, sealKeyInfo, KeySize)
	if err != nil {
		t.Fatal(err)
	}
	k, err := DeriveSealKey(vaultKey)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := k.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	pk := k.PublicKey().Bytes()
	offerID := seqBytes(0x00, 16)
	mk := func(c sealCase, ikmE []byte) sealCase {
		c.IKME = ikmE
		e, err := sealKEM.DeriveKeyPair(ikmE)
		if err != nil {
			t.Fatal(err)
		}
		if c.SKE, err = e.Bytes(); err != nil {
			t.Fatal(err)
		}
		c.PKE = e.PublicKey().Bytes()
		c.Enc, c.Ciphertext = fixedSeal(t, pk, ikmE, c.Info, c.Plaintext)
		sum := SealedSHA256(c.Enc, c.Ciphertext)
		c.SealedSHA256 = hex.EncodeToString(sum[:])
		if c.OfferID != nil {
			c.Code = OfferCode(c.OfferID, sum)
		}
		return c
	}
	offer := mk(sealCase{Name: "credential offer", OfferID: offerID, Preset: "typesafe", Info: string(OfferInfo(offerID, "typesafe")),
		Plaintext: "ts_live_0123456789abcdefghijklmnopqrstuv"}, seqBytes(0x60, 32))
	aws := mk(sealCase{Name: "credential offer, preset aws", OfferID: seqBytes(0x10, 16), Preset: "aws", Info: string(OfferInfo(seqBytes(0x10, 16), "aws")),
		Plaintext: "AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}, seqBytes(0x70, 32))
	add := mk(sealCase{Name: "credential.add from the vault page", CredentialID: "typesafe-k3n9x2ab", Info: string(AddInfo("typesafe-k3n9x2ab")),
		Plaintext: "ts_live_é 😀 is UTF-8"}, seqBytes(0x80, 32))
	nul := mk(sealCase{Name: "nul", CredentialID: "typesafe-k3n9x2ab", Info: string(AddInfo("typesafe-k3n9x2ab")), Plaintext: "ts\x00live"}, seqBytes(0x90, 32))
	flipped := bytes.Clone(offer.Ciphertext)
	flipped[0] ^= 1
	return sealKeyFile{
		Comment: "Test vectors for docs/formats.md \"Seal key\": the P-256 seal key derived from vault_key (ikm, then DeriveKeyPair(ikm) in DHKEM(P-256, HKDF-SHA256): sk, pk), " +
			"the MLKEM768-X25519 seal key under mlkem768_x25519, and seals to each pk in RFC 9180 base mode with HKDF-SHA256 and AES-256-GCM, empty aad. " +
			"Binary values are base64url without padding; info and plaintext are UTF-8 strings; sealed_sha256 is hex SHA-256(enc ‖ ciphertext); code is the offer code. " +
			"Every case opens to its plaintext for its info; every refusal must be refused. Generated by internal/vault/sealkey_test.go; the vault page and scro add-key must reproduce every seal, sealed_sha256 and code.",
		VaultKey: vaultKey, IKM: ikm, SK: sk, PK: pk,
		Cases: []sealCase{offer, aws, add},
		Refusals: []sealRefusal{
			{Name: "an offer's seal opened for another preset", Info: string(OfferInfo(offerID, "openai")), Enc: offer.Enc, Ciphertext: offer.Ciphertext},
			{Name: "an offer's seal opened as the page's credential.add", Info: string(AddInfo("typesafe-k3n9x2ab")), Enc: offer.Enc, Ciphertext: offer.Ciphertext},
			{Name: "a page seal opened for another credential id", Info: string(AddInfo("typesafe-x8k2m4pq")), Enc: add.Enc, Ciphertext: add.Ciphertext},
			{Name: "a flipped ciphertext byte", Info: offer.Info, Enc: offer.Enc, Ciphertext: flipped},
			{Name: "a secret holding U+0000", Info: nul.Info, Enc: nul.Enc, Ciphertext: nul.Ciphertext},
		},
		MLKEM768X25519: buildSealKeyPQSection(t, vaultKey, existingPQ),
	}
}

// TestSealKeyVectors (docs/formats.md, "Seal key"): the derivation, each seal
// opens for its use only, sealed_sha256 and the offer code, against
// docs/testdata/seal_key.json.
func TestSealKeyVectors(t *testing.T) {
	if *update {
		want := buildSealKeyFile(t, nil)
		raw, err := json.MarshalIndent(want, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sealKeyVectorPath, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(sealKeyVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var got sealKeyFile
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.MLKEM768X25519 == nil {
		t.Fatal("docs/testdata/seal_key.json is missing mlkem768_x25519; regenerate it with -update")
	}
	want := buildSealKeyFile(t, got.MLKEM768X25519)
	again, _ := json.Marshal(got)
	wanted, _ := json.Marshal(want)
	if !bytes.Equal(again, wanted) {
		t.Fatal("docs/testdata/seal_key.json is stale; regenerate it with -update")
	}
	k, err := DeriveSealKey(got.VaultKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.PublicKey().Bytes(), got.PK) {
		t.Fatal("the derived seal key is not pk")
	}
	for _, c := range got.Cases {
		secret, err := openSealed(k, []byte(c.Info), c.Enc, c.Ciphertext)
		if err != nil || string(secret) != c.Plaintext {
			t.Fatalf("%s: opens to %q, %v", c.Name, secret, err)
		}
	}
	for _, r := range got.Refusals {
		if _, err := openSealed(k, []byte(r.Info), r.Enc, r.Ciphertext); !errors.Is(err, ErrSealed) {
			t.Fatalf("%s: open = %v, want ErrSealed", r.Name, err)
		}
	}
	kPQ, err := DeriveSealKeyPQ(got.VaultKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(kPQ.PublicKey().Bytes(), got.MLKEM768X25519.PK) {
		t.Fatal("the derived MLKEM768-X25519 seal key is not mlkem768_x25519.pk")
	}
	for _, c := range got.MLKEM768X25519.Cases {
		secret, err := openSealed(kPQ, []byte(c.Info), c.Enc, c.Ciphertext)
		if err != nil || string(secret) != c.Plaintext {
			t.Fatalf("mlkem768_x25519 %s: opens to %q, %v", c.Name, secret, err)
		}
	}
	for _, r := range got.MLKEM768X25519.Refusals {
		if _, err := openSealed(kPQ, []byte(r.Info), r.Enc, r.Ciphertext); !errors.Is(err, ErrSealed) {
			t.Fatalf("mlkem768_x25519 %s: open = %v, want ErrSealed", r.Name, err)
		}
	}
}

// TestReseal: the vault opens a secret sealed to its seal key only while
// unlocked, for the use it was sealed for, and returns it sealed under the
// vault key for the credential id; the lock drops the seal key.
func TestReseal(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)}
	key := seqBytes(0x40, KeySize)
	check, _ := SealVaultCheck(key)
	v := New(check, clock, nil)
	if _, err := v.SealKey(); !errors.Is(err, ErrLocked) {
		t.Fatalf("SealKey while locked: %v", err)
	}
	if _, err := v.SealKeyPQ(); !errors.Is(err, ErrLocked) {
		t.Fatalf("SealKeyPQ while locked: %v", err)
	}
	if err := v.Unlock(key, time.Hour); err != nil {
		t.Fatal(err)
	}
	pk, err := v.SealKey()
	if err != nil {
		t.Fatal(err)
	}
	pkPQ, err := v.SealKeyPQ()
	if err != nil {
		t.Fatal(err)
	}
	if len(pkPQ) != SealedPQPublicKeySize {
		t.Fatalf("SealKeyPQ len = %d, want %d", len(pkPQ), SealedPQPublicKeySize)
	}
	info := AddInfo("typesafe-k3n9x2ab")
	enc, ct, err := SealToKey(pk, info, []byte("ts_live_x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Reseal(AddInfo("typesafe-other"), enc, ct, "typesafe-k3n9x2ab", nil); !errors.Is(err, ErrSealed) {
		t.Fatalf("Reseal for another use: %v", err)
	}
	refused := errors.New("refused")
	if _, err := v.Reseal(info, enc, ct, "typesafe-k3n9x2ab", func(s []byte) error {
		if !strings.HasPrefix(string(s), "ts_") {
			t.Fatal("check sees another secret")
		}
		return refused
	}); !errors.Is(err, refused) {
		t.Fatalf("Reseal with a check that refuses: %v", err)
	}
	stored, err := v.Reseal(info, enc, ct, "typesafe-k3n9x2ab", nil)
	if err != nil {
		t.Fatal(err)
	}
	if secret, err := v.openUnverified("typesafe-k3n9x2ab", stored); err != nil || string(secret) != "ts_live_x" {
		t.Fatalf("the stored ciphertext opens to %q, %v", secret, err)
	}
	// MLKEM768-X25519 seal opens through Reseal and OpenSealed too.
	offerInfo := OfferInfo(seqBytes(0x01, 16), "typesafe")
	pqEnc, pqCT, err := SealToKey(pkPQ, offerInfo, []byte("ts_live_pq"))
	if err != nil {
		t.Fatal(err)
	}
	if len(pqEnc) != SealedPQEncSize {
		t.Fatalf("PQ enc len = %d, want %d", len(pqEnc), SealedPQEncSize)
	}
	if err := CheckSealed(pqEnc, pqCT); err != nil {
		t.Fatalf("CheckSealed PQ: %v", err)
	}
	if _, err := v.Reseal(OfferInfo(seqBytes(0x01, 16), "openai"), pqEnc, pqCT, "typesafe-pq", nil); !errors.Is(err, ErrSealed) {
		t.Fatalf("Reseal PQ for another preset: %v", err)
	}
	var openedPQ string
	if err := v.OpenSealed(offerInfo, pqEnc, pqCT, func(s []byte) error {
		openedPQ = string(s)
		return nil
	}); err != nil || openedPQ != "ts_live_pq" {
		t.Fatalf("OpenSealed PQ = %q, %v", openedPQ, err)
	}
	storedPQ, err := v.Reseal(offerInfo, pqEnc, pqCT, "typesafe-pq", nil)
	if err != nil {
		t.Fatal(err)
	}
	if secret, err := v.openUnverified("typesafe-pq", storedPQ); err != nil || string(secret) != "ts_live_pq" {
		t.Fatalf("the stored PQ ciphertext opens to %q, %v", secret, err)
	}
	if err := v.Lock(EventLock); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Reseal(info, enc, ct, "typesafe-k3n9x2ab", nil); !errors.Is(err, ErrLocked) {
		t.Fatalf("Reseal after the lock: %v", err)
	}
	if _, err := v.SealKeyPQ(); !errors.Is(err, ErrLocked) {
		t.Fatalf("SealKeyPQ after lock: %v", err)
	}
	if v.sealKey != nil || v.sealKeyPQ != nil {
		t.Fatal("the lock kept a seal key")
	}
}
