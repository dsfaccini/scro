package intake

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/webauthn"
)

// The vector file pins docs/intake.md §2 for the vault page, which opens, and
// for scro import, which seals. Regenerate with:
// go test ./internal/intake -run TestIntakeVectors -update
var update = flag.Bool("update", false, "rewrite docs/testdata/intake.json")

const vectorPath = "../../docs/testdata/intake.json"

const (
	kemID  = 0x0010 // DHKEM(P-256, HKDF-SHA256)
	kdfID  = 0x0001 // HKDF-SHA256
	aeadID = 0x0002 // AES-256-GCM
)

var (
	kemSuiteID  = []byte{'K', 'E', 'M', 0x00, 0x10}
	hpkeSuiteID = []byte{'H', 'P', 'K', 'E', 0x00, 0x10, 0x00, 0x01, 0x00, 0x02}
)

// The RFC 9180 vector for this suite, mode base, and its first encryption.
const (
	rfcSource   = "https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/5f503c564da00b0687b3de75f1dfbdfc4079ad31/test-vectors.json"
	rfcSelector = "the one entry with mode 0, kem_id 16, kdf_id 1, aead_id 2; its encryptions[0] (sequence number 0)"
)

var rfcHex = map[string]string{
	"info":                 "4f6465206f6e2061204772656369616e2055726e",
	"ikm_r":                "a0ce15d49e28bd47a18a97e147582d814b08cbe00109fed5ec27d1b4e9f6f5e3",
	"ikm_e":                "a90d3417c3da9cb6c6ae19b4b5dd6cc9529a4cc24efb7ae0ace1f31887a8cd6c",
	"sk_r":                 "317f915db7bc629c48fe765587897e01e282d3e8445f79f27f65d031a88082b2",
	"sk_e":                 "90345e3a1d116c1dd39ae76d95ab858c142223a63e44f8f85318cfa91a84858e",
	"pk_r":                 "04abc7e49a4c6b3566d77d0304addc6ed0e98512ffccf505e6a8e3eb25c685136f853148544876de76c0f2ef99cdc3a05ccf5ded7860c7c021238f9e2073d2356c",
	"pk_e":                 "04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0",
	"enc":                  "04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0",
	"shared_secret":        "48893fecd82f7c3456af6a42d8f56325d21e08c10fa81299986aaff54cde7b49",
	"key_schedule_context": "008fc3aeb832490a4b5ab3e42023287db29a1f4bc7c222c0df228727b70a4021127f1ff3fd1aa97af7e5d473e1cb01ba74831133d9659b6c26b03a038a49a84074",
	"secret":               "520da82c752ee6e0be7aafbad57a62535d266b6333513d3eb94cb497dceaf94e",
	"key":                  "ee16802a936d5f544771131900ee6973d0551de9e852ece2ef34bf0d5f9e1d1d",
	"base_nonce":           "9bc50980832a7b4b58c40161",
	"aad":                  "436f756e742d30",
	"plaintext":            "4265617574792069732074727574682c20747275746820626561757479",
	"ciphertext":           "58c61a45059d0c5704560e9d88b564a8b63f1364b8d1fcb3c4c6ddc1d291742465e902cd216f8908da49f8f96f",
}

type b64 = webauthn.Base64URL

type suite struct {
	Mode        int    `json:"mode"`
	KEMID       uint16 `json:"kem_id"`
	KDFID       uint16 `json:"kdf_id"`
	AEADID      uint16 `json:"aead_id"`
	KEMSuiteID  b64    `json:"kem_suite_id"`
	HPKESuiteID b64    `json:"hpke_suite_id"`
}

// sealedCase is one base-mode seal at sequence number 0 with every
// intermediate of RFC 9180 §4.1 and §5.1, so a WebCrypto implementer finds
// the step where a mismatch starts.
type sealedCase struct {
	Name               string `json:"name"`
	IntakeID           string `json:"intake_id,omitempty"`
	Info               string `json:"info"`
	AAD                string `json:"aad"`
	IKMR               b64    `json:"ikm_r"`
	SKR                b64    `json:"sk_r"`
	PKR                b64    `json:"pk_r"`
	IKME               b64    `json:"ikm_e"`
	SKE                b64    `json:"sk_e"`
	PKE                b64    `json:"pk_e"`
	Enc                b64    `json:"enc"`
	DH                 b64    `json:"dh"`
	SharedSecret       b64    `json:"shared_secret"`
	KeyScheduleContext b64    `json:"key_schedule_context"`
	Secret             b64    `json:"secret"`
	Key                b64    `json:"key"`
	BaseNonce          b64    `json:"base_nonce"`
	Plaintext          string `json:"plaintext"`
	Ciphertext         b64    `json:"ciphertext"`
}

type rfcCase struct {
	Source   string `json:"source"`
	Selector string `json:"selector"`
	sealedCase
}

// refusal is an upload an opener must refuse. RefusedBy names the check:
// "hpke", the open fails; "plaintext", it opens to Plaintext and the
// plaintext checks (ParsePlaintext) refuse it.
type refusal struct {
	Name       string `json:"name"`
	RefusedBy  string `json:"refused_by"`
	Reason     string `json:"reason"`
	From       string `json:"from,omitempty"`
	IntakeID   string `json:"intake_id"`
	Info       string `json:"info"`
	IKMR       b64    `json:"ikm_r"`
	SKR        b64    `json:"sk_r"`
	PKR        b64    `json:"pk_r"`
	Enc        b64    `json:"enc"`
	Ciphertext b64    `json:"ciphertext"`
	Plaintext  string `json:"plaintext,omitempty"`
}

type vectorFile struct {
	Comment  string       `json:"comment"`
	Suite    suite        `json:"suite"`
	RFC9180  rfcCase      `json:"rfc9180"`
	Cases    []sealedCase `json:"cases"`
	Refusals []refusal    `json:"refusals"`
}

func labeledExtract(t *testing.T, suiteID, salt []byte, label string, ikm []byte) []byte {
	t.Helper()
	prk, err := hkdf.Extract(sha256.New, concat([]byte("HPKE-v1"), suiteID, []byte(label), ikm), salt)
	if err != nil {
		t.Fatal(err)
	}
	return prk
}

func labeledExpand(t *testing.T, suiteID, prk []byte, label string, info []byte, n int) []byte {
	t.Helper()
	out, err := hkdf.Expand(sha256.New, prk, string(concat([]byte{byte(n >> 8), byte(n)}, []byte("HPKE-v1"), suiteID, []byte(label), info)), n)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func concat(parts ...[]byte) []byte {
	return bytes.Join(parts, nil)
}

// seal fills c from its ikm_r, ikm_e, info, aad and plaintext. crypto/hpke
// derives both key pairs; its Sender takes no fixed ephemeral key, so the
// key schedule is written out here, and the checks open the result with
// crypto/hpke.
func seal(t *testing.T, c *sealedCase) {
	t.Helper()
	derive := func(ikm []byte) (b64, b64) {
		k, err := hpke.DHKEM(ecdh.P256()).DeriveKeyPair(ikm)
		if err != nil {
			t.Fatal(err)
		}
		sk, err := k.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		return sk, k.PublicKey().Bytes()
	}
	c.SKR, c.PKR = derive(c.IKMR)
	c.SKE, c.PKE = derive(c.IKME)
	skE, err := ecdh.P256().NewPrivateKey(c.SKE)
	if err != nil {
		t.Fatal(err)
	}
	pkR, err := ecdh.P256().NewPublicKey(c.PKR)
	if err != nil {
		t.Fatal(err)
	}
	if c.DH, err = skE.ECDH(pkR); err != nil {
		t.Fatal(err)
	}
	c.Enc = c.PKE
	eaePRK := labeledExtract(t, kemSuiteID, nil, "eae_prk", c.DH)
	c.SharedSecret = labeledExpand(t, kemSuiteID, eaePRK, "shared_secret", concat(c.Enc, c.PKR), 32)
	pskIDHash := labeledExtract(t, hpkeSuiteID, nil, "psk_id_hash", nil)
	infoHash := labeledExtract(t, hpkeSuiteID, nil, "info_hash", []byte(c.Info))
	c.KeyScheduleContext = concat([]byte{0x00}, pskIDHash, infoHash)
	c.Secret = labeledExtract(t, hpkeSuiteID, c.SharedSecret, "secret", nil)
	c.Key = labeledExpand(t, hpkeSuiteID, c.Secret, "key", c.KeyScheduleContext, 32)
	c.BaseNonce = labeledExpand(t, hpkeSuiteID, c.Secret, "base_nonce", c.KeyScheduleContext, 12)
	block, err := aes.NewCipher(c.Key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	c.Ciphertext = gcm.Seal(nil, c.BaseNonce, []byte(c.Plaintext), []byte(c.AAD))
}

// fixed gives a scro case its fixed input bytes from its name, so a new case
// changes no other.
func fixed(name, part string, n int) []byte {
	sum := sha256.Sum256([]byte("cram/v1/intake vector\x00" + name + "\x00" + part))
	return sum[:n]
}

func intakeID(name string) string {
	return base64.RawURLEncoding.EncodeToString(fixed(name, "intake_id", 16))
}

func intakeInfo(id string) string {
	return "cram/v1/intake\n" + id
}

func scroCase(t *testing.T, name, plaintext string) sealedCase {
	t.Helper()
	id := intakeID(name)
	c := sealedCase{
		Name: name, IntakeID: id, Info: intakeInfo(id),
		IKMR: fixed(name, "ikm_r", 32), IKME: fixed(name, "ikm_e", 32), Plaintext: plaintext,
	}
	seal(t, &c)
	return c
}

func plaintextOf(t *testing.T, entries ...Entry) string {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(plaintext{Entries: entries}); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

func numbered(n int) []Entry {
	var es []Entry
	for i := range n {
		es = append(es, Entry{Index: i, Source: "~/project/.env", Name: fmt.Sprintf("VAR_%02d", i), Value: fmt.Sprintf("value-%02d", i)})
	}
	return es
}

// padded is prefix, then as many fillers as fit, then 'x' bytes, then suffix:
// n bytes in all.
func padded(prefix, filler, suffix string, n int) string {
	s := prefix
	for len(s)+len(filler)+len(suffix) <= n {
		s += filler
	}
	return s + strings.Repeat("x", n-len(s)-len(suffix)) + suffix
}

// A source of n UTF-8 bytes and fewer UTF-16 code units, so a length check
// in code units passes a source over the bound.
func longSource(n int) string {
	return padded("~/projets/", "répertoire-é/", ".env", n)
}

func longName(n int) string {
	return padded("CRAM_", "LONG_NAME_", "", n)
}

func longValue(n int) string {
	return padded("", "0123456789abcdef", "", n)
}

// sizedPlaintext is a plaintext of exactly n bytes whose fields all keep
// their bounds: entries with values of up to 8 KiB, the last one sized to fit.
func sizedPlaintext(t *testing.T, n int) string {
	t.Helper()
	var es []Entry
	for i := 0; ; i++ {
		es = append(es, Entry{Index: i, Source: "~/project/.env", Name: fmt.Sprintf("VAR_%02d", i), Value: "x"})
		fill := n - len(plaintextOf(t, es...)) + 1
		if fill <= MaxValueBytes {
			es[i].Value = longValue(fill)
			break
		}
		// Leave room for the next entry's members.
		es[i].Value = longValue(min(MaxValueBytes, fill-100))
	}
	out := plaintextOf(t, es...)
	if len(out) != n {
		t.Fatalf("sized plaintext is %d bytes, want %d", len(out), n)
	}
	return out
}

// plaintextRefusals are sealed plaintexts that open and that ParsePlaintext
// refuses with want.
var plaintextRefusals = []struct {
	name, reason string
	want         error
	plaintext    func(*testing.T) string
}{
	{"unknown key", "an entry has a member `comment`", ErrNotStrictJSON, func(*testing.T) string {
		return `{"entries":[{"index":0,"source":"~/project/.env","name":"OPENAI_API_KEY","value":"sk-proj-testvector","comment":"x"}]}`
	}},
	{"duplicate key", "an entry has `name` twice; JSON.parse keeps the last", ErrNotStrictJSON, func(*testing.T) string {
		return `{"entries":[{"index":0,"source":"~/project/.env","name":"OPENAI_API_KEY","name":"OTHER_KEY","value":"sk-proj-testvector"}]}`
	}},
	{"missing member", "an entry has no `value`", ErrNotStrictJSON, func(*testing.T) string {
		return `{"entries":[{"index":0,"source":"~/project/.env","name":"OPENAI_API_KEY"}]}`
	}},
	{"indexes out of order", "indexes 1, 0", ErrIndex, func(t *testing.T) string {
		es := numbered(2)
		es[0].Index, es[1].Index = 1, 0
		return plaintextOf(t, es...)
	}},
	{"index repeated", "indexes 0, 0", ErrIndex, func(t *testing.T) string {
		es := numbered(2)
		es[1].Index = 0
		return plaintextOf(t, es...)
	}},
	{"index gap", "indexes 0, 2: an index is its entry's position", ErrIndex, func(t *testing.T) string {
		es := numbered(2)
		es[1].Index = 2
		return plaintextOf(t, es...)
	}},
	{"0 entries", "`entries` is empty", ErrEntryCount, func(*testing.T) string {
		return `{"entries":[]}`
	}},
	{"65 entries", "one entry over the bound of 64", ErrEntryCount, func(t *testing.T) string {
		return plaintextOf(t, numbered(65)...)
	}},
	{"source over bound", "a source of 513 UTF-8 bytes, fewer than 512 UTF-16 code units", ErrSourceTooLong, func(t *testing.T) string {
		return plaintextOf(t, Entry{Source: longSource(513), Name: "OPENAI_API_KEY", Value: "sk-proj-testvector"})
	}},
	{"name over bound", "a name of 129 bytes", ErrNameTooLong, func(t *testing.T) string {
		return plaintextOf(t, Entry{Source: "~/project/.env", Name: longName(129), Value: "sk-proj-testvector"})
	}},
	{"value over bound", "a value of 8193 bytes", ErrValueTooLong, func(t *testing.T) string {
		return plaintextOf(t, Entry{Source: "~/project/.env", Name: "PRIVATE_KEY", Value: longValue(8193)})
	}},
	{"plaintext over bound", "a plaintext of 65521 bytes, every field within its bound", ErrPlaintextTooLarge, func(t *testing.T) string {
		return sizedPlaintext(t, MaxPlaintextBytes+1)
	}},
	{"empty value", "a value of 0 bytes", ErrEmptyField, func(t *testing.T) string {
		return plaintextOf(t, Entry{Source: "~/project/.env", Name: "OPENAI_API_KEY", Value: ""})
	}},
	{"empty name", "a name of 0 bytes", ErrEmptyField, func(t *testing.T) string {
		return plaintextOf(t, Entry{Source: "~/project/.env", Name: "", Value: "sk-proj-testvector"})
	}},
	{"newline in name", "a name with U+000A, written \\n in the JSON", ErrControlCharacter, func(t *testing.T) string {
		return plaintextOf(t, Entry{Source: "~/project/.env", Name: "OPENAI_API_KEY\nOTHER_KEY", Value: "sk-proj-testvector"})
	}},
	{"NUL in value", "a value with U+0000, written \\u0000 in the JSON", ErrControlCharacter, func(t *testing.T) string {
		return plaintextOf(t, Entry{Source: "~/project/.env", Name: "OPENAI_API_KEY", Value: "sk-proj-\x00testvector"})
	}},
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func buildRFCCase(t *testing.T) rfcCase {
	t.Helper()
	c := sealedCase{
		Name:      "RFC 9180 test vector, mode base",
		Info:      string(mustHex(t, rfcHex["info"])),
		AAD:       string(mustHex(t, rfcHex["aad"])),
		IKMR:      mustHex(t, rfcHex["ikm_r"]),
		IKME:      mustHex(t, rfcHex["ikm_e"]),
		Plaintext: string(mustHex(t, rfcHex["plaintext"])),
	}
	seal(t, &c)
	got := map[string][]byte{
		"sk_r": c.SKR, "sk_e": c.SKE, "pk_r": c.PKR, "pk_e": c.PKE, "enc": c.Enc,
		"shared_secret": c.SharedSecret, "key_schedule_context": c.KeyScheduleContext, "secret": c.Secret,
		"key": c.Key, "base_nonce": c.BaseNonce, "ciphertext": c.Ciphertext,
	}
	for name, b := range got {
		if want := mustHex(t, rfcHex[name]); !bytes.Equal(b, want) {
			t.Fatalf("Go does not reproduce the RFC 9180 vector's %s: got %x, want %x", name, b, want)
		}
	}
	return rfcCase{Source: rfcSource, Selector: rfcSelector, sealedCase: c}
}

func buildVectors(t *testing.T) vectorFile {
	t.Helper()
	pt := func(es ...Entry) string { return plaintextOf(t, es...) }
	env := Entry{Source: "~/project/.env", Name: "OPENAI_API_KEY", Value: "sk-proj-testvector"}
	cases := []sealedCase{
		scroCase(t, ".env entry", pt(env)),
		scroCase(t, "AWS profile pair", pt(
			Entry{Index: 0, Source: "~/.aws/credentials", Name: "[default] aws_access_key_id", Value: "AKIAIOSFODNN7EXAMPLE"},
			Entry{Index: 1, Source: "~/.aws/credentials", Name: "[default] aws_secret_access_key", Value: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
		)),
		scroCase(t, "gh auth token entry", pt(Entry{Source: "gh auth token", Name: "GH_TOKEN", Value: "gho_testvector0000000000000000000000"})),
		scroCase(t, "other CLI config entry", pt(Entry{Source: "~/.npmrc", Name: "//registry.npmjs.org/:_authToken", Value: "npm_testvector0000000000000000000000"})),
		scroCase(t, "bound: 64 entries", pt(numbered(MaxEntries)...)),
		scroCase(t, "bound: 8 KiB value", pt(Entry{Source: "~/project/.env", Name: "PRIVATE_KEY", Value: longValue(MaxValueBytes)})),
		scroCase(t, "bound: 512-byte source", pt(Entry{Source: longSource(MaxSourceBytes), Name: "OPENAI_API_KEY", Value: "sk-proj-testvector"})),
		scroCase(t, "bound: 128-byte name", pt(Entry{Source: "~/project/.env", Name: longName(MaxNameBytes), Value: "sk-proj-testvector"})),
		scroCase(t, "bound: 65520-byte plaintext", sizedPlaintext(t, MaxPlaintextBytes)),
		scroCase(t, "same name in two .env files", pt(
			Entry{Index: 0, Source: "~/project/.env", Name: "OPENAI_API_KEY", Value: "sk-proj-testvector"},
			Entry{Index: 1, Source: "~/other-project/.env", Name: "OPENAI_API_KEY", Value: "sk-proj-othervector"},
		)),
		scroCase(t, "value with control characters", pt(Entry{
			Source: "~/project/.env", Name: "PRIVATE_KEY",
			Value: "-----BEGIN PRIVATE KEY-----\nAAAA\tBBBB\r\n\x1b\x7f-----END PRIVATE KEY-----\n",
		})),
	}

	base := cases[0]
	fromBase := func(name, reason string) refusal {
		return refusal{
			Name: name, RefusedBy: "hpke", Reason: reason, From: base.Name, IntakeID: base.IntakeID, Info: base.Info,
			IKMR: base.IKMR, SKR: base.SKR, PKR: base.PKR, Enc: base.Enc, Ciphertext: base.Ciphertext,
		}
	}
	flip := func(b []byte, i int) []byte {
		out := bytes.Clone(b)
		out[i] ^= 0x01
		return out
	}
	wrongInfo := fromBase("wrong info", "sealed for the intake of `from`; info names another intake")
	wrongInfo.IntakeID = intakeID("wrong info")
	wrongInfo.Info = intakeInfo(wrongInfo.IntakeID)
	flippedCT := fromBase("flipped ciphertext byte", "byte 0 of the ciphertext XOR 0x01")
	flippedCT.Ciphertext = flip(base.Ciphertext, 0)
	flippedEnc := fromBase("flipped enc byte", "byte 64, the last, of enc XOR 0x01")
	flippedEnc.Enc = flip(base.Enc, len(base.Enc)-1)
	refusals := []refusal{wrongInfo, flippedCT, flippedEnc}

	for _, pr := range plaintextRefusals {
		c := scroCase(t, pr.name, pr.plaintext(t))
		refusals = append(refusals, refusal{
			Name: c.Name, RefusedBy: "plaintext", Reason: pr.reason, IntakeID: c.IntakeID, Info: c.Info,
			IKMR: c.IKMR, SKR: c.SKR, PKR: c.PKR, Enc: c.Enc, Ciphertext: c.Ciphertext, Plaintext: c.Plaintext,
		})
	}

	return vectorFile{
		Comment: "Test vectors for docs/intake.md §2: RFC 9180 base mode, one message, sequence number 0. " +
			"Binary values are base64url without padding; info, aad and plaintext are UTF-8 strings. " +
			"Each key pair comes from DeriveKeyPair(ikm); pk_e is enc. rfc9180 is RFC 9180's own vector for this suite (source, selector). " +
			"Every case and rfc9180 opens to its plaintext, and every case passes the plaintext checks. " +
			"Every refusal must be refused: refused_by hpke, the open fails; refused_by plaintext, it opens to plaintext and the plaintext checks refuse it. " +
			"Generated by internal/intake/vectors_test.go; the vault page and cram import must reproduce every output.",
		Suite: suite{
			Mode: 0, KEMID: kemID, KDFID: kdfID, AEADID: aeadID,
			KEMSuiteID: kemSuiteID, HPKESuiteID: hpkeSuiteID,
		},
		RFC9180:  buildRFCCase(t),
		Cases:    cases,
		Refusals: refusals,
	}
}

func open(skR, enc []byte, info, aad string, ciphertext []byte) ([]byte, error) {
	k, err := hpke.DHKEM(ecdh.P256()).NewPrivateKey(skR)
	if err != nil {
		return nil, err
	}
	r, err := hpke.NewRecipient(enc, k, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info))
	if err != nil {
		return nil, err
	}
	return r.Open([]byte(aad), ciphertext)
}

func checkKeyPair(t *testing.T, name string, ikm, sk, pk []byte) {
	t.Helper()
	k, err := hpke.DHKEM(ecdh.P256()).DeriveKeyPair(ikm)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	got, err := k.Bytes()
	if err != nil || !bytes.Equal(got, sk) || !bytes.Equal(k.PublicKey().Bytes(), pk) {
		t.Fatalf("%s: DeriveKeyPair does not give the key pair in the file", name)
	}
}

func checkOpens(t *testing.T, c sealedCase) {
	t.Helper()
	checkKeyPair(t, c.Name+" recipient", c.IKMR, c.SKR, c.PKR)
	checkKeyPair(t, c.Name+" ephemeral", c.IKME, c.SKE, c.PKE)
	if !bytes.Equal(c.Enc, c.PKE) {
		t.Fatalf("%s: enc is not pk_e", c.Name)
	}
	got, err := open(c.SKR, c.Enc, c.Info, c.AAD, c.Ciphertext)
	if err != nil || string(got) != c.Plaintext {
		t.Fatalf("%s: crypto/hpke opens it to %q, %v", c.Name, got, err)
	}
}

func TestIntakeVectors(t *testing.T) {
	vf := buildVectors(t)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(vf); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(vectorPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	onDisk, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, buf.Bytes()) {
		t.Fatalf("%s differs from what the Go code produces; regenerate with -update and review the diff", vectorPath)
	}

	var file vectorFile
	if err := json.Unmarshal(onDisk, &file); err != nil {
		t.Fatal(err)
	}
	checkOpens(t, file.RFC9180.sealedCase)
	for _, c := range file.Cases {
		checkOpens(t, c)
		if c.Info != intakeInfo(c.IntakeID) || c.AAD != "" {
			t.Fatalf("%s: info or aad is not the intake's", c.Name)
		}
		if _, err := ParsePlaintext([]byte(c.Plaintext)); err != nil {
			t.Fatalf("%s: ParsePlaintext refuses it: %v", c.Name, err)
		}
	}
	want := map[string]error{}
	for _, pr := range plaintextRefusals {
		want[pr.name] = pr.want
	}
	for _, r := range file.Refusals {
		checkKeyPair(t, r.Name+" recipient", r.IKMR, r.SKR, r.PKR)
		got, err := open(r.SKR, r.Enc, r.Info, "", r.Ciphertext)
		switch r.RefusedBy {
		case "hpke":
			if err == nil {
				t.Fatalf("%s: crypto/hpke opens it", r.Name)
			}
		case "plaintext":
			if err != nil || string(got) != r.Plaintext {
				t.Fatalf("%s: crypto/hpke opens it to %q, %v", r.Name, got, err)
			}
			if _, err := ParsePlaintext(got); !errors.Is(err, want[r.Name]) || want[r.Name] == nil {
				t.Fatalf("%s: ParsePlaintext = %v, want %v", r.Name, err, want[r.Name])
			}
		default:
			t.Fatalf("%s: refused_by %q", r.Name, r.RefusedBy)
		}
	}
}
