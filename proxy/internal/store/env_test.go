package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/vault"
)

// storedBeforeEnv is a credential record as state.json held it before
// credentials carried env (D160), with the record MAC the proxy process computed then
// under a vault key of 32 bytes of 0x07. Both were produced by the code at
// de1286d.
const storedBeforeEnv = `{"id":"openai","ciphertext":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",` +
	`"allow":[{"host":"api.openai.com","methods":["*"],"path":"/v1/**"}],` +
	`"deny":[{"host":"api.openai.com","methods":["*"],"path":"/v1/organization/**"}],` +
	`"inject":[{"host":"api.openai.com","scheme":"bearer"}],"updated_at":"2026-10-23T12:00:00Z",` +
	`"mac":"WG+U2/PsG3KjxiTTW1mcptP5ZoxstCZ+moZS/YRFH5Q="}`

const macMessageBeforeEnv = "egress-broker/v1/credential\x00" +
	`{"allow":[{"host":"api.openai.com","methods":["*"],"path":"/v1/**"}],` +
	`"ciphertext_sha256":"630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd",` +
	`"deny":[{"host":"api.openai.com","methods":["*"],"path":"/v1/organization/**"}],` +
	`"id":"openai","inject":[{"host":"api.openai.com","scheme":"bearer"}]}`

// TestRecordMACBeforeEnv pins that a credential stored before env existed
// keeps its record MAC, and that env, once set, is covered by it.
func TestRecordMACBeforeEnv(t *testing.T) {
	var c Credential
	dec := json.NewDecoder(strings.NewReader(storedBeforeEnv))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		t.Fatal(err)
	}
	key, err := vault.NewMACKey(bytes.Repeat([]byte{7}, vault.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range [][]string{nil, {}} {
		c.Env = env
		msg, err := c.MACMessage()
		if err != nil {
			t.Fatal(err)
		}
		if string(msg) != macMessageBeforeEnv {
			t.Fatalf("env %#v: MAC message = %q, want %q", env, msg, macMessageBeforeEnv)
		}
		if err := key.CheckRecordMAC(msg, c.MAC); err != nil {
			t.Fatalf("env %#v: the record MAC stored before env no longer verifies: %v", env, err)
		}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(`"env"`)) {
			t.Fatalf("env %#v: state.json carries env: %s", env, raw)
		}
	}

	c.Env = []string{"OPENAI_API_KEY"}
	msg, err := c.MACMessage()
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(macMessageBeforeEnv, `,"id":"openai"`, `,"env":["OPENAI_API_KEY"],"id":"openai"`, 1)
	if string(msg) != want {
		t.Fatalf("MAC message with env = %q, want %q", msg, want)
	}
	if err := key.CheckRecordMAC(msg, c.MAC); err == nil {
		t.Fatal("adding env left the record MAC valid")
	}
}

// TestRecordMACBeforePlaceholder pins that a credential stored before
// placeholders and folders, and a token minted before labels, keep their
// record MAC: each member is absent while empty, and covered once set.
func TestRecordMACBeforePlaceholder(t *testing.T) {
	var c Credential
	if err := json.Unmarshal([]byte(storedBeforeEnv), &c); err != nil {
		t.Fatal(err)
	}
	key, err := vault.NewMACKey(bytes.Repeat([]byte{7}, vault.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	if msg, _ := c.MACMessage(); string(msg) != macMessageBeforeEnv || key.CheckRecordMAC(msg, c.MAC) != nil {
		t.Fatalf("MAC message = %q, want %q", msg, macMessageBeforeEnv)
	}
	if raw, _ := json.Marshal(c); bytes.Contains(raw, []byte(`"placeholder"`)) || bytes.Contains(raw, []byte(`"folder"`)) {
		t.Fatalf("state.json carries an empty placeholder or folder: %s", raw)
	}
	for member, set := range map[string]func(*Credential){
		`"placeholder":"scro-openai"`: func(c *Credential) { c.Placeholder = "scro-openai" },
		`"folder":"folder-1"`:         func(c *Credential) { c.Folder = "folder-1" },
	} {
		changed := c
		set(&changed)
		msg, _ := changed.MACMessage()
		if !bytes.Contains(msg, []byte(member)) || key.CheckRecordMAC(msg, c.MAC) == nil {
			t.Errorf("%s: MAC message %q does not cover it", member, msg)
		}
	}

	tok := Token{ID: "AAAAAAAAAAA", AgentID: "laptop", SecretHash: HashSecret([]byte("s")), Credentials: []string{"openai"}}
	msg, _ := tok.MACMessage()
	raw, _ := json.Marshal(tok)
	if bytes.Contains(msg, []byte(`"label"`)) || bytes.Contains(raw, []byte(`"label"`)) {
		t.Fatalf("an empty label is in the MAC message %q or state.json %s", msg, raw)
	}
	tok.Label = "Laptop · Claude"
	if msg, _ := tok.MACMessage(); !bytes.Contains(msg, []byte(`"label":"Laptop · Claude"`)) {
		t.Fatalf("label missing from the MAC message: %q", msg)
	}
}

func TestValidatePlaceholderFolderLabel(t *testing.T) {
	for p, ok := range map[string]bool{
		"": true, "scro-openai": true, "hf_scro-huggingface": true, "pylf_v1_eu_scro-paig.eu": true, "scro" + strings.Repeat("a", 124): true,
		// Stored before the scro rename (C147): a credential signs its placeholder.
		"cram": true, "cram-github-main": true, "CRAM": false, "cram openai": false,
		"scro" + strings.Repeat("a", 125): false, "sk-live-1234": false, "scro openai": false, "scro\x7f": false, "crém": false, "a\tb": false,
		"!~scro": false, "scro$HOME": false, "scro'x": false, "scro\"x": false, "scro;x": false, "scro/x": false, "scro=x": false,
	} {
		if err := ValidatePlaceholder(p); (err == nil) != ok {
			t.Errorf("ValidatePlaceholder(%q) = %v, want ok %v", p, err, ok)
		}
	}
	for f, ok := range map[string]bool{
		"": true, "folder-1": true, "Work keys": true, strings.Repeat("é", 64): true,
		strings.Repeat("é", 65): false, " folder": false, "folder ": false, "a\nb": false, "a\u0085b": false, "\xff": false,
	} {
		if err := ValidateFolder(f); (err == nil) != ok {
			t.Errorf("ValidateFolder(%q) = %v, want ok %v", f, err, ok)
		}
	}
	for l, ok := range map[string]bool{
		"": true, " Laptop · Claude ": true, strings.Repeat("é", 100): true,
		strings.Repeat("é", 101): false, "a\x00": false, "a\rb": false, "\xff": false,
	} {
		if err := ValidateLabel(l); (err == nil) != ok {
			t.Errorf("ValidateLabel(%q) = %v, want ok %v", l, err, ok)
		}
	}
}

func TestCheckPlaceholders(t *testing.T) {
	c := func(id, placeholder string) Credential { return Credential{ID: id, Placeholder: placeholder} }
	if err := CheckPlaceholders([]Credential{c("a", ""), c("b", ""), c("c", "scro-c"), c("d", "scro-d")}); err != nil {
		t.Fatal(err)
	}
	if err := CheckPlaceholders([]Credential{c("a", "scro"), c("b", "scro")}); err == nil {
		t.Fatal("two credentials with one placeholder passed")
	}
	st := State{Version: stateVersion}
	_ = setUp(&st)
	st.Credentials = []Credential{
		{ID: "a", Ciphertext: []byte{1}, MAC: make([]byte, 32), Placeholder: "scro"},
		{ID: "b", Ciphertext: []byte{1}, MAC: make([]byte, 32), Placeholder: "scro"},
	}
	if err := st.Validate(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Validate with a placeholder held twice = %v, want ErrInvalidState", err)
	}
	st.Credentials = st.Credentials[:1]
	st.Credentials[0].Folder = " x"
	if err := st.Validate(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Validate with a bad folder = %v, want ErrInvalidState", err)
	}
	st.Credentials[0].Folder = ""
	st.Tokens = []Token{{ID: "t", SecretHash: make([]byte, 32), MAC: make([]byte, 32), Label: "a\nb"}}
	if err := st.Validate(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Validate with a bad label = %v, want ErrInvalidState", err)
	}
}
