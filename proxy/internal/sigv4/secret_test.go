package sigv4

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseSecret(t *testing.T) {
	const id = "AKIAIOSFODNN7EXAMPLE"
	const key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	for name, tc := range map[string]struct {
		secret, id, key string
	}{
		"documentation pair":           {id + ":" + key, id, key},
		"split at the first ':'":       {id + ":a:b", id, "a:b"},
		"shortest key id, 16":          {"AKIA" + strings.Repeat("A", 12) + ":k", "AKIA" + strings.Repeat("A", 12), "k"},
		"longest key id, 128":          {"AKIA" + strings.Repeat("a_9", 41) + "x:k", "AKIA" + strings.Repeat("a_9", 41) + "x", "k"},
		"longest secret access key":    {id + ":" + strings.Repeat("~", 128), id, strings.Repeat("~", 128)},
		"every printable but space ok": {id + ":!\"#/+=}", id, "!\"#/+=}"},
	} {
		kp, err := ParseSecret([]byte(tc.secret))
		if err != nil || string(kp.id) != tc.id || string(kp.secret) != tc.key {
			t.Errorf("%s: %q, %q, %v", name, kp.id, kp.secret, err)
		}
	}
	for name, tc := range map[string]struct {
		secret, err string
	}{
		"no ':'":                   {id + key, "{access key id}:{secret access key}"},
		"empty key id":             {":" + key, "must be a long-term key"},
		"empty secret access key":  {id + ":", "1 to 128"},
		"temporary key":            {"ASIAIOSFODNN7EXAMPLE:" + key, "temporary ASIA key"},
		"key id too short":         {"AKIA" + strings.Repeat("A", 11) + ":" + key, "must be a long-term key"},
		"key id too long":          {"AKIA" + strings.Repeat("A", 125) + ":" + key, "must be a long-term key"},
		"key id lowercase prefix":  {"akiaIOSFODNN7EXAMPLE:" + key, "must be a long-term key"},
		"key id with '-'":          {"AKIAIOSFODNN7-XAMPLE:" + key, "must be a long-term key"},
		"secret access key of 129": {id + ":" + strings.Repeat("k", 129), "1 to 128"},
		"space":                    {id + ":wJalr XUtn", "printable ASCII"},
		"trailing newline":         {id + ":" + key + "\n", "printable ASCII"},
		"tab":                      {id + ":a\tb", "printable ASCII"},
		"DEL":                      {id + ":a\x7fb", "printable ASCII"},
		"non-ASCII":                {id + ":clé", "printable ASCII"},
	} {
		_, err := ParseSecret([]byte(tc.secret))
		if err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: err %v, want %q", name, err, tc.err)
			continue
		}
		if strings.Contains(err.Error(), "IOSFODNN7") || strings.Contains(err.Error(), "wJalr") {
			t.Errorf("%s: the error names the secret: %v", name, err)
		}
	}
}

// TestKeyPairAliasesSecret: clearing the secret clears the key pair.
func TestKeyPairAliasesSecret(t *testing.T) {
	secret := []byte("AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	kp, err := ParseSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	clear(secret)
	if !bytes.Equal(kp.id, make([]byte, len(kp.id))) || !bytes.Equal(kp.secret, make([]byte, len(kp.secret))) {
		t.Fatal("the key pair holds a copy of the secret")
	}
}
