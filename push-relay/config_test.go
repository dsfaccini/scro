package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
)

func load(env map[string]string) (config, error) {
	return loadConfig(func(k string) string { return env[k] })
}

func TestLoadConfig(t *testing.T) {
	key := newKey(t)
	env := testEnv(t, key)
	c, err := load(env)
	if err != nil {
		t.Fatal(err)
	}
	if c.port != 8080 {
		t.Fatalf("port %d, want the default 8080", c.port)
	}
	if !c.storeKit.environments["Production"] || !c.storeKit.environments["Sandbox"] || len(c.storeKit.environments) != 2 {
		t.Fatalf("environments %v, want the default Production,Sandbox", c.storeKit.environments)
	}
	if !c.storeKit.productIDs[testProductID] || !c.storeKit.productIDs["dev.scro.app.push.yearly"] || len(c.storeKit.productIDs) != 2 {
		t.Fatalf("product IDs %v", c.storeKit.productIDs)
	}
	if c.storeKit.bundleID != testBundleID || c.apnsKeyID != testKeyID || c.apnsTeamID != testTeamID || len(c.tokenKey) != 32 {
		t.Fatalf("config %+v", c)
	}
	if !c.apnsKey.Equal(key) {
		t.Fatal("APNs key differs")
	}
	if c.addressHeader != "" {
		t.Fatalf("address header %q, want none", c.addressHeader)
	}

	env["PORT"] = "9090"
	env["SCRO_RELAY_STOREKIT_ENVIRONMENTS"] = "Production"
	env["SCRO_RELAY_ADDRESS_HEADER"] = "fly-client-ip"
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	env["SCRO_RELAY_APNS_KEY"] = base64.StdEncoding.EncodeToString(der)
	if c, err = load(env); err != nil {
		t.Fatal(err)
	}
	if c.port != 9090 || len(c.storeKit.environments) != 1 || c.addressHeader != "Fly-Client-Ip" || !c.apnsKey.Equal(key) {
		t.Fatalf("config %+v", c)
	}
}

func TestLoadConfigMissing(t *testing.T) {
	_, err := load(map[string]string{})
	if err == nil {
		t.Fatal("an empty environment loads")
	}
	for _, name := range []string{
		"SCRO_RELAY_TOKEN_KEY", "SCRO_RELAY_BUNDLE_ID", "SCRO_RELAY_PRODUCT_IDS",
		"SCRO_RELAY_APNS_KEY", "SCRO_RELAY_APNS_KEY_ID", "SCRO_RELAY_APNS_TEAM_ID",
	} {
		if !strings.Contains(err.Error(), name+" is not set") {
			t.Errorf("the error does not name %s:\n%v", name, err)
		}
		env := testEnv(t, newKey(t))
		env[name] = "  "
		if _, err := load(env); err == nil || !strings.Contains(err.Error(), name+" is not set") {
			t.Errorf("without %s: %v", name, err)
		}
	}
}

func TestLoadConfigMalformed(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(p384)
	if err != nil {
		t.Fatal(err)
	}
	p384PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	short := base64.RawURLEncoding.EncodeToString([]byte("sixteen-byte-key"))

	cases := []struct{ name, value string }{
		{"PORT", "http"},
		{"PORT", "70000"},
		{"SCRO_RELAY_TOKEN_KEY", short},
		{"SCRO_RELAY_TOKEN_KEY", "not base64url!"},
		{"SCRO_RELAY_BUNDLE_ID", "dev scro app"},
		{"SCRO_RELAY_PRODUCT_IDS", "dev.scro.app.push.monthly,,"},
		{"SCRO_RELAY_STOREKIT_ENVIRONMENTS", "Production,Xcode"},
		{"SCRO_RELAY_STOREKIT_ENVIRONMENTS", "production"},
		{"SCRO_RELAY_APNS_KEY", "-----BEGIN PRIVATE KEY-----\nsecretmaterial\n-----END PRIVATE KEY-----"},
		{"SCRO_RELAY_APNS_KEY", p384PEM},
		{"SCRO_RELAY_APNS_KEY_ID", "abcde12345"},
		{"SCRO_RELAY_APNS_TEAM_ID", "TEAM12"},
	}
	for _, tc := range cases {
		t.Run(tc.name+"="+tc.value, func(t *testing.T) {
			env := testEnv(t, newKey(t))
			env[tc.name] = tc.value
			_, err := load(env)
			if err == nil || !strings.Contains(err.Error(), tc.name+" is malformed") {
				t.Fatalf("got %v, want %s is malformed", err, tc.name)
			}
			if strings.Contains(err.Error(), tc.value) {
				t.Fatalf("the error repeats the value: %v", err)
			}
		})
	}
}
