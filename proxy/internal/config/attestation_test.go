package config

import "testing"

func TestAttestationChainEnvPair(t *testing.T) {
	if _, err := Parse(base("SCRO_PROXY_ATTESTATION_INTERMEDIATE=/tmp/ask.pem")); err == nil {
		t.Fatal("expected error when only SCRO_PROXY_ATTESTATION_INTERMEDIATE is set")
	}
	if _, err := Parse(base("SCRO_PROXY_ATTESTATION_ROOT=/tmp/ark.pem")); err == nil {
		t.Fatal("expected error when only SCRO_PROXY_ATTESTATION_ROOT is set")
	}
	if _, err := Parse(base(
		"SCRO_PROXY_ATTESTATION_INTERMEDIATE=relative/ask.pem",
		"SCRO_PROXY_ATTESTATION_ROOT=/tmp/ark.pem",
	)); err == nil {
		t.Fatal("expected error for relative SCRO_PROXY_ATTESTATION_INTERMEDIATE")
	}
	c, err := Parse(base(
		"SCRO_PROXY_ATTESTATION_INTERMEDIATE=/tmp/ask.pem",
		"SCRO_PROXY_ATTESTATION_ROOT=/tmp/ark.pem",
	))
	if err != nil {
		t.Fatalf("both attestation chain envs failed: %v", err)
	}
	if c.AttestationIntermediate != "/tmp/ask.pem" || c.AttestationRoot != "/tmp/ark.pem" {
		t.Fatalf("unexpected attestation paths: %q %q", c.AttestationIntermediate, c.AttestationRoot)
	}
}

func TestAttestationHostedBindingEnvs(t *testing.T) {
	validDigest := hashB
	// Valid full set.
	c, err := Parse(base(
		"SCRO_PROXY_ATTESTATION_SETTINGS_SHA256="+validDigest,
		"SCRO_PROXY_ATTESTATION_VAULT_CERT=/run/scro-tls-public/vault.crt",
		"SCRO_PROXY_ATTESTATION_UI_CERT=/run/scro-tls-public/ui.crt",
	))
	if err != nil {
		t.Fatalf("valid attestation bindings failed: %v", err)
	}
	if c.AttestationSettingsSHA256 != validDigest ||
		c.AttestationVaultCert != "/run/scro-tls-public/vault.crt" ||
		c.AttestationUICert != "/run/scro-tls-public/ui.crt" {
		t.Fatalf("unexpected parsed attestation bindings: %+v", c)
	}

	for _, env := range [][]string{
		{"SCRO_PROXY_ATTESTATION_SETTINGS_SHA256=not-hex"},
		{"SCRO_PROXY_ATTESTATION_SETTINGS_SHA256=" + "A" + validDigest[1:]},
		{"SCRO_PROXY_ATTESTATION_VAULT_CERT=/run/scro-tls-public/vault.crt"},
		{"SCRO_PROXY_ATTESTATION_UI_CERT=/run/scro-tls-public/ui.crt"},
		{"SCRO_PROXY_ATTESTATION_VAULT_CERT=relative/vault.crt", "SCRO_PROXY_ATTESTATION_UI_CERT=/run/scro-tls-public/ui.crt"},
		{"SCRO_PROXY_ATTESTATION_VAULT_CERT=/run/scro-tls-public/vault.crt", "SCRO_PROXY_ATTESTATION_UI_CERT=relative/ui.crt"},
	} {
		if _, err := Parse(base(env...)); err == nil {
			t.Errorf("expected error for invalid attestation binding env %v", env)
		}
	}
}
