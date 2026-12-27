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

func TestAttestationAzureSKREnvs(t *testing.T) {
	validBindings := []string{
		"SCRO_PROXY_ATTESTATION_SETTINGS_SHA256=" + hashB,
		"SCRO_PROXY_ATTESTATION_VAULT_CERT=/run/scro-tls-public/vault.crt",
		"SCRO_PROXY_ATTESTATION_UI_CERT=/run/scro-tls-public/ui.crt",
	}
	validAzure := []string{
		"SCRO_PROXY_ATTESTATION_AZURE_SKR_URL=http://127.0.0.1:8080/",
		"SCRO_PROXY_ATTESTATION_AZURE_MAA_ENDPOINT=https://sharedeus.eus.attest.azure.net/",
		"SCRO_PROXY_ATTESTATION_AZURE_CCE_POLICY_FILE=/etc/scro/security-policy-base64",
	}

	// Valid full set without optional fallback certs (normalized URLs).
	all := append(append([]string(nil), validBindings...), validAzure...)
	c, err := Parse(base(all...))
	if err != nil {
		t.Fatalf("valid Azure attestation config failed: %v", err)
	}
	if c.AttestationAzureSKRURL != "http://127.0.0.1:8080" ||
		c.AttestationAzureMAAEndpoint != "https://sharedeus.eus.attest.azure.net" ||
		c.AttestationAzureCCEPolicyFile != "/etc/scro/security-policy-base64" {
		t.Fatalf("unexpected parsed Azure attestation fields: %q %q %q",
			c.AttestationAzureSKRURL, c.AttestationAzureMAAEndpoint, c.AttestationAzureCCEPolicyFile)
	}

	// Valid full set with bare MAA hostname and optional INTERMEDIATE/ROOT fallback certs.
	withFallback := append(append([]string(nil), validBindings...),
		"SCRO_PROXY_ATTESTATION_AZURE_SKR_URL=http://[::1]:8080",
		"SCRO_PROXY_ATTESTATION_AZURE_MAA_ENDPOINT=sharedeus.eus.attest.azure.net",
		"SCRO_PROXY_ATTESTATION_AZURE_CCE_POLICY_FILE=/etc/scro/security-policy-base64",
		"SCRO_PROXY_ATTESTATION_INTERMEDIATE=/etc/scro/ask.der",
		"SCRO_PROXY_ATTESTATION_ROOT=/etc/scro/ark.der",
	)
	c, err = Parse(base(withFallback...))
	if err != nil {
		t.Fatalf("valid Azure attestation config with fallback certs failed: %v", err)
	}
	if c.AttestationIntermediate != "/etc/scro/ask.der" || c.AttestationRoot != "/etc/scro/ark.der" {
		t.Fatalf("unexpected fallback cert paths: %q %q", c.AttestationIntermediate, c.AttestationRoot)
	}

	// All 1-of-3 and 2-of-3 partial Azure sets must fail closed.
	for _, partial := range [][]string{
		{validAzure[0]},
		{validAzure[1]},
		{validAzure[2]},
		{validAzure[0], validAzure[1]},
		{validAzure[0], validAzure[2]},
		{validAzure[1], validAzure[2]},
	} {
		env := append(append([]string(nil), validBindings...), partial...)
		if _, err := Parse(base(env...)); err == nil {
			t.Errorf("expected error for partial Azure attestation env %v", partial)
		}
	}

	// Missing hosted bindings with Azure vars must fail closed.
	for _, badBindings := range [][]string{
		{},
		{validBindings[0]},
		{validBindings[1], validBindings[2]},
		{validBindings[0], validBindings[1]},
		{validBindings[0], validBindings[2]},
	} {
		env := append(append([]string(nil), badBindings...), validAzure...)
		if _, err := Parse(base(env...)); err == nil {
			t.Errorf("expected error for Azure attestation with incomplete bindings %v", badBindings)
		}
	}

	// Invalid values and unpaired fallback cert must fail closed.
	for _, extra := range [][]string{
		{"SCRO_PROXY_ATTESTATION_AZURE_SKR_URL=https://127.0.0.1:8080", validAzure[1], validAzure[2]},
		{"SCRO_PROXY_ATTESTATION_AZURE_SKR_URL=http://10.0.0.5:8080", validAzure[1], validAzure[2]},
		{"SCRO_PROXY_ATTESTATION_AZURE_SKR_URL=", validAzure[1], validAzure[2]},
		{validAzure[0], "SCRO_PROXY_ATTESTATION_AZURE_MAA_ENDPOINT=https://169.254.169.254", validAzure[2]},
		{validAzure[0], "SCRO_PROXY_ATTESTATION_AZURE_MAA_ENDPOINT=https://:443", validAzure[2]},
		{validAzure[0], "SCRO_PROXY_ATTESTATION_AZURE_MAA_ENDPOINT=sharedeus.eus.attest.azure.net:443", validAzure[2]},
		{validAzure[0], validAzure[1], "SCRO_PROXY_ATTESTATION_AZURE_CCE_POLICY_FILE=relative/policy"},
		{validAzure[0], validAzure[1], validAzure[2], "SCRO_PROXY_ATTESTATION_INTERMEDIATE=/etc/scro/ask.der"},
	} {
		env := append(append([]string(nil), validBindings...), extra...)
		if _, err := Parse(base(env...)); err == nil {
			t.Errorf("expected error for invalid Azure attestation env %v", extra)
		}
	}
}
