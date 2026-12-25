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
