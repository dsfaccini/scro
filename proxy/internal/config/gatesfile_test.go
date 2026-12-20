package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseGatesFileShippedExample(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "gate", "deploy", "proxy-gate.env.example"))
	if err != nil {
		t.Fatal(err)
	}
	gates, err := ParseGatesFile(data)
	if err != nil {
		t.Fatalf("ParseGatesFile(proxy-gate.env.example): %v", err)
	}
	if len(gates["github"].FetchQueries) == 0 || len(gates["github"].FetchPaths) == 0 {
		t.Fatalf("github gate lists empty: %+v", gates["github"])
	}
	if len(gates["aws"].FetchOperations) == 0 || len(gates["cloudflare"].FetchPaths) == 0 ||
		len(gates["railway"].FetchQueries) == 0 || len(gates["fly"].FetchPaths) == 0 {
		t.Fatalf("expected non-empty lists for all gates: %+v", gates)
	}
}

func TestParseGatesFileErrors(t *testing.T) {
	cases := map[string]string{
		"no equals":    "NOT_AN_ASSIGNMENT\n",
		"non gate var": "SCRO_PROXY_SEAM_SECRET=abc\n",
		"cram var":     "CRAM_PROXY_GATE_GITHUB_FETCH_PATHS=/repos/*/*\n",
		"duplicate":    "SCRO_PROXY_GATE_GITHUB_FETCH_PATHS=/repos/*/*\nSCRO_PROXY_GATE_GITHUB_FETCH_PATHS=/repos/*/*\n",
		"aws floor":    "SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS=secretsmanager:GetSecretValue\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseGatesFile([]byte(body)); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
}

func TestParseGatesFileConflictWithEnv(t *testing.T) {
	_, err := Parse([]string{
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
		"SCRO_PROXY_GATES_FILE=/etc/scro/proxy-gate.env",
		"SCRO_PROXY_GATE_GITHUB_FETCH_PATHS=/repos/*/*",
	})
	if err == nil || !strings.Contains(err.Error(), "SCRO_PROXY_GATES_FILE") {
		t.Fatalf("expected conflict error, got: %v", err)
	}

	cfg, err := Parse([]string{
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
		"SCRO_PROXY_GATES_FILE=/etc/scro/proxy-gate.env",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.GatesFile != "/etc/scro/proxy-gate.env" {
		t.Fatalf("GatesFile = %q", cfg.GatesFile)
	}
}
