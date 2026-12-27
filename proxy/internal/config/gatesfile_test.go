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

func TestParseGatesFileBodyPreviewLimit(t *testing.T) {
	gates, err := ParseGatesFile([]byte(
		"SCRO_PROXY_GATE_CLOUDFLARE_BODY_PREVIEW_LIMIT=512KiB\n" +
			"SCRO_PROXY_GATE_LLM_BODY_PREVIEW_LIMIT=2MiB\n",
	))
	if err != nil {
		t.Fatalf("ParseGatesFile body preview limits: %v", err)
	}
	if gates["cloudflare"].BodyPreviewLimit != 512<<10 {
		t.Errorf("cloudflare BodyPreviewLimit = %d, want %d", gates["cloudflare"].BodyPreviewLimit, 512<<10)
	}
	if gates["llm"].BodyPreviewLimit != 2<<20 {
		t.Errorf("llm BodyPreviewLimit = %d, want %d", gates["llm"].BodyPreviewLimit, 2<<20)
	}
	if _, err := ParseGatesFile([]byte("SCRO_PROXY_GATE_AWS_BODY_PREVIEW_LIMIT=5MiB\n")); err == nil {
		t.Fatal("expected error for over-cap body preview limit in gates file")
	}
	// SCRO_PROXY_BODY_PREVIEW_LIMIT in env coexists cleanly with SCRO_PROXY_GATES_FILE.
	cfg, err := Parse([]string{
		"SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com",
		"SCRO_PROXY_GATES_FILE=/etc/scro/proxy-gate.env",
		"SCRO_PROXY_BODY_PREVIEW_LIMIT=256KiB",
	})
	if err != nil || cfg.BodyPreviewLimit != 256<<10 {
		t.Fatalf("global body preview limit with gates file: %+v %v", cfg, err)
	}
}
