package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func extractRunProxy(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "rootfs", "sbin", "scro-init"))
	if err != nil {
		t.Fatalf("read scro-init: %v", err)
	}
	text := string(raw)
	start := strings.Index(text, "run_proxy() {")
	if start < 0 {
		t.Fatal("run_proxy() not found in scro-init")
	}
	end := strings.Index(text[start:], "\n}\n")
	if end < 0 {
		t.Fatal("end of run_proxy() not found in scro-init")
	}
	return text[start : start+end+2]
}

func runProxyEnv(t *testing.T, fn string, vars map[string]string) map[string]string {
	t.Helper()
	// Avoid '=' in the stub path: t.TempDir() embeds the subtest name, and
	// env(1) treats any argument containing '=' as a variable assignment.
	dir, err := os.MkdirTemp("", "scro-init-stub-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	stub := filepath.Join(dir, "stub-bb")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\n/usr/bin/env\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var script strings.Builder
	script.WriteString("set -eu\n")
	script.WriteString("PATH=/usr/bin:/bin\n")
	script.WriteString("BB='" + stub + "'\n")
	script.WriteString("SEAM=test-seam-secret\n")
	script.WriteString("VAULT_HOST=vault.scro.invalid\n")
	script.WriteString("UI_HOST=app.scro.invalid\n")
	script.WriteString("SCRO_USERDATA_PRESENT=0\n")
	script.WriteString("SCRO_PROXY_HOST=''\n")
	script.WriteString("SCRO_TENANT_PORT=''\n")
	script.WriteString("SCRO_PROXY_HOSTED_CLAIM=off\n")
	script.WriteString("SCRO_PROXY_HOSTED_CLAIM_HASH=''\n")
	script.WriteString("SCRO_PROXY_HOSTED_CLAIM_OPERATION=''\n")
	script.WriteString("SCRO_PROXY_HOSTED_CLAIM_EXPIRES_AT=''\n")
	script.WriteString("SCRO_PROXY_HOSTED_CLAIM_SOCKET=off\n")
	script.WriteString("SCRO_ROUTER_VPC_ADDRS=''\n")
	script.WriteString("SCRO_VPC_BIND_ADDR=''\n")
	script.WriteString("ip=''\n")
	for k, v := range vars {
		script.WriteString(k + "=" + shellQuote(v) + "\n")
	}
	script.WriteString(fn + "\nrun_proxy\n")

	cmd := exec.Command("sh", "-c", script.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run_proxy failed: %v\n%s", err, out)
	}
	got := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		got[k] = v
	}
	return got
}

func TestScroInitRunProxyEnvMatrix(t *testing.T) {
	fn := extractRunProxy(t)

	t.Run("placeholder mode omits hosted port, proxy hosts, and router settings", func(t *testing.T) {
		got := runProxyEnv(t, fn, map[string]string{
			"ip":               "10.0.2.15",
			"SCRO_TENANT_PORT": "20001",
			"SCRO_PROXY_HOST":  "t1-proxy.example.test",
		})
		if got["SCRO_PROXY_SELF_ADDRS"] != "10.0.2.15" {
			t.Fatalf("SCRO_PROXY_SELF_ADDRS = %q, want 10.0.2.15", got["SCRO_PROXY_SELF_ADDRS"])
		}
		for _, omitted := range []string{
			"SCRO_PROXY_PROXY_PORT",
			"SCRO_PROXY_PROXY_HOSTS",
			"SCRO_PROXY_HOSTED_CLAIM",
			"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2",
			"SCRO_PROXY_TRUSTED_ROUTERS",
		} {
			if _, ok := got[omitted]; ok {
				t.Errorf("%s must be omitted when SCRO_USERDATA_PRESENT=0, got %q", omitted, got[omitted])
			}
		}
	})

	t.Run("hosted mode wires port, proxy host, self addrs, and trusted routers", func(t *testing.T) {
		got := runProxyEnv(t, fn, map[string]string{
			"SCRO_USERDATA_PRESENT":   "1",
			"VAULT_HOST":              "t1-vault.example.test",
			"UI_HOST":                 "t1-ui.example.test",
			"SCRO_PROXY_HOST":         "t1-proxy.example.test",
			"SCRO_TENANT_PORT":        "20001",
			"SCRO_ROUTER_VPC_ADDRS":   "10.98.0.10,10.98.0.11",
			"SCRO_VPC_BIND_ADDR":      "10.98.0.25",
			"ip":                      "203.0.113.10",
			"SCRO_PROXY_HOSTED_CLAIM": "on",
		})
		want := map[string]string{
			"SCRO_PROXY_PROXY_PORT":                "20001",
			"SCRO_PROXY_PROXY_HOSTS":               "t1-proxy.example.test",
			"SCRO_PROXY_SELF_ADDRS":                "203.0.113.10,10.98.0.25",
			"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2": "on",
			"SCRO_PROXY_TRUSTED_ROUTERS":           "10.98.0.10,10.98.0.11",
			"SCRO_PROXY_VAULT_ORIGIN":              "https://t1-vault.example.test",
			"SCRO_PROXY_UI_ORIGIN":                 "https://t1-ui.example.test",
		}
		for k, w := range want {
			if got[k] != w {
				t.Errorf("%s = %q, want %q", k, got[k], w)
			}
		}
	})

	t.Run("hosted mode wires single router address", func(t *testing.T) {
		got := runProxyEnv(t, fn, map[string]string{
			"SCRO_USERDATA_PRESENT": "1",
			"SCRO_ROUTER_VPC_ADDRS": "10.98.0.10",
			"SCRO_VPC_BIND_ADDR":    "10.98.0.25",
		})
		if got["SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2"] != "on" {
			t.Errorf("SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2 = %q, want on", got["SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2"])
		}
		if got["SCRO_PROXY_TRUSTED_ROUTERS"] != "10.98.0.10" {
			t.Errorf("SCRO_PROXY_TRUSTED_ROUTERS = %q, want 10.98.0.10", got["SCRO_PROXY_TRUSTED_ROUTERS"])
		}
	})

	t.Run("hosted mode with ip=none passes VPC bind addr alone", func(t *testing.T) {
		got := runProxyEnv(t, fn, map[string]string{
			"SCRO_USERDATA_PRESENT": "1",
			"ip":                    "none",
			"SCRO_VPC_BIND_ADDR":    "10.98.0.25",
			"SCRO_TENANT_PORT":      "20001",
			"SCRO_PROXY_HOST":       "t1-proxy.example.test",
		})
		if got["SCRO_PROXY_SELF_ADDRS"] != "10.98.0.25" {
			t.Fatalf("SCRO_PROXY_SELF_ADDRS = %q, want 10.98.0.25", got["SCRO_PROXY_SELF_ADDRS"])
		}
	})

	t.Run("hosted mode omits empty port and proxy host and skips duplicate self addr", func(t *testing.T) {
		got := runProxyEnv(t, fn, map[string]string{
			"SCRO_USERDATA_PRESENT": "1",
			"ip":                    "10.98.0.25",
			"SCRO_VPC_BIND_ADDR":    "10.98.0.25",
		})
		if got["SCRO_PROXY_SELF_ADDRS"] != "10.98.0.25" {
			t.Fatalf("SCRO_PROXY_SELF_ADDRS = %q, want 10.98.0.25", got["SCRO_PROXY_SELF_ADDRS"])
		}
		for _, omitted := range []string{"SCRO_PROXY_PROXY_PORT", "SCRO_PROXY_PROXY_HOSTS"} {
			if _, ok := got[omitted]; ok {
				t.Errorf("%s must be omitted when empty, got %q", omitted, got[omitted])
			}
		}
	})
}
