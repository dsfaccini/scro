package config

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func extractInitFunc(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "rootfs", "sbin", "scro-init"))
	if err != nil {
		t.Fatalf("read scro-init: %v", err)
	}
	text := string(raw)
	start := strings.Index(text, name+"() {")
	if start < 0 {
		t.Fatalf("%s() not found in scro-init", name)
	}
	end := strings.Index(text[start:], "\n}\n")
	if end < 0 {
		t.Fatalf("end of %s() not found in scro-init", name)
	}
	return text[start : start+end+2]
}

func extractRunProxy(t *testing.T) string {
	t.Helper()
	return extractInitFunc(t, "run_proxy")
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
	script.WriteString("SCRO_SETTINGS_SHA256=''\n")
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
			"SCRO_PROXY_HOSTED_CLAIM_SOCKET_PATH",
			"SCRO_PROXY_ATTESTATION_SETTINGS_SHA256",
			"SCRO_PROXY_ATTESTATION_VAULT_CERT",
			"SCRO_PROXY_ATTESTATION_UI_CERT",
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
			"SCRO_SETTINGS_SHA256":    strings.Repeat("a", 64),
		})
		want := map[string]string{
			"SCRO_PROXY_PROXY_PORT":                  "20001",
			"SCRO_PROXY_PROXY_HOSTS":                 "t1-proxy.example.test",
			"SCRO_PROXY_SELF_ADDRS":                  "203.0.113.10,10.98.0.25",
			"SCRO_PROXY_HOSTED_CLAIM_SOCKET_PATH":    "/run/scro-claim/claim.sock",
			"SCRO_PROXY_ATTESTATION_SETTINGS_SHA256": strings.Repeat("a", 64),
			"SCRO_PROXY_ATTESTATION_VAULT_CERT":      "/run/scro-tls-public/vault.crt",
			"SCRO_PROXY_ATTESTATION_UI_CERT":         "/run/scro-tls-public/ui.crt",
			"SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2":   "on",
			"SCRO_PROXY_TRUSTED_ROUTERS":             "10.98.0.10,10.98.0.11",
			"SCRO_PROXY_VAULT_ORIGIN":                "https://t1-vault.example.test",
			"SCRO_PROXY_UI_ORIGIN":                   "https://t1-ui.example.test",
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

	t.Run("passes attestation cert chain env pair only when both files are non-empty", func(t *testing.T) {
		certDir, err := os.MkdirTemp("", "scro-init-certs-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(certDir) })
		inter := filepath.Join(certDir, "asvk.der")
		root := filepath.Join(certDir, "ark.der")
		if err := os.WriteFile(inter, []byte("inter"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(root, []byte("root"), 0o644); err != nil {
			t.Fatal(err)
		}
		got := runProxyEnv(t, fn, map[string]string{
			"SCRO_ATTESTATION_INTERMEDIATE": inter,
			"SCRO_ATTESTATION_ROOT":         root,
		})
		if got["SCRO_PROXY_ATTESTATION_INTERMEDIATE"] != inter || got["SCRO_PROXY_ATTESTATION_ROOT"] != root {
			t.Fatalf("attestation env pair = (%q, %q), want (%q, %q)",
				got["SCRO_PROXY_ATTESTATION_INTERMEDIATE"], got["SCRO_PROXY_ATTESTATION_ROOT"], inter, root)
		}

		missing := runProxyEnv(t, fn, map[string]string{
			"SCRO_ATTESTATION_INTERMEDIATE": inter,
			"SCRO_ATTESTATION_ROOT":         filepath.Join(certDir, "absent.der"),
		})
		if _, ok := missing["SCRO_PROXY_ATTESTATION_INTERMEDIATE"]; ok {
			t.Fatalf("unexpected SCRO_PROXY_ATTESTATION_INTERMEDIATE when root is absent")
		}
		if _, ok := missing["SCRO_PROXY_ATTESTATION_ROOT"]; ok {
			t.Fatalf("unexpected SCRO_PROXY_ATTESTATION_ROOT when root is absent")
		}
	})
}

func TestScroInitDeriveVPCBindAddr(t *testing.T) {
	fn := extractInitFunc(t, "derive_vpc_bind_addr")
	run := func(nics, pub, routers string) string {
		t.Helper()
		script := "set -eu\nBB=''\n" + fn + "\nderive_vpc_bind_addr " +
			shellQuote(nics) + " " + shellQuote(pub) + " " + shellQuote(routers) + "\n"
		out, err := exec.Command("sh", "-c", script).CombinedOutput()
		if err != nil {
			t.Fatalf("derive_vpc_bind_addr failed: %v\n%s", err, out)
		}
		return strings.TrimSpace(string(out))
	}

	cases := []struct {
		name    string
		nics    string
		pub     string
		routers string
		want    string
	}{
		{"dual-nic public + matching /24", "eth0=203.0.113.10 eth1=10.98.0.25", "203.0.113.10", "10.98.0.10,10.98.0.11", "10.98.0.25"},
		{"dual-nic public + different /24 fails closed", "eth0=203.0.113.10 eth1=10.98.1.25", "203.0.113.10", "10.98.0.10", ""},
		{"dual-nic ambiguous /24 fails closed", "eth0=10.98.0.20 eth1=10.98.0.25", "203.0.113.10", "10.98.0.10", ""},
		{"single-nic private VPC same /24", "ens5=172.31.12.40", "172.31.12.40", "172.31.12.10", "172.31.12.40"},
		{"single-nic private VPC cross /24 subnet", "ens5=172.31.32.40", "172.31.32.40", "172.31.16.10", "172.31.32.40"},
		{"single-nic public IP fails closed", "eth0=203.0.113.10", "203.0.113.10", "10.98.0.10", ""},
		{"non-private router fails closed", "ens5=172.31.12.40", "172.31.12.40", "203.0.113.1", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := run(tc.nics, tc.pub, tc.routers); got != tc.want {
				t.Fatalf("derive_vpc_bind_addr(%q, %q, %q) = %q, want %q", tc.nics, tc.pub, tc.routers, got, tc.want)
			}
		})
	}
}

func TestBundledAMDMilanCerts(t *testing.T) {
	checks := []struct {
		file   string
		cn     string
		sha256 string
	}{
		{"amd-milan-asvk.der", "SEV-VLEK-Milan", "c5e081f59b7efab1fe2f8b505e159704e72f29cab7ef7cf628a05a42439082f5"},
		{"amd-milan-ark.der", "ARK-Milan", "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd"},
	}
	parsed := make([]*x509.Certificate, 0, len(checks))
	for _, c := range checks {
		raw, err := os.ReadFile(filepath.Join("..", "..", "rootfs", "etc", "scro", c.file))
		if err != nil {
			t.Fatalf("read %s: %v", c.file, err)
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != c.sha256 {
			t.Fatalf("%s sha256 = %s, want %s", c.file, got, c.sha256)
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatalf("parse %s: %v", c.file, err)
		}
		if !bytes.Equal(cert.Raw, raw) {
			t.Fatalf("%s is not canonical DER", c.file)
		}
		if cert.Subject.CommonName != c.cn {
			t.Fatalf("%s CN = %q, want %q", c.file, cert.Subject.CommonName, c.cn)
		}
		parsed = append(parsed, cert)
	}
	if err := parsed[0].CheckSignatureFrom(parsed[1]); err != nil {
		t.Fatalf("ASVK signature check against ARK failed: %v", err)
	}
	if err := parsed[1].CheckSignatureFrom(parsed[1]); err != nil {
		t.Fatalf("ARK self-signature check failed: %v", err)
	}
}

func TestScroInitNonRootCaddyAndRelay(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "rootfs", "sbin", "scro-init"))
	if err != nil {
		t.Fatalf("read scro-init: %v", err)
	}
	script := string(raw)

	runCaddy := extractInitFunc(t, "run_caddy")
	for _, want := range []string{
		"/usr/bin/setpriv",
		"--reuid=scro-caddy",
		"--regid=scro-caddy",
		"--clear-groups",
		"--inh-caps=+net_bind_service",
		"--ambient-caps=+net_bind_service",
		"--bounding-set=-all,+net_bind_service",
		"--no-new-privs",
		"/usr/local/bin/caddy run --config /run/Caddyfile --adapter caddyfile",
	} {
		if !strings.Contains(runCaddy, want) {
			t.Errorf("run_caddy missing %q:\n%s", want, runCaddy)
		}
	}

	runRelay := extractInitFunc(t, "run_claim_relay")
	for _, want := range []string{
		"/usr/bin/setpriv",
		"--reuid=scro-relay",
		"--regid=scro-relay",
		"--clear-groups",
		"--bounding-set=-all",
		"--no-new-privs",
		"--socket /run/scro-claim/claim.sock",
		"--client-ca /data/relay/client-ca.pem",
		"--cert /data/relay/server.crt",
		"--key /data/relay/server.key",
		"--caddy-cert-dir /data/relay/vault-fallback/synced",
	} {
		if !strings.Contains(runRelay, want) {
			t.Errorf("run_claim_relay missing %q:\n%s", want, runRelay)
		}
	}
	for _, forbidden := range []string{
		"net_bind_service",
		"ambient-caps",
		"/data/proxy/claim.sock",
		"--caddy-cert-dir /data/caddy",
	} {
		if strings.Contains(runRelay, forbidden) {
			t.Errorf("run_claim_relay must not contain %q:\n%s", forbidden, runRelay)
		}
	}

	for _, want := range []string{
		"$BB chown scro-proxy:scro-proxy /data/proxy",
		"$BB chown node:node /data/gate",
		"$BB chown scro-caddy:scro-caddy /data/caddy /data/caddy/data /data/caddy/config",
		"$BB chown root:scro-relay /data/relay",
		"$BB chown root:root /data/log",
		"$BB chown scro-proxy:scro-relay /run/scro-claim",
		"$BB chown root:scro-proxy /run/scro-tls-public",
		"$BB chmod 0700 /data/proxy /data/gate /data/caddy /data/caddy/data /data/caddy/config /data/log",
		"$BB chmod 0750 /data/relay /run/scro-tls-public",
		"$BB chmod 2750 /run/scro-claim",
		"$BB chown root:scro-relay /data/relay/client-ca.pem",
		"$BB chmod 0640 /data/relay/client-ca.pem",
		"$BB chown root:scro-caddy /run/Caddyfile",
		"$BB chmod 0640 /run/Caddyfile",
		"$BB chmod 0400 /data/seam-secret",
		"$BB chown root:scro-proxy /dev/sev-guest",
		"$BB chmod 0640 /dev/sev-guest",
		"$BB chown root:root /dev/tpmrm0",
		"$BB chmod 0600 /dev/tpmrm0",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("scro-init missing permission line %q", want)
		}
	}
}
