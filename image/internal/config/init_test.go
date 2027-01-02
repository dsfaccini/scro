package config

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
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
	// Skip heredoc bodies so a nested function's closing brace inside a heredoc does not end the outer function.
	lines := strings.Split(text[start:], "\n")
	heredocEnd := ""
	for i := 1; i < len(lines); i++ {
		line := lines[i]
		if heredocEnd != "" {
			if line == heredocEnd {
				heredocEnd = ""
			}
			continue
		}
		if idx := strings.Index(line, "<<"); idx >= 0 {
			delim := strings.TrimSpace(line[idx+2:])
			delim = strings.Trim(delim, "'\"")
			if delim != "" && !strings.ContainsAny(delim, " \t") {
				heredocEnd = delim
			}
		}
		if line == "}" {
			return strings.Join(lines[:i+1], "\n")
		}
	}
	t.Fatalf("end of %s() not found in scro-init", name)
	return ""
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

func TestScroInitBootReportGatingAndNoSync(t *testing.T) {
	writeFn := extractInitFunc(t, "write_boot_report")
	mainFn := extractInitFunc(t, "run_main_loop")

	t.Run("boot-report script contains no sync call", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "boot-report.sh")
		stub := filepath.Join(dir, "stub-bb")
		if err := os.WriteFile(stub, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		script := "set -eu\n" +
			"BB=" + shellQuote(stub) + "\n" +
			"RELEASE=v0.0.0-test\nmode=uefi\nnet=dhcp\nip=10.0.2.15\ndata=new\nverity=abc\n" +
			writeFn + "\nwrite_boot_report " + shellQuote(target) + "\n"
		if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("write_boot_report failed: %v\n%s", err, out)
		}
		raw, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("read boot-report.sh: %v", err)
		}
		if strings.Contains(string(raw), "sync") {
			t.Fatalf("boot-report.sh must not contain sync:\n%s", raw)
		}
	})

	runMain := func(t *testing.T, userdataPresent string) (calls []string, reportScript string) {
		t.Helper()
		dir := t.TempDir()
		logFile := filepath.Join(dir, "bb.log")
		reportPath := filepath.Join(dir, "boot-report.sh")
		stub := filepath.Join(dir, "stub-bb")
		stubSrc := "#!/bin/sh\n" +
			"printf '%s\\n' \"$*\" >> " + shellQuote(logFile) + "\n" +
			"case \"$1\" in nc) exit 1 ;; *) exit 0 ;; esac\n"
		if err := os.WriteFile(stub, []byte(stubSrc), 0o755); err != nil {
			t.Fatal(err)
		}
		customMain := strings.ReplaceAll(mainFn, "/run/boot-report.sh", shellQuote(reportPath))
		customMain = strings.ReplaceAll(customMain, "-lt 120", "-lt 1")
		customMain = strings.ReplaceAll(customMain, "$BB sleep 3600", "stop_loop 3600")
		customMain = strings.ReplaceAll(customMain, "|| $BB sleep 1", "|| stop_loop 1")
		script := "set -eu\n" +
			"BB=" + shellQuote(stub) + "\n" +
			"RELEASE=v0.0.0-test\nmode=uefi\nnet=dhcp\nip=10.0.2.15\ndata=new\nverity=abc\n" +
			"SCRO_USERDATA_PRESENT=" + shellQuote(userdataPresent) + "\n" +
			"say() { :; }\n" +
			"stop_loop() { printf 'sleep %s\\n' \"$*\" >> " + shellQuote(logFile) + "; exit 0; }\n" +
			writeFn + "\n" + customMain + "\nrun_main_loop\n"
		if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("run_main_loop failed: %v\n%s", err, out)
		}
		rawLog, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatalf("read bb log: %v", err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(rawLog)), "\n") {
			if line != "" {
				calls = append(calls, line)
			}
		}
		if b, err := os.ReadFile(reportPath); err == nil {
			reportScript = string(b)
		}
		return calls, reportScript
	}

	t.Run("hosted mode disables :8090 boot report", func(t *testing.T) {
		calls, reportScript := runMain(t, "1")
		if reportScript != "" {
			t.Fatalf("expected no boot-report.sh written when SCRO_USERDATA_PRESENT=1, got:\n%s", reportScript)
		}
		for _, c := range calls {
			if strings.Contains(c, "nc ") || strings.Contains(c, "8090") || strings.Contains(c, "sync") {
				t.Fatalf("hosted mode must not start :8090 or call sync, got call %q (all: %v)", c, calls)
			}
		}
		if len(calls) != 1 || calls[0] != "sleep 3600" {
			t.Fatalf("hosted mode calls = %v, want [sleep 3600]", calls)
		}
	})

	t.Run("placeholder mode syncs once and starts :8090 boot report", func(t *testing.T) {
		calls, reportScript := runMain(t, "0")
		if reportScript == "" {
			t.Fatalf("expected boot-report.sh written when SCRO_USERDATA_PRESENT=0")
		}
		if strings.Contains(reportScript, "sync") {
			t.Fatalf("boot-report.sh must not contain sync:\n%s", reportScript)
		}
		var sawSync, sawNC int
		syncIdx, ncIdx := -1, -1
		for i, c := range calls {
			if c == "sync" {
				sawSync++
				syncIdx = i
			}
			if strings.HasPrefix(c, "nc -l -p 8090 -e ") {
				sawNC++
				ncIdx = i
			}
		}
		if sawSync != 1 || sawNC != 1 || syncIdx > ncIdx {
			t.Fatalf("placeholder mode calls = %v, want exactly 1 sync before 1 nc on 8090", calls)
		}
	})
}

// extractForModuleList parses the module tokens from a POSIX shell
// `for m in ...; do <bodyNeedle> ... done` loop, ignoring `#` comment lines
// and joining `\` line continuations so comments cannot cause false passes.
func extractForModuleList(script, bodyNeedle string) ([]string, error) {
	lines := strings.Split(script, "\n")
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, "for m in ") {
			continue
		}
		var header strings.Builder
		j := i
		for ; j < len(lines); j++ {
			part := strings.TrimSpace(lines[j])
			if strings.HasPrefix(part, "#") {
				continue
			}
			cont := strings.HasSuffix(part, `\`)
			part = strings.TrimSpace(strings.TrimSuffix(part, `\`))
			if header.Len() > 0 && part != "" {
				header.WriteByte(' ')
			}
			header.WriteString(part)
			if !cont {
				break
			}
		}
		hdr := header.String()
		if !strings.HasSuffix(hdr, "; do") {
			continue
		}
		var body strings.Builder
		foundDone := false
		for k := j + 1; k < len(lines); k++ {
			bl := strings.TrimSpace(lines[k])
			if strings.HasPrefix(bl, "#") {
				continue
			}
			if bl == "done" {
				foundDone = true
				break
			}
			body.WriteString(bl)
			body.WriteByte('\n')
		}
		if !foundDone || !strings.Contains(body.String(), bodyNeedle) {
			continue
		}
		modStr := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(hdr, "for m in "), "; do"))
		return strings.Fields(modStr), nil
	}
	return nil, fmt.Errorf("module loop with body %q not found", bodyNeedle)
}

func TestInitrdSevGuestCryptoModules(t *testing.T) {
	// Guard against comment-only false passes.
	commentOnly := "# sev-guest gcm ghash_generic ghash_clmulni_intel aesni_intel\nfor m in ext4; do\n  copy_mod \"$m\"\ndone\n"
	gotCommentOnly, err := extractForModuleList(commentOnly, `copy_mod "$m"`)
	if err != nil {
		t.Fatalf("extractForModuleList(commentOnly): %v", err)
	}
	if len(gotCommentOnly) != 1 || gotCommentOnly[0] != "ext4" {
		t.Fatalf("comment leaked into parsed module list: %v", gotCommentOnly)
	}

	buildRaw, err := os.ReadFile(filepath.Join("..", "..", "build.sh"))
	if err != nil {
		t.Fatalf("read image/build.sh: %v", err)
	}
	initRaw, err := os.ReadFile(filepath.Join("..", "..", "initrd", "init"))
	if err != nil {
		t.Fatalf("read image/initrd/init: %v", err)
	}

	buildMods, err := extractForModuleList(string(buildRaw), `copy_mod "$m"`)
	if err != nil {
		t.Fatalf("parse image/build.sh: %v", err)
	}
	initMods, err := extractForModuleList(string(initRaw), `modprobe "$m"`)
	if err != nil {
		t.Fatalf("parse image/initrd/init: %v", err)
	}

	indexUnique := func(label string, mods []string) map[string]int {
		t.Helper()
		pos := make(map[string]int, len(mods))
		for i, m := range mods {
			if prev, dup := pos[m]; dup {
				t.Errorf("%s lists module %q more than once (indices %d and %d)", label, m, prev, i)
				continue
			}
			pos[m] = i
		}
		return pos
	}

	buildPos := indexUnique("image/build.sh", buildMods)
	initPos := indexUnique("image/initrd/init", initMods)

	prereqs := []string{"aesni_intel", "ghash_generic", "ghash_clmulni_intel", "gcm"}
	for _, mod := range append(append([]string{}, prereqs...), "sev-guest") {
		if _, ok := buildPos[mod]; !ok {
			t.Errorf("image/build.sh copy_mod loop missing initrd kernel module %q (got %v)", mod, buildMods)
		}
	}

	sevIdx, ok := initPos["sev-guest"]
	if !ok {
		t.Fatalf("sev-guest not found in image/initrd/init modprobe loop: %v", initMods)
	}
	for _, prereq := range prereqs {
		idx, ok := initPos[prereq]
		if !ok {
			t.Errorf("image/initrd/init modprobe loop missing crypto prerequisite %q before sev-guest", prereq)
			continue
		}
		if idx >= sevIdx {
			t.Errorf("image/initrd/init loads %q at index %d, must precede sev-guest at index %d", prereq, idx, sevIdx)
		}
	}
}

func TestScroInitRunGateDisablesUpdateCheck(t *testing.T) {
	fn := extractInitFunc(t, "run_gate")
	dir, err := os.MkdirTemp("", "scro-init-gate-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	stub := filepath.Join(dir, "stub-bb")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\n/usr/bin/env\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Replace cd /app/apps/web with the temp dir so the stub executes in a local test environment.
	customFn := strings.Replace(fn, "cd /app/apps/web", "cd "+shellQuote(dir), 1)
	script := "set -eu\n" +
		"PATH=/usr/bin:/bin\n" +
		"BB=" + shellQuote(stub) + "\n" +
		"SEAM=test-seam-secret\n" +
		"VAULT_HOST=vault.scro.invalid\n" +
		"UI_HOST=app.scro.invalid\n" +
		customFn + "\nrun_gate\n"
	out, err := exec.Command("sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("run_gate failed: %v\n%s", err, out)
	}
	got := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			got[k] = v
		}
	}
	if got["SCRO_UPDATE_CHECK"] != "off" {
		t.Fatalf("SCRO_UPDATE_CHECK = %q, want off", got["SCRO_UPDATE_CHECK"])
	}
}
