package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"maps"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func validHash() string {
	return strings.Repeat("a", 64)
}

func testCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-cp-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func minimalUserData() map[string]any {
	return map[string]any{
		"scro_tenant_settings": 1,
		"tenant_id":            "tenant-1",
		"custody":              "plain",
		"names": map[string]any{
			"ui":    "app-t1.scro.example",
			"vault": "vault-t1.scro.example",
			"proxy": "proxy-t1.scro.example",
		},
		"port": 40001,
		"hosted_claim": map[string]any{
			"operation_id": "op-create-1",
			"claim_hash":   validHash(),
			"expires_at":   "2027-01-01T00:00:00Z",
		},
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseUserDataMinimalAndFull(t *testing.T) {
	s, err := ParseUserData(mustMarshal(t, minimalUserData()))
	if err != nil {
		t.Fatalf("minimal user_data failed: %v", err)
	}
	if s.TenantID != "tenant-1" || s.Names.Vault != "vault-t1.scro.example" || s.Port != 40001 {
		t.Fatalf("unexpected parsed settings: %+v", s)
	}
	env := s.FormatEnv()
	for _, want := range []string{
		"SCRO_PROXY_HOSTED_CLAIM='on'",
		"SCRO_PROXY_HOSTED_CLAIM_SOCKET='on'",
		"SCRO_PROXY_HOSTED_CLAIM_OPERATION='op-create-1'",
		"SCRO_PROXY_HOSTED_CLAIM_HASH='" + validHash() + "'",
		"SCRO_PROXY_HOSTED_CLAIM_EXPIRES_AT='2027-01-01T00:00:00Z'",
		"SCRO_VAULT_HOST='vault-t1.scro.example'",
		"SCRO_UI_HOST='app-t1.scro.example'",
	} {
		if !strings.Contains(env, want) {
			t.Errorf("FormatEnv missing %s:\n%s", want, env)
		}
	}

	full := minimalUserData()
	full["tenant_incarnation"] = "inc-0123456789abcdef0123456789abcdef"
	full["router_vpc_addrs"] = []string{"10.10.0.2", "10.10.0.3"}
	full["vpc_bind_addr"] = "10.10.0.25"
	full["claim_relay_port"] = 8443
	full["control_plane_ca_pem"] = testCAPEM(t)
	full["acme"] = map[string]any{
		"ca_url":    "https://acme-staging-v02.api.letsencrypt.org/directory",
		"dns01_url": "https://cp.internal.example/v1/acme-dns01",
		"email":     "ops@example.com",
	}
	sf, err := ParseUserData(mustMarshal(t, full))
	if err != nil {
		t.Fatalf("full user_data failed: %v", err)
	}
	if sf.TenantIncarnation != "inc-0123456789abcdef0123456789abcdef" {
		t.Fatalf("missing tenant_incarnation: %+v", sf)
	}
	if !strings.Contains(sf.FormatEnv(), "SCRO_TENANT_INCARNATION='inc-0123456789abcdef0123456789abcdef'") {
		t.Fatalf("missing SCRO_TENANT_INCARNATION in env:\n%s", sf.FormatEnv())
	}
	if !strings.Contains(sf.FormatEnv(), "SCRO_HAS_CONTROL_PLANE_CA='1'") {
		t.Fatalf("missing SCRO_HAS_CONTROL_PLANE_CA in env")
	}
	wantDigest, err := sf.SettingsSHA256()
	if err != nil || len(wantDigest) != 64 || strings.ToLower(wantDigest) != wantDigest {
		t.Fatalf("SettingsSHA256() = %q err=%v, want lowercase 64-hex", wantDigest, err)
	}
	if !strings.Contains(sf.FormatEnv(), "SCRO_SETTINGS_SHA256='"+wantDigest+"'") {
		t.Fatalf("missing SCRO_SETTINGS_SHA256 in env:\n%s", sf.FormatEnv())
	}
	// Changing any security-relevant field changes the canonical digest.
	changed := sf
	changed.Port++
	otherDigest, err := changed.SettingsSHA256()
	if err != nil || otherDigest == wantDigest {
		t.Fatalf("SettingsSHA256 did not change when port changed: %q vs %q err=%v", otherDigest, wantDigest, err)
	}
	// ClaimRelayPort=0 normalizes to DefaultClaimRelayPort (8443).
	minDefault, err := ParseUserData(mustMarshal(t, minimalUserData()))
	if err != nil {
		t.Fatal(err)
	}
	minExplicit := minDefault
	minExplicit.ClaimRelayPort = DefaultClaimRelayPort
	d1, err := minDefault.SettingsSHA256()
	if err != nil {
		t.Fatal(err)
	}
	d2, err := minExplicit.SettingsSHA256()
	if err != nil || d1 != d2 {
		t.Fatalf("expected default claim_relay_port 0 and %d to hash identically: %q vs %q err=%v", DefaultClaimRelayPort, d1, d2, err)
	}

	single := minimalUserData()
	single["router_vpc_addrs"] = []string{"10.10.0.2"}
	ss, err := ParseUserData(mustMarshal(t, single))
	if err != nil {
		t.Fatalf("single router_vpc_addrs user_data failed: %v", err)
	}
	if !strings.Contains(ss.FormatEnv(), "SCRO_ROUTER_VPC_ADDRS='10.10.0.2'") {
		t.Fatalf("missing single SCRO_ROUTER_VPC_ADDRS in env:\n%s", ss.FormatEnv())
	}
}

// The digests are the SHA-256 of JSON.stringify output for the canonical object,
// so they fail when the Go encoding drifts from what a JavaScript verifier hashes.
func TestSettingsSHA256BindsTenantIncarnation(t *testing.T) {
	seen := make(map[string]string)
	for _, tc := range []struct{ incarnation, want string }{
		{"", "02d74888102e2efd95f06359e62f2cf9aa3be1f2bce227cc1d925e469a6e596b"},
		{"inc-1", "9a4c1d012302fc6d4c91fcb3a215160640137eaac13b6ede458246da7dd186e0"},
		{"inc-2", "f26e6cc76623d6c498df3018aa1fb7ec5987baeeb28e5ab41a60407105e4bef9"},
	} {
		raw := minimalUserData()
		if tc.incarnation != "" {
			raw["tenant_incarnation"] = tc.incarnation
		}
		s, err := ParseUserData(mustMarshal(t, raw))
		if err != nil {
			t.Fatalf("incarnation %q: %v", tc.incarnation, err)
		}
		got, err := s.SettingsSHA256()
		if err != nil || got != tc.want {
			t.Errorf("incarnation %q: SettingsSHA256() = %q err=%v, want %q", tc.incarnation, got, err, tc.want)
		}
		if other, dup := seen[got]; dup {
			t.Errorf("incarnations %q and %q share digest %q", other, tc.incarnation, got)
		}
		seen[got] = tc.incarnation
	}
}

// Changing any one setting except the schema version must change the digest. The
// test fails for a new setting until it has a case here.
func TestSettingsSHA256CoversEverySetting(t *testing.T) {
	ca := testCAPEM(t)
	base := func() *Settings {
		return &Settings{
			SchemaVersion:     1,
			TenantID:          "tenant-1",
			TenantIncarnation: "inc-1",
			Custody:           "plain",
			Names:             Names{UI: "app-t1.scro.example", Vault: "vault-t1.scro.example", Proxy: "proxy-t1.scro.example"},
			Port:              40001,
			HostedClaim:       HostedClaim{OperationID: "op-1", ClaimHash: validHash(), ExpiresAt: "2027-01-01T00:00:00Z"},
			RouterVPCAddrs:    []string{"10.10.0.2", "10.10.0.3"},
			VPCBindAddr:       "10.10.0.25",
			ClaimRelayPort:    8444,
			ControlPlaneCAPEM: ca,
			ACME:              &ACME{CAURL: "https://ca.example/dir", DNS01URL: "https://dns.example/v1", Email: "ops@example.com"},
		}
	}
	changes := map[string]func(*Settings){
		"tenant_id":                 func(s *Settings) { s.TenantID = "tenant-2" },
		"tenant_incarnation":        func(s *Settings) { s.TenantIncarnation = "inc-2" },
		"custody":                   func(s *Settings) { s.Custody = "attested" },
		"names.ui":                  func(s *Settings) { s.Names.UI = "app-t2.scro.example" },
		"names.vault":               func(s *Settings) { s.Names.Vault = "vault-t2.scro.example" },
		"names.proxy":               func(s *Settings) { s.Names.Proxy = "proxy-t2.scro.example" },
		"port":                      func(s *Settings) { s.Port = 40002 },
		"hosted_claim.operation_id": func(s *Settings) { s.HostedClaim.OperationID = "op-2" },
		"hosted_claim.claim_hash":   func(s *Settings) { s.HostedClaim.ClaimHash = strings.Repeat("b", 64) },
		"hosted_claim.expires_at":   func(s *Settings) { s.HostedClaim.ExpiresAt = "2027-01-02T00:00:00Z" },
		"router_vpc_addrs":          func(s *Settings) { s.RouterVPCAddrs = []string{"10.10.0.2", "10.10.0.4"} },
		"vpc_bind_addr":             func(s *Settings) { s.VPCBindAddr = "10.10.0.26" },
		"claim_relay_port":          func(s *Settings) { s.ClaimRelayPort = 8445 },
		"control_plane_ca_pem":      func(s *Settings) { s.ControlPlaneCAPEM = testCAPEM(t) },
		"acme.ca_url":               func(s *Settings) { s.ACME.CAURL = "https://ca2.example/dir" },
		"acme.dns01_url":            func(s *Settings) { s.ACME.DNS01URL = "https://dns2.example/v1" },
		"acme.email":                func(s *Settings) { s.ACME.Email = "ops2@example.com" },
	}

	var leaves func(typ reflect.Type, prefix string) []string
	leaves = func(typ reflect.Type, prefix string) []string {
		var out []string
		for i := range typ.NumField() {
			field := typ.Field(i)
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			sub := field.Type
			if sub.Kind() == reflect.Pointer {
				sub = sub.Elem()
			}
			if sub.Kind() == reflect.Struct {
				out = append(out, leaves(sub, prefix+name+".")...)
			} else {
				out = append(out, prefix+name)
			}
		}
		return out
	}
	settings := slices.DeleteFunc(leaves(reflect.TypeFor[Settings](), ""), func(p string) bool { return p == "scro_tenant_settings" })
	slices.Sort(settings)
	if cases := slices.Sorted(maps.Keys(changes)); !slices.Equal(cases, settings) {
		t.Fatalf("cases = %v, want one for each setting %v", cases, settings)
	}

	want, err := base().SettingsSHA256()
	if err != nil {
		t.Fatal(err)
	}
	for path, change := range changes {
		s := base()
		change(s)
		got, err := s.SettingsSHA256()
		if err != nil {
			t.Errorf("%s: %v", path, err)
		} else if got == want {
			t.Errorf("changing only %s kept the digest", path)
		}
	}
}

func TestParseUserDataRejectsMalformed(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"wrong schema version", func(m map[string]any) { m["scro_tenant_settings"] = 2 }},
		{"bad tenant_id uppercase", func(m map[string]any) { m["tenant_id"] = "Tenant-1" }},
		{"bad tenant_incarnation", func(m map[string]any) { m["tenant_incarnation"] = "bad/inc" }},
		{"bad custody", func(m map[string]any) { m["custody"] = "magic" }},
		{"bad ui host scheme", func(m map[string]any) { m["names"].(map[string]any)["ui"] = "https://app.example" }},
		{"duplicate names", func(m map[string]any) { m["names"].(map[string]any)["ui"] = "vault-t1.scro.example" }},
		{"port 80 rejected", func(m map[string]any) { m["port"] = 80 }},
		{"port 443 rejected", func(m map[string]any) { m["port"] = 443 }},
		{"port overflow", func(m map[string]any) { m["port"] = 70000 }},
		{"zero claim hash", func(m map[string]any) { m["hosted_claim"].(map[string]any)["claim_hash"] = strings.Repeat("0", 64) }},
		{"short claim hash", func(m map[string]any) { m["hosted_claim"].(map[string]any)["claim_hash"] = "abcd" }},
		{"bad operation_id", func(m map[string]any) { m["hosted_claim"].(map[string]any)["operation_id"] = "op;rm -rf /" }},
		{"bad expires_at", func(m map[string]any) { m["hosted_claim"].(map[string]any)["expires_at"] = "tomorrow" }},
		{"unknown top field", func(m map[string]any) { m["extra"] = "nope" }},
		{"three router addrs", func(m map[string]any) { m["router_vpc_addrs"] = []string{"10.10.0.2", "10.10.0.3", "10.10.0.4"} }},
		{"single public router addr", func(m map[string]any) { m["router_vpc_addrs"] = []string{"203.0.113.1"} }},
		{"public router addr", func(m map[string]any) { m["router_vpc_addrs"] = []string{"203.0.113.1", "10.10.0.3"} }},
		{"duplicate router addr", func(m map[string]any) { m["router_vpc_addrs"] = []string{"10.10.0.2", "10.10.0.2"} }},
		{"cidr router addr", func(m map[string]any) { m["router_vpc_addrs"] = []string{"0.0.0.0/0", "10.10.0.3"} }},
		{"public vpc_bind_addr", func(m map[string]any) { m["vpc_bind_addr"] = "203.0.113.10" }},
		{"wildcard vpc_bind_addr", func(m map[string]any) { m["vpc_bind_addr"] = "0.0.0.0" }},
		{"bad relay port", func(m map[string]any) { m["claim_relay_port"] = 80 }},
		{"bad ca pem", func(m map[string]any) { m["control_plane_ca_pem"] = "not-a-pem" }},
		{"http acme ca rejected", func(m map[string]any) { m["acme"] = map[string]any{"ca_url": "http://acme.example"} }},
		{"public http dns01 rejected", func(m map[string]any) { m["acme"] = map[string]any{"dns01_url": "http://203.0.113.5/hook"} }},
		{"bad acme email", func(m map[string]any) { m["acme"] = map[string]any{"email": "not-an-email"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := minimalUserData()
			tc.mutate(m)
			if _, err := ParseUserData(mustMarshal(t, m)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
	if _, err := ParseUserData(nil); err == nil {
		t.Fatal("expected error for empty input")
	}
	if _, err := ParseUserData(append(mustMarshal(t, minimalUserData()), []byte(` {"trailing":1}`)...)); err == nil {
		t.Fatal("expected error for trailing JSON")
	}
}

func TestRenderCaddyfile(t *testing.T) {
	m := minimalUserData()
	_, err := RenderCaddyfile(mustParse(t, m))
	if err == nil {
		t.Fatal("expected error when router_vpc_addrs is omitted")
	}
	m["router_vpc_addrs"] = []string{"10.20.0.11", "10.20.0.12"}
	m["acme"] = map[string]any{"ca_url": "https://acme-staging-v02.api.letsencrypt.org/directory"}
	cf, err := RenderCaddyfile(mustParse(t, m))
	if err != nil {
		t.Fatalf("RenderCaddyfile failed: %v", err)
	}
	for _, want := range []string{
		"admin off",
		"auto_https disable_redirects",
		"acme_ca https://acme-staging-v02.api.letsencrypt.org/directory",
		"servers :443 {",
		"protocols h1 h2",
		"servers :80 {",
		"protocols h1\n",
		"proxy_protocol {",
		"allow 10.20.0.11/32 10.20.0.12/32",
		"fallback_policy reject",
		"http://app-t1.scro.example, http://vault-t1.scro.example {",
		"redir https://{host}{uri} 308",
		"https://app-t1.scro.example {",
		"reverse_proxy 127.0.0.1:3000 {",
		"https://vault-t1.scro.example {",
		"reverse_proxy 127.0.0.1:8081 {",
	} {
		if !strings.Contains(cf, want) {
			t.Errorf("Caddyfile missing %q:\n%s", want, cf)
		}
	}
	// The :80 server block must not carry a tls listener wrapper.
	httpBlock := cf[strings.Index(cf, "servers :80 {"):]
	httpBlock = httpBlock[:strings.Index(httpBlock, "\n\t}\n}")]
	if strings.Contains(httpBlock, "\n\t\t\ttls\n") {
		t.Errorf(":80 server block must not include tls wrapper:\n%s", httpBlock)
	}
	for _, forbid := range []string{"0.0.0.0/0", "h3", "\n\tlog "} {
		if strings.Contains(cf, forbid) {
			t.Errorf("Caddyfile unexpectedly contains %q:\n%s", forbid, cf)
		}
	}

	ms := minimalUserData()
	ms["router_vpc_addrs"] = []string{"10.20.0.11"}
	cfs, err := RenderCaddyfile(mustParse(t, ms))
	if err != nil {
		t.Fatalf("RenderCaddyfile single router failed: %v", err)
	}
	if got := strings.Count(cfs, "allow 10.20.0.11/32\n"); got != 2 {
		t.Errorf("single-router Caddyfile expected 2 exact allow lines (:443 and :80), got %d:\n%s", got, cfs)
	}
	if strings.Contains(cfs, "0.0.0.0/0") {
		t.Errorf("single-router Caddyfile unexpectedly contains 0.0.0.0/0:\n%s", cfs)
	}
}

func mustParse(t *testing.T, m map[string]any) Settings {
	t.Helper()
	s, err := ParseUserData(mustMarshal(t, m))
	if err != nil {
		t.Fatal(err)
	}
	return s
}
