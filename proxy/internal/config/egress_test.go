package config

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestParseEgressIPsAccepts(t *testing.T) {
	t.Parallel()
	sixteen := make([]string, MaxEgressIPs)
	for i := range sixteen {
		sixteen[i] = fmt.Sprintf("8.8.8.%d", i)
	}
	for v, want := range map[string][]string{
		"":                                     nil,
		"8.8.4.4":                              {"8.8.4.4"},
		"8.8.4.4,2001:4860:4860::8844":         {"8.8.4.4", "2001:4860:4860::8844"},
		"8.8.4.0/24,2001:4860:4860::/64":       {"8.8.4.0/24", "2001:4860:4860::/64"},
		"8.8.4.4/32,2001:4860:4860::8844/128":  {"8.8.4.4/32", "2001:4860:4860::8844/128"},
		"9.255.255.255,11.0.0.0,100.128.0.0/9": {"9.255.255.255", "11.0.0.0", "100.128.0.0/9"},
		strings.Join(sixteen, ","):             sixteen,
	} {
		got, err := parseEgressIPs(v)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("parseEgressIPs(%q) = %v, %v; want %v", v, got, err, want)
		}
	}
}

func TestParseEgressIPsRefuses(t *testing.T) {
	t.Parallel()
	seventeen := make([]string, MaxEgressIPs+1)
	for i := range seventeen {
		seventeen[i] = fmt.Sprintf("8.8.8.%d", i)
	}
	cases := []string{
		// Malformed.
		"x", ",", "8.8.4.4,", ",8.8.4.4", "8.8.4", "8.8.4.4/33", "8.8.4.4/", "8.8.4.4:443", "https://8.8.4.4", "vault.example.com",
		// Spaces, control and HTML characters.
		" 8.8.4.4", "8.8.4.4 ", "8.8.4.4, 8.8.8.8", "8.8.4.4\n", "8.8.4.4\x00", "<b>8.8.4.4</b>", "8.8.4.4&",
		"2001:4860::1%eth0", "2001:4860::1%<script>", "2001:db8::1%eth0", "2606:4700::1%eth0", "2606:4700::1%eth0/64",
		// Not canonical.
		"08.8.4.4", "8.8.4.4/24", "8.8.4.0/024", "2001:4860:4860:0:0:0:0:8844", "2001:4860:4860::ABCD", "2001:4860:4860::1/64",
		// Repeated, and too many.
		"8.8.4.4,8.8.4.4", strings.Join(seventeen, ","),
		// Not public.
		"127.0.0.1", "::1", "0.0.0.0", "0.1.2.3", "::", "169.254.169.254", "fe80::1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1",
		"fc00::1", "fd00::1", "100.64.0.1", "100.127.255.255", "224.0.0.1", "ff02::1", "240.0.0.1", "255.255.255.255", "192.0.0.1", "192.88.99.1",
		"198.18.0.1", "198.19.255.255", "192.0.2.1", "198.51.100.1", "203.0.113.1", "::ffff:8.8.4.4", "::ffff:8.8.4.0/120", "64:ff9b::808:404",
		"4000::1", "2001::1", "2001:db8::1", "2002:808:404::1", "3fff::1",
		// Prefixes that reach past the public space.
		"0.0.0.0/0", "::/0", "8.0.0.0/5", "192.0.0.0/8", "2000::/3", "2001::/16", "3ffe::/15",
	}
	for _, v := range cases {
		if got, err := parseEgressIPs(v); err == nil {
			t.Errorf("parseEgressIPs(%q) = %v, want an error", v, got)
		}
	}
}

func TestParseReadsEgressIPs(t *testing.T) {
	t.Parallel()
	const origin = "SCRO_PROXY_VAULT_ORIGIN=https://vault.example.com"
	c, err := Parse([]string{origin, "SCRO_EGRESS_IPS=8.8.4.4,2001:4860:4860::8844"})
	if err != nil || !slices.Equal(c.EgressIPs, []string{"8.8.4.4", "2001:4860:4860::8844"}) {
		t.Fatalf("EgressIPs = %v, %v", c.EgressIPs, err)
	}
	if s := c.String(); strings.Contains(s, "8.8.4.4") {
		t.Errorf("String names an egress IP: %s", s)
	}
	_, err = Parse([]string{origin, "SCRO_EGRESS_IPS=10.66.77.88"})
	if err == nil || !strings.Contains(err.Error(), "SCRO_EGRESS_IPS") || strings.Contains(err.Error(), "10.66.77.88") {
		t.Errorf("a private address: %v, want an error that names the variable and not its value", err)
	}
	if _, err = Parse([]string{origin, "SCRO_EGRESS_IPS=8.8.4.4", "SCRO_EGRESS_IPS=8.8.8.8"}); err == nil {
		t.Error("SCRO_EGRESS_IPS set twice: no error")
	}
}

func TestVaultEgressIPs(t *testing.T) {
	t.Parallel()
	addr := func(ip string) net.Addr { return &net.IPNet{IP: net.ParseIP(ip), Mask: net.CIDRMask(24, 32)} }
	addr6 := func(ip string, bits int) net.Addr {
		return &net.IPNet{IP: net.ParseIP(ip), Mask: net.CIDRMask(bits, 128)}
	}
	local := func() []net.Addr {
		return []net.Addr{
			addr6("2001:4860:4860::8844", 64), addr6("fe80::1", 64), addr6("fd00::1", 64), addr6("::1", 128), addr6("::", 128),
			addr6("::ffff:8.8.4.4", 96), addr6("2001:db8::1", 64), addr6("2002:808:404::1", 64), addr6("3fff::1", 64), addr6("ff02::1", 128),
			addr("127.0.0.1"), addr("0.0.0.0"), addr("169.254.169.254"), addr("10.0.0.2"), addr("172.17.0.1"), addr("100.101.102.103"),
			addr("192.0.2.1"), addr("198.51.100.1"), addr("203.0.113.1"), addr("224.0.0.1"), addr("240.0.0.1"),
			addr("8.8.8.8"), addr("8.8.4.4"), addr("8.8.8.8"), &net.UnixAddr{Name: "x"}, &net.IPNet{},
		}
	}
	unused := func() []net.Addr { t.Error("read the interfaces"); return nil }

	if got, want := (Config{}).vaultEgressIPs(local), []string{"8.8.4.4", "8.8.8.8", "2001:4860:4860::8844"}; !slices.Equal(got, want) {
		t.Errorf("detected %v, want %v", got, want)
	}
	if got := (Config{}).vaultEgressIPs(func() []net.Addr { return []net.Addr{addr("10.0.0.2"), addr("fe80::1")} }); got != nil {
		t.Errorf("behind NAT: %v, want nil", got)
	}
	corporate := &url.URL{Scheme: "http", Host: "proxy.example:3128"}
	if got := (Config{UpstreamProxyURL: corporate}).vaultEgressIPs(unused); got != nil {
		t.Errorf("behind an upstream proxy: %v, want nil", got)
	}
	set := Config{EgressIPs: []string{"9.9.9.0/24"}, UpstreamProxyURL: corporate}
	if got := set.vaultEgressIPs(unused); !slices.Equal(got, set.EgressIPs) {
		t.Errorf("set: %v, want %v", got, set.EgressIPs)
	}
	many := make([]net.Addr, MaxEgressIPs+4)
	for i := range many {
		many[i] = addr(fmt.Sprintf("8.8.8.%d", i))
	}
	if got := publicInterfaceIPs(many); len(got) != MaxEgressIPs {
		t.Errorf("detected %d addresses, want at most %d", len(got), MaxEgressIPs)
	}
}
