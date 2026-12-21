package config

import (
	"bytes"
	"strings"
	"testing"
)

func TestExtractMetaValidAndIgnoredInterfaces(t *testing.T) {
	raw := []byte(`{
		"instanceid": "12345",
		"hostname": "tenant-vm",
		"region": {"regioncode": "abc"},
		"user-data": "{\"scro_tenant_settings\":1}\n",
		"interfaces": [
			{
				"network-type": "public",
				"mac": "AA:BB:CC:DD:EE:01",
				"ipv4": {"address": "203.0.113.10", "netmask": "255.255.254.0"}
			},
			{
				"network-type": "private",
				"unconfigured": true,
				"mac": "not-checked-when-unconfigured"
			},
			{
				"network-type": "private",
				"mac": "5A:00:04:AB:CD:EF",
				"ipv4": {"address": "10.99.10.25", "netmask": "255.255.255.0"}
			}
		]
	}`)
	got, err := ExtractMeta(raw)
	if err != nil {
		t.Fatalf("ExtractMeta failed: %v", err)
	}
	if got.UserData != "{\"scro_tenant_settings\":1}\n" {
		t.Fatalf("unexpected user-data: %q", got.UserData)
	}
	if len(got.PrivateInterfaces) != 1 {
		t.Fatalf("expected 1 private interface, got %d", len(got.PrivateInterfaces))
	}
	p := got.PrivateInterfaces[0]
	if p.MAC != "5a:00:04:ab:cd:ef" || p.Address != "10.99.10.25" || p.Prefix != 24 || p.MTU != DefaultPrivateMTU {
		t.Fatalf("unexpected private interface: %+v", p)
	}
	sh := FormatNetScript(got.PrivateInterfaces)
	for _, want := range []string{
		`[ "$_scro_mac" = "5a:00:04:ab:cd:ef" ]`,
		`"$_scro_bb" ip addr replace 10.99.10.25/24 dev "$_scro_nic"`,
		`"$_scro_bb" ip link set dev "$_scro_nic" mtu 1450 up`,
		`nics="$nics $_scro_nic=10.99.10.25"`,
		`if [ -n "${ip:-}" ] && [ "$ip" != "none" ] && [ "$_scro_cur" = "$ip" ]; then`,
	} {
		if !strings.Contains(sh, want) {
			t.Errorf("FormatNetScript missing %q:\n%s", want, sh)
		}
	}
	if strings.Contains(sh, "203.0.113.10") || strings.Contains(sh, "aa:bb:cc:dd:ee:01") {
		t.Errorf("FormatNetScript must ignore public interface:\n%s", sh)
	}
}

func TestExtractMetaExplicitMTUAndNoInterfaces(t *testing.T) {
	raw := []byte(`{
		"user-data": "hello",
		"interfaces": [
			{
				"network-type": "private",
				"mac": "02:00:00:00:00:01",
				"ipv4": {"address": "172.16.20.5", "netmask": "255.255.0.0"},
				"mtu": 9000
			}
		]
	}`)
	got, err := ExtractMeta(raw)
	if err != nil {
		t.Fatalf("ExtractMeta failed: %v", err)
	}
	if got.PrivateInterfaces[0].Prefix != 16 || got.PrivateInterfaces[0].MTU != 9000 {
		t.Fatalf("unexpected prefix/mtu: %+v", got.PrivateInterfaces[0])
	}

	minimal, err := ExtractMeta([]byte(`{"user-data":"{}"}`))
	if err != nil {
		t.Fatalf("minimal meta failed: %v", err)
	}
	if len(minimal.PrivateInterfaces) != 0 {
		t.Fatalf("expected 0 private interfaces, got %d", len(minimal.PrivateInterfaces))
	}
	sh := FormatNetScript(minimal.PrivateInterfaces)
	if strings.Contains(sh, "ip addr replace") {
		t.Fatalf("unexpected ip command for empty interfaces:\n%s", sh)
	}
}

func TestExtractMetaStringMTUAndRealisticMultiInterface(t *testing.T) {
	// Realistic multi-interface v1.json where mtu is a JSON string alongside
	// ipv4.additional, ipv4.gateway, ipv4.routes, and ipv6.
	raw := []byte(`{
		"instanceid": "00000000-0000-4000-8000-000000000001",
		"hostname": "tenant-vm",
		"region": {"regioncode": "us-east"},
		"user-data": "{\"scro_tenant_settings\":1}\n",
		"interfaces": [
			{
				"network-type": "public",
				"mac": "56:00:01:02:03:04",
				"mtu": "1500",
				"ipv4": {
					"address": "203.0.113.10",
					"netmask": "255.255.254.0",
					"gateway": "203.0.113.1",
					"additional": [{"address": "203.0.113.11", "netmask": "255.255.255.255"}],
					"routes": [{"network": "198.51.100.0", "netmask": "255.255.255.0", "gateway": "203.0.113.1"}]
				},
				"ipv6": {
					"network": "2001:db8::",
					"prefix": "64",
					"additional": []
				}
			},
			{
				"network-type": "private",
				"mac": "5a:00:04:ab:cd:ef",
				"mtu": "1450",
				"ipv4": {
					"address": "10.98.0.25",
					"netmask": "255.255.255.0",
					"gateway": "",
					"additional": [],
					"routes": []
				},
				"ipv6": {}
			},
			{
				"network-type": "private",
				"mac": "5a:00:04:ab:cd:f0",
				"mtu": null,
				"ipv4": {
					"address": "10.98.0.26",
					"netmask": "255.255.255.0"
				}
			},
			{
				"network-type": "private",
				"mac": "5a:00:04:ab:cd:f1",
				"mtu": 1450,
				"ipv4": {
					"address": "10.98.0.27",
					"netmask": "255.255.255.0"
				}
			}
		]
	}`)
	got, err := ExtractMeta(raw)
	if err != nil {
		t.Fatalf("ExtractMeta failed: %v", err)
	}
	if len(got.PrivateInterfaces) != 3 {
		t.Fatalf("expected 3 private interfaces, got %d", len(got.PrivateInterfaces))
	}
	for i, want := range []struct {
		addr string
		mtu  int
	}{
		{"10.98.0.25", 1450},
		{"10.98.0.26", DefaultPrivateMTU},
		{"10.98.0.27", 1450},
	} {
		p := got.PrivateInterfaces[i]
		if p.Address != want.addr || p.MTU != want.mtu {
			t.Errorf("PrivateInterfaces[%d] = %+v, want addr=%s mtu=%d", i, p, want.addr, want.mtu)
		}
	}
}

func TestExtractMetaRejectsInvalid(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"oversized", bytes.Repeat([]byte("a"), MaxMetaBytes+1)},
		{"trailing json", []byte(`{"user-data":"ok"} {"extra":1}`)},
		{"missing user-data", []byte(`{"hostname":"x"}`)},
		{"null user-data", []byte(`{"user-data":null}`)},
		{"empty user-data", []byte(`{"user-data":""}`)},
		{"whitespace user-data", []byte(`{"user-data":"  \n\t "}`)},
		{"non-string user-data", []byte(`{"user-data":{"a":1}}`)},
		{"public ipv4 in private iface", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"203.0.113.5","netmask":"255.255.255.0"}}]}`)},
		{"loopback ipv4 in private iface", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"127.0.0.1","netmask":"255.255.255.0"}}]}`)},
		{"bad mac", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:zz","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"}}]}`)},
		{"mac shell injection", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01;id","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"}}]}`)},
		{"duplicate mac", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"}},{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.3","netmask":"255.255.255.0"}}]}`)},
		{"missing ipv4 block", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01"}]}`)},
		{"non-contiguous netmask", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.0.255.0"}}]}`)},
		{"zero netmask", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"0.0.0.0"}}]}`)},
		{"bad netmask prefix too small", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"254.0.0.0"}}]}`)},
		{"mtu too small", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"},"mtu":500}]}`)},
		{"mtu too large", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"},"mtu":9001}]}`)},
		{"mtu zero", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"},"mtu":0}]}`)},
		{"mtu empty string", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"},"mtu":""}]}`)},
		{"mtu leading space string", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"},"mtu":" 1450"}]}`)},
		{"mtu decimal string", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"},"mtu":"1450.5"}]}`)},
		{"mtu negative string", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"},"mtu":"-1"}]}`)},
		{"mtu suffix string", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"},"mtu":"1450px"}]}`)},
		{"mtu too large string", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"},"mtu":"99999"}]}`)},
		{"mtu too small string", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"},"mtu":"100"}]}`)},
		{"mtu float number", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"},"mtu":1450.5}]}`)},
		{"mtu scientific notation", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"},"mtu":1.45e3}]}`)},
		{"mtu bool", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"},"mtu":true}]}`)},
		{"mtu array", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"},"mtu":[]}]}`)},
		{"mtu object", []byte(`{"user-data":"{}","interfaces":[{"network-type":"private","mac":"02:00:00:00:00:01","ipv4":{"address":"10.0.0.2","netmask":"255.255.255.0"},"mtu":{}}]}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ExtractMeta(tc.raw); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
