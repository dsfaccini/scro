package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/presets"
)

func TestConnectName(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"api.github.com":     "api.github.com",
		"API.GitHub.com.":    "api.github.com",
		"1.example.com":      "1.example.com",
		"shop.xn--p1ai":      "shop.xn--p1ai",
		"xn--80ak6aa92e.com": "xn--80ak6aa92e.com",
	} {
		if got, err := connectName(name); err != nil || got != want {
			t.Errorf("connectName(%q) = %q, %v; want %q", name, got, err, want)
		}
	}
	for _, name := range []string{
		"", ".", "..", "8.8.8.8", "8.8.8.8.", "2001:4860:4860::8888", "::1", "[::1]", "::ffff:127.0.0.1", "[::ffff:127.0.0.1]",
		"127.1", "0x7f000001", "0x7f.0.0.1", "0177.0.0.1", "2130706433", "127.0.0.0x1", "example.0x7f", "example.123", "example.c0m", "example.a",
		"intranet", "a..example.com", "example.com..", ".example.com", "-a.example.com", "a-.example.com", "a_b.example.com",
		"a b.example.com", "exämple.com", "example.com\r\nX: y", "user@example.com",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com",
	} {
		if got, err := connectName(name); !errors.Is(err, errRefused) {
			t.Errorf("connectName(%q) = %q, %v; want errRefused", name, got, err)
		}
	}
}

// dnsResolver answers names from its map, and gives err for every other name.
type dnsResolver struct {
	addrs map[string][]netip.Addr
	err   error
}

func (r dnsResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := r.addrs[host]; ok {
		return a, nil
	}
	return nil, r.err
}

var errNXDomain = &net.DNSError{Err: "no such host", IsNotFound: true}

// remoteDNSFixture is a Proxy whose dials are recorded: byAddr holds dials to
// an address, byName the hostname CONNECTs.
type remoteDNSFixture struct {
	p              *Proxy
	byAddr, byName []string
}

func newRemoteDNSFixture(t *testing.T, res Resolver, on bool) *remoteDNSFixture {
	t.Helper()
	f := &remoteDNSFixture{}
	record := func(to *[]string) DialFunc {
		return func(_ context.Context, _, addr string) (net.Conn, error) {
			*to = append(*to, addr)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
	}
	ifaces := func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("8.8.4.4")}, nil }
	self := []netip.Prefix{netip.MustParsePrefix("9.9.9.0/24")}
	blocked := NewEndpointBlocker([]netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:443")}, ifaces)
	f.p = &Proxy{cfg: Config{
		Resolver: res, Dial: record(&f.byAddr), IsPublic: PublicAddr, InterfaceAddrs: ifaces,
		SelfAddrs: self, BlockedEndpoints: blocked,
	}}
	if on {
		f.p.cfg.RemoteDNS = NewRemoteDNS(RemoteDNSOptions{
			ReservedHosts:  []string{"gate.example.com", "Vault.example.com."},
			SelfAddrs:      self,
			Blocked:        blocked,
			InterfaceAddrs: ifaces,
			Dial:           record(&f.byName),
		})
	}
	return f
}

// dialers are the two dial paths of Proxy, for name on port 443.
func (f *remoteDNSFixture) dialers() map[string]func(ctx context.Context, name string) (net.Conn, error) {
	return map[string]func(context.Context, string) (net.Conn, error){
		"dialGuarded": func(ctx context.Context, name string) (net.Conn, error) { return f.p.dialGuarded(ctx, name, 443) },
		"dialUpstream": func(ctx context.Context, name string) (net.Conn, error) {
			return f.p.dialUpstream(ctx, "tcp", net.JoinHostPort(name, "443"))
		},
	}
}

func TestRemoteDNSFallsBackOnlyWithoutLocalAnswer(t *testing.T) {
	t.Parallel()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		err  error
		on   bool
		want bool
	}{
		{"NXDOMAIN", context.Background(), errNXDomain, true, true},
		{"timeout", context.Background(), &net.DNSError{Err: "i/o timeout", IsTimeout: true}, true, true},
		{"server unreachable", context.Background(), &net.DNSError{Err: "connection refused", IsTemporary: true}, true, true},
		{"remote DNS off", context.Background(), errNXDomain, false, false},
		{"not a DNS error", context.Background(), errors.New("boom"), true, false},
		{"malformed answer", context.Background(), &net.DNSError{Err: "cannot unmarshal DNS message"}, true, false},
		{"caller gone", canceled, errNXDomain, true, false},
	} {
		f := newRemoteDNSFixture(t, dnsResolver{err: tc.err}, tc.on)
		for path, dial := range f.dialers() {
			f.byName = nil
			c, err := dial(tc.ctx, "API.example.com.")
			if (err == nil) != tc.want || (c != nil) != tc.want {
				t.Errorf("%s %s: conn %v, err %v; want tunnel %t", tc.name, path, c, err, tc.want)
			}
			if tc.want && !slices.Equal(f.byName, []string{"api.example.com:443"}) || !tc.want && len(f.byName) != 0 {
				t.Errorf("%s %s: hostname CONNECTs = %v", tc.name, path, f.byName)
			}
		}
		if len(f.byAddr) != 0 {
			t.Errorf("%s: dialed %v by address", tc.name, f.byAddr)
		}
	}
}

func TestRemoteDNSRefusesNames(t *testing.T) {
	t.Parallel()
	public := []netip.Addr{netip.MustParseAddr("8.8.8.8")}
	reserved := []string{
		"localhost", "LOCALHOST.", "a.localhost", "localhost.localdomain", "box.localdomain", "printer.local",
		"db.internal", "metadata.google.internal", "metadata.goog", "router.home.arpa", "instance-data",
		"gate.example.com", "GATE.example.com.", "vault.example.com",
	}
	answers := map[string][]netip.Addr{}
	for _, n := range reserved {
		answers[n] = public
	}
	// A reserved name is refused with and without a local answer.
	for _, res := range []dnsResolver{{err: errNXDomain}, {addrs: answers, err: errNXDomain}} {
		f := newRemoteDNSFixture(t, res, true)
		for path, dial := range f.dialers() {
			for _, n := range reserved {
				if _, err := dial(context.Background(), n); !errors.Is(err, errRefused) {
					t.Errorf("%s(%q) err = %v, want errRefused", path, n, err)
				}
			}
			for _, n := range []string{"127.1", "0x7f000001", "0177.0.0.1", "2130706433", "intranet", presets.ReleaseAssetsHost, "sub." + presets.ReleaseAssetsHost} {
				if _, err := dial(context.Background(), n); !errors.Is(err, errRefused) {
					t.Errorf("%s(%q) err = %v, want errRefused", path, n, err)
				}
			}
		}
		if len(f.byName) != 0 || len(f.byAddr) != 0 {
			t.Errorf("dialed by name %v, by address %v", f.byName, f.byAddr)
		}
	}

	// A NO_PROXY name local DNS answers is dialed by address.
	f := newRemoteDNSFixture(t, dnsResolver{addrs: map[string][]netip.Addr{presets.ReleaseAssetsHost: public}}, true)
	if _, err := f.p.dialGuarded(context.Background(), presets.ReleaseAssetsHost, 443); err != nil || !slices.Equal(f.byAddr, []string{"8.8.8.8:443"}) {
		t.Errorf("NO_PROXY name: err %v, dialed %v", err, f.byAddr)
	}

	// Custom Bypass callback refuses remote DNS fallback while still allowing local public DNS.
	var bypassedDialed []string
	r := NewRemoteDNS(RemoteDNSOptions{
		Bypass: func(host string) bool { return host == "direct.corp.example" },
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			bypassedDialed = append(bypassedDialed, addr)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	})
	if _, _, err := r.ResolveOrDial(context.Background(), dnsResolver{err: errNXDomain}, "direct.corp.example", 443); !errors.Is(err, errRefused) {
		t.Errorf("custom bypass NXDOMAIN: err = %v, want errRefused", err)
	}
	if len(bypassedDialed) != 0 {
		t.Errorf("custom bypass dialed by name: %v", bypassedDialed)
	}
}

func TestRemoteDNSRefusesUnsafeLocalAnswers(t *testing.T) {
	t.Parallel()
	for _, unsafe := range []string{
		"127.0.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "169.254.169.254", "fe80::1", "fd00:ec2::254", "10.0.0.1", "172.16.0.1",
		"192.168.1.1", "fc00::1", "100.64.0.1", "168.63.129.16",
		"8.8.4.4", // an interface address
		"9.9.9.9", // a self address
		"1.1.1.1", // a blocked endpoint
	} {
		// The public address comes first, so a check of only the dialed
		// address would pass.
		f := newRemoteDNSFixture(t, dnsResolver{addrs: map[string][]netip.Addr{
			"mixed.example.com": {netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr(unsafe)},
		}}, true)
		for path, dial := range f.dialers() {
			if _, err := dial(context.Background(), "mixed.example.com"); !errors.Is(err, errRefused) {
				t.Errorf("%s with %s: err = %v, want errRefused", path, unsafe, err)
			}
		}
		if len(f.byAddr) != 0 || len(f.byName) != 0 {
			t.Errorf("%s: dialed %v and %v", unsafe, f.byAddr, f.byName)
		}
	}

	f := newRemoteDNSFixture(t, dnsResolver{addrs: map[string][]netip.Addr{
		"api.example.com": {netip.MustParseAddr("::ffff:8.8.8.8")}, "empty.example.com": {},
	}}, true)
	for path, dial := range f.dialers() {
		f.byAddr = nil
		if _, err := dial(context.Background(), "api.example.com"); err != nil || !slices.Equal(f.byAddr, []string{"8.8.8.8:443"}) {
			t.Errorf("%s: err %v, dialed %v; want the local answer by address", path, err, f.byAddr)
		}
		if _, err := dial(context.Background(), "empty.example.com"); err == nil {
			t.Errorf("%s accepted an empty local answer", path)
		}
		// An IP literal keeps the address path: it never becomes a name.
		f.byAddr = nil
		if _, err := dial(context.Background(), "8.8.8.8"); err != nil || !slices.Equal(f.byAddr, []string{"8.8.8.8:443"}) {
			t.Errorf("%s literal: err %v, dialed %v", path, err, f.byAddr)
		}
	}
	if len(f.byName) != 0 {
		t.Errorf("hostname CONNECTs = %v, want none", f.byName)
	}

	failing := NewRemoteDNS(RemoteDNSOptions{InterfaceAddrs: func() ([]netip.Addr, error) { return nil, errors.New("boom") }})
	if _, _, err := failing.ResolveOrDial(context.Background(), dnsResolver{addrs: map[string][]netip.Addr{"api.example.com": {netip.MustParseAddr("8.8.8.8")}}}, "api.example.com", 443); !errors.Is(err, errRefused) {
		t.Errorf("unlistable interfaces: err = %v, want errRefused", err)
	}
}
