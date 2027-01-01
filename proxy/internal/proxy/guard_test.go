package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"testing"

	"github.com/dsfaccini/scro/proxy/internal/config"
	"github.com/dsfaccini/scro/proxy/internal/presets"
)

// TestNoProxy holds the setup lines' NO_PROXY entries to the network guard:
// localhost and ::1, IPv4 prefixes that match !PublicAddr, and
// presets.ReleaseAssetsHost as the sole public hostname entry. It checks the
// edges of every listed prefix and of the guard's own ranges, the address on
// either side of each, and three addresses of every /16.
func TestNoProxy(t *testing.T) {
	t.Parallel()
	entries := NoProxy()
	if len(entries) < 4 || entries[0] != "localhost" || entries[1] != "::1" || entries[len(entries)-1] != presets.ReleaseAssetsHost {
		t.Fatalf("NoProxy() = %v, want localhost, ::1, prefixes, then %s", entries, presets.ReleaseAssetsHost)
	}
	if PublicAddr(netip.MustParseAddr(entries[1])) {
		t.Errorf("PublicAddr(%s) = true", entries[1])
	}
	var prefixes []netip.Prefix
	for _, e := range entries[2 : len(entries)-1] {
		p, err := netip.ParsePrefix(e)
		if err != nil || !p.Addr().Is4() || p.Masked() != p {
			t.Fatalf("NoProxy entry %q is not a canonical IPv4 prefix", e)
		}
		prefixes = append(prefixes, p)
	}
	listed := func(a netip.Addr) bool {
		return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	var samples []netip.Addr
	for _, p := range append(slices.Clone(prefixes), nonPublic...) {
		if !p.Addr().Is4() {
			continue
		}
		first := p.Masked().Addr()
		n := binary.BigEndian.Uint32(first.AsSlice()) | (1<<(32-p.Bits()) - 1)
		last := netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, n)))
		samples = append(samples, first, last, first.Prev(), last.Next())
	}
	// The netip predicates' ranges are /16 or wider: three addresses of every
	// /16 find one the list leaves out.
	for block := range uint32(1 << 16) {
		for _, low := range []uint32{0, 0x8080, 0xffff} {
			samples = append(samples, netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, block<<16|low))))
		}
	}
	for _, a := range samples {
		if a.IsValid() && PublicAddr(a) == listed(a) {
			t.Errorf("%s: PublicAddr = %v, in a NO_PROXY prefix = %v", a, PublicAddr(a), listed(a))
		}
	}
}

func TestParseClientHelloRejectsEmptySNI(t *testing.T) {
	t.Parallel()
	buildHello := func(exts []byte) []byte {
		body := make([]byte, 0, 64+len(exts))
		body = append(body, 0x03, 0x03)             // TLS 1.2 legacy version
		body = append(body, make([]byte, 32)...)    // random
		body = append(body, 0x00)                   // session id len
		body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher suites
		body = append(body, 0x01, 0x00)             // compression methods
		body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
		body = append(body, exts...)
		msg := make([]byte, 4, 4+len(body))
		msg[0] = 0x01
		msg[1] = byte(len(body) >> 16)
		msg[2] = byte(len(body) >> 8)
		msg[3] = byte(len(body))
		return append(msg, body...)
	}
	// SNI extension with a zero-length host_name entry: listLen=3, type=0, nameLen=0.
	emptySNI := []byte{
		0x00, 0x00, // extension type: server_name
		0x00, 0x05, // extension length
		0x00, 0x03, // server_name_list length
		0x00,       // host_name type
		0x00, 0x00, // host_name length = 0
	}
	if _, _, ok := parseClientHello(buildHello(emptySNI)); ok {
		t.Fatal("parseClientHello accepted zero-length SNI host_name")
	}
	// Valid SNI + ALPN ("h2") parses cleanly.
	host := "firestore.googleapis.com"
	var validExts []byte
	validExts = append(validExts, 0x00, 0x00)
	validExts = binary.BigEndian.AppendUint16(validExts, uint16(2+1+2+len(host)))
	validExts = binary.BigEndian.AppendUint16(validExts, uint16(1+2+len(host)))
	validExts = append(validExts, 0x00)
	validExts = binary.BigEndian.AppendUint16(validExts, uint16(len(host)))
	validExts = append(validExts, host...)
	validExts = append(validExts, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '2')
	sni, alpn, ok := parseClientHello(buildHello(validExts))
	if !ok || sni != host || !slices.Equal(alpn, []string{"h2"}) {
		t.Fatalf("parseClientHello(valid) = (%q, %v, %v), want (%q, [h2], true)", sni, alpn, ok, host)
	}
}

type failingResolver struct{ called int }

func (r *failingResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.called++
	return nil, errors.New("resolver must not be called")
}

type staticResolver map[string][]netip.Addr

func (r staticResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	addrs, ok := r[host]
	if !ok {
		return nil, errors.New("unknown host: " + host)
	}
	return addrs, nil
}

func TestGateProcessAddrsSkipsUnixSocket(t *testing.T) {
	t.Parallel()
	res := &failingResolver{}
	p := &Proxy{cfg: Config{
		GateProcess: &config.GateProcess{
			URL:        &url.URL{Scheme: "http", Host: "gate.invalid"},
			UnixSocket: "/tmp/scro/gate.sock",
		},
		Resolver: res,
	}}
	got, err := p.gateProcessAddrs(context.Background())
	if err != nil {
		t.Fatalf("gateProcessAddrs returned error under UDS: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected empty addrs under UDS, got %v", got)
	}
	if res.called != 0 {
		t.Fatalf("resolver called %d times under UDS", res.called)
	}
}

func TestEndpointBlocker(t *testing.T) {
	t.Parallel()
	ifaceFn := func() ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("10.0.0.5"),
			netip.MustParseAddr("fd00::5"),
			netip.MustParseAddr("fe80::1"),
		}, nil
	}
	b := NewEndpointBlocker([]netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.1:3000"),
		netip.MustParseAddrPort("[::1]:3001"),
		netip.MustParseAddrPort("0.0.0.0:4000"),
		netip.MustParseAddrPort("[::]:5000"),
	}, ifaceFn)
	b.AddListenerAddr(&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080})
	b.AddListenerAddr(&net.TCPAddr{IP: nil, Port: 8081})
	b.AddListenerAddr(&net.UnixAddr{Name: "/tmp/scro/fetch.sock", Net: "unix"})

	blocked := []string{
		"127.0.0.1:3000",
		"[::ffff:127.0.0.1]:3000",
		"0.0.0.0:3000",
		"[::]:3000",
		"[::1]:3001",
		"[::1%lo0]:3001",
		"0.0.0.0:3001",
		"[::]:3001",
		"127.0.0.1:4000",
		"127.0.0.2:4000",
		"10.0.0.5:4000",
		"0.0.0.0:4000",
		"[::ffff:10.0.0.5]:4000",
		"[::1]:5000",
		"127.0.0.1:5000",
		"10.0.0.5:5000",
		"[fd00::5]:5000",
		"[::]:5000",
		"127.0.0.1:8080",
		"0.0.0.0:8080",
		"[::]:8080",
		"127.0.0.1:8081",
		"[::1]:8081",
		"10.0.0.5:8081",
		"[fe80::1%en0]:8081",
	}
	for _, s := range blocked {
		if !b.IsBlocked(netip.MustParseAddrPort(s)) {
			t.Errorf("expected %s to be blocked", s)
		}
	}

	allowed := []string{
		"127.0.0.1:3002",
		"0.0.0.0:3002",
		"[::]:3002",
		"[::1]:3000",
		"[::1]:4000",
		"10.0.0.6:4000",
		"10.0.0.6:5000",
		"10.0.0.5:8080",
		"127.0.0.1:9999",
		"[fd00::6]:5000",
	}
	for _, s := range allowed {
		if b.IsBlocked(netip.MustParseAddrPort(s)) {
			t.Errorf("expected %s to be allowed", s)
		}
	}

	// Interface listing failure fails closed for wildcard ports.
	failing := NewEndpointBlocker([]netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:4000")}, func() ([]netip.Addr, error) {
		return nil, errors.New("boom")
	})
	if !failing.IsBlocked(netip.MustParseAddrPort("10.0.0.99:4000")) {
		t.Fatal("expected wildcard check to fail closed when InterfaceAddrs fails")
	}
}

func TestDialUpstreamBlocksLocalEndpoints(t *testing.T) {
	t.Parallel()
	b := NewEndpointBlocker([]netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.1:3000"),
		netip.MustParseAddrPort("127.0.0.1:8081"),
	}, nil)
	var dialed []string
	p := &Proxy{cfg: Config{
		BlockedEndpoints: b,
		Resolver: staticResolver{
			"blocked.local": {netip.MustParseAddr("127.0.0.1")},
			"ghe.local":     {netip.MustParseAddr("127.0.0.1")},
		},
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}}

	if _, err := p.dialUpstream(context.Background(), "tcp", "blocked.local:3000"); !errors.Is(err, errRefused) {
		t.Fatalf("expected errRefused for blocked.local:3000, got %v", err)
	}
	if _, err := p.dialUpstream(context.Background(), "tcp", "127.0.0.1:8081"); !errors.Is(err, errRefused) {
		t.Fatalf("expected errRefused for 127.0.0.1:8081, got %v", err)
	}
	if _, err := p.dialUpstream(context.Background(), "tcp", "[::ffff:127.0.0.1]:8081"); !errors.Is(err, errRefused) {
		t.Fatalf("expected errRefused for mapped 127.0.0.1:8081, got %v", err)
	}
	if len(dialed) != 0 {
		t.Fatalf("dialer was invoked for blocked endpoints: %v", dialed)
	}

	c, err := p.dialUpstream(context.Background(), "tcp", "ghe.local:9443")
	if err != nil {
		t.Fatalf("expected unblocked loopback port to succeed, got %v", err)
	}
	_ = c.Close()
	if !slices.Equal(dialed, []string{"127.0.0.1:9443"}) {
		t.Fatalf("unexpected dialed list: %v", dialed)
	}
}
