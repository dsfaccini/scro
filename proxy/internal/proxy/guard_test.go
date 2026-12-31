package proxy

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"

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
