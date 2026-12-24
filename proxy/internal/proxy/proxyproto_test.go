package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/store"
)

// encodeRouterProxyV2 builds a strict binary PROXY protocol v2 header (INET or
// INET6 STREAM, no TLVs) matching a homogeneous-family layer-4 forwarder.
func encodeRouterProxyV2(t *testing.T, src, dst net.Addr) []byte {
	t.Helper()
	s, ok := src.(*net.TCPAddr)
	if !ok || s == nil || s.IP == nil {
		t.Fatalf("bad src addr: %T %v", src, src)
	}
	d, ok := dst.(*net.TCPAddr)
	if !ok || d == nil || d.IP == nil {
		t.Fatalf("bad dst addr: %T %v", dst, dst)
	}
	s4, d4 := s.IP.To4(), d.IP.To4()
	var fam byte
	var addr []byte
	if s4 != nil && d4 != nil {
		fam = 0x11
		addr = append(append(append(append([]byte{}, s4...), d4...), byte(s.Port>>8), byte(s.Port)), byte(d.Port>>8), byte(d.Port))
	} else if s4 == nil && d4 == nil {
		sip, dip := s.IP.To16(), d.IP.To16()
		fam = 0x21
		addr = append(append(append(append([]byte{}, sip...), dip...), byte(s.Port>>8), byte(s.Port)), byte(d.Port>>8), byte(d.Port))
	} else {
		t.Fatalf("mixed family: %v -> %v", src, dst)
	}
	out := []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21, fam, 0, 0}
	binary.BigEndian.PutUint16(out[14:], uint16(len(addr)))
	return append(out, addr...)
}

func TestReadProxyV2Header(t *testing.T) {
	t.Parallel()
	tcp := func(ip string, port int) *net.TCPAddr {
		return &net.TCPAddr{IP: net.ParseIP(ip), Port: port}
	}

	t.Run("ipv4 exact wire from tenant router", func(t *testing.T) {
		hdr := encodeRouterProxyV2(t, tcp("203.0.113.7", 54321), tcp("198.51.100.9", 443))
		payload := []byte{0x16, 0x03, 0x01, 0x00}
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		go func() {
			_, _ = c1.Write(append(append([]byte{}, hdr...), payload...))
		}()
		ap, err := readProxyV2Header(c2, time.Second)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ap.Addr() != netip.MustParseAddr("203.0.113.7") || ap.Port() != 54321 {
			t.Fatalf("got %v, want 203.0.113.7:54321", ap)
		}
		// Must not consume a single byte past the PROXY header.
		rest := make([]byte, len(payload))
		if _, err := io.ReadFull(c2, rest); err != nil || !bytes.Equal(rest, payload) {
			t.Fatalf("rest = %x (%v), want %x", rest, err, payload)
		}
	})

	t.Run("ipv6 exact wire from tenant router", func(t *testing.T) {
		hdr := encodeRouterProxyV2(t, tcp("2001:db8::7", 54321), tcp("2001:db8::9", 443))
		payload := []byte("HELLO")
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		go func() {
			// Fragment across 1-byte writes to prove reassembly.
			all := append(append([]byte{}, hdr...), payload...)
			for i := range all {
				_, _ = c1.Write(all[i : i+1])
			}
		}()
		ap, err := readProxyV2Header(c2, time.Second)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ap.Addr() != netip.MustParseAddr("2001:db8::7") || ap.Port() != 54321 {
			t.Fatalf("got %v, want [2001:db8::7]:54321", ap)
		}
		rest := make([]byte, len(payload))
		if _, err := io.ReadFull(c2, rest); err != nil || !bytes.Equal(rest, payload) {
			t.Fatalf("rest = %x (%v), want %x", rest, err, payload)
		}
	})

	sig := []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a}
	valid4 := encodeRouterProxyV2(t, tcp("203.0.113.7", 54321), tcp("198.51.100.9", 443))
	valid6 := encodeRouterProxyV2(t, tcp("2001:db8::7", 54321), tcp("2001:db8::9", 443))

	withHeader := func(verCmd, fam byte, body []byte) []byte {
		out := append([]byte{}, sig...)
		out = append(out, verCmd, fam, byte(len(body)>>8), byte(len(body)))
		return append(out, body...)
	}
	withLen := func(base []byte, ln uint16, extra []byte) []byte {
		out := append([]byte{}, base...)
		binary.BigEndian.PutUint16(out[14:], ln)
		return append(out, extra...)
	}

	mappedSrc := net.ParseIP("203.0.113.7").To16() // 4-in-6 form
	mappedDst := net.ParseIP("2001:db8::9").To16()
	mappedBody := append(append([]byte{}, mappedSrc...), mappedDst...)
	mappedBody = append(mappedBody, 0xd4, 0x31, 0x01, 0xbb)

	rejects := []struct {
		name string
		data []byte
	}{
		{"empty missing", nil},
		{"v1 tcp4 header", []byte("PROXY TCP4 203.0.113.7 198.51.100.9 54321 443\r\n")},
		{"direct tls clienthello", []byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, 0x00, 0x1c, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00}},
		{"direct http connect", []byte("CONNECT api.github.com:443 HTTP/1.1\r\n\r\n")},
		{"truncated before 16", sig[:10]},
		{"truncated at 16", valid4[:16]},
		{"truncated ipv4 body", valid4[:len(valid4)-1]},
		{"truncated ipv6 body", valid6[:len(valid6)-1]},
		{"bad signature byte", append([]byte{0x00}, valid4[1:]...)},
		{"local command 0x20", withHeader(0x20, 0x00, nil)},
		{"version 1 binary 0x11", withHeader(0x11, 0x11, valid4[16:])},
		{"version 3 binary 0x31", withHeader(0x31, 0x11, valid4[16:])},
		{"unspec family 0x00", withHeader(0x21, 0x00, nil)},
		{"udp ipv4 0x12", withHeader(0x21, 0x12, valid4[16:])},
		{"udp ipv6 0x22", withHeader(0x21, 0x22, valid6[16:])},
		{"unix stream 0x31", withHeader(0x21, 0x31, make([]byte, 216))},
		{"short ipv4 declared len 11", withLen(valid4[:27], 11, nil)},
		{"oversized ipv4 declared len 13 (tlv/extra)", withLen(valid4, 13, []byte{0x00})},
		{"oversized ipv4 declared len 1024", withLen(valid4, 1024, make([]byte, 1012))},
		{"short ipv6 declared len 35", withLen(valid6[:51], 35, nil)},
		{"oversized ipv6 declared len 37", withLen(valid6, 37, []byte{0x00})},
		{"ipv4 unspecified src 0.0.0.0", encodeRouterProxyV2(t, tcp("0.0.0.0", 54321), tcp("198.51.100.9", 443))},
		{"ipv6 unspecified src ::", encodeRouterProxyV2(t, tcp("::", 54321), tcp("2001:db8::9", 443))},
		{"ipv4-mapped src in inet6", withHeader(0x21, 0x21, mappedBody)},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()
			go func() {
				if len(tc.data) > 0 {
					_, _ = c1.Write(tc.data)
				}
				_ = c1.Close()
			}()
			if ap, err := readProxyV2Header(c2, 200*time.Millisecond); err == nil {
				t.Fatalf("accepted invalid header as %v", ap)
			}
		})
	}

	t.Run("read timeout on stalled sender", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		start := time.Now()
		if _, err := readProxyV2Header(c2, 60*time.Millisecond); err == nil {
			t.Fatal("stalled sender was accepted")
		}
		if elapsed := time.Since(start); elapsed < 40*time.Millisecond || elapsed > 2*time.Second {
			t.Fatalf("unexpected timeout elapsed: %v", elapsed)
		}
	})
}

func TestProxyNewRejectsInvalidTrustedRouters(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	bad := [][]netip.Prefix{
		nil,
		{netip.MustParsePrefix("0.0.0.0/0")},
		{netip.MustParsePrefix("::/0")},
		{netip.MustParsePrefix("10.0.0.1/32"), netip.MustParsePrefix("0.0.0.0/0")},
		{netip.MustParsePrefix("0.0.0.0/32")},
		{netip.MustParsePrefix("::/128")},
		{netip.MustParsePrefix("10.0.0.1/24")},
		{netip.MustParsePrefix("::ffff:10.0.0.1/128")},
	}
	for _, routers := range bad {
		_, err := New(Config{
			CA:                     h.proxy.cfg.CA,
			Tokens:                 h.state,
			Credentials:            h.state,
			Vault:                  h.state,
			GateTimeout:            time.Second,
			RequireProxyProtocolV2: true,
			TrustedRouters:         routers,
		})
		if err == nil {
			t.Fatalf("accepted invalid trusted routers %v", routers)
		}
	}
}

func dialWithProxyV2(t *testing.T, addr string, hdr []byte, roots *tls.Config) (*tls.Conn, error) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return nil, err
	}
	if len(hdr) > 0 {
		if _, err := raw.Write(hdr); err != nil {
			_ = raw.Close()
			return nil, err
		}
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	cfg := roots.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	tc := tls.Client(raw, cfg)
	if err := tc.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		_ = tc.Close()
		return nil, err
	}
	if err := tc.Handshake(); err != nil {
		_ = tc.Close()
		return nil, err
	}
	_ = tc.SetDeadline(time.Time{})
	return tc, nil
}

func sendConnect(t *testing.T, conn net.Conn, target, auth string) *http.Response {
	t.Helper()
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Authorization: " + auth + "\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	return readConnectResponse(t, bufio.NewReader(conn))
}

func readConnectResponse(t *testing.T, br *bufio.Reader) *http.Response {
	t.Helper()
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	return resp
}

func TestProxyProtocolV2Integration(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(c *Config) {
		c.RequireProxyProtocolV2 = true
		c.TrustedRouters = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	})
	allowedSrc := &net.TCPAddr{IP: net.ParseIP("203.0.113.42"), Port: 51234}
	deniedSrc := &net.TCPAddr{IP: net.ParseIP("198.51.100.99"), Port: 51234}
	dst := &net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 8080}

	// Restrict token strictly to the allowed client IP, NOT 127.0.0.1.
	h.state.mu.Lock()
	tok := h.state.tokens[h.tokenID]
	tok.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix("203.0.113.42/32")}
	h.state.tokens[h.tokenID] = tok
	h.state.mu.Unlock()

	tlsCfg := &tls.Config{RootCAs: h.brokerRoots}

	t.Run("allowed client source CIDR passes via PROXY v2", func(t *testing.T) {
		hdr := encodeRouterProxyV2(t, allowedSrc, dst)
		conn, err := dialWithProxyV2(t, h.proxyAddr, hdr, tlsCfg)
		if err != nil {
			t.Fatalf("dial failed: %v", err)
		}
		defer conn.Close()
		resp := sendConnect(t, conn, h.ghHost, basicAuth(agentID, h.token))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
		}
	})

	t.Run("disallowed client source CIDR fails with 407 even though peer is trusted router", func(t *testing.T) {
		hdr := encodeRouterProxyV2(t, deniedSrc, dst)
		conn, err := dialWithProxyV2(t, h.proxyAddr, hdr, tlsCfg)
		if err != nil {
			t.Fatalf("dial failed: %v", err)
		}
		defer conn.Close()
		resp := sendConnect(t, conn, h.ghHost, basicAuth(agentID, h.token))
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired || !strings.Contains(string(body), "not valid from this address") {
			t.Fatalf("CONNECT status = %d body=%q, want 407 source CIDR refusal", resp.StatusCode, body)
		}
	})

	t.Run("first-use bind binds extracted client IP not router IP", func(t *testing.T) {
		id, sec, err := store.NewTokenSecret()
		if err != nil {
			t.Fatal(err)
		}
		raw := store.FormatToken(id, sec)
		h.state.mu.Lock()
		h.state.tokens[id] = store.Token{
			ID:           id,
			AgentID:      "bind-agent",
			SecretHash:   store.HashSecret(sec),
			ExpiresAt:    h.clock().Add(time.Hour),
			BindFirstUse: true,
		}
		h.state.mu.Unlock()
		hdr := encodeRouterProxyV2(t, allowedSrc, dst)
		conn, err := dialWithProxyV2(t, h.proxyAddr, hdr, tlsCfg)
		if err != nil {
			t.Fatalf("dial failed: %v", err)
		}
		defer conn.Close()
		resp := sendConnect(t, conn, h.ghHost, basicAuth("bind-agent", raw))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("first-use CONNECT status = %d, want 200", resp.StatusCode)
		}
		h.state.mu.Lock()
		bound := h.state.tokens[id].SourceCIDRs
		h.state.mu.Unlock()
		want := netip.MustParsePrefix("203.0.113.42/32")
		if len(bound) != 1 || bound[0] != want {
			t.Fatalf("bound CIDRs = %v, want [%v]", bound, want)
		}
	})

	t.Run("407 keep-open retry preserves extracted client IP", func(t *testing.T) {
		hdr := encodeRouterProxyV2(t, allowedSrc, dst)
		conn, err := dialWithProxyV2(t, h.proxyAddr, hdr, tlsCfg)
		if err != nil {
			t.Fatalf("dial failed: %v", err)
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		if _, err := conn.Write([]byte("CONNECT " + h.ghHost + " HTTP/1.1\r\nHost: " + h.ghHost + "\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
		first := readConnectResponse(t, br)
		if first.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("first status = %d, want 407", first.StatusCode)
		}
		_, _ = io.Copy(io.Discard, first.Body)
		first.Body.Close()
		if _, err := conn.Write([]byte("CONNECT " + h.ghHost + " HTTP/1.1\r\nHost: " + h.ghHost + "\r\nProxy-Authorization: " + basicAuth(agentID, h.token) + "\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
		second := readConnectResponse(t, br)
		if second.StatusCode != http.StatusOK {
			t.Fatalf("retry status = %d, want 200", second.StatusCode)
		}
	})

	t.Run("missing PROXY v2 header rejected before TLS handshake", func(t *testing.T) {
		if conn, err := dialWithProxyV2(t, h.proxyAddr, nil, tlsCfg); err == nil {
			conn.Close()
			t.Fatal("direct TLS without PROXY v2 header succeeded")
		}
	})

	t.Run("PROXY v1 header rejected before TLS handshake", func(t *testing.T) {
		v1 := []byte("PROXY TCP4 203.0.113.42 10.0.0.5 51234 8080\r\n")
		if conn, err := dialWithProxyV2(t, h.proxyAddr, v1, tlsCfg); err == nil {
			conn.Close()
			t.Fatal("PROXY v1 header succeeded")
		}
	})

	t.Run("malformed PROXY v2 header rejected before TLS handshake", func(t *testing.T) {
		bad := encodeRouterProxyV2(t, allowedSrc, dst)
		bad[12] = 0x20 // LOCAL command
		if conn, err := dialWithProxyV2(t, h.proxyAddr, bad, tlsCfg); err == nil {
			conn.Close()
			t.Fatal("LOCAL PROXY v2 header succeeded")
		}
	})

	t.Run("untrusted peer rejected immediately even with valid PROXY v2 header", func(t *testing.T) {
		hUntrusted := newHarness(t, func(c *Config) {
			c.RequireProxyProtocolV2 = true
			// 127.0.0.1 is NOT in TrustedRouters.
			c.TrustedRouters = []netip.Prefix{netip.MustParsePrefix("10.0.0.10/32")}
		})
		hdr := encodeRouterProxyV2(t, allowedSrc, dst)
		if conn, err := dialWithProxyV2(t, hUntrusted.proxyAddr, hdr, tlsCfg); err == nil {
			conn.Close()
			t.Fatal("untrusted peer was accepted")
		}
		// Raw dial must be closed immediately with zero bytes written back.
		raw, err := net.DialTimeout("tcp", hUntrusted.proxyAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		_ = raw.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1)
		n, err := raw.Read(buf)
		if n != 0 || err == nil {
			t.Fatalf("untrusted peer got n=%d err=%v, want immediate close", n, err)
		}
	})

	t.Run("stalled trusted peer does not head-of-line block valid connection", func(t *testing.T) {
		var logBuf syncBuffer
		hConc := newHarness(t, func(c *Config) {
			c.RequireProxyProtocolV2 = true
			c.TrustedRouters = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
			c.Logger = slog.New(slog.NewTextHandler(&logBuf, nil))
		})
		hConc.state.mu.Lock()
		tok := hConc.state.tokens[hConc.tokenID]
		tok.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix("203.0.113.42/32")}
		hConc.state.tokens[hConc.tokenID] = tok
		hConc.state.mu.Unlock()

		stalled, err := net.DialTimeout("tcp", hConc.proxyAddr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer stalled.Close()

		start := time.Now()
		hdr := encodeRouterProxyV2(t, allowedSrc, dst)
		conn, err := dialWithProxyV2(t, hConc.proxyAddr, hdr, &tls.Config{RootCAs: hConc.brokerRoots})
		if err != nil {
			t.Fatalf("valid connection failed behind stalled peer: %v", err)
		}
		defer conn.Close()
		resp := sendConnect(t, conn, hConc.ghHost, basicAuth(agentID, hConc.token))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("valid connection was blocked behind stalled peer: %v", elapsed)
		}
	})

	t.Run("ipv6 client source CIDR enforced over ipv4 router peer", func(t *testing.T) {
		h6 := newHarness(t, func(c *Config) {
			c.RequireProxyProtocolV2 = true
			c.TrustedRouters = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
		})
		v6Client := &net.TCPAddr{IP: net.ParseIP("2001:db8::42"), Port: 51234}
		v6Other := &net.TCPAddr{IP: net.ParseIP("2001:db8::99"), Port: 51234}
		v6Dst := &net.TCPAddr{IP: net.ParseIP("fd00::5"), Port: 8080}
		h6.state.mu.Lock()
		tok := h6.state.tokens[h6.tokenID]
		tok.SourceCIDRs = []netip.Prefix{netip.MustParsePrefix("2001:db8::42/128")}
		h6.state.tokens[h6.tokenID] = tok
		h6.state.mu.Unlock()

		tls6 := &tls.Config{RootCAs: h6.brokerRoots}
		connOK, err := dialWithProxyV2(t, h6.proxyAddr, encodeRouterProxyV2(t, v6Client, v6Dst), tls6)
		if err != nil {
			t.Fatalf("ipv6 client dial failed: %v", err)
		}
		defer connOK.Close()
		if resp := sendConnect(t, connOK, h6.ghHost, basicAuth(agentID, h6.token)); resp.StatusCode != http.StatusOK {
			t.Fatalf("ipv6 allowed CONNECT status = %d, want 200", resp.StatusCode)
		}

		connDeny, err := dialWithProxyV2(t, h6.proxyAddr, encodeRouterProxyV2(t, v6Other, v6Dst), tls6)
		if err != nil {
			t.Fatalf("ipv6 denied client dial failed: %v", err)
		}
		defer connDeny.Close()
		resp := sendConnect(t, connDeny, h6.ghHost, basicAuth(agentID, h6.token))
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired || !strings.Contains(string(body), "not valid from this address") {
			t.Fatalf("ipv6 disallowed CONNECT status = %d body=%q, want 407 source CIDR refusal", resp.StatusCode, body)
		}
	})

	t.Run("disabled mode leaves direct TLS unchanged", func(t *testing.T) {
		hOff := newHarness(t)
		conn, err := dialWithProxyV2(t, hOff.proxyAddr, nil, &tls.Config{RootCAs: hOff.brokerRoots})
		if err != nil {
			t.Fatalf("direct TLS failed when disabled: %v", err)
		}
		defer conn.Close()
		resp := sendConnect(t, conn, hOff.ghHost, basicAuth(agentID, hOff.token))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
		}
	})
}

func TestProxyProtocolV2RejectsNeverLeakRawBytes(t *testing.T) {
	t.Parallel()
	var logs syncBuffer
	h := newHarness(t, func(c *Config) {
		c.RequireProxyProtocolV2 = true
		c.TrustedRouters = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
		c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	raw, err := net.DialTimeout("tcp", h.proxyAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	secret := "SUPERSECRETRAWBYTES12345"
	_, _ = raw.Write([]byte(secret))
	_ = raw.Close()
	time.Sleep(50 * time.Millisecond)
	if strings.Contains(logs.String(), secret) {
		t.Fatalf("logs leaked raw bytes: %s", logs.String())
	}
}
