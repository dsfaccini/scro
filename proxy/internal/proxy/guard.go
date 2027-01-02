package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/presets"
	"github.com/dsfaccini/scro/proxy/internal/store"
)

const (
	// DefaultTunnelRatePerMin is the steady-state per-token blind-tunnel
	// CONNECT rate limit (C-blind-tunnel-connect-limit).
	DefaultTunnelRatePerMin = 120
	// DefaultTunnelBurst is the per-token burst of blind-tunnel CONNECT
	// attempts allowed before rate limiting applies
	// (C-blind-tunnel-connect-limit).
	DefaultTunnelBurst = 40

	tunnelLimitMaxTokens = 4096
	tunnelLimitIdleEvict = 5 * time.Minute
)

type tunnelBucket struct {
	tokens float64
	last   time.Time
}

// tunnelRateLimiter enforces a bounded per-token token bucket on blind-tunnel
// CONNECT attempts, including while the vault is locked.
type tunnelRateLimiter struct {
	mu         sync.Mutex
	now        func() time.Time
	ratePerSec float64
	burst      float64
	maxTokens  int
	buckets    map[string]*tunnelBucket
}

func newTunnelRateLimiter(now func() time.Time, ratePerMin, burst int) *tunnelRateLimiter {
	if now == nil {
		now = time.Now
	}
	if ratePerMin <= 0 {
		ratePerMin = DefaultTunnelRatePerMin
	}
	if burst <= 0 {
		burst = DefaultTunnelBurst
	}
	return &tunnelRateLimiter{
		now:        now,
		ratePerSec: float64(ratePerMin) / 60.0,
		burst:      float64(burst),
		maxTokens:  tunnelLimitMaxTokens,
		buckets:    map[string]*tunnelBucket{},
	}
}

// allow reports whether tokenID may open another blind-tunnel CONNECT. When
// refused, retryAfter is the integer Retry-After delay in seconds (>= 1).
func (l *tunnelRateLimiter) allow(tokenID string) (allowed bool, retryAfter int) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[tokenID]
	if !ok {
		if len(l.buckets) >= l.maxTokens {
			l.evictLocked(now)
		}
		b = &tunnelBucket{tokens: l.burst, last: now}
		l.buckets[tokenID] = b
	} else {
		elapsed := now.Sub(b.last).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * l.ratePerSec
			if b.tokens > l.burst {
				b.tokens = l.burst
			}
			b.last = now
		}
	}
	if b.tokens < 1.0 {
		return false, tunnelRetryAfterSeconds(b.tokens, l.ratePerSec)
	}
	b.tokens -= 1.0
	return true, 0
}

func (l *tunnelRateLimiter) evictLocked(now time.Time) {
	for k, existing := range l.buckets {
		if now.Sub(existing.last) > tunnelLimitIdleEvict {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) < l.maxTokens {
		return
	}
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, existing := range l.buckets {
		if first || existing.last.Before(oldestTime) {
			oldestKey = k
			oldestTime = existing.last
			first = false
		}
	}
	if !first {
		delete(l.buckets, oldestKey)
	}
}

func tunnelRetryAfterSeconds(tokens, ratePerSec float64) int {
	if tokens >= 1.0 || ratePerSec <= 0 {
		return 1
	}
	secs := int(math.Ceil((1.0 - tokens) / ratePerSec))
	if secs < 1 {
		return 1
	}
	return secs
}

// errRefused marks a blind tunnel the network guard refuses.
var errRefused = errors.New("network guard refused the tunnel")

// nonPublic lists ranges a blind tunnel never reaches beyond what the netip
// predicates cover: shared, reserved, documentation and translation ranges,
// including those that embed an IPv4 address, and the addresses in public
// space that Azure and IBM Cloud answer only inside their own clouds. Google
// Cloud's 199.36.153.0/24 fronts its public APIs, so it stays reachable.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("161.26.0.0/16"),    // IBM Cloud's service network
	netip.MustParsePrefix("166.8.0.0/14"),     // IBM Cloud's service network
	netip.MustParsePrefix("168.63.129.16/32"), // Azure's host endpoint
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("::ffff:0:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("100:0:0:1::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("5f00::/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fec0::/10"),
}

// PublicAddr reports whether a is a public unicast address a blind tunnel may
// reach. Loopback, private, link-local, CGNAT, multicast, unspecified,
// reserved, documentation and cloud-internal addresses are not public.
func PublicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.Zone() != "" || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() ||
		a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// noProxyIPv4 are the IPv4 addresses PublicAddr refuses, as prefixes:
// TestNoProxy holds them to it.
var noProxyIPv4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("161.26.0.0/16"),
	netip.MustParsePrefix("166.8.0.0/14"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// NoProxy are the NO_PROXY entries of the setup lines: localhost, ::1, every
// IPv4 address PublicAddr refuses as prefixes, and GitHub's public
// release-asset CDN host (presets.ReleaseAssetsHost). The agent machine then
// reaches a LAN or tailnet address direct, where a blind tunnel would be
// refused, and downloads public GitHub release asset bytes directly after the
// proxy validates the initial anonymous redirect. The IPv6 ranges are left
// out: httpx, the HTTP client of the OpenAI and Anthropic Python SDKs, refuses
// an IPv6 prefix in NO_PROXY when it makes a client.
func NoProxy() []string {
	out := []string{"localhost", "::1"}
	for _, p := range noProxyIPv4 {
		out = append(out, p.String())
	}
	return append(out, presets.ReleaseAssetsHost)
}

// noProxy returns the NO_PROXY entries for this proxy's stored credentials,
// omitting presets.ReleaseAssetsHost if any stored credential overlaps it.
func (p *Proxy) noProxy() []string {
	entries := NoProxy()
	if p.cfg.Credentials == nil || !presets.AnyCredentialOverlapsReleaseAssets(p.cfg.Credentials.Credentials()) {
		return entries
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e != presets.ReleaseAssetsHost {
			out = append(out, e)
		}
	}
	return out
}

func interfaceAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out, nil
}

// resolve returns the addresses for a host name or IP literal.
func (p *Proxy) resolve(ctx context.Context, name string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(name); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	addrs, err := p.cfg.Resolver.LookupNetIP(ctx, "ip", name)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", name, err)
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	return addrs, nil
}

func parsePortStr(portStr string) (uint16, error) {
	port64, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return 0, err
	}
	return uint16(port64), nil
}

func parsePort(hostport string) (uint16, error) {
	_, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return 0, err
	}
	return parsePortStr(portStr)
}

func (p *Proxy) checkTunnelHost(name, hostport string) error {
	if p.cfg.CheckTunnelHost == nil {
		return nil
	}
	if err := p.cfg.CheckTunnelHost(name, hostport); err != nil {
		if errors.Is(err, errRefused) {
			return err
		}
		return fmt.Errorf("%w: %w", errRefused, err)
	}
	return nil
}

// dialTunnel enforces any pre-dial blind-tunnel host check
// (Config.CheckTunnelHost) before resolving name, so refused hostnames emit
// zero DNS queries (C-blind-tunnel-connect-limit), then delegates to
// dialGuarded to resolve once, check every address and dial only public
// addresses.
func (p *Proxy) dialTunnel(ctx context.Context, name, hostport string) (net.Conn, error) {
	port, err := parsePort(hostport)
	if err != nil {
		return nil, err
	}
	// Ordering invariant: pre-dial host checks (such as a future opt-in
	// blind-tunnel hostname allowlist) must run before dialGuarded calls
	// resolve(), so refused hostnames emit zero DNS queries.
	if err := p.checkTunnelHost(name, hostport); err != nil {
		return nil, err
	}
	return p.dialGuarded(ctx, name, port)
}

// resolveOrDialName returns the local addresses of name. With RemoteDNS set it
// refuses name when any address is unsafe, and returns a connection through
// the upstream proxy instead when local DNS has no answer.
func (p *Proxy) resolveOrDialName(ctx context.Context, name string, port uint16) ([]netip.Addr, net.Conn, error) {
	if _, err := netip.ParseAddr(name); err == nil || p.cfg.RemoteDNS == nil {
		addrs, err := p.resolve(ctx, name)
		return addrs, nil, err
	}
	return p.cfg.RemoteDNS.ResolveOrDial(ctx, p.cfg.Resolver, name, port)
}

// dialGuarded resolves name once, checks every address and dials only addresses
// that passed. It never reaches a non-public address, an address of this
// machine (an interface address or a self address) on any port, or the gate
// process's address and port.
func (p *Proxy) dialGuarded(ctx context.Context, name string, port uint16) (net.Conn, error) {
	addrs, c, err := p.resolveOrDialName(ctx, name, port)
	if c != nil || err != nil {
		return c, err
	}
	local, err := p.cfg.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("%w: cannot list this machine's addresses", errRefused)
	}
	refused, err := p.gateProcessAddrs(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot resolve the gate process", errRefused)
	}
	var lastErr error = errRefused
	for _, a := range addrs {
		if !p.cfg.IsPublic(a) || contains(local, a) || p.self(a) {
			continue
		}
		ap := netip.AddrPortFrom(a, port)
		if _, ok := refused[ap]; ok || p.cfg.BlockedEndpoints.IsBlocked(ap) {
			continue
		}
		c, err := p.cfg.Dial(ctx, "tcp", ap.String())
		if err == nil {
			return c, nil
		}
		lastErr = fmt.Errorf("dial %s: %w", name, err)
	}
	if errors.Is(lastErr, errRefused) {
		return nil, fmt.Errorf("%w: %s resolves to no public address", errRefused, name)
	}
	return nil, lastErr
}

// gateProcessAddrs resolves the gate process URL to the addresses and ports a
// blind tunnel must not reach; none without a gate process or when the gate
// process is reached over a Unix domain socket.
func (p *Proxy) gateProcessAddrs(ctx context.Context) (map[netip.AddrPort]struct{}, error) {
	out := map[netip.AddrPort]struct{}{}
	gp := p.cfg.GateProcess
	if gp == nil || gp.UnixSocket != "" {
		return out, nil
	}
	portStr := gp.URL.Port()
	if portStr == "" {
		portStr = "80"
		if gp.URL.Scheme == "https" {
			portStr = "443"
		}
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, err
	}
	addrs, err := p.resolve(ctx, gp.URL.Hostname())
	if err != nil {
		return nil, err
	}
	for _, addr := range addrs {
		out[netip.AddrPortFrom(addr, uint16(port))] = struct{}{}
	}
	return out, nil
}

// self reports whether a is one of this VM's own public addresses (D100).
// Behind NAT they are not interface addresses, yet a tunnel to them leaves
// from this machine.
func (p *Proxy) self(a netip.Addr) bool {
	for _, s := range p.cfg.SelfAddrs {
		if s.Contains(a) {
			return true
		}
	}
	return false
}

func contains(addrs []netip.Addr, a netip.Addr) bool {
	for _, b := range addrs {
		if b == a {
			return true
		}
	}
	return false
}

// dialPublic dials an upstream OAuth endpoint strictly through the network
// guard SSRF checks: resolves once, rejects non-public IPs, local interface
// addresses, self addresses, and the gate process address/port, and dials only
// a validated IP. Under proxytest only, explicitly mapped test upstream hosts
// in Config.OAuthAllowHost are allowed to reach their local test fixture.
func (p *Proxy) dialPublic(ctx context.Context, network, address string) (net.Conn, error) {
	name, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if p.cfg.OAuthAllowHost != nil && p.cfg.OAuthAllowHost(name) {
		return p.dialUpstream(ctx, network, address)
	}
	port, err := parsePortStr(portStr)
	if err != nil {
		return nil, err
	}
	c, err := p.dialGuarded(ctx, name, port)
	if err != nil {
		return nil, err
	}
	return &checkedConn{Conn: c}, nil
}

// dialUpstream dials a credentialed host wherever it resolves: a passkey-signed
// allow rule named it. It resolves once, refuses blocked local scro service
// endpoints, and dials the remaining addresses it got. With RemoteDNS set, a
// name with any non-public local address is refused.
func (p *Proxy) dialUpstream(ctx context.Context, network, address string) (net.Conn, error) {
	name, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := parsePortStr(portStr)
	if err != nil {
		return nil, err
	}
	addrs, named, err := p.resolveOrDialName(ctx, name, port)
	if err != nil {
		return nil, err
	}
	if named != nil {
		return &checkedConn{Conn: named}, nil
	}
	var lastErr error
	for _, a := range addrs {
		ap := netip.AddrPortFrom(a.Unmap(), port)
		if p.cfg.BlockedEndpoints.IsBlocked(ap) {
			if lastErr == nil {
				lastErr = fmt.Errorf("%w: %s resolves to a blocked local endpoint", errRefused, name)
			}
			continue
		}
		c, err := p.cfg.Dial(ctx, network, net.JoinHostPort(a.String(), portStr))
		if err == nil {
			return &checkedConn{Conn: c}, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("resolve %s: no addresses", name)
	}
	return nil, lastErr
}

// maxClientHelloBytes bounds what the proxy reads of a blind tunnel's TLS
// ClientHello.
const maxClientHelloBytes = 128 << 10

// pipe copies bytes both ways until either side ends. When the client opens
// TLS with a ClientHello that names a host the proxy terminates for tok, pipe
// closes upstream instead, and returns that host's session and the client with
// its ClientHello unread.
func (p *Proxy) pipe(client *bufferedConn, upstream net.Conn, s *session, tok store.Token) (*bufferedConn, *session) {
	if !p.track(upstream, false) {
		upstream.Close()
		return nil, nil
	}
	defer p.untrack(upstream, false)
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			client.Close()
			upstream.Close()
		})
	}
	var takenOver atomic.Bool
	done := make(chan struct{})
	defer func() { <-done }()
	go func() {
		defer close(done)
		io.Copy(client, upstream)
		if !takenOver.Load() {
			closeBoth()
		}
	}()
	name, from, err := clientHello(client)
	if err != nil {
		p.log.Info("connect", "host", s.host, "agent", s.agentID, "route", s.route.String(), "decision", "deny", "reason", "unreadable TLS ClientHello")
		closeBoth()
		return nil, nil
	}
	if named := p.sessionNamed(name, s, tok); named != nil {
		takenOver.Store(true)
		upstream.Close()
		return from, named
	}
	io.Copy(upstream, from)
	closeBoth()
	return nil, nil
}

// sessionNamed returns the session that refuses what s's caller sends through
// the blind tunnel s to the TLS server name, or nil when a CONNECT to that name
// gets a blind tunnel too.
func (p *Proxy) sessionNamed(name string, s *session, tok store.Token) *session {
	_, port, err := net.SplitHostPort(s.host)
	if err != nil {
		return nil
	}
	named, err := p.newSession(net.JoinHostPort(name, port), tok)
	if err != nil || named.route == routeTunnel {
		return nil
	}
	named.caller, named.misnamed = s.caller, true
	return named
}

// clientHello reads the TLS ClientHello that opens c. It returns the server
// name in it, "" for none and for a client that opens no TLS connection, and c
// with the bytes it read still unread.
func clientHello(c *bufferedConn) (string, *bufferedConn, error) {
	name, _, from, err := peekClientHello(c, false)
	return name, from, err
}

// clientHelloWithALPN reads the TLS ClientHello that opens c, returning its
// SNI server name, its offered ALPN protocols, and c with all read bytes
// buffered ahead of the rest of the connection. Unlike clientHello (which
// treats an initial Peek error as non-TLS for blind tunnels), it returns the
// Peek error so caller-set deadlines and shutdown aborts close promptly.
func clientHelloWithALPN(c *bufferedConn) (string, []string, *bufferedConn, error) {
	return peekClientHello(c, true)
}

func peekClientHello(c *bufferedConn, failOnPeekErr bool) (string, []string, *bufferedConn, error) {
	// A TLS record starts with its type, 0x16 for a handshake, and after four
	// more bytes a handshake message with its own, 1 for a ClientHello.
	b, err := c.r.Peek(1)
	if err != nil {
		if failOnPeekErr {
			return "", nil, c, err
		}
		return "", nil, c, nil
	}
	if b[0] != 0x16 {
		return "", nil, c, nil
	}
	if !failOnPeekErr {
		c.SetReadDeadline(time.Now().Add(handshakeTimeout))
		defer c.SetReadDeadline(time.Time{})
	}
	if b, err := c.r.Peek(6); err != nil || b[5] != 1 {
		return "", nil, c, err
	}
	var seen bytes.Buffer
	hello, err := handshakeMessage(io.TeeReader(io.LimitReader(c.r, maxClientHelloBytes), &seen))
	if err != nil {
		return "", nil, c, err
	}
	name, alpn, ok := parseClientHello(hello)
	if !ok {
		return "", nil, c, errors.New("malformed TLS ClientHello")
	}
	return name, alpn, &bufferedConn{Conn: c.Conn, r: bufio.NewReader(io.MultiReader(&seen, c.r))}, nil
}

// handshakeMessage reads the first TLS handshake message from r, which may
// span several records.
func handshakeMessage(r io.Reader) ([]byte, error) {
	var msg []byte
	for {
		var record [5]byte
		if _, err := io.ReadFull(r, record[:]); err != nil {
			return nil, err
		}
		if record[0] != 0x16 {
			return nil, errors.New("a TLS record that is no handshake")
		}
		part := make([]byte, binary.BigEndian.Uint16(record[3:]))
		if _, err := io.ReadFull(r, part); err != nil {
			return nil, err
		}
		msg = append(msg, part...)
		if len(msg) < 4 {
			continue
		}
		if end := 4 + int(binary.BigEndian.Uint32(msg)&0xffffff); len(msg) >= end {
			return msg[:end], nil
		}
	}
}

// serverName returns the server name in a TLS ClientHello, "" for none, and
// false for a ClientHello it cannot parse.
func serverName(hello []byte) (string, bool) {
	name, _, ok := parseClientHello(hello)
	return name, ok
}

// parseClientHello extracts the SNI server name and ALPN protocols from a TLS
// ClientHello message. It is not crypto/tls that parses it: Node and Bun send
// a name with its final dot, which crypto/tls refuses.
func parseClientHello(hello []byte) (string, []string, bool) {
	// The message's type and length, then the client's version and random.
	const head = 4 + 2 + 32
	if len(hello) < head {
		return "", nil, false
	}
	_, rest, ok := field(hello[head:], 1)
	for _, size := range []int{2, 1} { // cipher suites, compression methods
		if ok {
			_, rest, ok = field(rest, size)
		}
	}
	if ok && len(rest) == 0 {
		return "", nil, true
	}
	var extensions []byte
	if ok {
		extensions, _, ok = field(rest, 2)
	}
	var sni string
	var alpn []string
	var sawSNI, sawALPN bool
	for ok && len(extensions) > 0 {
		if len(extensions) < 2 {
			return "", nil, false
		}
		kind := binary.BigEndian.Uint16(extensions)
		var extension []byte
		extension, extensions, ok = field(extensions[2:], 2)
		if !ok {
			return "", nil, false
		}
		switch kind {
		case 0:
			if sawSNI {
				return "", nil, false
			}
			sawSNI = true
			// The extension server_name: a list whose one entry is a type, 0 for
			// a host name, and the name.
			list, tail, listed := field(extension, 2)
			if !listed || len(tail) != 0 || len(list) == 0 || list[0] != 0 {
				return "", nil, false
			}
			name, nameTail, named := field(list[1:], 2)
			if !named || len(nameTail) != 0 || len(name) == 0 {
				return "", nil, false
			}
			sni = string(name)
		case 16:
			if sawALPN {
				return "", nil, false
			}
			sawALPN = true
			// The extension application_layer_protocol_negotiation (RFC 7301):
			// a 2-byte list of 1-byte length-prefixed protocol names.
			list, tail, listed := field(extension, 2)
			if !listed || len(tail) != 0 || len(list) == 0 {
				return "", nil, false
			}
			for len(list) > 0 {
				proto, next, got := field(list, 1)
				if !got || len(proto) == 0 {
					return "", nil, false
				}
				alpn = append(alpn, string(proto))
				list = next
			}
		}
	}
	return sni, alpn, ok
}

// field splits b after the field that opens it: the field's length in size
// bytes, then the field.
func field(b []byte, size int) (value, rest []byte, ok bool) {
	if len(b) < size {
		return nil, nil, false
	}
	n := 0
	for _, x := range b[:size] {
		n = n<<8 | int(x)
	}
	if b = b[size:]; len(b) < n {
		return nil, nil, false
	}
	return b[:n], b[n:], true
}
