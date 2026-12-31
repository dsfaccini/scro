package proxy

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
)

// EndpointBlocker tracks local (addr, port) endpoints that upstream dialers
// must refuse to connect to, even on credentialed routes (e.g. scro's own
// proxy, vault, and TCP fetch listeners, plus SCRO_PROXY_BLOCKED_ENDPOINTS).
//
// IPv4-mapped IPv6 addresses are unmapped on both insert and lookup. Wildcard
// entries (0.0.0.0:port and [::]:port) expand to loopback, unspecified, and
// interface addresses on that port.
type EndpointBlocker struct {
	mu             sync.RWMutex
	exact          map[netip.AddrPort]struct{}
	exactPorts     map[uint16]struct{}
	wildcardV4Port map[uint16]struct{}
	wildcardV6Port map[uint16]struct{}
	interfaceAddrs func() ([]netip.Addr, error)
}

// NewEndpointBlocker returns a blocker seeded with initial. If interfaceAddrsFn
// is nil, net.InterfaceAddrs is used to expand wildcard addresses.
func NewEndpointBlocker(initial []netip.AddrPort, interfaceAddrsFn func() ([]netip.Addr, error)) *EndpointBlocker {
	if interfaceAddrsFn == nil {
		interfaceAddrsFn = interfaceAddrs
	}
	b := &EndpointBlocker{
		exact:          map[netip.AddrPort]struct{}{},
		exactPorts:     map[uint16]struct{}{},
		wildcardV4Port: map[uint16]struct{}{},
		wildcardV6Port: map[uint16]struct{}{},
		interfaceAddrs: interfaceAddrsFn,
	}
	for _, ap := range initial {
		b.AddAddrPort(ap)
	}
	return b
}

// AddAddrPort adds ap to the blocked set.
func (b *EndpointBlocker) AddAddrPort(ap netip.AddrPort) {
	if b == nil || !ap.IsValid() || ap.Port() == 0 {
		return
	}
	a := ap.Addr().Unmap().WithZone("")
	port := ap.Port()
	b.mu.Lock()
	defer b.mu.Unlock()
	if a.IsUnspecified() {
		if a.Is4() {
			b.wildcardV4Port[port] = struct{}{}
		} else {
			b.wildcardV6Port[port] = struct{}{}
		}
		return
	}
	b.exact[netip.AddrPortFrom(a, port)] = struct{}{}
	b.exactPorts[port] = struct{}{}
}

// AddListenerAddr adds a bound listener address to the blocked set. Unix domain
// socket listeners have no TCP endpoint and are ignored.
func (b *EndpointBlocker) AddListenerAddr(addr net.Addr) {
	if b == nil || addr == nil {
		return
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		if a.Port <= 0 || a.Port > 65535 {
			return
		}
		if a.IP == nil {
			b.AddAddrPort(netip.AddrPortFrom(netip.IPv6Unspecified(), uint16(a.Port)))
			return
		}
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			b.AddAddrPort(netip.AddrPortFrom(ip.Unmap(), uint16(a.Port)))
		}
	case *net.UnixAddr:
		return
	default:
		if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
			b.AddAddrPort(ap)
		}
	}
}

// IsBlocked reports whether ap matches a blocked local endpoint. If a wildcard
// entry shares ap's port and interface addresses cannot be listed, IsBlocked
// fails closed and returns true. IPv6 zone IDs are stripped before matching.
// Unspecified addresses (0.0.0.0, ::) are also blocked whenever any exact
// endpoint on the same port is blocked, because OS stacks connect 0.0.0.0 to
// 127.0.0.1 and :: to ::1.
func (b *EndpointBlocker) IsBlocked(ap netip.AddrPort) bool {
	if b == nil || !ap.IsValid() {
		return false
	}
	a := ap.Addr().Unmap().WithZone("")
	port := ap.Port()
	ap = netip.AddrPortFrom(a, port)

	b.mu.RLock()
	_, exact := b.exact[ap]
	_, hasExactPort := b.exactPorts[port]
	_, wildV4 := b.wildcardV4Port[port]
	_, wildV6 := b.wildcardV6Port[port]
	ifFn := b.interfaceAddrs
	b.mu.RUnlock()

	if exact {
		return true
	}
	if a.IsUnspecified() && hasExactPort {
		return true
	}
	if !wildV4 && !wildV6 {
		return false
	}
	if wildV6 || (wildV4 && a.Is4()) {
		if a.IsUnspecified() || a.IsLoopback() {
			return true
		}
		ifAddrs, err := ifFn()
		if err != nil {
			return true
		}
		if contains(ifAddrs, a) {
			return true
		}
	}
	return false
}

// DialContext wraps baseDial so connections to blocked local endpoints are
// refused before dialing. IP literals are always checked. Hostnames are
// resolved once when resolver is non-nil, checked per IP, and dialed by IP.
func (b *EndpointBlocker) DialContext(baseDial func(ctx context.Context, network, address string) (net.Conn, error), resolver Resolver) func(ctx context.Context, network, address string) (net.Conn, error) {
	if b == nil {
		return baseDial
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		port, err := parsePortStr(portStr)
		if err != nil {
			return nil, err
		}
		if a, err := netip.ParseAddr(host); err == nil {
			ap := netip.AddrPortFrom(a.Unmap().WithZone(""), port)
			if b.IsBlocked(ap) {
				return nil, fmt.Errorf("%w: %s is a blocked local endpoint", errRefused, ap)
			}
			return baseDial(ctx, network, address)
		}
		if resolver == nil {
			return baseDial(ctx, network, address)
		}
		addrs, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", host, err)
		}
		var lastErr error
		for _, a := range addrs {
			a = a.Unmap().WithZone("")
			ap := netip.AddrPortFrom(a, port)
			if b.IsBlocked(ap) {
				if lastErr == nil {
					lastErr = fmt.Errorf("%w: %s resolves to a blocked local endpoint", errRefused, host)
				}
				continue
			}
			c, err := baseDial(ctx, network, net.JoinHostPort(a.String(), portStr))
			if err == nil {
				return c, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("resolve %s: no addresses", host)
		}
		return nil, lastErr
	}
}
