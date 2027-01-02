package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// reservedNames and reservedSuffixes never reach the upstream proxy by name:
// they mean this machine, its local network or a cloud metadata service, and
// the upstream proxy would answer them from its own network.
var (
	reservedNames    = []string{"localhost", "instance-data", "metadata.google.internal", "metadata.goog"}
	reservedSuffixes = []string{".localhost", ".local", ".localdomain", ".internal", ".home.arpa"}
)

// RemoteDNSOptions wires a RemoteDNS. Dial is required.
type RemoteDNSOptions struct {
	// ReservedHosts are the gate process's host and this deployment's own
	// names, which remote DNS refuses.
	ReservedHosts []string
	// Bypass reports a hostname that must not use the upstream proxy; nil
	// adds no extra bypasses beyond NoProxy.
	Bypass func(host string) bool
	// SelfAddrs are this VM's own public addresses.
	SelfAddrs []netip.Prefix
	// Blocked refuses local scro service endpoints.
	Blocked *EndpointBlocker
	// InterfaceAddrs lists this machine's addresses; nil means
	// net.InterfaceAddrs.
	InterfaceAddrs func() ([]netip.Addr, error)
	// IsPublic decides which local answers are safe; nil means PublicAddr.
	IsPublic func(netip.Addr) bool
	// Dial opens a tunnel through the upstream proxy with CONNECT to the
	// "name:port" it gets.
	Dial DialFunc
}

// RemoteDNS is the opt-in policy for an upstream proxy that resolves names
// this machine cannot (SCRO_PROXY_UPSTREAM_PROXY_REMOTE_DNS). Local DNS still
// answers first, and a name with any unsafe local address is refused.
type RemoteDNS struct {
	o        RemoteDNSOptions
	reserved map[string]struct{}
	// bypassNames are the hostnames NoProxy lists (excluding IP literals and
	// CIDR prefixes), matched by exact name or subdomain suffix.
	bypassNames []string
}

// NewRemoteDNS returns the policy for o.
func NewRemoteDNS(o RemoteDNSOptions) *RemoteDNS {
	if o.InterfaceAddrs == nil {
		o.InterfaceAddrs = interfaceAddrs
	}
	if o.IsPublic == nil {
		o.IsPublic = PublicAddr
	}
	r := &RemoteDNS{o: o, reserved: map[string]struct{}{}}
	for _, h := range slices.Concat(reservedNames, o.ReservedHosts) {
		if h = normalName(h); h != "" {
			r.reserved[h] = struct{}{}
		}
	}
	for _, h := range NoProxy() {
		n := normalName(h)
		if n == "" {
			continue
		}
		if _, err := netip.ParseAddr(n); err == nil {
			continue
		}
		if _, err := netip.ParsePrefix(n); err == nil {
			continue
		}
		r.bypassNames = append(r.bypassNames, n)
	}
	return r
}

func (r *RemoteDNS) isBypassed(host string) bool {
	if r.o.Bypass != nil && r.o.Bypass(host) {
		return true
	}
	for _, b := range r.bypassNames {
		if host == b || strings.HasSuffix(host, "."+b) {
			return true
		}
	}
	return false
}

// normalName lower-cases name and drops one trailing dot.
func normalName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// connectName returns the name a hostname CONNECT may carry for name: an RFC
// 1123 DNS name of at least two labels with an alphabetic or punycode last
// label. That excludes every IP literal and the IPv4 shorthands, such as
// 127.1 and 0x7f000001, which a resolver may read as an address.
func connectName(name string) (string, error) {
	errName := fmt.Errorf("%w: %q is no DNS name the upstream proxy may resolve", errRefused, name)
	n := normalName(name)
	labels := strings.Split(n, ".")
	if len(n) > 253 || len(labels) < 2 {
		return "", errName
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", errName
		}
		for _, c := range []byte(l) {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", errName
			}
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 || (!strings.HasPrefix(tld, "xn--") && strings.ContainsAny(tld, "0123456789-")) {
		return "", errName
	}
	return n, nil
}

func (r *RemoteDNS) checkReserved(name string) error {
	n := normalName(name)
	_, reserved := r.reserved[n]
	if reserved || slices.ContainsFunc(reservedSuffixes, func(s string) bool { return strings.HasSuffix(n, s) }) {
		return fmt.Errorf("%w: %s is a local or reserved name", errRefused, name)
	}
	return nil
}

// checkAddrs refuses name when any address local DNS gave is not public, is
// this machine's, or is a blocked endpoint.
func (r *RemoteDNS) checkAddrs(name string, port uint16, addrs []netip.Addr) error {
	local, err := r.o.InterfaceAddrs()
	if err != nil {
		return fmt.Errorf("%w: cannot list this machine's addresses", errRefused)
	}
	for _, a := range addrs {
		if !r.o.IsPublic(a) || contains(local, a) ||
			slices.ContainsFunc(r.o.SelfAddrs, func(p netip.Prefix) bool { return p.Contains(a) }) ||
			r.o.Blocked.IsBlocked(netip.AddrPortFrom(a, port)) {
			return fmt.Errorf("%w: %s resolves to an address that is not public", errRefused, name)
		}
	}
	return nil
}

// localDNSUnavailable reports whether err means that local DNS has no answer:
// the name does not exist there, or the resolver does not respond.
func localDNSUnavailable(err error) bool {
	var d *net.DNSError
	return errors.As(err, &d) && (d.IsNotFound || d.IsTimeout || d.IsTemporary)
}

// ResolveLocal looks name up in local DNS after checking reserved names and
// refuses name when any returned address is unsafe. It never falls back to a
// hostname CONNECT through the upstream proxy.
func (r *RemoteDNS) ResolveLocal(ctx context.Context, resolver Resolver, name string, port uint16) ([]netip.Addr, error) {
	if err := r.checkReserved(name); err != nil {
		return nil, err
	}
	addrs, err := resolver.LookupNetIP(ctx, "ip", name)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("resolve %s: %w", name, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("resolve %s: no addresses", name)
	}
	out := make([]netip.Addr, len(addrs))
	for i, a := range addrs {
		out[i] = a.Unmap()
	}
	if err := r.checkAddrs(name, port, out); err != nil {
		return nil, err
	}
	return out, nil
}

// ResolveOrDial looks name up in local DNS and returns its addresses once every
// one is safe; the caller dials those by address. Only when local DNS has no
// answer does it return a connection tunneled by name through the upstream
// proxy. name must not be an IP literal.
func (r *RemoteDNS) ResolveOrDial(ctx context.Context, resolver Resolver, name string, port uint16) ([]netip.Addr, net.Conn, error) {
	if err := r.checkReserved(name); err != nil {
		return nil, nil, err
	}
	addrs, err := resolver.LookupNetIP(ctx, "ip", name)
	if err == nil {
		if len(addrs) == 0 {
			return nil, nil, fmt.Errorf("resolve %s: no addresses", name)
		}
		out := make([]netip.Addr, len(addrs))
		for i, a := range addrs {
			out[i] = a.Unmap()
		}
		if err := r.checkAddrs(name, port, out); err != nil {
			return nil, nil, err
		}
		return out, nil, nil
	}
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if !localDNSUnavailable(err) {
		return nil, nil, fmt.Errorf("resolve %s: %w", name, err)
	}
	host, err := connectName(name)
	if err != nil {
		return nil, nil, err
	}
	if r.isBypassed(host) {
		return nil, nil, fmt.Errorf("%w: %s is in NO_PROXY, and local DNS has no answer for it", errRefused, name)
	}
	c, err := r.o.Dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		return nil, nil, fmt.Errorf("dial %s: %w", name, err)
	}
	return nil, c, nil
}
